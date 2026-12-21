//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap allocations**
//! across:
//! 1. Constructing empty subsystems and [`LabeledTable`]s (sparse on-first-access allocation).
//! 2. Hot-path primitive and pre-registered Kubernetes counter/histogram observations.
//! 3. Full Prometheus 0.0.4 and OpenMetrics 1.0.0 `/metrics` scrapes across slice, `io::Write`,
//!    and `fmt::Write` sinks.
//! 4. Extreme `f64` formatting (`1e100`, `1e-100`, `f64::MAX`, `f64::MIN_POSITIVE`, `-0.0`,
//!    `NaN`, `+Inf`, `-Inf`).

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::too_many_lines)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rk_metrics::{
    APISERVER_DURATION_BUCKETS, ApiRequestLabels, ApiVerb, ApiserverMetrics, Counter,
    DEFAULT_SCHEDULER_PROFILE, EtcdMetrics, EtcdOp, FastHistogram, FloatGauge, Format, Gauge,
    Histogram, Histogram64, HttpCode, KubeletMetrics, LabeledTable, MetricType, MetricsEncoder,
    MetricsRegistry, PodResourcesApiVersion, ProxyMetrics, RequestKind, RequestScope,
    ScheduleResult, SchedulerMetrics, ShardedCounter, SparseHistogram, StorageOperationLabels,
    StorageSnapshot, Subsystem, VolumeOperationLabels, WorkqueueMetrics,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
}

thread_local! {
    /// Per-thread allocation counter using native `const`-initialized TLS (no
    /// destructor, no lazy heap allocation) so concurrent allocations on other
    /// threads (such as `libtest`'s coordinator thread) never contaminate
    /// zero-allocation gates.
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
        })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

struct TrackingGuard {
    prev: bool,
}

impl TrackingGuard {
    fn enter() -> Self {
        let prev = THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            let prev = state.tracking;
            state.tracking = true;
            cell.set(state);
            prev
        });
        Self { prev }
    }
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
            let mut state = cell.get();
            state.tracking = self.prev;
            cell.set(state);
        }) {}
    }
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while tracking only the active measuring thread's calls/bytes via `const`
// native TLS (`!needs_drop`, zero heap allocation, safe during thread teardown).
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let before = THREAD_ALLOC.with(Cell::get);
    let guard = TrackingGuard::enter();
    let result = f();
    drop(guard);
    let after = THREAD_ALLOC.with(Cell::get);
    (
        result,
        after.calls.saturating_sub(before.calls),
        after.bytes.saturating_sub(before.bytes),
    )
}

fn assert_zero_allocs<R>(phase: &str, f: impl FnOnce() -> R) -> R {
    let (res, calls, bytes) = measure_allocs(f);
    assert_eq!(
        calls, 0,
        "expected 0 heap allocations during `{phase}`, observed {calls} call(s) / {bytes} byte(s)"
    );
    assert_eq!(
        bytes, 0,
        "expected 0 allocated bytes during `{phase}`, observed {bytes} byte(s)"
    );
    res
}

/// Thread-isolated zero-allocation gate covering sparse init, hot-path
/// observations, and Prometheus/OpenMetrics scrapes.
#[test]
fn zero_alloc_hot_path_sparse_init_and_scrapes_gate() {
    // 0. Sanity-check that CountingAlloc genuinely counts heap allocations.
    let (_boxed, sanity_calls, sanity_bytes) = measure_allocs(|| black_box(Box::new([42u8; 64])));
    assert!(sanity_calls >= 1 && sanity_bytes >= 64);

    // 1. Sparse construction: empty subsystems and LabeledTable allocate 0 heap bytes upfront.
    assert_zero_allocs("empty subsystem and LabeledTable construction", || {
        let a = ApiserverMetrics::new();
        let e = EtcdMetrics::new();
        let s = SchedulerMetrics::new();
        let w = WorkqueueMetrics::new();
        let k = KubeletMetrics::new();
        let p = ProxyMetrics::new();
        let t: LabeledTable<Histogram64<23>, 8> =
            LabeledTable::new(["a", "b", "c", "d", "e", "f", "g", "h"], 256);
        black_box((a, e, s, w, k, p, t));
    });

    // 2. Registering 1 apiserver duration series must stay tiny (slot pointers + 1 boxed entry,
    //    nowhere near 256 inline 23-bucket histograms > 50 KiB).
    let sparse_api = ApiserverMetrics::new();
    let (first_id, _first_calls, first_bytes) = measure_allocs(|| {
        sparse_api
            .register_request_duration(ApiRequestLabels::new(
                ApiVerb::Get,
                "",
                "v1",
                "pods",
                RequestScope::Resource,
            ))
            .expect("first series")
    });
    assert!(
        first_bytes < 16 * 1024,
        "sparse first registration allocated too much memory upfront: {first_bytes} bytes"
    );
    assert_zero_allocs("observing pre-registered sparse histogram", || {
        sparse_api.observe_request_duration_by_id(first_id, Duration::from_millis(4));
    });

    // 3. Prepare populated registry, pre-registered handles, and reusable scrape buffers.
    let reg = MetricsRegistry::new();
    let pod_get = ApiRequestLabels::new(ApiVerb::Get, "", "v1", "pods", RequestScope::Resource);
    let deploy_apply = ApiRequestLabels::new(
        ApiVerb::Apply,
        "apps",
        "v1",
        "deployments",
        RequestScope::Resource,
    )
    .with_dry_run("All");

    let req_id = reg
        .apiserver()
        .register_request_counter(pod_get, HttpCode::Ok)
        .expect("req_id");
    let dur_id = reg
        .apiserver()
        .register_request_duration(pod_get)
        .expect("dur_id");
    reg.apiserver().record_request(
        deploy_apply,
        HttpCode::from_u16(202),
        Duration::from_millis(8),
    );
    reg.apiserver().observe_request_sli(
        pod_get,
        Duration::from_millis(9),
        Duration::from_millis(4),
    );
    let _watch = reg
        .apiserver()
        .watch_list_latency("", "v1", "pods", RequestScope::Cluster);
    reg.scheduler()
        .observe_bind(DEFAULT_SCHEDULER_PROFILE, true, Duration::ZERO);
    reg.scheduler().observe_pod_sli(2, Duration::ZERO);
    reg.apiserver().inc_watch_event("pods");
    let _ = reg
        .apiserver()
        .registered_watchers
        .get_or_register(["pods"], Gauge::new);

    let etcd_id = reg
        .etcd()
        .register_request_duration(EtcdOp::Txn, "", "pods")
        .expect("etcd_id");
    reg.etcd().set_object_count("pods", 42);
    reg.etcd().set_db_size_bytes(8 * 1024 * 1024);

    let sched_cnt_id = reg
        .scheduler()
        .register_attempt_counter(ScheduleResult::Scheduled, DEFAULT_SCHEDULER_PROFILE)
        .expect("sched_cnt_id");
    let sched_dur_id = reg
        .scheduler()
        .register_attempt_duration(ScheduleResult::Scheduled, DEFAULT_SCHEDULER_PROFILE)
        .expect("sched_dur_id");

    let storage_op = StorageOperationLabels {
        volume_plugin: "kubernetes.io/csi:local.csi.rustkube.io",
        operation_name: "volume_attach",
        status: "success",
        migrated: "false",
    };
    let storage_op_id = reg
        .storage()
        .register_storage_operation(storage_op)
        .expect("storage op id");
    let volume_op = VolumeOperationLabels {
        plugin_name: "local.csi.rustkube.io",
        operation_name: "provision",
    };
    let volume_op_id = reg
        .storage()
        .register_volume_operation(volume_op)
        .expect("volume op id");
    reg.storage()
        .observe_storage_operation_by_id(storage_op_id, Duration::from_millis(3));
    reg.storage()
        .observe_volume_operation(volume_op, Duration::from_millis(5));
    let storage_snapshot = StorageSnapshot {
        attachdetach_total_volumes: vec![rk_metrics::AttachDetachVolumeCount {
            plugin_name: "kubernetes.io/csi:local.csi.rustkube.io".to_owned(),
            state: "desired_state_of_world",
            count: 1,
        }],
        total_pv_count: vec![rk_metrics::TotalPvCount {
            plugin_name: "kubernetes.io/csi:local.csi.rustkube.io".to_owned(),
            volume_mode: "Filesystem".to_owned(),
            count: 1,
        }],
        bound_pv_count: vec![rk_metrics::StorageClassPvCount {
            storage_class: "local-csi".to_owned(),
            count: 1,
        }],
        unbound_pv_count: vec![rk_metrics::StorageClassPvCount {
            storage_class: "local-csi".to_owned(),
            count: 0,
        }],
        bound_pvc_count: vec![rk_metrics::PvcCount {
            namespace: "default".to_owned(),
            storage_class: "local-csi".to_owned(),
            volume_attributes_class: String::new(),
            count: 1,
        }],
        unbound_pvc_count: vec![rk_metrics::PvcCount {
            namespace: "default".to_owned(),
            storage_class: "local-csi".to_owned(),
            volume_attributes_class: String::new(),
            count: 0,
        }],
    };

    let wq = reg
        .workqueue()
        .register_queue("deployment")
        .expect("wq handle");
    reg.kubelet().observe_pleg_relist(Duration::from_millis(2));
    reg.kubelet().observe_pod_start(Duration::from_secs(2));
    reg.kubelet().inc_runtime_operation("run_pod_sandbox");
    reg.kubelet()
        .pod_resources_endpoint_requests_total
        .inc(PodResourcesApiVersion::V1);
    reg.proxy().observe_sync_rules(Duration::from_millis(3));
    reg.rustkube()
        .set_memory_bytes(Subsystem::Apiserver, 10 * 1024 * 1024);

    // Standalone primitives (warm up SparseHistogram once before the zero-alloc gate).
    let counter = Counter::new();
    let sharded = ShardedCounter::<4>::new();
    let gauge = Gauge::new();
    let float_gauge = FloatGauge::new();
    let hist32 = Histogram::<23>::new();
    let hist64 = Histogram64::<23>::new();
    let fast_hist = FastHistogram::<23>::new();
    let sparse_hist = SparseHistogram::<23>::new();
    sparse_hist.observe_duration(&APISERVER_DURATION_BUCKETS, Duration::from_millis(1));

    // Full small table to prove dropped observations on a full table allocate 0 bytes.
    let full_table: LabeledTable<Counter, 1> = LabeledTable::new(["k"], 2);
    let _ = full_table.register_static(["a"], Counter::new);
    let _ = full_table.register_static(["b"], Counter::new);

    // 4. Hot-path primitive & pre-registered K8s observations: strictly 0 heap allocations.
    assert_zero_allocs("hot-path counter and histogram observations", || {
        for i in 1..=1_000u64 {
            let d = Duration::from_micros(i * 15);
            counter.inc();
            counter.inc_by(2);
            sharded.inc(i as usize);
            gauge.set(i64::try_from(i).unwrap());
            {
                let _g = gauge.track_inflight();
            }
            float_gauge.set(i as f64 * 0.25);
            hist32.observe_duration(&APISERVER_DURATION_BUCKETS, d);
            hist32.observe_secs(&APISERVER_DURATION_BUCKETS, 0.029);
            hist64.observe_duration(&APISERVER_DURATION_BUCKETS, d);
            hist64.observe_secs(&APISERVER_DURATION_BUCKETS, 1e15);
            fast_hist.observe_duration(&APISERVER_DURATION_BUCKETS, d);
            sparse_hist.observe_duration(&APISERVER_DURATION_BUCKETS, d);

            reg.apiserver().inc_request_by_id(req_id);
            reg.apiserver().observe_request_duration_by_id(dur_id, d);
            reg.apiserver()
                .observe_request_sli(pod_get, d, Duration::ZERO);
            reg.apiserver()
                .record_request(deploy_apply, HttpCode::from_u16(202), d);
            let _ig = reg.apiserver().track_inflight(RequestKind::ReadOnly);

            reg.etcd().observe_request_by_id(etcd_id, d);
            reg.etcd().observe_request(EtcdOp::Txn, "", "pods", d);
            reg.etcd().set_object_count("pods", 42);
            reg.etcd().set_db_size_bytes(8 * 1024 * 1024);

            reg.apiserver()
                .watch_list_latency("", "v1", "pods", RequestScope::Cluster)
                .expect("registered")
                .observe_duration(&rk_metrics::k8s::APISERVER_WATCH_LIST_BUCKETS, d);
            reg.scheduler()
                .observe_bind(DEFAULT_SCHEDULER_PROFILE, true, d);
            reg.scheduler().observe_pod_sli(2, d);
            reg.scheduler().observe_algorithm(d);
            reg.scheduler().inc_attempt_by_id(sched_cnt_id);
            reg.scheduler()
                .observe_attempt_duration_by_id(sched_dur_id, d);
            reg.scheduler().observe_attempt(
                ScheduleResult::Scheduled,
                DEFAULT_SCHEDULER_PROFILE,
                d,
            );

            reg.workqueue().set_depth(wq, 5);
            reg.workqueue().inc_adds(wq);
            reg.workqueue().inc_retries(wq);
            reg.workqueue().observe_queue_duration(wq, d);
            reg.workqueue().observe_work_duration(wq, d);

            reg.kubelet().observe_pleg_relist(d);
            reg.kubelet().observe_pod_start(d);
            // M5: version-labeled podresources counters are fixed-domain (0 allocs).
            reg.kubelet()
                .pod_resources_endpoint_requests_total
                .inc(PodResourcesApiVersion::V1);
            reg.kubelet()
                .pod_resources_endpoint_requests_total
                .inc(PodResourcesApiVersion::V1Alpha1);
            reg.kubelet()
                .pod_resources_endpoint_errors_get
                .inc(PodResourcesApiVersion::V1);
            reg.proxy().observe_sync_rules(d);
            reg.proxy().observe_network_programming(d);
            reg.storage().observe_storage_operation(storage_op, d);
            reg.storage()
                .observe_storage_operation_by_id(storage_op_id, d);
            reg.storage().observe_volume_operation(volume_op, d);
            reg.storage()
                .observe_volume_operation_by_id(volume_op_id, d);

            // Full-table drop must also perform 0 allocations.
            assert!(
                full_table
                    .get_or_register(["overflow"], Counter::new)
                    .is_none()
            );
        }
    });

    // 5. Prometheus 0.0.4 AND OpenMetrics 1.0.0 `/metrics` scrapes: strictly 0 heap allocations.
    let mut prom_enc = MetricsEncoder::new().with_format(Format::PrometheusText004);
    let mut om_enc = MetricsEncoder::new().with_format(Format::OpenMetrics100);
    let mut slice_buf = vec![0u8; 64 * 1024];
    let mut io_buf = Vec::with_capacity(64 * 1024);
    let mut fmt_buf = String::with_capacity(64 * 1024);

    assert_zero_allocs("Prometheus 0.0.4 scrapes (slice, io, fmt, string)", || {
        for _ in 0..20 {
            let n_slice = prom_enc
                .encode_to_slice(&reg, &mut slice_buf)
                .expect("prom slice");
            assert!(n_slice > 0);

            io_buf.clear();
            let n_io = prom_enc.encode_to_io(&reg, &mut io_buf).expect("prom io");
            assert_eq!(n_io, n_slice);

            fmt_buf.clear();
            let n_fmt = prom_enc
                .encode_to_fmt(&reg, &mut fmt_buf)
                .expect("prom fmt");
            assert_eq!(n_fmt, n_slice);

            let s = prom_enc.encode_to_string(&reg, &mut fmt_buf);
            assert_eq!(s.len(), n_slice);
        }
    });

    assert_zero_allocs("OpenMetrics 1.0.0 scrapes (slice, io, fmt, string)", || {
        for _ in 0..20 {
            let n_slice = om_enc
                .encode_to_slice(&reg, &mut slice_buf)
                .expect("om slice");
            assert!(n_slice > 0);

            io_buf.clear();
            let n_io = om_enc.encode_to_io(&reg, &mut io_buf).expect("om io");
            assert_eq!(n_io, n_slice);

            fmt_buf.clear();
            let n_fmt = om_enc.encode_to_fmt(&reg, &mut fmt_buf).expect("om fmt");
            assert_eq!(n_fmt, n_slice);

            let s = om_enc.encode_to_string(&reg, &mut fmt_buf);
            assert_eq!(s.len(), n_slice);
            assert!(s.ends_with("# EOF\n"));
        }
    });

    // Warm the lazy WAL slow-persist histogram once, then verify steady-state
    // observation and scraping perform zero heap allocations.
    reg.etcd().observe_wal_slow_persist(250);
    assert_zero_allocs("warmed WAL slow-persist observations", || {
        for ms in [210, 320, 500, 260] {
            reg.etcd().observe_wal_slow_persist(ms);
        }
    });

    // 5b. Storage snapshot gauge encoding: strictly 0 heap allocations.
    assert_zero_allocs("storage snapshot gauge scrape", || {
        for _ in 0..20 {
            io_buf.clear();
            let n = prom_enc
                .encode_custom_to_io(&mut io_buf, |w| {
                    rk_metrics::encode_storage_snapshot(w, &storage_snapshot)
                })
                .expect("storage snapshot encode");
            assert!(n > 0);
        }
    });

    // 6. Extreme float encoding (scientific-notation fallback) must also allocate 0 bytes.
    assert_zero_allocs("extreme float formatting", || {
        fmt_buf.clear();
        let n = om_enc
            .encode_custom_to_fmt(&mut fmt_buf, |w| {
                w.write_header(
                    "extreme_f64",
                    "Extreme \"quoted\" floats",
                    MetricType::Gauge,
                )?;
                for (k, v) in [
                    ("e100", 1e100),
                    ("e_neg100", 1e-100),
                    ("max", f64::MAX),
                    ("min_pos", f64::MIN_POSITIVE),
                    ("neg_zero", -0.0),
                    ("nan", f64::NAN),
                    ("pos_inf", f64::INFINITY),
                    ("neg_inf", f64::NEG_INFINITY),
                ] {
                    w.write_float_gauge_sample("extreme_f64", &[("k", k)], v)?;
                }
                Ok(())
            })
            .expect("extreme float encode");
        assert!(n > 0);
    });
}

/// Proves that `CountingAlloc` isolates counts strictly to the measuring thread:
/// a noisy sibling thread allocating continuously must never contaminate
/// `assert_zero_allocs` on the test thread.
#[test]
fn thread_isolation_ignores_concurrent_thread_allocations() {
    let stop = Arc::new(AtomicBool::new(false));
    let bg_allocs = Arc::new(AtomicUsize::new(0));
    let bg_stop = Arc::clone(&stop);
    let bg_count = Arc::clone(&bg_allocs);

    let handle = std::thread::spawn(move || {
        while !bg_stop.load(Ordering::Relaxed) {
            let v = black_box(vec![7u8; 256]);
            black_box(&v);
            bg_count.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Wait until the background thread has actually performed heap allocations.
    while bg_allocs.load(Ordering::Relaxed) < 32 {
        std::thread::yield_now();
    }

    let counter = Counter::new();
    let hist = Histogram64::<23>::new();
    let reg = MetricsRegistry::new();
    reg.etcd().set_object_count("pods", 42);
    let mut enc = MetricsEncoder::new().with_format(Format::PrometheusText004);
    let mut slice_buf = vec![0u8; 16 * 1024];

    assert_zero_allocs("hot path under concurrent cross-thread allocations", || {
        for i in 1..=2_000u64 {
            counter.inc();
            hist.observe_duration(&APISERVER_DURATION_BUCKETS, Duration::from_micros(i * 10));
            let n = enc.encode_to_slice(&reg, &mut slice_buf).expect("encode");
            assert!(n > 0);
        }
    });

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("background allocator thread");
    assert!(bg_allocs.load(Ordering::Relaxed) >= 32);
}

/// F-196: a long-running API server keeps recording new
/// `apiserver_request_total` / `apiserver_request_duration_seconds` series past
/// 512 distinct label tuples (upstream has no cap). The old 512/256 caps
/// silently dropped every later tuple; only
/// `rustkube_metrics_cardinality_dropped_total` showed it.
#[test]
fn f196_apiserver_records_request_series_past_512() {
    let m = ApiserverMetrics::new();
    let resources: Vec<String> = (0..600).map(|i| format!("f196-res-{i}")).collect();
    for r in &resources {
        let labels = ApiRequestLabels::new(ApiVerb::Get, "", "v1", r, RequestScope::Resource);
        m.record_request(labels, HttpCode::Ok, Duration::from_millis(1));
    }
    assert_eq!(m.request_total.len(), 600, "series 513+ must be recorded");
    assert_eq!(m.request_total.dropped_count(), 0);
    assert_eq!(m.request_duration_seconds.len(), 600);
    assert_eq!(m.request_duration_seconds.dropped_count(), 0);
}

/// F-196: at their caps the API server request tables stop growing (small
/// injected caps keep this fast): every later new tuple is dropped with zero
/// allocations and counted, existing series keep recording, and the
/// series-cap hook runs exactly once per full table.
#[test]
fn f196_request_tables_are_bounded_at_the_cap_and_report_once() {
    // Distinct from every other table in this binary, so tests sharing the
    // process-wide hook never count each other's tables.
    const REQ_CAP: usize = 197;
    const DUR_CAP: usize = 131;
    static HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn hook(_labels: &[&'static str], capacity: usize) {
        if capacity == REQ_CAP || capacity == DUR_CAP {
            HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        }
    }
    assert!(
        rk_metrics::set_series_cap_hook(hook),
        "no other test of this binary installs the hook"
    );

    const EXTRA: usize = 50;
    let m = ApiserverMetrics::with_request_series_caps(REQ_CAP, DUR_CAP);
    let resources: Vec<String> = (0..REQ_CAP + EXTRA)
        .map(|i| format!("f196-cap-{i}"))
        .collect();
    let record = |r: &str| {
        let labels = ApiRequestLabels::new(ApiVerb::Get, "", "v1", r, RequestScope::Resource);
        m.record_request(labels, HttpCode::Ok, Duration::from_millis(1));
    };
    resources.iter().take(REQ_CAP).for_each(|r| record(r));
    assert_eq!(m.request_total.len(), REQ_CAP);
    assert_eq!(m.request_total.dropped_count(), 0);
    assert_eq!(m.request_duration_seconds.len(), DUR_CAP);

    assert_zero_allocs("new request tuples past the cap", || {
        resources.iter().skip(REQ_CAP).for_each(|r| record(r));
    });
    assert_eq!(m.request_total.len(), REQ_CAP, "never grows past its cap");
    assert_eq!(
        m.request_total.dropped_count(),
        u64::try_from(EXTRA).unwrap()
    );
    assert_zero_allocs("an existing series past the cap", || record("f196-cap-0"));
    assert_eq!(
        HOOK_CALLS.load(Ordering::Relaxed),
        2,
        "the series-cap hook runs once for each full table (request + duration)"
    );
}

/// F-196: the shipped caps (8192 request / 4096 duration tuples) bound the
/// API server request metrics' memory: filling both tables to their caps with
/// realistic label values stays under 8 MiB, the first request (one series in
/// each table) costs < 32 KiB (chunked storage; eager slot tables cost
/// 192 KiB), and the fill stays fast (bucketed lookups, no O(n²) scan).
#[test]
fn f196_shipped_caps_fill_within_a_memory_bound() {
    const MAX_FILL_BYTES: usize = 8 * 1024 * 1024;
    let cap = rk_metrics::APISERVER_REQUEST_SERIES_CAP;
    let m = ApiserverMetrics::new();
    let resources: Vec<String> = (0..cap).map(|i| format!("customresources{i:05}")).collect();
    let record = |r: &str| {
        let labels = ApiRequestLabels::new(
            ApiVerb::List,
            "example.rustkube.io",
            "v1",
            r,
            RequestScope::Namespace,
        );
        m.record_request(labels, HttpCode::Ok, Duration::from_millis(1));
    };
    let ((), _calls, first_bytes) = measure_allocs(|| record("customresources-first"));
    assert!(
        first_bytes < 32 * 1024,
        "first request series (both tables) allocated {first_bytes} B"
    );
    let ((), _calls, fill_bytes) = measure_allocs(|| resources.iter().for_each(|r| record(r)));
    assert_eq!(m.request_total.len(), cap);
    assert_eq!(
        m.request_duration_seconds.len(),
        rk_metrics::APISERVER_DURATION_SERIES_CAP
    );
    assert!(
        fill_bytes <= MAX_FILL_BYTES,
        "filling the request tables to their caps allocated {fill_bytes} B (bound {MAX_FILL_BYTES} B)"
    );
    eprintln!("f196: shipped caps filled with {fill_bytes} B");
}
