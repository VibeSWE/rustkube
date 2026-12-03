//! Zero-allocation streaming buffer, fixed-slice encoding, and compact memory-footprint
//! verification tests (ADR-018 / ADR-020 / ADR-024).

#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use std::time::Duration;

use rk_metrics::{
    APISERVER_DURATION_BUCKETS, ApiRequestLabels, ApiVerb, BufferTooSmall, Counter,
    DEFAULT_BUFFER_CAPACITY, DEFAULT_SCHEDULER_PROFILE, EtcdOp, FastHistogram, FloatGauge, Format,
    Gauge, Histogram, Histogram64, HttpCode, MetricsEncoder, MetricsRegistry, RequestKind,
    RequestScope, ScheduleResult, ShardedCounter, SparseHistogram, Subsystem,
};

#[test]
fn packed_memory_footprint_matches_adr_018_and_adr_020() {
    // Packed 8-byte counters/gauges — strictly NOT 64-byte CachePadded.
    assert_eq!(size_of::<Counter>(), 8);
    assert_eq!(align_of::<Counter>(), 8);
    assert_eq!(size_of::<Gauge>(), 8);
    assert_eq!(size_of::<FloatGauge>(), 8);
    assert_eq!(size_of::<ShardedCounter<4>>(), 32);

    // Compact 15-finite-bucket (+ +Inf) non-cumulative AtomicU32 histogram = exact 72 bytes.
    assert_eq!(size_of::<Histogram<15>>(), 72);
    assert_eq!(size_of::<Histogram64<15>>(), 136);
    assert_eq!(size_of::<FastHistogram<15>>(), 128);

    // Sparse histogram stays compact (OnceLock<Box<Histogram64>>) before first observation.
    assert!(size_of::<SparseHistogram<15>>() <= 24);
    let sparse = SparseHistogram::<15>::new();
    assert!(!sparse.is_observed());
    assert!(sparse.snapshot().is_none());
}

#[test]
fn streaming_encoder_never_grows_buffer_and_matches_across_chunk_sizes() {
    let reg = populated_registry();

    for format in [Format::PrometheusText004, Format::OpenMetrics100] {
        // Encode once with default 16 KiB encoder into a preallocated String.
        let mut enc_16k = MetricsEncoder::new().with_format(format);
        assert_eq!(enc_16k.buffer_capacity(), DEFAULT_BUFFER_CAPACITY);

        let mut baseline = String::with_capacity(64 * 1024);
        let cap_before = baseline.capacity();
        let ptr_before = baseline.as_ptr();

        for _ in 0..100 {
            let out = enc_16k.encode_to_string(&reg, &mut baseline);
            assert!(!out.is_empty());
            assert_eq!(enc_16k.buffer_capacity(), DEFAULT_BUFFER_CAPACITY);
            assert_eq!(baseline.capacity(), cap_before);
            assert_eq!(baseline.as_ptr(), ptr_before);
        }

        // Stream through tiny (64 B), small (256 B), and 4 KiB buffers into both io::Write
        // and fmt::Write sinks; internal buffer must never grow and output must be byte-identical.
        for chunk_cap in [64usize, 128, 256, 1024, 4096, DEFAULT_BUFFER_CAPACITY] {
            let mut enc = MetricsEncoder::with_capacity(chunk_cap).with_format(format);
            assert_eq!(enc.buffer_capacity(), chunk_cap);

            let mut io_out = Vec::with_capacity(baseline.len() + 64);
            let io_cap = io_out.capacity();
            let io_ptr = io_out.as_ptr();
            let n_io = enc.encode_to_io(&reg, &mut io_out).expect("encode_to_io");
            assert_eq!(n_io, baseline.len());
            assert_eq!(io_out.as_slice(), baseline.as_bytes());
            assert_eq!(enc.buffer_capacity(), chunk_cap);
            assert_eq!(io_out.capacity(), io_cap);
            assert_eq!(io_out.as_ptr(), io_ptr);

            let mut fmt_out = String::with_capacity(baseline.len() + 64);
            let fmt_cap = fmt_out.capacity();
            let fmt_ptr = fmt_out.as_ptr();
            let n_fmt = enc
                .encode_to_fmt(&reg, &mut fmt_out)
                .expect("encode_to_fmt");
            assert_eq!(n_fmt, baseline.len());
            assert_eq!(fmt_out, baseline);
            assert_eq!(enc.buffer_capacity(), chunk_cap);
            assert_eq!(fmt_out.capacity(), fmt_cap);
            assert_eq!(fmt_out.as_ptr(), fmt_ptr);
        }
    }
}

#[test]
fn encode_to_fixed_slice_succeeds_or_returns_buffer_too_small() {
    let reg = populated_registry();
    let mut enc = MetricsEncoder::new();

    // Too-small slice cleanly returns Err(BufferTooSmall) without growing internal buffer.
    let mut tiny = [0u8; 32];
    let err = enc.encode_to_slice(&reg, &mut tiny);
    assert_eq!(err, Err(BufferTooSmall));
    assert_eq!(enc.buffer_capacity(), DEFAULT_BUFFER_CAPACITY);

    // Sufficient fixed buffer encodes exact output with zero heap allocations.
    let mut dest = vec![0u8; 64 * 1024];
    let n = enc
        .encode_to_slice(&reg, &mut dest)
        .expect("64 KiB slice fits populated registry");
    assert!(n > 0);
    let text = core::str::from_utf8(&dest[..n]).expect("valid UTF-8");
    assert!(text.contains("apiserver_request_duration_seconds_bucket"));
    assert!(text.contains("etcd_request_duration_seconds_bucket"));
    assert!(text.contains("scheduler_scheduling_attempt_duration_seconds_bucket"));
    assert!(text.contains("kubelet_pleg_relist_duration_seconds_bucket"));
    assert_eq!(enc.buffer_capacity(), DEFAULT_BUFFER_CAPACITY);
}

#[test]
fn hot_path_observations_by_series_id_and_inline_primitives() {
    let reg = MetricsRegistry::new();
    let labels = ApiRequestLabels::new(ApiVerb::Get, "", "v1", "pods", RequestScope::Resource);
    let req_id = reg
        .apiserver()
        .register_request_counter(labels, HttpCode::Ok)
        .expect("series id");
    let dur_id = reg
        .apiserver()
        .register_request_duration(labels)
        .expect("duration series id");
    let wq = reg
        .workqueue()
        .register_queue("endpoints")
        .expect("workqueue handle");

    // Steady-state hot path: zero locks, zero hashing, zero allocations.
    let hist = Histogram64::<23>::new();
    let fast_hist = FastHistogram::<23>::new();
    for i in 1..=1_000u64 {
        let d = Duration::from_micros(i * 10);
        hist.observe_duration(&APISERVER_DURATION_BUCKETS, d);
        fast_hist.observe_duration(&APISERVER_DURATION_BUCKETS, d);
        reg.apiserver().inc_request_by_id(req_id);
        reg.apiserver().observe_request_duration_by_id(dur_id, d);
        reg.workqueue().inc_adds(wq);
        reg.workqueue().observe_work_duration(wq, d);
        reg.kubelet().observe_pleg_relist(d);
    }

    assert_eq!(hist.snapshot().count, 1_000);
    assert_eq!(fast_hist.snapshot_buckets().count, 1_000);
    assert_eq!(
        reg.apiserver()
            .request_total
            .get_by_id(req_id)
            .expect("counter")
            .get(),
        1_000
    );
    assert_eq!(
        reg.kubelet().pleg_relist_duration_seconds.snapshot().count,
        1_000
    );
}

fn populated_registry() -> MetricsRegistry {
    let reg = MetricsRegistry::new();
    for res in ["pods", "services", "deployments", "configmaps", "nodes"] {
        reg.apiserver().record_request(
            ApiRequestLabels::new(ApiVerb::List, "", "v1", res, RequestScope::Cluster),
            HttpCode::Ok,
            Duration::from_millis(7),
        );
        reg.apiserver().inc_watch_event(res);
    }
    reg.apiserver().inflight(RequestKind::Mutating).set(2);
    reg.etcd()
        .observe_request(EtcdOp::Txn, "", "pods", Duration::from_millis(2));
    reg.etcd().set_db_size_bytes(8 * 1024 * 1024);
    reg.scheduler().observe_attempt(
        ScheduleResult::Scheduled,
        DEFAULT_SCHEDULER_PROFILE,
        Duration::from_millis(1),
    );
    reg.kubelet().observe_pleg_relist(Duration::from_millis(3));
    reg.kubelet().running_pods.set(12);
    reg.proxy().observe_sync_rules(Duration::from_millis(4));
    reg.rustkube()
        .set_memory_bytes(Subsystem::Store, 6 * 1024 * 1024);
    reg
}
