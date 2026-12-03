//! # `rk-metrics` — Tier 0 zero-dependency Kubernetes observability crate
//!
//! Built per Track 10 §2.3, ADR-017, ADR-018, ADR-020, and ADR-024:
//!
//! * **Zero external dependencies** — pure `core`/`std` only, `#![forbid(unsafe_code)]`.
//! * **Single atomic op per observation** — packed 8-byte [`Counter`] (`AtomicU64`,
//!   NOT 64-byte `CachePadded`), packed 8-byte [`Gauge`] (`AtomicI64`), and compact
//!   72-byte non-cumulative [`Histogram`] (`AtomicU32` buckets + fixed-point nanosecond
//!   `AtomicU64` sum, prefix-summed only at `/metrics` scrape time so `_bucket` counts
//!   are strictly monotonic and `le="+Inf" == _count`).
//! * **Sparse & lazy** — [`SparseHistogram`] allocates 0 heap bytes until first
//!   observation, [`LabeledTable`] caps cardinality with lock-free hot reads, and
//!   [`MetricsRegistry`] lazily initializes subsystems so unused components pay 0 bytes.
//! * **Zero-allocation streaming `/metrics` encoder** — [`MetricsEncoder`] streams
//!   Prometheus text exposition format 0.0.4 (and OpenMetrics 1.0.0) through a reusable
//!   16 KiB buffer into any `io::Write`, `fmt::Write`, or `&mut [u8]` slice with 0 heap
//!   allocations per scrape, emitting upstream Kubernetes canonical metric names.

#![warn(missing_docs)]

pub mod encode;
pub mod k8s;
pub mod labels;
pub mod primitives;

pub use encode::{
    BufferTooSmall, DEFAULT_BUFFER_CAPACITY, FlushSink, FmtSink, Format, IoSink, MetricType,
    MetricWriter, MetricsEncoder, OPENMETRICS_CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE,
    is_valid_label_name, is_valid_metric_name,
};
pub use k8s::{
    APISERVER_DURATION_BUCKETS, ApiVerb, ApiserverMetrics, ContainerState, ETCD_DURATION_BUCKETS,
    EtcdMetrics, EtcdOp, FlowControlRejectReason, HttpCode, KUBELET_DURATION_BUCKETS,
    KubeletMetrics, MetricsRegistry, PendingQueue, ProxyMetrics, RequestKind, RequestScope,
    RustKubeMetrics, SCHEDULER_DURATION_BUCKETS, ScheduleResult, SchedulerMetrics, Subsystem,
    WORKQUEUE_DURATION_BUCKETS, WorkqueueHandle, WorkqueueMetrics, names,
};
pub use labels::{
    EnumCounterTable, EnumGaugeTable, EnumHistogramTable, LabelEnum, LabeledTable, SeriesId,
};
pub use primitives::{
    BucketSpec, Counter, FixedScale, FloatGauge, Gauge, Histogram, Histogram64, HistogramSnapshot,
    HistogramTimer, InflightGuard, ShardedCounter, SparseHistogram,
};

/// Returns the process-wide global [`MetricsRegistry`].
#[inline]
#[must_use]
pub fn global() -> &'static MetricsRegistry {
    MetricsRegistry::global()
}
