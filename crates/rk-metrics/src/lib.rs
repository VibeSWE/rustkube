//! # `rk-metrics` — Tier 0 zero-dependency Kubernetes observability crate
//!
//! Built per Track 10 §2.3, ADR-017, ADR-018, ADR-020, and ADR-024:
//!
//! * **Zero external dependencies** — pure `core`/`std` only, `#![forbid(unsafe_code)]`.
//! * **Packed, rollover-safe atomic primitives** — packed 8-byte [`Counter`] (`AtomicU64`,
//!   NOT 64-byte `CachePadded`), packed 8-byte [`Gauge`] (`AtomicI64`), wide 64-bit
//!   non-cumulative [`Histogram64`] (`AtomicU64` buckets + saturating nanosecond sum used
//!   by all built-in Kubernetes series so buckets never wrap after `2^32` observations),
//!   compact 72-byte saturating 32-bit [`Histogram`], and strictly single-atomic-op
//!   bucket-only [`FastHistogram`] — all prefix-summed at `/metrics` scrape time so
//!   `_bucket` counts are strictly monotonic and `le="+Inf" == _count`.
//! * **Sparse & lazy** — [`SparseHistogram`] allocates 0 heap bytes until first
//!   observation, [`LabeledTable`] allocates 0 heap bytes until first registration and
//!   boxes each entry individually while capping cardinality with lock-free hot reads, and
//!   [`MetricsRegistry`] lazily initializes subsystems so unused components pay 0 bytes.
//! * **Zero-allocation streaming `/metrics` encoder** — [`MetricsEncoder`] streams
//!   Prometheus text exposition format 0.0.4 and OpenMetrics 1.0.0 through a reusable
//!   16 KiB buffer into any `io::Write`, `fmt::Write`, or `&mut [u8]` slice with 0 heap
//!   allocations per scrape, emitting upstream Kubernetes v1.37 canonical metric names,
//!   labels, and bucket ladders.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
// `str` ranges panic off a char boundary; `indexing_slicing` does not cover them.
#![deny(clippy::string_slice)]

pub mod encode;
pub mod k8s;
pub mod labels;
pub mod primitives;
pub mod storage;

pub use encode::{
    BufferTooSmall, DEFAULT_BUFFER_CAPACITY, FlushSink, FmtSink, Format, IoSink, MetricType,
    MetricWriter, MetricsEncoder, OPENMETRICS_CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE,
    is_valid_label_name, is_valid_metric_name,
};
pub use k8s::{
    APISERVER_DURATION_BUCKETS, APISERVER_DURATION_SERIES_CAP, APISERVER_REQUEST_SERIES_CAP,
    ApiRequestLabels, ApiVerb, ApiserverMetrics, ContainerState, DEFAULT_APISERVER_COMPONENT,
    DEFAULT_SCHEDULER_PROFILE, ETCD_COMMIT_SLO_BUCKET_NANOS, ETCD_DURATION_BUCKETS, EtcdMetrics,
    EtcdOp, FlowControlRejectReason, HttpCode, KUBELET_PLEG_RELIST_BUCKETS,
    KUBELET_POD_START_BUCKETS, KubeletMetrics, MetricsRegistry, PROMETHEUS_DEF_BUCKETS,
    PROXY_DURATION_BUCKETS, PendingQueue, PodCounts, PodLifecycle, PodResourcesApiVersion,
    PodResourcesCounter, ProxyMetrics, RequestKind, RequestScope, RustKubeMetrics,
    SCHEDULER_DURATION_BUCKETS, ScheduleResult, SchedulerMetrics, Subsystem,
    WORKQUEUE_DURATION_BUCKETS, WorkqueueHandle, WorkqueueMetrics, names,
};
pub use labels::{
    EnumCounterTable, EnumGaugeTable, EnumHistogramTable, LabelEnum, LabeledTable, SeriesId,
    set_series_cap_hook,
};
pub use primitives::{
    BucketSpec, Counter, FastHistogram, FixedScale, FloatGauge, Gauge, Histogram, Histogram64,
    Histogram64Timer, HistogramSnapshot, HistogramTimer, InflightGuard, ShardedCounter,
    SparseHistogram,
};
pub use storage::{
    AttachDetachVolumeCount, PvcCount, STORAGE_OPERATION_DURATION_BUCKETS, StorageClassPvCount,
    StorageMetrics, StorageOperationLabels, StorageSnapshot, TotalPvCount,
    VOLUME_OPERATION_TOTAL_SECONDS_BUCKETS, VolumeOperationLabels, encode_storage_snapshot,
};

/// Returns the process-wide global [`MetricsRegistry`].
#[inline]
#[must_use]
pub fn global() -> &'static MetricsRegistry {
    MetricsRegistry::global()
}
