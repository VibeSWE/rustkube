//! Upstream Kubernetes canonical Prometheus metric families and lazy subsystem registry.
//!
//! All metric names, types, and label keys follow upstream Kubernetes conventions so
//! existing kube-prometheus dashboards, alerts, and OpenTelemetry collectors work
//! unmodified (Track 10 §2.3).
//!
//! Each subsystem inside [`MetricsRegistry`] is lazily initialized behind a [`OnceLock`]
//! (ADR-017): an agent-only node or standby follower allocates **0 bytes** for control-plane
//! subsystems it never touches and emits **0 lines** for them at `/metrics`.

use std::sync::OnceLock;
use std::time::Duration;

use crate::encode::{FlushSink, MetricType, MetricWriter};
use crate::labels::{
    EnumCounterTable, EnumGaugeTable, EnumHistogramTable, LabelEnum, LabeledTable, SeriesId,
};
use crate::primitives::{BucketSpec, Counter, Gauge, Histogram, InflightGuard};

/// Canonical Prometheus metric name constants matching upstream Kubernetes.
pub mod names {
    /// API server request counter (`verb`, `resource`, `scope`, `code`).
    pub const APISERVER_REQUEST_TOTAL: &str = "apiserver_request_total";
    /// API server request latency histogram in seconds (`verb`, `resource`, `scope`).
    pub const APISERVER_REQUEST_DURATION_SECONDS: &str = "apiserver_request_duration_seconds";
    /// API server currently in-flight requests gauge (`request_kind`).
    pub const APISERVER_CURRENT_INFLIGHT_REQUESTS: &str = "apiserver_current_inflight_requests";
    /// API server watch events fanned out counter (`resource`).
    pub const APISERVER_WATCH_EVENTS_TOTAL: &str = "apiserver_watch_events_total";
    /// API server currently registered watchers gauge (`resource`).
    pub const APISERVER_REGISTERED_WATCHERS: &str = "apiserver_registered_watchers";
    /// API Priority & Fairness rejected requests counter (`reason`).
    pub const APISERVER_FLOWCONTROL_REJECTED_REQUESTS_TOTAL: &str =
        "apiserver_flowcontrol_rejected_requests_total";

    /// Storage / MVCC / Raft request latency histogram in seconds (`operation`).
    pub const ETCD_REQUEST_DURATION_SECONDS: &str = "etcd_request_duration_seconds";
    /// Stored object counts per resource gauge (`resource`).
    pub const ETCD_OBJECT_COUNTS: &str = "etcd_object_counts";
    /// Total WAL + checkpoint storage footprint in bytes gauge.
    pub const ETCD_DB_TOTAL_SIZE_IN_BYTES: &str = "etcd_db_total_size_in_bytes";

    /// Scheduler attempt duration histogram in seconds (`result`).
    pub const SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS: &str =
        "scheduler_scheduling_attempt_duration_seconds";
    /// Scheduler attempt counter (`result`).
    pub const SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL: &str = "scheduler_schedule_attempts_total";
    /// Pending pods per scheduler queue gauge (`queue`).
    pub const SCHEDULER_PENDING_PODS: &str = "scheduler_pending_pods";

    /// Controller workqueue current depth gauge (`name`).
    pub const WORKQUEUE_DEPTH: &str = "workqueue_depth";
    /// Controller workqueue total additions counter (`name`).
    pub const WORKQUEUE_ADDS_TOTAL: &str = "workqueue_adds_total";
    /// Controller workqueue total retries counter (`name`).
    pub const WORKQUEUE_RETRIES_TOTAL: &str = "workqueue_retries_total";
    /// Controller workqueue item wait duration histogram in seconds (`name`).
    pub const WORKQUEUE_QUEUE_DURATION_SECONDS: &str = "workqueue_queue_duration_seconds";
    /// Controller workqueue item processing duration histogram in seconds (`name`).
    pub const WORKQUEUE_WORK_DURATION_SECONDS: &str = "workqueue_work_duration_seconds";

    /// Kubelet PLEG relist duration histogram in seconds.
    pub const KUBELET_PLEG_RELIST_DURATION_SECONDS: &str = "kubelet_pleg_relist_duration_seconds";
    /// Kubelet currently running pods gauge.
    pub const KUBELET_RUNNING_PODS: &str = "kubelet_running_pods";
    /// Kubelet currently running containers gauge (`container_state`).
    pub const KUBELET_RUNNING_CONTAINERS: &str = "kubelet_running_containers";
    /// Kubelet pod start duration histogram in seconds.
    pub const KUBELET_POD_START_DURATION_SECONDS: &str = "kubelet_pod_start_duration_seconds";
    /// Kubelet container runtime operations counter (`operation_type`).
    pub const KUBELET_RUNTIME_OPERATIONS_TOTAL: &str = "kubelet_runtime_operations_total";
    /// Kubelet container runtime operation errors counter (`operation_type`).
    pub const KUBELET_RUNTIME_OPERATIONS_ERRORS_TOTAL: &str =
        "kubelet_runtime_operations_errors_total";

    /// Service proxy rule sync duration histogram in seconds.
    pub const KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS: &str =
        "kubeproxy_sync_proxy_rules_duration_seconds";
    /// Service proxy end-to-end network programming duration histogram in seconds.
    pub const KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS: &str =
        "kubeproxy_network_programming_duration_seconds";

    /// RustKube self-reported resident memory bytes per subsystem (`subsystem`).
    pub const RUSTKUBE_MEMORY_BYTES: &str = "rustkube_memory_bytes";
    /// RustKube dropped metric series registrations due to cardinality cap.
    pub const RUSTKUBE_METRICS_CARDINALITY_DROPPED_TOTAL: &str =
        "rustkube_metrics_cardinality_dropped_total";
}

const US: u64 = 1_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

/// Canonical 15-bucket API server latency spec covering all Kubernetes API SLO thresholds
/// (5 ms to 60 s; 72-byte [`Histogram<15>`]).
pub const APISERVER_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
        5 * MS,
        10 * MS,
        25 * MS,
        50 * MS,
        100 * MS,
        250 * MS,
        500 * MS,
        SEC,
        2 * SEC,
        5 * SEC,
        10 * SEC,
        15 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
    ],
    [
        "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2", "5", "10", "15", "30",
        "45", "60",
    ],
);

/// Canonical 15-bucket storage / etcd latency spec (0.5 ms to 16 s; 72-byte [`Histogram<15>`]).
pub const ETCD_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
        500 * US,
        MS,
        2 * MS,
        5 * MS,
        10 * MS,
        25 * MS,
        50 * MS,
        100 * MS,
        250 * MS,
        500 * MS,
        SEC,
        2 * SEC,
        4 * SEC,
        8 * SEC,
        16 * SEC,
    ],
    [
        "0.0005", "0.001", "0.002", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1",
        "2", "4", "8", "16",
    ],
);

/// Canonical 15-bucket scheduler attempt latency spec (0.5 ms to 8.192 s exponential;
/// 72-byte [`Histogram<15>`]).
pub const SCHEDULER_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
        500 * US,
        MS,
        2 * MS,
        4 * MS,
        8 * MS,
        16 * MS,
        32 * MS,
        64 * MS,
        128 * MS,
        256 * MS,
        512 * MS,
        1_024 * MS,
        2_048 * MS,
        4_096 * MS,
        8_192 * MS,
    ],
    [
        "0.0005", "0.001", "0.002", "0.004", "0.008", "0.016", "0.032", "0.064", "0.128", "0.256",
        "0.512", "1.024", "2.048", "4.096", "8.192",
    ],
);

/// Canonical 15-bucket kubelet / proxy latency spec (1 ms to 60 s; 72-byte [`Histogram<15>`]).
pub const KUBELET_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
        MS,
        2 * MS,
        5 * MS,
        10 * MS,
        25 * MS,
        50 * MS,
        100 * MS,
        250 * MS,
        500 * MS,
        SEC,
        2_500 * MS,
        5 * SEC,
        10 * SEC,
        30 * SEC,
        60 * SEC,
    ],
    [
        "0.001", "0.002", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5",
        "10", "30", "60",
    ],
);

/// Canonical 15-bucket controller workqueue duration spec (0.1 ms to 300 s;
/// 72-byte [`Histogram<15>`]).
pub const WORKQUEUE_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
        100 * US,
        500 * US,
        MS,
        5 * MS,
        10 * MS,
        50 * MS,
        100 * MS,
        250 * MS,
        500 * MS,
        SEC,
        5 * SEC,
        10 * SEC,
        30 * SEC,
        60 * SEC,
        300 * SEC,
    ],
    [
        "0.0001", "0.0005", "0.001", "0.005", "0.01", "0.05", "0.1", "0.25", "0.5", "1", "5", "10",
        "30", "60", "300",
    ],
);

/// Kubernetes API verb label domain (`apiserver_request_*`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum ApiVerb {
    /// Single-object GET.
    Get = 0,
    /// Collection LIST.
    List = 1,
    /// Streaming WATCH.
    Watch = 2,
    /// Object creation (HTTP POST).
    Create = 3,
    /// Full replacement (HTTP PUT).
    Update = 4,
    /// Partial mutation (HTTP PATCH / SSA / SMP).
    Patch = 5,
    /// Single-object deletion (HTTP DELETE).
    Delete = 6,
    /// Collection deletion.
    DeleteCollection = 7,
    /// Proxy subresource.
    Proxy = 8,
    /// Upgrade/connect subresource (exec/attach/portforward).
    Connect = 9,
}

impl LabelEnum for ApiVerb {
    const COUNT: usize = 10;
    const ALL: &'static [Self] = &[
        Self::Get,
        Self::List,
        Self::Watch,
        Self::Create,
        Self::Update,
        Self::Patch,
        Self::Delete,
        Self::DeleteCollection,
        Self::Proxy,
        Self::Connect,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::List => "LIST",
            Self::Watch => "WATCH",
            Self::Create => "POST",
            Self::Update => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::DeleteCollection => "DELETECOLLECTION",
            Self::Proxy => "PROXY",
            Self::Connect => "CONNECT",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Kubernetes API request scope label domain (`scope`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum RequestScope {
    /// Single named resource.
    Resource = 0,
    /// Namespace-scoped collection.
    Namespace = 1,
    /// Cluster-scoped collection.
    Cluster = 2,
    /// Subresource (e.g., `/status`, `/scale`, `/exec`).
    Subresource = 3,
}

impl LabelEnum for RequestScope {
    const COUNT: usize = 4;
    const ALL: &'static [Self] = &[
        Self::Resource,
        Self::Namespace,
        Self::Cluster,
        Self::Subresource,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Resource => "resource",
            Self::Namespace => "namespace",
            Self::Cluster => "cluster",
            Self::Subresource => "subresource",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Canonical HTTP status codes tracked by `apiserver_request_total{code=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum HttpCode {
    /// HTTP 200 OK.
    Ok = 0,
    /// HTTP 201 Created.
    Created = 1,
    /// HTTP 204 No Content.
    NoContent = 2,
    /// HTTP 304 Not Modified.
    NotModified = 3,
    /// HTTP 400 Bad Request.
    BadRequest = 4,
    /// HTTP 401 Unauthorized.
    Unauthorized = 5,
    /// HTTP 403 Forbidden.
    Forbidden = 6,
    /// HTTP 404 Not Found.
    NotFound = 7,
    /// HTTP 409 Conflict.
    Conflict = 8,
    /// HTTP 410 Gone (expired resourceVersion).
    Gone = 9,
    /// HTTP 422 Unprocessable Entity.
    UnprocessableEntity = 10,
    /// HTTP 429 Too Many Requests.
    TooManyRequests = 11,
    /// HTTP 500 Internal Server Error.
    InternalError = 12,
    /// HTTP 503 Service Unavailable.
    ServiceUnavailable = 13,
    /// HTTP 504 Gateway Timeout.
    GatewayTimeout = 14,
    /// Any other HTTP status code.
    Other = 15,
}

impl HttpCode {
    /// Maps a numeric HTTP status code to its bounded [`HttpCode`] variant.
    #[inline]
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            200 => Self::Ok,
            201 => Self::Created,
            204 => Self::NoContent,
            304 => Self::NotModified,
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            409 => Self::Conflict,
            410 => Self::Gone,
            422 => Self::UnprocessableEntity,
            429 => Self::TooManyRequests,
            500 => Self::InternalError,
            503 => Self::ServiceUnavailable,
            504 => Self::GatewayTimeout,
            _ => Self::Other,
        }
    }
}

impl LabelEnum for HttpCode {
    const COUNT: usize = 16;
    const ALL: &'static [Self] = &[
        Self::Ok,
        Self::Created,
        Self::NoContent,
        Self::NotModified,
        Self::BadRequest,
        Self::Unauthorized,
        Self::Forbidden,
        Self::NotFound,
        Self::Conflict,
        Self::Gone,
        Self::UnprocessableEntity,
        Self::TooManyRequests,
        Self::InternalError,
        Self::ServiceUnavailable,
        Self::GatewayTimeout,
        Self::Other,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "200",
            Self::Created => "201",
            Self::NoContent => "204",
            Self::NotModified => "304",
            Self::BadRequest => "400",
            Self::Unauthorized => "401",
            Self::Forbidden => "403",
            Self::NotFound => "404",
            Self::Conflict => "409",
            Self::Gone => "410",
            Self::UnprocessableEntity => "422",
            Self::TooManyRequests => "429",
            Self::InternalError => "500",
            Self::ServiceUnavailable => "503",
            Self::GatewayTimeout => "504",
            Self::Other => "other",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Request kind label for `apiserver_current_inflight_requests{request_kind=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum RequestKind {
    /// Mutating requests (POST, PUT, PATCH, DELETE).
    Mutating = 0,
    /// Read-only requests (GET, LIST).
    ReadOnly = 1,
}

impl LabelEnum for RequestKind {
    const COUNT: usize = 2;
    const ALL: &'static [Self] = &[Self::Mutating, Self::ReadOnly];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Mutating => "mutating",
            Self::ReadOnly => "readOnly",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Rejection reason for `apiserver_flowcontrol_rejected_requests_total{reason=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum FlowControlRejectReason {
    /// Rejected immediately because concurrency limit was reached (no queuing).
    ConcurrencyLimit = 0,
    /// Rejected because the priority-level queue was full.
    QueueFull = 1,
    /// Rejected because the request timed out while waiting in the queue.
    Timeout = 2,
}

impl LabelEnum for FlowControlRejectReason {
    const COUNT: usize = 3;
    const ALL: &'static [Self] = &[Self::ConcurrencyLimit, Self::QueueFull, Self::Timeout];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrencyLimit => "concurrency-limit",
            Self::QueueFull => "queue-full",
            Self::Timeout => "timeout",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Storage operation label for `etcd_request_duration_seconds{operation=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum EtcdOp {
    /// Single-key read.
    Get = 0,
    /// Range / prefix scan.
    List = 1,
    /// Key creation.
    Create = 2,
    /// Key update.
    Update = 3,
    /// Key deletion.
    Delete = 4,
    /// Compare-and-swap transaction.
    Txn = 5,
    /// MVCC history compaction.
    Compact = 6,
    /// Watch establishment / delivery.
    Watch = 7,
}

impl LabelEnum for EtcdOp {
    const COUNT: usize = 8;
    const ALL: &'static [Self] = &[
        Self::Get,
        Self::List,
        Self::Create,
        Self::Update,
        Self::Delete,
        Self::Txn,
        Self::Compact,
        Self::Watch,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::List => "list",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Txn => "txn",
            Self::Compact => "compact",
            Self::Watch => "watch",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Scheduling outcome label for `scheduler_scheduling_attempt_duration_seconds{result=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum ScheduleResult {
    /// Pod was bound to a node.
    Scheduled = 0,
    /// No feasible node satisfied predicates/affinities.
    Unschedulable = 1,
    /// Internal scheduling or binding error.
    Error = 2,
}

impl LabelEnum for ScheduleResult {
    const COUNT: usize = 3;
    const ALL: &'static [Self] = &[Self::Scheduled, Self::Unschedulable, Self::Error];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Unschedulable => "unschedulable",
            Self::Error => "error",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Scheduler queue label for `scheduler_pending_pods{queue=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum PendingQueue {
    /// Ready to schedule immediately.
    Active = 0,
    /// Exponential backoff queue.
    Backoff = 1,
    /// Unschedulable queue awaiting cluster events.
    Unschedulable = 2,
    /// Scheduling-gated pods.
    Gated = 3,
}

impl LabelEnum for PendingQueue {
    const COUNT: usize = 4;
    const ALL: &'static [Self] = &[
        Self::Active,
        Self::Backoff,
        Self::Unschedulable,
        Self::Gated,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Backoff => "backoff",
            Self::Unschedulable => "unschedulable",
            Self::Gated => "gated",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Container state label for `kubelet_running_containers{container_state=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum ContainerState {
    /// Container is running.
    Running = 0,
    /// Container is waiting (image pull, CrashLoopBackOff, etc.).
    Waiting = 1,
    /// Container exited/terminated.
    Terminated = 2,
    /// State not yet determined.
    Unknown = 3,
}

impl LabelEnum for ContainerState {
    const COUNT: usize = 4;
    const ALL: &'static [Self] = &[
        Self::Running,
        Self::Waiting,
        Self::Terminated,
        Self::Unknown,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Terminated => "terminated",
            Self::Unknown => "unknown",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// RustKube subsystem label for `rustkube_memory_bytes{subsystem=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum Subsystem {
    /// API server (`rk-apiserver`).
    Apiserver = 0,
    /// WAL + Raft store (`rk-wal` / `rk-raft-store`).
    Store = 1,
    /// Unified MVCC + watch cacher (`rk-mvcc` / `rk-cacher`).
    Cacher = 2,
    /// Pod scheduler (`rk-scheduler`).
    Scheduler = 3,
    /// Controller manager (`rk-controller-manager`).
    ControllerManager = 4,
    /// Kubelet node agent (`rk-kubelet`).
    Kubelet = 5,
    /// Hybrid service proxy (`rk-proxy`).
    Proxy = 6,
    /// Node-local DNS (`rk-dns`).
    Dns = 7,
    /// Container runtime supervisor (`rustkube-rt`).
    Runtime = 8,
}

impl LabelEnum for Subsystem {
    const COUNT: usize = 9;
    const ALL: &'static [Self] = &[
        Self::Apiserver,
        Self::Store,
        Self::Cacher,
        Self::Scheduler,
        Self::ControllerManager,
        Self::Kubelet,
        Self::Proxy,
        Self::Dns,
        Self::Runtime,
    ];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Apiserver => "apiserver",
            Self::Store => "store",
            Self::Cacher => "cacher",
            Self::Scheduler => "scheduler",
            Self::ControllerManager => "controller_manager",
            Self::Kubelet => "kubelet",
            Self::Proxy => "proxy",
            Self::Dns => "dns",
            Self::Runtime => "runtime",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// Default maximum distinct label series for bounded open-domain tables.
const DEFAULT_APISERVER_REQUEST_SERIES: usize = 512;
const DEFAULT_APISERVER_DURATION_SERIES: usize = 256;
const DEFAULT_RESOURCE_SERIES: usize = 128;
const DEFAULT_WORKQUEUE_SERIES: usize = 64;
const DEFAULT_RUNTIME_OP_SERIES: usize = 32;

/// Canonical API server Prometheus metrics (`apiserver_*`).
#[derive(Debug)]
pub struct ApiserverMetrics {
    /// `apiserver_request_total{verb,resource,scope,code}`.
    pub request_total: LabeledTable<Counter, 4>,
    /// `apiserver_request_duration_seconds{verb,resource,scope}`.
    pub request_duration_seconds: LabeledTable<Histogram<15>, 3>,
    /// `apiserver_current_inflight_requests{request_kind}`.
    pub inflight_requests: EnumGaugeTable<RequestKind, 2>,
    /// `apiserver_watch_events_total{resource}`.
    pub watch_events_total: LabeledTable<Counter, 1>,
    /// `apiserver_registered_watchers{resource}`.
    pub registered_watchers: LabeledTable<Gauge, 1>,
    /// `apiserver_flowcontrol_rejected_requests_total{reason}`.
    pub flowcontrol_rejected_total: EnumCounterTable<FlowControlRejectReason, 3>,
}

impl Default for ApiserverMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiserverMetrics {
    /// Creates a new bounded API server metrics group.
    #[must_use]
    pub fn new() -> Self {
        Self {
            request_total: LabeledTable::new(
                ["verb", "resource", "scope", "code"],
                DEFAULT_APISERVER_REQUEST_SERIES,
            ),
            request_duration_seconds: LabeledTable::new(
                ["verb", "resource", "scope"],
                DEFAULT_APISERVER_DURATION_SERIES,
            ),
            inflight_requests: EnumGaugeTable::new(),
            watch_events_total: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            registered_watchers: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            flowcontrol_rejected_total: EnumCounterTable::new(),
        }
    }

    /// Pre-registers a request counter series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_request_counter(
        &self,
        verb: ApiVerb,
        resource: &str,
        scope: RequestScope,
        code: HttpCode,
    ) -> Option<SeriesId> {
        self.request_total.register(
            [verb.as_str(), resource, scope.as_str(), code.as_str()],
            Counter::new,
        )
    }

    /// Pre-registers a request duration histogram series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_request_duration(
        &self,
        verb: ApiVerb,
        resource: &str,
        scope: RequestScope,
    ) -> Option<SeriesId> {
        self.request_duration_seconds
            .register([verb.as_str(), resource, scope.as_str()], Histogram::new)
    }

    /// Increments a pre-registered request counter by [`SeriesId`] (O(1), zero-alloc).
    #[inline]
    pub fn inc_request_by_id(&self, id: SeriesId) {
        if let Some(c) = self.request_total.get_by_id(id) {
            c.inc();
        }
    }

    /// Observes a request duration by [`SeriesId`] (O(1), zero-alloc).
    #[inline]
    pub fn observe_request_duration_by_id(&self, id: SeriesId, duration: Duration) {
        if let Some(h) = self.request_duration_seconds.get_by_id(id) {
            h.observe_duration(&APISERVER_DURATION_BUCKETS, duration);
        }
    }

    /// Records both `apiserver_request_total` and `apiserver_request_duration_seconds`.
    ///
    /// After the first observation of a label tuple, subsequent calls execute lock-free
    /// with 0 heap allocations.
    #[inline]
    pub fn record_request(
        &self,
        verb: ApiVerb,
        resource: &str,
        scope: RequestScope,
        code: HttpCode,
        duration: Duration,
    ) {
        if let Some(c) = self.request_total.get_or_register(
            [verb.as_str(), resource, scope.as_str(), code.as_str()],
            Counter::new,
        ) {
            c.inc();
        }
        if let Some(h) = self
            .request_duration_seconds
            .get_or_register([verb.as_str(), resource, scope.as_str()], Histogram::new)
        {
            h.observe_duration(&APISERVER_DURATION_BUCKETS, duration);
        }
    }

    /// Returns the in-flight request gauge for `kind`.
    #[inline]
    #[must_use]
    pub fn inflight(&self, kind: RequestKind) -> &Gauge {
        self.inflight_requests.get(kind)
    }

    /// Tracks an in-flight request via RAII guard (increments now, decrements on drop).
    #[inline]
    #[must_use]
    pub fn track_inflight(&self, kind: RequestKind) -> InflightGuard<'_> {
        self.inflight_requests.get(kind).track_inflight()
    }

    /// Increments `apiserver_watch_events_total{resource=...}`.
    #[inline]
    pub fn inc_watch_event(&self, resource: &str) {
        if let Some(c) = self
            .watch_events_total
            .get_or_register([resource], Counter::new)
        {
            c.inc();
        }
    }

    /// Records an APF rejection for `reason`.
    #[inline]
    pub fn inc_flowcontrol_rejected(&self, reason: FlowControlRejectReason) {
        self.flowcontrol_rejected_total.inc(reason);
    }

    fn dropped_count(&self) -> u64 {
        self.request_total.dropped_count()
            + self.request_duration_seconds.dropped_count()
            + self.watch_events_total.dropped_count()
            + self.registered_watchers.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.request_total.is_empty() {
            w.write_header(
                names::APISERVER_REQUEST_TOTAL,
                "Counter of apiserver requests broken out for each verb, resource, scope, and HTTP response code.",
                MetricType::Counter,
            )?;
            let ln = self.request_total.label_names();
            for (vals, counter) in self.request_total.iter() {
                let labels = [
                    (ln[0], vals[0].as_ref()),
                    (ln[1], vals[1].as_ref()),
                    (ln[2], vals[2].as_ref()),
                    (ln[3], vals[3].as_ref()),
                ];
                w.write_counter_sample(names::APISERVER_REQUEST_TOTAL, &labels, counter.get())?;
            }
        }

        if !self.request_duration_seconds.is_empty() {
            w.write_header(
                names::APISERVER_REQUEST_DURATION_SECONDS,
                "Response latency distribution in seconds for each verb, resource, and scope.",
                MetricType::Histogram,
            )?;
            let ln = self.request_duration_seconds.label_names();
            for (vals, hist) in self.request_duration_seconds.iter() {
                let snap = hist.snapshot();
                let labels = [
                    (ln[0], vals[0].as_ref()),
                    (ln[1], vals[1].as_ref()),
                    (ln[2], vals[2].as_ref()),
                ];
                w.write_histogram_sample(
                    names::APISERVER_REQUEST_DURATION_SECONDS,
                    &labels,
                    &APISERVER_DURATION_BUCKETS,
                    &snap,
                )?;
            }
        }

        w.write_header(
            names::APISERVER_CURRENT_INFLIGHT_REQUESTS,
            "Maximal number of currently used inflight request limit of this apiserver per request kind.",
            MetricType::Gauge,
        )?;
        for (kind, gauge) in self.inflight_requests.iter() {
            w.write_gauge_sample(
                names::APISERVER_CURRENT_INFLIGHT_REQUESTS,
                &[("request_kind", kind.as_str())],
                gauge.get(),
            )?;
        }

        if !self.watch_events_total.is_empty() {
            w.write_header(
                names::APISERVER_WATCH_EVENTS_TOTAL,
                "Number of watch events sent by the apiserver.",
                MetricType::Counter,
            )?;
            for (vals, counter) in self.watch_events_total.iter() {
                w.write_counter_sample(
                    names::APISERVER_WATCH_EVENTS_TOTAL,
                    &[("resource", vals[0].as_ref())],
                    counter.get(),
                )?;
            }
        }

        if !self.registered_watchers.is_empty() {
            w.write_header(
                names::APISERVER_REGISTERED_WATCHERS,
                "Number of currently registered watchers for a given resource.",
                MetricType::Gauge,
            )?;
            for (vals, gauge) in self.registered_watchers.iter() {
                w.write_gauge_sample(
                    names::APISERVER_REGISTERED_WATCHERS,
                    &[("resource", vals[0].as_ref())],
                    gauge.get(),
                )?;
            }
        }

        let any_rejected = self
            .flowcontrol_rejected_total
            .iter()
            .any(|(_, c)| c.get() > 0);
        if any_rejected {
            w.write_header(
                names::APISERVER_FLOWCONTROL_REJECTED_REQUESTS_TOTAL,
                "Number of requests rejected by API Priority and Fairness system.",
                MetricType::Counter,
            )?;
            for (reason, counter) in self.flowcontrol_rejected_total.iter() {
                let v = counter.get();
                if v > 0 {
                    w.write_counter_sample(
                        names::APISERVER_FLOWCONTROL_REJECTED_REQUESTS_TOTAL,
                        &[("reason", reason.as_str())],
                        v,
                    )?;
                }
            }
        }

        Ok(())
    }
}

/// Canonical storage / MVCC / Raft Prometheus metrics (`etcd_*`).
#[derive(Debug)]
pub struct EtcdMetrics {
    /// `etcd_request_duration_seconds{operation}`.
    pub request_duration_seconds: EnumHistogramTable<EtcdOp, 8, 15>,
    /// `etcd_object_counts{resource}`.
    pub object_counts: LabeledTable<Gauge, 1>,
    /// `etcd_db_total_size_in_bytes`.
    pub db_total_size_in_bytes: Gauge,
}

impl Default for EtcdMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl EtcdMetrics {
    /// Creates a new storage metrics group.
    #[must_use]
    pub fn new() -> Self {
        Self {
            request_duration_seconds: EnumHistogramTable::new(),
            object_counts: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            db_total_size_in_bytes: Gauge::new(),
        }
    }

    /// Observes a storage operation latency into `etcd_request_duration_seconds{operation=...}`.
    #[inline]
    pub fn observe_request(&self, op: EtcdOp, duration: Duration) {
        self.request_duration_seconds
            .observe_duration(op, &ETCD_DURATION_BUCKETS, duration);
    }

    /// Updates `etcd_db_total_size_in_bytes`.
    #[inline]
    pub fn set_db_size_bytes(&self, bytes: i64) {
        self.db_total_size_in_bytes.set(bytes);
    }

    /// Updates `etcd_object_counts{resource=...}`.
    #[inline]
    pub fn set_object_count(&self, resource: &str, count: i64) {
        if let Some(g) = self.object_counts.get_or_register([resource], Gauge::new) {
            g.set(count);
        }
    }

    fn dropped_count(&self) -> u64 {
        self.object_counts.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        let any_hist = self
            .request_duration_seconds
            .iter()
            .any(|(_, h)| h.is_observed());
        if any_hist {
            w.write_header(
                names::ETCD_REQUEST_DURATION_SECONDS,
                "Etcd request latency in seconds for each operation.",
                MetricType::Histogram,
            )?;
            for (op, hist) in self.request_duration_seconds.iter() {
                if let Some(snap) = hist.snapshot() {
                    w.write_histogram_sample(
                        names::ETCD_REQUEST_DURATION_SECONDS,
                        &[("operation", op.as_str())],
                        &ETCD_DURATION_BUCKETS,
                        &snap,
                    )?;
                }
            }
        }

        if !self.object_counts.is_empty() {
            w.write_header(
                names::ETCD_OBJECT_COUNTS,
                "Number of stored objects at the time of last check split by resource.",
                MetricType::Gauge,
            )?;
            for (vals, gauge) in self.object_counts.iter() {
                w.write_gauge_sample(
                    names::ETCD_OBJECT_COUNTS,
                    &[("resource", vals[0].as_ref())],
                    gauge.get(),
                )?;
            }
        }

        w.write_header(
            names::ETCD_DB_TOTAL_SIZE_IN_BYTES,
            "Total size of the underlying storage database in bytes.",
            MetricType::Gauge,
        )?;
        w.write_gauge_sample(
            names::ETCD_DB_TOTAL_SIZE_IN_BYTES,
            &[],
            self.db_total_size_in_bytes.get(),
        )
    }
}

/// Canonical scheduler Prometheus metrics (`scheduler_*`).
#[derive(Debug)]
pub struct SchedulerMetrics {
    /// `scheduler_scheduling_attempt_duration_seconds{result}`.
    pub scheduling_attempt_duration_seconds: EnumHistogramTable<ScheduleResult, 3, 15>,
    /// `scheduler_schedule_attempts_total{result}`.
    pub schedule_attempts_total: EnumCounterTable<ScheduleResult, 3>,
    /// `scheduler_pending_pods{queue}`.
    pub pending_pods: EnumGaugeTable<PendingQueue, 4>,
}

impl Default for SchedulerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl SchedulerMetrics {
    /// Creates a new scheduler metrics group.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scheduling_attempt_duration_seconds: EnumHistogramTable::new(),
            schedule_attempts_total: EnumCounterTable::new(),
            pending_pods: EnumGaugeTable::new(),
        }
    }

    /// Records a scheduling attempt outcome and duration.
    #[inline]
    pub fn observe_attempt(&self, result: ScheduleResult, duration: Duration) {
        self.schedule_attempts_total.inc(result);
        self.scheduling_attempt_duration_seconds.observe_duration(
            result,
            &SCHEDULER_DURATION_BUCKETS,
            duration,
        );
    }

    /// Returns the pending pods gauge for `queue`.
    #[inline]
    #[must_use]
    pub fn pending_pods(&self, queue: PendingQueue) -> &Gauge {
        self.pending_pods.get(queue)
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        let any_hist = self
            .scheduling_attempt_duration_seconds
            .iter()
            .any(|(_, h)| h.is_observed());
        if any_hist {
            w.write_header(
                names::SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS,
                "Scheduling attempt latency in seconds (scheduling algorithm + binding).",
                MetricType::Histogram,
            )?;
            for (result, hist) in self.scheduling_attempt_duration_seconds.iter() {
                if let Some(snap) = hist.snapshot() {
                    w.write_histogram_sample(
                        names::SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS,
                        &[("result", result.as_str())],
                        &SCHEDULER_DURATION_BUCKETS,
                        &snap,
                    )?;
                }
            }
        }

        let any_attempts = self
            .schedule_attempts_total
            .iter()
            .any(|(_, c)| c.get() > 0);
        if any_attempts {
            w.write_header(
                names::SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL,
                "Number of attempts to schedule pods, by the result.",
                MetricType::Counter,
            )?;
            for (result, counter) in self.schedule_attempts_total.iter() {
                let v = counter.get();
                if v > 0 {
                    w.write_counter_sample(
                        names::SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL,
                        &[("result", result.as_str())],
                        v,
                    )?;
                }
            }
        }

        w.write_header(
            names::SCHEDULER_PENDING_PODS,
            "Number of pending pods, by the queue type.",
            MetricType::Gauge,
        )?;
        for (queue, gauge) in self.pending_pods.iter() {
            w.write_gauge_sample(
                names::SCHEDULER_PENDING_PODS,
                &[("queue", queue.as_str())],
                gauge.get(),
            )?;
        }

        Ok(())
    }
}

/// Pre-registered O(1) handle for a controller workqueue's canonical metrics.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct WorkqueueHandle {
    /// Series index shared across all workqueue metric tables for this queue name.
    pub depth: SeriesId,
    /// Series index for `workqueue_adds_total`.
    pub adds: SeriesId,
    /// Series index for `workqueue_retries_total`.
    pub retries: SeriesId,
    /// Series index for `workqueue_queue_duration_seconds`.
    pub queue_duration: SeriesId,
    /// Series index for `workqueue_work_duration_seconds`.
    pub work_duration: SeriesId,
}

/// Canonical controller workqueue Prometheus metrics (`workqueue_*`).
#[derive(Debug)]
pub struct WorkqueueMetrics {
    /// `workqueue_depth{name}`.
    pub depth: LabeledTable<Gauge, 1>,
    /// `workqueue_adds_total{name}`.
    pub adds_total: LabeledTable<Counter, 1>,
    /// `workqueue_retries_total{name}`.
    pub retries_total: LabeledTable<Counter, 1>,
    /// `workqueue_queue_duration_seconds{name}`.
    pub queue_duration_seconds: LabeledTable<Histogram<15>, 1>,
    /// `workqueue_work_duration_seconds{name}`.
    pub work_duration_seconds: LabeledTable<Histogram<15>, 1>,
}

impl Default for WorkqueueMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkqueueMetrics {
    /// Creates a new bounded workqueue metrics group.
    #[must_use]
    pub fn new() -> Self {
        Self {
            depth: LabeledTable::new(["name"], DEFAULT_WORKQUEUE_SERIES),
            adds_total: LabeledTable::new(["name"], DEFAULT_WORKQUEUE_SERIES),
            retries_total: LabeledTable::new(["name"], DEFAULT_WORKQUEUE_SERIES),
            queue_duration_seconds: LabeledTable::new(["name"], DEFAULT_WORKQUEUE_SERIES),
            work_duration_seconds: LabeledTable::new(["name"], DEFAULT_WORKQUEUE_SERIES),
        }
    }

    /// Registers a named workqueue once and returns a `Copy` O(1) [`WorkqueueHandle`].
    #[must_use]
    pub fn register_queue(&self, name: &str) -> Option<WorkqueueHandle> {
        let depth = self.depth.register([name], Gauge::new)?;
        let adds = self.adds_total.register([name], Counter::new)?;
        let retries = self.retries_total.register([name], Counter::new)?;
        let queue_duration = self
            .queue_duration_seconds
            .register([name], Histogram::new)?;
        let work_duration = self
            .work_duration_seconds
            .register([name], Histogram::new)?;
        Some(WorkqueueHandle {
            depth,
            adds,
            retries,
            queue_duration,
            work_duration,
        })
    }

    /// Sets `workqueue_depth` using a pre-registered [`WorkqueueHandle`].
    #[inline]
    pub fn set_depth(&self, handle: WorkqueueHandle, depth: i64) {
        if let Some(g) = self.depth.get_by_id(handle.depth) {
            g.set(depth);
        }
    }

    /// Increments `workqueue_adds_total` using a pre-registered [`WorkqueueHandle`].
    #[inline]
    pub fn inc_adds(&self, handle: WorkqueueHandle) {
        if let Some(c) = self.adds_total.get_by_id(handle.adds) {
            c.inc();
        }
    }

    /// Increments `workqueue_retries_total` using a pre-registered [`WorkqueueHandle`].
    #[inline]
    pub fn inc_retries(&self, handle: WorkqueueHandle) {
        if let Some(c) = self.retries_total.get_by_id(handle.retries) {
            c.inc();
        }
    }

    /// Observes item queue wait time using a pre-registered [`WorkqueueHandle`].
    #[inline]
    pub fn observe_queue_duration(&self, handle: WorkqueueHandle, duration: Duration) {
        if let Some(h) = self.queue_duration_seconds.get_by_id(handle.queue_duration) {
            h.observe_duration(&WORKQUEUE_DURATION_BUCKETS, duration);
        }
    }

    /// Observes item processing time using a pre-registered [`WorkqueueHandle`].
    #[inline]
    pub fn observe_work_duration(&self, handle: WorkqueueHandle, duration: Duration) {
        if let Some(h) = self.work_duration_seconds.get_by_id(handle.work_duration) {
            h.observe_duration(&WORKQUEUE_DURATION_BUCKETS, duration);
        }
    }

    fn dropped_count(&self) -> u64 {
        self.depth.dropped_count()
            + self.adds_total.dropped_count()
            + self.retries_total.dropped_count()
            + self.queue_duration_seconds.dropped_count()
            + self.work_duration_seconds.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.depth.is_empty() {
            w.write_header(
                names::WORKQUEUE_DEPTH,
                "Current depth of workqueue.",
                MetricType::Gauge,
            )?;
            for (vals, g) in self.depth.iter() {
                w.write_gauge_sample(
                    names::WORKQUEUE_DEPTH,
                    &[("name", vals[0].as_ref())],
                    g.get(),
                )?;
            }
        }
        if !self.adds_total.is_empty() {
            w.write_header(
                names::WORKQUEUE_ADDS_TOTAL,
                "Total number of adds handled by workqueue.",
                MetricType::Counter,
            )?;
            for (vals, c) in self.adds_total.iter() {
                w.write_counter_sample(
                    names::WORKQUEUE_ADDS_TOTAL,
                    &[("name", vals[0].as_ref())],
                    c.get(),
                )?;
            }
        }
        if !self.retries_total.is_empty() {
            w.write_header(
                names::WORKQUEUE_RETRIES_TOTAL,
                "Total number of retries handled by workqueue.",
                MetricType::Counter,
            )?;
            for (vals, c) in self.retries_total.iter() {
                w.write_counter_sample(
                    names::WORKQUEUE_RETRIES_TOTAL,
                    &[("name", vals[0].as_ref())],
                    c.get(),
                )?;
            }
        }
        if !self.queue_duration_seconds.is_empty() {
            let any_non_empty = self
                .queue_duration_seconds
                .iter()
                .any(|(_, h)| !h.is_empty());
            if any_non_empty {
                w.write_header(
                    names::WORKQUEUE_QUEUE_DURATION_SECONDS,
                    "How long in seconds an item stays in workqueue before being requested.",
                    MetricType::Histogram,
                )?;
                for (vals, h) in self.queue_duration_seconds.iter() {
                    if !h.is_empty() {
                        let snap = h.snapshot();
                        w.write_histogram_sample(
                            names::WORKQUEUE_QUEUE_DURATION_SECONDS,
                            &[("name", vals[0].as_ref())],
                            &WORKQUEUE_DURATION_BUCKETS,
                            &snap,
                        )?;
                    }
                }
            }
        }
        if !self.work_duration_seconds.is_empty() {
            let any_non_empty = self
                .work_duration_seconds
                .iter()
                .any(|(_, h)| !h.is_empty());
            if any_non_empty {
                w.write_header(
                    names::WORKQUEUE_WORK_DURATION_SECONDS,
                    "How long in seconds processing an item from workqueue takes.",
                    MetricType::Histogram,
                )?;
                for (vals, h) in self.work_duration_seconds.iter() {
                    if !h.is_empty() {
                        let snap = h.snapshot();
                        w.write_histogram_sample(
                            names::WORKQUEUE_WORK_DURATION_SECONDS,
                            &[("name", vals[0].as_ref())],
                            &WORKQUEUE_DURATION_BUCKETS,
                            &snap,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Canonical kubelet Prometheus metrics (`kubelet_*`).
#[derive(Debug)]
pub struct KubeletMetrics {
    /// `kubelet_pleg_relist_duration_seconds` (inline 72-byte histogram).
    pub pleg_relist_duration_seconds: Histogram<15>,
    /// `kubelet_running_pods`.
    pub running_pods: Gauge,
    /// `kubelet_running_containers{container_state}`.
    pub running_containers: EnumGaugeTable<ContainerState, 4>,
    /// `kubelet_pod_start_duration_seconds` (inline 72-byte histogram).
    pub pod_start_duration_seconds: Histogram<15>,
    /// `kubelet_runtime_operations_total{operation_type}`.
    pub runtime_operations_total: LabeledTable<Counter, 1>,
    /// `kubelet_runtime_operations_errors_total{operation_type}`.
    pub runtime_operations_errors_total: LabeledTable<Counter, 1>,
}

impl Default for KubeletMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeletMetrics {
    /// Creates a new kubelet metrics group.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pleg_relist_duration_seconds: Histogram::new(),
            running_pods: Gauge::new(),
            running_containers: EnumGaugeTable::new(),
            pod_start_duration_seconds: Histogram::new(),
            runtime_operations_total: LabeledTable::new(
                ["operation_type"],
                DEFAULT_RUNTIME_OP_SERIES,
            ),
            runtime_operations_errors_total: LabeledTable::new(
                ["operation_type"],
                DEFAULT_RUNTIME_OP_SERIES,
            ),
        }
    }

    /// Observes a PLEG relist duration (inline histogram, 0 allocations even on 1st call).
    #[inline]
    pub fn observe_pleg_relist(&self, duration: Duration) {
        self.pleg_relist_duration_seconds
            .observe_duration(&KUBELET_DURATION_BUCKETS, duration);
    }

    /// Observes a pod startup duration (inline histogram, 0 allocations even on 1st call).
    #[inline]
    pub fn observe_pod_start(&self, duration: Duration) {
        self.pod_start_duration_seconds
            .observe_duration(&KUBELET_DURATION_BUCKETS, duration);
    }

    /// Increments `kubelet_runtime_operations_total{operation_type=...}`.
    #[inline]
    pub fn inc_runtime_operation(&self, operation_type: &str) {
        if let Some(c) = self
            .runtime_operations_total
            .get_or_register([operation_type], Counter::new)
        {
            c.inc();
        }
    }

    /// Increments `kubelet_runtime_operations_errors_total{operation_type=...}`.
    #[inline]
    pub fn inc_runtime_operation_error(&self, operation_type: &str) {
        if let Some(c) = self
            .runtime_operations_errors_total
            .get_or_register([operation_type], Counter::new)
        {
            c.inc();
        }
    }

    fn dropped_count(&self) -> u64 {
        self.runtime_operations_total.dropped_count()
            + self.runtime_operations_errors_total.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.pleg_relist_duration_seconds.is_empty() {
            w.write_header(
                names::KUBELET_PLEG_RELIST_DURATION_SECONDS,
                "Duration in seconds for relisting pods in PLEG.",
                MetricType::Histogram,
            )?;
            let snap = self.pleg_relist_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::KUBELET_PLEG_RELIST_DURATION_SECONDS,
                &[],
                &KUBELET_DURATION_BUCKETS,
                &snap,
            )?;
        }

        w.write_header(
            names::KUBELET_RUNNING_PODS,
            "Number of pods that have a running pod sandbox.",
            MetricType::Gauge,
        )?;
        w.write_gauge_sample(names::KUBELET_RUNNING_PODS, &[], self.running_pods.get())?;

        w.write_header(
            names::KUBELET_RUNNING_CONTAINERS,
            "Number of containers currently running.",
            MetricType::Gauge,
        )?;
        for (state, g) in self.running_containers.iter() {
            w.write_gauge_sample(
                names::KUBELET_RUNNING_CONTAINERS,
                &[("container_state", state.as_str())],
                g.get(),
            )?;
        }

        if !self.pod_start_duration_seconds.is_empty() {
            w.write_header(
                names::KUBELET_POD_START_DURATION_SECONDS,
                "Duration in seconds for a single pod to go from pending to running.",
                MetricType::Histogram,
            )?;
            let snap = self.pod_start_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::KUBELET_POD_START_DURATION_SECONDS,
                &[],
                &KUBELET_DURATION_BUCKETS,
                &snap,
            )?;
        }

        if !self.runtime_operations_total.is_empty() {
            w.write_header(
                names::KUBELET_RUNTIME_OPERATIONS_TOTAL,
                "Cumulative number of runtime operations by operation type.",
                MetricType::Counter,
            )?;
            for (vals, c) in self.runtime_operations_total.iter() {
                w.write_counter_sample(
                    names::KUBELET_RUNTIME_OPERATIONS_TOTAL,
                    &[("operation_type", vals[0].as_ref())],
                    c.get(),
                )?;
            }
        }

        if !self.runtime_operations_errors_total.is_empty() {
            w.write_header(
                names::KUBELET_RUNTIME_OPERATIONS_ERRORS_TOTAL,
                "Cumulative number of runtime operation errors by operation type.",
                MetricType::Counter,
            )?;
            for (vals, c) in self.runtime_operations_errors_total.iter() {
                w.write_counter_sample(
                    names::KUBELET_RUNTIME_OPERATIONS_ERRORS_TOTAL,
                    &[("operation_type", vals[0].as_ref())],
                    c.get(),
                )?;
            }
        }

        Ok(())
    }
}

/// Canonical service proxy Prometheus metrics (`kubeproxy_*`).
#[derive(Debug)]
pub struct ProxyMetrics {
    /// `kubeproxy_sync_proxy_rules_duration_seconds`.
    pub sync_proxy_rules_duration_seconds: Histogram<15>,
    /// `kubeproxy_network_programming_duration_seconds`.
    pub network_programming_duration_seconds: Histogram<15>,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    /// Creates a new proxy metrics group.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sync_proxy_rules_duration_seconds: Histogram::new(),
            network_programming_duration_seconds: Histogram::new(),
        }
    }

    /// Observes proxy rule sync duration.
    #[inline]
    pub fn observe_sync_rules(&self, duration: Duration) {
        self.sync_proxy_rules_duration_seconds
            .observe_duration(&KUBELET_DURATION_BUCKETS, duration);
    }

    /// Observes end-to-end network programming duration.
    #[inline]
    pub fn observe_network_programming(&self, duration: Duration) {
        self.network_programming_duration_seconds
            .observe_duration(&KUBELET_DURATION_BUCKETS, duration);
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.sync_proxy_rules_duration_seconds.is_empty() {
            w.write_header(
                names::KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS,
                "SyncProxyRules latency in seconds.",
                MetricType::Histogram,
            )?;
            let snap = self.sync_proxy_rules_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS,
                &[],
                &KUBELET_DURATION_BUCKETS,
                &snap,
            )?;
        }
        if !self.network_programming_duration_seconds.is_empty() {
            w.write_header(
                names::KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS,
                "InCluster Network Programming Latency in seconds.",
                MetricType::Histogram,
            )?;
            let snap = self.network_programming_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS,
                &[],
                &KUBELET_DURATION_BUCKETS,
                &snap,
            )?;
        }
        Ok(())
    }
}

/// RustKube-specific internal efficiency and self-telemetry metrics (`rustkube_*`).
#[derive(Debug)]
pub struct RustKubeMetrics {
    /// `rustkube_memory_bytes{subsystem}`.
    pub memory_bytes: EnumGaugeTable<Subsystem, 9>,
}

impl Default for RustKubeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RustKubeMetrics {
    /// Creates a new RustKube self-telemetry metrics group.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            memory_bytes: EnumGaugeTable::new(),
        }
    }

    /// Sets the reported memory footprint in bytes for `subsystem`.
    #[inline]
    pub fn set_memory_bytes(&self, subsystem: Subsystem, bytes: i64) {
        self.memory_bytes.set(subsystem, bytes);
    }

    /// Returns the memory gauge for `subsystem`.
    #[inline]
    #[must_use]
    pub fn memory_bytes(&self, subsystem: Subsystem) -> &Gauge {
        self.memory_bytes.get(subsystem)
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        w.write_header(
            names::RUSTKUBE_MEMORY_BYTES,
            "Self-reported resident memory usage in bytes per RustKube subsystem.",
            MetricType::Gauge,
        )?;
        for (subsystem, g) in self.memory_bytes.iter() {
            w.write_gauge_sample(
                names::RUSTKUBE_MEMORY_BYTES,
                &[("subsystem", subsystem.as_str())],
                g.get(),
            )?;
        }
        Ok(())
    }
}

/// Top-level lazily initialized RustKube metrics registry.
///
/// Unused subsystems stay uninitialized (`OnceLock::None`) so worker-only agents and
/// standby followers pay **0 heap bytes** and emit **0 scrape lines** for control-plane
/// subsystems they do not run (ADR-017).
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    apiserver: OnceLock<Box<ApiserverMetrics>>,
    etcd: OnceLock<Box<EtcdMetrics>>,
    scheduler: OnceLock<Box<SchedulerMetrics>>,
    workqueue: OnceLock<Box<WorkqueueMetrics>>,
    kubelet: OnceLock<Box<KubeletMetrics>>,
    proxy: OnceLock<Box<ProxyMetrics>>,
    rustkube: OnceLock<Box<RustKubeMetrics>>,
}

impl MetricsRegistry {
    /// Creates an empty registry with all subsystems uninitialized (usable in `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            apiserver: OnceLock::new(),
            etcd: OnceLock::new(),
            scheduler: OnceLock::new(),
            workqueue: OnceLock::new(),
            kubelet: OnceLock::new(),
            proxy: OnceLock::new(),
            rustkube: OnceLock::new(),
        }
    }

    /// Returns the process-wide global [`MetricsRegistry`].
    #[inline]
    #[must_use]
    pub fn global() -> &'static Self {
        static GLOBAL: MetricsRegistry = MetricsRegistry::new();
        &GLOBAL
    }

    /// Accesses (lazily initializing) the API server metrics group.
    #[inline]
    #[must_use]
    pub fn apiserver(&self) -> &ApiserverMetrics {
        self.apiserver
            .get_or_init(|| Box::new(ApiserverMetrics::new()))
    }

    /// Accesses (lazily initializing) the storage / etcd metrics group.
    #[inline]
    #[must_use]
    pub fn etcd(&self) -> &EtcdMetrics {
        self.etcd.get_or_init(|| Box::new(EtcdMetrics::new()))
    }

    /// Accesses (lazily initializing) the scheduler metrics group.
    #[inline]
    #[must_use]
    pub fn scheduler(&self) -> &SchedulerMetrics {
        self.scheduler
            .get_or_init(|| Box::new(SchedulerMetrics::new()))
    }

    /// Accesses (lazily initializing) the controller workqueue metrics group.
    #[inline]
    #[must_use]
    pub fn workqueue(&self) -> &WorkqueueMetrics {
        self.workqueue
            .get_or_init(|| Box::new(WorkqueueMetrics::new()))
    }

    /// Accesses (lazily initializing) the kubelet metrics group.
    #[inline]
    #[must_use]
    pub fn kubelet(&self) -> &KubeletMetrics {
        self.kubelet.get_or_init(|| Box::new(KubeletMetrics::new()))
    }

    /// Accesses (lazily initializing) the service proxy metrics group.
    #[inline]
    #[must_use]
    pub fn proxy(&self) -> &ProxyMetrics {
        self.proxy.get_or_init(|| Box::new(ProxyMetrics::new()))
    }

    /// Accesses (lazily initializing) the RustKube self-telemetry metrics group.
    #[inline]
    #[must_use]
    pub fn rustkube(&self) -> &RustKubeMetrics {
        self.rustkube
            .get_or_init(|| Box::new(RustKubeMetrics::new()))
    }

    /// Returns total cardinality-capped registration drops across all active subsystems.
    #[must_use]
    pub fn total_cardinality_dropped(&self) -> u64 {
        let mut total = 0u64;
        if let Some(a) = self.apiserver.get() {
            total += a.dropped_count();
        }
        if let Some(e) = self.etcd.get() {
            total += e.dropped_count();
        }
        if let Some(w) = self.workqueue.get() {
            total += w.dropped_count();
        }
        if let Some(k) = self.kubelet.get() {
            total += k.dropped_count();
        }
        total
    }

    /// Encodes all initialized subsystems into `writer` without heap allocation.
    pub(crate) fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if let Some(a) = self.apiserver.get() {
            a.encode(w)?;
        }
        if let Some(e) = self.etcd.get() {
            e.encode(w)?;
        }
        if let Some(s) = self.scheduler.get() {
            s.encode(w)?;
        }
        if let Some(wq) = self.workqueue.get() {
            wq.encode(w)?;
        }
        if let Some(k) = self.kubelet.get() {
            k.encode(w)?;
        }
        if let Some(p) = self.proxy.get() {
            p.encode(w)?;
        }
        if let Some(rk) = self.rustkube.get() {
            rk.encode(w)?;
        }
        let dropped = self.total_cardinality_dropped();
        if dropped > 0 || self.rustkube.get().is_some() {
            w.write_header(
                names::RUSTKUBE_METRICS_CARDINALITY_DROPPED_TOTAL,
                "Number of metric series registrations dropped due to bounded cardinality limits.",
                MetricType::Counter,
            )?;
            w.write_counter_sample(
                names::RUSTKUBE_METRICS_CARDINALITY_DROPPED_TOTAL,
                &[],
                dropped,
            )?;
        }
        Ok(())
    }
}
