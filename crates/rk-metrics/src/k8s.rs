//! Upstream Kubernetes v1.37 canonical Prometheus metric families and lazy subsystem
//! registry.
//!
//! All metric names, types, label keys, and histogram bucket ladders follow upstream
//! Kubernetes conventions so existing kube-prometheus dashboards, alerts, and
//! OpenTelemetry collectors work unmodified (Track 10 §2.3).
//!
//! Each subsystem inside [`MetricsRegistry`] is lazily initialized behind a [`OnceLock`]
//! (ADR-017), and every [`LabeledTable`] initializes its slot array lazily on first
//! registration: an agent-only node or standby follower allocates **0 bytes** for
//! control-plane subsystems it never touches and emits **0 lines** for them at `/metrics`.
//! All built-in histograms use 64-bit [`Histogram64`] buckets so high-rate control-plane
//! series never roll over after `2^32` observations.

use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::hash::{Hash, Hasher};
use std::sync::OnceLock;
use std::time::Duration;

use crate::encode::{FlushSink, MetricType, MetricWriter};
use crate::labels::{EnumCounterTable, EnumGaugeTable, LabelEnum, LabeledTable, SeriesId};
use crate::primitives::{BucketSpec, Counter, Gauge, Histogram64, InflightGuard, SparseHistogram};

/// Canonical Prometheus metric name constants matching upstream Kubernetes v1.37.
pub mod names {
    /// API server request counter (`verb`, `dry_run`, `group`, `version`, `resource`,
    /// `subresource`, `scope`, `component`, `code`).
    pub const APISERVER_REQUEST_TOTAL: &str = "apiserver_request_total";
    /// API server request latency histogram in seconds (`verb`, `dry_run`, `group`,
    /// `version`, `resource`, `subresource`, `scope`, `component`).
    pub const APISERVER_REQUEST_DURATION_SECONDS: &str = "apiserver_request_duration_seconds";
    /// API response duration excluding admission webhooks and APF queueing.
    pub const APISERVER_REQUEST_SLI_DURATION_SECONDS: &str =
        "apiserver_request_sli_duration_seconds";
    /// API server currently in-flight requests gauge (`request_kind`).
    pub const APISERVER_CURRENT_INFLIGHT_REQUESTS: &str = "apiserver_current_inflight_requests";
    /// Time from receipt of a WatchList request to sending its initial-events-end bookmark.
    pub const APISERVER_WATCH_LIST_DURATION_SECONDS: &str = "apiserver_watch_list_duration_seconds";
    /// API server watch events fanned out counter (`resource`).
    pub const APISERVER_WATCH_EVENTS_TOTAL: &str = "apiserver_watch_events_total";
    /// API server currently registered watchers gauge (`resource`).
    pub const APISERVER_REGISTERED_WATCHERS: &str = "apiserver_registered_watchers";
    /// API Priority & Fairness rejected requests counter (`reason`).
    pub const APISERVER_FLOWCONTROL_REJECTED_REQUESTS_TOTAL: &str =
        "apiserver_flowcontrol_rejected_requests_total";

    /// Storage / MVCC / Raft request latency histogram in seconds
    /// (`operation`, `group`, `resource`).
    pub const ETCD_REQUEST_DURATION_SECONDS: &str = "etcd_request_duration_seconds";
    /// Stored object counts per resource gauge (`resource`).
    pub const APISERVER_STORAGE_OBJECTS: &str = "apiserver_storage_objects";
    /// Total WAL + checkpoint storage footprint in bytes gauge (legacy pre-1.35 name).
    pub const APISERVER_STORAGE_DB_TOTAL_SIZE_IN_BYTES: &str =
        "apiserver_storage_db_total_size_in_bytes";
    /// Total storage database size in bytes gauge (`storage_cluster_id`, K8s v1.37+).
    pub const APISERVER_STORAGE_SIZE_BYTES: &str = "apiserver_storage_size_bytes";
    /// Histogram of HA Raft WAL slow-persist batches in seconds (`>= SLOW_PERSIST_MS`,
    /// 200 ms default). Records only slow batches (quantiles reflect slow-batch
    /// duration, not all batches) and measures full `drain_jobs` wall time
    /// (writes, fsyncs, and sidecar publish), not isolated `fsync(2)` alone.
    pub const RUSTKUBE_RAFT_WAL_SLOW_PERSIST_DURATION_SECONDS: &str =
        "rustkube_raft_wal_slow_persist_duration_seconds";
    /// Maximum observed HA Raft WAL slow-persist `drain_jobs` batch duration in
    /// milliseconds since startup.
    pub const RUSTKUBE_RAFT_WAL_SLOW_PERSIST_MAX_MILLISECONDS: &str =
        "rustkube_raft_wal_slow_persist_max_milliseconds";

    /// Duration of the scheduling algorithm, excluding binding.
    pub const SCHEDULER_SCHEDULING_ALGORITHM_DURATION_SECONDS: &str =
        "scheduler_scheduling_algorithm_duration_seconds";
    /// Elapsed time from first queue entry to a successful bind, including retries.
    pub const SCHEDULER_POD_SCHEDULING_SLI_DURATION_SECONDS: &str =
        "scheduler_pod_scheduling_sli_duration_seconds";
    /// Time spent in a scheduler extension point, including all of its plugins.
    pub const SCHEDULER_FRAMEWORK_EXTENSION_POINT_DURATION_SECONDS: &str =
        "scheduler_framework_extension_point_duration_seconds";
    /// Scheduler attempt duration histogram in seconds (`result`, `profile`).
    pub const SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS: &str =
        "scheduler_scheduling_attempt_duration_seconds";
    /// Scheduler attempt counter (`result`, `profile`).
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
    /// Where the kubelet's pod and container metrics come from (`provider`).
    pub const KUBELET_METRICS_PROVIDER: &str = "kubelet_metrics_provider";
    /// Pods the kubelet is told to run (`static`).
    pub const KUBELET_DESIRED_PODS: &str = "kubelet_desired_pods";
    /// Pods that count for admission (`static`).
    pub const KUBELET_ACTIVE_PODS: &str = "kubelet_active_pods";
    /// Mirror pods of static pods.
    pub const KUBELET_MIRROR_PODS: &str = "kubelet_mirror_pods";
    /// Pods with a worker (`config`, `lifecycle`, `static`).
    pub const KUBELET_WORKING_PODS: &str = "kubelet_working_pods";
    /// Kubelet currently running containers gauge (`container_state`).
    pub const KUBELET_RUNNING_CONTAINERS: &str = "kubelet_running_containers";
    /// Kubelet pod start duration histogram in seconds.
    pub const KUBELET_POD_START_DURATION_SECONDS: &str = "kubelet_pod_start_duration_seconds";
    /// Kubelet container runtime operations counter (`operation_type`).
    pub const KUBELET_RUNTIME_OPERATIONS_TOTAL: &str = "kubelet_runtime_operations_total";
    /// Kubelet container runtime operation errors counter (`operation_type`).
    pub const KUBELET_RUNTIME_OPERATIONS_ERRORS_TOTAL: &str =
        "kubelet_runtime_operations_errors_total";
    /// Cumulative number of container terminations (`container_type`, `exit_code`, `reason`).
    pub const KUBELET_TERMINATED_CONTAINERS_TOTAL: &str = "kubelet_terminated_containers_total";
    /// Cumulative number of pod starts attempted.
    pub const KUBELET_STARTED_PODS_TOTAL: &str = "kubelet_started_pods_total";
    /// Cumulative number of pod starts that failed.
    pub const KUBELET_STARTED_PODS_ERRORS_TOTAL: &str = "kubelet_started_pods_errors_total";
    /// Cumulative number of starts attempted of pods with a user namespace.
    pub const KUBELET_STARTED_USER_NAMESPACED_PODS_TOTAL: &str =
        "kubelet_started_user_namespaced_pods_total";
    /// Cumulative number of starts that failed of pods with a user namespace.
    pub const KUBELET_STARTED_USER_NAMESPACED_PODS_ERRORS_TOTAL: &str =
        "kubelet_started_user_namespaced_pods_errors_total";
    /// Cumulative number of container starts attempted (`container_type`).
    pub const KUBELET_STARTED_CONTAINERS_TOTAL: &str = "kubelet_started_containers_total";
    /// Cumulative number of container starts that failed (`container_type`, `code`).
    pub const KUBELET_STARTED_CONTAINERS_ERRORS_TOTAL: &str =
        "kubelet_started_containers_errors_total";
    /// Cumulative number of requests to the kubelet podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_TOTAL: &str =
        "kubelet_pod_resources_endpoint_requests_total";
    /// Cumulative number of `List` requests to the kubelet podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_LIST: &str =
        "kubelet_pod_resources_endpoint_requests_list";
    /// Cumulative number of `GetAllocatableResources` requests to the podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_GET_ALLOCATABLE: &str =
        "kubelet_pod_resources_endpoint_requests_get_allocatable";
    /// Cumulative number of `Get` requests to the kubelet podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_GET: &str =
        "kubelet_pod_resources_endpoint_requests_get";
    /// Cumulative number of `List` errors on the kubelet podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_LIST: &str =
        "kubelet_pod_resources_endpoint_errors_list";
    /// Cumulative number of `GetAllocatableResources` errors on the podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_GET_ALLOCATABLE: &str =
        "kubelet_pod_resources_endpoint_errors_get_allocatable";
    /// Cumulative number of `Get` errors on the kubelet podresources endpoint.
    pub const KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_GET: &str =
        "kubelet_pod_resources_endpoint_errors_get";

    /// Service proxy rule sync duration histogram in seconds.
    pub const KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS: &str =
        "kubeproxy_sync_proxy_rules_duration_seconds";
    /// Service proxy end-to-end network programming duration histogram in seconds.
    pub const KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS: &str =
        "kubeproxy_network_programming_duration_seconds";

    /// RustKube self-reported resident memory bytes per subsystem (`subsystem`).
    pub const RUSTKUBE_MEMORY_BYTES: &str = "rustkube_memory_bytes";
    /// MVCC history revisions evicted younger than the minimum age by the hard
    /// history budget (F-075: watches / `continue`s from them may get `410`).
    pub const RUSTKUBE_MVCC_RING_FORCED_EVICTIONS_TOTAL: &str =
        "rustkube_mvcc_ring_forced_evictions_total";
    /// MVCC `continue` leases evicted at the lease capacity (that client's next
    /// page gets `410`).
    pub const RUSTKUBE_MVCC_LEASE_CAPACITY_EVICTIONS_TOTAL: &str =
        "rustkube_mvcc_lease_capacity_evictions_total";
    /// Requests whose client certificate was served from the connection's
    /// X.509 authentication memo (no chain re-verification; F-057).
    pub const RUSTKUBE_X509_CONN_CACHE_HITS_TOTAL: &str = "rustkube_x509_conn_cache_hits_total";
    /// Requests whose client certificate went through full chain verification
    /// because the connection's X.509 memo missed (first use, expiry, CA
    /// reload or a failed chain; F-057).
    pub const RUSTKUBE_X509_CONN_CACHE_MISSES_TOTAL: &str = "rustkube_x509_conn_cache_misses_total";
    /// Native NetworkPolicy change-to-kernel latency histogram in seconds.
    pub const RUSTKUBE_NETWORK_POLICY_SYNC_DURATION_SECONDS: &str =
        "rustkube_network_policy_sync_duration_seconds";
    /// Native NetworkPolicy full kernel program duration histogram in seconds.
    pub const RUSTKUBE_NETWORK_POLICY_PROGRAM_DURATION_SECONDS: &str =
        "rustkube_network_policy_program_duration_seconds";
    /// Native NetworkPolicy enforcer degraded gauge (`1` while the last sync failed).
    pub const RUSTKUBE_NETWORK_POLICY_DEGRADED: &str = "rustkube_network_policy_degraded";
    /// RustKube dropped metric series registrations due to cardinality cap.
    pub const RUSTKUBE_METRICS_CARDINALITY_DROPPED_TOTAL: &str =
        "rustkube_metrics_cardinality_dropped_total";
}

/// Default Kubernetes scheduler profile name (`profile="default-scheduler"`).
pub const DEFAULT_SCHEDULER_PROFILE: &str = "default-scheduler";

/// Default Kubernetes API server component name (`component="apiserver"`).
pub const DEFAULT_APISERVER_COMPONENT: &str = "apiserver";

const US: u64 = 1_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

/// Upstream Kubernetes 23-bucket API server request latency ladder (5 ms to 60 s).
///
/// Matches `staging/src/k8s.io/apiserver/pkg/endpoints/metrics/metrics.go`.
pub const APISERVER_DURATION_BUCKETS: BucketSpec<23> = BucketSpec::new_nanos(
    [
        5 * MS,
        25 * MS,
        50 * MS,
        100 * MS,
        200 * MS,
        400 * MS,
        600 * MS,
        800 * MS,
        SEC,
        1_250 * MS,
        1_500 * MS,
        2 * SEC,
        3 * SEC,
        4 * SEC,
        5 * SEC,
        6 * SEC,
        8 * SEC,
        10 * SEC,
        15 * SEC,
        20 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
    ],
    [
        "0.005", "0.025", "0.05", "0.1", "0.2", "0.4", "0.6", "0.8", "1", "1.25", "1.5", "2", "3",
        "4", "5", "6", "8", "10", "15", "20", "30", "45", "60",
    ],
);

/// Kubernetes request SLI buckets. The two sub-50 ms total latency
/// buckets are deliberately omitted from this distribution.
pub const APISERVER_SLI_BUCKETS: BucketSpec<21> = BucketSpec::new_nanos(
    [
        50 * MS,
        100 * MS,
        200 * MS,
        400 * MS,
        600 * MS,
        800 * MS,
        SEC,
        1_250 * MS,
        1_500 * MS,
        2 * SEC,
        3 * SEC,
        4 * SEC,
        5 * SEC,
        6 * SEC,
        8 * SEC,
        10 * SEC,
        15 * SEC,
        20 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
    ],
    [
        "0.05", "0.1", "0.2", "0.4", "0.6", "0.8", "1", "1.25", "1.5", "2", "3", "4", "5", "6",
        "8", "10", "15", "20", "30", "45", "60",
    ],
);

/// Kubernetes WatchList buckets include the request SLI ladder and a long tail up to 5 minutes.
pub const APISERVER_WATCH_LIST_BUCKETS: BucketSpec<25> = BucketSpec::new_nanos(
    [
        50 * MS,
        100 * MS,
        200 * MS,
        400 * MS,
        600 * MS,
        800 * MS,
        SEC,
        1_250 * MS,
        1_500 * MS,
        2 * SEC,
        3 * SEC,
        4 * SEC,
        5 * SEC,
        6 * SEC,
        8 * SEC,
        10 * SEC,
        15 * SEC,
        20 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
        90 * SEC,
        120 * SEC,
        180 * SEC,
        300 * SEC,
    ],
    [
        "0.05", "0.1", "0.2", "0.4", "0.6", "0.8", "1", "1.25", "1.5", "2", "3", "4", "5", "6",
        "8", "10", "15", "20", "30", "45", "60", "90", "120", "180", "300",
    ],
);

/// Storage commit latency ladder (24 buckets, 5 ms to 60 s): the upstream Kubernetes
/// 23-bucket etcd ladder (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/metrics/metrics.go`)
/// plus an **exact `0.25` s boundary** ([`ETCD_COMMIT_SLO_BUCKET_NANOS`]).
///
/// The shadow-soak control-plane gate signs off "p95 commit <= 250 ms" by counting the
/// commits in the `le="0.25"` bucket. Upstream jumps from `0.2` to `0.4`, where any
/// interpolated p95 inside that bucket is a guess (94 commits at 100 ms + 6 at 390 ms
/// interpolate to ~233 ms although the true p95 is 390 ms), so the bound must exist.
pub const ETCD_DURATION_BUCKETS: BucketSpec<24> = BucketSpec::new_nanos(
    [
        5 * MS,
        25 * MS,
        50 * MS,
        100 * MS,
        200 * MS,
        ETCD_COMMIT_SLO_BUCKET_NANOS,
        400 * MS,
        600 * MS,
        800 * MS,
        SEC,
        1_250 * MS,
        1_500 * MS,
        2 * SEC,
        3 * SEC,
        4 * SEC,
        5 * SEC,
        6 * SEC,
        8 * SEC,
        10 * SEC,
        15 * SEC,
        20 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
    ],
    [
        "0.005", "0.025", "0.05", "0.1", "0.2", "0.25", "0.4", "0.6", "0.8", "1", "1.25", "1.5",
        "2", "3", "4", "5", "6", "8", "10", "15", "20", "30", "45", "60",
    ],
);

/// The `250 ms` storage commit SLO boundary (`le="0.25"`) of [`ETCD_DURATION_BUCKETS`].
pub const ETCD_COMMIT_SLO_BUCKET_NANOS: u64 = 250 * MS;

const _: () = assert!(matches!(
    ETCD_DURATION_BUCKETS.bounds,
    [
        _,
        _,
        _,
        _,
        200_000_000,
        ETCD_COMMIT_SLO_BUCKET_NANOS,
        400_000_000,
        ..
    ]
));

/// Kubernetes scheduling SLI buckets (10 ms to 5242.88 s).
pub const SCHEDULER_POD_SLI_BUCKETS: BucketSpec<20> = BucketSpec::new_nanos(
    [
        10 * MS,
        20 * MS,
        40 * MS,
        80 * MS,
        160 * MS,
        320 * MS,
        640 * MS,
        1_280 * MS,
        2_560 * MS,
        5_120 * MS,
        10_240 * MS,
        20_480 * MS,
        40_960 * MS,
        81_920 * MS,
        163_840 * MS,
        327_680 * MS,
        655_360 * MS,
        1_310_720 * MS,
        2_621_440 * MS,
        5_242_880 * MS,
    ],
    [
        "0.01", "0.02", "0.04", "0.08", "0.16", "0.32", "0.64", "1.28", "2.56", "5.12", "10.24",
        "20.48", "40.96", "81.92", "163.84", "327.68", "655.36", "1310.72", "2621.44", "5242.88",
    ],
);

/// Kubernetes framework extension point buckets (100 µs to 204.8 ms).
pub const SCHEDULER_EXTENSION_BUCKETS: BucketSpec<12> = BucketSpec::new_nanos(
    [
        100_000,
        200_000,
        400_000,
        800_000,
        1_600_000,
        3_200_000,
        6_400_000,
        12_800_000,
        25_600_000,
        51_200_000,
        102_400_000,
        204_800_000,
    ],
    [
        "0.0001", "0.0002", "0.0004", "0.0008", "0.0016", "0.0032", "0.0064", "0.0128", "0.0256",
        "0.0512", "0.1024", "0.2048",
    ],
);

/// Upstream Kubernetes `ExponentialBuckets(0.001, 2, 15)` latency ladder (1 ms to 16.384 s).
///
/// Used by `scheduler_scheduling_attempt_duration_seconds` and
/// `kubeproxy_sync_proxy_rules_duration_seconds`.
pub const SCHEDULER_DURATION_BUCKETS: BucketSpec<15> = BucketSpec::new_nanos(
    [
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
        16_384 * MS,
    ],
    [
        "0.001", "0.002", "0.004", "0.008", "0.016", "0.032", "0.064", "0.128", "0.256", "0.512",
        "1.024", "2.048", "4.096", "8.192", "16.384",
    ],
);

/// Upstream Prometheus `DefBuckets` (11 buckets: 5 ms to 10 s).
pub const PROMETHEUS_DEF_BUCKETS: BucketSpec<11> = BucketSpec::new_nanos(
    [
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
    ],
    [
        "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
    ],
);

/// Upstream `kubelet_pleg_relist_duration_seconds` bucket ladder (`DefBuckets`, 0.005..10 s).
pub const KUBELET_PLEG_RELIST_BUCKETS: BucketSpec<11> = PROMETHEUS_DEF_BUCKETS;

/// Upstream Kubernetes `podStartupDurationBuckets` ladder (25 buckets: 0.5 s to 3600 s).
///
/// Matches `pkg/kubelet/metrics/metrics.go`.
pub const KUBELET_POD_START_BUCKETS: BucketSpec<25> = BucketSpec::new_nanos(
    [
        500 * MS,
        SEC,
        2 * SEC,
        3 * SEC,
        4 * SEC,
        5 * SEC,
        6 * SEC,
        8 * SEC,
        10 * SEC,
        20 * SEC,
        30 * SEC,
        45 * SEC,
        60 * SEC,
        120 * SEC,
        180 * SEC,
        240 * SEC,
        300 * SEC,
        360 * SEC,
        480 * SEC,
        600 * SEC,
        900 * SEC,
        1_200 * SEC,
        1_800 * SEC,
        2_700 * SEC,
        3_600 * SEC,
    ],
    [
        "0.5", "1", "2", "3", "4", "5", "6", "8", "10", "20", "30", "45", "60", "120", "180",
        "240", "300", "360", "480", "600", "900", "1200", "1800", "2700", "3600",
    ],
);

/// Upstream `kubeproxy_sync_proxy_rules_duration_seconds` ladder
/// (`ExponentialBuckets(0.001, 2, 15)`: 0.001..16.384 s).
pub const PROXY_DURATION_BUCKETS: BucketSpec<15> = SCHEDULER_DURATION_BUCKETS;

/// Canonical 15-bucket controller workqueue duration spec (0.1 ms to 300 s).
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
    /// Partial mutation (HTTP PATCH / SMP / JSON Patch).
    Patch = 5,
    /// Single-object deletion (HTTP DELETE).
    Delete = 6,
    /// Collection deletion.
    DeleteCollection = 7,
    /// Proxy subresource.
    Proxy = 8,
    /// Upgrade/connect subresource (exec/attach/portforward).
    Connect = 9,
    /// Server-Side Apply (`PATCH` with `application/apply-patch+yaml`).
    Apply = 10,
}

impl LabelEnum for ApiVerb {
    const COUNT: usize = 11;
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
        Self::Apply,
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
            Self::Apply => "APPLY",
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

/// Compile-time lookup table of exact 3-digit HTTP status strings `"100"`..`"999"`
/// (2.7 KiB in `.rodata`) so every 3-digit HTTP status code resolves to a `&'static str`
/// in O(1) with zero heap allocation and is never collapsed to `"other"`.
// BCE: compile-time table init (`n < 900`, digits `< 10`, `n * 3 + 2 < 2700`).
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const HTTP_CODE_3DIGIT_BYTES: [u8; 900 * 3] = {
    let mut buf = [0u8; 900 * 3];
    let mut n = 0usize;
    while n < 900 {
        let code = 100 + n;
        buf[n * 3] = b'0' + (code / 100) as u8;
        buf[n * 3 + 1] = b'0' + ((code / 10) % 10) as u8;
        buf[n * 3 + 2] = b'0' + (code % 10) as u8;
        n += 1;
    }
    buf
};

const HTTP_CODE_3DIGIT_STR: &str = match core::str::from_utf8(&HTTP_CODE_3DIGIT_BYTES) {
    Ok(s) => s,
    Err(_) => panic!("ASCII HTTP code table is always valid UTF-8"),
};

/// HTTP status code tracked by `apiserver_request_total{code=...}`.
///
/// Unlike closed status enums that collapse uncommon codes to `"other"`, every status
/// code (including `"202"`, `"405"`, `"502"`, `"507"`, `"418"`, etc.) is preserved and
/// emitted as its exact numeric string to match upstream Kubernetes `apiserver_request_total`.
#[derive(Copy, Clone, Debug)]
pub enum HttpCode {
    /// HTTP 200 OK.
    Ok,
    /// HTTP 201 Created.
    Created,
    /// HTTP 202 Accepted.
    Accepted,
    /// HTTP 204 No Content.
    NoContent,
    /// HTTP 304 Not Modified.
    NotModified,
    /// HTTP 400 Bad Request.
    BadRequest,
    /// HTTP 401 Unauthorized.
    Unauthorized,
    /// HTTP 403 Forbidden.
    Forbidden,
    /// HTTP 404 Not Found.
    NotFound,
    /// HTTP 405 Method Not Allowed.
    MethodNotAllowed,
    /// HTTP 409 Conflict.
    Conflict,
    /// HTTP 410 Gone (expired resourceVersion).
    Gone,
    /// HTTP 422 Unprocessable Entity.
    UnprocessableEntity,
    /// HTTP 429 Too Many Requests.
    TooManyRequests,
    /// HTTP 500 Internal Server Error.
    InternalError,
    /// HTTP 502 Bad Gateway.
    BadGateway,
    /// HTTP 503 Service Unavailable.
    ServiceUnavailable,
    /// HTTP 504 Gateway Timeout.
    GatewayTimeout,
    /// HTTP 507 Insufficient Storage.
    InsufficientStorage,
    /// Any other numeric HTTP status code, preserved verbatim (never collapsed to `"other"`).
    Code(u16),
}

impl HttpCode {
    /// Constructs an [`HttpCode`] from any numeric HTTP status code without losing
    /// its exact numeric value.
    #[inline]
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            200 => Self::Ok,
            201 => Self::Created,
            202 => Self::Accepted,
            204 => Self::NoContent,
            304 => Self::NotModified,
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            405 => Self::MethodNotAllowed,
            409 => Self::Conflict,
            410 => Self::Gone,
            422 => Self::UnprocessableEntity,
            429 => Self::TooManyRequests,
            500 => Self::InternalError,
            502 => Self::BadGateway,
            503 => Self::ServiceUnavailable,
            504 => Self::GatewayTimeout,
            507 => Self::InsufficientStorage,
            other => Self::Code(other),
        }
    }

    /// Returns the exact numeric HTTP status code.
    #[inline]
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Created => 201,
            Self::Accepted => 202,
            Self::NoContent => 204,
            Self::NotModified => 304,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Conflict => 409,
            Self::Gone => 410,
            Self::UnprocessableEntity => 422,
            Self::TooManyRequests => 429,
            Self::InternalError => 500,
            Self::BadGateway => 502,
            Self::ServiceUnavailable => 503,
            Self::GatewayTimeout => 504,
            Self::InsufficientStorage => 507,
            Self::Code(code) => code,
        }
    }

    /// Returns a `&'static str` for `"0"` and every 3-digit HTTP status code `100..=999`
    /// in O(1) with zero allocations.
    #[inline]
    #[must_use]
    pub fn as_static_str(self) -> Option<&'static str> {
        let code = self.as_u16();
        if code == 0 {
            return Some("0");
        }
        if (100..=999).contains(&code) {
            let offset = usize::from(code - 100) * 3;
            return HTTP_CODE_3DIGIT_STR.get(offset..offset + 3);
        }
        None
    }

    /// Formats the exact numeric HTTP status code into `buf` with zero heap allocations.
    ///
    /// For all standard 3-digit codes `100..=999` (e.g. `"200"`, `"202"`, `"405"`,
    /// `"502"`, `"507"`) and `"0"`, returns a static slice without writing to `buf`.
    #[inline]
    #[must_use]
    pub fn format_into(self, buf: &mut [u8; 5]) -> &str {
        if let Some(s) = self.as_static_str() {
            return s;
        }
        let mut n = self.as_u16();
        let mut pos = buf.len();
        for slot in buf.iter_mut().rev() {
            if n == 0 {
                break;
            }
            pos -= 1;
            *slot = b'0' + (n % 10) as u8;
            n /= 10;
        }
        let slice = buf.get(pos..).unwrap_or(&[]);
        #[allow(clippy::expect_used)]
        core::str::from_utf8(slice).expect("ASCII digits are valid UTF-8")
    }
}

impl From<u16> for HttpCode {
    #[inline]
    fn from(code: u16) -> Self {
        Self::from_u16(code)
    }
}

impl PartialEq for HttpCode {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_u16() == other.as_u16()
    }
}

impl Eq for HttpCode {}

impl PartialOrd for HttpCode {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for HttpCode {
    #[inline]
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.as_u16().cmp(&other.as_u16())
    }
}

impl Hash for HttpCode {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_u16().hash(state);
    }
}

impl fmt::Display for HttpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 5];
        f.write_str(self.format_into(&mut buf))
    }
}

/// Full upstream Kubernetes label tuple for `apiserver_request_duration_seconds`
/// (and `apiserver_request_total` together with `code`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ApiRequestLabels<'a> {
    /// Kubernetes API verb (`GET`, `LIST`, `WATCH`, `POST`, `PUT`, `PATCH`, `APPLY`, ...).
    pub verb: ApiVerb,
    /// Dry-run query parameter (`""` or `"All"`).
    pub dry_run: &'a str,
    /// API group (`""` for core `v1`, `"apps"`, `"batch"`, etc.).
    pub group: &'a str,
    /// API version (`"v1"`, `"v1beta1"`, etc.).
    pub version: &'a str,
    /// Plural resource name (`"pods"`, `"deployments"`, etc.).
    pub resource: &'a str,
    /// Subresource name (`""`, `"status"`, `"scale"`, `"exec"`, etc.).
    pub subresource: &'a str,
    /// Request scope (`"resource"`, `"namespace"`, `"cluster"`, `"subresource"`).
    pub scope: RequestScope,
    /// Serving component (`"apiserver"`, `"aggregator"`, `"apiextensions"`, etc.).
    pub component: &'a str,
}

impl<'a> ApiRequestLabels<'a> {
    /// Constructs canonical API request labels with `dry_run = ""`, `subresource = ""`,
    /// and `component = "apiserver"`.
    #[inline]
    #[must_use]
    pub const fn new(
        verb: ApiVerb,
        group: &'a str,
        version: &'a str,
        resource: &'a str,
        scope: RequestScope,
    ) -> Self {
        Self {
            verb,
            dry_run: "",
            group,
            version,
            resource,
            subresource: "",
            scope,
            component: DEFAULT_APISERVER_COMPONENT,
        }
    }

    /// Sets the `dry_run` label (e.g., `"All"`).
    #[inline]
    #[must_use]
    pub const fn with_dry_run(mut self, dry_run: &'a str) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Sets the `subresource` label (e.g., `"status"`, `"scale"`).
    #[inline]
    #[must_use]
    pub const fn with_subresource(mut self, subresource: &'a str) -> Self {
        self.subresource = subresource;
        self
    }

    /// Sets the `component` label (e.g., `"apiserver"`, `"aggregator"`).
    #[inline]
    #[must_use]
    pub const fn with_component(mut self, component: &'a str) -> Self {
        self.component = component;
        self
    }

    #[inline]
    fn duration_values(self) -> [&'a str; 8] {
        [
            self.verb.as_str(),
            self.dry_run,
            self.group,
            self.version,
            self.resource,
            self.subresource,
            self.scope.as_str(),
            self.component,
        ]
    }
}

/// Request kind label for `apiserver_current_inflight_requests{request_kind=...}`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum RequestKind {
    /// Mutating requests (POST, PUT, PATCH, APPLY, DELETE).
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

/// `server_api_version` label of the kubelet `PodResourcesLister` endpoint
/// counters (`kubelet_pod_resources_endpoint_*`, upstream
/// `pkg/kubelet/metrics/metrics.go`). A fixed two-value domain: no
/// client-supplied string ever becomes a label value.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[repr(u8)]
pub enum PodResourcesApiVersion {
    /// `podresources/v1`.
    V1 = 0,
    /// `podresources/v1alpha1`.
    V1Alpha1 = 1,
}

impl LabelEnum for PodResourcesApiVersion {
    const COUNT: usize = 2;
    const ALL: &'static [Self] = &[Self::V1, Self::V1Alpha1];

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V1Alpha1 => "v1alpha1",
        }
    }

    #[inline]
    fn index(self) -> usize {
        self as usize
    }
}

/// One `kubelet_pod_resources_endpoint_*{server_api_version}` counter family.
pub type PodResourcesCounter = EnumCounterTable<PodResourcesApiVersion, 2>;

const _: () = assert!(core::mem::size_of::<PodResourcesCounter>() <= 16);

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

/// Maximum distinct `apiserver_request_total` label tuples (F-196).
///
/// Upstream has no cap. A long-running server serving many resources, verbs and
/// codes (CRD churn, conformance) passed the old 512 and then silently dropped
/// every new tuple. The cap stays as the cardinality-bomb guard; storage grows
/// in 64-slot chunks and label lookups stay O(1) (hash buckets), so an unused cap
/// costs nothing.
pub const APISERVER_REQUEST_SERIES_CAP: usize = 8192;
/// Maximum distinct `apiserver_request_duration_seconds` label tuples (no `code`
/// label, so fewer than [`APISERVER_REQUEST_SERIES_CAP`]); F-196.
pub const APISERVER_DURATION_SERIES_CAP: usize = 4096;

/// Default maximum distinct label series for bounded open-domain tables.
const DEFAULT_ETCD_DURATION_SERIES: usize = 256;
const DEFAULT_SCHEDULER_SERIES: usize = 64;
const DEFAULT_RESOURCE_SERIES: usize = 128;
const DEFAULT_WORKQUEUE_SERIES: usize = 64;
const DEFAULT_RUNTIME_OP_SERIES: usize = 32;

/// Canonical API server Prometheus metrics (`apiserver_*`).
#[derive(Debug)]
pub struct ApiserverMetrics {
    /// `apiserver_request_total{verb,dry_run,group,version,resource,subresource,scope,component,code}`.
    pub request_total: LabeledTable<Counter, 9>,
    /// `apiserver_request_duration_seconds{verb,dry_run,group,version,resource,subresource,scope,component}`.
    pub request_duration_seconds: LabeledTable<Histogram64<23>, 8>,
    /// Request SLI for requests with latency tracking, excluding dry runs.
    pub request_sli_duration_seconds: LabeledTable<Histogram64<21>, 7>,
    /// `apiserver_current_inflight_requests{request_kind}`.
    pub inflight_requests: EnumGaugeTable<RequestKind, 2>,
    /// `apiserver_watch_list_duration_seconds{group,version,resource,scope}`.
    pub watch_list_duration_seconds: LabeledTable<Histogram64<25>, 4>,
    /// `apiserver_watch_events_total{resource}`.
    pub watch_events_total: LabeledTable<Counter, 1>,
    /// `apiserver_registered_watchers{resource}`.
    pub registered_watchers: LabeledTable<Gauge, 1>,
    /// `apiserver_flowcontrol_rejected_requests_total{reason}`.
    pub flowcontrol_rejected_total: EnumCounterTable<FlowControlRejectReason, 3>,
}

/// Emit only populated histograms, including after a registry reset.
fn encode_histograms<S: FlushSink, const B: usize, const K: usize>(
    w: &mut MetricWriter<'_, S>,
    table: &LabeledTable<Histogram64<B>, K>,
    name: &str,
    help: &str,
    buckets: &BucketSpec<B>,
) -> Result<(), S::Error> {
    let mut header = false;
    for (values, hist) in table.iter().filter(|(_, h)| !h.is_empty()) {
        if !header {
            w.write_header(name, help, MetricType::Histogram)?;
            header = true;
        }
        let mut labels = [("", ""); K];
        for ((label, key), value) in labels.iter_mut().zip(table.label_names()).zip(values) {
            *label = (*key, value.as_ref());
        }
        w.write_histogram_sample(name, &labels, buckets, &hist.snapshot())?;
    }
    Ok(())
}

impl Default for ApiserverMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiserverMetrics {
    /// Creates a new bounded API server metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_request_series_caps(APISERVER_REQUEST_SERIES_CAP, APISERVER_DURATION_SERIES_CAP)
    }

    /// [`Self::new`] with other caps for `apiserver_request_total` (`request`)
    /// and `apiserver_request_duration_seconds` (`duration`) label tuples; tests
    /// exercise the full-table behaviour with small caps.
    #[must_use]
    pub const fn with_request_series_caps(request: usize, duration: usize) -> Self {
        Self {
            request_total: LabeledTable::new(
                [
                    "verb",
                    "dry_run",
                    "group",
                    "version",
                    "resource",
                    "subresource",
                    "scope",
                    "component",
                    "code",
                ],
                request,
            ),
            request_duration_seconds: LabeledTable::new(
                [
                    "verb",
                    "dry_run",
                    "group",
                    "version",
                    "resource",
                    "subresource",
                    "scope",
                    "component",
                ],
                duration,
            ),
            request_sli_duration_seconds: LabeledTable::new(
                [
                    "verb",
                    "group",
                    "version",
                    "resource",
                    "subresource",
                    "scope",
                    "component",
                ],
                duration,
            ),
            inflight_requests: EnumGaugeTable::new(),
            watch_list_duration_seconds: LabeledTable::new(
                ["group", "version", "resource", "scope"],
                duration,
            ),
            watch_events_total: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            registered_watchers: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            flowcontrol_rejected_total: EnumCounterTable::new(),
        }
    }

    /// Pre-registers a request counter series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_request_counter(
        &self,
        labels: ApiRequestLabels<'_>,
        code: HttpCode,
    ) -> Option<SeriesId> {
        let mut code_buf = [0u8; 5];
        let code_str = code.format_into(&mut code_buf);
        self.request_total.register(
            [
                labels.verb.as_str(),
                labels.dry_run,
                labels.group,
                labels.version,
                labels.resource,
                labels.subresource,
                labels.scope.as_str(),
                labels.component,
                code_str,
            ],
            Counter::new,
        )
    }

    /// Pre-registers a request duration histogram series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_request_duration(&self, labels: ApiRequestLabels<'_>) -> Option<SeriesId> {
        self.request_duration_seconds
            .register(labels.duration_values(), Histogram64::new)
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
    pub fn record_request(&self, labels: ApiRequestLabels<'_>, code: HttpCode, duration: Duration) {
        let mut code_buf = [0u8; 5];
        let code_str = code.format_into(&mut code_buf);
        if let Some(c) = self.request_total.get_or_register(
            [
                labels.verb.as_str(),
                labels.dry_run,
                labels.group,
                labels.version,
                labels.resource,
                labels.subresource,
                labels.scope.as_str(),
                labels.component,
                code_str,
            ],
            Counter::new,
        ) {
            c.inc();
        }
        if let Some(h) = self
            .request_duration_seconds
            .get_or_register(labels.duration_values(), Histogram64::new)
        {
            h.observe_duration(&APISERVER_DURATION_BUCKETS, duration);
        }
    }

    /// Observes one request with latency tracking. Call independently of
    /// `record_request` so an uninstrumented request never becomes SLI data.
    /// `excluded` is the measured APF queue wait plus admission webhook time.
    pub fn observe_request_sli(
        &self,
        labels: ApiRequestLabels<'_>,
        elapsed: Duration,
        excluded: Duration,
    ) {
        if !labels.dry_run.is_empty() {
            return;
        }
        let [
            verb,
            _,
            group,
            version,
            resource,
            subresource,
            scope,
            component,
        ] = labels.duration_values();
        if let Some(h) = self.request_sli_duration_seconds.get_or_register(
            [
                verb,
                group,
                version,
                resource,
                subresource,
                scope,
                component,
            ],
            Histogram64::new,
        ) {
            h.observe_duration(&APISERVER_SLI_BUCKETS, elapsed.saturating_sub(excluded));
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

    /// Resolve the series at watch setup. Record only after an initial-events-end
    /// bookmark has been sent. Unfinished watches emit no empty histogram.
    #[must_use]
    pub fn watch_list_latency(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        scope: RequestScope,
    ) -> Option<&Histogram64<25>> {
        self.watch_list_duration_seconds
            .get_or_register([group, version, resource, scope.as_str()], Histogram64::new)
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

    /// Resets all resettable API server counters, gauges, and histograms to zero
    /// (matching upstream `legacyregistry.Reset()` on `DELETE /metrics`).
    pub fn reset(&self) {
        self.request_total.reset_with(Counter::reset);
        self.request_duration_seconds.reset_with(Histogram64::reset);
        self.request_sli_duration_seconds
            .reset_with(Histogram64::reset);
        self.watch_list_duration_seconds
            .reset_with(Histogram64::reset);
        self.inflight_requests.reset();
        self.watch_events_total.reset_with(Counter::reset);
        self.registered_watchers.reset_with(Gauge::reset);
        self.flowcontrol_rejected_total.reset();
    }

    fn dropped_count(&self) -> u64 {
        self.request_total.dropped_count()
            + self.request_duration_seconds.dropped_count()
            + self.request_sli_duration_seconds.dropped_count()
            + self.watch_list_duration_seconds.dropped_count()
            + self.watch_events_total.dropped_count()
            + self.registered_watchers.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.request_total.is_empty() {
            w.write_header(
                names::APISERVER_REQUEST_TOTAL,
                "Counter of apiserver requests broken out for each verb, dry run value, group, version, resource, subresource, scope, component, and HTTP response code.",
                MetricType::Counter,
            )?;
            let ln = self.request_total.label_names();
            for (vals, counter) in self.request_total.iter() {
                let labels = [
                    (ln[0], vals[0].as_ref()),
                    (ln[1], vals[1].as_ref()),
                    (ln[2], vals[2].as_ref()),
                    (ln[3], vals[3].as_ref()),
                    (ln[4], vals[4].as_ref()),
                    (ln[5], vals[5].as_ref()),
                    (ln[6], vals[6].as_ref()),
                    (ln[7], vals[7].as_ref()),
                    (ln[8], vals[8].as_ref()),
                ];
                w.write_counter_sample(names::APISERVER_REQUEST_TOTAL, &labels, counter.get())?;
            }
        }

        encode_histograms(
            w,
            &self.request_duration_seconds,
            names::APISERVER_REQUEST_DURATION_SECONDS,
            "Response latency distribution in seconds for each verb, dry run value, group, version, resource, subresource, scope, and component.",
            &APISERVER_DURATION_BUCKETS,
        )?;
        encode_histograms(
            w,
            &self.request_sli_duration_seconds,
            names::APISERVER_REQUEST_SLI_DURATION_SECONDS,
            "API response latency in seconds excluding admission webhooks and APF queue wait.",
            &APISERVER_SLI_BUCKETS,
        )?;

        encode_histograms(
            w,
            &self.watch_list_duration_seconds,
            names::APISERVER_WATCH_LIST_DURATION_SECONDS,
            "Time in seconds to send initial events and the end bookmark for a WatchList.",
            &APISERVER_WATCH_LIST_BUCKETS,
        )?;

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

/// Canonical storage / MVCC / Raft Prometheus metrics (`etcd_request_duration_seconds`,
/// `apiserver_storage_objects`, `apiserver_storage_db_total_size_in_bytes`).
#[derive(Debug)]
pub struct EtcdMetrics {
    /// `etcd_request_duration_seconds{operation,group,resource}`.
    pub request_duration_seconds: LabeledTable<Histogram64<24>, 3>,
    /// `apiserver_storage_objects{resource}`.
    pub object_counts: LabeledTable<Gauge, 1>,
    /// `apiserver_storage_db_total_size_in_bytes`.
    pub db_total_size_in_bytes: Gauge,
    /// `rustkube_raft_wal_slow_persist_duration_seconds` (allocates on first slow persist).
    pub wal_slow_persist_duration_seconds: SparseHistogram<24>,
    /// `rustkube_raft_wal_slow_persist_max_milliseconds`.
    pub wal_slow_persist_max_ms: Gauge,
}

impl Default for EtcdMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl EtcdMetrics {
    /// Creates a new storage metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            request_duration_seconds: LabeledTable::new(
                ["operation", "group", "resource"],
                DEFAULT_ETCD_DURATION_SERIES,
            ),
            object_counts: LabeledTable::new(["resource"], DEFAULT_RESOURCE_SERIES),
            db_total_size_in_bytes: Gauge::new(),
            wal_slow_persist_duration_seconds: SparseHistogram::new(),
            wal_slow_persist_max_ms: Gauge::new(),
        }
    }

    /// Pre-registers a storage latency series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_request_duration(
        &self,
        op: EtcdOp,
        group: &str,
        resource: &str,
    ) -> Option<SeriesId> {
        self.request_duration_seconds
            .register([op.as_str(), group, resource], Histogram64::new)
    }

    /// Observes a storage operation latency by [`SeriesId`] (O(1), zero-alloc).
    #[inline]
    pub fn observe_request_by_id(&self, id: SeriesId, duration: Duration) {
        if let Some(h) = self.request_duration_seconds.get_by_id(id) {
            h.observe_duration(&ETCD_DURATION_BUCKETS, duration);
        }
    }

    /// Observes a storage operation latency into
    /// `etcd_request_duration_seconds{operation,group,resource}`.
    #[inline]
    pub fn observe_request(&self, op: EtcdOp, group: &str, resource: &str, duration: Duration) {
        if let Some(h) = self
            .request_duration_seconds
            .get_or_register([op.as_str(), group, resource], Histogram64::new)
        {
            h.observe_duration(&ETCD_DURATION_BUCKETS, duration);
        }
    }

    /// Updates `apiserver_storage_db_total_size_in_bytes`.
    #[inline]
    pub fn set_db_size_bytes(&self, bytes: i64) {
        self.db_total_size_in_bytes.set(bytes);
    }

    /// Updates `apiserver_storage_objects{resource=...}`.
    #[inline]
    pub fn set_object_count(&self, resource: &str, count: i64) {
        if let Some(g) = self.object_counts.get_or_register([resource], Gauge::new) {
            g.set(count);
        }
    }

    /// Records one slow HA Raft WAL persist batch (`fsync_ms` >= `SLOW_PERSIST_MS`).
    #[inline]
    pub fn observe_wal_slow_persist(&self, fsync_ms: u64) {
        self.wal_slow_persist_duration_seconds
            .observe_duration(&ETCD_DURATION_BUCKETS, Duration::from_millis(fsync_ms));
        self.wal_slow_persist_max_ms
            .set_max(i64::try_from(fsync_ms).unwrap_or(i64::MAX));
    }

    /// Resets resettable storage vectors (`etcd_request_duration_seconds`,
    /// `apiserver_storage_objects`). Scalar `db_total_size_in_bytes` is left
    /// untouched (upstream non-vec `metrics.Gauge` is not a `ResettableCollector`).
    pub fn reset(&self) {
        self.request_duration_seconds.reset_with(Histogram64::reset);
        self.object_counts.reset_with(Gauge::reset);
    }

    fn dropped_count(&self) -> u64 {
        self.request_duration_seconds.dropped_count() + self.object_counts.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.request_duration_seconds.is_empty() {
            let any_non_empty = self
                .request_duration_seconds
                .iter()
                .any(|(_, h)| !h.is_empty());
            if any_non_empty {
                w.write_header(
                    names::ETCD_REQUEST_DURATION_SECONDS,
                    "Etcd request latency in seconds for each operation and object type.",
                    MetricType::Histogram,
                )?;
                let ln = self.request_duration_seconds.label_names();
                for (vals, hist) in self.request_duration_seconds.iter() {
                    if !hist.is_empty() {
                        let snap = hist.snapshot();
                        let labels = [
                            (ln[0], vals[0].as_ref()),
                            (ln[1], vals[1].as_ref()),
                            (ln[2], vals[2].as_ref()),
                        ];
                        w.write_histogram_sample(
                            names::ETCD_REQUEST_DURATION_SECONDS,
                            &labels,
                            &ETCD_DURATION_BUCKETS,
                            &snap,
                        )?;
                    }
                }
            }
        }

        if !self.object_counts.is_empty() {
            w.write_header(
                names::APISERVER_STORAGE_OBJECTS,
                "Number of stored objects at the time of last check split by resource.",
                MetricType::Gauge,
            )?;
            for (vals, gauge) in self.object_counts.iter() {
                w.write_gauge_sample(
                    names::APISERVER_STORAGE_OBJECTS,
                    &[("resource", vals[0].as_ref())],
                    gauge.get(),
                )?;
            }
        }

        w.write_header(
            names::APISERVER_STORAGE_DB_TOTAL_SIZE_IN_BYTES,
            "Total size of the underlying storage database in bytes.",
            MetricType::Gauge,
        )?;
        w.write_gauge_sample(
            names::APISERVER_STORAGE_DB_TOTAL_SIZE_IN_BYTES,
            &[],
            self.db_total_size_in_bytes.get(),
        )?;

        w.write_header(
            names::APISERVER_STORAGE_SIZE_BYTES,
            "Size of the storage database file physically allocated in bytes.",
            MetricType::Gauge,
        )?;
        w.write_gauge_sample(
            names::APISERVER_STORAGE_SIZE_BYTES,
            &[("storage_cluster_id", "rustkube-local")],
            self.db_total_size_in_bytes.get(),
        )?;

        if let Some(snap) = self.wal_slow_persist_duration_seconds.snapshot() {
            w.write_header(
                names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_DURATION_SECONDS,
                "Duration in seconds of HA Raft WAL slow-persist drain_jobs batches (>= SLOW_PERSIST_MS; includes writes, fsyncs, and sidecar publish; slow batches only).",
                MetricType::Histogram,
            )?;
            w.write_histogram_sample(
                names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_DURATION_SECONDS,
                &[],
                &ETCD_DURATION_BUCKETS,
                &snap,
            )?;
            w.write_header(
                names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_MAX_MILLISECONDS,
                "Maximum observed HA Raft WAL slow-persist drain_jobs batch duration in milliseconds since startup.",
                MetricType::Gauge,
            )?;
            w.write_gauge_sample(
                names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_MAX_MILLISECONDS,
                &[],
                self.wal_slow_persist_max_ms.get(),
            )?;
        }
        Ok(())
    }
}

/// Canonical scheduler Prometheus metrics (`scheduler_*`).
#[derive(Debug)]
pub struct SchedulerMetrics {
    /// `scheduler_scheduling_algorithm_duration_seconds`.
    pub scheduling_algorithm_duration_seconds: Histogram64<15>,
    /// `scheduler_pod_scheduling_sli_duration_seconds{attempts}`.
    pub pod_scheduling_sli_duration_seconds: LabeledTable<Histogram64<20>, 1>,
    /// `scheduler_framework_extension_point_duration_seconds{extension_point,status,profile}`.
    pub framework_extension_point_duration_seconds: LabeledTable<Histogram64<12>, 3>,
    /// `scheduler_scheduling_attempt_duration_seconds{result,profile}`.
    pub scheduling_attempt_duration_seconds: LabeledTable<Histogram64<15>, 2>,
    /// `scheduler_schedule_attempts_total{result,profile}`.
    pub schedule_attempts_total: LabeledTable<Counter, 2>,
    /// `scheduler_pending_pods{queue}`.
    pub pending_pods: EnumGaugeTable<PendingQueue, 4>,
}

impl Default for SchedulerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl SchedulerMetrics {
    /// Creates a new scheduler metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scheduling_algorithm_duration_seconds: Histogram64::new(),
            pod_scheduling_sli_duration_seconds: LabeledTable::new(["attempts"], 15),
            framework_extension_point_duration_seconds: LabeledTable::new(
                ["extension_point", "status", "profile"],
                DEFAULT_SCHEDULER_SERIES,
            ),
            scheduling_attempt_duration_seconds: LabeledTable::new(
                ["result", "profile"],
                DEFAULT_SCHEDULER_SERIES,
            ),
            schedule_attempts_total: LabeledTable::new(
                ["result", "profile"],
                DEFAULT_SCHEDULER_SERIES,
            ),
            pending_pods: EnumGaugeTable::new(),
        }
    }

    /// Pre-registers a scheduling attempt counter series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_attempt_counter(
        &self,
        result: ScheduleResult,
        profile: &str,
    ) -> Option<SeriesId> {
        self.schedule_attempts_total
            .register([result.as_str(), profile], Counter::new)
    }

    /// Pre-registers a scheduling attempt duration series and returns its O(1) [`SeriesId`].
    #[must_use]
    pub fn register_attempt_duration(
        &self,
        result: ScheduleResult,
        profile: &str,
    ) -> Option<SeriesId> {
        self.scheduling_attempt_duration_seconds
            .register([result.as_str(), profile], Histogram64::new)
    }

    /// Increments a pre-registered scheduling attempt counter by [`SeriesId`] (O(1), zero-alloc).
    #[inline]
    pub fn inc_attempt_by_id(&self, id: SeriesId) {
        if let Some(c) = self.schedule_attempts_total.get_by_id(id) {
            c.inc();
        }
    }

    /// Observes a pre-registered scheduling attempt duration by [`SeriesId`] (O(1), zero-alloc).
    #[inline]
    pub fn observe_attempt_duration_by_id(&self, id: SeriesId, duration: Duration) {
        if let Some(h) = self.scheduling_attempt_duration_seconds.get_by_id(id) {
            h.observe_duration(&SCHEDULER_DURATION_BUCKETS, duration);
        }
    }

    /// Records a scheduling attempt outcome and duration for `profile` (e.g.,
    /// [`DEFAULT_SCHEDULER_PROFILE`]).
    #[inline]
    pub fn observe_attempt(&self, result: ScheduleResult, profile: &str, duration: Duration) {
        if let Some(c) = self
            .schedule_attempts_total
            .get_or_register([result.as_str(), profile], Counter::new)
        {
            c.inc();
        }
        if let Some(h) = self
            .scheduling_attempt_duration_seconds
            .get_or_register([result.as_str(), profile], Histogram64::new)
        {
            h.observe_duration(&SCHEDULER_DURATION_BUCKETS, duration);
        }
    }

    /// Records a completed algorithm run, including unsuccessful placement decisions.
    pub fn observe_algorithm(&self, duration: Duration) {
        self.scheduling_algorithm_duration_seconds
            .observe_duration(&SCHEDULER_DURATION_BUCKETS, duration);
    }

    /// Records queue-to-bind latency once per successfully scheduled pod.
    /// Upstream `getAttemptsLabel` groups all attempts from the 15th onward.
    pub fn observe_pod_sli(&self, attempts: u32, duration: Duration) {
        const ATTEMPTS: [&str; 14] = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14",
        ];
        let Some(index) = attempts.checked_sub(1) else {
            return;
        };
        let attempts = ATTEMPTS.get(index as usize).copied().unwrap_or("15+");
        if let Some(h) = self
            .pod_scheduling_sli_duration_seconds
            .get_or_register([attempts], Histogram64::new)
        {
            h.observe_duration(&SCHEDULER_POD_SLI_BUCKETS, duration);
        }
    }

    /// Records time in the Bind extension point, before any follow-up reconciliation.
    pub fn observe_bind(&self, profile: &str, success: bool, duration: Duration) {
        let status = if success { "Success" } else { "Error" };
        if let Some(h) = self
            .framework_extension_point_duration_seconds
            .get_or_register(["Bind", status, profile], Histogram64::new)
        {
            h.observe_duration(&SCHEDULER_EXTENSION_BUCKETS, duration);
        }
    }

    /// Returns the pending pods gauge for `queue`.
    #[inline]
    #[must_use]
    pub fn pending_pods(&self, queue: PendingQueue) -> &Gauge {
        self.pending_pods.get(queue)
    }

    /// Resets all resettable scheduler vectors to zero.
    pub fn reset(&self) {
        self.scheduling_algorithm_duration_seconds.reset();
        self.pod_scheduling_sli_duration_seconds
            .reset_with(Histogram64::reset);
        self.framework_extension_point_duration_seconds
            .reset_with(Histogram64::reset);
        self.scheduling_attempt_duration_seconds
            .reset_with(Histogram64::reset);
        self.schedule_attempts_total.reset_with(Counter::reset);
        self.pending_pods.reset();
    }

    fn dropped_count(&self) -> u64 {
        self.scheduling_attempt_duration_seconds.dropped_count()
            + self.pod_scheduling_sli_duration_seconds.dropped_count()
            + self
                .framework_extension_point_duration_seconds
                .dropped_count()
            + self.schedule_attempts_total.dropped_count()
    }

    fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        if !self.scheduling_algorithm_duration_seconds.is_empty() {
            let name = names::SCHEDULER_SCHEDULING_ALGORITHM_DURATION_SECONDS;
            w.write_header(
                name,
                "Scheduling algorithm latency in seconds.",
                MetricType::Histogram,
            )?;
            w.write_histogram_sample(
                name,
                &[],
                &SCHEDULER_DURATION_BUCKETS,
                &self.scheduling_algorithm_duration_seconds.snapshot(),
            )?;
        }
        encode_histograms(
            w,
            &self.pod_scheduling_sli_duration_seconds,
            names::SCHEDULER_POD_SCHEDULING_SLI_DURATION_SECONDS,
            "Latency in seconds from initial queue entry until successful binding, including retries.",
            &SCHEDULER_POD_SLI_BUCKETS,
        )?;
        encode_histograms(
            w,
            &self.framework_extension_point_duration_seconds,
            names::SCHEDULER_FRAMEWORK_EXTENSION_POINT_DURATION_SECONDS,
            "Latency in seconds for all plugins in a scheduler extension point.",
            &SCHEDULER_EXTENSION_BUCKETS,
        )?;
        encode_histograms(
            w,
            &self.scheduling_attempt_duration_seconds,
            names::SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS,
            "Scheduling attempt latency in seconds (scheduling algorithm + binding).",
            &SCHEDULER_DURATION_BUCKETS,
        )?;

        if !self.schedule_attempts_total.is_empty() {
            w.write_header(
                names::SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL,
                "Number of attempts to schedule pods, by the result and profile.",
                MetricType::Counter,
            )?;
            let ln = self.schedule_attempts_total.label_names();
            for (vals, counter) in self.schedule_attempts_total.iter() {
                let labels = [(ln[0], vals[0].as_ref()), (ln[1], vals[1].as_ref())];
                w.write_counter_sample(
                    names::SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL,
                    &labels,
                    counter.get(),
                )?;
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
    pub queue_duration_seconds: LabeledTable<Histogram64<15>, 1>,
    /// `workqueue_work_duration_seconds{name}`.
    pub work_duration_seconds: LabeledTable<Histogram64<15>, 1>,
}

impl Default for WorkqueueMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkqueueMetrics {
    /// Creates a new bounded workqueue metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub const fn new() -> Self {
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
            .register([name], Histogram64::new)?;
        let work_duration = self
            .work_duration_seconds
            .register([name], Histogram64::new)?;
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

    /// Resets all resettable workqueue vectors to zero.
    pub fn reset(&self) {
        self.depth.reset_with(Gauge::reset);
        self.adds_total.reset_with(Counter::reset);
        self.retries_total.reset_with(Counter::reset);
        self.queue_duration_seconds.reset_with(Histogram64::reset);
        self.work_duration_seconds.reset_with(Histogram64::reset);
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

mod kubelet_started;
mod pod_counts;

use pod_counts::PodCountGauges;
pub use pod_counts::{PodCounts, PodLifecycle};

/// Canonical kubelet Prometheus metrics (`kubelet_*`).
#[derive(Debug)]
pub struct KubeletMetrics {
    /// `kubelet_pleg_relist_duration_seconds` (inline 64-bit histogram, `DefBuckets`).
    pub pleg_relist_duration_seconds: Histogram64<11>,
    /// `kubelet_running_pods`.
    pub running_pods: Gauge,
    /// `kubelet_metrics_provider{provider}`: 1 = `cri`, 0 = `cadvisor`.
    pub metrics_from_cri: Gauge,
    /// `kubelet_{desired,active,mirror,working}_pods`.
    pod_counts: PodCountGauges,
    /// `kubelet_running_containers{container_state}`.
    pub running_containers: EnumGaugeTable<ContainerState, 4>,
    /// `kubelet_pod_start_duration_seconds` (inline 64-bit histogram, `0.5..3600`).
    pub pod_start_duration_seconds: Histogram64<25>,
    /// `kubelet_runtime_operations_total{operation_type}`.
    pub runtime_operations_total: LabeledTable<Counter, 1>,
    /// `kubelet_runtime_operations_errors_total{operation_type}`.
    pub runtime_operations_errors_total: LabeledTable<Counter, 1>,
    /// `kubelet_terminated_containers_total{container_type, exit_code, reason}`.
    pub terminated_containers_total: LabeledTable<Counter, 3>,
    /// `kubelet_started_pods_total`.
    pub started_pods_total: Counter,
    /// `kubelet_started_pods_errors_total`.
    pub started_pods_errors_total: Counter,
    /// `kubelet_started_user_namespaced_pods_total`.
    pub started_user_namespaced_pods_total: Counter,
    /// `kubelet_started_user_namespaced_pods_errors_total`.
    pub started_user_namespaced_pods_errors_total: Counter,
    /// `kubelet_started_containers_total{container_type}`.
    pub started_containers_total: LabeledTable<Counter, 1>,
    /// `kubelet_started_containers_errors_total{container_type, code}`.
    pub started_containers_errors_total: LabeledTable<Counter, 2>,
    /// `kubelet_pod_resources_endpoint_requests_total{server_api_version}`.
    pub pod_resources_endpoint_requests_total: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_requests_list{server_api_version}`.
    pub pod_resources_endpoint_requests_list: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_requests_get_allocatable{server_api_version}`.
    pub pod_resources_endpoint_requests_get_allocatable: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_requests_get{server_api_version}`.
    pub pod_resources_endpoint_requests_get: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_errors_list{server_api_version}`.
    pub pod_resources_endpoint_errors_list: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_errors_get_allocatable{server_api_version}`.
    pub pod_resources_endpoint_errors_get_allocatable: PodResourcesCounter,
    /// `kubelet_pod_resources_endpoint_errors_get{server_api_version}`.
    pub pod_resources_endpoint_errors_get: PodResourcesCounter,
}

impl Default for KubeletMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeletMetrics {
    /// Creates a new kubelet metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pleg_relist_duration_seconds: Histogram64::new(),
            running_pods: Gauge::new(),
            metrics_from_cri: Gauge::new(),
            pod_counts: PodCountGauges::new(),
            running_containers: EnumGaugeTable::new(),
            pod_start_duration_seconds: Histogram64::new(),
            runtime_operations_total: LabeledTable::new(
                ["operation_type"],
                DEFAULT_RUNTIME_OP_SERIES,
            ),
            runtime_operations_errors_total: LabeledTable::new(
                ["operation_type"],
                DEFAULT_RUNTIME_OP_SERIES,
            ),
            terminated_containers_total: LabeledTable::new(
                ["container_type", "exit_code", "reason"],
                256,
            ),
            started_pods_total: Counter::new(),
            started_pods_errors_total: Counter::new(),
            started_user_namespaced_pods_total: Counter::new(),
            started_user_namespaced_pods_errors_total: Counter::new(),
            started_containers_total: LabeledTable::new(["container_type"], 8),
            started_containers_errors_total: LabeledTable::new(["container_type", "code"], 64),
            pod_resources_endpoint_requests_total: EnumCounterTable::new(),
            pod_resources_endpoint_requests_list: EnumCounterTable::new(),
            pod_resources_endpoint_requests_get_allocatable: EnumCounterTable::new(),
            pod_resources_endpoint_requests_get: EnumCounterTable::new(),
            pod_resources_endpoint_errors_list: EnumCounterTable::new(),
            pod_resources_endpoint_errors_get_allocatable: EnumCounterTable::new(),
            pod_resources_endpoint_errors_get: EnumCounterTable::new(),
        }
    }

    /// Publishes the pod counts of one pass over the kubelet's workers.
    pub fn set_pod_counts(&self, counts: &PodCounts) {
        self.pod_counts.set(counts);
    }

    /// Observes a PLEG relist duration (inline `Histogram64`, 0 allocations even on 1st call).
    #[inline]
    pub fn observe_pleg_relist(&self, duration: Duration) {
        self.pleg_relist_duration_seconds
            .observe_duration(&KUBELET_PLEG_RELIST_BUCKETS, duration);
    }

    /// Observes a pod startup duration (inline `Histogram64`, 0 allocations even on 1st call).
    #[inline]
    pub fn observe_pod_start(&self, duration: Duration) {
        self.pod_start_duration_seconds
            .observe_duration(&KUBELET_POD_START_BUCKETS, duration);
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

    /// Increments `kubelet_terminated_containers_total{container_type, exit_code, reason}`.
    #[inline]
    pub fn inc_terminated_container(&self, container_type: &str, exit_code: &str, reason: &str) {
        if let Some(c) = self
            .terminated_containers_total
            .get_or_register([container_type, exit_code, reason], Counter::new)
        {
            c.inc();
        }
    }

    /// Resets resettable kubelet counters, histograms, and labeled gauges.
    /// Scalar `running_pods` (and `started_*pods*`) is left untouched (upstream non-vec `metrics.Gauge`
    /// is not a `ResettableCollector`).
    pub fn reset(&self) {
        self.pleg_relist_duration_seconds.reset();
        self.running_containers.reset();
        self.pod_start_duration_seconds.reset();
        self.runtime_operations_total.reset_with(Counter::reset);
        self.runtime_operations_errors_total
            .reset_with(Counter::reset);
        self.terminated_containers_total.reset_with(Counter::reset);
        self.started_containers_total.reset_with(Counter::reset);
        self.started_containers_errors_total
            .reset_with(Counter::reset);
        self.pod_resources_endpoint_requests_total.reset();
        self.pod_resources_endpoint_requests_list.reset();
        self.pod_resources_endpoint_requests_get_allocatable.reset();
        self.pod_resources_endpoint_requests_get.reset();
        self.pod_resources_endpoint_errors_list.reset();
        self.pod_resources_endpoint_errors_get_allocatable.reset();
        self.pod_resources_endpoint_errors_get.reset();
    }

    fn dropped_count(&self) -> u64 {
        self.runtime_operations_total.dropped_count()
            + self.runtime_operations_errors_total.dropped_count()
            + self.terminated_containers_total.dropped_count()
            + self.started_containers_total.dropped_count()
            + self.started_containers_errors_total.dropped_count()
    }

    /// Encodes the kubelet metrics family into `w`.
    pub fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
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
                &KUBELET_PLEG_RELIST_BUCKETS,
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
            names::KUBELET_METRICS_PROVIDER,
            "Where pod and container metrics come from: cadvisor (read by the kubelet) or cri.",
            MetricType::Gauge,
        )?;
        let provider = match self.metrics_from_cri.get() {
            0 => "cadvisor",
            _ => "cri",
        };
        w.write_gauge_sample(
            names::KUBELET_METRICS_PROVIDER,
            &[("provider", provider)],
            1,
        )?;
        self.pod_counts.encode(w)?;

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
                &KUBELET_POD_START_BUCKETS,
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

        if !self.terminated_containers_total.is_empty() {
            w.write_header(
                names::KUBELET_TERMINATED_CONTAINERS_TOTAL,
                "Cumulative number of container terminations.",
                MetricType::Counter,
            )?;
            for (vals, c) in self.terminated_containers_total.iter() {
                w.write_counter_sample(
                    names::KUBELET_TERMINATED_CONTAINERS_TOTAL,
                    &[
                        ("container_type", vals[0].as_ref()),
                        ("exit_code", vals[1].as_ref()),
                        ("reason", vals[2].as_ref()),
                    ],
                    c.get(),
                )?;
            }
        }

        self.encode_started(w)?;
        self.encode_pod_resources(w)
    }

    fn pod_resources_counter_rows(
        &self,
    ) -> [(&'static str, &'static str, &PodResourcesCounter); 7] {
        [
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_TOTAL,
                "Cumulative number of requests to the podresources endpoint.",
                &self.pod_resources_endpoint_requests_total,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_LIST,
                "Cumulative number of List requests to the podresources endpoint.",
                &self.pod_resources_endpoint_requests_list,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_GET_ALLOCATABLE,
                "Cumulative number of GetAllocatableResources requests to the podresources endpoint.",
                &self.pod_resources_endpoint_requests_get_allocatable,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_REQUESTS_GET,
                "Cumulative number of Get requests to the podresources endpoint.",
                &self.pod_resources_endpoint_requests_get,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_LIST,
                "Cumulative number of List errors on the podresources endpoint.",
                &self.pod_resources_endpoint_errors_list,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_GET_ALLOCATABLE,
                "Cumulative number of GetAllocatableResources errors on the podresources endpoint.",
                &self.pod_resources_endpoint_errors_get_allocatable,
            ),
            (
                names::KUBELET_POD_RESOURCES_ENDPOINT_ERRORS_GET,
                "Cumulative number of Get errors on the podresources endpoint.",
                &self.pod_resources_endpoint_errors_get,
            ),
        ]
    }

    /// Emits each `kubelet_pod_resources_endpoint_*` family that has a non-zero
    /// sample, one `{server_api_version="v1"|"v1alpha1"}` sample per touched
    /// version (upstream `CounterVec` only exposes observed label values).
    fn encode_pod_resources<S: FlushSink>(
        &self,
        w: &mut MetricWriter<'_, S>,
    ) -> Result<(), S::Error> {
        for (name, help, table) in self.pod_resources_counter_rows() {
            if table.iter().all(|(_, c)| c.get() == 0) {
                continue;
            }
            w.write_header(name, help, MetricType::Counter)?;
            for (version, c) in table.iter() {
                let val = c.get();
                if val > 0 {
                    w.write_counter_sample(name, &[("server_api_version", version.as_str())], val)?;
                }
            }
        }
        Ok(())
    }
}

/// Canonical service proxy Prometheus metrics (`kubeproxy_*`).
#[derive(Debug)]
pub struct ProxyMetrics {
    /// `kubeproxy_sync_proxy_rules_duration_seconds` (`0.001..16.384`).
    pub sync_proxy_rules_duration_seconds: Histogram64<15>,
    /// `kubeproxy_network_programming_duration_seconds` (`0.001..16.384`).
    pub network_programming_duration_seconds: Histogram64<15>,
    /// `rustkube_network_policy_sync_duration_seconds` (`0.001..16.384`): native
    /// NetworkPolicy latency from an observed change to the kernel holding it
    /// (debounce and retries included).
    pub network_policy_sync_duration_seconds: Histogram64<15>,
    /// `rustkube_network_policy_program_duration_seconds` (`0.001..16.384`):
    /// one full generation programmed into the kernel (policy changes and the
    /// periodic drift-repair resync alike), the per-node cost at scale.
    pub network_policy_program_duration_seconds: Histogram64<15>,
    /// `rustkube_network_policy_degraded`: `1` while the last native sync failed
    /// (the previous generation keeps enforcing), `0` after a success, `-1` (not
    /// exported) until the native enforcer runs.
    pub network_policy_degraded: Gauge,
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
            sync_proxy_rules_duration_seconds: Histogram64::new(),
            network_programming_duration_seconds: Histogram64::new(),
            network_policy_sync_duration_seconds: Histogram64::new(),
            network_policy_program_duration_seconds: Histogram64::new(),
            network_policy_degraded: Gauge::with_value(-1),
        }
    }

    /// Observes native NetworkPolicy change-to-kernel latency.
    #[inline]
    pub fn observe_network_policy_sync(&self, duration: Duration) {
        self.network_policy_sync_duration_seconds
            .observe_duration(&PROXY_DURATION_BUCKETS, duration);
    }

    /// Observes one full native NetworkPolicy kernel program.
    #[inline]
    pub fn observe_network_policy_program(&self, duration: Duration) {
        self.network_policy_program_duration_seconds
            .observe_duration(&PROXY_DURATION_BUCKETS, duration);
    }

    /// Records whether the native NetworkPolicy enforcer is degraded.
    #[inline]
    pub fn set_network_policy_degraded(&self, degraded: bool) {
        self.network_policy_degraded.set(i64::from(degraded));
    }

    /// Observes proxy rule sync duration.
    #[inline]
    pub fn observe_sync_rules(&self, duration: Duration) {
        self.sync_proxy_rules_duration_seconds
            .observe_duration(&PROXY_DURATION_BUCKETS, duration);
    }

    /// Observes end-to-end network programming duration.
    #[inline]
    pub fn observe_network_programming(&self, duration: Duration) {
        self.network_programming_duration_seconds
            .observe_duration(&PROXY_DURATION_BUCKETS, duration);
    }

    /// Resets all resettable proxy histograms to zero.
    pub fn reset(&self) {
        self.sync_proxy_rules_duration_seconds.reset();
        self.network_programming_duration_seconds.reset();
        self.network_policy_sync_duration_seconds.reset();
        self.network_policy_program_duration_seconds.reset();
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
                &PROXY_DURATION_BUCKETS,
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
                &PROXY_DURATION_BUCKETS,
                &snap,
            )?;
        }
        if !self.network_policy_sync_duration_seconds.is_empty() {
            w.write_header(
                names::RUSTKUBE_NETWORK_POLICY_SYNC_DURATION_SECONDS,
                "Native NetworkPolicy latency from an observed change to the kernel holding it, in seconds.",
                MetricType::Histogram,
            )?;
            let snap = self.network_policy_sync_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::RUSTKUBE_NETWORK_POLICY_SYNC_DURATION_SECONDS,
                &[],
                &PROXY_DURATION_BUCKETS,
                &snap,
            )?;
        }
        if !self.network_policy_program_duration_seconds.is_empty() {
            w.write_header(
                names::RUSTKUBE_NETWORK_POLICY_PROGRAM_DURATION_SECONDS,
                "Native NetworkPolicy full kernel program duration (changes and drift-repair resyncs), in seconds.",
                MetricType::Histogram,
            )?;
            let snap = self.network_policy_program_duration_seconds.snapshot();
            w.write_histogram_sample(
                names::RUSTKUBE_NETWORK_POLICY_PROGRAM_DURATION_SECONDS,
                &[],
                &PROXY_DURATION_BUCKETS,
                &snap,
            )?;
        }
        let degraded = self.network_policy_degraded.get();
        if degraded >= 0 {
            w.write_header(
                names::RUSTKUBE_NETWORK_POLICY_DEGRADED,
                "1 while the last native NetworkPolicy sync failed (the previous rules keep enforcing).",
                MetricType::Gauge,
            )?;
            w.write_gauge_sample(names::RUSTKUBE_NETWORK_POLICY_DEGRADED, &[], degraded)?;
        }
        Ok(())
    }
}

/// RustKube-specific internal efficiency and self-telemetry metrics (`rustkube_*`).
#[derive(Debug)]
pub struct RustKubeMetrics {
    /// `rustkube_memory_bytes{subsystem}`.
    pub memory_bytes: EnumGaugeTable<Subsystem, 9>,
    /// `rustkube_mvcc_ring_forced_evictions_total`.
    pub mvcc_ring_forced_evictions: Counter,
    /// `rustkube_mvcc_lease_capacity_evictions_total`.
    pub mvcc_lease_capacity_evictions: Counter,
    /// `rustkube_x509_conn_cache_hits_total`.
    pub x509_conn_cache_hits: Counter,
    /// `rustkube_x509_conn_cache_misses_total`.
    pub x509_conn_cache_misses: Counter,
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
            mvcc_ring_forced_evictions: Counter::new(),
            mvcc_lease_capacity_evictions: Counter::new(),
            x509_conn_cache_hits: Counter::new(),
            x509_conn_cache_misses: Counter::new(),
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

    /// Resets labeled RustKube self-telemetry gauges to zero.
    pub fn reset(&self) {
        self.memory_bytes.reset();
        self.mvcc_ring_forced_evictions.reset();
        self.mvcc_lease_capacity_evictions.reset();
        self.x509_conn_cache_hits.reset();
        self.x509_conn_cache_misses.reset();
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
        for (name, help, c) in [
            (
                names::RUSTKUBE_MVCC_RING_FORCED_EVICTIONS_TOTAL,
                "MVCC history revisions evicted before the minimum age by the hard history budget.",
                &self.mvcc_ring_forced_evictions,
            ),
            (
                names::RUSTKUBE_MVCC_LEASE_CAPACITY_EVICTIONS_TOTAL,
                "MVCC list continue leases evicted at the lease capacity.",
                &self.mvcc_lease_capacity_evictions,
            ),
            (
                names::RUSTKUBE_X509_CONN_CACHE_HITS_TOTAL,
                "Client-certificate requests served from the connection's X.509 authentication memo.",
                &self.x509_conn_cache_hits,
            ),
            (
                names::RUSTKUBE_X509_CONN_CACHE_MISSES_TOTAL,
                "Client-certificate requests that ran full chain verification (X.509 memo miss).",
                &self.x509_conn_cache_misses,
            ),
        ] {
            w.write_header(name, help, MetricType::Counter)?;
            w.write_counter_sample(name, &[], c.get())?;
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
    pub(crate) storage: OnceLock<Box<crate::storage::StorageMetrics>>,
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
            storage: OnceLock::new(),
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

    /// Encodes the kubelet metrics group (used by the kubelet `/metrics` endpoint).
    ///
    /// # Errors
    /// Propagates the writer's error.
    pub fn encode_kubelet<S: FlushSink>(
        &self,
        w: &mut MetricWriter<'_, S>,
    ) -> Result<(), S::Error> {
        self.kubelet().encode(w)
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

    /// Accesses (lazily initializing) the storage controller metrics group.
    #[inline]
    #[must_use]
    pub fn storage(&self) -> &crate::storage::StorageMetrics {
        self.storage
            .get_or_init(|| Box::new(crate::storage::StorageMetrics::new()))
    }

    /// Resets all resettable counters, histograms, and labeled gauge vectors
    /// across already-initialized subsystems without allocating or forcing lazy
    /// initialization of unused subsystems (upstream
    /// `staging/src/k8s.io/component-base/metrics/http.go:81` /
    /// `legacyregistry.Reset()`). Scalar non-vec gauges (`db_total_size_in_bytes`,
    /// `running_pods`) are left untouched, matching upstream's `ResettableCollector`
    /// boundary.
    pub fn reset(&self) {
        if let Some(a) = self.apiserver.get() {
            a.reset();
        }
        if let Some(e) = self.etcd.get() {
            e.reset();
        }
        if let Some(s) = self.scheduler.get() {
            s.reset();
        }
        if let Some(w) = self.workqueue.get() {
            w.reset();
        }
        if let Some(k) = self.kubelet.get() {
            k.reset();
        }
        if let Some(p) = self.proxy.get() {
            p.reset();
        }
        if let Some(r) = self.rustkube.get() {
            r.reset();
        }
        if let Some(s) = self.storage.get() {
            s.reset();
        }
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
        if let Some(s) = self.scheduler.get() {
            total += s.dropped_count();
        }
        if let Some(w) = self.workqueue.get() {
            total += w.dropped_count();
        }
        if let Some(k) = self.kubelet.get() {
            total += k.dropped_count();
        }
        if let Some(s) = self.storage.get() {
            total += crate::storage::dropped_count(s);
        }
        total
    }

    /// Encodes all initialized subsystems into `writer` without heap allocation.
    pub fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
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
        if let Some(s) = self.storage.get() {
            s.encode(w)?;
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

#[cfg(test)]
#[path = "k8s_tests.rs"]
mod tests;
