//! # `rk-metrics-api` — built-in `metrics.k8s.io/v1beta1` engine (Tier 1)
//!
//! The in-process replacement for metrics-server's data path: on-demand
//! cgroup v2 node / pod usage aggregated in memory and rendered as
//! `NodeMetrics` / `PodMetrics`. `rk-apiserver` serves it under
//! `/apis/metrics.k8s.io/v1beta1` (`ApiPipeline::with_metrics_api`), through
//! its authentication, RBAC, APF, discovery and OpenAPI, and yields the
//! group-version to a user `APIService` (e.g. a real metrics-server).
//!
//! * [`prom`] — bounded parser of the kubelet `/metrics/resource`
//!   exposition (the format `rk-kubelet-streaming` serves from cgroup v2
//!   `cpu.stat` `usage_usec`, `memory.current − inactive_file`, and at the
//!   cgroup v2 root the root `memory.stat` `anon + file − inactive_file` —
//!   cAdvisor's working set).
//! * [`source`] — the per-node [`MetricsSource`] trait: [`TextSource`]
//!   (in-process: a closure rendering the exposition, e.g. the local
//!   kubelet's `stats::encode`) and [`KubeletHttpsSource`] (remote kubelets
//!   over HTTPS / mTLS); [`Clock`] for deterministic tests.
//! * [`store`] — the two-sample store: CPU rate = `Δusage / Δt` in `u128`
//!   nanocores, restart / counter-reset safe, staleness-bounded, per-pod
//!   scrape completeness, truncated scrapes rejected, clock-skew guarded.
//! * [`api`] — [`MetricsApi`]: single-flight, cached, non-blocking
//!   background refreshes with bounded scrape concurrency, per-node
//!   incremental ingestion, a documented cold-start policy and bounded
//!   memory.
//! * [`select`] — `labelSelector` / `fieldSelector` semantics of
//!   metrics-server and label enrichment from node / pod objects.
//! * [`wire`] — upstream JSON types, `Table`s, `PartialObjectMetadata`,
//!   OpenAPI schemas; [`format`] — canonical quantities, Go durations,
//!   RFC 3339.
//!
//! Nothing is ever persisted: metrics requests perform zero storage (WAL)
//! writes by construction.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]

pub mod api;
pub mod error;
pub mod format;
pub mod https;
pub mod prom;
pub mod select;
pub mod source;
pub mod store;
pub mod wire;

pub use api::{ColdStart, MAX_CONCURRENT_SCRAPES, MetricsApi, MetricsConfig, Want};
pub use error::{Error, ErrorKind, Result};
pub use https::KubeletHttpsSource;
pub use prom::{ParseLimits, ResourceSample, parse_resource_metrics};
pub use select::{Labeled, ObjectInfo, Selector};
pub use source::{
    BoxFuture, Clock, ManualClock, MetricsSource, ScrapePermit, SystemClock, TextSource,
};
pub use store::{ContainerUsage, MAX_FORWARD_SKEW, NodeUsage, PodUsage, Usage};
