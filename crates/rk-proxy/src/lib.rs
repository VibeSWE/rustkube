//! # `rk-proxy` — Tier-2 Informer-Driven Kubernetes Service Proxy Controller
//!
//! Watches `v1/Service` and `discovery.k8s.io/v1/EndpointSlice` via
//! [`rk_informer::SharedInformerFactory`], coalesces update bursts with a
//! bounded debounce window, computes minimal incremental [`rk_proxy_model::ProxyDiff`]s,
//! and atomically programs `inet rustkube_proxy` through [`rk_proxy_nft::NftBackend`]
//! (automatically recovering via full resync if the kernel reports `ENOENT`/`EEXIST`).
//!
//! [`ProxyMode::Hybrid`] additionally layers the [`rk_proxy_ebpf`] cgroup
//! socket-LB fast path on the always-complete nftables dataplane, falling
//! back to nftables-only whenever BPF cannot be loaded or kept in sync.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod bridge_nf;
pub mod controller;
pub mod error;
pub mod healthcheck;
pub mod localhost_nodeport;
pub mod mode;
pub mod netpol;
pub mod resources;
pub mod stats;

pub use rk_netpol;
pub use rk_netpol_nft;
pub use rk_proxy_ebpf;
pub use rk_proxy_model;
pub use rk_proxy_nft;

pub use controller::{
    DEFAULT_MAX_SYNC_DELAY, DEFAULT_MIN_SYNC_PERIOD, DEFAULT_RETRY_BASE_DELAY,
    DEFAULT_RETRY_MAX_DELAY, DEFAULT_SUBSCRIPTION_CAPACITY, ProxyController, ProxyControllerConfig,
    ProxyHandle, ProxyRunOutcome,
};
pub use error::{ProxyError, ProxyErrorKind};
pub use healthcheck::{
    HealthCheckServerManager, ServiceHealthTarget, collect_health_targets,
    format_health_http_response,
};
pub use localhost_nodeport::{LocalhostNodePortProxy, LocalhostTarget, collect_localhost_targets};
pub use mode::ProxyMode;
pub use netpol::{
    NetpolController, NetpolControllerConfig, NetpolHandle, NetpolStatsSnapshot, NetworkPolicyMode,
};
pub use resources::{
    EndpointSliceResource, NamespaceResource, NetworkPolicyResource, NodeResource, PodResource,
    ServiceResource,
};
pub use stats::ProxyStatsSnapshot;
