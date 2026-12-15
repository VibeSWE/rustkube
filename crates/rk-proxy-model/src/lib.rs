//! # `rk-proxy-model` — Pure, Zero-I/O, Zero-Async Service Proxy Model & Incremental Diff Engine
//!
//! Tier-1 pure state compiler and incremental diff engine for `rk-proxy`:
//!
//! * **Full Phase-1 Kubernetes Service semantics:** `ClusterIP` (IPv4/IPv6 dual-stack),
//!   `NodePort`, `LoadBalancer` (`status.loadBalancer.ingress`, `loadBalancerSourceRanges`,
//!   `allocateLoadBalancerNodePorts`), `externalIPs`, headless (`clusterIP: None`) &
//!   `ExternalName` skipping, `externalTrafficPolicy: Local | Cluster`,
//!   `internalTrafficPolicy: Local | Cluster`, KEP-1669 `terminating` + `serving` fallback,
//!   KEP-2433 `forZones` topology hints, `sessionAffinity: ClientIP` timeout maps,
//!   `TCP`/`UDP`/`SCTP`, named & numeric `targetPort`, `appProtocol`, and port validation.
//! * **Tailscale coexistence invariants:** `tailscale0` CGNAT (`100.64.0.0/10` +
//!   `fd7a:115c:a1e0::/48`) exclusion and compile-time `fwmark` bit-disjointness
//!   (`0x0000_4000` vs Tailscale's `0x00ff_0000`).
//! * **Deterministic incremental diff engine:** [`diff`] computes minimal per-ServicePort,
//!   per-endpoint, per-dispatch-key, and per-hairpin deltas without touching unrelated services.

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

pub mod compile;
pub mod config;
pub mod diff;
pub mod error;
pub mod types;

pub use compile::{DirtyServiceInput, LABEL_SERVICE_NAME, ProxyStateUndo};
pub use config::{
    DEFAULT_NODE_PORT_MAX, DEFAULT_NODE_PORT_MIN, DEFAULT_TAILSCALE_IFACE,
    DEFAULT_TAILSCALE_MSS_V4, DEFAULT_TAILSCALE_MSS_V6, IpCidr, Ipv4Cidr, Ipv6Cidr, ProxyConfig,
    RUSTKUBE_MASQ_MARK, RUSTKUBE_MASQ_MASK, TAILSCALE_RESERVED_MASK, TailscaleConfig,
    validate_host_port, validate_port,
};
pub use diff::{DispatchChange, LogicalNftState, ProxyDiff, ServiceUpdate, diff};
pub use error::{ModelError, ModelErrorKind};
pub use types::{
    BackendEndpoint, DEFAULT_CLIENT_IP_TIMEOUT_SECONDS, DispatchKey, DispatchTarget, IpFamily,
    MAX_CLIENT_IP_TIMEOUT_SECONDS, Protocol, ProxyState, ServicePortId, ServicePortRule,
    SessionAffinity, TrafficClass, TrafficPolicy, UdpSliceDigest,
};
