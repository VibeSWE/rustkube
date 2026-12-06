//! # `rustkube-server-single` — Tier-3 single-node RustKube server
//!
//! Wires `rk-apiserver` (backed by durable `rk-raft-store` or ephemeral
//! in-memory storage), persistent ECDSA P-256 PKI + atomic `admin.kubeconfig`,
//! full `AuthenticatorChain` (mTLS X.509 + SA JWT + bootstrap tokens +
//! configurable `system:anonymous`), live `rk-authz` RBAC + node-scoped `AuthorizerChain`, compiled-in
//! `rk-admission` plugins, complete request-outcome in-process audit sink,
//! idempotent cluster bootstrap, `rk-scheduler`, and `rk-kubelet` inside one
//! process over the authenticated `RkClient` `AuditingLoopback` transport.
//!
//! Every `Loopback` write — from bootstrap (`system:rk-bootstrap`), RBAC syncer
//! (`system:rk-rbac-syncer`), controllers (`system:controller:node-controller`,
//! `system:controller:serviceaccount-controller`), scheduler
//! (`system:kube-scheduler`), and kubelet (`system:node:<node-name>`) — passes
//! through the full apiserver authz, admission, validation, and audit pipeline
//! with zero `system:masters` bypass.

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

mod addons;
pub mod audit;
pub mod authz;
pub mod bootstrap;
pub mod cli;
pub mod config;
pub mod controllers;
#[cfg(feature = "cri")]
pub mod cri;
pub mod csi;
pub mod error;
mod https;
#[cfg(unix)]
pub mod managed_rt;
pub mod node_graph;
pub mod pki;
#[cfg(target_os = "linux")]
mod proxy_owner;
pub mod server;

pub use audit::{
    AuditCompletion, AuditDecision, AuditRecord, AuditSink, AuditingAuthorizer, AuditingLoopback,
};
#[cfg(feature = "cri")]
pub use config::DEFAULT_CRI_STAGING_ROOT;
pub use config::{
    APISERVER_SERVICE_RANGE, AgentJoin, CniSettings, DEFAULT_BIND_ADDR, DEFAULT_CNI_BIN_DIR,
    DEFAULT_CNI_CONF_DIR, DEFAULT_DATA_DIR, DEFAULT_KUBELET_CERT_TTL, DEFAULT_METRICS_BIND_ADDR,
    DEFAULT_NODE_NAME, DEFAULT_POD_CIDR, DEFAULT_RT_CGROUP_PARENT, DEFAULT_RUNTIME_SOCKET,
    DEFAULT_SERVICE_CIDR, DEFAULT_STARTUP_TIMEOUT, Ipv4Cidr, ManagedRuntime, RuntimeMode,
    ServerConfig, StorageMode, WalSync, WalTuning,
};
pub use error::{ErrorKind, ServerError};
pub use pki::ClusterPki;
#[cfg(feature = "cri")]
pub use server::CriKubeletEnv;
pub use server::{
    FakeKubeletEnv, FakeKubeletHandles, RtKubeletEnv, ServerHandle, SingleNodeLoopback,
    SingleNodeServer, build_rt_volume_manager,
};
