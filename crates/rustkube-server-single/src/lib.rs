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
//! The upgrade-aware connect subresources — `kubectl logs`, `exec`,
//! `attach`, `port-forward` and `pods|services|nodes/proxy` — are served the
//! upstream way: the HTTPS API authorizes the exact subresource verb and
//! relays to the node's kubelet HTTPS endpoint (`rk-kubelet-streaming`,
//! started with the kubelet, serving certificate verified against the
//! cluster CA) or the proxied backend (`node_proxy` module docs).
//!
//! Every `Loopback` write — from bootstrap (`system:rk-bootstrap`), RBAC syncer
//! (`system:rk-rbac-syncer`), controllers (upstream's `kube-system`
//! ServiceAccounts `node-controller`, `service-account-controller`, ...), scheduler
//! (`system:kube-scheduler`), and kubelet (`system:node:<node-name>`) — passes
//! through the full apiserver authz, admission, validation, and audit pipeline
//! with zero `system:masters` bypass.

#![recursion_limit = "256"]
#![deny(unsafe_code)]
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
pub mod admission_sync;
mod agent_join;
mod apiserver_leases;
pub mod audit;
pub mod audit_policy;
pub mod authz;
pub mod bootstrap;
mod cadvisor_collect;
#[cfg(any(feature = "cri", feature = "cri-server"))]
mod cadvisor_cri;
pub mod cli;
mod component_metrics;
pub mod config;
pub mod config_file;
pub mod control_plane_pods;
pub mod control_plane_rbac;
pub mod controllers;
mod coredns;
#[cfg(feature = "cri")]
pub mod cri;
pub mod csi;
mod csi_gate;
mod csi_gate_alias;
pub mod csi_node_sync;
pub mod csi_provisioner;
pub mod default_cni;
pub mod diagnose;
pub mod dns;
pub mod entry;
pub mod error;
pub use rustkube_server_podnet::forward_accept;
pub mod ha_server;
pub mod ha_voter;
pub mod heap_trim;
pub mod history;
pub mod host_shutdown;
mod hpa_metrics;
mod https;
#[cfg(target_os = "linux")]
mod idle_code;
pub mod iptables_hint;
pub mod kube_proxy_urls;
pub mod kubelet_configz;
pub mod kubelet_env;
pub mod kubelet_healthz;
pub mod kubelet_readonly;
pub mod kubelet_volume_metrics;
pub mod lb;
mod lease_fence;
pub use rustkube_server_base::log;
mod read_barrier;
// Split into its own crate (compiles in parallel with rk-apiserver);
// `crate::managed_rt::…` paths stay valid.
#[cfg(unix)]
pub use rustkube_server_managed_rt as managed_rt;
pub mod memory_profile;
mod metrics_proto;
mod mvcc_compactor;
pub mod mvcc_stats;
#[cfg(target_os = "linux")]
pub mod netpol_addon;
pub mod netpol_gate;
pub mod node_config;
pub mod node_graph;
pub mod node_ipam;
pub mod node_metrics;
pub mod node_network;
mod node_proxy;
pub mod node_role;
mod snapshot_scheduler;
// Split into its own crate so it compiles in parallel with rk-apiserver;
// `crate::node_stream::…` paths stay valid.
use rustkube_server_node_stream as node_stream;
pub mod pki;
pub mod pod_cidr_migration;
pub use rustkube_server_podnet::pod_masq;
pub mod pod_overlay;
#[cfg(unix)]
pub mod proxy_owner;
pub mod rbac_migration;
pub mod redact;
pub mod reseal;
mod restore_gate;
pub use restore_gate::IMPORT_PENDING_FILE;
pub mod external_auth;
pub mod rlimit;
mod scrape;
pub mod server;
pub mod storage_protection;
pub mod store;
pub mod store_repair;
mod vap_schema;
pub mod volume_controllers;
pub mod webhook_auth;
mod webhook_kubeconfig;

pub use crate::snapshot_scheduler::{DEFAULT_SNAPSHOT_RETENTION, SnapshotScheduleConfig};
#[cfg(target_os = "linux")]
pub use addons::{describe_socket_lb_wiring, proxy_controller_config};
pub use audit::{
    AuditAccessReview, AuditCompletion, AuditDecision, AuditRecord, AuditSink, AuditingAuthorizer,
    AuditingLoopback,
};
#[cfg(feature = "cri")]
pub use cadvisor_cri::{CriMetricsFetch, cri_cadvisor_source};
#[cfg(any(feature = "cri", feature = "cri-server"))]
pub use cadvisor_cri::{runtime_cadvisor_descriptors, runtime_cadvisor_families};
#[cfg(feature = "cri")]
pub use config::DEFAULT_CRI_STAGING_ROOT;
pub use config::{
    APISERVER_SERVICE_RANGE, AgentJoin, CniSettings, DEFAULT_BIND_ADDR, DEFAULT_CNI_BIN_DIR,
    DEFAULT_CNI_CONF_DIR, DEFAULT_COMPACTION_INTERVAL, DEFAULT_COMPACTION_RETENTION,
    DEFAULT_DATA_DIR, DEFAULT_EVENT_TTL, DEFAULT_HA_LEASE_DURATION, DEFAULT_HA_RENEW_DEADLINE,
    DEFAULT_HA_RETRY_PERIOD, DEFAULT_HEALTHZ_PORT, DEFAULT_KUBELET_CERT_TTL,
    DEFAULT_METRICS_BIND_ADDR, DEFAULT_NODE_NAME, DEFAULT_POD_CIDR, DEFAULT_READ_ONLY_PORT,
    DEFAULT_RT_CGROUP_PARENT, DEFAULT_RUNTIME_SOCKET, DEFAULT_SERVICE_CIDR,
    DEFAULT_STARTUP_TIMEOUT, HaClusterConfig, Ipv4Cidr, MAX_EVENT_TTL, ManagedRuntime,
    MemoryProfile, RuntimeMode, ServerConfig, StorageMode, WalSync, WalTuning,
};
pub use dns::{DnsMode, EndpointSliceObj, build_catalog};
#[cfg(unix)]
pub use dns::{InProcessDnsHandle, start_in_process_dns};
pub use error::{ErrorCode, ErrorKind, ServerError};
pub use ha_server::{CONTROLLER_MANAGER_LEASE_NAME, SCHEDULER_LEASE_NAME};
pub use ha_voter::{HaVoter, HaVoterConfig};
pub use kubelet_env::{
    NodeClient, NodeImageService, NodeKubeletEnv, NodePodNetwork, NodePodRuntime,
    NodeVolumeManager, UnifiedKubeletEnv,
};
#[cfg(target_os = "linux")]
pub use kubelet_env::{NodeNftBackend, open_node_netlink_proxy};
pub use node_proxy::{NodeKubeletSources, node_kubelet_server, node_readonly_sources};
pub use node_stream::NodeRuntime;
pub use pki::ClusterPki;
pub use rk_apiserver::{CompactionConfig, CompactionStats};
#[cfg(all(feature = "cri", feature = "single-node-server"))]
pub use server::CriKubeletEnv;
pub use server::{
    ControlPlaneLoopback, ControlPlaneServer, FakeKubeletHandles, ServerHandle,
    build_rt_volume_manager,
};
pub use server::{ControllerStarter, register_controller_starter};
#[cfg(feature = "single-node-server")]
pub use server::{FakeKubeletEnv, RtKubeletEnv, SingleNodeLoopback, SingleNodeServer};
pub use store::{ControlPlaneStore, HaStoreHandle, KmsConfig, ServerStore};
pub use store_repair::{DeleteKeyOutcome, StoreDeleteKeyConfig};
