//! # `rk-etcd-shim` — Thin etcd v3 gRPC front end over any [`rk_store_api::KvStore`]
//!
//! Exposes wire-accurate `etcdserverpb` (`KV`, `Watch`, `Lease`, `Maintenance`,
//! `Cluster`) and `mvccpb` gRPC services plus HTTP `/health` and `/version`
//! endpoints over any [`KvStore`] implementation (defaulting to
//! [`rk_mvcc_cacher::MvccCacher`] in the standalone binary), allowing unmodified
//! upstream `kube-apiserver` and Go storage conformance suites to drive RustKube
//! storage directly.
//!
//! Isolated outside the core RustKube daemon so ADR-020's `tonic`/`prost` ban on
//! core crates remains intact (`cargo xtask dep-lint`).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod backend;
pub mod client;
pub mod compaction;
pub mod error;
pub mod ha;
pub mod lease;
pub mod proto;
pub mod range;
pub mod revision;
pub mod service;
pub mod snapshot;
pub mod watch;

use std::net::SocketAddr;
use std::sync::Arc;

use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use tokio::net::TcpListener;

pub use backend::{ETCD_SERVER_VERSION, ETCD_STORAGE_VERSION, EtcdBackend, ShimConfig};
pub use client::EtcdClient;
pub use compaction::{CompactorHandle, spawn_compactor, spawn_ha_compactor};
pub use ha::{ClusterMemberInfo, DelayBlockStore, HaClusterHook};
#[cfg(unix)]
pub use service::serve_on_unix_path;
pub use service::{
    ListenerGuard, SHUTDOWN_DRAIN_DEADLINE, ServerEndpoint, ServerHandle, build_grpc_routes,
    serve_on_listener, serve_on_listener_with_cluster,
};

/// High-level entry point for launching an etcd v3 shim over any [`KvStore`].
#[derive(Debug)]
pub struct EtcdShim<S: KvStore> {
    store: Arc<S>,
    config: ShimConfig,
}

impl EtcdShim<MvccCacher> {
    /// Create a shim backed by a fresh in-memory [`MvccCacher`].
    pub fn in_memory(config: ShimConfig) -> Self {
        Self::new(Arc::new(MvccCacher::new()), config)
    }
}

impl<S: KvStore> EtcdShim<S> {
    /// Create a shim wrapping any [`KvStore`] implementation.
    pub fn new(store: Arc<S>, config: ShimConfig) -> Self {
        Self { store, config }
    }

    /// Bind `addr` and begin serving etcd v3 gRPC + HTTP `/health`/`/version`.
    pub async fn bind_and_serve(
        self,
        addr: SocketAddr,
    ) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
        let listener = TcpListener::bind(addr).await?;
        serve_on_listener(self.store, self.config, listener)
    }

    /// Serve on an already-bound [`TcpListener`].
    pub fn serve_on(
        self,
        listener: TcpListener,
    ) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
        serve_on_listener(self.store, self.config, listener)
    }

    /// Serve on an already-bound [`TcpListener`] with live HA cluster metadata and
    /// follower-to-leader write forwarding.
    pub fn serve_on_with_cluster(
        self,
        listener: TcpListener,
        cluster: Arc<HaClusterHook>,
    ) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
        serve_on_listener_with_cluster(self.store, self.config, cluster, listener)
    }

    /// Bind a Unix-domain socket at `path` and serve on it (a live socket or a
    /// non-socket at `path` is refused, see [`serve_on_unix_path`]).
    #[cfg(unix)]
    pub async fn serve_on_unix(
        self,
        path: &std::path::Path,
    ) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
        serve_on_unix_path(self.store, self.config, path).await
    }
}
