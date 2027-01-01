//! # `rk-csi-node` — kubelet CSI node plugin manager (Track 09 §2.2)
//!
//! * [`PluginWatcher`]: `inotify`-driven watcher on kubelet's
//!   `plugins_registry` (initial scan, `(path, inode)` tracking, polling
//!   fallback) running the upstream plugin registration handshake
//!   (`pluginregistration.Registration/GetInfo` →
//!   `NotifyRegistrationStatus`) so stock `node-driver-registrar` registers
//!   unmodified.
//! * [`CsiNodeClient`]: CSI v1 `Identity` (`GetPluginInfo`,
//!   `GetPluginCapabilities`, `Probe`) and `Node` (`NodeGetCapabilities`,
//!   `NodeGetInfo`, `NodeStageVolume`, `NodeUnstageVolume`,
//!   `NodePublishVolume`, `NodeUnpublishVolume`, `NodeGetVolumeStats`,
//!   `NodeExpandVolume`) over HTTP/2 on a Unix domain socket, with per-RPC
//!   deadlines, cancellation-safe connection reuse and full gRPC status
//!   decoding ([`Status`] / [`Code`]).
//! * [`CsiPluginRegistry`]: thread-safe `driver name → RegisteredCsiDriver`
//!   map (endpoint, capabilities, node id, attach limit, topology) and the
//!   `CSINode` driver-info builder.
//! * [`server`]: unary gRPC server over UDS (production in-process drivers
//!   such as `rk-csi-local` expose their CSI socket with it).
//! * [`mock`]: in-process stock-compatible `node-driver-registrar` and CSI
//!   driver over real UDS gRPC, for integration tests.
//!
//! ADR-020: no `tonic`, no `prost`. gRPC is a small unary client on bare
//! `hyper` 1.x and the messages use the hand-rolled [`proto`] codec.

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

pub mod client;
pub mod csi;
pub mod dra;
pub mod dra_health;
pub mod grpc;
mod h2_authority;
pub mod mock;
pub mod proto;
pub mod registration;
pub mod registry;
pub mod server;
pub mod status;
pub mod watcher;

pub use client::{CsiNodeClient, DEFAULT_RPC_TIMEOUT, RegistrationClient};
pub use dra::{
    DEFAULT_DRA_RPC_TIMEOUT, DraApiVersion, DraClaim, DraDevice, DraPluginClient,
    DraPluginRegistry, DraRegistryEvent, NodePrepareResourceResponse, NodePrepareResourcesRequest,
    NodePrepareResourcesResponse, NodeUnprepareResourceResponse, NodeUnprepareResourcesRequest,
    NodeUnprepareResourcesResponse, RegisteredDraPlugin,
};
pub use registry::{
    CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver, RegistryEvent, RegistrySnapshot,
};
pub use status::{Code, Status};
pub use watcher::{
    DEFAULT_HOOK_TIMEOUT, DEFAULT_PLUGINS_REGISTRY_DIR, DevicePluginHandler, DeviceRegisterFuture,
    HookFuture, PluginWatcher, PluginWatcherConfig, PluginWatcherHandle, RegistrationHook,
    WatcherEvent,
};
