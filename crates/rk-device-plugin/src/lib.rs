//! # `rk-device-plugin` — kubelet device-plugin manager (F-300)
//!
//! Stock device plugins (deployed as DaemonSets) dial
//! `<dir>/kubelet.sock` (upstream `/var/lib/kubelet/device-plugins`, see
//! [`api::DEFAULT_DEVICE_PLUGIN_DIR`]) and call
//! `v1beta1.Registration/Register`; the kubelet then dials the plugin's own
//! socket, reads `GetDevicePluginOptions` and follows its `ListAndWatch`
//! device list. [`DevicePluginManager`] implements that kubelet side and
//! feeds the [`DeviceRegistry`] (capacity, allocatable, device ids, NUMA
//! nodes) that node status and pod admission read.
//!
//! * [`api`]: the v1beta1 messages and method names (hand-rolled proto3 on
//!   `rk-csi-node`'s codec; ADR-020: no `tonic`/`prost`).
//! * [`registry`]: per-resource ownership, health, disconnect grace.
//! * [`watched`]: plugins of the kubelet's plugin registration directory.
//! * [`manager`]: the `kubelet.sock` server, sessions and liveness probes.
//!
//! Allocation, the checkpoint, node status and the runtime device plumbing
//! build on this crate in later F-300 slices.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod api;
pub mod manager;
pub mod podresources;
pub mod registry;
pub mod watched;

pub use manager::{DevicePluginConfig, DevicePluginManager};
pub use podresources::{
    DEFAULT_POD_RESOURCES_DIR, POD_RESOURCES_SOCKET, PodResourcesServer, PodResourcesSnapshotFn,
};
pub use registry::{DevicePluginEvent, DeviceRegistry, DeviceState, ResourceView};
pub use watched::WatchedPlugins;
