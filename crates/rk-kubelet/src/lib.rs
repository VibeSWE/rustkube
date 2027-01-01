//! # `rk-kubelet` — Tier 2 kubelet core (build-graph node `rk-kubelet-core`)
//!
//! A conformant kubelet core written **strictly against
//! [`rk_client_api::RkClient`]**, so the same binary joins K3s (`Remote`
//! transport) and RustKube (`Loopback` transport):
//!
//! * **Node** ([`node`]): registration (create-or-adopt) with capacity /
//!   allocatable, `nodeInfo`, addresses, `kubernetes.io/{hostname,os,arch}`
//!   labels, optional taints and the `Ready` / `MemoryPressure` /
//!   `DiskPressure` / `PIDPressure` / `NetworkUnavailable` conditions, updated
//!   periodically and on every condition transition.
//! * **Lease** ([`lease`]): `kube-node-lease/<node>` heartbeat with
//!   `409` refetch-and-update and `404` → create, on an injectable [`clock`].
//! * **Pod workers** ([`manager`], [`pod_worker`], [`context`]): a
//!   `spec.nodeName=<node>` `SharedIndexInformer<Pod>` feeds a
//!   **pod-UID-keyed** state machine (`Gated → Syncing → Terminating →
//!   Terminated`); a delete + recreate of the same name never shares state.
//! * **Containers** ([`lifecycle`], [`probes`], [`status`]): sequential init
//!   containers, KEP-753 sidecars (started in order, kept alive, stopped in
//!   reverse after the app containers), `imagePullPolicy`, `env` / `envFrom`,
//!   `command` / `args`, `securityContext`, `restartPolicy` with
//!   CrashLoopBackOff (10 s → 300 s, reset after 10 min), `postStart` /
//!   `preStop` hooks, graceful `SIGTERM` → `SIGKILL`, startup / liveness /
//!   readiness probes (exec, httpGet, tcpSocket; gRPC reports a structured
//!   failure), exact `PodStatus` and `v1/Event`s ([`events`]).
//! * **Volumes** ([`volumes`]): `emptyDir`, `hostPath`, `configMap`,
//!   `secret`, `downwardAPI`, `projected` (SA token, configMap, secret,
//!   downwardAPI), `subPath`, `readOnly`, `defaultMode`.
//! * **Boundaries** ([`runtime`], [`volumes::VolumeManager`]): static
//!   `PodRuntime` / `ImageService` / `VolumeManager` / `PodNetwork` traits
//!   selected at compile time by [`KubeletEnv`]. Production adapters:
//!   [`adapters::OciImageService`] (`rustkube-oci`), [`adapters::CniNetwork`]
//!   (`rk-cni`), [`volumes::HostVolumeManager`] (`rk-projected` / `rk-mount`)
//!   and `rustkube-kubelet-rt` (Tier 3, `rustkube-rt`). Deterministic fakes
//!   live in [`fake`].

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

#[cfg(target_os = "linux")]
pub mod adapters;
#[cfg(not(target_os = "linux"))]
#[path = "adapters_portable.rs"]
pub mod adapters;
pub mod allocation;
mod allocation_retry;
pub mod api;
pub mod apparmor;
pub mod cdi;
#[cfg(target_os = "linux")]
pub mod checkpoint;
#[cfg(not(target_os = "linux"))]
#[path = "checkpoint_portable.rs"]
pub mod checkpoint;
pub mod clock;
pub mod config;
pub mod container_journal;
pub mod context;
pub mod cpu_manager;
pub(crate) mod csi_claim;
#[cfg(target_os = "linux")]
pub mod devices;
#[cfg(not(target_os = "linux"))]
#[path = "devices_portable.rs"]
pub mod devices;
pub mod dns;
pub mod downward;
#[cfg(target_os = "linux")]
pub mod dra;
#[cfg(not(target_os = "linux"))]
#[path = "dra_portable.rs"]
pub mod dra;
pub mod error;
pub mod events;
pub mod eviction;
pub mod eviction_checkpoint;
pub mod fake;
pub mod host_probe;
pub mod image_age;
#[cfg(target_os = "linux")]
pub mod image_volume;
#[cfg(not(target_os = "linux"))]
#[path = "image_volume_portable.rs"]
pub mod image_volume;
pub mod lease;
pub mod lifecycle;
pub mod local_volume_resize;
pub mod log_layout;
#[cfg(target_os = "linux")]
pub mod logind;
pub mod manager;
pub mod mirror_pod;
pub mod node;
pub mod node_drain;
pub mod node_shutdown;
pub mod pod_lookup;
pub mod pod_resources;
#[cfg(target_os = "linux")]
pub mod pod_resources_api;
#[cfg(not(target_os = "linux"))]
#[path = "pod_resources_api_portable.rs"]
pub mod pod_resources_api;
pub(crate) mod pod_worker;
#[cfg(not(target_os = "linux"))]
pub(crate) mod pod_worker_portable;
pub mod portable_volumes;
pub mod prior_checkpoint;
pub mod probes;
pub mod router;
pub mod runtime;
#[cfg(not(target_os = "linux"))]
pub(crate) mod runtime_portable;
pub(crate) mod static_pod_yaml;
pub mod static_pods;
#[cfg(test)]
mod static_pods_tests;
pub mod status;
pub mod sysctl;
pub mod termination;
pub(crate) mod termination_order;
pub mod userns;
pub mod volume_expansion;
pub mod volume_metrics;
pub mod volumes;
pub(crate) mod volumes_empty_dir;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_flex;
#[cfg(not(target_os = "linux"))]
#[path = "volumes_flex_portable.rs"]
pub(crate) mod volumes_flex;
pub(crate) mod volumes_iscsi;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_iscsi_mount;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_iscsi_session;
pub(crate) mod volumes_items;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_local;
#[cfg(not(target_os = "linux"))]
#[path = "volumes_local_portable.rs"]
pub(crate) mod volumes_local;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_nfs;
#[cfg(not(target_os = "linux"))]
#[path = "volumes_nfs_portable.rs"]
pub(crate) mod volumes_nfs;
#[cfg(target_os = "linux")]
pub(crate) mod volumes_nfs_teardown;
pub(crate) mod volumes_rro;
pub mod windows_sec;

pub use clock::{Clock, ManualClock, SharedClock, SystemClock, TokioClock};
pub use config::KubeletConfig;
pub use context::{Deps, KubeletEnv, PodRegistry, WorkerStage};
#[cfg(not(target_os = "linux"))]
pub use dra::DraPluginRegistry;
pub use error::{Error, ErrorKind, Result};
pub use log_layout::LogLayout;
pub use manager::{Kubelet, KubeletStats};
#[cfg(target_os = "linux")]
pub use rk_csi_node::DraPluginRegistry;
pub use status::KubeletPodLookup;

const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<WorkerStage>() == 1);
const _: () = assert!(core::mem::size_of::<runtime::ContainerRunState>() == 1);
