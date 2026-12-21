//! # `rustkube-cri-client` — optional CRI v1 backend (build-graph node `rustkube-cri-client`)
//!
//! Runs pods on an existing CRI v1 runtime (containerd, CRI-O, K3s's
//! embedded containerd) for `RuntimeClass` handlers of the form
//! `cri:<unix-socket>`:
//!
//! * [`endpoint`]: handler specs (`cri:<socket>` or `<name>=cri:<socket>`,
//!   optional `#<remote-handler>`) with strict socket validation — canonical
//!   absolute path, no `.` / `..` / empty components, no symlinks, a real
//!   Unix socket (re-verified on every dial).
//! * [`client`]: typed `runtime.v1.RuntimeService` / `runtime.v1.ImageService`
//!   unary calls over `tonic` + UDS with per-call deadlines.
//! * [`runtime`]: [`CriPodRuntime`], the `rk-kubelet`
//!   [`PodRuntime`](rk_kubelet::runtime::PodRuntime) over that client, and
//!   [`cri_router`], which mounts CRI handlers on the generic
//!   [`rk_kubelet::router::RuntimeRouter`] next to the node's default runtime
//!   while every unconfigured handler keeps failing closed.
//! * [`visibility`]: proves a staged mount is visible in the CRI runtime's
//!   mount namespace before it is handed over (fail closed otherwise).
//!
//! **Opt-in only**: `cargo xtask dep-lint` rejects any workspace crate whose
//! normal (default-feature) dependency closure contains this crate, so it is
//! never linked into the default `rustkube` binaries (ADR-020 lets only this
//! crate and `rk-etcd-shim` use `tonic` / `prost`).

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
pub mod endpoint;
pub mod error;
pub mod images;
mod linux_consts;
pub mod network;
pub mod proto;
pub mod runtime;
pub mod visibility;
pub mod vm_bridge;
pub mod windows;

pub use client::{CriClient, CriTimeouts};
pub use endpoint::{
    CriEndpoint, CriTransport, EndpointError, HandlerSpec,
    WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS, check_windows_pipe_path,
};
pub use error::CriError;
pub use images::CriImageService;
pub use network::CriPodNetwork;
pub use runtime::{CriPodRuntime, CriRuntimeConfig, cri_router};
pub use visibility::{MountNamespaceProbe, ProcMountNamespaceProbe, StagingVisibility};
pub use vm_bridge::{
    VmMountTranslator, check_vm_socket_mode_and_owner, verify_vm_socket_permissions,
};
