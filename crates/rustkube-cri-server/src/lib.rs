//! # `rustkube-cri-server` — Opt-in CRI v1 Unix Socket Server (N2 RO & N3 RW)
//!
//! Exposes a hardened CRI v1 gRPC server (`runtime.v1.RuntimeService` +
//! `runtime.v1.ImageService`) backed by `rk-kubelet`'s [`PodRuntime`] and
//! [`ImageService`] traits over bare `hyper` 1.x HTTP/2 on a Unix domain
//! socket (zero `tonic`, zero `prost`).
//!
//! ## Security invariants (verified in `RustKube.N2CriServerSecurity` & `N3CriRwSecurity`)
//!
//! * **Default OFF & opt-in only**: registered in `OPT_IN_BACKEND_CRATES`
//!   (`cargo xtask dep-lint`); never linked into default shipped binaries.
//! * **Socket mode confinement**: read-only permits `0600` (default) or `0660`;
//!   read-write (`--cri-socket-rw`) strictly requires `0600` owner-only.
//! * **Per-connection `SO_PEERCRED` peer auth**: only root (`uid=0`), the
//!   server's own effective UID, and explicitly allowlisted UIDs may connect.
//! * **Three-tier RPC gate**:
//!   - [`AccessMode::ReadOnly`] (default): 15 read-only RPCs; all mutating and
//!     exec RPCs return `PERMISSION_DENIED`.
//!   - [`AccessMode::ReadWrite { allow_exec: false }`]: adds 8 hardened
//!     lifecycle/pull RPCs refusing privileged, host-namespace, host-mount,
//!     and host-device workloads; `ExecSync` and streaming RPCs return
//!     `PERMISSION_DENIED`.
//!   - [`AccessMode::ReadWrite { allow_exec: true }`]: adds bounded `ExecSync`
//!     (`1..=300` s); streaming `Exec`/`Attach`/`PortForward` remain
//!     `UNIMPLEMENTED` (never open an unauthenticated HTTP streaming port).
//! * **Secret non-leakage**: container `env` variables are never serialized in
//!   read-only `ContainerStatus` / `ListContainers` responses.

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

pub mod handler;
mod identity;
mod list_streaming;
mod metrics;
pub mod policy;
pub mod proto;
mod rw_handler;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

pub use handler::CriReadOnlyHandler;
pub use metrics::MetricsSource;
pub use policy::{
    AccessMode, DEFAULT_EXEC_TIMEOUT_SECS, DEFAULT_SOCKET_MODE, EXEC_SYNC_METHOD,
    GROUP_SOCKET_MODE, LIFECYCLE_METHODS, LIST_STREAMING_METHODS, MAX_CRI_ID_LEN,
    MAX_EXEC_TIMEOUT_SECS, MAX_STOP_TIMEOUT_SECS, MAX_UNIX_SOCKET_PATH_LEN, MUTATING_METHODS,
    READ_ONLY_METHODS, RpcDisposition, STREAMING_EXEC_METHODS, UNSUPPORTED_MUTATING_METHODS,
    build_peer_uid_allowlist, clamp_exec_timeout, clamp_stop_timeout, classify_method,
    validate_cri_id, validate_socket_mode, validate_socket_mode_for_access, validate_socket_path,
};
pub use rk_csi_node::server::{GrpcServerHandle, ServeOptions};

use rk_kubelet::runtime::{ImageService, PodRuntime};

/// Configuration for [`serve_readonly`] and [`serve_cri`].
#[derive(Clone, Debug)]
pub struct CriServerConfig {
    /// Absolute Unix socket path to bind (e.g. `/run/rustkube/cri.sock`).
    pub socket_path: PathBuf,
    /// POSIX socket permissions (`0o600` default; `0o660` allowed only in
    /// [`AccessMode::ReadOnly`]).
    pub socket_mode: u32,
    /// Access policy (`ReadOnly` default; opt-in `ReadWrite`).
    pub access_mode: AccessMode,
    /// Additional Unix UIDs permitted by `SO_PEERCRED` beyond root (`0`) and
    /// the server's own effective UID.
    pub allowed_uids: Vec<u32>,
    /// Reported `VersionResponse.runtime_name` (e.g. `"rustkube-rt"`).
    pub runtime_name: String,
    /// Reported `VersionResponse.runtime_version`.
    pub runtime_version: String,
    /// Optional image store root directory reported by `ImageFsInfo`.
    pub image_fs_root: Option<PathBuf>,
    /// Live pod labels for sandbox selectors, checked against runtime UIDs.
    pub pods: Option<rk_kubelet::KubeletPodLookup>,
    /// What `ListPodSandboxMetrics` and `ListMetricDescriptors` answer from
    /// (`None`: both are `UNIMPLEMENTED`).
    pub metrics: Option<MetricsSource>,
    /// Connection and concurrency bounds.
    pub serve_options: ServeOptions,
}

impl CriServerConfig {
    /// Hardened default configuration for `socket_path` (`0600`, read-only,
    /// root+owner UID only).
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            socket_mode: DEFAULT_SOCKET_MODE,
            access_mode: AccessMode::ReadOnly,
            allowed_uids: Vec::new(),
            runtime_name: "rustkube-rt".to_owned(),
            runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
            image_fs_root: None,
            pods: None,
            metrics: None,
            serve_options: ServeOptions::default(),
        }
    }
}

/// Validates `cfg` (requiring [`AccessMode::ReadOnly`]), binds the hardened
/// Unix socket with `SO_PEERCRED` peer filtering, and serves read-only CRI v1
/// RPCs against `runtime` and `images`.
///
/// # Errors
/// Returns `InvalidInput` if `access_mode` is not [`AccessMode::ReadOnly`] or
/// if `socket_path` / `socket_mode` violates policy, or any bind error.
pub fn serve_readonly<R: PodRuntime, I: ImageService>(
    cfg: &CriServerConfig,
    runtime: Arc<R>,
    images: Arc<I>,
) -> io::Result<GrpcServerHandle> {
    if cfg.access_mode != AccessMode::ReadOnly {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "serve_readonly requires AccessMode::ReadOnly (use serve_cri for read-write mode)",
        ));
    }
    serve_cri(cfg, runtime, images)
}

/// Validates `cfg` against `RustKube.N2CriServerSecurity` and
/// `RustKube.N3CriRwSecurity`, binds the hardened Unix socket with
/// `SO_PEERCRED` peer filtering, and serves CRI v1 RPCs under
/// `cfg.access_mode`.
///
/// # Errors
/// Returns `InvalidInput` if `socket_path` or `socket_mode` violates security
/// policy (e.g., `0660` in read-write mode), or any underlying bind error.
pub fn serve_cri<R: PodRuntime, I: ImageService>(
    cfg: &CriServerConfig,
    runtime: Arc<R>,
    images: Arc<I>,
) -> io::Result<GrpcServerHandle> {
    validate_socket_path(&cfg.socket_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let mode = validate_socket_mode_for_access(cfg.socket_mode, cfg.access_mode)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let server_euid = rustix::process::geteuid().as_raw();
    let allowlist = build_peer_uid_allowlist(server_euid, &cfg.allowed_uids);

    let mut opts = cfg.serve_options.clone();
    opts.socket_mode = Some(mode);
    opts.peer_uid_allowlist = Some(allowlist);

    let mut handler = CriReadOnlyHandler::with_access_mode(
        runtime,
        images,
        cfg.runtime_name.clone(),
        cfg.runtime_version.clone(),
        cfg.image_fs_root.clone(),
        cfg.access_mode,
    );
    handler.pods.clone_from(&cfg.pods);
    handler.metrics.clone_from(&cfg.metrics);
    let handler = Arc::new(handler);
    rk_csi_node::server::serve_uds_with(&cfg.socket_path, handler, opts)
}
