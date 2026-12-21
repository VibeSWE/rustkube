//! # `rustkube-cri-server` — Opt-in Read-Only CRI v1 Unix Socket Server (N2)
//!
//! Exposes a hardened, strictly read-only CRI v1 gRPC server
//! (`runtime.v1.RuntimeService` + `runtime.v1.ImageService`) backed by
//! `rk-kubelet`'s [`PodRuntime`] and [`ImageService`] traits over bare
//! `hyper` 1.x HTTP/2 on a Unix domain socket (zero `tonic`, zero `prost`).
//!
//! ## Security invariants (formally verified in `RustKube.N2CriServerSecurity`)
//!
//! * **Default OFF & opt-in only**: registered in `OPT_IN_BACKEND_CRATES`
//!   (`cargo xtask dep-lint`); never linked into default shipped binaries.
//! * **Socket mode confinement**: only `0600` (default) or `0660` permitted;
//!   world-accessible sockets (`mode & 0o007 != 0`) are always refused.
//! * **Per-connection `SO_PEERCRED` peer auth**: only root (`uid=0`), the
//!   server's own effective UID, and any explicitly allowlisted UIDs may
//!   communicate; unauthorized peers are dropped before HTTP/2 framing begins.
//! * **Strict read-only RPC gate**: only the 13 read-only CRI inspection RPCs
//!   are served; every mutating / exec / attach / port-forward / pull / remove
//!   RPC returns `PERMISSION_DENIED`.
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
pub mod policy;
pub mod proto;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

pub use handler::CriReadOnlyHandler;
pub use policy::{
    AccessMode, DEFAULT_SOCKET_MODE, GROUP_SOCKET_MODE, MUTATING_METHODS,
    MAX_UNIX_SOCKET_PATH_LEN, READ_ONLY_METHODS, RpcDisposition, build_peer_uid_allowlist,
    classify_method, validate_socket_mode, validate_socket_path,
};
pub use rk_csi_node::server::{GrpcServerHandle, ServeOptions};

use rk_kubelet::runtime::{ImageService, PodRuntime};

/// Configuration for [`serve_readonly`].
#[derive(Clone, Debug)]
pub struct CriServerConfig {
    /// Absolute Unix socket path to bind (e.g. `/run/rustkube/cri.sock`).
    pub socket_path: PathBuf,
    /// POSIX socket permissions (`0o600` default; only `0o600` or `0o660` allowed).
    pub socket_mode: u32,
    /// Additional Unix UIDs permitted by `SO_PEERCRED` beyond root (`0`) and
    /// the server's own effective UID.
    pub allowed_uids: Vec<u32>,
    /// Reported `VersionResponse.runtime_name` (e.g. `"rustkube-rt"`).
    pub runtime_name: String,
    /// Reported `VersionResponse.runtime_version`.
    pub runtime_version: String,
    /// Optional image store root directory reported by `ImageFsInfo`.
    pub image_fs_root: Option<PathBuf>,
    /// Connection and concurrency bounds.
    pub serve_options: ServeOptions,
}

impl CriServerConfig {
    /// Hardened default configuration for `socket_path` (`0600`, root+owner UID only).
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            socket_mode: DEFAULT_SOCKET_MODE,
            allowed_uids: Vec::new(),
            runtime_name: "rustkube-rt".to_owned(),
            runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
            image_fs_root: None,
            serve_options: ServeOptions::default(),
        }
    }
}

/// Validates `cfg`, binds the hardened Unix socket with `SO_PEERCRED` peer
/// filtering, and serves read-only CRI v1 RPCs against `runtime` and `images`.
///
/// # Errors
/// Returns `InvalidInput` if `socket_path` or `socket_mode` violates security
/// policy, or any underlying socket bind/permission error.
pub fn serve_readonly<R: PodRuntime, I: ImageService>(
    cfg: &CriServerConfig,
    runtime: Arc<R>,
    images: Arc<I>,
) -> io::Result<GrpcServerHandle> {
    validate_socket_path(&cfg.socket_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let mode = validate_socket_mode(cfg.socket_mode)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let server_euid = rustix::process::geteuid().as_raw();
    let allowlist = build_peer_uid_allowlist(server_euid, &cfg.allowed_uids);

    let mut opts = cfg.serve_options.clone();
    opts.socket_mode = Some(mode);
    opts.peer_uid_allowlist = Some(allowlist);

    let handler = Arc::new(CriReadOnlyHandler::new(
        runtime,
        images,
        cfg.runtime_name.clone(),
        cfg.runtime_version.clone(),
        cfg.image_fs_root.clone(),
    ));
    rk_csi_node::server::serve_uds_with(&cfg.socket_path, handler, opts)
}
