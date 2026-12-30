//! # `rk-kubelet-streaming` — the authenticated kubelet `:10250` HTTPS API
//!
//! Build-graph node `rk-kubelet-streaming` (Tier 2). One TLS listener serves:
//!
//! ```text
//!  GET  /containerLogs/{ns}/{pod}/{container}      logs::stream_logs   (get nodes/proxy)
//!  POST|GET-upgrade /exec/{ns}/{pod}[/{uid}]/{c}    exec::serve_*       (get|create nodes/proxy)
//!  POST|GET-upgrade /attach/{ns}/{pod}[/{uid}]/{c}  exec::serve_*       (get|create nodes/proxy)
//!  POST|GET-upgrade /portForward/{ns}/{pod}[/{uid}] portforward::serve_*(get|create nodes/proxy)
//!  GET  /metrics/resource                           stats::encode       (get nodes/metrics)
//!  GET|POST /stats/summary                          summary::encode_summary (get|create nodes/stats)
//!  GET  /logs/?query=<service|file>                 node_logs (opt-in)  (get nodes/log)
//!  GET  /healthz                                    "ok"                (get nodes/healthz, fallback get nodes/proxy)
//!  GET  /configz                                    KubeletServer::with_configz (get nodes/configz, fallback get nodes/proxy)
//! ```
//!
//! * **Zero trust** ([`auth`]): every request is authenticated (mTLS client certificate
//!   or bearer token through [`rk_authn::AuthenticatorChain`], or any
//!   [`auth::KubeletAuthenticator`]) and authorized (`nodes/<subresource>` on the
//!   serving node through any [`rk_authz::Authorizer`] or
//!   [`auth::KubeletAuthorizer`]). Anonymous callers get `401`, unauthorized ones
//!   `403`. There is no read-only `:10255` port.
//! * **Bounded** ([`server::ServerLimits`]): connections, concurrent streams, query
//!   size, path segments and every buffer are capped; slow peers exert backpressure.
//! * **Streaming transports** come from [`rk_stream`]: WebSocket `v1`–`v5.channel.k8s.io`
//!   and SPDY/3.1 for exec/attach, WebSocket `v4`/`v5.channel.k8s.io`,
//!   `SPDY/3.1+portforward.k8s.io` and SPDY/3.1 `portforward.k8s.io` for port-forward.
//! * **Runtime seam** ([`backend::StreamingBackend`]): the server never links a
//!   container runtime. [`scm::ScmBackend`] implements the seam by asking a runtime
//!   helper over an `AF_UNIX` `SOCK_SEQPACKET` socket, which answers with the PTY
//!   master / stdio pipes / netns-dialed TCP socket as `SCM_RIGHTS` file descriptors
//!   ([`scm::HelperServer`] is the helper half).
//! * `#![deny(unsafe_code)]`: every syscall except the audited `sys`
//!   `F_SETLEASE` writer-completion probe goes through `rustix`.

#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod auth;
pub mod backend;
mod body;
pub mod cadvisor;
mod compress;
pub mod cri_proxy;
mod error;
pub mod exec;
mod fdio;
pub mod logs;
pub mod node_logs;
pub mod portforward;
pub mod route;
pub mod scm;
pub mod server;
pub mod stats;
pub mod summary;
mod sys;
mod tail_budget;
pub mod volume_metrics;

pub use backend::{
    AttemptState, ConfinedLogTarget, ContainerLogStatus, ContainerRef, ExitFuture, PodRef,
    PortForwardTarget, PreparedExec, ProcessIo, ProcessStdio, StreamProxyKind, StreamRequest,
    StreamingBackend, TerminalSize,
};
pub use error::{BackendError, ErrorKind};
pub use node_logs::NodeLogQuery;
pub use server::{
    KubeletServer, ObservedKubeletUpgrade, ReloadableServingCert, ServerHandle, ServerLimits,
    TlsMaterial, UpgradeObserver,
};
pub use tail_budget::DEFAULT_MAX_TOTAL_TAIL_BYTES;
