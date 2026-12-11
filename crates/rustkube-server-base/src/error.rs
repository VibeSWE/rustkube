//! Compact boxed error type (`<= 24 B`) shared by the `rustkube server` crates.

use core::fmt;

/// Stable diagnosis code carried by a [`ServerError`] (2 B; see
/// [`ErrorCode::id`] for the wire name).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u16)]
pub enum ErrorCode {
    /// No specific diagnosis; `rustkube_server_single::diagnose` falls back to message heuristics.
    Unclassified = 0,
    /// Unknown command-line flag.
    UnknownFlag = 1,
    /// A flag that takes a value was given none.
    MissingFlagValue = 2,
    /// `server` was run without a mode flag.
    MissingMode = 3,
    /// The in-process Service proxy needs `CAP_NET_ADMIN`.
    NeedsNetAdmin = 10,
    /// The managed runtime needs the unified cgroup v2 hierarchy.
    CgroupV2Missing = 11,
    /// `--data-dir` (or its nearest existing parent) is not writable.
    DataDirNotWritable = 12,
    /// No container runtime is listening on the runtime socket (warning).
    RuntimeSocketMissing = 13,
    /// No CNI network config was found (warning).
    CniConfigMissing = 14,
    /// The OS refused access (`EACCES` / `EPERM`).
    PermissionDenied = 15,
    /// The filesystem is full (`ENOSPC`).
    DiskFull = 16,
    /// The default CNI config could not be written under `--data-dir`.
    CniDefaultConfigUnwritable = 17,
    /// The cgroup v2 `cpu` controller cannot be handed down to the runtime's
    /// cgroup, so every pod with a CPU request or limit would fail.
    CgroupCpuUnavailable = 18,
    /// A host FORWARD chain drops forwarded (pod -> pod) traffic (warning).
    ForwardPolicyDrop = 19,
    /// A listen address is already taken.
    PortInUse = 20,
    /// Another process holds the data dir lock.
    DataDirLocked = 21,
    /// `rk-proxy` stopped or timed out before its first nftables sync.
    ProxyNotSynced = 30,
    /// The container runtime never became ready.
    RuntimeNotReady = 31,
    /// The pod network (CNI) never became ready.
    NetworkNotReady = 32,
    /// The local Node never reported `Ready=True`.
    NodeNotReady = 33,
    /// The managed `rustkube-anchor` exited unexpectedly.
    AnchorExited = 34,
    /// The built-in CoreDNS add-on objects could not be created.
    CorednsAddonFailed = 35,
}

const _: () = assert!(core::mem::size_of::<ErrorCode>() == 2);

impl ErrorCode {
    /// Stable dotted wire name (never renamed once shipped).
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Unclassified => "unclassified",
            Self::UnknownFlag => "usage.unknown-flag",
            Self::MissingFlagValue => "usage.missing-value",
            Self::MissingMode => "usage.missing-mode",
            Self::NeedsNetAdmin => "env.needs-net-admin",
            Self::CgroupV2Missing => "env.cgroup-v2-missing",
            Self::DataDirNotWritable => "env.data-dir-not-writable",
            Self::RuntimeSocketMissing => "env.runtime-socket-missing",
            Self::CniConfigMissing => "env.cni-config-missing",
            Self::PermissionDenied => "env.permission-denied",
            Self::DiskFull => "env.disk-full",
            Self::CniDefaultConfigUnwritable => "env.cni-default-config-unwritable",
            Self::CgroupCpuUnavailable => "env.cgroup-cpu-unavailable",
            Self::ForwardPolicyDrop => "env.forward-policy-drop",
            Self::PortInUse => "conflict.port-in-use",
            Self::DataDirLocked => "conflict.data-dir-locked",
            Self::ProxyNotSynced => "startup.proxy-not-synced",
            Self::RuntimeNotReady => "startup.runtime-not-ready",
            Self::NetworkNotReady => "startup.network-not-ready",
            Self::NodeNotReady => "startup.node-not-ready",
            Self::AnchorExited => "runtime.anchor-exited",
            Self::CorednsAddonFailed => "startup.coredns-addon-failed",
        }
    }
}

/// Category of a [`ServerError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ErrorKind {
    /// Invalid CLI flag or `ServerConfig`.
    Config = 0,
    /// Filesystem or network I/O failure.
    Io = 1,
    /// PKI / TLS / admin kubeconfig error.
    Pki = 2,
    /// Storage engine (`rk-raft-store` / `rk-wal`) error.
    Storage = 3,
    /// Authorization / RBAC setup error.
    Auth = 4,
    /// Cluster object bootstrap error.
    Bootstrap = 5,
    /// Kubelet startup or runtime wiring error.
    Kubelet = 6,
    /// Scheduler startup or runtime error.
    Scheduler = 7,
    /// HTTPS listener / server error.
    Server = 8,
    /// Startup was cancelled by shutdown signal before becoming ready.
    Cancelled = 9,
}

const _: () = assert!(core::mem::size_of::<ErrorKind>() == 1);

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    code: ErrorCode,
    detail: String,
}

/// Boxed error returned by `rustkube-server-single` APIs (`8 B` on the stack).
#[derive(Debug)]
pub struct ServerError(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<ServerError>() <= 24);

impl ServerError {
    /// Constructs a new [`ServerError`] with the given category and message.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        make_err(kind, detail.into())
    }

    /// Error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.detail
    }

    /// Stable diagnosis code ([`ErrorCode::Unclassified`] unless the failing
    /// site tagged it with [`Self::with_code`]); see `rustkube_server_single::diagnose`.
    #[inline]
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.0.code
    }

    /// Tags this error with a stable diagnosis code, so
    /// `rustkube_server_single::diagnose::diagnose` can attach a cause and a fix.
    #[must_use]
    pub fn with_code(mut self, code: ErrorCode) -> Self {
        self.0.code = code;
        self
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for ServerError {}

#[cold]
#[inline(never)]
fn make_err(kind: ErrorKind, detail: String) -> ServerError {
    ServerError(Box::new(ErrorInner {
        kind,
        code: ErrorCode::Unclassified,
        detail,
    }))
}

/// Configuration error.
#[cold]
#[inline(never)]
pub fn err_config(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Config, msg.into())
}

/// I/O error.
#[cold]
#[inline(never)]
pub fn err_io(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Io, msg.into())
}

/// PKI / TLS error.
#[cold]
#[inline(never)]
pub fn err_pki(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Pki, msg.into())
}

/// Storage error.
#[cold]
#[inline(never)]
pub fn err_storage(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Storage, msg.into())
}

/// Authorization / RBAC error.
#[cold]
#[inline(never)]
pub fn err_auth(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Auth, msg.into())
}

/// Bootstrap error.
#[cold]
#[inline(never)]
pub fn err_bootstrap(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Bootstrap, msg.into())
}

/// Kubelet error.
#[cold]
#[inline(never)]
pub fn err_kubelet(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Kubelet, msg.into())
}

/// Scheduler error.
#[cold]
#[inline(never)]
pub fn err_scheduler(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Scheduler, msg.into())
}

/// Server / HTTP error.
#[cold]
#[inline(never)]
pub fn err_server(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Server, msg.into())
}

/// Startup cancelled error.
#[cold]
#[inline(never)]
pub fn err_cancelled(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Cancelled, msg.into())
}
