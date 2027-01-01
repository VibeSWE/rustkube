//! Security policy for the opt-in CRI v1 Unix socket server (N2 read-only &
//! N3 hardened read-write facade).
//!
//! 1-to-1 Rust enforcement of the invariants proved in
//! `RustKube.N2CriServerSecurity` and `RustKube.N3CriRwSecurity`:
//! - Socket path must be canonical absolute (`<= 107` bytes, no `.` / `..` / NUL).
//! - Read-only mode permits `0o600` (default) or `0o660`; read-write mode
//!   (`--cri-socket-rw`) strictly requires `0o600` owner-only permissions.
//! - Three-tier default-deny RPC gate:
//!   - `ReadOnly`: 15 read-only RPCs allowed, and the streaming form of the
//!     5 list RPCs among them; all 16 mutating/exec/pull RPCs
//!     return `PermissionDenied`.
//!   - `ReadWrite { allow_exec: false }`: adds 8 hardened lifecycle/pull RPCs;
//!     `ExecSync`, `Exec`, `Attach`, `PortForward` still return `PermissionDenied`.
//!   - `ReadWrite { allow_exec: true }`: adds bounded `ExecSync`; streaming
//!     `Exec`/`Attach`/`PortForward` remain `Unimplemented` (never open an
//!     unauthenticated HTTP upgrade port).
//! - `SO_PEERCRED` peer UID allowlist defaults to `[0, geteuid()]` plus any
//!   explicitly configured `--cri-socket-allowed-uid` values.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Default owner-only POSIX mode for the exposed CRI Unix socket (`0600`).
pub const DEFAULT_SOCKET_MODE: u32 = 0o600;

/// Maximum permitted POSIX mode when group access is explicitly requested in
/// read-only mode (`0660`). Forbidden in read-write mode.
pub const GROUP_SOCKET_MODE: u32 = 0o660;

/// Maximum Linux `sockaddr_un.sun_path` length excluding trailing NUL (`108 - 1`).
pub const MAX_UNIX_SOCKET_PATH_LEN: usize = 107;

/// Maximum permitted length for CRI sandbox / container IDs and names.
pub const MAX_CRI_ID_LEN: usize = 255;

/// Default `ExecSync` timeout when the client passes `<= 0` seconds.
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 30;

/// Maximum `ExecSync` timeout (5 minutes).
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 300;

/// Maximum `StopContainer` grace period (5 minutes).
pub const MAX_STOP_TIMEOUT_SECS: u64 = 300;

/// Operating access mode of the exposed CRI socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AccessMode {
    /// Strict read-only inspection (`crictl ps/pods/inspect/images/stats`,
    /// monitoring agents). Every mutating or exec/pull RPC returns
    /// `PERMISSION_DENIED`.
    #[default]
    ReadOnly,
    /// Opt-in hardened read-write CRI v1 facade (`--cri-socket-rw`). Strictly
    /// requires `0600` socket permissions, refuses privileged/host-namespace/
    /// host-mount/host-device workloads, and gates `ExecSync` behind
    /// `allow_exec` (`--cri-socket-allow-exec`).
    ReadWrite {
        /// Permit bounded synchronous `ExecSync` RPCs (`--cri-socket-allow-exec`).
        allow_exec: bool,
    },
}

/// Dispatch decision for a CRI gRPC method path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcDisposition {
    /// Allowed read-only inspection RPC.
    AllowReadOnly,
    /// Allowed hardened lifecycle / image-pull RPC (`ReadWrite` only).
    AllowLifecycle,
    /// Allowed bounded `ExecSync` RPC (`ReadWrite { allow_exec: true }` only).
    AllowExecSync,
    /// Known mutating / exec / pull RPC blocked by current policy.
    PermissionDenied,
    /// Unsupported or unknown RPC method path (never opens unauth streaming).
    Unimplemented,
}

/// All 15 allowlisted read-only CRI v1 RPC paths.
pub const READ_ONLY_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/Version",
    "/runtime.v1.RuntimeService/Status",
    "/runtime.v1.RuntimeService/ListPodSandbox",
    "/runtime.v1.RuntimeService/PodSandboxStatus",
    "/runtime.v1.RuntimeService/ListContainers",
    "/runtime.v1.RuntimeService/ContainerStatus",
    "/runtime.v1.RuntimeService/ContainerStats",
    "/runtime.v1.RuntimeService/ListContainerStats",
    "/runtime.v1.RuntimeService/PodSandboxStats",
    "/runtime.v1.RuntimeService/ListPodSandboxStats",
    "/runtime.v1.RuntimeService/ListMetricDescriptors",
    "/runtime.v1.RuntimeService/ListPodSandboxMetrics",
    "/runtime.v1.ImageService/ListImages",
    "/runtime.v1.ImageService/ImageStatus",
    "/runtime.v1.ImageService/ImageFsInfo",
];

/// The streaming form of the list RPCs in [`READ_ONLY_METHODS`] (KEP-5825):
/// the same data under the same policy, as a stream of messages.
pub const LIST_STREAMING_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/StreamPodSandboxes",
    "/runtime.v1.RuntimeService/StreamContainers",
    "/runtime.v1.RuntimeService/StreamContainerStats",
    "/runtime.v1.RuntimeService/StreamPodSandboxStats",
    "/runtime.v1.ImageService/StreamImages",
];

/// The 8 hardened lifecycle & image-pull RPCs enabled by `--cri-socket-rw`.
pub const LIFECYCLE_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/RunPodSandbox",
    "/runtime.v1.RuntimeService/StopPodSandbox",
    "/runtime.v1.RuntimeService/RemovePodSandbox",
    "/runtime.v1.RuntimeService/CreateContainer",
    "/runtime.v1.RuntimeService/StartContainer",
    "/runtime.v1.RuntimeService/StopContainer",
    "/runtime.v1.RuntimeService/RemoveContainer",
    "/runtime.v1.ImageService/PullImage",
];

/// Synchronous exec RPC enabled only when BOTH `--cri-socket-rw` and
/// `--cri-socket-allow-exec` are set.
pub const EXEC_SYNC_METHOD: &str = "/runtime.v1.RuntimeService/ExecSync";

/// Streaming exec/attach/port-forward RPCs that MUST never open an
/// unauthenticated HTTP upgrade port.
pub const STREAMING_EXEC_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/Exec",
    "/runtime.v1.RuntimeService/Attach",
    "/runtime.v1.RuntimeService/PortForward",
];

/// Mutating RPCs not exposed by the N3 facade (`PermissionDenied` in RO,
/// `Unimplemented` in RW).
pub const UNSUPPORTED_MUTATING_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/UpdateContainerResources",
    "/runtime.v1.RuntimeService/ReopenContainerLog",
    "/runtime.v1.RuntimeService/CheckpointContainer",
    "/runtime.v1.ImageService/RemoveImage",
];

/// All 16 known mutating / exec / attach / port-forward / pull / remove CRI v1
/// RPC paths (retained for backwards-compatible inspection and tests).
pub const MUTATING_METHODS: &[&str] = &[
    "/runtime.v1.RuntimeService/RunPodSandbox",
    "/runtime.v1.RuntimeService/StopPodSandbox",
    "/runtime.v1.RuntimeService/RemovePodSandbox",
    "/runtime.v1.RuntimeService/CreateContainer",
    "/runtime.v1.RuntimeService/StartContainer",
    "/runtime.v1.RuntimeService/StopContainer",
    "/runtime.v1.RuntimeService/RemoveContainer",
    "/runtime.v1.RuntimeService/UpdateContainerResources",
    "/runtime.v1.RuntimeService/ReopenContainerLog",
    "/runtime.v1.RuntimeService/CheckpointContainer",
    "/runtime.v1.RuntimeService/ExecSync",
    "/runtime.v1.RuntimeService/Exec",
    "/runtime.v1.RuntimeService/Attach",
    "/runtime.v1.RuntimeService/PortForward",
    "/runtime.v1.ImageService/PullImage",
    "/runtime.v1.ImageService/RemoveImage",
];

/// Classifies a CRI gRPC method path under `mode` (default-deny; mirrors
/// `RustKube.N3CriRwSecurity.dispatchMethod`).
#[must_use]
pub fn classify_method(mode: AccessMode, method: &str) -> RpcDisposition {
    if READ_ONLY_METHODS.contains(&method) || LIST_STREAMING_METHODS.contains(&method) {
        return RpcDisposition::AllowReadOnly;
    }
    if LIFECYCLE_METHODS.contains(&method) {
        return match mode {
            AccessMode::ReadOnly => RpcDisposition::PermissionDenied,
            AccessMode::ReadWrite { .. } => RpcDisposition::AllowLifecycle,
        };
    }
    if method == EXEC_SYNC_METHOD {
        return match mode {
            AccessMode::ReadWrite { allow_exec: true } => RpcDisposition::AllowExecSync,
            AccessMode::ReadOnly | AccessMode::ReadWrite { allow_exec: false } => {
                RpcDisposition::PermissionDenied
            }
        };
    }
    if STREAMING_EXEC_METHODS.contains(&method) {
        return match mode {
            AccessMode::ReadWrite { allow_exec: true } => RpcDisposition::Unimplemented,
            AccessMode::ReadOnly | AccessMode::ReadWrite { allow_exec: false } => {
                RpcDisposition::PermissionDenied
            }
        };
    }
    if UNSUPPORTED_MUTATING_METHODS.contains(&method) {
        return match mode {
            AccessMode::ReadOnly => RpcDisposition::PermissionDenied,
            AccessMode::ReadWrite { .. } => RpcDisposition::Unimplemented,
        };
    }
    RpcDisposition::Unimplemented
}

/// Validates a POSIX mode for read-only `--expose-cri-socket`.
///
/// Only `0o600` (owner-only) and `0o660` (owner+group) are allowed. Any world
/// bit (`mode & 0o007 != 0`), execute bit, or special bit is rejected.
///
/// # Errors
/// Returns an explanatory error string on invalid mode.
pub fn validate_socket_mode(mode: u32) -> Result<u32, String> {
    if mode == DEFAULT_SOCKET_MODE || mode == GROUP_SOCKET_MODE {
        Ok(mode)
    } else {
        Err(format!(
            "CRI socket mode {mode:#o} is not allowed (permitted: 0600 or 0660; world-accessible sockets are forbidden)"
        ))
    }
}

/// Validates a POSIX mode for `access` (`RustKube.N3CriRwSecurity::rw_mode_requires_strict_0600`).
///
/// Read-write mode strictly requires `0o600` owner-only permissions — even
/// `0o660` is rejected.
///
/// # Errors
/// Returns an explanatory error string if `mode` is not allowed for `access`.
pub fn validate_socket_mode_for_access(mode: u32, access: AccessMode) -> Result<u32, String> {
    match access {
        AccessMode::ReadOnly => validate_socket_mode(mode),
        AccessMode::ReadWrite { .. } => {
            if mode == DEFAULT_SOCKET_MODE {
                Ok(mode)
            } else {
                Err(format!(
                    "CRI read-write mode strictly requires socket mode 0600 (got {mode:#o}; group-writable 0660 is forbidden)"
                ))
            }
        }
    }
}

/// Validates a CRI sandbox ID, container ID, or name (non-empty, `<= 255`
/// bytes, no path separators, NUL bytes, or `.` / `..` traversal).
///
/// # Errors
/// Returns an explanatory error string if `id` is invalid.
pub fn validate_cri_id(label: &str, id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_CRI_ID_LEN {
        return Err(format!(
            "{label} must be 1..={MAX_CRI_ID_LEN} bytes (got len {})",
            id.len()
        ));
    }
    if id == "." || id == ".." || id.contains(['/', '\\', '\0']) {
        return Err(format!(
            "{label} {id:?} contains forbidden path or NUL characters"
        ));
    }
    Ok(())
}

/// Clamps an `ExecSync` timeout in seconds into `[1, 300]` (`<= 0` defaults to
/// 30s), matching `RustKube.N3CriRwSecurity::exec_timeout_strictly_bounded`.
#[must_use]
pub fn clamp_exec_timeout(raw_secs: i64) -> Duration {
    let secs = if raw_secs <= 0 {
        DEFAULT_EXEC_TIMEOUT_SECS
    } else {
        u64::try_from(raw_secs)
            .unwrap_or(MAX_EXEC_TIMEOUT_SECS)
            .min(MAX_EXEC_TIMEOUT_SECS)
    };
    Duration::from_secs(secs)
}

/// Clamps a `StopContainer` grace period in seconds into `[0, 300]`, matching
/// `RustKube.N3CriRwSecurity::stop_timeout_strictly_bounded`.
#[must_use]
pub fn clamp_stop_timeout(raw_secs: i64) -> Duration {
    let secs = if raw_secs <= 0 {
        0
    } else {
        u64::try_from(raw_secs)
            .unwrap_or(MAX_STOP_TIMEOUT_SECS)
            .min(MAX_STOP_TIMEOUT_SECS)
    };
    Duration::from_secs(secs)
}

/// Validates a Unix socket path for `--expose-cri-socket`.
///
/// Must be an absolute UTF-8 path of `<= 107` bytes with no NUL, `.` or `..`
/// segments, and a non-empty filename.
///
/// # Errors
/// Returns an explanatory error string if the path is invalid.
pub fn validate_socket_path(path: &Path) -> Result<(), String> {
    let Some(s) = path.to_str() else {
        return Err(format!(
            "CRI socket path {} must be valid UTF-8",
            path.display()
        ));
    };
    if !s.starts_with('/') {
        return Err(format!("CRI socket path {s:?} must be absolute"));
    }
    if s.len() <= 1 || s.len() > MAX_UNIX_SOCKET_PATH_LEN {
        return Err(format!(
            "CRI socket path {s:?} length must be within 2..={MAX_UNIX_SOCKET_PATH_LEN} bytes"
        ));
    }
    if s.contains('\0') {
        return Err(format!("CRI socket path {s:?} must not contain NUL bytes"));
    }
    if s.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(format!(
            "CRI socket path {s:?} must not contain '.' or '..' components"
        ));
    }
    if s.ends_with('/') || path.file_name().is_none() {
        return Err(format!(
            "CRI socket path {s:?} must name a socket file, not a directory"
        ));
    }
    Ok(())
}

/// Builds the deduplicated `SO_PEERCRED` UID allowlist: root (`0`), the
/// server's own effective UID, plus any explicitly configured `extra_uids`.
#[must_use]
pub fn build_peer_uid_allowlist(server_euid: u32, extra_uids: &[u32]) -> Arc<[u32]> {
    let mut uids = Vec::with_capacity(2 + extra_uids.len());
    uids.push(0);
    if server_euid != 0 {
        uids.push(server_euid);
    }
    for &uid in extra_uids {
        if !uids.contains(&uid) {
            uids.push(uid);
        }
    }
    Arc::from(uids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_mode_rejects_world_and_special_bits() {
        assert_eq!(validate_socket_mode(0o600), Ok(0o600));
        assert_eq!(validate_socket_mode(0o660), Ok(0o660));
        for bad in [0o666, 0o644, 0o604, 0o602, 0o601, 0o700, 0o777, 0o4600] {
            assert!(
                validate_socket_mode(bad).is_err(),
                "mode {bad:#o} must fail"
            );
        }
    }

    #[test]
    fn rw_mode_strictly_requires_0600_forbids_0660() {
        assert_eq!(
            validate_socket_mode_for_access(0o600, AccessMode::ReadWrite { allow_exec: false }),
            Ok(0o600)
        );
        assert!(
            validate_socket_mode_for_access(0o660, AccessMode::ReadWrite { allow_exec: false })
                .is_err()
        );
        assert!(
            validate_socket_mode_for_access(0o660, AccessMode::ReadWrite { allow_exec: true })
                .is_err()
        );
        assert_eq!(
            validate_socket_mode_for_access(0o660, AccessMode::ReadOnly),
            Ok(0o660)
        );
    }

    #[test]
    fn socket_path_rejects_relative_traversal_and_overlong() {
        assert!(validate_socket_path(Path::new("/run/rustkube/cri.sock")).is_ok());
        assert!(validate_socket_path(Path::new("cri.sock")).is_err());
        assert!(validate_socket_path(Path::new("/run/../tmp/cri.sock")).is_err());
        assert!(validate_socket_path(Path::new("/run/./cri.sock")).is_err());
        assert!(validate_socket_path(Path::new("/run/")).is_err());
        let too_long = format!("/{}", "a".repeat(107));
        assert!(validate_socket_path(Path::new(&too_long)).is_err());
    }

    #[test]
    fn three_tier_rpc_gate_matches_lean_proof() {
        for &m in READ_ONLY_METHODS.iter().chain(LIST_STREAMING_METHODS) {
            assert_eq!(
                classify_method(AccessMode::ReadOnly, m),
                RpcDisposition::AllowReadOnly,
                "{m}"
            );
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: false }, m),
                RpcDisposition::AllowReadOnly,
                "{m}"
            );
            assert!(!MUTATING_METHODS.contains(&m), "{m} in both lists");
        }
        for &m in MUTATING_METHODS {
            assert_eq!(
                classify_method(AccessMode::ReadOnly, m),
                RpcDisposition::PermissionDenied,
                "{m}"
            );
        }
        for &m in LIFECYCLE_METHODS {
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: false }, m),
                RpcDisposition::AllowLifecycle,
                "{m}"
            );
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: true }, m),
                RpcDisposition::AllowLifecycle,
                "{m}"
            );
        }
        assert_eq!(
            classify_method(
                AccessMode::ReadWrite { allow_exec: false },
                EXEC_SYNC_METHOD
            ),
            RpcDisposition::PermissionDenied
        );
        assert_eq!(
            classify_method(AccessMode::ReadWrite { allow_exec: true }, EXEC_SYNC_METHOD),
            RpcDisposition::AllowExecSync
        );
        for &m in STREAMING_EXEC_METHODS {
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: false }, m),
                RpcDisposition::PermissionDenied
            );
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: true }, m),
                RpcDisposition::Unimplemented
            );
        }
        for &m in UNSUPPORTED_MUTATING_METHODS {
            assert_eq!(
                classify_method(AccessMode::ReadWrite { allow_exec: true }, m),
                RpcDisposition::Unimplemented
            );
        }
        assert_eq!(
            classify_method(
                AccessMode::ReadOnly,
                "/runtime.v1.RuntimeService/UnknownRpc"
            ),
            RpcDisposition::Unimplemented
        );
    }

    #[test]
    fn cri_id_and_timeout_clamping() {
        assert!(validate_cri_id("uid", "pod-uid-123").is_ok());
        assert!(validate_cri_id("uid", "").is_err());
        assert!(validate_cri_id("uid", "..").is_err());
        assert!(validate_cri_id("uid", "a/b").is_err());
        assert!(validate_cri_id("uid", "a\\b").is_err());
        assert!(validate_cri_id("uid", "a\0b").is_err());
        assert!(validate_cri_id("uid", &"a".repeat(256)).is_err());

        assert_eq!(clamp_exec_timeout(0), Duration::from_secs(30));
        assert_eq!(clamp_exec_timeout(-5), Duration::from_secs(30));
        assert_eq!(clamp_exec_timeout(12), Duration::from_secs(12));
        assert_eq!(clamp_exec_timeout(9999), Duration::from_secs(300));

        assert_eq!(clamp_stop_timeout(-10), Duration::ZERO);
        assert_eq!(clamp_stop_timeout(0), Duration::ZERO);
        assert_eq!(clamp_stop_timeout(45), Duration::from_secs(45));
        assert_eq!(clamp_stop_timeout(9999), Duration::from_secs(300));
    }

    #[test]
    fn peer_allowlist_defaults_to_root_and_owner_only() {
        let allow = build_peer_uid_allowlist(1000, &[]);
        assert!(allow.contains(&0));
        assert!(allow.contains(&1000));
        assert!(!allow.contains(&1001));

        let extended = build_peer_uid_allowlist(1000, &[2000, 0, 1000]);
        assert_eq!(&*extended, &[0, 1000, 2000]);
    }
}
