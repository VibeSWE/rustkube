//! Security policy for the opt-in read-only CRI v1 Unix socket server.
//!
//! 1-to-1 Rust enforcement of the invariants proved in
//! `RustKube.N2CriServerSecurity`:
//! - Socket path must be canonical absolute (`<= 107` bytes, no `.` / `..` / NUL).
//! - Socket mode must be `0o600` (owner-only, default) or `0o660` (owner+group);
//!   world bits (`mode & 0o007 != 0`) and special/execute bits are always rejected.
//! - In read-only mode (N2), only the 13 read-only CRI v1 methods are allowed;
//!   all 16 mutating/exec/attach/port-forward/pull/remove methods return
//!   `PermissionDenied`; any unknown method returns `Unimplemented`.
//! - `SO_PEERCRED` peer UID allowlist defaults to `[0, geteuid()]` plus any
//!   explicitly configured `--cri-socket-allowed-uid` values.

use std::path::Path;
use std::sync::Arc;

/// Default owner-only POSIX mode for the exposed CRI Unix socket (`0600`).
pub const DEFAULT_SOCKET_MODE: u32 = 0o600;

/// Maximum permitted POSIX mode when group access is explicitly requested (`0660`).
pub const GROUP_SOCKET_MODE: u32 = 0o660;

/// Maximum Linux `sockaddr_un.sun_path` length excluding trailing NUL (`108 - 1`).
pub const MAX_UNIX_SOCKET_PATH_LEN: usize = 107;

/// Operating access mode of the exposed CRI socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AccessMode {
    /// Strict read-only inspection (`crictl ps/pods/inspect/images/stats`,
    /// monitoring agents). Every mutating or exec/pull RPC returns
    /// `PERMISSION_DENIED`.
    #[default]
    ReadOnly,
}

/// Dispatch decision for a CRI gRPC method path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcDisposition {
    /// Allowed read-only inspection RPC.
    AllowReadOnly,
    /// Known mutating / exec / pull RPC blocked by read-only policy.
    PermissionDenied,
    /// Unknown RPC method path (default deny).
    Unimplemented,
}

/// All 13 allowlisted read-only CRI v1 RPC paths.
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
    "/runtime.v1.ImageService/ListImages",
    "/runtime.v1.ImageService/ImageStatus",
    "/runtime.v1.ImageService/ImageFsInfo",
];

/// All known mutating / exec / attach / port-forward / pull / remove CRI v1 RPC paths.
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

/// Classifies a CRI gRPC method path under `mode` (default-deny).
#[must_use]
pub fn classify_method(_mode: AccessMode, method: &str) -> RpcDisposition {
    if READ_ONLY_METHODS.contains(&method) {
        RpcDisposition::AllowReadOnly
    } else if MUTATING_METHODS.contains(&method) {
        RpcDisposition::PermissionDenied
    } else {
        RpcDisposition::Unimplemented
    }
}

/// Validates a POSIX mode for `--expose-cri-socket`.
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
            assert!(validate_socket_mode(bad).is_err(), "mode {bad:#o} must fail");
        }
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
    fn readonly_gate_blocks_all_mutating_and_unknown_methods() {
        for &m in READ_ONLY_METHODS {
            assert_eq!(
                classify_method(AccessMode::ReadOnly, m),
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
        assert_eq!(
            classify_method(AccessMode::ReadOnly, "/runtime.v1.RuntimeService/UnknownRpc"),
            RpcDisposition::Unimplemented
        );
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
