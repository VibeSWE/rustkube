//! Opt-in CRI v1 Unix socket server wiring for `rustkube agent`
//! (`--features cri-server`, `--expose-cri-socket <PATH>`, optional
//! `--cri-socket-rw` and `--cri-socket-allow-exec`).
//!
//! Enforces the N2 & N3 security invariants (`RustKube.N2CriServerSecurity`,
//! `RustKube.N3CriRwSecurity`):
//! - Disabled by default (`None`); never binds a socket unless explicitly opted in.
//! - Fails closed when built without `--features cri-server`.
//! - Read-only mode permits `0600` (default) or `0660`; read-write mode
//!   (`--cri-socket-rw`) strictly requires `0600` owner-only permissions.
//! - `--cri-socket-allow-exec` strictly requires `--cri-socket-rw`.
//! - Validates absolute Unix socket paths (`<= 107` bytes, no `.`/`..`/NUL).

use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "cri-server")]
use std::sync::{Mutex, PoisonError};
#[cfg(feature = "cri-server")]
use std::time::Duration;

use rustkube_server_single::node_metrics::UsageMode;
use rustkube_server_single::{NodeImageService, NodePodRuntime};

use super::{AgentConfig, AgentError};

/// Default-OFF configuration for `--expose-cri-socket`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExposeCriSocketConfig {
    /// Socket path to bind when opted in (`None` = disabled).
    pub socket_path: Option<PathBuf>,
    /// POSIX socket permissions (`0o600` default; `0o660` allowed only in
    /// read-only mode; read-write mode strictly requires `0o600`).
    pub socket_mode: Option<u32>,
    /// Additional Unix UIDs permitted via `SO_PEERCRED` beyond root (`0`) and
    /// the agent's effective UID.
    pub allowed_uids: Vec<u32>,
    /// Opt-in hardened read-write lifecycle facade (`--cri-socket-rw`, default OFF).
    pub read_write: bool,
    /// Opt-in bounded `ExecSync` RPC (`--cri-socket-allow-exec`, default OFF;
    /// requires `--cri-socket-rw`).
    pub allow_exec: bool,
}

/// Parses an octal mode string (e.g. `"0600"` or `"600"`).
pub(super) fn parse_socket_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.strip_prefix("0o").unwrap_or(raw);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(format!(
            "--cri-socket-mode {raw:?} must be an octal permission mode (0600 or 0660)"
        ));
    }
    let mode = u32::from_str_radix(trimmed, 8)
        .map_err(|e| format!("--cri-socket-mode {raw:?} is out of range: {e}"))?;
    if mode != 0o600 && mode != 0o660 {
        return Err(format!(
            "--cri-socket-mode {mode:#o} is not allowed (permitted: 0600 or 0660; world-accessible sockets are forbidden)"
        ));
    }
    Ok(mode)
}

/// Parses a Unix UID for `--cri-socket-allowed-uid`.
pub(super) fn parse_allowed_uid(raw: &str) -> Result<u32, String> {
    raw.parse::<u32>().map_err(|e| {
        format!("--cri-socket-allowed-uid {raw:?} must be a non-negative integer UID: {e}")
    })
}

/// Validates `--expose-cri-socket` flags (fail closed on missing feature,
/// orphaned companion flags, RW/exec ordering, world-accessible or RW-group
/// mode, or invalid path).
pub(super) fn validate_config(cfg: &ExposeCriSocketConfig) -> Result<(), String> {
    validate_config_with_feature(cfg, cfg!(feature = "cri-server"))
}

fn validate_config_with_feature(
    cfg: &ExposeCriSocketConfig,
    feature_compiled: bool,
) -> Result<(), String> {
    let Some(path) = &cfg.socket_path else {
        if cfg.socket_mode.is_some() {
            return Err("--cri-socket-mode requires --expose-cri-socket".to_owned());
        }
        if !cfg.allowed_uids.is_empty() {
            return Err("--cri-socket-allowed-uid requires --expose-cri-socket".to_owned());
        }
        if cfg.read_write {
            return Err("--cri-socket-rw requires --expose-cri-socket".to_owned());
        }
        if cfg.allow_exec {
            return Err(
                "--cri-socket-allow-exec requires --expose-cri-socket and --cri-socket-rw"
                    .to_owned(),
            );
        }
        return Ok(());
    };
    if !feature_compiled {
        return Err("--expose-cri-socket requires a build with --features cri-server".to_owned());
    }
    if cfg.allow_exec && !cfg.read_write {
        return Err("--cri-socket-allow-exec requires --cri-socket-rw".to_owned());
    }
    let Some(s) = path.to_str() else {
        return Err(format!(
            "--expose-cri-socket {} must be valid UTF-8",
            path.display()
        ));
    };
    if !s.starts_with('/')
        || s.len() <= 1
        || s.len() > 107
        || s.contains('\0')
        || s.ends_with('/')
        || s.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(format!(
            "--expose-cri-socket {s:?} must be a clean absolute Unix socket path (<= 107 bytes)"
        ));
    }
    let effective_mode = cfg.socket_mode.unwrap_or(0o600);
    if cfg.read_write {
        if effective_mode != 0o600 {
            return Err(format!(
                "--cri-socket-rw strictly requires socket mode 0600 (got {effective_mode:#o}; 0660 is forbidden)"
            ));
        }
    } else if effective_mode != 0o600 && effective_mode != 0o660 {
        return Err(format!(
            "--cri-socket-mode {effective_mode:#o} is not allowed (permitted: 0600 or 0660)"
        ));
    }
    Ok(())
}

/// Lifecycle guard for an optional CRI v1 Unix socket server.
pub(super) struct CriSocketGuard {
    #[cfg(feature = "cri-server")]
    handle: Mutex<Option<rustkube_cri_server::GrpcServerHandle>>,
}

impl CriSocketGuard {
    /// No CRI socket exposed.
    #[must_use]
    pub(super) fn none() -> Self {
        #[cfg(feature = "cri-server")]
        {
            Self {
                handle: Mutex::new(None),
            }
        }
        #[cfg(not(feature = "cri-server"))]
        {
            Self {}
        }
    }

    /// Starts the CRI server when `--expose-cri-socket` is set.
    pub(super) fn maybe_start(
        cfg: &AgentConfig,
        runtime: Arc<NodePodRuntime>,
        images: Arc<NodeImageService>,
        pods: Option<rk_kubelet::KubeletPodLookup>,
    ) -> Result<Self, AgentError> {
        let usage = super::AgentKubelet::usage_mode(cfg);
        Self::start(
            &cfg.cri_server,
            &cfg.data_dir,
            &usage,
            runtime,
            images,
            pods,
        )
    }

    /// [`Self::maybe_start`] for the image store under `data_dir` and the
    /// container cgroups of `usage`.
    pub(super) fn start(
        cfg: &ExposeCriSocketConfig,
        data_dir: &Path,
        usage: &UsageMode,
        runtime: Arc<NodePodRuntime>,
        images: Arc<NodeImageService>,
        pods: Option<rk_kubelet::KubeletPodLookup>,
    ) -> Result<Self, AgentError> {
        let Some(socket_path) = &cfg.socket_path else {
            return Ok(Self::none());
        };
        #[cfg(feature = "cri-server")]
        {
            let mut srv_cfg = rustkube_cri_server::CriServerConfig::new(socket_path.clone());
            srv_cfg.pods = pods;
            let (metered, usage) = (Arc::clone(&runtime), usage.clone());
            srv_cfg.metrics = Some(rustkube_cri_server::MetricsSource::new(
                rustkube_server_single::runtime_cadvisor_descriptors(),
                move || {
                    let (runtime, usage) = (Arc::clone(&metered), usage.clone());
                    async move {
                        rustkube_server_single::runtime_cadvisor_families(&runtime, &usage).await
                    }
                },
            ));
            srv_cfg.socket_mode = cfg
                .socket_mode
                .unwrap_or(rustkube_cri_server::DEFAULT_SOCKET_MODE);
            srv_cfg.access_mode = if cfg.read_write {
                rustkube_cri_server::AccessMode::ReadWrite {
                    allow_exec: cfg.allow_exec,
                }
            } else {
                rustkube_cri_server::AccessMode::ReadOnly
            };
            srv_cfg.allowed_uids.clone_from(&cfg.allowed_uids);
            srv_cfg.image_fs_root = Some(data_dir.join("images"));
            let handle =
                rustkube_cri_server::serve_cri(&srv_cfg, runtime, images).map_err(|e| {
                    super::agent_err(format!("expose CRI socket {}: {e}", socket_path.display()))
                })?;
            Ok(Self {
                handle: Mutex::new(Some(handle)),
            })
        }
        #[cfg(not(feature = "cri-server"))]
        {
            let _ = (socket_path, data_dir, usage, runtime, images, pods);
            Err(super::agent_err(
                "--expose-cri-socket requires a build with --features cri-server",
            ))
        }
    }

    /// Gracefully stops the CRI server and unlinks its socket inode.
    #[cfg(feature = "cri-server")]
    pub(super) async fn shutdown(&self) {
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            h.shutdown(Duration::from_secs(2)).await;
        }
    }

    /// No-op when compiled without `--features cri-server`.
    #[cfg(not(feature = "cri-server"))]
    pub(super) async fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_off_and_feature_gate_fail_closed() {
        assert!(validate_config_with_feature(&ExposeCriSocketConfig::default(), false).is_ok());

        let orphan_mode = ExposeCriSocketConfig {
            socket_mode: Some(0o600),
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&orphan_mode, true).is_err());

        let orphan_uid = ExposeCriSocketConfig {
            allowed_uids: vec![1000],
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&orphan_uid, true).is_err());

        let orphan_rw = ExposeCriSocketConfig {
            read_write: true,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&orphan_rw, true).is_err());

        let orphan_exec = ExposeCriSocketConfig {
            allow_exec: true,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&orphan_exec, true).is_err());

        let enabled = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/rustkube/cri.sock")),
            socket_mode: Some(0o600),
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&enabled, false).is_err());
        assert!(validate_config_with_feature(&enabled, true).is_ok());
    }

    #[test]
    fn rw_mode_requires_0600_and_exec_requires_rw() {
        let exec_no_rw = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/rustkube/cri.sock")),
            socket_mode: Some(0o600),
            read_write: false,
            allow_exec: true,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&exec_no_rw, true).is_err());

        let rw_0660 = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/rustkube/cri.sock")),
            socket_mode: Some(0o660),
            read_write: true,
            allow_exec: false,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&rw_0660, true).is_err());

        let rw_0600 = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/rustkube/cri.sock")),
            socket_mode: Some(0o600),
            read_write: true,
            allow_exec: false,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&rw_0600, false).is_err());
        assert!(validate_config_with_feature(&rw_0600, true).is_ok());

        let rw_exec_0600 = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/rustkube/cri.sock")),
            socket_mode: None,
            read_write: true,
            allow_exec: true,
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&rw_exec_0600, true).is_ok());
    }

    #[test]
    fn socket_mode_and_path_reject_unsafe_inputs() {
        assert_eq!(parse_socket_mode("0600"), Ok(0o600));
        assert_eq!(parse_socket_mode("660"), Ok(0o660));
        assert!(parse_socket_mode("0644").is_err());
        assert!(parse_socket_mode("0666").is_err());
        assert!(parse_socket_mode("0777").is_err());

        let traversal = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("/run/../tmp/cri.sock")),
            socket_mode: Some(0o600),
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&traversal, true).is_err());

        let relative = ExposeCriSocketConfig {
            socket_path: Some(PathBuf::from("cri.sock")),
            socket_mode: Some(0o600),
            ..ExposeCriSocketConfig::default()
        };
        assert!(validate_config_with_feature(&relative, true).is_err());
    }
}
