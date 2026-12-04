//! Structured error types for `rk-cni`, including standard CNI 1.0/1.1 error codes.

use core::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// CNI error code: incompatible CNI version.
pub const ERR_INCOMPATIBLE_VERSION: u32 = 1;
/// CNI error code: unsupported field in network configuration.
pub const ERR_UNSUPPORTED_FIELD: u32 = 2;
/// CNI error code: container unknown or does not exist.
pub const ERR_UNKNOWN_CONTAINER: u32 = 3;
/// CNI error code: invalid necessary environment variables (`CNI_COMMAND`, `CNI_CONTAINERID`, etc.).
pub const ERR_INVALID_ENV_VARS: u32 = 4;
/// CNI error code: I/O failure.
pub const ERR_IO_FAILURE: u32 = 5;
/// CNI error code: failed to decode content.
pub const ERR_FAILED_DECODE: u32 = 6;
/// CNI error code: invalid network config.
pub const ERR_INVALID_NETWORK_CONFIG: u32 = 7;
/// CNI error code: try again later.
pub const ERR_TRY_AGAIN_LATER: u32 = 11;
/// CNI 1.1.0 `STATUS` error code: plugin is not available.
pub const ERR_PLUGIN_NOT_AVAILABLE: u32 = 50;
/// CNI 1.1.0 `STATUS` error code: plugin is available with limited capacity.
pub const ERR_PLUGIN_LIMITED_AVAILABILITY: u32 = 51;

/// Structured error returned on stdout by a CNI plugin (CNI Spec §4).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CniPluginError {
    /// CNI spec version reported by the plugin, if present.
    #[serde(
        rename = "cniVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cni_version: Option<String>,
    /// Numeric CNI error code (1-99 reserved by the CNI specification; >= 100 plugin-specific).
    pub code: u32,
    /// Short human-readable error message.
    pub msg: String,
    /// Additional diagnostic details.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
    /// Plugin type that emitted the error (populated by the runner).
    #[serde(skip)]
    pub plugin: String,
    /// CNI command that failed (populated by the runner).
    #[serde(skip)]
    pub command: String,
    /// Process exit status code, if terminated normally.
    #[serde(skip)]
    pub exit_code: Option<i32>,
    /// Captured stderr output from the plugin subprocess.
    #[serde(skip)]
    pub stderr: String,
}

impl fmt::Display for CniPluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CNI plugin '{}' {} failed (code={}): {}",
            self.plugin, self.command, self.code, self.msg
        )?;
        if !self.details.is_empty() {
            write!(f, " ({})", self.details)?;
        }
        if !self.stderr.is_empty() {
            write!(f, " [stderr: {}]", self.stderr.trim())?;
        }
        Ok(())
    }
}

impl std::error::Error for CniPluginError {}

/// Detailed error variants for `rk-cni`.
#[derive(Debug)]
pub enum CniErrorKind {
    /// Filesystem or OS I/O error.
    Io {
        /// Human-readable operation context.
        context: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// JSON serialization or deserialization error.
    Json {
        /// Human-readable operation context.
        context: String,
        /// Underlying JSON error.
        source: serde_json::Error,
    },
    /// Candidate config files exist in `conf_dir`, but none of them is a
    /// usable network configuration (lenient discovery only).
    NoNetworkConfig {
        /// Directory searched for `.conflist`, `.conf`, and `.json` files.
        conf_dir: PathBuf,
    },
    /// No network is configured at all: `conf_dir` does not exist or holds
    /// zero `.conflist` / `.conf` / `.json` config files. The ONLY discovery
    /// outcome under which a teardown without journal state may be a no-op —
    /// a dangling / looping symlink or a candidate vanishing mid-scan is an
    /// I/O error instead.
    NoNetworkConfigured {
        /// Directory searched.
        conf_dir: PathBuf,
    },
    /// A journal record exists but is malformed: its content contradicts
    /// its file-name suffix (e.g. a `.deleting` record holding
    /// `state: committed`). Never valid attachment state.
    MalformedRecord {
        /// Record path.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// Network configuration, plugin spec, or arguments were invalid.
    InvalidConfig {
        /// Validation failure description.
        message: String,
    },
    /// Requested CNI plugin executable was not found in any configured binary directory.
    PluginNotFound {
        /// Plugin `type` name.
        plugin: String,
        /// Directories searched.
        searched: Vec<PathBuf>,
    },
    /// CNI plugin exited with a non-zero status or returned a CNI error payload.
    PluginFailed(CniPluginError),
    /// CNI plugin exceeded its execution deadline and was killed.
    PluginTimeout {
        /// Plugin `type` name.
        plugin: String,
        /// CNI command name.
        command: String,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Plugin or network configuration CNI version is incompatible with the requested command.
    UnsupportedVersion {
        /// Minimum or required version.
        required: String,
        /// Actual version encountered.
        found: String,
    },
    /// CNI plugin configuration is incompatible with the node's underlay interface.
    IncompatibleUnderlay {
        /// Plugin `type` or backend name (e.g., `flannel (host-gw)`).
        plugin: String,
        /// Underlay interface name (e.g., `tailscale0`).
        underlay: String,
        /// Detailed explanation of the incompatibility.
        reason: String,
    },
    /// Network namespace creation, entry, or teardown failed.
    Netns {
        /// Operation context.
        context: String,
        /// Error message.
        message: String,
    },
    /// Kernel `NETLINK_ROUTE` interaction failed.
    Netlink {
        /// Operation context.
        context: String,
        /// Error message.
        message: String,
    },
    /// Durable write-ahead journal operation failed.
    Journal {
        /// Operation context.
        context: String,
        /// Error message.
        message: String,
    },
    /// Deterministic crash-injection point triggered during testing.
    SimulatedCrash {
        /// Name of the triggered failpoint.
        point: &'static str,
    },
}

/// Compact boxed error type returned by `rk-cni` operations (8 bytes on the stack).
#[derive(Debug)]
pub struct CniError {
    kind: Box<CniErrorKind>,
}

impl CniError {
    /// Wrap a [`CniErrorKind`] into a [`CniError`].
    #[inline]
    pub fn new(kind: CniErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
        }
    }

    /// Borrow the inner [`CniErrorKind`].
    #[inline]
    pub fn kind(&self) -> &CniErrorKind {
        &self.kind
    }

    /// Construct an I/O error with context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::new(CniErrorKind::Io {
            context: context.into(),
            source,
        })
    }

    /// Construct a JSON error with context.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::new(CniErrorKind::Json {
            context: context.into(),
            source,
        })
    }

    /// Construct an invalid-configuration error.
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::new(CniErrorKind::InvalidConfig {
            message: message.into(),
        })
    }

    /// Construct a network-namespace error.
    pub fn netns(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(CniErrorKind::Netns {
            context: context.into(),
            message: message.into(),
        })
    }

    /// Construct a netlink error.
    pub fn netlink(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(CniErrorKind::Netlink {
            context: context.into(),
            message: message.into(),
        })
    }

    /// `true` only for [`CniErrorKind::NoNetworkConfigured`] (missing or
    /// empty config directory).
    #[must_use]
    pub fn is_no_network_configured(&self) -> bool {
        matches!(*self.kind, CniErrorKind::NoNetworkConfigured { .. })
    }

    /// `true` when a journal record exists but is corrupt: undecodable JSON
    /// ([`CniErrorKind::Json`]) or content contradicting its suffix
    /// ([`CniErrorKind::MalformedRecord`]).
    #[must_use]
    pub fn is_corrupt_record(&self) -> bool {
        matches!(
            *self.kind,
            CniErrorKind::Json { .. } | CniErrorKind::MalformedRecord { .. }
        )
    }

    /// Construct a journal error.
    pub fn journal(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(CniErrorKind::Journal {
            context: context.into(),
            message: message.into(),
        })
    }

    /// Return the structured [`CniPluginError`] if this error originated from a plugin failure.
    pub fn plugin_error(&self) -> Option<&CniPluginError> {
        match self.kind.as_ref() {
            CniErrorKind::PluginFailed(err) => Some(err),
            _ => None,
        }
    }
}

impl fmt::Display for CniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind.as_ref() {
            CniErrorKind::Io { context, source } => write!(f, "{context}: {source}"),
            CniErrorKind::Json { context, source } => write!(f, "{context}: {source}"),
            CniErrorKind::NoNetworkConfig { conf_dir } => {
                write!(
                    f,
                    "no valid CNI network configuration found in {}",
                    conf_dir.display()
                )
            }
            CniErrorKind::NoNetworkConfigured { conf_dir } => {
                write!(
                    f,
                    "no CNI network configured (no config files in {})",
                    conf_dir.display()
                )
            }
            CniErrorKind::MalformedRecord { path, reason } => {
                write!(
                    f,
                    "malformed CNI journal record {}: {reason}",
                    path.display()
                )
            }
            CniErrorKind::InvalidConfig { message } => write!(f, "invalid CNI config: {message}"),
            CniErrorKind::PluginNotFound { plugin, searched } => {
                write!(f, "CNI plugin '{plugin}' not found in {searched:?}")
            }
            CniErrorKind::PluginFailed(err) => fmt::Display::fmt(err, f),
            CniErrorKind::PluginTimeout {
                plugin,
                command,
                timeout_ms,
            } => {
                write!(
                    f,
                    "CNI plugin '{plugin}' {command} timed out after {timeout_ms}ms"
                )
            }
            CniErrorKind::UnsupportedVersion { required, found } => {
                write!(f, "unsupported CNI version '{found}' (requires {required})")
            }
            CniErrorKind::IncompatibleUnderlay {
                plugin,
                underlay,
                reason,
            } => {
                write!(
                    f,
                    "CNI plugin '{plugin}' is incompatible with underlay '{underlay}': {reason}"
                )
            }
            CniErrorKind::Netns { context, message } => write!(f, "netns {context}: {message}"),
            CniErrorKind::Netlink { context, message } => write!(f, "netlink {context}: {message}"),
            CniErrorKind::Journal { context, message } => write!(f, "journal {context}: {message}"),
            CniErrorKind::SimulatedCrash { point } => {
                write!(f, "simulated crash at failpoint '{point}'")
            }
        }
    }
}

impl std::error::Error for CniError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self.kind.as_ref() {
            CniErrorKind::Io { source, .. } => Some(source),
            CniErrorKind::Json { source, .. } => Some(source),
            CniErrorKind::PluginFailed(err) => Some(err),
            _ => None,
        }
    }
}
