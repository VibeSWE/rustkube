//! Cold boxed error representation for `kctl-kubeconfig`.

use std::fmt;

/// Broad category of a [`KubeconfigError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KubeconfigErrorKind {
    /// Filesystem read or write failure.
    Io,
    /// Kubeconfig YAML was malformed or exceeded YAML parser limits.
    InvalidYaml,
    /// JSON input (for example an exec plugin response) was malformed.
    InvalidJson,
    /// Kubeconfig document structure did not match the Kubernetes `Config` schema.
    InvalidStructure,
    /// A base64 encoded `*-data` field or plugin credential was invalid.
    InvalidBase64,
    /// The selected or requested context does not exist.
    MissingContext,
    /// The selected or requested cluster does not exist.
    MissingCluster,
    /// The selected or requested user does not exist.
    MissingUser,
    /// No current context or cluster was configured.
    NoCurrentContext,
    /// In-cluster service account configuration was unavailable.
    MissingInClusterConfig,
    /// Exec credential plugin configuration was incomplete or invalid.
    InvalidExecConfig,
    /// Exec credential plugin requested an unsupported `apiVersion`.
    UnsupportedExecApiVersion,
    /// Exec credential plugin process could not be spawned or exited unsuccessfully.
    ExecPluginFailed,
    /// Exec credential plugin response did not follow the `ExecCredential` contract.
    InvalidExecPlugin,
    /// An RFC 3339 timestamp could not be parsed.
    InvalidExpiration,
    /// A proxy URL was malformed or used an unsupported scheme.
    InvalidProxyUrl,
    /// A target server URL could not be parsed for proxy resolution.
    InvalidUrl,
    /// Canonical kubeconfig serialization failed.
    Serialization,
    /// The home directory could not be determined for the default kubeconfig path.
    MissingHome,
}

impl KubeconfigErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Io => "I/O error",
            Self::InvalidYaml => "invalid kubeconfig YAML",
            Self::InvalidJson => "invalid JSON",
            Self::InvalidStructure => "invalid kubeconfig structure",
            Self::InvalidBase64 => "invalid base64 data",
            Self::MissingContext => "missing context",
            Self::MissingCluster => "missing cluster",
            Self::MissingUser => "missing user",
            Self::NoCurrentContext => "no current context",
            Self::MissingInClusterConfig => "missing in-cluster configuration",
            Self::InvalidExecConfig => "invalid exec credential configuration",
            Self::UnsupportedExecApiVersion => "unsupported exec credential API version",
            Self::ExecPluginFailed => "exec credential plugin failed",
            Self::InvalidExecPlugin => "invalid exec credential plugin response",
            Self::InvalidExpiration => "invalid RFC 3339 expiration timestamp",
            Self::InvalidProxyUrl => "invalid proxy URL",
            Self::InvalidUrl => "invalid target URL",
            Self::Serialization => "kubeconfig serialization failed",
            Self::MissingHome => "unable to determine home directory",
        }
    }
}

impl fmt::Display for KubeconfigErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct KubeconfigErrorInner {
    kind: KubeconfigErrorKind,
    detail: String,
}

/// Compact boxed kubeconfig error (`<= 24 B`).
///
/// Error details never include secrets such as bearer tokens, passwords, client keys, or exec
/// plugin output.
#[derive(Debug)]
pub struct KubeconfigError(Box<KubeconfigErrorInner>);

const _: () = assert!(core::mem::size_of::<KubeconfigError>() <= 24);

impl KubeconfigError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> KubeconfigErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message that never embeds secret material.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for KubeconfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for KubeconfigError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: KubeconfigErrorKind, detail: impl Into<String>) -> KubeconfigError {
    KubeconfigError(Box::new(KubeconfigErrorInner {
        kind,
        detail: detail.into(),
    }))
}
