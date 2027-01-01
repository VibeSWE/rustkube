//! Cold boxed error representation and exit codes for `kctl-cmd-core`.

use std::fmt;

use kctl_client::ClientError;
use kctl_discovery::DiscoveryError;
use kctl_dyndoc::Error as DocError;
use kctl_gotemplate::TemplateError;
use kctl_kubeconfig::KubeconfigError;
use kctl_kustomize::KustomizeError;
use kctl_openapi::OpenApiError;
use kctl_patch::PatchError;
use kctl_query::QueryError;
use kctl_table::TableError;
use kctl_wire::WireError;
use kctl_yaml::YamlError;

/// Broad category of a [`CmdError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum CmdErrorKind {
    /// Invalid command-line invocation or conflicting arguments.
    Usage,
    /// Local filesystem I/O failed.
    Io,
    /// JSON, YAML, or wire decoding failed.
    Decode,
    /// Kubernetes API request failed or returned a non-success status.
    Api,
    /// The requested resource or object does not exist.
    NotFound,
    /// A write conflicted with existing state.
    Conflict,
    /// An operation exceeded its timeout or deadline.
    Timeout,
    /// Kubeconfig loading or context resolution failed.
    Kubeconfig,
    /// API discovery failed.
    Discovery,
    /// A Kustomize build failed.
    Kustomize,
    /// Serialization, patching, query, or template evaluation failed.
    Transform,
    /// The requested command or output mode is not supported.
    Unsupported,
    /// `diff` found differences between live and desired state.
    DiffFound,
    /// Preformatted error message rendered without a category prefix.
    Plain,
    /// Any other command failure.
    Other,
}

impl CmdErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Usage => "usage error",
            Self::Io => "I/O error",
            Self::Decode => "decode error",
            Self::Api => "API error",
            Self::NotFound => "not found",
            Self::Conflict => "conflict",
            Self::Timeout => "timeout",
            Self::Kubeconfig => "kubeconfig error",
            Self::Discovery => "discovery error",
            Self::Kustomize => "kustomize error",
            Self::Transform => "transform error",
            Self::Unsupported => "unsupported operation",
            Self::DiffFound | Self::Plain => "",
            Self::Other => "error",
        }
    }

    const fn default_exit_code(self) -> u8 {
        let _ = self;
        1
    }
}

impl fmt::Display for CmdErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

#[derive(Debug)]
struct CmdErrorInner {
    kind: CmdErrorKind,
    exit_code: u8,
    detail: String,
}

/// Compact boxed command error (`<= 24 B`) carrying a process exit code.
#[derive(Debug)]
pub struct CmdError(Box<CmdErrorInner>);

const _: () = assert!(core::mem::size_of::<CmdError>() <= 24);

impl CmdError {
    /// Constructs a [`CmdErrorKind::Usage`] error with a human-readable detail message.
    #[must_use]
    pub fn usage(detail: impl Into<String>) -> Self {
        err_cold(CmdErrorKind::Usage, detail)
    }

    /// Constructs a preformatted error rendered without a category prefix.
    #[must_use]
    pub fn plain(detail: impl Into<String>) -> Self {
        err_cold(CmdErrorKind::Plain, detail)
    }

    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> CmdErrorKind {
        self.0.kind
    }

    /// Returns the process exit code associated with this error.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.0.exit_code
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// Overrides the exit code for this error.
    #[must_use]
    pub fn with_exit_code(mut self, exit_code: u8) -> Self {
        self.0.exit_code = exit_code;
        self
    }

    /// Combines multiple command errors into one preserving the first error's kind.
    pub(crate) fn aggregate(mut errors: Vec<Self>) -> Option<Self> {
        if errors.is_empty() {
            return None;
        }
        if errors.len() == 1 {
            return errors.pop();
        }
        let kind = errors.first().map_or(CmdErrorKind::Other, CmdError::kind);
        let detail = errors
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        Some(err_cold(kind, detail))
    }
}

impl fmt::Display for CmdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.kind.message().is_empty() {
            formatter.write_str(&self.0.detail)
        } else if self.0.detail.is_empty() {
            formatter.write_str(self.0.kind.message())
        } else if self.0.detail.starts_with("Error from server") {
            formatter.write_str(&self.0.detail)
        } else {
            write!(formatter, "{}: {}", self.0.kind, self.0.detail)
        }
    }
}

impl std::error::Error for CmdError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: CmdErrorKind, detail: impl Into<String>) -> CmdError {
    CmdError(Box::new(CmdErrorInner {
        kind,
        exit_code: kind.default_exit_code(),
        detail: detail.into(),
    }))
}

#[cold]
#[inline(never)]
pub(crate) fn diff_found_error() -> CmdError {
    CmdError(Box::new(CmdErrorInner {
        kind: CmdErrorKind::DiffFound,
        exit_code: 1,
        detail: String::new(),
    }))
}

fn server_reason_label(error: &ClientError) -> Option<&str> {
    if let Some(reason) = error.reason().filter(|value| !value.is_empty()) {
        return Some(reason);
    }
    use kctl_client::ClientErrorKind;
    match error.kind() {
        ClientErrorKind::BadRequest => Some("BadRequest"),
        ClientErrorKind::Unauthorized => Some("Unauthorized"),
        ClientErrorKind::Forbidden => Some("Forbidden"),
        ClientErrorKind::NotFound => Some("NotFound"),
        ClientErrorKind::MethodNotAllowed => Some("MethodNotAllowed"),
        ClientErrorKind::NotAcceptable => Some("NotAcceptable"),
        ClientErrorKind::Conflict => Some("Conflict"),
        ClientErrorKind::Gone => Some("Gone"),
        ClientErrorKind::PreconditionFailed => Some("PreconditionFailed"),
        ClientErrorKind::Invalid => Some("Invalid"),
        ClientErrorKind::TooManyRequests => Some("TooManyRequests"),
        ClientErrorKind::Timeout => Some("Timeout"),
        ClientErrorKind::Server => Some("InternalError"),
        _ => None,
    }
}

impl From<ClientError> for CmdError {
    fn from(error: ClientError) -> Self {
        let kind = match error.kind() {
            kctl_client::ClientErrorKind::NotFound => CmdErrorKind::NotFound,
            kctl_client::ClientErrorKind::Conflict => CmdErrorKind::Conflict,
            kctl_client::ClientErrorKind::Timeout => CmdErrorKind::Timeout,
            // The detail is upstream's whole message.
            kctl_client::ClientErrorKind::InvalidPathSegment => {
                return err_cold(CmdErrorKind::Plain, error.detail());
            }
            _ if error.status_code().is_some() => CmdErrorKind::Api,
            _ => CmdErrorKind::Other,
        };
        if error.status_code().is_some() {
            let message = error
                .status()
                .map(|status| status.message.as_str())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| error.detail());
            let message = if kind == CmdErrorKind::Api
                && error.kind() == kctl_client::ClientErrorKind::Invalid
                && message.contains("\" is invalid")
                && !message.starts_with("The ")
            {
                format!("The {message}")
            } else {
                message.to_owned()
            };
            let detail = match server_reason_label(&error) {
                Some(reason) => format!("Error from server ({reason}): {message}"),
                None => format!("Error from server: {message}"),
            };
            return err_cold(kind, detail);
        }
        err_cold(kind, error.to_string())
    }
}

impl From<DiscoveryError> for CmdError {
    fn from(error: DiscoveryError) -> Self {
        err_cold(CmdErrorKind::Discovery, error.to_string())
    }
}

impl From<KubeconfigError> for CmdError {
    fn from(error: KubeconfigError) -> Self {
        err_cold(CmdErrorKind::Kubeconfig, error.to_string())
    }
}

impl From<KustomizeError> for CmdError {
    fn from(error: KustomizeError) -> Self {
        err_cold(CmdErrorKind::Kustomize, error.to_string())
    }
}

impl From<YamlError> for CmdError {
    fn from(error: YamlError) -> Self {
        err_cold(CmdErrorKind::Decode, error.to_string())
    }
}

impl From<DocError> for CmdError {
    fn from(error: DocError) -> Self {
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}

impl From<PatchError> for CmdError {
    fn from(error: PatchError) -> Self {
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}

impl From<QueryError> for CmdError {
    fn from(error: QueryError) -> Self {
        if error.kind() == kctl_query::QueryErrorKind::MissingKey {
            return err_cold(CmdErrorKind::Plain, error.detail());
        }
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}

impl From<TemplateError> for CmdError {
    fn from(error: TemplateError) -> Self {
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}

impl From<TableError> for CmdError {
    fn from(error: TableError) -> Self {
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}

impl From<WireError> for CmdError {
    fn from(error: WireError) -> Self {
        err_cold(CmdErrorKind::Decode, error.to_string())
    }
}

impl From<OpenApiError> for CmdError {
    fn from(error: OpenApiError) -> Self {
        err_cold(CmdErrorKind::Transform, error.to_string())
    }
}
