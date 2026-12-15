//! Compact cold-path kubelet error (`8 B` boxed pointer, AGENTS.md template 2).

use core::fmt;

use rk_client_api::ClientError;

/// Error category (drives retry / status-reason decisions).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ErrorKind {
    /// API server call failed (`RkClient`).
    Api,
    /// Container runtime (`PodRuntime`) failure.
    Runtime,
    /// Image pull / lookup failure (`ErrImagePull`).
    Image,
    /// `imagePullPolicy: Never` and the image is absent (`ErrImageNeverPull`).
    ImageNeverPull,
    /// Volume setup / teardown failure (`FailedMount`).
    Volume,
    /// Pod network (CNI) setup / teardown failure.
    Network,
    /// Container configuration could not be generated
    /// (`CreateContainerConfigError`: missing ConfigMap/Secret key, bad env).
    Config,
    /// Wire encode / decode failure.
    Codec,
    /// Invalid input (bad name, unsupported field).
    Invalid,
    /// Object or runtime entity not found.
    NotFound,
    /// Feature intentionally unsupported by this build (e.g. `shareProcessNamespace`).
    Unsupported,
    /// Operation timed out.
    Timeout,
    /// The kubelet is shutting down.
    Shutdown,
    /// The runtime refused a container start because it needs the device
    /// cgroup (a non-privileged `hostPath` device bind) and the device
    /// program could not be attached (F-301):
    /// [`crate::events::reason::DEVICE_CGROUP_UNAVAILABLE`].
    DeviceCgroupUnavailable,
    /// Node registration refused to adopt the stored Node: its pod CIDR
    /// fields disagree, or the configured pod CIDR differs from its stored
    /// primary (F-326 D11: the embedding server withholds its local kubelet
    /// instead of failing startup).
    PodCidrRefused,
}

impl ErrorKind {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Runtime => "runtime",
            Self::Image => "image",
            Self::ImageNeverPull => "image-never-pull",
            Self::Volume => "volume",
            Self::Network => "network",
            Self::Config => "config",
            Self::Codec => "codec",
            Self::Invalid => "invalid",
            Self::NotFound => "not-found",
            Self::Unsupported => "unsupported",
            Self::Timeout => "timeout",
            Self::Shutdown => "shutdown",
            Self::DeviceCgroupUnavailable => "device-cgroup-unavailable",
            Self::PodCidrRefused => "pod-cidr-refused",
        }
    }
}

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    detail: String,
    api: Option<ClientError>,
}

/// Kubelet error: one boxed pointer so `Result<T, Error>` stays small.
pub struct Error(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<Result<(), Error>>() <= 24);

/// Kubelet result alias.
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl Error {
    /// Builds an error of `kind` with `detail`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self(Box::new(ErrorInner {
            kind,
            detail: detail.into(),
            api: None,
        }))
    }

    /// Wraps an API client error with `context`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn api(context: &str, err: ClientError) -> Self {
        let kind = if err.is_not_found() {
            ErrorKind::NotFound
        } else {
            ErrorKind::Api
        };
        Self(Box::new(ErrorInner {
            kind,
            detail: format!("{context}: {err}"),
            api: Some(err),
        }))
    }

    /// Category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// Underlying API error, if any.
    #[must_use]
    pub fn api_error(&self) -> Option<&ClientError> {
        self.0.api.as_ref()
    }

    /// `true` for an HTTP 409 Conflict from the API server.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        self.0.api.as_ref().is_some_and(ClientError::is_conflict)
    }

    /// `true` for an HTTP 404 / runtime not-found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.0.kind == ErrorKind::NotFound
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({}: {})", self.0.kind.as_str(), self.0.detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind.as_str(), self.0.detail)
    }
}

impl std::error::Error for Error {}

/// Shorthand constructor used across the crate.
#[cold]
#[inline(never)]
pub(crate) fn err(kind: ErrorKind, detail: impl Into<String>) -> Error {
    Error::new(kind, detail)
}
