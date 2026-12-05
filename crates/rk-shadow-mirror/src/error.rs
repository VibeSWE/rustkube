//! Compact cold-path error type for `rk-shadow-mirror`.

use core::fmt;

use rk_client_api::ClientError;

/// Coarse failure classification for [`MirrorError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum MirrorErrorKind {
    /// Invalid configuration, kubeconfig, or CLI flag.
    Config,
    /// Defense-in-depth read-only source guard rejected a non-GET operation.
    SourceReadOnlyViolation,
    /// Discovery endpoint fetch or decode failed.
    Discovery,
    /// Source cluster read (`GET` / `LIST` / `WATCH`) failed.
    SourceApi,
    /// Target cluster read or replay write failed.
    TargetApi,
    /// JSON / wire payload decoding or normalization failed.
    Codec,
    /// Mirrored CRD did not reach `Established=True` within the timeout.
    CrdNotEstablished,
    /// Source and target diverged during equality verification.
    VerifyDrift,
    /// Observability `/healthz` + `/metrics` server bind or serve error.
    StatusServer,
    /// Operation was cancelled via shutdown signal.
    Cancelled,
}

impl fmt::Display for MirrorErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Config => "config",
            Self::SourceReadOnlyViolation => "source read-only violation",
            Self::Discovery => "discovery",
            Self::SourceApi => "source api",
            Self::TargetApi => "target api",
            Self::Codec => "codec",
            Self::CrdNotEstablished => "crd not established",
            Self::VerifyDrift => "verify drift",
            Self::StatusServer => "status server",
            Self::Cancelled => "cancelled",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug)]
struct MirrorErrorInner {
    kind: MirrorErrorKind,
    message: String,
    source_client: Option<ClientError>,
}

/// Compact boxed error (`<= 24 B`) for all shadow-mirror operations.
#[derive(Clone, Debug)]
pub struct MirrorError(Box<MirrorErrorInner>);

const _: () = assert!(core::mem::size_of::<MirrorError>() <= 24);
const _: () = assert!(core::mem::size_of::<MirrorErrorKind>() == 1);

impl MirrorError {
    #[cold]
    #[inline(never)]
    fn new(kind: MirrorErrorKind, message: String, source_client: Option<ClientError>) -> Self {
        Self(Box::new(MirrorErrorInner {
            kind,
            message,
            source_client,
        }))
    }

    /// Invalid configuration or CLI usage error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Config, message.into(), None)
    }

    /// Defense-in-depth read-only guard rejection.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn source_read_only_violation(message: impl Into<String>) -> Self {
        Self::new(
            MirrorErrorKind::SourceReadOnlyViolation,
            message.into(),
            None,
        )
    }

    /// Discovery fetch/parse failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn discovery(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Discovery, message.into(), None)
    }

    /// Source cluster API failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn source_api(context: &str, err: ClientError) -> Self {
        let message = format!("{context}: {err}");
        Self::new(MirrorErrorKind::SourceApi, message, Some(err))
    }

    /// Target cluster API failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn target_api(context: &str, err: ClientError) -> Self {
        let message = format!("{context}: {err}");
        Self::new(MirrorErrorKind::TargetApi, message, Some(err))
    }

    /// JSON or payload codec failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn codec(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Codec, message.into(), None)
    }

    /// CRD did not become `Established=True` in time.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn crd_not_established(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::CrdNotEstablished, message.into(), None)
    }

    /// Drift detected during equality verification.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn verify_drift(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::VerifyDrift, message.into(), None)
    }

    /// Status HTTP server failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn status_server(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::StatusServer, message.into(), None)
    }

    /// Shutdown / cancellation error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Cancelled, message.into(), None)
    }

    /// Error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> MirrorErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Underlying [`ClientError`] when this error originated from an API call.
    #[inline]
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        self.0.source_client.as_ref()
    }
}

impl fmt::Display for MirrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for MirrorError {}
