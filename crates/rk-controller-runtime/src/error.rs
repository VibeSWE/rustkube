//! Compact cold-path [`ControllerError`] for `rk-controller-runtime`.
//!
//! Keeps [`ControllerError`] as a single 8-byte boxed pointer (`<= 24 B`) with
//! `#[cold] #[inline(never)]` constructors so hot reconciliation and write-gate
//! paths stay compact and inlinable.

use core::fmt;

use rk_client_api::ClientError;
use rk_informer::InformerError;
use rk_workqueue::WorkqueueError;

/// Coarse failure classification for [`ControllerError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ControllerErrorKind {
    /// Invalid controller, expectations, or leader-election configuration.
    InvalidConfig,
    /// Underlying [`rk_client_api::RkClient`] error.
    Client,
    /// Underlying [`rk_informer::InformerError`].
    Informer,
    /// Underlying [`rk_workqueue::WorkqueueError`].
    Workqueue,
    /// Active leader lease term expired or was revoked (monotonic write gate closed).
    LeaseLost,
    /// Server rejected a fenced write due to a stale fencing token.
    FencingRejected,
    /// Wire serialization or deserialization failure (e.g. `Lease` JSON/protobuf).
    Codec,
    /// Operation cancelled by shutdown or term revocation.
    Cancelled,
    /// Application-level error returned by a [`crate::Reconciler`].
    Reconcile,
}

const _: () = assert!(core::mem::size_of::<ControllerErrorKind>() == 1);

impl fmt::Display for ControllerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidConfig => "invalid config",
            Self::Client => "client error",
            Self::Informer => "informer error",
            Self::Workqueue => "workqueue error",
            Self::LeaseLost => "lease lost",
            Self::FencingRejected => "fencing rejected",
            Self::Codec => "codec error",
            Self::Cancelled => "cancelled",
            Self::Reconcile => "reconcile error",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ControllerErrorInner {
    kind: ControllerErrorKind,
    message: String,
    client: Option<ClientError>,
}

/// Compact controller-runtime error (`<= 24 B`, single boxed pointer).
#[derive(Clone, Debug, PartialEq)]
pub struct ControllerError(Box<ControllerErrorInner>);

const _: () = assert!(core::mem::size_of::<ControllerError>() <= 24);

impl ControllerError {
    #[cold]
    #[inline(never)]
    fn build(kind: ControllerErrorKind, message: String, client: Option<ClientError>) -> Self {
        Self(Box::new(ControllerErrorInner {
            kind,
            message,
            client,
        }))
    }

    /// Invalid configuration parameter.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::InvalidConfig, message.into(), None)
    }

    /// Wraps an [`rk_client_api::ClientError`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_client(err: ClientError) -> Self {
        let msg = err.to_string();
        Self::build(ControllerErrorKind::Client, msg, Some(err))
    }

    /// Wraps an [`rk_informer::InformerError`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_informer(err: &InformerError) -> Self {
        Self::build(ControllerErrorKind::Informer, err.to_string(), None)
    }

    /// Wraps an [`rk_workqueue::WorkqueueError`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_workqueue(err: &WorkqueueError) -> Self {
        Self::build(ControllerErrorKind::Workqueue, err.to_string(), None)
    }

    /// Leadership term was revoked or its monotonic write gate closed.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn lease_lost(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::LeaseLost, message.into(), None)
    }

    /// Write rejected by fencing token check.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn fencing_rejected(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::FencingRejected, message.into(), None)
    }

    /// Wire encode/decode error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn codec(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::Codec, message.into(), None)
    }

    /// Cancelled operation.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::Cancelled, message.into(), None)
    }

    /// Reconciler-level failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn reconcile(message: impl Into<String>) -> Self {
        Self::build(ControllerErrorKind::Reconcile, message.into(), None)
    }

    /// Coarse error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ControllerErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Underlying [`ClientError`] when `kind() == ControllerErrorKind::Client`.
    #[inline]
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        self.0.client.as_ref()
    }
}

impl fmt::Display for ControllerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for ControllerError {}

impl From<ClientError> for ControllerError {
    fn from(err: ClientError) -> Self {
        Self::from_client(err)
    }
}

impl From<InformerError> for ControllerError {
    fn from(err: InformerError) -> Self {
        Self::from_informer(&err)
    }
}

impl From<WorkqueueError> for ControllerError {
    fn from(err: WorkqueueError) -> Self {
        Self::from_workqueue(&err)
    }
}
