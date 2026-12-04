//! Compact, cold-path [`InformerError`] for `rk-informer`.
//!
//! Keeps [`InformerError`] as a single 8-byte boxed pointer (`<= 24 B`) with
//! `#[cold] #[inline(never)]` constructors so hot cache lookup and event
//! dispatch paths stay compact and inlinable.

use core::fmt;

use rk_client_api::ClientError;

/// Coarse failure classification for [`InformerError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum InformerErrorKind {
    /// Underlying [`rk_client_api::RkClient`] failure.
    Client,
    /// Invalid informer, subscription, or backoff configuration.
    InvalidConfig,
    /// In-memory cache reached its configured `max_objects` cap.
    CapacityExceeded,
    /// Attempted to register a secondary index name that already exists.
    DuplicateIndex,
    /// Attempted to query an unregistered secondary index name.
    IndexNotFound,
    /// API object carried invalid metadata (e.g. empty name or mismatched namespace scope).
    InvalidObject,
    /// Informer stopped or was cancelled before completing the requested operation.
    Cancelled,
    /// List or WatchList stream violated protocol invariants (e.g. missing/zero RV
    /// or EOF before `initial-events-end`).
    WatchListProtocol,
    /// Another reflector task is already running on this [`crate::SharedIndexInformer`].
    AlreadyRunning,
}

impl fmt::Display for InformerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Client => "client error",
            Self::InvalidConfig => "invalid config",
            Self::CapacityExceeded => "capacity exceeded",
            Self::DuplicateIndex => "duplicate index",
            Self::IndexNotFound => "index not found",
            Self::InvalidObject => "invalid object",
            Self::Cancelled => "cancelled",
            Self::WatchListProtocol => "watch-list protocol error",
            Self::AlreadyRunning => "already running",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct InformerErrorInner {
    kind: InformerErrorKind,
    message: String,
    client: Option<ClientError>,
}

/// Compact informer error (`<= 24 B`, single pointer on the stack).
#[derive(Clone, Debug, PartialEq)]
pub struct InformerError(Box<InformerErrorInner>);

const _: () = assert!(core::mem::size_of::<InformerError>() <= 24);
const _: () = assert!(core::mem::size_of::<InformerErrorKind>() == 1);

impl InformerError {
    #[cold]
    #[inline(never)]
    fn build(kind: InformerErrorKind, message: String, client: Option<ClientError>) -> Self {
        Self(Box::new(InformerErrorInner {
            kind,
            message,
            client,
        }))
    }

    /// Wraps an underlying [`ClientError`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_client(err: ClientError) -> Self {
        let msg = err.to_string();
        Self::build(InformerErrorKind::Client, msg, Some(err))
    }

    /// Invalid informer, scope, backoff, or subscription configuration.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::build(InformerErrorKind::InvalidConfig, message.into(), None)
    }

    /// Store capacity limit reached (eviction-free cap enforcement).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn capacity_exceeded(attempted: usize, max_objects: usize) -> Self {
        Self::build(
            InformerErrorKind::CapacityExceeded,
            format!("informer store capacity exceeded ({attempted} > max_objects {max_objects})"),
            None,
        )
    }

    /// Duplicate secondary index registration.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn duplicate_index(name: &str) -> Self {
        Self::build(
            InformerErrorKind::DuplicateIndex,
            format!("secondary index {name:?} is already registered"),
            None,
        )
    }

    /// Query targeting an unknown secondary index.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn index_not_found(name: &str) -> Self {
        Self::build(
            InformerErrorKind::IndexNotFound,
            format!("secondary index {name:?} is not registered"),
            None,
        )
    }

    /// Object metadata violated Kubernetes naming/scope invariants.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_object(message: impl Into<String>) -> Self {
        Self::build(InformerErrorKind::InvalidObject, message.into(), None)
    }

    /// Operation aborted due to informer shutdown or cancellation.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::build(InformerErrorKind::Cancelled, message.into(), None)
    }

    /// KEP-3157 WatchList or List stream violated protocol invariants.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn watch_list_protocol(message: impl Into<String>) -> Self {
        Self::build(InformerErrorKind::WatchListProtocol, message.into(), None)
    }

    /// Concurrent `run()` call rejected because a reflector is already active.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn already_running(message: impl Into<String>) -> Self {
        Self::build(InformerErrorKind::AlreadyRunning, message.into(), None)
    }

    /// Coarse error kind.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> InformerErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Underlying [`ClientError`], when [`Self::kind`] is [`InformerErrorKind::Client`].
    #[inline]
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        self.0.client.as_ref()
    }
}

impl From<ClientError> for InformerError {
    #[cold]
    #[inline(never)]
    fn from(err: ClientError) -> Self {
        Self::from_client(err)
    }
}

impl fmt::Display for InformerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for InformerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .client
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}
