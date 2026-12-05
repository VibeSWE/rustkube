//! The single boxed error type of the well-known codecs (`AGENTS.md` template 2).

use std::fmt;

use super::quantity::QuantityError;

/// Which codec rejected the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Malformed JSON value (bad token, bad string escape, wrong JSON type).
    Json,
    /// `metav1.Time` string not accepted by Go `time.Parse(time.RFC3339, s)`.
    Time,
    /// `metav1.MicroTime` string not accepted by Go `time.Parse(RFC3339Micro, s)`.
    MicroTime,
    /// `metav1.Duration` string not accepted by Go `time.ParseDuration`.
    Duration,
    /// `resource.Quantity` rejected by `ParseQuantity`.
    Quantity(QuantityError),
    /// `intstr.IntOrString` with an impossible `type` or a non-`int32` number.
    IntOrString,
    /// Malformed protobuf body (truncated, bad wire type, varint overflow, ...).
    Proto,
    /// CBOR payload (`FieldsV1` / `RawExtension`) upstream's decoder rejects,
    /// or (detail prefixed `unsupported CBOR`) one RustKube does not transcode.
    Cbor,
    /// Canonical decoded value exceeded the caller's byte budget.
    BudgetExceeded,
}

/// A well-known codec failure: one 8-byte pointer, so `Result<T, Error>` stays
/// small on the hot path while the cold path keeps a precise message.
pub struct Error(Box<ErrorInner>);

struct ErrorInner {
    kind: ErrorKind,
    detail: String,
}

const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<Error>() == core::mem::size_of::<usize>());

/// Builds an [`Error`] (cold path: never inlined into the codecs).
#[cold]
#[inline(never)]
pub(crate) fn err(kind: ErrorKind, detail: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        detail: detail.into(),
    }))
}

impl Error {
    /// The codec that failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable detail (upstream's message where one exists).
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.0.kind)
            .field("detail", &self.0.detail)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for Error {}

impl From<QuantityError> for Error {
    #[cold]
    #[inline(never)]
    fn from(e: QuantityError) -> Self {
        err(ErrorKind::Quantity(e), e.to_string())
    }
}
