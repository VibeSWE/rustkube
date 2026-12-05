//! Compact boxed [`PatchError`] (`size_of::<PatchError>() <= 24`) and its exact
//! `k8s.io/apiserver` [`Status`] mapping.

use std::fmt;

use rk_api_meta::Status;
use rk_api_meta::meta_v1::StatusDetails;
use rk_api_meta::status::reason;

/// Message of `errors.NewGenericServerResponse(422, "", GroupResource{}, "", _, 0, false)`:
/// the apiserver drops the JSON-patch / SMP detail and answers with this text.
pub const GENERIC_422_MESSAGE: &str =
    "the server rejected our request due to an error in our request";

/// HTTP classification of a [`PatchError`], mirroring how
/// `k8s.io/apiserver/pkg/endpoints/handlers/patch.go` surfaces each failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PatchErrorKind {
    /// `errors.NewBadRequest` (400): undecodable patch body, malformed
    /// `$retainKeys` / `$setElementOrder` / `$deleteFromPrimitiveList`
    /// directives, merge patch that is `null` or a scalar.
    BadRequest,
    /// `errors.NewGenericServerResponse(422, ...)` (reason `Invalid`): a JSON
    /// patch that decodes but cannot be applied (failed `test`, missing path,
    /// unknown `op`, copy-size limit) and SMP `ErrNoListOfLists`.
    Invalid,
    /// `errors.NewConflict` (409): reserved for optimistic-concurrency callers
    /// (`resourceVersion` preconditions) layered on top of the patch engines.
    Conflict,
    /// `errors.NewRequestEntityTooLargeError` (413): more than
    /// [`crate::PatchLimits::max_ops`] JSON-patch operations or an oversized body.
    RequestEntityTooLarge,
    /// `negotiation.NewUnsupportedMediaTypeError` (415): strategic merge
    /// patch requested for a type without generated descriptors (CRDs).
    UnsupportedMediaType,
    /// A plain Go `error` the apiserver converts with `ErrorToAPIStatus`'s
    /// fallback: HTTP 500 with an empty (`Unknown`) reason and the raw message
    /// (`kubectl` prints `Error from server: <message>`), e.g. SMP
    /// `map: ... does not contain declared merge key: name`.
    Unknown,
}

impl PatchErrorKind {
    /// HTTP status code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Invalid => 422,
            Self::Conflict => 409,
            Self::RequestEntityTooLarge => 413,
            Self::UnsupportedMediaType => 415,
            Self::Unknown => 500,
        }
    }

    /// `metav1.StatusReason` (`""` = `StatusReasonUnknown`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::BadRequest => reason::BAD_REQUEST,
            Self::Invalid => reason::INVALID,
            Self::Conflict => reason::CONFLICT,
            Self::RequestEntityTooLarge => "RequestEntityTooLarge",
            Self::UnsupportedMediaType => "UnsupportedMediaType",
            Self::Unknown => "",
        }
    }
}

/// Patch failure: an 8-byte pointer to a cold heap record.
pub struct PatchError(Box<ErrorInner>);

struct ErrorInner {
    kind: PatchErrorKind,
    detail: String,
    /// [`PatchErrorKind::Invalid`] only: echo `detail` as the client-visible
    /// `Status.message` (strict decoding errors) instead of
    /// [`GENERIC_422_MESSAGE`] (semantic JSON-patch / SMP failures).
    echo: bool,
}

const _: () = assert!(core::mem::size_of::<PatchError>() <= 24);
const _: () = assert!(core::mem::size_of::<Result<(), PatchError>>() <= 24);

impl PatchError {
    /// HTTP classification.
    #[must_use]
    pub fn kind(&self) -> PatchErrorKind {
        self.0.kind
    }

    /// HTTP status code (`400`, `409`, `413`, `415`, `422` or `500`).
    #[must_use]
    pub fn code(&self) -> u16 {
        self.0.kind.code()
    }

    /// Engine-level detail (the upstream Go error text where one exists). For
    /// [`PatchErrorKind::Invalid`] apply failures the apiserver does not echo
    /// it to clients; `fieldValidation=Strict` decoding failures
    /// (`strict decoding error: ...`) are echoed verbatim.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// The `metav1.Status` the upstream apiserver writes for this failure.
    #[must_use]
    pub fn to_status(&self) -> Status {
        let detail = self.0.detail.as_str();
        match self.0.kind {
            PatchErrorKind::BadRequest => Status::bad_request(detail),
            PatchErrorKind::Invalid => {
                let message = if self.0.echo {
                    detail
                } else {
                    GENERIC_422_MESSAGE
                };
                let mut s = Status::failure(422, reason::INVALID, message);
                s.details = Some(Box::new(StatusDetails::default()));
                s
            }
            PatchErrorKind::Conflict => Status::failure(409, reason::CONFLICT, detail),
            PatchErrorKind::RequestEntityTooLarge => Status::failure(
                413,
                "RequestEntityTooLarge",
                format!("Request entity too large: {detail}"),
            ),
            PatchErrorKind::UnsupportedMediaType => {
                Status::failure(415, "UnsupportedMediaType", detail)
            }
            PatchErrorKind::Unknown => Status::failure(500, "", detail),
        }
    }
}

impl fmt::Debug for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatchError")
            .field("kind", &self.0.kind)
            .field("detail", &self.0.detail)
            .finish()
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.0.kind.code(),
            self.0.kind.reason(),
            self.0.detail
        )
    }
}

impl std::error::Error for PatchError {}

/// Builds a [`PatchError`] off the hot path.
#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: PatchErrorKind, msg: impl Into<String>) -> PatchError {
    PatchError(Box::new(ErrorInner {
        kind,
        detail: msg.into(),
        echo: false,
    }))
}

/// 400 `BadRequest`.
#[cold]
#[inline(never)]
pub(crate) fn bad_request(msg: impl Into<String>) -> PatchError {
    err_cold(PatchErrorKind::BadRequest, msg)
}

/// 422 generic `Invalid`.
#[cold]
#[inline(never)]
pub(crate) fn invalid(msg: impl Into<String>) -> PatchError {
    err_cold(PatchErrorKind::Invalid, msg)
}

/// 422 `Invalid` whose detail is the client-visible message
/// (`fieldValidation=Strict` decoding errors).
#[cold]
#[inline(never)]
pub(crate) fn strict_invalid(msg: impl Into<String>) -> PatchError {
    PatchError(Box::new(ErrorInner {
        kind: PatchErrorKind::Invalid,
        detail: msg.into(),
        echo: true,
    }))
}

/// 500 un-typed Go error.
#[cold]
#[inline(never)]
pub(crate) fn unknown(msg: impl Into<String>) -> PatchError {
    err_cold(PatchErrorKind::Unknown, msg)
}

/// Arena failure while materializing a result (an internal error).
#[cold]
#[inline(never)]
pub(crate) fn arena(e: &rk_dyndoc::Error) -> PatchError {
    err_cold(PatchErrorKind::Unknown, format!("patched document: {e}"))
}

/// Maps a patch-body decode failure: oversized bodies are 413, everything
/// else is a 400 carrying `prefix` (the upstream message) and the parser detail.
#[cold]
#[inline(never)]
pub(crate) fn decode_error(e: &rk_dyndoc::Error, prefix: &str) -> PatchError {
    match e.kind() {
        rk_dyndoc::ErrorKind::ByteLimitExceeded | rk_dyndoc::ErrorKind::NodeLimitExceeded => {
            err_cold(PatchErrorKind::RequestEntityTooLarge, e.to_string())
        }
        _ if prefix.is_empty() => bad_request(e.to_string()),
        _ => bad_request(prefix),
    }
}
