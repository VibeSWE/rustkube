//! The single boxed error type of the wire kernel (`AGENTS.md` template 2).
//!
//! [`WireError`] is one 8-byte pointer so every `Result<T, WireError>` on the
//! hot path stays register-sized; the rich detail is built only on the cold
//! path by the `#[cold] #[inline(never)]` constructors below and mapped to the
//! exact `apierrors` [`Status`] the apiserver would return
//! ([`WireError::to_status`]).

use std::fmt;

use rk_api_meta::Status;

/// What went wrong (and which HTTP status it maps to).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireErrorKind {
    /// Malformed request path: control bytes, raw `\`, malformed escapes,
    /// non-UTF-8 (400 `BadRequest`).
    BadPath,
    /// A path no route can match because it holds an empty (`//`), `.` or
    /// `..` segment or an encoded `/`, `\` or NUL: rejected before routing
    /// (traversal stays impossible) but answered like upstream's unmatched
    /// route, `404 NotFound` "the server could not find the requested
    /// resource" with `details: {}` (go-restful `serviceErrorHandler`,
    /// `staging/src/k8s.io/apiserver/pkg/server/handler.go:176-184`).
    UnroutablePath,
    /// A query parameter value failed conversion (400 `BadRequest`).
    BadQuery,
    /// A query parameter converted but holds an unsupported value
    /// (`fieldValidation=Loose`, `dryRun=Some`, ...; 422 `Invalid`).
    InvalidOptions,
    /// The `Accept` header matches no served media type (406 `NotAcceptable`).
    NotAcceptable,
    /// The request `Content-Type` is not served (415 `UnsupportedMediaType`).
    UnsupportedMediaType,
    /// Malformed JSON body or a JSON value of the wrong type (400).
    Json,
    /// Malformed protobuf body or `k8s\0` envelope (400).
    Protobuf,
    /// Body or frame larger than the configured limit (413).
    TooLarge,
    /// Nesting deeper than the configured limit (400).
    TooDeep,
    /// `fieldValidation=Strict` found unknown or duplicate fields (400).
    StrictDecoding,
    /// Malformed watch stream frame (400).
    Frame,
    /// The value cannot be encoded in the requested form (500).
    Encode,
}

impl WireErrorKind {
    /// HTTP status code the apiserver answers with.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidOptions => 422,
            Self::NotAcceptable => 406,
            Self::UnsupportedMediaType => 415,
            Self::TooLarge => 413,
            Self::UnroutablePath => 404,
            Self::Encode => 500,
            Self::BadPath
            | Self::BadQuery
            | Self::Json
            | Self::Protobuf
            | Self::TooDeep
            | Self::StrictDecoding
            | Self::Frame => 400,
        }
    }
}

/// A wire-kernel failure: one boxed pointer (`size_of == 8`).
pub struct WireError(Box<ErrorInner>);

struct ErrorInner {
    kind: WireErrorKind,
    detail: String,
    /// The complete `Status` when the error carries more than a message
    /// (the `<Kind>Options.meta.k8s.io "" is invalid` envelope).
    status: Option<Status>,
}

const _: () = assert!(core::mem::size_of::<WireError>() <= 24);
const _: () = assert!(core::mem::size_of::<WireError>() == core::mem::size_of::<usize>());
const _: () = assert!(core::mem::size_of::<Result<(), WireError>>() == 8);

/// Builds a [`WireError`] (cold path: never inlined into the kernels).
#[cold]
#[inline(never)]
pub(crate) fn err(kind: WireErrorKind, detail: impl Into<String>) -> WireError {
    WireError(Box::new(ErrorInner {
        kind,
        detail: detail.into(),
        status: None,
    }))
}

/// Builds a [`WireError`] whose [`WireError::to_status`] is exactly `status`
/// (cold).
#[cold]
#[inline(never)]
pub(crate) fn err_status(kind: WireErrorKind, status: Status) -> WireError {
    WireError(Box::new(ErrorInner {
        kind,
        detail: status.message.clone(),
        status: Some(status),
    }))
}

/// `<what> at offset <pos>` (cold).
#[cold]
#[inline(never)]
pub(crate) fn err_at(kind: WireErrorKind, what: &str, pos: usize) -> WireError {
    err(kind, format!("{what} at offset {pos}"))
}

/// `<what>: "<value>"` (cold).
#[cold]
#[inline(never)]
pub(crate) fn err_value(kind: WireErrorKind, what: &str, value: &str) -> WireError {
    err(kind, format!("{what}: {value:?}"))
}

/// `<what> (limit <limit>, got <got>)` (cold).
#[cold]
#[inline(never)]
pub(crate) fn err_limit(kind: WireErrorKind, what: &str, limit: usize, got: usize) -> WireError {
    err(kind, format!("{what} (limit {limit}, got {got})"))
}

impl WireError {
    /// The failure class.
    #[must_use]
    pub fn kind(&self) -> WireErrorKind {
        self.0.kind
    }

    /// Human-readable detail (upstream's message text where one exists).
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// HTTP status code ([`WireErrorKind::http_status`]).
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.0.kind.http_status()
    }

    /// The `metav1.Status` the apiserver writes for this error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn to_status(&self) -> Status {
        if let Some(s) = &self.0.status {
            return s.clone();
        }
        let d = self.detail();
        match self.0.kind {
            WireErrorKind::InvalidOptions => Status::failure(422, "Invalid", d),
            WireErrorKind::NotAcceptable => Status::failure(406, "NotAcceptable", d),
            WireErrorKind::UnsupportedMediaType => Status::failure(415, "UnsupportedMediaType", d),
            WireErrorKind::TooLarge => Status::request_entity_too_large(d),
            WireErrorKind::UnroutablePath => {
                let mut s = Status::failure(
                    404,
                    "NotFound",
                    "the server could not find the requested resource",
                );
                s.details = Some(Box::default());
                s
            }
            WireErrorKind::Encode => Status::internal_error(d),
            _ => Status::bad_request(d),
        }
    }
}

impl fmt::Debug for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireError")
            .field("kind", &self.0.kind)
            .field("detail", &self.0.detail)
            .finish()
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for WireError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_match_apierrors() {
        let e = err(WireErrorKind::NotAcceptable, "only x");
        assert_eq!(e.http_status(), 406);
        let s = e.to_status();
        assert_eq!((s.code, s.reason.as_str()), (406, "NotAcceptable"));
        let s = err(WireErrorKind::Json, "bad").to_status();
        assert_eq!(
            (s.code, s.reason.as_str(), s.message.as_str()),
            (400, "BadRequest", "bad")
        );
        let s = err_limit(WireErrorKind::TooLarge, "body", 1, 2).to_status();
        assert_eq!(s.code, 413);
        assert_eq!(
            err_at(WireErrorKind::Json, "x", 3).detail(),
            "x at offset 3"
        );
        assert_eq!(
            err_value(WireErrorKind::BadQuery, "v", "a").detail(),
            "v: \"a\""
        );
        assert_eq!(err(WireErrorKind::Encode, "e").to_status().code, 500);
        assert_eq!(
            err(WireErrorKind::InvalidOptions, "e").to_status().code,
            422
        );
    }
}
