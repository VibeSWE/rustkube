//! Cold boxed error representation for `kctl-openapi`.

use std::fmt;

/// Broad category of an [`OpenApiError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum OpenApiErrorKind {
    /// The live OpenAPI JSON input was malformed.
    InvalidJson,
    /// The JSON document was not a usable OpenAPI v3 schema document.
    InvalidSchema,
    /// A binary schema cache was corrupt, truncated, or had an unsupported header.
    InvalidCache,
    /// The requested group/version/kind is not present in the registry.
    UnknownGvk,
    /// The requested field path does not exist in the schema.
    UnknownFieldPath,
    /// The object did not carry a usable `apiVersion`/`kind` identity.
    InvalidObject,
}

impl OpenApiErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid OpenAPI JSON",
            Self::InvalidSchema => "invalid OpenAPI v3 schema document",
            Self::InvalidCache => "invalid OpenAPI schema cache",
            Self::UnknownGvk => "unknown group/version/kind",
            Self::UnknownFieldPath => "unknown field path",
            Self::InvalidObject => "invalid Kubernetes object",
        }
    }
}

impl fmt::Display for OpenApiErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct OpenApiErrorInner {
    kind: OpenApiErrorKind,
    detail: String,
}

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct OpenApiError(Box<OpenApiErrorInner>);

const _: () = assert!(core::mem::size_of::<OpenApiError>() <= 24);

impl OpenApiError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> OpenApiErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for OpenApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for OpenApiError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: OpenApiErrorKind, detail: impl Into<String>) -> OpenApiError {
    OpenApiError(Box::new(OpenApiErrorInner {
        kind,
        detail: detail.into(),
    }))
}
