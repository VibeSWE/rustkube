//! Compact boxed error type (`size_of::<Error>() <= 24`) for `rk-dyndoc`.

use std::fmt;

/// Categorizes errors returned by [`crate::DynDoc`] parsing and mutation APIs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ErrorKind {
    /// Malformed JSON syntax.
    Syntax,
    /// Unexpected end of JSON input.
    UnexpectedEof,
    /// Nesting depth exceeded [`crate::ParseLimits::max_depth`].
    DepthLimitExceeded,
    /// Input size exceeded [`crate::ParseLimits::max_bytes`].
    ByteLimitExceeded,
    /// Arena node count exceeded [`crate::ParseLimits::max_nodes`].
    NodeLimitExceeded,
    /// Input bytes were not valid UTF-8.
    InvalidUtf8,
    /// Invalid JSON string escape or lone UTF-16 surrogate.
    InvalidEscape,
    /// Invalid or overflowing JSON number literal.
    InvalidNumber,
    /// Non-finite floating-point value (`NaN` or `±Inf`) is not representable in JSON.
    NonFiniteFloat,
    /// Invalid JSONPath / dot-path syntax.
    InvalidPath,
    /// Attempted an operation on a node of an incompatible kind.
    TypeMismatch,
    /// Arena index out of bounds or capacity overflow (`> u32::MAX`).
    ArenaOverflow,
    /// Mutation would introduce a cycle in the document arena.
    CycleDetected,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Syntax => "syntax error",
            Self::UnexpectedEof => "unexpected end of input",
            Self::DepthLimitExceeded => "nesting depth limit exceeded",
            Self::ByteLimitExceeded => "byte size limit exceeded",
            Self::NodeLimitExceeded => "node count limit exceeded",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::InvalidEscape => "invalid string escape",
            Self::InvalidNumber => "invalid number",
            Self::NonFiniteFloat => "non-finite float",
            Self::InvalidPath => "invalid path",
            Self::TypeMismatch => "type mismatch",
            Self::ArenaOverflow => "arena overflow",
            Self::CycleDetected => "cycle detected in document arena",
        };
        f.write_str(s)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ErrorInner {
    kind: ErrorKind,
    offset: Option<usize>,
    message: String,
}

/// Compact boxed error for `rk-dyndoc` operations (`8` bytes on 64-bit targets).
#[derive(Clone, Eq, PartialEq)]
pub struct Error(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

impl Error {
    /// Returns the error category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Returns the 0-based byte offset into the input where the error occurred, if applicable.
    #[must_use]
    pub fn offset(&self) -> Option<usize> {
        self.0.offset
    }

    /// Returns the human-readable detail message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.0.kind)
            .field("offset", &self.0.offset)
            .field("message", &self.0.message)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(off) = self.0.offset {
            write!(f, "{} at byte {off}: {}", self.0.kind, self.0.message)
        } else {
            write!(f, "{}: {}", self.0.kind, self.0.message)
        }
    }
}

impl std::error::Error for Error {}

/// Cold constructor for errors without a byte offset.
#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: ErrorKind, message: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        offset: None,
        message: message.into(),
    }))
}

/// Cold constructor for parse errors at a specific byte offset.
#[cold]
#[inline(never)]
pub(crate) fn err_at_cold(kind: ErrorKind, offset: usize, message: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        offset: Some(offset),
        message: message.into(),
    }))
}
