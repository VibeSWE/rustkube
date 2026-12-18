//! Cold boxed error representation for `kctl-dyndoc`.

use std::fmt;

/// Broad category of a [`Error`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ErrorKind {
    /// Input ended before a complete JSON value was parsed.
    UnexpectedEof,
    /// An unexpected byte was encountered at the reported offset.
    UnexpectedByte,
    /// A number literal did not match RFC 8259 grammar or overflowed `f64`.
    InvalidNumber,
    /// A string escape sequence was not one of the RFC 8259 escapes.
    InvalidEscape,
    /// A `\uXXXX` escape was malformed or contained a lone UTF-16 surrogate.
    InvalidUnicode,
    /// A string contained an unescaped control byte (`U+0000..=U+001F`).
    InvalidControlChar,
    /// Input was not valid UTF-8.
    InvalidUtf8,
    /// Non-whitespace input followed the top-level JSON value.
    TrailingCharacters,
    /// Container nesting exceeded [`crate::ParseLimits::max_depth`].
    MaxDepthExceeded,
    /// Input length exceeded [`crate::ParseLimits::max_bytes`].
    MaxBytesExceeded,
    /// Value count exceeded [`crate::ParseLimits::max_nodes`].
    MaxNodesExceeded,
    /// An object repeated a key while duplicate rejection was enabled.
    DuplicateKey,
    /// A [`crate::NodeId`] did not identify a node in the arena.
    InvalidNode,
    /// A [`crate::StrSpan`] was out of bounds or not on UTF-8 boundaries.
    InvalidSpan,
    /// A float node contained `NaN` or an infinite value and cannot be JSON encoded.
    NonFiniteFloat,
    /// Internal reentrancy guard rejected concurrent scratch access.
    State,
}

impl ErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::UnexpectedEof => "unexpected end of input",
            Self::UnexpectedByte => "unexpected byte",
            Self::InvalidNumber => "invalid number",
            Self::InvalidEscape => "invalid string escape",
            Self::InvalidUnicode => "invalid unicode escape",
            Self::InvalidControlChar => "unescaped control character in string",
            Self::InvalidUtf8 => "invalid UTF-8 input",
            Self::TrailingCharacters => "trailing characters after JSON value",
            Self::MaxDepthExceeded => "maximum nesting depth exceeded",
            Self::MaxBytesExceeded => "maximum input size exceeded",
            Self::MaxNodesExceeded => "maximum node count exceeded",
            Self::DuplicateKey => "duplicate object key",
            Self::InvalidNode => "invalid node id",
            Self::InvalidSpan => "invalid string span",
            Self::NonFiniteFloat => "non-finite float cannot be encoded as JSON",
            Self::State => "scratch state is already borrowed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    offset: usize,
    detail: String,
}

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct Error(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

impl Error {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Returns the byte offset associated with the failure when applicable.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.0.offset
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at byte {}: {}",
            self.0.kind, self.0.offset, self.0.detail
        )
    }
}

impl std::error::Error for Error {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: ErrorKind, offset: usize, detail: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        offset,
        detail: detail.into(),
    }))
}
