//! Cold boxed error representation for `kctl-query`.

use std::fmt;

/// Broad category of a [`QueryError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum QueryErrorKind {
    /// Input ended while a construct was still incomplete.
    UnexpectedEof,
    /// A token was not valid at the current position.
    UnexpectedToken,
    /// A quoted string literal was not terminated.
    UnterminatedString,
    /// A `{...}` template action was not terminated.
    UnterminatedAction,
    /// A `{range ...}` block was not closed by `{end}`.
    UnterminatedRange,
    /// A `{end}` action appeared without a matching range.
    UnexpectedEnd,
    /// A string escape sequence was malformed.
    InvalidEscape,
    /// A filter expression was malformed.
    InvalidFilter,
    /// An array index was not a valid signed integer.
    InvalidIndex,
    /// A slice expression was malformed.
    InvalidSlice,
    /// A custom-columns specification was malformed.
    InvalidColumns,
    /// A node identifier was invalid for the document or list operation.
    InvalidNode,
    /// A requested field or map key was not found when missing keys are disallowed.
    MissingKey,
    /// A requested feature is not supported.
    Unsupported,
    /// Internal scratch state was unavailable.
    State,
}

impl QueryErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::UnexpectedEof => "unexpected end of input",
            Self::UnexpectedToken => "unexpected token",
            Self::UnterminatedString => "unterminated string literal",
            Self::UnterminatedAction => "unterminated template action",
            Self::UnterminatedRange => "unterminated range block",
            Self::UnexpectedEnd => "unexpected end action",
            Self::InvalidEscape => "invalid string escape",
            Self::InvalidFilter => "invalid filter expression",
            Self::InvalidIndex => "invalid array index",
            Self::InvalidSlice => "invalid array slice",
            Self::InvalidColumns => "invalid custom-columns specification",
            Self::InvalidNode => "invalid node id",
            Self::MissingKey => "missing key",
            Self::Unsupported => "unsupported query feature",
            Self::State => "scratch state unavailable",
        }
    }
}

impl fmt::Display for QueryErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct QueryErrorInner {
    kind: QueryErrorKind,
    offset: usize,
    detail: String,
}

/// Compact boxed query error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct QueryError(Box<QueryErrorInner>);

const _: () = assert!(core::mem::size_of::<QueryError>() <= 24);

impl QueryError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> QueryErrorKind {
        self.0.kind
    }

    /// Returns the byte offset associated with the failure when known.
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

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at byte {}: {}",
            self.0.kind, self.0.offset, self.0.detail
        )
    }
}

impl std::error::Error for QueryError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(
    kind: QueryErrorKind,
    offset: usize,
    detail: impl Into<String>,
) -> QueryError {
    QueryError(Box::new(QueryErrorInner {
        kind,
        offset,
        detail: detail.into(),
    }))
}
