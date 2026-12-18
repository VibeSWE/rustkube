//! Cold boxed error representation for `kctl-yaml`.

use std::fmt;

/// Broad category of a [`YamlError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum YamlErrorKind {
    /// Input length exceeded [`crate::YamlLimits::max_bytes`].
    MaxBytesExceeded,
    /// Container nesting exceeded [`crate::YamlLimits::max_depth`].
    MaxDepthExceeded,
    /// Arena node count exceeded [`crate::YamlLimits::max_nodes`].
    MaxNodesExceeded,
    /// Alias occurrences exceeded [`crate::YamlLimits::max_aliases`].
    MaxAliasesExceeded,
    /// Expanded alias node count exceeded [`crate::YamlLimits::max_alias_expansions`].
    MaxAliasExpansionsExceeded,
    /// Document count exceeded [`crate::YamlLimits::max_docs`].
    MaxDocsExceeded,
    /// An explicit mapping repeated a key while duplicate rejection was enabled.
    DuplicateKey,
    /// Input was not valid YAML 1.2 syntax in the supported Kubernetes subset.
    InvalidSyntax,
    /// Input ended before the current node or token was complete.
    UnexpectedEof,
    /// A double-quoted scalar contained an unsupported escape sequence.
    InvalidEscape,
    /// A `\uXXXX`, `\xXX`, or `\UXXXXXXXX` escape was malformed or not a Unicode scalar.
    InvalidUnicode,
    /// A string contained an unescaped control byte.
    InvalidControlChar,
    /// An alias referenced an anchor that has not been defined in the current document.
    UndefinedAlias,
    /// A tag token was unknown or incompatible with the tagged node.
    InvalidTag,
    /// A float node contained NaN or an infinite value and cannot be emitted as YAML.
    NonFiniteFloat,
    /// A node or slice identifier was invalid for the document arena.
    InvalidNode,
    /// A string span was out of bounds or not on UTF-8 boundaries.
    InvalidSpan,
    /// Single-document parsing encountered more than one non-empty document.
    MultipleDocuments,
    /// Internal scratch state was re-entered or unavailable.
    State,
}

impl YamlErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::MaxBytesExceeded => "maximum input size exceeded",
            Self::MaxDepthExceeded => "maximum nesting depth exceeded",
            Self::MaxNodesExceeded => "maximum node count exceeded",
            Self::MaxAliasesExceeded => "maximum alias count exceeded",
            Self::MaxAliasExpansionsExceeded => "maximum alias expansion exceeded",
            Self::MaxDocsExceeded => "maximum document count exceeded",
            Self::DuplicateKey => "duplicate object key",
            Self::InvalidSyntax => "invalid YAML syntax",
            Self::UnexpectedEof => "unexpected end of input",
            Self::InvalidEscape => "invalid string escape",
            Self::InvalidUnicode => "invalid unicode escape",
            Self::InvalidControlChar => "unescaped control character in string",
            Self::UndefinedAlias => "undefined alias",
            Self::InvalidTag => "invalid YAML tag",
            Self::NonFiniteFloat => "non-finite float cannot be encoded as YAML",
            Self::InvalidNode => "invalid node id",
            Self::InvalidSpan => "invalid string span",
            Self::MultipleDocuments => "multiple YAML documents supplied to single-document parser",
            Self::State => "scratch state is already borrowed",
        }
    }
}

impl fmt::Display for YamlErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct YamlErrorInner {
    kind: YamlErrorKind,
    line: usize,
    column: usize,
    detail: String,
}

/// Compact boxed YAML error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct YamlError(Box<YamlErrorInner>);

const _: () = assert!(core::mem::size_of::<YamlError>() <= 24);

impl YamlError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> YamlErrorKind {
        self.0.kind
    }

    /// Returns the 1-based source line associated with the failure, or `0` when not applicable.
    #[must_use]
    pub fn line(&self) -> usize {
        self.0.line
    }

    /// Returns the 1-based source column associated with the failure, or `0` when not applicable.
    #[must_use]
    pub fn column(&self) -> usize {
        self.0.column
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.line == 0 {
            write!(f, "{}: {}", self.0.kind, self.0.detail)
        } else {
            write!(
                f,
                "{} at line {}, column {}: {}",
                self.0.kind, self.0.line, self.0.column, self.0.detail
            )
        }
    }
}

impl std::error::Error for YamlError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(
    kind: YamlErrorKind,
    line: usize,
    column: usize,
    detail: impl Into<String>,
) -> YamlError {
    YamlError(Box::new(YamlErrorInner {
        kind,
        line,
        column,
        detail: detail.into(),
    }))
}
