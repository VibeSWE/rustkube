//! Cold boxed error representation for `kctl-gotemplate`.

use std::fmt;

/// Broad category of a [`TemplateError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TemplateErrorKind {
    /// Template source was syntactically malformed.
    Syntax,
    /// A `{{...}}` action was not terminated.
    UnterminatedAction,
    /// A string literal was not terminated.
    UnterminatedString,
    /// A string or character literal contained an invalid escape sequence.
    InvalidEscape,
    /// An identifier did not name a known template function.
    UnknownFunction,
    /// A map/object field or key was missing while missing keys were disallowed.
    MissingKey,
    /// A `{{template}}` or `{{block}}` referenced an undefined template.
    UnknownTemplate,
    /// Evaluation exceeded the configured nesting depth limit.
    DepthExceeded,
    /// Evaluation exceeded the configured step limit.
    StepLimit,
    /// Rendering exceeded the configured output byte limit.
    OutputLimit,
    /// Evaluation failed due to a type or argument error.
    Execution,
    /// A requested operation is not supported by the evaluator.
    Unsupported,
    /// A node identifier was invalid for the document.
    InvalidNode,
    /// Internal evaluator state was unavailable.
    State,
}

impl TemplateErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Syntax => "template syntax error",
            Self::UnterminatedAction => "unterminated template action",
            Self::UnterminatedString => "unterminated string literal",
            Self::InvalidEscape => "invalid string escape",
            Self::UnknownFunction => "function not defined",
            Self::MissingKey => "missing key",
            Self::UnknownTemplate => "template not defined",
            Self::DepthExceeded => "maximum evaluation depth exceeded",
            Self::StepLimit => "maximum evaluation steps exceeded",
            Self::OutputLimit => "maximum output size exceeded",
            Self::Execution => "template execution error",
            Self::Unsupported => "unsupported template operation",
            Self::InvalidNode => "invalid node id",
            Self::State => "template state unavailable",
        }
    }
}

impl fmt::Display for TemplateErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct TemplateErrorInner {
    kind: TemplateErrorKind,
    offset: usize,
    detail: String,
}

/// Compact boxed template error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct TemplateError(Box<TemplateErrorInner>);

const _: () = assert!(core::mem::size_of::<TemplateError>() <= 24);

impl TemplateError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> TemplateErrorKind {
        self.0.kind
    }

    /// Returns the byte offset in the template source associated with the failure when known.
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

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at byte {}: {}",
            self.0.kind, self.0.offset, self.0.detail
        )
    }
}

impl std::error::Error for TemplateError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(
    kind: TemplateErrorKind,
    offset: usize,
    detail: impl Into<String>,
) -> TemplateError {
    TemplateError(Box::new(TemplateErrorInner {
        kind,
        offset,
        detail: detail.into(),
    }))
}
