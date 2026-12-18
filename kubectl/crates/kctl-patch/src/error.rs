//! Cold boxed error representation for `kctl-patch`.

use std::fmt;

/// Broad category of a [`PatchError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PatchErrorKind {
    /// An RFC 6901 JSON Pointer was malformed.
    InvalidPointer,
    /// An RFC 6902 operation name or operation object was invalid.
    InvalidOperation,
    /// A path selected no value in the target document.
    PathNotFound,
    /// A container or value had an unexpected JSON type.
    TypeMismatch,
    /// An array index was malformed or out of bounds.
    IndexOutOfBounds,
    /// An RFC 6902 `test` operation did not match the target value.
    TestFailed,
    /// A strategic merge patch directive was malformed or unsupported.
    InvalidDirective,
    /// The patch document itself was structurally invalid.
    InvalidPatch,
    /// A strategic merge list item lacked its required merge key.
    InvalidMergeKey,
    /// A [`kctl_dyndoc::NodeId`] did not identify a node in its arena.
    InvalidNode,
    /// Building or encoding the output document failed.
    DynDoc,
}

impl PatchErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidPointer => "invalid JSON pointer",
            Self::InvalidOperation => "invalid JSON patch operation",
            Self::PathNotFound => "target path does not exist",
            Self::TypeMismatch => "JSON value has an unexpected type",
            Self::IndexOutOfBounds => "array index is out of bounds",
            Self::TestFailed => "JSON patch test operation failed",
            Self::InvalidDirective => "invalid strategic merge directive",
            Self::InvalidPatch => "invalid patch document",
            Self::InvalidMergeKey => "invalid strategic merge key",
            Self::InvalidNode => "invalid node id",
            Self::DynDoc => "dynamic document build error",
        }
    }
}

impl fmt::Display for PatchErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct PatchErrorInner {
    kind: PatchErrorKind,
    detail: String,
}

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct PatchError(Box<PatchErrorInner>);

const _: () = assert!(core::mem::size_of::<PatchError>() <= 24);

impl PatchError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> PatchErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for PatchError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: PatchErrorKind, detail: impl Into<String>) -> PatchError {
    PatchError(Box::new(PatchErrorInner {
        kind,
        detail: detail.into(),
    }))
}
