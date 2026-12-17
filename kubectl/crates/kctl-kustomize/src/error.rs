//! Cold boxed error representation for `kctl-kustomize`.

use std::fmt;

/// Broad category of a [`KustomizeError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KustomizeErrorKind {
    /// Filesystem I/O failed while reading a kustomization input.
    Io,
    /// A required kustomization file or referenced path does not exist.
    NotFound,
    /// More than one recognized kustomization file exists in a directory.
    AmbiguousKustomization,
    /// A path escaped the invocation root under `LoadRestrictions::RootOnly`.
    TraversalForbidden,
    /// Recursive resource/component accumulation detected a cycle.
    Cycle,
    /// Recursive accumulation exceeded `BuildOptions::max_depth`.
    LimitExceeded,
    /// The kustomization document was structurally invalid.
    InvalidKustomization,
    /// A YAML input failed to parse or encode.
    Yaml,
    /// A ConfigMap or Secret generator failed.
    Generator,
    /// A strategic-merge or JSON6902 patch failed.
    Patch,
    /// A replacement failed to select a source or target field.
    Replacement,
    /// A loaded manifest was not a valid Kubernetes resource.
    InvalidResource,
    /// A resource name conflicted with an existing resource.
    NameConflict,
}

impl KustomizeErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Io => "I/O error",
            Self::NotFound => "not found",
            Self::AmbiguousKustomization => "multiple kustomization files",
            Self::TraversalForbidden => "path escapes kustomization root",
            Self::Cycle => "cycle detected",
            Self::LimitExceeded => "build limit exceeded",
            Self::InvalidKustomization => "invalid kustomization",
            Self::Yaml => "YAML error",
            Self::Generator => "generator error",
            Self::Patch => "patch error",
            Self::Replacement => "replacement error",
            Self::InvalidResource => "invalid resource",
            Self::NameConflict => "resource name conflict",
        }
    }
}

impl fmt::Display for KustomizeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct KustomizeErrorInner {
    kind: KustomizeErrorKind,
    detail: String,
}

/// Compact boxed error (`<= 24 B`) for the Kustomize build pipeline.
#[derive(Debug)]
pub struct KustomizeError(Box<KustomizeErrorInner>);

const _: () = assert!(core::mem::size_of::<KustomizeError>() <= 24);

impl KustomizeError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> KustomizeErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for KustomizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for KustomizeError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: KustomizeErrorKind, detail: impl Into<String>) -> KustomizeError {
    KustomizeError(Box::new(KustomizeErrorInner {
        kind,
        detail: detail.into(),
    }))
}
