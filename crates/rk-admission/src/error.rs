//! Compact cold-path [`AdmissionError`] mapping admission rejections directly
//! to upstream Kubernetes [`rk_api_meta::Status`] payloads (`400 BadRequest`,
//! `403 Forbidden`, `404 NotFound`, `422 Invalid`, `500 InternalError`).
//!
//! [`AdmissionError`] is a single boxed pointer (`size_of <= 24 B`) and every
//! constructor is `#[cold] #[inline(never)]` so happy-path admission stays
//! small and branch-predictable (`AGENTS.md` §3).

use core::fmt;

use rk_api_meta::{GroupResource, Status, StatusCause};

/// Coarse failure classification for [`AdmissionError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AdmissionErrorKind {
    /// HTTP 400 `BadRequest` (missing or mistyped admission object / old object).
    BadRequest,
    /// HTTP 403 `Forbidden` (policy, lifecycle, SA, priority, limit, or node restriction).
    Forbidden,
    /// HTTP 404 `NotFound` (e.g. target namespace does not exist).
    NotFound,
    /// HTTP 422 `Invalid` (field-level rejection).
    Invalid,
    /// HTTP 500 `InternalError` (unexpected admission plugin error).
    Internal,
}

impl fmt::Display for AdmissionErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::BadRequest => "BadRequest",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "NotFound",
            Self::Invalid => "Invalid",
            Self::Internal => "InternalError",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct AdmissionErrorInner {
    plugin: &'static str,
    kind: AdmissionErrorKind,
    status: Status,
    warnings: Vec<String>,
    audit_annotations: Vec<(String, String)>,
}

/// Compact admission rejection error (`<= 24 B`, single boxed pointer on the stack).
#[derive(Clone, Debug, PartialEq)]
pub struct AdmissionError(Box<AdmissionErrorInner>);

const _: () = assert!(core::mem::size_of::<AdmissionError>() <= 24);
const _: () = assert!(core::mem::size_of::<AdmissionErrorKind>() == 1);

impl AdmissionError {
    /// Constructs a `400 BadRequest` admission error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn bad_request(plugin: &'static str, message: &str) -> Self {
        let status = Status::bad_request(message);
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::BadRequest,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Constructs a `403 Forbidden` admission error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn forbidden(
        plugin: &'static str,
        gr: GroupResource<'_>,
        name: &str,
        reason: &str,
    ) -> Self {
        let status = Status::forbidden(gr, name, reason);
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::Forbidden,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Constructs a `403 Forbidden` admission error with structured [`StatusCause`]s.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn forbidden_with_causes(
        plugin: &'static str,
        gr: GroupResource<'_>,
        name: &str,
        reason: &str,
        causes: Vec<StatusCause>,
    ) -> Self {
        let mut status = Status::forbidden(gr, name, reason);
        if let Some(details) = status.details.as_deref_mut() {
            details.causes = causes;
        }
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::Forbidden,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Constructs a `404 NotFound` admission error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn not_found(plugin: &'static str, gr: GroupResource<'_>, name: &str) -> Self {
        let status = Status::not_found(gr, name);
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::NotFound,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Constructs a `422 Invalid` admission error with structured field causes.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid(
        plugin: &'static str,
        group: &str,
        kind: &str,
        name: &str,
        causes: Vec<StatusCause>,
    ) -> Self {
        let status = Status::unprocessable(group, kind, name, causes);
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::Invalid,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Constructs a `500 InternalError` admission error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn internal(plugin: &'static str, message: &str) -> Self {
        let status = Status::internal_error(message);
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind: AdmissionErrorKind::Internal,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Wraps an arbitrary upstream [`Status`] (dynamic admission: webhook
    /// denials and `ValidatingAdmissionPolicy` decisions). The kind follows
    /// `status.code`; codes below `400` are raised to `400` and the status
    /// is always a `Failure`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_status(plugin: &'static str, mut status: Status) -> Self {
        if status.code < 400 {
            status.code = 400;
        }
        if status.status.is_empty() || status.status == "Success" {
            "Failure".clone_into(&mut status.status);
        }
        let kind = match status.code {
            403 => AdmissionErrorKind::Forbidden,
            404 => AdmissionErrorKind::NotFound,
            422 => AdmissionErrorKind::Invalid,
            c if c >= 500 => AdmissionErrorKind::Internal,
            _ => AdmissionErrorKind::BadRequest,
        };
        Self(Box::new(AdmissionErrorInner {
            plugin,
            kind,
            status,
            warnings: Vec::new(),
            audit_annotations: Vec::new(),
        }))
    }

    /// Attaches non-fatal admission `Warning` headers produced before/during
    /// this denial (e.g. `PodSecurity` `warn` evaluated alongside an `enforce`
    /// denial).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.0.warnings.extend(warnings);
        self
    }

    /// Attaches admission audit annotations produced before/during this denial
    /// (e.g. `pod-security.kubernetes.io/enforce-policy` and
    /// `pod-security.kubernetes.io/audit-violations`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn with_audit_annotations(mut self, annotations: Vec<(String, String)>) -> Self {
        self.0.audit_annotations.extend(annotations);
        self
    }

    /// Admission `Warning` headers accumulated before/during this rejection.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.0.warnings
    }

    /// Admission audit annotations accumulated before/during this rejection.
    #[inline]
    #[must_use]
    pub fn audit_annotations(&self) -> &[(String, String)] {
        &self.0.audit_annotations
    }

    /// Name of the admission plugin that rejected the request.
    #[inline]
    #[must_use]
    pub fn plugin(&self) -> &'static str {
        self.0.plugin
    }

    /// Coarse failure category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> AdmissionErrorKind {
        self.0.kind
    }

    /// HTTP status code carried by the underlying [`Status`] (`400`, `403`, `404`, `422`, `500`).
    #[inline]
    #[must_use]
    pub fn status_code(&self) -> i32 {
        self.0.status.code
    }

    /// Human-readable error message from the underlying [`Status`].
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.status.message
    }

    /// Borrows the underlying Kubernetes [`Status`].
    #[inline]
    #[must_use]
    pub fn status(&self) -> &Status {
        &self.0.status
    }

    /// Clones the underlying Kubernetes [`Status`] response payload.
    #[must_use]
    pub fn to_status(&self) -> Status {
        self.0.status.clone()
    }

    /// Consumes this error and returns its Kubernetes [`Status`] payload.
    #[must_use]
    pub fn into_status(self) -> Status {
        self.0.status
    }

    /// `true` when this error maps to HTTP `400 BadRequest`.
    #[inline]
    #[must_use]
    pub fn is_bad_request(&self) -> bool {
        self.0.kind == AdmissionErrorKind::BadRequest
    }

    /// `true` when this error maps to HTTP `403 Forbidden`.
    #[inline]
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        self.0.kind == AdmissionErrorKind::Forbidden
    }

    /// `true` when this error maps to HTTP `404 NotFound`.
    #[inline]
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.0.kind == AdmissionErrorKind::NotFound
    }

    /// `true` when this error maps to HTTP `422 Invalid`.
    #[inline]
    #[must_use]
    pub fn is_invalid(&self) -> bool {
        self.0.kind == AdmissionErrorKind::Invalid
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "admission plugin {:?} denied request ({} {}): {}",
            self.0.plugin, self.0.status.code, self.0.kind, self.0.status.message
        )
    }
}

impl std::error::Error for AdmissionError {}

impl From<AdmissionError> for Status {
    fn from(err: AdmissionError) -> Self {
        err.into_status()
    }
}
