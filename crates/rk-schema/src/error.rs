//! Compact error types (`size_of <= 24`) and Kubernetes `Status` (HTTP 422 / 400)
//! conversions for `rk-schema`.

use std::fmt;

use rk_api_meta::validation::BadValue;
use rk_api_meta::{Status, StatusCause};

/// Categorizes errors returned when compiling an OpenAPI v3 structural schema or JSONPath.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SchemaErrorKind {
    /// Failed to parse input JSON for the schema definition.
    InvalidJson,
    /// Schema violated Kubernetes `apiextensions.k8s.io/v1` structural invariants.
    StructuralViolation,
    /// Invalid regular expression in `pattern`.
    InvalidRegex,
    /// Invalid or non-conforming `default` value.
    InvalidDefault,
    /// Invalid CRD JSONPath expression for subresource or printer column.
    InvalidJsonPath,
    /// Schema arena exceeded `u32` capacity.
    ArenaOverflow,
    /// Schema or document nesting depth exceeded the safety limit.
    DepthLimitExceeded,
}

impl fmt::Display for SchemaErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidJson => "invalid schema JSON",
            Self::StructuralViolation => "structural schema violation",
            Self::InvalidRegex => "invalid regex pattern",
            Self::InvalidDefault => "invalid schema default",
            Self::InvalidJsonPath => "invalid JSONPath",
            Self::ArenaOverflow => "schema arena overflow",
            Self::DepthLimitExceeded => "nesting depth limit exceeded",
        };
        f.write_str(s)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SchemaErrorInner {
    kind: SchemaErrorKind,
    path: String,
    message: String,
}

/// Compact boxed error returned by schema and JSONPath compilation (`8` bytes on 64-bit).
#[derive(Clone, Eq, PartialEq)]
pub struct SchemaError(Box<SchemaErrorInner>);

const _: () = assert!(core::mem::size_of::<SchemaError>() <= 24);

impl SchemaError {
    /// Returns the error category.
    #[must_use]
    pub fn kind(&self) -> SchemaErrorKind {
        self.0.kind
    }

    /// Returns the schema field path where compilation failed.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.0.path
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }
}

impl fmt::Debug for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaError")
            .field("kind", &self.0.kind)
            .field("path", &self.0.path)
            .field("message", &self.0.message)
            .finish()
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.path.is_empty() {
            write!(f, "{}: {}", self.0.kind, self.0.message)
        } else {
            write!(f, "{} at {}: {}", self.0.kind, self.0.path, self.0.message)
        }
    }
}

impl std::error::Error for SchemaError {}

/// Cold constructor for [`SchemaError`].
#[cold]
#[inline(never)]
pub(crate) fn schema_err(
    kind: SchemaErrorKind,
    path: impl Into<String>,
    message: impl Into<String>,
) -> SchemaError {
    SchemaError(Box::new(SchemaErrorInner {
        kind,
        path: path.into(),
        message: message.into(),
    }))
}

/// Kind of field-level diagnostic collected during Pass 1 (`decode_and_prune`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DiagnosticKind {
    /// Field is not declared in the structural schema (and not preserved).
    UnknownField,
    /// Duplicate JSON key encountered in the same object.
    DuplicateKey,
}

/// Single unknown-field or duplicate-key diagnostic collected during Pass 1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldDiagnostic {
    /// Diagnostic category.
    pub kind: DiagnosticKind,
    /// Kubernetes JSONPath of the offending field (e.g., `.spec.foo`).
    pub path: String,
}

impl fmt::Display for FieldDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            DiagnosticKind::UnknownField => write!(f, "unknown field {:?}", self.path),
            DiagnosticKind::DuplicateKey => write!(f, "duplicate field {:?}", self.path),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DecodeErrorInner {
    Json(rk_dyndoc::Error),
    StrictValidation(Vec<FieldDiagnostic>),
}

/// Compact boxed error returned by Pass 1 (`decode_and_prune`) (`8` bytes on 64-bit).
#[derive(Clone, Eq, PartialEq)]
pub struct DecodeError(Box<DecodeErrorInner>);

const _: () = assert!(core::mem::size_of::<DecodeError>() <= 24);

impl DecodeError {
    /// Returns the underlying JSON parse error, if decoding failed on JSON syntax/limits.
    #[must_use]
    pub fn as_json_error(&self) -> Option<&rk_dyndoc::Error> {
        match self.0.as_ref() {
            DecodeErrorInner::Json(e) => Some(e),
            DecodeErrorInner::StrictValidation(_) => None,
        }
    }

    /// Returns the strict field-validation diagnostics, if `FieldValidation::Strict` failed.
    #[must_use]
    pub fn strict_diagnostics(&self) -> Option<&[FieldDiagnostic]> {
        match self.0.as_ref() {
            DecodeErrorInner::StrictValidation(diags) => Some(diags.as_slice()),
            DecodeErrorInner::Json(_) => None,
        }
    }

    /// Converts this decode error into an upstream-compatible HTTP 400 `Status`.
    #[must_use]
    pub fn to_status(&self) -> Status {
        Status::bad_request(&self.to_string())
    }
}

impl fmt::Debug for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.as_ref() {
            DecodeErrorInner::Json(e) => write!(f, "JSON decode error: {e}"),
            DecodeErrorInner::StrictValidation(diags) => {
                f.write_str("strict decoding error: ")?;
                for (i, d) in diags.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{d}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for DecodeError {}

#[cold]
#[inline(never)]
pub(crate) fn decode_json_err(err: rk_dyndoc::Error) -> DecodeError {
    DecodeError(Box::new(DecodeErrorInner::Json(err)))
}

#[cold]
#[inline(never)]
pub(crate) fn decode_strict_err(diags: Vec<FieldDiagnostic>) -> DecodeError {
    DecodeError(Box::new(DecodeErrorInner::StrictValidation(diags)))
}

/// Upstream Kubernetes `apimachinery/pkg/util/validation/field.ErrorType`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ValidationErrorKind {
    /// Required property is missing (`FieldValueRequired`).
    Required,
    /// Value violates a constraint (`FieldValueInvalid`).
    Invalid,
    /// Value is not in allowed `enum` set (`FieldValueNotSupported`).
    NotSupported,
    /// Duplicate item in `uniqueItems`, `list-type=set`, or `list-type=map` (`FieldValueDuplicate`).
    Duplicate,
    /// Disallowed field (`additionalProperties: false`) (`FieldValueForbidden`).
    Forbidden,
    /// String exceeds `maxLength` (`FieldValueTooLong`).
    TooLong,
    /// Array/object exceeds `maxItems` / `maxProperties` (`FieldValueTooMany`).
    TooMany,
    /// Array/object is below `minItems` / `minProperties` (`FieldValueTooFew`).
    TooFew,
    /// String is below `minLength` (`FieldValueTooShort`).
    TooShort,
    /// Value has an incompatible JSON type (`FieldValueTypeInvalid`).
    TypeInvalid,
}

impl ValidationErrorKind {
    /// Returns the exact Kubernetes `StatusCause.reason` string.
    #[must_use]
    pub const fn as_k8s_reason(self) -> &'static str {
        match self {
            Self::Required => "FieldValueRequired",
            Self::Invalid => "FieldValueInvalid",
            Self::NotSupported => "FieldValueNotSupported",
            Self::Duplicate => "FieldValueDuplicate",
            Self::Forbidden => "FieldValueForbidden",
            Self::TooLong => "FieldValueTooLong",
            Self::TooMany => "FieldValueTooMany",
            Self::TooFew => "FieldValueTooFew",
            Self::TooShort => "FieldValueTooShort",
            Self::TypeInvalid => "FieldValueTypeInvalid",
        }
    }
}

impl fmt::Display for ValidationErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_k8s_reason())
    }
}

/// A single structural validation error with its exact Kubernetes field path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationError {
    /// Kubernetes `field.ErrorType`.
    pub kind: ValidationErrorKind,
    /// Exact field path (e.g., `spec.triggers[0].type`).
    pub field: String,
    /// Human-readable error detail.
    pub detail: String,
    /// The rejected value, when the error carries one as upstream's
    /// `field.Error.BadValue` (the kube-openapi errors of
    /// [`crate::CompiledSchema::validate_openapi_value`]); otherwise
    /// [`BadValue::Omitted`] and any value is part of `detail`.
    pub bad_value: BadValue,
}

impl ValidationError {
    /// Converts this error into a Kubernetes [`StatusCause`].
    #[must_use]
    pub fn to_status_cause(&self) -> StatusCause {
        StatusCause {
            reason: self.kind.as_k8s_reason().to_owned(),
            message: self.detail.clone(),
            field: self.field.clone(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            write!(f, "{}: {}", self.kind, self.detail)
        } else {
            write!(f, "{}: {}", self.field, self.detail)
        }
    }
}

/// Ordered list of structural validation errors returned by Pass 3 (`validate` / `validate_update`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ErrorList {
    errors: Vec<ValidationError>,
}

impl ErrorList {
    /// Creates an empty error list.
    #[must_use]
    pub fn new() -> Self {
        Self { errors: Vec::new() }
    }

    /// Returns `true` if validation succeeded with zero errors.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// Number of collected validation errors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.errors.len()
    }

    /// Borrows all collected validation errors.
    #[must_use]
    pub fn as_slice(&self) -> &[ValidationError] {
        &self.errors
    }

    /// Iterates over collected validation errors.
    pub fn iter(&self) -> std::slice::Iter<'_, ValidationError> {
        self.errors.iter()
    }

    /// Iterates mutably over collected validation errors.
    pub(crate) fn iter_mut(&mut self) -> std::slice::IterMut<'_, ValidationError> {
        self.errors.iter_mut()
    }

    /// Appends a validation error.
    pub fn push(&mut self, err: ValidationError) {
        self.errors.push(err);
    }

    /// Appends a validation error constructed from parts.
    pub fn push_parts(
        &mut self,
        kind: ValidationErrorKind,
        field: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.errors.push(ValidationError {
            kind,
            field: field.into(),
            detail: detail.into(),
            bad_value: BadValue::Omitted,
        });
    }

    /// Appends a validation error that carries its rejected value.
    pub fn push_with_value(
        &mut self,
        kind: ValidationErrorKind,
        field: impl Into<String>,
        bad_value: BadValue,
        detail: impl Into<String>,
    ) {
        self.errors.push(ValidationError {
            kind,
            field: field.into(),
            detail: detail.into(),
            bad_value,
        });
    }

    /// Extends this list with another error list.
    pub fn extend_from(&mut self, other: Self) {
        self.errors.extend(other.errors);
    }

    /// Converts this [`ErrorList`] into an upstream-compatible HTTP 422 `Invalid` [`Status`].
    #[must_use]
    pub fn to_status(&self, group: &str, kind: &str, name: &str) -> Status {
        let causes = self
            .errors
            .iter()
            .map(ValidationError::to_status_cause)
            .collect();
        Status::unprocessable(group, kind, name, causes)
    }
}

impl IntoIterator for ErrorList {
    type Item = ValidationError;
    type IntoIter = std::vec::IntoIter<ValidationError>;

    fn into_iter(self) -> Self::IntoIter {
        self.errors.into_iter()
    }
}
