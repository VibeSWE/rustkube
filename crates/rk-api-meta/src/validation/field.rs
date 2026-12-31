//! `k8s.io/apimachinery/pkg/util/validation/field`: paths, typed errors and
//! error lists, plus `errors.NewInvalid` (HTTP 422) rendering.

use std::collections::BTreeMap;
use std::fmt;

use crate::generated::meta_v1::{Status, StatusCause};
use crate::status::{GroupResource, quoted};

/// `[]string{"a", "b"}`: a non-nil Go string slice printed with `%#v`
/// (upstream formats some *detail* messages this way).
pub(crate) fn go_string_slice(v: &[String]) -> String {
    let items: Vec<String> = v.iter().map(|s| quoted(s)).collect();
    format!("[]string{{{}}}", items.join(", "))
}

/// A string as Go's (HTML-safe) `json.Marshal` renders it: `"a\u003cb"`.
#[must_use]
pub fn json_quote(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len() + 2);
    crate::wellknown::json::write_str(s, &mut out);
    String::from_utf8(out).unwrap_or_default()
}

/// `json.Marshal([]string{...})`: `["a","b"]`.
#[must_use]
pub fn json_string_list<S: AsRef<str>>(v: &[S]) -> String {
    let items: Vec<String> = v.iter().map(|s| json_quote(s.as_ref())).collect();
    format!("[{}]", items.join(","))
}

/// `json.Marshal(map[string]string{...})`: `{"a":"b"}` (keys sorted, like Go).
#[must_use]
pub fn json_string_map(m: &BTreeMap<String, String>) -> String {
    let items: Vec<String> = m
        .iter()
        .map(|(k, v)| format!("{}:{}", json_quote(k), json_quote(v)))
        .collect();
    format!("{{{}}}", items.join(","))
}

/// `field.Path` in its rendered `String()` form (`spec.containers[0].image`,
/// `metadata.labels[app]`).
///
/// Built from a root with [`FieldPath::new`] and extended with
/// [`FieldPath::child`] / [`FieldPath::index`] / [`FieldPath::key`]; each step
/// returns a new path so a parent can be reused for sibling fields, exactly
/// like the upstream builder. An empty root renders as `[]`
/// (`field.NewPath("")`), which upstream uses for whole-object errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FieldPath(String);

impl FieldPath {
    /// `field.NewPath(root)`.
    #[must_use]
    pub fn new(root: &str) -> Self {
        if root.is_empty() {
            Self("[]".to_owned())
        } else {
            Self(root.to_owned())
        }
    }

    /// `p.Child(name)` (an empty `name` renders as `[]`, like upstream).
    #[must_use]
    pub fn child(&self, name: &str) -> Self {
        let mut s = String::with_capacity(self.0.len() + name.len() + 1);
        s.push_str(&self.0);
        if name.is_empty() {
            s.push_str("[]");
        } else {
            s.push('.');
            s.push_str(name);
        }
        Self(s)
    }

    /// `p.Index(i)`.
    #[must_use]
    pub fn index(&self, i: usize) -> Self {
        Self(format!("{}[{i}]", self.0))
    }

    /// `p.Key(key)`.
    #[must_use]
    pub fn key(&self, key: &str) -> Self {
        Self(format!("{}[{key}]", self.0))
    }

    /// The rendered path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `field.ErrorType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldErrorType {
    /// `ErrorTypeNotFound`: a referenced value does not exist.
    NotFound,
    /// `ErrorTypeRequired`: a required value is missing.
    Required,
    /// `ErrorTypeDuplicate`: a value that must be unique is repeated.
    Duplicate,
    /// `ErrorTypeInvalid`: malformed value.
    Invalid,
    /// `ErrorTypeNotSupported`: value outside a fixed enumeration.
    NotSupported,
    /// `ErrorTypeForbidden`: valid value that is not permitted here.
    Forbidden,
    /// `ErrorTypeTooLong`: value longer than allowed.
    TooLong,
    /// `ErrorTypeTooMany`: too many items.
    TooMany,
    /// `ErrorTypeTooFew`: too few items.
    TooFew,
    /// `ErrorTypeTooShort`: value shorter than required.
    TooShort,
    /// `ErrorTypeInternal`: internal error while validating.
    Internal,
    /// `ErrorTypeTypeInvalid`: value of the wrong type.
    TypeInvalid,
    /// `ValidateImmutableField` / `field.Invalid(.., "field is immutable")`.
    ///
    /// Upstream has no distinct immutable type: on the wire this is exactly
    /// [`FieldErrorType::Invalid`] (reason `FieldValueInvalid`, body
    /// `Invalid value: ...: field is immutable`). It is kept as its own
    /// variant so callers can match immutability failures programmatically.
    Immutable,
}

impl FieldErrorType {
    /// The `metav1.CauseType` (`StatusCause.reason`), e.g. `FieldValueRequired`.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotFound => "FieldValueNotFound",
            Self::Required => "FieldValueRequired",
            Self::Duplicate => "FieldValueDuplicate",
            Self::Invalid | Self::Immutable => "FieldValueInvalid",
            Self::NotSupported => "FieldValueNotSupported",
            Self::Forbidden => "FieldValueForbidden",
            Self::TooLong => "FieldValueTooLong",
            Self::TooMany => "FieldValueTooMany",
            Self::TooFew => "FieldValueTooFew",
            Self::TooShort => "FieldValueTooShort",
            Self::Internal => "InternalError",
            Self::TypeInvalid => "FieldValueTypeInvalid",
        }
    }

    /// `ErrorType.String()`, the human-readable prefix of an error body.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "Not found",
            Self::Required => "Required value",
            Self::Duplicate => "Duplicate value",
            Self::Invalid | Self::Immutable | Self::TypeInvalid => "Invalid value",
            Self::NotSupported => "Unsupported value",
            Self::Forbidden => "Forbidden",
            Self::TooLong => "Too long",
            Self::TooMany => "Too many",
            Self::TooFew => "Too few",
            Self::TooShort => "Too short",
            Self::Internal => "Internal error",
        }
    }
}

impl fmt::Display for FieldErrorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `field.Error.BadValue`, restricted to the shapes the ported validators
/// report, each rendered the way Go's `ErrorBody` prints it
/// (`apimachinery@v0.37.3/pkg/util/validation/field/errors.go`): `string`
/// with `%q`, plain numbers / bools with `%v`, and **every other value**
/// (slices, maps, pointers, structs, named string types) through
/// `json.Marshal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadValue {
    /// `omitValue`: the body carries no value.
    Omitted,
    /// A nil pointer / `nil` (`null`).
    Null,
    /// A string, printed with Go `%q`.
    Str(String),
    /// An integer, printed with `%v`.
    Int(i64),
    /// A bool, printed with `%v`.
    Bool(bool),
    /// A composite value already rendered verbatim (normally its
    /// `json.Marshal` form, see [`BadValue::string_list`] /
    /// [`BadValue::string_map`]).
    GoSyntax(String),
}

impl BadValue {
    /// `[]string` as `json.Marshal` renders it (`["a","b"]`, `null` for an
    /// absent list).
    #[must_use]
    pub fn string_list<S: AsRef<str>>(v: Option<&[S]>) -> Self {
        Self::GoSyntax(v.map_or_else(|| "null".to_owned(), json_string_list))
    }

    /// `map[string]string` as `json.Marshal` renders it (`{"a":"b"}`, keys
    /// sorted; `null` for an absent map).
    #[must_use]
    pub fn string_map(m: Option<&BTreeMap<String, String>>) -> Self {
        Self::GoSyntax(m.map_or_else(|| "null".to_owned(), json_string_map))
    }

    /// A Go pointer to an integer (`nil` → [`BadValue::Null`]).
    #[must_use]
    pub fn opt_int(v: Option<i64>) -> Self {
        v.map_or(Self::Null, Self::Int)
    }

    /// A Go pointer to a string (`nil` → [`BadValue::Null`]).
    #[must_use]
    pub fn opt_str(v: Option<&str>) -> Self {
        v.map_or(Self::Null, |s| Self::Str(s.to_owned()))
    }

    fn render(&self, out: &mut String) {
        match self {
            Self::Omitted => {}
            Self::Null => out.push_str("null"),
            Self::Str(s) => out.push_str(&quoted(s)),
            Self::Int(i) => out.push_str(&i.to_string()),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::GoSyntax(s) => out.push_str(s),
        }
    }
}

impl From<&crate::Time> for BadValue {
    fn from(t: &crate::Time) -> Self {
        let mut out = Vec::with_capacity(22);
        t.write_json(&mut out);
        Self::GoSyntax(String::from_utf8(out).unwrap_or_default())
    }
}

impl From<&crate::MicroTime> for BadValue {
    fn from(t: &crate::MicroTime) -> Self {
        let mut out = Vec::with_capacity(29);
        t.write_json(&mut out);
        Self::GoSyntax(String::from_utf8(out).unwrap_or_default())
    }
}

impl From<&str> for BadValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_owned())
    }
}

impl From<&String> for BadValue {
    fn from(s: &String) -> Self {
        Self::Str(s.clone())
    }
}

impl From<String> for BadValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<i64> for BadValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for BadValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<bool> for BadValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

/// `field.Error`: one validation failure at one field path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError {
    /// Error type.
    pub type_: FieldErrorType,
    /// Rendered [`FieldPath`].
    pub field: String,
    /// Offending value.
    pub bad_value: BadValue,
    /// Additional detail (`""` = none).
    pub detail: String,
}

impl FieldError {
    /// Generic constructor.
    #[must_use]
    pub fn new(
        type_: FieldErrorType,
        path: &FieldPath,
        bad_value: BadValue,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            type_,
            field: path.as_str().to_owned(),
            bad_value,
            detail: detail.into(),
        }
    }

    /// `field.NotFound(path, value)`.
    #[must_use]
    pub fn not_found(path: &FieldPath, value: impl Into<BadValue>) -> Self {
        Self::new(FieldErrorType::NotFound, path, value.into(), "")
    }

    /// `field.Required(path, detail)`.
    #[must_use]
    pub fn required(path: &FieldPath, detail: impl Into<String>) -> Self {
        Self::new(FieldErrorType::Required, path, BadValue::Omitted, detail)
    }

    /// `field.Duplicate(path, value)`.
    #[must_use]
    pub fn duplicate(path: &FieldPath, value: impl Into<BadValue>) -> Self {
        Self::new(FieldErrorType::Duplicate, path, value.into(), "")
    }

    /// `field.Invalid(path, value, detail)`.
    #[must_use]
    pub fn invalid(
        path: &FieldPath,
        value: impl Into<BadValue>,
        detail: impl Into<String>,
    ) -> Self {
        Self::new(FieldErrorType::Invalid, path, value.into(), detail)
    }

    /// `field.NotSupported(path, value, validValues)`: the detail lists the
    /// supported values Go-quoted (`supported values: "A", "B"`).
    #[must_use]
    pub fn not_supported<S: AsRef<str>>(
        path: &FieldPath,
        value: impl Into<BadValue>,
        valid: &[S],
    ) -> Self {
        let detail = if valid.is_empty() {
            String::new()
        } else {
            let q: Vec<String> = valid.iter().map(|v| quoted(v.as_ref())).collect();
            format!("supported values: {}", q.join(", "))
        };
        Self::new(FieldErrorType::NotSupported, path, value.into(), detail)
    }

    /// `field.Forbidden(path, detail)`.
    #[must_use]
    pub fn forbidden(path: &FieldPath, detail: impl Into<String>) -> Self {
        Self::new(FieldErrorType::Forbidden, path, BadValue::Omitted, detail)
    }

    /// `field.TooLong(path, _, maxLength)` (a negative `max_len` means
    /// "unknown limit").
    #[must_use]
    pub fn too_long(path: &FieldPath, max_len: i64) -> Self {
        let detail = if max_len >= 0 {
            let unit = if max_len == 1 { "byte" } else { "bytes" };
            format!("may not be more than {max_len} {unit}")
        } else {
            "value is too long".to_owned()
        };
        Self::new(FieldErrorType::TooLong, path, BadValue::Omitted, detail)
    }

    /// `field.TooMany(path, actual, max)` (negative values mean unknown).
    #[must_use]
    pub fn too_many(path: &FieldPath, actual: i64, max: i64) -> Self {
        let detail = if max >= 0 {
            let unit = if max == 1 { "item" } else { "items" };
            format!("must have at most {max} {unit}")
        } else {
            "has too many items".to_owned()
        };
        let value = if actual >= 0 {
            BadValue::Int(actual)
        } else {
            BadValue::Omitted
        };
        Self::new(FieldErrorType::TooMany, path, value, detail)
    }

    /// `field.InternalError(path, err)`.
    #[must_use]
    pub fn internal(path: &FieldPath, detail: impl Into<String>) -> Self {
        Self::new(FieldErrorType::Internal, path, BadValue::Omitted, detail)
    }

    /// `ValidateImmutableField`'s error: `Invalid` with detail
    /// [`super::FIELD_IMMUTABLE_ERROR_MSG`], typed [`FieldErrorType::Immutable`].
    #[must_use]
    pub fn immutable(path: &FieldPath, value: impl Into<BadValue>) -> Self {
        Self::new(
            FieldErrorType::Immutable,
            path,
            value.into(),
            super::FIELD_IMMUTABLE_ERROR_MSG,
        )
    }

    /// `(*Error).ErrorBody()`: the cause message without the field path.
    #[must_use]
    pub fn body(&self) -> String {
        let mut s = String::from(self.type_.as_str());
        let omit = matches!(
            self.type_,
            FieldErrorType::Required
                | FieldErrorType::Forbidden
                | FieldErrorType::TooLong
                | FieldErrorType::TooShort
                | FieldErrorType::Internal
        ) || self.bad_value == BadValue::Omitted;
        if !omit {
            s.push_str(": ");
            self.bad_value.render(&mut s);
        }
        if !self.detail.is_empty() {
            s.push_str(": ");
            s.push_str(&self.detail);
        }
        s
    }

    /// The `metav1.StatusCause` `errors.NewInvalid` builds for this error.
    #[must_use]
    pub fn to_cause(&self) -> StatusCause {
        StatusCause {
            reason: self.type_.reason().to_owned(),
            message: self.body(),
            field: self.field.clone(),
        }
    }
}

impl fmt::Display for FieldError {
    /// `(*Error).Error()`: `<field>: <body>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.body())
    }
}

impl std::error::Error for FieldError {}

/// `field.ErrorList`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorList(Vec<FieldError>);

impl ErrorList {
    /// An empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Appends one error.
    pub fn push(&mut self, e: FieldError) {
        self.0.push(e);
    }

    /// Moves every error of `other` to the end of `self`.
    pub fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    /// Number of errors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when validation passed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The errors in report order.
    #[must_use]
    pub fn as_slice(&self) -> &[FieldError] {
        &self.0
    }

    /// Iterates the errors in report order.
    pub fn iter(&self) -> std::slice::Iter<'_, FieldError> {
        self.0.iter()
    }

    /// Consumes the list.
    #[must_use]
    pub fn into_vec(self) -> Vec<FieldError> {
        self.0
    }

    /// `Ok(())` when empty, else `Err(self)`.
    pub fn into_result(self) -> Result<(), Self> {
        if self.0.is_empty() { Ok(()) } else { Err(self) }
    }

    /// `ErrorList.Filter` with no matcher (`field/errors.go:528`): drops every
    /// error whose rendered `field: body` text repeats an earlier one, keeping
    /// first occurrences in order (`ToAggregate`'s de-duplication).
    ///
    /// Upstream applies it to the handwritten errors of every strategy that
    /// opts into declarative validation
    /// (`rest.ValidateDeclarativelyWithMigrationChecks` ->
    /// `validate.FilterCoveredHandwrittenErrors`), so e.g. a ConfigMap update
    /// whose `ValidateObjectMetaUpdate` and `ValidateConfigMap` both reject
    /// the same finalizer reports one cause, not two.
    #[must_use]
    pub fn dedup_by_message(self) -> Self {
        if self.0.len() < 2 {
            return self;
        }
        let mut seen = std::collections::HashSet::with_capacity(self.0.len());
        Self(
            self.0
                .into_iter()
                .filter(|e| seen.insert(e.to_string()))
                .collect(),
        )
    }

    /// True if some error has `type_` at exactly `field`.
    #[must_use]
    pub fn contains(&self, type_: FieldErrorType, field: &str) -> bool {
        self.0.iter().any(|e| e.type_ == type_ && e.field == field)
    }

    /// `errors.NewInvalid(qualifiedKind, name, errs)`: HTTP 422, reason
    /// `Invalid`, one `StatusCause` per error and the aggregated message
    /// (`<Kind[.group]> "<name>" is invalid: [...]`).
    ///
    /// Upstream takes a `schema.GroupKind`; here the qualified kind travels
    /// in a [`GroupResource`] whose `resource` slot holds the **Kind**
    /// (`GroupResource::new("apps", "Deployment")`), which is what
    /// `StatusDetails.kind` and the message carry.
    #[must_use]
    pub fn to_status(&self, qualified_kind: GroupResource<'_>, name: &str) -> Status {
        let causes = self.0.iter().map(FieldError::to_cause).collect();
        Status::unprocessable(qualified_kind.group, qualified_kind.resource, name, causes)
    }
}

impl fmt::Display for ErrorList {
    /// `errs.ToAggregate().Error()`: one error as-is, several de-duplicated
    /// inside `[...]`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut seen = std::collections::BTreeSet::new();
        let msgs: Vec<String> = self
            .0
            .iter()
            .map(ToString::to_string)
            .filter(|m| seen.insert(m.clone()))
            .collect();
        match msgs.as_slice() {
            [] => Ok(()),
            [one] => f.write_str(one),
            many => write!(f, "[{}]", many.join(", ")),
        }
    }
}

impl From<Vec<FieldError>> for ErrorList {
    fn from(v: Vec<FieldError>) -> Self {
        Self(v)
    }
}

impl From<FieldError> for ErrorList {
    fn from(e: FieldError) -> Self {
        Self(vec![e])
    }
}

impl Extend<FieldError> for ErrorList {
    fn extend<I: IntoIterator<Item = FieldError>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

impl FromIterator<FieldError> for ErrorList {
    fn from_iter<I: IntoIterator<Item = FieldError>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl IntoIterator for ErrorList {
    type Item = FieldError;
    type IntoIter = std::vec::IntoIter<FieldError>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a ErrorList {
    type Item = &'a FieldError;
    type IntoIter = std::slice::Iter<'a, FieldError>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_rendering_matches_upstream() {
        let p = FieldPath::new("spec")
            .child("containers")
            .index(0)
            .child("image");
        assert_eq!(p.as_str(), "spec.containers[0].image");
        assert_eq!(
            FieldPath::new("metadata")
                .child("labels")
                .key("app")
                .as_str(),
            "metadata.labels[app]"
        );
        assert_eq!(FieldPath::new("").as_str(), "[]");
        assert_eq!(FieldPath::new("").child("x").as_str(), "[].x");
    }

    #[test]
    fn bodies_match_upstream() {
        let p = FieldPath::new("spec").child("restartPolicy");
        assert_eq!(FieldError::required(&p, "").body(), "Required value");
        assert_eq!(
            FieldError::not_supported(&p, "Sometimes", &["Always", "OnFailure", "Never"]).body(),
            r#"Unsupported value: "Sometimes": supported values: "Always", "OnFailure", "Never""#
        );
        assert_eq!(
            FieldError::invalid(&p, 70_000_i64, "must be between 1 and 65535, inclusive")
                .to_string(),
            "spec.restartPolicy: Invalid value: 70000: must be between 1 and 65535, inclusive"
        );
        assert_eq!(FieldError::forbidden(&p, "nope").body(), "Forbidden: nope");
        assert_eq!(
            FieldError::too_long(&FieldPath::new(""), 1 << 20).to_string(),
            "[]: Too long: may not be more than 1048576 bytes"
        );
        assert_eq!(
            FieldError::too_many(&p, 1001, 1000).body(),
            "Too many: 1001: must have at most 1000 items"
        );
        assert_eq!(
            FieldError::immutable(&p, "a").body(),
            r#"Invalid value: "a": field is immutable"#
        );
        assert_eq!(
            FieldError::duplicate(&p, "x").body(),
            r#"Duplicate value: "x""#
        );
        assert_eq!(FieldError::not_found(&p, "v").body(), r#"Not found: "v""#);
        assert_eq!(
            FieldError::invalid(&p, BadValue::Null, "d").body(),
            "Invalid value: null: d"
        );
        assert_eq!(
            BadValue::string_list(Some(&["a".to_owned(), "b".to_owned()])),
            BadValue::GoSyntax(r#"["a","b"]"#.to_owned())
        );
        // `errors.go:135`: composite values go through `json.Marshal`.
        assert_eq!(
            FieldError::invalid(&p, BadValue::string_list(Some(&["/metrics"])), "d").body(),
            r#"Invalid value: ["/metrics"]: d"#
        );
        assert_eq!(
            BadValue::string_list::<String>(None),
            BadValue::GoSyntax("null".to_owned())
        );
        let m: BTreeMap<String, String> = [
            ("b".to_owned(), "<2>".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            BadValue::string_map(Some(&m)),
            BadValue::GoSyntax(r#"{"a":"1","b":"\u003c2\u003e"}"#.to_owned())
        );
    }

    #[test]
    fn to_status_is_upstream_new_invalid() {
        let mut errs = ErrorList::new();
        errs.push(FieldError::required(
            &FieldPath::new("spec").child("containers"),
            "",
        ));
        errs.push(FieldError::invalid(
            &FieldPath::new("metadata").child("name"),
            "A",
            "bad",
        ));
        let st = errs.to_status(GroupResource::new("", "Pod"), "A");
        assert_eq!(st.code, 422);
        assert_eq!(st.reason, "Invalid");
        assert_eq!(
            st.message,
            r#"Pod "A" is invalid: [spec.containers: Required value, metadata.name: Invalid value: "A": bad]"#
        );
        let d = st.details.expect("details");
        assert_eq!(d.kind, "Pod");
        assert_eq!(d.causes.len(), 2);
        assert_eq!(
            d.causes.first().map(|c| c.reason.as_str()),
            Some("FieldValueRequired")
        );
        assert_eq!(
            errs.to_string(),
            r#"[spec.containers: Required value, metadata.name: Invalid value: "A": bad]"#
        );
    }
}
