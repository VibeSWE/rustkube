//! [`Status`] constructors mirroring `k8s.io/apimachinery/pkg/api/errors`
//! (`NewNotFound`, `NewConflict`, `NewInvalid`, ...): same `status`, `code`,
//! `reason`, `details` and message text as upstream.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use crate::go_isprint::is_print;

use crate::generated::meta_v1::{Status, StatusCause, StatusDetails, TypeMeta};

/// `metav1.StatusSuccess`.
pub const STATUS_SUCCESS: &str = "Success";
/// `metav1.StatusFailure`.
pub const STATUS_FAILURE: &str = "Failure";

/// `metav1.StatusReason` values used by the constructors below.
pub mod reason {
    /// `StatusReasonUnauthorized` (401).
    pub const UNAUTHORIZED: &str = "Unauthorized";
    /// `StatusReasonForbidden` (403).
    pub const FORBIDDEN: &str = "Forbidden";
    /// `StatusReasonNotFound` (404).
    pub const NOT_FOUND: &str = "NotFound";
    /// `StatusReasonAlreadyExists` (409).
    pub const ALREADY_EXISTS: &str = "AlreadyExists";
    /// `StatusReasonConflict` (409).
    pub const CONFLICT: &str = "Conflict";
    /// `StatusReasonGone` (410).
    pub const GONE: &str = "Gone";
    /// `StatusReasonExpired` (410).
    pub const EXPIRED: &str = "Expired";
    /// `StatusReasonInvalid` (422).
    pub const INVALID: &str = "Invalid";
    /// `StatusReasonTooManyRequests` (429).
    pub const TOO_MANY_REQUESTS: &str = "TooManyRequests";
    /// `StatusReasonBadRequest` (400).
    pub const BAD_REQUEST: &str = "BadRequest";
    /// `StatusReasonInternalError` (500).
    pub const INTERNAL_ERROR: &str = "InternalError";
    /// `StatusReasonServiceUnavailable` (503).
    pub const SERVICE_UNAVAILABLE: &str = "ServiceUnavailable";
    /// `StatusReasonMethodNotAllowed` (405).
    pub const METHOD_NOT_ALLOWED: &str = "MethodNotAllowed";
    /// `StatusReasonNotAcceptable` (406).
    pub const NOT_ACCEPTABLE: &str = "NotAcceptable";
    /// `StatusReasonUnsupportedMediaType` (415).
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "UnsupportedMediaType";
    /// `StatusReasonRequestEntityTooLarge` (413).
    pub const REQUEST_ENTITY_TOO_LARGE: &str = "RequestEntityTooLarge";
}

/// `schema.GroupResource` (`String()` = `resource[.group]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupResource<'a> {
    /// API group (`""` for core).
    pub group: &'a str,
    /// Lower-case plural resource (`pods`).
    pub resource: &'a str,
}

impl<'a> GroupResource<'a> {
    /// Builds a group/resource pair.
    #[must_use]
    pub const fn new(group: &'a str, resource: &'a str) -> Self {
        Self { group, resource }
    }

    /// `GroupResource.Empty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.group.is_empty() && self.resource.is_empty()
    }
}

impl fmt::Display for GroupResource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            f.write_str(self.resource)
        } else {
            write!(f, "{}.{}", self.resource, self.group)
        }
    }
}

/// Go `%q` (`strconv.Quote`) for the names embedded in messages: runes Go's
/// `strconv.IsPrint` accepts are kept; everything else (controls, format
/// characters such as U+200B / U+FEFF, private-use, unassigned, separators
/// other than `' '`) is escaped exactly like Go.
fn go_quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if is_print(c) => out.push(c),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if u32::from(c) < 0x10000 => {
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => {
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\U{:08x}", u32::from(c));
            }
        }
    }
    out.push('"');
}

/// Quotes `s` identically to Go's `strconv.Quote` (`%q`, without HTML
/// escaping: `<`, `>`, `&` stay literal).
#[must_use]
pub fn strconv_quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    go_quote(s, &mut q);
    q
}

pub(crate) fn quoted(s: &str) -> String {
    strconv_quote(s)
}

/// `errs.ToAggregate().Error()` for a non-empty list: one message as-is,
/// several de-duplicated (first occurrence order) inside `[...]`.
fn aggregate(msgs: &[String]) -> String {
    if let [one] = msgs {
        return one.clone();
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let unique: Vec<&str> = msgs
        .iter()
        .map(String::as_str)
        .filter(|m| seen.insert(m))
        .collect();
    if let [one] = unique.as_slice() {
        (*one).to_owned()
    } else {
        format!("[{}]", unique.join(", "))
    }
}

fn type_meta() -> TypeMeta {
    TypeMeta {
        kind: "Status".to_owned(),
        api_version: "v1".to_owned(),
    }
}

fn details(group: &str, kind: &str, name: &str) -> Option<Box<StatusDetails>> {
    Some(Box::new(StatusDetails {
        name: name.to_owned(),
        group: group.to_owned(),
        kind: kind.to_owned(),
        ..StatusDetails::default()
    }))
}

impl Status {
    /// A `Success` status with code 200.
    #[must_use]
    pub fn ok() -> Self {
        Self {
            type_meta: type_meta(),
            status: STATUS_SUCCESS.to_owned(),
            code: 200,
            ..Self::default()
        }
    }

    /// A `Failure` status with an explicit HTTP code, reason and message.
    #[must_use]
    pub fn failure(code: i32, reason: &str, message: impl Into<String>) -> Self {
        Self {
            type_meta: type_meta(),
            status: STATUS_FAILURE.to_owned(),
            code,
            reason: reason.to_owned(),
            message: message.into(),
            ..Self::default()
        }
    }

    fn with_details(mut self, d: Option<Box<StatusDetails>>) -> Self {
        self.details = d;
        self
    }

    /// `errors.NewNotFound(qr, name)` (404).
    #[must_use]
    pub fn not_found(qr: GroupResource<'_>, name: &str) -> Self {
        Self::failure(
            404,
            reason::NOT_FOUND,
            format!("{qr} {} not found", quoted(name)),
        )
        .with_details(details(qr.group, qr.resource, name))
    }

    /// `errors.NewAlreadyExists(qr, name)` (409).
    #[must_use]
    pub fn already_exists(qr: GroupResource<'_>, name: &str) -> Self {
        Self::failure(
            409,
            reason::ALREADY_EXISTS,
            format!("{qr} {} already exists", quoted(name)),
        )
        .with_details(details(qr.group, qr.resource, name))
    }

    /// `errors.NewConflict(qr, name, err)` (409).
    #[must_use]
    pub fn conflict(qr: GroupResource<'_>, name: &str, err: &str) -> Self {
        Self::failure(
            409,
            reason::CONFLICT,
            format!(
                "Operation cannot be fulfilled on {qr} {}: {err}",
                quoted(name)
            ),
        )
        .with_details(details(qr.group, qr.resource, name))
    }

    /// `errors.NewGone(message)` (410).
    #[must_use]
    pub fn gone(message: &str) -> Self {
        Self::failure(410, reason::GONE, message)
    }

    /// `errors.NewResourceExpired(message)` (410, reason `Expired`).
    #[must_use]
    pub fn expired(message: &str) -> Self {
        Self::failure(410, reason::EXPIRED, message)
    }

    /// `errors.NewBadRequest(reason)` (400).
    #[must_use]
    pub fn bad_request(message: &str) -> Self {
        Self::failure(400, reason::BAD_REQUEST, message)
    }

    /// `errors.NewUnauthorized(reason)` (401; empty reason reads "not authorized").
    #[must_use]
    pub fn unauthorized(message: &str) -> Self {
        let m = if message.is_empty() {
            "not authorized"
        } else {
            message
        };
        Self::failure(401, reason::UNAUTHORIZED, m)
    }

    /// `errors.NewForbidden(qr, name, err)` (403).
    #[must_use]
    pub fn forbidden(qr: GroupResource<'_>, name: &str, err: &str) -> Self {
        let message = if qr.is_empty() {
            format!("forbidden: {err}")
        } else if name.is_empty() {
            format!("{qr} is forbidden: {err}")
        } else {
            format!("{qr} {} is forbidden: {err}", quoted(name))
        };
        Self::failure(403, reason::FORBIDDEN, message).with_details(details(
            qr.group,
            qr.resource,
            name,
        ))
    }

    /// `errors.NewInvalid(schema.GroupKind{group, kind}, name, errs)` (422):
    /// each cause is one `field.Error` (`reason` = its type, `message` = its
    /// `ErrorBody()`, `field` = its path), and the message aggregates
    /// `"<field>: <body>"` like `errs.ToAggregate()`; with no causes the
    /// aggregate is nil and the message is just `<Kind.group> "<name>" is invalid`.
    #[must_use]
    pub fn unprocessable(group: &str, kind: &str, name: &str, causes: Vec<StatusCause>) -> Self {
        let msgs: Vec<String> = causes
            .iter()
            .map(|c| format!("{}: {}", c.field, c.message))
            .collect();
        let gk = if group.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind}.{group}")
        };
        let message = if msgs.is_empty() {
            format!("{gk} {} is invalid", quoted(name))
        } else {
            format!("{gk} {} is invalid: {}", quoted(name), aggregate(&msgs))
        };
        let mut d = details(group, kind, name);
        if let Some(d) = d.as_mut() {
            d.causes = causes;
        }
        Self::failure(422, reason::INVALID, message).with_details(d)
    }

    /// `errors.NewMethodNotSupported(qr, action)` (405): `"<action> is not
    /// supported on resources of kind \"<resource[.group]>\""`, with details
    /// `{group, kind: resource}`.
    #[must_use]
    pub fn method_not_allowed(qr: GroupResource<'_>, action: &str) -> Self {
        Self::failure(
            405,
            reason::METHOD_NOT_ALLOWED,
            format!(
                "{action} is not supported on resources of kind {}",
                quoted(&qr.to_string())
            ),
        )
        .with_details(details(qr.group, qr.resource, ""))
    }

    /// `negotiation.NewNotAcceptableError(accepted).Status()` (406):
    /// `"only the following media types are accepted: <a>, <b>"`.
    #[must_use]
    pub fn not_acceptable(accepted: &[&str]) -> Self {
        Self::failure(
            406,
            reason::NOT_ACCEPTABLE,
            format!(
                "only the following media types are accepted: {}",
                accepted.join(", ")
            ),
        )
    }

    /// `negotiation.NewUnsupportedMediaTypeError(accepted).Status()` (415):
    /// `"the body of the request was in an unknown format - accepted media
    /// types include: <a>, <b>"`.
    #[must_use]
    pub fn unsupported_media_type(accepted: &[&str]) -> Self {
        Self::failure(
            415,
            reason::UNSUPPORTED_MEDIA_TYPE,
            format!(
                "the body of the request was in an unknown format - accepted media types include: {}",
                accepted.join(", ")
            ),
        )
    }

    /// `errors.NewRequestEntityTooLargeError(message)` (413).
    #[must_use]
    pub fn request_entity_too_large(message: &str) -> Self {
        Self::failure(
            413,
            reason::REQUEST_ENTITY_TOO_LARGE,
            format!("Request entity too large: {message}"),
        )
    }

    /// `errors.NewTooManyRequests(message, retryAfterSeconds)` (429).
    #[must_use]
    pub fn too_many_requests(message: &str, retry_after_seconds: i32) -> Self {
        Self::failure(429, reason::TOO_MANY_REQUESTS, message).with_details(Some(Box::new(
            StatusDetails {
                retry_after_seconds,
                ..StatusDetails::default()
            },
        )))
    }

    /// `errors.NewServiceUnavailable(reason)` (503).
    #[must_use]
    pub fn service_unavailable(message: &str) -> Self {
        Self::failure(503, reason::SERVICE_UNAVAILABLE, message)
    }

    /// `errors.NewInternalError(err)` (500).
    #[must_use]
    pub fn internal_error(err: &str) -> Self {
        Self::failure(
            500,
            reason::INTERNAL_ERROR,
            format!("Internal error occurred: {err}"),
        )
        .with_details(Some(Box::new(StatusDetails {
            causes: vec![StatusCause {
                message: err.to_owned(),
                ..StatusCause::default()
            }],
            ..StatusDetails::default()
        })))
    }

    /// `status == "Success"`.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status == STATUS_SUCCESS
    }

    /// `errors.ReasonForError(err) == reason`.
    #[must_use]
    pub fn has_reason(&self, reason: &str) -> bool {
        self.reason == reason
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PODS: GroupResource<'static> = GroupResource::new("", "pods");
    const DEPLOY: GroupResource<'static> = GroupResource::new("apps", "deployments");

    #[test]
    fn messages_match_apierrors() {
        assert_eq!(
            Status::not_found(PODS, "web").message,
            r#"pods "web" not found"#
        );
        let s = Status::already_exists(DEPLOY, "web");
        assert_eq!(s.message, r#"deployments.apps "web" already exists"#);
        assert_eq!(
            (s.code, s.reason.as_str(), s.status.as_str()),
            (409, "AlreadyExists", "Failure")
        );
        let d = s.details.as_deref().unwrap();
        assert_eq!(
            (d.group.as_str(), d.kind.as_str(), d.name.as_str()),
            ("apps", "deployments", "web")
        );
        assert_eq!(
            Status::conflict(PODS, "web", "the object has been modified").message,
            r#"Operation cannot be fulfilled on pods "web": the object has been modified"#
        );
        assert_eq!(
            Status::forbidden(PODS, "", "User \"bob\" cannot list").message,
            r#"pods is forbidden: User "bob" cannot list"#
        );
        assert_eq!(
            Status::forbidden(GroupResource::default(), "", "x").message,
            "forbidden: x"
        );
        assert_eq!(Status::unauthorized("").message, "not authorized");
        let ie = Status::internal_error("boom");
        assert_eq!(
            (ie.code, ie.message.as_str()),
            (500, "Internal error occurred: boom")
        );
        assert_eq!(ie.details.unwrap().causes[0].message, "boom");
        let t = Status::too_many_requests("slow down", 3);
        assert_eq!((t.code, t.details.unwrap().retry_after_seconds), (429, 3));
        assert!(Status::ok().is_success());
        assert_eq!(Status::gone("x").code, 410);
        assert_eq!(Status::bad_request("x").code, 400);
        assert!(Status::service_unavailable("x").has_reason(reason::SERVICE_UNAVAILABLE));
        assert_eq!(quoted("a\"b\n\u{1}é"), "\"a\\\"b\\n\\x01é\"");
    }

    #[test]
    fn invalid_aggregates_causes() {
        let cause = |f: &str, m: &str| StatusCause {
            reason: "FieldValueInvalid".to_owned(),
            message: m.to_owned(),
            field: f.to_owned(),
        };
        let one =
            Status::unprocessable("", "Pod", "web", vec![cause("spec.x", "Invalid value: 1")]);
        assert_eq!(
            one.message,
            r#"Pod "web" is invalid: spec.x: Invalid value: 1"#
        );
        assert_eq!(one.code, 422);
        let two = Status::unprocessable(
            "apps",
            "Deployment",
            "d",
            vec![cause("a", "x"), cause("b", "y"), cause("a", "x")],
        );
        assert_eq!(
            two.message,
            r#"Deployment.apps "d" is invalid: [a: x, b: y]"#
        );
        assert_eq!(two.details.unwrap().causes.len(), 3);
        assert_eq!(
            Status::unprocessable("", "Pod", "p", Vec::new()).message,
            r#"Pod "p" is invalid"#
        );
        assert_eq!(
            Status::unprocessable(
                "apps",
                "Deployment",
                "d",
                vec![cause("a", "x"), cause("a", "x")]
            )
            .message,
            r#"Deployment.apps "d" is invalid: a: x"#
        );
    }

    #[test]
    fn method_not_allowed_matches_upstream() {
        let s = Status::method_not_allowed(DEPLOY, "watch");
        assert_eq!(
            (s.code, s.reason.as_str(), s.message.as_str()),
            (
                405,
                "MethodNotAllowed",
                r#"watch is not supported on resources of kind "deployments.apps""#
            )
        );
        let d = s.details.unwrap();
        assert_eq!(
            (d.group.as_str(), d.kind.as_str(), d.name.as_str()),
            ("apps", "deployments", "")
        );
    }

    #[test]
    fn negotiation_errors_match_upstream() {
        let s = Status::not_acceptable(&["application/json", "application/yaml"]);
        assert_eq!(
            (s.code, s.reason.as_str(), s.message.as_str()),
            (
                406,
                "NotAcceptable",
                "only the following media types are accepted: application/json, application/yaml"
            )
        );
        let s = Status::unsupported_media_type(&["application/json"]);
        assert_eq!(
            (s.code, s.reason.as_str(), s.message.as_str()),
            (
                415,
                "UnsupportedMediaType",
                "the body of the request was in an unknown format - accepted media types include: application/json"
            )
        );
        let s = Status::request_entity_too_large("limit is 3145728");
        assert_eq!(
            (s.code, s.reason.as_str(), s.message.as_str()),
            (
                413,
                "RequestEntityTooLarge",
                "Request entity too large: limit is 3145728"
            )
        );
    }

    /// `strconv.Quote` escapes every rune `strconv.IsPrint` rejects.
    #[test]
    fn go_quote_escapes_non_printable() {
        assert_eq!(quoted("a\u{200b}b"), r#""a\u200bb""#);
        assert_eq!(quoted("\u{feff}x"), r#""\ufeffx""#);
        assert_eq!(
            quoted("\u{e000}\u{378}\u{a0}\u{3000}"),
            r#""\ue000\u0378\u00a0\u3000""#
        );
        assert_eq!(quoted("\u{f0000}\u{e0001}"), r#""\U000f0000\U000e0001""#);
        assert_eq!(quoted("\u{7}\u{1b}\u{7f}\u{85}"), r#""\a\x1b\x7f\u0085""#);
        assert_eq!(quoted("é中😀 ~"), "\"é中😀 ~\"");
    }
}
