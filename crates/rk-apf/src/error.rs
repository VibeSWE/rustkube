//! Compact boxed APF rejection errors (`<= 24 B`) with HTTP `429` / `Retry-After`
//! and Kubernetes PF UID header helpers.

use core::fmt;

use http::StatusCode;
use http::header::{HeaderName, HeaderValue};
use rk_metrics::FlowControlRejectReason;

use crate::request::{Classification, HEADER_RETRY_AFTER};

/// Machine-readable reason why APF rejected a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RejectReason {
    /// Priority level reached its concurrency limit and `limitResponse.type == "Reject"`.
    ConcurrencyLimit = 0,
    /// Every queue in the request's shuffle-sharded hand reached `queueLengthLimit`.
    QueueFull = 1,
    /// Request waited longer than `request_wait_limit` in the queue.
    Timeout = 2,
    /// Controller or queue set was shut down while waiting.
    Closed = 3,
}

const _: () = assert!(core::mem::size_of::<RejectReason>() == 1);

impl RejectReason {
    /// Maps this rejection reason to the canonical `rk-metrics` label enum.
    #[inline]
    #[must_use]
    pub const fn as_metric_reason(self) -> FlowControlRejectReason {
        match self {
            Self::ConcurrencyLimit | Self::Closed => FlowControlRejectReason::ConcurrencyLimit,
            Self::QueueFull => FlowControlRejectReason::QueueFull,
            Self::Timeout => FlowControlRejectReason::Timeout,
        }
    }

    /// Upstream Kubernetes metric / reason string.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrencyLimit => "concurrency-limit",
            Self::QueueFull => "queue-full",
            Self::Timeout => "timeout",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug)]
struct ApfErrorInner {
    reason: RejectReason,
    retry_after_secs: u32,
    classification: Classification,
    /// Every rejection detail is a fixed message, so it is never copied to the heap.
    detail: &'static str,
}

/// Compact boxed error (`8 B`) returned when APF rejects a request with
/// HTTP `429 Too Many Requests`.
///
/// Carries the matched [`Classification`] so callers can still emit
/// `X-Kubernetes-PF-FlowSchema-UID`, `X-Kubernetes-PF-PriorityLevel-UID`,
/// and `Retry-After` headers on `429` responses.
#[derive(Clone, Debug)]
pub struct ApfError(Box<ApfErrorInner>);

const _: () = assert!(core::mem::size_of::<ApfError>() <= 24);

impl ApfError {
    /// Constructs a rejection error on the cold path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub(crate) fn rejected(
        reason: RejectReason,
        retry_after_secs: u32,
        classification: Classification,
        detail: &'static str,
    ) -> Self {
        let retry_after = if retry_after_secs == 0 {
            1
        } else {
            retry_after_secs
        };
        Self(Box::new(ApfErrorInner {
            reason,
            retry_after_secs: retry_after,
            classification,
            detail,
        }))
    }

    /// HTTP status code (`429 Too Many Requests`).
    #[inline]
    #[must_use]
    pub const fn http_status(&self) -> StatusCode {
        StatusCode::TOO_MANY_REQUESTS
    }

    /// Machine-readable rejection reason.
    #[inline]
    #[must_use]
    pub fn reason(&self) -> RejectReason {
        self.0.reason
    }

    /// Suggested `Retry-After` delay in whole seconds (`>= 1`).
    #[inline]
    #[must_use]
    pub fn retry_after_secs(&self) -> u32 {
        self.0.retry_after_secs
    }

    /// Classification matched before the request was rejected.
    #[inline]
    #[must_use]
    pub fn classification(&self) -> &Classification {
        &self.0.classification
    }

    /// Human-readable rejection message.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        self.0.detail
    }

    /// Writes `X-Kubernetes-PF-FlowSchema-UID`, `X-Kubernetes-PF-PriorityLevel-UID`,
    /// and `Retry-After` headers onto `headers`.
    pub fn write_http_headers(&self, headers: &mut http::HeaderMap) {
        self.0.classification.write_http_headers(headers);
        let mut buf = [0u8; 16];
        let s = format_u32(self.0.retry_after_secs, &mut buf);
        if let Ok(val) = HeaderValue::from_str(s) {
            headers.insert(HeaderName::from_static("retry-after"), val);
        }
    }

    /// Returns the three response header `(name, value)` pairs for a `429` response.
    #[must_use]
    pub fn header_pairs(&self) -> [(&'static str, String); 3] {
        [
            (
                crate::request::HEADER_FLOW_SCHEMA_UID,
                self.0.classification.flow_schema_uid.to_string(),
            ),
            (
                crate::request::HEADER_PRIORITY_LEVEL_UID,
                self.0.classification.priority_level_uid.to_string(),
            ),
            (HEADER_RETRY_AFTER, self.0.retry_after_secs.to_string()),
        ]
    }

    /// Builds a `429 Too Many Requests` [`http::Response`] carrying
    /// `X-Kubernetes-PF-FlowSchema-UID`, `X-Kubernetes-PF-PriorityLevel-UID`,
    /// and `Retry-After` headers with the caller-supplied `body`.
    #[must_use]
    pub fn into_http_response<B>(&self, body: B) -> http::Response<B> {
        let mut resp = http::Response::new(body);
        *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        self.write_http_headers(resp.headers_mut());
        resp
    }

    /// Builds a `429 Too Many Requests` [`http::Response<String>`] formatted as
    /// a Kubernetes `v1.Status` JSON payload with `Content-Type: application/json`,
    /// `Retry-After`, and both APF UID response headers.
    #[must_use]
    pub fn to_status_json_response(&self) -> http::Response<String> {
        // Built in place with one exact-capacity allocation (no temporary
        // escaped `String`, no `format!`); bytes identical to the old
        // `format!` template.
        const BODY_PREFIX: &str = "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\"message\":\"Too Many Requests: ";
        const BODY_MIDDLE: &str =
            "\",\"reason\":\"TooManyRequests\",\"details\":{\"retryAfterSeconds\":";
        const BODY_SUFFIX: &str = "},\"code\":429}";
        let mut digits = [0u8; 16];
        let retry_after = format_u32(self.0.retry_after_secs, &mut digits);
        let mut body = String::with_capacity(
            BODY_PREFIX.len()
                + self.0.detail.len()
                + BODY_MIDDLE.len()
                + retry_after.len()
                + BODY_SUFFIX.len(),
        );
        body.push_str(BODY_PREFIX);
        push_json_escaped(&mut body, self.0.detail);
        body.push_str(BODY_MIDDLE);
        body.push_str(retry_after);
        body.push_str(BODY_SUFFIX);
        let mut resp = self.into_http_response(body);
        resp.headers_mut().insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        resp
    }
}

/// Appends `s` to `out` as JSON string content: `"`, `\`, `\n`, `\r`, `\t`
/// escaped, other control characters as lowercase `\u00XX`.
fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str("\\u00");
                out.push(char::from_digit(code >> 4, 16).unwrap_or('0'));
                out.push(char::from_digit(code & 0xf, 16).unwrap_or('0'));
            }
            c => out.push(c),
        }
    }
}

impl fmt::Display for ApfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "429 Too Many Requests ({}, priorityLevel={}, flowSchema={}, retryAfter={}s): {}",
            self.0.reason,
            self.0.classification.priority_level_name,
            self.0.classification.flow_schema_name,
            self.0.retry_after_secs,
            self.0.detail,
        )
    }
}

impl std::error::Error for ApfError {}

fn format_u32(mut n: u32, buf: &mut [u8; 16]) -> &str {
    if n == 0 {
        return "0";
    }
    let mut pos = buf.len();
    for slot in buf.iter_mut().rev() {
        if n == 0 {
            break;
        }
        pos -= 1;
        #[allow(clippy::cast_possible_truncation)]
        {
            *slot = b'0' + (n % 10) as u8;
        }
        n /= 10;
    }
    let slice = buf.get(pos..).unwrap_or(&[]);
    core::str::from_utf8(slice).unwrap_or("1")
}
