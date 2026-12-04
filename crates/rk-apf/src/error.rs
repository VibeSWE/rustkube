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
    detail: String,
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
        detail: impl Into<String>,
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
            detail: detail.into(),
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
        &self.0.detail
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
