//! Compact HTTP response body (static buffer or bounded streaming channel) and status
//! response builders.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use bytes::Bytes;
use http::header::{
    ALLOW, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, VARY, WWW_AUTHENTICATE,
};
use http::{Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;

use crate::compress::ContentEncoding;
use crate::error::BackendError;
use crate::route::{AllowedMethods, RouteError};

/// Response body: either one pre-built buffer or a bounded byte-chunk stream.
#[derive(Debug)]
pub(crate) enum ResBody {
    /// Complete payload (taken on first poll; `None` for empty bodies).
    Full(Option<Bytes>),
    /// Streaming payload with bounded channel backpressure and explicit stream error propagation.
    Stream(mpsc::Receiver<io::Result<Bytes>>),
}

impl ResBody {
    pub(crate) const fn empty() -> Self {
        Self::Full(None)
    }

    pub(crate) fn full(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        if bytes.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(bytes))
        }
    }

    pub(crate) const fn stream(rx: mpsc::Receiver<io::Result<Bytes>>) -> Self {
        Self::Stream(rx)
    }
}

impl Body for ResBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            Self::Full(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => rx
                .poll_recv(cx)
                .map(|opt| opt.map(|res| res.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(b)) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// Build a plain-text HTTP response with exact `Content-Length`.
pub(crate) fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<ResBody> {
    let bytes = body.into();
    let len = bytes.len();
    let mut resp = Response::new(ResBody::full(bytes));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(CONTENT_LENGTH, v);
    }
    resp
}

/// Build a response with an explicit `Content-Type` and complete payload.
pub(crate) fn bytes_with_type(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<ResBody> {
    let bytes = body.into();
    let len = bytes.len();
    let mut resp = Response::new(ResBody::full(bytes));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(CONTENT_LENGTH, v);
    }
    resp
}

/// Build a complete response with optional `Content-Encoding` and `Vary: Accept-Encoding`.
pub(crate) fn bytes_with_encoding(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
    encoding: Option<ContentEncoding>,
    vary_accept_encoding: bool,
) -> Response<ResBody> {
    let mut resp = bytes_with_type(status, content_type, body);
    if let Some(enc) = encoding {
        resp.headers_mut().insert(
            CONTENT_ENCODING,
            HeaderValue::from_static(enc.header_value()),
        );
    }
    if vary_accept_encoding {
        resp.headers_mut()
            .insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    resp
}

/// Build a chunked streaming response backed by `rx` with optional
/// `Content-Encoding` and `Vary: Accept-Encoding`.
pub(crate) fn stream_with_encoding(
    status: StatusCode,
    content_type: &'static str,
    rx: mpsc::Receiver<io::Result<Bytes>>,
    encoding: Option<ContentEncoding>,
    vary_accept_encoding: bool,
) -> Response<ResBody> {
    let mut resp = Response::new(ResBody::stream(rx));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Some(enc) = encoding {
        resp.headers_mut().insert(
            CONTENT_ENCODING,
            HeaderValue::from_static(enc.header_value()),
        );
    }
    if vary_accept_encoding {
        resp.headers_mut()
            .insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    resp
}

/// `406 Not Acceptable` with `Vary: Accept-Encoding`.
pub(crate) fn not_acceptable() -> Response<ResBody> {
    let mut resp = text(StatusCode::NOT_ACCEPTABLE, "406 not acceptable\n");
    resp.headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    resp
}

/// `401 Unauthorized` with a `WWW-Authenticate` challenge.
pub(crate) fn unauthorized(reason: &str) -> Response<ResBody> {
    let mut resp = text(
        StatusCode::UNAUTHORIZED,
        format!("Unauthorized: {reason}\n"),
    );
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"kubelet\""),
    );
    resp
}

/// `403 Forbidden`.
pub(crate) fn forbidden(reason: &str) -> Response<ResBody> {
    text(StatusCode::FORBIDDEN, format!("Forbidden: {reason}\n"))
}

/// `405 Method Not Allowed` with `Allow`.
pub(crate) fn method_not_allowed(allowed: AllowedMethods) -> Response<ResBody> {
    let mut resp = text(StatusCode::METHOD_NOT_ALLOWED, "405 method not allowed\n");
    resp.headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allowed.header()));
    resp
}

/// Map a [`RouteError`] to `400` / `404`.
pub(crate) fn from_route_error(err: &RouteError) -> Response<ResBody> {
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    text(status, format!("{err}\n"))
}

/// Map a [`BackendError`] to its HTTP status code.
pub(crate) fn from_backend_error(err: &BackendError) -> Response<ResBody> {
    let status =
        StatusCode::from_u16(err.kind().http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    text(status, format!("{}\n", err.message()))
}
