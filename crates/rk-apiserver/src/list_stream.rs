//! Streaming HTTP response encoding for large built-in `LIST` responses.
//!
//! Large `LIST` responses (`items.len() >` [`STREAM_LIST_MIN_ITEMS`]) are
//! encoded and optionally compressed (`gzip` / `zstd`) in bounded chunks on
//! Tokio's blocking pool driven by an async task:
//! * Zero blocking threads are ever pinned while a slow client stalls in
//!   `mpsc::Sender::send().await` (preventing blocking-pool starvation on the
//!   32-thread runtime pool).
//! * Active blocking encode steps are capped at [`MAX_ACTIVE_ENCODE_STEPS`] so
//!   request decompression and `/metrics` always retain blocking headroom.
//! * Envelopes, protobuf sizing, and compressor initialization run before HTTP
//!   `200` headers are returned; mid-stream errors, deadline expiration, and
//!   worker panics propagate as `Err(io::Error)` so hyper aborts the response
//!   instead of terminating cleanly on truncated output.
//! * APF permits can be attached via [`StreamBody::attach_guard`] so seats stay
//!   held until the stream finishes or is dropped.

use std::any::Any;
use std::future::Future;
use std::io::{self, Write as _};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue, WARNING};
use http::{Response, StatusCode};
use rk_api_meta::{ListMeta, ObjectMeta, PartialObjectMetadataList, TypeMeta};
use rk_wire::{MetaVersion, Negotiated, Target, WireFormat};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;

use crate::erased::{ErasedVec, KindOps};
use crate::error::{ApiError, ApiResult};
use crate::httpcache::{self, ContentEncoding};
use crate::rest::{RestReply, encode_partial_list, not_acceptable_encoding};

/// Minimum item count before an HTTP `GET`/`HEAD` `LIST` considers streaming.
pub(crate) const STREAM_LIST_MIN_ITEMS: usize = 64;

/// Target byte size for the very first flushed chunk (fits in ~1 TLS record for
/// low TTFB). Lists whose estimated/exact size falls below this stay buffered.
const FIRST_CHUNK_BYTES: usize = 16 * 1024;

/// Hard upper bound on every chunk emitted on the stream channel.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum items/bytes encoded between deadline/disconnect checks while running
/// continuously inside a single blocking step.
const STEP_CHECK_BYTES: usize = 256 * 1024;

/// Bounded queue depth between the async pump and hyper (~1 MiB cap at steady
/// state since every emitted slice is at most [`STREAM_CHUNK_BYTES`]).
const STREAM_CHANNEL_CAP: usize = 16;

/// Maximum concurrent blocking encode steps across all in-flight streams
/// (well below the 32-thread `max_blocking_threads` runtime ceiling).
const MAX_ACTIVE_ENCODE_STEPS: usize = 8;

/// Bounded channel receiver carrying streamed response chunks plus an optional
/// type-erased guard (e.g. an APF permit) released once the stream finishes or
/// is dropped.
pub struct StreamBody {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    guard: Option<Box<dyn Any + Send + Sync>>,
}

impl StreamBody {
    fn new(rx: mpsc::Receiver<Result<Bytes, io::Error>>) -> Self {
        Self { rx, guard: None }
    }

    fn empty() -> Self {
        let (_tx, rx) = mpsc::channel(1);
        Self { rx, guard: None }
    }

    /// Attaches a guard (such as an APF permit) that is dropped when the stream
    /// terminates or the response body is dropped.
    pub fn attach_guard<T: Send + Sync + 'static>(&mut self, guard: T) {
        self.guard = Some(Box::new(guard));
    }

    /// Polls the next chunk, releasing any attached guard on EOF or error.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, io::Error>>> {
        let poll = self.rx.poll_recv(cx);
        if matches!(poll, Poll::Ready(None | Some(Err(_)))) {
            self.guard = None;
        }
        poll
    }

    /// Receives the next chunk asynchronously.
    #[cfg(test)]
    pub(crate) async fn recv(&mut self) -> Option<Result<Bytes, io::Error>> {
        let item = self.rx.recv().await;
        if matches!(item, None | Some(Err(_))) {
            self.guard = None;
        }
        item
    }
}

impl core::fmt::Debug for StreamBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamBody")
            .field("has_guard", &self.guard.is_some())
            .finish_non_exhaustive()
    }
}

/// A chunked HTTP response whose headers are finalized while its body streams
/// asynchronously from a bounded channel.
#[derive(Debug)]
pub struct StreamResponse {
    /// HTTP status code (typically `200`).
    pub code: u16,
    /// `Content-Type` header value.
    pub content_type: &'static str,
    /// Extra response headers (`Cache-Control`, `Content-Encoding`, `Vary`).
    pub headers: Vec<(&'static str, String)>,
    /// `Warning` header payloads.
    pub warnings: Vec<String>,
    /// Bounded stream of encoded body chunks.
    pub body: StreamBody,
}

static ENCODE_STEP_SEM: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_ACTIVE_ENCODE_STEPS)));

/// Formats a `Warning: 299 - "<text>"` header value, sanitizing control chars.
#[must_use]
pub fn warning_header_value(msg: &str) -> Option<HeaderValue> {
    let mut v = String::with_capacity(msg.len() + 10);
    v.push_str("299 - \"");
    for c in msg.chars() {
        match c {
            '"' | '\\' => {
                v.push('\\');
                v.push(c);
            }
            c if c.is_control() => v.push(' '),
            c => v.push(c),
        }
    }
    v.push('"');
    HeaderValue::from_str(&v).ok()
}

/// Applies status code, `Content-Type`, extra headers, and `Warning` headers
/// to an HTTP response (shared by `rk-apiserver::server` and
/// `rustkube-server-single::https` for both buffered and streamed replies).
pub fn apply_response_headers<B>(
    resp: &mut Response<B>,
    code: u16,
    content_type: &'static str,
    headers: &[(&'static str, String)],
    warnings: &[String],
    include_content_type: bool,
) {
    *resp.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    if include_content_type && !content_type.is_empty() {
        h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    for (name, value) in headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            h.append(n, v);
        }
    }
    for w in warnings.iter().take(rk_wire::json::MAX_FIELD_DIAGNOSTICS) {
        if let Some(v) = warning_header_value(w) {
            h.append(WARNING, v);
        }
    }
}

/// Result of attempting to offload a large `LIST` to a streaming response.
pub(crate) enum StreamOrFallback<T> {
    /// Streaming started (or `406 Not Acceptable` if no coding is acceptable).
    Reply(RestReply),
    /// Caller should encode via the existing buffered path using the returned data.
    Fallback(T),
}

fn stream_headers(enc: ContentEncoding) -> Vec<(&'static str, String)> {
    let mut headers = Vec::with_capacity(3);
    headers.push(("Cache-Control", "no-cache, private".to_owned()));
    if let Some(ce) = enc.header_value() {
        headers.push(("Content-Encoding", ce.to_owned()));
    }
    headers.push(("Vary", "Accept-Encoding".to_owned()));
    headers
}

fn json_list_envelope(
    ops: &KindOps,
    meta: &ListMeta,
    n: Negotiated,
) -> ApiResult<Option<(Vec<u8>, &'static [u8])>> {
    match n.target {
        Target::Object => {
            let hdr = (ops.encode_empty_list)(meta.clone(), WireFormat::Json)?;
            if let Some(p) = hdr.strip_suffix(b"]}\n") {
                Ok(Some((p.to_vec(), b"]}\n")))
            } else if let Some(p) = hdr.strip_suffix(b"]}") {
                Ok(Some((p.to_vec(), b"]}")))
            } else {
                Ok(None)
            }
        }
        Target::PartialObjectMetadataList => {
            let hdr =
                (ops.encode_empty_partial_list)(meta.clone(), WireFormat::Json, n.meta_version)?;
            if let Some(p) = hdr.strip_suffix(b"null}\n") {
                let mut out = Vec::with_capacity(p.len() + 1);
                out.extend_from_slice(p);
                out.push(b'[');
                Ok(Some((out, b"]}\n")))
            } else if let Some(p) = hdr.strip_suffix(b"null}") {
                let mut out = Vec::with_capacity(p.len() + 1);
                out.extend_from_slice(p);
                out.push(b'[');
                Ok(Some((out, b"]}")))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

fn estimate_json_items_len(
    items: &ErasedVec,
    is_partial: bool,
    meta_version: MetaVersion,
    envelope_len: usize,
) -> ApiResult<usize> {
    let sample_n = items.len().min(8);
    if sample_n == 0 {
        return Ok(envelope_len);
    }
    let mut scratch = Vec::with_capacity(4096);
    let mut sampled_bytes = 0usize;
    let mut sampled = 0usize;
    items.for_each_item_from(0, &mut |i, item| {
        if i >= sample_n {
            return Ok(false);
        }
        scratch.clear();
        let r = if is_partial {
            item.encode_partial_json(meta_version, &mut scratch)
        } else {
            item.encode_json(&mut scratch)
        };
        r.map_err(|e| ApiError::wire(&e))?;
        sampled_bytes = sampled_bytes.saturating_add(scratch.len() + usize::from(i > 0));
        sampled += 1;
        Ok(sampled < sample_n)
    })?;
    let avg = sampled_bytes.checked_div(sampled).unwrap_or(0);
    Ok(envelope_len.saturating_add(avg.saturating_mul(items.len())))
}

fn estimate_json_metas_len(metas: &[ObjectMeta], envelope_len: usize) -> ApiResult<usize> {
    let sample_n = metas.len().min(8);
    if sample_n == 0 {
        return Ok(envelope_len);
    }
    let mut scratch = Vec::with_capacity(2048);
    let mut sampled_bytes = 0usize;
    for (i, om) in metas.iter().take(sample_n).enumerate() {
        scratch.clear();
        rk_wire::encode_json(om, &mut scratch).map_err(|e| ApiError::wire(&e))?;
        sampled_bytes = sampled_bytes.saturating_add(scratch.len() + 72 + usize::from(i > 0));
    }
    let avg = sampled_bytes / sample_n;
    Ok(envelope_len.saturating_add(avg.saturating_mul(metas.len())))
}

fn proto_object_sizes(meta: &ListMeta, items: &ErasedVec) -> ApiResult<(usize, usize, Vec<usize>)> {
    let meta_len = rk_wire::encode_protobuf_body_len(meta).map_err(|e| ApiError::wire(&e))?;
    let mut item_lens = Vec::with_capacity(items.len());
    let mut body_len = rk_wire::protobuf_len_field_size(1, meta_len);
    items.for_each_item(&mut |_, item| {
        let ilen = item
            .encode_protobuf_body_len()
            .map_err(|e| ApiError::wire(&e))?;
        body_len = body_len.saturating_add(rk_wire::protobuf_len_field_size(2, ilen));
        item_lens.push(ilen);
        Ok(())
    })?;
    Ok((meta_len, body_len, item_lens))
}

type ProtoPartialSizes = (u32, u32, usize, usize, Vec<(usize, usize)>);

fn proto_partial_sizes<'a>(
    meta: &ListMeta,
    count: usize,
    metas: impl Iterator<Item = &'a ObjectMeta>,
    meta_version: MetaVersion,
) -> ApiResult<ProtoPartialSizes> {
    let (meta_tag, items_tag) = rk_wire::partial_list_tags(meta_version);
    let meta_len = rk_wire::encode_protobuf_body_len(meta).map_err(|e| ApiError::wire(&e))?;
    let mut item_lens = Vec::with_capacity(count);
    let mut body_len = rk_wire::protobuf_len_field_size(meta_tag, meta_len);
    for om in metas {
        let om_len = rk_wire::encode_protobuf_body_len(om).map_err(|e| ApiError::wire(&e))?;
        let partial_len = rk_wire::protobuf_len_field_size(1, om_len);
        body_len =
            body_len.saturating_add(rk_wire::protobuf_len_field_size(items_tag, partial_len));
        item_lens.push((om_len, partial_len));
    }
    Ok((meta_tag, items_tag, meta_len, body_len, item_lens))
}

/// Attempts to stream a large built-in `<Kind>List` or
/// `PartialObjectMetadataList` (JSON or Protobuf, identity/gzip/zstd).
///
/// For canonical `HEAD` (`is_head == true`), returns matching headers with an
/// empty closed stream (omitting `Content-Length` per RFC 9110 §9.3.2 when the
/// `GET` representation is streamed) without spawning any worker task.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn try_stream_items(
    ops: &'static KindOps,
    meta: ListMeta,
    items: ErasedVec,
    n: Negotiated,
    accept_encoding: &str,
    accept: &str,
    is_head: bool,
) -> ApiResult<StreamOrFallback<(ListMeta, ErasedVec)>> {
    if items.len() <= STREAM_LIST_MIN_ITEMS
        || !matches!(n.format, WireFormat::Json | WireFormat::Protobuf)
        || !matches!(n.target, Target::Object | Target::PartialObjectMetadataList)
    {
        return Ok(StreamOrFallback::Fallback((meta, items)));
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return Ok(StreamOrFallback::Fallback((meta, items)));
    };
    let (source, estimated_len) = match (n.format, n.target) {
        (WireFormat::Json, _) => {
            let Some((prefix, suffix)) = json_list_envelope(ops, &meta, n)? else {
                return Ok(StreamOrFallback::Fallback((meta, items)));
            };
            let is_partial = n.target == Target::PartialObjectMetadataList;
            let est = estimate_json_items_len(
                &items,
                is_partial,
                n.meta_version,
                prefix.len() + suffix.len(),
            )?;
            if est < FIRST_CHUNK_BYTES {
                return Ok(StreamOrFallback::Fallback((meta, items)));
            }
            (
                StreamSource::JsonItems {
                    items,
                    is_partial,
                    meta_version: n.meta_version,
                    prefix,
                    suffix,
                },
                est,
            )
        }
        (WireFormat::Protobuf, Target::Object) => {
            let (meta_len, body_len, item_lens) = proto_object_sizes(&meta, &items)?;
            let est = body_len.saturating_add(64);
            if est < FIRST_CHUNK_BYTES {
                return Ok(StreamOrFallback::Fallback((meta, items)));
            }
            (
                StreamSource::ProtoItems {
                    ops,
                    meta,
                    meta_len,
                    body_len,
                    items,
                    item_lens,
                },
                est,
            )
        }
        (WireFormat::Protobuf, Target::PartialObjectMetadataList) => {
            let (meta_tag, items_tag, meta_len, body_len, item_lens) = proto_partial_sizes(
                &meta,
                items.len(),
                (0..items.len()).filter_map(|i| items.meta_at(i)),
                n.meta_version,
            )?;
            let est = body_len.saturating_add(64);
            if est < FIRST_CHUNK_BYTES {
                return Ok(StreamOrFallback::Fallback((meta, items)));
            }
            (
                StreamSource::ProtoPartialItems {
                    meta,
                    meta_version: n.meta_version,
                    meta_tag,
                    items_tag,
                    meta_len,
                    body_len,
                    items,
                    item_lens,
                },
                est,
            )
        }
        _ => return Ok(StreamOrFallback::Fallback((meta, items))),
    };
    let Some(enc) = httpcache::negotiate_encoding(accept_encoding, estimated_len, true) else {
        return Ok(StreamOrFallback::Reply(RestReply::Response(
            not_acceptable_encoding(accept),
        )));
    };
    if is_head {
        return Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
            code: 200,
            content_type: n.content_type(),
            headers: stream_headers(enc),
            warnings: Vec::new(),
            body: StreamBody::empty(),
        })));
    }
    // Initialize compressor before committing HTTP 200 headers.
    let sink = BufCompressSink::new(enc)?;
    let deadline = crate::request_deadline::deadline();
    let rx = spawn_stream_pump(&handle, source, sink, deadline);
    Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
        code: 200,
        content_type: n.content_type(),
        headers: stream_headers(enc),
        warnings: Vec::new(),
        body: rx,
    })))
}

/// Attempts to stream a large `PartialObjectMetadataList` constructed directly
/// from decoded [`ObjectMeta`] values.
#[allow(clippy::too_many_lines)]
pub(crate) fn try_stream_partial_metas(
    meta: ListMeta,
    metas: Vec<ObjectMeta>,
    n: Negotiated,
    accept_encoding: &str,
    accept: &str,
    is_head: bool,
) -> ApiResult<StreamOrFallback<(ListMeta, Vec<ObjectMeta>)>> {
    if metas.len() <= STREAM_LIST_MIN_ITEMS
        || !matches!(n.format, WireFormat::Json | WireFormat::Protobuf)
    {
        return Ok(StreamOrFallback::Fallback((meta, metas)));
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return Ok(StreamOrFallback::Fallback((meta, metas)));
    };
    let (source, estimated_len) = match n.format {
        WireFormat::Json => {
            let empty = PartialObjectMetadataList {
                type_meta: TypeMeta::new(n.meta_version.api_version(), "PartialObjectMetadataList"),
                metadata: meta.clone(),
                items: None,
            };
            let hdr = encode_partial_list(&empty, WireFormat::Json, n.meta_version)?;
            let Some(p) = hdr.strip_suffix(b"null}") else {
                return Ok(StreamOrFallback::Fallback((meta, metas)));
            };
            let mut prefix = Vec::with_capacity(p.len() + 1);
            prefix.extend_from_slice(p);
            prefix.push(b'[');
            let est = estimate_json_metas_len(&metas, prefix.len() + 2)?;
            if est < FIRST_CHUNK_BYTES {
                return Ok(StreamOrFallback::Fallback((meta, metas)));
            }
            (
                StreamSource::JsonMetas {
                    metas,
                    meta_version: n.meta_version,
                    prefix,
                },
                est,
            )
        }
        WireFormat::Protobuf => {
            let (meta_tag, items_tag, meta_len, body_len, item_lens) =
                proto_partial_sizes(&meta, metas.len(), metas.iter(), n.meta_version)?;
            let est = body_len.saturating_add(64);
            if est < FIRST_CHUNK_BYTES {
                return Ok(StreamOrFallback::Fallback((meta, metas)));
            }
            (
                StreamSource::ProtoMetas {
                    meta,
                    meta_version: n.meta_version,
                    meta_tag,
                    items_tag,
                    meta_len,
                    body_len,
                    metas,
                    item_lens,
                },
                est,
            )
        }
        _ => return Ok(StreamOrFallback::Fallback((meta, metas))),
    };
    let Some(enc) = httpcache::negotiate_encoding(accept_encoding, estimated_len, true) else {
        return Ok(StreamOrFallback::Reply(RestReply::Response(
            not_acceptable_encoding(accept),
        )));
    };
    if is_head {
        return Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
            code: 200,
            content_type: n.content_type(),
            headers: stream_headers(enc),
            warnings: Vec::new(),
            body: StreamBody::empty(),
        })));
    }
    let sink = BufCompressSink::new(enc)?;
    let deadline = crate::request_deadline::deadline();
    let rx = spawn_stream_pump(&handle, source, sink, deadline);
    Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
        code: 200,
        content_type: n.content_type(),
        headers: stream_headers(enc),
        warnings: Vec::new(),
        body: rx,
    })))
}

/// Attempts to stream a large built-in `<Kind>List` directly from validated
/// raw protobuf `k8s\0` envelopes (splicing `resourceVersion` per item without
/// deserializing).
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_stream_raw_proto(
    ops: &'static KindOps,
    meta: ListMeta,
    meta_len: usize,
    body_len: usize,
    items: Vec<crate::raw_proto::RawProtoItem>,
    n: Negotiated,
    accept_encoding: &str,
    accept: &str,
    is_head: bool,
) -> ApiResult<StreamOrFallback<(ListMeta, Vec<crate::raw_proto::RawProtoItem>)>> {
    if items.len() <= STREAM_LIST_MIN_ITEMS {
        return Ok(StreamOrFallback::Fallback((meta, items)));
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return Ok(StreamOrFallback::Fallback((meta, items)));
    };
    let estimated_len = body_len.saturating_add(64);
    if estimated_len < FIRST_CHUNK_BYTES {
        return Ok(StreamOrFallback::Fallback((meta, items)));
    }
    let Some(enc) = httpcache::negotiate_encoding(accept_encoding, estimated_len, true) else {
        return Ok(StreamOrFallback::Reply(RestReply::Response(
            not_acceptable_encoding(accept),
        )));
    };
    if is_head {
        return Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
            code: 200,
            content_type: n.content_type(),
            headers: stream_headers(enc),
            warnings: Vec::new(),
            body: StreamBody::empty(),
        })));
    }
    let sink = BufCompressSink::new(enc)?;
    let source = StreamSource::RawProtoItems {
        ops,
        meta,
        meta_len,
        body_len,
        items,
    };
    let deadline = crate::request_deadline::deadline();
    let rx = spawn_stream_pump(&handle, source, sink, deadline);
    Ok(StreamOrFallback::Reply(RestReply::Stream(StreamResponse {
        code: 200,
        content_type: n.content_type(),
        headers: stream_headers(enc),
        warnings: Vec::new(),
        body: rx,
    })))
}

enum StreamSource {
    JsonItems {
        items: ErasedVec,
        is_partial: bool,
        meta_version: MetaVersion,
        prefix: Vec<u8>,
        suffix: &'static [u8],
    },
    ProtoItems {
        ops: &'static KindOps,
        meta: ListMeta,
        meta_len: usize,
        body_len: usize,
        items: ErasedVec,
        item_lens: Vec<usize>,
    },
    RawProtoItems {
        ops: &'static KindOps,
        meta: ListMeta,
        meta_len: usize,
        body_len: usize,
        items: Vec<crate::raw_proto::RawProtoItem>,
    },
    ProtoPartialItems {
        meta: ListMeta,
        meta_version: MetaVersion,
        meta_tag: u32,
        items_tag: u32,
        meta_len: usize,
        body_len: usize,
        items: ErasedVec,
        item_lens: Vec<(usize, usize)>,
    },
    JsonMetas {
        metas: Vec<ObjectMeta>,
        meta_version: MetaVersion,
        prefix: Vec<u8>,
    },
    ProtoMetas {
        meta: ListMeta,
        meta_version: MetaVersion,
        meta_tag: u32,
        items_tag: u32,
        meta_len: usize,
        body_len: usize,
        metas: Vec<ObjectMeta>,
        item_lens: Vec<(usize, usize)>,
    },
}

static ZSTD_ENCODER_POOL: LazyLock<std::sync::Mutex<Vec<zstd::stream::raw::Encoder<'static>>>> =
    LazyLock::new(|| std::sync::Mutex::new(Vec::with_capacity(MAX_ACTIVE_ENCODE_STEPS)));

struct PooledZstdSink {
    enc: Option<zstd::stream::raw::Encoder<'static>>,
    out: Vec<u8>,
}

impl PooledZstdSink {
    fn new() -> ApiResult<Self> {
        use zstd::stream::raw::Operation as _;
        let cached = ZSTD_ENCODER_POOL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop();
        let mut enc = match cached {
            Some(mut e) => {
                if e.reinit().is_ok() {
                    e
                } else {
                    zstd::stream::raw::Encoder::new(httpcache::ZSTD_LEVEL)
                        .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?
                }
            }
            None => zstd::stream::raw::Encoder::new(httpcache::ZSTD_LEVEL)
                .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?,
        };
        enc.set_pledged_src_size(None)
            .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?;
        Ok(Self {
            enc: Some(enc),
            out: Vec::with_capacity(FIRST_CHUNK_BYTES),
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        use zstd::stream::raw::{InBuffer, Operation as _, OutBuffer};
        let Some(enc) = self.enc.as_mut() else {
            return Err(io::Error::other("zstd list encoder missing"));
        };
        let mut input = InBuffer::around(bytes);
        while input.pos < bytes.len() {
            if self.out.len() == self.out.capacity() {
                self.out.reserve(16 * 1024);
            }
            let pos = self.out.len();
            let mut obuf = OutBuffer::around_pos(&mut self.out, pos);
            enc.run(&mut input, &mut obuf)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        use zstd::stream::raw::{Operation as _, OutBuffer};
        let Some(enc) = self.enc.as_mut() else {
            return Err(io::Error::other("zstd list encoder missing"));
        };
        loop {
            if self.out.len() == self.out.capacity() {
                self.out.reserve(4096);
            }
            let pos = self.out.len();
            let mut obuf = OutBuffer::around_pos(&mut self.out, pos);
            if enc.flush(&mut obuf)? == 0 {
                return Ok(());
            }
        }
    }

    fn finish(mut self) -> io::Result<Vec<u8>> {
        use zstd::stream::raw::{Operation as _, OutBuffer};
        let Some(mut enc) = self.enc.take() else {
            return Err(io::Error::other("zstd list encoder missing"));
        };
        let res = loop {
            if self.out.len() == self.out.capacity() {
                self.out.reserve(4096);
            }
            let pos = self.out.len();
            let mut obuf = OutBuffer::around_pos(&mut self.out, pos);
            match enc.finish(&mut obuf, true) {
                Ok(0) => break Ok(()),
                Ok(_) => {}
                Err(e) => break Err(e),
            }
        };
        Self::return_to_pool(enc);
        res?;
        Ok(core::mem::take(&mut self.out))
    }

    fn return_to_pool(enc: zstd::stream::raw::Encoder<'static>) {
        let mut pool = ZSTD_ENCODER_POOL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pool.len() < pool.capacity() {
            pool.push(enc);
        }
    }
}

impl Drop for PooledZstdSink {
    fn drop(&mut self) {
        if let Some(enc) = self.enc.take() {
            Self::return_to_pool(enc);
        }
    }
}

enum BufCompressSink {
    Identity(Vec<u8>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Zstd(PooledZstdSink),
}

impl BufCompressSink {
    fn new(enc: ContentEncoding) -> ApiResult<Self> {
        match enc {
            ContentEncoding::Identity => Ok(Self::Identity(Vec::with_capacity(FIRST_CHUNK_BYTES))),
            ContentEncoding::Gzip => Ok(Self::Gzip(flate2::write::GzEncoder::new(
                Vec::with_capacity(FIRST_CHUNK_BYTES),
                flate2::Compression::fast(),
            ))),
            ContentEncoding::Zstd => PooledZstdSink::new().map(Self::Zstd),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Identity(buf) => {
                buf.extend_from_slice(bytes);
                Ok(())
            }
            Self::Gzip(enc) => enc.write_all(bytes),
            Self::Zstd(enc) => enc.write_all(bytes),
        }
    }

    fn buffered_len(&self) -> usize {
        match self {
            Self::Identity(buf) => buf.len(),
            Self::Gzip(enc) => enc.get_ref().len(),
            Self::Zstd(enc) => enc.out.len(),
        }
    }

    fn take_buffered(&mut self, flush_codec: bool) -> io::Result<Vec<u8>> {
        let buf = match self {
            Self::Identity(buf) => buf,
            Self::Gzip(enc) => {
                if flush_codec {
                    enc.flush()?;
                }
                enc.get_mut()
            }
            Self::Zstd(enc) => {
                if flush_codec {
                    enc.flush()?;
                }
                &mut enc.out
            }
        };
        Ok(core::mem::replace(
            buf,
            Vec::with_capacity(if flush_codec { STREAM_CHUNK_BYTES } else { 0 }),
        ))
    }

    fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Self::Identity(buf) => Ok(buf),
            Self::Gzip(enc) => enc.finish(),
            Self::Zstd(enc) => enc.finish(),
        }
    }
}

struct PumpState {
    source: StreamSource,
    sink: Option<BufCompressSink>,
    staged: Vec<u8>,
    index: usize,
    header_written: bool,
    first_chunk: bool,
}

fn push_bounded(out: &mut Vec<Bytes>, raw: Vec<u8>) {
    if raw.is_empty() {
        return;
    }
    let bytes = Bytes::from(raw);
    let mut off = 0;
    while off < bytes.len() {
        let end = (off + STREAM_CHUNK_BYTES).min(bytes.len());
        out.push(bytes.slice(off..end));
        off = end;
    }
}

#[allow(clippy::too_many_arguments)]
fn write_proto_partial_header(
    staged: &mut Vec<u8>,
    sink: &mut BufCompressSink,
    meta: &ListMeta,
    meta_version: MetaVersion,
    meta_tag: u32,
    items_tag: u32,
    meta_len: usize,
    body_len: usize,
) -> io::Result<()> {
    staged.clear();
    rk_wire::write_protobuf_envelope_header(
        staged,
        meta_version.api_version(),
        "PartialObjectMetadataList",
        body_len,
    );
    if meta_tag < items_tag {
        rk_wire::write_protobuf_len_field_prefix(staged, meta_tag, meta_len);
        rk_wire::encode_protobuf_body(meta, staged).map_err(|e| io::Error::other(e.to_string()))?;
    }
    sink.write_all(staged)
}

fn write_proto_partial_trailer(
    staged: &mut Vec<u8>,
    sink: &mut BufCompressSink,
    meta: &ListMeta,
    meta_tag: u32,
    items_tag: u32,
    meta_len: usize,
) -> io::Result<()> {
    staged.clear();
    if meta_tag >= items_tag {
        rk_wire::write_protobuf_len_field_prefix(staged, meta_tag, meta_len);
        rk_wire::encode_protobuf_body(meta, staged).map_err(|e| io::Error::other(e.to_string()))?;
    }
    rk_wire::write_protobuf_envelope_trailer(staged);
    sink.write_all(staged)
}

impl PumpState {
    #[allow(clippy::too_many_lines)]
    fn step(&mut self) -> io::Result<(Vec<Bytes>, bool)> {
        let Some(sink) = self.sink.as_mut() else {
            return Ok((Vec::new(), true));
        };
        let (output_target, input_budget) = if self.first_chunk {
            (FIRST_CHUNK_BYTES, FIRST_CHUNK_BYTES)
        } else {
            (STREAM_CHUNK_BYTES, STEP_CHECK_BYTES)
        };
        let mut step_uncompressed = 0usize;
        if !self.header_written {
            match &self.source {
                StreamSource::JsonItems { prefix, .. } | StreamSource::JsonMetas { prefix, .. } => {
                    sink.write_all(prefix)?;
                    step_uncompressed = step_uncompressed.saturating_add(prefix.len());
                }
                StreamSource::ProtoItems {
                    ops,
                    meta,
                    meta_len,
                    body_len,
                    ..
                }
                | StreamSource::RawProtoItems {
                    ops,
                    meta,
                    meta_len,
                    body_len,
                    ..
                } => {
                    self.staged.clear();
                    rk_wire::write_protobuf_envelope_header(
                        &mut self.staged,
                        ops.def.api_version(),
                        ops.def.list_kind,
                        *body_len,
                    );
                    rk_wire::write_protobuf_len_field_prefix(&mut self.staged, 1, *meta_len);
                    rk_wire::encode_protobuf_body_with_len(meta, *meta_len, &mut self.staged)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    sink.write_all(&self.staged)?;
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                }
                StreamSource::ProtoPartialItems {
                    meta,
                    meta_version,
                    meta_tag,
                    items_tag,
                    meta_len,
                    body_len,
                    ..
                }
                | StreamSource::ProtoMetas {
                    meta,
                    meta_version,
                    meta_tag,
                    items_tag,
                    meta_len,
                    body_len,
                    ..
                } => {
                    write_proto_partial_header(
                        &mut self.staged,
                        sink,
                        meta,
                        *meta_version,
                        *meta_tag,
                        *items_tag,
                        *meta_len,
                        *body_len,
                    )?;
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                }
            }
            self.header_written = true;
        }

        let start_idx = self.index;
        let mut next_idx = start_idx;
        let mut encode_err: Option<io::Error> = None;
        let total_len = match &self.source {
            StreamSource::JsonItems { items, .. }
            | StreamSource::ProtoItems { items, .. }
            | StreamSource::ProtoPartialItems { items, .. } => items.len(),
            StreamSource::RawProtoItems { items, .. } => items.len(),
            StreamSource::JsonMetas { metas, .. } | StreamSource::ProtoMetas { metas, .. } => {
                metas.len()
            }
        };

        match &self.source {
            StreamSource::JsonItems {
                items,
                is_partial,
                meta_version,
                ..
            } => {
                let is_partial = *is_partial;
                let meta_version = *meta_version;
                drop(items.for_each_item_from(start_idx, &mut |i, item| {
                    self.staged.clear();
                    if i > 0 {
                        self.staged.push(b',');
                    }
                    let r = if is_partial {
                        item.encode_partial_json(meta_version, &mut self.staged)
                    } else {
                        item.encode_json(&mut self.staged)
                    };
                    if let Err(e) = r {
                        encode_err = Some(io::Error::other(e.to_string()));
                        return Ok(false);
                    }
                    if let Err(e) = sink.write_all(&self.staged) {
                        encode_err = Some(e);
                        return Ok(false);
                    }
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    next_idx = i + 1;
                    Ok(sink.buffered_len() < output_target && step_uncompressed < input_budget)
                }));
            }
            StreamSource::ProtoItems {
                items, item_lens, ..
            } => {
                drop(items.for_each_item_from(start_idx, &mut |i, item| {
                    let Some(&ilen) = item_lens.get(i) else {
                        next_idx = i + 1;
                        return Ok(true);
                    };
                    self.staged.clear();
                    rk_wire::write_protobuf_len_field_prefix(&mut self.staged, 2, ilen);
                    if let Err(e) = item.encode_protobuf_body_with_len(ilen, &mut self.staged) {
                        encode_err = Some(io::Error::other(e.to_string()));
                        return Ok(false);
                    }
                    if let Err(e) = sink.write_all(&self.staged) {
                        encode_err = Some(e);
                        return Ok(false);
                    }
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    next_idx = i + 1;
                    Ok(sink.buffered_len() < output_target && step_uncompressed < input_budget)
                }));
            }
            StreamSource::RawProtoItems { items, .. } => {
                for (offset, item) in items
                    .get(start_idx..)
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                {
                    let i = start_idx + offset;
                    self.staged.clear();
                    rk_wire::write_protobuf_len_field_prefix(&mut self.staged, 2, item.body_len);
                    item.span
                        .write_body_spliced(&item.value, &item.rv, &mut self.staged);
                    sink.write_all(&self.staged)?;
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    next_idx = i + 1;
                    if sink.buffered_len() >= output_target || step_uncompressed >= input_budget {
                        break;
                    }
                }
            }
            StreamSource::ProtoPartialItems {
                items,
                items_tag,
                item_lens,
                ..
            } => {
                let items_tag = *items_tag;
                for i in start_idx..total_len {
                    if let (Some(om), Some(&(om_len, partial_len))) =
                        (items.meta_at(i), item_lens.get(i))
                    {
                        self.staged.clear();
                        rk_wire::write_protobuf_len_field_prefix(
                            &mut self.staged,
                            items_tag,
                            partial_len,
                        );
                        rk_wire::write_protobuf_len_field_prefix(&mut self.staged, 1, om_len);
                        rk_wire::encode_protobuf_body(om, &mut self.staged)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        sink.write_all(&self.staged)?;
                        step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    }
                    next_idx = i + 1;
                    if sink.buffered_len() >= output_target || step_uncompressed >= input_budget {
                        break;
                    }
                }
            }
            StreamSource::JsonMetas {
                metas,
                meta_version,
                ..
            } => {
                let ver = meta_version.api_version();
                for (offset, om) in metas
                    .get(start_idx..)
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                {
                    let i = start_idx + offset;
                    self.staged.clear();
                    if i > 0 {
                        self.staged.push(b',');
                    }
                    self.staged.extend_from_slice(
                        b"{\"kind\":\"PartialObjectMetadata\",\"apiVersion\":\"",
                    );
                    self.staged.extend_from_slice(ver.as_bytes());
                    self.staged.extend_from_slice(b"\",\"metadata\":");
                    rk_wire::encode_json(om, &mut self.staged)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.staged.push(b'}');
                    sink.write_all(&self.staged)?;
                    step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    next_idx = i + 1;
                    if sink.buffered_len() >= output_target || step_uncompressed >= input_budget {
                        break;
                    }
                }
            }
            StreamSource::ProtoMetas {
                metas,
                items_tag,
                item_lens,
                ..
            } => {
                let items_tag = *items_tag;
                for i in start_idx..total_len {
                    if let (Some(om), Some(&(om_len, partial_len))) =
                        (metas.get(i), item_lens.get(i))
                    {
                        self.staged.clear();
                        rk_wire::write_protobuf_len_field_prefix(
                            &mut self.staged,
                            items_tag,
                            partial_len,
                        );
                        rk_wire::write_protobuf_len_field_prefix(&mut self.staged, 1, om_len);
                        rk_wire::encode_protobuf_body(om, &mut self.staged)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        sink.write_all(&self.staged)?;
                        step_uncompressed = step_uncompressed.saturating_add(self.staged.len());
                    }
                    next_idx = i + 1;
                    if sink.buffered_len() >= output_target || step_uncompressed >= input_budget {
                        break;
                    }
                }
            }
        }

        if let Some(err) = encode_err {
            return Err(err);
        }
        self.index = next_idx;
        if self.staged.capacity() > STREAM_CHUNK_BYTES {
            self.staged = Vec::new();
        }

        let mut out = Vec::new();
        if self.index >= total_len {
            match &self.source {
                StreamSource::JsonItems { suffix, .. } => sink.write_all(suffix)?,
                StreamSource::JsonMetas { .. } => sink.write_all(b"]}")?,
                StreamSource::ProtoItems { .. } | StreamSource::RawProtoItems { .. } => {
                    self.staged.clear();
                    rk_wire::write_protobuf_envelope_trailer(&mut self.staged);
                    sink.write_all(&self.staged)?;
                }
                StreamSource::ProtoPartialItems {
                    meta,
                    meta_tag,
                    items_tag,
                    meta_len,
                    ..
                }
                | StreamSource::ProtoMetas {
                    meta,
                    meta_tag,
                    items_tag,
                    meta_len,
                    ..
                } => {
                    write_proto_partial_trailer(
                        &mut self.staged,
                        sink,
                        meta,
                        *meta_tag,
                        *items_tag,
                        *meta_len,
                    )?;
                }
            }
            if let Some(sink) = self.sink.take() {
                push_bounded(&mut out, sink.finish()?);
            }
            return Ok((out, true));
        }

        let flush_codec = self.first_chunk;
        if flush_codec || sink.buffered_len() >= STREAM_CHUNK_BYTES {
            let raw = sink.take_buffered(flush_codec)?;
            if !raw.is_empty() {
                push_bounded(&mut out, raw);
            }
        }
        self.first_chunk = false;
        Ok((out, false))
    }
}

async fn with_deadline<T>(deadline: Option<Instant>, fut: impl Future<Output = T>) -> Option<T> {
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut).await.ok(),
        None => Some(fut.await),
    }
}

enum StepOutcome {
    Done,
    Closed,
    TimedOut,
    Failed(io::Error),
    Backpressure {
        pending: std::collections::VecDeque<Bytes>,
        done: bool,
    },
}

fn drive_until_backpressure(
    state: &mut PumpState,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    deadline: Option<Instant>,
) -> StepOutcome {
    loop {
        if tx.is_closed() {
            return StepOutcome::Closed;
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return StepOutcome::TimedOut;
        }
        let (chunks, done) = match state.step() {
            Ok(pair) => pair,
            Err(err) => return StepOutcome::Failed(err),
        };
        let mut iter = chunks.into_iter();
        while let Some(chunk) = iter.next() {
            match tx.try_send(Ok(chunk)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return StepOutcome::Closed,
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    let mut pending = std::collections::VecDeque::with_capacity(iter.len() + 1);
                    let Ok(bytes) = unsent else {
                        return StepOutcome::Closed;
                    };
                    pending.push_back(bytes);
                    pending.extend(iter);
                    return StepOutcome::Backpressure { pending, done };
                }
            }
        }
        if done {
            return StepOutcome::Done;
        }
    }
}

fn spawn_stream_pump(
    handle: &tokio::runtime::Handle,
    source: StreamSource,
    sink: BufCompressSink,
    deadline: Option<Instant>,
) -> StreamBody {
    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
    let mut state = PumpState {
        source,
        sink: Some(sink),
        staged: Vec::with_capacity(4096),
        index: 0,
        header_written: false,
        first_chunk: true,
    };
    let spawn_handle = handle.clone();
    handle.spawn(async move {
        loop {
            if tx.is_closed() {
                return;
            }
            let permit =
                match with_deadline(deadline, Arc::clone(&ENCODE_STEP_SEM).acquire_owned()).await {
                    Some(Ok(p)) => p,
                    Some(Err(_closed)) => return,
                    None => {
                        drop(tx.try_send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "list stream request deadline exceeded",
                        ))));
                        return;
                    }
                };
            let tx_step = tx.clone();
            let step_res = with_deadline(
                deadline,
                spawn_handle.spawn_blocking(move || {
                    let outcome = drive_until_backpressure(&mut state, &tx_step, deadline);
                    (state, outcome)
                }),
            )
            .await;
            drop(permit);
            let (next_state, outcome) = match step_res {
                Some(Ok(pair)) => pair,
                Some(Err(join_err)) => {
                    drop(tx.try_send(Err(io::Error::other(format!(
                        "list stream encoder task failed: {join_err}"
                    )))));
                    return;
                }
                None => {
                    drop(tx.try_send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "list stream request deadline exceeded",
                    ))));
                    return;
                }
            };
            state = next_state;
            match outcome {
                StepOutcome::Done | StepOutcome::Closed => return,
                StepOutcome::TimedOut => {
                    drop(tx.try_send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "list stream request deadline exceeded",
                    ))));
                    return;
                }
                StepOutcome::Failed(err) => {
                    drop(with_deadline(deadline, tx.send(Err(err))).await);
                    return;
                }
                StepOutcome::Backpressure { pending, done } => {
                    for chunk in pending {
                        match with_deadline(deadline, tx.send(Ok(chunk))).await {
                            Some(Ok(())) => {}
                            Some(Err(_closed)) => return,
                            None => {
                                drop(tx.try_send(Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "list stream request deadline exceeded",
                                ))));
                                return;
                            }
                        }
                    }
                    if done {
                        return;
                    }
                }
            }
        }
    });
    StreamBody::new(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind::ApiKind as _;
    use crate::rest::{encode_msg, negotiate};
    use rk_wire::EndpointKind;

    fn sample_configmaps(count: usize, payload_len: usize) -> Vec<rk_api_core::ConfigMap> {
        let mut items = Vec::with_capacity(count);
        for i in 0..count {
            let mut cm = rk_api_core::ConfigMap {
                type_meta: TypeMeta::new("v1", "ConfigMap"),
                ..rk_api_core::ConfigMap::default()
            };
            cm.metadata.name = format!("cm-{i:04}");
            cm.metadata.namespace = "default".to_owned();
            cm.metadata.resource_version = (i + 1).to_string();
            cm.data = Some(std::collections::BTreeMap::from([(
                "k".to_owned(),
                format!("{i:04}-{}", "a".repeat(payload_len)),
            )]));
            items.push(cm);
        }
        items
    }

    async fn collect_stream(mut body: StreamBody) -> (Vec<u8>, usize) {
        let mut out = Vec::new();
        let mut chunks = 0;
        while let Some(item) = body.recv().await {
            let b = item.expect("stream chunk");
            assert!(!b.is_empty());
            assert!(b.len() <= STREAM_CHUNK_BYTES);
            out.extend_from_slice(&b);
            chunks += 1;
        }
        (out, chunks)
    }

    #[tokio::test]
    async fn stream_items_match_buffered_and_chunk_early() {
        let meta = ListMeta {
            resource_version: "42".to_owned(),
            ..ListMeta::default()
        };
        let items = sample_configmaps(120, 2048);
        let ops = crate::erased::kind_ops_of::<rk_api_core::ConfigMap>();
        let list = rk_api_core::ConfigMap::new_list(meta.clone(), items.clone());

        for (accept, fmt) in [
            ("application/json", WireFormat::Json),
            ("application/vnd.kubernetes.protobuf", WireFormat::Protobuf),
        ] {
            let expected = encode_msg(&list, fmt, false).unwrap();
            let n = negotiate(accept, EndpointKind::List).unwrap();
            for (ae, expected_ce) in [
                ("identity", None),
                ("gzip", Some("gzip")),
                ("zstd", Some("zstd")),
            ] {
                let StreamOrFallback::Reply(RestReply::Stream(sr)) = try_stream_items(
                    ops,
                    meta.clone(),
                    ErasedVec::from_typed(items.clone()),
                    n,
                    ae,
                    accept,
                    false,
                )
                .unwrap() else {
                    panic!("expected stream reply for {accept} / {ae}");
                };
                assert_eq!(sr.code, 200);
                let ce = sr
                    .headers
                    .iter()
                    .find(|(k, _)| *k == "Content-Encoding")
                    .map(|(_, v)| v.as_str());
                assert_eq!(ce, expected_ce);
                assert!(
                    sr.headers
                        .iter()
                        .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
                );
                let (raw, chunks) = collect_stream(sr.body).await;
                assert!(chunks >= 2, "expected multiple chunks for {accept} / {ae}");
                let decoded = match expected_ce {
                    None => raw,
                    Some("gzip") => httpcache::gunzip(&raw, 1024 * 1024),
                    Some("zstd") => zstd::stream::decode_all(raw.as_slice()).unwrap(),
                    Some(other) => panic!("unexpected ce {other}"),
                };
                assert_eq!(decoded, expected, "mismatch for {accept} / {ae}");
            }
        }
    }

    #[tokio::test]
    async fn stream_partial_metas_match_buffered() {
        let meta = ListMeta {
            resource_version: "7".to_owned(),
            ..ListMeta::default()
        };
        let metas: Vec<ObjectMeta> = sample_configmaps(1000, 8)
            .into_iter()
            .map(|c| c.metadata)
            .collect();
        for (accept, fmt) in [
            (
                "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
                WireFormat::Json,
            ),
            (
                "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
                WireFormat::Protobuf,
            ),
        ] {
            let n = negotiate(accept, EndpointKind::List).unwrap();
            let expected = encode_partial_list(
                &PartialObjectMetadataList {
                    type_meta: TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadataList"),
                    metadata: meta.clone(),
                    items: Some(
                        metas
                            .iter()
                            .cloned()
                            .map(|metadata| rk_api_meta::PartialObjectMetadata {
                                type_meta: TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadata"),
                                metadata,
                            })
                            .collect(),
                    ),
                },
                fmt,
                n.meta_version,
            )
            .unwrap();
            let StreamOrFallback::Reply(RestReply::Stream(sr)) = try_stream_partial_metas(
                meta.clone(),
                metas.clone(),
                n,
                "gzip, identity;q=0",
                accept,
                false,
            )
            .unwrap() else {
                panic!("expected stream");
            };
            let (raw, _) = collect_stream(sr.body).await;
            let decoded = httpcache::gunzip(&raw, 1024 * 1024);
            assert_eq!(decoded, expected);
        }
    }

    #[tokio::test]
    async fn stream_not_acceptable_returns_406() {
        let meta = ListMeta::default();
        let items = sample_configmaps(70, 1024);
        let ops = crate::erased::kind_ops_of::<rk_api_core::ConfigMap>();
        let n = negotiate("application/json", EndpointKind::List).unwrap();
        let StreamOrFallback::Reply(RestReply::Response(r)) = try_stream_items(
            ops,
            meta,
            ErasedVec::from_typed(items),
            n,
            "identity;q=0",
            "application/json",
            false,
        )
        .unwrap() else {
            panic!("expected 406 response");
        };
        assert_eq!(r.code, 406);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v.contains("Accept-Encoding"))
        );
    }

    #[tokio::test]
    async fn stream_drop_cancels_cleanly_and_releases_guard() {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let meta = ListMeta::default();
        let items = sample_configmaps(400, 4096);
        let ops = crate::erased::kind_ops_of::<rk_api_core::ConfigMap>();
        let n = negotiate("application/json", EndpointKind::List).unwrap();
        let StreamOrFallback::Reply(RestReply::Stream(mut sr)) = try_stream_items(
            ops,
            meta,
            ErasedVec::from_typed(items),
            n,
            "identity",
            "application/json",
            false,
        )
        .unwrap() else {
            panic!("expected stream");
        };
        sr.body.attach_guard(DropFlag(Arc::clone(&dropped)));
        let first = sr.body.recv().await.unwrap().unwrap();
        assert!(!first.is_empty());
        assert!(first.len() <= STREAM_CHUNK_BYTES);
        assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
        drop(sr);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stream_respects_gzip_threshold_and_head_omits_body() {
        let meta = ListMeta::default();
        // ~70 * 400 B = ~28 KiB: above FIRST_CHUNK_BYTES, below GZIP_MIN_BYTES (128 KiB).
        let items = sample_configmaps(70, 300);
        let ops = crate::erased::kind_ops_of::<rk_api_core::ConfigMap>();
        let n = negotiate("application/json", EndpointKind::List).unwrap();
        let StreamOrFallback::Reply(RestReply::Stream(sr)) = try_stream_items(
            ops,
            meta.clone(),
            ErasedVec::from_typed(items.clone()),
            n,
            "gzip",
            "application/json",
            false,
        )
        .unwrap() else {
            panic!("expected stream");
        };
        assert!(
            !sr.headers.iter().any(|(k, _)| *k == "Content-Encoding"),
            "sub-128KiB list must stay identity when gzip is optional"
        );
        let StreamOrFallback::Reply(RestReply::Stream(mut head_sr)) = try_stream_items(
            ops,
            meta,
            ErasedVec::from_typed(items),
            n,
            "gzip",
            "application/json",
            true,
        )
        .unwrap() else {
            panic!("expected empty stream for HEAD");
        };
        assert!(head_sr.body.recv().await.is_none());
        assert_eq!(head_sr.headers, sr.headers);
    }

    #[test]
    fn zstd_pump_completes_in_bounded_steps_and_visits_each_item_once() {
        let items = ErasedVec::from_typed(sample_configmaps(500, 4096));
        let mut visited = 0usize;
        items
            .for_each_item_from(495, &mut |i, _| {
                assert_eq!(i, 495 + visited);
                visited += 1;
                Ok(visited < 3)
            })
            .unwrap();
        assert_eq!(visited, 3);

        let ops = crate::erased::kind_ops_of::<rk_api_core::ConfigMap>();
        let n = negotiate("application/json", EndpointKind::List).unwrap();
        let (prefix, suffix) = json_list_envelope(ops, &ListMeta::default(), n)
            .unwrap()
            .unwrap();
        let mut state = PumpState {
            source: StreamSource::JsonItems {
                items,
                is_partial: false,
                meta_version: n.meta_version,
                prefix,
                suffix,
            },
            sink: Some(BufCompressSink::new(ContentEncoding::Zstd).unwrap()),
            staged: Vec::with_capacity(4096),
            index: 0,
            header_written: false,
            first_chunk: true,
        };
        let mut steps = 0usize;
        loop {
            steps += 1;
            let (chunks, done) = state.step().unwrap();
            if steps == 1 {
                assert!(
                    !chunks.is_empty(),
                    "first step must flush promptly for TTFB"
                );
            }
            if done {
                break;
            }
            assert!(steps <= 16, "pump spun on compressed stream: {steps} steps");
        }
        assert!(
            steps <= 16,
            "expected <= 16 steps for 2 MiB zstd, got {steps}"
        );
    }
}
