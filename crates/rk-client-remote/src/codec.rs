//! Wire format codecs, bounded response body reading, Kubernetes `Status`
//! error mapping, and `*List` / `Delete` response decoding built on `rk-wire`.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, StatusCode};
use http_body::Body;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use rk_api_meta::schema::{MSG_JSON_ONLY, Message};
use rk_api_meta::status::reason;
use rk_api_meta::{
    DeleteOptions, ListMeta, PartialObjectMetadata, ShardInfo, Status, TypeMeta, decode_json_string,
};
use rk_client_api::{
    ClientError, ContentFormat, DeleteCollectionResult, DeleteResult, EncodedBody, ListResult,
    RawObject,
};
use rk_wire::json::{DecodeOptions, MAX_DEPTH_LIMIT};
use rk_wire::protobuf::{
    MAGIC as PROTO_MAGIC, WT_LEN, WireVal, begin_nested, decode_protobuf_body, end_nested,
    next_field, parse_unknown, put_bytes, put_key, varint_len,
};
use rk_wire::url::FieldValidation;
use rk_wire::{decode_json, decode_protobuf, encode_json, encode_protobuf};

/// KEP-3157 bookmark annotation marking the end of initial WatchList events.
pub const INITIAL_EVENTS_END_ANNOTATION: &str = "k8s.io/initial-events-end";

/// Maximum error body snippet included when synthesizing a [`Status`] from a
/// non-Kubernetes HTTP error payload (e.g. reverse proxy plain-text error).
const MAX_PLAIN_ERROR_SNIPPET: usize = 512;

/// Maximum combined byte length of `apiVersion` + `kind` in a JSON or protobuf
/// `*List` envelope before refusing to decode or replicate it across list items.
const MAX_LIST_TYPE_META_BYTES: usize = 256;

/// Per-step output scratch size for incremental stream decompression (16 KiB).
pub(crate) const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;

/// Maximum zstd window log accepted from a server (`2^23 = 8 MiB`), guarding
/// against window-size memory DoS while accepting all standard compression levels.
const MAX_RESPONSE_ZSTD_WINDOW_LOG: u32 = 23;

/// Negotiated HTTP `Content-Encoding` of a server response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseEncoding {
    Identity,
    Gzip,
    Zstd,
}

/// Parses the response `Content-Encoding` header(s) per RFC 9110 §8.4.
pub(crate) fn parse_response_content_encoding(
    headers: &HeaderMap,
) -> Result<ResponseEncoding, ClientError> {
    let mut coding: Option<ResponseEncoding> = None;
    for val in headers.get_all(CONTENT_ENCODING) {
        let s = val.to_str().map_err(|_e| {
            ClientError::codec("response Content-Encoding header contains non-ASCII bytes")
        })?;
        for part in s.split(',') {
            let tok = part.trim();
            if tok.is_empty() || tok.eq_ignore_ascii_case("identity") {
                continue;
            }
            if coding.is_some() {
                return Err(ClientError::codec(format!(
                    "unsupported stacked response Content-Encoding: {s:?}"
                )));
            }
            if tok.eq_ignore_ascii_case("zstd") {
                coding = Some(ResponseEncoding::Zstd);
            } else if tok.eq_ignore_ascii_case("gzip") || tok.eq_ignore_ascii_case("x-gzip") {
                coding = Some(ResponseEncoding::Gzip);
            } else {
                return Err(ClientError::codec(format!(
                    "unsupported response Content-Encoding: {tok:?}"
                )));
            }
        }
    }
    Ok(coding.unwrap_or(ResponseEncoding::Identity))
}

/// Incremental, pull-stepped decompressor for `zstd` and `gzip` HTTP responses
/// and watch streams.
///
/// Each `step` call writes at most `out.len()` decompressed bytes, ensuring
/// strict bounded memory even on adversarial zip-bomb payloads and immediate
/// event delivery on streaming watches without waiting for EOF.
pub(crate) enum StreamDecompressor {
    Zstd(ZstdStreamDecoder),
    Gzip(GzipStreamDecoder),
}

impl StreamDecompressor {
    pub(crate) fn new(encoding: ResponseEncoding) -> Result<Option<Self>, ClientError> {
        match encoding {
            ResponseEncoding::Identity => Ok(None),
            ResponseEncoding::Zstd => Ok(Some(Self::Zstd(ZstdStreamDecoder::new()?))),
            ResponseEncoding::Gzip => Ok(Some(Self::Gzip(GzipStreamDecoder::new()))),
        }
    }

    /// Runs one bounded decompression step, returning `(consumed, produced, may_have_more_out)`.
    pub(crate) fn step(
        &mut self,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, usize, bool), ClientError> {
        match self {
            Self::Zstd(d) => d.step(input, out),
            Self::Gzip(d) => d.step(input, out),
        }
    }

    /// Drains any buffered output at HTTP EOF and validates stream completion
    /// (rejecting truncated frames or CRC/ISIZE mismatches).
    ///
    /// Returns `Ok(n)` with `n > 0` if trailing bytes were flushed into `out`
    /// (caller should call `finish` again), or `Ok(0)` once cleanly finished.
    pub(crate) fn finish(&mut self, out: &mut [u8]) -> Result<usize, ClientError> {
        match self {
            Self::Zstd(d) => d.finish(out),
            Self::Gzip(d) => {
                d.finish()?;
                Ok(0)
            }
        }
    }
}

pub(crate) struct ZstdStreamDecoder {
    dec: zstd::stream::raw::Decoder<'static>,
    in_frame: bool,
}

impl ZstdStreamDecoder {
    fn new() -> Result<Self, ClientError> {
        let mut dec = zstd::stream::raw::Decoder::new()
            .map_err(|e| ClientError::codec(format!("failed to initialize zstd decoder: {e}")))?;
        dec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
            MAX_RESPONSE_ZSTD_WINDOW_LOG,
        ))
        .map_err(|e| ClientError::codec(format!("failed to configure zstd decoder: {e}")))?;
        Ok(Self {
            dec,
            in_frame: false,
        })
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize, bool), ClientError> {
        use zstd::stream::raw::{InBuffer, Operation as _, OutBuffer};

        let mut in_buf = InBuffer::around(input);
        let mut out_buf = OutBuffer::around(out);
        let status = self
            .dec
            .run(&mut in_buf, &mut out_buf)
            .map_err(|e| ClientError::codec(format!("invalid zstd stream: {e}")))?;
        let consumed = in_buf.pos();
        let produced = out_buf.pos();
        if consumed > 0 || produced > 0 {
            self.in_frame = status != 0;
        }
        let more_out = produced == out_buf.capacity();
        Ok((consumed, produced, more_out))
    }

    fn finish(&mut self, out: &mut [u8]) -> Result<usize, ClientError> {
        if !self.in_frame {
            return Ok(0);
        }
        let (_consumed, produced, _more) = self.step(&[], out)?;
        if produced > 0 {
            return Ok(produced);
        }
        if self.in_frame {
            return Err(ClientError::codec("truncated zstd stream at EOF"));
        }
        Ok(0)
    }
}

#[derive(Debug)]
enum GzipState {
    Idle,
    FixedHeader { buf: [u8; 10], len: u8 },
    ExtraLen { flg: u8, buf: [u8; 2], len: u8 },
    ExtraData { flg: u8, rem: u16 },
    Fname { flg: u8 },
    Fcomment { flg: u8 },
    Fhcrc { rem: u8 },
    Inflate,
    Trailer { buf: [u8; 8], len: u8 },
}

pub(crate) struct GzipStreamDecoder {
    state: GzipState,
    decompress: flate2::Decompress,
    crc: flate2::Crc,
}

impl GzipStreamDecoder {
    fn new() -> Self {
        Self {
            state: GzipState::Idle,
            decompress: flate2::Decompress::new(false),
            crc: flate2::Crc::new(),
        }
    }

    fn enter_header_after(&mut self, flg: u8, stage: u8) {
        if stage < 1 && (flg & 0x04) != 0 {
            self.state = GzipState::ExtraLen {
                flg,
                buf: [0; 2],
                len: 0,
            };
        } else if stage < 2 && (flg & 0x08) != 0 {
            self.state = GzipState::Fname { flg };
        } else if stage < 3 && (flg & 0x10) != 0 {
            self.state = GzipState::Fcomment { flg };
        } else if stage < 4 && (flg & 0x02) != 0 {
            self.state = GzipState::Fhcrc { rem: 2 };
        } else {
            self.decompress.reset(false);
            self.crc = flate2::Crc::new();
            self.state = GzipState::Inflate;
        }
    }

    fn step_inflate(
        &mut self,
        rest: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, usize, flate2::Status), ClientError> {
        let before_in = self.decompress.total_in();
        let before_out = self.decompress.total_out();
        let status = self
            .decompress
            .decompress(rest, out, flate2::FlushDecompress::None)
            .map_err(|e| ClientError::codec(format!("invalid gzip stream: {e}")))?;
        let in_delta = usize::try_from(self.decompress.total_in().saturating_sub(before_in))
            .unwrap_or(rest.len());
        let out_delta = usize::try_from(self.decompress.total_out().saturating_sub(before_out))
            .unwrap_or(out.len());
        if let Some(written) = out.get(..out_delta) {
            if !written.is_empty() {
                self.crc.update(written);
            }
        }
        Ok((in_delta, out_delta, status))
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize, bool), ClientError> {
        let mut consumed = 0_usize;
        loop {
            let rest = input.get(consumed..).unwrap_or_default();
            match &mut self.state {
                GzipState::Idle => {
                    if rest.is_empty() {
                        return Ok((consumed, 0, false));
                    }
                    self.state = GzipState::FixedHeader {
                        buf: [0; 10],
                        len: 0,
                    };
                }
                GzipState::FixedHeader { buf, len } => {
                    consumed += copy_into_fixed(buf, len, rest);
                    if *len < 10 {
                        return Ok((consumed, 0, false));
                    }
                    let [id1, id2, cm, flg, ..] = *buf;
                    if id1 != 0x1f || id2 != 0x8b {
                        return Err(ClientError::codec("invalid gzip magic header"));
                    }
                    if cm != 8 {
                        return Err(ClientError::codec("unsupported gzip compression method"));
                    }
                    if (flg & 0xe0) != 0 {
                        return Err(ClientError::codec("invalid gzip reserved header flags"));
                    }
                    self.enter_header_after(flg, 0);
                }
                GzipState::ExtraLen { flg, buf, len } => {
                    consumed += copy_into_fixed(buf, len, rest);
                    if *len < 2 {
                        return Ok((consumed, 0, false));
                    }
                    let f = *flg;
                    let xlen = u16::from_le_bytes(*buf);
                    if xlen == 0 {
                        self.enter_header_after(f, 1);
                    } else {
                        self.state = GzipState::ExtraData { flg: f, rem: xlen };
                    }
                }
                GzipState::ExtraData { flg, rem } => {
                    let take = usize::from(*rem).min(rest.len());
                    consumed += take;
                    *rem = rem.saturating_sub(u16::try_from(take).unwrap_or(u16::MAX));
                    if *rem > 0 {
                        return Ok((consumed, 0, false));
                    }
                    let f = *flg;
                    self.enter_header_after(f, 1);
                }
                GzipState::Fname { flg } => {
                    let f = *flg;
                    if let Some(nul) = rest.iter().position(|&b| b == 0) {
                        consumed += nul + 1;
                        self.enter_header_after(f, 2);
                    } else {
                        consumed += rest.len();
                        return Ok((consumed, 0, false));
                    }
                }
                GzipState::Fcomment { flg } => {
                    let f = *flg;
                    if let Some(nul) = rest.iter().position(|&b| b == 0) {
                        consumed += nul + 1;
                        self.enter_header_after(f, 3);
                    } else {
                        consumed += rest.len();
                        return Ok((consumed, 0, false));
                    }
                }
                GzipState::Fhcrc { rem } => {
                    let take = usize::from(*rem).min(rest.len());
                    consumed += take;
                    *rem = rem.saturating_sub(u8::try_from(take).unwrap_or(u8::MAX));
                    if *rem > 0 {
                        return Ok((consumed, 0, false));
                    }
                    self.enter_header_after(0, 4);
                }
                GzipState::Inflate => {
                    let (in_delta, out_delta, status) = self.step_inflate(rest, out)?;
                    consumed += in_delta;
                    match status {
                        flate2::Status::StreamEnd => {
                            self.state = GzipState::Trailer {
                                buf: [0; 8],
                                len: 0,
                            };
                            if out_delta > 0 {
                                return Ok((consumed, out_delta, true));
                            }
                        }
                        flate2::Status::Ok => {
                            return Ok((consumed, out_delta, out_delta == out.len()));
                        }
                        flate2::Status::BufError => {
                            return Ok((consumed, out_delta, false));
                        }
                    }
                }
                GzipState::Trailer { buf, len } => {
                    consumed += copy_into_fixed(buf, len, rest);
                    if *len < 8 {
                        return Ok((consumed, 0, false));
                    }
                    let [c0, c1, c2, c3, s0, s1, s2, s3] = *buf;
                    if u32::from_le_bytes([c0, c1, c2, c3]) != self.crc.sum() {
                        return Err(ClientError::codec("gzip stream CRC32 mismatch"));
                    }
                    if u32::from_le_bytes([s0, s1, s2, s3]) != self.crc.amount() {
                        return Err(ClientError::codec("gzip stream length mismatch"));
                    }
                    self.state = GzipState::Idle;
                }
            }
        }
    }

    fn finish(&self) -> Result<(), ClientError> {
        if matches!(self.state, GzipState::Idle) {
            Ok(())
        } else {
            Err(ClientError::codec("truncated gzip stream at EOF"))
        }
    }
}

fn copy_into_fixed<const N: usize>(buf: &mut [u8; N], len: &mut u8, input: &[u8]) -> usize {
    let cur = usize::from(*len);
    let take = N.saturating_sub(cur).min(input.len());
    if let (Some(dst), Some(src)) = (buf.get_mut(cur..cur + take), input.get(..take)) {
        dst.copy_from_slice(src);
    }
    *len = u8::try_from(cur + take).unwrap_or(u8::MAX);
    take
}

/// Encodes any generated [`rk_api_meta::schema::Message`] into an [`EncodedBody`]
/// using `rk-wire`.
///
/// When `format` is [`ContentFormat::Protobuf`] for a schema marked JSON-only
/// (`MSG_JSON_ONLY`), this automatically falls back to [`ContentFormat::Json`].
pub fn encode_kube_message<M: Message>(
    msg: &M,
    format: ContentFormat,
) -> Result<EncodedBody, ClientError> {
    let effective = match format {
        ContentFormat::Protobuf => {
            let is_json_only = M::schema().is_some_and(|s| s.flags & MSG_JSON_ONLY != 0);
            if is_json_only {
                ContentFormat::Json
            } else {
                ContentFormat::Protobuf
            }
        }
        other => other,
    };

    let mut out = Vec::new();
    match effective {
        ContentFormat::Protobuf => {
            encode_protobuf(msg, &mut out).map_err(|e| ClientError::codec(e.to_string()))?;
        }
        ContentFormat::Json => {
            encode_json(msg, &mut out).map_err(|e| ClientError::codec(e.to_string()))?;
        }
        ContentFormat::Cbor => {
            return Err(ClientError::codec(
                "CBOR message encoding is not supported by rk-wire",
            ));
        }
    }
    Ok(EncodedBody::new(effective, out))
}

/// Decodes any generated [`rk_api_meta::schema::Message`] from an [`EncodedBody`]
/// strictly according to `body.format` via `rk-wire`.
pub fn decode_kube_message<M: Message>(body: &EncodedBody) -> Result<M, ClientError> {
    let opts = permissive_decode_options(body.len());
    match body.format {
        ContentFormat::Protobuf => {
            decode_protobuf(body.as_slice(), &opts).map_err(|e| ClientError::codec(e.to_string()))
        }
        ContentFormat::Json => {
            let mut warnings = Vec::new();
            decode_json(body.as_slice(), &opts, &mut warnings)
                .map_err(|e| ClientError::codec(e.to_string()))
        }
        ContentFormat::Cbor => Err(ClientError::codec(
            "CBOR message decoding is not supported for general objects",
        )),
    }
}

/// Streams a `hyper::body::Incoming` response body with bounded decompression
/// according to `Content-Encoding` (`zstd`, `gzip`/`x-gzip`, or `identity`),
/// strictly capping the decoded payload at `max_bytes` (zip-bomb safe).
pub(crate) async fn read_body_bounded_decoded(
    body: Incoming,
    headers: &HeaderMap,
    max_bytes: usize,
) -> Result<Bytes, ClientError> {
    let encoding = parse_response_content_encoding(headers)?;
    let Some(decompressor) = StreamDecompressor::new(encoding)? else {
        return read_body_bounded(body, max_bytes).await;
    };
    Box::pin(read_body_decompressed(
        body,
        Box::new(decompressor),
        max_bytes,
    ))
    .await
}

async fn read_body_decompressed(
    mut body: Incoming,
    mut decompressor: Box<StreamDecompressor>,
    max_bytes: usize,
) -> Result<Bytes, ClientError> {
    // Also cap raw compressed wire bytes so zero-output streams (e.g. skippable
    // zstd frames or empty deflate sync blocks) cannot run unboundedly.
    let max_wire_bytes = max_bytes
        .saturating_add(max_bytes / 4)
        .saturating_add(64 * 1024);
    let mut wire_bytes = 0_usize;
    let mut out = Vec::new();
    let mut scratch = vec![0_u8; DECOMPRESS_CHUNK_BYTES];

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            ClientError::transport(format!("failed reading HTTP response body: {e}"))
        })?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if chunk.is_empty() {
            continue;
        }
        wire_bytes = wire_bytes.checked_add(chunk.len()).ok_or_else(|| {
            ClientError::codec(format!(
                "compressed response body exceeded limit of {max_wire_bytes} bytes"
            ))
        })?;
        if wire_bytes > max_wire_bytes {
            return Err(ClientError::codec(format!(
                "compressed response body exceeded limit of {max_wire_bytes} bytes"
            )));
        }

        let mut pos = 0_usize;
        let mut more_out = false;
        while pos < chunk.len() || more_out {
            let slice = chunk.get(pos..).unwrap_or_default();
            let (consumed, produced, next_more) = decompressor.step(slice, &mut scratch)?;
            pos += consumed;
            more_out = next_more;
            if produced > 0 {
                let next_len = out.len().checked_add(produced).ok_or_else(|| {
                    ClientError::codec(format!(
                        "decompressed response body exceeded limit of {max_bytes} bytes"
                    ))
                })?;
                if next_len > max_bytes {
                    return Err(ClientError::codec(format!(
                        "decompressed response body exceeded limit of {max_bytes} bytes"
                    )));
                }
                if let Some(written) = scratch.get(..produced) {
                    out.extend_from_slice(written);
                }
            } else if consumed == 0 {
                if pos < chunk.len() {
                    return Err(ClientError::codec(
                        "compressed response stream made no progress",
                    ));
                }
                break;
            }
        }
    }

    loop {
        let produced = decompressor.finish(&mut scratch)?;
        if produced == 0 {
            break;
        }
        let next_len = out.len().checked_add(produced).ok_or_else(|| {
            ClientError::codec(format!(
                "decompressed response body exceeded limit of {max_bytes} bytes"
            ))
        })?;
        if next_len > max_bytes {
            return Err(ClientError::codec(format!(
                "decompressed response body exceeded limit of {max_bytes} bytes"
            )));
        }
        if let Some(written) = scratch.get(..produced) {
            out.extend_from_slice(written);
        }
    }

    Ok(Bytes::from(out))
}

#[cold]
#[inline(never)]
fn body_limit_exceeded(max_bytes: usize) -> ClientError {
    ClientError::codec(format!("response body exceeded limit of {max_bytes} bytes"))
}

/// Streams a `hyper::body::Incoming` response body with a strict `max_bytes`
/// cap to protect against unbounded response memory amplification.
pub(crate) async fn read_body_bounded(
    body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, ClientError> {
    read_body_bounded_stream(body, max_bytes).await
}

/// Generic bounded body reader supporting exact-size pre-allocation (1 alloc,
/// zero excess slack) while keeping the single-chunk zero-copy fast path.
async fn read_body_bounded_stream<B>(mut body: B, max_bytes: usize) -> Result<Bytes, ClientError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: core::fmt::Display,
{
    let exact_hint = match body.size_hint().exact() {
        Some(exact) => {
            let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
            if exact > max_u64 {
                return Err(body_limit_exceeded(max_bytes));
            }
            usize::try_from(exact).ok()
        }
        None => None,
    };

    let mut first: Option<Bytes> = None;
    let mut buf: Option<Vec<u8>> = None;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            ClientError::transport(format!("failed reading HTTP response body: {e}"))
        })?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if chunk.is_empty() {
            continue;
        }

        if let Some(acc) = buf.as_mut() {
            let next_len = acc
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| body_limit_exceeded(max_bytes))?;
            if next_len > max_bytes {
                return Err(body_limit_exceeded(max_bytes));
            }
            acc.extend_from_slice(&chunk);
        } else if let Some(prev) = first.take() {
            let next_len = prev
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| body_limit_exceeded(max_bytes))?;
            if next_len > max_bytes {
                return Err(body_limit_exceeded(max_bytes));
            }
            let cap = exact_hint.map_or(next_len, |exact| exact.max(next_len).min(max_bytes));
            let mut vec = Vec::with_capacity(cap);
            vec.extend_from_slice(&prev);
            vec.extend_from_slice(&chunk);
            buf = Some(vec);
        } else {
            if chunk.len() > max_bytes {
                return Err(body_limit_exceeded(max_bytes));
            }
            first = Some(chunk);
        }
    }

    Ok(match (buf, first) {
        (Some(v), _) => Bytes::from(v),
        (None, Some(b)) => b,
        (None, None) => Bytes::new(),
    })
}

/// Parses the response `Content-Type` header into [`ContentFormat`].
///
/// Returns `Ok(None)` when no `Content-Type` header is present.
pub(crate) fn parse_response_content_type(
    headers: &HeaderMap,
) -> Result<Option<ContentFormat>, ClientError> {
    let Some(val) = headers.get(CONTENT_TYPE) else {
        return Ok(None);
    };
    let s = val.to_str().map_err(|_e| {
        ClientError::codec("response Content-Type header contains non-ASCII bytes")
    })?;
    ContentFormat::from_content_type(s).map(Some)
}

/// Resolves the [`ContentFormat`] for a successful object response, requiring a
/// recognized `Content-Type` (or inferring cleanly from wire magic if absent).
pub(crate) fn resolve_success_format(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<ContentFormat, ClientError> {
    if let Some(fmt) = parse_response_content_type(headers)? {
        return Ok(fmt);
    }
    if body.starts_with(&PROTO_MAGIC) {
        Ok(ContentFormat::Protobuf)
    } else if body.first().is_some_and(|&b| b == b'{') {
        Ok(ContentFormat::Json)
    } else {
        Err(ClientError::codec(
            "response missing Content-Type header and wire format could not be identified",
        ))
    }
}

/// Parses a non-2xx HTTP response into a [`ClientError`] preserving Kubernetes
/// `meta/v1.Status` fields (`code`, `reason`, `message`, `details`,
/// `retryAfterSeconds`) and any HTTP `Retry-After` header.
pub(crate) fn decode_error_response(
    status_code: StatusCode,
    headers: &HeaderMap,
    body: &Bytes,
) -> ClientError {
    let retry_after = parse_retry_after_header(headers);
    let http_code = i32::from(status_code.as_u16());

    let detected_format = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| ContentFormat::from_content_type(s).ok())
        .or_else(|| sniff_status_format(body));

    let mut status = detected_format
        .and_then(|fmt| EncodedBody::new(fmt, body.clone()).decode_status().ok())
        .unwrap_or_else(|| synthesize_status(status_code, body));

    if status.code == 0 {
        status.code = http_code;
    }
    if status.reason.is_empty() {
        canonical_reason_for_http_code(status_code).clone_into(&mut status.reason);
    }
    if status.status.is_empty() {
        "Failure".clone_into(&mut status.status);
    }

    let err = ClientError::from_status(status);
    match retry_after {
        Some(secs) => err.with_retry_after_seconds(secs),
        None => err,
    }
}

fn sniff_status_format(body: &[u8]) -> Option<ContentFormat> {
    if body.starts_with(&PROTO_MAGIC) {
        Some(ContentFormat::Protobuf)
    } else if body.starts_with(&[0xd9, 0xd9, 0xf7]) {
        Some(ContentFormat::Cbor)
    } else if body.iter().find(|b| !b.is_ascii_whitespace()).copied() == Some(b'{') {
        Some(ContentFormat::Json)
    } else {
        None
    }
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<u32> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?;
    parse_retry_after_value(raw, SystemTime::now())
}

/// Parses an HTTP `Retry-After` header value: `0`, positive integer seconds, or
/// an RFC 7231 IMF-fixdate HTTP-date string relative to `now` (clamped `>= 0`).
pub(crate) fn parse_retry_after_value(raw: &str, now: SystemTime) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = trimmed.parse().ok()?;
        return Some(u32::try_from(secs).unwrap_or(u32::MAX));
    }
    let target_unix = parse_imf_fixdate(trimmed)?;
    let now_unix = now
        .duration_since(UNIX_EPOCH)
        .ok()
        .map_or(0_u64, |d| d.as_secs());
    let delta = target_unix.saturating_sub(now_unix);
    Some(u32::try_from(delta).unwrap_or(u32::MAX))
}

/// Parses an RFC 7231 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`) into Unix
/// epoch seconds without external dependencies.
///
/// Valid Gregorian calendar dates before 1970 (`0001`–`1969`) saturate to `0`
/// (already elapsed) so they override larger fallback `retryAfterSeconds`
/// values, while syntactically or calendrically invalid dates return `None`.
fn parse_imf_fixdate(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 29 {
        return None;
    }
    let dow = s.get(0..3)?;
    if !matches!(dow, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") {
        return None;
    }
    if s.get(3..5)? != ", "
        || s.get(7..8)? != " "
        || s.get(11..12)? != " "
        || s.get(16..17)? != " "
        || s.get(19..20)? != ":"
        || s.get(22..23)? != ":"
        || s.get(25..29)? != " GMT"
    {
        return None;
    }
    let day = parse_ascii_digits(s.get(5..7)?)?;
    let month: u64 = match s.get(8..11)? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parse_ascii_digits(s.get(12..16)?)?;
    let hour = parse_ascii_digits(s.get(17..19)?)?;
    let minute = parse_ascii_digits(s.get(20..22)?)?;
    let second = parse_ascii_digits(s.get(23..25)?)?;

    if !(1..=9999).contains(&year) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }
    if year < 1970 {
        return Some(0);
    }
    let clamped_sec = second.min(59);

    // Howard Hinnant's civil-from-days inverse (exact for all Gregorian dates >= 1970).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = (era * 146_097 + doe).checked_sub(719_468)?;

    days_since_epoch
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + clamped_sec)
}

fn parse_ascii_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn canonical_reason_for_http_code(code: StatusCode) -> &'static str {
    match code.as_u16() {
        400 => reason::BAD_REQUEST,
        401 => reason::UNAUTHORIZED,
        403 => reason::FORBIDDEN,
        404 => reason::NOT_FOUND,
        405 => reason::METHOD_NOT_ALLOWED,
        406 => "NotAcceptable",
        409 => reason::CONFLICT,
        410 => reason::GONE,
        413 => "RequestEntityTooLarge",
        415 => "UnsupportedMediaType",
        422 => reason::INVALID,
        429 => reason::TOO_MANY_REQUESTS,
        500 => reason::INTERNAL_ERROR,
        503 => reason::SERVICE_UNAVAILABLE,
        504 => "Timeout",
        _ => "",
    }
}

fn synthesize_status(status_code: StatusCode, body: &[u8]) -> Status {
    let snippet = core::str::from_utf8(body)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                status_code
                    .canonical_reason()
                    .unwrap_or("HTTP error")
                    .to_owned()
            },
            |s| {
                if s.len() <= MAX_PLAIN_ERROR_SNIPPET {
                    s.to_owned()
                } else {
                    let mut end = MAX_PLAIN_ERROR_SNIPPET;
                    while end > 0 && !s.is_char_boundary(end) {
                        end -= 1;
                    }
                    s.get(..end).unwrap_or("").to_owned()
                }
            },
        );
    Status {
        type_meta: TypeMeta::new("v1", "Status"),
        status: "Failure".to_owned(),
        message: snippet,
        reason: canonical_reason_for_http_code(status_code).to_owned(),
        code: i32::from(status_code.as_u16()),
        ..Status::default()
    }
}

/// Decodes a Kubernetes `*List` or `v1.List` HTTP response into [`ListResult<RawObject>`].
pub(crate) fn decode_list_response(
    format: ContentFormat,
    body: &[u8],
) -> Result<ListResult<RawObject>, ClientError> {
    let opts = permissive_decode_options(body.len());
    decode_list_response_with_options(format, body, &opts)
}

/// Decodes a Kubernetes `*List` or `v1.List` HTTP response enforcing the
/// cumulative decoded-element and decoded-memory budgets in `opts`.
pub(crate) fn decode_list_response_with_options(
    format: ContentFormat,
    body: &[u8],
    opts: &DecodeOptions,
) -> Result<ListResult<RawObject>, ClientError> {
    match format {
        ContentFormat::Json => decode_list_json_with_options(body, opts),
        ContentFormat::Protobuf => decode_list_protobuf_with_options(body, opts),
        ContentFormat::Cbor => Err(ClientError::codec(
            "CBOR list decoding is not supported by rk-client-remote",
        )),
    }
}

/// Shared cumulative decoded-element and decoded-byte budget across all items
/// and metadata blocks of a single decoded `*List` response.
#[derive(Clone, Copy, Debug)]
struct ListDecodeBudget {
    elems_left: u32,
    bytes_left: usize,
    max_elements: u32,
    max_decoded_bytes: u32,
    base_opts: DecodeOptions,
}

impl ListDecodeBudget {
    fn new(opts: &DecodeOptions) -> Self {
        Self {
            elems_left: opts.max_elements,
            bytes_left: usize::try_from(opts.max_decoded_bytes).unwrap_or(usize::MAX),
            max_elements: opts.max_elements,
            max_decoded_bytes: opts.max_decoded_bytes,
            base_opts: *opts,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), ClientError> {
        self.charge_codec(bytes, "protobuf")
    }

    fn charge_codec(&mut self, bytes: usize, codec: &str) -> Result<(), ClientError> {
        if self.elems_left == 0 {
            return Err(ClientError::codec(format!(
                "{codec} list decoded-element budget exceeded (limit {})",
                self.max_elements
            )));
        }
        let Some(left) = self.bytes_left.checked_sub(bytes) else {
            return Err(ClientError::codec(format!(
                "{codec} list decoded-memory budget exceeded (limit {})",
                self.max_decoded_bytes
            )));
        };
        self.elems_left -= 1;
        self.bytes_left = left;
        Ok(())
    }

    fn remaining_bytes(&self) -> usize {
        self.bytes_left
    }

    fn credit_bytes(&mut self, bytes: usize) {
        let max_bytes = usize::try_from(self.max_decoded_bytes).unwrap_or(usize::MAX);
        self.bytes_left = self.bytes_left.saturating_add(bytes).min(max_bytes);
    }

    fn charge_bytes_codec(&mut self, bytes: usize, codec: &str) -> Result<(), ClientError> {
        let Some(left) = self.bytes_left.checked_sub(bytes) else {
            return Err(ClientError::codec(format!(
                "{codec} decoded-memory budget exceeded (limit {})",
                self.max_decoded_bytes
            )));
        };
        self.bytes_left = left;
        Ok(())
    }

    fn remaining_decode_options(&self, input_len: usize) -> DecodeOptions {
        let mut opts = self.base_opts;
        opts.max_len = opts.max_len.max(input_len);
        opts.max_elements = self.elems_left;
        opts.max_decoded_bytes = u32::try_from(self.bytes_left).unwrap_or(u32::MAX);
        opts
    }
}

/// Tracks `Vec<RawObject>` alongside the exact number of capacity slots
/// currently charged against [`ListDecodeBudget`], allowing speculative
/// geometric capacity slack to be reclaimed before rejecting exact-fit payloads
/// while keeping `items.capacity() * size_of::<RawObject>() <= max_decoded_bytes`
/// at every point during and after decode.
struct BudgetedItems {
    items: Vec<RawObject>,
    charged_vec_slots: usize,
}

impl BudgetedItems {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            charged_vec_slots: 0,
        }
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn clear(&mut self) {
        self.items.clear();
    }

    /// Reclaims unused speculative capacity above `min_cap.max(self.items.len())`
    /// and credits the freed slot bytes back to `budget`.
    fn reclaim_to(&mut self, min_cap: usize, budget: &mut ListDecodeBudget) {
        let target = min_cap.max(self.items.len());
        if self.items.capacity() > target {
            self.items.shrink_to(target);
            let new_cap = self.items.capacity();
            let freed = self.charged_vec_slots.saturating_sub(new_cap);
            if freed > 0 {
                budget.credit_bytes(freed.saturating_mul(core::mem::size_of::<RawObject>()));
                self.charged_vec_slots = new_cap;
            }
        }
    }

    /// Reclaims all unused `Vec<RawObject>` capacity above `self.items.len()`.
    fn reclaim_slack(&mut self, budget: &mut ListDecodeBudget) {
        self.reclaim_to(self.items.len(), budget);
    }

    /// Ensures `self.items` has room for at least one more [`RawObject`] while
    /// bounding geometric capacity growth strictly within `budget.remaining_bytes()`.
    fn reserve_slot(
        &mut self,
        budget: &mut ListDecodeBudget,
        codec: &str,
    ) -> Result<(), ClientError> {
        if self.items.len() < self.items.capacity() {
            return Ok(());
        }
        let slot = core::mem::size_of::<RawObject>();
        let max_by_bytes = budget.remaining_bytes() / slot;
        // The current item has already consumed its element slot in `budget`, so at
        // most `1 + budget.elems_left` additional items can still be pushed.
        let max_by_elems = usize::try_from(budget.elems_left)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let desired = self.items.capacity().max(4).min(max_by_elems);
        let grow = desired.min(max_by_bytes);
        if grow == 0 {
            return Err(ClientError::codec(format!(
                "{codec} decoded-memory budget exceeded (limit {})",
                budget.max_decoded_bytes
            )));
        }
        let prev_cap = self.items.capacity();
        budget.charge_bytes_codec(grow.saturating_mul(slot), codec)?;
        self.items.try_reserve_exact(grow).map_err(|e| {
            ClientError::codec(format!("{codec} item vector allocation failed: {e}"))
        })?;
        let new_cap = self.items.capacity();
        let actual_grow = new_cap.saturating_sub(prev_cap);
        self.charged_vec_slots = self.charged_vec_slots.saturating_add(grow);
        if actual_grow > grow {
            let extra = actual_grow - grow;
            budget.charge_bytes_codec(extra.saturating_mul(slot), codec)?;
            self.charged_vec_slots = self.charged_vec_slots.saturating_add(extra);
        } else if new_cap < self.charged_vec_slots {
            let excess = self.charged_vec_slots - new_cap;
            budget.credit_bytes(excess.saturating_mul(slot));
            self.charged_vec_slots = new_cap;
        }
        Ok(())
    }

    /// Pushes `item` into `self.items`, bounding `items.capacity()` growth against
    /// `budget.remaining_bytes()` before reserving.
    fn push(
        &mut self,
        item: RawObject,
        budget: &mut ListDecodeBudget,
        codec: &str,
    ) -> Result<(), ClientError> {
        self.reserve_slot(budget, codec)?;
        self.items.push(item);
        Ok(())
    }

    fn into_vec(self) -> Vec<RawObject> {
        self.items
    }
}

#[inline]
fn is_json_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
fn skip_json_ws(s: &[u8], mut i: usize) -> usize {
    while s.get(i).copied().is_some_and(is_json_ws) {
        i += 1;
    }
    i
}

fn parse_hex4(s: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes = s.get(start..end)?;
    let mut v = 0_u32;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(v)
}

/// Zero-allocation JSON string scanner that validates RFC 8259 syntax and
/// returns `(end_offset, exact_decoded_utf8_len)` before any heap allocation.
fn scan_json_string(s: &[u8], start: usize) -> Result<(usize, usize), ClientError> {
    if s.get(start) != Some(&b'"') {
        return Err(ClientError::codec("expected JSON string"));
    }
    let mut i = start + 1;
    let mut decoded_len = 0_usize;
    loop {
        let Some(&c) = s.get(i) else {
            return Err(ClientError::codec("unterminated JSON string"));
        };
        match c {
            b'"' => return Ok((i + 1, decoded_len)),
            0x00..=0x1f => {
                return Err(ClientError::codec(
                    "invalid control character in JSON string",
                ));
            }
            b'\\' => {
                let Some(&esc) = s.get(i + 1) else {
                    return Err(ClientError::codec("unterminated JSON string escape"));
                };
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        decoded_len = decoded_len.saturating_add(1);
                        i += 2;
                    }
                    b'u' => {
                        let v1 = parse_hex4(s, i + 2).ok_or_else(|| {
                            ClientError::codec("invalid \\u escape in JSON string")
                        })?;
                        if (0xD800..=0xDBFF).contains(&v1) {
                            let has_low_surrogate = s.get(i + 6) == Some(&b'\\')
                                && s.get(i + 7) == Some(&b'u')
                                && parse_hex4(s, i + 8)
                                    .is_some_and(|v2| (0xDC00..=0xDFFF).contains(&v2));
                            if has_low_surrogate {
                                decoded_len = decoded_len.saturating_add(4);
                                i += 12;
                                continue;
                            }
                            decoded_len = decoded_len.saturating_add(3);
                            i += 6;
                        } else if (0xDC00..=0xDFFF).contains(&v1) {
                            decoded_len = decoded_len.saturating_add(3);
                            i += 6;
                        } else {
                            let n = char::from_u32(v1).map_or(3, char::len_utf8);
                            decoded_len = decoded_len.saturating_add(n);
                            i += 6;
                        }
                    }
                    _ => {
                        return Err(ClientError::codec("invalid escape sequence in JSON string"));
                    }
                }
            }
            0x20..=0x7f => {
                decoded_len = decoded_len.saturating_add(1);
                i += 1;
            }
            _ => {
                let chunk = s.get(i..(i + 4).min(s.len())).unwrap_or_default();
                let (adv, add) = match core::str::from_utf8(chunk) {
                    Ok(st) => {
                        let n = st.chars().next().map_or(1, char::len_utf8);
                        (n, n)
                    }
                    Err(e) if e.valid_up_to() > 0 => {
                        let ok = chunk.get(..e.valid_up_to()).unwrap_or_default();
                        let n = core::str::from_utf8(ok)
                            .ok()
                            .and_then(|st| st.chars().next())
                            .map_or(1, char::len_utf8);
                        (n, n)
                    }
                    Err(_) => (1, 3),
                };
                decoded_len = decoded_len.saturating_add(add);
                i += adv;
            }
        }
    }
}

fn scan_json_digits(s: &[u8], mut i: usize) -> usize {
    while s.get(i).is_some_and(u8::is_ascii_digit) {
        i += 1;
    }
    i
}

fn scan_json_number(s: &[u8], mut i: usize) -> Option<usize> {
    if s.get(i) == Some(&b'-') {
        i += 1;
    }
    match *s.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => i = scan_json_digits(s, i),
        _ => return None,
    }
    if s.get(i) == Some(&b'.') {
        let j = scan_json_digits(s, i + 1);
        if j == i + 1 {
            return None;
        }
        i = j;
    }
    if matches!(s.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(s.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let j = scan_json_digits(s, i);
        if j == i {
            return None;
        }
        i = j;
    }
    Some(i)
}

fn scan_json_literal(s: &[u8], i: usize) -> Option<usize> {
    let lit: &[u8] = match s.get(i)? {
        b't' => b"true",
        b'f' => b"false",
        b'n' => b"null",
        _ => return None,
    };
    let end = i.checked_add(lit.len())?;
    (s.get(i..end)? == lit).then_some(end)
}

struct JsonBitStack {
    bits: [u64; 16],
    depth: usize,
}

impl JsonBitStack {
    fn push(&mut self, obj: bool, limit: usize) -> Result<(), ClientError> {
        if self.depth >= limit || self.depth >= 1024 {
            return Err(ClientError::codec("JSON nesting too deep"));
        }
        let (w, b) = (self.depth / 64, self.depth % 64);
        if let Some(word) = self.bits.get_mut(w) {
            if obj {
                *word |= 1_u64 << b;
            } else {
                *word &= !(1_u64 << b);
            }
        }
        self.depth += 1;
        Ok(())
    }

    fn top_is_object(&self) -> bool {
        let d = self.depth.saturating_sub(1);
        self.bits
            .get(d / 64)
            .is_some_and(|w| w & (1_u64 << (d % 64)) != 0)
    }
}

fn scan_key_colon(s: &[u8], i: usize) -> Result<usize, ClientError> {
    let (str_end, _) = scan_json_string(s, i)?;
    let colon = skip_json_ws(s, str_end);
    if s.get(colon) != Some(&b':') {
        return Err(ClientError::codec("expected ':' after JSON object key"));
    }
    Ok(skip_json_ws(s, colon + 1))
}

/// Iterative, depth-bounded, zero-allocation JSON value skipper.
fn skip_json_value(s: &[u8], start: usize, limit: usize) -> Result<usize, ClientError> {
    let mut st = JsonBitStack {
        bits: [0; 16],
        depth: 0,
    };
    let mut i = start;
    loop {
        i = skip_json_ws(s, i);
        let Some(&c) = s.get(i) else {
            return Err(ClientError::codec("unexpected end of JSON input"));
        };
        let opened = match c {
            b'{' => {
                st.push(true, limit)?;
                i = skip_json_ws(s, i + 1);
                if s.get(i) == Some(&b'}') {
                    i += 1;
                    st.depth -= 1;
                    false
                } else {
                    i = scan_key_colon(s, i)?;
                    true
                }
            }
            b'[' => {
                st.push(false, limit)?;
                i = skip_json_ws(s, i + 1);
                if s.get(i) == Some(&b']') {
                    i += 1;
                    st.depth -= 1;
                    false
                } else {
                    true
                }
            }
            b'"' => {
                let (end, _) = scan_json_string(s, i)?;
                i = end;
                false
            }
            b't' | b'f' | b'n' => {
                i = scan_json_literal(s, i)
                    .ok_or_else(|| ClientError::codec("invalid JSON literal"))?;
                false
            }
            _ => {
                i = scan_json_number(s, i)
                    .ok_or_else(|| ClientError::codec("invalid JSON value"))?;
                false
            }
        };
        if opened {
            continue;
        }
        while st.depth > 0 {
            i = skip_json_ws(s, i);
            let obj = st.top_is_object();
            match (s.get(i).copied(), obj) {
                (Some(b','), true) => {
                    i = scan_key_colon(s, skip_json_ws(s, i + 1))?;
                    break;
                }
                (Some(b','), false) => {
                    i += 1;
                    break;
                }
                (Some(b'}'), true) | (Some(b']'), false) => {
                    i += 1;
                    st.depth -= 1;
                }
                _ => {
                    return Err(ClientError::codec("invalid character after JSON value"));
                }
            }
        }
        if st.depth == 0 {
            return Ok(i);
        }
    }
}

/// Stack-allocated decoded JSON object key (`<= 32` UTF-8 bytes) used to match
/// known Kubernetes envelope and metadata keys with zero heap allocation, even
/// when keys contain JSON `\uXXXX` escapes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ShortKey {
    buf: [u8; 32],
    len: u8,
}

const _: () = assert!(core::mem::size_of::<ShortKey>() <= 64);

impl ShortKey {
    /// Returns the decoded key bytes stored on the stack.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Returns the decoded key as a UTF-8 `&str` stored on the stack.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }

    fn push_byte(&mut self, b: u8) -> Option<()> {
        let idx = usize::from(self.len);
        let slot = self.buf.get_mut(idx)?;
        *slot = b;
        self.len = self.len.checked_add(1)?;
        Some(())
    }

    fn push_char(&mut self, ch: char) -> Option<()> {
        let mut tmp = [0_u8; 4];
        let encoded = ch.encode_utf8(&mut tmp).as_bytes();
        let start = usize::from(self.len);
        let end = start.checked_add(encoded.len())?;
        let dst = self.buf.get_mut(start..end)?;
        dst.copy_from_slice(encoded);
        self.len = u8::try_from(end).ok()?;
        Some(())
    }
}

/// Decodes one JSON backslash escape starting immediately after `b'\\'` at
/// `raw[*i]`, advancing `*i` past the escape sequence.
fn decode_json_escape_char(raw: &[u8], i: &mut usize) -> Option<char> {
    let &esc = raw.get(*i)?;
    *i += 1;
    let ch = match esc {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{0008}',
        b'f' => '\u{000c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            let v1 = parse_hex4(raw, *i)?;
            *i += 4;
            if (0xD800..=0xDBFF).contains(&v1) {
                let low = (raw.get(*i..(*i).saturating_add(2)) == Some(b"\\u"))
                    .then(|| parse_hex4(raw, (*i).saturating_add(2)))
                    .flatten()
                    .filter(|v2| (0xDC00..=0xDFFF).contains(v2));
                if let Some(v2) = low {
                    *i += 6;
                    char::from_u32(0x10000 + ((v1 - 0xD800) << 10) + (v2 - 0xDC00))
                        .unwrap_or('\u{fffd}')
                } else {
                    '\u{fffd}'
                }
            } else if (0xDC00..=0xDFFF).contains(&v1) {
                '\u{fffd}'
            } else {
                char::from_u32(v1).unwrap_or('\u{fffd}')
            }
        }
        _ => return None,
    };
    Some(ch)
}

/// Resolves a short JSON key token (`<= 32` decoded bytes) directly into a
/// stack-allocated [`ShortKey`] with zero heap allocation, including keys with
/// JSON escapes. Any key decoding past 32 bytes returns `None`.
#[doc(hidden)]
#[must_use]
pub fn short_key_from(s: &[u8], start: usize, end: usize, decoded_len: usize) -> Option<ShortKey> {
    if decoded_len > 32 {
        return None;
    }
    let inner_start = start.checked_add(1)?;
    let inner_end = end.checked_sub(1)?;
    if inner_end < inner_start || s.get(start) != Some(&b'"') || s.get(inner_end) != Some(&b'"') {
        return None;
    }
    let raw = s.get(inner_start..inner_end)?;
    if !raw.contains(&b'\\') {
        if raw.len() > 32 || raw.iter().any(|&b| b < 0x20) || core::str::from_utf8(raw).is_err() {
            return None;
        }
        let mut buf = [0_u8; 32];
        buf.get_mut(..raw.len())?.copy_from_slice(raw);
        return Some(ShortKey {
            buf,
            len: u8::try_from(raw.len()).ok()?,
        });
    }
    let mut out = ShortKey {
        buf: [0_u8; 32],
        len: 0,
    };
    let mut i = 0_usize;
    while let Some(&c) = raw.get(i) {
        match c {
            0x00..=0x1f => return None,
            b'\\' => {
                i += 1;
                let ch = decode_json_escape_char(raw, &mut i)?;
                out.push_char(ch)?;
            }
            0x20..=0x7f => {
                out.push_byte(c)?;
                i += 1;
            }
            _ => {
                let chunk = raw.get(i..(i + 4).min(raw.len())).unwrap_or_default();
                let valid = match core::str::from_utf8(chunk) {
                    Ok(st) => st,
                    Err(e) => {
                        core::str::from_utf8(chunk.get(..e.valid_up_to()).unwrap_or_default())
                            .unwrap_or_default()
                    }
                };
                if let Some(ch) = valid.chars().next() {
                    out.push_char(ch)?;
                    i += ch.len_utf8();
                } else {
                    out.push_char('\u{fffd}')?;
                    i += 1;
                }
            }
        }
    }
    Some(out)
}

/// Zero-allocation scanner for `metadata.resourceVersion` inside a JSON object
/// slice, returning `(rv_token_start, exact_decoded_utf8_len)` for the last
/// string value across duplicate `"metadata"` and `"resourceVersion"` fields.
#[doc(hidden)]
#[must_use]
pub fn scan_json_item_rv_span(raw: &[u8], max_depth: usize) -> Option<(usize, usize)> {
    if max_depth == 0 {
        return None;
    }
    let mut i = skip_json_ws(raw, 0);
    if raw.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut found: Option<(usize, usize)> = None;
    let mut first = true;
    let top_skip_limit = max_depth.saturating_sub(1);
    loop {
        i = skip_json_ws(raw, i);
        if raw.get(i) == Some(&b'}') {
            return (skip_json_ws(raw, i + 1) == raw.len())
                .then_some(found)
                .flatten();
        }
        if !core::mem::replace(&mut first, false) {
            if raw.get(i) != Some(&b',') {
                return None;
            }
            i = skip_json_ws(raw, i + 1);
        }
        let ks = i;
        let (ke, klen) = scan_json_string(raw, ks).ok()?;
        let colon = skip_json_ws(raw, ke);
        if raw.get(colon) != Some(&b':') {
            return None;
        }
        i = skip_json_ws(raw, colon + 1);
        if short_key_from(raw, ks, ke, klen).is_some_and(|k| k.as_bytes() == b"metadata")
            && raw.get(i) == Some(&b'{')
        {
            i = scan_json_object_meta_rv(raw, i, top_skip_limit, &mut found)?;
        } else {
            i = skip_json_value(raw, i, top_skip_limit).ok()?;
        }
    }
}

fn scan_json_object_meta_rv(
    raw: &[u8],
    start: usize,
    max_depth: usize,
    found: &mut Option<(usize, usize)>,
) -> Option<usize> {
    if max_depth == 0 {
        return None;
    }
    let mut i = start + 1;
    let mut first = true;
    let field_skip_limit = max_depth.saturating_sub(1);
    loop {
        i = skip_json_ws(raw, i);
        if raw.get(i) == Some(&b'}') {
            return Some(i + 1);
        }
        if !core::mem::replace(&mut first, false) {
            if raw.get(i) != Some(&b',') {
                return None;
            }
            i = skip_json_ws(raw, i + 1);
        }
        let ks = i;
        let (ke, klen) = scan_json_string(raw, ks).ok()?;
        let colon = skip_json_ws(raw, ke);
        if raw.get(colon) != Some(&b':') {
            return None;
        }
        i = skip_json_ws(raw, colon + 1);
        if short_key_from(raw, ks, ke, klen).is_some_and(|k| k.as_bytes() == b"resourceVersion")
            && raw.get(i) == Some(&b'"')
        {
            let (end, decoded_len) = scan_json_string(raw, i).ok()?;
            *found = Some((i, decoded_len));
            i = end;
        } else {
            i = skip_json_value(raw, i, field_skip_limit).ok()?;
        }
    }
}

/// Decodes a previously scanned and budget-charged JSON `resourceVersion`
/// string token, charging any allocator capacity overshoot if present.
fn decode_scanned_json_rv(
    raw: &[u8],
    rv_start: usize,
    decoded_len: usize,
    budget: &mut ListDecodeBudget,
    items: &mut BudgetedItems,
    codec: &str,
) -> Result<String, ClientError> {
    if decoded_len == 0 {
        return Ok(String::new());
    }
    let mut rv = String::with_capacity(decoded_len);
    decode_json_string(raw, rv_start, &mut rv)
        .map_err(|e| ClientError::codec(format!("invalid JSON string: {e}")))?;
    if rv.capacity() > decoded_len {
        let extra = rv.capacity() - decoded_len;
        if extra > budget.remaining_bytes() {
            let target = items.len().saturating_add(1);
            items.reclaim_to(target, budget);
        }
        budget.charge_bytes_codec(extra, codec)?;
    }
    Ok(rv)
}

/// Streaming, budget-enforcing JSON `*List` / `v1.List` decoder that charges
/// `ListDecodeBudget` incrementally BEFORE allocating any `ListMeta` strings,
/// `ShardInfo` blocks, or `RawObject` items.
struct JsonListCursor<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
    max_depth: usize,
    validation: FieldValidation,
    budget: ListDecodeBudget,
    items: BudgetedItems,
}

impl<'a> JsonListCursor<'a> {
    fn new(body: &'a [u8], opts: &DecodeOptions) -> Self {
        Self {
            s: body,
            i: 0,
            depth: 0,
            max_depth: usize::from(opts.max_depth.min(MAX_DEPTH_LIMIT)),
            validation: opts.validation,
            budget: ListDecodeBudget::new(opts),
            items: BudgetedItems::new(),
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.i = skip_json_ws(self.s, self.i);
        self.s.get(self.i).copied()
    }

    fn take_null(&mut self) -> bool {
        if self.peek() == Some(b'n')
            && self
                .i
                .checked_add(4)
                .and_then(|end| self.s.get(self.i..end))
                == Some(b"null")
        {
            self.i += 4;
            return true;
        }
        false
    }

    fn open(&mut self, open: u8, expected: &str) -> Result<(), ClientError> {
        if self.peek() != Some(open) {
            return Err(ClientError::codec(format!(
                "json: expected {expected} while decoding list"
            )));
        }
        if self.depth >= self.max_depth {
            return Err(ClientError::codec("JSON nesting too deep"));
        }
        self.depth += 1;
        self.i += 1;
        Ok(())
    }

    fn next_member(
        &mut self,
        first: &mut bool,
    ) -> Result<Option<(usize, usize, usize)>, ClientError> {
        let c = self.peek();
        if c == Some(b'}') {
            self.i += 1;
            self.depth = self.depth.saturating_sub(1);
            return Ok(None);
        }
        if !core::mem::replace(first, false) {
            if c != Some(b',') {
                return Err(ClientError::codec(
                    "expected ',' or '}' after JSON object member",
                ));
            }
            self.i += 1;
            self.i = skip_json_ws(self.s, self.i);
        }
        let start = self.i;
        let (end, decoded_len) = scan_json_string(self.s, start)?;
        let colon = skip_json_ws(self.s, end);
        if self.s.get(colon) != Some(&b':') {
            return Err(ClientError::codec("expected ':' after JSON object key"));
        }
        self.i = skip_json_ws(self.s, colon + 1);
        Ok(Some((start, end, decoded_len)))
    }

    fn next_elem(&mut self, first: &mut bool) -> Result<bool, ClientError> {
        let c = self.peek();
        if c == Some(b']') {
            self.i += 1;
            self.depth = self.depth.saturating_sub(1);
            return Ok(false);
        }
        if !core::mem::replace(first, false) {
            if c != Some(b',') {
                return Err(ClientError::codec(
                    "expected ',' or ']' after JSON array element",
                ));
            }
            self.i += 1;
            self.i = skip_json_ws(self.s, self.i);
        }
        Ok(true)
    }

    /// Resolves a short key token (`<= 32` decoded bytes) into a stack-allocated
    /// [`ShortKey`] with zero heap allocation.
    fn short_key(&self, start: usize, end: usize, decoded_len: usize) -> Option<ShortKey> {
        short_key_from(self.s, start, end, decoded_len)
    }

    fn skip_value(&mut self) -> Result<(), ClientError> {
        let limit = self.max_depth.saturating_sub(self.depth);
        self.i = skip_json_value(self.s, self.i, limit)?;
        Ok(())
    }

    fn handle_unknown(&mut self) -> Result<(), ClientError> {
        if self.validation == FieldValidation::Strict {
            return Err(ClientError::codec(
                "strict decoding error: unknown field in JSON list",
            ));
        }
        self.skip_value()
    }

    fn check_duplicate(&self, seen: &mut u8, bit: u8, name: &str) -> Result<(), ClientError> {
        let mask = 1_u8 << bit;
        if (*seen & mask) != 0 && self.validation == FieldValidation::Strict {
            return Err(ClientError::codec(format!(
                "strict decoding error: duplicate field {name:?}"
            )));
        }
        *seen |= mask;
        Ok(())
    }

    /// Reads a JSON string into `dst`, charging its exact decoded length to
    /// `self.budget` BEFORE allocating any heap memory.
    fn read_bounded_string(&mut self, dst: &mut String) -> Result<(), ClientError> {
        if self.take_null() {
            return Ok(());
        }
        let start = self.i;
        let (end, decoded_len) = scan_json_string(self.s, start)?;
        if decoded_len > self.budget.remaining_bytes() {
            self.items.reclaim_slack(&mut self.budget);
        }
        self.budget.charge_bytes_codec(decoded_len, "JSON list")?;
        let mut out = String::with_capacity(decoded_len);
        decode_json_string(self.s, start, &mut out)
            .map_err(|e| ClientError::codec(format!("invalid JSON string: {e}")))?;
        self.i = end;
        *dst = out;
        Ok(())
    }

    /// Validates a `TypeMeta` string (`apiVersion` / `kind`) without allocating
    /// and enforces both `MAX_LIST_TYPE_META_BYTES` and `max_decoded_bytes`
    /// immediately before any later duplicate key could overwrite it.
    fn read_type_meta_field(
        &mut self,
        field_len: &mut usize,
        other_len: usize,
    ) -> Result<(), ClientError> {
        if self.take_null() {
            return Ok(());
        }
        let (end, decoded_len) = scan_json_string(self.s, self.i)?;
        if decoded_len > MAX_LIST_TYPE_META_BYTES
            || decoded_len.saturating_add(other_len) > MAX_LIST_TYPE_META_BYTES
        {
            return Err(ClientError::codec(format!(
                "JSON list TypeMeta exceeds maximum combined length ({MAX_LIST_TYPE_META_BYTES} bytes)"
            )));
        }
        if decoded_len > self.budget.remaining_bytes() {
            self.items.reclaim_slack(&mut self.budget);
        }
        self.budget.charge_bytes_codec(decoded_len, "JSON list")?;
        self.i = end;
        *field_len = decoded_len;
        Ok(())
    }

    fn read_i64_opt(&mut self, dst: &mut Option<i64>) -> Result<(), ClientError> {
        if self.take_null() {
            *dst = None;
            return Ok(());
        }
        let start = self.i;
        let Some(end) = scan_json_number(self.s, start) else {
            return Err(ClientError::codec(
                "json: cannot unmarshal into int64 field remainingItemCount",
            ));
        };
        let token = self.s.get(start..end).unwrap_or_default();
        if token.iter().any(|c| matches!(c, b'.' | b'e' | b'E')) {
            return Err(ClientError::codec(
                "json: cannot unmarshal non-integer into int64 field remainingItemCount",
            ));
        }
        let val = core::str::from_utf8(token)
            .ok()
            .and_then(|t| t.parse::<i64>().ok())
            .ok_or_else(|| ClientError::codec("json: integer overflow in remainingItemCount"))?;
        self.i = end;
        *dst = Some(val);
        Ok(())
    }

    fn read_shard_info(&mut self, dst: &mut Option<Box<ShardInfo>>) -> Result<(), ClientError> {
        if self.take_null() {
            *dst = None;
            return Ok(());
        }
        let shard_mem = core::mem::size_of::<ShardInfo>();
        if self.budget.elems_left > 0 && shard_mem > self.budget.remaining_bytes() {
            self.items.reclaim_slack(&mut self.budget);
        }
        self.budget.charge_codec(shard_mem, "JSON")?;
        self.open(b'{', "ShardInfo")?;
        let shard = dst.get_or_insert_with(|| Box::new(ShardInfo::default()));
        let mut seen = 0_u8;
        let mut first = true;
        while let Some((ks, ke, klen)) = self.next_member(&mut first)? {
            match self
                .short_key(ks, ke, klen)
                .as_ref()
                .map(ShortKey::as_bytes)
            {
                Some(b"selector") => {
                    self.check_duplicate(&mut seen, 0, "metadata.shardInfo.selector")?;
                    self.read_bounded_string(&mut shard.selector)?;
                }
                _ => self.handle_unknown()?,
            }
        }
        Ok(())
    }

    fn read_list_meta(&mut self, dst: &mut ListMeta) -> Result<(), ClientError> {
        if self.take_null() {
            return Ok(());
        }
        self.budget.charge_codec(0, "JSON")?;
        self.open(b'{', "ListMeta")?;
        let mut seen = 0_u8;
        let mut first = true;
        while let Some((ks, ke, klen)) = self.next_member(&mut first)? {
            match self
                .short_key(ks, ke, klen)
                .as_ref()
                .map(ShortKey::as_bytes)
            {
                Some(b"selfLink") => {
                    self.check_duplicate(&mut seen, 0, "metadata.selfLink")?;
                    self.read_bounded_string(&mut dst.self_link)?;
                }
                Some(b"resourceVersion") => {
                    self.check_duplicate(&mut seen, 1, "metadata.resourceVersion")?;
                    self.read_bounded_string(&mut dst.resource_version)?;
                }
                Some(b"continue") => {
                    self.check_duplicate(&mut seen, 2, "metadata.continue")?;
                    self.read_bounded_string(&mut dst.continue_)?;
                }
                Some(b"remainingItemCount") => {
                    self.check_duplicate(&mut seen, 3, "metadata.remainingItemCount")?;
                    self.read_i64_opt(&mut dst.remaining_item_count)?;
                }
                Some(b"shardInfo") => {
                    self.check_duplicate(&mut seen, 4, "metadata.shardInfo")?;
                    self.read_shard_info(&mut dst.shard_info)?;
                }
                _ => self.handle_unknown()?,
            }
        }
        Ok(())
    }

    fn read_items(&mut self) -> Result<(), ClientError> {
        if self.take_null() {
            self.items.clear();
            return Ok(());
        }
        self.open(b'[', "array")?;
        self.items.clear();
        let mut first = true;
        while self.next_elem(&mut first)? {
            let elem_start = skip_json_ws(self.s, self.i);
            let limit = self.max_depth.saturating_sub(self.depth);
            let elem_end = skip_json_value(self.s, elem_start, limit)?;
            self.i = elem_end;
            let raw_slice = self.s.get(elem_start..elem_end).unwrap_or_default();
            if raw_slice == b"null" {
                self.budget.charge_codec(0, "JSON")?;
                continue;
            }
            let rv_span = scan_json_item_rv_span(raw_slice, limit);
            let rv_len = rv_span.map_or(0, |(_, len)| len);
            let payload_mem = raw_slice.len().saturating_add(rv_len);
            if self.budget.elems_left > 0 && payload_mem > self.budget.remaining_bytes() {
                let target = self.items.len().saturating_add(1);
                self.items.reclaim_to(target, &mut self.budget);
            }
            self.budget.charge_codec(payload_mem, "JSON")?;
            self.items.reserve_slot(&mut self.budget, "JSON list")?;
            let rv = match rv_span {
                Some((rv_start, decoded_len)) if decoded_len > 0 => decode_scanned_json_rv(
                    raw_slice,
                    rv_start,
                    decoded_len,
                    &mut self.budget,
                    &mut self.items,
                    "JSON list",
                )?,
                _ => String::new(),
            };
            self.items.push(
                RawObject::new(ContentFormat::Json, Bytes::copy_from_slice(raw_slice))
                    .with_resource_version(rv),
                &mut self.budget,
                "JSON list",
            )?;
        }
        Ok(())
    }
}

fn decode_list_json_with_options(
    body: &[u8],
    opts: &DecodeOptions,
) -> Result<ListResult<RawObject>, ClientError> {
    if body.len() > opts.max_len {
        return Err(ClientError::codec(format!(
            "JSON list body exceeds limit of {} bytes",
            opts.max_len
        )));
    }
    let mut cur = JsonListCursor::new(body, opts);
    cur.budget
        .charge_bytes_codec(core::mem::size_of::<ListMeta>(), "JSON list")?;

    let mut metadata = ListMeta::default();
    let mut api_version_len = 0_usize;
    let mut kind_len = 0_usize;

    if !cur.take_null() {
        cur.open(b'{', "List")?;
        let mut seen = 0_u8;
        let mut first = true;
        while let Some((ks, ke, klen)) = cur.next_member(&mut first)? {
            match cur.short_key(ks, ke, klen).as_ref().map(ShortKey::as_bytes) {
                Some(b"apiVersion") => {
                    cur.check_duplicate(&mut seen, 0, "apiVersion")?;
                    cur.read_type_meta_field(&mut api_version_len, kind_len)?;
                }
                Some(b"kind") => {
                    cur.check_duplicate(&mut seen, 1, "kind")?;
                    cur.read_type_meta_field(&mut kind_len, api_version_len)?;
                }
                Some(b"metadata") => {
                    cur.check_duplicate(&mut seen, 2, "metadata")?;
                    cur.read_list_meta(&mut metadata)?;
                }
                Some(b"items") => {
                    cur.check_duplicate(&mut seen, 3, "items")?;
                    cur.read_items()?;
                }
                _ => cur.handle_unknown()?,
            }
        }
    }

    let trailing = skip_json_ws(body, cur.i);
    if trailing != body.len() {
        return Err(ClientError::codec(
            "invalid character after top-level JSON list",
        ));
    }

    Ok(ListResult::new(metadata, cur.items.into_vec()))
}

#[derive(Clone, Copy, Debug, Default)]
struct ListMetaPresence {
    self_link: bool,
    resource_version: bool,
    continue_: bool,
    remaining_item_count: bool,
    shard_info: bool,
    shard_selector: bool,
}

fn scan_proto_list_meta_presence(meta_bytes: &[u8]) -> Result<ListMetaPresence, ClientError> {
    let mut presence = ListMetaPresence::default();
    let mut cur = 0_usize;
    while cur < meta_bytes.len() {
        let (tag, val) = next_field(meta_bytes, &mut cur)
            .map_err(|what| ClientError::codec(format!("malformed protobuf ListMeta: {what}")))?;
        match tag {
            1 => presence.self_link = true,
            2 => presence.resource_version = true,
            3 => presence.continue_ = true,
            4 => presence.remaining_item_count = true,
            5 => {
                presence.shard_info = true;
                if let WireVal::Bytes(si_bytes) = val {
                    let mut sc = 0_usize;
                    while sc < si_bytes.len() {
                        let (stag, _sval) = next_field(si_bytes, &mut sc).map_err(|what| {
                            ClientError::codec(format!("malformed protobuf ShardInfo: {what}"))
                        })?;
                        if stag == 1 {
                            presence.shard_selector = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(presence)
}

fn merge_list_meta(dst: &mut ListMeta, src: ListMeta, presence: ListMetaPresence) {
    if presence.self_link {
        dst.self_link = src.self_link;
    }
    if presence.resource_version {
        dst.resource_version = src.resource_version;
    }
    if presence.continue_ {
        dst.continue_ = src.continue_;
    }
    if presence.remaining_item_count {
        dst.remaining_item_count = src.remaining_item_count;
    }
    if presence.shard_info {
        let dst_shard = dst
            .shard_info
            .get_or_insert_with(|| Box::new(ShardInfo::default()));
        if presence.shard_selector {
            dst_shard.selector = src.shard_info.map_or_else(String::new, |s| s.selector);
        }
    }
}

fn decode_proto_list_meta_into(
    meta_bytes: &[u8],
    budget: &mut ListDecodeBudget,
    items: &mut BudgetedItems,
    dst: &mut ListMeta,
) -> Result<(), ClientError> {
    let presence = scan_proto_list_meta_presence(meta_bytes)?;
    let mut mem = core::mem::size_of::<ListMeta>().saturating_add(meta_bytes.len());
    if presence.shard_info {
        mem = mem.saturating_add(core::mem::size_of::<ShardInfo>());
    }
    if budget.elems_left > 0 && mem.saturating_mul(2) > budget.remaining_bytes() {
        items.reclaim_slack(budget);
    }
    budget.charge(mem)?;
    let meta_opts = budget.remaining_decode_options(meta_bytes.len());
    let decoded = decode_protobuf_body::<ListMeta>(meta_bytes, &meta_opts)
        .map_err(|e| ClientError::codec(e.to_string()))?;
    merge_list_meta(dst, decoded, presence);
    Ok(())
}

/// Zero-copy extraction of field 1 (`raw`) from a protobuf `runtime.RawExtension`.
fn extract_raw_extension_slice(ext_bytes: &[u8]) -> Result<Option<&[u8]>, ClientError> {
    let mut cur = 0_usize;
    let mut found: Option<&[u8]> = None;
    while cur < ext_bytes.len() {
        let (tag, val) = next_field(ext_bytes, &mut cur).map_err(|what| {
            ClientError::codec(format!("malformed protobuf RawExtension: {what}"))
        })?;
        if tag == 1 {
            let WireVal::Bytes(raw) = val else {
                return Err(ClientError::codec(
                    "protobuf RawExtension raw field has invalid wire type",
                ));
            };
            found = Some(raw);
        }
    }
    Ok(found)
}

fn owned_proto_rv_budgeted(
    rv_slice: &str,
    budget: &mut ListDecodeBudget,
    items: &mut BudgetedItems,
    codec: &str,
) -> Result<String, ClientError> {
    if rv_slice.is_empty() {
        return Ok(String::new());
    }
    let owned = rv_slice.to_owned();
    if owned.capacity() > rv_slice.len() {
        let extra = owned.capacity() - rv_slice.len();
        if extra > budget.remaining_bytes() {
            let target = items.len().saturating_add(1);
            items.reclaim_to(target, budget);
        }
        budget.charge_bytes_codec(extra, codec)?;
    }
    Ok(owned)
}

fn decode_proto_generic_list(
    raw: &[u8],
    max_depth: usize,
    budget: &mut ListDecodeBudget,
) -> Result<ListResult<RawObject>, ClientError> {
    let mut metadata = ListMeta::default();
    let mut items = BudgetedItems::new();
    let mut cursor = 0_usize;
    while cursor < raw.len() {
        let (tag, val) = next_field(raw, &mut cursor)
            .map_err(|what| ClientError::codec(format!("malformed protobuf list: {what}")))?;
        if tag == 1 {
            let WireVal::Bytes(meta_bytes) = val else {
                return Err(ClientError::codec(
                    "protobuf list metadata field has invalid wire type",
                ));
            };
            decode_proto_list_meta_into(meta_bytes, budget, &mut items, &mut metadata)?;
        } else if tag == 2 {
            let WireVal::Bytes(ext_bytes) = val else {
                return Err(ClientError::codec(
                    "protobuf list item field has invalid wire type",
                ));
            };
            let Some(raw_slice) = extract_raw_extension_slice(ext_bytes)? else {
                budget.charge(0)?;
                continue;
            };
            let (item_fmt, proto_rv, json_rv_span) = if raw_slice.starts_with(&PROTO_MAGIC) {
                let s = parse_unknown(raw_slice)
                    .ok()
                    .map_or("", |u| extract_proto_body_rv_slice(u.raw));
                (ContentFormat::Protobuf, Some(s), None)
            } else {
                let span = scan_json_item_rv_span(raw_slice, max_depth);
                (ContentFormat::Json, None, span)
            };
            let rv_len = proto_rv.map_or_else(|| json_rv_span.map_or(0, |(_, len)| len), str::len);
            let payload_mem = raw_slice.len().saturating_add(rv_len);
            if budget.elems_left > 0 && payload_mem > budget.remaining_bytes() {
                let target = items.len().saturating_add(1);
                items.reclaim_to(target, budget);
            }
            budget.charge(payload_mem)?;
            items.reserve_slot(budget, "protobuf list")?;
            let rv = if let Some(s) = proto_rv {
                owned_proto_rv_budgeted(s, budget, &mut items, "protobuf list")?
            } else if let Some((rv_start, decoded_len)) = json_rv_span {
                decode_scanned_json_rv(
                    raw_slice,
                    rv_start,
                    decoded_len,
                    budget,
                    &mut items,
                    "protobuf list",
                )?
            } else {
                String::new()
            };
            items.push(
                RawObject::new(item_fmt, Bytes::copy_from_slice(raw_slice))
                    .with_resource_version(rv),
                budget,
                "protobuf list",
            )?;
        }
    }
    Ok(ListResult::new(metadata, items.into_vec()))
}

fn decode_list_protobuf_with_options(
    body: &[u8],
    opts: &DecodeOptions,
) -> Result<ListResult<RawObject>, ClientError> {
    if body.len() > opts.max_len {
        return Err(ClientError::codec(format!(
            "protobuf list body exceeds limit of {} bytes",
            opts.max_len
        )));
    }
    let unknown = parse_unknown(body).map_err(|e| ClientError::codec(e.to_string()))?;
    if !unknown.content_encoding.is_empty() {
        return Err(ClientError::codec(format!(
            "unsupported protobuf list contentEncoding {:?}",
            unknown.content_encoding
        )));
    }

    // Cap combined shared TypeMeta length before replicating it into per-item envelopes.
    if unknown.api_version.len().saturating_add(unknown.kind.len()) > MAX_LIST_TYPE_META_BYTES {
        return Err(ClientError::codec(format!(
            "protobuf list TypeMeta exceeds maximum combined length ({MAX_LIST_TYPE_META_BYTES} bytes)"
        )));
    }

    let mut budget = ListDecodeBudget::new(opts);

    // Generic `v1.List`: stream-parse field 1 (`ListMeta`) and repeated field 2
    // (`runtime.RawExtension`) while charging `ListDecodeBudget` BEFORE
    // materializing `ListMeta` strings or item payloads.
    if unknown.kind == "List" {
        if unknown.api_version.is_empty() {
            return Err(ClientError::codec(
                "Object 'Version' is missing in 'protobuf envelope'",
            ));
        }
        let max_depth = usize::from(opts.max_depth.min(MAX_DEPTH_LIMIT));
        return decode_proto_generic_list(unknown.raw, max_depth, &mut budget);
    }

    // Typed `*List` (e.g. `PodList`, `DeploymentList`, `PartialObjectMetadataList`):
    // field 1 is `ListMeta`, field 2 is repeated bare item protobuf messages
    // (except `meta.k8s.io/v1beta1` `PartialObjectMetadataList` where tags 1 and 2 swap).
    let (meta_tag, items_tag) = if unknown.kind == "PartialObjectMetadataList"
        && unknown.api_version == "meta.k8s.io/v1beta1"
    {
        (2_u32, 1_u32)
    } else {
        (1_u32, 2_u32)
    };
    let item_kind = unknown.kind.strip_suffix("List").unwrap_or("");

    let mut metadata = ListMeta::default();
    let mut items = BudgetedItems::new();
    let mut cursor = 0_usize;
    while cursor < unknown.raw.len() {
        let (tag, val) = next_field(unknown.raw, &mut cursor)
            .map_err(|what| ClientError::codec(format!("malformed protobuf list: {what}")))?;
        if tag == meta_tag {
            let WireVal::Bytes(meta_bytes) = val else {
                return Err(ClientError::codec(
                    "protobuf list metadata field has invalid wire type",
                ));
            };
            decode_proto_list_meta_into(meta_bytes, &mut budget, &mut items, &mut metadata)?;
        } else if tag == items_tag {
            let WireVal::Bytes(item_body) = val else {
                return Err(ClientError::codec(
                    "protobuf list item field has invalid wire type",
                ));
            };
            let env_len = protobuf_envelope_len(unknown.api_version, item_kind, item_body.len());
            let rv_slice = extract_proto_body_rv_slice(item_body);
            let item_mem = env_len.saturating_add(rv_slice.len());
            if budget.elems_left > 0 && item_mem > budget.remaining_bytes() {
                let target = items.len().saturating_add(1);
                items.reclaim_to(target, &mut budget);
            }
            budget.charge(item_mem)?;
            items.reserve_slot(&mut budget, "protobuf list")?;
            let enveloped = wrap_protobuf_envelope(unknown.api_version, item_kind, item_body);
            let rv = owned_proto_rv_budgeted(rv_slice, &mut budget, &mut items, "protobuf list")?;
            items.push(
                RawObject::new(ContentFormat::Protobuf, enveloped).with_resource_version(rv),
                &mut budget,
                "protobuf list",
            )?;
        }
    }

    Ok(ListResult::new(metadata, items.into_vec()))
}

/// Exact encoded byte length of [`wrap_protobuf_envelope`] for budget accounting.
fn protobuf_envelope_len(api_version: &str, kind: &str, body_len: usize) -> usize {
    let av_u64 = u64::try_from(api_version.len()).unwrap_or(u64::MAX);
    let kind_u64 = u64::try_from(kind.len()).unwrap_or(u64::MAX);
    let body_u64 = u64::try_from(body_len).unwrap_or(u64::MAX);
    let tm_inner = (1 + varint_len(av_u64) + api_version.len())
        .saturating_add(1 + varint_len(kind_u64) + kind.len());
    let tm_u64 = u64::try_from(tm_inner).unwrap_or(u64::MAX);
    // 4-byte magic + TypeMeta (tag 1) + raw body (tag 2) + 4-byte trailer (`1a 00 22 00`).
    4_usize
        .saturating_add(1 + varint_len(tm_u64) + tm_inner)
        .saturating_add(1 + varint_len(body_u64) + body_len)
        .saturating_add(4)
}

/// Wraps a bare Kubernetes protobuf object body inside a canonical `k8s\0`
/// `runtime.Unknown` envelope.
pub(crate) fn wrap_protobuf_envelope(api_version: &str, kind: &str, body: &[u8]) -> Vec<u8> {
    let cap = protobuf_envelope_len(api_version, kind, body.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&PROTO_MAGIC);
    put_key(&mut out, 1, WT_LEN);
    let tm_start = begin_nested(&mut out);
    put_bytes(&mut out, 1, api_version.as_bytes());
    put_bytes(&mut out, 2, kind.as_bytes());
    end_nested(&mut out, tm_start);
    put_bytes(&mut out, 2, body);
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
    out
}

/// Decodes a single-object `DELETE` response (either `meta/v1.Status` or the
/// terminating/deleted object).
pub(crate) fn decode_delete_response(
    format: ContentFormat,
    body: Bytes,
) -> Result<DeleteResult<RawObject>, ClientError> {
    if is_status_payload(format, &body) {
        let status = EncodedBody::new(format, body).decode_status()?;
        Ok(DeleteResult::status(status))
    } else {
        Ok(DeleteResult::Object(make_raw_object(format, body)))
    }
}

/// Decodes a collection `DELETE` response (either `meta/v1.Status` or a `*List`).
pub(crate) fn decode_delete_collection_response(
    format: ContentFormat,
    body: Bytes,
) -> Result<DeleteCollectionResult, ClientError> {
    if is_status_payload(format, &body) {
        let status = EncodedBody::new(format, body).decode_status()?;
        Ok(DeleteCollectionResult::status(status))
    } else {
        decode_list_response(format, &body).map(DeleteCollectionResult::list)
    }
}

/// Builds a [`RawObject`] from response bytes, populating `resource_version`
/// when present in `metadata`.
pub(crate) fn make_raw_object(format: ContentFormat, body: Bytes) -> RawObject {
    let rv = extract_object_rv(format, &body);
    RawObject::new(format, body).with_resource_version(rv)
}

/// Encodes non-default [`DeleteOptions`] as a request body (`meta/v1.DeleteOptions`),
/// returning `Ok(None)` when all fields are default.
pub(crate) fn encode_delete_options_body(
    opts: &DeleteOptions,
    format: ContentFormat,
) -> Result<Option<EncodedBody>, ClientError> {
    let has_any = opts.grace_period_seconds.is_some()
        || opts.preconditions.is_some()
        || opts.orphan_dependents.is_some()
        || opts.propagation_policy.is_some()
        || !opts.dry_run.is_empty()
        || opts
            .ignore_store_read_error_with_cluster_breaking_potential
            .is_some();
    if !has_any {
        return Ok(None);
    }
    let mut payload = opts.clone();
    if payload.type_meta.api_version.is_empty() {
        "v1".clone_into(&mut payload.type_meta.api_version);
    }
    if payload.type_meta.kind.is_empty() {
        "DeleteOptions".clone_into(&mut payload.type_meta.kind);
    }
    encode_kube_message(&payload, format).map(Some)
}

/// Extracts `(resource_version, initial_events_end)` from a watch `BOOKMARK`
/// object encoded in either JSON or `k8s\0` Protobuf.
pub(crate) fn decode_bookmark_metadata(
    format: ContentFormat,
    bytes: &[u8],
) -> Result<(String, bool), ClientError> {
    match format {
        ContentFormat::Json => {
            let opts = permissive_decode_options(bytes.len());
            let mut warnings = Vec::new();
            let partial: PartialObjectMetadata = decode_json(bytes, &opts, &mut warnings)
                .map_err(|e| ClientError::codec(format!("invalid JSON bookmark: {e}")))?;
            let initial_events_end =
                partial.metadata.annotation(INITIAL_EVENTS_END_ANNOTATION) == Some("true");
            Ok((partial.metadata.resource_version, initial_events_end))
        }
        ContentFormat::Protobuf => {
            let unknown = parse_unknown(bytes)
                .map_err(|e| ClientError::codec(format!("invalid protobuf bookmark: {e}")))?;
            extract_proto_bookmark_meta(unknown.raw)
        }
        ContentFormat::Cbor => Err(ClientError::codec("CBOR watch bookmarks are not supported")),
    }
}

/// Zero-`BTreeMap` protobuf bookmark parser: scans field 1 (`ObjectMeta`) for
/// tag 6 (`resourceVersion`) and tag 12 (`annotations`) without allocating an
/// entire `PartialObjectMetadata` or annotation map.
fn extract_proto_bookmark_meta(body: &[u8]) -> Result<(String, bool), ClientError> {
    let mut rv = "";
    let mut initial_events_end = false;
    let mut i = 0_usize;
    while i < body.len() {
        let (tag, val) = next_field(body, &mut i)
            .map_err(|e| ClientError::codec(format!("invalid protobuf bookmark body: {e}")))?;
        if tag != 1 {
            continue;
        }
        let WireVal::Bytes(meta_bytes) = val else {
            return Err(ClientError::codec(
                "invalid protobuf bookmark body: metadata is not length-delimited",
            ));
        };
        let mut j = 0_usize;
        while j < meta_bytes.len() {
            let (mtag, mval) = next_field(meta_bytes, &mut j).map_err(|e| {
                ClientError::codec(format!("invalid protobuf bookmark metadata: {e}"))
            })?;
            match mtag {
                6 => {
                    let WireVal::Bytes(b) = mval else {
                        return Err(ClientError::codec(
                            "invalid protobuf bookmark metadata: resourceVersion is not bytes",
                        ));
                    };
                    rv = core::str::from_utf8(b).map_err(|e| {
                        ClientError::codec(format!(
                            "invalid UTF-8 in bookmark resourceVersion: {e}"
                        ))
                    })?;
                }
                12 => {
                    let WireVal::Bytes(entry) = mval else {
                        return Err(ClientError::codec(
                            "invalid protobuf bookmark metadata: annotation entry is not bytes",
                        ));
                    };
                    let mut k = 0_usize;
                    let mut akey = "";
                    let mut aval = "";
                    while k < entry.len() {
                        let (etag, eval) = next_field(entry, &mut k).map_err(|e| {
                            ClientError::codec(format!(
                                "invalid protobuf bookmark annotation entry: {e}"
                            ))
                        })?;
                        match etag {
                            1 => {
                                let WireVal::Bytes(b) = eval else {
                                    return Err(ClientError::codec(
                                        "invalid protobuf bookmark annotation key: expected bytes",
                                    ));
                                };
                                akey = core::str::from_utf8(b).map_err(|e| {
                                    ClientError::codec(format!(
                                        "invalid UTF-8 in bookmark annotation key: {e}"
                                    ))
                                })?;
                            }
                            2 => {
                                let WireVal::Bytes(b) = eval else {
                                    return Err(ClientError::codec(
                                        "invalid protobuf bookmark annotation value: expected bytes",
                                    ));
                                };
                                aval = core::str::from_utf8(b).map_err(|e| {
                                    ClientError::codec(format!(
                                        "invalid UTF-8 in bookmark annotation value: {e}"
                                    ))
                                })?;
                            }
                            _ => {}
                        }
                    }
                    if akey == INITIAL_EVENTS_END_ANNOTATION {
                        initial_events_end = aval == "true";
                    }
                }
                _ => {}
            }
        }
    }
    Ok((rv.to_owned(), initial_events_end))
}

fn is_status_payload(format: ContentFormat, body: &[u8]) -> bool {
    match format {
        ContentFormat::Protobuf => parse_unknown(body).is_ok_and(|u| u.kind == "Status"),
        ContentFormat::Json => {
            let opts = permissive_decode_options(body.len());
            let mut warnings = Vec::new();
            decode_json::<PartialObjectMetadata>(body, &opts, &mut warnings)
                .is_ok_and(|p| p.type_meta.kind == "Status")
        }
        ContentFormat::Cbor => EncodedBody::new(format, Bytes::copy_from_slice(body))
            .decode_status()
            .is_ok_and(|s| s.type_meta.kind == "Status"),
    }
}

/// Best-effort extraction of `metadata.resourceVersion` from a single object.
pub(crate) fn extract_object_rv(format: ContentFormat, bytes: &[u8]) -> String {
    match format {
        ContentFormat::Protobuf => parse_unknown(bytes)
            .ok()
            .map(|u| extract_proto_body_rv_slice(u.raw).to_owned())
            .unwrap_or_default(),
        ContentFormat::Json => {
            let Some((rv_start, decoded_len)) =
                scan_json_item_rv_span(bytes, usize::from(MAX_DEPTH_LIMIT))
            else {
                return String::new();
            };
            if decoded_len == 0 {
                return String::new();
            }
            let mut rv = String::with_capacity(decoded_len);
            if decode_json_string(bytes, rv_start, &mut rv).is_err() {
                return String::new();
            }
            rv
        }
        ContentFormat::Cbor => String::new(),
    }
}

/// Fast zero-allocation scan for `ObjectMeta.resourceVersion` (field 1 -> field 6)
/// inside a bare Kubernetes protobuf object body.
fn extract_proto_body_rv_slice(body: &[u8]) -> &str {
    let mut i = 0_usize;
    while i < body.len() {
        let Ok((tag, val)) = next_field(body, &mut i) else {
            return "";
        };
        if tag == 1 {
            if let WireVal::Bytes(meta_bytes) = val {
                let mut j = 0_usize;
                while j < meta_bytes.len() {
                    let Ok((mtag, mval)) = next_field(meta_bytes, &mut j) else {
                        return "";
                    };
                    if mtag == 6 {
                        if let WireVal::Bytes(rv) = mval {
                            return core::str::from_utf8(rv).unwrap_or("");
                        }
                    }
                }
            }
            break;
        }
    }
    ""
}

fn permissive_decode_options(body_len: usize) -> DecodeOptions {
    let mut opts = DecodeOptions::with_validation(FieldValidation::Ignore);
    opts.max_len = opts.max_len.max(body_len);
    opts
}

#[cfg(test)]
mod tests {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::collections::VecDeque;

    use http_body::{Frame, SizeHint};

    use super::*;

    struct MockExactBody {
        chunks: VecDeque<Bytes>,
        exact: Option<u64>,
        polled: usize,
    }

    impl Body for MockExactBody {
        type Data = Bytes;
        type Error = &'static str;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.polled += 1;
            Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
        }

        fn size_hint(&self) -> SizeHint {
            match self.exact {
                Some(n) => SizeHint::with_exact(n),
                None => SizeHint::default(),
            }
        }
    }

    #[tokio::test]
    async fn read_body_bounded_exact_presizing_and_cap() {
        // Multi-chunk exact-size body: pre-allocates exact total length (zero slack).
        // 4 + 8 + 5 = 17 (not a power of 2 / geometric multiple of 12).
        let chunks = vec![
            Bytes::from_static(b"aaaa"),
            Bytes::from_static(b"bbbbbbbb"),
            Bytes::from_static(b"ccccc"),
        ];
        let total: usize = chunks.iter().map(Bytes::len).sum();
        let body = MockExactBody {
            chunks: VecDeque::from(chunks),
            exact: Some(u64::try_from(total).expect("len")),
            polled: 0,
        };
        let bytes = read_body_bounded_stream(body, 1024).await.expect("ok");
        assert_eq!(&bytes[..], b"aaaabbbbbbbbccccc");
        assert_eq!(bytes.len(), total);
        let reclaimed = bytes.try_into_mut().expect("unique Vec-backed Bytes");
        assert_eq!(reclaimed.capacity(), total);

        // Exact hint exceeding max_bytes fails immediately without polling chunks.
        let oversized = MockExactBody {
            chunks: VecDeque::from([Bytes::from_static(b"hello")]),
            exact: Some(2048),
            polled: 0,
        };
        let err = read_body_bounded_stream(oversized, 1024)
            .await
            .expect_err("must reject exact > max_bytes");
        assert!(err.to_string().contains("exceeded limit of 1024 bytes"));

        // Single-chunk body returns the original Bytes without copying.
        let single = Bytes::from_static(b"single-chunk");
        let single_ptr = single.as_ptr();
        let body = MockExactBody {
            chunks: VecDeque::from([single]),
            exact: Some(12),
            polled: 0,
        };
        let out = read_body_bounded_stream(body, 64).await.expect("ok");
        assert_eq!(out.as_ptr(), single_ptr);
    }

    #[test]
    fn extract_proto_bookmark_meta_rejects_malformed_annotation_wire_types() {
        // ObjectMeta (tag 1, wire 2) containing annotations entry (tag 12, wire 2):
        //   entry key = tag 1, wire 2 ("k8s.io/initial-events-end")
        //   entry value = tag 2, wire 0 (varint 1 — invalid, must be bytes)
        let mut entry = Vec::new();
        entry.push((1 << 3) | 2);
        let key = INITIAL_EVENTS_END_ANNOTATION.as_bytes();
        entry.push(u8::try_from(key.len()).expect("len"));
        entry.extend_from_slice(key);
        entry.push(2 << 3); // tag 2, wire type 0 (varint)
        entry.push(1);

        let mut meta = Vec::new();
        meta.push((12 << 3) | 2);
        meta.push(u8::try_from(entry.len()).expect("len"));
        meta.extend_from_slice(&entry);

        let mut body = Vec::new();
        body.push((1 << 3) | 2);
        body.push(u8::try_from(meta.len()).expect("len"));
        body.extend_from_slice(&meta);

        let err = extract_proto_bookmark_meta(&body)
            .expect_err("must reject varint wire type for annotation value");
        assert!(err.to_string().contains("annotation value"));

        // Also reject varint wire type for annotation key (tag 1, wire 0).
        let bad_key_entry = [1 << 3, 1];
        let bad_key_meta = [(12 << 3) | 2, 2, bad_key_entry[0], bad_key_entry[1]];
        let bad_key_body = [
            (1 << 3) | 2,
            4,
            bad_key_meta[0],
            bad_key_meta[1],
            bad_key_meta[2],
            bad_key_meta[3],
        ];
        let err = extract_proto_bookmark_meta(&bad_key_body)
            .expect_err("must reject varint wire type for annotation key");
        assert!(err.to_string().contains("annotation key"));
    }
}
