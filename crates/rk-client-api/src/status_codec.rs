//! Compact, zero-dependency wire codec for [`rk_api_meta::Status`] across
//! Kubernetes Protobuf (`k8s\0` + `runtime.Unknown`), JSON, and CBOR, plus a
//! tiny JSON `metadata.name` extractor for [`crate::mock::MockClient`].

use core::fmt::Write as _;

use rk_api_meta::{ListMeta, Status, StatusCause, StatusDetails, TypeMeta};

use crate::error::ClientError;
use crate::resource::{ContentFormat, EncodedBody};

const K8S_PROTO_MAGIC: [u8; 4] = *b"k8s\0";
/// RFC 8949 §3.4.6 self-described CBOR tag (`55799`, wire prefix `0xd9 0xd9 0xf7`),
/// matching upstream `k8s.io/apimachinery/pkg/runtime/serializer/cbor`.
const CBOR_SELF_DESCRIBED_TAG: u64 = 55_799;
const CBOR_SELF_DESCRIBED_PREFIX: [u8; 3] = [0xd9, 0xd9, 0xf7];
const MAX_NESTING_DEPTH: usize = 64;

#[cold]
#[inline(never)]
fn codec_err(context: &str, err: impl core::fmt::Display) -> ClientError {
    ClientError::codec(format!("{context}: {err}"))
}

/// Encodes a Kubernetes [`Status`] into the requested [`ContentFormat`].
pub(crate) fn encode_status(
    status: &Status,
    format: ContentFormat,
) -> Result<EncodedBody, ClientError> {
    let bytes = match format {
        ContentFormat::Protobuf => encode_status_proto(status)?,
        ContentFormat::Json => encode_status_json(status),
        ContentFormat::Cbor => encode_status_cbor(status)?,
    };
    Ok(EncodedBody::new(format, bytes))
}

/// Decodes a Kubernetes [`Status`] from an [`EncodedBody`].
pub(crate) fn decode_status(body: &EncodedBody) -> Result<Status, ClientError> {
    match body.format {
        ContentFormat::Protobuf => decode_status_proto(body.as_slice()),
        ContentFormat::Json => decode_status_json(body.as_slice()),
        ContentFormat::Cbor => decode_status_cbor(body.as_slice()),
    }
}

/// Best-effort extraction of top-level `metadata.name` from a JSON object payload.
#[cfg(any(test, feature = "testutil"))]
pub(crate) fn extract_json_metadata_name(input: &[u8]) -> Option<String> {
    let mut r = JsonReader::new(input);
    r.skip_ws();
    if !r.eat_byte(b'{') {
        return None;
    }
    r.skip_ws();
    if r.eat_byte(b'}') {
        return None;
    }
    loop {
        r.skip_ws();
        let key = r.read_string().ok()?;
        r.skip_ws();
        if !r.eat_byte(b':') {
            return None;
        }
        r.skip_ws();
        if key == "metadata" {
            return read_metadata_name_object(&mut r);
        }
        r.skip_value(0).ok()?;
        r.skip_ws();
        if r.eat_byte(b',') {
            continue;
        }
        return None;
    }
}

#[cfg(any(test, feature = "testutil"))]
fn read_metadata_name_object(r: &mut JsonReader<'_>) -> Option<String> {
    if !r.eat_byte(b'{') {
        return None;
    }
    r.skip_ws();
    if r.eat_byte(b'}') {
        return None;
    }
    loop {
        r.skip_ws();
        let key = r.read_string().ok()?;
        r.skip_ws();
        if !r.eat_byte(b':') {
            return None;
        }
        r.skip_ws();
        if key == "name" {
            if r.eat_null() {
                return None;
            }
            return r.read_string().ok().filter(|s| !s.is_empty());
        }
        r.skip_value(0).ok()?;
        r.skip_ws();
        if r.eat_byte(b',') {
            continue;
        }
        return None;
    }
}

// ============================================================================
// Protobuf (`k8s\0` + `runtime.Unknown` + `meta/v1.Status`)
// ============================================================================

const WT_VARINT: u32 = 0;
const WT_I64: u32 = 1;
const WT_LEN: u32 = 2;
const WT_SGROUP: u32 = 3;
const WT_EGROUP: u32 = 4;
const WT_I32: u32 = 5;

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        let [lo, ..] = v.to_le_bytes();
        out.push(lo | 0x80);
        v >>= 7;
    }
    let [lo, ..] = v.to_le_bytes();
    out.push(lo);
}

fn put_varint_i64(out: &mut Vec<u8>, v: i64) {
    put_varint(out, u64::from_ne_bytes(v.to_ne_bytes()));
}

fn put_len_delim(out: &mut Vec<u8>, tag_byte: u8, data: &[u8]) -> Result<(), ClientError> {
    let len = u64::try_from(data.len()).map_err(|e| codec_err("protobuf length exceeds u64", e))?;
    out.push(tag_byte);
    put_varint(out, len);
    out.extend_from_slice(data);
    Ok(())
}

fn put_str_if_non_empty(out: &mut Vec<u8>, tag_byte: u8, s: &str) -> Result<(), ClientError> {
    if !s.is_empty() {
        put_len_delim(out, tag_byte, s.as_bytes())?;
    }
    Ok(())
}

fn encode_list_meta_proto(meta: &ListMeta) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    put_str_if_non_empty(&mut buf, 0x0a, &meta.self_link)?;
    put_str_if_non_empty(&mut buf, 0x12, &meta.resource_version)?;
    put_str_if_non_empty(&mut buf, 0x1a, &meta.continue_)?;
    if let Some(rem) = meta.remaining_item_count {
        buf.push(0x20);
        put_varint_i64(&mut buf, rem);
    }
    Ok(buf)
}

fn encode_cause_proto(cause: &StatusCause) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    put_str_if_non_empty(&mut buf, 0x0a, &cause.reason)?;
    put_str_if_non_empty(&mut buf, 0x12, &cause.message)?;
    put_str_if_non_empty(&mut buf, 0x1a, &cause.field)?;
    Ok(buf)
}

fn encode_details_proto(details: &StatusDetails) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    put_str_if_non_empty(&mut buf, 0x0a, &details.name)?;
    put_str_if_non_empty(&mut buf, 0x12, &details.group)?;
    put_str_if_non_empty(&mut buf, 0x1a, &details.kind)?;
    for cause in &details.causes {
        let cb = encode_cause_proto(cause)?;
        put_len_delim(&mut buf, 0x22, &cb)?;
    }
    if details.retry_after_seconds != 0 {
        buf.push(0x28);
        put_varint_i64(&mut buf, i64::from(details.retry_after_seconds));
    }
    put_str_if_non_empty(&mut buf, 0x32, &details.uid)?;
    Ok(buf)
}

fn encode_status_proto(status: &Status) -> Result<Vec<u8>, ClientError> {
    let mut body = Vec::new();
    let meta_bytes = encode_list_meta_proto(&status.metadata)?;
    if !meta_bytes.is_empty() {
        put_len_delim(&mut body, 0x0a, &meta_bytes)?;
    }
    put_str_if_non_empty(&mut body, 0x12, &status.status)?;
    put_str_if_non_empty(&mut body, 0x1a, &status.message)?;
    put_str_if_non_empty(&mut body, 0x22, &status.reason)?;
    if let Some(details) = status.details.as_deref() {
        let db = encode_details_proto(details)?;
        put_len_delim(&mut body, 0x2a, &db)?;
    }
    if status.code != 0 {
        body.push(0x30);
        put_varint_i64(&mut body, i64::from(status.code));
    }

    let api_version = if status.type_meta.api_version.is_empty() {
        "v1"
    } else {
        status.type_meta.api_version.as_str()
    };
    let kind = if status.type_meta.kind.is_empty() {
        "Status"
    } else {
        status.type_meta.kind.as_str()
    };

    let mut tm = Vec::with_capacity(api_version.len() + kind.len() + 8);
    put_len_delim(&mut tm, 0x0a, api_version.as_bytes())?;
    put_len_delim(&mut tm, 0x12, kind.as_bytes())?;

    let mut out = Vec::with_capacity(4 + tm.len() + body.len() + 16);
    out.extend_from_slice(&K8S_PROTO_MAGIC);
    put_len_delim(&mut out, 0x0a, &tm)?;
    put_len_delim(&mut out, 0x12, &body)?;
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
    Ok(out)
}

fn pb_read_varint(b: &[u8], i: &mut usize) -> Result<u64, ClientError> {
    let mut v = 0u64;
    let mut shift = 0u32;
    while shift < 70 {
        let Some(&c) = b.get(*i) else {
            return Err(ClientError::codec("unexpected EOF reading protobuf varint"));
        };
        *i += 1;
        v |= u64::from(c & 0x7f) << shift.min(63);
        if c < 0x80 {
            return Ok(v);
        }
        shift += 7;
    }
    Err(ClientError::codec("protobuf varint overflow"))
}

fn pb_read_key(b: &[u8], i: &mut usize) -> Result<(u32, u32), ClientError> {
    let key = pb_read_varint(b, i)?;
    let wire_type = u32::try_from(key & 0x7).map_err(|e| codec_err("bad wire type", e))?;
    let field_num = u32::try_from(key >> 3).map_err(|e| codec_err("field tag overflow", e))?;
    if field_num == 0 {
        return Err(ClientError::codec("protobuf field tag 0 is invalid"));
    }
    Ok((field_num, wire_type))
}

fn pb_read_len<'a>(b: &'a [u8], i: &mut usize) -> Result<&'a [u8], ClientError> {
    let len_u64 = pb_read_varint(b, i)?;
    let len =
        usize::try_from(len_u64).map_err(|e| codec_err("protobuf length exceeds usize", e))?;
    let end = i
        .checked_add(len)
        .ok_or_else(|| ClientError::codec("protobuf slice offset overflow"))?;
    let Some(slice) = b.get(*i..end) else {
        return Err(ClientError::codec(
            "unexpected EOF in length-delimited field",
        ));
    };
    *i = end;
    Ok(slice)
}

fn pb_read_string(b: &[u8], i: &mut usize) -> Result<String, ClientError> {
    let bytes = pb_read_len(b, i)?;
    core::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| ClientError::codec(format!("invalid UTF-8 in protobuf string: {e}")))
}

fn pb_skip_field(b: &[u8], i: &mut usize, wt: u32, depth: usize) -> Result<(), ClientError> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(ClientError::codec("protobuf nesting depth exceeded"));
    }
    match wt {
        WT_VARINT => {
            let _ = pb_read_varint(b, i)?;
        }
        WT_I64 => {
            let end = i
                .checked_add(8)
                .ok_or_else(|| ClientError::codec("protobuf offset overflow"))?;
            if b.get(*i..end).is_none() {
                return Err(ClientError::codec("unexpected EOF skipping fixed64"));
            }
            *i = end;
        }
        WT_LEN => {
            let _ = pb_read_len(b, i)?;
        }
        WT_I32 => {
            let end = i
                .checked_add(4)
                .ok_or_else(|| ClientError::codec("protobuf offset overflow"))?;
            if b.get(*i..end).is_none() {
                return Err(ClientError::codec("unexpected EOF skipping fixed32"));
            }
            *i = end;
        }
        WT_SGROUP => {
            while *i < b.len() {
                let (_, inner_wt) = pb_read_key(b, i)?;
                if inner_wt == WT_EGROUP {
                    return Ok(());
                }
                pb_skip_field(b, i, inner_wt, depth + 1)?;
            }
            return Err(ClientError::codec("unterminated protobuf group"));
        }
        _ => return Err(ClientError::codec("unsupported protobuf wire type")),
    }
    Ok(())
}

fn pb_expect_wt(wt: u32, expected: u32) -> Result<(), ClientError> {
    if wt != expected {
        return Err(ClientError::codec("unexpected protobuf wire type"));
    }
    Ok(())
}

fn pb_varint_to_i32(v: u64) -> i32 {
    let [b0, b1, b2, b3, ..] = v.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

fn pb_varint_to_i64(v: u64) -> i64 {
    i64::from_ne_bytes(v.to_ne_bytes())
}

fn decode_type_meta_proto(b: &[u8]) -> Result<TypeMeta, ClientError> {
    let mut tm = TypeMeta::default();
    let mut i = 0;
    while i < b.len() {
        let (tag, wt) = pb_read_key(b, &mut i)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                tm.api_version = pb_read_string(b, &mut i)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                tm.kind = pb_read_string(b, &mut i)?;
            }
            _ => pb_skip_field(b, &mut i, wt, 0)?,
        }
    }
    Ok(tm)
}

fn decode_list_meta_proto(b: &[u8]) -> Result<ListMeta, ClientError> {
    let mut meta = ListMeta::default();
    let mut i = 0;
    while i < b.len() {
        let (tag, wt) = pb_read_key(b, &mut i)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                meta.self_link = pb_read_string(b, &mut i)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                meta.resource_version = pb_read_string(b, &mut i)?;
            }
            3 => {
                pb_expect_wt(wt, WT_LEN)?;
                meta.continue_ = pb_read_string(b, &mut i)?;
            }
            4 => {
                pb_expect_wt(wt, WT_VARINT)?;
                meta.remaining_item_count = Some(pb_varint_to_i64(pb_read_varint(b, &mut i)?));
            }
            _ => pb_skip_field(b, &mut i, wt, 0)?,
        }
    }
    Ok(meta)
}

fn decode_cause_proto(b: &[u8]) -> Result<StatusCause, ClientError> {
    let mut cause = StatusCause::default();
    let mut i = 0;
    while i < b.len() {
        let (tag, wt) = pb_read_key(b, &mut i)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                cause.reason = pb_read_string(b, &mut i)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                cause.message = pb_read_string(b, &mut i)?;
            }
            3 => {
                pb_expect_wt(wt, WT_LEN)?;
                cause.field = pb_read_string(b, &mut i)?;
            }
            _ => pb_skip_field(b, &mut i, wt, 0)?,
        }
    }
    Ok(cause)
}

fn decode_details_proto(b: &[u8]) -> Result<StatusDetails, ClientError> {
    let mut d = StatusDetails::default();
    let mut i = 0;
    while i < b.len() {
        let (tag, wt) = pb_read_key(b, &mut i)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                d.name = pb_read_string(b, &mut i)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                d.group = pb_read_string(b, &mut i)?;
            }
            3 => {
                pb_expect_wt(wt, WT_LEN)?;
                d.kind = pb_read_string(b, &mut i)?;
            }
            4 => {
                pb_expect_wt(wt, WT_LEN)?;
                let sub = pb_read_len(b, &mut i)?;
                d.causes.push(decode_cause_proto(sub)?);
            }
            5 => {
                pb_expect_wt(wt, WT_VARINT)?;
                d.retry_after_seconds = pb_varint_to_i32(pb_read_varint(b, &mut i)?);
            }
            6 => {
                pb_expect_wt(wt, WT_LEN)?;
                d.uid = pb_read_string(b, &mut i)?;
            }
            _ => pb_skip_field(b, &mut i, wt, 0)?,
        }
    }
    Ok(d)
}

fn decode_status_proto(input: &[u8]) -> Result<Status, ClientError> {
    let Some(envelope) = input.strip_prefix(&K8S_PROTO_MAGIC) else {
        return Err(ClientError::codec(
            "expected k8s\\0 protobuf envelope for Status",
        ));
    };
    let mut tm = TypeMeta::default();
    let mut raw: Option<&[u8]> = None;
    let mut i = 0;
    while i < envelope.len() {
        let (tag, wt) = pb_read_key(envelope, &mut i)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                tm = decode_type_meta_proto(pb_read_len(envelope, &mut i)?)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                raw = Some(pb_read_len(envelope, &mut i)?);
            }
            _ => pb_skip_field(envelope, &mut i, wt, 0)?,
        }
    }
    if !tm.kind.is_empty() && tm.kind != "Status" {
        return Err(ClientError::codec(format!(
            "expected Status protobuf envelope, got kind {:?}",
            tm.kind
        )));
    }
    let body = raw.unwrap_or(&[]);
    let mut status = Status {
        type_meta: TypeMeta {
            kind: if tm.kind.is_empty() {
                "Status".to_owned()
            } else {
                tm.kind
            },
            api_version: if tm.api_version.is_empty() {
                "v1".to_owned()
            } else {
                tm.api_version
            },
        },
        ..Status::default()
    };

    let mut j = 0;
    while j < body.len() {
        let (tag, wt) = pb_read_key(body, &mut j)?;
        match tag {
            1 => {
                pb_expect_wt(wt, WT_LEN)?;
                status.metadata = decode_list_meta_proto(pb_read_len(body, &mut j)?)?;
            }
            2 => {
                pb_expect_wt(wt, WT_LEN)?;
                status.status = pb_read_string(body, &mut j)?;
            }
            3 => {
                pb_expect_wt(wt, WT_LEN)?;
                status.message = pb_read_string(body, &mut j)?;
            }
            4 => {
                pb_expect_wt(wt, WT_LEN)?;
                status.reason = pb_read_string(body, &mut j)?;
            }
            5 => {
                pb_expect_wt(wt, WT_LEN)?;
                let d = decode_details_proto(pb_read_len(body, &mut j)?)?;
                status.details = Some(Box::new(d));
            }
            6 => {
                pb_expect_wt(wt, WT_VARINT)?;
                status.code = pb_varint_to_i32(pb_read_varint(body, &mut j)?);
            }
            _ => pb_skip_field(body, &mut j, wt, 0)?,
        }
    }
    Ok(status)
}

// ============================================================================
// JSON (`meta/v1.Status`)
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_str_field(out: &mut String, first: &mut bool, key: &str, val: &str) {
    if val.is_empty() {
        return;
    }
    if !*first {
        out.push(',');
    }
    *first = false;
    write_json_str(out, key);
    out.push(':');
    write_json_str(out, val);
}

fn encode_list_meta_json(out: &mut String, meta: &ListMeta) {
    out.push('{');
    let mut first = true;
    push_json_str_field(out, &mut first, "selfLink", &meta.self_link);
    push_json_str_field(out, &mut first, "resourceVersion", &meta.resource_version);
    push_json_str_field(out, &mut first, "continue", &meta.continue_);
    if let Some(rem) = meta.remaining_item_count {
        if !first {
            out.push(',');
        }
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(out, "\"remainingItemCount\":{rem}");
    }
    out.push('}');
}

fn encode_details_json(out: &mut String, d: &StatusDetails) {
    out.push('{');
    let mut first = true;
    push_json_str_field(out, &mut first, "name", &d.name);
    push_json_str_field(out, &mut first, "group", &d.group);
    push_json_str_field(out, &mut first, "kind", &d.kind);
    push_json_str_field(out, &mut first, "uid", &d.uid);
    if !d.causes.is_empty() {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str("\"causes\":[");
        for (idx, cause) in d.causes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('{');
            let mut cf = true;
            push_json_str_field(out, &mut cf, "reason", &cause.reason);
            push_json_str_field(out, &mut cf, "message", &cause.message);
            push_json_str_field(out, &mut cf, "field", &cause.field);
            out.push('}');
        }
        out.push(']');
    }
    if d.retry_after_seconds != 0 {
        if !first {
            out.push(',');
        }
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(out, "\"retryAfterSeconds\":{}", d.retry_after_seconds);
    }
    out.push('}');
}

fn encode_status_json(status: &Status) -> Vec<u8> {
    let mut out = String::with_capacity(128);
    out.push('{');
    let mut first = true;
    let kind = if status.type_meta.kind.is_empty() {
        "Status"
    } else {
        status.type_meta.kind.as_str()
    };
    let api_version = if status.type_meta.api_version.is_empty() {
        "v1"
    } else {
        status.type_meta.api_version.as_str()
    };
    push_json_str_field(&mut out, &mut first, "kind", kind);
    push_json_str_field(&mut out, &mut first, "apiVersion", api_version);
    if !first {
        out.push(',');
    }
    first = false;
    out.push_str("\"metadata\":");
    encode_list_meta_json(&mut out, &status.metadata);
    push_json_str_field(&mut out, &mut first, "status", &status.status);
    push_json_str_field(&mut out, &mut first, "message", &status.message);
    push_json_str_field(&mut out, &mut first, "reason", &status.reason);
    if let Some(d) = status.details.as_deref() {
        out.push_str(",\"details\":");
        encode_details_json(&mut out, d);
    }
    if status.code != 0 {
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(out, ",\"code\":{}", status.code);
    }
    out.push('}');
    out.into_bytes()
}

struct JsonReader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonReader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn eat_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn eat_null(&mut self) -> bool {
        if self.b.get(self.i..self.i.saturating_add(4)) == Some(b"null") {
            self.i += 4;
            true
        } else {
            false
        }
    }

    fn read_hex4(&mut self) -> Result<u16, ClientError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let Some(c) = self.next() else {
                return Err(ClientError::codec("unexpected EOF in \\u escape"));
            };
            let digit = match c {
                b'0'..=b'9' => u16::from(c - b'0'),
                b'a'..=b'f' => u16::from(c - b'a') + 10,
                b'A'..=b'F' => u16::from(c - b'A') + 10,
                _ => return Err(ClientError::codec("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn read_string(&mut self) -> Result<String, ClientError> {
        if !self.eat_byte(b'"') {
            return Err(ClientError::codec("expected JSON string"));
        }
        let mut out = String::new();
        while let Some(c) = self.next() {
            match c {
                b'"' => return Ok(out),
                b'\\' => self.read_escape(&mut out)?,
                0x00..=0x1f => return Err(ClientError::codec("unescaped control in JSON string")),
                b if b < 0x80 => out.push(char::from(b)),
                _ => {
                    let start = self.i - 1;
                    while self.peek().is_some_and(|x| x >= 0x80) {
                        self.i += 1;
                    }
                    let slice = self
                        .b
                        .get(start..self.i)
                        .ok_or_else(|| ClientError::codec("UTF-8 slice error"))?;
                    let text = core::str::from_utf8(slice)
                        .map_err(|e| codec_err("invalid UTF-8 in JSON string", e))?;
                    out.push_str(text);
                }
            }
        }
        Err(ClientError::codec("unterminated JSON string"))
    }

    fn read_escape(&mut self, out: &mut String) -> Result<(), ClientError> {
        let Some(esc) = self.next() else {
            return Err(ClientError::codec("unexpected EOF in JSON escape"));
        };
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.read_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if !(self.eat_byte(b'\\') && self.eat_byte(b'u')) {
                        return Err(ClientError::codec("missing low surrogate in JSON escape"));
                    }
                    let low = self.read_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(ClientError::codec("invalid low surrogate in JSON escape"));
                    }
                    let combined =
                        0x1_0000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                    let ch = char::from_u32(combined)
                        .ok_or_else(|| ClientError::codec("invalid Unicode scalar"))?;
                    out.push(ch);
                } else {
                    let ch = char::from_u32(u32::from(code))
                        .ok_or_else(|| ClientError::codec("invalid Unicode scalar"))?;
                    out.push(ch);
                }
            }
            _ => return Err(ClientError::codec("invalid JSON escape sequence")),
        }
        Ok(())
    }

    fn read_i64(&mut self) -> Result<i64, ClientError> {
        let start = self.i;
        let _ = self.eat_byte(b'-');
        let digits_start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i == digits_start {
            return Err(ClientError::codec("expected JSON integer"));
        }
        let slice = self
            .b
            .get(start..self.i)
            .ok_or_else(|| ClientError::codec("invalid JSON integer slice"))?;
        let text = core::str::from_utf8(slice).map_err(|e| codec_err("invalid JSON integer", e))?;
        text.parse::<i64>()
            .map_err(|e| codec_err("JSON integer out of range", e))
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ClientError> {
        if depth >= MAX_NESTING_DEPTH {
            return Err(ClientError::codec("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(c) = self.peek() else {
            return Err(ClientError::codec("unexpected EOF in JSON value"));
        };
        match c {
            b'"' => {
                let _ = self.read_string()?;
            }
            b'{' => self.skip_object(depth + 1)?,
            b'[' => self.skip_array(depth + 1)?,
            b't' => self.expect_literal(b"true")?,
            b'f' => self.expect_literal(b"false")?,
            b'n' => self.expect_literal(b"null")?,
            b'-' | b'0'..=b'9' => self.skip_number()?,
            _ => return Err(ClientError::codec("unexpected byte in JSON value")),
        }
        Ok(())
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ClientError> {
        let end = self.i.saturating_add(lit.len());
        if self.b.get(self.i..end) == Some(lit) {
            self.i = end;
            Ok(())
        } else {
            Err(ClientError::codec("invalid JSON literal"))
        }
    }

    fn skip_number(&mut self) -> Result<(), ClientError> {
        let _ = self.eat_byte(b'-');
        let digits_start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i == digits_start {
            return Err(ClientError::codec("invalid JSON number"));
        }
        if self.eat_byte(b'.') {
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        Ok(())
    }

    fn skip_object(&mut self, depth: usize) -> Result<(), ClientError> {
        self.i += 1; // '{'
        self.skip_ws();
        if self.eat_byte(b'}') {
            return Ok(());
        }
        loop {
            self.skip_ws();
            let _ = self.read_string()?;
            self.skip_ws();
            if !self.eat_byte(b':') {
                return Err(ClientError::codec("expected ':' in JSON object"));
            }
            self.skip_value(depth)?;
            self.skip_ws();
            if self.eat_byte(b',') {
                continue;
            }
            if self.eat_byte(b'}') {
                return Ok(());
            }
            return Err(ClientError::codec("expected ',' or '}' in JSON object"));
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), ClientError> {
        self.i += 1; // '['
        self.skip_ws();
        if self.eat_byte(b']') {
            return Ok(());
        }
        loop {
            self.skip_value(depth)?;
            self.skip_ws();
            if self.eat_byte(b',') {
                continue;
            }
            if self.eat_byte(b']') {
                return Ok(());
            }
            return Err(ClientError::codec("expected ',' or ']' in JSON array"));
        }
    }

    fn read_object(
        &mut self,
        mut on_field: impl FnMut(&str, &mut Self) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        self.skip_ws();
        if !self.eat_byte(b'{') {
            return Err(ClientError::codec("expected JSON object"));
        }
        self.skip_ws();
        if self.eat_byte(b'}') {
            return Ok(());
        }
        loop {
            self.skip_ws();
            let key = self.read_string()?;
            self.skip_ws();
            if !self.eat_byte(b':') {
                return Err(ClientError::codec("expected ':' in JSON object"));
            }
            self.skip_ws();
            on_field(&key, self)?;
            self.skip_ws();
            if self.eat_byte(b',') {
                continue;
            }
            if self.eat_byte(b'}') {
                return Ok(());
            }
            return Err(ClientError::codec("expected ',' or '}' in JSON object"));
        }
    }
}

fn read_opt_json_string(r: &mut JsonReader<'_>) -> Result<String, ClientError> {
    if r.eat_null() {
        Ok(String::new())
    } else {
        r.read_string()
    }
}

fn decode_list_meta_json(r: &mut JsonReader<'_>) -> Result<ListMeta, ClientError> {
    let mut meta = ListMeta::default();
    if r.eat_null() {
        return Ok(meta);
    }
    r.read_object(|key, r| match key {
        "selfLink" => {
            meta.self_link = read_opt_json_string(r)?;
            Ok(())
        }
        "resourceVersion" => {
            meta.resource_version = read_opt_json_string(r)?;
            Ok(())
        }
        "continue" => {
            meta.continue_ = read_opt_json_string(r)?;
            Ok(())
        }
        "remainingItemCount" => {
            if !r.eat_null() {
                meta.remaining_item_count = Some(r.read_i64()?);
            }
            Ok(())
        }
        _ => r.skip_value(0),
    })?;
    Ok(meta)
}

fn decode_cause_json(r: &mut JsonReader<'_>) -> Result<StatusCause, ClientError> {
    let mut cause = StatusCause::default();
    r.read_object(|key, r| match key {
        "reason" => {
            cause.reason = read_opt_json_string(r)?;
            Ok(())
        }
        "message" => {
            cause.message = read_opt_json_string(r)?;
            Ok(())
        }
        "field" => {
            cause.field = read_opt_json_string(r)?;
            Ok(())
        }
        _ => r.skip_value(0),
    })?;
    Ok(cause)
}

fn decode_causes_json(r: &mut JsonReader<'_>) -> Result<Vec<StatusCause>, ClientError> {
    if r.eat_null() {
        return Ok(Vec::new());
    }
    if !r.eat_byte(b'[') {
        return Err(ClientError::codec(
            "expected JSON array for StatusDetails.causes",
        ));
    }
    let mut out = Vec::new();
    r.skip_ws();
    if r.eat_byte(b']') {
        return Ok(out);
    }
    loop {
        r.skip_ws();
        out.push(decode_cause_json(r)?);
        r.skip_ws();
        if r.eat_byte(b',') {
            continue;
        }
        if r.eat_byte(b']') {
            return Ok(out);
        }
        return Err(ClientError::codec("expected ',' or ']' in causes array"));
    }
}

fn decode_details_json(r: &mut JsonReader<'_>) -> Result<Option<Box<StatusDetails>>, ClientError> {
    if r.eat_null() {
        return Ok(None);
    }
    let mut d = StatusDetails::default();
    r.read_object(|key, r| match key {
        "name" => {
            d.name = read_opt_json_string(r)?;
            Ok(())
        }
        "group" => {
            d.group = read_opt_json_string(r)?;
            Ok(())
        }
        "kind" => {
            d.kind = read_opt_json_string(r)?;
            Ok(())
        }
        "uid" => {
            d.uid = read_opt_json_string(r)?;
            Ok(())
        }
        "causes" => {
            d.causes = decode_causes_json(r)?;
            Ok(())
        }
        "retryAfterSeconds" => {
            if !r.eat_null() {
                let v = r.read_i64()?;
                d.retry_after_seconds = i32::try_from(v)
                    .map_err(|e| codec_err("retryAfterSeconds out of i32 range", e))?;
            }
            Ok(())
        }
        _ => r.skip_value(0),
    })?;
    Ok(Some(Box::new(d)))
}

fn decode_status_json(input: &[u8]) -> Result<Status, ClientError> {
    let mut r = JsonReader::new(input);
    let mut status = Status::default();
    r.read_object(|key, r| match key {
        "kind" => {
            status.type_meta.kind = read_opt_json_string(r)?;
            Ok(())
        }
        "apiVersion" => {
            status.type_meta.api_version = read_opt_json_string(r)?;
            Ok(())
        }
        "metadata" => {
            status.metadata = decode_list_meta_json(r)?;
            Ok(())
        }
        "status" => {
            status.status = read_opt_json_string(r)?;
            Ok(())
        }
        "message" => {
            status.message = read_opt_json_string(r)?;
            Ok(())
        }
        "reason" => {
            status.reason = read_opt_json_string(r)?;
            Ok(())
        }
        "details" => {
            status.details = decode_details_json(r)?;
            Ok(())
        }
        "code" => {
            if !r.eat_null() {
                let v = r.read_i64()?;
                status.code =
                    i32::try_from(v).map_err(|e| codec_err("Status.code out of i32 range", e))?;
            }
            Ok(())
        }
        _ => r.skip_value(0),
    })?;
    r.skip_ws();
    if r.i != r.b.len() {
        return Err(ClientError::codec("trailing bytes after JSON Status"));
    }
    if !status.type_meta.kind.is_empty() && status.type_meta.kind != "Status" {
        return Err(ClientError::codec(format!(
            "expected JSON kind \"Status\", got {:?}",
            status.type_meta.kind
        )));
    }
    Ok(status)
}

// ============================================================================
// CBOR (`meta/v1.Status`, RFC 8949 definite-length)
// ============================================================================

fn cbor_put_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val < 24 {
        let [lo, ..] = val.to_le_bytes();
        out.push(prefix | lo);
    } else if let Ok(v8) = u8::try_from(val) {
        out.push(prefix | 24);
        out.push(v8);
    } else if let Ok(v16) = u16::try_from(val) {
        out.push(prefix | 25);
        out.extend_from_slice(&v16.to_be_bytes());
    } else if let Ok(v32) = u32::try_from(val) {
        out.push(prefix | 26);
        out.extend_from_slice(&v32.to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_put_str(out: &mut Vec<u8>, s: &str) -> Result<(), ClientError> {
    let len = u64::try_from(s.len()).map_err(|e| codec_err("CBOR string too long", e))?;
    cbor_put_head(out, 3, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn cbor_put_i64(out: &mut Vec<u8>, v: i64) {
    if v >= 0 {
        cbor_put_head(out, 0, u64::from_ne_bytes(v.to_ne_bytes()));
    } else {
        // CBOR negative int encodes (-1 - v) as unsigned.
        let mag = u64::from_ne_bytes((-1i64 - v).to_ne_bytes());
        cbor_put_head(out, 1, mag);
    }
}

fn encode_list_meta_cbor(out: &mut Vec<u8>, meta: &ListMeta) -> Result<(), ClientError> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::with_capacity(4);
    for (k, s) in [
        ("selfLink", meta.self_link.as_str()),
        ("resourceVersion", meta.resource_version.as_str()),
        ("continue", meta.continue_.as_str()),
    ] {
        if !s.is_empty() {
            let mut v = Vec::new();
            cbor_put_str(&mut v, s)?;
            entries.push((k, v));
        }
    }
    if let Some(rem) = meta.remaining_item_count {
        let mut v = Vec::new();
        cbor_put_i64(&mut v, rem);
        entries.push(("remainingItemCount", v));
    }
    let count = u64::try_from(entries.len()).map_err(|e| codec_err("CBOR map overflow", e))?;
    cbor_put_head(out, 5, count);
    for (k, val) in entries {
        cbor_put_str(out, k)?;
        out.extend_from_slice(&val);
    }
    Ok(())
}

fn encode_cause_cbor(out: &mut Vec<u8>, cause: &StatusCause) -> Result<(), ClientError> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::with_capacity(3);
    for (k, s) in [
        ("reason", cause.reason.as_str()),
        ("message", cause.message.as_str()),
        ("field", cause.field.as_str()),
    ] {
        if !s.is_empty() {
            let mut v = Vec::new();
            cbor_put_str(&mut v, s)?;
            entries.push((k, v));
        }
    }
    let count = u64::try_from(entries.len()).map_err(|e| codec_err("CBOR map overflow", e))?;
    cbor_put_head(out, 5, count);
    for (k, val) in entries {
        cbor_put_str(out, k)?;
        out.extend_from_slice(&val);
    }
    Ok(())
}

fn encode_status_cbor(status: &Status) -> Result<Vec<u8>, ClientError> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::with_capacity(8);
    let kind = if status.type_meta.kind.is_empty() {
        "Status"
    } else {
        status.type_meta.kind.as_str()
    };
    let api_version = if status.type_meta.api_version.is_empty() {
        "v1"
    } else {
        status.type_meta.api_version.as_str()
    };
    let mut v = Vec::new();
    cbor_put_str(&mut v, kind)?;
    entries.push(("kind", v));

    let mut v = Vec::new();
    cbor_put_str(&mut v, api_version)?;
    entries.push(("apiVersion", v));

    let mut mv = Vec::new();
    encode_list_meta_cbor(&mut mv, &status.metadata)?;
    entries.push(("metadata", mv));

    if !status.status.is_empty() {
        let mut v = Vec::new();
        cbor_put_str(&mut v, &status.status)?;
        entries.push(("status", v));
    }
    if !status.message.is_empty() {
        let mut v = Vec::new();
        cbor_put_str(&mut v, &status.message)?;
        entries.push(("message", v));
    }
    if !status.reason.is_empty() {
        let mut v = Vec::new();
        cbor_put_str(&mut v, &status.reason)?;
        entries.push(("reason", v));
    }
    if let Some(d) = status.details.as_deref() {
        let mut dv = Vec::new();
        encode_details_cbor(&mut dv, d)?;
        entries.push(("details", dv));
    }
    if status.code != 0 {
        let mut v = Vec::new();
        cbor_put_i64(&mut v, i64::from(status.code));
        entries.push(("code", v));
    }

    let mut out = Vec::new();
    // Self-described CBOR tag 55799 (0xd9 0xd9 0xf7) per RFC 8949 §3.4.6 / Kubernetes CBOR.
    cbor_put_head(&mut out, 6, CBOR_SELF_DESCRIBED_TAG);
    let count = u64::try_from(entries.len()).map_err(|e| codec_err("CBOR map overflow", e))?;
    cbor_put_head(&mut out, 5, count);
    for (k, val) in entries {
        cbor_put_str(&mut out, k)?;
        out.extend_from_slice(&val);
    }
    Ok(out)
}

fn encode_details_cbor(out: &mut Vec<u8>, d: &StatusDetails) -> Result<(), ClientError> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::with_capacity(6);
    for (k, s) in [
        ("name", d.name.as_str()),
        ("group", d.group.as_str()),
        ("kind", d.kind.as_str()),
        ("uid", d.uid.as_str()),
    ] {
        if !s.is_empty() {
            let mut v = Vec::new();
            cbor_put_str(&mut v, s)?;
            entries.push((k, v));
        }
    }
    if !d.causes.is_empty() {
        let mut cv = Vec::new();
        let len = u64::try_from(d.causes.len()).map_err(|e| codec_err("CBOR array overflow", e))?;
        cbor_put_head(&mut cv, 4, len);
        for cause in &d.causes {
            encode_cause_cbor(&mut cv, cause)?;
        }
        entries.push(("causes", cv));
    }
    if d.retry_after_seconds != 0 {
        let mut v = Vec::new();
        cbor_put_i64(&mut v, i64::from(d.retry_after_seconds));
        entries.push(("retryAfterSeconds", v));
    }
    let count = u64::try_from(entries.len()).map_err(|e| codec_err("CBOR map overflow", e))?;
    cbor_put_head(out, 5, count);
    for (k, val) in entries {
        cbor_put_str(out, k)?;
        out.extend_from_slice(&val);
    }
    Ok(())
}

/// Decodes a Kubernetes CBOR [`Status`] via [`rk_api_meta::RawExtension`]'s
/// bounded RFC 8949 CBOR-to-JSON transcoder (handling tag `55799`, byte-string
/// and text-string keys/values, tags `21`–`23`, and definite/indefinite lengths).
fn decode_status_cbor(input: &[u8]) -> Result<Status, ClientError> {
    if input.is_empty() {
        return Err(ClientError::codec("empty CBOR Status payload"));
    }
    let tagged = if input.starts_with(&CBOR_SELF_DESCRIBED_PREFIX) {
        input.to_vec()
    } else {
        let mut buf = Vec::with_capacity(CBOR_SELF_DESCRIBED_PREFIX.len() + input.len());
        buf.extend_from_slice(&CBOR_SELF_DESCRIBED_PREFIX);
        buf.extend_from_slice(input);
        buf
    };
    let mut json = Vec::with_capacity(input.len());
    rk_api_meta::RawExtension::new(tagged)
        .write_json(&mut json)
        .map_err(|e| codec_err("invalid CBOR Status", e))?;
    decode_status_json(&json)
}
