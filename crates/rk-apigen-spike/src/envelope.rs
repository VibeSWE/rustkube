//! `application/vnd.kubernetes.protobuf`: 4-byte `k8s\0` magic + `runtime.Unknown`.
//!
//! ```text
//! Unknown { typeMeta(1): runtime.TypeMeta{ apiVersion(1), kind(2) },
//!           raw(2): <object body>, contentEncoding(3): "", contentType(4): "" }
//! ```
//! Exactly what `protobuf.Serializer.Encode` writes via `Unknown.NestedMarshalTo`; the body
//! is written straight into the envelope (no intermediate buffer).

use crate::model::Object;
use crate::proto::{self, ProtoError, put_varint, read_varint, varint_len};

/// The 4-byte protobuf content-type prefix.
pub const MAGIC: [u8; 4] = *b"k8s\0";

/// `runtime.TypeMeta` / `runtime.Unknown` fields recovered from an envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    /// `typeMeta.apiVersion`.
    pub api_version: String,
    /// `typeMeta.kind`.
    pub kind: String,
    /// `contentEncoding`.
    pub content_encoding: String,
    /// `contentType`.
    pub content_type: String,
}

fn ld(n: usize) -> usize {
    varint_len(n as u64) + n
}

/// Encodes `obj` as `k8s\0` + `runtime.Unknown`, appending to `out`.
pub fn encode(obj: &dyn Object, out: &mut Vec<u8>) {
    let tm = obj.type_meta();
    let tm_len = 2 + ld(tm.api_version.len()) + ld(tm.kind.len());
    out.extend_from_slice(&MAGIC);
    out.push(0x0a);
    put_varint(out, tm_len as u64);
    out.push(0x0a);
    put_varint(out, tm.api_version.len() as u64);
    out.extend_from_slice(tm.api_version.as_bytes());
    out.push(0x12);
    put_varint(out, tm.kind.len() as u64);
    out.extend_from_slice(tm.kind.as_bytes());
    out.push(0x12);
    proto::put_nested(out, |out| proto::write_message(obj.as_message(), out));
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
}

fn take<'b>(b: &'b [u8], i: &mut usize) -> Result<&'b [u8], ProtoError> {
    let n = read_varint(b, i)? as usize;
    let end = i
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or(ProtoError::Truncated)?;
    let s = &b[*i..end];
    *i = end;
    Ok(s)
}

/// Splits an envelope into its metadata and the raw object body.
pub fn open(data: &[u8]) -> Result<(Envelope, &[u8]), ProtoError> {
    let b = data.strip_prefix(&MAGIC).ok_or(ProtoError::Magic)?;
    let mut env = Envelope::default();
    let mut raw: &[u8] = &[];
    let mut i = 0;
    while i < b.len() {
        let k = read_varint(b, &mut i)?;
        if k & 7 != 2 {
            return Err(ProtoError::WireType((k >> 3) as u32));
        }
        let v = take(b, &mut i)?;
        let s = || String::from_utf8_lossy(v).into_owned();
        match k >> 3 {
            1 => {
                let mut j = 0;
                while j < v.len() {
                    let k2 = read_varint(v, &mut j)?;
                    let f = take(v, &mut j)?;
                    match k2 >> 3 {
                        1 => env.api_version = String::from_utf8_lossy(f).into_owned(),
                        2 => env.kind = String::from_utf8_lossy(f).into_owned(),
                        _ => {}
                    }
                }
            }
            2 => raw = v,
            3 => env.content_encoding = s(),
            4 => env.content_type = s(),
            _ => {}
        }
    }
    if env.kind.is_empty() || env.api_version.is_empty() {
        return Err(ProtoError::MissingKind);
    }
    Ok((env, raw))
}

/// Decodes an envelope into `obj` (sets its `TypeMeta` from the envelope, like upstream).
pub fn decode(data: &[u8], obj: &mut dyn Object) -> Result<Envelope, ProtoError> {
    let (env, raw) = open(data)?;
    proto::decode(raw, obj.as_message_mut())?;
    let tm = obj.type_meta_mut();
    tm.api_version.clone_from(&env.api_version);
    tm.kind.clone_from(&env.kind);
    Ok(env)
}
