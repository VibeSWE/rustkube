//! Table-driven protobuf codec producing gogo-protobuf (`generated.pb.go`) bytes.
//!
//! Kubernetes' generated marshalers are proto2 with `nullable=false`: every non-pointer
//! scalar and embedded struct is **always** emitted (even `""`/`0`/`{}`), pointers only when
//! non-nil, repeated scalars unpacked, map entries sorted by key with both key and value
//! present, and fields in ascending tag order. Unknown fields are skipped on decode.
//!
//! Encoding is a single forward pass with no scratch state: each nested message is written
//! behind a one-byte length placeholder that is widened in place when the body turns out to
//! be >= 128 bytes ([`put_nested`]). gogo sizes the whole tree first instead; an earlier
//! two-pass variant of this encoder (size pass into a pre-order `Vec<u32>`, then write) was
//! ~2x slower on live Pods because it walks every field through the type-erased accessors
//! twice, while the in-place widening only memmoves bodies of >= 128 bytes.

use std::fmt;

use crate::json::de_push_lossy;
use crate::model::{FieldMut, FieldRef, FieldsV1, IntOrString, Message, Quantity, Time};

/// Protobuf decode failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Input ended inside a field.
    Truncated,
    /// Varint longer than 10 bytes.
    VarintOverflow,
    /// Wire type does not match the field (gogo: "proto: wrong wireType").
    WireType(u32),
    /// Field number 0 or unsupported wire type.
    IllegalTag,
    /// `Quantity` string rejected by `ParseQuantity`.
    BadQuantity,
    /// Nesting deeper than the schema allows.
    TooDeep,
    /// Missing `k8s\0` magic.
    Magic,
    /// Envelope (after optional GVK defaulting) without `kind`.
    MissingKind,
    /// Envelope (after optional GVK defaulting) without a version in `apiVersion`.
    MissingVersion,
    /// `k8s\0` magic with nothing after it (upstream: "empty body").
    EmptyBody,
    /// Length prefix does not fit `usize` (only reachable on 32-bit targets).
    Length,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proto: {self:?}")
    }
}

impl std::error::Error for ProtoError {}

const WT_VARINT: u32 = 0;
const WT_I64: u32 = 1;
pub(crate) const WT_LEN: u32 = 2;
const WT_SGROUP: u32 = 3;
const WT_EGROUP: u32 = 4;
const WT_I32: u32 = 5;
const MAX_DEPTH: usize = 64;

/// Bytes needed to varint-encode `v`.
#[inline]
pub fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// Appends `v` as a varint.
#[inline]
pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn len_delim(n: usize) -> usize {
    varint_len(n as u64) + n
}

#[inline]
fn key(tag: u16, wt: u32) -> u64 {
    (u64::from(tag) << 3) | u64::from(wt)
}

/// `metav1.Time.ProtoTime()` deliberately leaves `Nanos` at 0 ("our JSON only handled
/// seconds"), so a non-zero time is always `{seconds, nanos: 0}` on the wire.
fn time_len(t: &Time) -> usize {
    if t.is_zero() {
        0
    } else {
        3 + varint_len(t.secs as u64)
    }
}

fn qty_len(q: &Quantity) -> usize {
    1 + len_delim(q.as_str().len())
}

fn intstr_len(x: &IntOrString) -> usize {
    3 + varint_len(x.type_ as u64)
        + varint_len(i64::from(x.int_val) as u64)
        + len_delim(x.str_val.len())
}

fn fields_len(f: &FieldsV1) -> usize {
    f.raw.as_ref().map_or(0, |r| 1 + len_delim(r.len()))
}

#[inline]
fn put_bytes(out: &mut Vec<u8>, k: u64, b: &[u8]) {
    put_varint(out, k);
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn put_time(out: &mut Vec<u8>, t: &Time) {
    if !t.is_zero() {
        out.push(0x08);
        put_varint(out, t.secs as u64);
        out.extend_from_slice(&[0x10, 0x00]);
    }
}

fn put_qty(out: &mut Vec<u8>, q: &Quantity) {
    put_bytes(out, 0x0a, q.as_str().as_bytes());
}

/// Writes a length-delimited body produced by `body`: one placeholder length byte, the body,
/// then (only when the body is >= 128 bytes) the prefix is widened in place by shifting the
/// body right. The result is gogo's minimal varint length, byte for byte.
#[inline]
pub fn put_nested(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.push(0);
    body(out);
    let n = out.len() - at - 1;
    if n < 0x80 {
        out[at] = n as u8;
        return;
    }
    let w = varint_len(n as u64);
    out.resize(out.len() + w - 1, 0);
    out.copy_within(at + 1..at + 1 + n, at + w);
    let mut v = n as u64;
    let mut j = at;
    while v >= 0x80 {
        out[j] = v as u8 | 0x80;
        v >>= 7;
        j += 1;
    }
    out[j] = v as u8;
}

/// Writes `msg`'s body (fields in ascending tag order) to `out` in a single pass.
pub fn write_message(msg: &dyn Message, out: &mut Vec<u8>) {
    let schema = msg.schema();
    for &fi in schema.proto_order {
        let fd = &schema.fields[fi as usize];
        let (kv, kl) = (key(fd.tag, WT_VARINT), key(fd.tag, WT_LEN));
        match msg.field(fi as usize) {
            FieldRef::Str(s) | FieldRef::OptStr(Some(s)) => put_bytes(out, kl, s.as_bytes()),
            FieldRef::Bool(b) | FieldRef::OptBool(Some(b)) => {
                put_varint(out, kv);
                out.push(u8::from(b));
            }
            FieldRef::I32(x) | FieldRef::OptI32(Some(x)) => {
                put_varint(out, kv);
                put_varint(out, i64::from(x) as u64);
            }
            FieldRef::I64(x) | FieldRef::OptI64(Some(x)) => {
                put_varint(out, kv);
                put_varint(out, x as u64);
            }
            FieldRef::Time(t) | FieldRef::OptTime(Some(t)) => {
                put_varint(out, kl);
                put_varint(out, time_len(t) as u64);
                put_time(out, t);
            }
            FieldRef::Qty(q) | FieldRef::OptQty(Some(q)) => {
                put_varint(out, kl);
                put_varint(out, qty_len(q) as u64);
                put_qty(out, q);
            }
            FieldRef::IntStr(x) | FieldRef::OptIntStr(Some(x)) => {
                put_varint(out, kl);
                put_varint(out, intstr_len(x) as u64);
                out.push(0x08);
                put_varint(out, x.type_ as u64);
                out.push(0x10);
                put_varint(out, i64::from(x.int_val) as u64);
                put_bytes(out, 0x1a, x.str_val.as_bytes());
            }
            FieldRef::OptFields(Some(f)) => {
                put_varint(out, kl);
                put_varint(out, fields_len(f) as u64);
                if let Some(raw) = &f.raw {
                    put_bytes(out, 0x0a, raw);
                }
            }
            FieldRef::Msg(m) | FieldRef::OptMsg(Some(m)) => {
                put_varint(out, kl);
                put_nested(out, |out| write_message(m, out));
            }
            FieldRef::StrList(Some(v)) => v.iter().for_each(|s| put_bytes(out, kl, s.as_bytes())),
            FieldRef::I32List(Some(v)) => v.iter().for_each(|&x| {
                put_varint(out, kv);
                put_varint(out, i64::from(x) as u64);
            }),
            FieldRef::I64List(Some(v)) => v.iter().for_each(|&x| {
                put_varint(out, kv);
                put_varint(out, x as u64);
            }),
            FieldRef::MsgList(Some(seq)) => {
                for i in 0..seq.len() {
                    put_varint(out, kl);
                    put_nested(out, |out| write_message(seq.at(i), out));
                }
            }
            FieldRef::StrMap(Some(m)) => {
                for (k, v) in m {
                    put_varint(out, kl);
                    put_varint(out, (2 + len_delim(k.len()) + len_delim(v.len())) as u64);
                    put_bytes(out, 0x0a, k.as_bytes());
                    put_bytes(out, 0x12, v.as_bytes());
                }
            }
            FieldRef::QtyMap(Some(m)) => {
                for (k, v) in m {
                    put_varint(out, kl);
                    put_varint(out, (2 + len_delim(k.len()) + len_delim(qty_len(v))) as u64);
                    put_bytes(out, 0x0a, k.as_bytes());
                    put_varint(out, 0x12);
                    put_varint(out, qty_len(v) as u64);
                    put_qty(out, v);
                }
            }
            _ => {}
        }
    }
}

/// Encodes `msg` (no envelope), appending to `out`.
pub fn encode(msg: &dyn Message, out: &mut Vec<u8>) {
    write_message(msg, out);
}

/// Reads a varint at `*i`, exactly like the generated `generated.pb.go` unmarshalers:
/// at most 10 bytes (`shift >= 64` is `ErrIntOverflowGenerated`), and bits of the 10th byte
/// beyond bit 63 are silently dropped. k8s.io/api v0.37.3's generated code has no
/// `protowire`-style "10th byte must be 0 or 1" check, so `ff ff ff ff ff ff ff ff ff 02`
/// decodes to `i64::MAX` upstream; the oracle fixture `crafted-varint-overflow` locks this in.
#[inline]
pub fn read_varint(b: &[u8], i: &mut usize) -> Result<u64, ProtoError> {
    let mut v = 0u64;
    for shift in (0..70).step_by(7) {
        let c = *b.get(*i).ok_or(ProtoError::Truncated)?;
        *i += 1;
        v |= u64::from(c & 0x7f) << shift.min(63);
        if c < 0x80 {
            return Ok(v);
        }
    }
    Err(ProtoError::VarintOverflow)
}

/// Reads a length-delimited value at `*i` (length checked without truncation).
pub(crate) fn read_len<'b>(b: &'b [u8], i: &mut usize) -> Result<&'b [u8], ProtoError> {
    let Ok(n) = usize::try_from(read_varint(b, i)?) else {
        return Err(ProtoError::Length);
    };
    let end = i
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or(ProtoError::Truncated)?;
    let s = &b[*i..end];
    *i = end;
    Ok(s)
}

/// Skips one field of wire type `wt` (gogo `skipGenerated`).
pub(crate) fn skip_field(b: &[u8], i: &mut usize, wt: u32, depth: usize) -> Result<(), ProtoError> {
    match wt {
        WT_VARINT => {
            read_varint(b, i)?;
        }
        WT_I64 => {
            *i = i
                .checked_add(8)
                .filter(|&e| e <= b.len())
                .ok_or(ProtoError::Truncated)?;
        }
        WT_LEN => {
            read_len(b, i)?;
        }
        WT_I32 => {
            *i = i
                .checked_add(4)
                .filter(|&e| e <= b.len())
                .ok_or(ProtoError::Truncated)?;
        }
        WT_SGROUP => loop {
            if depth > MAX_DEPTH {
                return Err(ProtoError::TooDeep);
            }
            let k = read_varint(b, i)?;
            match (k & 7) as u32 {
                WT_EGROUP => return Ok(()),
                w => skip_field(b, i, w, depth + 1)?,
            }
        },
        _ => return Err(ProtoError::IllegalTag),
    }
    Ok(())
}

fn string(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    de_push_lossy(&mut s, b);
    s
}

pub(crate) fn expect(wt: u32, want: u32, tag: u32) -> Result<(), ProtoError> {
    if wt == want {
        Ok(())
    } else {
        Err(ProtoError::WireType(tag))
    }
}

/// Iterates `(tag, wire type)` pairs of a message body, calling `f` with the cursor
/// positioned at the field value. Like gogo, the field number is `int32(key >> 3)` and must
/// be positive (so `0` and keys whose low 32 bits are negative are illegal).
pub(crate) fn fields(
    b: &[u8],
    mut f: impl FnMut(u32, u32, &mut usize) -> Result<(), ProtoError>,
) -> Result<(), ProtoError> {
    let mut i = 0;
    while i < b.len() {
        let k = read_varint(b, &mut i)?;
        let (tag, wt) = ((k >> 3) as u32 as i32, (k & 7) as u32);
        if tag <= 0 {
            return Err(ProtoError::IllegalTag);
        }
        f(tag as u32, wt, &mut i)?;
    }
    Ok(())
}

/// `metav1.Time.Unmarshal`: `time.Unix(p.Seconds, 0)` — upstream discards `nanos` on
/// decode too, so a zero instant plus nanoseconds still decodes to the zero time.
fn time(b: &[u8]) -> Result<Time, ProtoError> {
    if b.is_empty() {
        return Ok(Time::ZERO);
    }
    let mut secs = 0i64;
    fields(b, |tag, wt, i| match tag {
        1 => {
            expect(wt, WT_VARINT, tag)?;
            secs = read_varint(b, i)? as i64;
            Ok(())
        }
        2 => {
            expect(wt, WT_VARINT, tag)?;
            read_varint(b, i).map(drop)
        }
        _ => skip_field(b, i, wt, 0),
    })?;
    Ok(Time { secs, nanos: 0 })
}

/// `Quantity.Unmarshal` into `q`: each `string` field (1) is `ParseQuantity`d verbatim (no
/// trimming, unlike `UnmarshalJSON`) and replaces `q`; a message without it (including an
/// empty one) leaves `q` untouched, so a fresh value stays the zero quantity `"0"`.
fn quantity_into(b: &[u8], q: &mut Quantity) -> Result<(), ProtoError> {
    fields(b, |tag, wt, i| match tag {
        1 => {
            expect(wt, WT_LEN, tag)?;
            let Ok(parsed) = Quantity::parse_bytes(read_len(b, i)?) else {
                return Err(ProtoError::BadQuantity);
            };
            *q = parsed;
            Ok(())
        }
        _ => skip_field(b, i, wt, 0),
    })
}

fn quantity(b: &[u8]) -> Result<Quantity, ProtoError> {
    let mut q = Quantity::default();
    quantity_into(b, &mut q)?;
    Ok(q)
}

fn int_or_string(b: &[u8], x: &mut IntOrString) -> Result<(), ProtoError> {
    fields(b, |tag, wt, i| {
        match tag {
            1 => {
                expect(wt, WT_VARINT, tag)?;
                x.type_ = read_varint(b, i)? as i64;
            }
            2 => {
                expect(wt, WT_VARINT, tag)?;
                x.int_val = read_varint(b, i)? as i32;
            }
            3 => {
                expect(wt, WT_LEN, tag)?;
                x.str_val = string(read_len(b, i)?);
            }
            _ => skip_field(b, i, wt, 0)?,
        }
        Ok(())
    })
}

fn map_entry<V: Default>(
    b: &[u8],
    mut val: impl FnMut(&[u8]) -> Result<V, ProtoError>,
) -> Result<(String, V), ProtoError> {
    let (mut k, mut v) = (String::new(), V::default());
    fields(b, |tag, wt, i| {
        match tag {
            1 => {
                expect(wt, WT_LEN, tag)?;
                k = string(read_len(b, i)?);
            }
            2 => {
                expect(wt, WT_LEN, tag)?;
                v = val(read_len(b, i)?)?;
            }
            _ => skip_field(b, i, wt, 0)?,
        }
        Ok(())
    })?;
    Ok((k, v))
}

fn varints(
    b: &[u8],
    i: &mut usize,
    wt: u32,
    tag: u32,
    mut push: impl FnMut(u64),
) -> Result<(), ProtoError> {
    match wt {
        WT_VARINT => push(read_varint(b, i)?),
        WT_LEN => {
            let packed = read_len(b, i)?;
            let mut j = 0;
            while j < packed.len() {
                push(read_varint(packed, &mut j)?);
            }
        }
        _ => return Err(ProtoError::WireType(tag)),
    }
    Ok(())
}

/// Decodes a protobuf body into `msg` (merging, like gogo `Unmarshal`).
pub fn decode(b: &[u8], msg: &mut dyn Message) -> Result<(), ProtoError> {
    decode_at(b, msg, 0)
}

fn decode_at(b: &[u8], msg: &mut dyn Message, depth: usize) -> Result<(), ProtoError> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::TooDeep);
    }
    let schema = msg.schema();
    fields(b, |tag, wt, i| {
        let Some(fi) = schema.field_for_tag(tag) else {
            return skip_field(b, i, wt, 0);
        };
        match msg.field_mut(fi) {
            FieldMut::Str(s) => {
                expect(wt, WT_LEN, tag)?;
                *s = string(read_len(b, i)?);
            }
            FieldMut::OptStr(s) => {
                expect(wt, WT_LEN, tag)?;
                *s = Some(string(read_len(b, i)?));
            }
            FieldMut::Bool(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = read_varint(b, i)? != 0;
            }
            FieldMut::OptBool(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = Some(read_varint(b, i)? != 0);
            }
            FieldMut::I32(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = read_varint(b, i)? as i32;
            }
            FieldMut::OptI32(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = Some(read_varint(b, i)? as i32);
            }
            FieldMut::I64(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = read_varint(b, i)? as i64;
            }
            FieldMut::OptI64(x) => {
                expect(wt, WT_VARINT, tag)?;
                *x = Some(read_varint(b, i)? as i64);
            }
            FieldMut::Time(t) => {
                expect(wt, WT_LEN, tag)?;
                *t = time(read_len(b, i)?)?;
            }
            FieldMut::OptTime(t) => {
                expect(wt, WT_LEN, tag)?;
                *t = Some(time(read_len(b, i)?)?);
            }
            FieldMut::Qty(q) => {
                expect(wt, WT_LEN, tag)?;
                quantity_into(read_len(b, i)?, q)?;
            }
            FieldMut::OptQty(q) => {
                expect(wt, WT_LEN, tag)?;
                quantity_into(read_len(b, i)?, q.get_or_insert_with(Quantity::default))?;
            }
            FieldMut::IntStr(x) => {
                expect(wt, WT_LEN, tag)?;
                int_or_string(read_len(b, i)?, x)?;
            }
            FieldMut::OptIntStr(x) => {
                expect(wt, WT_LEN, tag)?;
                int_or_string(read_len(b, i)?, x.get_or_insert_with(IntOrString::default))?;
            }
            FieldMut::OptFields(x) => {
                expect(wt, WT_LEN, tag)?;
                let body = read_len(b, i)?;
                let f = x.get_or_insert_with(FieldsV1::default);
                fields(body, |t, w, j| match t {
                    1 => {
                        expect(w, WT_LEN, t)?;
                        let raw = f.raw.get_or_insert_with(Vec::new);
                        raw.clear();
                        raw.extend_from_slice(read_len(body, j)?);
                        Ok(())
                    }
                    _ => skip_field(body, j, w, 0),
                })?;
            }
            FieldMut::Msg(m) => {
                expect(wt, WT_LEN, tag)?;
                decode_at(read_len(b, i)?, m, depth + 1)?;
            }
            FieldMut::OptMsg(m) => {
                expect(wt, WT_LEN, tag)?;
                decode_at(read_len(b, i)?, m.get_or_insert(), depth + 1)?;
            }
            FieldMut::StrList(mut s) => {
                expect(wt, WT_LEN, tag)?;
                s.get().push(string(read_len(b, i)?));
            }
            FieldMut::I32List(mut s) => varints(b, i, wt, tag, |v| s.get().push(v as i32))?,
            FieldMut::I64List(mut s) => varints(b, i, wt, tag, |v| s.get().push(v as i64))?,
            FieldMut::MsgList(l) => {
                expect(wt, WT_LEN, tag)?;
                let body = read_len(b, i)?;
                let n = l.len();
                decode_at(body, l.elem(n), depth + 1)?;
            }
            FieldMut::StrMap(mut s) => {
                expect(wt, WT_LEN, tag)?;
                let (k, v) = map_entry(read_len(b, i)?, |v| Ok(string(v)))?;
                s.get().insert(k, v);
            }
            FieldMut::QtyMap(mut s) => {
                expect(wt, WT_LEN, tag)?;
                let (k, v) = map_entry(read_len(b, i)?, quantity)?;
                s.get().insert(k, v);
            }
            FieldMut::Absent => return Err(ProtoError::IllegalTag),
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u64::from(u32::MAX),
            (-1i64) as u64,
            u64::MAX,
        ] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(out.len(), varint_len(v), "{v}");
            let mut i = 0;
            assert_eq!(read_varint(&out, &mut i).unwrap(), v);
            assert_eq!(i, out.len());
        }
        assert_eq!(
            read_varint(&[0xff; 11], &mut 0),
            Err(ProtoError::VarintOverflow)
        );
    }
}
