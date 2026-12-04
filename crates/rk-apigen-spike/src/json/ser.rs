//! Table-driven JSON encoder producing Go `encoding/json` bytes (k8s wire JSON).
//!
//! Rules reproduced: struct declaration order, `omitempty` / `omitzero`, inline structs,
//! `null` for nil pointers/slices/maps without `omitempty`, sorted map keys, `metav1.Time`
//! (`null` when zero, RFC 3339 seconds), `Quantity` / `IntOrString` custom marshalers,
//! `FieldsV1` compaction, and Go's HTML-safe string escaping (`\u003c`, `\u0026`, `\u2028`,
//! `\b`/`\f` since Go 1.22, lowercase `\u00XX` for other control bytes).

use std::collections::BTreeMap;

use super::scan::{find_escape, is_ws, skip_value, skip_ws};
use super::{EncodeError, itoa_i64};
use crate::model::{FieldRef, IntOrString, Message, Quantity, Time};
use crate::schema::{FieldDesc, INLINE, OMIT_EMPTY, OMIT_ZERO, PRESERVE_UNKNOWN};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Encodes `msg` as Kubernetes wire JSON: the compact document followed by one `\n`.
///
/// This is the top-level wire boundary: upstream's `runtime/serializer/json` writes objects
/// with `json.NewEncoder(w).Encode(obj)`, which terminates every document with a newline, so
/// the bytes on the wire (and in every committed `*.out.json` fixture) end in `0x0a`.
/// Nested values never carry one.
pub fn encode(msg: &dyn Message, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    let mut stack = Vec::new();
    message(msg, out, &mut stack)?;
    out.push(b'\n');
    Ok(())
}

fn message(msg: &dyn Message, out: &mut Vec<u8>, stack: &mut Vec<u8>) -> Result<(), EncodeError> {
    out.push(b'{');
    if msg.schema().flags & PRESERVE_UNKNOWN != 0 {
        sorted_members(msg, out, stack)?;
    } else {
        let mut first = true;
        members(msg, out, &mut first, stack)?;
    }
    out.push(b'}');
    Ok(())
}

fn members(
    msg: &dyn Message,
    out: &mut Vec<u8>,
    first: &mut bool,
    stack: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let schema = msg.schema();
    for (i, fd) in schema.fields.iter().enumerate() {
        let v = msg.field(i);
        if fd.has(INLINE) {
            if let FieldRef::Msg(inner) = v {
                members(inner, out, first, stack)?;
            }
            continue;
        }
        if omit(*fd, &v) {
            continue;
        }
        if !*first {
            out.push(b',');
        }
        *first = false;
        out.push(b'"');
        out.extend_from_slice(schema.json_name(i));
        out.extend_from_slice(b"\":");
        value(v, out, stack)?;
    }
    Ok(())
}

/// `x-kubernetes-preserve-unknown-fields` objects are unstructured upstream
/// (`map[string]interface{}`), so known and preserved members come out sorted by key.
/// Inline structs (e.g. an embedded `TypeMeta`) are flattened into the same key space.
fn sorted_members(
    msg: &dyn Message,
    out: &mut Vec<u8>,
    stack: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let mut entries: Vec<(&[u8], Vec<u8>)> = Vec::new();
    collect_known(msg, &mut entries, stack)?;
    if let Some(unknown) = msg.unknown() {
        for (k, v) in &unknown.members {
            entries.push((k.as_bytes(), v.clone()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (n, (k, v)) in entries.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        write_str_bytes(k, out);
        out.push(b':');
        out.extend_from_slice(v);
    }
    Ok(())
}

/// Known, non-omitted members of `msg` with inline structs flattened (depth is bounded by the
/// schema, like [`members`]).
fn collect_known(
    msg: &dyn Message,
    entries: &mut Vec<(&[u8], Vec<u8>)>,
    stack: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let schema = msg.schema();
    for (i, fd) in schema.fields.iter().enumerate() {
        let v = msg.field(i);
        if fd.has(INLINE) {
            if let FieldRef::Msg(inner) = v {
                collect_known(inner, entries, stack)?;
            }
            continue;
        }
        if omit(*fd, &v) {
            continue;
        }
        let mut buf = Vec::new();
        value(v, &mut buf, stack)?;
        entries.push((schema.json_name(i), buf));
    }
    Ok(())
}

fn omit(fd: FieldDesc, v: &FieldRef<'_>) -> bool {
    if fd.has(OMIT_ZERO) {
        let zero = match v {
            FieldRef::Time(t) => t.is_zero(),
            FieldRef::OptTime(t) => t.is_none(),
            FieldRef::OptStr(x) => x.is_none(),
            FieldRef::OptMsg(x) => x.is_none(),
            _ => false,
        };
        if zero {
            return true;
        }
    }
    if !fd.has(OMIT_EMPTY) {
        return false;
    }
    match v {
        FieldRef::Str(s) => s.is_empty(),
        FieldRef::Bool(b) => !b,
        FieldRef::I32(x) => *x == 0,
        FieldRef::I64(x) => *x == 0,
        FieldRef::OptStr(x) => x.is_none(),
        FieldRef::OptBool(x) => x.is_none(),
        FieldRef::OptI32(x) => x.is_none(),
        FieldRef::OptI64(x) => x.is_none(),
        FieldRef::OptTime(x) => x.is_none(),
        FieldRef::OptQty(x) => x.is_none(),
        FieldRef::OptIntStr(x) => x.is_none(),
        FieldRef::OptFields(x) => x.is_none(),
        FieldRef::OptMsg(x) => x.is_none(),
        FieldRef::StrList(x) => x.is_none_or(<[String]>::is_empty),
        FieldRef::I32List(x) => x.is_none_or(<[i32]>::is_empty),
        FieldRef::I64List(x) => x.is_none_or(<[i64]>::is_empty),
        FieldRef::MsgList(x) => x.is_none_or(super::super::model::MessageSeq::is_empty),
        FieldRef::StrMap(x) => x.is_none_or(BTreeMap::is_empty),
        FieldRef::QtyMap(x) => x.is_none_or(BTreeMap::is_empty),
        // Go never treats a struct as empty for `omitempty`.
        FieldRef::Time(_) | FieldRef::Qty(_) | FieldRef::IntStr(_) | FieldRef::Msg(_) => false,
        FieldRef::Absent => true,
    }
}

fn value(v: FieldRef<'_>, out: &mut Vec<u8>, stack: &mut Vec<u8>) -> Result<(), EncodeError> {
    match v {
        FieldRef::Str(s) | FieldRef::OptStr(Some(s)) => write_str(s, out),
        FieldRef::Bool(b) | FieldRef::OptBool(Some(b)) => {
            out.extend_from_slice(if b { b"true" } else { b"false" });
        }
        FieldRef::I32(x) | FieldRef::OptI32(Some(x)) => int(i64::from(x), out),
        FieldRef::I64(x) | FieldRef::OptI64(Some(x)) => int(x, out),
        FieldRef::Time(t) | FieldRef::OptTime(Some(t)) => time(t, out),
        FieldRef::Qty(q) | FieldRef::OptQty(Some(q)) => quantity(q, out),
        FieldRef::IntStr(x) | FieldRef::OptIntStr(Some(x)) => int_or_string(x, out)?,
        FieldRef::OptFields(Some(f)) => match &f.raw {
            Some(raw) => compact(raw, out, stack)?,
            None => out.extend_from_slice(b"null"),
        },
        FieldRef::Msg(m) | FieldRef::OptMsg(Some(m)) => message(m, out, stack)?,
        FieldRef::StrList(Some(v)) => {
            out.push(b'[');
            for (i, s) in v.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(s, out);
            }
            out.push(b']');
        }
        FieldRef::I32List(Some(v)) => int_list(v.iter().map(|&x| i64::from(x)), out),
        FieldRef::I64List(Some(v)) => int_list(v.iter().copied(), out),
        FieldRef::MsgList(Some(seq)) => {
            out.push(b'[');
            for i in 0..seq.len() {
                if i > 0 {
                    out.push(b',');
                }
                message(seq.at(i), out, stack)?;
            }
            out.push(b']');
        }
        FieldRef::StrMap(Some(m)) => {
            out.push(b'{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                write_str(v, out);
            }
            out.push(b'}');
        }
        FieldRef::QtyMap(Some(m)) => {
            out.push(b'{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                quantity(v, out);
            }
            out.push(b'}');
        }
        FieldRef::OptStr(None)
        | FieldRef::OptBool(None)
        | FieldRef::OptI32(None)
        | FieldRef::OptI64(None)
        | FieldRef::OptTime(None)
        | FieldRef::OptQty(None)
        | FieldRef::OptIntStr(None)
        | FieldRef::OptFields(None)
        | FieldRef::OptMsg(None)
        | FieldRef::StrList(None)
        | FieldRef::I32List(None)
        | FieldRef::I64List(None)
        | FieldRef::MsgList(None)
        | FieldRef::StrMap(None)
        | FieldRef::QtyMap(None) => out.extend_from_slice(b"null"),
        FieldRef::Absent => return Err(EncodeError::Absent),
    }
    Ok(())
}

#[inline]
fn int(x: i64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    out.extend_from_slice(itoa_i64(x, &mut buf));
}

fn int_list(it: impl Iterator<Item = i64>, out: &mut Vec<u8>) {
    out.push(b'[');
    for (i, x) in it.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        int(x, out);
    }
    out.push(b']');
}

fn time(t: &Time, out: &mut Vec<u8>) {
    if t.is_zero() {
        out.extend_from_slice(b"null");
    } else {
        out.push(b'"');
        crate::time::format_rfc3339(t, out);
        out.push(b'"');
    }
}

fn quantity(q: &Quantity, out: &mut Vec<u8>) {
    write_str(q.as_str(), out);
}

fn int_or_string(x: &IntOrString, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    match x.type_ {
        0 => int(i64::from(x.int_val), out),
        1 => write_str(&x.str_val, out),
        _ => return Err(EncodeError::ImpossibleIntOrString),
    }
    Ok(())
}

/// Appends `s` as a JSON string exactly like Go's HTML-safe `encoding/json` encoder.
pub fn write_str(s: &str, out: &mut Vec<u8>) {
    write_str_bytes(s.as_bytes(), out);
}

/// [`write_str`] over bytes that are known to be valid UTF-8.
fn write_str_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.reserve(b.len() + 2);
    out.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        i = find_escape(b, i);
        if i >= b.len() {
            break;
        }
        let c = b[i];
        if c == 0xE2 {
            if b.len() > i + 2 && b[i + 1] == 0x80 && (b[i + 2] == 0xA8 || b[i + 2] == 0xA9) {
                out.extend_from_slice(&b[start..i]);
                out.extend_from_slice(b"\\u202");
                out.push(HEX[(b[i + 2] & 0xF) as usize]);
                i += 3;
                start = i;
            } else {
                i += 1;
            }
            continue;
        }
        out.extend_from_slice(&b[start..i]);
        match c {
            b'"' | b'\\' => out.extend_from_slice(&[b'\\', c]),
            b'\x08' => out.extend_from_slice(b"\\b"),
            b'\x0c' => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(c >> 4) as usize],
                HEX[(c & 0xF) as usize],
            ]),
        }
        i += 1;
        start = i;
    }
    // Non-ASCII bytes pass through verbatim (the input is valid UTF-8).
    out.extend_from_slice(&b[start..]);
    out.push(b'"');
}

/// Go `json.Compact` with HTML escaping, as `json.Marshal` applies to a `MarshalJSON`
/// result (`FieldsV1`): validates, drops insignificant whitespace, escapes `<>&` and
/// U+2028/U+2029 anywhere, and copies every other byte verbatim.
pub fn compact(raw: &[u8], out: &mut Vec<u8>, stack: &mut Vec<u8>) -> Result<(), EncodeError> {
    let start = skip_ws(raw, 0);
    match skip_value(raw, start, stack) {
        Ok(end) if skip_ws(raw, end) == raw.len() => {}
        _ => return Err(EncodeError::InvalidRawJson),
    }
    let mut in_str = false;
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if in_str {
            match c {
                b'\\' => {
                    out.extend_from_slice(&raw[i..i + 2]);
                    i += 2;
                    continue;
                }
                b'"' => in_str = false,
                _ => {}
            }
        } else if is_ws(c) {
            i += 1;
            continue;
        } else if c == b'"' {
            in_str = true;
        }
        match c {
            b'<' | b'>' | b'&' => out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(c >> 4) as usize],
                HEX[(c & 0xF) as usize],
            ]),
            0xE2 if raw.len() > i + 2 && raw[i + 1] == 0x80 && raw[i + 2] & !1 == 0xA8 => {
                out.extend_from_slice(b"\\u202");
                out.push(HEX[(raw[i + 2] & 0xF) as usize]);
                i += 3;
                continue;
            }
            _ => out.push(c),
        }
        i += 1;
    }
    Ok(())
}
