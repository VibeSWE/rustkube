//! Test-only, descriptor-driven JSON and protobuf codec for generated API
//! messages, plus a `DEFAULTS`-table auditor.
//!
//! Production encoding belongs to the future `rk-wire` node; this module only
//! exists so the Tier-0 group crates can prove their descriptor tables
//! (`FieldDesc` flags, tags, JSON names, `PROTO_ORDER`, `TAG_LUT`) are
//! self-consistent: every message must survive `encode -> decode` unchanged in
//! both encodings. It is included by the other group crates' tests with
//! `#[path = "../../rk-api-core/tests/support/wire.rs"] mod wire;`.
//!
//! Rules (gogo-protobuf / `encoding/json` semantics as used by Kubernetes):
//! * JSON: `omitempty` drops `false` / `0` / `""` / nil pointers / empty
//!   slices and maps (never structs); `omitzero` drops Go zero values; inline
//!   structs are flattened; maps are written in key order; bytes are base64.
//! * Protobuf: non-pointer fields are always written, pointers only when set,
//!   repeated fields unpacked, maps as sorted `{1: key, 2: value}` entries,
//!   `PROTO_WRAPPED` lists as `message { repeated T items = 1; }`, and tag-0
//!   (JSON-only inline `TypeMeta`) fields are skipped.
//!
//! Round-trip caveats the generators respect: a nullable slice / map set to
//! `Some(empty)` decodes as `None` from protobuf, and an optional well-known
//! value holding its zero value (`Some(Time::ZERO)`) decodes as `None` from
//! JSON (`null`).

#![allow(clippy::cast_possible_truncation)]
#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;

use rk_api_meta::schema::{
    DefaultEntry, DefaultOp, FieldDesc, FieldVisitor, FieldVisitorMut, INLINE, Message, MsgId,
    NameRef, OMIT_EMPTY, OMIT_ZERO, PROTO_WRAPPED, Schema, Shape, Value, ValueVisitor,
    ValueVisitorMut, WellKnown,
};
use rk_api_meta::wellknown::{WellKnownMut, WellKnownRef};

/// Codec error (test diagnostics only).
pub type Res<T> = Result<T, String>;

fn schema_of<M: Message>() -> Res<Schema> {
    M::schema().ok_or_else(|| format!("no schema for message {}", M::MSG))
}

fn keep_first(slot: &mut Option<String>, e: String) {
    if slot.is_none() {
        *slot = Some(e);
    }
}

// ===========================================================================
// JSON encoding.
// ===========================================================================

/// `json.Marshal(m)`.
pub fn to_json<M: Message>(m: &M) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    write_json_msg(m, &mut out)?;
    Ok(out)
}

fn write_json_msg<M: Message>(m: &M, out: &mut Vec<u8>) -> Res<()> {
    out.push(b'{');
    let mut first = true;
    write_json_fields(m, out, &mut first)?;
    out.push(b'}');
    Ok(())
}

fn write_json_fields<M: Message>(m: &M, out: &mut Vec<u8>, first: &mut bool) -> Res<()> {
    let mut fv = JsonFields {
        schema: schema_of::<M>()?,
        out,
        first,
        err: None,
    };
    m.visit_fields(&mut fv);
    fv.err.map_or(Ok(()), Err)
}

struct JsonFields<'a> {
    schema: Schema,
    out: &'a mut Vec<u8>,
    first: &'a mut bool,
    err: Option<String>,
}

impl FieldVisitor for JsonFields<'_> {
    fn field<T: Value>(&mut self, idx: u8, value: &T) {
        let Some(desc) = self.schema.fields.get(usize::from(idx)).copied() else {
            keep_first(
                &mut self.err,
                format!("{}: no field {idx}", self.schema.name),
            );
            return;
        };
        if desc.has(INLINE) && desc.name_len == 0 {
            let mut w = JsonInline {
                out: self.out,
                first: self.first,
                err: None,
            };
            value.accept(&mut w);
            if let Some(e) = w.err {
                keep_first(&mut self.err, e);
            }
            return;
        }
        if json_omitted(desc, value) {
            return;
        }
        if !std::mem::replace(self.first, false) {
            self.out.push(b',');
        }
        let name = self.schema.json_name(usize::from(idx)).unwrap_or_default();
        write_json_str(name, self.out);
        self.out.push(b':');
        let mut w = JsonValueWriter {
            out: self.out,
            err: None,
        };
        value.accept(&mut w);
        if let Some(e) = w.err {
            keep_first(&mut self.err, e);
        }
    }
}

/// Flattens an inline struct's fields into the enclosing object.
struct JsonInline<'a> {
    out: &'a mut Vec<u8>,
    first: &'a mut bool,
    err: Option<String>,
}

impl ValueVisitor for JsonInline<'_> {
    fn bool(&mut self, _: bool) {}
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, v: &M) {
        if let Err(e) = write_json_fields(v, self.out, self.first) {
            keep_first(&mut self.err, e);
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, _: &[T]) {}
    fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
}

/// Go `omitempty` / `omitzero` for one field.
fn json_omitted<T: Value>(desc: FieldDesc, value: &T) -> bool {
    if !desc.has(OMIT_EMPTY) && !desc.has(OMIT_ZERO) {
        return false;
    }
    let mut e = Emptiness {
        desc,
        zero: desc.has(OMIT_ZERO),
        empty: false,
    };
    value.accept(&mut e);
    e.empty
}

struct Emptiness {
    desc: FieldDesc,
    zero: bool,
    empty: bool,
}

impl ValueVisitor for Emptiness {
    fn bool(&mut self, v: bool) {
        self.empty = !v;
    }
    fn i32(&mut self, v: i32) {
        self.empty = v == 0;
    }
    fn i64(&mut self, v: i64) {
        self.empty = v == 0;
    }
    fn u32(&mut self, v: u32) {
        self.empty = v == 0;
    }
    fn u64(&mut self, v: u64) {
        self.empty = v == 0;
    }
    fn f64(&mut self, v: f64) {
        self.empty = v.to_bits() == 0;
    }
    fn str(&mut self, v: &str) {
        self.empty = v.is_empty();
    }
    fn bytes(&mut self, v: &[u8]) {
        self.empty = v.is_empty();
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        // `omitempty` never drops a struct; `omitzero` drops its zero value.
        self.empty = self.zero && WellKnownRef::of(v).is_some_and(|r| r.codec().is_zero());
    }
    fn message<M: Message>(&mut self, v: &M) {
        self.empty = self.zero && to_json(v).ok() == to_json(&M::default()).ok();
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        match v {
            None => self.empty = true,
            // A set pointer is never empty; a nullable slice / map is empty
            // when it has no members.
            Some(v) if self.desc.shape() != Shape::Opt => v.accept(self),
            Some(_) => self.empty = false,
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.empty = v.is_empty();
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.empty = v.is_empty();
    }
}

struct JsonValueWriter<'a> {
    out: &'a mut Vec<u8>,
    err: Option<String>,
}

impl JsonValueWriter<'_> {
    fn num(&mut self, v: &dyn std::fmt::Display) {
        self.out.extend_from_slice(v.to_string().as_bytes());
    }
}

impl ValueVisitor for JsonValueWriter<'_> {
    fn bool(&mut self, v: bool) {
        self.out
            .extend_from_slice(if v { b"true" } else { b"false" });
    }
    fn i32(&mut self, v: i32) {
        self.num(&v);
    }
    fn i64(&mut self, v: i64) {
        self.num(&v);
    }
    fn u32(&mut self, v: u32) {
        self.num(&v);
    }
    fn u64(&mut self, v: u64) {
        self.num(&v);
    }
    fn f64(&mut self, v: f64) {
        self.num(&v);
    }
    fn str(&mut self, v: &str) {
        write_json_str(v, self.out);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.out.push(b'"');
        self.out.extend_from_slice(base64_encode(v).as_bytes());
        self.out.push(b'"');
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        let r = WellKnownRef::of(v).ok_or_else(|| "foreign well-known type".to_owned());
        if let Err(e) = r.and_then(|r| r.codec().write_json(self.out).map_err(|e| e.to_string())) {
            keep_first(&mut self.err, e);
        }
    }
    fn message<M: Message>(&mut self, v: &M) {
        if let Err(e) = write_json_msg(v, self.out) {
            keep_first(&mut self.err, e);
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        match v {
            Some(v) => v.accept(self),
            None => self.out.extend_from_slice(b"null"),
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.out.push(b'[');
        for (i, item) in v.iter().enumerate() {
            if i > 0 {
                self.out.push(b',');
            }
            item.accept(self);
        }
        self.out.push(b']');
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.out.push(b'{');
        for (i, (k, item)) in v.iter().enumerate() {
            if i > 0 {
                self.out.push(b',');
            }
            write_json_str(k, self.out);
            self.out.push(b':');
            item.accept(self);
        }
        self.out.push(b'}');
    }
}

/// `encoding/json` string escaping (HTML-safe, U+2028 / U+2029 escaped).
fn write_json_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if u32::from(c) < 0x20 || matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes());
            }
            c => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

// ===========================================================================
// JSON parsing / decoding.
// ===========================================================================

/// A parsed JSON value with its raw text (well-known codecs read raw tokens).
#[derive(Debug)]
pub struct Node<'a> {
    pub raw: &'a [u8],
    pub v: NodeV<'a>,
}

/// JSON value kinds.
#[derive(Debug)]
pub enum NodeV<'a> {
    Null,
    Bool(bool),
    Num(&'a str),
    Str(String),
    Arr(Vec<Node<'a>>),
    Obj(Vec<(String, Node<'a>)>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, b: u8) -> Res<()> {
        if self.peek() == Some(b) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at {}", char::from(b), self.i))
        }
    }
    fn lit(&mut self, word: &[u8]) -> Res<()> {
        if self.s.get(self.i..self.i + word.len()) == Some(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(format!("bad literal at {}", self.i))
        }
    }
    fn value(&mut self) -> Res<Node<'a>> {
        self.ws();
        let start = self.i;
        let v = match self.peek().ok_or("unexpected end")? {
            b'n' => self.lit(b"null").map(|()| NodeV::Null)?,
            b't' => self.lit(b"true").map(|()| NodeV::Bool(true))?,
            b'f' => self.lit(b"false").map(|()| NodeV::Bool(false))?,
            b'"' => NodeV::Str(self.string()?),
            b'[' => NodeV::Arr(self.array()?),
            b'{' => NodeV::Obj(self.object()?),
            _ => NodeV::Num(self.number()?),
        };
        let raw = self.s.get(start..self.i).ok_or("bad span")?;
        Ok(Node { raw, v })
    }
    fn number(&mut self) -> Res<&'a str> {
        let start = self.i;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
        {
            self.i += 1;
        }
        let t = self.s.get(start..self.i).ok_or("bad number")?;
        let t = std::str::from_utf8(t).map_err(|e| e.to_string())?;
        if t.is_empty() {
            Err(format!("unexpected byte at {start}"))
        } else {
            Ok(t)
        }
    }
    fn hex4(&mut self) -> Res<u32> {
        let t = self.s.get(self.i..self.i + 4).ok_or("short \\u escape")?;
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(t).map_err(|e| e.to_string())?, 16)
            .map_err(|e| e.to_string())
    }
    fn escape(&mut self, out: &mut String) -> Res<()> {
        let b = self.peek().ok_or("bad escape")?;
        self.i += 1;
        let c = match b {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = self.hex4()?;
                let cp = if (0xd800..0xdc00).contains(&hi)
                    && self.s.get(self.i..self.i + 2) == Some(b"\\u")
                {
                    self.i += 2;
                    let lo = self.hex4()?;
                    0x10000 + ((hi - 0xd800) << 10) + (lo.wrapping_sub(0xdc00) & 0x3ff)
                } else {
                    hi
                };
                char::from_u32(cp).unwrap_or('\u{fffd}')
            }
            _ => return Err(format!("bad escape at {}", self.i)),
        };
        out.push(c);
        Ok(())
    }
    fn string(&mut self) -> Res<String> {
        self.eat(b'"')?;
        let mut buf = Vec::new();
        let mut out = String::new();
        loop {
            match self.peek().ok_or("unterminated string")? {
                b'"' => {
                    self.i += 1;
                    out.push_str(std::str::from_utf8(&buf).map_err(|e| e.to_string())?);
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(std::str::from_utf8(&buf).map_err(|e| e.to_string())?);
                    buf.clear();
                    self.i += 1;
                    self.escape(&mut out)?;
                }
                b => {
                    buf.push(b);
                    self.i += 1;
                }
            }
        }
    }
    fn array(&mut self) -> Res<Vec<Node<'a>>> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(items);
        }
        loop {
            items.push(self.value()?);
            self.ws();
            if self.peek() == Some(b',') {
                self.i += 1;
            } else {
                self.eat(b']')?;
                return Ok(items);
            }
        }
    }
    fn object(&mut self) -> Res<Vec<(String, Node<'a>)>> {
        self.eat(b'{')?;
        let mut members = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(members);
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            self.eat(b':')?;
            members.push((k, self.value()?));
            self.ws();
            if self.peek() == Some(b',') {
                self.i += 1;
            } else {
                self.eat(b'}')?;
                return Ok(members);
            }
        }
    }
}

/// Parses one complete JSON document.
pub fn parse_json(raw: &[u8]) -> Res<Node<'_>> {
    let mut p = Parser { s: raw, i: 0 };
    let n = p.value()?;
    p.ws();
    if p.i == raw.len() {
        Ok(n)
    } else {
        Err(format!("trailing bytes at {}", p.i))
    }
}

/// `json.Unmarshal(raw, &m)` into a default `M`.
pub fn from_json<M: Message>(raw: &[u8]) -> Res<M> {
    let node = parse_json(raw)?;
    let mut m = M::default();
    read_json_msg(&node, &mut m)?;
    Ok(m)
}

fn read_json_msg<M: Message>(node: &Node<'_>, m: &mut M) -> Res<()> {
    let members = match &node.v {
        NodeV::Null => return Ok(()),
        NodeV::Obj(members) => members,
        _ => return Err(format!("expected object for message {}", M::MSG)),
    };
    let schema = schema_of::<M>()?;
    for (i, desc) in schema.fields.iter().enumerate() {
        let idx = u8::try_from(i).map_err(|e| e.to_string())?;
        let mut r = JsonFieldReader {
            node,
            desc: *desc,
            err: None,
        };
        if desc.has(INLINE) && desc.name_len == 0 {
            m.visit_field_mut(idx, &mut r);
        } else {
            let name = schema.json_name(i).unwrap_or_default();
            if let Some((_, child)) = members.iter().find(|(k, _)| k == name) {
                r.node = child;
                m.visit_field_mut(idx, &mut r);
            }
        }
        if let Some(e) = r.err {
            return Err(format!(
                "{}.{}: {e}",
                schema.name,
                schema.json_name(i).unwrap_or_default()
            ));
        }
    }
    Ok(())
}

struct JsonFieldReader<'n, 'a> {
    node: &'n Node<'a>,
    desc: FieldDesc,
    err: Option<String>,
}

impl FieldVisitorMut for JsonFieldReader<'_, '_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        let mut r = JsonValueReader {
            node: self.node,
            err: None,
        };
        value.accept_mut(&mut r);
        if let Some(e) = r.err {
            keep_first(&mut self.err, e);
        }
    }
}

struct JsonValueReader<'n, 'a> {
    node: &'n Node<'a>,
    err: Option<String>,
}

impl JsonValueReader<'_, '_> {
    fn fail(&mut self, what: &str) {
        keep_first(
            &mut self.err,
            format!(
                "expected {what}, got {}",
                String::from_utf8_lossy(self.node.raw)
            ),
        );
    }
    fn num<T: std::str::FromStr + Default>(&mut self, v: &mut T) {
        match &self.node.v {
            NodeV::Num(t) => match t.parse() {
                Ok(x) => *v = x,
                Err(_) => self.fail("number in range"),
            },
            NodeV::Null => *v = T::default(),
            _ => self.fail("number"),
        }
    }
}

impl ValueVisitorMut for JsonValueReader<'_, '_> {
    fn bool(&mut self, v: &mut bool) {
        match self.node.v {
            NodeV::Bool(b) => *v = b,
            NodeV::Null => *v = false,
            _ => self.fail("bool"),
        }
    }
    fn i32(&mut self, v: &mut i32) {
        self.num(v);
    }
    fn i64(&mut self, v: &mut i64) {
        self.num(v);
    }
    fn u32(&mut self, v: &mut u32) {
        self.num(v);
    }
    fn u64(&mut self, v: &mut u64) {
        self.num(v);
    }
    fn f64(&mut self, v: &mut f64) {
        self.num(v);
    }
    fn string(&mut self, v: &mut String) {
        match &self.node.v {
            NodeV::Str(s) => v.clone_from(s),
            NodeV::Null => v.clear(),
            _ => self.fail("string"),
        }
    }
    fn bytes(&mut self, v: &mut Vec<u8>) {
        match &self.node.v {
            NodeV::Str(s) => match base64_decode(s) {
                Ok(b) => *v = b,
                Err(e) => keep_first(&mut self.err, e),
            },
            NodeV::Null => v.clear(),
            _ => self.fail("base64 string"),
        }
    }
    fn well_known<W: WellKnown>(&mut self, v: &mut W) {
        let r = WellKnownMut::of(v).ok_or_else(|| "foreign well-known type".to_owned());
        if let Err(e) = r.and_then(|r| {
            r.codec()
                .read_json(self.node.raw)
                .map_err(|e| e.to_string())
        }) {
            keep_first(&mut self.err, e);
        }
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        if let Err(e) = read_json_msg(self.node, v) {
            keep_first(&mut self.err, e);
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if matches!(self.node.v, NodeV::Null) {
            *v = None;
        } else {
            v.get_or_insert_with(T::default).accept_mut(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        v.clear();
        match &self.node.v {
            NodeV::Arr(items) => {
                for item in items {
                    let mut t = T::default();
                    let mut r = JsonValueReader {
                        node: item,
                        err: None,
                    };
                    t.accept_mut(&mut r);
                    if let Some(e) = r.err {
                        keep_first(&mut self.err, e);
                    }
                    v.push(t);
                }
            }
            NodeV::Null => {}
            _ => self.fail("array"),
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        v.clear();
        match &self.node.v {
            NodeV::Obj(members) => {
                for (k, item) in members {
                    let mut t = T::default();
                    let mut r = JsonValueReader {
                        node: item,
                        err: None,
                    };
                    t.accept_mut(&mut r);
                    if let Some(e) = r.err {
                        keep_first(&mut self.err, e);
                    }
                    v.insert(k.clone(), t);
                }
            }
            NodeV::Null => {}
            _ => self.fail("object"),
        }
    }
}

// ===========================================================================
// Protobuf encoding.
// ===========================================================================

fn put_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_key(tag: u32, wire: u8, out: &mut Vec<u8>) {
    put_varint((u64::from(tag) << 3) | u64::from(wire), out);
}

fn put_len_delimited(tag: u32, body: &[u8], out: &mut Vec<u8>) {
    put_key(tag, 2, out);
    put_varint(body.len() as u64, out);
    out.extend_from_slice(body);
}

/// gogo `Marshal()` of a message body.
pub fn to_proto<M: Message>(m: &M) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    write_proto_msg(m, &mut out)?;
    Ok(out)
}

fn write_proto_msg<M: Message>(m: &M, out: &mut Vec<u8>) -> Res<()> {
    let schema = schema_of::<M>()?;
    for &idx in schema.proto_order {
        let Some(desc) = schema.fields.get(usize::from(idx)).copied() else {
            return Err(format!("{}: bad proto_order entry {idx}", schema.name));
        };
        if desc.tag == 0 {
            continue;
        }
        let mut fv = ProtoFieldWriter {
            desc,
            out: &mut *out,
            err: None,
        };
        m.visit_field(idx, &mut fv);
        if let Some(e) = fv.err {
            return Err(e);
        }
    }
    Ok(())
}

struct ProtoFieldWriter<'a> {
    desc: FieldDesc,
    out: &'a mut Vec<u8>,
    err: Option<String>,
}

impl FieldVisitor for ProtoFieldWriter<'_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        let mut w = ProtoValueWriter {
            tag: u32::from(self.desc.tag),
            desc: self.desc,
            out: self.out,
            err: None,
        };
        value.accept(&mut w);
        if let Some(e) = w.err {
            keep_first(&mut self.err, e);
        }
    }
}

/// Writes one occurrence of field `tag` per scalar / message (lists write
/// one per element).
struct ProtoValueWriter<'a> {
    tag: u32,
    desc: FieldDesc,
    out: &'a mut Vec<u8>,
    err: Option<String>,
}

impl ValueVisitor for ProtoValueWriter<'_> {
    fn bool(&mut self, v: bool) {
        self.u64(u64::from(v));
    }
    fn i32(&mut self, v: i32) {
        self.u64(i64::from(v).cast_unsigned());
    }
    fn i64(&mut self, v: i64) {
        self.u64(v.cast_unsigned());
    }
    fn u32(&mut self, v: u32) {
        self.u64(u64::from(v));
    }
    fn u64(&mut self, v: u64) {
        put_key(self.tag, 0, self.out);
        put_varint(v, self.out);
    }
    fn f64(&mut self, v: f64) {
        put_key(self.tag, 1, self.out);
        self.out.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    fn str(&mut self, v: &str) {
        put_len_delimited(self.tag, v.as_bytes(), self.out);
    }
    fn bytes(&mut self, v: &[u8]) {
        put_len_delimited(self.tag, v, self.out);
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        let Some(r) = WellKnownRef::of(v) else {
            keep_first(&mut self.err, "foreign well-known type".to_owned());
            return;
        };
        let mut body = Vec::with_capacity(r.codec().proto_len());
        r.codec().write_proto(&mut body);
        if body.len() != r.codec().proto_len() {
            keep_first(&mut self.err, format!("{:?}: proto_len mismatch", W::KIND));
        }
        put_len_delimited(self.tag, &body, self.out);
    }
    fn message<M: Message>(&mut self, v: &M) {
        let mut body = Vec::new();
        match write_proto_msg(v, &mut body) {
            Ok(()) => put_len_delimited(self.tag, &body, self.out),
            Err(e) => keep_first(&mut self.err, e),
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        if self.desc.has(PROTO_WRAPPED) {
            let mut body = Vec::new();
            let mut w = ProtoValueWriter {
                tag: 1,
                desc: unwrapped(self.desc),
                out: &mut body,
                err: None,
            };
            v.iter().for_each(|item| item.accept(&mut w));
            if let Some(e) = w.err {
                keep_first(&mut self.err, e);
            }
            put_len_delimited(self.tag, &body, self.out);
        } else {
            v.iter().for_each(|item| item.accept(self));
        }
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        for (k, item) in v {
            let mut entry = Vec::new();
            put_len_delimited(1, k.as_bytes(), &mut entry);
            let mut w = ProtoValueWriter {
                tag: 2,
                desc: self.desc,
                out: &mut entry,
                err: None,
            };
            item.accept(&mut w);
            if let Some(e) = w.err {
                keep_first(&mut self.err, e);
            }
            put_len_delimited(self.tag, &entry, self.out);
        }
    }
}

/// `desc` without [`PROTO_WRAPPED`] (for the wrapper's `items`).
fn unwrapped(desc: FieldDesc) -> FieldDesc {
    FieldDesc::new(
        desc.tag,
        desc.name_off,
        desc.name_len,
        desc.kind(),
        desc.shape(),
        desc.msg,
        desc.flags & !PROTO_WRAPPED,
    )
}

// ===========================================================================
// Protobuf decoding.
// ===========================================================================

/// One wire value.
#[derive(Clone, Copy, Debug)]
pub enum WireVal<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

fn get_varint(buf: &[u8], i: &mut usize) -> Res<u64> {
    let mut v = 0_u64;
    for shift in (0..64).step_by(7) {
        let b = *buf.get(*i).ok_or("truncated varint")?;
        *i += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            return Ok(v);
        }
    }
    Err("varint too long".to_owned())
}

/// Splits a message body into `(tag, value)` pairs.
pub fn wire_fields(buf: &[u8]) -> Res<Vec<(u32, WireVal<'_>)>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < buf.len() {
        let key = get_varint(buf, &mut i)?;
        let tag = u32::try_from(key >> 3).map_err(|e| e.to_string())?;
        let v = match key & 7 {
            0 => WireVal::Varint(get_varint(buf, &mut i)?),
            1 => {
                let b = buf.get(i..i + 8).ok_or("truncated fixed64")?;
                i += 8;
                WireVal::Fixed64(u64::from_le_bytes(b.try_into().map_err(|_e| "fixed64")?))
            }
            2 => {
                let n = usize::try_from(get_varint(buf, &mut i)?).map_err(|e| e.to_string())?;
                let b = buf.get(i..i + n).ok_or("truncated bytes")?;
                i += n;
                WireVal::Bytes(b)
            }
            5 => {
                let b = buf.get(i..i + 4).ok_or("truncated fixed32")?;
                i += 4;
                WireVal::Fixed32(u32::from_le_bytes(b.try_into().map_err(|_e| "fixed32")?))
            }
            w => return Err(format!("unsupported wire type {w}")),
        };
        out.push((tag, v));
    }
    Ok(out)
}

/// gogo `Unmarshal()` into a default `M`.
pub fn from_proto<M: Message>(buf: &[u8]) -> Res<M> {
    let mut m = M::default();
    read_proto_msg(buf, &mut m)?;
    Ok(m)
}

fn read_proto_msg<M: Message>(buf: &[u8], m: &mut M) -> Res<()> {
    let schema = schema_of::<M>()?;
    for (tag, val) in wire_fields(buf)? {
        let Some(i) = schema.field_for_tag(tag) else {
            continue;
        };
        let desc = *schema.fields.get(i).ok_or("bad tag_lut")?;
        let mut r = ProtoFieldReader {
            val,
            desc,
            err: None,
        };
        m.visit_field_mut(u8::try_from(i).map_err(|e| e.to_string())?, &mut r);
        if let Some(e) = r.err {
            return Err(format!(
                "{}.{}: {e}",
                schema.name,
                schema.json_name(i).unwrap_or_default()
            ));
        }
    }
    Ok(())
}

struct ProtoFieldReader<'a> {
    val: WireVal<'a>,
    desc: FieldDesc,
    err: Option<String>,
}

impl FieldVisitorMut for ProtoFieldReader<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        let mut r = ProtoValueReader {
            val: self.val,
            desc: self.desc,
            err: None,
        };
        value.accept_mut(&mut r);
        if let Some(e) = r.err {
            keep_first(&mut self.err, e);
        }
    }
}

struct ProtoValueReader<'a> {
    val: WireVal<'a>,
    desc: FieldDesc,
    err: Option<String>,
}

impl<'a> ProtoValueReader<'a> {
    fn varint(&mut self) -> u64 {
        if let WireVal::Varint(v) = self.val {
            v
        } else {
            keep_first(
                &mut self.err,
                format!("expected varint, got {:?}", self.val),
            );
            0
        }
    }
    fn body(&mut self) -> &'a [u8] {
        if let WireVal::Bytes(b) = self.val {
            b
        } else {
            keep_first(&mut self.err, format!("expected bytes, got {:?}", self.val));
            &[]
        }
    }
    fn elem<T: Value + Default>(&mut self, val: WireVal<'a>, desc: FieldDesc) -> T {
        let mut t = T::default();
        let mut r = ProtoValueReader {
            val,
            desc,
            err: None,
        };
        t.accept_mut(&mut r);
        if let Some(e) = r.err {
            keep_first(&mut self.err, e);
        }
        t
    }
}

impl ValueVisitorMut for ProtoValueReader<'_> {
    fn bool(&mut self, v: &mut bool) {
        *v = self.varint() != 0;
    }
    fn i32(&mut self, v: &mut i32) {
        *v = self.varint() as i32;
    }
    fn i64(&mut self, v: &mut i64) {
        *v = self.varint().cast_signed();
    }
    fn u32(&mut self, v: &mut u32) {
        *v = self.varint() as u32;
    }
    fn u64(&mut self, v: &mut u64) {
        *v = self.varint();
    }
    fn f64(&mut self, v: &mut f64) {
        match self.val {
            WireVal::Fixed64(b) => *v = f64::from_bits(b),
            other => keep_first(&mut self.err, format!("expected fixed64, got {other:?}")),
        }
    }
    fn string(&mut self, v: &mut String) {
        match std::str::from_utf8(self.body()) {
            Ok(s) => s.clone_into(v),
            Err(e) => keep_first(&mut self.err, e.to_string()),
        }
    }
    fn bytes(&mut self, v: &mut Vec<u8>) {
        *v = self.body().to_vec();
    }
    fn well_known<W: WellKnown>(&mut self, v: &mut W) {
        let body = self.body();
        let r = WellKnownMut::of(v).ok_or_else(|| "foreign well-known type".to_owned());
        if let Err(e) = r.and_then(|r| r.codec().read_proto(body).map_err(|e| e.to_string())) {
            keep_first(&mut self.err, e);
        }
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        let body = self.body();
        if let Err(e) = read_proto_msg(body, v) {
            keep_first(&mut self.err, e);
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        v.get_or_insert_with(T::default).accept_mut(self);
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        if self.desc.has(PROTO_WRAPPED) {
            let body = self.body();
            match wire_fields(body) {
                Ok(items) => {
                    for (_, val) in items.into_iter().filter(|(t, _)| *t == 1) {
                        let t = self.elem(val, unwrapped(self.desc));
                        v.push(t);
                    }
                }
                Err(e) => keep_first(&mut self.err, e),
            }
        } else {
            let t = self.elem(self.val, self.desc);
            v.push(t);
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        let body = self.body();
        let entry = match wire_fields(body) {
            Ok(e) => e,
            Err(e) => return keep_first(&mut self.err, e),
        };
        let mut key = String::new();
        let mut value = T::default();
        for (tag, val) in entry {
            match (tag, val) {
                (1, WireVal::Bytes(b)) => key = String::from_utf8_lossy(b).into_owned(),
                (2, val) => {
                    let mut r = ProtoValueReader {
                        val,
                        desc: self.desc,
                        err: None,
                    };
                    value.accept_mut(&mut r);
                    if let Some(e) = r.err {
                        keep_first(&mut self.err, e);
                    }
                }
                _ => {}
            }
        }
        v.insert(key, value);
    }
}

// ===========================================================================
// base64 (standard alphabet, padded).
// ===========================================================================

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (k, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if k <= chunk.len() {
                out.push(char::from(B64[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0_u32;
    let mut bits = 0;
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = B64
            .iter()
            .position(|b| *b == c)
            .ok_or_else(|| format!("bad base64 byte {c}"))?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

// ===========================================================================
// Round-trip assertion helpers.
// ===========================================================================

/// JSON and protobuf round trips of `m`; returns the decoded copies.
pub fn round_trip<M: Message + Clone>(m: &M) -> Res<(M, M)> {
    let json = to_json(m)?;
    let from_j: M = from_json(&json)?;
    let json2 = to_json(&from_j)?;
    if json != json2 {
        return Err(format!(
            "JSON not stable:\n{}\n{}",
            String::from_utf8_lossy(&json),
            String::from_utf8_lossy(&json2)
        ));
    }
    let pb = to_proto(m)?;
    let from_p: M = from_proto(&pb)?;
    if to_proto(&from_p)? != pb {
        return Err("protobuf not stable".to_owned());
    }
    Ok((from_j, from_p))
}

// ===========================================================================
// DEFAULTS audit.
// ===========================================================================

/// Group table accessors for [`audit_defaults`].
#[derive(Clone, Copy)]
pub struct Tables {
    pub defaults: &'static [DefaultEntry],
    pub name: fn(NameRef) -> Option<&'static str>,
}

/// Outcome of [`audit_defaults`].
#[derive(Debug, Default)]
pub struct Audit {
    /// `(message, field, value)` rows confirmed in the tree.
    pub checked: Vec<String>,
    /// Rows whose field in the tree disagrees with the table.
    pub mismatches: Vec<String>,
}

/// Walks `root` and, for every message it contains, checks each
/// unconditional literal row (`value` set, no computed rule, no feature
/// gate, not root-limited) of `tables.defaults` for that message: the
/// field's JSON encoding must equal the row's literal (`AllocateIfNil`
/// rows: the pointer must be set).
pub fn audit_defaults<M: Message>(root: &M, tables: Tables) -> Audit {
    let mut a = Auditor {
        tables,
        audit: Audit::default(),
    };
    a.message(root);
    a.audit
}

struct Auditor {
    tables: Tables,
    audit: Audit,
}

impl Auditor {
    fn rows(&self, msg: MsgId) -> impl Iterator<Item = &'static DefaultEntry> + '_ {
        self.tables.defaults.iter().filter(move |d| {
            d.msg == msg
                && d.rule == NameRef::NONE
                && d.gate == NameRef::NONE
                && d.value != NameRef::NONE
        })
    }
}

struct OneFieldJson {
    json: Option<Vec<u8>>,
}

impl FieldVisitor for OneFieldJson {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        let mut out = Vec::new();
        let mut w = JsonValueWriter {
            out: &mut out,
            err: None,
        };
        value.accept(&mut w);
        self.json = Some(out);
    }
}

struct ChildWalker<'a> {
    auditor: &'a mut Auditor,
}

impl FieldVisitor for ChildWalker<'_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self.auditor);
    }
}

impl ValueVisitor for Auditor {
    fn bool(&mut self, _: bool) {}
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, v: &M) {
        let rows: Vec<&'static DefaultEntry> = self.rows(M::MSG).collect();
        let schema = M::schema();
        for row in rows {
            let mut one = OneFieldJson { json: None };
            v.visit_field(row.field, &mut one);
            let got = String::from_utf8_lossy(&one.json.unwrap_or_default()).into_owned();
            let want = (self.tables.name)(row.value).unwrap_or_default();
            let field = schema
                .and_then(|s| s.json_name(usize::from(row.field)))
                .unwrap_or_default();
            let label = format!("{}.{field} = {want}", schema.map_or("?", |s| s.name));
            let ok = if row.op == DefaultOp::AllocateIfNil {
                got != "null"
            } else {
                got == want
            };
            if ok {
                self.audit.checked.push(label);
            } else {
                self.audit.mismatches.push(format!("{label} (got {got})"));
            }
        }
        let mut walker = ChildWalker { auditor: self };
        v.visit_fields(&mut walker);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        v.iter().for_each(|x| x.accept(self));
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        v.values().for_each(|x| x.accept(self));
    }
}
