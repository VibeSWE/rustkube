//! Descriptor-driven `application/vnd.kubernetes.protobuf` codec (gogo
//! `Marshal` / `Unmarshal` semantics, zero `prost`).
//!
//! Body encoding follows the generated `generated.pb.go`: fields in
//! ascending tag order, non-pointer fields always written (including zero
//! values), pointers only when set, repeated fields unpacked (one key per
//! element), `map<string, T>` as sorted `{1: key, 2: value}` entries (a nil or
//! empty value keeps its entry and key, omitting only the nil value), and `PROTO_WRAPPED` lists as one nested `{repeated items =
//! 1}` message. Nested messages are length-prefixed by reserving one byte
//! and shifting the body only when it reaches 128 bytes, so encoding into a
//! warmed buffer never allocates.
//!
//! Decoding accepts wire types 0 / 1 / 2 / 5, packed *and* unpacked repeated
//! scalars, merges repeated message occurrences like gogo, skips unknown
//! fields, and is bounded (input length, nesting depth, decoded-element and
//! decoded-byte budgets against small-wire / large-memory amplification) and
//! panic-free on arbitrary bytes. Varints longer than 64 bits are rejected.
//!
//! Objects travel in the `k8s\0` envelope ([`MAGIC`] + `runtime.Unknown`
//! `{1: TypeMeta{1: apiVersion, 2: kind}, 2: raw, 3: contentEncoding,
//! 4: contentType}`), written byte-for-byte like upstream's
//! `protobuf.Serializer` (`... 1a 00 22 00` trailer).

use std::any::Any;
use std::collections::BTreeMap;

use rk_api_meta::schema::{
    FieldDesc, FieldVisitor, FieldVisitorMut, INLINE, Kind, MSG_JSON_ONLY, Message, MsgId,
    PROTO_WRAPPED, Schema, Value, ValueVisitor, ValueVisitorMut, WellKnown,
};
use rk_api_meta::{PartialObjectMetadataList, TypeMeta};
use rk_api_meta::{WellKnownMut, WellKnownRef};

use crate::error::{WireError, WireErrorKind, err, err_limit};
use crate::json::{Budget, DecodeOptions, no_schema};
use crate::media::MetaVersion;
use crate::partial::partial_list_tags;

/// The 4-byte prefix of every protobuf-encoded Kubernetes object.
pub const MAGIC: [u8; 4] = *b"k8s\0";

/// Wire type: varint.
pub const WT_VARINT: u8 = 0;
/// Wire type: little-endian 64-bit.
pub const WT_I64: u8 = 1;
/// Wire type: length-delimited.
pub const WT_LEN: u8 = 2;
/// Wire type: little-endian 32-bit.
pub const WT_I32: u8 = 5;

// ===========================================================================
// Primitives.
// ===========================================================================

#[inline]
fn low7(v: u64) -> u8 {
    u8::try_from(v & 0x7f).unwrap_or(0)
}

fn usize_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Appends `v` as a base-128 varint.
pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 0x80 {
        out.push(low7(v));
        return;
    }
    while v >= 0x80 {
        out.push(low7(v) | 0x80);
        v >>= 7;
    }
    out.push(low7(v));
}

/// Encoded size of `v` as a varint.
#[must_use]
pub fn varint_len(v: u64) -> usize {
    let bits = 64 - (v | 1).leading_zeros();
    usize::try_from(bits.div_ceil(7)).unwrap_or(10)
}

/// Appends a field key.
#[inline]
pub fn put_key(out: &mut Vec<u8>, tag: u32, wire_type: u8) {
    put_varint(out, (u64::from(tag) << 3) | u64::from(wire_type));
}

/// Appends a length-delimited field.
pub fn put_bytes(out: &mut Vec<u8>, tag: u32, b: &[u8]) {
    put_key(out, tag, WT_LEN);
    put_varint(out, usize_u64(b.len()));
    out.extend_from_slice(b);
}

/// Reserves a one-byte length prefix; returns the body start for
/// [`end_nested`].
#[inline]
pub fn begin_nested(out: &mut Vec<u8>) -> usize {
    out.push(0);
    out.len()
}

/// Back-patches the length prefix reserved by [`begin_nested`], shifting the
/// body right when the length needs more than one varint byte.
pub fn end_nested(out: &mut Vec<u8>, start: usize) {
    let n = out.len().saturating_sub(start);
    let v = usize_u64(n);
    let w = varint_len(v);
    if w > 1 {
        out.resize(out.len() + w - 1, 0);
        out.copy_within(start..start + n, start + w - 1);
    }
    let mut v = v;
    let at = start.saturating_sub(1);
    if let Some(prefix) = out.get_mut(at..at + w) {
        for (k, b) in prefix.iter_mut().enumerate() {
            *b = low7(v) | if k + 1 < w { 0x80 } else { 0 };
            v >>= 7;
        }
    }
}

/// Reads a varint at `b[*i]` (at most 10 bytes); `None` when truncated or
/// when it overflows 64 bits (see [`read_varint_checked`]).
pub fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    read_varint_checked(b, i).ok()
}

/// Reads a varint at `b[*i]`, naming the defect on failure.
///
/// A 10th byte may only carry bit 63 (`0x00` or `0x01`): any larger value
/// would set bits beyond 64 (and a continuation bit makes it 11+ bytes), so
/// it is rejected instead of silently discarding the high bits.
pub fn read_varint_checked(b: &[u8], i: &mut usize) -> Result<u64, &'static str> {
    let Some(&first) = b.get(*i) else {
        return Err("truncated varint");
    };
    *i += 1;
    // One-byte varints (field keys, small lengths and values) dominate.
    if first < 0x80 {
        return Ok(u64::from(first));
    }
    let mut v = u64::from(first & 0x7f);
    for shift in (7..64).step_by(7) {
        let byte = *b.get(*i).ok_or("truncated varint")?;
        *i += 1;
        if shift == 63 && byte > 1 {
            return Err("varint overflows 64 bits");
        }
        v |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(v);
        }
    }
    Err("varint overflows 64 bits")
}

/// One decoded field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireVal<'a> {
    /// Wire type 0.
    Varint(u64),
    /// Wire type 1.
    Fixed64(u64),
    /// Wire type 2.
    Bytes(&'a [u8]),
    /// Wire type 5.
    Fixed32(u32),
}

const _: () = assert!(core::mem::size_of::<WireVal<'_>>() <= 24);

impl WireVal<'_> {
    fn wire_type(self) -> u8 {
        match self {
            Self::Varint(_) => WT_VARINT,
            Self::Fixed64(_) => WT_I64,
            Self::Bytes(_) => WT_LEN,
            Self::Fixed32(_) => WT_I32,
        }
    }
}

fn fixed<const N: usize>(b: &[u8], i: &mut usize) -> Option<[u8; N]> {
    let end = i.checked_add(N)?;
    let a: [u8; N] = b.get(*i..end)?.try_into().ok()?;
    *i = end;
    Some(a)
}

/// Reads the next `(tag, value)` of a message body; `Err` names the defect.
pub fn next_field<'a>(b: &'a [u8], i: &mut usize) -> Result<(u32, WireVal<'a>), &'static str> {
    let key = read_varint_checked(b, i).map_err(|e| match e {
        "truncated varint" => "truncated field key",
        other => other,
    })?;
    let tag = u32::try_from(key >> 3).map_err(|_e| "field number out of range")?;
    if tag == 0 {
        return Err("illegal field number 0");
    }
    let val = match key & 7 {
        0 => WireVal::Varint(read_varint_checked(b, i)?),
        1 => WireVal::Fixed64(u64::from_le_bytes(fixed(b, i).ok_or("truncated fixed64")?)),
        2 => {
            let n = read_varint_checked(b, i).map_err(|e| match e {
                "truncated varint" => "truncated length",
                other => other,
            })?;
            let n = usize::try_from(n).map_err(|_e| "length out of range")?;
            let end = i.checked_add(n).ok_or("length out of range")?;
            let body = b
                .get(*i..end)
                .ok_or("unexpected EOF in length-delimited field")?;
            *i = end;
            WireVal::Bytes(body)
        }
        5 => WireVal::Fixed32(u32::from_le_bytes(fixed(b, i).ok_or("truncated fixed32")?)),
        _ => return Err("unsupported wire type (groups are not allowed)"),
    };
    Ok((tag, val))
}

#[cold]
#[inline(never)]
fn pb_err(what: &str) -> WireError {
    err(WireErrorKind::Protobuf, format!("proto: {what}"))
}

#[cold]
#[inline(never)]
fn wrong_wire_type(msg: &str, desc: FieldDesc, val: WireVal<'_>) -> WireError {
    err(
        WireErrorKind::Protobuf,
        format!(
            "proto: wrong wireType = {} for field {msg}.{} ({:?})",
            val.wire_type(),
            desc.tag,
            desc.kind()
        ),
    )
}

#[cold]
#[inline(never)]
fn json_only(name: &str) -> WireError {
    err(
        WireErrorKind::Encode,
        format!("{name} has no protobuf encoding (JSON-only type)"),
    )
}

fn proto_schema_by(msg_id: MsgId, schema: Option<Schema>) -> Result<Schema, WireError> {
    let schema = schema.ok_or_else(|| no_schema(msg_id))?;
    if schema.flags & MSG_JSON_ONLY != 0 {
        return Err(json_only(schema.name));
    }
    Ok(schema)
}

fn proto_schema<M: Message>() -> Result<Schema, WireError> {
    proto_schema_by(M::MSG, M::schema())
}

enum PbWriteOp<'w, 'o> {
    TypeMetaLen(&'w mut TypeMetaLen),
    TypeMetaOut(&'w mut TypeMetaOut<'o>),
}

enum PbReadOp<'r, 'a> {
    Body(&'r mut PbReader<'a>),
    TypeMetaIn(&'r mut TypeMetaIn<'a>),
}

/// Type-erased [`Message`] facade sharing top-level sizing, backward encoding,
/// and decoding loops across all generated Kubernetes message types.
trait DynPbMsg {
    fn msg_id(&self) -> MsgId;
    fn msg_schema(&self) -> Option<Schema>;
    fn msg_gvk(&self) -> Option<Gvk>;
    fn visit_pb_read(&self, idx: u8, op: &mut PbWriteOp<'_, '_>);
    fn size_pb_body(&self, s: &mut PbSizer, schema: &Schema, tags: BodyTags);
    fn write_pb_body_back(&self, w: &mut PbBackWriter<'_>, schema: &Schema, tags: BodyTags);
    fn visit_pb_write(&mut self, idx: u8, op: &mut PbReadOp<'_, '_>);
}

impl<M: Message> DynPbMsg for M {
    #[inline]
    fn msg_id(&self) -> MsgId {
        M::MSG
    }

    #[inline]
    fn msg_schema(&self) -> Option<Schema> {
        M::schema()
    }

    #[inline]
    fn msg_gvk(&self) -> Option<Gvk> {
        M::GVK
    }

    fn visit_pb_read(&self, idx: u8, op: &mut PbWriteOp<'_, '_>) {
        match op {
            PbWriteOp::TypeMetaLen(tm) => self.visit_field(idx, *tm),
            PbWriteOp::TypeMetaOut(tm) => self.visit_field(idx, *tm),
        };
    }

    fn size_pb_body(&self, s: &mut PbSizer, schema: &Schema, tags: BodyTags) {
        for &idx in schema.proto_order {
            let Some(desc) = schema.fields.get(usize::from(idx)).copied() else {
                continue;
            };
            if desc.tag != 0 {
                let wire = if tags == BodyTags::Schema {
                    u32::from(desc.tag)
                } else {
                    tags.map(u32::from(desc.tag))
                };
                (s.tag, s.desc) = (wire, desc);
                self.visit_field(idx, s);
            }
        }
    }

    fn write_pb_body_back(&self, w: &mut PbBackWriter<'_>, schema: &Schema, tags: BodyTags) {
        if tags == BodyTags::Schema {
            for &idx in schema.proto_order.iter().rev() {
                let Some(desc) = schema.fields.get(usize::from(idx)).copied() else {
                    continue;
                };
                if desc.tag != 0 {
                    (w.tag, w.desc) = (u32::from(desc.tag), desc);
                    self.visit_field(idx, w);
                }
            }
        } else {
            let mut limit = u32::MAX;
            loop {
                let next = schema
                    .proto_order
                    .iter()
                    .filter_map(|&idx| {
                        let desc = schema.fields.get(usize::from(idx)).copied()?;
                        let wire = tags.map(u32::from(desc.tag));
                        (desc.tag != 0 && wire < limit).then_some((wire, idx, desc))
                    })
                    .max_by_key(|&(wire, ..)| wire);
                let Some((wire, idx, desc)) = next else { break };
                (w.tag, w.desc) = (wire, desc);
                self.visit_field(idx, w);
                limit = wire;
            }
        }
    }

    fn visit_pb_write(&mut self, idx: u8, op: &mut PbReadOp<'_, '_>) {
        match op {
            PbReadOp::Body(r) => self.visit_field_mut(idx, *r),
            PbReadOp::TypeMetaIn(tm) => self.visit_field_mut(idx, *tm),
        };
    }
}

/// Wire field numbers of a top-level (enveloped) body.
///
/// Every generated message is tagged by its schema, except that
/// `meta.k8s.io/v1beta1` `PartialObjectMetadataList`
/// (`apimachinery@v0.37.3/pkg/apis/meta/v1beta1/types.go:58`) declares
/// `items = 1, metadata = 2` where `meta/v1` (the shared Rust type's schema)
/// declares `metadata = 1, items = 2`. The envelope's `apiVersion` selects
/// the numbering on both encode and decode
/// ([`crate::partial::partial_list_tags`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyTags {
    /// The schema's own tags.
    Schema,
    /// `meta.k8s.io/v1beta1` `PartialObjectMetadataList` (tags 1 and 2
    /// swapped).
    PartialListV1Beta1,
}

impl BodyTags {
    /// The numbering of a top-level body with `msg_id` under envelope `api_version`.
    #[inline]
    pub(crate) fn of_msg(msg_id: MsgId, api_version: &str) -> Self {
        if msg_id == PartialObjectMetadataList::MSG
            && api_version == MetaVersion::V1Beta1.api_version()
        {
            Self::PartialListV1Beta1
        } else {
            Self::Schema
        }
    }

    /// Maps a schema tag to its wire tag and back (an involution).
    #[inline]
    const fn map(self, tag: u32) -> u32 {
        let (meta, items) = partial_list_tags(MetaVersion::V1Beta1);
        match (self, tag) {
            (Self::PartialListV1Beta1, 1) => meta,
            (Self::PartialListV1Beta1, 2) => items,
            _ => tag,
        }
    }
}

const _: () = {
    // The v1 schema numbering is the identity of `BodyTags::Schema`.
    assert!(matches!(partial_list_tags(MetaVersion::V1), (1, 2)));
    assert!(BodyTags::PartialListV1Beta1.map(BodyTags::PartialListV1Beta1.map(1)) == 1);
    assert!(BodyTags::PartialListV1Beta1.map(BodyTags::PartialListV1Beta1.map(2)) == 2);
};

fn unwrapped(mut desc: FieldDesc) -> FieldDesc {
    desc.flags &= !PROTO_WRAPPED;
    desc
}

// ===========================================================================
// Sizing + backward encoding (zero `copy_within` shifts, single allocation).
// ===========================================================================

#[inline]
fn key_len(tag: u32, wire_type: u8) -> usize {
    varint_len((u64::from(tag) << 3) | u64::from(wire_type))
}

#[inline]
fn bytes_field_len(tag: u32, byte_len: usize) -> usize {
    key_len(tag, WT_LEN) + varint_len(usize_u64(byte_len)) + byte_len
}

/// Exact-length protobuf sizer: one O(N) pass, zero allocations, zero writes.
pub(crate) struct PbSizer {
    len: usize,
    tag: u32,
    desc: FieldDesc,
    err: Option<WireError>,
}

impl PbSizer {
    pub(crate) fn new() -> Self {
        Self {
            len: 0,
            tag: 0,
            desc: FieldDesc::new(0, 0, 0, Kind::Msg, rk_api_meta::schema::Shape::Value, 0, 0),
            err: None,
        }
    }

    fn fail(&mut self, e: WireError) {
        if self.err.is_none() {
            self.err = Some(e);
        }
    }

    pub(crate) fn set_tag(&mut self, tag: u32) {
        self.tag = tag;
    }

    pub(crate) fn add_len(&mut self, n: usize) {
        self.len += n;
    }

    pub(crate) fn finish(self) -> Result<usize, WireError> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.len),
        }
    }
}

fn size_body_tagged_dyn(s: &mut PbSizer, m: &dyn DynPbMsg, tags: BodyTags) {
    let schema = match proto_schema_by(m.msg_id(), m.msg_schema()) {
        Ok(sc) => sc,
        Err(e) => return s.fail(e),
    };
    let saved = (s.tag, s.desc);
    m.size_pb_body(s, &schema, tags);
    (s.tag, s.desc) = saved;
}

impl FieldVisitor for PbSizer {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for PbSizer {
    fn bool(&mut self, v: bool) {
        self.u64(u64::from(v));
    }
    fn i32(&mut self, v: i32) {
        self.i64(i64::from(v));
    }
    fn i64(&mut self, v: i64) {
        self.u64(u64::from_ne_bytes(v.to_ne_bytes()));
    }
    fn u32(&mut self, v: u32) {
        self.u64(u64::from(v));
    }
    fn u64(&mut self, v: u64) {
        self.len += key_len(self.tag, WT_VARINT) + varint_len(v);
    }
    fn f64(&mut self, _v: f64) {
        self.len += key_len(self.tag, WT_I64) + 8;
    }
    fn str(&mut self, v: &str) {
        self.len += bytes_field_len(self.tag, v.len());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.len += bytes_field_len(self.tag, v.len());
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        let Some(r) = WellKnownRef::of(v) else {
            return self.fail(pb_err("unsupported well-known type"));
        };
        let n = r.codec().proto_len();
        self.len += bytes_field_len(self.tag, n);
    }
    fn message<M: Message>(&mut self, v: &M) {
        let outer = self.len;
        self.len = 0;
        size_body_tagged_dyn(self, v, BodyTags::Schema);
        let inner = self.len;
        self.len = outer + bytes_field_len(self.tag, inner);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        if !self.desc.has(PROTO_WRAPPED) {
            v.iter().for_each(|item| item.accept(self));
            return;
        }
        let saved = (self.tag, self.desc);
        let outer = self.len;
        self.len = 0;
        (self.tag, self.desc) = (1, unwrapped(saved.1));
        v.iter().for_each(|item| item.accept(self));
        let inner = self.len;
        (self.tag, self.desc) = saved;
        self.len = outer + bytes_field_len(self.tag, inner);
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        let tag = self.tag;
        let desc = self.desc;
        let mut total = self.len;
        let mut err = self.err.take();
        for (k, item) in v {
            let mut entry = PbSizer {
                len: bytes_field_len(1, k.len()),
                tag: 2,
                desc,
                err: None,
            };
            item.accept(&mut entry);
            if err.is_none() {
                err = entry.err;
            }
            total += bytes_field_len(tag, entry.len);
        }
        self.len = total;
        self.err = err;
    }
}

/// Backward body writer: writes directly into a pre-sized slice region
/// `out[start..end]` from `end` down to `start` in descending field order so
/// every nested message length is known before its prefix is emitted — zero
/// `copy_within` shifts and zero extra allocations.
pub(crate) struct PbBackWriter<'o> {
    pub(crate) out: &'o mut Vec<u8>,
    pos: usize,
    tag: u32,
    desc: FieldDesc,
    err: Option<WireError>,
}

impl<'o> PbBackWriter<'o> {
    pub(crate) fn new(out: &'o mut Vec<u8>, end: usize) -> Self {
        Self {
            out,
            pos: end,
            tag: 0,
            desc: FieldDesc::new(0, 0, 0, Kind::Msg, rk_api_meta::schema::Shape::Value, 0, 0),
            err: None,
        }
    }

    fn fail(&mut self, e: WireError) {
        if self.err.is_none() {
            self.err = Some(e);
        }
    }

    pub(crate) fn finish(self) -> Result<(), WireError> {
        self.err.map_or(Ok(()), Err)
    }

    pub(crate) fn set_tag(&mut self, tag: u32) {
        self.tag = tag;
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub(crate) fn put_slice_back(&mut self, bytes: &[u8]) {
        let new_pos = self.pos.saturating_sub(bytes.len());
        if let Some(dst) = self.out.get_mut(new_pos..self.pos) {
            dst.copy_from_slice(bytes);
        }
        self.pos = new_pos;
    }

    #[inline]
    pub(crate) fn put_varint_back(&mut self, mut v: u64) {
        if v < 0x80 {
            let b = [low7(v)];
            self.put_slice_back(&b);
            return;
        }
        let mut buf = [0_u8; 10];
        let mut n = 0_usize;
        while v >= 0x80 {
            if let Some(slot) = buf.get_mut(n) {
                *slot = low7(v) | 0x80;
            }
            n += 1;
            v >>= 7;
        }
        if let Some(slot) = buf.get_mut(n) {
            *slot = low7(v);
        }
        n += 1;
        if let Some(slice) = buf.get(..n) {
            self.put_slice_back(slice);
        }
    }

    #[inline]
    pub(crate) fn put_key_back(&mut self, tag: u32, wire_type: u8) {
        self.put_varint_back((u64::from(tag) << 3) | u64::from(wire_type));
    }

    #[inline]
    fn put_bytes_back(&mut self, tag: u32, bytes: &[u8]) {
        self.put_slice_back(bytes);
        self.put_varint_back(usize_u64(bytes.len()));
        self.put_key_back(tag, WT_LEN);
    }

    fn map_entry_back<T: Value>(&mut self, k: &str, item: &T) {
        let tag = self.tag;
        let entry_end = self.pos;
        self.tag = 2;
        item.accept(self);
        self.put_bytes_back(1, k.as_bytes());
        self.tag = tag;
        let entry_len = entry_end.saturating_sub(self.pos);
        self.put_varint_back(usize_u64(entry_len));
        self.put_key_back(tag, WT_LEN);
    }
}

fn write_body_back_tagged_dyn(w: &mut PbBackWriter<'_>, m: &dyn DynPbMsg, tags: BodyTags) {
    let schema = match proto_schema_by(m.msg_id(), m.msg_schema()) {
        Ok(s) => s,
        Err(e) => return w.fail(e),
    };
    let saved = (w.tag, w.desc);
    m.write_pb_body_back(w, &schema, tags);
    (w.tag, w.desc) = saved;
}

impl FieldVisitor for PbBackWriter<'_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for PbBackWriter<'_> {
    fn bool(&mut self, v: bool) {
        self.u64(u64::from(v));
    }
    fn i32(&mut self, v: i32) {
        self.i64(i64::from(v));
    }
    fn i64(&mut self, v: i64) {
        self.u64(u64::from_ne_bytes(v.to_ne_bytes()));
    }
    fn u32(&mut self, v: u32) {
        self.u64(u64::from(v));
    }
    fn u64(&mut self, v: u64) {
        self.put_varint_back(v);
        self.put_key_back(self.tag, WT_VARINT);
    }
    fn f64(&mut self, v: f64) {
        self.put_slice_back(&v.to_bits().to_le_bytes());
        self.put_key_back(self.tag, WT_I64);
    }
    fn str(&mut self, v: &str) {
        self.put_bytes_back(self.tag, v.as_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.put_bytes_back(self.tag, v);
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        let Some(r) = WellKnownRef::of(v) else {
            return self.fail(pb_err("unsupported well-known type"));
        };
        let codec = r.codec();
        let wlen = codec.proto_len();
        if wlen > 0 {
            let tail = self.out.len();
            codec.write_proto(self.out);
            let written = self.out.len().saturating_sub(tail);
            let new_pos = self.pos.saturating_sub(written);
            self.out.copy_within(tail..tail + written, new_pos);
            self.out.truncate(tail);
            self.pos = new_pos;
        }
        self.put_varint_back(usize_u64(wlen));
        self.put_key_back(self.tag, WT_LEN);
    }
    fn message<M: Message>(&mut self, v: &M) {
        let msg_end = self.pos;
        write_body_back_tagged_dyn(self, v, BodyTags::Schema);
        let msg_len = msg_end.saturating_sub(self.pos);
        self.put_varint_back(usize_u64(msg_len));
        self.put_key_back(self.tag, WT_LEN);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        if !self.desc.has(PROTO_WRAPPED) {
            v.iter().rev().for_each(|item| item.accept(self));
            return;
        }
        let saved = (self.tag, self.desc);
        let list_end = self.pos;
        (self.tag, self.desc) = (1, unwrapped(saved.1));
        v.iter().rev().for_each(|item| item.accept(self));
        (self.tag, self.desc) = saved;
        let list_len = list_end.saturating_sub(self.pos);
        self.put_varint_back(usize_u64(list_len));
        self.put_key_back(self.tag, WT_LEN);
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        for (k, item) in v.iter().rev() {
            self.map_entry_back(k, item);
        }
    }
}

/// Exact encoded byte length of `m`'s gogo protobuf body (no envelope),
/// as written by [`encode_protobuf_body`].
pub fn encode_protobuf_body_len<M: Message>(m: &M) -> Result<usize, WireError> {
    encode_protobuf_body_len_dyn(m)
}

fn encode_protobuf_body_len_dyn(m: &dyn DynPbMsg) -> Result<usize, WireError> {
    let mut s = PbSizer::new();
    size_body_tagged_dyn(&mut s, m, BodyTags::Schema);
    s.finish()
}

/// Exact encoded byte length of `m`'s `k8s\0` protobuf envelope (as written by
/// [`encode_protobuf`]).
pub fn encode_protobuf_len<M: Message>(m: &M) -> Result<usize, WireError> {
    encode_protobuf_len_dyn(m)
}

fn encode_protobuf_len_dyn(m: &dyn DynPbMsg) -> Result<usize, WireError> {
    let msg_id = m.msg_id();
    let schema = proto_schema_by(msg_id, m.msg_schema())?;
    let mut tm = TypeMetaLen {
        msg_id,
        tm_len: 0,
        found: false,
        tags: BodyTags::Schema,
    };
    if let Some(idx) = type_meta_field(&schema) {
        let mut op = PbWriteOp::TypeMetaLen(&mut tm);
        m.visit_pb_read(idx, &mut op);
    }
    let tm_inner = if tm.found { tm.tm_len } else { 4 };
    let mut s = PbSizer::new();
    size_body_tagged_dyn(&mut s, m, tm.tags);
    let body_len = s.finish()?;
    Ok(MAGIC.len() + bytes_field_len(1, tm_inner) + bytes_field_len(2, body_len) + 4)
}

struct TypeMetaLen {
    msg_id: MsgId,
    tm_len: usize,
    found: bool,
    tags: BodyTags,
}

impl FieldVisitor for TypeMetaLen {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        if let Some(tm) = (value as &dyn Any).downcast_ref::<TypeMeta>() {
            self.tm_len =
                bytes_field_len(1, tm.api_version.len()) + bytes_field_len(2, tm.kind.len());
            self.found = true;
            self.tags = BodyTags::of_msg(self.msg_id, &tm.api_version);
        }
    }
}

/// gogo `Marshal()` of `m` (no envelope) appended to `out`.
pub fn encode_protobuf_body<M: Message>(m: &M, out: &mut Vec<u8>) -> Result<(), WireError> {
    encode_protobuf_body_dyn(m, out)
}

/// gogo `Marshal()` of `m` (no envelope) appended to `out`, reusing a
/// precomputed `body_len` from [`encode_protobuf_body_len`] so streaming LIST
/// encoders avoid a second [`PbSizer`] traversal over every item's fields.
pub fn encode_protobuf_body_with_len<M: Message>(
    m: &M,
    body_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    encode_protobuf_body_with_len_dyn(m, body_len, out)
}

fn encode_protobuf_body_dyn(m: &dyn DynPbMsg, out: &mut Vec<u8>) -> Result<(), WireError> {
    let mut s = PbSizer::new();
    size_body_tagged_dyn(&mut s, m, BodyTags::Schema);
    let body_len = s.finish()?;
    encode_protobuf_body_with_len_dyn(m, body_len, out)
}

fn encode_protobuf_body_with_len_dyn(
    m: &dyn DynPbMsg,
    body_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let start = out.len();
    let end = start.saturating_add(body_len);
    out.resize(end, 0);
    let mut w = PbBackWriter::new(out, end);
    write_body_back_tagged_dyn(&mut w, m, BodyTags::Schema);
    w.finish()
}

/// Appends `runtime.TypeMeta{apiVersion, kind}`'s body prefixed by its tag and
/// exact varint length.
fn write_runtime_type_meta_field(out: &mut Vec<u8>, api_version: &str, kind: &str) {
    let tm_len = bytes_field_len(1, api_version.len()) + bytes_field_len(2, kind.len());
    put_key(out, 1, WT_LEN);
    put_varint(out, usize_u64(tm_len));
    put_bytes(out, 1, api_version.as_bytes());
    put_bytes(out, 2, kind.as_bytes());
}

/// Index of `M`'s inline `metav1.TypeMeta` field.
pub(crate) fn type_meta_field(schema: &Schema) -> Option<u8> {
    let idx = schema
        .fields
        .iter()
        .position(|f| f.tag == 0 && f.has(INLINE) && f.msg == TypeMeta::MSG)?;
    u8::try_from(idx).ok()
}

/// Writes the inline `TypeMeta` of an object as field 1 (`runtime.TypeMeta`).
struct TypeMetaOut<'o> {
    msg_id: MsgId,
    out: &'o mut Vec<u8>,
    found: bool,
    tags: BodyTags,
}

impl FieldVisitor for TypeMetaOut<'_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        if let Some(tm) = (value as &dyn Any).downcast_ref::<TypeMeta>() {
            write_runtime_type_meta_field(self.out, &tm.api_version, &tm.kind);
            self.found = true;
            self.tags = BodyTags::of_msg(self.msg_id, &tm.api_version);
        }
    }
}

/// Upstream `protobuf.Serializer.Encode`: [`MAGIC`] + `runtime.Unknown`
/// whose `TypeMeta` comes from the object's own (inline) `TypeMeta`.
///
/// The body is numbered for that `apiVersion`: a `PartialObjectMetadataList`
/// labelled `meta.k8s.io/v1beta1` gets the v1beta1 tags (`items = 1,
/// metadata = 2`, see [`crate::partial::partial_list_tags`]).
pub fn encode_protobuf<M: Message>(m: &M, out: &mut Vec<u8>) -> Result<(), WireError> {
    encode_protobuf_dyn(m, out)
}

fn encode_protobuf_dyn(m: &dyn DynPbMsg, out: &mut Vec<u8>) -> Result<(), WireError> {
    let msg_id = m.msg_id();
    let schema = proto_schema_by(msg_id, m.msg_schema())?;
    let mut tm_probe = TypeMetaLen {
        msg_id,
        tm_len: 0,
        found: false,
        tags: BodyTags::Schema,
    };
    if let Some(idx) = type_meta_field(&schema) {
        let mut op = PbWriteOp::TypeMetaLen(&mut tm_probe);
        m.visit_pb_read(idx, &mut op);
    }
    let tm_inner = if tm_probe.found { tm_probe.tm_len } else { 4 };
    let tags = tm_probe.tags;
    let mut s = PbSizer::new();
    size_body_tagged_dyn(&mut s, m, tags);
    let body_len = s.finish()?;
    let total = MAGIC.len() + bytes_field_len(1, tm_inner) + bytes_field_len(2, body_len) + 4;
    out.reserve(total);
    out.extend_from_slice(&MAGIC);
    let mut tm = TypeMetaOut {
        msg_id,
        out: &mut *out,
        found: false,
        tags,
    };
    if let Some(idx) = type_meta_field(&schema) {
        let mut op = PbWriteOp::TypeMetaOut(&mut tm);
        m.visit_pb_read(idx, &mut op);
    }
    if !tm.found {
        write_runtime_type_meta_field(out, "", "");
    }
    write_envelope_raw_sized_dyn(m, out, tags, body_len)
}

/// Like [`encode_protobuf`] with an explicit `apiVersion` / `kind` (the
/// serializer's GVK, as set by the versioning codec); the body is numbered
/// for `api_version` like [`encode_protobuf`].
pub fn encode_protobuf_as<M: Message>(
    m: &M,
    api_version: &str,
    kind: &str,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    encode_protobuf_as_dyn(m, api_version, kind, out)
}

fn encode_protobuf_as_dyn(
    m: &dyn DynPbMsg,
    api_version: &str,
    kind: &str,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let msg_id = m.msg_id();
    proto_schema_by(msg_id, m.msg_schema())?;
    let tags = BodyTags::of_msg(msg_id, api_version);
    let mut s = PbSizer::new();
    size_body_tagged_dyn(&mut s, m, tags);
    let body_len = s.finish()?;
    let tm_inner = bytes_field_len(1, api_version.len()) + bytes_field_len(2, kind.len());
    let total = MAGIC.len() + bytes_field_len(1, tm_inner) + bytes_field_len(2, body_len) + 4;
    out.reserve(total);
    write_envelope_header(out, api_version, kind, body_len);
    write_body_and_trailer_dyn(m, out, tags, body_len)
}

/// Writes [`MAGIC`] + `typeMeta` + field-2 (`raw`) tag and exact length prefix.
pub(crate) fn write_envelope_header(
    out: &mut Vec<u8>,
    api_version: &str,
    kind: &str,
    body_len: usize,
) {
    out.extend_from_slice(&MAGIC);
    write_runtime_type_meta_field(out, api_version, kind);
    put_key(out, 2, WT_LEN);
    put_varint(out, usize_u64(body_len));
}

/// Byte size of one length-delimited protobuf field (`tag`, varint `payload_len`,
/// and `payload_len` payload bytes).
#[must_use]
pub fn protobuf_len_field_size(tag: u32, payload_len: usize) -> usize {
    bytes_field_len(tag, payload_len)
}

/// Appends the tag + length varint prefix of one length-delimited protobuf field.
pub fn write_protobuf_len_field_prefix(out: &mut Vec<u8>, tag: u32, payload_len: usize) {
    put_key(out, tag, WT_LEN);
    put_varint(out, usize_u64(payload_len));
}

/// Appends the `k8s\0` + `runtime.Unknown` header (`typeMeta` + field-2 `raw`
/// length prefix for `body_len` bytes) so callers can stream the body into a
/// compressor and finish with [`write_protobuf_envelope_trailer`].
pub fn write_protobuf_envelope_header(
    out: &mut Vec<u8>,
    api_version: &str,
    kind: &str,
    body_len: usize,
) {
    write_envelope_header(out, api_version, kind, body_len);
}

/// Appends the 4-byte `runtime.Unknown` trailer (`contentEncoding=""`,
/// `contentType=""`).
pub fn write_protobuf_envelope_trailer(out: &mut Vec<u8>) {
    write_envelope_trailer(out);
}

/// Appends the empty `contentEncoding` / `contentType` envelope trailer.
pub(crate) fn write_envelope_trailer(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
}

fn write_envelope_raw_sized_dyn(
    m: &dyn DynPbMsg,
    out: &mut Vec<u8>,
    tags: BodyTags,
    body_len: usize,
) -> Result<(), WireError> {
    put_key(out, 2, WT_LEN);
    put_varint(out, usize_u64(body_len));
    write_body_and_trailer_dyn(m, out, tags, body_len)
}

fn write_body_and_trailer_dyn(
    m: &dyn DynPbMsg,
    out: &mut Vec<u8>,
    tags: BodyTags,
    body_len: usize,
) -> Result<(), WireError> {
    let start = out.len();
    let end = start + body_len;
    out.resize(end, 0);
    let mut w = PbBackWriter::new(out, end);
    write_body_back_tagged_dyn(&mut w, m, tags);
    w.finish()?;
    write_envelope_trailer(out);
    Ok(())
}

// ===========================================================================
// Envelope parsing.
// ===========================================================================

/// A parsed `k8s\0` envelope (`runtime.Unknown`), borrowing the input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unknown<'a> {
    /// `typeMeta.apiVersion`.
    pub api_version: &'a str,
    /// `typeMeta.kind`.
    pub kind: &'a str,
    /// The object body.
    pub raw: &'a [u8],
    /// `contentEncoding` (always empty upstream).
    pub content_encoding: &'a str,
    /// `contentType` (always empty upstream).
    pub content_type: &'a str,
}

const _: () = assert!(core::mem::size_of::<Unknown<'_>>() <= 80);

fn utf8(b: &[u8]) -> Result<&str, WireError> {
    std::str::from_utf8(b).map_err(|_e| pb_err("invalid UTF-8 in string field"))
}

fn len_field<'a>(val: WireVal<'a>) -> Result<&'a [u8], WireError> {
    match val {
        WireVal::Bytes(b) => Ok(b),
        _ => Err(pb_err("wrong wire type in runtime.Unknown")),
    }
}

/// Parses `runtime.TypeMeta{1: apiVersion, 2: kind}`.
fn parse_type_meta<'a>(b: &'a [u8], u: &mut Unknown<'a>) -> Result<(), WireError> {
    let mut i = 0;
    while i < b.len() {
        let (tag, val) = next_field(b, &mut i).map_err(pb_err)?;
        match tag {
            1 => u.api_version = utf8(len_field(val)?)?,
            2 => u.kind = utf8(len_field(val)?)?,
            _ => {}
        }
    }
    Ok(())
}

/// Splits [`MAGIC`] + `runtime.Unknown` (unknown fields skipped).
pub fn parse_unknown(data: &[u8]) -> Result<Unknown<'_>, WireError> {
    let Some(body) = data.strip_prefix(&MAGIC) else {
        return Err(pb_err(
            "provided data does not appear to be a protobuf message, expected prefix [107 56 115 0]",
        ));
    };
    let mut u = Unknown::default();
    let mut i = 0;
    while i < body.len() {
        let (tag, val) = next_field(body, &mut i).map_err(pb_err)?;
        match tag {
            1 => parse_type_meta(len_field(val)?, &mut u)?,
            2 => u.raw = len_field(val)?,
            3 => u.content_encoding = utf8(len_field(val)?)?,
            4 => u.content_type = utf8(len_field(val)?)?,
            _ => {}
        }
    }
    Ok(u)
}

// ===========================================================================
// Decoding.
// ===========================================================================

/// Body reader: holds the current field occurrence.
pub(crate) struct PbReader<'a> {
    val: WireVal<'a>,
    desc: FieldDesc,
    msg: &'static str,
    depth: u16,
    max_depth: u16,
    /// Element / memory amplification budget ([`DecodeOptions::max_elements`],
    /// [`DecodeOptions::max_decoded_bytes`]).
    budget: Budget,
    err: Option<WireError>,
}

impl<'a> PbReader<'a> {
    pub(crate) fn new(opts: &DecodeOptions) -> Self {
        Self {
            val: WireVal::Varint(0),
            desc: FieldDesc::new(0, 0, 0, Kind::Msg, rk_api_meta::schema::Shape::Value, 0, 0),
            msg: "",
            depth: 0,
            max_depth: opts.max_depth.min(crate::json::MAX_DEPTH_LIMIT),
            budget: Budget::new(opts),
            err: None,
        }
    }

    /// Charges one decoded element of `bytes` in-memory bytes against the
    /// amplification budget; `false` (and an error) once it is exhausted.
    fn charge(&mut self, bytes: usize) -> bool {
        match self.budget.charge(bytes, "protobuf") {
            Ok(()) => true,
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }

    /// Charges `bytes` against the decoded-memory budget without consuming an
    /// element slot (for `Option<Box<T>>` and raw well-known copies).
    fn charge_bytes(&mut self, bytes: usize) -> bool {
        match self.budget.charge_bytes(bytes, "protobuf") {
            Ok(()) => true,
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }

    fn ok(&self) -> bool {
        self.err.is_none()
    }

    fn fail(&mut self, e: WireError) {
        if self.err.is_none() {
            self.err = Some(e);
        }
    }

    pub(crate) fn finish(self) -> Result<(), WireError> {
        self.err.map_or(Ok(()), Err)
    }

    #[cold]
    #[inline(never)]
    fn wrong(&mut self) {
        let e = wrong_wire_type(self.msg, self.desc, self.val);
        self.fail(e);
    }

    fn varint(&mut self) -> Option<u64> {
        if let WireVal::Varint(v) = self.val {
            return Some(v);
        }
        self.wrong();
        None
    }

    fn body(&mut self) -> Option<&'a [u8]> {
        if let WireVal::Bytes(b) = self.val {
            return Some(b);
        }
        self.wrong();
        None
    }

    /// Enters one message level (bounded).
    fn enter(&mut self) -> bool {
        if self.depth >= self.max_depth {
            let e = err_limit(
                WireErrorKind::TooDeep,
                "protobuf nesting too deep",
                usize::from(self.max_depth),
                usize::from(self.depth) + 1,
            );
            self.fail(e);
            return false;
        }
        self.depth += 1;
        true
    }
}

/// Merges the gogo body `b` into `m`.
#[inline]
pub(crate) fn read_body<'a, M: Message>(r: &mut PbReader<'a>, b: &'a [u8], m: &mut M) {
    read_body_tagged_dyn(r, b, m, BodyTags::Schema);
}

/// [`read_body`] of a body numbered by `tags`.
fn read_body_tagged_dyn<'a>(
    r: &mut PbReader<'a>,
    b: &'a [u8],
    m: &mut dyn DynPbMsg,
    tags: BodyTags,
) {
    let schema = match proto_schema_by(m.msg_id(), m.msg_schema()) {
        Ok(s) => s,
        Err(e) => return r.fail(e),
    };
    if !r.enter() {
        return;
    }
    let saved = (r.val, r.desc, r.msg);
    r.msg = schema.name;
    let mut i = 0;
    while i < b.len() && r.ok() {
        match next_field(b, &mut i) {
            Ok((tag, val)) => read_field_dyn(r, &schema, m, tags.map(tag), val),
            Err(what) => r.fail(pb_err(what)),
        }
    }
    (r.val, r.desc, r.msg) = saved;
    r.depth -= 1;
}

fn read_field_dyn<'a>(
    r: &mut PbReader<'a>,
    schema: &Schema,
    m: &mut dyn DynPbMsg,
    tag: u32,
    val: WireVal<'a>,
) {
    let Some(idx) = schema.field_for_tag(tag) else {
        return;
    };
    let (Some(desc), Ok(idx)) = (schema.fields.get(idx).copied(), u8::try_from(idx)) else {
        return;
    };
    (r.val, r.desc) = (val, desc);
    let mut op = PbReadOp::Body(r);
    m.visit_pb_write(idx, &mut op);
}

impl FieldVisitorMut for PbReader<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

/// Element encoding of a packable scalar list: `Some(None)` = varints,
/// `Some(Some(8))` = fixed64.
fn packed_width(desc: FieldDesc) -> Option<Option<usize>> {
    match desc.kind() {
        Kind::Bool | Kind::I32 | Kind::I64 | Kind::U32 | Kind::U64 => Some(None),
        Kind::F64 => Some(Some(8)),
        _ => None,
    }
}

/// Next element of a packed run.
fn next_packed<'a>(b: &[u8], i: &mut usize, width: Option<usize>) -> Option<WireVal<'a>> {
    match width {
        None => read_varint(b, i).map(WireVal::Varint),
        Some(_) => fixed(b, i).map(|a| WireVal::Fixed64(u64::from_le_bytes(a))),
    }
}

fn truncate_u32(v: u64) -> u32 {
    u32::try_from(v & 0xffff_ffff).unwrap_or(0)
}

impl<'a> PbReader<'a> {
    fn push_elem<T: Value + Default>(&mut self, val: WireVal<'a>, v: &mut Vec<T>) {
        if !self.charge(core::mem::size_of::<T>()) {
            return;
        }
        self.val = val;
        let mut item = T::default();
        item.accept_mut(self);
        v.push(item);
    }

    fn read_packed<T: Value + Default>(
        &mut self,
        b: &'a [u8],
        width: Option<usize>,
        v: &mut Vec<T>,
    ) {
        let mut i = 0;
        while i < b.len() && self.ok() {
            match next_packed(b, &mut i, width) {
                Some(val) => self.push_elem(val, v),
                None => self.fail(pb_err("truncated packed repeated field")),
            }
        }
    }

    fn read_wrapped<T: Value + Default>(&mut self, b: &'a [u8], v: &mut Vec<T>) {
        let saved = self.desc;
        self.desc = unwrapped(saved);
        let mut i = 0;
        while i < b.len() && self.ok() {
            match next_field(b, &mut i) {
                Ok((1, val)) => self.push_elem(val, v),
                Ok(_) => {}
                Err(what) => self.fail(pb_err(what)),
            }
        }
        self.desc = saved;
    }

    fn read_entry<T: Value + Default>(&mut self, b: &'a [u8], v: &mut BTreeMap<String, T>) {
        let entry = core::mem::size_of::<T>() + core::mem::size_of::<String>();
        if !self.charge(entry.saturating_add(b.len())) {
            return;
        }
        let mut key: &str = "";
        let mut item = T::default();
        let mut i = 0;
        while i < b.len() && self.ok() {
            match next_field(b, &mut i) {
                Ok((1, WireVal::Bytes(k))) => match utf8(k) {
                    Ok(k) => key = k,
                    Err(e) => self.fail(e),
                },
                Ok((2, val)) => {
                    self.val = val;
                    item.accept_mut(self);
                }
                Ok(_) => {}
                Err(what) => self.fail(pb_err(what)),
            }
        }
        if self.ok() {
            v.insert(key.to_owned(), item);
        }
    }
}

impl ValueVisitorMut for PbReader<'_> {
    fn bool(&mut self, v: &mut bool) {
        if let Some(x) = self.varint() {
            *v = x != 0;
        }
    }
    fn i32(&mut self, v: &mut i32) {
        if let Some(x) = self.varint() {
            *v = i32::from_ne_bytes(truncate_u32(x).to_ne_bytes());
        }
    }
    fn i64(&mut self, v: &mut i64) {
        if let Some(x) = self.varint() {
            *v = i64::from_ne_bytes(x.to_ne_bytes());
        }
    }
    fn u32(&mut self, v: &mut u32) {
        if let Some(x) = self.varint() {
            *v = truncate_u32(x);
        }
    }
    fn u64(&mut self, v: &mut u64) {
        if let Some(x) = self.varint() {
            *v = x;
        }
    }
    fn f64(&mut self, v: &mut f64) {
        match self.val {
            WireVal::Fixed64(b) => *v = f64::from_bits(b),
            _ => self.wrong(),
        }
    }
    fn string(&mut self, v: &mut String) {
        let Some(b) = self.body() else { return };
        match utf8(b) {
            Ok(s) => {
                v.clear();
                v.push_str(s);
            }
            Err(e) => self.fail(e),
        }
    }
    fn bytes(&mut self, v: &mut Vec<u8>) {
        if let Some(b) = self.body() {
            v.clear();
            v.extend_from_slice(b);
        }
    }
    fn well_known<W: WellKnown>(&mut self, v: &mut W) {
        let Some(b) = self.body() else { return };
        match WellKnownMut::of(v) {
            Some(WellKnownMut::Json(x)) => self.read_proto_raw(b, |raw| x.set_raw_bytes(raw)),
            Some(WellKnownMut::RawExtension(x)) => {
                self.read_proto_raw(b, |raw| x.set_raw_bytes(raw));
            }
            Some(WellKnownMut::FieldsV1(x)) => self.read_proto_raw(b, |raw| x.set_raw_bytes(raw)),
            Some(WellKnownMut::Any(x)) => {
                let raw = match rk_api_meta::scan_raw_field(b) {
                    Ok(Some(raw)) => raw,
                    Ok(None) => return,
                    Err(e) => {
                        self.fail(well_known_err(self.msg, self.desc, &e));
                        return;
                    }
                };
                let mut tmp = rk_api_meta::Any::default();
                match tmp.read_json_bounded(raw, self.budget.bytes_left()) {
                    Ok(canon_len) => {
                        if canon_len > 0 && !self.charge_bytes(canon_len) {
                            return;
                        }
                        *x = tmp;
                    }
                    Err(e) if e.kind() == rk_api_meta::ErrorKind::BudgetExceeded => {
                        self.fail(self.budget.memory_exceeded("protobuf"));
                    }
                    Err(e) => {
                        self.fail(well_known_err(self.msg, self.desc, &e));
                    }
                }
            }
            Some(w) => {
                if let Err(e) = w.codec().read_proto(b) {
                    self.fail(well_known_err(self.msg, self.desc, &e));
                }
            }
            None => self.fail(pb_err("unsupported well-known type")),
        }
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        // A nested message is one decoded element (JSON's `read_message`
        // charges every nested `{` the same way, so `{"metadata":{}}` and a
        // zero-length `metadata` field each cost exactly one); it lives
        // inline in its parent, so it claims no extra bytes. Only nested
        // bodies reach here: the top-level body enters `read_body_tagged`.
        let Some(b) = self.body() else { return };
        if self.charge(0) {
            read_body(self, b, v);
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if let Some(inner) = v.as_mut() {
            inner.accept_mut(self);
        } else {
            if T::DEFAULT_HEAP_BYTES > 0 && !self.charge_bytes(T::DEFAULT_HEAP_BYTES) {
                return;
            }
            let mut tmp = T::default();
            tmp.accept_mut(self);
            if self.ok() {
                *v = Some(tmp);
            }
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        match (self.val, packed_width(self.desc)) {
            (WireVal::Bytes(b), _) if self.desc.has(PROTO_WRAPPED) => self.read_wrapped(b, v),
            (WireVal::Bytes(b), Some(width)) => self.read_packed(b, width, v),
            (val, _) => self.push_elem(val, v),
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        if let Some(b) = self.body() {
            self.read_entry(b, v);
        }
    }
}

impl PbReader<'_> {
    /// Extracts the winning borrowed field-1 slice via the single `pb.rs`
    /// wire-skipper (`scan_raw_field`), charges its exact byte length to the
    /// decoded-memory budget BEFORE copying, and propagates wire errors.
    fn read_proto_raw(
        &mut self,
        body: &[u8],
        set: impl FnOnce(&[u8]) -> Result<(), rk_api_meta::Error>,
    ) {
        let raw = match rk_api_meta::scan_raw_field(body) {
            Ok(Some(raw)) => raw,
            Ok(None) => return,
            Err(e) => {
                self.fail(well_known_err(self.msg, self.desc, &e));
                return;
            }
        };
        if !raw.is_empty() && !self.charge_bytes(raw.len()) {
            return;
        }
        if let Err(e) = set(raw) {
            self.fail(well_known_err(self.msg, self.desc, &e));
        }
    }
}

#[cold]
#[inline(never)]
fn well_known_err(msg: &str, desc: FieldDesc, e: &rk_api_meta::Error) -> WireError {
    err(
        WireErrorKind::Protobuf,
        format!(
            "proto: invalid {:?} in field {msg}.{}: {e}",
            desc.kind(),
            desc.tag
        ),
    )
}

/// gogo `Unmarshal()` of a body (no envelope) into a default `M` (schema
/// numbering: `meta/v1` for `PartialObjectMetadataList`).
pub fn decode_protobuf_body<M: Message>(body: &[u8], opts: &DecodeOptions) -> Result<M, WireError> {
    let mut m = M::default();
    decode_body_tagged_dyn(body, opts, BodyTags::Schema, &mut m)?;
    Ok(m)
}

fn decode_body_tagged_dyn(
    body: &[u8],
    opts: &DecodeOptions,
    tags: BodyTags,
    m: &mut dyn DynPbMsg,
) -> Result<(), WireError> {
    if body.len() > opts.max_len {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "protobuf body too large",
            opts.max_len,
            body.len(),
        ));
    }
    let mut r = PbReader::new(opts);
    read_body_tagged_dyn(&mut r, body, m, tags);
    r.finish()
}

/// Sets the inline `TypeMeta` of a decoded object: `apiVersion` is
/// `group/version` (`version` alone when `group` is empty).
struct TypeMetaIn<'u> {
    group: &'u str,
    version: &'u str,
    kind: &'u str,
}

impl FieldVisitorMut for TypeMetaIn<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        if let Some(tm) = (value as &mut dyn Any).downcast_mut::<TypeMeta>() {
            tm.api_version.clear();
            if !self.group.is_empty() {
                tm.api_version.push_str(self.group);
                tm.api_version.push('/');
            }
            tm.api_version.push_str(self.version);
            tm.kind.clear();
            tm.kind.push_str(self.kind);
        }
    }
}

#[cold]
#[inline(never)]
fn missing(what: &str) -> WireError {
    err(
        WireErrorKind::Protobuf,
        format!("Object '{what}' is missing in 'protobuf envelope'"),
    )
}

/// Upstream `protobuf.Serializer.Decode` into `M`
/// (`apimachinery@v0.37.3/pkg/runtime/serializer/protobuf/protobuf.go:429`):
/// parses the envelope, rejects a non-empty `contentEncoding`, defaults an
/// empty `apiVersion` / `kind` from `M`'s registered GVK (`copyKindDefaults`
/// with `ObjectKinds(into)`), and then requires the envelope GVK to *be*
/// `M`'s (`UseOrCreateObject`): a foreign kind is rejected with a codec
/// error instead of decoding foreign bytes into `M` and stamping the wrong
/// kind. A still-missing `kind` / `apiVersion` fails like upstream's
/// `MissingKindErr` / `MissingVersionErr`. Finally `raw` is decoded and the
/// resolved `apiVersion` / `kind` are stamped into the object's inline
/// `TypeMeta`.
///
/// `M`'s GVK is its generated [`Message::GVK`] (every served kind and list
/// of every `rk-api-*` group); for an unregistered `M` (`Status`,
/// `PartialObjectMetadata`, ...) the expected kind is its Go type name and
/// any `apiVersion` is accepted.
pub fn decode_protobuf<M: Message>(data: &[u8], opts: &DecodeOptions) -> Result<M, WireError> {
    let mut m = M::default();
    decode_protobuf_dyn(data, opts, &mut m)?;
    Ok(m)
}

fn decode_protobuf_dyn(
    data: &[u8],
    opts: &DecodeOptions,
    m: &mut dyn DynPbMsg,
) -> Result<(), WireError> {
    if data.len() > opts.max_len {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "protobuf body too large",
            opts.max_len,
            data.len(),
        ));
    }
    let u = parse_unknown(data)?;
    let msg_id = m.msg_id();
    let schema = proto_schema_by(msg_id, m.msg_schema())?;
    let mut stamp = resolve_envelope_gvk(&u, m.msg_gvk(), schema.name)?;
    // The envelope apiVersion selects the body numbering (v1beta1
    // `PartialObjectMetadataList` swaps `items` / `metadata`).
    decode_body_tagged_dyn(u.raw, opts, BodyTags::of_msg(msg_id, u.api_version), m)?;
    if let Some(idx) = type_meta_field(&schema) {
        let mut op = PbReadOp::TypeMetaIn(&mut stamp);
        m.visit_pb_write(idx, &mut op);
    }
    Ok(())
}

/// Decodes only the `ObjectMeta` field (protobuf tag `meta_tag`, typically `1`)
/// from a `k8s\0` protobuf envelope, skipping `spec`, `status`, `data`, and
/// every other top-level field without decoding or allocating them.
///
/// Used by `PartialObjectMetadataList` projections so listing metadata over
/// large objects (`ConfigMap`, `Secret`, `Pod`) avoids allocating payload fields.
pub fn decode_protobuf_metadata_tag(
    data: &[u8],
    meta_tag: u32,
    opts: &DecodeOptions,
) -> Result<rk_api_meta::ObjectMeta, WireError> {
    if data.len() > opts.max_len {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "protobuf body too large",
            opts.max_len,
            data.len(),
        ));
    }
    let u = parse_unknown(data)?;
    if !u.content_encoding.is_empty() {
        return Err(pb_err("unsupported contentEncoding in protobuf envelope"));
    }
    let mut meta = rk_api_meta::ObjectMeta::default();
    let mut r = PbReader::new(opts);
    let mut i = 0_usize;
    while i < u.raw.len() && r.ok() {
        match next_field(u.raw, &mut i) {
            Ok((tag, WireVal::Bytes(b))) if tag == meta_tag => {
                if r.charge(0) {
                    read_body(&mut r, b, &mut meta);
                }
            }
            Ok((tag, _)) if tag == meta_tag => {
                r.fail(pb_err("wrong wire type for metadata field"));
            }
            Ok(_) => {}
            Err(what) => r.fail(pb_err(what)),
        }
    }
    r.finish()?;
    Ok(meta)
}

/// Decodes only the `metadata: ObjectMeta` field of `M` from a `k8s\0` protobuf
/// envelope, validating the envelope GVK against `M` and skipping all other
/// fields (`spec`, `status`, `data`) without decoding or allocating them.
pub fn decode_protobuf_metadata<M: Message>(
    data: &[u8],
    opts: &DecodeOptions,
) -> Result<rk_api_meta::ObjectMeta, WireError> {
    if data.len() > opts.max_len {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "protobuf body too large",
            opts.max_len,
            data.len(),
        ));
    }
    let schema = proto_schema::<M>()?;
    let meta_idx = crate::partial::object_meta_field::<M>()?;
    let meta_tag = schema
        .fields
        .get(usize::from(meta_idx))
        .map_or(1_u32, |f| u32::from(f.tag));
    let u = parse_unknown(data)?;
    let _stamp = resolve_envelope_gvk(&u, M::GVK, schema.name)?;
    let mut meta = rk_api_meta::ObjectMeta::default();
    let mut r = PbReader::new(opts);
    let mut i = 0_usize;
    while i < u.raw.len() && r.ok() {
        match next_field(u.raw, &mut i) {
            Ok((tag, WireVal::Bytes(b))) if tag == meta_tag => {
                if r.charge(0) {
                    read_body(&mut r, b, &mut meta);
                }
            }
            Ok((tag, _)) if tag == meta_tag => {
                r.fail(pb_err("wrong wire type for metadata field"));
            }
            Ok(_) => {}
            Err(what) => r.fail(pb_err(what)),
        }
    }
    r.finish()?;
    Ok(meta)
}

/// Zero-allocation extraction of a nested string field along `tag_path` inside
/// a `k8s\0` protobuf envelope (e.g. `&[2, 10]` for `Pod.spec.nodeName`).
///
/// Follows protobuf merge semantics (later occurrences override earlier ones),
/// returns `Ok(None)` if the path or field is absent, and never allocates.
pub fn extract_protobuf_nested_str<'a>(
    data: &'a [u8],
    tag_path: &[u32],
) -> Result<Option<&'a str>, WireError> {
    let Some((&first, rest)) = tag_path.split_first() else {
        return Ok(None);
    };
    let u = parse_unknown(data)?;
    extract_nested_str_body(u.raw, first, rest)
}

fn extract_nested_str_body<'a>(
    body: &'a [u8],
    target: u32,
    rest: &[u32],
) -> Result<Option<&'a str>, WireError> {
    let mut found: Option<&'a str> = None;
    let mut i = 0_usize;
    while i < body.len() {
        let (tag, val) = next_field(body, &mut i).map_err(pb_err)?;
        if tag != target {
            continue;
        }
        let WireVal::Bytes(b) = val else {
            return Err(pb_err("wrong wire type along protobuf path"));
        };
        if let Some((&next, tail)) = rest.split_first() {
            if let Some(s) = extract_nested_str_body(b, next, tail)? {
                found = Some(s);
            }
        } else {
            found = Some(utf8(b)?);
        }
    }
    Ok(found)
}

pub use rk_api_meta::schema::Gvk;

/// The served GVK of `M` ([`Message::GVK`]): every generated served kind and
/// `<Kind>List` of *every* `rk-api-*` group carries it statically, so a
/// type's GVK never depends on which group tables this kernel links (an
/// `events.k8s.io/v1` `Event` is distinct from the core `v1` `Event`).
#[inline]
#[must_use]
pub const fn registered_gvk<M: Message>() -> Option<Gvk> {
    M::GVK
}

/// Envelope GVK defaulting + verification against `M` (see
/// [`decode_protobuf`]); returns the `TypeMeta` stamp.
fn resolve_envelope_gvk<'a>(
    u: &Unknown<'a>,
    gvk: Option<Gvk>,
    type_name: &'static str,
) -> Result<TypeMetaIn<'a>, WireError> {
    if !u.content_encoding.is_empty() {
        return Err(pb_err("unsupported contentEncoding in protobuf envelope"));
    }
    let want_kind = gvk.map_or(type_name, |g| g.kind);
    let kind = if u.kind.is_empty() { want_kind } else { u.kind };
    if kind != want_kind {
        return Err(foreign_gvk(u, want_kind, gvk));
    }
    match gvk {
        // `copyKindDefaults`: an empty envelope `apiVersion` takes `M`'s.
        Some(g) if u.api_version.is_empty() => Ok(TypeMetaIn {
            group: g.group,
            version: g.version,
            kind,
        }),
        Some(g) if !g.matches_api_version(u.api_version) => Err(foreign_gvk(u, want_kind, gvk)),
        _ if u.api_version.is_empty() => Err(missing("Version")),
        _ => Ok(TypeMetaIn {
            group: "",
            version: u.api_version,
            kind,
        }),
    }
}

#[cold]
#[inline(never)]
fn foreign_gvk(u: &Unknown<'_>, want_kind: &str, gvk: Option<Gvk>) -> WireError {
    let want = match gvk {
        Some(g) if g.group.is_empty() => format!("{}, Kind={want_kind}", g.version),
        Some(g) => format!("{}/{}, Kind={want_kind}", g.group, g.version),
        None => format!("Kind={want_kind}"),
    };
    err(
        WireErrorKind::Protobuf,
        format!(
            "proto: protobuf envelope holds {:?}, Kind={:?}; expected {want}",
            u.api_version, u.kind
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{ObjectMeta, Status, Time};

    #[test]
    fn nested_lengths_shift() {
        for n in [0_usize, 1, 127, 128, 300, 20_000] {
            let mut out = vec![9];
            let s = begin_nested(&mut out);
            out.resize(out.len() + n, 7);
            end_nested(&mut out, s);
            let mut i = 1;
            assert_eq!(read_varint(&out, &mut i), Some(n as u64));
            assert_eq!(out.len() - i, n);
            assert!(out[i..].iter().all(|&b| b == 7));
        }
        assert_eq!(varint_len(0), 1);
        assert_eq!(varint_len(127), 1);
        assert_eq!(varint_len(128), 2);
        assert_eq!(varint_len(u64::MAX), 10);
    }

    #[test]
    fn status_envelope_is_byte_exact() {
        let s = Status {
            type_meta: TypeMeta::new("v1", "Status"),
            code: 404,
            status: "Failure".into(),
            ..Status::default()
        };
        let mut out = Vec::new();
        encode_protobuf(&s, &mut out).unwrap();
        assert!(out.starts_with(b"k8s\0\x0a\x0c\x0a\x02v1\x12\x06Status\x12"));
        assert!(out.ends_with(&[0x1a, 0, 0x22, 0]));
        let u = parse_unknown(&out).unwrap();
        assert_eq!((u.api_version, u.kind), ("v1", "Status"));
        let back: Status = decode_protobuf(&out, &DecodeOptions::default()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn meta_round_trips_and_rejects_garbage() {
        let m = ObjectMeta {
            name: "x".repeat(300),
            generation: -1,
            creation_timestamp: Time::from_unix_seconds(1_700_000_000),
            labels: Some([("a".to_owned(), "b".to_owned())].into()),
            finalizers: vec!["f1".into(), "f2".into()],
            ..ObjectMeta::default()
        };
        let mut body = Vec::new();
        encode_protobuf_body(&m, &mut body).unwrap();
        let opts = DecodeOptions::default();
        assert_eq!(decode_protobuf_body::<ObjectMeta>(&body, &opts).unwrap(), m);
        for cut in 0..body.len() {
            let _r = decode_protobuf_body::<ObjectMeta>(&body[..cut], &opts);
        }
        assert!(parse_unknown(b"nope").is_err());
        assert!(decode_protobuf_body::<ObjectMeta>(&[0x0b], &opts).is_err());
    }

    /// A 10th varint byte may only be `0x00` / `0x01` (bit 63).
    #[test]
    fn tenth_varint_byte_above_one_is_rejected() {
        let mut max = Vec::new();
        put_varint(&mut max, u64::MAX);
        assert_eq!(max.len(), 10);
        assert_eq!(max.last(), Some(&0x01));
        let mut i = 0;
        assert_eq!(read_varint(&max, &mut i), Some(u64::MAX));
        for last in [0x02_u8, 0x7f, 0x81] {
            let mut bad = max.clone();
            if let Some(b) = bad.last_mut() {
                *b = last;
            }
            if last & 0x80 != 0 {
                bad.push(0x00);
            }
            let mut i = 0;
            assert_eq!(
                read_varint_checked(&bad, &mut i),
                Err("varint overflows 64 bits")
            );
            let mut i = 0;
            assert_eq!(read_varint(&bad, &mut i), None);
            // As a field value (generation = tag 7 varint) it fails to decode.
            let mut body = vec![0x38];
            body.extend_from_slice(&bad);
            let e =
                decode_protobuf_body::<ObjectMeta>(&body, &DecodeOptions::default()).unwrap_err();
            assert!(e.detail().contains("overflows"), "{e}");
        }
        let mut i = 0;
        assert_eq!(
            read_varint_checked(&[0x80, 0x80], &mut i),
            Err("truncated varint")
        );
    }

    /// `k8s.io/api@v0.37.3/core/v1/generated.pb.go:12786`: a nil or empty
    /// `[]byte` map value keeps its `{1: key}` entry.
    #[test]
    fn secret_nil_and_empty_map_values_keep_their_keys() {
        use rk_api_core::Secret;
        let secret = Secret {
            type_meta: Secret::type_meta(),
            metadata: ObjectMeta {
                name: "s".into(),
                ..ObjectMeta::default()
            },
            data: Some(
                [
                    ("empty".to_owned(), None),
                    ("x".to_owned(), Some(b"1".to_vec())),
                    ("zero".to_owned(), Some(Vec::new())),
                ]
                .into(),
            ),
            ..Secret::default()
        };
        let mut out = Vec::new();
        encode_protobuf(&secret, &mut out).unwrap();
        // nil value: entry + key only; empty value: zero-length field 2.
        let nil_entry = b"\x12\x07\x0a\x05empty";
        assert!(out.windows(nil_entry.len()).any(|w| w == nil_entry));
        let empty_entry = b"\x12\x08\x0a\x04zero\x12\x00";
        assert!(out.windows(empty_entry.len()).any(|w| w == empty_entry));
        let back: Secret = decode_protobuf(&out, &DecodeOptions::default()).unwrap();
        let data = back.data.unwrap();
        assert_eq!(
            data.keys().map(String::as_str).collect::<Vec<_>>(),
            ["empty", "x", "zero"]
        );
        assert_eq!(data.get("empty"), Some(&None));
        assert_eq!(data.get("zero"), Some(&Some(Vec::new())));
        assert_eq!(data.get("x"), Some(&Some(b"1".to_vec())));
    }

    /// Thousands of two-byte empty `Pod` items cannot amplify past the
    /// decoded-element / decoded-memory budgets.
    #[test]
    fn decoded_element_budget_caps_amplification() {
        use rk_api_core::{Pod, PodList};
        let n = 10_000_usize;
        let body: Vec<u8> = [0x12_u8, 0x00].repeat(n);
        let opts = DecodeOptions::default();
        let ok: PodList = decode_protobuf_body(&body, &opts).unwrap();
        assert_eq!(ok.items.as_ref().map(Vec::len), Some(n));

        let tight_bytes = DecodeOptions {
            max_decoded_bytes: 1024 * 1024,
            ..DecodeOptions::default()
        };
        assert!(core::mem::size_of::<Pod>() * n > 1024 * 1024);
        let e = decode_protobuf_body::<PodList>(&body, &tight_bytes).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge);
        assert!(e.detail().contains("decoded-memory budget"), "{e}");

        let tight_elems = DecodeOptions {
            max_elements: 100,
            ..DecodeOptions::default()
        };
        let e = decode_protobuf_body::<PodList>(&body, &tight_elems).unwrap_err();
        assert_eq!(e.http_status(), 413);
        assert!(e.detail().contains("decoded-element budget"), "{e}");
        // Each item is one repeated element plus one nested message (like
        // JSON's array item + nested object), so 50 items fit in 100.
        let fifty = [0x12_u8, 0x00].repeat(50);
        let ok: PodList = decode_protobuf_body(&fifty, &tight_elems).unwrap();
        assert_eq!(ok.items.as_ref().map(Vec::len), Some(50));
        let fifty_one = [0x12_u8, 0x00].repeat(51);
        let e = decode_protobuf_body::<PodList>(&fifty_one, &tight_elems).unwrap_err();
        assert_eq!(e.http_status(), 413);

        // Map entries are charged too.
        let mut meta = Vec::new();
        for k in 0..200_u32 {
            let key = k.to_string();
            let mut entry = Vec::new();
            put_bytes(&mut entry, 1, key.as_bytes());
            put_bytes(&mut meta, 11, &entry);
        }
        let e = decode_protobuf_body::<ObjectMeta>(&meta, &tight_elems).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge);
    }

    /// `protobuf.go:429`: a foreign envelope GVK is rejected; an empty one is
    /// defaulted from the target type.
    #[test]
    fn envelope_gvk_is_verified_and_defaulted() {
        use rk_api_apps::apps_v1::Deployment;
        use rk_api_core::{ConfigMap, Secret};
        let opts = DecodeOptions::default();
        let cm = ConfigMap {
            type_meta: ConfigMap::type_meta(),
            data: Some([("k".to_owned(), "v".to_owned())].into()),
            ..ConfigMap::default()
        };
        let mut out = Vec::new();
        encode_protobuf(&cm, &mut out).unwrap();
        let e = decode_protobuf::<Secret>(&out, &opts).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::Protobuf);
        assert!(e.detail().contains("expected v1, Kind=Secret"), "{e}");
        assert_eq!(decode_protobuf::<ConfigMap>(&out, &opts).unwrap(), cm);

        // Right kind, wrong group-version.
        out.clear();
        encode_protobuf_as(&cm, "apps/v1", "ConfigMap", &mut out).unwrap();
        assert!(decode_protobuf::<ConfigMap>(&out, &opts).is_err());

        // Empty envelope TypeMeta: defaulted from the target type.
        out.clear();
        encode_protobuf_as(&cm, "", "", &mut out).unwrap();
        let back: ConfigMap = decode_protobuf(&out, &opts).unwrap();
        assert_eq!(back.type_meta, ConfigMap::type_meta());
        let d = Deployment::default();
        out.clear();
        encode_protobuf_as(&d, "", "Deployment", &mut out).unwrap();
        let back: Deployment = decode_protobuf(&out, &opts).unwrap();
        assert_eq!(back.type_meta, Deployment::type_meta());
        assert_eq!(back.type_meta.api_version, "apps/v1");
        out.clear();
        encode_protobuf_as(&d, "apps/v1", "", &mut out).unwrap();
        let back: Deployment = decode_protobuf(&out, &opts).unwrap();
        assert_eq!(back.type_meta, Deployment::type_meta());

        // Unregistered types: kind is the Go type name, apiVersion required.
        out.clear();
        encode_protobuf_as(&Status::default(), "v1", "Pod", &mut out).unwrap();
        assert!(decode_protobuf::<Status>(&out, &opts).is_err());
        out.clear();
        encode_protobuf_as(&Status::default(), "", "Status", &mut out).unwrap();
        let e = decode_protobuf::<Status>(&out, &opts).unwrap_err();
        assert!(e.detail().contains("'Version' is missing"), "{e}");

        assert_eq!(
            registered_gvk::<rk_api_core::PodList>(),
            Some(Gvk {
                group: "",
                version: "v1",
                kind: "PodList"
            })
        );
        assert!(registered_gvk::<Status>().is_none());
    }
}
