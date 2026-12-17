//! Descriptor-driven JSON codec for every generated [`Message`]
//! (`encoding/json` + `sigs.k8s.io/json` semantics, zero `serde_json`).
//!
//! **Encoding** ([`encode_json`]) walks the typed struct through the
//! generated `visit_field` accessors and the `FIELDS` table: declaration
//! order, Go `omitempty` (drops `false` / `0` / `""` / nil pointers / empty
//! slices and maps, never structs) and `omitzero`, flattened inline structs,
//! sorted map keys, standard padded base64 for `[]byte`, Go float formatting,
//! HTML-safe string escaping and the well-known codecs of `rk-api-meta`. It
//! appends straight into the caller's buffer: encoding into a warmed
//! [`crate::ScratchBuf`] performs zero heap allocations. [`encode_json_pretty`]
//! applies Go's `json.Indent(dst, src, "", "  ")` (what `MarshalIndent` does).
//!
//! **Decoding** ([`decode_json`]) is a single pass over the input driven by
//! the target type: case-sensitive keys, `null` leaves values untouched (and
//! resets pointers, slices and maps), integers must be integer literals in
//! range, unknown values are skipped by an iterative scanner, nesting is
//! bounded by [`DecodeOptions::max_depth`], input size by
//! [`DecodeOptions::max_len`], and materialised array items, map entries and
//! nested objects by the same [`DecodeOptions::max_elements`] /
//! [`DecodeOptions::max_decoded_bytes`] budgets as the protobuf reader (so
//! `{"items":[{},{},...]}` cannot amplify a small body into gigabytes of
//! `T::default()`). Unknown and duplicate fields are reported per
//! [`FieldValidation`] exactly like the apiserver: `unknown field
//! "spec.bogus"` / `duplicate field "metadata.name"` warnings, or one
//! `strict decoding error: ...` failure under `Strict`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::mem;

use rk_api_meta::schema::{
    FieldDesc, FieldVisitor, FieldVisitorMut, INLINE, Kind, MSG_JSON_SCHEMA_OR_ARRAY,
    MSG_JSON_SCHEMA_OR_BOOL, MSG_JSON_SCHEMA_OR_STRING_ARRAY, MSG_JSON_UNION_MASK, Message, MsgId,
    OMIT_EMPTY, OMIT_ZERO, Schema, Shape, Value, ValueVisitor, ValueVisitorMut, WellKnown,
};
use rk_api_meta::{
    WellKnownMut, WellKnownRef, decode_json_string, write_json_float, write_json_string,
};

use crate::error::{WireError, WireErrorKind, err, err_at, err_limit};
use crate::scratch::ScratchBuf;
use crate::url::FieldValidation;

/// Default nesting limit for decoding (objects + arrays, raw payloads included).
pub const DEFAULT_MAX_DEPTH: u16 = 256;
/// Hard ceiling for [`DecodeOptions::max_depth`].
pub const MAX_DEPTH_LIMIT: u16 = 1024;
/// Default body limit: the apiserver's 3 MiB `MaxRequestBodyBytes`.
pub const DEFAULT_MAX_BODY: usize = 3 * 1024 * 1024;
/// Maximum retained unknown / duplicate field diagnostics per decode
/// (`sigs.k8s.io/json` `kubernetes_patch.go:89` `saveStrictError`).
pub const MAX_FIELD_DIAGNOSTICS: usize = 100;
/// Default decoded-element budget, JSON and protobuf
/// ([`DecodeOptions::max_elements`]).
pub const DEFAULT_MAX_ELEMENTS: u32 = 1 << 20;
/// Default decoded-memory budget (JSON and protobuf)
/// ([`DecodeOptions::max_decoded_bytes`]): 256 MiB.
pub const DEFAULT_MAX_DECODED_BYTES: u32 = 256 * 1024 * 1024;

/// Decoder limits and field-validation directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeOptions {
    /// Unknown / duplicate field handling.
    pub validation: FieldValidation,
    /// Maximum nesting depth (clamped to [`MAX_DEPTH_LIMIT`]).
    pub max_depth: u16,
    /// Maximum input length in bytes.
    pub max_len: usize,
    /// Amplification budget (JSON and protobuf): the maximum number of
    /// repeated elements (JSON array items, numeric `[]byte` items included;
    /// protobuf packed, unpacked and wrapped elements) plus map entries plus
    /// nested objects / messages (JSON and protobuf alike) one decode may
    /// materialise. An empty repeated message costs two input
    /// bytes (`{}` / a zero-length field) but a whole `T::default()` in
    /// memory, so `max_len` alone does not bound memory.
    pub max_elements: u32,
    /// Amplification budget (JSON and protobuf): the maximum in-memory bytes
    /// the decoded repeated elements, map entries, boxed nested messages
    /// (`Option<Box<T>>`), and raw well-known payloads (`wk::Json`,
    /// `RawExtension`, `FieldsV1`, `Any`) may claim (`size_of::<T>()` per
    /// element / box; `size_of::<T>() + size_of::<String>()` plus the entry's
    /// key / wire length per map entry; payload byte length for raw values).
    /// Inline nested objects live in their parent and claim no extra bytes.
    pub max_decoded_bytes: u32,
    /// When `true`, falls back to ASCII case-insensitive field matching if no
    /// exact-case field matches (matching Go `encoding/json.Unmarshal` used by
    /// upstream `SimpleMetaFactory.Interpret` and non-strict `DeleteOptions`
    /// decoding, `apimachinery/pkg/runtime/serializer/json/meta.go:48`).
    pub case_insensitive_fields: bool,
}

const _: () = assert!(core::mem::size_of::<DecodeOptions>() <= 24);

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            validation: FieldValidation::Warn,
            max_depth: DEFAULT_MAX_DEPTH,
            max_len: DEFAULT_MAX_BODY,
            max_elements: DEFAULT_MAX_ELEMENTS,
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
            case_insensitive_fields: false,
        }
    }
}

impl DecodeOptions {
    /// Default limits with the given directive.
    #[must_use]
    pub fn with_validation(validation: FieldValidation) -> Self {
        Self {
            validation,
            ..Self::default()
        }
    }
}

/// The decoded-element / decoded-byte amplification budget of one decode
/// ([`DecodeOptions::max_elements`], [`DecodeOptions::max_decoded_bytes`]),
/// shared by the JSON and protobuf readers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    elems_left: u32,
    bytes_left: usize,
    max_elements: u32,
    max_decoded_bytes: u32,
}

const _: () = assert!(core::mem::size_of::<Budget>() <= 24);

#[cold]
#[inline(never)]
fn budget_err(codec: &str, what: &str, limit: u32) -> WireError {
    err(
        WireErrorKind::TooLarge,
        format!("{codec} decoded-{what} budget exceeded (limit {limit})"),
    )
}

impl Budget {
    pub(crate) fn new(opts: &DecodeOptions) -> Self {
        Self {
            elems_left: opts.max_elements,
            bytes_left: usize::try_from(opts.max_decoded_bytes).unwrap_or(usize::MAX),
            max_elements: opts.max_elements,
            max_decoded_bytes: opts.max_decoded_bytes,
        }
    }

    /// Charges one decoded element claiming `bytes` in-memory bytes; the
    /// `TooLarge` (413) error names `codec` once either budget is exhausted.
    #[inline]
    pub(crate) fn charge(&mut self, bytes: usize, codec: &str) -> Result<(), WireError> {
        if self.elems_left == 0 {
            return Err(budget_err(codec, "element", self.max_elements));
        }
        let Some(left) = self.bytes_left.checked_sub(bytes) else {
            return Err(budget_err(codec, "memory", self.max_decoded_bytes));
        };
        self.elems_left -= 1;
        self.bytes_left = left;
        Ok(())
    }

    /// Remaining decoded-memory byte budget.
    #[inline]
    pub(crate) fn bytes_left(&self) -> usize {
        self.bytes_left
    }

    /// Cold `TooLarge` (413) error for an exhausted decoded-memory budget.
    #[cold]
    #[inline(never)]
    pub(crate) fn memory_exceeded(&self, codec: &str) -> WireError {
        budget_err(codec, "memory", self.max_decoded_bytes)
    }

    /// Charges `bytes` in-memory bytes without consuming an element slot
    /// (used before heap-allocating an `Option<Box<T>>` or copying raw
    /// well-known payload bytes).
    #[inline]
    pub(crate) fn charge_bytes(&mut self, bytes: usize, codec: &str) -> Result<(), WireError> {
        let Some(left) = self.bytes_left.checked_sub(bytes) else {
            return Err(budget_err(codec, "memory", self.max_decoded_bytes));
        };
        self.bytes_left = left;
        Ok(())
    }
}

#[cold]
#[inline(never)]
pub(crate) fn no_schema(id: MsgId) -> WireError {
    err(
        WireErrorKind::Encode,
        format!("no descriptor table for message {id}"),
    )
}

#[inline]
fn is_inline(d: FieldDesc) -> bool {
    d.has(INLINE) && d.name_len == 0
}

// ===========================================================================
// Number / base64 primitives.
// ===========================================================================

/// Appends the decimal digits of `v`.
pub(crate) fn write_u64(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0_u8; 20];
    let mut at = buf.len();
    loop {
        at -= 1;
        let digit = u8::try_from(v % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(at) {
            *slot = b'0' + digit;
        }
        v /= 10;
        if v == 0 || at == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(at..).unwrap_or_default());
}

/// Appends the decimal digits of `v`.
pub(crate) fn write_i64(out: &mut Vec<u8>, v: i64) {
    if v < 0 {
        out.push(b'-');
    }
    write_u64(out, v.unsigned_abs());
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(idx: u32) -> u8 {
    B64.get(usize::try_from(idx & 63).unwrap_or(64))
        .copied()
        .unwrap_or(b'=')
}

/// Standard padded base64 (`base64.StdEncoding.EncodeToString`) appended to `out`.
pub(crate) fn base64_encode(src: &[u8], out: &mut Vec<u8>) {
    let chunks = src.chunks_exact(3);
    let rem = chunks.remainder();
    for c in chunks {
        let n = c.iter().fold(0_u32, |acc, &b| (acc << 8) | u32::from(b));
        out.extend_from_slice(&[b64(n >> 18), b64(n >> 12), b64(n >> 6), b64(n)]);
    }
    match *rem {
        [a] => {
            let n = u32::from(a) << 16;
            out.extend_from_slice(&[b64(n >> 18), b64(n >> 12), b'=', b'=']);
        }
        [a, b] => {
            let n = (u32::from(a) << 16) | (u32::from(b) << 8);
            out.extend_from_slice(&[b64(n >> 18), b64(n >> 12), b64(n >> 6), b'=']);
        }
        _ => {}
    }
}

fn b64_val(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// `base64.StdEncoding.Decode` (padding required, `\r` / `\n` ignored)
/// appended to `out`; `None` on malformed input.
pub(crate) fn base64_decode(src: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut quad = [0_u8; 4];
    let mut n = 0;
    let mut done = false;
    for &c in src.iter().filter(|&&c| c != b'\r' && c != b'\n') {
        if done {
            return None;
        }
        *quad.get_mut(n)? = c;
        n += 1;
        if n == 4 {
            done = decode_quad(quad, out)?;
            n = 0;
        }
    }
    (n == 0).then_some(())
}

/// Decodes one 4-char group; `Some(true)` when it was the padded final group.
fn decode_quad(q: [u8; 4], out: &mut Vec<u8>) -> Option<bool> {
    let [a, b, c, d] = q;
    let (a, b) = (b64_val(a)?, b64_val(b)?);
    let (n, keep, last) = match (c, d) {
        (b'=', b'=') => (a << 18 | b << 12, 2, true),
        (c, b'=') => (a << 18 | b << 12 | b64_val(c)? << 6, 3, true),
        (c, d) => (a << 18 | b << 12 | b64_val(c)? << 6 | b64_val(d)?, 4, false),
    };
    out.extend_from_slice(n.to_be_bytes().get(1..keep)?);
    Some(last)
}

// ===========================================================================
// Encoding.
// ===========================================================================

/// JSON writer state (also the [`ValueVisitor`] that writes one value).
pub(crate) struct JsonWriter<'o> {
    pub(crate) out: &'o mut Vec<u8>,
    err: Option<WireError>,
}

impl<'o> JsonWriter<'o> {
    pub(crate) fn new(out: &'o mut Vec<u8>) -> Self {
        Self { out, err: None }
    }

    fn fail(&mut self, e: WireError) {
        if self.err.is_none() {
            self.err = Some(e);
        }
    }

    pub(crate) fn finish(self) -> Result<(), WireError> {
        self.err.map_or(Ok(()), Err)
    }
}

#[cold]
#[inline(never)]
fn encode_err(e: &rk_api_meta::Error) -> WireError {
    err(WireErrorKind::Encode, format!("json: {e}"))
}

#[cold]
#[inline(never)]
fn foreign_well_known(kind: Kind) -> WireError {
    err(
        WireErrorKind::Encode,
        format!("unsupported well-known type {kind:?}"),
    )
}

/// Object-safe bridge letting the `opt-level = 3` JSON encoder/decoder run as
/// one shared non-generic implementation instead of monomorphizing ~500 copies
/// across generated `rk-api-*` message types. Zero heap allocation: callers
/// pass `&dyn DynJsonMsg` / `&mut dyn DynJsonMsg` on the stack.
trait DynJsonMsg {
    fn msg_id(&self) -> MsgId;
    fn msg_schema(&self) -> Option<Schema>;
    fn field_count(&self) -> u8;
    fn visit_read(&self, idx: u8, op: &mut JsonReadOp<'_, '_>);
    fn visit_all_read(&self, op: &mut JsonReadOp<'_, '_>);
    fn visit_write(&mut self, idx: u8, op: &mut JsonWriteOp<'_, '_, '_>);
    fn decode_union_top(
        &mut self,
        r: Reader<'_>,
        union: u8,
        warnings: &mut Vec<String>,
    ) -> Result<(), WireError>;
    fn decode_union_nested(&mut self, r: &mut Reader<'_>, union: u8);
}

enum JsonReadOp<'w, 'o> {
    Field(FieldWriter<'w, 'o>),
    Direct(&'w mut JsonWriter<'o>),
    UnionPresent(&'w mut bool),
    Zero(&'w mut bool),
}

impl FieldVisitor for JsonReadOp<'_, '_> {
    fn field<T: Value>(&mut self, idx: u8, value: &T) {
        match self {
            Self::Field(fw) => fw.field(idx, value),
            Self::Direct(w) => value.accept(*w),
            Self::UnionPresent(present) => {
                let mut probe = UnionFieldPresent(**present);
                value.accept(&mut probe);
                **present = probe.0;
            }
            Self::Zero(zero) => {
                if **zero {
                    let mut z = ZeroCheck { zero: true };
                    value.accept(&mut z);
                    **zero = z.zero;
                }
            }
        }
    }
}

enum JsonWriteOp<'op, 'p, 'a> {
    Read(&'op mut Reader<'a>),
    Probe(&'op mut InlineProbe<'p, 'a>),
    SetBoolTrue,
}

impl FieldVisitorMut for JsonWriteOp<'_, '_, '_> {
    fn field<T: Value + Default>(&mut self, idx: u8, value: &mut T) {
        match self {
            Self::Read(r) => value.accept_mut(*r),
            Self::Probe(p) => {
                let _ = idx;
                value.accept_mut(*p);
            }
            Self::SetBoolTrue => value.accept_mut(&mut SetBoolTrue),
        }
    }
}

impl<M: Message> DynJsonMsg for M {
    #[inline]
    fn msg_id(&self) -> MsgId {
        M::MSG
    }

    #[inline]
    fn msg_schema(&self) -> Option<Schema> {
        M::schema()
    }

    #[inline]
    fn field_count(&self) -> u8 {
        M::FIELD_COUNT
    }

    fn visit_read(&self, idx: u8, op: &mut JsonReadOp<'_, '_>) {
        self.visit_field(idx, op);
    }

    fn visit_all_read(&self, op: &mut JsonReadOp<'_, '_>) {
        self.visit_fields(op);
    }

    fn visit_write(&mut self, idx: u8, op: &mut JsonWriteOp<'_, '_, '_>) {
        self.visit_field_mut(idx, op);
    }

    #[cold]
    #[inline(never)]
    fn decode_union_top(
        &mut self,
        mut r: Reader<'_>,
        union: u8,
        warnings: &mut Vec<String>,
    ) -> Result<(), WireError> {
        let mut tmp = M::default();
        let ok = read_json_union_into_dyn(&mut r, &mut tmp, union);
        r.finish(warnings)?;
        if ok {
            *self = tmp;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn decode_union_nested(&mut self, r: &mut Reader<'_>, union: u8) {
        let mut tmp = M::default();
        if read_json_union_into_dyn(r, &mut tmp, union) && r.expect_enclosing_delimiter() {
            *self = tmp;
        }
    }
}

/// `json.Marshal(m)` (no trailing newline) appended to `out`.
pub fn encode_json<M: Message>(m: &M, out: &mut Vec<u8>) -> Result<(), WireError> {
    encode_json_dyn(m, out)
}

fn encode_json_dyn(m: &dyn DynJsonMsg, out: &mut Vec<u8>) -> Result<(), WireError> {
    let mut w = JsonWriter::new(out);
    write_message_dyn(&mut w, m);
    w.finish()
}

/// `json.MarshalIndent(m, "", "  ")` appended to `out`, using `tmp` for the
/// compact form.
pub fn encode_json_pretty<M: Message>(
    m: &M,
    out: &mut Vec<u8>,
    tmp: &mut ScratchBuf,
) -> Result<(), WireError> {
    encode_json_pretty_dyn(m, out, tmp)
}

fn encode_json_pretty_dyn(
    m: &dyn DynJsonMsg,
    out: &mut Vec<u8>,
    tmp: &mut ScratchBuf,
) -> Result<(), WireError> {
    tmp.reset();
    encode_json_dyn(m, tmp.as_mut_vec())?;
    indent_json(tmp.as_slice(), out);
    Ok(())
}

fn write_message_dyn(w: &mut JsonWriter<'_>, m: &dyn DynJsonMsg) {
    let Some(schema) = m.msg_schema() else {
        w.fail(no_schema(m.msg_id()));
        return;
    };
    let union = schema.flags & MSG_JSON_UNION_MASK;
    if union != 0 {
        write_json_union_dyn(w, m, union);
        return;
    }
    w.out.push(b'{');
    let mut first = true;
    let mut op = JsonReadOp::Field(FieldWriter {
        w,
        schema,
        first: &mut first,
    });
    m.visit_all_read(&mut op);
    w.out.push(b'}');
}

struct UnionFieldPresent(bool);

impl ValueVisitor for UnionFieldPresent {
    fn bool(&mut self, v: bool) {
        self.0 = v;
    }
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, _: &M) {}
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        self.0 = v.is_some();
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.0 = !v.is_empty();
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.0 = !v.is_empty();
    }
}

#[cold]
#[inline(never)]
fn write_json_union_dyn(w: &mut JsonWriter<'_>, m: &dyn DynJsonMsg, union: u8) {
    let mut second_present = false;
    m.visit_read(1, &mut JsonReadOp::UnionPresent(&mut second_present));
    let mut op = JsonReadOp::Direct(w);
    match union {
        MSG_JSON_SCHEMA_OR_BOOL | MSG_JSON_SCHEMA_OR_ARRAY | MSG_JSON_SCHEMA_OR_STRING_ARRAY => {
            if second_present {
                m.visit_read(1, &mut op);
            } else {
                m.visit_read(0, &mut op);
            }
        }
        _ => {}
    }
}

fn write_fields_dyn(w: &mut JsonWriter<'_>, m: &dyn DynJsonMsg, first: &mut bool) {
    let Some(schema) = m.msg_schema() else {
        w.fail(no_schema(m.msg_id()));
        return;
    };
    let mut op = JsonReadOp::Field(FieldWriter { w, schema, first });
    m.visit_all_read(&mut op);
}

/// Writes `,"name":` (comma unless first).
pub(crate) fn write_key(out: &mut Vec<u8>, name: &str, first: &mut bool) {
    if !mem::replace(first, false) {
        out.push(b',');
    }
    out.push(b'"');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"\":");
}

struct FieldWriter<'w, 'o> {
    w: &'w mut JsonWriter<'o>,
    schema: Schema,
    first: &'w mut bool,
}

impl FieldVisitor for FieldWriter<'_, '_> {
    fn field<T: Value>(&mut self, idx: u8, value: &T) {
        let i = usize::from(idx);
        let Some(desc) = self.schema.fields.get(i).copied() else {
            return;
        };
        if is_inline(desc) {
            value.accept(&mut InlineWriter {
                w: self.w,
                first: self.first,
            });
            return;
        }
        if omitted(desc, value) {
            return;
        }
        write_key(
            self.w.out,
            self.schema.json_name(i).unwrap_or(""),
            self.first,
        );
        value.accept(self.w);
    }
}

/// Flattens an inline struct's fields into the enclosing object.
struct InlineWriter<'w, 'o> {
    w: &'w mut JsonWriter<'o>,
    first: &'w mut bool,
}

impl ValueVisitor for InlineWriter<'_, '_> {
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
        write_fields_dyn(self.w, v, self.first);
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
fn omitted<T: Value>(desc: FieldDesc, value: &T) -> bool {
    if !desc.has(OMIT_EMPTY) && !desc.has(OMIT_ZERO) {
        return false;
    }
    let mut mode = 0;
    if desc.shape() == Shape::Opt {
        mode |= E_OPT;
    }
    if desc.has(OMIT_ZERO) {
        mode |= E_ZERO;
    }
    let mut e = Emptiness { mode, empty: false };
    value.accept(&mut e);
    e.empty
}

/// `isEmptyValue` (and `IsZero` for `omitzero` structs).
struct Emptiness {
    /// [`E_OPT`] | [`E_ZERO`].
    mode: u8,
    empty: bool,
}

/// The field is a Go pointer (a set pointer is never empty).
const E_OPT: u8 = 1;
/// `omitzero`: structs and well-known values are tested with `IsZero`.
const E_ZERO: u8 = 2;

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
        self.empty = v.to_bits() << 1 == 0;
    }
    fn str(&mut self, v: &str) {
        self.empty = v.is_empty();
    }
    fn bytes(&mut self, v: &[u8]) {
        self.empty = v.is_empty();
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        self.empty =
            self.mode & E_ZERO != 0 && WellKnownRef::of(v).is_some_and(|r| r.codec().is_zero());
    }
    fn message<M: Message>(&mut self, v: &M) {
        self.empty = self.mode & E_ZERO != 0 && is_zero_dyn(v);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        match v {
            None => self.empty = true,
            Some(_) if self.mode & E_OPT != 0 => self.empty = false,
            Some(v) => v.accept(self),
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.empty = v.is_empty();
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.empty = v.is_empty();
    }
}

/// Go `reflect.Value.IsZero` over a message.
fn is_zero_dyn(m: &dyn DynJsonMsg) -> bool {
    let mut zero = true;
    let count = m.field_count();
    for idx in 0..count {
        m.visit_read(idx, &mut JsonReadOp::Zero(&mut zero));
        if !zero {
            break;
        }
    }
    zero
}

struct ZeroCheck {
    zero: bool,
}

impl ValueVisitor for ZeroCheck {
    fn bool(&mut self, v: bool) {
        self.zero &= !v;
    }
    fn i32(&mut self, v: i32) {
        self.zero &= v == 0;
    }
    fn i64(&mut self, v: i64) {
        self.zero &= v == 0;
    }
    fn u32(&mut self, v: u32) {
        self.zero &= v == 0;
    }
    fn u64(&mut self, v: u64) {
        self.zero &= v == 0;
    }
    fn f64(&mut self, v: f64) {
        self.zero &= v.to_bits() == 0;
    }
    fn str(&mut self, v: &str) {
        self.zero &= v.is_empty();
    }
    fn bytes(&mut self, v: &[u8]) {
        self.zero &= v.is_empty();
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        self.zero &= WellKnownRef::of(v).is_some_and(|r| r.codec().is_zero());
    }
    fn message<M: Message>(&mut self, v: &M) {
        if self.zero {
            self.zero = is_zero_dyn(v);
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        self.zero &= v.is_none();
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        self.zero &= v.is_empty();
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        self.zero &= v.is_empty();
    }
}

impl ValueVisitor for JsonWriter<'_> {
    fn bool(&mut self, v: bool) {
        self.out
            .extend_from_slice(if v { b"true" } else { b"false" });
    }
    fn i32(&mut self, v: i32) {
        write_i64(self.out, i64::from(v));
    }
    fn i64(&mut self, v: i64) {
        write_i64(self.out, v);
    }
    fn u32(&mut self, v: u32) {
        write_u64(self.out, u64::from(v));
    }
    fn u64(&mut self, v: u64) {
        write_u64(self.out, v);
    }
    fn f64(&mut self, v: f64) {
        if v.is_finite() {
            write_json_float(v, self.out);
        } else {
            self.fail(err(
                WireErrorKind::Encode,
                "json: unsupported value: NaN or Inf",
            ));
        }
    }
    fn str(&mut self, v: &str) {
        write_json_string(v, self.out);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.out.push(b'"');
        base64_encode(v, self.out);
        self.out.push(b'"');
    }
    fn well_known<W: WellKnown>(&mut self, v: &W) {
        match WellKnownRef::of(v) {
            Some(r) => {
                if let Err(e) = r.codec().write_json(self.out) {
                    self.fail(encode_err(&e));
                }
            }
            None => self.fail(foreign_well_known(W::KIND)),
        }
    }
    fn message<M: Message>(&mut self, v: &M) {
        write_message_dyn(self, v);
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
            write_json_string(k, self.out);
            self.out.push(b':');
            item.accept(self);
        }
        self.out.push(b'}');
    }
}

/// `json.Indent(dst, src, "", "  ")` for valid JSON `src`: empty objects and
/// arrays stay `{}` / `[]`, `": "` after keys, two-space indentation, and
/// insignificant whitespace outside strings dropped.
pub fn indent_json(src: &[u8], out: &mut Vec<u8>) {
    let mut depth = 0_usize;
    let mut need_indent = false;
    let mut in_str = false;
    let mut esc = false;
    for &c in src {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            continue;
        }
        if need_indent && c != b'}' && c != b']' {
            need_indent = false;
            depth += 1;
            newline(out, depth);
        }
        indent_punct(c, out, &mut depth, &mut need_indent);
        in_str = c == b'"';
    }
}

fn indent_punct(c: u8, out: &mut Vec<u8>, depth: &mut usize, need_indent: &mut bool) {
    match c {
        b'{' | b'[' => {
            *need_indent = true;
            out.push(c);
        }
        b',' => {
            out.push(c);
            newline(out, *depth);
        }
        b':' => out.extend_from_slice(b": "),
        b'}' | b']' => {
            if mem::replace(need_indent, false) {
                // Empty object / array: no inner newline.
            } else {
                *depth = depth.saturating_sub(1);
                newline(out, *depth);
            }
            out.push(c);
        }
        _ => out.push(c),
    }
}

fn newline(out: &mut Vec<u8>, depth: usize) {
    out.push(b'\n');
    out.resize(out.len() + depth * 2, b' ');
}

// ===========================================================================
// Scanning (shared with the watch framer).
// ===========================================================================

#[inline]
fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
pub(crate) fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while s.get(i).copied().is_some_and(is_ws) {
        i += 1;
    }
    i
}

fn is_hex(c: Option<&u8>) -> bool {
    c.is_some_and(u8::is_ascii_hexdigit)
}

/// End of the JSON string token at `s[start] == '"'`.
pub(crate) fn scan_string(s: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        match *s.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => match *s.get(i + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' if (2..6).all(|k| is_hex(s.get(i + k))) => i += 6,
                _ => return None,
            },
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
}

fn scan_digits(s: &[u8], mut i: usize) -> usize {
    while s.get(i).is_some_and(u8::is_ascii_digit) {
        i += 1;
    }
    i
}

/// End of the RFC 8259 number token at `s[i]`.
pub(crate) fn scan_number(s: &[u8], mut i: usize) -> Option<usize> {
    if s.get(i) == Some(&b'-') {
        i += 1;
    }
    match *s.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => i = scan_digits(s, i),
        _ => return None,
    }
    if s.get(i) == Some(&b'.') {
        let j = scan_digits(s, i + 1);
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
        let j = scan_digits(s, i);
        if j == i {
            return None;
        }
        i = j;
    }
    Some(i)
}

fn scan_literal(s: &[u8], i: usize) -> Option<usize> {
    let lit: &[u8] = match s.get(i)? {
        b't' => b"true",
        b'f' => b"false",
        b'n' => b"null",
        _ => return None,
    };
    (s.get(i..i + lit.len())? == lit).then_some(i + lit.len())
}

/// Why a scan failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScanErr {
    Syntax(&'static str),
    Depth,
}

/// Open-container stack: one bit per level (1 = object).
struct BitStack {
    bits: [u64; 16],
    depth: usize,
}

impl BitStack {
    fn push(&mut self, obj: bool, limit: usize) -> Result<(), ScanErr> {
        if self.depth >= limit || self.depth >= 1024 {
            return Err(ScanErr::Depth);
        }
        let (w, b) = (self.depth / 64, self.depth % 64);
        if let Some(word) = self.bits.get_mut(w) {
            if obj {
                *word |= 1 << b;
            } else {
                *word &= !(1 << b);
            }
        }
        self.depth += 1;
        Ok(())
    }

    fn top_is_object(&self) -> bool {
        let d = self.depth.saturating_sub(1);
        self.bits
            .get(d / 64)
            .is_some_and(|w| w & (1 << (d % 64)) != 0)
    }
}

/// `string ws ':' ws` at `s[i]`; returns the end of the key token and the
/// index of the member value, so callers never scan the key twice.
fn key_colon(s: &[u8], i: usize) -> Result<(usize, usize), ScanErr> {
    if s.get(i) != Some(&b'"') {
        return Err(ScanErr::Syntax("expected object key"));
    }
    let key_end = scan_string(s, i).ok_or(ScanErr::Syntax("invalid string"))?;
    let i = skip_ws(s, key_end);
    if s.get(i) != Some(&b':') {
        return Err(ScanErr::Syntax("expected ':' after object key"));
    }
    Ok((key_end, skip_ws(s, i + 1)))
}

/// Consumes one value or opens a container; `Ok(true)` when positioned at the
/// first member value of a newly opened non-empty container.
fn start_value(s: &[u8], i: &mut usize, st: &mut BitStack, limit: usize) -> Result<bool, ScanErr> {
    *i = skip_ws(s, *i);
    let c = *s
        .get(*i)
        .ok_or(ScanErr::Syntax("unexpected end of JSON input"))?;
    let (close, obj) = match c {
        b'{' => (b'}', true),
        b'[' => (b']', false),
        b'"' => {
            *i = scan_string(s, *i).ok_or(ScanErr::Syntax("invalid string literal"))?;
            return Ok(false);
        }
        b't' | b'f' | b'n' => {
            *i = scan_literal(s, *i).ok_or(ScanErr::Syntax("invalid literal"))?;
            return Ok(false);
        }
        _ => {
            *i = scan_number(s, *i).ok_or(ScanErr::Syntax(
                "invalid character looking for beginning of value",
            ))?;
            return Ok(false);
        }
    };
    st.push(obj, limit)?;
    *i = skip_ws(s, *i + 1);
    if s.get(*i) == Some(&close) {
        *i += 1;
        st.depth -= 1;
        return Ok(false);
    }
    if obj {
        *i = key_colon(s, *i)?.1;
    }
    Ok(true)
}

/// Closes finished containers; `Ok(true)` when the outermost value is done,
/// `Ok(false)` when positioned at the next member value.
fn finish_values(s: &[u8], i: &mut usize, st: &mut BitStack) -> Result<bool, ScanErr> {
    while st.depth > 0 {
        *i = skip_ws(s, *i);
        let obj = st.top_is_object();
        match (s.get(*i).copied(), obj) {
            (Some(b','), true) => {
                *i = key_colon(s, skip_ws(s, *i + 1))?.1;
                return Ok(false);
            }
            (Some(b','), false) => {
                *i += 1;
                return Ok(false);
            }
            (Some(b'}'), true) | (Some(b']'), false) => {
                *i += 1;
                st.depth -= 1;
            }
            _ => return Err(ScanErr::Syntax("invalid character after value")),
        }
    }
    Ok(true)
}

/// Skips one JSON value starting at `start` (leading whitespace allowed)
/// with an explicit bounded stack; returns its end.
pub(crate) fn skip_value(s: &[u8], start: usize, limit: usize) -> Result<usize, (ScanErr, usize)> {
    let mut st = BitStack {
        bits: [0; 16],
        depth: 0,
    };
    let mut i = start;
    loop {
        match start_value(s, &mut i, &mut st, limit) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => return Err((e, i)),
        }
        match finish_values(s, &mut i, &mut st) {
            Ok(true) => return Ok(i),
            Ok(false) => {}
            Err(e) => return Err((e, i)),
        }
    }
}

/// End offset of the single JSON value at the start of `s` (leading
/// whitespace allowed); `None` when it is malformed, truncated, or nested
/// deeper than [`MAX_DEPTH_LIMIT`]. Never allocates.
#[must_use]
pub fn value_end(s: &[u8]) -> Option<usize> {
    skip_value(s, 0, usize::from(MAX_DEPTH_LIMIT)).ok()
}

/// Maps a scan failure to a [`WireError`].
#[cold]
#[inline(never)]
pub(crate) fn scan_error(e: ScanErr, at: usize, limit: usize) -> WireError {
    match e {
        ScanErr::Syntax(what) => err_at(WireErrorKind::Json, what, at),
        ScanErr::Depth => err_limit(
            WireErrorKind::TooDeep,
            "JSON nesting too deep",
            limit,
            limit + 1,
        ),
    }
}

// ===========================================================================
// Decoding.
// ===========================================================================

/// One step of the current field path (diagnostics only).
#[derive(Clone, Copy)]
enum Seg {
    Name(&'static str),
    Key(usize, usize),
    Index(usize),
}

/// Stack-inline nesting path capacity on [`Reader`] (zero heap allocations for
/// normal Kubernetes nesting depths; spills to `overflow` beyond 64 levels).
const INLINE_PATH_CAP: usize = 64;

struct PathStack {
    inline: [Seg; INLINE_PATH_CAP],
    len: usize,
    overflow: Vec<Seg>,
}

impl PathStack {
    fn new() -> Self {
        Self {
            inline: [Seg::Index(0); INLINE_PATH_CAP],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, seg: Seg) {
        if self.overflow.is_empty() {
            if let Some(slot) = self.inline.get_mut(self.len) {
                *slot = seg;
                self.len += 1;
                return;
            }
        }
        self.overflow.push(seg);
    }

    #[inline]
    fn pop(&mut self) {
        if !self.overflow.is_empty() {
            self.overflow.pop();
        } else if self.len > 0 {
            self.len -= 1;
        }
    }

    #[inline]
    fn last(&self) -> Option<Seg> {
        if let Some(&seg) = self.overflow.last() {
            Some(seg)
        } else if self.len > 0 {
            self.inline.get(self.len - 1).copied()
        } else {
            None
        }
    }

    fn iter(&self) -> impl Iterator<Item = Seg> + '_ {
        self.inline
            .get(..self.len)
            .unwrap_or(&[])
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }
}

/// Reusable stack-inline overflow storage for [`Seen::inline`] when a single
/// object flattens more than 8 `(MsgId, word)` inline buckets.
const INLINE_SEEN_OVERFLOW_CAP: usize = 64;

struct SeenOverflow {
    inline: [(MsgId, u16); INLINE_SEEN_OVERFLOW_CAP],
    len: usize,
    heap: Vec<(MsgId, usize)>,
}

impl SeenOverflow {
    fn new() -> Self {
        Self {
            inline: [(0, 0); INLINE_SEEN_OVERFLOW_CAP],
            len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len + self.heap.len()
    }

    #[inline]
    fn truncate(&mut self, base: usize) {
        if base < self.len {
            self.len = base;
            self.heap.clear();
        } else {
            self.heap.truncate(base - self.len);
        }
    }

    fn insert(&mut self, base: usize, msg: MsgId, idx: usize) -> bool {
        let inline_start = base.min(self.len);
        if let Ok(idx_u16) = u16::try_from(idx) {
            if self
                .inline
                .get(inline_start..self.len)
                .is_some_and(|s| s.contains(&(msg, idx_u16)))
            {
                return true;
            }
        }
        let heap_start = base.saturating_sub(self.len);
        if self
            .heap
            .get(heap_start..)
            .is_some_and(|s| s.contains(&(msg, idx)))
        {
            return true;
        }
        if self.heap.is_empty() {
            if let (Ok(idx_u16), Some(slot)) = (u16::try_from(idx), self.inline.get_mut(self.len)) {
                *slot = (msg, idx_u16);
                self.len += 1;
                return false;
            }
        }
        self.heap.push((msg, idx));
        false
    }
}

/// Decoder state; also the [`ValueVisitorMut`] that decodes one value.
pub(crate) struct Reader<'a> {
    s: &'a [u8],
    i: usize,
    depth: u16,
    max_depth: u16,
    validation: FieldValidation,
    case_insensitive_fields: bool,
    /// Element / memory amplification budget ([`Budget`]).
    budget: Budget,
    err: Option<WireError>,
    path: PathStack,
    seen_overflow: SeenOverflow,
    issues: Vec<String>,
    /// Total non-ignored field diagnostics seen (counted before
    /// `MAX_FIELD_DIAGNOSTICS` capping and deduplication) so transactional
    /// list rollbacks under `FieldValidation::Strict` never miss violations
    /// after the diagnostic cap is reached.
    strict_violations: usize,
    key: String,
}

/// Maximum inline struct nesting depth flattened into a single JSON object
/// (e.g. `NamedRuleWithOperations` -> `RuleWithOperations` -> `Rule`).
const MAX_INLINE_DEPTH: u8 = 8;

/// Duplicate-field tracking for one object (256 direct fields + up to 8
/// distinct `(MsgId, idx / 64)` inline bitset buckets on the stack, zero heap
/// allocation in the common case, spilling into [`Reader::seen_overflow`] with
/// watermark truncation for even larger inline fan-outs).
struct Seen {
    direct: [u64; 4],
    inline_keys: [(MsgId, u8); 8],
    inline_bits: [u64; 8],
    inline_len: u8,
    overflow_base: usize,
}

fn mark(word: &mut u64, bit: usize) -> bool {
    let m = 1_u64 << (bit % 64);
    let dup = *word & m != 0;
    *word |= m;
    dup
}

impl Seen {
    fn new(overflow_base: usize) -> Self {
        Self {
            direct: [0; 4],
            inline_keys: [(0, 0); 8],
            inline_bits: [0; 8],
            inline_len: 0,
            overflow_base,
        }
    }

    fn direct(&mut self, idx: usize) -> bool {
        self.direct.get_mut(idx / 64).is_some_and(|w| mark(w, idx))
    }

    fn inline(&mut self, overflow: &mut SeenOverflow, msg: MsgId, idx: usize) -> bool {
        if let Ok(word) = u8::try_from(idx / 64) {
            let key = (msg, word);
            let len = usize::from(self.inline_len);
            if let Some(keys) = self.inline_keys.get(..len) {
                if let Some(slot) = keys.iter().position(|&k| k == key) {
                    return self.inline_bits.get_mut(slot).is_some_and(|w| mark(w, idx));
                }
            }
            if len < self.inline_keys.len() {
                if let (Some(key_slot), Some(bit_slot)) =
                    (self.inline_keys.get_mut(len), self.inline_bits.get_mut(len))
                {
                    *key_slot = key;
                    self.inline_len += 1;
                    return mark(bit_slot, idx);
                }
            }
        }
        overflow.insert(self.overflow_base, msg, idx)
    }
}

/// `json.Unmarshal(raw, &m)` into a default `M`; non-fatal field diagnostics
/// (`Warn`) are appended to `warnings`.
pub fn decode_json<M: Message>(
    raw: &[u8],
    opts: &DecodeOptions,
    warnings: &mut Vec<String>,
) -> Result<M, WireError> {
    let mut m = M::default();
    decode_json_into(raw, opts, &mut m, warnings)?;
    Ok(m)
}

/// `json.Unmarshal(raw, m)` merging into an existing value.
pub fn decode_json_into<M: Message>(
    raw: &[u8],
    opts: &DecodeOptions,
    m: &mut M,
    warnings: &mut Vec<String>,
) -> Result<(), WireError> {
    decode_json_into_dyn(raw, opts, m, warnings)
}

fn decode_json_into_dyn(
    raw: &[u8],
    opts: &DecodeOptions,
    m: &mut dyn DynJsonMsg,
    warnings: &mut Vec<String>,
) -> Result<(), WireError> {
    let mut r = Reader::new(raw, opts)?;
    let union = m.msg_schema().map_or(0, |s| s.flags & MSG_JSON_UNION_MASK);
    if union != 0 {
        return m.decode_union_top(r, union, warnings);
    }
    read_message_dyn(&mut r, m);
    r.finish(warnings)
}

#[cold]
#[inline(never)]
fn strict_error(issues: &[String]) -> WireError {
    err(
        WireErrorKind::StrictDecoding,
        format!("strict decoding error: {}", issues.join(", ")),
    )
}

fn json_type_name(c: Option<u8>) -> &'static str {
    match c {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

impl<'a> Reader<'a> {
    pub(crate) fn new(s: &'a [u8], opts: &DecodeOptions) -> Result<Self, WireError> {
        if s.len() > opts.max_len {
            return Err(err_limit(
                WireErrorKind::TooLarge,
                "JSON body too large",
                opts.max_len,
                s.len(),
            ));
        }
        let max_depth = opts.max_depth.min(MAX_DEPTH_LIMIT);
        // Pre-validate JSON syntax, nesting depth, and trailing tokens in one
        // zero-alloc O(N) pass (matching Go `encoding/json.Unmarshal`'s
        // `checkValid`) so malformed delimiters anywhere in the document never
        // mutate populated maps, optional nested messages, or sibling fields.
        let end = skip_value(s, 0, usize::from(max_depth))
            .map_err(|(e, at)| scan_error(e, at, usize::from(max_depth)))?;
        let trail = skip_ws(s, end);
        if trail != s.len() {
            return Err(err_at(
                WireErrorKind::Json,
                "invalid character after top-level value",
                trail,
            ));
        }
        Ok(Self {
            s,
            i: 0,
            depth: 0,
            max_depth,
            validation: opts.validation,
            case_insensitive_fields: opts.case_insensitive_fields,
            budget: Budget::new(opts),
            err: None,
            path: PathStack::new(),
            seen_overflow: SeenOverflow::new(),
            issues: Vec::new(),
            strict_violations: 0,
            key: String::new(),
        })
    }

    pub(crate) fn finish(mut self, warnings: &mut Vec<String>) -> Result<(), WireError> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        let end = skip_ws(self.s, self.i);
        if end != self.s.len() {
            return Err(err_at(
                WireErrorKind::Json,
                "invalid character after top-level value",
                end,
            ));
        }
        match self.validation {
            FieldValidation::Strict if !self.issues.is_empty() => Err(strict_error(&self.issues)),
            FieldValidation::Warn => {
                warnings.append(&mut self.issues);
                Ok(())
            }
            _ => Ok(()),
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

    fn peek(&mut self) -> Option<u8> {
        self.i = skip_ws(self.s, self.i);
        self.s.get(self.i).copied()
    }

    /// Validates (without consuming) that the next non-whitespace byte is a
    /// legal delimiter for the enclosing context (`,` / `}` inside an object,
    /// `,` / `]` inside an array, or EOF at top-level), failing with the
    /// matching syntax error otherwise.
    fn expect_enclosing_delimiter(&mut self) -> bool {
        let next = self.peek();
        match self.path.last() {
            None => {
                if next.is_some() {
                    self.syntax("invalid character after top-level value");
                    return false;
                }
                true
            }
            Some(Seg::Name(_) | Seg::Key(_, _)) => {
                if !matches!(next, Some(b',' | b'}')) {
                    self.syntax("expected ',' or '}' after object member");
                    return false;
                }
                true
            }
            Some(Seg::Index(_)) => {
                if !matches!(next, Some(b',' | b']')) {
                    self.syntax("expected ',' or ']' after array element");
                    return false;
                }
                true
            }
        }
    }

    /// Consumes a `null` literal if one is next.
    fn take_null(&mut self) -> bool {
        if self.peek() == Some(b'n') && self.s.get(self.i..self.i + 4) == Some(b"null") {
            self.i += 4;
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn path_string(&self, extra: Option<(usize, usize)>) -> String {
        let mut out = String::new();
        let mut k = String::new();
        let segs = self.path.iter().chain(extra.map(|(a, b)| Seg::Key(a, b)));
        for seg in segs {
            match seg {
                Seg::Name(n) => push_name(&mut out, n),
                Seg::Key(a, b) => {
                    k.clear();
                    if decode_json_string(self.s, a, &mut k).is_err() || b <= a {
                        k.clear();
                    }
                    push_name(&mut out, &k);
                }
                Seg::Index(n) => {
                    if write!(out, "[{n}]").is_err() {
                        out.push_str("[?]");
                    }
                }
            }
        }
        out
    }

    #[cold]
    #[inline(never)]
    fn type_error(&mut self, expected: &str) {
        let found = json_type_name(self.s.get(self.i).copied());
        let path = self.path_string(None);
        let e = err(
            WireErrorKind::Json,
            format!(
                "json: cannot unmarshal {found} into Go struct field {path} of type {expected}"
            ),
        );
        self.fail(e);
        // Skip the offending value so later diagnostics stay positioned.
        if let Ok(end) = skip_value(self.s, self.i, usize::from(self.max_depth)) {
            self.i = end;
        }
    }

    #[cold]
    #[inline(never)]
    fn syntax(&mut self, what: &str) {
        let e = err_at(WireErrorKind::Json, what, self.i);
        self.fail(e);
    }

    /// Records an unknown / duplicate field diagnostic like
    /// `sigs.k8s.io/json` `saveStrictError`: at most
    /// [`MAX_FIELD_DIAGNOSTICS`] are retained and identical messages are
    /// kept once.
    #[cold]
    #[inline(never)]
    fn issue(&mut self, what: &str, key: (usize, usize)) {
        if self.validation == FieldValidation::Ignore {
            return;
        }
        self.strict_violations = self.strict_violations.saturating_add(1);
        if self.issues.len() >= MAX_FIELD_DIAGNOSTICS {
            return;
        }
        let p = self.path_string(Some(key));
        let msg = format!("{what} field {p:?}");
        if !self.issues.contains(&msg) {
            self.issues.push(msg);
        }
    }

    /// Consumes `open` (`{` / `[`) and enters one nesting level.
    fn open(&mut self, open: u8, expected: &str) -> bool {
        if self.peek() != Some(open) {
            self.type_error(expected);
            return false;
        }
        if self.depth >= self.max_depth {
            let e = err_limit(
                WireErrorKind::TooDeep,
                "JSON nesting too deep",
                usize::from(self.max_depth),
                usize::from(self.depth) + 1,
            );
            self.fail(e);
            return false;
        }
        self.depth += 1;
        self.i += 1;
        true
    }

    /// Next object member: returns the key token span and positions at the
    /// value; `None` after the closing `}` (or on error).
    fn next_member(&mut self, first: &mut bool) -> Option<(usize, usize)> {
        if !self.ok() {
            return None;
        }
        let c = self.peek();
        if c == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return None;
        }
        if !mem::replace(first, false) {
            if c != Some(b',') {
                self.syntax("expected ',' or '}' after object member");
                return None;
            }
            self.i += 1;
            self.peek();
        }
        let start = self.i;
        let Ok((key_end, value_at)) = key_colon(self.s, start) else {
            self.syntax("expected object key");
            return None;
        };
        self.i = value_at;
        Some((start, key_end))
    }

    /// Advances to the next array element; `false` after the closing `]`.
    fn next_elem(&mut self, first: &mut bool) -> bool {
        if !self.ok() {
            return false;
        }
        let c = self.peek();
        if c == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return false;
        }
        if !mem::replace(first, false) {
            if c != Some(b',') {
                self.syntax("expected ',' or ']' after array element");
                return false;
            }
            self.i += 1;
        }
        true
    }

    /// The key text of token `[a, b)` (unescaped into the scratch key if needed).
    fn key_bytes(&mut self, (a, b): (usize, usize)) -> &[u8] {
        let raw = self.s.get(a + 1..b.saturating_sub(1)).unwrap_or_default();
        if !raw.contains(&b'\\') {
            return raw;
        }
        self.key.clear();
        if decode_json_string(self.s, a, &mut self.key).is_err() {
            self.key.clear();
        }
        self.key.as_bytes()
    }

    /// Owned key text of token `[a, b)` (map keys).
    fn key_string(&mut self, tok: (usize, usize)) -> String {
        let mut k = String::new();
        if decode_json_string(self.s, tok.0, &mut k).is_err() {
            self.syntax("invalid object key");
        }
        k
    }

    /// Skips the value at the cursor (unknown fields).
    fn skip(&mut self) {
        let limit = usize::from(self.max_depth.saturating_sub(self.depth));
        match skip_value(self.s, self.i, limit) {
            Ok(end) => self.i = end,
            Err((e, at)) => self.fail(scan_error(e, at, usize::from(self.max_depth))),
        }
    }

    /// The raw span of the value at the cursor (well-known codecs).
    fn value_span(&mut self) -> Option<(usize, usize)> {
        let start = skip_ws(self.s, self.i);
        self.i = start;
        self.skip();
        self.ok().then_some((start, self.i))
    }

    fn unknown_field(&mut self, tok: (usize, usize)) {
        self.issue("unknown", tok);
        self.skip();
    }

    /// Reads a JSON number token for an integer field (`None` for `null`).
    fn int_token(&mut self, expected: &str) -> Option<&'a str> {
        if self.take_null() {
            return None;
        }
        let start = self.i;
        let token = scan_number(self.s, start)
            .and_then(|end| self.s.get(start..end))
            .filter(|t| !t.iter().any(|c| matches!(c, b'.' | b'e' | b'E')));
        let Some(token) = token else {
            self.type_error(expected);
            return None;
        };
        self.i = start + token.len();
        std::str::from_utf8(token).ok()
    }

    fn read_int(&mut self, min: i64, max: i64, expected: &str) -> Option<i64> {
        let start = self.i;
        let t = self.int_token(expected)?;
        match t.parse::<i64>() {
            Ok(v) if (min..=max).contains(&v) => Some(v),
            _ => {
                self.i = start;
                self.type_error(expected);
                None
            }
        }
    }

    fn read_uint(&mut self, max: u64, expected: &str) -> Option<u64> {
        let start = self.i;
        let t = self.int_token(expected)?;
        match t.parse::<u64>() {
            Ok(v) if v <= max => Some(v),
            _ => {
                self.i = start;
                self.type_error(expected);
                None
            }
        }
    }

    fn read_f64(&mut self) -> Option<f64> {
        if self.take_null() {
            return None;
        }
        let start = self.i;
        let parsed = scan_number(self.s, start).and_then(|end| {
            let t = std::str::from_utf8(self.s.get(start..end)?).ok()?;
            let v = t.parse::<f64>().ok().filter(|v| v.is_finite())?;
            Some((end, v))
        });
        if let Some((end, v)) = parsed {
            self.i = end;
            return Some(v);
        }
        self.type_error("float64");
        None
    }

    /// Decodes a JSON string at the cursor into `out` (cleared first).
    fn read_str_into(&mut self, out: &mut String) -> bool {
        if self.peek() != Some(b'"') {
            self.type_error("string");
            return false;
        }
        out.clear();
        match decode_json_string(self.s, self.i, out) {
            Ok(end) => {
                self.i = end;
                true
            }
            Err(_) => {
                self.syntax("invalid string literal");
                false
            }
        }
    }
}

fn push_name(out: &mut String, n: &str) {
    if !out.is_empty() {
        out.push('.');
    }
    out.push_str(n);
}

/// Raw UTF-8 bytes of a direct field's JSON name (avoids per-candidate
/// `str::from_utf8` checks; `schema.names` is generated static UTF-8).
#[inline]
fn field_name_bytes(schema: &Schema, f: FieldDesc) -> Option<&'static [u8]> {
    let off = usize::from(f.name_off);
    let end = off.checked_add(usize::from(f.name_len))?;
    schema.names.get(off..end)
}

#[inline]
fn field_matches_exact(schema: &Schema, idx: usize, key: &[u8]) -> bool {
    schema.fields.get(idx).is_some_and(|&f| {
        !is_inline(f)
            && usize::from(f.name_len) == key.len()
            && field_name_bytes(schema, f) == Some(key)
    })
}

/// Direct-mapped per-thread cache of `(name_len, name_off, field_idx)` tables
/// sorted by `(name_len, name_bytes)` for large schemas (`fields.len() >= 12`),
/// avoiding locks/atomics and reducing out-of-order lookups from O(F) to O(log F).
const FIELD_INDEX_SLOTS: usize = 64;
const FIELD_INDEX_MIN_FIELDS: usize = 12;

struct CachedFieldIndex {
    ptr: usize,
    len: usize,
    entries: Option<Box<[(u8, u16, u8)]>>,
}

impl CachedFieldIndex {
    const EMPTY: Self = Self {
        ptr: 0,
        len: 0,
        entries: None,
    };
}

thread_local! {
    static FIELD_INDEX_CACHE: std::cell::RefCell<[CachedFieldIndex; FIELD_INDEX_SLOTS]> =
        const { std::cell::RefCell::new([CachedFieldIndex::EMPTY; FIELD_INDEX_SLOTS]) };
}

#[inline]
fn schema_slot(ptr: usize) -> usize {
    // Multiplicative hash into 64 slots using u64 arithmetic (32-bit safe).
    let slot =
        ((ptr as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) & ((FIELD_INDEX_SLOTS as u64) - 1);
    usize::try_from(slot).unwrap_or(0)
}

fn build_sorted_index(schema: &Schema) -> Box<[(u8, u16, u8)]> {
    let mut entries: Vec<(u8, u16, u8)> = Vec::with_capacity(schema.fields.len());
    for (i, &f) in schema.fields.iter().enumerate() {
        if !is_inline(f) {
            if let Ok(idx) = u8::try_from(i) {
                entries.push((f.name_len, f.name_off, idx));
            }
        }
    }
    entries.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| {
            let sa = schema
                .names
                .get(usize::from(a.1)..usize::from(a.1) + usize::from(a.0))
                .unwrap_or_default();
            let sb = schema
                .names
                .get(usize::from(b.1)..usize::from(b.1) + usize::from(b.0))
                .unwrap_or_default();
            sa.cmp(sb)
        })
    });
    entries.into_boxed_slice()
}

fn find_field_indexed(schema: &Schema, key: &[u8]) -> Option<usize> {
    let key_len = u8::try_from(key.len()).ok()?;
    let ptr = schema.fields.as_ptr() as usize;
    let len = schema.fields.len();
    let slot = schema_slot(ptr);
    FIELD_INDEX_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.get_mut(slot)?;
        if entry.ptr != ptr || entry.len != len || entry.entries.is_none() {
            entry.ptr = ptr;
            entry.len = len;
            entry.entries = Some(build_sorted_index(schema));
        }
        let entries = entry.entries.as_deref()?;
        entries
            .binary_search_by(|&(flen, foff, _)| {
                flen.cmp(&key_len).then_with(|| {
                    let fname = schema
                        .names
                        .get(usize::from(foff)..usize::from(foff) + usize::from(flen))
                        .unwrap_or_default();
                    fname.cmp(key)
                })
            })
            .ok()
            .and_then(|pos| entries.get(pos).map(|&(_, _, idx)| usize::from(idx)))
    })
}

/// The direct (non-inline) field whose JSON name is `key`, checking `hint`
/// first (O(1) when JSON arrives in declaration order) before falling back to
/// a sorted index for large schemas or linear byte scan for tiny schemas.
fn find_field_hinted(schema: &Schema, key: &[u8], hint: usize) -> Option<usize> {
    if field_matches_exact(schema, hint, key) {
        return Some(hint);
    }
    if schema.fields.len() >= FIELD_INDEX_MIN_FIELDS {
        return find_field_indexed(schema, key);
    }
    find_field_linear(schema, key)
}

#[inline]
fn find_field_linear(schema: &Schema, key: &[u8]) -> Option<usize> {
    schema.fields.iter().enumerate().find_map(|(i, &f)| {
        (!is_inline(f)
            && usize::from(f.name_len) == key.len()
            && field_name_bytes(schema, f) == Some(key))
        .then_some(i)
    })
}

/// The direct (non-inline) field whose JSON name is `key`.
fn find_field(schema: &Schema, key: &[u8]) -> Option<usize> {
    if schema.fields.len() >= FIELD_INDEX_MIN_FIELDS {
        return find_field_indexed(schema, key);
    }
    find_field_linear(schema, key)
}

/// ASCII case-insensitive fallback for [`find_field`] (only called when
/// `case_insensitive_fields` is enabled and no exact-case field matched,
/// matching Go `encoding/json.Unmarshal` / `serializer/json/meta.go:48`).
#[cold]
#[inline(never)]
fn find_field_case_insensitive(schema: &Schema, key: &[u8]) -> Option<usize> {
    schema.fields.iter().enumerate().find_map(|(i, &f)| {
        (!is_inline(f)
            && usize::from(f.name_len) == key.len()
            && field_name_bytes(schema, f).is_some_and(|n| n.eq_ignore_ascii_case(key)))
        .then_some(i)
    })
}

/// Indexes of all inline fields of `schema` (nesting depth is bounded by
/// [`MAX_INLINE_DEPTH`]).
fn inline_fields(schema: &Schema) -> impl Iterator<Item = usize> + '_ {
    schema
        .fields
        .iter()
        .enumerate()
        .filter(|(_, f)| is_inline(**f))
        .map(|(i, _)| i)
}

fn read_message_dyn(r: &mut Reader<'_>, m: &mut dyn DynJsonMsg) {
    let Some(schema) = m.msg_schema() else {
        r.fail(no_schema(m.msg_id()));
        return;
    };
    let union = schema.flags & MSG_JSON_UNION_MASK;
    if union != 0 {
        m.decode_union_nested(r, union);
        return;
    }
    if r.take_null() {
        return;
    }
    // A nested object (not the top-level value) is one decoded element; it
    // lives inline in its parent (array items and map values are charged
    // their `size_of` by the container), so it claims no extra bytes.
    if r.depth > 0 && r.peek() == Some(b'{') && !r.charge(0) {
        return;
    }
    if !r.open(b'{', schema.name) {
        return;
    }
    let mut seen = Seen::new(r.seen_overflow.len());
    let mut first = true;
    let mut hint = 0_usize;
    while let Some(tok) = r.next_member(&mut first) {
        read_member_dyn(r, m, &schema, tok, &mut seen, &mut hint);
        if !r.ok() {
            break;
        }
    }
    r.seen_overflow.truncate(seen.overflow_base);
}

fn read_member_dyn(
    r: &mut Reader<'_>,
    m: &mut dyn DynJsonMsg,
    schema: &Schema,
    tok: (usize, usize),
    seen: &mut Seen,
    hint: &mut usize,
) {
    let hit = find_field_hinted(schema, r.key_bytes(tok), *hint);
    if let Some(idx) = hit {
        *hint = idx + 1;
        if seen.direct(idx) {
            r.issue("duplicate", tok);
        }
        decode_field_dyn(r, m, idx, schema.json_name(idx).unwrap_or(""));
        return;
    }
    for idx in inline_fields(schema) {
        let mut probe = InlineProbe {
            r: &mut *r,
            tok,
            seen: &mut *seen,
            depth: 0,
            found: false,
            case_insensitive: false,
        };
        m.visit_write(
            u8::try_from(idx).unwrap_or(u8::MAX),
            &mut JsonWriteOp::Probe(&mut probe),
        );
        if probe.found || !r.ok() {
            return;
        }
    }
    if r.case_insensitive_fields {
        if let Some(idx) = find_field_case_insensitive(schema, r.key_bytes(tok)) {
            if seen.direct(idx) {
                r.issue("duplicate", tok);
            }
            decode_field_dyn(r, m, idx, schema.json_name(idx).unwrap_or(""));
            return;
        }
        for idx in inline_fields(schema) {
            let mut probe = InlineProbe {
                r: &mut *r,
                tok,
                seen: &mut *seen,
                depth: 0,
                found: false,
                case_insensitive: true,
            };
            m.visit_write(
                u8::try_from(idx).unwrap_or(u8::MAX),
                &mut JsonWriteOp::Probe(&mut probe),
            );
            if probe.found || !r.ok() {
                return;
            }
        }
    }
    r.unknown_field(tok);
}

fn decode_field_dyn(r: &mut Reader<'_>, m: &mut dyn DynJsonMsg, idx: usize, name: &'static str) {
    r.path.push(Seg::Name(name));
    m.visit_write(
        u8::try_from(idx).unwrap_or(u8::MAX),
        &mut JsonWriteOp::Read(r),
    );
    if r.ok() {
        let _ = r.expect_enclosing_delimiter();
    }
    r.path.pop();
}

/// Routes a key into an inline struct's fields, recursing across nested
/// `json:",inline"` embeddings (e.g. `NamedRuleWithOperations` ->
/// `RuleWithOperations` -> `Rule`).
struct InlineProbe<'p, 'a> {
    r: &'p mut Reader<'a>,
    tok: (usize, usize),
    seen: &'p mut Seen,
    depth: u8,
    found: bool,
    case_insensitive: bool,
}

impl InlineProbe<'_, '_> {
    fn probe_msg_dyn(&mut self, v: &mut dyn DynJsonMsg) {
        let Some(schema) = v.msg_schema() else {
            return;
        };
        let hit = if self.case_insensitive {
            find_field_case_insensitive(&schema, self.r.key_bytes(self.tok))
        } else {
            find_field(&schema, self.r.key_bytes(self.tok))
        };
        if let Some(idx) = hit {
            self.found = true;
            if self.seen.inline(&mut self.r.seen_overflow, v.msg_id(), idx) {
                self.r.issue("duplicate", self.tok);
            }
            decode_field_dyn(self.r, v, idx, schema.json_name(idx).unwrap_or(""));
            return;
        }
        if self.depth >= MAX_INLINE_DEPTH {
            return;
        }
        self.depth += 1;
        for idx in inline_fields(&schema) {
            v.visit_write(
                u8::try_from(idx).unwrap_or(u8::MAX),
                &mut JsonWriteOp::Probe(self),
            );
            if self.found || !self.r.ok() {
                break;
            }
        }
        self.depth -= 1;
    }
}

impl ValueVisitorMut for InlineProbe<'_, '_> {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        self.probe_msg_dyn(v);
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if let Some(inner) = v.as_mut() {
            inner.accept_mut(self);
        } else {
            if T::DEFAULT_HEAP_BYTES > 0 && !self.r.charge_bytes(T::DEFAULT_HEAP_BYTES) {
                return;
            }
            let mut tmp = T::default();
            tmp.accept_mut(self);
            if self.found && self.r.ok() {
                *v = Some(tmp);
            }
        }
    }
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {}
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {}
}

#[derive(Clone, Copy)]
enum SimpleElemKind {
    Bool,
    I32,
    I64,
    U32,
    U64,
    F64,
    String,
}

struct SimpleElemProbe(Option<SimpleElemKind>);

impl ValueVisitor for SimpleElemProbe {
    fn bool(&mut self, _: bool) {
        self.0 = Some(SimpleElemKind::Bool);
    }
    fn i32(&mut self, _: i32) {
        self.0 = Some(SimpleElemKind::I32);
    }
    fn i64(&mut self, _: i64) {
        self.0 = Some(SimpleElemKind::I64);
    }
    fn u32(&mut self, _: u32) {
        self.0 = Some(SimpleElemKind::U32);
    }
    fn u64(&mut self, _: u64) {
        self.0 = Some(SimpleElemKind::U64);
    }
    fn f64(&mut self, _: f64) {
        self.0 = Some(SimpleElemKind::F64);
    }
    fn str(&mut self, _: &str) {
        self.0 = Some(SimpleElemKind::String);
    }
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, _: &M) {}
    fn option<T: Value + Default>(&mut self, _: Option<&T>) {}
    fn list<T: Value + Default>(&mut self, _: &[T]) {}
    fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
}

/// Resets a warmed simple scalar or `String` list slot in place for zero-alloc
/// reuse. Only ever invoked after [`SimpleElemProbe`] confirms `T` is a scalar
/// or `String`, so non-scalar arms are unreachable no-ops (avoiding recursive
/// monomorphization across generated message types).
struct ResetForReuse;

impl ValueVisitorMut for ResetForReuse {
    fn bool(&mut self, v: &mut bool) {
        *v = false;
    }
    fn i32(&mut self, v: &mut i32) {
        *v = 0;
    }
    fn i64(&mut self, v: &mut i64) {
        *v = 0;
    }
    fn u32(&mut self, v: &mut u32) {
        *v = 0;
    }
    fn u64(&mut self, v: &mut u64) {
        *v = 0;
    }
    fn f64(&mut self, v: &mut f64) {
        *v = 0.0;
    }
    fn string(&mut self, v: &mut String) {
        v.clear();
    }
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, _: &mut M) {}
    fn option<T: Value + Default>(&mut self, _: &mut Option<T>) {}
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {}
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {}
}

struct SetBoolTrue;

impl ValueVisitorMut for SetBoolTrue {
    fn bool(&mut self, v: &mut bool) {
        *v = true;
    }
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, _: &mut M) {}
    fn option<T: Value + Default>(&mut self, _: &mut Option<T>) {}
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {}
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {}
}

#[cold]
#[inline(never)]
fn read_json_union_into_dyn(r: &mut Reader<'_>, tmp: &mut dyn DynJsonMsg, union: u8) -> bool {
    // Match upstream `apiextensions/v1/marshal.go`:
    // 1. Decode into a fresh temporary and return true ONLY on success so callers
    //    (including top-level `decode_json_into`, which defers `*m = tmp` until
    //    `r.finish()` succeeds) preserve `*m` on any error or trailing token.
    // 2. Inner schema/array branches use ordinary case-sensitive `json.Unmarshal`
    //    (accepting unknown/duplicate keys silently without triggering enclosing
    //    `Strict`/`Warn` field diagnostics), while still sharing the enclosing
    //    depth and decoded-element/memory `Budget`.
    let saved_validation = r.validation;
    r.validation = FieldValidation::Ignore;
    match union {
        MSG_JSON_SCHEMA_OR_BOOL => match r.peek() {
            Some(b'{') => {
                tmp.visit_write(0, &mut JsonWriteOp::SetBoolTrue);
                tmp.visit_write(1, &mut JsonWriteOp::Read(r));
            }
            Some(b't' | b'f') => {
                tmp.visit_write(0, &mut JsonWriteOp::Read(r));
            }
            _ => r.fail(err_at(
                WireErrorKind::Json,
                "boolean or JSON schema expected",
                r.i,
            )),
        },
        MSG_JSON_SCHEMA_OR_ARRAY | MSG_JSON_SCHEMA_OR_STRING_ARRAY => match r.peek() {
            Some(b'{') => {
                tmp.visit_write(0, &mut JsonWriteOp::Read(r));
            }
            Some(b'[') => {
                tmp.visit_write(1, &mut JsonWriteOp::Read(r));
            }
            _ => {
                let _ = r.value_span();
            }
        },
        _ => {}
    }
    r.validation = saved_validation;
    r.ok()
}

impl Reader<'_> {
    fn prevalidate_simple_list(&mut self, kind: SimpleElemKind, elem_size: usize) -> bool {
        let mut pre_idx = 0usize;
        let mut pre_first = true;
        while self.next_elem(&mut pre_first) {
            if !self.charge(elem_size) {
                return false;
            }
            self.path.push(Seg::Index(pre_idx));
            self.validate_simple_elem(kind);
            self.path.pop();
            if !self.ok() {
                return false;
            }
            pre_idx += 1;
        }
        self.ok() && self.expect_enclosing_delimiter()
    }
}

impl ValueVisitorMut for Reader<'_> {
    fn bool(&mut self, v: &mut bool) {
        let val = match self.peek() {
            Some(b't') if self.s.get(self.i..self.i + 4) == Some(b"true") => {
                self.i += 4;
                true
            }
            Some(b'f') if self.s.get(self.i..self.i + 5) == Some(b"false") => {
                self.i += 5;
                false
            }
            _ if self.take_null() => {
                let _ = self.expect_enclosing_delimiter();
                return;
            }
            _ => {
                self.type_error("bool");
                return;
            }
        };
        if self.expect_enclosing_delimiter() {
            *v = val;
        }
    }
    fn i32(&mut self, v: &mut i32) {
        if let Some(x) = self.read_int(i64::from(i32::MIN), i64::from(i32::MAX), "int32") {
            if self.expect_enclosing_delimiter() {
                *v = i32::try_from(x).unwrap_or_default();
            }
        }
    }
    fn i64(&mut self, v: &mut i64) {
        if let Some(x) = self.read_int(i64::MIN, i64::MAX, "int64") {
            if self.expect_enclosing_delimiter() {
                *v = x;
            }
        }
    }
    fn u32(&mut self, v: &mut u32) {
        if let Some(x) = self.read_uint(u64::from(u32::MAX), "uint32") {
            if self.expect_enclosing_delimiter() {
                *v = u32::try_from(x).unwrap_or_default();
            }
        }
    }
    fn u64(&mut self, v: &mut u64) {
        if let Some(x) = self.read_uint(u64::MAX, "uint64") {
            if self.expect_enclosing_delimiter() {
                *v = x;
            }
        }
    }
    fn f64(&mut self, v: &mut f64) {
        if let Some(x) = self.read_f64() {
            if self.expect_enclosing_delimiter() {
                *v = x;
            }
        }
    }
    fn string(&mut self, v: &mut String) {
        if self.take_null() {
            let _ = self.expect_enclosing_delimiter();
            return;
        }
        if self.peek() != Some(b'"') {
            self.type_error("string");
            return;
        }
        let start = self.i;
        // Find the token end and check the enclosing delimiter *before*
        // touching `v`, then unescape straight into `v`'s warmed capacity.
        // (Staging through the per-call scratch key instead costs one heap
        // allocation per decode, because each `Reader` starts with an empty
        // key: see `tests/alloc.rs::decode_json_into_nested_inline_is_zero_alloc`.)
        let Some(end) = scan_string(self.s, start) else {
            self.syntax("invalid string literal");
            return;
        };
        self.i = end;
        if !self.expect_enclosing_delimiter() {
            return;
        }
        v.clear();
        if decode_json_string(self.s, start, v).is_err() {
            self.syntax("invalid string literal");
        }
    }
    fn bytes(&mut self, v: &mut Vec<u8>) {
        if self.take_null() {
            if self.expect_enclosing_delimiter() {
                v.clear();
            }
            return;
        }
        if self.peek() == Some(b'[') {
            // `encoding/json` also decodes a `[]byte` from an array of
            // `uint8` numbers (`[104, 105]`), not only from base64 text.
            self.byte_array(v);
            return;
        }
        let mut text = mem::take(&mut self.key);
        if self.read_str_into(&mut text) && self.expect_enclosing_delimiter() {
            let mut tmp = Vec::new();
            if base64_decode(text.as_bytes(), &mut tmp).is_none() {
                self.type_error("[]byte (base64)");
            } else {
                *v = tmp;
            }
        }
        self.key = text;
    }
    fn well_known<W: WellKnown>(&mut self, v: &mut W) {
        let Some((a, b)) = self.value_span() else {
            return;
        };
        if !self.expect_enclosing_delimiter() {
            return;
        }
        let raw = self.s.get(a..b).unwrap_or_default();
        match WellKnownMut::of(v) {
            Some(WellKnownMut::Any(any)) => {
                let mut tmp = rk_api_meta::Any::default();
                match tmp.read_json_bounded(raw, self.budget.bytes_left()) {
                    Ok(canon_len) => {
                        if canon_len > 0 && !self.charge_bytes(canon_len) {
                            return;
                        }
                        *any = tmp;
                    }
                    Err(e) if e.kind() == rk_api_meta::ErrorKind::BudgetExceeded => {
                        self.fail(self.budget.memory_exceeded("JSON"));
                    }
                    Err(e) => {
                        self.well_known_error(&e, a);
                    }
                }
            }
            Some(w) => {
                if matches!(W::KIND, Kind::Json | Kind::RawExtension | Kind::FieldsV1)
                    && raw != b"null"
                    && !self.charge_bytes(raw.len())
                {
                    return;
                }
                if let Err(e) = w.codec().read_json(raw) {
                    self.well_known_error(&e, a);
                }
            }
            None => self.fail(foreign_well_known(W::KIND)),
        }
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        read_message_dyn(self, v);
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if self.take_null() {
            if self.expect_enclosing_delimiter() {
                *v = None;
            }
        } else if let Some(inner) = v.as_mut() {
            inner.accept_mut(self);
        } else {
            if T::DEFAULT_HEAP_BYTES > 0 && !self.charge_bytes(T::DEFAULT_HEAP_BYTES) {
                return;
            }
            let mut tmp = T::default();
            tmp.accept_mut(self);
            if self.ok() && self.expect_enclosing_delimiter() {
                *v = Some(tmp);
            }
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        if self.take_null() {
            if self.expect_enclosing_delimiter() {
                v.clear();
            }
            return;
        }
        if !self.open(b'[', "array") {
            return;
        }
        if let Some(first_elem) = v.first() {
            let mut probe = SimpleElemProbe(None);
            first_elem.accept(&mut probe);
            if let Some(kind) = probe.0 {
                // Zero-alloc pre-validation scan of syntax, element types,
                // budget, and enclosing delimiter before mutating any warmed
                // slot in `v`. Any error leaves `v` completely untouched.
                let saved_i = self.i;
                let saved_depth = self.depth;
                if !self.prevalidate_simple_list(kind, core::mem::size_of::<T>()) {
                    return;
                }
                // Replay into `v` reusing warmed element storage with 0 allocs;
                // budget was already charged during pre-validation.
                self.i = saved_i;
                self.depth = saved_depth;
                let mut idx = 0usize;
                let mut first = true;
                while self.next_elem(&mut first) {
                    self.path.push(Seg::Index(idx));
                    if let Some(slot) = v.get_mut(idx) {
                        slot.accept_mut(&mut ResetForReuse);
                        slot.accept_mut(self);
                    } else {
                        let mut item = T::default();
                        item.accept_mut(self);
                        v.push(item);
                    }
                    self.path.pop();
                    idx += 1;
                }
                v.truncate(idx);
                return;
            }
            // Non-scalar / nested element list with existing elements: decode
            // into a fresh Vec so any error (including StrictDecoding issues)
            // leaves `v` untouched.
            let saved_violations = self.strict_violations;
            let mut tmp = Vec::new();
            let mut first = true;
            while self.next_elem(&mut first) {
                if !self.charge(core::mem::size_of::<T>()) {
                    return;
                }
                let mut item = T::default();
                self.path.push(Seg::Index(tmp.len()));
                item.accept_mut(self);
                self.path.pop();
                if !self.ok() {
                    return;
                }
                tmp.push(item);
            }
            let strict_clean = self.validation != FieldValidation::Strict
                || self.strict_violations == saved_violations;
            if self.ok() && self.expect_enclosing_delimiter() && strict_clean {
                *v = tmp;
            }
            return;
        }
        // Initially empty `v`: decode directly (preserving any pre-allocated
        // Vec capacity) and clear back to empty on any error (including
        // StrictDecoding issues).
        let saved_violations = self.strict_violations;
        let mut first = true;
        while self.next_elem(&mut first) {
            if !self.charge(core::mem::size_of::<T>()) {
                v.clear();
                return;
            }
            let mut item = T::default();
            self.path.push(Seg::Index(v.len()));
            item.accept_mut(self);
            self.path.pop();
            if !self.ok() {
                v.clear();
                return;
            }
            v.push(item);
        }
        let strict_clean = self.validation != FieldValidation::Strict
            || self.strict_violations == saved_violations;
        if !self.ok() || !self.expect_enclosing_delimiter() || !strict_clean {
            v.clear();
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        if self.take_null() {
            if self.expect_enclosing_delimiter() {
                v.clear();
            }
            return;
        }
        if !self.open(b'{', "map") {
            return;
        }
        // Decode into a temporary map so syntax, type, budget, or enclosing
        // delimiter errors leave `v` untouched. Duplicates are tracked within
        // this JSON object only (`tmp.contains_key`), so existing keys in `v`
        // (`decode_json_into` merging) are never flagged as duplicates.
        let mut tmp = BTreeMap::new();
        let mut first = true;
        while let Some(tok) = self.next_member(&mut first) {
            let entry = core::mem::size_of::<T>() + core::mem::size_of::<String>();
            if !self.charge(entry.saturating_add(tok.1.saturating_sub(tok.0))) {
                return;
            }
            let key = self.key_string(tok);
            if tmp.contains_key(&key) {
                self.issue("duplicate", tok);
            }
            let mut item = T::default();
            self.path.push(Seg::Key(tok.0, tok.1));
            item.accept_mut(self);
            self.path.pop();
            if !self.ok() {
                return;
            }
            tmp.insert(key, item);
        }
        if self.ok() && self.expect_enclosing_delimiter() {
            if v.is_empty() {
                *v = tmp;
            } else {
                v.extend(tmp);
            }
        }
    }
}

impl Reader<'_> {
    /// Zero-alloc validation of a single scalar or `String` array element,
    /// recording the exact same type/syntax/delimiter error as decoding.
    fn validate_simple_elem(&mut self, kind: SimpleElemKind) {
        match kind {
            SimpleElemKind::Bool => {
                let mut dummy = false;
                self.bool(&mut dummy);
            }
            SimpleElemKind::I32 => {
                let mut dummy = 0_i32;
                self.i32(&mut dummy);
            }
            SimpleElemKind::I64 => {
                let mut dummy = 0_i64;
                self.i64(&mut dummy);
            }
            SimpleElemKind::U32 => {
                let mut dummy = 0_u32;
                self.u32(&mut dummy);
            }
            SimpleElemKind::U64 => {
                let mut dummy = 0_u64;
                self.u64(&mut dummy);
            }
            SimpleElemKind::F64 => {
                let mut dummy = 0.0_f64;
                self.f64(&mut dummy);
            }
            SimpleElemKind::String => {
                if self.take_null() {
                    let _ = self.expect_enclosing_delimiter();
                } else if self.peek() != Some(b'"') {
                    self.type_error("string");
                } else if let Some(end) = scan_string(self.s, self.i) {
                    self.i = end;
                    let _ = self.expect_enclosing_delimiter();
                } else {
                    self.syntax("invalid string literal");
                }
            }
        }
    }

    /// Charges one decoded element against the amplification budget;
    /// `false` (and the error recorded) once it is exhausted.
    #[inline]
    fn charge(&mut self, bytes: usize) -> bool {
        match self.budget.charge(bytes, "JSON") {
            Ok(()) => true,
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }

    /// Charges `bytes` against the decoded-memory budget without consuming an
    /// element slot (for `Option<Box<T>>` and raw well-known copies).
    #[inline]
    fn charge_bytes(&mut self, bytes: usize) -> bool {
        match self.budget.charge_bytes(bytes, "JSON") {
            Ok(()) => true,
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }

    /// `[]byte` from a JSON array of `0..=255` integers (`null` elements
    /// leave `0`, like `encoding/json`). Each element is charged one
    /// decoded element and one byte, like any other JSON array item.
    fn byte_array(&mut self, v: &mut Vec<u8>) {
        if !self.open(b'[', "[]byte") {
            return;
        }
        let mut tmp = Vec::new();
        let mut first = true;
        while self.next_elem(&mut first) {
            if !self.charge(core::mem::size_of::<u8>()) {
                return;
            }
            self.path.push(Seg::Index(tmp.len()));
            let b = self
                .read_uint(u64::from(u8::MAX), "uint8")
                .and_then(|x| u8::try_from(x).ok())
                .unwrap_or(0);
            self.path.pop();
            if !self.ok() {
                return;
            }
            tmp.push(b);
        }
        if self.ok() && self.expect_enclosing_delimiter() {
            *v = tmp;
        }
    }
}

impl Reader<'_> {
    #[cold]
    #[inline(never)]
    fn well_known_error(&mut self, e: &rk_api_meta::Error, at: usize) {
        let path = self.path_string(None);
        let e = err(
            WireErrorKind::Json,
            format!("json: invalid value for field {path} at offset {at}: {e}"),
        );
        self.fail(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{ObjectMeta, Status, Time, TypeMeta};

    fn meta() -> ObjectMeta {
        ObjectMeta {
            name: "n<&>".into(),
            namespace: "ns".into(),
            generation: -3,
            creation_timestamp: Time::from_unix_seconds(0),
            labels: Some(
                [
                    ("b".to_owned(), "2".to_owned()),
                    ("a".to_owned(), "1".to_owned()),
                ]
                .into(),
            ),
            finalizers: vec!["f".into()],
            ..ObjectMeta::default()
        }
    }

    #[test]
    fn encodes_like_go() {
        let mut out = Vec::new();
        encode_json(&meta(), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"name":"n\u003c\u0026\u003e","namespace":"ns","generation":-3,"creationTimestamp":"1970-01-01T00:00:00Z","labels":{"a":"1","b":"2"},"finalizers":["f"]}"#
        );
        let mut out = Vec::new();
        // v1.37 tags `creationTimestamp` `omitempty,omitzero`.
        encode_json(&ObjectMeta::default(), &mut out).unwrap();
        assert_eq!(out, b"{}");
        let s = Status {
            type_meta: TypeMeta::new("v1", "Status"),
            code: 404,
            ..Status::default()
        };
        let mut out = Vec::new();
        encode_json(&s, &mut out).unwrap();
        assert_eq!(
            out,
            br#"{"kind":"Status","apiVersion":"v1","metadata":{},"code":404}"#
        );
    }

    #[test]
    fn pretty_matches_marshal_indent() {
        let mut out = Vec::new();
        indent_json(br#"{"a":[],"b":{},"c":[1,{"d":"x, y"}]}"#, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    {\n      \"d\": \"x, y\"\n    }\n  ]\n}"
        );
    }

    #[test]
    fn decodes_with_diagnostics() {
        let raw = br#"{"name":"a","bogus":{"x":[1,2]},"labels":{"k":"v","k":"w"},"name":"b","generation":7}"#;
        let mut w = Vec::new();
        let m: ObjectMeta = decode_json(raw, &DecodeOptions::default(), &mut w).unwrap();
        assert_eq!((m.name.as_str(), m.generation), ("b", 7));
        assert_eq!(m.labels.unwrap()["k"], "w");
        assert_eq!(
            w,
            vec![
                r#"unknown field "bogus""#.to_owned(),
                r#"duplicate field "labels.k""#.to_owned(),
                r#"duplicate field "name""#.to_owned(),
            ]
        );
        let e = decode_json::<ObjectMeta>(
            raw,
            &DecodeOptions::with_validation(FieldValidation::Strict),
            &mut w,
        )
        .unwrap_err();
        assert_eq!(
            e.detail(),
            r#"strict decoding error: unknown field "bogus", duplicate field "labels.k", duplicate field "name""#
        );
        let mut w = Vec::new();
        decode_json::<ObjectMeta>(
            raw,
            &DecodeOptions::with_validation(FieldValidation::Ignore),
            &mut w,
        )
        .unwrap();
        assert!(w.is_empty());
        assert!(
            decode_json::<ObjectMeta>(br#"{"generation":1.5}"#, &DecodeOptions::default(), &mut w)
                .is_err()
        );
        assert!(
            decode_json::<ObjectMeta>(br#"{"name":"a"} x"#, &DecodeOptions::default(), &mut w)
                .is_err()
        );
        assert!(decode_json::<ObjectMeta>(b"[[[[", &DecodeOptions::default(), &mut w).is_err());
    }

    /// `sigs.k8s.io/json` `kubernetes_patch.go:89`: identical diagnostics are
    /// kept once and at most 100 are retained.
    #[test]
    fn diagnostics_are_deduplicated_and_capped_at_100() {
        let mut raw = String::from("{");
        for _ in 0..50 {
            raw.push_str(r#""bogus":1,"#);
        }
        for i in 0..300 {
            write!(raw, r#""u{i}":1,"#).unwrap();
        }
        raw.push_str(r#""name":"x"}"#);
        let mut w = Vec::new();
        let m: ObjectMeta = decode_json(raw.as_bytes(), &DecodeOptions::default(), &mut w).unwrap();
        assert_eq!(m.name, "x");
        assert_eq!(w.len(), MAX_FIELD_DIAGNOSTICS);
        assert_eq!(w[0], r#"unknown field "bogus""#);
        assert_eq!(w.iter().filter(|x| x.contains("bogus")).count(), 1);
        assert_eq!(w[1], r#"unknown field "u0""#);
        assert_eq!(w[99], r#"unknown field "u98""#);
        let e = decode_json::<ObjectMeta>(
            raw.as_bytes(),
            &DecodeOptions::with_validation(FieldValidation::Strict),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(e.detail().matches(" field ").count(), MAX_FIELD_DIAGNOSTICS);
        // Repeated duplicates of one map key / field are reported once.
        let mut w = Vec::new();
        decode_json::<ObjectMeta>(
            br#"{"labels":{"k":"1","k":"2","k":"3"},"name":"a","name":"b","name":"c"}"#,
            &DecodeOptions::default(),
            &mut w,
        )
        .unwrap();
        assert_eq!(
            w,
            [r#"duplicate field "labels.k""#, r#"duplicate field "name""#]
        );
    }

    /// `[]byte` accepts base64 text and arrays of `0..=255` integers.
    #[test]
    fn bytes_accept_uint8_arrays() {
        use rk_api_core::Secret;
        let mut w = Vec::new();
        let s: Secret = decode_json(
            br#"{"data":{"a":"aGk=","b":[104, 105],"c":[],"d":[0,null,255],"e":null}}"#,
            &DecodeOptions::with_validation(FieldValidation::Strict),
            &mut w,
        )
        .unwrap();
        let data = s.data.unwrap();
        assert_eq!(data["a"].as_deref(), Some(&b"hi"[..]));
        assert_eq!(data["b"].as_deref(), Some(&b"hi"[..]));
        assert_eq!(data["c"].as_deref(), Some(&b""[..]));
        assert_eq!(data["d"].as_deref(), Some(&[0_u8, 0, 255][..]));
        assert_eq!(data["e"], None);
        for bad in [
            &br#"{"data":{"a":[256]}}"#[..],
            br#"{"data":{"a":[-1]}}"#,
            br#"{"data":{"a":[1.5]}}"#,
            br#"{"data":{"a":["x"]}}"#,
            br#"{"data":{"a":[1,]}}"#,
        ] {
            assert!(
                decode_json::<Secret>(bad, &DecodeOptions::default(), &mut w).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// Duplicate map keys are tracked within the incoming JSON object only:
    /// keys already present in the destination are not duplicates.
    #[test]
    fn decode_into_does_not_flag_existing_map_keys() {
        let mut m = ObjectMeta {
            labels: Some([("k".to_owned(), "old".to_owned())].into()),
            ..ObjectMeta::default()
        };
        let mut w = Vec::new();
        decode_json_into(
            br#"{"labels":{"k":"new","j":"1"}}"#,
            &DecodeOptions::with_validation(FieldValidation::Strict),
            &mut m,
            &mut w,
        )
        .unwrap();
        assert!(w.is_empty());
        let labels = m.labels.as_ref().unwrap();
        assert_eq!((labels["k"].as_str(), labels["j"].as_str()), ("new", "1"));
        decode_json_into(
            br#"{"labels":{"j":"2","j":"3"}}"#,
            &DecodeOptions::default(),
            &mut m,
            &mut w,
        )
        .unwrap();
        assert_eq!(w, [r#"duplicate field "labels.j""#]);
    }

    #[test]
    fn base64_round_trip() {
        for n in 0..10 {
            let data: Vec<u8> = (0..n).map(|i: u8| i.wrapping_mul(37)).collect();
            let mut enc = Vec::new();
            base64_encode(&data, &mut enc);
            let mut dec = Vec::new();
            base64_decode(&enc, &mut dec).unwrap();
            assert_eq!(dec, data);
        }
        let mut d = Vec::new();
        assert!(base64_decode(b"abc", &mut d).is_none());
        assert!(base64_decode(b"ab==ab==", &mut d).is_none());
    }

    #[test]
    fn skip_is_bounded() {
        let deep = "[".repeat(5000);
        assert!(matches!(
            skip_value(deep.as_bytes(), 0, 64),
            Err((ScanErr::Depth, _))
        ));
        assert_eq!(
            skip_value(br#" {"a":[1,{"b":null}],"c":"\u00e9"} "#, 0, 64).unwrap(),
            34
        );
    }

    /// Case-insensitive field lookup fallback (only when opted in via
    /// `DecodeOptions::case_insensitive_fields`): exact-case remains default
    /// for strict/warn decoding, while `DeleteOptions` GVK/field decoding
    /// matches Go's `encoding/json.Unmarshal` (`serializer/json/meta.go:48`).
    #[test]
    fn case_insensitive_field_lookup_fallback() {
        use rk_api_meta::DeleteOptions;

        let mut w = Vec::new();
        let exact: DeleteOptions = decode_json(
            br#"{"apiVersion":"v1","Kind":"Pod"}"#,
            &DecodeOptions::default(),
            &mut w,
        )
        .unwrap();
        assert_eq!(exact.type_meta.api_version, "v1");
        assert_eq!(exact.type_meta.kind, "");
        assert_eq!(w, [r#"unknown field "Kind""#]);

        w.clear();
        let ci_opts = DecodeOptions {
            validation: FieldValidation::Ignore,
            case_insensitive_fields: true,
            ..DecodeOptions::default()
        };
        let ci: DeleteOptions =
            decode_json(br#"{"apiVersion":"v1","Kind":"Pod"}"#, &ci_opts, &mut w).unwrap();
        assert_eq!(ci.type_meta.api_version, "v1");
        assert_eq!(ci.type_meta.kind, "Pod");
        assert!(w.is_empty());

        let ci2: DeleteOptions = decode_json(
            br#"{"APIVERSION":"apps/v1","KIND":"ConfigMap","GracePeriodSeconds":0}"#,
            &ci_opts,
            &mut w,
        )
        .unwrap();
        assert_eq!(ci2.type_meta.api_version, "apps/v1");
        assert_eq!(ci2.type_meta.kind, "ConfigMap");
        assert_eq!(ci2.grace_period_seconds, Some(0));
    }
}
