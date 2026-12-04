//! The type-erased object model the single codec engine walks.
//!
//! Generated structs implement [`Message`]: `field(i)` / `field_mut(i)` return a typed
//! reference to field `i` wrapped in [`FieldRef`] / [`FieldMut`]. The codecs only ever see
//! `&dyn Message`, so they are compiled once regardless of how many API types exist.

use std::collections::BTreeMap;

use crate::generated::TypeMeta;
use crate::quantity::{self, QuantityError};
use crate::schema::Schema;

/// A generated (or hand-written) Kubernetes struct.
pub trait Message {
    /// Descriptor view for this type.
    fn schema(&self) -> Schema;
    /// Shared reference to field `i` (index into `schema().fields`).
    fn field(&self, i: usize) -> FieldRef<'_>;
    /// Mutable reference to field `i`.
    fn field_mut(&mut self, i: usize) -> FieldMut<'_>;
    /// Preserved unknown JSON members (only for `PRESERVE_UNKNOWN` messages).
    fn unknown(&self) -> Option<&UnknownFields> {
        None
    }
    /// Mutable preserved unknown JSON members (only for `PRESERVE_UNKNOWN` messages).
    fn unknown_mut(&mut self) -> Option<&mut UnknownFields> {
        None
    }
}

/// A top-level API object (embeds `TypeMeta` inline).
pub trait Object {
    /// `kind` / `apiVersion`.
    fn type_meta(&self) -> &TypeMeta;
    /// Mutable `kind` / `apiVersion`.
    fn type_meta_mut(&mut self) -> &mut TypeMeta;
    /// Upcast for the codecs (explicit so `rust-version = 1.85` needs no trait upcasting).
    fn as_message(&self) -> &dyn Message;
    /// Mutable upcast.
    fn as_message_mut(&mut self) -> &mut dyn Message;
}

/// Shared typed view of one field. List/map variants carry `None` for a Go `nil`.
#[derive(Clone, Copy)]
pub enum FieldRef<'a> {
    /// `string`.
    Str(&'a str),
    /// `*string`.
    OptStr(Option<&'a str>),
    /// `bool`.
    Bool(bool),
    /// `*bool`.
    OptBool(Option<bool>),
    /// `int32`.
    I32(i32),
    /// `*int32`.
    OptI32(Option<i32>),
    /// `int64`.
    I64(i64),
    /// `*int64`.
    OptI64(Option<i64>),
    /// `metav1.Time`.
    Time(&'a Time),
    /// `*metav1.Time`.
    OptTime(Option<&'a Time>),
    /// `resource.Quantity`.
    Qty(&'a Quantity),
    /// `*resource.Quantity`.
    OptQty(Option<&'a Quantity>),
    /// `intstr.IntOrString`.
    IntStr(&'a IntOrString),
    /// `*intstr.IntOrString`.
    OptIntStr(Option<&'a IntOrString>),
    /// `*metav1.FieldsV1`.
    OptFields(Option<&'a FieldsV1>),
    /// Embedded struct.
    Msg(&'a dyn Message),
    /// Pointer to struct.
    OptMsg(Option<&'a dyn Message>),
    /// `[]string`.
    StrList(Option<&'a [String]>),
    /// `[]int32`.
    I32List(Option<&'a [i32]>),
    /// `[]int64`.
    I64List(Option<&'a [i64]>),
    /// `[]Struct`.
    MsgList(Option<&'a dyn MessageSeq>),
    /// `map[string]string`.
    StrMap(Option<&'a BTreeMap<String, String>>),
    /// `map[string]Quantity`.
    QtyMap(Option<&'a BTreeMap<String, Quantity>>),
    /// Index out of range.
    Absent,
}

/// Mutable typed view of one field.
pub enum FieldMut<'a> {
    /// `string`.
    Str(&'a mut String),
    /// `*string`.
    OptStr(&'a mut Option<String>),
    /// `bool`.
    Bool(&'a mut bool),
    /// `*bool`.
    OptBool(&'a mut Option<bool>),
    /// `int32`.
    I32(&'a mut i32),
    /// `*int32`.
    OptI32(&'a mut Option<i32>),
    /// `int64`.
    I64(&'a mut i64),
    /// `*int64`.
    OptI64(&'a mut Option<i64>),
    /// `metav1.Time`.
    Time(&'a mut Time),
    /// `*metav1.Time`.
    OptTime(&'a mut Option<Time>),
    /// `resource.Quantity`.
    Qty(&'a mut Quantity),
    /// `*resource.Quantity`.
    OptQty(&'a mut Option<Quantity>),
    /// `intstr.IntOrString`.
    IntStr(&'a mut IntOrString),
    /// `*intstr.IntOrString`.
    OptIntStr(&'a mut Option<IntOrString>),
    /// `*metav1.FieldsV1`.
    OptFields(&'a mut Option<FieldsV1>),
    /// Embedded struct.
    Msg(&'a mut dyn Message),
    /// Pointer to struct.
    OptMsg(&'a mut dyn OptMessage),
    /// `[]string`.
    StrList(Slot<'a, Vec<String>>),
    /// `[]int32`.
    I32List(Slot<'a, Vec<i32>>),
    /// `[]int64`.
    I64List(Slot<'a, Vec<i64>>),
    /// `[]Struct`.
    MsgList(&'a mut dyn MessageVec),
    /// `map[string]string`.
    StrMap(Slot<'a, BTreeMap<String, String>>),
    /// `map[string]Quantity`.
    QtyMap(Slot<'a, BTreeMap<String, Quantity>>),
    /// Index out of range.
    Absent,
}

/// A list/map field stored either plainly (`omitempty`: nil == empty on the wire) or as an
/// `Option` (no `omitempty`: Go distinguishes `null` from `[]`).
pub enum Slot<'a, T> {
    /// `Vec<T>` / `BTreeMap` (nil and empty are indistinguishable on the wire).
    Plain(&'a mut T),
    /// `Option<Vec<T>>` / `Option<BTreeMap>`.
    Nullable(&'a mut Option<T>),
}

/// Containers usable in a [`Slot`].
pub trait Container: Default {
    /// Removes every element (keeps capacity).
    fn clear_all(&mut self);
}

impl<T> Container for Vec<T> {
    fn clear_all(&mut self) {
        self.clear();
    }
}

impl<K: Ord, V> Container for BTreeMap<K, V> {
    fn clear_all(&mut self) {
        self.clear();
    }
}

impl<T: Container> Slot<'_, T> {
    /// JSON `null`: Go sets the slice/map to nil.
    pub fn set_nil(&mut self) {
        match self {
            Slot::Plain(v) => v.clear_all(),
            Slot::Nullable(v) => **v = None,
        }
    }

    /// JSON array start: Go reuses the slice with length 0 (non-nil even when empty).
    pub fn reset(&mut self) -> &mut T {
        match self {
            Slot::Plain(v) => {
                v.clear_all();
                v
            }
            Slot::Nullable(v) => {
                let inner = v.get_or_insert_with(T::default);
                inner.clear_all();
                inner
            }
        }
    }

    /// Existing container (allocating an empty one for nil): protobuf appends, JSON maps merge.
    pub fn get(&mut self) -> &mut T {
        match self {
            Slot::Plain(v) => v,
            Slot::Nullable(v) => v.get_or_insert_with(T::default),
        }
    }
}

/// Read side of `[]Struct`.
pub trait MessageSeq {
    /// Number of elements.
    fn len(&self) -> usize;
    /// True when empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Element `i`.
    fn at(&self, i: usize) -> &dyn Message;
}

impl<T: Message> MessageSeq for Vec<T> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn at(&self, i: usize) -> &dyn Message {
        &self[i]
    }
}

/// Write side of `[]Struct` (implemented for `Vec<T>` and `Option<Vec<T>>`).
pub trait MessageVec {
    /// JSON `null`.
    fn set_nil(&mut self);
    /// Makes the slice non-nil, keeping its elements (JSON array start).
    fn ensure(&mut self);
    /// Current length.
    fn len(&self) -> usize;
    /// True when empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Element `i` (`i <= len`); `i == len` appends a default element. Go decodes array
    /// elements *into* existing elements, so duplicate members merge element-wise.
    fn elem(&mut self, i: usize) -> &mut dyn Message;
    /// Truncates to `n` elements.
    fn truncate(&mut self, n: usize);
}

impl<T: Message + Default> MessageVec for Vec<T> {
    fn set_nil(&mut self) {
        self.clear();
    }
    fn ensure(&mut self) {}
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn elem(&mut self, i: usize) -> &mut dyn Message {
        if i == Vec::len(self) {
            self.push(T::default());
        }
        &mut self[i]
    }
    fn truncate(&mut self, n: usize) {
        Vec::truncate(self, n);
    }
}

impl<T: Message + Default> MessageVec for Option<Vec<T>> {
    fn set_nil(&mut self) {
        *self = None;
    }
    fn ensure(&mut self) {
        self.get_or_insert_with(Vec::new);
    }
    fn len(&self) -> usize {
        self.as_ref().map_or(0, Vec::len)
    }
    fn elem(&mut self, i: usize) -> &mut dyn Message {
        self.get_or_insert_with(Vec::new).elem(i)
    }
    fn truncate(&mut self, n: usize) {
        if let Some(v) = self {
            v.truncate(n);
        }
    }
}

/// Write side of a pointer-to-struct field.
pub trait OptMessage {
    /// JSON `null`.
    fn set_none(&mut self);
    /// Allocates the pointee if nil (Go decodes into an existing pointee: merge semantics).
    fn get_or_insert(&mut self) -> &mut dyn Message;
}

impl<T: Message + Default> OptMessage for Option<Box<T>> {
    fn set_none(&mut self) {
        *self = None;
    }
    fn get_or_insert(&mut self) -> &mut dyn Message {
        &mut **self.get_or_insert_with(Box::default)
    }
}

/// Generated-code helper: `Option<Box<T>>` -> `Option<&dyn Message>`.
#[inline]
pub fn opt_msg<T: Message>(x: &Option<Box<T>>) -> Option<&dyn Message> {
    match x {
        Some(b) => Some(&**b),
        None => None,
    }
}

/// Generated-code helper: `Option<Vec<T>>` -> `Option<&dyn MessageSeq>`.
#[inline]
pub fn opt_seq<T: Message>(x: &Option<Vec<T>>) -> Option<&dyn MessageSeq> {
    match x {
        Some(v) => Some(v),
        None => None,
    }
}

/// Seconds of Go's zero `time.Time` (0001-01-01T00:00:00Z) relative to the Unix epoch.
pub const GO_ZERO_TIME_SECS: i64 = -62_135_596_800;

/// `metav1.Time`: second precision on both wires (`ProtoTime()` always writes `nanos: 0` and
/// `Unmarshal` ignores them). Sub-second JSON input is kept in `nanos` because it affects
/// `IsZero`, but it is never re-emitted.
/// The default value is Go's zero time (JSON `null`, empty protobuf message).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// Nanoseconds (0..1e9) from JSON input; never encoded, zeroed by protobuf decode.
    pub nanos: i32,
}

impl Default for Time {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Time {
    /// Go's zero `time.Time`.
    pub const ZERO: Time = Time {
        secs: GO_ZERO_TIME_SECS,
        nanos: 0,
    };

    /// `time.Time.IsZero()`.
    #[inline]
    pub fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }
}

/// `resource.Quantity`, kept as its `String()` output (what both Go encoders emit), plus
/// whether that string is the verbatim input upstream cached during `ParseQuantity`.
/// The default value is the zero quantity and encodes as `"0"`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quantity {
    repr: String,
    cached: bool,
}

impl Quantity {
    /// `resource.ParseQuantity(s)` (no whitespace trimming: that is `UnmarshalJSON`'s job).
    pub fn parse(s: &str) -> Result<Self, QuantityError> {
        Self::parse_bytes(s.as_bytes())
    }

    /// [`Quantity::parse`] over raw bytes (invalid UTF-8 is a format error, as upstream).
    pub fn parse_bytes(s: &[u8]) -> Result<Self, QuantityError> {
        let p = quantity::parse(s)?;
        Ok(Self {
            repr: p.repr,
            cached: p.cached,
        })
    }

    /// Canonical string (`Quantity.String()`; `"0"` for the zero value).
    #[inline]
    pub fn as_str(&self) -> &str {
        if self.repr.is_empty() {
            "0"
        } else {
            &self.repr
        }
    }

    /// True for the zero quantity.
    pub fn is_zero(&self) -> bool {
        self.as_str() == "0"
    }

    /// `ParseQuantity` acceptance check.
    pub fn is_valid(s: &str) -> bool {
        Self::parse(s).is_ok()
    }

    /// `Quantity.UnmarshalJSON(null)` on a non-pointer field: upstream zeroes the amount but
    /// keeps the cached string, so a previously parsed canonical input survives (`"1m"` then
    /// `null` stays `"1m"`) while a re-canonicalised one (`"0.5"` then `null`) becomes `"0"`.
    pub fn unmarshal_json_null(&mut self) {
        if !self.cached {
            *self = Self::default();
        }
    }
}

/// `intstr.IntOrString`. All three fields are always on the protobuf wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntOrString {
    /// `0` = Int, `1` = String.
    pub type_: i64,
    /// Value when `type_ == 0`.
    pub int_val: i32,
    /// Value when `type_ == 1`.
    pub str_val: String,
}

impl IntOrString {
    /// `intstr.FromInt32`.
    pub fn int(v: i32) -> Self {
        Self {
            type_: 0,
            int_val: v,
            str_val: String::new(),
        }
    }
    /// `intstr.FromString`.
    pub fn string(v: impl Into<String>) -> Self {
        Self {
            type_: 1,
            int_val: 0,
            str_val: v.into(),
        }
    }
}

/// `metav1.FieldsV1`: opaque JSON bytes, stored verbatim (protobuf carries them as-is; the
/// JSON encoder compacts + HTML-escapes them like Go's `json.Marshal` does for `RawMessage`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldsV1 {
    /// `nil` vs `[]byte{}` matters on the protobuf wire.
    pub raw: Option<Vec<u8>>,
}

/// Unknown JSON members kept for `x-kubernetes-preserve-unknown-fields` messages:
/// `key -> compact canonical JSON value`, sorted by key (the order upstream re-emits them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnknownFields {
    /// Members.
    pub members: BTreeMap<String, Vec<u8>>,
}

impl UnknownFields {
    /// Inserts or replaces (JSON objects decode last-wins, like a Go map). `O(log n)`.
    pub fn set(&mut self, key: String, value: Vec<u8>) {
        self.members.insert(key, value);
    }
}

/// Resets `msg` to its zero value in place (gogo `Reset()`: `*m = T{}`), including inline
/// `TypeMeta`, nested structs and preserved unknown members. Recursion follows embedded
/// structs only, so its depth is bounded by the (acyclic) schema.
pub fn reset(msg: &mut dyn Message) {
    for i in 0..msg.schema().fields.len() {
        match msg.field_mut(i) {
            FieldMut::Str(s) => s.clear(),
            FieldMut::OptStr(x) => *x = None,
            FieldMut::Bool(b) => *b = false,
            FieldMut::OptBool(x) => *x = None,
            FieldMut::I32(v) => *v = 0,
            FieldMut::OptI32(x) => *x = None,
            FieldMut::I64(v) => *v = 0,
            FieldMut::OptI64(x) => *x = None,
            FieldMut::Time(t) => *t = Time::ZERO,
            FieldMut::OptTime(x) => *x = None,
            FieldMut::Qty(q) => *q = Quantity::default(),
            FieldMut::OptQty(x) => *x = None,
            FieldMut::IntStr(x) => *x = IntOrString::default(),
            FieldMut::OptIntStr(x) => *x = None,
            FieldMut::OptFields(x) => *x = None,
            FieldMut::Msg(m) => reset(m),
            FieldMut::OptMsg(m) => m.set_none(),
            FieldMut::StrList(mut s) => s.set_nil(),
            FieldMut::I32List(mut s) => s.set_nil(),
            FieldMut::I64List(mut s) => s.set_nil(),
            FieldMut::MsgList(l) => l.set_nil(),
            FieldMut::StrMap(mut s) => s.set_nil(),
            FieldMut::QtyMap(mut s) => s.set_nil(),
            FieldMut::Absent => {}
        }
    }
    if let Some(u) = msg.unknown_mut() {
        u.members.clear();
    }
}
