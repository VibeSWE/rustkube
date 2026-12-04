//! Relocation-free descriptor tables (ADR-016 / ADR-020 "offset-indexed `FieldDesc`").
//!
//! A [`FieldDesc`] is 8 bytes of plain integers: no `&'static str`, no function pointer and
//! no byte offset into the Rust struct (that would need `unsafe`). The JSON name is an
//! `(offset, len)` pair into one shared name blob, and the field itself is addressed by its
//! *index*, which the generated [`crate::Message::field`] / [`crate::Message::field_mut`]
//! accessors map to a typed reference with a `match`.

/// Wire shape of a field. The variant also fixes the Rust storage type (see
/// [`crate::FieldRef`]); `Opt*` variants are Go pointers (`nil` = absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// `string` (always emitted in protobuf).
    Str,
    /// `*string`.
    OptStr,
    /// `bool`.
    Bool,
    /// `*bool`.
    OptBool,
    /// `int32`.
    I32,
    /// `*int32`.
    OptI32,
    /// `int64`.
    I64,
    /// `*int64`.
    OptI64,
    /// `metav1.Time`.
    Time,
    /// `*metav1.Time`.
    OptTime,
    /// `resource.Quantity`.
    Qty,
    /// `*resource.Quantity`.
    OptQty,
    /// `intstr.IntOrString`.
    IntStr,
    /// `*intstr.IntOrString`.
    OptIntStr,
    /// `*metav1.FieldsV1` (raw JSON bytes).
    OptFields,
    /// Embedded struct (always emitted in protobuf; never omitted in JSON).
    Msg,
    /// Pointer to struct.
    OptMsg,
    /// `[]string`.
    StrList,
    /// `[]int32` (unpacked on the wire, like gogo-protobuf).
    I32List,
    /// `[]int64` (unpacked on the wire, like gogo-protobuf).
    I64List,
    /// `[]Struct`.
    MsgList,
    /// `map[string]string`.
    StrMap,
    /// `map[string]resource.Quantity`.
    QtyMap,
}

/// `json:",omitempty"`.
pub const OMIT_EMPTY: u8 = 1;
/// `json:",omitzero"` (Go 1.24+, used by `metadata.creationTimestamp` since Kubernetes 1.35).
pub const OMIT_ZERO: u8 = 2;
/// Embedded struct flattened into the parent JSON object (`json:",inline"`); still a nested
/// message on the protobuf wire (e.g. `Volume.volumeSource`, `Probe.handler`).
pub const INLINE: u8 = 4;
/// Slice/map without `omitempty`: Go emits `null` for nil and `[]`/`{}` for empty, so the
/// Rust storage is `Option<Vec<_>>` / `Option<BTreeMap<_, _>>`.
pub const NULLABLE: u8 = 8;

/// One field: protobuf tag, JSON name (offset into the name blob), kind and JSON flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FieldDesc {
    /// Protobuf field number; `0` = JSON-only (e.g. inline `TypeMeta`).
    pub tag: u16,
    /// Offset of the JSON name in the name blob.
    pub name_off: u16,
    /// Length of the JSON name (`0` for inline fields).
    pub name_len: u8,
    /// Wire shape.
    pub kind: Kind,
    /// [`OMIT_EMPTY`] | [`OMIT_ZERO`] | [`INLINE`] | [`NULLABLE`].
    pub flags: u8,
    /// Padding to 8 bytes (always 0).
    pub reserved: u8,
}

impl FieldDesc {
    /// Table constructor used by generated code.
    pub const fn new(tag: u16, name_off: u16, name_len: u8, kind: Kind, flags: u8) -> Self {
        Self {
            tag,
            name_off,
            name_len,
            kind,
            flags,
            reserved: 0,
        }
    }

    /// True when `flag` is set.
    #[inline]
    pub const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

const _: () = assert!(size_of::<FieldDesc>() == 8);

/// One message: its name and the ranges it owns in the field / order / tag tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct MessageDesc {
    /// Offset of the Go type name in the name blob.
    pub name_off: u16,
    /// Length of the Go type name.
    pub name_len: u8,
    /// Number of fields.
    pub n_fields: u8,
    /// First field in the field table.
    pub first_field: u16,
    /// First entry in the protobuf order table.
    pub proto_off: u16,
    /// Fields with a protobuf tag.
    pub n_proto: u8,
    /// [`PRESERVE_UNKNOWN`] when unknown JSON members are kept.
    pub flags: u8,
    /// First entry in the tag lookup table.
    pub lut_off: u16,
    /// Largest protobuf tag (the lookup table has `max_tag + 1` entries).
    pub max_tag: u16,
}

/// Message keeps unknown JSON members (`x-kubernetes-preserve-unknown-fields: true`).
pub const PRESERVE_UNKNOWN: u8 = 1;

impl MessageDesc {
    /// Table constructor used by generated code.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        name_off: u16,
        name_len: u8,
        first_field: u16,
        n_fields: u8,
        proto_off: u16,
        n_proto: u8,
        lut_off: u16,
        max_tag: u16,
    ) -> Self {
        Self {
            name_off,
            name_len,
            n_fields,
            first_field,
            proto_off,
            n_proto,
            flags: 0,
            lut_off,
            max_tag,
        }
    }

    /// Same as [`MessageDesc::new`] with explicit message flags.
    pub const fn with_flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }
}

const _: () = assert!(size_of::<MessageDesc>() == 14);

/// Borrowed view of one message's slice of the static tables. Built on the fly by code
/// (RIP-relative addressing), so the tables themselves never hold a pointer.
#[derive(Clone, Copy, Debug)]
pub struct Schema {
    /// Go type name.
    pub name: &'static [u8],
    /// Fields in declaration (= JSON) order.
    pub fields: &'static [FieldDesc],
    /// Field indices in protobuf tag order.
    pub proto_order: &'static [u8],
    /// `tag -> field index` (`255` = unknown).
    pub tag_lut: &'static [u8],
    /// Name blob the field `name_off`s point into.
    pub names: &'static [u8],
    /// Message flags ([`PRESERVE_UNKNOWN`]).
    pub flags: u8,
}

impl Schema {
    /// Slices the shared tables for one message.
    #[inline]
    pub fn from_tables(
        m: &MessageDesc,
        names: &'static [u8],
        fields: &'static [FieldDesc],
        order: &'static [u8],
        lut: &'static [u8],
    ) -> Self {
        let f0 = m.first_field as usize;
        let p0 = m.proto_off as usize;
        let l0 = m.lut_off as usize;
        Self {
            name: &names[m.name_off as usize..m.name_off as usize + m.name_len as usize],
            fields: &fields[f0..f0 + m.n_fields as usize],
            proto_order: &order[p0..p0 + m.n_proto as usize],
            tag_lut: &lut[l0..l0 + m.max_tag as usize + 1],
            names,
            flags: m.flags,
        }
    }

    /// JSON name of field `i`.
    #[inline]
    pub fn json_name(&self, i: usize) -> &'static [u8] {
        let f = &self.fields[i];
        &self.names[f.name_off as usize..f.name_off as usize + f.name_len as usize]
    }

    /// Field index for protobuf `tag`.
    #[inline]
    pub fn field_for_tag(&self, tag: u32) -> Option<usize> {
        match self.tag_lut.get(tag as usize) {
            Some(&i) if i != 255 => Some(i as usize),
            _ => None,
        }
    }
}
