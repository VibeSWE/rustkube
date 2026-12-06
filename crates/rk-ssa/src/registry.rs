//! Strategic-merge-patch schema lookups wired straight from the generated
//! `xtask apigen` descriptor tables (no hand-written `patchStrategy` /
//! `patchMergeKey` duplication).
//!
//! Every generated group exposes `MESSAGES` / `NAMES` / `FIELDS` / `SMP` /
//! `KINDS` statics; a [`GroupTables`] row borrows them, a [`Registry`] is a
//! static slice of rows, and a [`MessageDescriptor`] names one message in a
//! registry. [`Ty`] / [`PatchMeta`] are the crate-internal equivalents of
//! upstream `PatchMetaFromStruct` (`reflect.Type`) and `PatchMeta`.

use rk_api_meta::schema::{
    DefaultEntry, FieldDesc, INLINE, Kind, KindEntry, Message, MessageDesc, MsgId, NameRef,
    PATCH_MERGE, PATCH_REPLACE, Schema, Shape, SmpMeta, smp_lookup,
};

use crate::error::{PatchError, unknown};

/// One generated API group's descriptor tables.
#[derive(Clone, Copy, Debug)]
pub struct GroupTables {
    /// First global message id of the group (`MSG_BASE`).
    pub base: MsgId,
    /// `MESSAGES`.
    pub messages: &'static [MessageDesc],
    /// `NAMES` (every [`NameRef`] of the group resolves here).
    pub names: &'static [u8],
    /// `FIELDS`.
    pub fields: &'static [FieldDesc],
    /// `PROTO_ORDER`.
    pub proto_order: &'static [u8],
    /// `TAG_LUT`.
    pub tag_lut: &'static [u8],
    /// `SMP` (sorted by `(msg, field)`).
    pub smp: &'static [SmpMeta],
    /// `KINDS` (served resources).
    pub kinds: &'static [KindEntry],
    /// `NAME_LISTS` (`+listMapKey` runs referenced by [`SmpMeta::keys_off`]).
    pub name_lists: &'static [NameRef],
    /// `DEFAULTS` (`+default` markers resolve associative-list key defaults).
    pub defaults: &'static [DefaultEntry],
}

/// Builds a [`GroupTables`] row from a generated group module path, e.g.
/// `group_tables!(rk_api_core::generated::core_v1)`.
#[macro_export]
macro_rules! group_tables {
    ($($m:ident)::+) => {
        $crate::GroupTables {
            base: $($m)::+::MSG_BASE,
            messages: &$($m)::+::MESSAGES,
            names: &$($m)::+::NAMES,
            fields: &$($m)::+::FIELDS,
            proto_order: &$($m)::+::PROTO_ORDER,
            tag_lut: &$($m)::+::TAG_LUT,
            smp: &$($m)::+::SMP,
            kinds: &$($m)::+::KINDS,
            name_lists: &$($m)::+::NAME_LISTS,
            defaults: &$($m)::+::DEFAULTS,
        }
    };
}

impl GroupTables {
    /// True when `msg` belongs to this group.
    #[must_use]
    pub fn contains(&self, msg: MsgId) -> bool {
        msg.checked_sub(self.base)
            .is_some_and(|local| usize::from(local) < self.messages.len())
    }

    /// The [`Schema`] view of `msg`.
    #[must_use]
    pub fn schema(&self, msg: MsgId) -> Option<Schema> {
        Schema::from_tables(
            msg,
            self.base,
            self.messages,
            self.names,
            self.fields,
            self.proto_order,
            self.tag_lut,
        )
    }
}

/// A static set of generated groups strategic merge patch can resolve.
#[derive(Debug)]
pub struct Registry {
    groups: &'static [GroupTables],
    /// The structural schema of a custom resource version
    /// ([`crate::smd::DynSchema`]): when set, [`crate::smd::Target`]s over
    /// this registry are rooted at its root node.
    dynamic: Option<crate::smd::DynSchema>,
}

impl Registry {
    /// Registry over `groups` (any order, non-overlapping id ranges).
    #[must_use]
    pub const fn new(groups: &'static [GroupTables]) -> Self {
        Self {
            groups,
            dynamic: None,
        }
    }

    /// Registry over `groups` whose objects are custom resources described
    /// by `schema` (its `metadata` resolves to the `ObjectMeta` of
    /// `groups`).
    #[must_use]
    pub fn with_dynamic(groups: &'static [GroupTables], schema: crate::smd::DynSchema) -> Self {
        Self {
            groups,
            dynamic: Some(schema),
        }
    }

    /// The custom resource schema, if this is a dynamic registry.
    #[must_use]
    pub fn dynamic(&self) -> Option<&crate::smd::DynSchema> {
        self.dynamic.as_ref()
    }

    /// The group owning `msg`.
    #[must_use]
    pub fn group_of(&self, msg: MsgId) -> Option<&'static GroupTables> {
        self.groups.iter().find(|g| g.contains(msg))
    }

    /// The [`Schema`] of `msg`.
    #[must_use]
    pub fn schema(&self, msg: MsgId) -> Option<Schema> {
        self.group_of(msg)?.schema(msg)
    }

    /// Strategic-merge metadata of field `field` of `msg`.
    #[must_use]
    pub fn smp(&self, msg: MsgId, field: u8) -> Option<&'static SmpMeta> {
        smp_lookup(self.group_of(msg)?.smp, msg, field)
    }
}

/// Generated groups linked into `rk-ssa`: `meta/v1`, `core/v1`, `apps/v1`.
pub static BUILTIN_GROUPS: [GroupTables; 3] = [
    group_tables!(rk_api_meta::generated::meta_v1),
    group_tables!(rk_api_core::generated::core_v1),
    group_tables!(rk_api_apps::generated::apps_v1),
];

/// [`Registry`] over [`BUILTIN_GROUPS`].
pub static BUILTIN: Registry = Registry::new(&BUILTIN_GROUPS);

/// The Go struct a strategic merge patch is applied against
/// (`schemaReferenceObj` / `PatchMetaFromStruct{T}`): a registry plus a
/// root message id. 16 bytes, `Copy`.
#[derive(Clone, Copy, Debug)]
pub struct MessageDescriptor {
    registry: &'static Registry,
    msg: MsgId,
}

const _: () = assert!(core::mem::size_of::<MessageDescriptor>() <= 16);

impl MessageDescriptor {
    /// Descriptor of `msg` in `registry` (`None` if no group owns it).
    #[must_use]
    pub fn new(registry: &'static Registry, msg: MsgId) -> Option<Self> {
        registry.group_of(msg)?;
        Some(Self { registry, msg })
    }

    /// Descriptor of generated message `M` in [`BUILTIN`].
    #[must_use]
    pub fn builtin<M: Message>() -> Option<Self> {
        Self::new(&BUILTIN, M::MSG)
    }

    /// Descriptor of a served built-in kind (`apiVersion` `"v1"`,
    /// `"apps/v1"`, ...). `None` for custom resources, which upstream serves
    /// without strategic merge patch.
    #[must_use]
    pub fn for_kind(api_version: &str, kind: &str) -> Option<Self> {
        let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
        BUILTIN.groups.iter().find_map(|g| {
            g.kinds.iter().find_map(|k| {
                let hit = k.group.resolve(g.names) == Some(group)
                    && k.version.resolve(g.names) == Some(version)
                    && k.kind.resolve(g.names) == Some(kind);
                if hit {
                    Self::new(&BUILTIN, k.msg)
                } else {
                    None
                }
            })
        })
    }

    /// Global message id.
    #[must_use]
    pub fn msg(self) -> MsgId {
        self.msg
    }

    /// Go type name (`Pod`, `Deployment`, ...).
    #[must_use]
    pub fn name(self) -> &'static str {
        self.registry.schema(self.msg).map_or("", |s| s.name)
    }

    pub(crate) fn registry(self) -> &'static Registry {
        self.registry
    }
}

/// Element of a list / map value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Elem {
    /// Generated message.
    Struct(MsgId),
    /// Anything else (scalars, well-known types, `interface{}`).
    Leaf(Kind),
}

/// Go type a strategic merge patch is walking (`reflect.Type` stand-in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ty {
    /// Generated struct.
    Struct(MsgId),
    /// `[]Elem`.
    Slice(Elem),
    /// `map[string]Elem` (never descended into: SMP lookups are struct-only).
    Map,
    /// `map[string][]Elem`.
    MapOfSlices,
    /// Non-struct leaf.
    Leaf(Kind),
}

impl From<Elem> for Ty {
    fn from(e: Elem) -> Self {
        match e {
            Elem::Struct(m) => Self::Struct(m),
            Elem::Leaf(k) => Self::Leaf(k),
        }
    }
}

/// Go `reflect.Kind` name of a leaf kind.
pub(crate) const fn leaf_kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Bool => "bool",
        Kind::I32 => "int32",
        Kind::I64 => "int64",
        Kind::U32 => "uint32",
        Kind::U64 => "uint64",
        Kind::F64 => "float64",
        Kind::Str => "string",
        Kind::Bytes => "slice",
        Kind::Any => "interface",
        Kind::Time
        | Kind::MicroTime
        | Kind::Duration
        | Kind::Quantity
        | Kind::IntOrString
        | Kind::FieldsV1
        | Kind::RawExtension
        | Kind::Json
        | Kind::Msg => "struct",
    }
}

impl Ty {
    /// Go `reflect.Kind` name (`PatchMetaFromStruct.Name()`).
    pub(crate) const fn kind_name(self) -> &'static str {
        match self {
            Self::Struct(_) => "struct",
            Self::Slice(_) => "slice",
            Self::Map | Self::MapOfSlices => "map",
            Self::Leaf(k) => leaf_kind_name(k),
        }
    }
}

/// `patchStrategy` bits + `patchMergeKey` of one field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PatchMeta {
    pub(crate) strategy: u8,
    pub(crate) merge_key: &'static str,
}

impl PatchMeta {
    const NONE: Self = Self {
        strategy: 0,
        merge_key: "",
    };

    /// `patchStrategy` contains `merge` (lists merge by key / as sets).
    pub(crate) const fn is_merge(self) -> bool {
        self.strategy & PATCH_MERGE != 0
    }

    /// `patchStrategy` contains `replace` (maps are replaced wholesale).
    pub(crate) const fn is_replace(self) -> bool {
        self.strategy & PATCH_REPLACE != 0
    }
}

fn elem_of(f: FieldDesc) -> Elem {
    match f.kind() {
        Kind::Msg => Elem::Struct(f.msg),
        k => Elem::Leaf(k),
    }
}

fn field_ty(f: FieldDesc) -> Ty {
    let e = elem_of(f);
    match f.shape() {
        Shape::Value | Shape::Opt => e.into(),
        Shape::List => Ty::Slice(e),
        Shape::Map => Ty::Map,
        Shape::MapList => Ty::MapOfSlices,
    }
}

/// Finds JSON field `key` of `msg` the way `encoding/json` (and upstream
/// `forkedjson.LookupPatchMetadataForStruct`) does: an exact name match wins,
/// otherwise the first ASCII case-insensitive match. Within each pass direct
/// fields beat fields promoted from inline (embedded) structs, like Go's
/// `typeFields` dominance rule.
fn find_field(reg: &Registry, msg: MsgId, key: &str) -> Option<(MsgId, u8, FieldDesc)> {
    find_field_by(reg, msg, key, 0, |a, b| a == b)
        .or_else(|| find_field_by(reg, msg, key, 0, str::eq_ignore_ascii_case))
}

fn find_field_by(
    reg: &Registry,
    msg: MsgId,
    key: &str,
    depth: u8,
    eq: fn(&str, &str) -> bool,
) -> Option<(MsgId, u8, FieldDesc)> {
    let schema = reg.schema(msg)?;
    for (i, f) in schema.fields.iter().enumerate() {
        if !f.has(INLINE) && schema.json_name(i).is_some_and(|n| eq(n, key)) {
            return Some((msg, u8::try_from(i).ok()?, *f));
        }
    }
    if depth >= 4 {
        return None;
    }
    schema
        .fields
        .iter()
        .filter(|f| f.has(INLINE) && f.kind() == Kind::Msg)
        .find_map(|f| find_field_by(reg, f.msg, key, depth + 1, eq))
}

/// Go type name of a well-known struct leaf (`Time`, `Quantity`, ...).
const fn leaf_struct_name(k: Kind) -> Option<&'static str> {
    Some(match k {
        Kind::Time => "Time",
        Kind::MicroTime => "MicroTime",
        Kind::Duration => "Duration",
        Kind::Quantity => "Quantity",
        Kind::IntOrString => "IntOrString",
        Kind::FieldsV1 => "FieldsV1",
        Kind::RawExtension => "RawExtension",
        Kind::Json => "JSON",
        _ => return None,
    })
}

#[cold]
#[inline(never)]
fn no_api_field(name: &str, key: &str) -> PatchError {
    unknown(format!(
        "unable to find api field in struct {name} for the json field {}",
        crate::gofmt::go_quote(key)
    ))
}

fn resolve_meta(reg: &Registry, owner: MsgId, idx: u8) -> PatchMeta {
    let Some(group) = reg.group_of(owner) else {
        return PatchMeta::NONE;
    };
    smp_lookup(group.smp, owner, idx).map_or(PatchMeta::NONE, |m| PatchMeta {
        strategy: m.strategy,
        merge_key: if m.merge_key == NameRef::NONE {
            ""
        } else {
            m.merge_key.resolve(group.names).unwrap_or("")
        },
    })
}

/// Upstream `LookupPatchMetadataForStruct(key)`: only a struct (after pointer
/// dereference, which [`Ty`] already models) can be descended into; maps and
/// every other kind are `merging an object in json but data type is not
/// struct, instead is: <kind>`.
pub(crate) fn lookup_struct(
    reg: &Registry,
    ty: Ty,
    key: &str,
) -> Result<(Ty, PatchMeta), PatchError> {
    match ty {
        Ty::Struct(msg) => {
            let Some((owner, idx, f)) = find_field(reg, msg, key) else {
                return Err(no_api_field(reg.schema(msg).map_or("", |s| s.name), key));
            };
            Ok((field_ty(f), resolve_meta(reg, owner, idx)))
        }
        Ty::Leaf(k) => match leaf_struct_name(k) {
            Some(name) => Err(no_api_field(name, key)),
            None => Err(not_struct(ty)),
        },
        Ty::Map | Ty::MapOfSlices | Ty::Slice(_) => Err(not_struct(ty)),
    }
}

#[cold]
#[inline(never)]
fn not_struct(ty: Ty) -> PatchError {
    unknown(format!(
        "merging an object in json but data type is not struct, instead is: {}",
        ty.kind_name()
    ))
}

/// Upstream `LookupPatchMetadataForSlice(key)`: returns the element type.
pub(crate) fn lookup_slice(
    reg: &Registry,
    ty: Ty,
    key: &str,
) -> Result<(Ty, PatchMeta), PatchError> {
    let (sub, meta) = lookup_struct(reg, ty, key)?;
    match sub {
        Ty::Slice(e) => Ok((e.into(), meta)),
        Ty::Leaf(Kind::Bytes) => Ok((Ty::Leaf(Kind::U32), meta)),
        _ => Err(unknown(format!(
            "expected slice or array type, but got: {}",
            ty.kind_name()
        ))),
    }
}
