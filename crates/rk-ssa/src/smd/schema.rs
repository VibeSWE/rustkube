//! Structured-merge-diff schema resolved from the generated descriptor
//! tables (the `k8s.io/kube-openapi/pkg/schemaconv` conversion of the
//! v1.37.3 OpenAPI, computed on the fly instead of a second table).
//!
//! Element relationships follow `schemaconv` exactly:
//!
//! * lists: `x-kubernetes-list-type` wins (`atomic`, `set`, `map` keyed by
//!   `x-kubernetes-list-map-keys`); otherwise `patchStrategy=merge` with a
//!   `patchMergeKey` is an associative list keyed by that key, `merge`
//!   without a key is a set, and everything else is atomic;
//! * maps (`map[string]T`): granular unless `+mapType=atomic`;
//! * structs: granular unless the type is `+structType=atomic` or the field
//!   is `+mapType=atomic` / `+structType=atomic`;
//! * well-known scalars (`Time`, `Quantity`, `IntOrString`, ...) are leaves,
//!   `FieldsV1` is an untyped atomic value, `RawExtension` and
//!   `interface{}` are deduced (maps granular, lists atomic).
//!
//! Associative-list key fields missing from an element fall back to their
//! OpenAPI `default`, like `structured-merge-diff` v4.4+: the `+default=`
//! marker (e.g. `ContainerPort.protocol` / `ServicePort.protocol` `"TCP"`),
//! else the zero value `openapi-gen` publishes for a required (non-pointer,
//! non-`omitempty`) scalar (`mustEnforceDefault`: `ServicePort.port` /
//! `ContainerPort.containerPort` `0`, `Container.name` `""`).

use rk_api_meta::schema::{
    DefaultOp, DefaultSource, FieldDesc, INLINE, Kind, ListType, MSG_JSON_UNION_MASK,
    MSG_STRUCT_ATOMIC, MapType, MsgId, NameRef, OMIT_EMPTY, OMIT_ZERO, PATCH_MERGE, Shape, SmpMeta,
    defaults_of, smp_lookup,
};

use super::dynschema::{DynKind, DynList, NodeIdx};
use super::value::Value;
use crate::registry::{GroupTables, Registry};

/// Scalar flavour (`schema.Scalar`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    /// `numeric`.
    Numeric,
    /// `string`.
    Str,
    /// `boolean`.
    Bool,
    /// `untyped` (int-or-string, quantity).
    Untyped,
}

/// Associative list keys: a run of the owning group's `NAME_LISTS`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Keys {
    group: &'static GroupTables,
    off: u16,
    n: u8,
    /// Element message (key defaults are looked up there).
    elem: MsgId,
}

impl Keys {
    /// Key field names in declaration order.
    pub(crate) fn names(self) -> impl Iterator<Item = &'static str> {
        let start = usize::from(self.off);
        self.group
            .name_lists
            .get(start..start + usize::from(self.n))
            .unwrap_or(&[])
            .iter()
            .filter_map(|r| r.resolve(self.group.names))
    }
}

/// List element relationship.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ListRel {
    /// Replaced as a whole.
    Atomic,
    /// Set of scalars (`v:` path elements).
    Set,
    /// Associative list (`k:` path elements).
    Map(Keys),
    /// Associative list of a custom resource schema: the keys of dynamic
    /// list node `.0` ([`super::dynschema`]).
    DynMap(NodeIdx),
}

/// Element type of a list / map.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Elem {
    /// Generated message.
    Msg(MsgId),
    /// Leaf kind.
    Leaf(Kind),
    /// Atomic list of a leaf kind (`map[string][]string`).
    AtomicList,
}

/// A resolved type.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Ty {
    /// Struct (granular unless `atomic`).
    Struct { msg: MsgId, atomic: bool },
    /// `map[string]T`.
    Map { elem: Elem, atomic: bool },
    /// `[]T`.
    List { elem: Elem, rel: ListRel },
    /// Scalar leaf.
    Scalar(Scalar),
    /// Untyped atomic value (`FieldsV1`).
    UntypedAtomic,
    /// Deduced value (`RawExtension`, `interface{}`): maps granular, lists
    /// atomic, scalars leaves.
    Deduced,
    /// A struct / map / list node of the registry's custom resource schema
    /// ([`Registry::dynamic`]).
    Dyn(NodeIdx),
}

/// The walker-relevant shape of a [`Ty`].
#[derive(Clone, Copy, Debug)]
pub(crate) enum NodeShape {
    /// Scalar leaf.
    Scalar(Scalar),
    /// Untyped atomic value.
    UntypedAtomic,
    /// Atomic struct / map.
    AtomicMap,
    /// Atomic list.
    AtomicList,
    /// Granular struct / map.
    Map,
    /// Granular (set / associative) list.
    List(ListRel),
    /// Deduced value.
    Deduced,
}

/// Resolves dynamic node `idx` of `reg`'s custom resource schema.
pub(crate) fn dyn_ty(reg: &Registry, idx: NodeIdx) -> Ty {
    let Some(n) = reg.dynamic().and_then(|s| s.node(idx)) else {
        return Ty::Deduced;
    };
    match &n.kind {
        DynKind::Scalar(s) => Ty::Scalar(*s),
        DynKind::Deduced => Ty::Deduced,
        DynKind::ObjectMeta => root(reg, rk_api_meta::ObjectMeta::MSG),
        DynKind::Struct { .. } | DynKind::Map { .. } | DynKind::List { .. } => Ty::Dyn(idx),
    }
}

/// The [`NodeShape`] of `ty`.
pub(crate) fn shape(reg: &Registry, ty: Ty) -> NodeShape {
    match ty {
        Ty::Scalar(s) => NodeShape::Scalar(s),
        Ty::UntypedAtomic => NodeShape::UntypedAtomic,
        Ty::Struct { atomic: true, .. } | Ty::Map { atomic: true, .. } => NodeShape::AtomicMap,
        Ty::Struct { .. } | Ty::Map { .. } => NodeShape::Map,
        Ty::List {
            rel: ListRel::Atomic,
            ..
        } => NodeShape::AtomicList,
        Ty::List { rel, .. } => NodeShape::List(rel),
        Ty::Deduced => NodeShape::Deduced,
        Ty::Dyn(idx) => match reg.dynamic().and_then(|s| s.node(idx)).map(|n| &n.kind) {
            Some(DynKind::Struct { atomic: true, .. } | DynKind::Map { atomic: true, .. }) => {
                NodeShape::AtomicMap
            }
            Some(DynKind::Struct { .. } | DynKind::Map { .. }) => NodeShape::Map,
            Some(DynKind::List {
                rel: DynList::Atomic,
                ..
            }) => NodeShape::AtomicList,
            Some(DynKind::List {
                rel: DynList::Set, ..
            }) => NodeShape::List(ListRel::Set),
            Some(DynKind::List {
                rel: DynList::Map(_),
                ..
            }) => NodeShape::List(ListRel::DynMap(idx)),
            Some(DynKind::Scalar(s)) => NodeShape::Scalar(*s),
            Some(DynKind::Deduced | DynKind::ObjectMeta) | None => NodeShape::Deduced,
        },
    }
}

/// Member `key` of dynamic struct / map node `idx` (`None` for an
/// undeclared member of a closed struct).
pub(crate) fn dyn_member(reg: &Registry, idx: NodeIdx, key: &str) -> Option<Ty> {
    match reg.dynamic().and_then(|s| s.node(idx)).map(|n| &n.kind) {
        Some(DynKind::Struct { fields, open, .. }) => match fields.get(key) {
            Some(&f) => Some(dyn_ty(reg, f)),
            None => open.then_some(Ty::Deduced),
        },
        Some(DynKind::Map { elem, .. }) => Some(dyn_ty(reg, *elem)),
        _ => Some(Ty::Deduced),
    }
}

/// Whether `key` is a declared field of dynamic struct node `idx`.
pub(crate) fn dyn_declared(reg: &Registry, idx: NodeIdx, key: &str) -> bool {
    matches!(
        reg.dynamic().and_then(|s| s.node(idx)).map(|n| &n.kind),
        Some(DynKind::Struct { fields, .. }) if fields.contains_key(key)
    )
}

/// Element type of dynamic list node `idx`.
pub(crate) fn dyn_elem(reg: &Registry, idx: NodeIdx) -> Ty {
    match reg.dynamic().and_then(|s| s.node(idx)).map(|n| &n.kind) {
        Some(DynKind::List { elem, .. }) => dyn_ty(reg, *elem),
        _ => Ty::Deduced,
    }
}

/// Key names of dynamic associative list node `idx`.
pub(crate) fn dyn_keys(reg: &Registry, idx: NodeIdx) -> &[String] {
    match reg.dynamic().and_then(|s| s.node(idx)).map(|n| &n.kind) {
        Some(DynKind::List {
            rel: DynList::Map(keys),
            ..
        }) => keys,
        _ => &[],
    }
}

/// OpenAPI `default` of key field `name` of the elements of dynamic list
/// node `idx`.
pub(crate) fn dyn_key_default(reg: &Registry, idx: NodeIdx, name: &str) -> Option<Value> {
    let s = reg.dynamic()?;
    let DynKind::List { elem, .. } = &s.node(idx)?.kind else {
        return None;
    };
    let DynKind::Struct { fields, .. } = &s.node(*elem)?.kind else {
        return None;
    };
    s.default_value(*fields.get(name)?).cloned()
}

const fn scalar_of(k: Kind) -> Ty {
    match k {
        Kind::Bool => Ty::Scalar(Scalar::Bool),
        Kind::I32 | Kind::I64 | Kind::U32 | Kind::U64 | Kind::F64 => Ty::Scalar(Scalar::Numeric),
        Kind::Str | Kind::Bytes | Kind::Time | Kind::MicroTime | Kind::Duration => {
            Ty::Scalar(Scalar::Str)
        }
        Kind::Quantity | Kind::IntOrString => Ty::Scalar(Scalar::Untyped),
        Kind::FieldsV1 => Ty::UntypedAtomic,
        Kind::RawExtension | Kind::Any | Kind::Json | Kind::Msg => Ty::Deduced,
    }
}

/// Resolves message flags.
fn msg_atomic(reg: &Registry, msg: MsgId) -> bool {
    reg.schema(msg)
        .is_some_and(|s| s.flags & MSG_STRUCT_ATOMIC != 0)
}

/// Polymorphic `apiextensions/v1` JSON unions (`JSONSchemaPropsOrArray`,
/// `JSONSchemaPropsOrBool`, `JSONSchemaPropsOrStringArray`) publish untyped
/// OpenAPI schemas and therefore map to [`Ty::Deduced`] in `schemaconv`.
fn msg_is_json_union(reg: &Registry, msg: MsgId) -> bool {
    reg.schema(msg)
        .is_some_and(|s| s.flags & MSG_JSON_UNION_MASK != 0)
}

impl Elem {
    pub(crate) fn ty(self, reg: &Registry) -> Ty {
        match self {
            Self::Msg(m) if msg_is_json_union(reg, m) => Ty::Deduced,
            Self::Msg(m) => Ty::Struct {
                msg: m,
                atomic: msg_atomic(reg, m),
            },
            Self::Leaf(k) => scalar_of(k),
            Self::AtomicList => Ty::List {
                elem: Self::Leaf(Kind::Any),
                rel: ListRel::Atomic,
            },
        }
    }
}

fn elem_of(f: FieldDesc) -> Elem {
    match f.kind() {
        Kind::Msg => Elem::Msg(f.msg),
        k => Elem::Leaf(k),
    }
}

/// The type of field `f` (index `idx` of `owner`).
fn field_ty(reg: &Registry, owner: MsgId, idx: u8, f: FieldDesc) -> Ty {
    let group = reg.group_of(owner);
    let meta: Option<&'static SmpMeta> = group.and_then(|g| smp_lookup(g.smp, owner, idx));
    let elem = elem_of(f);
    match f.shape() {
        Shape::Value | Shape::Opt => match elem {
            Elem::Msg(m) if msg_is_json_union(reg, m) => Ty::Deduced,
            Elem::Msg(m) => {
                let field_atomic = meta.is_some_and(|m| m.map_type == MapType::Atomic);
                let field_granular = meta.is_some_and(|m| m.map_type == MapType::Granular);
                Ty::Struct {
                    msg: m,
                    atomic: field_atomic || (!field_granular && msg_atomic(reg, m)),
                }
            }
            Elem::Leaf(k) => scalar_of(k),
            Elem::AtomicList => Ty::Deduced,
        },
        Shape::List => Ty::List {
            elem,
            rel: list_rel(group, meta, elem),
        },
        Shape::Map => Ty::Map {
            elem,
            atomic: meta.is_some_and(|m| m.map_type == MapType::Atomic),
        },
        Shape::MapList => Ty::Map {
            elem: Elem::AtomicList,
            atomic: meta.is_some_and(|m| m.map_type == MapType::Atomic),
        },
    }
}

fn list_rel(
    group: Option<&'static GroupTables>,
    meta: Option<&'static SmpMeta>,
    elem: Elem,
) -> ListRel {
    let (Some(g), Some(m)) = (group, meta) else {
        return ListRel::Atomic;
    };
    let elem_msg = match elem {
        Elem::Msg(id) => id,
        _ => rk_api_meta::schema::NO_MSG,
    };
    match m.list_type {
        ListType::Set => ListRel::Set,
        ListType::Map if m.n_keys > 0 => ListRel::Map(Keys {
            group: g,
            off: m.keys_off,
            n: m.n_keys,
            elem: elem_msg,
        }),
        ListType::Atomic | ListType::Map => ListRel::Atomic,
        ListType::Unset => {
            if m.strategy & PATCH_MERGE == 0 {
                ListRel::Atomic
            } else if m.merge_key == NameRef::NONE {
                ListRel::Set
            } else {
                // `patchMergeKey` without `+listMapKey`: a one-key map
                // keyed by the merge key (resolved from `NAMES`).
                match merge_key_keys(g, m) {
                    Some(k) => ListRel::Map(Keys {
                        elem: elem_msg,
                        ..k
                    }),
                    None => ListRel::Atomic,
                }
            }
        }
    }
}

/// A [`Keys`] run whose single name equals `m.merge_key` (every generated
/// `NAME_LISTS` holds each merge key that is also a list-map key; a merge key
/// without `+listMapKey` is looked up by value).
fn merge_key_keys(g: &'static GroupTables, m: &SmpMeta) -> Option<Keys> {
    let want = m.merge_key.resolve(g.names)?;
    let idx = g
        .name_lists
        .iter()
        .position(|r| r.resolve(g.names) == Some(want))?;
    Some(Keys {
        group: g,
        off: u16::try_from(idx).ok()?,
        n: 1,
        elem: rk_api_meta::schema::NO_MSG,
    })
}

/// Root type of a message.
pub(crate) fn root(reg: &Registry, msg: MsgId) -> Ty {
    if msg_is_json_union(reg, msg) {
        return Ty::Deduced;
    }
    Ty::Struct {
        msg,
        atomic: msg_atomic(reg, msg),
    }
}

/// Exact (case-sensitive) JSON field lookup, descending into inline
/// (embedded) structs like Go's field promotion.
pub(crate) fn struct_field(reg: &Registry, msg: MsgId, key: &str) -> Option<Ty> {
    struct_field_at(reg, msg, key, 0)
}

fn struct_field_at(reg: &Registry, msg: MsgId, key: &str, depth: u8) -> Option<Ty> {
    let schema = reg.schema(msg)?;
    for (i, f) in schema.fields.iter().enumerate() {
        if !f.has(INLINE) && schema.json_name(i) == Some(key) {
            return Some(field_ty(reg, msg, u8::try_from(i).ok()?, *f));
        }
    }
    if depth >= 4 {
        return None;
    }
    schema
        .fields
        .iter()
        .filter(|f| f.has(INLINE) && f.kind() == Kind::Msg)
        .find_map(|f| struct_field_at(reg, f.msg, key, depth + 1))
}

/// OpenAPI `default` of key field `name` of an associative-list element:
/// the `+default=` marker, else the zero value of a required scalar.
pub(crate) fn key_default(reg: &Registry, keys: Keys, name: &str) -> Option<Value> {
    let msg = keys.elem;
    let schema = reg.schema(msg)?;
    let idx = (0..schema.fields.len()).find(|&i| schema.json_name(i) == Some(name))?;
    let field = *schema.fields.get(idx)?;
    let idx = u8::try_from(idx).ok()?;
    let g = reg.group_of(msg)?;
    let marker = defaults_of(g.defaults, msg).iter().find(|d| {
        d.field == idx
            && d.source == DefaultSource::Marker
            && matches!(d.op, DefaultOp::SetIfEmpty | DefaultOp::SetIfNil)
            && d.value != NameRef::NONE
    });
    if let Some(lit) = marker.and_then(|d| d.value.resolve(g.names)) {
        return Value::from_json(lit.as_bytes(), rk_dyndoc::ParseLimits::default()).ok();
    }
    required_zero(field)
}

/// `mustEnforceDefault`: the zero value `openapi-gen` publishes as the
/// `default` of a non-pointer, non-`omitempty` builtin scalar.
fn required_zero(f: FieldDesc) -> Option<Value> {
    if f.shape() != Shape::Value || f.has(OMIT_EMPTY) || f.has(OMIT_ZERO) {
        return None;
    }
    Some(match f.kind() {
        Kind::Bool => Value::Bool(false),
        Kind::I32 | Kind::I64 | Kind::U32 | Kind::U64 => Value::Int(0),
        Kind::F64 => Value::Float(0.0),
        Kind::Str => Value::Str(String::new()),
        _ => return None,
    })
}
