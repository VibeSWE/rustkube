//! Lowering: IR -> flat, index-based table model, with every generator
//! invariant enforced (any violation aborts generation with a clear error).

use std::collections::{BTreeMap, BTreeSet};

use super::ApigenError;
use super::ir::{Ir, IrDefault, IrField, IrKind, IrMsg};
use super::manifest::{CrateSpec, Manifest};
use super::names::{NameBlob, NameRef, is_reserved_type_name, rust_field_ident};

/// Field indexes are `u8`; `255` is the `TAG_LUT` "unknown tag" sentinel.
pub const MAX_FIELDS: usize = 255;
/// `FieldDesc.tag` is a `u8` (the largest Kubernetes v1.37 tag is 44).
pub const MAX_TAG: u32 = 255;
/// Flattened JSON names per object (duplicate-detection slots are `u8`).
pub const MAX_FLAT_NAMES: usize = 255;
/// Field indexes per lookup path (`Loc.path: [u8; 4]`: 3 inline hops + leaf).
pub const MAX_INLINE_DEPTH: usize = 4;
/// `MsgId::MAX` is the `NO_MSG` sentinel.
pub const NO_MSG: u16 = u16::MAX;

/// Element kind of a field (the `Kind` enum of the generated contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// `bool`.
    Bool,
    /// `int32`.
    I32,
    /// `int64`.
    I64,
    /// `uint32`.
    U32,
    /// `uint64`.
    U64,
    /// `float64`.
    F64,
    /// `string`.
    Str,
    /// `[]byte` (base64 in JSON).
    Bytes,
    /// `metav1.Time`.
    Time,
    /// `metav1.MicroTime`.
    MicroTime,
    /// `metav1.Duration`.
    Duration,
    /// `resource.Quantity`.
    Quantity,
    /// `intstr.IntOrString`.
    IntOrString,
    /// `metav1.FieldsV1`.
    FieldsV1,
    /// `runtime.RawExtension`.
    RawExtension,
    /// `apiextensions/v1.JSON`.
    Json,
    /// `interface{}` (preserve-unknown JSON value).
    Any,
    /// Generated message.
    Msg,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "bool" => Self::Bool,
            "i32" => Self::I32,
            "i64" => Self::I64,
            "u32" => Self::U32,
            "u64" => Self::U64,
            "f64" => Self::F64,
            "str" => Self::Str,
            "bytes" => Self::Bytes,
            "time" => Self::Time,
            "micro_time" => Self::MicroTime,
            "duration" => Self::Duration,
            "quantity" => Self::Quantity,
            "int_or_string" => Self::IntOrString,
            "fields_v1" => Self::FieldsV1,
            "raw_extension" => Self::RawExtension,
            "json" => Self::Json,
            "any" => Self::Any,
            "msg" => Self::Msg,
            _ => return None,
        })
    }

    /// Variant name in the generated `Kind` enum.
    pub fn variant(self) -> &'static str {
        match self {
            Self::Bool => "Bool",
            Self::I32 => "I32",
            Self::I64 => "I64",
            Self::U32 => "U32",
            Self::U64 => "U64",
            Self::F64 => "F64",
            Self::Str => "Str",
            Self::Bytes => "Bytes",
            Self::Time => "Time",
            Self::MicroTime => "MicroTime",
            Self::Duration => "Duration",
            Self::Quantity => "Quantity",
            Self::IntOrString => "IntOrString",
            Self::FieldsV1 => "FieldsV1",
            Self::RawExtension => "RawExtension",
            Self::Json => "Json",
            Self::Any => "Any",
            Self::Msg => "Msg",
        }
    }

    /// Hand-written well-known type name, if this kind is one.
    pub fn wellknown(self) -> Option<&'static str> {
        match self {
            Self::Time => Some("Time"),
            Self::MicroTime => Some("MicroTime"),
            Self::Duration => Some("Duration"),
            Self::Quantity => Some("Quantity"),
            Self::IntOrString => Some("IntOrString"),
            Self::FieldsV1 => Some("FieldsV1"),
            Self::RawExtension => Some("RawExtension"),
            Self::Json => Some("Json"),
            Self::Any => Some("Any"),
            _ => None,
        }
    }
}

/// Container shape of a field (the `Shape` enum of the generated contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Plain value.
    Value,
    /// Go pointer (`nil` = absent).
    Opt,
    /// `[]T`.
    List,
    /// `map[string]T`.
    Map,
    /// `map[string][]T`.
    MapList,
}

impl Shape {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "value" => Self::Value,
            "ptr" => Self::Opt,
            "list" => Self::List,
            "map" => Self::Map,
            "map_list" => Self::MapList,
            _ => return None,
        })
    }

    /// Variant name in the generated `Shape` enum.
    pub fn variant(self) -> &'static str {
        match self {
            Self::Value => "Value",
            Self::Opt => "Opt",
            Self::List => "List",
            Self::Map => "Map",
            Self::MapList => "MapList",
        }
    }
}

/// `FieldDesc.flags` bits (mirrors the generated contract).
pub mod flag {
    /// `omitempty`.
    pub const OMIT_EMPTY: u8 = 1;
    /// `omitzero`.
    pub const OMIT_ZERO: u8 = 2;
    /// Inline (flattened) struct.
    pub const INLINE: u8 = 4;
    /// nil vs empty differ on the JSON wire.
    pub const NULLABLE: u8 = 8;
    /// Named list wrapped as `{ repeated items = 1 }` in protobuf.
    pub const PROTO_WRAPPED: u8 = 16;
    /// `+optional`.
    pub const OPTIONAL: u8 = 32;
    /// Map value is a slice: `null` and empty members differ.
    pub const NULLABLE_VALUE: u8 = 64;
}

/// `MessageDesc.flags` bits (mirrors the generated contract).
pub mod msg_flag {
    /// Embeds `TypeMeta` inline.
    pub const OBJECT: u8 = 1;
    /// No protobuf representation.
    pub const JSON_ONLY: u8 = 2;
    /// `+structType=atomic`.
    pub const STRUCT_ATOMIC: u8 = 4;
    /// `+structType=granular`.
    pub const STRUCT_GRANULAR: u8 = 8;
    /// Polymorphic JSON union: `JSONSchemaPropsOrBool`.
    pub const JSON_SCHEMA_OR_BOOL: u8 = 16;
    /// Polymorphic JSON union: `JSONSchemaPropsOrArray`.
    pub const JSON_SCHEMA_OR_ARRAY: u8 = 32;
    /// Polymorphic JSON union: `JSONSchemaPropsOrStringArray`.
    pub const JSON_SCHEMA_OR_STRING_ARRAY: u8 = 64;
}

/// `SmpMeta.strategy` bits (mirrors the generated contract).
pub mod patch {
    /// `patchStrategy=merge`.
    pub const MERGE: u8 = 1;
    /// `patchStrategy=retainKeys`.
    pub const RETAIN_KEYS: u8 = 2;
    /// `patchStrategy=replace`.
    pub const REPLACE: u8 = 4;
}

/// One lowered field.
#[derive(Clone, Debug)]
pub struct FieldModel {
    /// Source IR.
    pub ir: IrField,
    /// Rust field identifier.
    pub ident: String,
    /// Element kind.
    pub kind: Kind,
    /// Container shape.
    pub shape: Shape,
    /// Global id of the element message (kind `Msg`).
    pub msg: Option<u16>,
    /// `FieldDesc.flags`.
    pub flags: u8,
    /// JSON name in the group's `NAMES` (len 0 for inline).
    pub name: NameRef,
}

/// One lowered message.
#[derive(Clone, Debug)]
pub struct MsgModel {
    /// Go / Rust type name.
    pub name: String,
    /// Global message id.
    pub id: u16,
    /// Fields in declaration order.
    pub fields: Vec<FieldModel>,
    /// `MessageDesc.flags`.
    pub flags: u8,
    /// Type name in `NAMES`.
    pub name_ref: NameRef,
    /// First row in `FIELDS`.
    pub first_field: u16,
    /// First entry in `PROTO_ORDER`.
    pub proto_off: u16,
    /// Number of protobuf-tagged fields.
    pub n_proto: u8,
    /// First entry in `TAG_LUT`.
    pub lut_off: u16,
    /// Largest protobuf tag.
    pub max_tag: u16,
    /// Flattened JSON member count.
    pub n_flat: usize,
}

/// `ListType` of an SMP row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListType {
    /// Not set.
    Unset,
    /// `atomic`.
    Atomic,
    /// `set`.
    Set,
    /// `map`.
    Map,
}

/// `MapType` of an SMP row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapType {
    /// Not set.
    Unset,
    /// `atomic`.
    Atomic,
    /// `granular`.
    Granular,
}

/// One strategic-merge-patch / SSA metadata row.
#[derive(Clone, Debug)]
pub struct SmpRow {
    /// Owning message id.
    pub msg: u16,
    /// Field index.
    pub field: u8,
    /// [`patch`] bits.
    pub strategy: u8,
    /// List type.
    pub list_type: ListType,
    /// Map / struct type.
    pub map_type: MapType,
    /// Merge key name (`NameRef::NONE` if none).
    pub merge_key: NameRef,
    /// First list-map key in `NAME_LISTS`.
    pub keys_off: u16,
    /// Number of list-map keys.
    pub n_keys: u8,
    /// `Message.jsonName` for the row comment.
    pub label: String,
}

/// Default operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultOp {
    /// Set a value-type field when it is the zero value.
    SetIfEmpty,
    /// Set a pointer field when nil.
    SetIfNil,
    /// Allocate an empty struct / map when nil.
    AllocateIfNil,
    /// Hand-written logic named by `rule`.
    Computed,
}

/// Where a default comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultSource {
    /// `+default=` marker (also in OpenAPI).
    Marker,
    /// Upstream `SetDefaults_*` function.
    SetDefaults,
}

/// One default row.
#[derive(Clone, Debug)]
pub struct DefaultRow {
    /// Message id.
    pub msg: u16,
    /// Root object id or `NO_MSG`.
    pub root: u16,
    /// Field index.
    pub field: u8,
    /// Operation.
    pub op: DefaultOp,
    /// Source.
    pub source: DefaultSource,
    /// JSON literal.
    pub value: NameRef,
    /// Upstream function.
    pub func: NameRef,
    /// Computed rule.
    pub rule: NameRef,
    /// Feature gate.
    pub gate: NameRef,
    /// Source IR (comments, tests).
    pub ir: IrDefault,
}

/// One served-kind row.
#[derive(Clone, Debug)]
pub struct KindRow {
    /// Object message id.
    pub msg: u16,
    /// List message id or `NO_MSG`.
    pub list_msg: u16,
    /// API group.
    pub group: NameRef,
    /// API version.
    pub version: NameRef,
    /// Kind.
    pub kind: NameRef,
    /// List kind.
    pub list_kind: NameRef,
    /// Plural.
    pub plural: NameRef,
    /// Singular.
    pub singular: NameRef,
    /// Short names in `NAME_LISTS`.
    pub short_off: u16,
    /// Short-name count.
    pub n_short: u8,
    /// Categories in `NAME_LISTS`.
    pub cat_off: u16,
    /// Category count.
    pub n_cat: u8,
    /// Subresources in `NAME_LISTS`.
    pub sub_off: u16,
    /// Subresource count.
    pub n_sub: u8,
    /// `KIND_NAMESPACED`.
    pub flags: u8,
    /// Source IR.
    pub ir: IrKind,
}

/// One lowered API group: its Rust module and all of its tables.
#[derive(Clone, Debug)]
pub struct GroupModel {
    /// IR key (`core/v1`).
    pub key: String,
    /// Rust module name (`core_v1`).
    pub module: String,
    /// API group.
    pub group: String,
    /// API version.
    pub version: String,
    /// Go import path.
    pub go_package: String,
    /// IR file name.
    pub ir_file: String,
    /// IR file SHA-256.
    pub ir_sha256: String,
    /// Index of the owning crate in [`Model::crates`].
    pub crate_idx: usize,
    /// First global message id.
    pub msg_base: u16,
    /// Messages (local index = id - `msg_base`).
    pub messages: Vec<MsgModel>,
    /// `NAMES` blob.
    pub names: NameBlob,
    /// `PROTO_ORDER`.
    pub proto_order: Vec<u8>,
    /// `TAG_LUT`.
    pub tag_lut: Vec<u8>,
    /// `NAME_LISTS`.
    pub name_lists: Vec<NameRef>,
    /// `SMP`, sorted by (msg, field).
    pub smp: Vec<SmpRow>,
    /// `DEFAULTS`, sorted by (msg, field).
    pub defaults: Vec<DefaultRow>,
    /// `KINDS`, sorted by plural.
    pub kinds: Vec<KindRow>,
}

impl GroupModel {
    /// Total number of `FIELDS` rows.
    pub fn field_count(&self) -> usize {
        self.messages.iter().map(|m| m.fields.len()).sum()
    }

    /// Message by name.
    pub fn message(&self, name: &str) -> Option<&MsgModel> {
        self.messages.iter().find(|m| m.name == name)
    }

    /// Resolves a [`NameRef`] in this group's `NAMES`.
    pub fn name(&self, r: NameRef) -> &str {
        self.names.get(r)
    }

    /// Resolves a run of `NAME_LISTS`.
    pub fn name_list(&self, off: u16, n: u8) -> Vec<&str> {
        self.name_lists
            .iter()
            .skip(off as usize)
            .take(n as usize)
            .map(|r| self.names.get(*r))
            .collect()
    }
}

/// One output crate.
#[derive(Clone, Debug)]
pub struct CrateModel {
    /// Manifest entry.
    pub spec: CrateSpec,
    /// Canonical output directory (see [`super::manifest::safe_rel_path`]).
    pub out_dir: String,
    /// Indexes into [`Model::groups`].
    pub groups: Vec<usize>,
}

/// The whole lowered model.
#[derive(Clone, Debug)]
pub struct Model {
    /// Kubernetes release.
    pub kubernetes: String,
    /// `index.json` SHA-256.
    pub index_sha256: String,
    /// Canonical IR directory.
    pub ir_dir: String,
    /// Group file names listed in `index.json`.
    pub ir_files: Vec<String>,
    /// Groups in id order.
    pub groups: Vec<GroupModel>,
    /// Output crates.
    pub crates: Vec<CrateModel>,
}

impl Model {
    /// Group by IR key.
    pub fn group(&self, key: &str) -> Option<&GroupModel> {
        self.groups.iter().find(|g| g.key == key)
    }

    /// Message by global id.
    pub fn message_by_id(&self, id: u16) -> Option<(&GroupModel, &MsgModel)> {
        let g = self
            .groups
            .iter()
            .rev()
            .find(|g| id >= g.msg_base && usize::from(id - g.msg_base) < g.messages.len())?;
        Some((g, &g.messages[usize::from(id - g.msg_base)]))
    }

    /// Total messages.
    pub fn message_count(&self) -> usize {
        self.groups.iter().map(|g| g.messages.len()).sum()
    }
}

fn err(msg: String) -> ApigenError {
    ApigenError::Ir(msg)
}

fn checked_u16(group: &str, table: &'static str, v: usize) -> Result<u16, ApigenError> {
    let Ok(out) = u16::try_from(v) else {
        return Err(ApigenError::OffsetOverflow {
            group: group.to_owned(),
            table,
            value: v,
            max: usize::from(u16::MAX),
        });
    };
    Ok(out)
}

fn checked_u8(group: &str, table: &'static str, v: usize) -> Result<u8, ApigenError> {
    let Ok(out) = u8::try_from(v) else {
        return Err(ApigenError::OffsetOverflow {
            group: group.to_owned(),
            table,
            value: v,
            max: usize::from(u8::MAX),
        });
    };
    Ok(out)
}

/// Module names a group may not take: Rust keywords, `_`, and names the
/// generated crate or group modules already use (`mod.rs`, `schema`, the `wk`
/// alias, the `core` / `std` / `alloc` crates).
const RESERVED_MODULES: &[&str] = &["_", "schema", "mod", "wk", "core", "std", "alloc"];

/// Module identifier for a group key (`rbac/v1` -> `rbac_v1`).
pub fn module_ident(key: &str) -> Result<String, ApigenError> {
    let m: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if m.is_empty() || m.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(err(format!("group key {key:?} gives no valid module name")));
    }
    if RESERVED_MODULES.contains(&m.as_str()) || super::names::is_rust_keyword(&m) {
        return Err(ApigenError::IdentCollision {
            scope: "generated modules".into(),
            ident: m,
            detail: format!("group key {key:?} maps to a keyword or reserved module name"),
        });
    }
    Ok(m)
}

#[derive(Clone, Copy)]
struct MsgLoc {
    group: usize,
    index: usize,
    id: u16,
}

/// Lowers the IR into the table model under `manifest`.
pub fn lower(ir: &Ir, manifest: &Manifest) -> Result<Model, ApigenError> {
    manifest.validate()?;
    let ir_dir = manifest.ir_dir()?;
    let crate_of = assign_crates(ir, manifest)?;
    let (locs, bases) = index_messages(ir)?;

    let crate_deps = |from: usize, to: usize| -> bool {
        from == to || {
            let spec = &manifest.crates[from];
            spec.deps.iter().any(|d| manifest.crates[to].name == *d)
        }
    };

    let mut groups = Vec::with_capacity(ir.groups.len());
    for (gi, g) in ir.groups.iter().enumerate() {
        let ci = crate_of[gi].unwrap_or_default();
        let module = module_ident(&g.key)?;
        let Some(gref) = ir.index.groups.get(gi) else {
            return Err(err(format!("index has no entry for group {}", g.key)));
        };
        let mut gm = GroupModel {
            key: g.key.clone(),
            module,
            group: g.group.clone(),
            version: g.version.clone(),
            go_package: g.go_package.clone(),
            ir_file: gref.file.clone(),
            ir_sha256: gref.sha256.clone(),
            crate_idx: ci,
            msg_base: checked_u16(&g.key, "MsgId", bases[gi])?,
            messages: Vec::with_capacity(g.messages.len()),
            names: NameBlob::default(),
            proto_order: Vec::new(),
            tag_lut: Vec::new(),
            name_lists: Vec::new(),
            smp: Vec::new(),
            defaults: Vec::new(),
            kinds: Vec::new(),
        };
        let mut first_field = 0usize;
        for (mi, m) in g.messages.iter().enumerate() {
            let id = gm
                .msg_base
                .saturating_add(u16::try_from(mi).unwrap_or(u16::MAX));
            let mm = lower_message(&g.key, m, id, first_field, &mut gm, &locs, |target| {
                crate_deps(ci, crate_of[target].unwrap_or_default())
            })?;
            first_field += mm.fields.len();
            gm.messages.push(mm);
        }
        groups.push(gm);
    }

    // Whole-model checks that need every message: flattened JSON names.
    let mut flats = Vec::new();
    for (gi, g) in groups.iter().enumerate() {
        for (mi, m) in g.messages.iter().enumerate() {
            flats.push((gi, mi, check_flat(&groups, m)?));
        }
    }
    for (gi, mi, n) in flats {
        if let Some(m) = groups.get_mut(gi).and_then(|g| g.messages.get_mut(mi)) {
            m.n_flat = n;
        }
    }

    // Companion tables (NAME_LISTS layout: SMP keys first, then kind lists).
    for (gi, g) in ir.groups.iter().enumerate() {
        let smp = lower_smp(&groups, gi)?;
        groups[gi].smp = smp;
        intern_smp_names(&mut groups, gi)?;
        let defaults = lower_defaults(&mut groups, gi, &g.defaults, &locs)?;
        groups[gi].defaults = defaults;
        let kinds = lower_kinds(&mut groups, gi, &g.kinds, &locs)?;
        let gm = &mut groups[gi];
        gm.kinds = kinds;
        checked_u16(&gm.key, "NAME_LISTS", gm.name_lists.len())?;
    }

    let crates = manifest
        .crates
        .iter()
        .enumerate()
        .map(|(ci, spec)| {
            Ok(CrateModel {
                spec: spec.clone(),
                out_dir: super::manifest::safe_rel_path("out_dir", &spec.out_dir)
                    .map_err(ApigenError::Manifest)?,
                groups: (0..groups.len())
                    .filter(|&gi| crate_of[gi] == Some(ci))
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, ApigenError>>()?;
    Ok(Model {
        kubernetes: ir.index.kubernetes.clone(),
        index_sha256: ir.index_sha256.clone(),
        ir_dir,
        ir_files: ir.index.groups.iter().map(|g| g.file.clone()).collect(),
        groups,
        crates,
    })
}

/// Crate assignment: every IR group exactly once, crates in IR order.
fn assign_crates(ir: &Ir, manifest: &Manifest) -> Result<Vec<Option<usize>>, ApigenError> {
    let mut crate_of: Vec<Option<usize>> = vec![None; ir.groups.len()];
    let mut next = 0usize;
    for (ci, c) in manifest.crates.iter().enumerate() {
        for key in &c.groups {
            let Some(gi) = ir.groups.iter().position(|g| &g.key == key) else {
                return Err(ApigenError::Manifest(format!(
                    "{}: unknown group {key}",
                    c.name
                )));
            };
            if crate_of[gi].is_some() {
                return Err(ApigenError::Manifest(format!("group {key} assigned twice")));
            }
            if gi != next {
                return Err(ApigenError::Manifest(format!(
                    "{}: group {key} out of IR order (groups must be listed in IR order, \
                     dependencies first)",
                    c.name
                )));
            }
            crate_of[gi] = Some(ci);
            next += 1;
        }
    }
    if let Some(gi) = crate_of.iter().position(Option::is_none) {
        return Err(ApigenError::Manifest(format!(
            "IR group {} is not assigned to any crate",
            ir.groups[gi].key
        )));
    }
    Ok(crate_of)
}

/// Global message ids (per-group bases) and the `group.Message -> id` index.
fn index_messages(ir: &Ir) -> Result<(BTreeMap<String, MsgLoc>, Vec<usize>), ApigenError> {
    let mut locs: BTreeMap<String, MsgLoc> = BTreeMap::new();
    let mut bases = Vec::with_capacity(ir.groups.len());
    let mut total = 0usize;
    let mut modules = BTreeSet::new();
    for (gi, g) in ir.groups.iter().enumerate() {
        if !modules.insert(module_ident(&g.key)?) {
            return Err(ApigenError::IdentCollision {
                scope: "generated modules".into(),
                ident: module_ident(&g.key)?,
                detail: format!("group {}", g.key),
            });
        }
        bases.push(total);
        let mut seen = BTreeSet::new();
        for (mi, m) in g.messages.iter().enumerate() {
            if !seen.insert(m.name.as_str()) {
                return Err(ApigenError::IdentCollision {
                    scope: format!("module {}", module_ident(&g.key)?),
                    ident: m.name.clone(),
                    detail: "duplicate message name".into(),
                });
            }
            let id = total + mi;
            if id >= usize::from(NO_MSG) {
                return Err(ApigenError::OffsetOverflow {
                    group: g.key.clone(),
                    table: "MsgId",
                    value: id,
                    max: usize::from(NO_MSG) - 1,
                });
            }
            locs.insert(
                format!("{}.{}", g.key, m.name),
                MsgLoc {
                    group: gi,
                    index: mi,
                    id: u16::try_from(id).unwrap_or(u16::MAX),
                },
            );
        }
        total += g.messages.len();
    }
    Ok((locs, bases))
}

#[allow(clippy::too_many_arguments)]
fn lower_message(
    key: &str,
    m: &IrMsg,
    id: u16,
    first_field: usize,
    gm: &mut GroupModel,
    locs: &BTreeMap<String, MsgLoc>,
    reachable: impl Fn(usize) -> bool,
) -> Result<MsgModel, ApigenError> {
    let qual = format!("{key}.{}", m.name);
    if !m.custom.is_empty() {
        return Err(ApigenError::CustomMarshaler {
            msg: qual,
            methods: m.custom.join(", "),
        });
    }
    if is_reserved_type_name(&m.name) {
        return Err(ApigenError::IdentCollision {
            scope: format!("module {}", gm.module),
            ident: m.name.clone(),
            detail: "type name collides with a name the generated code uses".into(),
        });
    }
    if m.fields.len() > MAX_FIELDS {
        return Err(ApigenError::TooManyFields {
            msg: qual,
            n: m.fields.len(),
        });
    }
    let name_ref = gm.names.add(key, &m.name)?;
    if name_ref.len > u16::from(u8::MAX) {
        return Err(err(format!("{qual}: type name longer than 255 bytes")));
    }
    let mut fields = Vec::with_capacity(m.fields.len());
    let mut idents: BTreeMap<String, String> = BTreeMap::new();
    let mut tags: BTreeMap<u32, String> = BTreeMap::new();
    let mut max_tag = 0u32;
    for f in &m.fields {
        let (kind, shape, msg) = field_type(&qual, f, locs, &reachable)?;
        if f.inline && (kind != Kind::Msg || shape != Shape::Value || !f.json.is_empty()) {
            return Err(err(format!(
                "{qual}.{}: inline field must be a struct value",
                f.go
            )));
        }
        if !f.inline && f.json.is_empty() {
            return Err(err(format!("{qual}.{}: field without a JSON name", f.go)));
        }
        // Non-identifier JSON names from OpenAPI JSONSchemaProps (`$schema`,
        // `$ref`, and `x-kubernetes-*` extensions) derive their Rust field name
        // from the Go field name while preserving the exact JSON wire name in
        // `NAMES`. All other non-identifier JSON names are still rejected.
        let ident_src = if f.inline
            || matches!(f.json.as_str(), "$schema" | "$ref")
            || f.json.starts_with("x-kubernetes-")
        {
            &f.go
        } else {
            &f.json
        };
        let ident = rust_field_ident(ident_src).map_err(|bad| ApigenError::IdentCollision {
            scope: format!("struct {qual}"),
            ident: bad,
            detail: format!("field {} is not a valid Rust identifier", f.go),
        })?;
        if let Some(prev) = idents.insert(ident.clone(), f.go.clone()) {
            return Err(ApigenError::IdentCollision {
                scope: format!("struct {qual}"),
                ident,
                detail: format!("fields {prev} and {}", f.go),
            });
        }
        check_tag(key, &qual, f, &mut tags, &mut max_tag)?;
        check_nullability(&qual, f, kind, shape)?;
        let name = if f.inline {
            NameRef::NONE
        } else {
            gm.names.add(key, &f.json)?
        };
        if name.len > u16::from(u8::MAX) {
            return Err(err(format!(
                "{qual}.{}: JSON name longer than 255 bytes",
                f.go
            )));
        }
        let flags = field_flags(&qual, f);
        fields.push(FieldModel {
            ir: f.clone(),
            ident,
            kind,
            shape,
            msg,
            flags,
            name,
        });
    }
    let msg_flags = message_flags(&qual, m)?;
    // Protobuf order and dense tag lookup.
    let mut order: Vec<(u32, usize)> = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.ir.tag != 0)
        .map(|(i, f)| (f.ir.tag, i))
        .collect();
    order.sort_unstable();
    let proto_off = checked_u16(key, "PROTO_ORDER", gm.proto_order.len())?;
    for (_, i) in &order {
        gm.proto_order.push(checked_u8(key, "field index", *i)?);
    }
    checked_u16(key, "PROTO_ORDER", gm.proto_order.len())?;
    let lut_off = checked_u16(key, "TAG_LUT", gm.tag_lut.len())?;
    let mut lut = vec![u8::MAX; max_tag as usize + 1];
    for (tag, i) in &order {
        lut[*tag as usize] = checked_u8(key, "field index", *i)?;
    }
    gm.tag_lut.extend_from_slice(&lut);
    checked_u16(key, "TAG_LUT", gm.tag_lut.len())?;
    let first_field = checked_u16(key, "FIELDS", first_field)?;
    checked_u16(key, "FIELDS", usize::from(first_field) + fields.len())?;
    Ok(MsgModel {
        name: m.name.clone(),
        id,
        n_proto: checked_u8(key, "n_proto", order.len())?,
        fields,
        flags: msg_flags,
        name_ref,
        first_field,
        proto_off,
        lut_off,
        max_tag: u16::try_from(max_tag).unwrap_or(u16::MAX),
        n_flat: 0,
    })
}

/// Resolves a field's kind, shape and (for `Kind::Msg`) global message id.
fn field_type(
    qual: &str,
    f: &IrField,
    locs: &BTreeMap<String, MsgLoc>,
    reachable: &impl Fn(usize) -> bool,
) -> Result<(Kind, Shape, Option<u16>), ApigenError> {
    let kind = Kind::parse(&f.ty.kind).ok_or_else(|| ApigenError::UnknownKind {
        msg: qual.to_owned(),
        field: f.go.clone(),
        kind: format!("{}/{}", f.ty.shape, f.ty.kind),
    })?;
    let shape = Shape::parse(&f.ty.shape).ok_or_else(|| ApigenError::UnknownKind {
        msg: qual.to_owned(),
        field: f.go.clone(),
        kind: format!("{}/{}", f.ty.shape, f.ty.kind),
    })?;
    let msg = if kind == Kind::Msg {
        let loc = locs.get(&f.ty.msg).ok_or_else(|| {
            err(format!(
                "{qual}.{}: dangling message reference {:?}",
                f.go, f.ty.msg
            ))
        })?;
        if !reachable(loc.group) {
            return Err(err(format!(
                "{qual}.{}: references {} in a crate that is not a dependency",
                f.go, f.ty.msg
            )));
        }
        Some(loc.id)
    } else {
        if !f.ty.msg.is_empty() {
            return Err(err(format!("{qual}.{}: msg ref on a non-msg kind", f.go)));
        }
        None
    };
    Ok((kind, shape, msg))
}

/// Protobuf tags fit `FieldDesc.tag` (u8) and are unique within a message.
fn check_tag(
    key: &str,
    qual: &str,
    f: &IrField,
    tags: &mut BTreeMap<u32, String>,
    max_tag: &mut u32,
) -> Result<(), ApigenError> {
    if f.tag != 0 {
        if f.tag > MAX_TAG {
            return Err(ApigenError::OffsetOverflow {
                group: key.to_owned(),
                table: "FieldDesc.tag",
                value: f.tag as usize,
                max: MAX_TAG as usize,
            });
        }
        if let Some(prev) = tags.insert(f.tag, f.go.clone()) {
            return Err(ApigenError::DuplicateTag {
                msg: qual.to_owned(),
                tag: f.tag,
                first: prev,
                second: f.go.clone(),
            });
        }
        *max_tag = (*max_tag).max(f.tag);
    }
    Ok(())
}

/// `FieldDesc.flags` bits of `f`.
fn field_flags(qual: &str, f: &IrField) -> u8 {
    let mut flags = 0u8;
    for (on, bit) in [
        (f.omit_empty, flag::OMIT_EMPTY),
        (f.omit_zero, flag::OMIT_ZERO),
        (f.inline, flag::INLINE),
        (f.nullable, flag::NULLABLE),
        (f.proto_wrapped, flag::PROTO_WRAPPED),
        (f.optional, flag::OPTIONAL),
        (f.nullable_value, flag::NULLABLE_VALUE),
    ] {
        if on {
            flags |= bit;
        }
    }
    // Upstream validators distinguish present-but-empty `[]` from omitted/`null`
    // despite `omitempty` on these slice fields:
    // - `copyHPAScalingRules` defaults missing policies but retains an explicit empty list.
    // - `validateWindows` (`validation.go:5048`): `securityContext.SupplementalGroups != nil`
    // - `validateFieldAllowList` (`validation.go:3912`): `ports`, `resizePolicy`,
    //   `restartPolicyRules`, and `resources.claims` on `EphemeralContainerCommon`.
    if matches!(
        (qual, f.go.as_str()),
        ("autoscaling/v2.HPAScalingRules", "Policies")
            | ("core/v1.PodSecurityContext", "SupplementalGroups")
            | (
                "core/v1.EphemeralContainerCommon",
                "Ports" | "ResizePolicy" | "RestartPolicyRules"
            )
            | ("core/v1.ResourceRequirements", "Claims")
    ) {
        flags |= flag::NULLABLE;
    }
    flags
}

/// `MessageDesc.flags` bits of `m`.
fn message_flags(qual: &str, m: &IrMsg) -> Result<u8, ApigenError> {
    let mut msg_flags = 0u8;
    if m.object {
        msg_flags |= msg_flag::OBJECT;
    }
    if m.json_only {
        msg_flags |= msg_flag::JSON_ONLY;
    }
    match m.struct_type.as_str() {
        "" => {}
        "atomic" => msg_flags |= msg_flag::STRUCT_ATOMIC,
        "granular" => msg_flags |= msg_flag::STRUCT_GRANULAR,
        other => return Err(err(format!("{qual}: unknown +structType {other:?}"))),
    }
    match m.json_union.as_str() {
        "" => {}
        "schema_or_bool" => {
            if m.fields.len() != 2
                || m.fields[0].ty.shape != "value"
                || m.fields[0].ty.kind != "bool"
                || m.fields[1].ty.shape != "ptr"
                || m.fields[1].ty.kind != "msg"
            {
                return Err(err(format!(
                    "{qual}: json_union schema_or_bool requires (value/bool, ptr/msg)"
                )));
            }
            msg_flags |= msg_flag::JSON_SCHEMA_OR_BOOL;
        }
        "schema_or_array" => {
            if m.fields.len() != 2
                || m.fields[0].ty.shape != "ptr"
                || m.fields[0].ty.kind != "msg"
                || m.fields[1].ty.shape != "list"
                || m.fields[1].ty.kind != "msg"
            {
                return Err(err(format!(
                    "{qual}: json_union schema_or_array requires (ptr/msg, list/msg)"
                )));
            }
            msg_flags |= msg_flag::JSON_SCHEMA_OR_ARRAY;
        }
        "schema_or_string_array" => {
            if m.fields.len() != 2
                || m.fields[0].ty.shape != "ptr"
                || m.fields[0].ty.kind != "msg"
                || m.fields[1].ty.shape != "list"
                || m.fields[1].ty.kind != "str"
            {
                return Err(err(format!(
                    "{qual}: json_union schema_or_string_array requires (ptr/msg, list/str)"
                )));
            }
            msg_flags |= msg_flag::JSON_SCHEMA_OR_STRING_ARRAY;
        }
        other => return Err(err(format!("{qual}: unknown json_union {other:?}"))),
    }
    Ok(msg_flags)
}

/// Nullability must be exactly what the Go type allows, so that `null`
/// vs empty round-trips: every map is nullable (`Option<BTreeMap>`), a map
/// whose value is a slice has nullable values (`Option<Vec<_>>`), and only
/// slices, `[]byte` and maps can be nullable at all.
fn check_nullability(qual: &str, f: &IrField, kind: Kind, shape: Shape) -> Result<(), ApigenError> {
    let is_map = matches!(shape, Shape::Map | Shape::MapList);
    let value_slice = shape == Shape::MapList || (shape == Shape::Map && kind == Kind::Bytes);
    let may_be_nullable =
        is_map || shape == Shape::List || (shape == Shape::Value && kind == Kind::Bytes);
    let bad = if is_map && !f.nullable {
        Some("a map field must be nullable (Go nil vs {} is observable)")
    } else if f.nullable && !may_be_nullable {
        Some("only slices, []byte and maps can be nullable")
    } else if f.nullable_value != value_slice {
        Some(if value_slice {
            "a map whose value is a slice needs nullable_value (null vs empty member)"
        } else {
            "nullable_value is only valid on maps whose value is a slice"
        })
    } else {
        None
    };
    match bad {
        Some(why) => Err(err(format!("{qual}.{}: {why}", f.go))),
        None => Ok(()),
    }
}

/// Validates a feature-gate condition (`A,!B`: A enabled and B disabled).
pub fn check_gate(gate: &str) -> Result<(), String> {
    if gate.is_empty() {
        return Ok(());
    }
    let mut seen = BTreeSet::new();
    for term in gate.split(',') {
        let name = term.strip_prefix('!').unwrap_or(term);
        let ok = name.starts_with(|c: char| c.is_ascii_uppercase())
            && name.chars().all(|c| c.is_ascii_alphanumeric());
        if !ok {
            return Err(format!(
                "feature-gate condition {gate:?}: bad term {term:?} (want Name or !Name)"
            ));
        }
        if !seen.insert(name) {
            return Err(format!(
                "feature-gate condition {gate:?} names {name} twice"
            ));
        }
    }
    Ok(())
}

fn find_msg(groups: &[GroupModel], id: u16) -> Option<&MsgModel> {
    let g = groups
        .iter()
        .rev()
        .find(|g| id >= g.msg_base && usize::from(id - g.msg_base) < g.messages.len())?;
    g.messages.get(usize::from(id - g.msg_base))
}

/// Flattened JSON member names of message `m`, with inline depth.
fn flat_names(
    groups: &[GroupModel],
    m: &MsgModel,
    depth: usize,
    out: &mut Vec<(String, usize)>,
) -> Result<(), ApigenError> {
    for f in &m.fields {
        if f.ir.inline {
            if depth + 1 > MAX_INLINE_DEPTH {
                // Every member below this inline field would sit deeper than
                // `Loc.path: [u8; 4]` can address.
                return Err(ApigenError::InlineTooDeep {
                    msg: m.name.clone(),
                    json: format!("<inline {}>", f.ir.go),
                    depth: depth + 1,
                });
            }
            let child = f
                .msg
                .and_then(|id| find_msg(groups, id))
                .ok_or_else(|| err(format!("{}.{}: inline target not found", m.name, f.ir.go)))?;
            flat_names(groups, child, depth + 1, out)?;
        } else {
            out.push((f.ir.json.clone(), depth));
        }
    }
    Ok(())
}

/// Flattened JSON member names of a message (inline structs expanded).
pub fn flattened_json_names(model: &Model, id: u16) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((_, m)) = model.message_by_id(id) {
        // `Model` already passed inline-cycle validation during construction.
        drop(flat_names(&model.groups, m, 1, &mut out));
    }
    out.into_iter().map(|(n, _)| n).collect()
}

fn check_flat(groups: &[GroupModel], m: &MsgModel) -> Result<usize, ApigenError> {
    let mut names = Vec::new();
    flat_names(groups, m, 1, &mut names)?;
    let mut seen = BTreeSet::new();
    for (name, depth) in &names {
        if *depth > MAX_INLINE_DEPTH {
            return Err(ApigenError::InlineTooDeep {
                msg: m.name.clone(),
                json: name.clone(),
                depth: *depth,
            });
        }
        if !seen.insert(name.as_str()) {
            return Err(ApigenError::DuplicateJsonName {
                msg: m.name.clone(),
                name: name.clone(),
            });
        }
    }
    if names.len() > MAX_FLAT_NAMES {
        return Err(ApigenError::TooManyFlatNames {
            msg: m.name.clone(),
            n: names.len(),
        });
    }
    Ok(names.len())
}

fn lower_smp(groups: &[GroupModel], gi: usize) -> Result<Vec<SmpRow>, ApigenError> {
    let mut rows = Vec::new();
    let g = &groups[gi];
    for m in &g.messages {
        for (fi, f) in m.fields.iter().enumerate() {
            let ir = &f.ir;
            if ir.patch_strategy.is_empty()
                && ir.patch_merge_key.is_empty()
                && ir.list_type.is_empty()
                && ir.map_type.is_empty()
                && ir.list_map_keys.is_empty()
            {
                continue;
            }
            let label = format!("{}.{}", m.name, ir.key());
            let mut strategy = 0u8;
            for s in ir.patch_strategy.split(',').filter(|s| !s.is_empty()) {
                strategy |= match s {
                    "merge" => patch::MERGE,
                    "retainKeys" => patch::RETAIN_KEYS,
                    "replace" => patch::REPLACE,
                    other => return Err(err(format!("{label}: unknown patchStrategy {other:?}"))),
                };
            }
            let list_type = match ir.list_type.as_str() {
                "" => ListType::Unset,
                "atomic" => ListType::Atomic,
                "set" => ListType::Set,
                "map" => ListType::Map,
                other => return Err(err(format!("{label}: unknown listType {other:?}"))),
            };
            let map_type = match ir.map_type.as_str() {
                "" => MapType::Unset,
                "atomic" => MapType::Atomic,
                "granular" => MapType::Granular,
                other => return Err(err(format!("{label}: unknown mapType {other:?}"))),
            };
            if list_type != ListType::Unset
                && f.shape != Shape::List
                && !(list_type == ListType::Atomic
                    && f.shape == Shape::Value
                    && f.kind == Kind::Bytes)
            {
                return Err(err(format!("{label}: listType on a non-list field")));
            }
            if (list_type == ListType::Map) == ir.list_map_keys.is_empty() {
                return Err(err(format!("{label}: listType=map requires listMapKeys")));
            }
            let keyed = !ir.patch_merge_key.is_empty() || !ir.list_map_keys.is_empty();
            if keyed {
                let elem = f.msg.and_then(|id| find_msg(groups, id)).ok_or_else(|| {
                    err(format!(
                        "{label}: merge / list-map key on a non-struct element"
                    ))
                })?;
                let mut names = Vec::new();
                flat_names(groups, elem, 1, &mut names)?;
                for k in ir
                    .list_map_keys
                    .iter()
                    .chain(std::iter::once(&ir.patch_merge_key))
                {
                    if !k.is_empty() && !names.iter().any(|(n, _)| n == k) {
                        return Err(err(format!(
                            "{label}: key {k:?} is not a JSON field of {}",
                            elem.name
                        )));
                    }
                }
            }
            rows.push(SmpRow {
                msg: m.id,
                field: checked_u8(&g.key, "field index", fi)?,
                strategy,
                list_type,
                map_type,
                merge_key: NameRef::NONE,
                keys_off: 0,
                n_keys: checked_u8(&g.key, "listMapKeys", ir.list_map_keys.len())?,
                label,
            });
        }
    }
    rows.sort_by_key(|r| (r.msg, r.field));
    Ok(rows)
}

fn resolve<'a>(
    locs: &BTreeMap<String, MsgLoc>,
    groups: &'a [GroupModel],
    r: &str,
    what: &str,
) -> Result<(u16, &'a MsgModel), ApigenError> {
    let loc = locs
        .get(r)
        .ok_or_else(|| err(format!("{what}: unknown message {r:?}")))?;
    let m = groups
        .get(loc.group)
        .and_then(|g| g.messages.get(loc.index))
        .ok_or_else(|| err(format!("{what}: unknown message {r:?}")))?;
    Ok((loc.id, m))
}

fn lower_defaults(
    groups: &mut [GroupModel],
    gi: usize,
    defs: &[IrDefault],
    locs: &BTreeMap<String, MsgLoc>,
) -> Result<Vec<DefaultRow>, ApigenError> {
    let mut rows = Vec::with_capacity(defs.len());
    for d in defs {
        let what = format!("default {}.{} ({})", d.msg, d.field, d.func);
        let (msg, m) = resolve(locs, groups, &d.msg, &what)?;
        let fi = m
            .fields
            .iter()
            .position(|f| f.ir.key() == d.field)
            .ok_or_else(|| err(format!("{what}: no such field")))?;
        let f = &m.fields[fi];
        let root = if d.root.is_empty() {
            NO_MSG
        } else {
            let (id, r) = resolve(locs, groups, &d.root, &what)?;
            if r.flags & msg_flag::OBJECT == 0 {
                return Err(err(format!("{what}: root {} is not an object", d.root)));
            }
            id
        };
        let op = match d.op.as_str() {
            "set_if_empty" => DefaultOp::SetIfEmpty,
            "set_if_nil" => DefaultOp::SetIfNil,
            "allocate_if_nil" => DefaultOp::AllocateIfNil,
            "computed" => DefaultOp::Computed,
            other => return Err(err(format!("{what}: unknown op {other:?}"))),
        };
        let shape_ok = match op {
            DefaultOp::SetIfEmpty => f.shape == Shape::Value && f.kind != Kind::Msg,
            DefaultOp::SetIfNil => f.shape == Shape::Opt,
            DefaultOp::AllocateIfNil => {
                (f.shape == Shape::Opt && f.kind == Kind::Msg)
                    || matches!(f.shape, Shape::Map | Shape::List)
            }
            DefaultOp::Computed => !d.rule.is_empty(),
        };
        if !shape_ok {
            return Err(err(format!(
                "{what}: op {} does not fit a {:?} {:?} field",
                d.op, f.shape, f.kind
            )));
        }
        if op != DefaultOp::Computed && d.value.is_empty() {
            return Err(err(format!("{what}: literal default without a value")));
        }
        check_gate(&d.gate).map_err(|m| err(format!("{what}: {m}")))?;
        let source = match d.source.as_str() {
            "marker" => DefaultSource::Marker,
            "set_defaults" => DefaultSource::SetDefaults,
            other => return Err(err(format!("{what}: unknown source {other:?}"))),
        };
        let field = checked_u8(&d.msg, "field index", fi)?;
        let g = &mut groups[gi];
        let key = g.key.clone();
        rows.push(DefaultRow {
            msg,
            root,
            field,
            op,
            source,
            value: g.names.add(&key, &d.value)?,
            func: g.names.add(&key, &d.func)?,
            rule: g.names.add(&key, &d.rule)?,
            gate: g.names.add(&key, &d.gate)?,
            ir: d.clone(),
        });
    }
    rows.sort_by_key(|r| (r.msg, r.field));
    Ok(rows)
}

fn push_list(g: &mut GroupModel, items: &[String]) -> Result<(u16, u8), ApigenError> {
    let key = g.key.clone();
    let off = checked_u16(&key, "NAME_LISTS", g.name_lists.len())?;
    let n = checked_u8(&key, "name list length", items.len())?;
    for s in items {
        let r = g.names.add(&key, s)?;
        g.name_lists.push(r);
    }
    Ok((off, n))
}

fn lower_kinds(
    groups: &mut [GroupModel],
    gi: usize,
    kinds: &[IrKind],
    locs: &BTreeMap<String, MsgLoc>,
) -> Result<Vec<KindRow>, ApigenError> {
    let mut rows = Vec::with_capacity(kinds.len());
    for k in kinds {
        let what = format!("kind {}", k.kind);
        let (msg, m) = resolve(locs, groups, &k.msg, &what)?;
        if m.flags & msg_flag::OBJECT == 0 {
            return Err(err(format!("{what}: {} is not a top-level object", k.msg)));
        }
        let list_msg = if k.list_msg.is_empty() {
            NO_MSG
        } else {
            let (id, lm) = resolve(locs, groups, &k.list_msg, &what)?;
            if lm.flags & msg_flag::OBJECT == 0 {
                return Err(err(format!("{what}: list {} is not an object", k.list_msg)));
            }
            id
        };
        let g = &mut groups[gi];
        let key = g.key.clone();
        let group = g.names.add(&key, &g.group.clone())?;
        let version = g.names.add(&key, &g.version.clone())?;
        let (short_off, n_short) = push_list(g, &k.short_names)?;
        let (cat_off, n_cat) = push_list(g, &k.categories)?;
        let (sub_off, n_sub) = push_list(g, &k.subresources)?;
        rows.push(KindRow {
            msg,
            list_msg,
            group,
            version,
            kind: g.names.add(&key, &k.kind)?,
            list_kind: g.names.add(&key, &k.list_kind)?,
            plural: g.names.add(&key, &k.plural)?,
            singular: g.names.add(&key, &k.singular)?,
            short_off,
            n_short,
            cat_off,
            n_cat,
            sub_off,
            n_sub,
            flags: u8::from(k.namespaced),
            ir: k.clone(),
        });
    }
    // Sorted by plural regardless of IR order (`kind_by_plural` relies on it).
    rows.sort_by(|a, b| a.ir.plural.cmp(&b.ir.plural));
    if let Some(w) = rows.windows(2).find(|w| w[0].ir.plural == w[1].ir.plural) {
        return Err(err(format!(
            "duplicate resource plural {:?}",
            w[0].ir.plural
        )));
    }
    Ok(rows)
}

/// Interns merge keys and list-map keys of the group's SMP rows.
fn intern_smp_names(groups: &mut [GroupModel], gi: usize) -> Result<(), ApigenError> {
    let g = &mut groups[gi];
    let key = g.key.clone();
    let mut rows = std::mem::take(&mut g.smp);
    for row in &mut rows {
        let Some(m) = row
            .msg
            .checked_sub(g.msg_base)
            .and_then(|i| g.messages.get(usize::from(i)))
        else {
            return Err(err(format!("{}: SMP row outside its group", row.label)));
        };
        let Some(f) = m.fields.get(usize::from(row.field)) else {
            return Err(err(format!("{}: SMP field out of range", row.label)));
        };
        let merge = f.ir.patch_merge_key.clone();
        let keys = f.ir.list_map_keys.clone();
        row.merge_key = g.names.add(&key, &merge)?;
        let off = checked_u16(&key, "NAME_LISTS", g.name_lists.len())?;
        for k in &keys {
            let r = g.names.add(&key, k)?;
            g.name_lists.push(r);
        }
        row.keys_off = if keys.is_empty() { 0 } else { off };
    }
    g.smp = rows;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Synthetic-IR tests: one per generator invariant.

    use super::*;
    use crate::apigen::ir::{IrGroup, IrGroupRef, IrIndex, IrType};

    fn ty(shape: &str, kind: &str, msg: &str) -> IrType {
        IrType {
            shape: shape.into(),
            kind: kind.into(),
            msg: msg.into(),
        }
    }

    fn field(go: &str, json: &str, tag: u32) -> IrField {
        IrField {
            go: go.into(),
            json: json.into(),
            tag,
            proto_name: json.into(),
            ty: ty("value", "str", ""),
            go_type: "string".into(),
            omit_empty: false,
            omit_zero: false,
            inline: false,
            nullable: false,
            nullable_value: false,
            proto_wrapped: false,
            optional: false,
            patch_strategy: String::new(),
            patch_merge_key: String::new(),
            list_type: String::new(),
            list_map_keys: Vec::new(),
            map_type: String::new(),
        }
    }

    fn inline(go: &str, target: &str) -> IrField {
        IrField {
            ty: ty("value", "msg", target),
            inline: true,
            ..field(go, "", 0)
        }
    }

    fn msg(name: &str, fields: Vec<IrField>) -> IrMsg {
        IrMsg {
            name: name.into(),
            object: false,
            json_only: false,
            json_union: String::new(),
            struct_type: String::new(),
            custom: Vec::new(),
            fields,
        }
    }

    fn ir(messages: Vec<IrMsg>) -> (Ir, Manifest) {
        let group = IrGroup {
            schema: crate::apigen::ir::IR_SCHEMA.into(),
            key: "test/v1".into(),
            group: "test".into(),
            version: "v1".into(),
            go_package: "example.com/test/v1".into(),
            proto_package: String::new(),
            messages,
            kinds: Vec::new(),
            defaults: Vec::new(),
        };
        let index = IrIndex {
            schema: crate::apigen::ir::IR_SCHEMA.into(),
            kubernetes: "v0.0.0".into(),
            modules: Vec::new(),
            openapi_v3: Vec::new(),
            well_known: Vec::new(),
            groups: vec![IrGroupRef {
                key: "test/v1".into(),
                file: "test_v1.json".into(),
                sha256: String::new(),
                messages: 0,
                fields: 0,
            }],
        };
        let manifest = Manifest {
            ir: "ir".into(),
            crates: vec![CrateSpec {
                name: "rk-test".into(),
                out_dir: "out".into(),
                rust_path: "rk_test::generated".into(),
                schema_module: true,
                schema_path: "super::schema".into(),
                wellknown_path: "crate::wellknown".into(),
                deps: Vec::new(),
                groups: vec!["test/v1".into()],
            }],
        };
        (
            Ir {
                index,
                index_sha256: String::new(),
                groups: vec![group],
            },
            manifest,
        )
    }

    fn lower_msgs(messages: Vec<IrMsg>) -> Result<Model, ApigenError> {
        let (ir, manifest) = ir(messages);
        lower(&ir, &manifest)
    }

    fn many(prefix: &str, n: usize, first_tag: u32) -> Vec<IrField> {
        (0..n)
            .map(|i| {
                let name = format!("{prefix}{i}");
                field(&name, &name, first_tag + u32::try_from(i).unwrap_or(0))
            })
            .collect()
    }

    #[test]
    fn valid_ir_lowers() {
        let m = lower_msgs(vec![
            msg("Inner", vec![field("B", "b", 1)]),
            msg(
                "Outer",
                vec![field("A", "a", 1), inline("Inner", "test/v1.Inner")],
            ),
        ]);
        let m = m.unwrap();
        let g = m.group("test/v1").unwrap();
        let outer = g.message("Outer").unwrap();
        assert_eq!(outer.n_flat, 2);
        assert_eq!(flattened_json_names(&m, outer.id), ["a", "b"]);
    }

    #[test]
    fn rejects_more_than_255_fields() {
        let r = lower_msgs(vec![msg("Big", many("f", 256, 1))]);
        assert!(
            matches!(r, Err(ApigenError::TooManyFields { n: 256, .. })),
            "{r:?}"
        );
        assert!(lower_msgs(vec![msg("Big", many("f", 255, 1))]).is_ok());
    }

    #[test]
    fn rejects_more_than_255_flattened_names() {
        let r = lower_msgs(vec![
            msg("Half", many("h", 128, 1)),
            msg("Big", {
                let mut f = many("b", 128, 1);
                f.push(inline("Half", "test/v1.Half"));
                f
            }),
        ]);
        assert!(
            matches!(r, Err(ApigenError::TooManyFlatNames { n: 256, .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_inline_deeper_than_4() {
        // Root -> L1 -> L2 -> L3 puts `d` at 4 field indexes: allowed.
        let chain = |extra: bool| {
            let mut v = vec![
                msg("L3", vec![field("D", "d", 1)]),
                msg("L2", vec![inline("L3", "test/v1.L3")]),
                msg("L1", vec![inline("L2", "test/v1.L2")]),
                msg("Root", vec![inline("L1", "test/v1.L1")]),
            ];
            if extra {
                v.push(msg("Top", vec![inline("Root", "test/v1.Root")]));
            }
            v
        };
        assert!(lower_msgs(chain(false)).is_ok());
        let r = lower_msgs(chain(true));
        assert!(
            matches!(r, Err(ApigenError::InlineTooDeep { depth: 5, .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_duplicate_proto_tag() {
        let r = lower_msgs(vec![msg("M", vec![field("A", "a", 3), field("B", "b", 3)])]);
        assert!(
            matches!(r, Err(ApigenError::DuplicateTag { tag: 3, .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_duplicate_json_name_after_flattening() {
        let r = lower_msgs(vec![
            msg("Inner", vec![field("Name", "name", 1)]),
            msg(
                "Outer",
                vec![field("Name", "name", 1), inline("Inner", "test/v1.Inner")],
            ),
        ]);
        assert!(
            matches!(&r, Err(ApigenError::DuplicateJsonName { name, .. }) if name == "name"),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_rust_identifier_collisions() {
        // `podIPs` and `pod_ips` both become `pod_ips`.
        let r = lower_msgs(vec![msg(
            "M",
            vec![field("A", "podIPs", 1), field("B", "pod_ips", 2)],
        )]);
        assert!(
            matches!(&r, Err(ApigenError::IdentCollision { ident, .. }) if ident == "pod_ips"),
            "{r:?}"
        );
        // A type name that shadows the contract.
        let r = lower_msgs(vec![msg("Schema", vec![field("A", "a", 1)])]);
        assert!(
            matches!(r, Err(ApigenError::IdentCollision { .. })),
            "{r:?}"
        );
        // Not an identifier at all.
        let r = lower_msgs(vec![msg("M", vec![field("A", "x-y", 1)])]);
        assert!(
            matches!(r, Err(ApigenError::IdentCollision { .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_unmapped_custom_marshaler() {
        let mut m = msg("Custom", vec![field("A", "a", 1)]);
        m.custom = vec!["MarshalJSON".into()];
        let r = lower_msgs(vec![m]);
        assert!(
            matches!(&r, Err(ApigenError::CustomMarshaler { methods, .. })
                if methods == "MarshalJSON"),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_names_blob_overflow() {
        // 2 x 200 unique ~250-byte JSON names > 65,535 bytes of NAMES.
        let long = |p: &str| -> Vec<IrField> {
            (0..200)
                .map(|i| {
                    let n = format!("{p}{i:03}{}", "x".repeat(245));
                    field(&format!("F{i}"), &n, i + 1)
                })
                .collect()
        };
        let r = lower_msgs(vec![msg("A", long("a")), msg("B", long("b"))]);
        assert!(
            matches!(r, Err(ApigenError::OffsetOverflow { table: "NAMES", .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_unknown_kind_and_dangling_ref() {
        let mut f = field("A", "a", 1);
        f.ty = ty("value", "complex128", "");
        let r = lower_msgs(vec![msg("M", vec![f])]);
        assert!(matches!(r, Err(ApigenError::UnknownKind { .. })), "{r:?}");
        let mut f = field("A", "a", 1);
        f.ty = ty("value", "msg", "test/v1.Missing");
        let r = lower_msgs(vec![msg("M", vec![f])]);
        assert!(
            matches!(&r, Err(ApigenError::Ir(s)) if s.contains("dangling")),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_bad_smp_annotations() {
        let mut f = field("Items", "items", 1);
        f.ty = ty("list", "msg", "test/v1.Item");
        f.patch_strategy = "merge".into();
        f.patch_merge_key = "nope".into();
        let r = lower_msgs(vec![
            msg("Item", vec![field("Name", "name", 1)]),
            msg("M", vec![f]),
        ]);
        assert!(
            matches!(&r, Err(ApigenError::Ir(s)) if s.contains("not a JSON field")),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_reserved_and_keyword_module_names() {
        for key in ["schema", "type", "_", "mod", "wk", "core", "self", "fn"] {
            let r = module_ident(key);
            assert!(
                matches!(r, Err(ApigenError::IdentCollision { .. })),
                "{key}: {r:?}"
            );
        }
        assert_eq!(module_ident("rbac/v1").ok().as_deref(), Some("rbac_v1"));
        assert_eq!(module_ident("type/v1").ok().as_deref(), Some("type_v1"));
        // Through lowering too: a group keyed `schema` would collide with
        // `schema.rs`.
        let (mut ir, mut manifest) = ir(vec![msg("M", vec![field("A", "a", 1)])]);
        ir.groups[0].key = "schema".into();
        ir.index.groups[0].key = "schema".into();
        manifest.crates[0].groups = vec!["schema".into()];
        let r = lower(&ir, &manifest);
        assert!(
            matches!(r, Err(ApigenError::IdentCollision { .. })),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_underscore_field_ident() {
        let r = lower_msgs(vec![msg("M", vec![field("A", "_", 1)])]);
        assert!(
            matches!(&r, Err(ApigenError::IdentCollision { ident, .. }) if ident == "_"),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_protobuf_tag_wider_than_u8() {
        let r = lower_msgs(vec![msg("M", vec![field("A", "a", 256)])]);
        assert!(
            matches!(
                r,
                Err(ApigenError::OffsetOverflow {
                    table: "FieldDesc.tag",
                    value: 256,
                    ..
                })
            ),
            "{r:?}"
        );
        assert!(lower_msgs(vec![msg("M", vec![field("A", "a", 255)])]).is_ok());
    }

    fn map_field(kind: &str, nullable: bool, nullable_value: bool) -> IrField {
        IrField {
            ty: ty("map", kind, ""),
            nullable,
            nullable_value,
            ..field("Data", "data", 1)
        }
    }

    #[test]
    fn nullability_must_match_the_go_type() {
        // map[string][]byte: nullable map, nullable values.
        let ok = lower_msgs(vec![msg("S", vec![map_field("bytes", true, true)])]);
        let m = ok.unwrap();
        let g = m.group("test/v1").unwrap();
        let f = &g.message("S").unwrap().fields[0];
        assert_eq!(f.flags & flag::NULLABLE_VALUE, flag::NULLABLE_VALUE);
        let files = crate::apigen::emit::generate(&m);
        assert!(files.iter().any(|f| {
            f.contents
                .contains("pub data: Option<BTreeMap<String, Option<Vec<u8>>>>,")
        }));
        for bad in [
            map_field("bytes", true, false), // slice value without nullable_value
            map_field("bytes", false, true), // non-nullable map
            map_field("str", true, true),    // nullable_value on a string value
            map_field("str", false, false),  // non-nullable map
            IrField {
                nullable: true,
                ..field("A", "a", 1)
            }, // nullable string
        ] {
            let r = lower_msgs(vec![msg("S", vec![bad])]);
            assert!(matches!(r, Err(ApigenError::Ir(_))), "{r:?}");
        }
        let list = IrField {
            ty: ty("map_list", "str", ""),
            ..map_field("str", true, true)
        };
        assert!(lower_msgs(vec![msg("S", vec![list])]).is_ok());
    }

    #[test]
    fn gate_conditions_are_validated() {
        assert!(check_gate("").is_ok());
        assert!(check_gate("PodLevelResources,!PodLevelResourcesFixDefaulting").is_ok());
        for bad in ["podLevel", "A,,B", "A,!A", "!", "A B", "A,"] {
            assert!(check_gate(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn emitted_comments_and_version_are_escaped() {
        let (mut ir, manifest) = ir(vec![msg("M", vec![field("A", "a", 1)])]);
        ir.index.kubernetes = "v1\"\n pub fn injected() {}".into();
        ir.groups[0].go_package = "example.com/x\npub fn injected2() {}".into();
        let m = lower(&ir, &manifest).unwrap();
        for f in crate::apigen::emit::generate(&m) {
            for line in f.contents.lines() {
                assert!(
                    !line.trim_start().starts_with("pub fn injected"),
                    "{}: injected line {line:?}",
                    f.path
                );
            }
            if f.path.ends_with("mod.rs") {
                assert!(
                    f.contents.contains(
                        r#"pub const KUBERNETES_VERSION: &str = "v1\"\n pub fn injected() {}";"#
                    ),
                    "{}",
                    f.contents
                );
            }
        }
        assert_eq!(crate::apigen::emit::cm("a\nb\r\tc"), "a\\nb\\r\\tc");
    }

    #[test]
    fn zero_field_group_omits_kind_and_shape_imports() {
        let m = lower_msgs(vec![msg("Empty", Vec::new())]).unwrap();
        let files = crate::apigen::emit::generate(&m);
        let g = files
            .iter()
            .find(|f| f.path.ends_with("test_v1.rs"))
            .unwrap();
        let imports: String = g
            .contents
            .lines()
            .skip_while(|l| !l.starts_with("use "))
            .take_while(|l| !l.is_empty())
            .collect();
        let names: Vec<&str> = imports
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
            .collect();
        assert!(!names.contains(&"Kind"), "{imports}");
        assert!(!names.contains(&"Shape"), "{imports}");
        assert!(names.contains(&"Message"), "{imports}");
        assert!(
            g.contents
                .contains("fn visit_field<V: FieldVisitor>(&self, _idx: u8, _v: &mut V)")
        );
    }

    #[test]
    fn kinds_sorted_by_plural_regardless_of_ir_order() {
        let obj = |name: &str| IrMsg {
            object: true,
            ..msg(name, vec![field("A", "a", 1)])
        };
        let kind = |k: &str, plural: &str| IrKind {
            kind: k.into(),
            msg: format!("test/v1.{k}"),
            list_kind: String::new(),
            list_msg: String::new(),
            plural: plural.into(),
            singular: k.to_lowercase(),
            namespaced: true,
            short_names: Vec::new(),
            categories: Vec::new(),
            subresources: Vec::new(),
        };
        let (mut ir, manifest) = ir(vec![obj("Zeta"), obj("Alpha")]);
        ir.groups[0].kinds = vec![kind("Zeta", "zetas"), kind("Alpha", "alphas")];
        let m = lower(&ir, &manifest).unwrap();
        let g = m.group("test/v1").unwrap();
        let plurals: Vec<&str> = g.kinds.iter().map(|k| g.name(k.plural)).collect();
        assert_eq!(plurals, ["alphas", "zetas"]);
        ir.groups[0].kinds = vec![kind("Zeta", "same"), kind("Alpha", "same")];
        assert!(lower(&ir, &manifest).is_err());
    }
}
