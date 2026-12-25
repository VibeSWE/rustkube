//! Schema-driven CEL type descriptors (`CelType`), OpenAPI v3 `DynDoc` converter,
//! and bridge trait [`CelSchemaView`] (keeping `rk-cel` free of `rk-schema`/`regex`).

use std::fmt;
use std::sync::{Arc, OnceLock};

use rk_dyndoc::{DynDoc, ValueRef};

use crate::error::{CelError, CelErrorKind, err_cold};

/// Sentinel representing an unbounded `maxLength` / `maxItems` / `maxProperties`.
pub const UNBOUNDED: u64 = u64::MAX;

#[cfg(test)]
thread_local! {
    /// Test-only probe: [`ObjectSchema`] property-table searches (`field` and
    /// `lookup_cel_field`) made on this thread.
    pub(crate) static FIELD_LOOKUPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Kubernetes `x-kubernetes-list-type` metadata used by CEL type/cost analysis.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum CelListType {
    /// Atomic list (default).
    #[default]
    Atomic,
    /// Set list (`x-kubernetes-list-type: set`).
    Set,
    /// Map list (`x-kubernetes-list-type: map`).
    Map,
}

/// Recognized OpenAPI string format hints that map to specialized CEL types.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum CelStringFormat {
    /// Plain string.
    #[default]
    None,
    /// Base64-encoded `bytes` (`format: byte`).
    Byte,
    /// RFC 3339 date-time (`format: date-time` -> `Timestamp`).
    DateTime,
    /// RFC 3339 date (`format: date` -> `Timestamp`).
    Date,
    /// Go/ISO duration (`format: duration` -> `Duration`).
    Duration,
}

/// Bitflag constants for [`ObjectSchema::flags`].
const OBJ_FLAG_PRESERVE_UNKNOWN: u8 = 1 << 0;
const OBJ_FLAG_EMBEDDED_RESOURCE: u8 = 1 << 1;
const OBJ_FLAG_NULLABLE: u8 = 1 << 2;
/// When set, indexing/selecting an absent key on this object returns an empty
/// map `{}` instead of a missing-key error (Kubernetes DRA `device.attributes`
/// / `device.capacity` domain lookup semantics).
const OBJ_FLAG_DEFAULT_EMPTY_MAP: u8 = 1 << 3;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct ListMapKeys(Vec<String>);

/// Descriptor for a CEL `list<T>` type carrying schema bounds for KEP-2876 cost analysis.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ListSchema {
    /// Element type.
    pub elem: CelType,
    /// `x-kubernetes-list-type` semantics.
    pub list_type: CelListType,
    /// Upper bound on items (`UNBOUNDED` if schema omits `maxItems`).
    pub max_items: u64,
    /// Optional `x-kubernetes-list-map-keys` for `CelListType::Map` (thin pointer keeps `<= 40 B`).
    map_keys: Option<Box<ListMapKeys>>,
}

const _: () = assert!(core::mem::size_of::<ListSchema>() <= 40);

impl ListSchema {
    /// Returns the `x-kubernetes-list-map-keys` slice (empty unless `list_type == Map`).
    #[must_use]
    pub fn map_keys(&self) -> &[String] {
        self.map_keys.as_deref().map_or(&[], |k| k.0.as_slice())
    }

    /// Attaches `x-kubernetes-list-map-keys` to this list schema.
    #[must_use]
    pub fn with_map_keys(mut self, keys: Vec<String>) -> Self {
        self.map_keys = if keys.is_empty() {
            None
        } else {
            Some(Box::new(ListMapKeys(keys)))
        };
        self
    }
}

/// Descriptor for a CEL `map<K, V>` type carrying schema bounds for KEP-2876 cost analysis.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MapSchema {
    /// Key type (typically `CelType::String`).
    pub key: CelType,
    /// Value type.
    pub value: CelType,
    /// Upper bound on map entries (`UNBOUNDED` if schema omits `maxProperties`).
    pub max_properties: u64,
}

const _: () = assert!(core::mem::size_of::<MapSchema>() <= 64);

#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
struct ObjectSchemaMeta {
    additional_properties: Option<CelType>,
    /// Sorted names of `required` properties without a server-side `default`.
    required_fields: Vec<String>,
    /// Sorted names of properties declared `nullable: true`.
    nullable_fields: Vec<String>,
    /// cel-go object type name, rendered only in type-check diagnostics
    /// ([`crate::diag`]); compilation and evaluation never read it.
    type_name: Option<String>,
    /// Declaration identity: two object types with the same name but a
    /// different identity are distinct types (upstream gives independently
    /// resolved declarations of one kind different random name suffixes).
    /// Never rendered; compilation and evaluation never read it.
    type_identity: u32,
}

/// Bytes of a declaration type name per work unit charged by
/// [`CelType::assign_type_identity`].
pub const TYPE_NAME_BYTES_PER_UNIT: usize = 16;

/// Descriptor for a typed Kubernetes OpenAPI v3 `object` schema.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct ObjectSchema {
    /// Sorted `(field_name, field_type)` pairs declared in `properties`.
    fields: Vec<(String, CelType)>,
    /// Optional cold metadata (`additionalProperties`, `required`, `nullable` fields).
    meta: Option<Box<ObjectSchemaMeta>>,
    /// Upper bound on properties (`UNBOUNDED` if schema omits `maxProperties`).
    max_properties: u64,
    /// Packed boolean flags (`preserve_unknown_fields`, `embedded_resource`, `nullable`).
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<ObjectSchema>() <= 48);

impl ObjectSchema {
    /// Creates an empty closed object schema.
    #[must_use]
    pub fn new() -> Self {
        Self {
            fields: Vec::new(),
            meta: None,
            max_properties: UNBOUNDED,
            flags: 0,
        }
    }

    fn meta_mut(&mut self) -> &mut ObjectSchemaMeta {
        self.meta
            .get_or_insert_with(|| Box::new(ObjectSchemaMeta::default()))
    }

    /// Declares or replaces a named property on this object schema.
    #[must_use]
    pub fn with_field(mut self, name: impl Into<String>, ty: CelType) -> Self {
        self.insert_field(name.into(), ty);
        self
    }

    /// Declares a required property (without default) on this object schema.
    #[must_use]
    pub fn with_required_field(mut self, name: impl Into<String>, ty: CelType) -> Self {
        let name = name.into();
        self.mark_field_required(name.clone());
        self.insert_field(name, ty);
        self
    }

    /// Declares a nullable property (`nullable: true`) on this object schema.
    #[must_use]
    pub fn with_nullable_field(mut self, name: impl Into<String>, ty: CelType) -> Self {
        let name = name.into();
        self.mark_field_nullable(name.clone());
        self.insert_field(name, ty);
        self
    }

    /// Marks a property name as required (without default) for minimum serialized size bounds.
    pub fn mark_field_required(&mut self, name: impl Into<String>) {
        let name = name.into();
        let req = &mut self.meta_mut().required_fields;
        if let Err(idx) = req.binary_search(&name) {
            req.insert(idx, name);
        }
    }

    /// Marks a property name as `nullable: true` (JSON `null` treated as absent for `has()`).
    pub fn mark_field_nullable(&mut self, name: impl Into<String>) {
        let name = name.into();
        let nul = &mut self.meta_mut().nullable_fields;
        if let Err(idx) = nul.binary_search(&name) {
            nul.insert(idx, name);
        }
    }

    /// Returns `true` if `name` is declared `required` without a server-side default.
    #[must_use]
    pub fn is_field_required(&self, name: &str) -> bool {
        self.meta.as_deref().is_some_and(|m| {
            m.required_fields
                .binary_search_by(|k| k.as_str().cmp(name))
                .is_ok()
        })
    }

    /// Returns `true` if `name` is declared `nullable: true` (or its object schema is nullable).
    #[must_use]
    pub fn is_field_nullable(&self, name: &str) -> bool {
        if self.is_listed_nullable(name) {
            return true;
        }
        matches!(self.field(name), Some(CelType::Object(o)) if o.is_nullable())
    }

    /// [`Self::is_field_nullable`] for a declared property whose type `ty` the caller already
    /// resolved through [`Self::field`] / `lookup_cel_field` (property names are unique, so
    /// that is the entry `field(name)` would find again): skips the repeated table search.
    #[inline]
    pub(crate) fn is_declared_field_nullable(&self, name: &str, ty: &CelType) -> bool {
        self.is_listed_nullable(name) || matches!(ty, CelType::Object(o) if o.is_nullable())
    }

    /// `true` if `name` is in the sorted `nullable: true` property list.
    #[inline]
    fn is_listed_nullable(&self, name: &str) -> bool {
        self.meta.as_deref().is_some_and(|m| {
            m.nullable_fields
                .binary_search_by(|k| k.as_str().cmp(name))
                .is_ok()
        })
    }

    /// Inserts or replaces a named property in sorted order.
    pub fn insert_field(&mut self, name: String, ty: CelType) {
        match self.fields.binary_search_by(|(k, _)| k.cmp(&name)) {
            Ok(idx) => {
                if let Some(slot) = self.fields.get_mut(idx) {
                    slot.1 = ty;
                }
            }
            Err(idx) => self.fields.insert(idx, (name, ty)),
        }
    }

    /// Sets `x-kubernetes-preserve-unknown-fields`.
    #[must_use]
    pub fn with_preserve_unknown_fields(mut self, preserve: bool) -> Self {
        if preserve {
            self.flags |= OBJ_FLAG_PRESERVE_UNKNOWN;
        } else {
            self.flags &= !OBJ_FLAG_PRESERVE_UNKNOWN;
        }
        self
    }

    /// Sets `x-kubernetes-embedded-resource`.
    #[must_use]
    pub fn with_embedded_resource(mut self, embedded: bool) -> Self {
        if embedded {
            self.flags |= OBJ_FLAG_EMBEDDED_RESOURCE;
        } else {
            self.flags &= !OBJ_FLAG_EMBEDDED_RESOURCE;
        }
        self
    }

    /// Sets `nullable`.
    #[must_use]
    pub fn with_nullable(mut self, nullable: bool) -> Self {
        if nullable {
            self.flags |= OBJ_FLAG_NULLABLE;
        } else {
            self.flags &= !OBJ_FLAG_NULLABLE;
        }
        self
    }

    /// When enabled, looking up an absent key on this object returns an empty
    /// map `{}` (Kubernetes DRA domain-map semantics for `device.attributes`
    /// and `device.capacity`). As upstream, this applies to field selection,
    /// indexing, optional selection and the `has(m.key)` presence test (which
    /// is therefore always `true`); `key in m` still tests real membership.
    #[must_use]
    pub fn with_default_empty_map(mut self, enabled: bool) -> Self {
        if enabled {
            self.flags |= OBJ_FLAG_DEFAULT_EMPTY_MAP;
        } else {
            self.flags &= !OBJ_FLAG_DEFAULT_EMPTY_MAP;
        }
        self
    }

    /// Sets typed `additionalProperties`.
    #[must_use]
    pub fn with_additional_properties(mut self, val_ty: CelType) -> Self {
        self.meta_mut().additional_properties = Some(val_ty);
        self
    }

    /// Sets `maxProperties` upper bound for static cost estimation.
    #[must_use]
    pub const fn with_max_properties(mut self, max: u64) -> Self {
        self.max_properties = max;
        self
    }

    /// Looks up a declared property type by raw OpenAPI field name.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&CelType> {
        #[cfg(test)]
        FIELD_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
        let idx = self
            .fields
            .binary_search_by(|(k, _)| k.as_str().cmp(name))
            .ok()?;
        self.fields.get(idx).map(|(_, ty)| ty)
    }

    /// Looks up a declared property by CEL identifier name (handling Kubernetes CEL escaping
    /// such as `x__dash__prop` -> `x-prop` and `__namespace__` -> `namespace`), returning
    /// `(raw_json_key, field_type)` with zero allocations on the common unescaped path.
    #[must_use]
    pub(crate) fn lookup_cel_field(&self, cel_name: &str) -> Option<(&str, &CelType)> {
        #[cfg(test)]
        FIELD_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
        if !cel_name.contains("__") {
            let idx = self
                .fields
                .binary_search_by(|(k, _)| k.as_str().cmp(cel_name))
                .ok()?;
            return self.fields.get(idx).map(|(k, ty)| (k.as_str(), ty));
        }
        if let Some(raw) = unescape_cel_ident(cel_name) {
            if let Ok(idx) = self
                .fields
                .binary_search_by(|(k, _)| k.as_str().cmp(raw.as_str()))
            {
                return self.fields.get(idx).map(|(k, ty)| (k.as_str(), ty));
            }
        }
        let idx = self
            .fields
            .binary_search_by(|(k, _)| k.as_str().cmp(cel_name))
            .ok()?;
        self.fields.get(idx).map(|(k, ty)| (k.as_str(), ty))
    }

    /// Returns the implicit Kubernetes embedded-resource field (`apiVersion`, `kind`, `metadata`)
    /// when `is_embedded_resource()` is true and the field is not already declared in `properties`.
    #[must_use]
    pub(crate) fn embedded_resource_field(cel_name: &str) -> Option<(&'static str, CelType)> {
        match cel_name {
            "apiVersion" => Some(("apiVersion", CelType::string())),
            "kind" => Some(("kind", CelType::string())),
            "metadata" => {
                Self::embedded_resource_field_ref("metadata").map(|ty| ("metadata", ty.clone()))
            }
            _ => None,
        }
    }

    /// Returns a `&'static CelType` for an implicit Kubernetes embedded-resource field
    /// (`apiVersion`, `kind`, `metadata: { name, generateName }`), initialized once with zero
    /// steady-state allocations.
    #[must_use]
    pub(crate) fn embedded_resource_field_ref(raw_name: &str) -> Option<&'static CelType> {
        static STRING_TY: CelType = CelType::string();
        static METADATA_TY: OnceLock<CelType> = OnceLock::new();
        match raw_name {
            "apiVersion" | "kind" => Some(&STRING_TY),
            "metadata" => Some(METADATA_TY.get_or_init(|| {
                CelType::object(
                    Self::new()
                        .with_field("name", CelType::string())
                        .with_field("generateName", CelType::string())
                        .with_preserve_unknown_fields(true),
                )
            })),
            _ => None,
        }
    }

    /// Resolves the child [`CelType`] for raw JSON property `raw_key`, including implicit
    /// embedded-resource fields (`apiVersion`, `kind`, `metadata`) and `additionalProperties`.
    #[must_use]
    pub(crate) fn child_field_type(&self, raw_key: &str) -> Option<&CelType> {
        if let Some(ft) = self.field(raw_key) {
            return Some(ft);
        }
        if self.is_embedded_resource() {
            if let Some(ft) = Self::embedded_resource_field_ref(raw_key) {
                return Some(ft);
            }
        }
        self.additional_properties()
    }

    /// Returns all declared properties in sorted key order.
    #[must_use]
    pub fn fields(&self) -> &[(String, CelType)] {
        &self.fields
    }

    /// Names this object type (cel-go's `DeclType` name, e.g.
    /// `kubernetes.AdmissionRequest`) for type-check diagnostics
    /// ([`crate::diag`]); compilation and evaluation ignore it.
    #[must_use]
    pub fn with_type_name(mut self, name: impl Into<String>) -> Self {
        self.meta_mut().type_name = Some(name.into());
        self
    }

    /// Sets the declaration identity (see [`CelType::assign_type_identity`]).
    #[must_use]
    fn with_type_identity(mut self, identity: u32) -> Self {
        if identity != 0 || self.meta.is_some() {
            self.meta_mut().type_identity = identity;
        }
        self
    }

    /// The type name set by [`Self::with_type_name`], if any.
    #[must_use]
    pub fn type_name(&self) -> Option<&str> {
        self.meta.as_deref().and_then(|m| m.type_name.as_deref())
    }

    /// Returns `additionalProperties` schema, if any.
    #[must_use]
    pub fn additional_properties(&self) -> Option<&CelType> {
        self.meta
            .as_deref()
            .and_then(|m| m.additional_properties.as_ref())
    }

    /// Returns `true` if unknown fields are preserved.
    #[must_use]
    pub const fn preserve_unknown_fields(&self) -> bool {
        (self.flags & OBJ_FLAG_PRESERVE_UNKNOWN) != 0
    }

    /// Returns `true` if this object is an embedded Kubernetes resource.
    #[must_use]
    pub const fn is_embedded_resource(&self) -> bool {
        (self.flags & OBJ_FLAG_EMBEDDED_RESOURCE) != 0
    }

    /// Returns `true` if `nullable: true`.
    #[must_use]
    pub const fn is_nullable(&self) -> bool {
        (self.flags & OBJ_FLAG_NULLABLE) != 0
    }

    /// Returns `true` if absent keys default to an empty map `{}`.
    #[must_use]
    pub const fn is_default_empty_map(&self) -> bool {
        (self.flags & OBJ_FLAG_DEFAULT_EMPTY_MAP) != 0
    }

    /// Returns the `maxProperties` bound (`None` when unbounded).
    #[must_use]
    pub const fn max_properties(&self) -> Option<u64> {
        if self.max_properties == UNBOUNDED {
            None
        } else {
            Some(self.max_properties)
        }
    }
}

/// Static CEL type tree representing Kubernetes OpenAPI v3 schemas and CEL built-in types.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum CelType {
    /// Dynamic / unconstrained type (`x-kubernetes-preserve-unknown-fields`, mixed collections).
    #[default]
    Dyn,
    /// `null_type`.
    Null,
    /// `bool`.
    Bool,
    /// Signed 64-bit integer (`int`).
    Int,
    /// Unsigned 64-bit integer (`uint`).
    Uint,
    /// IEEE-754 64-bit float (`double`).
    Double,
    /// UTF-8 string with optional `maxLength` bound (`UNBOUNDED` when unspecified).
    String {
        /// Maximum Unicode scalar length (`UNBOUNDED` if unspecified).
        max_length: u64,
    },
    /// Byte sequence with optional `maxLength` bound (`UNBOUNDED` when unspecified).
    Bytes {
        /// Maximum byte length (`UNBOUNDED` if unspecified).
        max_length: u64,
    },
    /// `google.protobuf.Duration` (`rk_api_meta::Duration`).
    Duration,
    /// `google.protobuf.Timestamp` (`rk_api_meta::Time`).
    Timestamp,
    /// Kubernetes `resource.Quantity` (`rk_api_meta::Quantity`).
    Quantity,
    /// Kubernetes CEL `Semver` (`semver(s)`; DRA `DeviceAttribute.version`).
    Semver,
    /// Kubernetes CEL `URL` object (`url(s)`).
    Url,
    /// Kubernetes CEL `IP` address (`ip(s)`).
    Ip,
    /// Kubernetes CEL `CIDR` network (`cidr(s)`).
    Cidr,
    /// Kubernetes CEL `Format` validator object (`format.dns1123Label()`, etc.).
    Format,
    /// CEL `type` meta-value (result of `type(x)`).
    Type,
    /// Kubernetes `x-kubernetes-int-or-string` union (`int | string`).
    IntOrString,
    /// CEL optional value (`optional_type(T)`).
    Optional(Box<CelType>),
    /// Typed list (`list<T>`).
    List(Box<ListSchema>),
    /// Typed map (`map<K, V>`).
    Map(Box<MapSchema>),
    /// Typed structural object with declared properties and open/closed
    /// semantics. Shared: cloning a type that holds an object (a variable's
    /// declaration copied into every node that reads it) never copies the
    /// object's field tree.
    Object(Arc<ObjectSchema>),
}

const _: () = assert!(core::mem::size_of::<CelType>() <= 24);

impl CelType {
    /// Unbounded `string` type.
    #[must_use]
    pub const fn string() -> Self {
        Self::String {
            max_length: UNBOUNDED,
        }
    }

    /// Bounded `string` type with `maxLength`.
    #[must_use]
    pub const fn string_bounded(max_length: u64) -> Self {
        Self::String { max_length }
    }

    /// Unbounded `bytes` type.
    #[must_use]
    pub const fn bytes() -> Self {
        Self::Bytes {
            max_length: UNBOUNDED,
        }
    }

    /// Bounded `bytes` type with `maxLength`.
    #[must_use]
    pub const fn bytes_bounded(max_length: u64) -> Self {
        Self::Bytes { max_length }
    }

    /// Unbounded `list<elem>` type.
    #[must_use]
    pub fn list(elem: Self) -> Self {
        Self::List(Box::new(ListSchema {
            elem,
            list_type: CelListType::Atomic,
            max_items: UNBOUNDED,
            map_keys: None,
        }))
    }

    /// Bounded `list<elem>` type with `maxItems`.
    #[must_use]
    pub fn list_bounded(elem: Self, max_items: u64) -> Self {
        Self::List(Box::new(ListSchema {
            elem,
            list_type: CelListType::Atomic,
            max_items,
            map_keys: None,
        }))
    }

    /// Bounded `list<elem>` with explicit `x-kubernetes-list-type`.
    #[must_use]
    pub fn list_with_type(elem: Self, list_type: CelListType, max_items: u64) -> Self {
        Self::List(Box::new(ListSchema {
            elem,
            list_type,
            max_items,
            map_keys: None,
        }))
    }

    /// Bounded `list<elem>` with `x-kubernetes-list-type: map` and `x-kubernetes-list-map-keys`.
    #[must_use]
    pub fn list_map(elem: Self, map_keys: Vec<String>, max_items: u64) -> Self {
        Self::List(Box::new(ListSchema {
            elem,
            list_type: CelListType::Map,
            max_items,
            map_keys: if map_keys.is_empty() {
                None
            } else {
                Some(Box::new(ListMapKeys(map_keys)))
            },
        }))
    }

    /// Unbounded `map<key, value>` type.
    #[must_use]
    pub fn map(key: Self, value: Self) -> Self {
        Self::Map(Box::new(MapSchema {
            key,
            value,
            max_properties: UNBOUNDED,
        }))
    }

    /// Bounded `map<key, value>` type with `maxProperties`.
    #[must_use]
    pub fn map_bounded(key: Self, value: Self, max_properties: u64) -> Self {
        Self::Map(Box::new(MapSchema {
            key,
            value,
            max_properties,
        }))
    }

    /// Wraps an [`ObjectSchema`] as a [`CelType`].
    #[must_use]
    pub fn object(schema: ObjectSchema) -> Self {
        Self::Object(Arc::new(schema))
    }

    /// Upstream `DeclType.MaybeAssignTypeName(name)`: every unnamed object
    /// type reached from `self` is named after its path from `name`
    /// (`<name>.<field>`, `<name>.@idx` for list elements, `<name>.@elem` for
    /// map values); a named object keeps its name and names its own children.
    /// Names only appear in type-check diagnostics ([`crate::diag`]).
    #[must_use]
    pub fn assign_type_names(self, name: &str) -> Self {
        let mut unbounded = u64::MAX;
        self.assign_type_identity(name, 0, &mut unbounded)
            .unwrap_or_default()
    }

    /// [`Self::assign_type_names`] that also marks every object type it names
    /// with `identity`, so that two declarations resolved independently from
    /// the same schema (upstream: a policy's `object` and its `params` of the
    /// same kind, named `<Kind><random>`) stay distinct types while their
    /// rendered names stay `<name>...`.
    ///
    /// Each name stored costs `len / TYPE_NAME_BYTES_PER_UNIT` units of
    /// `budget` before it is built, so the names of a deep schema (each
    /// `O(depth)` long) are bounded by the caller's work budget: `None` once
    /// it runs out (`budget` is then 0).
    #[must_use]
    pub fn assign_type_identity(self, name: &str, identity: u32, budget: &mut u64) -> Option<Self> {
        match self {
            Self::Object(obj) => {
                let mut obj = Arc::unwrap_or_clone(obj);
                let own = match obj.type_name() {
                    Some(own) => own.to_owned(),
                    None => {
                        let units = u64::try_from(name.len() / TYPE_NAME_BYTES_PER_UNIT)
                            .unwrap_or(u64::MAX);
                        let Some(rest) = budget.checked_sub(units) else {
                            *budget = 0;
                            return None;
                        };
                        *budget = rest;
                        name.to_owned()
                    }
                };
                let fields = core::mem::take(&mut obj.fields);
                let mut named = Vec::with_capacity(fields.len());
                // One path buffer reused for every child: `<own>.<child>`.
                let mut path = String::with_capacity(own.len() + 32);
                for (field, ty) in fields {
                    path.clear();
                    path.push_str(&own);
                    path.push('.');
                    match escape_cel_ident(&field) {
                        Some(escaped) => path.push_str(&escaped),
                        None => path.push_str(&field),
                    }
                    let ty = ty.assign_type_identity(&path, identity, budget)?;
                    named.push((field, ty));
                }
                obj.fields = named;
                Some(Self::Object(Arc::new(
                    obj.with_type_name(own).with_type_identity(identity),
                )))
            }
            Self::List(mut ls) => {
                ls.elem = core::mem::take(&mut ls.elem).assign_type_identity(
                    &format!("{name}.@idx"),
                    identity,
                    budget,
                )?;
                Some(Self::List(ls))
            }
            Self::Map(mut ms) => {
                ms.value = core::mem::take(&mut ms.value).assign_type_identity(
                    &format!("{name}.@elem"),
                    identity,
                    budget,
                )?;
                Some(Self::Map(ms))
            }
            other => Some(other),
        }
    }

    /// Wraps `inner` in `optional_type(inner)`.
    #[must_use]
    pub fn optional(inner: Self) -> Self {
        Self::Optional(Box::new(inner))
    }

    /// Returns `true` if this type is numeric (`Int`, `Uint`, `Double`, `Dyn`, or `IntOrString`).
    #[must_use]
    pub const fn is_numeric_or_dyn(&self) -> bool {
        matches!(
            self,
            Self::Int | Self::Uint | Self::Double | Self::Dyn | Self::IntOrString
        )
    }

    /// Returns `true` if `self` can accept a value of type `other` in CEL type checking.
    #[must_use]
    pub fn is_assignable_from(&self, other: &Self) -> bool {
        if matches!(self, Self::Dyn) || matches!(other, Self::Dyn) {
            return true;
        }
        match (self, other) {
            (Self::String { .. }, Self::String { .. })
            | (Self::Bytes { .. }, Self::Bytes { .. })
            | (Self::IntOrString, Self::Int | Self::String { .. } | Self::IntOrString)
            | (Self::Int | Self::String { .. }, Self::IntOrString)
            | (Self::Object(_), Self::Map(_))
            | (Self::Map(_), Self::Object(_)) => true,
            (Self::Optional(a), Self::Optional(b)) => a.is_assignable_from(b),
            (Self::List(a), Self::List(b)) => a.elem.is_assignable_from(&b.elem),
            (Self::Map(a), Self::Map(b)) => {
                a.key.is_assignable_from(&b.key) && a.value.is_assignable_from(&b.value)
            }
            _ => self == other,
        }
    }

    /// Deterministic 64-bit FNV-1a structural type fingerprint for `Arc<CompiledProgram>` deduplication.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        let mut h = FnvHasher::new();
        self.hash_into(&mut h);
        h.finish()
    }

    fn hash_into(&self, h: &mut FnvHasher) {
        match self {
            Self::Dyn => h.byte(0),
            Self::Null => h.byte(1),
            Self::Bool => h.byte(2),
            Self::Int => h.byte(3),
            Self::Uint => h.byte(4),
            Self::Double => h.byte(5),
            Self::String { max_length } => {
                h.byte(6);
                h.u64(*max_length);
            }
            Self::Bytes { max_length } => {
                h.byte(7);
                h.u64(*max_length);
            }
            Self::Duration => h.byte(8),
            Self::Timestamp => h.byte(9),
            Self::Quantity => h.byte(10),
            Self::Semver => h.byte(30),
            Self::Url => h.byte(11),
            Self::Ip => h.byte(12),
            Self::Cidr => h.byte(13),
            Self::Format => h.byte(14),
            Self::Type => h.byte(15),
            Self::IntOrString => h.byte(16),
            Self::Optional(inner) => {
                h.byte(17);
                inner.hash_into(h);
            }
            Self::List(ls) => {
                h.byte(18);
                h.u64(ls.max_items);
                h.byte(ls.list_type as u8);
                h.u64(ls.map_keys().len() as u64);
                for k in ls.map_keys() {
                    h.str(k);
                }
                ls.elem.hash_into(h);
            }
            Self::Map(ms) => {
                h.byte(19);
                h.u64(ms.max_properties);
                ms.key.hash_into(h);
                ms.value.hash_into(h);
            }
            Self::Object(obj) => {
                h.byte(20);
                h.byte(obj.flags);
                h.u64(obj.max_properties);
                h.u64(obj.fields.len() as u64);
                for (name, ty) in &obj.fields {
                    h.str(name);
                    ty.hash_into(h);
                }
                if let Some(meta) = &obj.meta {
                    if let Some(ap) = &meta.additional_properties {
                        h.byte(1);
                        ap.hash_into(h);
                    } else {
                        h.byte(0);
                    }
                    h.u64(meta.required_fields.len() as u64);
                    for req in &meta.required_fields {
                        h.str(req);
                    }
                    h.u64(meta.nullable_fields.len() as u64);
                    for nul in &meta.nullable_fields {
                        h.str(nul);
                    }
                } else {
                    h.byte(0);
                    h.u64(0);
                    h.u64(0);
                }
            }
        }
    }

    /// Builds a [`CelType`] directly from a Kubernetes OpenAPI v3 JSON schema string.
    pub fn from_openapi_json(json: &str) -> Result<Self, CelError> {
        let doc = DynDoc::parse_str(json).map_err(|_err| {
            err_cold(CelErrorKind::InvalidArgument, "invalid OpenAPI schema JSON")
        })?;
        Self::from_openapi_dyndoc(&doc)
    }

    /// Builds a [`CelType`] directly from a parsed OpenAPI v3 JSON schema [`DynDoc`].
    pub fn from_openapi_dyndoc(doc: &DynDoc) -> Result<Self, CelError> {
        openapi_value_to_cel_type(doc.root_ref(), 0)
    }
}

impl fmt::Display for CelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dyn => f.write_str("dyn"),
            Self::Null => f.write_str("null_type"),
            Self::Bool => f.write_str("bool"),
            Self::Int => f.write_str("int"),
            Self::Uint => f.write_str("uint"),
            Self::Double => f.write_str("double"),
            Self::String { .. } => f.write_str("string"),
            Self::Bytes { .. } => f.write_str("bytes"),
            Self::Duration => f.write_str("google.protobuf.Duration"),
            Self::Timestamp => f.write_str("google.protobuf.Timestamp"),
            Self::Quantity => f.write_str("kubernetes.Quantity"),
            Self::Semver => f.write_str("kubernetes.Semver"),
            Self::Url => f.write_str("kubernetes.URL"),
            Self::Ip => f.write_str("kubernetes.IP"),
            Self::Cidr => f.write_str("kubernetes.CIDR"),
            Self::Format => f.write_str("kubernetes.Format"),
            Self::Type => f.write_str("type"),
            Self::IntOrString => f.write_str("int-or-string"),
            Self::Optional(inner) => write!(f, "optional_type({inner})"),
            Self::List(ls) => write!(f, "list({})", ls.elem),
            Self::Map(ms) => write!(f, "map({}, {})", ms.key, ms.value),
            Self::Object(_) => f.write_str("object"),
        }
    }
}

/// Bridge trait implemented by external schema IRs (such as `rk-schema::CompiledSchema`)
/// to project a schema node into a [`CelType`] without pulling `rk-schema` or `regex`
/// into `rk-cel`'s normal dependency graph.
pub trait CelSchemaView {
    /// Converts this schema view into a [`CelType`].
    fn to_cel_type(&self) -> CelType;
}

impl CelSchemaView for CelType {
    fn to_cel_type(&self) -> CelType {
        self.clone()
    }
}

const MAX_SCHEMA_CONVERT_DEPTH: usize = 64;

fn openapi_value_to_cel_type(val: ValueRef<'_>, depth: usize) -> Result<CelType, CelError> {
    if depth > MAX_SCHEMA_CONVERT_DEPTH {
        return Err(err_cold(
            CelErrorKind::DepthLimitExceeded,
            "OpenAPI schema nesting depth exceeded",
        ));
    }
    if val
        .field("x-kubernetes-int-or-string")
        .and_then(ValueRef::as_bool)
        == Some(true)
    {
        return Ok(CelType::IntOrString);
    }

    let preserve_unknown = val
        .field("x-kubernetes-preserve-unknown-fields")
        .and_then(ValueRef::as_bool)
        == Some(true);
    let embedded = val
        .field("x-kubernetes-embedded-resource")
        .and_then(ValueRef::as_bool)
        == Some(true);
    let nullable = val.field("nullable").and_then(ValueRef::as_bool) == Some(true);

    let schema_type = val.field("type").and_then(ValueRef::as_str);
    match schema_type {
        Some("boolean") => Ok(CelType::Bool),
        Some("integer") => Ok(CelType::Int),
        Some("number") => Ok(CelType::Double),
        Some("string") => {
            let max_len = val
                .field("maxLength")
                .and_then(ValueRef::as_u64)
                .unwrap_or(UNBOUNDED);
            match val.field("format").and_then(ValueRef::as_str) {
                Some("byte") => Ok(CelType::Bytes {
                    max_length: max_len,
                }),
                Some("date-time" | "date") => Ok(CelType::Timestamp),
                Some("duration") => Ok(CelType::Duration),
                _ => Ok(CelType::String {
                    max_length: if max_len == UNBOUNDED {
                        longest_enum_value(val)
                    } else {
                        max_len
                    },
                }),
            }
        }
        Some("array") => {
            let max_items = val
                .field("maxItems")
                .and_then(ValueRef::as_u64)
                .unwrap_or(UNBOUNDED);
            let list_type = match val
                .field("x-kubernetes-list-type")
                .and_then(ValueRef::as_str)
            {
                Some("set") => CelListType::Set,
                Some("map") => CelListType::Map,
                _ => CelListType::Atomic,
            };
            let elem = match val.field("items") {
                Some(items) => openapi_value_to_cel_type(items, depth + 1)?,
                None => CelType::Dyn,
            };
            if list_type == CelListType::Map {
                let mut map_keys = Vec::new();
                if let Some(mk) = val.field("x-kubernetes-list-map-keys") {
                    for item in mk.array_iter() {
                        if let Some(s) = item.as_str() {
                            push_owned_str(&mut map_keys, s);
                        }
                    }
                }
                Ok(CelType::list_map(elem, map_keys, max_items))
            } else {
                Ok(CelType::list_with_type(elem, list_type, max_items))
            }
        }
        Some("object") => {
            openapi_object_to_cel_type(val, preserve_unknown, embedded, nullable, depth)
        }
        None if preserve_unknown || embedded => {
            openapi_object_to_cel_type(val, preserve_unknown, embedded, nullable, depth)
        }
        _ => Ok(CelType::Dyn),
    }
}

/// The length of the longest `enum` value, or [`UNBOUNDED`] without an `enum`.
fn longest_enum_value(val: ValueRef<'_>) -> u64 {
    val.field("enum")
        .into_iter()
        .flat_map(ValueRef::array_iter)
        .filter_map(ValueRef::as_str)
        .map(|s| s.chars().count() as u64)
        .max()
        .unwrap_or(UNBOUNDED)
}

fn openapi_object_to_cel_type(
    val: ValueRef<'_>,
    preserve_unknown: bool,
    embedded: bool,
    nullable: bool,
    depth: usize,
) -> Result<CelType, CelError> {
    let max_props = val
        .field("maxProperties")
        .and_then(ValueRef::as_u64)
        .unwrap_or(UNBOUNDED);
    let has_props = val.field("properties").is_some_and(|p| !p.is_empty());
    let add_props = val.field("additionalProperties");

    // Pure map schema: `type: object` with `additionalProperties: { ... }` and no `properties`.
    if !has_props && !preserve_unknown && !embedded {
        if let Some(ap) = add_props {
            if ap.as_bool().is_none() {
                let val_ty = openapi_value_to_cel_type(ap, depth + 1)?;
                return Ok(CelType::map_bounded(CelType::string(), val_ty, max_props));
            }
        }
    }

    let mut obj = ObjectSchema::new()
        .with_preserve_unknown_fields(preserve_unknown)
        .with_embedded_resource(embedded)
        .with_nullable(nullable)
        .with_max_properties(max_props);

    let mut required_names: Vec<&str> = Vec::new();
    if let Some(req_arr) = val.field("required") {
        for item in req_arr.array_iter() {
            if let Some(name) = item.as_str() {
                required_names.push(name);
            }
        }
    }

    if let Some(props) = val.field("properties") {
        for (k, v) in props.object_entries() {
            let ft = openapi_value_to_cel_type(v, depth + 1)?;
            if v.field("nullable").and_then(ValueRef::as_bool) == Some(true) {
                obj.mark_field_nullable(k);
            }
            if required_names.contains(&k) && v.field("default").is_none() {
                obj.mark_field_required(k);
            }
            insert_owned_field(&mut obj, k, ft);
        }
    }
    if let Some(ap) = add_props {
        if ap.as_bool() == Some(true) {
            obj = obj.with_additional_properties(CelType::Dyn);
        } else if ap.as_bool().is_none() {
            let val_ty = openapi_value_to_cel_type(ap, depth + 1)?;
            obj = obj.with_additional_properties(val_ty);
        }
    }
    Ok(CelType::object(obj))
}

fn insert_owned_field(obj: &mut ObjectSchema, k: &str, ft: CelType) {
    obj.insert_field(k.to_owned(), ft);
}

fn push_owned_str(out: &mut Vec<String>, s: &str) {
    out.push(s.to_owned());
}

/// Returns `true` if `ident` is a CEL reserved keyword per Kubernetes `pkg/cel/escaping.go`.
fn is_cel_reserved_symbol(ident: &str) -> bool {
    matches!(
        ident,
        "true"
            | "false"
            | "null"
            | "in"
            | "as"
            | "break"
            | "const"
            | "continue"
            | "else"
            | "for"
            | "function"
            | "if"
            | "import"
            | "let"
            | "loop"
            | "package"
            | "namespace"
            | "return"
            | "var"
            | "void"
            | "while"
    )
}

/// Escapes an OpenAPI property name into a valid CEL identifier matching upstream
/// `k8s.io/apiserver/pkg/cel.Escape`.
///
/// Escaping rules:
/// * Reserved CEL keywords -> `__{keyword}__`
/// * `__` -> `__underscores__`
/// * `.` -> `__dot__`
/// * `-` -> `__dash__`
/// * `/` -> `__slash__`
#[must_use]
pub fn escape_cel_ident(ident: &str) -> Option<String> {
    let bytes = ident.as_bytes();
    let first = *bytes.first()?;
    if first.is_ascii_digit() {
        return None;
    }
    if is_cel_reserved_symbol(ident) {
        return Some(format!("__{ident}__"));
    }
    let mut out = String::with_capacity(ident.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                out.push(char::from(b));
                i += 1;
            }
            b'_' => {
                if bytes.get(i + 1) == Some(&b'_') {
                    out.push_str("__underscores__");
                    i += 2;
                } else {
                    out.push('_');
                    i += 1;
                }
            }
            b'.' => {
                out.push_str("__dot__");
                i += 1;
            }
            b'-' => {
                out.push_str("__dash__");
                i += 1;
            }
            b'/' => {
                out.push_str("__slash__");
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Unescapes a CEL identifier produced by [`escape_cel_ident`] back to its OpenAPI property
/// name, matching upstream `k8s.io/apiserver/pkg/cel.Unescape`.
#[must_use]
pub fn unescape_cel_ident(escaped: &str) -> Option<String> {
    if !escaped.contains("__") {
        return Some(escaped.to_owned());
    }
    let bytes = escaped.as_bytes();
    let mut out = String::with_capacity(escaped.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'_') && bytes.get(i + 1) == Some(&b'_') {
            let content_start = i + 2;
            let mut j = content_start;
            while let Some(&b) = bytes.get(j) {
                if b == b'_' {
                    break;
                }
                j += 1;
            }
            if j > content_start && bytes.get(j) == Some(&b'_') && bytes.get(j + 1) == Some(&b'_') {
                let contents = escaped.get(content_start..j)?;
                let token_end = j + 2;
                match contents {
                    "underscores" => out.push_str("__"),
                    "dot" => out.push('.'),
                    "dash" => out.push('-'),
                    "slash" => out.push('/'),
                    kw if is_cel_reserved_symbol(kw) => {
                        if i != 0 || token_end != bytes.len() {
                            return None;
                        }
                        out.push_str(kw);
                    }
                    _ => return None,
                }
                i = token_end;
                continue;
            }
        }
        let rest = escaped.get(i..)?;
        let ch = rest.chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

/// Deterministic 64-bit FNV-1a hasher (zero SipHash dependency, stable across runs).
pub(crate) struct FnvHasher(u64);

impl FnvHasher {
    pub(crate) const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    pub(crate) fn byte(&mut self, b: u8) {
        self.0 ^= u64::from(b);
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
    }

    pub(crate) fn u64(&mut self, v: u64) {
        for b in v.to_le_bytes() {
            self.byte(b);
        }
    }

    pub(crate) fn str(&mut self, s: &str) {
        self.u64(s.len() as u64);
        for b in s.bytes() {
            self.byte(b);
        }
    }

    pub(crate) const fn finish(self) -> u64 {
        self.0
    }
}
