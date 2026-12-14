//! Structural OpenAPI v3 schema compiler producing an immutable, `Send + Sync`
//! flat [`SchemaNode`] arena IR (`CompiledSchema`).

use regex::Regex;
use rk_dyndoc::DynDoc;

use crate::error::{SchemaError, SchemaErrorKind, schema_err};
use crate::jsonpath::{CompiledPrinterColumn, CompiledScalePaths};
use crate::props::{
    AdditionalProperties, JsonSchemaProps, ListType, MapType, PrinterColumnSpec,
    ScaleSubresourceSpec, ValidationRule,
};

/// Compact 4-byte index into [`CompiledSchema`]'s node arena.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SchemaNodeId(pub(crate) u32);

impl SchemaNodeId {
    /// Returns the raw 0-based arena index.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }

    #[inline]
    pub(crate) const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Contiguous slice range inside one of [`CompiledSchema`]'s flat tables.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct SchemaSpan {
    pub(crate) start: u32,
    pub(crate) len: u32,
}

impl SchemaSpan {
    pub(crate) const EMPTY: Self = Self { start: 0, len: 0 };
}

/// OpenAPI v3 primitive/container type.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SchemaType {
    /// JSON object (`"object"`).
    Object,
    /// JSON array (`"array"`).
    Array,
    /// JSON string (`"string"`).
    String,
    /// JSON integer (`"integer"`).
    Integer,
    /// JSON number (`"number"`).
    Number,
    /// JSON boolean (`"boolean"`).
    Boolean,
}

impl SchemaType {
    /// Parses an OpenAPI v3 `type` string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "object" => Some(Self::Object),
            "array" => Some(Self::Array),
            "string" => Some(Self::String),
            "integer" => Some(Self::Integer),
            "number" => Some(Self::Number),
            "boolean" => Some(Self::Boolean),
            _ => None,
        }
    }

    /// Returns the canonical OpenAPI v3 `type` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Array => "array",
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
        }
    }

    /// Returns `true` if this is a scalar OpenAPI type (valid for `x-kubernetes-list-map-keys`).
    #[must_use]
    pub const fn is_scalar(self) -> bool {
        matches!(
            self,
            Self::String | Self::Integer | Self::Number | Self::Boolean
        )
    }
}

/// Recognized OpenAPI v3 `format` values in `rk-schema`.
///
/// Aligns with upstream Kubernetes `apiextensions-apiserver` `supportedFormats`:
/// string formats (`byte`, `date`, `date-time`, `uuid`, `ipv4`, `ipv6`, `cidr`, `uri`,
/// `email`, `duration`, `password`) are validated when applicable, while numeric formats
/// (`int32`, `int64`, `float`, `double`) are stripped/informational per upstream CRD admission.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FormatKind {
    /// 32-bit signed integer hint (`int32`; informational per upstream CRD validation).
    Int32,
    /// 64-bit signed integer hint (`int64`; informational per upstream CRD validation).
    Int64,
    /// 32-bit IEEE-754 float hint (`float`; informational per upstream CRD validation).
    Float,
    /// 64-bit IEEE-754 float hint (`double`; informational per upstream CRD validation).
    Double,
    /// Standard RFC 4648 base64-encoded bytes (`byte`).
    Byte,
    /// RFC 3339 full-date `YYYY-MM-DD` (`date`).
    Date,
    /// RFC 3339 date-time, any case (`date-time`, strfmt `IsDateTime`).
    DateTime,
    /// Informational password hint (`password`).
    Password,
    /// RFC 4122 UUID (`uuid`).
    Uuid,
    /// IPv4 address (`ipv4`).
    Ipv4,
    /// IPv6 address (`ipv6`).
    Ipv6,
    /// IPv4 or IPv6 CIDR block (`cidr`).
    Cidr,
    /// MAC address (`mac`, Go `net.ParseMAC`).
    Mac,
    /// RFC 3986 URI (`uri`).
    Uri,
    /// Email address (`email`).
    Email,
    /// Go `time.ParseDuration` or the strfmt unit fallback (`duration`).
    Duration,
    /// 24 hex digits (`bsonobjectid`).
    BsonObjectId,
    /// RFC 1034 host name (`hostname`).
    Hostname,
    /// Version-3 UUID (`uuid3`).
    Uuid3,
    /// Version-4 UUID (`uuid4`).
    Uuid4,
    /// Version-5 UUID (`uuid5`).
    Uuid5,
    /// ISBN-10 or ISBN-13 (`isbn`).
    Isbn,
    /// ISBN-10 (`isbn10`).
    Isbn10,
    /// ISBN-13 (`isbn13`).
    Isbn13,
    /// Card number with a Luhn checksum (`creditcard`).
    CreditCard,
    /// US social security number (`ssn`).
    Ssn,
    /// `#RGB` / `#RRGGBB` (`hexcolor`).
    HexColor,
    /// `rgb(r, g, b)` (`rgbcolor`).
    RgbColor,
    /// RFC 1123 label (`k8s-short-name`).
    K8sShortName,
    /// RFC 1123 subdomain (`k8s-long-name`).
    K8sLongName,
    /// Unknown/custom format (accepted per OpenAPI v3 spec).
    Other,
}

impl FormatKind {
    /// Parses an OpenAPI v3 `format` string.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "int32" => Self::Int32,
            "int64" => Self::Int64,
            "float" => Self::Float,
            "double" => Self::Double,
            "byte" => Self::Byte,
            "date" => Self::Date,
            "date-time" | "datetime" => Self::DateTime,
            "password" => Self::Password,
            "uuid" => Self::Uuid,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "cidr" => Self::Cidr,
            "mac" => Self::Mac,
            "uri" => Self::Uri,
            "email" => Self::Email,
            "duration" => Self::Duration,
            "bsonobjectid" => Self::BsonObjectId,
            "hostname" => Self::Hostname,
            "uuid3" => Self::Uuid3,
            "uuid4" => Self::Uuid4,
            "uuid5" => Self::Uuid5,
            "isbn" => Self::Isbn,
            "isbn10" => Self::Isbn10,
            "isbn13" => Self::Isbn13,
            "creditcard" => Self::CreditCard,
            "ssn" => Self::Ssn,
            "hexcolor" => Self::HexColor,
            "rgbcolor" => Self::RgbColor,
            "k8s-short-name" => Self::K8sShortName,
            "k8s-long-name" => Self::K8sLongName,
            _ => Self::Other,
        }
    }
}

/// Compiled `additionalProperties` mode.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum AdditionalPropsCompiled {
    None,
    Forbidden,
    AllowedAny,
    Schema(SchemaNodeId),
}

/// Packed node flags (avoids multiple unpacked booleans).
pub(crate) const FLAG_NULLABLE: u16 = 1 << 0;
pub(crate) const FLAG_PRESERVE_UNKNOWN: u16 = 1 << 1;
pub(crate) const FLAG_EMBEDDED_RESOURCE: u16 = 1 << 2;
pub(crate) const FLAG_INT_OR_STRING: u16 = 1 << 3;
pub(crate) const FLAG_UNIQUE_ITEMS: u16 = 1 << 4;
pub(crate) const FLAG_VALUE_VALIDATION_ONLY: u16 = 1 << 5;

/// Cold side-table record for numeric range/divisibility constraints.
#[derive(Copy, Clone, Debug)]
pub(crate) struct NumericBounds {
    pub(crate) minimum: Option<f64>,
    pub(crate) maximum: Option<f64>,
    pub(crate) exclusive_minimum: bool,
    pub(crate) exclusive_maximum: bool,
    pub(crate) multiple_of: Option<f64>,
}

/// Cold side-table record for string/array/object cardinality constraints.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct LengthBounds {
    pub(crate) min_length: Option<u64>,
    pub(crate) max_length: Option<u64>,
    pub(crate) min_items: Option<u64>,
    pub(crate) max_items: Option<u64>,
    pub(crate) min_properties: Option<u64>,
    pub(crate) max_properties: Option<u64>,
}

/// Sorted property entry inside [`CompiledSchema::properties`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct SchemaProp {
    pub(crate) name_idx: u32,
    pub(crate) node: SchemaNodeId,
}

/// Single flat IR node inside [`CompiledSchema`].
#[derive(Copy, Clone, Debug)]
pub struct SchemaNode {
    pub(crate) schema_type: Option<SchemaType>,
    pub(crate) format: Option<FormatKind>,
    pub(crate) flags: u16,
    pub(crate) list_type: Option<ListType>,
    pub(crate) map_type: Option<MapType>,
    pub(crate) props: SchemaSpan,
    pub(crate) required: SchemaSpan,
    pub(crate) additional_props: AdditionalPropsCompiled,
    pub(crate) items: Option<SchemaNodeId>,
    pub(crate) default_idx: Option<u32>,
    pub(crate) enum_span: SchemaSpan,
    pub(crate) pattern_idx: Option<u32>,
    pub(crate) numeric_idx: Option<u32>,
    pub(crate) length_idx: Option<u32>,
    pub(crate) list_map_keys: SchemaSpan,
    pub(crate) all_of: SchemaSpan,
    pub(crate) any_of: SchemaSpan,
    pub(crate) one_of: SchemaSpan,
    pub(crate) not: Option<SchemaNodeId>,
    pub(crate) validations: SchemaSpan,
}

impl SchemaNode {
    /// Returns the declared OpenAPI [`SchemaType`], if any.
    #[must_use]
    pub const fn schema_type(&self) -> Option<SchemaType> {
        self.schema_type
    }

    /// Returns the declared OpenAPI [`FormatKind`], if any.
    #[must_use]
    pub const fn format(&self) -> Option<FormatKind> {
        self.format
    }

    /// Returns `true` if `nullable: true`.
    #[must_use]
    pub const fn is_nullable(&self) -> bool {
        (self.flags & FLAG_NULLABLE) != 0
    }

    /// Returns `true` if `x-kubernetes-preserve-unknown-fields: true`.
    #[must_use]
    pub const fn preserve_unknown_fields(&self) -> bool {
        (self.flags & FLAG_PRESERVE_UNKNOWN) != 0
    }

    /// Returns `true` if `x-kubernetes-embedded-resource: true`.
    #[must_use]
    pub const fn is_embedded_resource(&self) -> bool {
        (self.flags & FLAG_EMBEDDED_RESOURCE) != 0
    }

    /// Returns `true` if `x-kubernetes-int-or-string: true`.
    #[must_use]
    pub const fn is_int_or_string(&self) -> bool {
        (self.flags & FLAG_INT_OR_STRING) != 0
    }

    /// Returns `true` if `uniqueItems: true`.
    #[must_use]
    pub const fn unique_items(&self) -> bool {
        (self.flags & FLAG_UNIQUE_ITEMS) != 0
    }

    /// Returns `x-kubernetes-list-type`, if specified.
    #[must_use]
    pub const fn list_type(&self) -> Option<ListType> {
        self.list_type
    }

    /// Returns `x-kubernetes-map-type`, if specified.
    #[must_use]
    pub const fn map_type(&self) -> Option<MapType> {
        self.map_type
    }
}

/// Options controlling [`CompiledSchema::compile_with_options`].
#[derive(Clone, Debug)]
pub struct CompileOptions {
    /// Enforce root-level Kubernetes CRD structural rules (`type: object`, root `metadata` rules).
    pub crd_root: bool,
    /// Which structural rule set applies: [`SchemaAdmission::Strict`] for a schema
    /// being admitted, [`SchemaAdmission::Stored`] for one already persisted.
    pub admission: SchemaAdmission,
    /// Optional CRD `subresources.scale` paths to pre-compile.
    pub scale: Option<ScaleSubresourceSpec>,
    /// Optional CRD `additionalPrinterColumns` to pre-compile.
    pub printer_columns: Vec<PrinterColumnSpec>,
    /// Upstream `requirePrunedDefaults`: refuse a validated default that
    /// pruning would change. An update lifts it when the old object already
    /// carries such a default (`validation.go:1781-1797`).
    pub require_pruned_defaults: bool,
}

/// Structural-rule ratcheting (F-320), like upstream's exemption of unchanged
/// schemas: a stricter rule never hides a schema that is already persisted.
///
/// The rules on `x-kubernetes-int-or-string` are upstream v1.37.3's
/// (`validateStructuralInvariants` / `validateExtensions`). Compared with
/// RustKube rc16 they ADMIT `type` / `properties` / `items` next to
/// int-or-string (external-snapshotter's VolumeSnapshot `restoreSize`), the
/// `[{type: integer}, {type: string}]` pair without int-or-string, and an
/// `allOf[0]` pair wrapper with sibling value validations. Upgrade/rollback
/// boundary: CRDs using these newly admitted forms are not served by older
/// RustKube releases (they drop such a CRD on load); downgrading below rc17 is
/// unsupported for them.
///
/// They also REFUSE four forms rc16 admitted. [`Self::Strict`] refuses them;
/// [`Self::Stored`] keeps admitting them so an upgraded store keeps serving:
/// 1. the pair with its arms reversed (`[{type: string}, {type: integer}]`);
/// 2. `title` / `description` on a pair arm;
/// 3. a pure pair wrapper in `allOf[i > 0]` (all three under an int-or-string
///    node, as rc16 required);
/// 4. untyped int-or-string with `x-kubernetes-preserve-unknown-fields: true`.
///
/// [`Self::Stored`] also keeps rc16's acceptance of `title`, `description`,
/// `x-kubernetes-validations` and `properties.metadata` inside ordinary
/// `allOf` / `anyOf` / `oneOf` / `not` branches, which upstream
/// (`validateNestedValueValidation`, `AllowNestedXValidations=false` for CRDs)
/// and [`Self::Strict`] refuse. Value validation is identical in both modes,
/// and the schema itself is never rewritten.
///
/// The exceptions cover only shapes rc16 or upstream could persist. The
/// canonical `allOf[0]` pair wrapper is an rc16 shape only when pure (docs
/// allowed) and a current shape only without docs, rules or
/// `properties.metadata`. A wrapper with `x-kubernetes-validations` (or docs
/// beside other validations) is neither, so it is refused in both modes, and
/// such a CRD is not served. Any other non-pure wrapper is a current shape
/// only, so [`Self::Stored`] checks its whole nested subtree as
/// [`Self::Strict`] does (a rule one `allOf` deeper is refused too). Operator note: a CEL rule inside any junctor
/// branch is never evaluated. Move it to the field's own
/// `x-kubernetes-validations` (where `self` is the field's value, an integer
/// or a string for int-or-string) and remove it from the branch.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum SchemaAdmission {
    /// A CRD create, or an update that changes this version's schema.
    #[default]
    Strict,
    /// An API update leaving this version's schema unchanged: the legacy
    /// shapes above stay admitted, but its defaults are validated as on
    /// create (F-320 audit2 R5-3: upstream's CRD strategy runs
    /// `ValidateDefaults` on every structural version of an update,
    /// unchanged ones too; only the per-expression CEL cost is skipped for
    /// them, `validation.go:221-249,958-969`).
    Unchanged,
    /// A persisted schema being served or migrated: load, refresh, watch and
    /// both migration directions. The legacy shapes are admitted and the
    /// defaults are not validated (upstream never validates a stored CRD it
    /// loads), so a default a later release reads differently (an integer
    /// above `i64::MAX`, now the `float64` upstream decodes, R4-1) never
    /// withdraws a served CRD; a custom resource that gets such a default is
    /// refused by value validation, as upstream refuses it. Every default is
    /// still served pruned ([`CompiledSchema::prune_defaults`], R5-2).
    Stored,
}

impl SchemaAdmission {
    /// Whether rc16's legacy structural shapes are admitted.
    #[must_use]
    pub const fn legacy_shapes(self) -> bool {
        !matches!(self, Self::Strict)
    }

    /// Whether `default` values are validated against their schema.
    #[must_use]
    pub const fn validates_defaults(self) -> bool {
        !matches!(self, Self::Stored)
    }
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            crd_root: true,
            admission: SchemaAdmission::Strict,
            scale: None,
            printer_columns: Vec::new(),
            require_pruned_defaults: true,
        }
    }
}

/// Immutable, `Send + Sync` compiled OpenAPI v3 structural schema IR.
///
/// Built once at CRD admission time and stored behind `Arc` / `ArcSwap` so per-request
/// decode+prune, defaulting, JSONPath extraction, and validation incur zero schema
/// re-parsing or regex compilation.
#[derive(Clone, Debug)]
pub struct CompiledSchema {
    pub(crate) nodes: Vec<SchemaNode>,
    pub(crate) properties: Vec<SchemaProp>,
    pub(crate) strings: Vec<String>,
    pub(crate) required_keys: Vec<u32>,
    pub(crate) list_map_key_ids: Vec<u32>,
    pub(crate) regexes: Vec<Regex>,
    pub(crate) regex_sources: Vec<String>,
    pub(crate) defaults: Vec<DynDoc>,
    pub(crate) enum_values: Vec<DynDoc>,
    pub(crate) numeric_bounds: Vec<NumericBounds>,
    pub(crate) length_bounds: Vec<LengthBounds>,
    pub(crate) combinator_children: Vec<SchemaNodeId>,
    pub(crate) validation_rules: Vec<ValidationRule>,
    pub(crate) root: SchemaNodeId,
    pub(crate) crd_root: bool,
    pub(crate) scale_paths: Option<CompiledScalePaths>,
    pub(crate) printer_columns: Vec<CompiledPrinterColumn>,
}

// Compile-time thread-safety guard (`ArcSwap<TypeRegistry>` requires `Send + Sync`).
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledSchema>();
};

impl CompiledSchema {
    /// Compiles an OpenAPI v3 structural schema with default Kubernetes CRD root options.
    pub fn compile(props: &JsonSchemaProps) -> Result<Self, SchemaError> {
        Self::compile_with_options(props, &CompileOptions::default())
    }

    /// Parses JSON bytes into [`JsonSchemaProps`] and compiles it with default options.
    pub fn from_json(bytes: &[u8]) -> Result<Self, SchemaError> {
        let props = JsonSchemaProps::from_json(bytes)?;
        Self::compile(&props)
    }

    /// Parses a JSON string into [`JsonSchemaProps`] and compiles it with default options.
    pub fn from_json_str(json: &str) -> Result<Self, SchemaError> {
        Self::from_json(json.as_bytes())
    }

    /// Compiles an OpenAPI v3 structural schema with explicit [`CompileOptions`].
    pub fn compile_with_options(
        props: &JsonSchemaProps,
        options: &CompileOptions,
    ) -> Result<Self, SchemaError> {
        let scale_paths = options
            .scale
            .as_ref()
            .map(CompiledScalePaths::compile)
            .transpose()?;
        let mut printer_columns = Vec::with_capacity(options.printer_columns.len());
        for col in &options.printer_columns {
            printer_columns.push(CompiledPrinterColumn::compile(col)?);
        }

        let mut builder = Compiler {
            schema: Self {
                nodes: Vec::new(),
                properties: Vec::new(),
                strings: Vec::new(),
                required_keys: Vec::new(),
                list_map_key_ids: Vec::new(),
                regexes: Vec::new(),
                regex_sources: Vec::new(),
                defaults: Vec::new(),
                enum_values: Vec::new(),
                numeric_bounds: Vec::new(),
                length_bounds: Vec::new(),
                combinator_children: Vec::new(),
                validation_rules: Vec::new(),
                root: SchemaNodeId(0),
                crd_root: options.crd_root,
                scale_paths,
                printer_columns,
            },
            default_checks: Vec::new(),
            stored: options.admission.legacy_shapes(),
        };

        let root = builder.compile_node(
            props,
            "",
            NodeContext {
                is_root: options.crd_root,
                in_value_validation: false,
                int_or_string_pattern_branch: false,
                allow_int_or_string_any_of: false,
                depth: 0,
            },
        )?;
        builder.schema.root = root;

        // Validate every schema `default` against its own compiled subtree after arena assembly
        // (on API admission only: see [`SchemaAdmission::Stored`]).
        let checks = std::mem::take(&mut builder.default_checks);
        let validate = options.admission.validates_defaults();
        for (node_id, default_idx, path) in checks.into_iter().filter(|_| validate) {
            builder.schema.validate_compiled_default(
                node_id,
                default_idx,
                &path,
                options.require_pruned_defaults,
            )?;
        }

        Ok(builder.schema)
    }

    /// Returns the root [`SchemaNodeId`].
    #[must_use]
    pub const fn root(&self) -> SchemaNodeId {
        self.root
    }

    /// Returns the number of compiled [`SchemaNode`]s in the arena.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the compiled [`SchemaNode`] for `id`, if valid.
    #[must_use]
    pub fn node(&self, id: SchemaNodeId) -> Option<&SchemaNode> {
        self.nodes.get(id.as_usize())
    }

    /// Returns pre-compiled `subresources.scale` paths, if configured.
    #[must_use]
    pub fn scale_paths(&self) -> Option<&CompiledScalePaths> {
        self.scale_paths.as_ref()
    }

    /// Returns pre-compiled `additionalPrinterColumns`.
    #[must_use]
    pub fn printer_columns(&self) -> &[CompiledPrinterColumn] {
        &self.printer_columns
    }

    /// Returns `x-kubernetes-validations` metadata attached to `id`.
    #[must_use]
    pub fn validation_rules(&self, id: SchemaNodeId) -> &[ValidationRule] {
        let Some(node) = self.node(id) else {
            return &[];
        };
        let start = node.validations.start as usize;
        let end = start.saturating_add(node.validations.len as usize);
        self.validation_rules.get(start..end).unwrap_or(&[])
    }

    /// Looks up a declared property by name on `node_id` using binary search / linear scan.
    #[must_use]
    pub fn property(&self, node_id: SchemaNodeId, name: &str) -> Option<SchemaNodeId> {
        let node = self.node(node_id)?;
        let props = self.prop_slice(node.props);
        if props.len() <= 16 {
            for &p in props {
                if self.str_by_idx(p.name_idx) == name {
                    return Some(p.node);
                }
            }
            None
        } else {
            let idx = props
                .binary_search_by(|p| self.str_by_idx(p.name_idx).cmp(name))
                .ok()?;
            props.get(idx).map(|p| p.node)
        }
    }

    pub(crate) fn prop_slice(&self, span: SchemaSpan) -> &[SchemaProp] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.properties.get(start..end).unwrap_or(&[])
    }

    pub(crate) fn required_slice(&self, span: SchemaSpan) -> &[u32] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.required_keys.get(start..end).unwrap_or(&[])
    }

    pub(crate) fn list_map_key_slice(&self, span: SchemaSpan) -> &[u32] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.list_map_key_ids.get(start..end).unwrap_or(&[])
    }

    pub(crate) fn enum_slice(&self, span: SchemaSpan) -> &[DynDoc] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.enum_values.get(start..end).unwrap_or(&[])
    }

    pub(crate) fn child_slice(&self, span: SchemaSpan) -> &[SchemaNodeId] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.combinator_children.get(start..end).unwrap_or(&[])
    }

    pub(crate) fn str_by_idx(&self, idx: u32) -> &str {
        self.strings.get(idx as usize).map_or("", String::as_str)
    }

    fn validate_compiled_default(
        &self,
        node_id: SchemaNodeId,
        default_idx: u32,
        path: &str,
        require_pruned: bool,
    ) -> Result<(), SchemaError> {
        let Some(default_doc) = self.defaults.get(default_idx as usize) else {
            return Ok(());
        };
        // Enforce upstream `requirePrunedDefaults` (`defaulting/validation.go`):
        // reject any schema default containing unknown fields that Pass 1 would prune.
        let pruned = self.prune_doc_at(node_id, false, default_doc)?;
        if require_pruned && !pruned.subtree_eq(pruned.root(), default_doc, default_doc.root()) {
            return Err(schema_err(
                SchemaErrorKind::InvalidDefault,
                format_child_path(path, "default"),
                "default value contains unknown fields that would be pruned",
            ));
        }
        // Apply nested structural defaults (without pruning non-nullable nulls) to a
        // working copy before validating against the compiled subtree.
        let mut working = default_doc.clone();
        let working_root = working.root();
        crate::defaulting::apply_defaults_at(self, node_id, &mut working, working_root, false)?;
        let errs = crate::validate::validate_at(self, node_id, &working, working.root());
        if !errs.is_empty() {
            let summary = errs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(schema_err(
                SchemaErrorKind::InvalidDefault,
                format_child_path(path, "default"),
                format!("default value does not satisfy schema: {summary}"),
            ));
        }
        Ok(())
    }
}

const MAX_SCHEMA_DEPTH: usize = 128;

#[derive(Copy, Clone)]
struct NodeContext {
    is_root: bool,
    in_value_validation: bool,
    int_or_string_pattern_branch: bool,
    allow_int_or_string_any_of: bool,
    depth: usize,
}

struct Compiler {
    schema: CompiledSchema,
    default_checks: Vec<(SchemaNodeId, u32, String)>,
    /// [`SchemaAdmission::Stored`]: keep rc16's legacy acceptance.
    stored: bool,
}

impl Compiler {
    fn compile_node(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
        ctx: NodeContext,
    ) -> Result<SchemaNodeId, SchemaError> {
        if ctx.depth > MAX_SCHEMA_DEPTH {
            return Err(schema_err(
                SchemaErrorKind::DepthLimitExceeded,
                path,
                format!("schema nesting depth exceeds maximum {MAX_SCHEMA_DEPTH}"),
            ));
        }
        let schema_type = parse_and_validate_type(props, path, ctx)?;
        validate_structural_rules(props, schema_type, path, ctx, self.stored)?;

        // Structural completeness (`schema/complete.go`): any `properties` / `items`
        // referenced inside combinators must also be declared outside the combinator.
        if !ctx.in_value_validation {
            validate_node_combinators_complete(props, path, ctx.depth)?;
        }

        // Reserve node slot first so child spans append cleanly.
        let node_id = self.push_placeholder_node(path)?;

        let format = props.format.as_deref().map(FormatKind::parse);
        let flags = build_flags(props, ctx);

        let compiled_props = self.compile_properties(props, path, ctx)?;
        let required = self.compile_string_list(&props.required, path, |s| &mut s.required_keys)?;
        let additional_props = self.compile_additional_props(props, path, ctx)?;
        let items = match &props.items {
            Some(item_schema) => Some(self.compile_node(
                item_schema,
                &format_child_path(path, "items"),
                NodeContext {
                    is_root: false,
                    in_value_validation: ctx.in_value_validation,
                    int_or_string_pattern_branch: false,
                    allow_int_or_string_any_of: false,
                    depth: ctx.depth + 1,
                },
            )?),
            None => None,
        };

        let default_idx = self.compile_default(props, node_id, path)?;
        let enum_span = self.compile_enums(&props.enum_values, path)?;
        let pattern_idx = self.compile_pattern(props.pattern.as_deref(), path)?;
        let numeric_idx = self.compile_numeric_bounds(props, path)?;
        let length_idx = self.compile_length_bounds(props, path)?;
        let list_map_keys =
            self.compile_string_list(&props.x_kubernetes_list_map_keys, path, |s| {
                &mut s.list_map_key_ids
            })?;

        let (all_of, any_of, one_of, not) = self.compile_node_combinators(props, path, ctx)?;

        let validations = self.compile_validations(&props.x_kubernetes_validations, path)?;

        if let Some(slot) = self.schema.nodes.get_mut(node_id.as_usize()) {
            *slot = SchemaNode {
                schema_type,
                format,
                flags,
                list_type: props.x_kubernetes_list_type,
                map_type: props.x_kubernetes_map_type,
                props: compiled_props,
                required,
                additional_props,
                items,
                default_idx,
                enum_span,
                pattern_idx,
                numeric_idx,
                length_idx,
                list_map_keys,
                all_of,
                any_of,
                one_of,
                not,
                validations,
            };
        }

        Ok(node_id)
    }

    fn push_placeholder_node(&mut self, path: &str) -> Result<SchemaNodeId, SchemaError> {
        let idx = u32::try_from(self.schema.nodes.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "nodes table > u32")
        })?;
        self.schema.nodes.push(SchemaNode {
            schema_type: None,
            format: None,
            flags: 0,
            list_type: None,
            map_type: None,
            props: SchemaSpan::EMPTY,
            required: SchemaSpan::EMPTY,
            additional_props: AdditionalPropsCompiled::None,
            items: None,
            default_idx: None,
            enum_span: SchemaSpan::EMPTY,
            pattern_idx: None,
            numeric_idx: None,
            length_idx: None,
            list_map_keys: SchemaSpan::EMPTY,
            all_of: SchemaSpan::EMPTY,
            any_of: SchemaSpan::EMPTY,
            one_of: SchemaSpan::EMPTY,
            not: None,
            validations: SchemaSpan::EMPTY,
        });
        Ok(SchemaNodeId(idx))
    }

    fn intern_string(&mut self, s: &str, path: &str) -> Result<u32, SchemaError> {
        let idx = u32::try_from(self.schema.strings.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "strings table > u32")
        })?;
        self.schema.strings.push(s.to_owned());
        Ok(idx)
    }

    fn compile_properties(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
        ctx: NodeContext,
    ) -> Result<SchemaSpan, SchemaError> {
        if props.properties.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        // `BTreeMap` already iterates keys in sorted order, so binary search works directly.
        let mut entries: Vec<SchemaProp> = Vec::with_capacity(props.properties.len());
        for (name, child_props) in &props.properties {
            let child_path = format_child_path(&format_child_path(path, "properties"), name);
            if ctx.is_root && name == "metadata" {
                validate_root_metadata_schema(child_props, &child_path)?;
            }
            let child_node = self.compile_node(
                child_props,
                &child_path,
                NodeContext {
                    is_root: false,
                    in_value_validation: ctx.in_value_validation,
                    int_or_string_pattern_branch: false,
                    allow_int_or_string_any_of: false,
                    depth: ctx.depth + 1,
                },
            )?;
            let name_idx = self.intern_string(name, &child_path)?;
            entries.push(SchemaProp {
                name_idx,
                node: child_node,
            });
        }
        let start = u32::try_from(self.schema.properties.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "props table > u32")
        })?;
        let len = u32::try_from(entries.len())
            .map_err(|_err| schema_err(SchemaErrorKind::ArenaOverflow, path, "props len > u32"))?;
        self.schema.properties.extend(entries);
        Ok(SchemaSpan { start, len })
    }

    fn compile_additional_props(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
        ctx: NodeContext,
    ) -> Result<AdditionalPropsCompiled, SchemaError> {
        match &props.additional_properties {
            None => Ok(AdditionalPropsCompiled::None),
            Some(AdditionalProperties::Allowed(false)) => Ok(AdditionalPropsCompiled::Forbidden),
            Some(AdditionalProperties::Allowed(true)) => Ok(AdditionalPropsCompiled::AllowedAny),
            Some(AdditionalProperties::Schema(sub)) => {
                let p = format_child_path(path, "additionalProperties");
                let child = self.compile_node(
                    sub,
                    &p,
                    NodeContext {
                        is_root: false,
                        in_value_validation: ctx.in_value_validation,
                        int_or_string_pattern_branch: false,
                        allow_int_or_string_any_of: false,
                        depth: ctx.depth + 1,
                    },
                )?;
                Ok(AdditionalPropsCompiled::Schema(child))
            }
        }
    }

    fn compile_string_list(
        &mut self,
        items: &[String],
        path: &str,
        table: impl Fn(&mut CompiledSchema) -> &mut Vec<u32>,
    ) -> Result<SchemaSpan, SchemaError> {
        if items.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        let mut ids = Vec::with_capacity(items.len());
        for s in items {
            ids.push(self.intern_string(s, path)?);
        }
        let target = table(&mut self.schema);
        let start = u32::try_from(target.len())
            .map_err(|_err| schema_err(SchemaErrorKind::ArenaOverflow, path, "key list > u32"))?;
        let len = u32::try_from(ids.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "key list len > u32")
        })?;
        target.extend(ids);
        Ok(SchemaSpan { start, len })
    }

    fn compile_enums(&mut self, enums: &[DynDoc], path: &str) -> Result<SchemaSpan, SchemaError> {
        if enums.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        let start = u32::try_from(self.schema.enum_values.len())
            .map_err(|_err| schema_err(SchemaErrorKind::ArenaOverflow, path, "enum table > u32"))?;
        let len = u32::try_from(enums.len())
            .map_err(|_err| schema_err(SchemaErrorKind::ArenaOverflow, path, "enum len > u32"))?;
        self.schema.enum_values.extend(enums.iter().cloned());
        Ok(SchemaSpan { start, len })
    }

    fn compile_pattern(
        &mut self,
        pattern: Option<&str>,
        path: &str,
    ) -> Result<Option<u32>, SchemaError> {
        let Some(pat) = pattern else {
            return Ok(None);
        };
        let compiled = Regex::new(pat).map_err(|e| {
            schema_err(
                SchemaErrorKind::InvalidRegex,
                format_child_path(path, "pattern"),
                format!("invalid regular expression {pat:?}: {e}"),
            )
        })?;
        let idx = u32::try_from(self.schema.regexes.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "regex table > u32")
        })?;
        self.schema.regexes.push(compiled);
        self.schema.regex_sources.push(pat.to_owned());
        Ok(Some(idx))
    }

    fn compile_numeric_bounds(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
    ) -> Result<Option<u32>, SchemaError> {
        if props.minimum.is_none() && props.maximum.is_none() && props.multiple_of.is_none() {
            return Ok(None);
        }
        if let Some(min) = props.minimum {
            if !min.is_finite() {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    format_child_path(path, "minimum"),
                    "minimum must be finite",
                ));
            }
        }
        if let Some(max) = props.maximum {
            if !max.is_finite() {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    format_child_path(path, "maximum"),
                    "maximum must be finite",
                ));
            }
        }
        if let (Some(min), Some(max)) = (props.minimum, props.maximum) {
            if min > max {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    path,
                    format!("minimum ({min}) exceeds maximum ({max})"),
                ));
            }
        }
        if let Some(m) = props.multiple_of {
            if !m.is_finite() || m <= 0.0 {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    format_child_path(path, "multipleOf"),
                    "multipleOf must be finite and strictly positive",
                ));
            }
        }
        let idx = u32::try_from(self.schema.numeric_bounds.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "numeric table > u32")
        })?;
        self.schema.numeric_bounds.push(NumericBounds {
            minimum: props.minimum,
            maximum: props.maximum,
            exclusive_minimum: props.exclusive_minimum,
            exclusive_maximum: props.exclusive_maximum,
            multiple_of: props.multiple_of,
        });
        Ok(Some(idx))
    }

    fn compile_length_bounds(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
    ) -> Result<Option<u32>, SchemaError> {
        if props.min_length.is_none()
            && props.max_length.is_none()
            && props.min_items.is_none()
            && props.max_items.is_none()
            && props.min_properties.is_none()
            && props.max_properties.is_none()
        {
            return Ok(None);
        }
        if let (Some(lo), Some(hi)) = (props.min_length, props.max_length) {
            if lo > hi {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    path,
                    format!("minLength ({lo}) exceeds maxLength ({hi})"),
                ));
            }
        }
        if let (Some(lo), Some(hi)) = (props.min_items, props.max_items) {
            if lo > hi {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    path,
                    format!("minItems ({lo}) exceeds maxItems ({hi})"),
                ));
            }
        }
        if let (Some(lo), Some(hi)) = (props.min_properties, props.max_properties) {
            if lo > hi {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    path,
                    format!("minProperties ({lo}) exceeds maxProperties ({hi})"),
                ));
            }
        }
        let idx = u32::try_from(self.schema.length_bounds.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "length table > u32")
        })?;
        self.schema.length_bounds.push(LengthBounds {
            min_length: props.min_length,
            max_length: props.max_length,
            min_items: props.min_items,
            max_items: props.max_items,
            min_properties: props.min_properties,
            max_properties: props.max_properties,
        });
        Ok(Some(idx))
    }

    fn compile_default(
        &mut self,
        props: &JsonSchemaProps,
        node_id: SchemaNodeId,
        path: &str,
    ) -> Result<Option<u32>, SchemaError> {
        let Some(def) = effective_default(&props.default) else {
            return Ok(None);
        };
        let idx = u32::try_from(self.schema.defaults.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "defaults table > u32")
        })?;
        self.schema.defaults.push(def.clone());
        self.default_checks.push((node_id, idx, path.to_owned()));
        Ok(Some(idx))
    }

    fn compile_node_combinators(
        &mut self,
        props: &JsonSchemaProps,
        path: &str,
        ctx: NodeContext,
    ) -> Result<(SchemaSpan, SchemaSpan, SchemaSpan, Option<SchemaNodeId>), SchemaError> {
        // Upstream `validateStructuralInvariants` (`schema/validation.go`) skips
        // the two int-or-string `anyOf` patterns on every structural node, with or
        // without `x-kubernetes-int-or-string` and `type`: a direct `anyOf:
        // [{type: integer}, {type: string}]`, and the same `anyOf` inside the
        // FIRST `allOf` entry (which may carry further value validations).
        let structural = !ctx.in_value_validation;
        let skip_first_all_of_any_of = structural
            && props
                .all_of
                .first()
                .is_some_and(|first| is_int_or_string_any_of_pattern(&first.any_of));
        // Stored schemas also keep rc16's wider pair (legacy forms 1-3 of
        // [`SchemaAdmission`]): either arm order, docs on the arms, and a pure
        // wrapper at any `allOf` index, all under an int-or-string node.
        let legacy_parent = self.stored && structural && props.x_kubernetes_int_or_string;
        let all_of = self.compile_all_of(
            &props.all_of,
            path,
            skip_first_all_of_any_of,
            legacy_parent,
            ctx.depth,
        )?;
        let skip_any_of = ((structural || ctx.allow_int_or_string_any_of)
            && is_int_or_string_any_of_pattern(&props.any_of))
            || ((legacy_parent || (self.stored && ctx.allow_int_or_string_any_of))
                && is_rc16_int_or_string_pair(&props.any_of));
        let any_of =
            self.compile_combinator(&props.any_of, "anyOf", path, skip_any_of, ctx.depth)?;
        let one_of = self.compile_combinator(&props.one_of, "oneOf", path, false, ctx.depth)?;
        let not = match &props.not {
            Some(sub) => Some(self.compile_node(
                sub,
                &format_child_path(path, "not"),
                NodeContext {
                    is_root: false,
                    in_value_validation: true,
                    int_or_string_pattern_branch: false,
                    allow_int_or_string_any_of: false,
                    depth: ctx.depth + 1,
                },
            )?),
            None => None,
        };
        Ok((all_of, any_of, one_of, not))
    }

    fn compile_all_of(
        &mut self,
        subs: &[JsonSchemaProps],
        path: &str,
        skip_first_any_of: bool,
        legacy_parent: bool,
        depth: usize,
    ) -> Result<SchemaSpan, SchemaError> {
        if subs.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        let mut ids = Vec::with_capacity(subs.len());
        let base = format_child_path(path, "allOf");
        for (i, sub) in subs.iter().enumerate() {
            let p = format!("{base}[{i}]");
            if self.stored
                && skip_first_any_of
                && i == 0
                && !is_rc16_pair_wrapper(sub)
                && (sub.title.is_some()
                    || sub.description.is_some()
                    || !sub.x_kubernetes_validations.is_empty()
                    || sub.properties.contains_key("metadata"))
            {
                // Neither an rc16 shape nor a current one (see [`SchemaAdmission`]).
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    &p,
                    "the int-or-string allOf[0] pair wrapper must not carry x-kubernetes-validations, \
                     title, description or properties.metadata (a rule there is never evaluated; \
                     move it to the field's own x-kubernetes-validations)",
                ));
            }
            let allow_ios_any_of =
                (skip_first_any_of && i == 0) || (legacy_parent && is_rc16_pair_wrapper(sub));
            // A canonical wrapper that is not rc16's pure shape is a current
            // shape only (rc16 never admitted one with siblings), so its whole
            // subtree follows the current restrictions even when Stored.
            let current_only = skip_first_any_of && i == 0 && !is_rc16_pair_wrapper(sub);
            let stored = self.stored;
            self.stored = stored && !current_only;
            let id = self.compile_node(
                sub,
                &p,
                NodeContext {
                    is_root: false,
                    in_value_validation: true,
                    int_or_string_pattern_branch: false,
                    allow_int_or_string_any_of: allow_ios_any_of,
                    depth: depth + 1,
                },
            );
            self.stored = stored;
            ids.push(id?);
        }
        let start = u32::try_from(self.schema.combinator_children.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "combinators > u32")
        })?;
        let len = u32::try_from(ids.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "combinator len > u32")
        })?;
        self.schema.combinator_children.extend(ids);
        Ok(SchemaSpan { start, len })
    }

    fn compile_combinator(
        &mut self,
        subs: &[JsonSchemaProps],
        name: &str,
        path: &str,
        int_or_string_pattern_branch: bool,
        depth: usize,
    ) -> Result<SchemaSpan, SchemaError> {
        if subs.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        let mut ids = Vec::with_capacity(subs.len());
        let base = format_child_path(path, name);
        for (i, sub) in subs.iter().enumerate() {
            let p = format!("{base}[{i}]");
            ids.push(self.compile_node(
                sub,
                &p,
                NodeContext {
                    is_root: false,
                    in_value_validation: true,
                    int_or_string_pattern_branch,
                    allow_int_or_string_any_of: false,
                    depth: depth + 1,
                },
            )?);
        }
        let start = u32::try_from(self.schema.combinator_children.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "combinators > u32")
        })?;
        let len = u32::try_from(ids.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "combinator len > u32")
        })?;
        self.schema.combinator_children.extend(ids);
        Ok(SchemaSpan { start, len })
    }

    fn compile_validations(
        &mut self,
        rules: &[ValidationRule],
        path: &str,
    ) -> Result<SchemaSpan, SchemaError> {
        if rules.is_empty() {
            return Ok(SchemaSpan::EMPTY);
        }
        let start = u32::try_from(self.schema.validation_rules.len()).map_err(|_err| {
            schema_err(SchemaErrorKind::ArenaOverflow, path, "validations > u32")
        })?;
        let len = u32::try_from(rules.len()).map_err(|_err| {
            schema_err(
                SchemaErrorKind::ArenaOverflow,
                path,
                "validations len > u32",
            )
        })?;
        self.schema.validation_rules.extend(rules.iter().cloned());
        Ok(SchemaSpan { start, len })
    }
}

fn build_flags(props: &JsonSchemaProps, ctx: NodeContext) -> u16 {
    let mut flags = 0u16;
    if props.nullable {
        flags |= FLAG_NULLABLE;
    }
    if props.x_kubernetes_preserve_unknown_fields == Some(true) {
        flags |= FLAG_PRESERVE_UNKNOWN;
    }
    if props.x_kubernetes_embedded_resource {
        flags |= FLAG_EMBEDDED_RESOURCE;
    }
    if props.x_kubernetes_int_or_string {
        flags |= FLAG_INT_OR_STRING;
    }
    if props.unique_items {
        flags |= FLAG_UNIQUE_ITEMS;
    }
    if ctx.in_value_validation {
        flags |= FLAG_VALUE_VALIDATION_ONLY;
    }
    flags
}

fn effective_default(default: &Option<DynDoc>) -> Option<&DynDoc> {
    default.as_ref().filter(|d| !d.root_ref().is_null())
}

/// `props` is `{type: <expected>}` and nothing else, except `title` /
/// `description` when `docs_ok`. Upstream compares a pair arm with
/// `reflect.DeepEqual` against `intOrStringAnyOf`, so for it any other keyword,
/// docs included, breaks the pattern (`docs_ok = false`).
fn is_pure_type_only(props: &JsonSchemaProps, expected: &str, docs_ok: bool) -> bool {
    if props.schema_type.as_deref() != Some(expected) {
        return false;
    }
    let mut rest = props.clone();
    rest.schema_type = None;
    strip_ignorable(&mut rest, docs_ok);
    rest == JsonSchemaProps::default()
}

/// Clears what an exact-shape comparison ignores: a `null` default, and the
/// docs when `docs_ok`.
fn strip_ignorable(props: &mut JsonSchemaProps, docs_ok: bool) {
    if effective_default(&props.default).is_none() {
        props.default = None;
    }
    if docs_ok {
        props.title = None;
        props.description = None;
    }
}

/// rc16's pair (legacy forms 1-2 of [`SchemaAdmission`]): either arm order,
/// `title` / `description` allowed on the arms.
fn is_rc16_int_or_string_pair(any_of: &[JsonSchemaProps]) -> bool {
    let [a, b] = any_of else {
        return false;
    };
    (is_pure_type_only(a, "integer", true) && is_pure_type_only(b, "string", true))
        || (is_pure_type_only(a, "string", true) && is_pure_type_only(b, "integer", true))
}

/// rc16's `allOf` wrapper (legacy form 3): only an rc16 pair, plus docs.
fn is_rc16_pair_wrapper(sub: &JsonSchemaProps) -> bool {
    if !is_rc16_int_or_string_pair(&sub.any_of) {
        return false;
    }
    let mut rest = sub.clone();
    rest.any_of.clear();
    strip_ignorable(&mut rest, true);
    rest == JsonSchemaProps::default()
}

/// Upstream `intOrStringAnyOf`: exactly `[{type: integer}, {type: string}]`,
/// in that order (`isIntOrStringAnyOfPattern` / `isIntOrStringAllOfPattern`).
fn is_int_or_string_any_of_pattern(any_of: &[JsonSchemaProps]) -> bool {
    let [a, b] = any_of else {
        return false;
    };
    is_pure_type_only(a, "integer", false) && is_pure_type_only(b, "string", false)
}

fn validate_node_combinators_complete(
    outer: &JsonSchemaProps,
    path: &str,
    depth: usize,
) -> Result<(), SchemaError> {
    for (i, sub) in outer.all_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "allOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    for (i, sub) in outer.any_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "anyOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    for (i, sub) in outer.one_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "oneOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    if let Some(sub) = &outer.not {
        let p = format_child_path(path, "not");
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    Ok(())
}

fn validate_combinator_completeness(
    vv: &JsonSchemaProps,
    outer: &JsonSchemaProps,
    path: &str,
    depth: usize,
) -> Result<(), SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(schema_err(
            SchemaErrorKind::DepthLimitExceeded,
            path,
            format!("schema nesting depth exceeds maximum {MAX_SCHEMA_DEPTH}"),
        ));
    }
    for (key, sub_prop) in &vv.properties {
        let prop_path = format_child_path(&format_child_path(path, "properties"), key);
        let Some(outer_prop) = outer.properties.get(key) else {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                prop_path,
                format!(
                    "property {key:?} inside combinator must also be declared in enclosing structural schema"
                ),
            ));
        };
        validate_combinator_completeness(sub_prop, outer_prop, &prop_path, depth + 1)?;
    }
    if let Some(sub_items) = &vv.items {
        let items_path = format_child_path(path, "items");
        let Some(outer_items) = outer.items.as_deref() else {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                items_path,
                "`items` inside combinator must also be declared in enclosing structural schema",
            ));
        };
        validate_combinator_completeness(sub_items, outer_items, &items_path, depth + 1)?;
    }
    for (i, sub) in vv.all_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "allOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    for (i, sub) in vv.any_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "anyOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    for (i, sub) in vv.one_of.iter().enumerate() {
        let p = format!("{}[{i}]", format_child_path(path, "oneOf"));
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    if let Some(sub) = &vv.not {
        let p = format_child_path(path, "not");
        validate_combinator_completeness(sub, outer, &p, depth + 1)?;
    }
    Ok(())
}

fn parse_and_validate_type(
    props: &JsonSchemaProps,
    path: &str,
    ctx: NodeContext,
) -> Result<Option<SchemaType>, SchemaError> {
    let parsed = match props.schema_type.as_deref() {
        Some("") | None => None,
        Some(t) => Some(SchemaType::parse(t).ok_or_else(|| {
            schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "type"),
                format!("unknown OpenAPI type {t:?}"),
            )
        })?),
    };

    if ctx.in_value_validation {
        if parsed.is_some()
            && !(ctx.int_or_string_pattern_branch
                && matches!(parsed, Some(SchemaType::Integer | SchemaType::String)))
        {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "type"),
                "type must not be set inside allOf/anyOf/oneOf/not in a structural schema",
            ));
        }
        return Ok(parsed);
    }

    // Root CRD schemas MUST be `type: "object"` even when `x-kubernetes-preserve-unknown-fields: true`.
    if ctx.is_root && parsed != Some(SchemaType::Object) {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "CRD root schema must have type \"object\"",
        ));
    }

    let preserve_unknown = props.x_kubernetes_preserve_unknown_fields == Some(true);
    if parsed.is_none() && !props.x_kubernetes_int_or_string && !preserve_unknown {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "structural schema node must specify `type` unless `x-kubernetes-int-or-string` or `x-kubernetes-preserve-unknown-fields` is true",
        ));
    }

    Ok(parsed)
}

fn validate_structural_rules(
    props: &JsonSchemaProps,
    schema_type: Option<SchemaType>,
    path: &str,
    ctx: NodeContext,
    stored: bool,
) -> Result<(), SchemaError> {
    if props.unique_items {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "uniqueItems"),
            "uniqueItems: true is forbidden in Kubernetes structural schemas; use x-kubernetes-list-type: \"set\"",
        ));
    }
    if ctx.in_value_validation {
        return validate_value_validation_branch(props, path, stored);
    }

    if props.x_kubernetes_preserve_unknown_fields == Some(false) {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "x-kubernetes-preserve-unknown-fields"),
            "x-kubernetes-preserve-unknown-fields must be true or omitted; false is forbidden",
        ));
    }

    if (ctx.is_root || props.x_kubernetes_embedded_resource)
        && props.additional_properties.is_some()
    {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "additionalProperties"),
            "additionalProperties must not be set at resource root or embedded resource root",
        ));
    }

    if !props.properties.is_empty()
        && matches!(
            props.additional_properties,
            Some(AdditionalProperties::Schema(_) | AdditionalProperties::Allowed(false))
        )
    {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "additionalProperties"),
            "properties and typed/false additionalProperties cannot be set on the same object schema",
        ));
    }

    // Upstream `validateExtensions`: these are the only structural rules on
    // `x-kubernetes-int-or-string` (a `type`, `properties` or `items` next to it
    // is allowed; object writes then accept integer or string, F-320).
    if props.x_kubernetes_int_or_string {
        // Legacy form 4 of [`SchemaAdmission`]: rc16 admitted it untyped.
        let legacy = stored && schema_type.is_none();
        if props.x_kubernetes_preserve_unknown_fields == Some(true) && !legacy {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-preserve-unknown-fields"),
                "x-kubernetes-preserve-unknown-fields must be false if x-kubernetes-int-or-string is true",
            ));
        }
        if props.x_kubernetes_embedded_resource {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-embedded-resource"),
                "x-kubernetes-embedded-resource must be false if x-kubernetes-int-or-string is true",
            ));
        }
    }

    // Embedded resources MUST be `type: "object"` even when `x-kubernetes-preserve-unknown-fields: true`.
    if props.x_kubernetes_embedded_resource && schema_type != Some(SchemaType::Object) {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "x-kubernetes-embedded-resource requires type \"object\"",
        ));
    }

    if schema_type == Some(SchemaType::Array) && props.items.is_none() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "array schema must specify `items`",
        ));
    }

    validate_list_and_map_extensions(props, schema_type, path)?;

    if ctx.is_root {
        if props.nullable {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "nullable"),
                "root CRD schema must not be nullable",
            ));
        }
        if effective_default(&props.default).is_some() {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "default"),
                "root CRD schema must not specify a default value",
            ));
        }
    }

    Ok(())
}

fn validate_value_validation_branch(
    props: &JsonSchemaProps,
    path: &str,
    stored: bool,
) -> Result<(), SchemaError> {
    // Upstream `validateNestedValueValidation` (`schema/validation.go:362-369`):
    // no docs and (CRDs: `AllowNestedXValidations=false`) no CEL rules under a
    // junctor, since a nested rule would never be evaluated, and no
    // `properties.metadata` at any nested node. Stored schemas keep rc16's
    // acceptance.
    if !stored {
        if props.properties.contains_key("metadata") {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(&format_child_path(path, "properties"), "metadata"),
                "properties.metadata must not be specified in a nested context (allOf/anyOf/oneOf/not)",
            ));
        }
        for (set, key) in [
            (props.title.is_some(), "title"),
            (props.description.is_some(), "description"),
            (
                !props.x_kubernetes_validations.is_empty(),
                "x-kubernetes-validations",
            ),
        ] {
            if set {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    format_child_path(path, key),
                    format!("{key} is forbidden inside allOf/anyOf/oneOf/not"),
                ));
            }
        }
    }
    if effective_default(&props.default).is_some() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "default"),
            "default is forbidden inside allOf/anyOf/oneOf/not",
        ));
    }
    if props.nullable {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "nullable"),
            "nullable is forbidden inside allOf/anyOf/oneOf/not",
        ));
    }
    if props.additional_properties.is_some() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "additionalProperties"),
            "additionalProperties is forbidden inside allOf/anyOf/oneOf/not",
        ));
    }
    if props.x_kubernetes_preserve_unknown_fields.is_some()
        || props.x_kubernetes_embedded_resource
        || props.x_kubernetes_int_or_string
        || props.x_kubernetes_list_type.is_some()
        || !props.x_kubernetes_list_map_keys.is_empty()
        || props.x_kubernetes_map_type.is_some()
    {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "x-kubernetes-* structural extensions are forbidden inside allOf/anyOf/oneOf/not",
        ));
    }
    Ok(())
}

fn validate_list_and_map_extensions(
    props: &JsonSchemaProps,
    schema_type: Option<SchemaType>,
    path: &str,
) -> Result<(), SchemaError> {
    if let Some(lt) = props.x_kubernetes_list_type {
        if schema_type != Some(SchemaType::Array) {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-type"),
                "x-kubernetes-list-type is only valid on array schemas",
            ));
        }
        match lt {
            ListType::Map => validate_list_map_keys(props, path)?,
            ListType::Set => {
                if !props.x_kubernetes_list_map_keys.is_empty() {
                    return Err(schema_err(
                        SchemaErrorKind::StructuralViolation,
                        format_child_path(path, "x-kubernetes-list-map-keys"),
                        "x-kubernetes-list-map-keys is only valid when x-kubernetes-list-type is \"map\"",
                    ));
                }
                validate_list_set_items(props, path)?;
            }
            ListType::Atomic => {
                if !props.x_kubernetes_list_map_keys.is_empty() {
                    return Err(schema_err(
                        SchemaErrorKind::StructuralViolation,
                        format_child_path(path, "x-kubernetes-list-map-keys"),
                        "x-kubernetes-list-map-keys is only valid when x-kubernetes-list-type is \"map\"",
                    ));
                }
            }
        }
    } else if !props.x_kubernetes_list_map_keys.is_empty() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "x-kubernetes-list-map-keys"),
            "x-kubernetes-list-map-keys requires x-kubernetes-list-type: \"map\"",
        ));
    }

    if props.x_kubernetes_map_type.is_some() && schema_type != Some(SchemaType::Object) {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "x-kubernetes-map-type"),
            "x-kubernetes-map-type is only valid on object schemas",
        ));
    }

    Ok(())
}

fn validate_list_set_items(props: &JsonSchemaProps, path: &str) -> Result<(), SchemaError> {
    let Some(items) = &props.items else {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "x-kubernetes-list-type: \"set\" requires `items`",
        ));
    };
    let items_path = format_child_path(path, "items");
    if items.nullable {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(&items_path, "nullable"),
            "x-kubernetes-list-type: \"set\" items must not be nullable",
        ));
    }
    if items.schema_type.as_deref() == Some("object")
        && items.x_kubernetes_map_type != Some(MapType::Atomic)
    {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            items_path,
            "x-kubernetes-list-type: \"set\" items must be atomic (object items require x-kubernetes-map-type: \"atomic\")",
        ));
    }
    if items.x_kubernetes_map_type == Some(MapType::Granular) {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            items_path,
            "x-kubernetes-list-type: \"set\" items must not be granular",
        ));
    }
    if items.schema_type.as_deref() == Some("array")
        && matches!(
            items.x_kubernetes_list_type,
            Some(ListType::Set | ListType::Map)
        )
    {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            items_path,
            "x-kubernetes-list-type: \"set\" nested array items must be atomic",
        ));
    }
    Ok(())
}

fn validate_list_map_keys(props: &JsonSchemaProps, path: &str) -> Result<(), SchemaError> {
    if props.x_kubernetes_list_map_keys.is_empty() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "x-kubernetes-list-map-keys"),
            "x-kubernetes-list-type: \"map\" requires non-empty x-kubernetes-list-map-keys",
        ));
    }
    let Some(items) = &props.items else {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "x-kubernetes-list-type: \"map\" requires `items` of type \"object\"",
        ));
    };
    if items.schema_type.as_deref() != Some("object") {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "items"),
            "x-kubernetes-list-type: \"map\" requires items.type == \"object\"",
        ));
    }
    if items.nullable {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(&format_child_path(path, "items"), "nullable"),
            "x-kubernetes-list-type: \"map\" items must not be nullable",
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(props.x_kubernetes_list_map_keys.len());
    for key in &props.x_kubernetes_list_map_keys {
        if !seen.insert(key.as_str()) {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-map-keys"),
                format!("duplicate list-map-key {key:?}"),
            ));
        }
        let Some(key_prop) = items.properties.get(key) else {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-map-keys"),
                format!("list-map-key {key:?} must be declared in items.properties"),
            ));
        };
        if key_prop.nullable {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-map-keys"),
                format!("list-map-key {key:?} must not be nullable"),
            ));
        }
        // A declared `type` decides (upstream rejects an `object` / `array`
        // key even with int-or-string, F-320); an untyped key must be int-or-string.
        let key_type = key_prop.schema_type.as_deref().and_then(SchemaType::parse);
        let scalar_ok = key_type.map_or(key_prop.x_kubernetes_int_or_string, SchemaType::is_scalar);
        if !scalar_ok {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-map-keys"),
                format!("list-map-key {key:?} must have a scalar type"),
            ));
        }
        let is_req = items.required.iter().any(|r| r == key);
        let has_default = effective_default(&key_prop.default).is_some();
        if !is_req && !has_default {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(path, "x-kubernetes-list-map-keys"),
                format!("list-map-key {key:?} must be required or have a default value"),
            ));
        }
    }
    Ok(())
}

fn validate_root_metadata_schema(meta: &JsonSchemaProps, path: &str) -> Result<(), SchemaError> {
    if meta.schema_type.as_deref() != Some("object") {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            path,
            "root `metadata` property must have type \"object\"",
        ));
    }
    if effective_default(&meta.default).is_some() {
        return Err(schema_err(
            SchemaErrorKind::StructuralViolation,
            format_child_path(path, "default"),
            "root `metadata` property must not specify a default",
        ));
    }
    for prop_name in meta.properties.keys() {
        if prop_name != "name" && prop_name != "generateName" {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                format_child_path(&format_child_path(path, "properties"), prop_name),
                "root `metadata` schema may only constrain `name` or `generateName`",
            ));
        }
    }
    Ok(())
}

pub(crate) fn format_child_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}
