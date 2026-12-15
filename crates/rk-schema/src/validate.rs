//! Pass 3: Structural OpenAPI v3 validation (`validate`) and KEP-4008 update
//! ratcheting (`validate_update`).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, BuildHasherDefault, Hash as _, Hasher};

use rk_dyndoc::{DynDoc, DynNode, NodeId, ValueKind, ValueRef};

use crate::compile::{
    AdditionalPropsCompiled, CompiledSchema, FormatKind, NumericBounds, SchemaNode, SchemaNodeId,
    SchemaSpan, SchemaType,
};
use crate::error::{ErrorList, ValidationErrorKind};
use crate::props::ListType;

const MAX_VALIDATE_DEPTH: usize = 128;
/// Maximum IEEE-754 integer representable without loss in `f64` (`2^53 - 1`).
const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

impl CompiledSchema {
    /// **Pass 3 (CREATE / full validation):** Validates `doc` against this compiled schema.
    #[must_use]
    pub fn validate(&self, doc: &DynDoc) -> ErrorList {
        validate_at(self, self.root(), doc, doc.root())
    }

    /// **Pass 3 (UPDATE with KEP-4008 ratcheting):** Validates `new_doc` against this
    /// compiled schema while suppressing unchanged validation errors on subtrees that
    /// are identical to `old_doc`.
    ///
    /// In particular, `validate_update(doc, doc)` always passes even when `doc` violates
    /// leaf or structural constraints, and `x-kubernetes-list-type=map` items are
    /// correlated by their map-key tuple across insertions/reorders.
    #[must_use]
    pub fn validate_update(&self, new_doc: &DynDoc, old_doc: &DynDoc) -> ErrorList {
        let mut errs = ErrorList::new();
        let mut ctx = ValidateCtx::new(self, new_doc, Some(old_doc), &mut errs);
        ctx.validate_node(self.root(), new_doc.root(), Some(old_doc.root()), 0);
        errs
    }

    /// A **persisted** object (migration import and export of stored custom
    /// resources): only its envelope, never its values (F-333-A2-R3-1,
    /// F-320-A2-R7-3, F-347-A2-1). Upstream never validates a stored object
    /// on read and ratchets an unchanged value on update, so it keeps
    /// serving an object whose values a later schema (a removed or changed
    /// `format`, a renormalized `enum`, a stricter checker) refuses; moving
    /// the store copies the bytes and must keep it. The root must be an
    /// object, and at a custom-resource root a present `metadata` an object
    /// (kind, version, name, namespace and uid are checked by the caller
    /// against the key). Value checks are reported, never enforced, through
    /// [`Self::persisted_value_findings`].
    #[must_use]
    pub fn validate_persisted(&self, doc: &DynDoc) -> ErrorList {
        let mut errs = ErrorList::new();
        let root = doc.root_ref();
        if root.kind() != ValueKind::Object {
            errs.push_parts(
                ValidationErrorKind::TypeInvalid,
                "",
                format!("Invalid value: {}: expected object", root.kind().as_str()),
            );
        } else if let Some(meta) = root
            .field("metadata")
            .filter(|m| self.crd_root && m.kind() != ValueKind::Object)
        {
            errs.push_parts(
                ValidationErrorKind::TypeInvalid,
                "metadata",
                format!("Invalid value: {}: expected object", meta.kind().as_str()),
            );
        }
        errs
    }

    /// The report-only value findings of a persisted object (see
    /// [`Self::validate_persisted`]): [`Self::validate`] without the
    /// admission-time `format` and numeric range checks (F-333 audit2
    /// A2-02, R2-01). A `not`, `anyOf` or `oneOf` with a format in an arm,
    /// and an `allOf` arm with a format, is omitted too: a skipped format
    /// would decide it wrongly. Types, structure, enums, bounds, patterns
    /// and format-free combinators are reported.
    #[must_use]
    pub fn persisted_value_findings(&self, doc: &DynDoc) -> ErrorList {
        let mut errs = ErrorList::new();
        let mut ctx = ValidateCtx::new(self, doc, None, &mut errs);
        ctx.formats = false;
        ctx.validate_node(self.root(), doc.root(), None, 0);
        errs
    }

    /// Validates only the root property `key` of `new_doc` (with ratcheting
    /// against the same property of `old_doc`), as upstream validates a
    /// `/status` write: a separate validator over the status schema with an
    /// empty root path (`customresource_handler.go:826-827`,
    /// `validation.go:120-126`) starts at the status value
    /// (`customresource/validator.go:111-113`, F-333 audit2 R2-05/R2-06):
    /// - the kube-openapi text inside a message names the path below
    ///   `status` (`<path> in body must be of type ...`), `[0]` for an array
    ///   status;
    /// - a cause's `field` is `field.NewPath(key).Child(path)`, so `status`,
    ///   `status.x` or, for an array status, `status.[0]`
    ///   (apimachinery `field/path.go:73-77,92-115`);
    /// - ratcheting never correlates `kind` and `apiVersion` directly under
    ///   that root (`ratcheting.go:166-175,220-222`), while an unchanged
    ///   status as a whole still ratchets.
    ///
    /// No error when the property is absent or the schema does not declare
    /// it.
    #[must_use]
    pub fn validate_update_property(
        &self,
        key: &str,
        new_doc: &DynDoc,
        old_doc: Option<&DynDoc>,
    ) -> ErrorList {
        let mut errs = ErrorList::new();
        let (Some(schema_id), Some(new_val)) = (
            self.property(self.root(), key),
            new_doc.root_ref().field(key),
        ) else {
            return errs;
        };
        let old_id = old_doc.and_then(|o| o.root_ref().field(key).map(ValueRef::node_id));
        let mut ctx = ValidateCtx::new(self, new_doc, old_doc, &mut errs);
        // Depth 1 keeps the custom-resource root rules (metadata, pruning)
        // off; the validator root is the status value.
        ctx.start_depth = 1;
        ctx.validate_node(schema_id, new_val.node_id(), old_id, 1);
        for e in errs.iter_mut() {
            e.field = if e.field.is_empty() {
                key.to_owned()
            } else {
                format!("{key}.{}", e.field)
            };
        }
        errs
    }
}

pub(crate) fn validate_at(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &DynDoc,
    node_id: NodeId,
) -> ErrorList {
    validate_with(schema, schema_id, doc, node_id, false)
}

fn validate_with(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &DynDoc,
    node_id: NodeId,
    raw: bool,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut ctx = ValidateCtx::new(schema, doc, None, &mut errs);
    ctx.raw = raw;
    ctx.validate_node(schema_id, node_id, None, 0);
    errs
}

impl CompiledSchema {
    /// Upstream `NewSchemaValidatorFromOpenAPI(s.ToKubeOpenAPI()).Validate(value)`
    /// for the schema node `node`: the validator ValidateDefaults runs on a
    /// `default` (apiextensions-apiserver v0.37.3
    /// `pkg/apiserver/schema/defaulting/validation.go:75-76,92,136`, F-320
    /// audit2 R6-2/R6-4), not the custom-resource one.
    ///
    /// `ToKubeOpenAPI` (`schema/kubeopenapi.go:46-60,85-87`) keeps the
    /// declared `type` and the raw `format` and turns
    /// `x-kubernetes-int-or-string` into a vendor extension only, so:
    /// - the declared type is enforced; int-or-string does not widen it to
    ///   `[integer, string]` (that conversion is the CR validator's,
    ///   `validation.go:261-267`);
    /// - the type and format decisions are kube-openapi's `typeValidator`
    ///   (`validate/type.go:139-170`): a node with a format rejects a
    ///   non-string, non-array value whose JSON type and Go format both
    ///   differ (an untyped int-or-string with `format: ipv4` rejects `7`),
    ///   and a formatted node that is not numeric accepts any string or array
    ///   whatever its type (`type: string, format: custom-x` accepts `[1]`);
    /// - a string with a format of the strfmt registry is checked
    ///   (`validate/formats.go:38-67`), and a type or format failure is
    ///   `FieldValueTypeInvalid` (`errors.InvalidType`,
    ///   `apiserver/validation/validation.go:221-226`) carrying its value;
    /// - every validator runs: a type failure does not stop the others
    ///   (`validate/schema.go:174-182`); `null` meets only the type and enum
    ///   checks (`:128-132`);
    /// - nothing is defaulted first, and the `x-kubernetes-list-type`, embedded
    ///   `apiVersion` / `kind` / `metadata` checks of custom resources do not
    ///   apply (ValidateDefaults runs `objectmeta` checks itself).
    ///
    /// Error fields are relative to the value (`x.y`, `x[0]`, `[0]`), like
    /// kube-openapi's `Name`.
    #[must_use]
    pub fn validate_openapi_value(&self, node: SchemaNodeId, value: &DynDoc) -> ErrorList {
        validate_with(self, node, value, value.root(), true)
    }
}

struct ValidateCtx<'a> {
    schema: &'a CompiledSchema,
    doc: &'a DynDoc,
    old_doc: Option<&'a DynDoc>,
    path: String,
    errs: &'a mut ErrorList,
    depth_exceeded: bool,
    /// [`CompiledSchema::validate_openapi_value`]'s kube-openapi semantics.
    raw: bool,
    /// Whether kept `format`s are enforced (`false`: [`CompiledSchema::validate_persisted`]).
    formats: bool,
    /// Depth of the validator root, where ratcheting skips `kind` and
    /// `apiVersion` (`1`: [`CompiledSchema::validate_update_property`]).
    start_depth: usize,
}

impl<'a> ValidateCtx<'a> {
    fn new(
        schema: &'a CompiledSchema,
        doc: &'a DynDoc,
        old_doc: Option<&'a DynDoc>,
        errs: &'a mut ErrorList,
    ) -> Self {
        Self {
            schema,
            doc,
            old_doc,
            path: String::new(),
            errs,
            depth_exceeded: false,
            formats: true,
            raw: false,
            start_depth: 0,
        }
    }

    /// The path kube-openapi names in a message: relative to the
    /// validator's root, as `path` is.
    fn msg_path(&self) -> &str {
        &self.path
    }
}

/// Pass-through hasher for keys that are already SipHash-randomized `u64` digests.
#[derive(Default)]
struct PassThroughHasher(u64);

impl Hasher for PassThroughHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

type DigestMap = HashMap<u64, IdBucket, BuildHasherDefault<PassThroughHasher>>;

enum IdBucket {
    One(NodeId),
    Many(Vec<NodeId>),
}

impl IdBucket {
    fn push(&mut self, id: NodeId) {
        match self {
            Self::One(first) => {
                let f = *first;
                *self = Self::Many(vec![f, id]);
            }
            Self::Many(v) => v.push(id),
        }
    }

    fn find(&self, mut pred: impl FnMut(NodeId) -> bool) -> Option<NodeId> {
        match self {
            Self::One(id) => pred(*id).then_some(*id),
            Self::Many(v) => v.iter().copied().find(|&id| pred(id)),
        }
    }
}

impl ValidateCtx<'_> {
    fn validate_node(
        &mut self,
        schema_id: SchemaNodeId,
        node_id: NodeId,
        old_node_id: Option<NodeId>,
        depth: usize,
    ) {
        if depth > MAX_VALIDATE_DEPTH {
            self.depth_exceeded = true;
            self.errs.push_parts(
                ValidationErrorKind::Invalid,
                self.path.clone(),
                format!("Invalid value: nesting depth exceeds maximum limit {MAX_VALIDATE_DEPTH}"),
            );
            return;
        }
        // KEP-4008 ratcheting fast path: identical subtree in `new` and `old` suppresses all errors.
        // F-347-A2-4: also correlate a submitted signed integer with an old float whose Go
        // wire encoding is that exact signed integer token (never the reverse direction).
        if let (Some(old_doc), Some(old_id)) = (self.old_doc, old_node_id) {
            if self.doc.subtree_eq_exact_with_int_float(
                node_id,
                old_doc,
                old_id,
                crate::stored_ratchet::same_wire_integer,
            ) {
                return;
            }
        }
        let Some(sn) = self.schema.node(schema_id) else {
            return;
        };
        let Some(val) = self.doc.get(node_id) else {
            return;
        };

        // 1. Handle `null` / `nullable`.
        // When `null` is allowed (`nullable: true` or untyped preserve-unknown), do NOT
        // early-return before checking `enum` and combinators (`allOf`/`anyOf`/`oneOf`/`not`).
        if val.is_null() && self.raw {
            // `validate/schema.go:128-132`: only the type and enum checks.
            if let (Some(t), false) = (sn.schema_type, sn.is_nullable()) {
                self.push_invalid_type(t.as_str(), "null");
            }
            self.check_enum(sn, val);
            return;
        }
        if val.is_null() {
            let allow_null = sn.is_nullable()
                || (sn.preserve_unknown_fields() && sn.schema_type.is_none())
                || (sn.schema_type.is_none() && !sn.is_int_or_string());
            if !allow_null {
                let expected = if sn.is_int_or_string() {
                    "integer or string"
                } else {
                    sn.schema_type.map_or("value", SchemaType::as_str)
                };
                self.errs.push_parts(
                    ValidationErrorKind::TypeInvalid,
                    self.path.clone(),
                    format!("Invalid value: null: expected {expected}"),
                );
                return;
            }
            self.check_enum(sn, val);
            self.check_combinators(sn, node_id, depth);
            return;
        }

        // 2. Type check (including `x-kubernetes-int-or-string`).
        if self.raw {
            self.check_openapi_type(sn, val);
        } else if !self.check_type(sn, val) {
            return;
        }

        // 3. Enum check.
        self.check_enum(sn, val);

        // 4. Kind-specific constraints & recursion.
        match val.kind() {
            ValueKind::Integer | ValueKind::Float => self.check_number(sn, val),
            ValueKind::String => self.check_string(sn, val),
            ValueKind::Array => self.check_array(schema_id, sn, val, old_node_id, depth),
            ValueKind::Object => self.check_object(schema_id, sn, val, old_node_id, depth),
            ValueKind::Bool | ValueKind::Null => {}
        }

        // 5. Combinators (`allOf`, `anyOf`, `oneOf`, `not`).
        // Never suppress combinator errors when the enclosing subtree changed.
        self.check_combinators(sn, node_id, depth);
    }

    fn check_type(&mut self, sn: &SchemaNode, val: ValueRef<'_>) -> bool {
        if sn.is_int_or_string() {
            let ok = matches!(val.kind(), ValueKind::Integer | ValueKind::String)
                || is_integral_float(val);
            if !ok {
                self.errs.push_parts(
                    ValidationErrorKind::TypeInvalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: {}: expected integer or string",
                        val.kind().as_str()
                    ),
                );
            }
            return ok;
        }
        let kept_format = kept_string_format(sn);
        let Some(expected) = sn.schema_type else {
            return !kept_format || !self.formats || self.check_untyped_format(sn, val);
        };
        let ok = match expected {
            SchemaType::Object => val.kind() == ValueKind::Object,
            SchemaType::Array => val.kind() == ValueKind::Array,
            // kube-openapi `type.go:165-167`: with a kept format, a string
            // node accepts an array (no string validator applies to it).
            SchemaType::String => {
                val.kind() == ValueKind::String || (kept_format && val.kind() == ValueKind::Array)
            }
            SchemaType::Boolean => val.kind() == ValueKind::Bool,
            SchemaType::Integer => val.kind() == ValueKind::Integer || is_integral_float(val),
            SchemaType::Number => matches!(val.kind(), ValueKind::Integer | ValueKind::Float),
        };
        if !ok {
            self.errs.push_parts(
                ValidationErrorKind::TypeInvalid,
                self.path.clone(),
                format!(
                    "Invalid value: {}: expected {}",
                    val.kind().as_str(),
                    expected.as_str()
                ),
            );
        }
        ok
    }

    /// kube-openapi `typeValidator.Validate` (`validate/type.go:139-170`) for
    /// a non-null value, over the declared `type` and raw `format`.
    fn check_openapi_type(&mut self, sn: &SchemaNode, val: ValueRef<'_>) {
        if sn.schema_type.is_none() && sn.format.is_none() {
            return; // `Applies` (`type.go:131-137`)
        }
        // `schemaInfoForType` for the values JSON decoding yields
        // (`type.go:97-104`): int64 integers, float64 for every other
        // number, named by Go kind (`int64`, `float64`, `helpers.go:70-76`),
        // not by OpenAPI format (F-320 audit2 R7-4).
        let (sch_type, data_format) = match val.raw() {
            DynNode::Int(_) => ("integer", "int64"),
            DynNode::Uint(_) | DynNode::Float(_) => ("number", "float64"),
            DynNode::String(_) => ("string", ""),
            DynNode::Bool(_) => ("boolean", ""),
            DynNode::Array(_) => ("array", ""),
            DynNode::Object(_) | DynNode::Null => ("object", ""),
        };
        let declared = sn.schema_type.map(SchemaType::as_str);
        let contains = |t: &str| declared == Some(t);
        let is_float_int = sch_type == "number" && is_integral_float(val) && contains("integer");
        let is_int_float = sch_type == "integer" && contains("number");
        let string_or_slice = matches!(val.kind(), ValueKind::String | ValueKind::Array);
        if sn.format.is_some() {
            // `format == t.Format`: the raw schema format against the Go
            // kind, so `double` never matches a float64 (`type.go:155-163`;
            // `isLowerInt` / `isLowerFloat` need an int32 / float32, which
            // JSON decoding never yields).
            let schema = self.schema;
            let name = schema.format_name(sn);
            let same_format = name == data_format;
            if !string_or_slice
                && !(contains(sch_type) || same_format || is_float_int || is_int_float)
            {
                self.push_invalid_type(name, data_format);
                return;
            }
            if !(contains("number") || contains("integer")) && string_or_slice {
                return;
            }
        }
        if !(contains(sch_type) || is_float_int || is_int_float) {
            self.push_invalid_type(declared.unwrap_or(""), sch_type);
        }
    }

    /// kube-openapi `errors.InvalidType(path, "body", type_name, value)`
    /// (`errors/schema.go:225-246`), reported as `field.TypeInvalid` with the
    /// value (`apiserver/validation/validation.go:221-226`).
    #[cold]
    #[inline(never)]
    fn push_invalid_type(&mut self, type_name: &str, value: &str) {
        let detail = format!(
            "{} in body must be of type {type_name}: {}",
            self.msg_path(),
            rk_api_meta::strconv_quote(value)
        );
        self.errs.push_with_value(
            ValidationErrorKind::TypeInvalid,
            self.path.clone(),
            rk_api_meta::validation::BadValue::Str(value.to_owned()),
            detail,
        );
    }

    /// kube-openapi `type.go:157-163` for an untyped node (no `type`, not
    /// int-or-string) that keeps a string `format`: a string, an array or
    /// `null` passes on to the other validators; any other value fails as
    /// `InvalidType(path, format, <the value's Go format>)`, where that is
    /// `int64` for an integer Go decodes as one, `float64` for any other
    /// number and empty for a boolean or an object.
    fn check_untyped_format(&mut self, sn: &SchemaNode, val: ValueRef<'_>) -> bool {
        let data_format = match val.raw() {
            DynNode::String(_) | DynNode::Array(_) | DynNode::Null => return true,
            DynNode::Int(_) => "int64",
            DynNode::Uint(_) | DynNode::Float(_) => "float64",
            DynNode::Bool(_) | DynNode::Object(_) => "",
        };
        self.push_format_error(sn, data_format);
        false
    }

    fn check_enum(&mut self, sn: &SchemaNode, val: ValueRef<'_>) {
        let schema = self.schema;
        let enums = schema.enum_slice(sn.enum_span);
        if enums.is_empty() {
            return;
        }
        let matched = enums.iter().any(|cand| {
            self.doc
                .subtree_eq_json_numeric(val.node_id(), cand, cand.root())
        });
        if !matched {
            self.push_enum_mismatch(enums, val);
        }
    }

    /// Emits the upstream `field.NotSupported` body for an `enum` miss:
    /// `Unsupported value: <bad>: supported values: "a", "b"`.
    ///
    /// Upstream `apiextensions-apiserver` (`validation.go` `EnumFailCode`) passes the raw
    /// bad value into `field.NotSupported` and stringifies each allowed value (strings
    /// verbatim, everything else as JSON) before `%q`-quoting it. Conformance
    /// (`crd_publish_openapi.go:101`) greps for `Unsupported value: "NonExistentValue"`,
    /// so the rejected value MUST be present.
    #[cold]
    #[inline(never)]
    fn push_enum_mismatch(&mut self, enums: &[DynDoc], val: ValueRef<'_>) {
        let allowed: Vec<String> = enums.iter().map(format_enum_candidate).collect();
        self.errs.push_parts(
            ValidationErrorKind::NotSupported,
            self.path.clone(),
            format!(
                "Unsupported value: {}: supported values: {}",
                format_bad_value(val),
                allowed.join(", ")
            ),
        );
    }

    /// kube-openapi `numberValidator.Validate` (`validate/validator.go:139-204`):
    /// the value's range check for the node's numeric type and format
    /// (`IsValueValidAgainstRange`, `"Checked"`), then each bound, whose
    /// own value is range-checked first (`"MultipleOf"`, `"Minimum
    /// boundary"`, `"Maximum boundary"`) and compared either way.
    fn check_number(&mut self, sn: &SchemaNode, val: ValueRef<'_>) {
        let range = self.number_range(sn);
        if let Some((type_name, format)) = range {
            if !fits_range(type_name, format, &go_number_string(val.raw())) {
                self.push_range_error("Checked", type_name, format);
            }
        }
        let Some(idx) = sn.numeric_idx else {
            return;
        };
        let Some(&bounds) = self.schema.numeric_bounds.get(idx as usize) else {
            return;
        };
        self.check_numeric_bounds(bounds, val, range);
    }

    /// The `(type, format)` kube-openapi's `numberValidator` range-checks
    /// with (`validate/schema.go:220-256`), or `None` when it checks nothing.
    /// Only a node with exactly one type has one: `integer` with format
    /// `int32`, `int64` or none, `number` with `float`, `double` or none
    /// (any other format is not passed on). A custom resource's
    /// int-or-string node has the two types `[integer,string]`
    /// (`validation.go:261-269`); `ToKubeOpenAPI`, which defaults are
    /// validated with, keeps the declared type. Upstream keeps `int32`/
    /// `int64` on integers and `float`/`double` on numbers when it strips
    /// formats (`formats.go:110-114`), so the two agree on formats.
    /// Persisted validation skips these admission-time range checks like
    /// formats (F-333 audit2 R2-01): a stored value may predate them.
    fn number_range(&self, sn: &SchemaNode) -> Option<(&'static str, &'static str)> {
        if !self.formats || (!self.raw && sn.is_int_or_string()) {
            return None;
        }
        match sn.schema_type? {
            SchemaType::Integer => Some((
                "integer",
                match sn.format {
                    Some(FormatKind::Int32) => "int32",
                    Some(FormatKind::Int64) => "int64",
                    _ => "",
                },
            )),
            SchemaType::Number => Some((
                "number",
                match sn.format {
                    Some(FormatKind::Float) => "float",
                    Some(FormatKind::Double) => "double",
                    _ => "",
                },
            )),
            _ => None,
        }
    }

    /// `IsValueValidAgainstRange`'s error (`validate/values.go:376-383`), a
    /// plain error kube-openapi reports at the validator's root:
    /// `kubeOpenAPIResultToFieldErrors` turns it into
    /// `field.Invalid(fldPath, "", msg)` (`validation.go:236-237`), where
    /// `fldPath` is nil for a custom resource (`customresource/validator.go:58`,
    /// rendered `<nil>`), `status` for `/status` and the default's path for
    /// a default.
    #[cold]
    #[inline(never)]
    fn push_range_error(&mut self, prefix: &str, type_name: &str, format: &str) {
        let msg = if format.is_empty() {
            format!(
                "{prefix} value must be of type {type_name} (default format) in {}",
                self.msg_path()
            )
        } else {
            format!(
                "{prefix} value must be of type {type_name} with format {format} in {}",
                self.msg_path()
            )
        };
        if self.raw {
            self.errs.push_with_value(
                ValidationErrorKind::Invalid,
                "",
                rk_api_meta::validation::BadValue::Str(String::new()),
                msg,
            );
        } else {
            let root = if self.start_depth > 0 { "" } else { "<nil>" };
            self.errs.push_parts(
                ValidationErrorKind::Invalid,
                root,
                format!("Invalid value: \"\": {msg}"),
            );
        }
    }

    fn check_numeric_bounds(
        &mut self,
        bounds: NumericBounds,
        val: ValueRef<'_>,
        range: Option<(&'static str, &'static str)>,
    ) {
        let raw = val.raw();
        let bound_range = |ctx: &mut Self, prefix: &str, bound: f64| {
            if let Some((type_name, format)) = range {
                if !fits_range(type_name, format, &go_float_string(bound)) {
                    ctx.push_range_error(prefix, type_name, format);
                }
            }
        };
        if let Some(m) = bounds.multiple_of {
            bound_range(self, "MultipleOf", m);
        }
        if let Some(min) = bounds.minimum {
            bound_range(self, "Minimum boundary", min);
        }
        if let Some(max) = bounds.maximum {
            bound_range(self, "Maximum boundary", max);
        }
        if let Some(min) = bounds.minimum {
            if let Some(ord) = cmp_node_to_f64(raw, min) {
                let violated = if bounds.exclusive_minimum {
                    ord != Ordering::Greater
                } else {
                    ord == Ordering::Less
                };
                if violated {
                    let cmp = if bounds.exclusive_minimum { ">" } else { ">=" };
                    self.errs.push_parts(
                        ValidationErrorKind::Invalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {}: must be {cmp} {min}",
                            format_numeric_node(raw)
                        ),
                    );
                }
            }
        }
        if let Some(max) = bounds.maximum {
            if let Some(ord) = cmp_node_to_f64(raw, max) {
                let violated = if bounds.exclusive_maximum {
                    ord != Ordering::Less
                } else {
                    ord == Ordering::Greater
                };
                if violated {
                    let cmp = if bounds.exclusive_maximum { "<" } else { "<=" };
                    self.errs.push_parts(
                        ValidationErrorKind::Invalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {}: must be {cmp} {max}",
                            format_numeric_node(raw)
                        ),
                    );
                }
            }
        }
        if let Some(m) = bounds.multiple_of {
            if !is_multiple_of(raw, m) {
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: {}: must be a multiple of {m}",
                        format_numeric_node(raw)
                    ),
                );
            }
        }
    }

    fn check_string(&mut self, sn: &SchemaNode, val: ValueRef<'_>) {
        let Some(s) = val.as_str() else {
            return;
        };
        if let Some(idx) = sn.length_idx {
            if let Some(lb) = self.schema.length_bounds.get(idx as usize) {
                if lb.min_length.is_some() || lb.max_length.is_some() {
                    // Count Unicode scalar values (matching Go `utf8.RuneCountInString`).
                    let rune_count = s.chars().count() as u64;
                    if let Some(min) = lb.min_length {
                        if rune_count < min {
                            self.errs.push_parts(
                                ValidationErrorKind::Invalid,
                                self.path.clone(),
                                format!(
                                    "Invalid value: length {rune_count} is shorter than minLength {min}"
                                ),
                            );
                        }
                    }
                    if let Some(max) = lb.max_length {
                        if rune_count > max {
                            self.errs.push_parts(
                                ValidationErrorKind::TooLong,
                                self.path.clone(),
                                format!(
                                    "Too long: may not be more than {max} characters (got {rune_count})"
                                ),
                            );
                        }
                    }
                }
            }
        }
        if let Some(pat_idx) = sn.pattern_idx {
            if let Some(re) = self.schema.regexes.get(pat_idx as usize) {
                if !re.is_match(s) {
                    let src = self
                        .schema
                        .regex_sources
                        .get(pat_idx as usize)
                        .map_or("", String::as_str);
                    self.errs.push_parts(
                        ValidationErrorKind::Invalid,
                        self.path.clone(),
                        format!("Invalid value: {s:?}: should match {src:?}"),
                    );
                }
            }
        }
        if let Some(fmt) = sn.format {
            if self.raw {
                self.check_openapi_string_format(sn, fmt, s);
            } else if self.formats && kept_string_format(sn) && !fmt.accepts(s) {
                self.push_format_error(sn, s);
            }
        }
    }

    /// kube-openapi `formatValidator` (`validate/formats.go:35-75`) over the
    /// raw format: a string value with a format of the strfmt registry
    /// ([`FormatKind::parse`], whatever the node's type) that does not parse
    /// is `errors.InvalidType(path, "body", format, value)`.
    fn check_openapi_string_format(&mut self, sn: &SchemaNode, fmt: FormatKind, s: &str) {
        if !fmt.accepts(s) {
            let name = self.schema.format_name(sn).to_owned();
            self.push_invalid_type(&name, s);
        }
    }

    /// kube-openapi's `InvalidType` for a kept format (`formatValidator`,
    /// `validate/formats.go:35-75`, and `type.go:160-163`), which upstream
    /// turns into `field.TypeInvalid` (`apiextensions validation.go:221-226`,
    /// cause reason `FieldValueTypeInvalid`):
    /// `Invalid value: "<v>": <path> in body must be of type <format as written>: "<v>"`,
    /// both quotes Go `%q`, the path relative to where the validator started.
    fn push_format_error(&mut self, sn: &SchemaNode, value: &str) {
        let name = self.schema.format_name(sn);
        let q = rk_api_meta::strconv_quote(value);
        let detail = format!(
            "Invalid value: {q}: {} in body must be of type {name}: {q}",
            self.msg_path()
        );
        self.errs
            .push_parts(ValidationErrorKind::TypeInvalid, self.path.clone(), detail);
    }

    fn check_array(
        &mut self,
        _schema_id: SchemaNodeId,
        sn: &SchemaNode,
        val: ValueRef<'_>,
        old_node_id: Option<NodeId>,
        depth: usize,
    ) {
        let elems = val.as_array_ids().unwrap_or(&[]);
        let count = elems.len() as u64;

        if let Some(idx) = sn.length_idx {
            if let Some(lb) = self.schema.length_bounds.get(idx as usize) {
                if let Some(min) = lb.min_items {
                    if count < min {
                        self.errs.push_parts(
                            ValidationErrorKind::Invalid,
                            self.path.clone(),
                            format!("Invalid value: must have at least {min} items (got {count})"),
                        );
                    }
                }
                if let Some(max) = lb.max_items {
                    if count > max {
                        self.errs.push_parts(
                            ValidationErrorKind::TooMany,
                            self.path.clone(),
                            format!("Too many: {count}: must have at most {max} items"),
                        );
                    }
                }
            }
        }

        // `x-kubernetes-list-type: set` linear-time duplicate detection
        // (kube-openapi itself only knows `uniqueItems`).
        if sn.unique_items() || (!self.raw && sn.list_type == Some(ListType::Set)) {
            self.check_unique_items(elems);
        }

        // `x-kubernetes-list-type: map` linear-time duplicate detection (with `Unspecified`
        // sentinel for missing keys and non-object rejection).
        let map_keys = self.schema.list_map_key_slice(sn.list_map_keys);
        let is_list_map = !self.raw && sn.list_type == Some(ListType::Map) && !map_keys.is_empty();
        if is_list_map {
            self.check_list_map_uniqueness(elems, map_keys);
        }

        // Recurse into each element.
        // KEP-4008 ratcheting: ONLY correlate `old` items for `list-type=map` (NEVER correlate
        // by index for `atomic` or by element for `set`).
        let Some(item_schema_id) = sn.items else {
            return;
        };
        let old_map: Option<(&DynDoc, RandomState, DigestMap)> = if is_list_map {
            self.old_doc
                .zip(old_node_id)
                .and_then(|(od, oid)| {
                    od.get(oid)
                        .and_then(ValueRef::as_array_ids)
                        .map(|slice| (od, slice))
                })
                .map(|(od, old_slice)| {
                    let seed = RandomState::new();
                    let mut table: DigestMap = HashMap::with_capacity_and_hasher(
                        old_slice.len(),
                        BuildHasherDefault::default(),
                    );
                    for &old_id in old_slice {
                        if let Some(old_val) = od.get(old_id) {
                            if old_val.kind() == ValueKind::Object {
                                let h = hash_map_key_tuple(
                                    self.schema,
                                    od,
                                    old_val,
                                    map_keys,
                                    &seed,
                                    false,
                                );
                                table
                                    .entry(h)
                                    .and_modify(|b| b.push(old_id))
                                    .or_insert(IdBucket::One(old_id));
                                let h_wire = hash_map_key_tuple(
                                    self.schema,
                                    od,
                                    old_val,
                                    map_keys,
                                    &seed,
                                    true,
                                );
                                if h_wire != h {
                                    table
                                        .entry(h_wire)
                                        .and_modify(|b| b.push(old_id))
                                        .or_insert(IdBucket::One(old_id));
                                }
                            }
                        }
                    }
                    (od, seed, table)
                })
        } else {
            None
        };

        let saved_len = self.path.len();
        for (i, &elem_id) in elems.iter().enumerate() {
            use std::fmt::Write as _;
            #[allow(clippy::let_underscore_must_use)]
            let _ = write!(self.path, "[{i}]");

            let matched_old = old_map.as_ref().and_then(|(od, seed, table)| {
                let new_val = self.doc.get(elem_id)?;
                if new_val.kind() != ValueKind::Object {
                    return None;
                }
                let h = hash_map_key_tuple(self.schema, self.doc, new_val, map_keys, seed, false);
                let bucket = table.get(&h)?;
                bucket.find(|old_id| {
                    od.get(old_id)
                        .is_some_and(|ov| self.map_keys_equal_ratchet(new_val, od, ov, map_keys))
                })
            });
            self.validate_node(item_schema_id, elem_id, matched_old, depth + 1);
            self.path.truncate(saved_len);
        }
    }

    fn check_unique_items(&mut self, elems: &[NodeId]) {
        let seed = RandomState::new();
        let mut seen: DigestMap =
            HashMap::with_capacity_and_hasher(elems.len(), BuildHasherDefault::default());
        let saved_len = self.path.len();
        for (i, &cur) in elems.iter().enumerate() {
            let h = hash_node_json_numeric(self.doc, cur, &seed, false);
            let is_dup = seen.get(&h).is_some_and(|bucket| {
                bucket
                    .find(|p| self.doc.subtree_eq_json_numeric(p, self.doc, cur))
                    .is_some()
            });
            if is_dup {
                use std::fmt::Write as _;
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(self.path, "[{i}]");
                self.errs.push_parts(
                    ValidationErrorKind::Duplicate,
                    self.path.clone(),
                    "Duplicate value in list",
                );
                self.path.truncate(saved_len);
            } else {
                seen.entry(h)
                    .and_modify(|b| b.push(cur))
                    .or_insert(IdBucket::One(cur));
            }
        }
    }

    fn check_list_map_uniqueness(&mut self, elems: &[NodeId], map_keys: &[u32]) {
        let seed = RandomState::new();
        let mut seen: DigestMap =
            HashMap::with_capacity_and_hasher(elems.len(), BuildHasherDefault::default());
        let saved_len = self.path.len();
        for (i, &cur_id) in elems.iter().enumerate() {
            let Some(cur_val) = self.doc.get(cur_id) else {
                continue;
            };
            if cur_val.kind() != ValueKind::Object {
                // Non-object items are rejected by `items` (`type: object`, non-nullable);
                // if `items` were absent, emit TypeInvalid directly here as a safeguard.
                continue;
            }
            let h = hash_map_key_tuple(self.schema, self.doc, cur_val, map_keys, &seed, false);
            let is_dup = seen.get(&h).is_some_and(|bucket| {
                bucket
                    .find(|prev_id| {
                        self.doc.get(prev_id).is_some_and(|prev_val| {
                            self.map_keys_equal(cur_val, self.doc, prev_val, map_keys)
                        })
                    })
                    .is_some()
            });
            if is_dup {
                use std::fmt::Write as _;
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(self.path, "[{i}]");
                let key_names: Vec<&str> = map_keys
                    .iter()
                    .map(|&kidx| self.schema.str_by_idx(kidx))
                    .collect();
                self.errs.push_parts(
                    ValidationErrorKind::Duplicate,
                    self.path.clone(),
                    format!(
                        "Duplicate value: list-map-keys ({}) must be unique",
                        key_names.join(", ")
                    ),
                );
                self.path.truncate(saved_len);
            } else {
                seen.entry(h)
                    .and_modify(|b| b.push(cur_id))
                    .or_insert(IdBucket::One(cur_id));
            }
        }
    }

    fn map_keys_equal(
        &self,
        a: ValueRef<'_>,
        doc_b: &DynDoc,
        b: ValueRef<'_>,
        map_keys: &[u32],
    ) -> bool {
        for &kidx in map_keys {
            let key = self.schema.str_by_idx(kidx);
            match (a.field(key), b.field(key)) {
                (Some(va), Some(vb)) => {
                    if !self
                        .doc
                        .subtree_eq_json_numeric(va.node_id(), doc_b, vb.node_id())
                    {
                        return false;
                    }
                }
                // Missing map keys map to an `Unspecified` sentinel so two items missing the
                // same key are treated as colliding tuples.
                (None, None) => {}
                (Some(_), None) | (None, Some(_)) => return false,
            }
        }
        true
    }

    fn map_keys_equal_ratchet(
        &self,
        a: ValueRef<'_>,
        doc_b: &DynDoc,
        b: ValueRef<'_>,
        map_keys: &[u32],
    ) -> bool {
        for &kidx in map_keys {
            let key = self.schema.str_by_idx(kidx);
            match (a.field(key), b.field(key)) {
                (Some(va), Some(vb)) => {
                    if !self.doc.subtree_eq_with_int_float(
                        va.node_id(),
                        doc_b,
                        vb.node_id(),
                        crate::stored_ratchet::same_wire_integer,
                        crate::stored_ratchet::float_persists_as_stored_int,
                    ) {
                        return false;
                    }
                }
                (None, None) => {}
                (Some(_), None) | (None, Some(_)) => return false,
            }
        }
        true
    }

    fn check_object(
        &mut self,
        schema_id: SchemaNodeId,
        sn: &SchemaNode,
        val: ValueRef<'_>,
        old_node_id: Option<NodeId>,
        depth: usize,
    ) {
        let old_obj: Option<ValueRef<'_>> = self
            .old_doc
            .zip(old_node_id)
            .and_then(|(od, oid)| od.get(oid))
            .filter(|v| v.kind() == ValueKind::Object);

        // `minProperties` / `maxProperties`.
        let prop_count = val.len() as u64;
        if let Some(idx) = sn.length_idx {
            if let Some(lb) = self.schema.length_bounds.get(idx as usize) {
                if let Some(min) = lb.min_properties {
                    if prop_count < min {
                        self.errs.push_parts(
                            ValidationErrorKind::Invalid,
                            self.path.clone(),
                            format!(
                                "Invalid value: must have at least {min} properties (got {prop_count})"
                            ),
                        );
                    }
                }
                if let Some(max) = lb.max_properties {
                    if prop_count > max {
                        self.errs.push_parts(
                            ValidationErrorKind::TooMany,
                            self.path.clone(),
                            format!("Too many: {prop_count}: must have at most {max} properties"),
                        );
                    }
                }
            }
        }

        // `x-kubernetes-embedded-resource`: validate `apiVersion`, `kind`, and basic `metadata`.
        // Note: unchanged embedded resources already ratcheted at the top of `validate_node`;
        // changed embedded resources NEVER suppress invalid headers.
        if sn.is_embedded_resource() && !self.raw {
            self.check_embedded_resource_header(val);
        }

        // `required` properties: NEVER suppress per-key when the parent object changed
        // (KEP-4008 only ratchets `required` when the whole enclosing object `subtree_eq`s).
        let saved_len = self.path.len();
        for &req_idx in self.schema.required_slice(sn.required) {
            let key = self.schema.str_by_idx(req_idx);
            if val.field(key).is_none() {
                push_field_path(&mut self.path, key);
                self.errs.push_parts(
                    ValidationErrorKind::Required,
                    self.path.clone(),
                    "Required value",
                );
                self.path.truncate(saved_len);
            }
        }

        let is_crd_root = depth == 0 && self.schema.crd_root && !self.raw;

        // Validate present fields against `properties` or `additionalProperties`.
        for (key, child_val) in val.object_entries() {
            // Upstream ratcheting correlates every root property but the
            // type meta (`ratcheting.go:167-168,220-221`, `isTypeMetaField`):
            // an unchanged `metadata.name` a later schema rejects is kept
            // (F-333 audit2 A2-03); ObjectMeta itself is validated apart.
            // At a `/status` validator's root too (F-333 audit2 R2-05).
            let at_start = is_crd_root || (self.start_depth > 0 && depth == self.start_depth);
            let suppress_ratchet = at_start && matches!(key, "apiVersion" | "kind");
            let old_child_id = if suppress_ratchet {
                None
            } else {
                old_obj.and_then(|oo| oo.field(key)).map(ValueRef::node_id)
            };
            push_field_path(&mut self.path, key);

            if let Some(child_schema) = self.schema.property(schema_id, key) {
                self.validate_node(child_schema, child_val.node_id(), old_child_id, depth + 1);
            } else {
                match sn.additional_props {
                    AdditionalPropsCompiled::Schema(add_schema) => {
                        self.validate_node(
                            add_schema,
                            child_val.node_id(),
                            old_child_id,
                            depth + 1,
                        );
                    }
                    AdditionalPropsCompiled::Forbidden => {
                        let is_meta_key = (is_crd_root || sn.is_embedded_resource())
                            && matches!(key, "apiVersion" | "kind" | "metadata");
                        if !is_meta_key {
                            self.errs.push_parts(
                                ValidationErrorKind::Forbidden,
                                self.path.clone(),
                                "Forbidden: additionalProperties is false",
                            );
                        }
                    }
                    AdditionalPropsCompiled::None | AdditionalPropsCompiled::AllowedAny => {}
                }
            }

            self.path.truncate(saved_len);
        }
    }

    fn check_embedded_resource_header(&mut self, val: ValueRef<'_>) {
        let saved_len = self.path.len();

        // 1. `apiVersion`: required non-empty string matching `<version>` or `<group>/<version>`.
        push_field_path(&mut self.path, "apiVersion");
        match val.field("apiVersion") {
            None => {
                self.errs.push_parts(
                    ValidationErrorKind::Required,
                    self.path.clone(),
                    "Required value: embedded resource must specify `apiVersion`",
                );
            }
            Some(v) => match v.as_str() {
                None => {
                    self.errs.push_parts(
                        ValidationErrorKind::TypeInvalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {}: expected string for embedded resource `apiVersion`",
                            v.kind().as_str()
                        ),
                    );
                }
                Some("") => {
                    self.errs.push_parts(
                        ValidationErrorKind::Required,
                        self.path.clone(),
                        "Required value: embedded resource `apiVersion` must be non-empty",
                    );
                }
                Some(s) if !is_valid_api_version(s) => {
                    self.errs.push_parts(
                        ValidationErrorKind::Invalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {s:?}: embedded resource `apiVersion` must be <version> or <group>/<version>"
                        ),
                    );
                }
                Some(_) => {}
            },
        }
        self.path.truncate(saved_len);

        // 2. `kind`: required non-empty string.
        push_field_path(&mut self.path, "kind");
        match val.field("kind") {
            None => {
                self.errs.push_parts(
                    ValidationErrorKind::Required,
                    self.path.clone(),
                    "Required value: embedded resource must specify `kind`",
                );
            }
            Some(v) => match v.as_str() {
                None => {
                    self.errs.push_parts(
                        ValidationErrorKind::TypeInvalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {}: expected string for embedded resource `kind`",
                            v.kind().as_str()
                        ),
                    );
                }
                Some("") => {
                    self.errs.push_parts(
                        ValidationErrorKind::Required,
                        self.path.clone(),
                        "Required value: embedded resource `kind` must be non-empty",
                    );
                }
                Some(_) => {}
            },
        }
        self.path.truncate(saved_len);

        // 3. Basic `metadata` validation (`name`, `namespace`, `labels`, `annotations`).
        if let Some(meta) = val.field("metadata") {
            if !meta.is_null() {
                push_field_path(&mut self.path, "metadata");
                self.check_embedded_metadata(meta);
                self.path.truncate(saved_len);
            }
        }
    }

    fn check_embedded_metadata(&mut self, meta: ValueRef<'_>) {
        if meta.kind() != ValueKind::Object {
            self.errs.push_parts(
                ValidationErrorKind::TypeInvalid,
                self.path.clone(),
                format!(
                    "Invalid value: {}: embedded resource `metadata` must be an object",
                    meta.kind().as_str()
                ),
            );
            return;
        }
        let meta_len = self.path.len();
        for field in ["name", "namespace"] {
            if let Some(v) = meta.field(field) {
                if !v.is_null() && v.kind() != ValueKind::String {
                    push_field_path(&mut self.path, field);
                    self.errs.push_parts(
                        ValidationErrorKind::TypeInvalid,
                        self.path.clone(),
                        format!(
                            "Invalid value: {}: expected string for metadata.{field}",
                            v.kind().as_str()
                        ),
                    );
                    self.path.truncate(meta_len);
                }
            }
        }
        for map_field in ["labels", "annotations"] {
            if let Some(map_val) = meta.field(map_field) {
                if !map_val.is_null() {
                    push_field_path(&mut self.path, map_field);
                    if map_val.kind() != ValueKind::Object {
                        self.errs.push_parts(
                            ValidationErrorKind::TypeInvalid,
                            self.path.clone(),
                            format!(
                                "Invalid value: {}: expected object for metadata.{map_field}",
                                map_val.kind().as_str()
                            ),
                        );
                    } else {
                        let map_len = self.path.len();
                        for (k, v) in map_val.object_entries() {
                            if v.kind() != ValueKind::String {
                                push_field_path(&mut self.path, k);
                                self.errs.push_parts(
                                    ValidationErrorKind::TypeInvalid,
                                    self.path.clone(),
                                    format!(
                                        "Invalid value: {}: expected string value in metadata.{map_field}",
                                        v.kind().as_str()
                                    ),
                                );
                                self.path.truncate(map_len);
                            }
                        }
                    }
                    self.path.truncate(meta_len);
                }
            }
        }
    }

    fn check_combinators(&mut self, sn: &SchemaNode, node_id: NodeId, depth: usize) {
        // Persisted validation skips format checks, so a combinator whose
        // outcome depends on a format is omitted as a whole (F-333 audit2
        // R2-01): under `not` or `oneOf` a format that always passes would
        // turn a valid value invalid. An `allOf` arm is an independent
        // conjunct: only arms with a format are omitted.
        let schema = self.schema;
        let omitted = |span: SchemaSpan| {
            !self.formats
                && schema
                    .child_slice(span)
                    .iter()
                    .any(|&id| schema.is_format_dependent(id))
        };
        let (skip_any, skip_one) = (omitted(sn.any_of), omitted(sn.one_of));
        let skip_not = !self.formats && sn.not.is_some_and(|id| schema.is_format_dependent(id));

        // `allOf`: must satisfy every subschema (no ratcheting inside combinators once the
        // enclosing node changed).
        for &sub_id in schema.child_slice(sn.all_of) {
            if self.formats || !schema.is_format_dependent(sub_id) {
                self.validate_node(sub_id, node_id, None, depth + 1);
            }
        }

        // `anyOf`: must satisfy at least one subschema.
        let any_slice: &[SchemaNodeId] = if skip_any {
            &[]
        } else {
            schema.child_slice(sn.any_of)
        };
        if !any_slice.is_empty() {
            let mut depth_hit = false;
            let ok = any_slice.iter().any(|&sub_id| {
                let (errs, exceeded) = self.probe_subschema(sub_id, node_id, depth + 1);
                depth_hit |= exceeded;
                errs.is_empty() && !exceeded
            });
            if depth_hit {
                self.depth_exceeded = true;
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: nesting depth exceeds maximum limit {MAX_VALIDATE_DEPTH}"
                    ),
                );
            } else if !ok {
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    "Invalid value: must validate at least one schema (anyOf)",
                );
            }
        }

        // `oneOf`: must satisfy exactly one subschema.
        let one_slice: &[SchemaNodeId] = if skip_one {
            &[]
        } else {
            schema.child_slice(sn.one_of)
        };
        if !one_slice.is_empty() {
            let mut depth_hit = false;
            let mut matches = 0usize;
            for &sub_id in one_slice {
                let (errs, exceeded) = self.probe_subschema(sub_id, node_id, depth + 1);
                depth_hit |= exceeded;
                if errs.is_empty() && !exceeded {
                    matches += 1;
                }
            }
            if depth_hit {
                self.depth_exceeded = true;
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: nesting depth exceeds maximum limit {MAX_VALIDATE_DEPTH}"
                    ),
                );
            } else if matches != 1 {
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: must validate one and only one schema (oneOf); matched {matches}"
                    ),
                );
            }
        }

        // `not`: must fail the subschema (and never silently pass on depth overflow).
        if let Some(not_id) = sn.not.filter(|_| !skip_not) {
            let (errs, exceeded) = self.probe_subschema(not_id, node_id, depth + 1);
            if exceeded {
                self.depth_exceeded = true;
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    format!(
                        "Invalid value: nesting depth exceeds maximum limit {MAX_VALIDATE_DEPTH}"
                    ),
                );
            } else if errs.is_empty() {
                self.errs.push_parts(
                    ValidationErrorKind::Invalid,
                    self.path.clone(),
                    "Invalid value: must not validate against `not` schema",
                );
            }
        }
    }

    fn probe_subschema(
        &self,
        sub_id: SchemaNodeId,
        node_id: NodeId,
        depth: usize,
    ) -> (ErrorList, bool) {
        let mut probe_errs = ErrorList::new();
        let mut sub_ctx = ValidateCtx {
            schema: self.schema,
            doc: self.doc,
            old_doc: None,
            path: self.path.clone(),
            errs: &mut probe_errs,
            depth_exceeded: false,
            raw: self.raw,
            formats: self.formats,
            start_depth: self.start_depth,
        };
        sub_ctx.validate_node(sub_id, node_id, None, depth);
        let exceeded = sub_ctx.depth_exceeded;
        (probe_errs, exceeded)
    }
}

/// Whether upstream keeps `sn`'s string format (`formats.go:93-124`): a
/// validated string format on a `string` or untyped node. An int-or-string
/// union counts as untyped whatever `type` it declares: upstream gives it
/// the effective type `[integer,string]` first (`validation.go:261-269`,
/// F-333 audit2 R2-02); its integers never meet a string format.
fn kept_string_format(sn: &SchemaNode) -> bool {
    sn.format.is_some_and(FormatKind::is_string_format)
        && (sn.is_int_or_string() || matches!(sn.schema_type, None | Some(SchemaType::String)))
}

fn push_field_path(path: &mut String, key: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.push_str(key);
}

#[inline]
fn normalize_zero(f: f64) -> f64 {
    if f.to_bits() == (-0.0f64).to_bits() {
        0.0f64
    } else {
        f
    }
}

/// `IsValueValidAgainstRange`'s capacity check (`validate/values.go:329-375`)
/// on the value's string form: `swag.ConvertInt32` / `ConvertInt64`
/// (`strconv.ParseInt`) for integers, `ConvertFloat32`
/// (`strconv.ParseFloat(s, 32)`, an error once the value rounds past
/// float32) for `float`; `double` and other numbers are not checked.
fn fits_range(type_name: &str, format: &str, rep: &str) -> bool {
    match (type_name, format) {
        ("integer", "int32") => rep.parse::<i32>().is_ok(),
        ("integer", _) => rep.parse::<i64>().is_ok(),
        ("number", "float") => rep.parse::<f32>().is_ok_and(f32::is_finite),
        _ => true,
    }
}

/// The string `IsValueValidAgainstRange` checks a decoded JSON number as:
/// `swag.FormatInt64` for an int64, `swag.FormatFloat64`
/// (`strconv.FormatFloat(v, 'f', -1, 64)`) for a float64, which is what Go
/// decodes an integer past int64 into.
fn go_number_string(node: DynNode) -> String {
    match node {
        DynNode::Int(v) => v.to_string(),
        DynNode::Uint(v) => {
            // Go holds an integer past int64 as float64.
            #[allow(clippy::cast_precision_loss)]
            let f = v as f64;
            go_float_string(f)
        }
        DynNode::Float(v) => go_float_string(v),
        _ => String::new(),
    }
}

/// `strconv.FormatFloat(v, 'f', -1, 64)`: the shortest digits that round-trip,
/// never an exponent (Rust's `Display` for `f64`).
fn go_float_string(v: f64) -> String {
    v.to_string()
}

fn format_numeric_node(node: DynNode) -> String {
    match node {
        DynNode::Int(v) => v.to_string(),
        DynNode::Uint(v) => v.to_string(),
        DynNode::Float(v) => v.to_string(),
        _ => "number".to_owned(),
    }
}

/// Renders a rejected value like upstream `field.Error.ErrorBody`: strings are
/// `%q`-quoted, numbers/booleans print bare, and everything else (`null`,
/// objects, arrays) is its JSON (`json.Marshal`) — `null` prints as `null`.
fn format_bad_value(val: ValueRef<'_>) -> String {
    match val.raw() {
        DynNode::Null => "null".to_owned(),
        DynNode::Bool(b) => b.to_string(),
        n @ (DynNode::Int(_) | DynNode::Uint(_) | DynNode::Float(_)) => format_numeric_node(n),
        DynNode::String(_) => format!("{:?}", val.as_str().unwrap_or_default()),
        DynNode::Array(_) | DynNode::Object(_) => {
            let mut buf = Vec::new();
            val.doc().encode_node_canonical(val.node_id(), &mut buf);
            String::from_utf8(buf).unwrap_or_default()
        }
    }
}

/// Renders one allowed `enum` value like upstream: string values are quoted verbatim,
/// any other value is JSON-encoded and then quoted (`"1"`, `"null"`, `"true"`).
fn format_enum_candidate(cand: &DynDoc) -> String {
    match cand.root_ref().as_str() {
        Some(s) => format!("{s:?}"),
        None => format!("{:?}", cand.to_canonical_json()),
    }
}

/// Exact comparison of a numeric [`DynNode`] against a finite `f64` bound with zero
/// precision loss above `2^53` and `-0.0 == 0.0` semantics.
fn cmp_node_to_f64(node: DynNode, bound: f64) -> Option<Ordering> {
    let f = normalize_zero(bound);
    if !f.is_finite() {
        return None;
    }
    match node {
        DynNode::Int(i) => Some(cmp_i64_f64(i, f)),
        DynNode::Uint(u) => Some(cmp_u64_f64(u, f)),
        DynNode::Float(x) => Some(normalize_zero(x).total_cmp(&f)),
        _ => None,
    }
}

fn cmp_i64_f64(i: i64, f: f64) -> Ordering {
    const MIN_I64_F64: f64 = f64::from_bits(0xc3e0_0000_0000_0000); // -2^63
    const MAX_I64_EXCL_F64: f64 = f64::from_bits(0x43e0_0000_0000_0000); // +2^63
    if f < MIN_I64_F64 {
        return Ordering::Greater;
    }
    if f >= MAX_I64_EXCL_F64 {
        return Ordering::Less;
    }
    let fl = f.floor();
    // `fl` is an exact integer in `[-2^63, 2^63 - 1024]`, so `as i64` is lossless.
    #[allow(clippy::cast_possible_truncation)]
    let fi = fl as i64;
    if fl.to_bits() == f.to_bits() {
        i.cmp(&fi)
    } else if i <= fi {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

fn cmp_u64_f64(u: u64, f: f64) -> Ordering {
    const MAX_U64_EXCL_F64: f64 = f64::from_bits(0x43f0_0000_0000_0000); // 2^64
    if f < 0.0 {
        return Ordering::Greater;
    }
    if f >= MAX_U64_EXCL_F64 {
        return Ordering::Less;
    }
    let fl = f.floor();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fu = fl as u64;
    if fl.to_bits() == f.to_bits() {
        u.cmp(&fu)
    } else if u <= fu {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

/// Returns `true` for finite integral `f64` literals within the safe `2^53 - 1` range
/// (accepting `-0.0` and rejecting non-integral or huge floats like `1e300`).
fn is_integral_float(val: ValueRef<'_>) -> bool {
    match val.raw() {
        DynNode::Float(f) => {
            let f = normalize_zero(f);
            f.is_finite() && f.fract().to_bits() == 0 && f.abs() <= MAX_SAFE_INT_F64
        }
        _ => false,
    }
}

fn is_multiple_of(node: DynNode, multiple: f64) -> bool {
    const MAX_U64_EXCL_F64: f64 = f64::from_bits(0x43f0_0000_0000_0000); // 2^64
    let multiple = normalize_zero(multiple);
    if !multiple.is_finite() || multiple <= 0.0 {
        return false;
    }

    match node {
        // Exact integer divisibility in `u128` without ever casting `i64`/`u64` to `f64`.
        DynNode::Int(v) => is_int_multiple_of(u128::from(v.unsigned_abs()), multiple),
        DynNode::Uint(v) => is_int_multiple_of(u128::from(v), multiple),
        DynNode::Float(f) => {
            let num = normalize_zero(f);
            if !num.is_finite() {
                return false;
            }
            let num_abs = num.abs();
            if num_abs.to_bits() == 0 {
                return true;
            }
            if multiple.fract().to_bits() == 0 && multiple < MAX_U64_EXCL_F64 {
                // IEEE-754 floating-point remainder is mathematically exact.
                return (num_abs % multiple).to_bits() == 0;
            }
            // Safe remainder check: IEEE-754 `%` is exact, and tolerance never scales past `1e-6 * multiple`.
            let rem = num_abs % multiple;
            let dist = rem.min((multiple - rem).abs());
            let eps = (num_abs.max(multiple) * 1e-12).min(multiple * 1e-6);
            dist <= eps
        }
        _ => false,
    }
}

/// Exact mathematical divisibility test for an integer magnitude `u <= u64::MAX` against any
/// finite positive `multiple: f64`, avoiding `i64`/`u64 -> f64` precision loss above `2^53`.
fn is_int_multiple_of(u: u128, multiple: f64) -> bool {
    if u == 0 {
        return true;
    }
    // Decompose IEEE-754 positive finite `multiple` into exact `m_odd * 2^eff_e` (`m_odd` odd).
    let bits = multiple.to_bits();
    let exp_bits = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let frac = bits & ((1u64 << 52) - 1);
    let (m, e): (u64, i32) = if exp_bits == 0 {
        (frac, -1074)
    } else {
        ((1u64 << 52) | frac, exp_bits - 1075)
    };
    if m == 0 {
        return false;
    }
    let tz = m.trailing_zeros();
    let m_odd = m >> tz;
    let eff_e = e + i32::try_from(tz).unwrap_or(0);

    // 1. Exact integer `multiple = m_odd * 2^eff_e`.
    if eff_e >= 0 {
        let Ok(shift) = u32::try_from(eff_e) else {
            return false;
        };
        if shift >= 64 {
            // `m_odd >= 1`, so `multiple >= 2^64 > u64::MAX >= u > 0`.
            return false;
        }
        let denom = u128::from(m_odd) << shift;
        return u % denom == 0;
    }

    // 2. Exact dyadic fraction (`m_odd <= 2^32`, or small binary denominator `-eff_e <= 10`,
    //    covering e.g. `0.5`, `1.5`, `0.25`, `0.125`, `2^-50`, and `1000000000000000.125`).
    // Since `m_odd` is odd and `gcd(2^k, m_odd) == 1`, `(u * 2^k) % m_odd == 0` iff `u % m_odd == 0`.
    if m_odd <= (1u64 << 32) || eff_e >= -10 {
        return u % u128::from(m_odd) == 0;
    }

    // 3. Non-dyadic decimal fraction (e.g. `0.1`, `0.01`, `0.3`, `1.2`).
    // Format the shortest exact round-trip decimal `p * 10^exp10` (`1 <= p < 10^17`) on the stack
    // and check `(u * 10^s) % p == 0` via `u128` modular arithmetic with zero overflow.
    let mut buf = StackFmtBuf::<64>::new();
    if core::fmt::Write::write_fmt(&mut buf, format_args!("{multiple:e}")).is_err() {
        return false;
    }
    let Some((p, exp10)) = parse_sci_decimal(buf.as_bytes()) else {
        return false;
    };
    if exp10 >= 0 {
        let Ok(shift10) = u32::try_from(exp10) else {
            return false;
        };
        if shift10 >= 20 {
            return false;
        }
        let Some(denom) = p.checked_mul(10u128.pow(shift10)) else {
            return false;
        };
        return u % denom == 0;
    }
    let s = exp10.unsigned_abs();
    let pow10_mod = mod_pow_u128(10, s, p);
    ((u % p) * pow10_mod) % p == 0
}

fn parse_sci_decimal(bytes: &[u8]) -> Option<(u128, i32)> {
    let e_pos = bytes.iter().position(|&b| b == b'e' || b == b'E')?;
    let mant = bytes.get(..e_pos)?;
    let exp_bytes = bytes.get(e_pos + 1..)?;
    let exp_str = core::str::from_utf8(exp_bytes).ok()?;
    let mut exp10 = exp_str.parse::<i32>().ok()?;

    let mut digits: u128 = 0;
    let mut frac_digits: i32 = 0;
    let mut seen_dot = false;
    for &b in mant {
        if b == b'.' {
            if seen_dot {
                return None;
            }
            seen_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        digits = digits.checked_mul(10)?.checked_add(u128::from(b - b'0'))?;
        if seen_dot {
            frac_digits = frac_digits.checked_add(1)?;
        }
    }
    if digits == 0 {
        return None;
    }
    exp10 = exp10.checked_sub(frac_digits)?;
    Some((digits, exp10))
}

fn mod_pow_u128(mut base: u128, mut exp: u32, modulus: u128) -> u128 {
    if modulus <= 1 {
        return 0;
    }
    let mut acc: u128 = 1 % modulus;
    base %= modulus;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }
    acc
}

struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmtBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl<const N: usize> core::fmt::Write for StackFmtBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.saturating_add(bytes.len());
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(core::fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Computes a JSON-numeric canonical hash for a `DynDoc` node so `Int(1) == Float(1.0)`
/// and `Int(0) == Float(-0.0)` always land in the same hash bucket. When `wire_old_floats`
/// is true, floats whose Go wire token is a signed integer are hashed as that integer so
/// an unchanged `list-type=map` item keyed by a legacy float correlates with its served token.
fn hash_node_json_numeric(
    doc: &DynDoc,
    root_id: NodeId,
    seed: &RandomState,
    wire_old_floats: bool,
) -> u64 {
    let mut hasher = seed.build_hasher();
    let mut stack: Vec<(NodeId, usize)> = Vec::with_capacity(8);
    stack.push((root_id, 0));

    while let Some((id, depth)) = stack.pop() {
        if depth > MAX_VALIDATE_DEPTH {
            0xffu8.hash(&mut hasher);
            continue;
        }
        let Some(node) = doc.node(id) else {
            0u8.hash(&mut hasher);
            continue;
        };
        match node {
            DynNode::Null => 1u8.hash(&mut hasher),
            DynNode::Bool(b) => {
                2u8.hash(&mut hasher);
                b.hash(&mut hasher);
            }
            DynNode::Int(v) => hash_canonical_int(v, &mut hasher),
            DynNode::Uint(v) => hash_canonical_uint(v, &mut hasher),
            DynNode::Float(f) => {
                if wire_old_floats {
                    if let Some(i) = crate::stored_ratchet::wire_integer(f) {
                        hash_canonical_int(i, &mut hasher);
                        continue;
                    }
                }
                hash_canonical_float(f, &mut hasher);
            }
            DynNode::String(sp) => {
                6u8.hash(&mut hasher);
                doc.get(id).and_then(ValueRef::as_str).hash(&mut hasher);
                let _ = sp;
            }
            DynNode::Array(_) => {
                7u8.hash(&mut hasher);
                if let Some(arr) = doc.get(id).and_then(ValueRef::as_array_ids) {
                    arr.len().hash(&mut hasher);
                    for &elem in arr.iter().rev() {
                        stack.push((elem, depth + 1));
                    }
                }
            }
            DynNode::Object(_) => {
                8u8.hash(&mut hasher);
                if let Some(obj) = doc.get(id) {
                    obj.len().hash(&mut hasher);
                    // Entries are already key-sorted in `DynDoc`, so forward push is deterministic.
                    for (k, v) in obj.object_entries() {
                        k.hash(&mut hasher);
                        stack.push((v.node_id(), depth + 1));
                    }
                }
            }
        }
    }
    hasher.finish()
}

fn hash_canonical_int(v: i64, hasher: &mut impl Hasher) {
    if let Ok(u) = u64::try_from(v) {
        hash_canonical_uint(u, hasher);
    } else {
        3u8.hash(hasher);
        v.hash(hasher);
    }
}

fn hash_canonical_uint(u: u64, hasher: &mut impl Hasher) {
    4u8.hash(hasher);
    u.hash(hasher);
}

fn hash_canonical_float(f: f64, hasher: &mut impl Hasher) {
    const MIN_I64_F64: f64 = f64::from_bits(0xc3e0_0000_0000_0000);
    const MAX_U64_EXCL_F64: f64 = f64::from_bits(0x43f0_0000_0000_0000);
    let f = normalize_zero(f);
    if f.is_finite() && f.fract().to_bits() == 0 {
        if (0.0..MAX_U64_EXCL_F64).contains(&f) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let u = f as u64;
            hash_canonical_uint(u, hasher);
            return;
        }
        if (MIN_I64_F64..0.0).contains(&f) {
            #[allow(clippy::cast_possible_truncation)]
            let i = f as i64;
            hash_canonical_int(i, hasher);
            return;
        }
    }
    5u8.hash(hasher);
    f.to_bits().hash(hasher);
}

fn hash_map_key_tuple(
    schema: &CompiledSchema,
    doc: &DynDoc,
    obj: ValueRef<'_>,
    map_keys: &[u32],
    seed: &RandomState,
    wire_old_floats: bool,
) -> u64 {
    let mut hasher = seed.build_hasher();
    for &kidx in map_keys {
        let key = schema.str_by_idx(kidx);
        match obj.field(key) {
            Some(v) => {
                1u8.hash(&mut hasher);
                hash_node_json_numeric(doc, v.node_id(), seed, wire_old_floats).hash(&mut hasher);
            }
            None => {
                // `Unspecified` sentinel for missing map key.
                0u8.hash(&mut hasher);
            }
        }
    }
    hasher.finish()
}

fn is_valid_api_version(s: &str) -> bool {
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    match s.split_once('/') {
        None => true,
        Some((group, version)) => {
            !group.is_empty() && !version.is_empty() && !version.contains('/')
        }
    }
}

#[cfg(test)]
mod openapi_tests {
    use super::*;
    use rk_api_meta::validation::BadValue;

    /// `(kind, field, bad value)` of every error of `value` at node `p`.
    fn check(p: &str, value: &str) -> Vec<(ValidationErrorKind, String, BadValue)> {
        let schema = CompiledSchema::from_json_str(&format!(
            r#"{{"type": "object", "properties": {{"p": {p}}}}}"#
        ))
        .expect("compile");
        let node = schema.property(schema.root(), "p").expect("p");
        let value = DynDoc::parse_str(value).expect("value");
        schema
            .validate_openapi_value(node, &value)
            .into_iter()
            .map(|e| (e.kind, e.field, e.bad_value))
            .collect()
    }

    fn type_invalid(field: &str, value: &str) -> Vec<(ValidationErrorKind, String, BadValue)> {
        vec![(
            ValidationErrorKind::TypeInvalid,
            field.to_owned(),
            BadValue::Str(value.to_owned()),
        )]
    }

    /// F-320 audit2 R6-2: a default meets its declared type; int-or-string
    /// is only a vendor extension there.
    #[test]
    fn f320_r7_openapi_values_keep_the_declared_type() {
        let p = r#"{"type": "string", "x-kubernetes-int-or-string": true}"#;
        assert_eq!(check(p, "7"), type_invalid("", "integer"));
        assert_eq!(check(p, r#""7""#), vec![]);
        let untyped = r#"{"x-kubernetes-int-or-string": true}"#;
        assert_eq!(check(untyped, "7"), vec![]);
        assert_eq!(check(untyped, "true"), vec![]);
        // `null` meets only the type and enum checks.
        assert_eq!(
            check(r#"{"type": "string"}"#, "null"),
            type_invalid("", "null")
        );
        assert_eq!(
            check(r#"{"type": "string", "nullable": true}"#, "null"),
            vec![]
        );
    }

    /// F-320 audit2 R6-4: the supplied value is checked as it is; nothing is
    /// defaulted into it first.
    #[test]
    fn f320_r7_openapi_values_are_not_defaulted_first() {
        let required = r#"{"type": "object", "required": ["x"],
            "properties": {"x": {"type": "string", "default": "a"}}}"#;
        assert_eq!(
            check(required, "{}"),
            vec![(
                ValidationErrorKind::Required,
                "x".to_owned(),
                BadValue::Omitted
            )]
        );
        let max = r#"{"type": "object", "maxProperties": 1, "properties": {
            "x": {"type": "string"}, "y": {"type": "string", "default": "b"}}}"#;
        assert_eq!(check(max, r#"{"x": "a"}"#), vec![]);
    }

    /// F-333 audit2 R2-03/R2-04 (shared with F-320 r7 M2): kube-openapi's
    /// raw type and format decisions (`validate/type.go:139-170`), and a
    /// format failure is `FieldValueTypeInvalid` with its value.
    #[test]
    fn f320_r7_openapi_values_use_raw_format_semantics() {
        // An untyped formatted node rejects an int64 (`type.go:160-163`).
        let ios = r#"{"x-kubernetes-int-or-string": true, "format": "ipv4"}"#;
        assert_eq!(check(ios, "7"), type_invalid("", "int64"));
        assert_eq!(check(ios, r#""10.0.0.1""#), vec![]);
        assert_eq!(check(ios, r#""no""#), type_invalid("", "no"));
        // A non-numeric formatted node accepts strings and arrays whatever
        // its type (`type.go:165-167`).
        assert_eq!(
            check(r#"{"type": "string", "format": "custom-x"}"#, "[1]"),
            vec![]
        );
        assert_eq!(
            check(r#"{"type": "string", "format": "custom-x"}"#, "{}"),
            type_invalid("", "")
        );
        // The matching Go format admits an integer on an untyped node, whose
        // empty type then refuses it (`type.go:169-171`).
        assert_eq!(
            check(
                r#"{"x-kubernetes-int-or-string": true, "format": "int64"}"#,
                "7"
            ),
            type_invalid("", "integer")
        );
        // F-320 audit2 R7-4: a float64 is named `float64`, and a raw
        // `float64` format admits it where `double` does not.
        assert_eq!(check(ios, "2.5"), type_invalid("", "float64"));
        let schema = CompiledSchema::from_json_str(&format!(
            r#"{{"type": "object", "properties": {{"p": {ios}}}}}"#
        ))
        .expect("compile");
        let node = schema.property(schema.root(), "p").expect("p");
        let errs = schema.validate_openapi_value(node, &DynDoc::parse_str("2.5").expect("v"));
        let details: Vec<&str> = errs.iter().map(|e| e.detail.as_str()).collect();
        assert!(
            details.len() == 1
                && details
                    .iter()
                    .all(|d| d.ends_with(r#"must be of type ipv4: "float64""#)
                        && !d.contains("double")),
            "{details:?}"
        );
        // For an integer node kube-openapi runs the type validator
        // and the independent int64 range check (validator.go:151).
        // The latter cannot parse "2.5", even with a mismatched format.
        for (format, bad_type) in [("double", "float64"), ("float64", "number")] {
            let p = format!(r#"{{"type": "integer", "format": "{format}"}}"#);
            let mut expected = type_invalid("", bad_type);
            expected.push((
                ValidationErrorKind::Invalid,
                String::new(),
                BadValue::Str(String::new()),
            ));
            assert_eq!(check(&p, "2.5"), expected, "{format}");
        }
        // Nested: the path is relative to the value.
        let nested = r#"{"type": "object", "properties": {"d": {"type": "string", "format": "date"},
            "l": {"type": "array", "items": {"type": "string", "format": "uuid"}}}}"#;
        let mut errs = check(nested, r#"{"d": "nope", "l": ["x"]}"#);
        errs.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            errs,
            vec![
                (
                    ValidationErrorKind::TypeInvalid,
                    "d".to_owned(),
                    BadValue::Str("nope".to_owned())
                ),
                (
                    ValidationErrorKind::TypeInvalid,
                    "l[0]".to_owned(),
                    BadValue::Str("x".to_owned())
                ),
            ]
        );
    }

    fn a2_4_ratchet_schema() -> CompiledSchema {
        CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "properties": {
                            "n": {"type": "number", "enum": [1000000000000000128, -1000000000000000128]},
                            "nested": {
                                "type": "object",
                                "properties": {
                                    "n": {"type": "number", "enum": [1000000000000000128, -1000000000000000128]},
                                    "items": {
                                        "type": "array",
                                        "x-kubernetes-list-type": "map",
                                        "x-kubernetes-list-map-keys": ["id"],
                                        "items": {
                                            "type": "object",
                                            "required": ["id"],
                                            "properties": {
                                                "id": {"type": "number", "enum": [1000000000000000128, 2]},
                                                "v": {"type": "number", "enum": [1000000000000000128, 2]}
                                            }
                                        }
                                    }
                                }
                            },
                            "i32v": {"type": "integer", "format": "int32"},
                            "tag": {"type": "string"}
                        }
                    },
                    "status": {
                        "type": "object",
                        "properties": {
                            "ready": {"type": "boolean"},
                            "n": {"type": "number", "enum": [1000000000000000128, -1000000000000000128]},
                            "kind": {"type": "number", "enum": [1000000000000000128]}
                        }
                    }
                }
            }"#,
        )
        .expect("compile")
    }

    #[test]
    fn f347_a2_4_update_ratcheting_correlates_legacy_float_wire_integer() {
        let schema = a2_4_ratchet_schema();

        for sign in ["", "-"] {
            let old_doc = DynDoc::parse_str(&format!(
                r#"{{"spec":{{"n":{sign}1.0000000000000001e+18,"nested":{{"n":{sign}1.0000000000000001e+18}},"i32v":3000000000.0,"tag":"a"}}}}"#
            ))
            .expect("old");
            let wire_doc = DynDoc::parse_str(&format!(
                r#"{{"spec":{{"n":{sign}1000000000000000100,"nested":{{"n":{sign}1000000000000000100}},"i32v":3000000000,"tag":"b"}}}}"#
            ))
            .expect("wire");
            // Unchanged legacy float served as its Go signed integer token ratchets.
            assert!(
                schema.validate_update(&wire_doc, &old_doc).is_empty(),
                "sign={sign:?}: {:?}",
                schema.validate_update(&wire_doc, &old_doc)
            );
            // New-object validation still requires exact mathematical enum match and int32 range.
            assert!(!schema.validate(&wire_doc).is_empty());
            // Persisted value findings are not loosened: original float matches enum, rewritten int does not.
            assert!(schema.persisted_value_findings(&old_doc).is_empty());
            assert!(!schema.persisted_value_findings(&wire_doc).is_empty());

            // One-unit neighbors on spec.n or i32v must fail validation.
            for bad_n in [
                format!("{sign}1000000000000000101"),
                format!("{sign}1000000000000000099"),
            ] {
                let edit_doc = DynDoc::parse_str(&format!(
                    r#"{{"spec":{{"n":{bad_n},"nested":{{"n":{sign}1000000000000000100}},"i32v":3000000000,"tag":"b"}}}}"#
                ))
                .expect("edit");
                assert!(
                    !schema.validate_update(&edit_doc, &old_doc).is_empty(),
                    "neighbor {bad_n} must fail"
                );
            }
            let edit_i32 = DynDoc::parse_str(&format!(
                r#"{{"spec":{{"n":{sign}1000000000000000100,"nested":{{"n":{sign}1000000000000000100}},"i32v":3000000001,"tag":"b"}}}}"#
            ))
            .expect("edit i32");
            assert!(!schema.validate_update(&edit_i32, &old_doc).is_empty());
        }

        // Reverse direction (old Int, new Float) must NOT falsely ratchet.
        let old_int = DynDoc::parse_str(r#"{"spec":{"i32v":3000000000}}"#).expect("old int");
        let new_flt = DynDoc::parse_str(r#"{"spec":{"i32v":3000000000.0}}"#).expect("new flt");
        assert!(!schema.validate_update(&new_flt, &old_int).is_empty());

        // list-type=map correlation with a legacy float key when another item is added.
        let old_list = DynDoc::parse_str(
            r#"{"spec":{"nested":{"items":[{"id":1.0000000000000001e+18,"v":1.0000000000000001e+18}]}}}"#,
        )
        .expect("old list");
        let new_list = DynDoc::parse_str(
            r#"{"spec":{"nested":{"items":[{"id":1000000000000000100,"v":1000000000000000100},{"id":2,"v":2}]}}}"#,
        )
        .expect("new list");
        assert!(
            schema.validate_update(&new_list, &old_list).is_empty(),
            "{:?}",
            schema.validate_update(&new_list, &old_list)
        );

        // /status counterpart and status-root exception for `kind`.
        let old_st = DynDoc::parse_str(r#"{"status":{"ready":false,"n":1.0000000000000001e+18}}"#)
            .expect("old st");
        let new_st = DynDoc::parse_str(r#"{"status":{"ready":true,"n":1000000000000000100}}"#)
            .expect("new st");
        assert!(
            schema
                .validate_update_property("status", &new_st, Some(&old_st))
                .is_empty()
        );
        let old_st_kind =
            DynDoc::parse_str(r#"{"status":{"ready":false,"kind":1.0000000000000001e+18}}"#)
                .expect("old st kind");
        let new_st_kind_same =
            DynDoc::parse_str(r#"{"status":{"ready":false,"kind":1000000000000000100}}"#)
                .expect("new st kind same");
        // Whole unchanged status ratchets.
        assert!(
            schema
                .validate_update_property("status", &new_st_kind_same, Some(&old_st_kind))
                .is_empty()
        );
        // Once status changes, `status.kind` is exempt from ratcheting at the status root.
        let new_st_kind_changed =
            DynDoc::parse_str(r#"{"status":{"ready":true,"kind":1000000000000000100}}"#)
                .expect("new st kind changed");
        assert!(
            !schema
                .validate_update_property("status", &new_st_kind_changed, Some(&old_st_kind))
                .is_empty()
        );
    }
}
