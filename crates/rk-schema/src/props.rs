//! OpenAPI v3 `JSONSchemaProps` input representation and zero-`serde_json`
//! [`DynDoc`] parser for Kubernetes `apiextensions.k8s.io/v1` CRD schemas.

use std::collections::BTreeMap;

use rk_dyndoc::{DynDoc, ValueRef};

use crate::error::{SchemaError, SchemaErrorKind, schema_err};

/// Kubernetes `x-kubernetes-list-type` extension value.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ListType {
    /// Entire list is replaced atomically (`atomic`).
    Atomic,
    /// List of unique scalar items (`set`).
    Set,
    /// List of objects keyed by `x-kubernetes-list-map-keys` (`map`).
    Map,
}

/// Kubernetes `x-kubernetes-map-type` extension value.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum MapType {
    /// Entire map is replaced atomically (`atomic`).
    Atomic,
    /// Individual map keys are merged granularly (`granular`).
    Granular,
}

/// OpenAPI v3 `additionalProperties` value: either a boolean or a nested schema.
#[derive(Clone, Debug, PartialEq)]
pub enum AdditionalProperties {
    /// `additionalProperties: true | false`.
    Allowed(bool),
    /// `additionalProperties: { ... }`.
    Schema(Box<JsonSchemaProps>),
}

/// Kubernetes `x-kubernetes-validations` CEL rule metadata preserved on compiled nodes
/// for downstream `rk-cel` evaluation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationRule {
    /// CEL expression string.
    pub rule: String,
    /// Static error message if the rule evaluates to `false`.
    pub message: Option<String>,
    /// Dynamic CEL expression producing the error message.
    pub message_expression: Option<String>,
    /// Machine-readable Kubernetes `StatusCause` reason.
    pub reason: Option<String>,
    /// Custom field path reported when the rule fails.
    pub field_path: Option<String>,
    /// Optional `optionalOldSelf` flag for transition rules.
    pub optional_old_self: Option<bool>,
}

/// CRD `subresources.scale` path specification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScaleSubresourceSpec {
    /// Required JSONPath to `.spec.replicas` (e.g., `".spec.replicas"`).
    pub spec_replicas_path: String,
    /// Required JSONPath to `.status.replicas` (e.g., `".status.replicas"`).
    pub status_replicas_path: String,
    /// Optional JSONPath to `.status.selector` (e.g., `".status.labelSelector"`).
    pub label_selector_path: Option<String>,
}

/// CRD `additionalPrinterColumns` entry specification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PrinterColumnSpec {
    /// Column display name (e.g., `"Ready"`).
    pub name: String,
    /// OpenAPI column type (`string`, `integer`, `number`, `boolean`, `date`).
    pub column_type: String,
    /// JSONPath expression (e.g., `".status.conditions[?(@.type==\"Ready\")].status"`).
    pub json_path: String,
    /// Display priority (`0` = standard, `> 0` = wide).
    pub priority: i32,
}

/// OpenAPI v3 structural schema properties (`apiextensions.k8s.io/v1` `JSONSchemaProps`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonSchemaProps {
    /// OpenAPI type (`"object"`, `"array"`, `"string"`, `"integer"`, `"number"`, `"boolean"`).
    pub schema_type: Option<String>,
    /// OpenAPI format (`"int32"`, `"int64"`, `"float"`, `"double"`, `"byte"`, `"date"`, `"date-time"`, `"password"`).
    pub format: Option<String>,
    /// Optional schema title.
    pub title: Option<String>,
    /// Optional schema description.
    pub description: Option<String>,
    /// Pre-parsed default value (`DynDoc`).
    pub default: Option<DynDoc>,
    /// Whether JSON `null` is permitted for this field.
    pub nullable: bool,
    /// Required property names for `object` nodes.
    pub required: Vec<String>,
    /// Declared object properties (sorted by name).
    pub properties: BTreeMap<String, JsonSchemaProps>,
    /// OpenAPI `additionalProperties`.
    pub additional_properties: Option<AdditionalProperties>,
    /// Array item schema (`items`).
    pub items: Option<Box<JsonSchemaProps>>,
    /// Allowed enum values (`DynDoc` per entry).
    pub enum_values: Vec<DynDoc>,
    /// Numeric minimum bound.
    pub minimum: Option<f64>,
    /// Numeric maximum bound.
    pub maximum: Option<f64>,
    /// Whether `minimum` is strict (`>`).
    pub exclusive_minimum: bool,
    /// Whether `maximum` is strict (`<`).
    pub exclusive_maximum: bool,
    /// Numeric divisibility constraint (`> 0`).
    pub multiple_of: Option<f64>,
    /// Minimum string length in Unicode scalar values.
    pub min_length: Option<u64>,
    /// Maximum string length in Unicode scalar values.
    pub max_length: Option<u64>,
    /// Regular expression constraint (`pattern`).
    pub pattern: Option<String>,
    /// Minimum array length.
    pub min_items: Option<u64>,
    /// Maximum array length.
    pub max_items: Option<u64>,
    /// Whether array elements must be unique.
    pub unique_items: bool,
    /// Minimum object property count.
    pub min_properties: Option<u64>,
    /// Maximum object property count.
    pub max_properties: Option<u64>,
    /// `allOf` subschemas.
    pub all_of: Vec<JsonSchemaProps>,
    /// `anyOf` subschemas.
    pub any_of: Vec<JsonSchemaProps>,
    /// `oneOf` subschemas.
    pub one_of: Vec<JsonSchemaProps>,
    /// `not` subschema.
    pub not: Option<Box<JsonSchemaProps>>,
    /// `x-kubernetes-preserve-unknown-fields`.
    pub x_kubernetes_preserve_unknown_fields: Option<bool>,
    /// `x-kubernetes-embedded-resource`.
    pub x_kubernetes_embedded_resource: bool,
    /// `x-kubernetes-int-or-string`.
    pub x_kubernetes_int_or_string: bool,
    /// `x-kubernetes-list-type`.
    pub x_kubernetes_list_type: Option<ListType>,
    /// `x-kubernetes-list-map-keys`.
    pub x_kubernetes_list_map_keys: Vec<String>,
    /// `x-kubernetes-map-type`.
    pub x_kubernetes_map_type: Option<MapType>,
    /// `x-kubernetes-validations` metadata.
    pub x_kubernetes_validations: Vec<ValidationRule>,
}

impl JsonSchemaProps {
    /// Parses an OpenAPI v3 `JSONSchemaProps` JSON payload using [`DynDoc`].
    pub fn from_json(bytes: &[u8]) -> Result<Self, SchemaError> {
        let doc = DynDoc::parse(bytes).map_err(|e| {
            schema_err(
                SchemaErrorKind::InvalidJson,
                "",
                format!("failed to parse schema JSON: {e}"),
            )
        })?;
        Self::from_dyndoc(&doc)
    }

    /// Parses an OpenAPI v3 `JSONSchemaProps` JSON UTF-8 string.
    pub fn from_json_str(json: &str) -> Result<Self, SchemaError> {
        Self::from_json(json.as_bytes())
    }

    /// Parses an OpenAPI v3 `JSONSchemaProps` from an already-parsed [`DynDoc`].
    pub fn from_dyndoc(doc: &DynDoc) -> Result<Self, SchemaError> {
        parse_props_value(doc.root_ref(), "", 0)
    }
}

const MAX_SCHEMA_DEPTH: usize = 128;

/// OpenAPI / JSON Schema keywords forbidden in Kubernetes structural schemas.
const FORBIDDEN_KEYWORDS: &[&str] = &[
    "$ref",
    "patternProperties",
    "dependencies",
    "definitions",
    "additionalItems",
    "id",
    "$schema",
];

fn parse_props_value(
    val: ValueRef<'_>,
    path: &str,
    depth: usize,
) -> Result<JsonSchemaProps, SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(schema_err(
            SchemaErrorKind::DepthLimitExceeded,
            path,
            "schema nesting depth exceeds limit",
        ));
    }
    if val.kind() != rk_dyndoc::ValueKind::Object {
        return Err(schema_err(
            SchemaErrorKind::InvalidJson,
            path,
            format!("schema node must be an object, got {}", val.kind().as_str()),
        ));
    }

    for &kw in FORBIDDEN_KEYWORDS {
        if val.field(kw).is_some_and(|v| !v.is_null()) {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                child_path(path, kw),
                format!("keyword `{kw}` is forbidden in Kubernetes structural schemas"),
            ));
        }
    }

    let mut out = JsonSchemaProps::default();
    parse_scalar_fields(val, path, &mut out)?;
    parse_numeric_and_len_fields(val, path, &mut out)?;
    parse_k8s_extensions(val, path, &mut out)?;
    parse_structural_children(val, path, depth, &mut out)?;
    Ok(out)
}

fn parse_scalar_fields(
    val: ValueRef<'_>,
    path: &str,
    out: &mut JsonSchemaProps,
) -> Result<(), SchemaError> {
    out.schema_type = opt_string(val, "type", path)?;
    out.format = opt_string(val, "format", path)?;
    out.title = opt_string(val, "title", path)?;
    out.description = opt_string(val, "description", path)?;
    out.nullable = opt_bool(val, "nullable", path)?.unwrap_or(false);
    out.unique_items = opt_bool(val, "uniqueItems", path)?.unwrap_or(false);
    out.pattern = opt_string(val, "pattern", path)?;

    // JSON `"default": null` is treated as absent (matching Go `JSONSchemaProps.Default == nil`).
    if let Some(def) = val.field("default") {
        if !def.is_null() {
            out.default = Some(subtree_to_doc(def).map_err(|_err| {
                schema_err(
                    SchemaErrorKind::InvalidDefault,
                    child_path(path, "default"),
                    "failed to copy default value",
                )
            })?);
        }
    }

    if let Some(req) = val.field("required") {
        out.required = parse_string_array(req, &child_path(path, "required"))?;
    }

    if let Some(en) = val.field("enum") {
        if en.kind() != rk_dyndoc::ValueKind::Array {
            return Err(schema_err(
                SchemaErrorKind::InvalidJson,
                child_path(path, "enum"),
                "enum must be an array",
            ));
        }
        let mut vals = Vec::with_capacity(en.len());
        for elem in en.array_iter() {
            vals.push(subtree_to_doc(elem)?);
        }
        out.enum_values = vals;
    }

    Ok(())
}

fn parse_numeric_and_len_fields(
    val: ValueRef<'_>,
    path: &str,
    out: &mut JsonSchemaProps,
) -> Result<(), SchemaError> {
    out.minimum = opt_f64(val, "minimum", path)?;
    out.maximum = opt_f64(val, "maximum", path)?;
    out.exclusive_minimum = opt_bool(val, "exclusiveMinimum", path)?.unwrap_or(false);
    out.exclusive_maximum = opt_bool(val, "exclusiveMaximum", path)?.unwrap_or(false);
    out.multiple_of = opt_f64(val, "multipleOf", path)?;
    out.min_length = opt_u64(val, "minLength", path)?;
    out.max_length = opt_u64(val, "maxLength", path)?;
    out.min_items = opt_u64(val, "minItems", path)?;
    out.max_items = opt_u64(val, "maxItems", path)?;
    out.min_properties = opt_u64(val, "minProperties", path)?;
    out.max_properties = opt_u64(val, "maxProperties", path)?;
    Ok(())
}

fn parse_k8s_extensions(
    val: ValueRef<'_>,
    path: &str,
    out: &mut JsonSchemaProps,
) -> Result<(), SchemaError> {
    out.x_kubernetes_preserve_unknown_fields =
        opt_bool(val, "x-kubernetes-preserve-unknown-fields", path)?;
    out.x_kubernetes_embedded_resource =
        opt_bool(val, "x-kubernetes-embedded-resource", path)?.unwrap_or(false);
    out.x_kubernetes_int_or_string =
        opt_bool(val, "x-kubernetes-int-or-string", path)?.unwrap_or(false);

    if let Some(lt) = opt_string(val, "x-kubernetes-list-type", path)? {
        out.x_kubernetes_list_type = Some(match lt.as_str() {
            "atomic" => ListType::Atomic,
            "set" => ListType::Set,
            "map" => ListType::Map,
            _ => {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    child_path(path, "x-kubernetes-list-type"),
                    format!("invalid x-kubernetes-list-type {lt:?}; expected atomic, set, or map"),
                ));
            }
        });
    }

    if let Some(keys) = val.field("x-kubernetes-list-map-keys") {
        out.x_kubernetes_list_map_keys =
            parse_string_array(keys, &child_path(path, "x-kubernetes-list-map-keys"))?;
    }

    if let Some(mt) = opt_string(val, "x-kubernetes-map-type", path)? {
        out.x_kubernetes_map_type = Some(match mt.as_str() {
            "atomic" => MapType::Atomic,
            "granular" => MapType::Granular,
            _ => {
                return Err(schema_err(
                    SchemaErrorKind::StructuralViolation,
                    child_path(path, "x-kubernetes-map-type"),
                    format!("invalid x-kubernetes-map-type {mt:?}; expected atomic or granular"),
                ));
            }
        });
    }

    if let Some(rules) = val.field("x-kubernetes-validations") {
        if rules.kind() != rk_dyndoc::ValueKind::Array {
            return Err(schema_err(
                SchemaErrorKind::InvalidJson,
                child_path(path, "x-kubernetes-validations"),
                "x-kubernetes-validations must be an array",
            ));
        }
        for (i, item) in rules.array_iter().enumerate() {
            let rpath = format!("{}[{i}]", child_path(path, "x-kubernetes-validations"));
            let rule_str = opt_string(item, "rule", &rpath)?.ok_or_else(|| {
                schema_err(
                    SchemaErrorKind::InvalidJson,
                    rpath.clone(),
                    "x-kubernetes-validations entry missing `rule` string",
                )
            })?;
            out.x_kubernetes_validations.push(ValidationRule {
                rule: rule_str,
                message: opt_string(item, "message", &rpath)?,
                message_expression: opt_string(item, "messageExpression", &rpath)?,
                reason: opt_string(item, "reason", &rpath)?,
                field_path: opt_string(item, "fieldPath", &rpath)?,
                optional_old_self: opt_bool(item, "optionalOldSelf", &rpath)?,
            });
        }
    }

    Ok(())
}

fn parse_structural_children(
    val: ValueRef<'_>,
    path: &str,
    depth: usize,
    out: &mut JsonSchemaProps,
) -> Result<(), SchemaError> {
    if let Some(props) = val.field("properties") {
        if props.kind() != rk_dyndoc::ValueKind::Object {
            return Err(schema_err(
                SchemaErrorKind::InvalidJson,
                child_path(path, "properties"),
                "properties must be an object",
            ));
        }
        for (k, v) in props.object_entries() {
            let p = child_path(&child_path(path, "properties"), k);
            out.properties
                .insert(k.to_owned(), parse_props_value(v, &p, depth + 1)?);
        }
    }

    if let Some(ap) = val.field("additionalProperties") {
        let p = child_path(path, "additionalProperties");
        match ap.kind() {
            rk_dyndoc::ValueKind::Bool => {
                out.additional_properties =
                    Some(AdditionalProperties::Allowed(ap.as_bool().unwrap_or(false)));
            }
            rk_dyndoc::ValueKind::Object => {
                out.additional_properties = Some(AdditionalProperties::Schema(Box::new(
                    parse_props_value(ap, &p, depth + 1)?,
                )));
            }
            _ => {
                return Err(schema_err(
                    SchemaErrorKind::InvalidJson,
                    p,
                    "additionalProperties must be a boolean or schema object",
                ));
            }
        }
    }

    if let Some(items) = val.field("items") {
        let p = child_path(path, "items");
        if items.kind() == rk_dyndoc::ValueKind::Array {
            return Err(schema_err(
                SchemaErrorKind::StructuralViolation,
                p,
                "array-form `items` is forbidden in Kubernetes structural schemas",
            ));
        }
        out.items = Some(Box::new(parse_props_value(items, &p, depth + 1)?));
    }

    out.all_of = parse_schema_array(val, "allOf", path, depth)?;
    out.any_of = parse_schema_array(val, "anyOf", path, depth)?;
    out.one_of = parse_schema_array(val, "oneOf", path, depth)?;

    if let Some(not_val) = val.field("not") {
        let p = child_path(path, "not");
        out.not = Some(Box::new(parse_props_value(not_val, &p, depth + 1)?));
    }

    Ok(())
}

fn parse_schema_array(
    val: ValueRef<'_>,
    key: &str,
    path: &str,
    depth: usize,
) -> Result<Vec<JsonSchemaProps>, SchemaError> {
    let Some(arr) = val.field(key) else {
        return Ok(Vec::new());
    };
    let base = child_path(path, key);
    if arr.kind() != rk_dyndoc::ValueKind::Array {
        return Err(schema_err(
            SchemaErrorKind::InvalidJson,
            base,
            format!("{key} must be an array"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.array_iter().enumerate() {
        let p = format!("{base}[{i}]");
        out.push(parse_props_value(item, &p, depth + 1)?);
    }
    Ok(out)
}

fn parse_string_array(val: ValueRef<'_>, path: &str) -> Result<Vec<String>, SchemaError> {
    if val.kind() != rk_dyndoc::ValueKind::Array {
        return Err(schema_err(
            SchemaErrorKind::InvalidJson,
            path,
            "expected array of strings",
        ));
    }
    let mut out = Vec::with_capacity(val.len());
    for (i, item) in val.array_iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(schema_err(
                SchemaErrorKind::InvalidJson,
                format!("{path}[{i}]"),
                "expected string element",
            ));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn opt_string(val: ValueRef<'_>, key: &str, path: &str) -> Result<Option<String>, SchemaError> {
    let Some(v) = val.field(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_str().map(|s| Some(s.to_owned())).ok_or_else(|| {
        schema_err(
            SchemaErrorKind::InvalidJson,
            child_path(path, key),
            format!("expected string for `{key}`"),
        )
    })
}

fn opt_bool(val: ValueRef<'_>, key: &str, path: &str) -> Result<Option<bool>, SchemaError> {
    let Some(v) = val.field(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_bool().map(Some).ok_or_else(|| {
        schema_err(
            SchemaErrorKind::InvalidJson,
            child_path(path, key),
            format!("expected boolean for `{key}`"),
        )
    })
}

fn opt_f64(val: ValueRef<'_>, key: &str, path: &str) -> Result<Option<f64>, SchemaError> {
    let Some(v) = val.field(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_f64().map(Some).ok_or_else(|| {
        schema_err(
            SchemaErrorKind::InvalidJson,
            child_path(path, key),
            format!("expected number for `{key}`"),
        )
    })
}

fn opt_u64(val: ValueRef<'_>, key: &str, path: &str) -> Result<Option<u64>, SchemaError> {
    let Some(v) = val.field(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_u64().map(Some).ok_or_else(|| {
        schema_err(
            SchemaErrorKind::InvalidJson,
            child_path(path, key),
            format!("expected non-negative integer for `{key}`"),
        )
    })
}

fn subtree_to_doc(val: ValueRef<'_>) -> Result<DynDoc, SchemaError> {
    let mut buf = Vec::new();
    val.doc().encode_node_canonical(val.node_id(), &mut buf);
    DynDoc::parse(&buf).map_err(|e| {
        schema_err(
            SchemaErrorKind::InvalidJson,
            "",
            format!("failed to isolate enum subtree: {e}"),
        )
    })
}

fn child_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}
