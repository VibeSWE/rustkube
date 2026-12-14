//! Offline K3s CRD + Custom Resource corpus validator (`test-k3s-crd-corpus-offline`).
//!
//! Compiles every CRD version's `openAPIV3Schema` (structural `rk-schema`, `subresources.scale`,
//! and `additionalPrinterColumns`) together with every `x-kubernetes-validations` CEL rule
//! (`rk-cel`, enforcing KEP-2876 per-rule and per-CRD static cost budgets with enclosing
//! list/map cardinality propagation), then validates every live Custom Resource across all
//! matching CRD GVRs in `gvr-index.json` (Pass 0 GVK verification, Pass 1 decode+prune,
//! Pass 2 idempotent defaulting, Pass 3 structural validation, Pass 4 recursive CEL validation
//! for both CREATE and no-op UPDATE transition rules under Kubernetes' shared runtime budget
//! with map-list key correlation, plus Pass 5 printer-column and scale JSONPath extraction).
//!
//! Privacy invariant:
//! * Reads corpus directory strictly from `RK_K3S_CORPUS` (never hard-coded paths).
//! * Diagnostics emit ONLY GVR, page/item index, pass name, error kind/variant,
//!   schema-declared field paths, and rule indices — NEVER CR values, names, namespaces,
//!   dynamic map keys, rule source text, `messageExpression` outputs, or raw error details.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rk_cel::{
    CelErrorKind, CelType, CompileConfig, CompileEnv, CompiledProgram, CompiledRuleSet,
    DEFAULT_PER_CRD_COST_BUDGET, DEFAULT_PER_RULE_COST_BUDGET, DEFAULT_RUNTIME_COST_BUDGET,
    EvalContext, EvalScratch, EvalValue, MAX_K8S_OBJECT_BYTES, ObjectSchema, ProgramCache,
    ValidationRuleSpec,
};
use rk_dyndoc::{DynDoc, DynNode, ValueKind, ValueRef};
use rk_schema::{
    CompileOptions, CompiledPrinterColumn, CompiledScalePaths, CompiledSchema, FieldValidation,
    JsonSchemaProps, PrinterColumnSpec, ScaleSubresourceSpec, SchemaAdmission,
};

const CRD_GVR: &str = "apiextensions.k8s.io/v1/customresourcedefinitions";

/// Ancestor list correlation semantics (`x-kubernetes-list-type` + `x-kubernetes-list-map-keys`).
#[derive(Clone, Debug, Default)]
enum ListCorrelation {
    /// Atomic or set list: elements cannot be correlated for `oldSelf`.
    #[default]
    None,
    /// Map list: correlate elements across `self` and `oldSelf` by matching all listed key fields.
    MapKeys(Vec<String>),
}

/// Compiled CEL validation tree mirroring an OpenAPI v3 structural schema node.
#[derive(Debug, Default)]
struct CompiledCelNode {
    path: String,
    rule_set: Option<CompiledRuleSet>,
    list_correlation: ListCorrelation,
    properties: BTreeMap<String, CompiledCelNode>,
    additional_properties: Option<Box<CompiledCelNode>>,
    items: Option<Box<CompiledCelNode>>,
}

impl CompiledCelNode {
    fn is_empty(&self) -> bool {
        self.rule_set.is_none()
            && self.properties.is_empty()
            && self.additional_properties.is_none()
            && self.items.is_none()
    }
}

/// Lightweight trie of schema-declared property names used to sanitize Pass 3 validation
/// field paths so dynamic CR map keys or unknown field names can NEVER leak into diagnostics.
#[derive(Debug, Default)]
struct SchemaPathNode {
    properties: BTreeMap<String, SchemaPathNode>,
    additional_properties: Option<Box<SchemaPathNode>>,
    items: Option<Box<SchemaPathNode>>,
}

impl SchemaPathNode {
    fn from_openapi(val: ValueRef<'_>, depth: usize) -> Self {
        let mut node = Self::default();
        if depth > 64 || val.kind() != ValueKind::Object {
            return node;
        }
        if let Some(props) = val.field("properties") {
            if props.kind() == ValueKind::Object {
                for (k, v) in props.object_entries() {
                    node.properties
                        .insert(k.to_owned(), Self::from_openapi(v, depth + 1));
                }
            }
        }
        if let Some(ap) = val.field("additionalProperties") {
            if ap.kind() == ValueKind::Object {
                node.additional_properties = Some(Box::new(Self::from_openapi(ap, depth + 1)));
            }
        }
        if let Some(items) = val.field("items") {
            if items.kind() == ValueKind::Object {
                node.items = Some(Box::new(Self::from_openapi(items, depth + 1)));
            }
        }
        node
    }
}

/// Sanitizes a structural validation field path against `root` so ONLY schema-declared
/// property names (copied from `SchemaPathNode`), implicit Kubernetes root field names
/// (`apiVersion`, `kind`, `metadata`), `[]`, `.*`, or `<root>` are ever emitted.
/// Zero bytes from `raw_field` are ever copied directly into the output.
fn sanitize_schema_field_path(root: &SchemaPathNode, raw_field: &str) -> String {
    if raw_field.is_empty() {
        return "<root>".to_owned();
    }
    let mut out = String::new();
    let mut cur: Option<&SchemaPathNode> = Some(root);
    let mut at_root = true;
    let mut last_was_wildcard = false;

    let bytes = raw_field.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b']' {
                end += 1;
            }
            let inner = &raw_field[start..end];
            i = if end < bytes.len() { end + 1 } else { end };
            if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                out.push_str("[]");
                cur = cur.and_then(|n| n.items.as_deref());
                at_root = false;
                last_was_wildcard = false;
            } else {
                if !last_was_wildcard {
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push('*');
                    last_was_wildcard = true;
                }
                cur = cur.and_then(|n| n.additional_properties.as_deref());
                at_root = false;
            }
            continue;
        }

        let start = i;
        while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
            i += 1;
        }
        let seg = &raw_field[start..i];
        if seg.is_empty() {
            continue;
        }

        if let Some(node) = cur {
            if let Some((schema_key, child)) = node.properties.get_key_value(seg) {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(schema_key);
                cur = Some(child);
                at_root = false;
                last_was_wildcard = false;
                continue;
            }
        }
        if at_root {
            if let Some(implicit) = match seg {
                "apiVersion" => Some("apiVersion"),
                "kind" => Some("kind"),
                "metadata" => Some("metadata"),
                _ => None,
            } {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(implicit);
                cur = cur.and_then(|n| n.properties.get(implicit));
                at_root = false;
                last_was_wildcard = false;
                continue;
            }
        }

        // Non-schema-declared segment (dynamic map key or unknown field): mask strictly as `*`.
        if !last_was_wildcard {
            if !out.is_empty() {
                out.push('.');
            }
            out.push('*');
            last_was_wildcard = true;
        }
        if let Some(ap) = cur.and_then(|n| n.additional_properties.as_deref()) {
            cur = Some(ap);
        }
        at_root = false;
    }

    if out.is_empty() {
        "<root>".to_owned()
    } else {
        out
    }
}

/// Compiled artifacts for one CRD version.
struct CompiledCrdVersion {
    group: String,
    version: String,
    kind: String,
    plural: String,
    served: bool,
    storage: bool,
    schema: CompiledSchema,
    path_root: SchemaPathNode,
    cel_root: CompiledCelNode,
    cel_rule_count: usize,
    cel_total_static_cost: u64,
}

/// Parsed `gvr-index.json` entry.
struct IndexEntry {
    gvr: String,
    kind: String,
    json_status: Option<String>,
    expected_items: Option<u64>,
}

/// Summary statistics produced by an offline corpus validation run.
#[derive(Debug, Default)]
struct CorpusValidationReport {
    crds_total: usize,
    crds_compiled: usize,
    versions_total: usize,
    versions_compiled: usize,
    served_versions: usize,
    cel_rules_total: usize,
    cel_rules_compiled: usize,
    max_rule_static_cost: u64,
    max_version_static_cost: u64,
    matched_gvrs: usize,
    crs_total: usize,
    crs_accepted: usize,
    cr_unknown_field_warnings: usize,
    printer_columns_evaluated: usize,
    max_cr_runtime_cost: u64,
    failures: Vec<String>,
}

/// Parses `"ok (N page)"` or `"ok (N pages)"` from `gvr-index.json`.
fn parse_index_page_count(status: &str) -> Result<u64, &'static str> {
    let rest = status
        .strip_prefix("ok (")
        .and_then(|s| s.strip_suffix(')'))
        .ok_or("invalid_json_status_format")?;
    let num_str = rest
        .strip_suffix(" pages")
        .or_else(|| rest.strip_suffix(" page"))
        .ok_or("invalid_json_page_suffix")?;
    num_str
        .parse::<u64>()
        .map_err(|_err| "invalid_json_page_count")
}

/// Loads all JSON pages for a GVR (`objects/json/<group>/<version>/<resource>.page<N>.json`)
/// in numeric page order and verifies exact coverage of `0..expected_pages`.
fn load_and_verify_gvr_pages(
    corpus_dir: &Path,
    gvr: &str,
    expected_pages: u64,
) -> Result<Vec<(u64, PathBuf)>, String> {
    let mut parts = gvr.split('/');
    let (Some(group), Some(version), Some(resource), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("invalid_gvr_format: {gvr}"));
    };
    if group.is_empty() || version.is_empty() || resource.is_empty() {
        return Err(format!("empty_gvr_segment: {gvr}"));
    }
    let dir = corpus_dir
        .join("objects")
        .join("json")
        .join(group)
        .join(version);
    if expected_pages == 0 {
        if dir.is_dir() {
            let prefix = format!("{resource}.page");
            let prefix_bytes = prefix.as_bytes();
            let suffix_bytes = b".json";
            let entries =
                fs::read_dir(&dir).map_err(|_err| format!("gvr_dir_read_error: {gvr}"))?;
            for entry in entries {
                let entry = entry.map_err(|_err| format!("gvr_dir_entry_error: {gvr}"))?;
                let name = entry.file_name();
                let raw = name.as_encoded_bytes();
                if let Some(rest) = raw.strip_prefix(prefix_bytes) {
                    if let Some(mid) = rest.strip_suffix(suffix_bytes) {
                        if !mid.is_empty() && mid.iter().all(u8::is_ascii_digit) {
                            return Err(format!("unexpected_pages_for_zero_count: {gvr}"));
                        }
                        return Err(format!("invalid_page_filename: {gvr}"));
                    }
                }
            }
        }
        return Ok(Vec::new());
    }
    if !dir.is_dir() {
        return Err(format!(
            "missing_gvr_dir: {gvr} (expected_pages={expected_pages})"
        ));
    }

    let prefix = format!("{resource}.page");
    let prefix_bytes = prefix.as_bytes();
    let suffix_bytes = b".json";
    let mut by_num: BTreeMap<u64, PathBuf> = BTreeMap::new();
    let entries = fs::read_dir(&dir).map_err(|_err| format!("gvr_dir_read_error: {gvr}"))?;
    for entry in entries {
        let entry = entry.map_err(|_err| format!("gvr_dir_entry_error: {gvr}"))?;
        let name = entry.file_name();
        let raw = name.as_encoded_bytes();
        if let Some(rest) = raw.strip_prefix(prefix_bytes) {
            if let Some(num_bytes) = rest.strip_suffix(suffix_bytes) {
                if !num_bytes.is_empty() && num_bytes.iter().all(u8::is_ascii_digit) {
                    let Ok(num_str) = core::str::from_utf8(num_bytes) else {
                        return Err(format!("invalid_page_filename: {gvr}"));
                    };
                    let Ok(page_num) = num_str.parse::<u64>() else {
                        return Err(format!("invalid_page_number: {gvr}"));
                    };
                    if by_num.contains_key(&page_num) {
                        return Err(format!("duplicate_page_number: {gvr} page[{page_num}]"));
                    }
                    if num_str != page_num.to_string() {
                        return Err(format!(
                            "non_canonical_page_filename: {gvr} page[{page_num}]"
                        ));
                    }
                    by_num.insert(page_num, entry.path());
                } else {
                    return Err(format!("invalid_page_filename: {gvr}"));
                }
            }
        }
    }

    let mut ordered = Vec::new();
    for p in 0..expected_pages {
        let Some(path) = by_num.remove(&p) else {
            return Err(format!("missing_page: {gvr} page[{p}]"));
        };
        ordered.push((p, path));
    }
    if !by_num.is_empty() {
        return Err(format!(
            "unexpected_extra_pages: {gvr} (expected_pages={expected_pages})"
        ));
    }
    Ok(ordered)
}

fn encode_value_ref(doc: &DynDoc, val: ValueRef<'_>) -> Vec<u8> {
    let mut buf = Vec::new();
    doc.encode_node_canonical(val.node_id(), &mut buf);
    buf
}

fn extract_scale_spec(
    version_val: ValueRef<'_>,
) -> Result<Option<ScaleSubresourceSpec>, &'static str> {
    let Some(subresources) = version_val.field("subresources") else {
        return Ok(None);
    };
    if subresources.is_null() {
        return Ok(None);
    }
    if subresources.kind() != ValueKind::Object {
        return Err("subresources_not_object");
    }
    let Some(scale) = subresources.field("scale") else {
        return Ok(None);
    };
    if scale.is_null() {
        return Ok(None);
    }
    if scale.kind() != ValueKind::Object {
        return Err("scale_not_object");
    }
    let Some(spec_path) = scale.field("specReplicasPath").and_then(ValueRef::as_str) else {
        return Err("missing_spec_replicas_path");
    };
    if spec_path.is_empty() {
        return Err("empty_spec_replicas_path");
    }
    let Some(status_path) = scale.field("statusReplicasPath").and_then(ValueRef::as_str) else {
        return Err("missing_status_replicas_path");
    };
    if status_path.is_empty() {
        return Err("empty_status_replicas_path");
    }
    let selector_path = match scale.field("labelSelectorPath") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => match v.as_str() {
            Some(s) if !s.is_empty() => Some(s.to_owned()),
            _ => return Err("invalid_label_selector_path"),
        },
    };
    Ok(Some(ScaleSubresourceSpec {
        spec_replicas_path: spec_path.to_owned(),
        status_replicas_path: status_path.to_owned(),
        label_selector_path: selector_path,
    }))
}

fn extract_printer_columns(
    version_val: ValueRef<'_>,
) -> Result<Vec<PrinterColumnSpec>, (usize, &'static str)> {
    let mut cols = Vec::new();
    let Some(arr) = version_val.field("additionalPrinterColumns") else {
        return Ok(cols);
    };
    if arr.is_null() {
        return Ok(cols);
    }
    if arr.kind() != ValueKind::Array {
        return Err((0, "additional_printer_columns_not_array"));
    }
    for (idx, col) in arr.array_iter().enumerate() {
        if col.kind() != ValueKind::Object {
            return Err((idx, "printer_column_not_object"));
        }
        let Some(name) = col.field("name").and_then(ValueRef::as_str) else {
            return Err((idx, "missing_name"));
        };
        if name.is_empty() {
            return Err((idx, "empty_name"));
        }
        let Some(col_type) = col.field("type").and_then(ValueRef::as_str) else {
            return Err((idx, "missing_type"));
        };
        if col_type.is_empty() {
            return Err((idx, "empty_type"));
        }
        if !matches!(
            col_type,
            "integer" | "number" | "string" | "boolean" | "date"
        ) {
            return Err((idx, "unsupported_type"));
        }
        let Some(json_path) = col.field("jsonPath").and_then(ValueRef::as_str) else {
            return Err((idx, "missing_json_path"));
        };
        if json_path.is_empty() {
            return Err((idx, "empty_json_path"));
        }
        let priority = match col.field("priority") {
            None => 0,
            Some(v) if v.is_null() => 0,
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or((idx, "invalid_priority"))?,
        };
        cols.push(PrinterColumnSpec {
            name: name.to_owned(),
            column_type: col_type.to_owned(),
            json_path: json_path.to_owned(),
            priority,
        });
    }
    Ok(cols)
}

/// Independently counts EVERY `x-kubernetes-validations` rule declared anywhere in a raw
/// OpenAPI v3 schema JSON subtree by recursively walking every JSON Object and Array
/// (including unsupported keywords such as `propertyNames`, `patternProperties`, `allOf`,
/// `anyOf`, `oneOf`, `not`, `if`/`then`/`else`, `contains`, `$defs`, `definitions`, etc.),
/// skipping only literal schema-data values (`default`, `example`, `examples`, `enum`, `const`).
fn count_raw_cel_rules(val: ValueRef<'_>, depth: usize) -> Result<usize, &'static str> {
    if depth > 64 {
        return Err("schema_depth_limit_exceeded");
    }
    match val.kind() {
        ValueKind::Array => {
            let mut total = 0usize;
            for sub in val.array_iter() {
                total = total.saturating_add(count_raw_cel_rules(sub, depth + 1)?);
            }
            Ok(total)
        }
        ValueKind::Object => {
            let mut total = 0usize;
            for (k, v) in val.object_entries() {
                if k == "x-kubernetes-validations" {
                    if !v.is_null() {
                        if v.kind() != ValueKind::Array {
                            return Err("x_kubernetes_validations_not_array");
                        }
                        total = total.saturating_add(v.len());
                        for item in v.array_iter() {
                            total = total.saturating_add(count_raw_cel_rules(item, depth + 1)?);
                        }
                    }
                } else if matches!(k, "default" | "example" | "examples" | "enum" | "const") {
                    // Literal JSON data values on the schema node, not sub-schemas.
                } else if matches!(
                    k,
                    "properties"
                        | "patternProperties"
                        | "definitions"
                        | "$defs"
                        | "dependentSchemas"
                        | "dependencies"
                ) {
                    // Map from user/property/def names to sub-schemas: descend into each value
                    // directly so a property literally named `"default"` is still scanned.
                    if v.kind() == ValueKind::Object {
                        for (_, sub) in v.object_entries() {
                            total = total.saturating_add(count_raw_cel_rules(sub, depth + 1)?);
                        }
                    } else if v.kind() == ValueKind::Array {
                        for sub in v.array_iter() {
                            total = total.saturating_add(count_raw_cel_rules(sub, depth + 1)?);
                        }
                    }
                } else {
                    total = total.saturating_add(count_raw_cel_rules(v, depth + 1)?);
                }
            }
            Ok(total)
        }
        _ => Ok(0),
    }
}

/// Conservative minimum JSON serialized bytes per element for an OpenAPI schema node,
/// mirroring `rk-cel`'s KEP-2876 `min_serialized_bytes` calculation for enclosing list/map
/// cardinality propagation.
fn min_serialized_bytes_openapi(val: ValueRef<'_>, depth: usize) -> u64 {
    if depth > 32 || val.kind() != ValueKind::Object {
        return 1;
    }
    if val
        .field("x-kubernetes-int-or-string")
        .and_then(ValueRef::as_bool)
        == Some(true)
    {
        return 1;
    }
    let nullable = val.field("nullable").and_then(ValueRef::as_bool) == Some(true);
    let schema_type = val.field("type").and_then(ValueRef::as_str);
    match schema_type {
        Some("boolean") => 4,
        Some("string") => match val.field("format").and_then(ValueRef::as_str) {
            Some("date-time" | "date") => 12,
            Some("duration") => 4,
            _ => 2,
        },
        Some("array") => 2,
        Some("object") => {
            let mut required_names: BTreeSet<&str> = BTreeSet::new();
            if let Some(req) = val.field("required") {
                for item in req.array_iter() {
                    if let Some(s) = item.as_str() {
                        required_names.insert(s);
                    }
                }
            }
            let mut min_size = 2u64;
            let mut req_count = 0u64;
            if let Some(props) = val.field("properties") {
                for (name, prop_val) in props.object_entries() {
                    if required_names.contains(name) && prop_val.field("default").is_none() {
                        let inner_min = min_serialized_bytes_openapi(prop_val, depth + 1);
                        let field_nullable =
                            prop_val.field("nullable").and_then(ValueRef::as_bool) == Some(true);
                        let val_min = if field_nullable {
                            inner_min.min(4)
                        } else {
                            inner_min
                        };
                        min_size = min_size
                            .saturating_add(name.len() as u64)
                            .saturating_add(val_min)
                            .saturating_add(3);
                        req_count = req_count.saturating_add(1);
                    }
                }
            }
            let total = min_size.saturating_add(req_count.saturating_sub(1));
            if nullable { total.min(4) } else { total }
        }
        // `integer`, `number`, untyped (`Dyn`), or unknown schemas can serialize as `0` (1 B).
        _ => 1,
    }
}

/// Computes the KEP-2876 cardinality multiplier for descending into an array's `items` schema.
fn array_cardinality_multiplier(array_schema: ValueRef<'_>, items_schema: ValueRef<'_>) -> u64 {
    if let Some(max_items) = array_schema.field("maxItems").and_then(ValueRef::as_u64) {
        max_items.max(1)
    } else {
        let per_elem = min_serialized_bytes_openapi(items_schema, 0).saturating_add(1);
        (MAX_K8S_OBJECT_BYTES / per_elem.max(2)).max(1)
    }
}

/// Computes the KEP-2876 cardinality multiplier for descending into an object's
/// `additionalProperties` schema.
fn map_cardinality_multiplier(obj_schema: ValueRef<'_>, add_props_schema: ValueRef<'_>) -> u64 {
    if let Some(max_props) = obj_schema.field("maxProperties").and_then(ValueRef::as_u64) {
        max_props.max(1)
    } else {
        let per_entry = 4u64.saturating_add(min_serialized_bytes_openapi(add_props_schema, 0));
        (MAX_K8S_OBJECT_BYTES / per_entry.max(5)).max(1)
    }
}

/// Enriches a CRD root `CelType` with implicit Kubernetes resource-root fields
/// (`apiVersion`, `kind`, and `metadata` exposing ONLY `name` and `generateName`,
/// matching upstream Kubernetes CRD CEL validation rules) while preserving any
/// schema-declared properties.
fn enrich_crd_root_cel_type(ty: CelType) -> CelType {
    let CelType::Object(root_obj) = ty else {
        return ty;
    };
    let mut root_obj = std::sync::Arc::unwrap_or_clone(root_obj);
    if root_obj.field("apiVersion").is_none() {
        root_obj.insert_field("apiVersion".to_owned(), CelType::string());
    }
    if root_obj.field("kind").is_none() {
        root_obj.insert_field("kind".to_owned(), CelType::string());
    }
    let existing_meta = match root_obj.field("metadata") {
        Some(CelType::Object(existing)) => Some(existing.as_ref()),
        _ => None,
    };
    let mut meta_obj = ObjectSchema::new().with_preserve_unknown_fields(true);
    for name in ["name", "generateName"] {
        let field_ty = existing_meta
            .and_then(|existing| existing.field(name))
            .cloned()
            .unwrap_or_else(CelType::string);
        meta_obj.insert_field(name.to_owned(), field_ty);
    }
    root_obj.insert_field("metadata".to_owned(), CelType::object(meta_obj));
    CelType::object(root_obj)
}

enum ExtractedRule {
    Valid(ValidationRuleSpec),
    Malformed(&'static str),
}

fn extract_cel_rules(val: ValueRef<'_>) -> Result<Vec<ExtractedRule>, &'static str> {
    let mut specs = Vec::new();
    let Some(arr) = val.field("x-kubernetes-validations") else {
        return Ok(specs);
    };
    if arr.is_null() {
        return Ok(specs);
    }
    if arr.kind() != ValueKind::Array {
        return Err("x_kubernetes_validations_not_array");
    }
    for entry in arr.array_iter() {
        if entry.kind() != ValueKind::Object {
            specs.push(ExtractedRule::Malformed("rule_entry_not_object"));
            continue;
        }
        let Some(rule) = entry.field("rule").and_then(ValueRef::as_str) else {
            specs.push(ExtractedRule::Malformed("missing_rule_string"));
            continue;
        };
        if rule.is_empty() {
            specs.push(ExtractedRule::Malformed("empty_rule_string"));
            continue;
        }
        specs.push(ExtractedRule::Valid(ValidationRuleSpec {
            rule: rule.to_owned(),
            message: entry
                .field("message")
                .and_then(ValueRef::as_str)
                .map(str::to_owned),
            message_expression: entry
                .field("messageExpression")
                .and_then(ValueRef::as_str)
                .map(str::to_owned),
            reason: entry
                .field("reason")
                .and_then(ValueRef::as_str)
                .map(str::to_owned),
            field_path: entry
                .field("fieldPath")
                .and_then(ValueRef::as_str)
                .map(str::to_owned),
            optional_old_self: entry
                .field("optionalOldSelf")
                .and_then(ValueRef::as_bool)
                .unwrap_or(false),
        }));
    }
    Ok(specs)
}

fn extract_list_correlation(schema_val: ValueRef<'_>) -> ListCorrelation {
    let list_type = schema_val
        .field("x-kubernetes-list-type")
        .and_then(ValueRef::as_str);
    if list_type != Some("map") {
        return ListCorrelation::None;
    }
    let Some(keys_arr) = schema_val.field("x-kubernetes-list-map-keys") else {
        return ListCorrelation::None;
    };
    if keys_arr.kind() != ValueKind::Array {
        return ListCorrelation::None;
    }
    let mut keys = Vec::new();
    for item in keys_arr.array_iter() {
        if let Some(s) = item.as_str() {
            if !s.is_empty() {
                keys.push(s.to_owned());
            }
        }
    }
    if keys.is_empty() {
        ListCorrelation::None
    } else {
        ListCorrelation::MapKeys(keys)
    }
}

struct CelCompileState<'a> {
    gvr: &'a str,
    cache: &'a mut ProgramCache,
    config: CompileConfig,
    rules_total: usize,
    rules_compiled: usize,
    total_static_cost: u64,
    max_rule_static_cost: u64,
    failures: &'a mut Vec<String>,
}

/// Walks a combinator (`allOf`/`anyOf`/`oneOf`/`not`) subtree and explicitly rejects any
/// `x-kubernetes-validations` rules found inside it so zero rules can vanish silently.
fn reject_combinator_cel_rules(
    val: ValueRef<'_>,
    comb_path: &str,
    depth: usize,
    state: &mut CelCompileState<'_>,
) {
    if depth > 64 || val.kind() != ValueKind::Object {
        return;
    }
    if let Some(arr) = val.field("x-kubernetes-validations") {
        if !arr.is_null() {
            if arr.kind() == ValueKind::Array {
                for idx in 0..arr.len() {
                    state.rules_total += 1;
                    state.failures.push(format!(
                        "[CEL compile] {} @ {} rule[{}]: unsupported_combinator_rule_placement",
                        state.gvr, comb_path, idx
                    ));
                }
            } else {
                state.failures.push(format!(
                    "[CEL compile] {} @ {}: x_kubernetes_validations_not_array",
                    state.gvr, comb_path
                ));
            }
        }
    }
    if let Some(props) = val.field("properties") {
        if props.kind() == ValueKind::Object {
            for (k, v) in props.object_entries() {
                reject_combinator_cel_rules(v, &format!("{comb_path}.{k}"), depth + 1, state);
            }
        }
    }
    if let Some(ap) = val.field("additionalProperties") {
        if ap.kind() == ValueKind::Object {
            reject_combinator_cel_rules(ap, &format!("{comb_path}.*"), depth + 1, state);
        }
    }
    if let Some(items) = val.field("items") {
        if items.kind() == ValueKind::Object {
            reject_combinator_cel_rules(items, &format!("{comb_path}[]"), depth + 1, state);
        } else if items.kind() == ValueKind::Array {
            for sub in items.array_iter() {
                reject_combinator_cel_rules(sub, &format!("{comb_path}[]"), depth + 1, state);
            }
        }
    }
    for comb in ["allOf", "anyOf", "oneOf"] {
        if let Some(arr) = val.field(comb) {
            if arr.kind() == ValueKind::Array {
                for (i, sub) in arr.array_iter().enumerate() {
                    reject_combinator_cel_rules(
                        sub,
                        &format!("{comb_path}.{comb}[{i}]"),
                        depth + 1,
                        state,
                    );
                }
            }
        }
    }
    if let Some(not_val) = val.field("not") {
        if not_val.kind() == ValueKind::Object {
            reject_combinator_cel_rules(not_val, &format!("{comb_path}.not"), depth + 1, state);
        }
    }
}

fn compile_cel_tree(
    doc: &DynDoc,
    schema_val: ValueRef<'_>,
    path: &str,
    cardinality_mult: u64,
    can_correlate_old_self: bool,
    state: &mut CelCompileState<'_>,
) -> CompiledCelNode {
    let mut node = CompiledCelNode {
        path: path.to_owned(),
        ..CompiledCelNode::default()
    };
    let display_path = if path.is_empty() { "<root>" } else { path };

    match extract_cel_rules(schema_val) {
        Err(kind) => {
            state.failures.push(format!(
                "[CEL compile] {} @ {}: {}",
                state.gvr, display_path, kind
            ));
        }
        Ok(extracted) if !extracted.is_empty() => {
            state.rules_total += extracted.len();
            let mut valid_specs: Vec<(usize, ValidationRuleSpec)> = Vec::new();
            for (idx, item) in extracted.into_iter().enumerate() {
                match item {
                    ExtractedRule::Valid(spec) => valid_specs.push((idx, spec)),
                    ExtractedRule::Malformed(kind) => {
                        state.failures.push(format!(
                            "[CEL compile] {} @ {} rule[{}]: {}",
                            state.gvr, display_path, idx, kind
                        ));
                    }
                }
            }
            if !valid_specs.is_empty() {
                let node_bytes = encode_value_ref(doc, schema_val);
                let cel_type_res = DynDoc::parse(&node_bytes)
                    .map_err(|e| format!("dyndoc_{:?}", e.kind()))
                    .and_then(|sub_doc| {
                        CelType::from_openapi_dyndoc(&sub_doc)
                            .map(|ty| {
                                if path.is_empty() {
                                    enrich_crd_root_cel_type(ty)
                                } else {
                                    ty
                                }
                            })
                            .map_err(|e| format!("{:?}", e.kind()))
                    });
                match cel_type_res {
                    Err(err_kind) => {
                        state.failures.push(format!(
                            "[CEL type-build] {} @ {}: {}",
                            state.gvr, display_path, err_kind
                        ));
                    }
                    Ok(self_type) => {
                        let all_specs: Vec<ValidationRuleSpec> =
                            valid_specs.iter().map(|(_, s)| s.clone()).collect();
                        let batch_ok = CompiledRuleSet::compile(
                            &all_specs,
                            &self_type,
                            &state.config,
                            DEFAULT_PER_CRD_COST_BUDGET,
                            state.cache,
                        );
                        let batch_correlatable = match &batch_ok {
                            Ok(rs) => {
                                can_correlate_old_self
                                    || rs.rules().iter().all(|r| {
                                        !r.program.uses_old_self()
                                            && !r
                                                .message_program
                                                .as_ref()
                                                .is_some_and(|mp| mp.uses_old_self())
                                    })
                            }
                            Err(_) => false,
                        };
                        if let (Ok(rule_set), true) = (batch_ok, batch_correlatable) {
                            for compiled_rule in rule_set.rules() {
                                let c = compiled_rule.program.estimated_cost().max;
                                if c > state.max_rule_static_cost {
                                    state.max_rule_static_cost = c;
                                }
                                if let Some(ref mp) = compiled_rule.message_program {
                                    let mc = mp.estimated_cost().max;
                                    if mc > state.max_rule_static_cost {
                                        state.max_rule_static_cost = mc;
                                    }
                                }
                            }
                            state.rules_compiled += valid_specs.len();
                            let scaled_cost = rule_set
                                .total_estimated_cost()
                                .saturating_mul(cardinality_mult);
                            state.total_static_cost =
                                state.total_static_cost.saturating_add(scaled_cost);
                            node.rule_set = Some(rule_set);
                        } else {
                            for (orig_idx, spec) in &valid_specs {
                                match CompiledRuleSet::compile(
                                    std::slice::from_ref(spec),
                                    &self_type,
                                    &state.config,
                                    DEFAULT_PER_CRD_COST_BUDGET,
                                    state.cache,
                                ) {
                                    Ok(single) => {
                                        let uses_old = single.rules().iter().any(|r| {
                                            r.program.uses_old_self()
                                                || r.message_program
                                                    .as_ref()
                                                    .is_some_and(|mp| mp.uses_old_self())
                                        });
                                        if uses_old && !can_correlate_old_self {
                                            state.failures.push(format!(
                                                "[CEL compile] {} @ {} rule[{}]: old_self_not_correlatable",
                                                state.gvr, display_path, orig_idx
                                            ));
                                            continue;
                                        }
                                        for compiled_rule in single.rules() {
                                            let c = compiled_rule.program.estimated_cost().max;
                                            if c > state.max_rule_static_cost {
                                                state.max_rule_static_cost = c;
                                            }
                                            if let Some(ref mp) = compiled_rule.message_program {
                                                let mc = mp.estimated_cost().max;
                                                if mc > state.max_rule_static_cost {
                                                    state.max_rule_static_cost = mc;
                                                }
                                            }
                                        }
                                        state.rules_compiled += 1;
                                        let scaled = single
                                            .total_estimated_cost()
                                            .saturating_mul(cardinality_mult);
                                        state.total_static_cost =
                                            state.total_static_cost.saturating_add(scaled);
                                    }
                                    Err(err) => {
                                        // P0: Emit ONLY GVR, schema path, rule index, and error kind!
                                        state.failures.push(format!(
                                            "[CEL compile] {} @ {} rule[{}]: {:?}",
                                            state.gvr,
                                            display_path,
                                            orig_idx,
                                            err.kind(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(_) => {}
    }

    if let Some(props) = schema_val.field("properties") {
        if props.kind() == ValueKind::Object {
            for (prop_name, prop_val) in props.object_entries() {
                let child_path = if path.is_empty() {
                    prop_name.to_owned()
                } else {
                    format!("{path}.{prop_name}")
                };
                let child = compile_cel_tree(
                    doc,
                    prop_val,
                    &child_path,
                    cardinality_mult,
                    can_correlate_old_self,
                    state,
                );
                if !child.is_empty() {
                    node.properties.insert(prop_name.to_owned(), child);
                }
            }
        }
    }

    if let Some(add_props) = schema_val.field("additionalProperties") {
        if add_props.kind() == ValueKind::Object {
            let child_path = if path.is_empty() {
                "*".to_owned()
            } else {
                format!("{path}.*")
            };
            let map_mult =
                cardinality_mult.saturating_mul(map_cardinality_multiplier(schema_val, add_props));
            let child = compile_cel_tree(
                doc,
                add_props,
                &child_path,
                map_mult,
                can_correlate_old_self,
                state,
            );
            if !child.is_empty() {
                node.additional_properties = Some(Box::new(child));
            }
        }
    }

    if let Some(items) = schema_val.field("items") {
        if items.kind() == ValueKind::Object {
            let child_path = format!("{path}[]");
            let list_corr = extract_list_correlation(schema_val);
            let child_correlatable =
                can_correlate_old_self && matches!(list_corr, ListCorrelation::MapKeys(_));
            let list_mult =
                cardinality_mult.saturating_mul(array_cardinality_multiplier(schema_val, items));
            let child = compile_cel_tree(
                doc,
                items,
                &child_path,
                list_mult,
                child_correlatable,
                state,
            );
            node.list_correlation = list_corr;
            if !child.is_empty() {
                node.items = Some(Box::new(child));
            }
        }
    }

    // Explicitly account for and reject any CEL rules placed inside OpenAPI combinators.
    for comb in ["allOf", "anyOf", "oneOf"] {
        if let Some(arr) = schema_val.field(comb) {
            if arr.kind() == ValueKind::Array {
                for (i, sub) in arr.array_iter().enumerate() {
                    let comb_path = if path.is_empty() {
                        format!("{comb}[{i}]")
                    } else {
                        format!("{path}.{comb}[{i}]")
                    };
                    reject_combinator_cel_rules(sub, &comb_path, 0, state);
                }
            }
        }
    }
    if let Some(not_val) = schema_val.field("not") {
        if not_val.kind() == ValueKind::Object {
            let comb_path = if path.is_empty() {
                "not".to_owned()
            } else {
                format!("{path}.not")
            };
            reject_combinator_cel_rules(not_val, &comb_path, 0, state);
        }
    }

    node
}

/// Exact equality check for `x-kubernetes-list-map-keys` field values when correlating
/// map-list elements between `self` and `oldSelf`.
fn value_refs_equal(a: ValueRef<'_>, b: ValueRef<'_>) -> bool {
    match (a.raw(), b.raw()) {
        (DynNode::Null, DynNode::Null) => true,
        (DynNode::Bool(x), DynNode::Bool(y)) => x == y,
        (DynNode::Int(x), DynNode::Int(y)) => x == y,
        (DynNode::Uint(x), DynNode::Uint(y)) => x == y,
        (DynNode::Int(x), DynNode::Uint(y)) => u64::try_from(x).ok() == Some(y),
        (DynNode::Uint(x), DynNode::Int(y)) => u64::try_from(y).ok() == Some(x),
        (DynNode::Float(x), DynNode::Float(y)) => {
            let norm = |f: f64| {
                if f.to_bits() == (-0.0f64).to_bits() {
                    0.0f64.to_bits()
                } else {
                    f.to_bits()
                }
            };
            !x.is_nan() && !y.is_nan() && norm(x) == norm(y)
        }
        (DynNode::String(_), DynNode::String(_)) => a.as_str() == b.as_str(),
        _ => false,
    }
}

fn find_correlated_map_list_item<'a>(
    elem: ValueRef<'_>,
    old_list: ValueRef<'a>,
    keys: &[String],
) -> Option<ValueRef<'a>> {
    if elem.kind() != ValueKind::Object || old_list.kind() != ValueKind::Array {
        return None;
    }
    'outer: for cand in old_list.array_iter() {
        if cand.kind() != ValueKind::Object {
            continue;
        }
        for k in keys {
            match (elem.field(k), cand.field(k)) {
                (Some(a), Some(b)) if value_refs_equal(a, b) => {}
                (None, None) => {}
                _ => continue 'outer,
            }
        }
        return Some(cand);
    }
    None
}

fn eval_cel_tree(
    node: &CompiledCelNode,
    val: ValueRef<'_>,
    old_val: Option<ValueRef<'_>>,
    remaining_budget: &mut u64,
    scratch: &mut EvalScratch,
    failures: &mut Vec<String>,
) {
    if val.is_null() {
        return;
    }

    if let Some(ref rs) = node.rule_set {
        let (errs, rem) = rs.validate_with_budget(val, old_val, *remaining_budget, scratch);
        *remaining_budget = rem;
        for err in errs {
            let p = if node.path.is_empty() {
                "<root>"
            } else {
                &node.path
            };
            // P0: Emit ONLY schema-declared path, rule index, and redacted error kind —
            // NEVER emit `err.message` (which may contain `messageExpression` CR values or rule text).
            failures.push(format!(
                "path={} rule[{}] kind=cel_validation_failed",
                p, err.rule_index
            ));
        }
    }

    if val.kind() == ValueKind::Object {
        for (k, v) in val.object_entries() {
            let old_child = old_val.and_then(|ov| ov.field(k));
            if let Some(child_node) = node.properties.get(k) {
                eval_cel_tree(
                    child_node,
                    v,
                    old_child,
                    remaining_budget,
                    scratch,
                    failures,
                );
            } else if let Some(ref ap_node) = node.additional_properties {
                eval_cel_tree(ap_node, v, old_child, remaining_budget, scratch, failures);
            }
        }
    } else if val.kind() == ValueKind::Array {
        if let Some(ref item_node) = node.items {
            for elem in val.array_iter() {
                let old_elem = match &node.list_correlation {
                    ListCorrelation::None => None,
                    ListCorrelation::MapKeys(keys) => {
                        old_val.and_then(|ov| find_correlated_map_list_item(elem, ov, keys))
                    }
                };
                eval_cel_tree(
                    item_node,
                    elem,
                    old_elem,
                    remaining_budget,
                    scratch,
                    failures,
                );
            }
        }
    }
}

struct SingleCrOutcome {
    max_runtime_cost: u64,
    unknown_field_warnings: usize,
    printer_columns_evaluated: usize,
}

fn validate_single_cr(
    compiled: &CompiledCrdVersion,
    raw_bytes: &[u8],
    scratch: &mut EvalScratch,
) -> Result<SingleCrOutcome, Vec<String>> {
    let mut errs = Vec::new();

    // Pass 1: Fused decode + prune (Warn mode mirrors default apiserver admission)
    let mut decoded = match compiled
        .schema
        .decode_and_prune(raw_bytes, FieldValidation::Warn)
    {
        Ok(res) => res,
        Err(e) => {
            let err_tag = if let Some(je) = e.as_json_error() {
                format!("json_{:?}", je.kind())
            } else if let Some(diags) = e.strict_diagnostics() {
                format!("strict_validation(count={})", diags.len())
            } else {
                "decode_error".to_owned()
            };
            errs.push(format!("pass1 decode_and_prune: {err_tag}"));
            return Err(errs);
        }
    };
    let unknown_field_warnings = decoded.warnings.len();

    // Pass 2: Structural defaulting + strict idempotence check
    if let Err(e) = compiled.schema.apply_defaults(&mut decoded.doc) {
        errs.push(format!("pass2 apply_defaults: {:?}", e.kind()));
        return Err(errs);
    }
    let after_first_default = decoded.doc.to_canonical_json();
    if let Err(e) = compiled.schema.apply_defaults(&mut decoded.doc) {
        errs.push(format!("pass2 second_apply_defaults: {:?}", e.kind()));
        return Err(errs);
    }
    if decoded.doc.to_canonical_json() != after_first_default {
        errs.push("pass2 apply_defaults: non_idempotent".to_owned());
    }

    // Pass 3: Structural OpenAPI v3 validation (P0: emit ONLY kind + sanitized schema path!)
    let schema_errs = compiled.schema.validate(&decoded.doc);
    for ve in schema_errs.iter() {
        let safe_path = sanitize_schema_field_path(&compiled.path_root, &ve.field);
        errs.push(format!(
            "pass3 schema_validation {:?} at {safe_path}",
            ve.kind
        ));
    }

    // Pass 4a: Recursive CEL validation (CREATE semantics: oldSelf = None)
    let mut create_budget = DEFAULT_RUNTIME_COST_BUDGET;
    let mut cel_create_errs = Vec::new();
    eval_cel_tree(
        &compiled.cel_root,
        decoded.doc.root_ref(),
        None,
        &mut create_budget,
        scratch,
        &mut cel_create_errs,
    );
    let create_cost = DEFAULT_RUNTIME_COST_BUDGET.saturating_sub(create_budget);
    for msg in cel_create_errs {
        errs.push(format!("pass4 CEL(create): {msg}"));
    }

    // Pass 4b: Recursive CEL validation (no-op UPDATE semantics: oldSelf = Some(self))
    let mut update_budget = DEFAULT_RUNTIME_COST_BUDGET;
    let mut cel_update_errs = Vec::new();
    eval_cel_tree(
        &compiled.cel_root,
        decoded.doc.root_ref(),
        Some(decoded.doc.root_ref()),
        &mut update_budget,
        scratch,
        &mut cel_update_errs,
    );
    let update_cost = DEFAULT_RUNTIME_COST_BUDGET.saturating_sub(update_budget);
    for msg in cel_update_errs {
        errs.push(format!("pass4 CEL(noop-update): {msg}"));
    }

    // Pass 5: Exercise pre-compiled scale & additionalPrinterColumns JSONPath extractors
    let mut extracted_cells = 0usize;
    if let Some(scale) = compiled.schema.scale_paths() {
        extracted_cells += scale.spec_replicas.eval_all(&decoded.doc).len();
        extracted_cells += scale.status_replicas.eval_all(&decoded.doc).len();
        if let Some(ref sel) = scale.label_selector {
            extracted_cells += sel.eval_all(&decoded.doc).len();
        }
    }
    let mut printer_columns_evaluated = 0usize;
    for col in compiled.schema.printer_columns() {
        extracted_cells += col.json_path.eval_all(&decoded.doc).len();
        printer_columns_evaluated += 1;
    }
    let _ = extracted_cells;

    if errs.is_empty() {
        Ok(SingleCrOutcome {
            max_runtime_cost: create_cost.max(update_cost),
            unknown_field_warnings,
            printer_columns_evaluated,
        })
    } else {
        Err(errs)
    }
}

/// Runs the full offline CRD + CR corpus validator against `corpus_dir`.
fn run_offline_crd_corpus(corpus_dir: &Path) -> Result<CorpusValidationReport, String> {
    let mut report = CorpusValidationReport::default();

    // 1. Load and validate gvr-index.json
    let index_path = corpus_dir.join("gvr-index.json");
    let index_bytes =
        fs::read(&index_path).map_err(|_err| "failed to read gvr-index.json".to_owned())?;
    let index_doc = DynDoc::parse(&index_bytes)
        .map_err(|e| format!("failed to parse gvr-index.json: {:?}", e.kind()))?;
    if index_doc.root_ref().kind() != ValueKind::Array || index_doc.root_ref().is_empty() {
        return Err("gvr-index.json must be a non-empty array".to_owned());
    }

    let mut indexed_gvrs: Vec<IndexEntry> = Vec::new();
    let mut crd_index_entry: Option<(u64, u64)> = None;
    let mut seen_index_gvrs: BTreeSet<String> = BTreeSet::new();
    for (idx, entry) in index_doc.root_ref().array_iter().enumerate() {
        if entry.kind() != ValueKind::Object {
            report
                .failures
                .push(format!("[index] entry[{idx}]: entry_not_object"));
            continue;
        }
        let Some(gvr) = entry.field("gvr").and_then(ValueRef::as_str) else {
            report
                .failures
                .push(format!("[index] entry[{idx}]: missing_gvr"));
            continue;
        };
        if gvr.is_empty() {
            report
                .failures
                .push(format!("[index] entry[{idx}]: empty_gvr"));
            continue;
        }
        let kind = entry
            .field("kind")
            .and_then(ValueRef::as_str)
            .unwrap_or("")
            .to_owned();
        let json_status = entry
            .field("json")
            .and_then(ValueRef::as_str)
            .map(str::to_owned);
        let expected_items = entry.field("items").and_then(ValueRef::as_u64);
        if !seen_index_gvrs.insert(gvr.to_owned()) {
            report
                .failures
                .push(format!("[index] {gvr}: duplicate_index_entry"));
            continue;
        }
        if gvr == CRD_GVR {
            if kind != "CustomResourceDefinition" {
                report
                    .failures
                    .push(format!("[index gvk] {CRD_GVR}: kind_mismatch"));
            }
            let pages = match json_status.as_deref().map(parse_index_page_count) {
                Some(Ok(n)) => n,
                Some(Err(kind)) => {
                    report.failures.push(format!("[index] {CRD_GVR}: {kind}"));
                    0
                }
                None => {
                    report
                        .failures
                        .push(format!("[index] {CRD_GVR}: missing_json_status"));
                    0
                }
            };
            let items = match expected_items {
                Some(n) => n,
                None => {
                    report
                        .failures
                        .push(format!("[index] {CRD_GVR}: missing_items_count"));
                    0
                }
            };
            crd_index_entry = Some((pages, items));
        }
        indexed_gvrs.push(IndexEntry {
            gvr: gvr.to_owned(),
            kind,
            json_status,
            expected_items,
        });
    }

    // 2. Load and reconcile all CRD JSON pages against gvr-index.json
    let Some((expected_crd_pages, expected_crd_items)) = crd_index_entry else {
        report
            .failures
            .push(format!("[index] {CRD_GVR}: missing_crd_index_entry"));
        return Ok(report);
    };
    let crd_pages = match load_and_verify_gvr_pages(corpus_dir, CRD_GVR, expected_crd_pages) {
        Ok(pages) => pages,
        Err(err) => {
            report.failures.push(format!("[CRD pages] {err}"));
            return Ok(report);
        }
    };

    let mut compiled_by_gvr: BTreeMap<String, CompiledCrdVersion> = BTreeMap::new();
    let mut seen_crd_gvrs: BTreeSet<String> = BTreeSet::new();
    let mut program_cache = ProgramCache::new();
    let cel_cfg = CompileConfig {
        static_cost_budget: DEFAULT_PER_RULE_COST_BUDGET,
        runtime_cost_budget: DEFAULT_RUNTIME_COST_BUDGET,
        ..CompileConfig::default()
    };

    let mut actual_crd_items = 0u64;
    for (page_idx, page_path) in &crd_pages {
        let bytes =
            fs::read(page_path).map_err(|_err| format!("failed to read CRD page[{page_idx}]"))?;
        let doc = DynDoc::parse(&bytes)
            .map_err(|e| format!("failed to parse CRD page[{page_idx}]: {:?}", e.kind()))?;
        if doc.root_ref().kind() != ValueKind::Object {
            report.failures.push(format!(
                "[CRD page] {CRD_GVR} page[{page_idx}]: root_not_object"
            ));
            continue;
        }
        let crd_list_api_ver_ok = doc
            .root_ref()
            .field("apiVersion")
            .and_then(ValueRef::as_str)
            == Some("apiextensions.k8s.io/v1");
        let crd_list_kind_ok = doc.root_ref().field("kind").and_then(ValueRef::as_str)
            == Some("CustomResourceDefinitionList");
        if !crd_list_api_ver_ok || !crd_list_kind_ok {
            if !crd_list_api_ver_ok {
                report.failures.push(format!(
                    "[CRD page] {CRD_GVR} page[{page_idx}]: apiVersion_mismatch"
                ));
            }
            if !crd_list_kind_ok {
                report.failures.push(format!(
                    "[CRD page] {CRD_GVR} page[{page_idx}]: kind_mismatch"
                ));
            }
            continue;
        }
        let Some(items) = doc.root_ref().field("items") else {
            report.failures.push(format!(
                "[CRD page] {CRD_GVR} page[{page_idx}]: missing_items_array"
            ));
            continue;
        };
        if items.kind() != ValueKind::Array {
            report.failures.push(format!(
                "[CRD page] {CRD_GVR} page[{page_idx}]: items_not_array"
            ));
            continue;
        }

        for (crd_idx, crd) in items.array_iter().enumerate() {
            actual_crd_items += 1;
            report.crds_total += 1;
            if crd.kind() != ValueKind::Object {
                report.failures.push(format!(
                    "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: crd_not_object"
                ));
                continue;
            }
            // Typed Kubernetes Go `CustomResourceDefinitionList` carries TypeMeta on the
            // list envelope (`apiextensions.k8s.io/v1`, `CustomResourceDefinitionList`) and
            // omits `apiVersion`/`kind` on individual `items[*]`; if an item explicitly sets
            // either field, it MUST match `apiextensions.k8s.io/v1` / `CustomResourceDefinition`.
            let crd_api_ver_ok = match crd.field("apiVersion") {
                None => true,
                Some(v) => v.as_str() == Some("apiextensions.k8s.io/v1"),
            };
            let crd_kind_ok = match crd.field("kind") {
                None => true,
                Some(v) => v.as_str() == Some("CustomResourceDefinition"),
            };
            if !crd_api_ver_ok || !crd_kind_ok {
                if !crd_api_ver_ok {
                    report.failures.push(format!(
                        "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: apiVersion_mismatch"
                    ));
                }
                if !crd_kind_ok {
                    report.failures.push(format!(
                        "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: kind_mismatch"
                    ));
                }
                continue;
            }
            let Some(spec) = crd.field("spec") else {
                report.failures.push(format!(
                    "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: missing_spec"
                ));
                continue;
            };
            if spec.kind() != ValueKind::Object {
                report.failures.push(format!(
                    "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: spec_not_object"
                ));
                continue;
            }
            let group = spec.field("group").and_then(ValueRef::as_str).unwrap_or("");
            let names = spec.field("names");
            let kind = names
                .and_then(|n| n.field("kind"))
                .and_then(ValueRef::as_str)
                .unwrap_or("");
            let plural = names
                .and_then(|n| n.field("plural"))
                .and_then(ValueRef::as_str)
                .unwrap_or("");
            if group.is_empty() || kind.is_empty() || plural.is_empty() {
                report.failures.push(format!(
                    "[CRD] {CRD_GVR} page[{page_idx}] item[{crd_idx}]: missing_group_kind_or_plural"
                ));
                continue;
            }

            let Some(versions) = spec.field("versions") else {
                report.failures.push(format!(
                    "[CRD] {group}/{plural} page[{page_idx}] item[{crd_idx}]: missing_spec_versions"
                ));
                continue;
            };
            if versions.kind() != ValueKind::Array || versions.is_empty() {
                report.failures.push(format!(
                    "[CRD] {group}/{plural} page[{page_idx}] item[{crd_idx}]: empty_or_invalid_spec_versions"
                ));
                continue;
            }

            let mut crd_all_versions_ok = true;
            let mut seen_versions: BTreeSet<String> = BTreeSet::new();
            for (ver_idx, ver) in versions.array_iter().enumerate() {
                report.versions_total += 1;
                if ver.kind() != ValueKind::Object {
                    report.failures.push(format!(
                        "[CRD] {group}/{plural} version[{ver_idx}]: version_not_object"
                    ));
                    crd_all_versions_ok = false;
                    continue;
                }
                let vname = ver.field("name").and_then(ValueRef::as_str).unwrap_or("");
                if vname.is_empty() {
                    report.failures.push(format!(
                        "[CRD] {group}/{plural} version[{ver_idx}]: missing_version_name"
                    ));
                    crd_all_versions_ok = false;
                    continue;
                }
                let gvr = format!("{group}/{vname}/{plural}");
                if !seen_versions.insert(vname.to_owned()) {
                    report
                        .failures
                        .push(format!("[CRD] {gvr}: duplicate_version_name"));
                    crd_all_versions_ok = false;
                    continue;
                }
                if !seen_crd_gvrs.insert(gvr.clone()) {
                    report.failures.push(format!("[CRD] {gvr}: duplicate_gvr"));
                    crd_all_versions_ok = false;
                    continue;
                }

                let served = ver
                    .field("served")
                    .and_then(ValueRef::as_bool)
                    .unwrap_or(false);
                let storage = ver
                    .field("storage")
                    .and_then(ValueRef::as_bool)
                    .unwrap_or(false);
                if served {
                    report.served_versions += 1;
                }

                let Some(openapi_val) =
                    ver.field("schema").and_then(|s| s.field("openAPIV3Schema"))
                else {
                    report
                        .failures
                        .push(format!("[schema] {gvr}: missing_openapi_v3_schema"));
                    crd_all_versions_ok = false;
                    continue;
                };
                if openapi_val.kind() != ValueKind::Object {
                    report
                        .failures
                        .push(format!("[schema] {gvr}: openapi_v3_schema_not_object"));
                    crd_all_versions_ok = false;
                    continue;
                }

                let fail_before = report.failures.len();

                let scale_spec = match extract_scale_spec(ver) {
                    Ok(s) => s,
                    Err(kind) => {
                        report.failures.push(format!("[scale] {gvr}: {kind}"));
                        None
                    }
                };
                let printer_cols = match extract_printer_columns(ver) {
                    Ok(cols) => cols,
                    Err((col_idx, kind)) => {
                        report
                            .failures
                            .push(format!("[printer-column] {gvr} col[{col_idx}]: {kind}"));
                        Vec::new()
                    }
                };
                let declared_printer_cols = printer_cols.len();
                let scale_expected = scale_spec.is_some();
                let selector_expected = scale_spec
                    .as_ref()
                    .is_some_and(|s| s.label_selector_path.is_some());

                let schema_bytes = encode_value_ref(&doc, openapi_val);
                let props = match JsonSchemaProps::from_json(&schema_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        // P0: Emit ONLY error kind and declaration index — NEVER `e.path()` verbatim!
                        report.failures.push(format!(
                            "[schema parse] {gvr} version[{ver_idx}]: {:?}",
                            e.kind(),
                        ));
                        crd_all_versions_ok = false;
                        continue;
                    }
                };
                let opts = CompileOptions {
                    crd_root: true,
                    // Persisted K3s CRDs: the stored-object (ratcheting) compile, as migrate uses.
                    admission: SchemaAdmission::Stored,
                    scale: scale_spec,
                    printer_columns: printer_cols,
                    require_pruned_defaults: true,
                };
                let compiled_schema = match CompiledSchema::compile_with_options(&props, &opts) {
                    Ok(s) => s,
                    Err(e) => {
                        // P0: Emit ONLY error kind and declaration/column index — NEVER `e.path()`
                        // (which holds raw rejected JSONPath expressions for `InvalidJsonPath`).
                        let mut reported_specific = false;
                        if let Some(ref s) = opts.scale {
                            if let Err(se) = CompiledScalePaths::compile(s) {
                                report.failures.push(format!(
                                    "[scale compile] {gvr} version[{ver_idx}]: {:?}",
                                    se.kind(),
                                ));
                                reported_specific = true;
                            }
                        }
                        for (col_idx, col) in opts.printer_columns.iter().enumerate() {
                            if let Err(pe) = CompiledPrinterColumn::compile(col) {
                                report.failures.push(format!(
                                    "[printer-column compile] {gvr} version[{ver_idx}] col[{col_idx}]: {:?}",
                                    pe.kind(),
                                ));
                                reported_specific = true;
                            }
                        }
                        if !reported_specific {
                            report.failures.push(format!(
                                "[schema compile] {gvr} version[{ver_idx}]: {:?}",
                                e.kind(),
                            ));
                        }
                        crd_all_versions_ok = false;
                        continue;
                    }
                };

                if scale_expected {
                    match compiled_schema.scale_paths() {
                        None => report
                            .failures
                            .push(format!("[scale] {gvr}: scale_paths_not_compiled")),
                        Some(sp) if selector_expected && sp.label_selector.is_none() => report
                            .failures
                            .push(format!("[scale] {gvr}: label_selector_not_compiled")),
                        Some(_) => {}
                    }
                }
                if compiled_schema.printer_columns().len() != declared_printer_cols {
                    report.failures.push(format!(
                        "[printer-column] {gvr}: compiled_count_mismatch (compiled={}, declared={})",
                        compiled_schema.printer_columns().len(),
                        declared_printer_cols
                    ));
                }

                let raw_declared_rules = match count_raw_cel_rules(openapi_val, 0) {
                    Ok(n) => Some(n),
                    Err(kind) => {
                        report
                            .failures
                            .push(format!("[CEL reconcile] {gvr}: {kind}"));
                        None
                    }
                };

                let (
                    cel_root,
                    cel_rules_total,
                    cel_rules_compiled,
                    cel_total_cost,
                    cel_max_rule_cost,
                ) = {
                    let mut cel_state = CelCompileState {
                        gvr: &gvr,
                        cache: &mut program_cache,
                        config: cel_cfg,
                        rules_total: 0,
                        rules_compiled: 0,
                        total_static_cost: 0,
                        max_rule_static_cost: 0,
                        failures: &mut report.failures,
                    };
                    let root = compile_cel_tree(&doc, openapi_val, "", 1, true, &mut cel_state);
                    (
                        root,
                        cel_state.rules_total,
                        cel_state.rules_compiled,
                        cel_state.total_static_cost,
                        cel_state.max_rule_static_cost,
                    )
                };

                let reconciled_total = match raw_declared_rules {
                    Some(raw_n) => {
                        if raw_n != cel_rules_total {
                            report.failures.push(format!(
                                "[CEL reconcile] {gvr}: rule_count_mismatch (raw={raw_n}, visited={cel_rules_total})"
                            ));
                        }
                        raw_n.max(cel_rules_total)
                    }
                    None => cel_rules_total,
                };
                report.cel_rules_total += reconciled_total;
                report.cel_rules_compiled += cel_rules_compiled;
                if cel_max_rule_cost > report.max_rule_static_cost {
                    report.max_rule_static_cost = cel_max_rule_cost;
                }
                if cel_total_cost > report.max_version_static_cost {
                    report.max_version_static_cost = cel_total_cost;
                }
                if cel_total_cost > DEFAULT_PER_CRD_COST_BUDGET {
                    report.failures.push(format!(
                        "[CEL per-CRD budget] {gvr}: total_static_cost {} exceeds budget {}",
                        cel_total_cost, DEFAULT_PER_CRD_COST_BUDGET
                    ));
                }

                let version_ok =
                    report.failures.len() == fail_before && cel_rules_compiled == reconciled_total;
                if version_ok {
                    report.versions_compiled += 1;
                } else {
                    crd_all_versions_ok = false;
                }

                let path_root = SchemaPathNode::from_openapi(openapi_val, 0);
                compiled_by_gvr.insert(
                    gvr,
                    CompiledCrdVersion {
                        group: group.to_owned(),
                        version: vname.to_owned(),
                        kind: kind.to_owned(),
                        plural: plural.to_owned(),
                        served,
                        storage,
                        schema: compiled_schema,
                        path_root,
                        cel_root,
                        cel_rule_count: reconciled_total,
                        cel_total_static_cost: cel_total_cost,
                    },
                );
            }
            if crd_all_versions_ok && !seen_versions.is_empty() {
                report.crds_compiled += 1;
            }
        }
    }

    if actual_crd_items != expected_crd_items {
        report.failures.push(format!(
            "[index mismatch] {CRD_GVR}: item_count_mismatch (expected={expected_crd_items}, actual={actual_crd_items})"
        ));
    }

    // 3. Validate every live CR across all CRD GVRs in gvr-index.json
    let mut scratch = EvalScratch::new();
    for entry in &indexed_gvrs {
        let Some(compiled) = compiled_by_gvr.get(&entry.gvr) else {
            continue;
        };
        report.matched_gvrs += 1;

        if entry.kind != compiled.kind {
            report
                .failures
                .push(format!("[index gvk] {}: kind_mismatch", entry.gvr));
        }

        let expected_pages = match entry.json_status.as_deref().map(parse_index_page_count) {
            Some(Ok(n)) => n,
            Some(Err(kind)) => {
                report
                    .failures
                    .push(format!("[index] {}: {kind}", entry.gvr));
                continue;
            }
            None => {
                report
                    .failures
                    .push(format!("[index] {}: missing_json_status", entry.gvr));
                continue;
            }
        };
        let Some(expected_items) = entry.expected_items else {
            report
                .failures
                .push(format!("[index] {}: missing_items_count", entry.gvr));
            continue;
        };

        let cr_pages = match load_and_verify_gvr_pages(corpus_dir, &entry.gvr, expected_pages) {
            Ok(pages) => pages,
            Err(err) => {
                report.failures.push(format!("[CR pages] {err}"));
                continue;
            }
        };

        let expected_api_version = format!("{}/{}", compiled.group, compiled.version);
        let mut actual_items = 0u64;
        let mut item_idx = 0usize;
        for (page_idx, page_path) in &cr_pages {
            let bytes = fs::read(page_path)
                .map_err(|_err| format!("failed to read CR page[{page_idx}] for {}", entry.gvr))?;
            let doc = DynDoc::parse(&bytes).map_err(|e| {
                format!(
                    "failed to parse CR page[{page_idx}] for {}: {:?}",
                    entry.gvr,
                    e.kind()
                )
            })?;
            if doc.root_ref().kind() != ValueKind::Object {
                report.failures.push(format!(
                    "[CR page] {} page[{page_idx}]: root_not_object",
                    entry.gvr
                ));
                continue;
            }
            let Some(items) = doc.root_ref().field("items") else {
                report.failures.push(format!(
                    "[CR page] {} page[{page_idx}]: missing_items_array",
                    entry.gvr
                ));
                continue;
            };
            if items.kind() != ValueKind::Array {
                report.failures.push(format!(
                    "[CR page] {} page[{page_idx}]: items_not_array",
                    entry.gvr
                ));
                continue;
            }

            for item in items.array_iter() {
                actual_items += 1;
                report.crs_total += 1;

                // Pass 0: Strict GVK verification before pruning or validation
                if item.kind() != ValueKind::Object {
                    report.failures.push(format!(
                        "[CR validate] {} page[{page_idx}] item[{item_idx}]: pass0_gvk item_not_object",
                        entry.gvr
                    ));
                    item_idx += 1;
                    continue;
                }
                let api_ver_ok = item.field("apiVersion").and_then(ValueRef::as_str)
                    == Some(expected_api_version.as_str());
                let kind_ok =
                    item.field("kind").and_then(ValueRef::as_str) == Some(compiled.kind.as_str());
                if !api_ver_ok || !kind_ok {
                    if !api_ver_ok {
                        report.failures.push(format!(
                            "[CR validate] {} page[{page_idx}] item[{item_idx}]: pass0_gvk apiVersion_mismatch",
                            entry.gvr
                        ));
                    }
                    if !kind_ok {
                        report.failures.push(format!(
                            "[CR validate] {} page[{page_idx}] item[{item_idx}]: pass0_gvk kind_mismatch",
                            entry.gvr
                        ));
                    }
                    item_idx += 1;
                    continue;
                }

                let item_bytes = encode_value_ref(&doc, item);
                match validate_single_cr(compiled, &item_bytes, &mut scratch) {
                    Ok(outcome) => {
                        report.crs_accepted += 1;
                        report.cr_unknown_field_warnings += outcome.unknown_field_warnings;
                        report.printer_columns_evaluated += outcome.printer_columns_evaluated;
                        if outcome.max_runtime_cost > report.max_cr_runtime_cost {
                            report.max_cr_runtime_cost = outcome.max_runtime_cost;
                        }
                    }
                    Err(errs) => {
                        for e in errs {
                            report.failures.push(format!(
                                "[CR validate] {} page[{page_idx}] item[{item_idx}]: {e}",
                                entry.gvr
                            ));
                        }
                    }
                }
                item_idx += 1;
            }
        }

        if actual_items != expected_items {
            report.failures.push(format!(
                "[index mismatch] {}: item_count_mismatch (expected={expected_items}, actual={actual_items})",
                entry.gvr
            ));
        }
    }

    let _summary_meta: usize = compiled_by_gvr
        .values()
        .map(|c| {
            c.plural.len()
                + usize::from(c.served)
                + usize::from(c.storage)
                + c.cel_rule_count
                + usize::from(c.cel_total_static_cost > 0)
        })
        .sum();

    Ok(report)
}

#[test]
#[allow(clippy::print_stdout)]
fn k3s_crd_corpus_offline_real_corpus() {
    let Some(corpus_dir) = std::env::var_os("RK_K3S_CORPUS") else {
        // Real homelab corpus is strictly local-only and never synced to cloud CI.
        return;
    };
    let corpus_path = PathBuf::from(corpus_dir);
    assert!(
        corpus_path.is_dir(),
        "RK_K3S_CORPUS directory does not exist"
    );

    let report = run_offline_crd_corpus(&corpus_path).expect("corpus runner I/O error");
    println!(
        "[k3s-crd-corpus-offline] crds={}/{} versions={}/{} (served={}) cel_rules={}/{} max_rule_cost={} max_ver_cost={} matched_gvrs={} crs={}/{} unknown_warnings={} printer_cols={} max_cr_runtime_cost={} failures={}",
        report.crds_compiled,
        report.crds_total,
        report.versions_compiled,
        report.versions_total,
        report.served_versions,
        report.cel_rules_compiled,
        report.cel_rules_total,
        report.max_rule_static_cost,
        report.max_version_static_cost,
        report.matched_gvrs,
        report.crs_accepted,
        report.crs_total,
        report.cr_unknown_field_warnings,
        report.printer_columns_evaluated,
        report.max_cr_runtime_cost,
        report.failures.len(),
    );
    for (idx, f) in report.failures.iter().enumerate() {
        println!("  FAIL[{idx}]: {f}");
    }

    assert!(report.crds_total > 0, "expected at least one CRD");
    assert!(
        report.versions_total > 0,
        "expected at least one CRD version"
    );
    assert!(report.cel_rules_total > 0, "expected at least one CEL rule");
    assert!(report.crs_total > 0, "expected at least one live CR");
    assert!(
        report.failures.is_empty(),
        "{} failure(s) in offline K3s CRD corpus validation",
        report.failures.len()
    );
    assert_eq!(report.crds_compiled, report.crds_total);
    assert_eq!(report.versions_compiled, report.versions_total);
    assert_eq!(report.cel_rules_compiled, report.cel_rules_total);
    assert_eq!(report.crs_accepted, report.crs_total);
}

// =========================================================================
// Self-Contained Synthetic Corpus Runner & KEP-2876 Cost Regression Tests
// (Zero real cluster data; always runs in cloud CI with RK_K3S_CORPUS unset)
// =========================================================================

struct TempCorpusDir(PathBuf);

impl TempCorpusDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rk-k3s-crd-corpus-{tag}-{}-{id}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean stale temp corpus dir");
        }
        fs::create_dir_all(&dir).expect("create temp corpus dir");
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&path, content).expect("write fixture file");
    }
}

impl Drop for TempCorpusDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

const SYNTHETIC_CRDS_PAGE0: &str = r#"{
  "apiVersion": "apiextensions.k8s.io/v1",
  "kind": "CustomResourceDefinitionList",
  "items": [
    {
      "apiVersion": "apiextensions.k8s.io/v1",
      "kind": "CustomResourceDefinition",
      "metadata": { "name": "widgets.example.io" },
      "spec": {
        "group": "example.io",
        "names": { "kind": "Widget", "plural": "widgets" },
        "scope": "Namespaced",
        "versions": [
          {
            "name": "v1",
            "served": true,
            "storage": true,
            "subresources": {
              "scale": {
                "specReplicasPath": ".spec.replicas",
                "statusReplicasPath": ".status.replicas"
              }
            },
            "additionalPrinterColumns": [
              { "name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas" }
            ],
            "schema": {
              "openAPIV3Schema": {
                "type": "object",
                "required": ["spec"],
                "x-kubernetes-validations": [
                  {
                    "rule": "self.kind == 'Widget' && self.metadata.name.size() > 0",
                    "message": "root resource fields must be accessible"
                  }
                ],
                "properties": {
                  "metadata": { "type": "object" },
                  "spec": {
                    "type": "object",
                    "required": ["hostnames"],
                    "properties": {
                      "replicas": { "type": "integer", "minimum": 1, "default": 1 },
                      "port": { "x-kubernetes-int-or-string": true },
                      "annotations": {
                        "type": "object",
                        "maxProperties": 16,
                        "x-kubernetes-map-type": "granular",
                        "additionalProperties": { "type": "string", "maxLength": 4096 },
                        "x-kubernetes-validations": [
                          {
                            "rule": "self.all(key, key.matches(r\"\"\"^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?([A-Za-z0-9][-A-Za-z0-9_.]{0,61})?[A-Za-z0-9]$\"\"\"))",
                            "message": "invalid annotation key"
                          },
                          {
                            "rule": "self.all(key, key.split(\"/\")[0].size() < 253)",
                            "message": "annotation prefix too long"
                          }
                        ]
                      },
                      "hostnames": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 1024,
                        "x-kubernetes-list-type": "set",
                        "items": { "type": "string", "minLength": 1, "maxLength": 253 },
                        "x-kubernetes-validations": [
                          {
                            "rule": "self.all(h, !isIP(h))",
                            "message": "hostnames cannot be IP literals"
                          },
                          {
                            "rule": "self.all(h, !h.contains('*') ? h.matches('^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\\\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)$') : true)",
                            "message": "hostnames must be valid RFC-1123"
                          }
                        ]
                      },
                      "items": {
                        "type": "array",
                        "maxItems": 16,
                        "x-kubernetes-list-type": "map",
                        "x-kubernetes-list-map-keys": ["name"],
                        "items": {
                          "type": "object",
                          "required": ["name"],
                          "properties": {
                            "name": { "type": "string", "minLength": 1 },
                            "count": { "type": "integer", "default": 1 }
                          },
                          "x-kubernetes-validations": [
                            {
                              "rule": "self.count >= oldSelf.count",
                              "message": "item count may not decrease"
                            }
                          ]
                        }
                      },
                      "raw": { "type": "object", "x-kubernetes-preserve-unknown-fields": true },
                      "embedded": { "type": "object", "x-kubernetes-embedded-resource": true, "x-kubernetes-preserve-unknown-fields": true }
                    },
                    "x-kubernetes-validations": [
                      {
                        "rule": "self.replicas >= oldSelf.replicas",
                        "message": "replicas may not decrease"
                      }
                    ]
                  },
                  "status": {
                    "type": "object",
                    "properties": {
                      "replicas": { "type": "integer" }
                    }
                  }
                }
              }
            }
          },
          {
            "name": "v1alpha1",
            "served": false,
            "storage": false,
            "schema": {
              "openAPIV3Schema": {
                "type": "object",
                "properties": {
                  "spec": {
                    "type": "object",
                    "properties": {
                      "enabled": { "type": "boolean", "default": true }
                    }
                  }
                }
              }
            }
          }
        ]
      }
    }
  ]
}"#;

#[test]
fn k3s_crd_corpus_synthetic_end_to_end_and_negative_rejection() {
    let dir = TempCorpusDir::new("synth-e2e");
    dir.write(
        "gvr-index.json",
        r#"[
          {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
          {"gvr":"example.io/v1/widgets","kind":"Widget","namespaced":true,"json":"ok (1 page)","items":1,"protobuf":"ok"}
        ]"#,
    );
    dir.write(
        "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
        SYNTHETIC_CRDS_PAGE0,
    );
    dir.write(
        "objects/json/example.io/v1/widgets.page0.json",
        r#"{
          "apiVersion": "example.io/v1",
          "kind": "WidgetList",
          "items": [
            {
              "apiVersion": "example.io/v1",
              "kind": "Widget",
              "metadata": { "name": "synth-w1", "namespace": "default" },
              "spec": {
                "port": "http",
                "annotations": { "example.io/tier": "edge" },
                "hostnames": ["app.example.io"],
                "items": [{ "name": "first", "count": 2 }],
                "raw": { "arbitrary": 42 },
                "embedded": { "apiVersion": "v1", "kind": "ConfigMap", "metadata": { "name": "cm1" } }
              },
              "status": { "replicas": 1 }
            }
          ]
        }"#,
    );

    // 1. Valid synthetic corpus: 1/1 CRD, 2/2 versions (1 served, 1 unserved), 7/7 CEL rules, 1/1 CR.
    let ok_report = run_offline_crd_corpus(&dir.0).expect("run synthetic corpus");
    assert!(
        ok_report.failures.is_empty(),
        "unexpected synthetic failures: {:?}",
        ok_report.failures
    );
    assert_eq!(ok_report.crds_total, 1);
    assert_eq!(ok_report.crds_compiled, 1);
    assert_eq!(ok_report.versions_total, 2);
    assert_eq!(ok_report.versions_compiled, 2);
    assert_eq!(ok_report.served_versions, 1);
    assert_eq!(ok_report.cel_rules_total, 7);
    assert_eq!(ok_report.cel_rules_compiled, 7);
    assert_eq!(ok_report.matched_gvrs, 1);
    assert_eq!(ok_report.crs_total, 1);
    assert_eq!(ok_report.crs_accepted, 1);
    assert_eq!(ok_report.printer_columns_evaluated, 1);

    // 2. Negative synthetic CRs: schema violation + CEL create violation MUST fail cleanly
    //    with strictly redacted diagnostics (only GVR, page/item index, pass, kind, schema path, rule index).
    dir.write(
        "gvr-index.json",
        r#"[
          {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
          {"gvr":"example.io/v1/widgets","kind":"Widget","namespaced":true,"json":"ok (1 page)","items":2,"protobuf":"ok"}
        ]"#,
    );
    dir.write(
        "objects/json/example.io/v1/widgets.page0.json",
        r#"{
          "apiVersion": "example.io/v1",
          "kind": "WidgetList",
          "items": [
            {
              "apiVersion": "example.io/v1",
              "kind": "Widget",
              "metadata": { "name": "bad-schema" },
              "spec": {
                "replicas": 0,
                "hostnames": ["app.example.io"]
              }
            },
            {
              "apiVersion": "example.io/v1",
              "kind": "Widget",
              "metadata": { "name": "bad-cel" },
              "spec": {
                "replicas": 1,
                "annotations": { "INVALID KEY!": "v" },
                "hostnames": ["192.0.2.1"]
              }
            }
          ]
        }"#,
    );
    let bad_report = run_offline_crd_corpus(&dir.0).expect("run negative synthetic corpus");
    assert_eq!(bad_report.crs_total, 2);
    assert_eq!(bad_report.crs_accepted, 0);
    assert!(
        bad_report.failures.iter().any(|f| f.contains("item[0]")
            && f.contains("pass3 schema_validation")
            && f.contains("at spec.replicas")),
        "expected Pass 3 schema rejection for item[0]: {:?}",
        bad_report.failures
    );
    assert!(
        bad_report
            .failures
            .iter()
            .any(|f| f.contains("item[1]") && f.contains("path=spec.annotations rule[0]")),
        "expected CEL annotation key rejection for item[1]: {:?}",
        bad_report.failures
    );
    assert!(
        bad_report
            .failures
            .iter()
            .any(|f| f.contains("item[1]") && f.contains("path=spec.hostnames rule[0]")),
        "expected CEL IP hostname rejection for item[1]: {:?}",
        bad_report.failures
    );
}

#[test]
fn k3s_crd_corpus_p0_redacts_all_cr_data_map_keys_and_rule_source() {
    const SENTINEL: &str = "SECRET_SENTINEL_9942";
    let dir = TempCorpusDir::new("p0-privacy");
    dir.write(
        "gvr-index.json",
        r#"[
          {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
          {"gvr":"privacy.io/v1/secrets","kind":"SecretTest","namespaced":true,"json":"ok (1 page)","items":1,"protobuf":"ok"}
        ]"#,
    );
    // CRD with:
    //  - failing compile rule referencing SENTINEL
    //  - rule: "false", messageExpression: "self" on spec.secretField (leaks CR value if unredacted)
    //  - additionalProperties with maxLength: 2 so dynamic map key SENTINEL triggers Pass 3 error
    dir.write(
        "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
        &format!(
            r#"{{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {{ "name": "secrets.privacy.io" }},
                "spec": {{
                  "group": "privacy.io",
                  "names": {{ "kind": "SecretTest", "plural": "secrets" }},
                  "scope": "Namespaced",
                  "versions": [{{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {{
                      "openAPIV3Schema": {{
                        "type": "object",
                        "properties": {{
                          "metadata": {{ "type": "object" }},
                          "spec": {{
                            "type": "object",
                            "properties": {{
                              "secretField": {{
                                "type": "string",
                                "x-kubernetes-validations": [
                                  {{ "rule": "false", "messageExpression": "self" }}
                                ]
                              }},
                              "badCompile": {{
                                "type": "string",
                                "x-kubernetes-validations": [
                                  {{ "rule": "{SENTINEL} == true", "messageExpression": "'{SENTINEL}'" }}
                                ]
                              }},
                              "dynMap": {{
                                "type": "object",
                                "additionalProperties": {{ "type": "string", "maxLength": 2 }}
                              }}
                            }}
                          }}
                        }}
                      }}
                    }}
                  }},
                  {{
                    "name": "v1beta1",
                    "served": false,
                    "storage": false,
                    "additionalPrinterColumns": [
                      {{ "name": "Leaky", "type": "string", "jsonPath": "{SENTINEL}" }}
                    ],
                    "schema": {{
                      "openAPIV3Schema": {{ "type": "object" }}
                    }}
                  }}]
                }}
              }}]
            }}"#
        ),
    );
    dir.write(
        "objects/json/privacy.io/v1/secrets.page0.json",
        &format!(
            r#"{{
              "apiVersion": "privacy.io/v1",
              "kind": "SecretTestList",
              "items": [{{
                "apiVersion": "privacy.io/v1",
                "kind": "SecretTest",
                "metadata": {{ "name": "{SENTINEL}" }},
                "spec": {{
                  "secretField": "{SENTINEL}",
                  "dynMap": {{ "{SENTINEL}": "{SENTINEL}" }}
                }}
              }}]
            }}"#
        ),
    );

    let report = run_offline_crd_corpus(&dir.0).expect("run privacy regression");
    assert!(
        report.failures.len() >= 3,
        "expected compile + Pass 3 + Pass 4 failures, got: {:?}",
        report.failures
    );
    for failure in &report.failures {
        assert!(
            !failure.contains(SENTINEL),
            "PRIVACY LEAK: sentinel appeared in diagnostic: {failure}"
        );
    }
    // Verify structural error sanitized the dynamic map key to `spec.dynMap.*`.
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("pass3 schema_validation") && f.contains("at spec.dynMap.*")),
        "expected sanitized schema path spec.dynMap.*: {:?}",
        report.failures
    );
    // Verify InvalidJsonPath reported ONLY error kind and column index (never raw jsonPath text).
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("[printer-column compile]")
                && f.contains("col[0]")
                && f.contains("InvalidJsonPath")),
        "expected redacted InvalidJsonPath diagnostic with col[0]: {:?}",
        report.failures
    );
}

#[test]
fn k3s_crd_corpus_p1_validator_strictness_regressions() {
    // V1: Empty gvr-index.json rejected.
    {
        let dir = TempCorpusDir::new("v1-empty-idx");
        dir.write("gvr-index.json", "[]");
        assert!(run_offline_crd_corpus(&dir.0).is_err());
    }

    // V1: Missing CR page + missing `items` array + item count mismatch rejected.
    {
        let dir = TempCorpusDir::new("v1-missing-page");
        dir.write(
            "gvr-index.json",
            r#"[
              {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
              {"gvr":"example.io/v1/widgets","kind":"Widget","namespaced":true,"json":"ok (2 pages)","items":2,"protobuf":"ok"}
            ]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            SYNTHETIC_CRDS_PAGE0,
        );
        dir.write(
            "objects/json/example.io/v1/widgets.page0.json",
            r#"{"apiVersion":"example.io/v1","kind":"WidgetList","items":[]}"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run missing page test");
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("missing_page") && f.contains("page[1]")),
            "expected missing_page failure: {:?}",
            rep.failures
        );

        // Now add page1 WITHOUT `items` field.
        dir.write(
            "objects/json/example.io/v1/widgets.page1.json",
            r#"{"apiVersion":"example.io/v1","kind":"WidgetList"}"#,
        );
        let rep2 = run_offline_crd_corpus(&dir.0).expect("run missing items test");
        assert!(
            rep2.failures
                .iter()
                .any(|f| f.contains("missing_items_array") && f.contains("page[1]")),
            "expected missing_items_array failure: {:?}",
            rep2.failures
        );
        assert!(
            rep2.failures
                .iter()
                .any(|f| f.contains("item_count_mismatch")),
            "expected item_count_mismatch failure: {:?}",
            rep2.failures
        );
    }

    // V2: Empty `spec.versions` and duplicate version names rejected.
    {
        let dir = TempCorpusDir::new("v2-empty-versions");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":2,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [
                {
                  "apiVersion": "apiextensions.k8s.io/v1",
                  "kind": "CustomResourceDefinition",
                  "spec": {
                    "group": "bad.io",
                    "names": { "kind": "EmptyVer", "plural": "emptyvers" },
                    "versions": []
                  }
                },
                {
                  "apiVersion": "apiextensions.k8s.io/v1",
                  "kind": "CustomResourceDefinition",
                  "spec": {
                    "group": "bad.io",
                    "names": { "kind": "DupVer", "plural": "dupvers" },
                    "versions": [
                      { "name": "v1", "served": true, "storage": true, "schema": { "openAPIV3Schema": { "type": "object" } } },
                      { "name": "v1", "served": false, "storage": false, "schema": { "openAPIV3Schema": { "type": "object" } } }
                    ]
                  }
                }
              ]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v2 test");
        assert_eq!(rep.crds_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("empty_or_invalid_spec_versions")),
            "expected empty_or_invalid_spec_versions: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("duplicate_version_name")),
            "expected duplicate_version_name: {:?}",
            rep.failures
        );
    }

    // V3: Mismatched CR GVK (apiVersion + kind) and index kind rejected.
    {
        let dir = TempCorpusDir::new("v3-gvk-mismatch");
        dir.write(
            "gvr-index.json",
            r#"[
              {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
              {"gvr":"example.io/v1/widgets","kind":"WrongIndexKind","namespaced":true,"json":"ok (1 page)","items":1,"protobuf":"ok"}
            ]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            SYNTHETIC_CRDS_PAGE0,
        );
        dir.write(
            "objects/json/example.io/v1/widgets.page0.json",
            r#"{
              "apiVersion": "example.io/v1",
              "kind": "WidgetList",
              "items": [{
                "apiVersion": "wrong.io/v2",
                "kind": "NotAWidget",
                "metadata": { "name": "x" },
                "spec": { "hostnames": ["a.example.io"] }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v3 test");
        assert_eq!(rep.crs_accepted, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[index gvk]") && f.contains("kind_mismatch")),
            "expected index kind mismatch: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("pass0_gvk apiVersion_mismatch")),
            "expected apiVersion_mismatch: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("pass0_gvk kind_mismatch")),
            "expected kind_mismatch: {:?}",
            rep.failures
        );
    }

    // V4: `allOf` CEL rule accounting — rules inside combinators MUST be counted and rejected,
    // never silently dropped from totals.
    {
        let dir = TempCorpusDir::new("v4-allof-cel");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "spec": {
                  "group": "comb.io",
                  "names": { "kind": "Comb", "plural": "combs" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                      "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                          "spec": {
                            "type": "object",
                            "properties": { "n": { "type": "integer" } },
                            "allOf": [{
                              "x-kubernetes-validations": [{ "rule": "self.n > 0" }]
                            }]
                          }
                        }
                      }
                    }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v4 test");
        assert_eq!(rep.cel_rules_total, 1);
        assert_eq!(rep.cel_rules_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("allOf[0]")
                    && f.contains("unsupported_combinator_rule_placement")),
            "expected combinator rule placement failure: {:?}",
            rep.failures
        );
    }

    // V5: Enclosing list cardinality propagation into aggregate per-CRD static budget:
    // 16 items × ~9.1M per-item rule = ~145M > 100M (`DEFAULT_PER_CRD_COST_BUDGET`) MUST fail!
    {
        let dir = TempCorpusDir::new("v5-cardinality-budget");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        // Each item has a 90-item string list (`maxLength: 2500` -> 10,000 bytes -> traversal cost 1,000),
        // with regex pattern of length 400 (`re_factor = 100`) -> per-item cost ~ 90 * 100,000 = 9,000,000
        // (<= 10M per-rule budget!), enclosed in an array of `maxItems: 16` -> 16 * 9M = 144M > 100M!
        let pat_400 = "a".repeat(400);
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            &format!(
                r#"{{
                  "apiVersion": "apiextensions.k8s.io/v1",
                  "kind": "CustomResourceDefinitionList",
                  "items": [{{
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "spec": {{
                      "group": "budget.io",
                      "names": {{ "kind": "Heavy", "plural": "heavies" }},
                      "versions": [{{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {{
                          "openAPIV3Schema": {{
                            "type": "object",
                            "properties": {{
                              "spec": {{
                                "type": "object",
                                "properties": {{
                                  "groups": {{
                                    "type": "array",
                                    "maxItems": 16,
                                    "items": {{
                                      "type": "array",
                                      "maxItems": 90,
                                      "items": {{ "type": "string", "maxLength": 2500 }},
                                      "x-kubernetes-validations": [{{
                                        "rule": "self.all(s, s.matches('{pat_400}'))"
                                      }}]
                                    }}
                                  }}
                                }}
                              }}
                            }}
                          }}
                        }}
                      }}]
                    }}
                  }}]
                }}"#
            ),
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v5 test");
        assert!(
            rep.max_rule_static_cost <= DEFAULT_PER_RULE_COST_BUDGET,
            "single rule should fit 10M per-rule budget, got {}",
            rep.max_rule_static_cost
        );
        assert!(
            rep.max_version_static_cost > DEFAULT_PER_CRD_COST_BUDGET,
            "16x multiplied version cost must exceed 100M budget, got {}",
            rep.max_version_static_cost
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[CEL per-CRD budget]")),
            "expected per-CRD static budget failure: {:?}",
            rep.failures
        );
    }

    // V6: `oldSelf` transition rule under `x-kubernetes-list-type: set` MUST be rejected!
    {
        let dir = TempCorpusDir::new("v6-set-list-oldself");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "spec": {
                  "group": "list.io",
                  "names": { "kind": "SetOldSelf", "plural": "setoldselfs" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                      "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                          "spec": {
                            "type": "object",
                            "properties": {
                              "tags": {
                                "type": "array",
                                "maxItems": 8,
                                "x-kubernetes-list-type": "set",
                                "items": {
                                  "type": "string",
                                  "maxLength": 32,
                                  "x-kubernetes-validations": [{
                                    "rule": "self == oldSelf"
                                  }]
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v6 set list oldSelf test");
        assert_eq!(rep.cel_rules_total, 1);
        assert_eq!(rep.cel_rules_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("old_self_not_correlatable")),
            "expected old_self_not_correlatable rejection: {:?}",
            rep.failures
        );

        // Also verify runtime map-list key correlation across reordered elements:
        // `[{"name":"b","count":1},{"name":"a","count":10}]` vs oldSelf
        // `[{"name":"a","count":5},{"name":"b","count":2}]` correlates `a<->a` (10>=5 ok)
        // and `b<->b` (1<2 fails!), whereas positional index would have compared `b(1)` vs `a(5)`
        // and `a(10)` vs `b(2)`.
        let map_schema_doc = DynDoc::parse_str(
            r#"{
              "type": "object",
              "properties": {
                "items": {
                  "type": "array",
                  "maxItems": 8,
                  "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name"],
                  "items": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                      "name": { "type": "string" },
                      "count": { "type": "integer" }
                    },
                    "x-kubernetes-validations": [{ "rule": "self.count >= oldSelf.count" }]
                  }
                }
              }
            }"#,
        )
        .unwrap();
        let mut cache = ProgramCache::new();
        let mut cel_fails = Vec::new();
        let mut state = CelCompileState {
            gvr: "map.io/v1/reorders",
            cache: &mut cache,
            config: CompileConfig::default(),
            rules_total: 0,
            rules_compiled: 0,
            total_static_cost: 0,
            max_rule_static_cost: 0,
            failures: &mut cel_fails,
        };
        let tree = compile_cel_tree(
            &map_schema_doc,
            map_schema_doc.root_ref(),
            "",
            1,
            true,
            &mut state,
        );
        assert!(
            cel_fails.is_empty(),
            "map-list compile failed: {cel_fails:?}"
        );
        let old_doc =
            DynDoc::parse_str(r#"{"items":[{"name":"a","count":5},{"name":"b","count":2}]}"#)
                .unwrap();
        let ok_reordered =
            DynDoc::parse_str(r#"{"items":[{"name":"b","count":2},{"name":"a","count":6}]}"#)
                .unwrap();
        let mut scratch = EvalScratch::new();
        let mut budget = DEFAULT_RUNTIME_COST_BUDGET;
        let mut ok_errs = Vec::new();
        eval_cel_tree(
            &tree,
            ok_reordered.root_ref(),
            Some(old_doc.root_ref()),
            &mut budget,
            &mut scratch,
            &mut ok_errs,
        );
        assert!(
            ok_errs.is_empty(),
            "reordered valid map-list update should pass by key correlation (would fail by index!): {ok_errs:?}"
        );
    }

    // V7: Malformed `subresources.scale` and malformed `additionalPrinterColumns` rejected.
    {
        let dir = TempCorpusDir::new("v7-scale-printer");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "spec": {
                  "group": "sub.io",
                  "names": { "kind": "BadSub", "plural": "badsubs" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "subresources": {
                      "scale": { "specReplicasPath": ".spec.replicas" }
                    },
                    "additionalPrinterColumns": [
                      { "name": "Broken", "type": "string" }
                    ],
                    "schema": {
                      "openAPIV3Schema": { "type": "object" }
                    }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run v7 test");
        assert_eq!(rep.versions_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[scale]") && f.contains("missing_status_replicas_path")),
            "expected malformed scale failure: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[printer-column]") && f.contains("missing_json_path")),
            "expected malformed printer-column failure: {:?}",
            rep.failures
        );
    }

    // R2 P1-4: Duplicate numeric page IDs (`page0.json` + `page00.json`) MUST fail cleanly!
    {
        let dir = TempCorpusDir::new("r2-p1-4-dup-page");
        dir.write(
            "gvr-index.json",
            r#"[
              {"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"},
              {"gvr":"example.io/v1/widgets","kind":"Widget","namespaced":true,"json":"ok (1 page)","items":0,"protobuf":"ok"}
            ]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            SYNTHETIC_CRDS_PAGE0,
        );
        dir.write(
            "objects/json/example.io/v1/widgets.page0.json",
            r#"{"apiVersion":"example.io/v1","kind":"WidgetList","items":[]}"#,
        );
        dir.write(
            "objects/json/example.io/v1/widgets.page00.json",
            r#"{"apiVersion":"example.io/v1","kind":"WidgetList","items":[]}"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run r2 p1-4 test");
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("duplicate_page_number")
                    || f.contains("non_canonical_page_filename")),
            "expected duplicate/non-canonical page failure: {:?}",
            rep.failures
        );

        // R3 P1-4: Non-UTF8 byte suffix (`widgets.page\xff.json`) MUST NOT be silently skipped
        // in either the positive-page or zero-page paths!
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;
            for expected_zero in [false, true] {
                let tag = if expected_zero {
                    "r3-p1-4-raw-byte-zero"
                } else {
                    "r3-p1-4-raw-byte-pos"
                };
                let udir = TempCorpusDir::new(tag);
                let json_status = if expected_zero {
                    "ok (0 pages)"
                } else {
                    "ok (1 page)"
                };
                udir.write(
                    "gvr-index.json",
                    &format!(
                        r#"[
                          {{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}},
                          {{"gvr":"example.io/v1/widgets","kind":"Widget","namespaced":true,"json":"{json_status}","items":0,"protobuf":"ok"}}
                        ]"#
                    ),
                );
                udir.write(
                    "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
                    SYNTHETIC_CRDS_PAGE0,
                );
                let wdir = udir.0.join("objects/json/example.io/v1");
                fs::create_dir_all(&wdir).unwrap();
                if !expected_zero {
                    udir.write(
                        "objects/json/example.io/v1/widgets.page0.json",
                        r#"{"apiVersion":"example.io/v1","kind":"WidgetList","items":[]}"#,
                    );
                }
                let bad_name = OsStr::from_bytes(b"widgets.page\xff.json");
                fs::write(wdir.join(bad_name), b"{}").unwrap();
                let urep = run_offline_crd_corpus(&udir.0).expect("run r3 p1-4 unix test");
                assert!(
                    urep.failures
                        .iter()
                        .any(|f| f.contains("invalid_page_filename")),
                    "expected invalid_page_filename for raw 0xff suffix (zero={expected_zero}): {:?}",
                    urep.failures
                );
            }
        }
    }

    // R2 P1-5: CRD index `kind`, CRD List envelope GVK, and CRD item GVK MUST be enforced!
    {
        let dir = TempCorpusDir::new("r2-p1-5-crd-identity");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"WrongKind","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "v1",
                "kind": "Pod",
                "spec": {
                  "group": "fake.io",
                  "names": { "kind": "Fake", "plural": "fakes" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": { "openAPIV3Schema": { "type": "object" } }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run r2 p1-5 test");
        assert_eq!(rep.crds_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[index gvk]") && f.contains("kind_mismatch")),
            "expected CRD index kind_mismatch: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[CRD]") && f.contains("apiVersion_mismatch")),
            "expected CRD item apiVersion_mismatch: {:?}",
            rep.failures
        );
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[CRD]") && f.contains("kind_mismatch")),
            "expected CRD item kind_mismatch: {:?}",
            rep.failures
        );

        // Wrong CRD List envelope GVK also rejected.
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{"apiVersion":"v1","kind":"List","items":[]}"#,
        );
        let rep_env = run_offline_crd_corpus(&dir.0).expect("run r2 p1-5 envelope test");
        assert!(
            rep_env
                .failures
                .iter()
                .any(|f| f.contains("[CRD page]") && f.contains("apiVersion_mismatch")),
            "expected CRD page apiVersion_mismatch: {:?}",
            rep_env.failures
        );
        assert!(
            rep_env
                .failures
                .iter()
                .any(|f| f.contains("[CRD page]") && f.contains("kind_mismatch")),
            "expected CRD page kind_mismatch: {:?}",
            rep_env.failures
        );
    }

    // R2 P1-6: Rules placed under `propertyNames` (or any unsupported schema keyword) MUST be
    // caught by recursive raw-schema inventory and rejected!
    {
        let dir = TempCorpusDir::new("r2-p1-6-property-names-cel");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "spec": {
                  "group": "propnames.io",
                  "names": { "kind": "PropNames", "plural": "propnames" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                      "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                          "spec": {
                            "type": "object",
                            "propertyNames": {
                              "x-kubernetes-validations": [{ "rule": "false" }]
                            }
                          }
                        }
                      }
                    }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run r2 p1-6 test");
        assert_eq!(rep.cel_rules_total, 1);
        assert_eq!(rep.cel_rules_compiled, 0);
        assert_eq!(rep.versions_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[CEL reconcile]") && f.contains("rule_count_mismatch")),
            "expected CEL reconcile mismatch for propertyNames rule: {:?}",
            rep.failures
        );

        // R3 P1-6: Nested `x-kubernetes-validations` hidden inside a validation array entry MUST
        // also be counted by `count_raw_cel_rules` and caught by reconciliation!
        let nested_dir = TempCorpusDir::new("r3-p1-6-nested-val-array");
        nested_dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        nested_dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": { "name": "nestedvals.example.io" },
                "spec": {
                  "group": "example.io",
                  "names": { "kind": "NestedVal", "plural": "nestedvals" },
                  "scope": "Namespaced",
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                      "openAPIV3Schema": {
                        "type": "object",
                        "x-kubernetes-validations": [{
                          "rule": "true",
                          "schema": {
                            "x-kubernetes-validations": [{ "rule": "false" }]
                          }
                        }]
                      }
                    }
                  }]
                }
              }]
            }"#,
        );
        let nrep = run_offline_crd_corpus(&nested_dir.0).expect("run r3 p1-6 nested test");
        assert_eq!(nrep.cel_rules_total, 2);
        assert!(
            nrep.failures
                .iter()
                .any(|f| f.contains("[CEL reconcile]") && f.contains("rule_count_mismatch")),
            "expected CEL reconcile mismatch for nested validation-entry rule: {:?}",
            nrep.failures
        );
    }

    // R2/R3 P1-7: Implicit root `metadata` exposes ONLY `name` and `generateName` (NOT `namespace`),
    // even when the schema declares `metadata: {"type":"object","additionalProperties":true}`.
    {
        for schema_json in [
            r#"{
              "type": "object",
              "properties": {
                "metadata": { "type": "object" },
                "spec": { "type": "object" }
              }
            }"#,
            r#"{
              "type": "object",
              "properties": {
                "metadata": { "type": "object", "additionalProperties": true },
                "spec": { "type": "object" }
              }
            }"#,
        ] {
            let root_schema = CelType::from_openapi_json(schema_json).expect("root schema");
            let root_env = CompileEnv::new(enrich_crd_root_cel_type(root_schema));
            let ok_meta = CompiledProgram::compile(
                "self.metadata.name.size() >= 0 && self.metadata.generateName.size() >= 0",
                &root_env,
            );
            assert!(
                ok_meta.is_ok(),
                "metadata.name and metadata.generateName must compile: {:?}",
                ok_meta.err()
            );
            let bad_ns = CompiledProgram::compile("self.metadata.namespace == 'x'", &root_env)
                .expect_err("self.metadata.namespace MUST fail compilation on CRD root");
            assert_eq!(bad_ns.kind(), CelErrorKind::UnknownField);
        }
    }

    // R2 P1-8: Unsupported `additionalPrinterColumns[*].type` (`"garbage"`) MUST fail cleanly!
    {
        let dir = TempCorpusDir::new("r2-p1-8-printer-type");
        dir.write(
            "gvr-index.json",
            r#"[{"gvr":"apiextensions.k8s.io/v1/customresourcedefinitions","kind":"CustomResourceDefinition","namespaced":false,"json":"ok (1 page)","items":1,"protobuf":"ok"}]"#,
        );
        dir.write(
            "objects/json/apiextensions.k8s.io/v1/customresourcedefinitions.page0.json",
            r#"{
              "apiVersion": "apiextensions.k8s.io/v1",
              "kind": "CustomResourceDefinitionList",
              "items": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "spec": {
                  "group": "coltype.io",
                  "names": { "kind": "BadColType", "plural": "badcoltypes" },
                  "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "additionalPrinterColumns": [
                      { "name": "Garbage", "type": "garbage", "jsonPath": ".spec.foo" }
                    ],
                    "schema": { "openAPIV3Schema": { "type": "object" } }
                  }]
                }
              }]
            }"#,
        );
        let rep = run_offline_crd_corpus(&dir.0).expect("run r2 p1-8 test");
        assert_eq!(rep.versions_compiled, 0);
        assert!(
            rep.failures
                .iter()
                .any(|f| f.contains("[printer-column]") && f.contains("unsupported_type")),
            "expected unsupported_type failure for garbage printer column: {:?}",
            rep.failures
        );
    }
}

#[test]
fn k3s_crd_corpus_regression_kep2876_budgets_regex_and_input_byte_conservation() {
    let mut scratch = EvalScratch::new();

    // Regression 1: Default static budgets match upstream Kubernetes StaticEstimatedCostLimit (10M)
    // and StaticEstimatedCRDCostLimit (100M).
    assert_eq!(DEFAULT_PER_RULE_COST_BUDGET, 10_000_000);
    assert_eq!(DEFAULT_PER_CRD_COST_BUDGET, 100_000_000);

    // Regression 2: Gateway API TLSRoute-style 1024-item RFC-1123 hostname list + regex compiles
    // under DEFAULT_PER_RULE_COST_BUDGET and preserves `cost_used <= estimated_cost().max`.
    let hostnames_ty = CelType::from_openapi_json(
        r#"{
            "type": "array",
            "maxItems": 1024,
            "minItems": 1,
            "items": { "type": "string", "minLength": 1, "maxLength": 253 }
        }"#,
    )
    .expect("hostnames CelType");
    let host_rule = "self.all(h, !h.contains('*') ? h.matches('^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\\\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)$') : true)";
    let host_prog = CompiledProgram::compile(host_rule, &CompileEnv::new(hostnames_ty))
        .expect("TLSRoute hostname rule must fit 10M static budget");
    assert!(host_prog.estimated_cost().max <= DEFAULT_PER_RULE_COST_BUDGET);
    let host_doc = DynDoc::parse_str(r#"["a.example.io","*.wild.example.io"]"#).unwrap();
    let host_out = host_prog
        .eval_with_context(&EvalContext::new(host_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(host_out.value, EvalValue::Bool(true));
    assert!(host_out.cost_used <= host_prog.estimated_cost().max);

    // Regression 3: Gateway API annotations/labels map (maxProperties: 16, unbounded key length)
    // with `{0,61}` regex + `key.split("/")[0].size() < 253` compiles within 10M via input-byte
    // conservation + upstream cel-go 0.25x regex pattern cost, and stays strictly sound at runtime.
    let ann_ty = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "maxProperties": 16,
            "additionalProperties": { "type": "string", "maxLength": 4096 }
        }"#,
    )
    .expect("annotations CelType");
    let ann_env = CompileEnv::new(ann_ty);
    let key_regex_rule = r#"self.all(key, key.matches(r"""^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?([A-Za-z0-9][-A-Za-z0-9_.]{0,61})?[A-Za-z0-9]$"""))"#;
    let key_split_rule = r#"self.all(key, key.split("/")[0].size() < 253)"#;
    let p_re = CompiledProgram::compile(key_regex_rule, &ann_env)
        .expect("annotation key regex rule must fit 10M static budget");
    let p_sp = CompiledProgram::compile(key_split_rule, &ann_env)
        .expect("annotation key split rule must fit 10M static budget");
    assert!(p_re.estimated_cost().max <= DEFAULT_PER_RULE_COST_BUDGET);
    assert!(p_sp.estimated_cost().max <= DEFAULT_PER_RULE_COST_BUDGET);

    let ann_doc =
        DynDoc::parse_str(r#"{"example.io/alpha":"v1","example.io/beta":"v2","plain-key":"v3"}"#)
            .unwrap();
    for prog in [&p_re, &p_sp] {
        let out = prog
            .eval_with_context(&EvalContext::new(ann_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(out.value, EvalValue::Bool(true));
        assert!(out.cost_used <= prog.estimated_cost().max);
    }

    // Soundness Guard A: Polytope extreme-point bound for bounded list elements where
    // M < 3 MiB < N * M (e.g., maxItems: 1000, maxLength: 5000 -> byte_bound = 20_000 ->
    // ceil(3MiB / 20_000) = 158 full iterations, NEVER 1!).
    let bounded_big_list = CelType::list_bounded(CelType::string_bounded(5_000), 1_000);
    let p_pack = CompiledProgram::compile(
        "self.all(s, s.contains('needle'))",
        &CompileEnv::new(bounded_big_list),
    )
    .expect("bounded list contains compiles");
    // 150 elements of 10,000 bytes each (1.5 MiB total <= 3 MiB) -> runtime ~150,000 units!
    let s10k = "a".repeat(10_000);
    let mut json = String::from("[");
    for i in 0..150 {
        if i > 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(&s10k);
        json.push_str("needle\"");
    }
    json.push(']');
    let pack_doc = DynDoc::parse_str(&json).unwrap();
    let pack_out = p_pack
        .eval_with_context(&EvalContext::new(pack_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(pack_out.value, EvalValue::Bool(true));
    assert!(pack_out.cost_used >= 150_000);
    assert!(
        pack_out.cost_used <= p_pack.estimated_cost().max,
        "packed list runtime {} > static max {}",
        pack_out.cost_used,
        p_pack.estimated_cost().max
    );

    // Soundness Guard B: Non-affine / concave / synthesized containers MUST NOT apply input-byte
    // conservation (e.g. `lists.range(16).map(i, self.big)` duplicating a 3 MiB string 16 times
    // MUST still be rejected statically!).
    let big_str_obj = CelType::object(ObjectSchema::new().with_field("big", CelType::string()));
    let dup_err = CompiledProgram::compile(
        r#"lists.range(16).map(i, self.big).all(s, s.matches(r"""^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?([A-Za-z0-9][-A-Za-z0-9_.]{0,61})?[A-Za-z0-9]$"""))"#,
        &CompileEnv::new(big_str_obj),
    )
    .expect_err("duplicated non-input container must NOT get input-byte conservation");
    assert_eq!(dup_err.kind(), CelErrorKind::CostBudgetExceeded);

    // Soundness Guard C: String equality against a fixed-length constant inside a map comprehension
    // is concave (`min(len(k), C)`) and MUST NOT get input-byte conservation.
    let eq_map = CelType::map_bounded(CelType::string(), CelType::Int, 16);
    let eq_prog = CompiledProgram::compile(
        &format!("self.all(k, k != '{}')", "x".repeat(100)),
        &CompileEnv::new(eq_map),
    )
    .expect("bounded equality compiles");
    let mut eq_json = String::from("{");
    for i in 0..16 {
        if i > 0 {
            eq_json.push(',');
        }
        eq_json.push('"');
        eq_json.push_str(&"x".repeat(98));
        write!(eq_json, "{i:02}\":1").expect("write key suffix");
    }
    eq_json.push('}');
    let eq_doc = DynDoc::parse_str(&eq_json).unwrap();
    let eq_out = eq_prog
        .eval_with_context(&EvalContext::new(eq_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(eq_out.value, EvalValue::Bool(true));
    assert!(
        eq_out.cost_used <= eq_prog.estimated_cost().max,
        "concave eq runtime {} > static max {}",
        eq_out.cost_used,
        eq_prog.estimated_cost().max
    );
}

#[test]
fn k3s_crd_corpus_p1_cost_soundness_regressions() {
    let mut scratch = EvalScratch::new();
    let empty_doc = DynDoc::parse_str("{}").unwrap();

    // P1-C1: Numeric `string(...)` output-byte bound & dynamic unproven `matches()` patterns.
    let cases = [
        "'abcdefghij'.matches(string(1e100))",
        "string(1e100).matches('0')",
        "string(1e308).matches('0')",
        "string(-1e308).matches('0')",
        "string(-5e-324).matches('0')",
    ];
    for expr in cases {
        let prog = CompiledProgram::compile(expr, &CompileEnv::default())
            .unwrap_or_else(|e| panic!("compile failed for `{expr}`: {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(empty_doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for `{expr}`: {e}"));
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "P1-C1 soundness violation on `{expr}`: runtime {} > static max {}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }

    // Dynamic unproven pattern (`Dyn` field) must charge MAX_REGEX_BYTES (`regex_pattern_cost(4096)`).
    let dyn_pat_obj = CelType::object(
        ObjectSchema::new()
            .with_field("text", CelType::string_bounded(10))
            .with_field("pat", CelType::Dyn),
    );
    let dyn_prog =
        CompiledProgram::compile("self.text.matches(self.pat)", &CompileEnv::new(dyn_pat_obj))
            .expect("dynamic pattern matches compiles");
    let big_pat = "a".repeat(2000);
    let dyn_doc =
        DynDoc::parse_str(&format!(r#"{{"text":"aaaaaaaaaa","pat":"{big_pat}"}}"#)).unwrap();
    let dyn_out = dyn_prog
        .eval_with_context(&EvalContext::new(dyn_doc.root_ref(), None), &mut scratch)
        .expect("dynamic pattern eval");
    assert!(
        dyn_out.cost_used <= dyn_prog.estimated_cost().max,
        "dynamic unproven pattern runtime {} > static max {}",
        dyn_out.cost_used,
        dyn_prog.estimated_cost().max
    );

    // P1-C2: Unconditional input-byte conservation soundness — two 1.6 MB strings in a 2-item
    // list exceed 3 MiB (`MAX_K8S_OBJECT_BYTES`) and MUST be rejected cleanly before violating
    // `cost_used <= estimated_cost().max`!
    let two_list_ty = CelType::list_bounded(CelType::string(), 2);
    let conserved_prog = CompiledProgram::compile(
        "self.all(s, s.contains('a'))",
        &CompileEnv::new(two_list_ty),
    )
    .expect("2-item unbounded-string list compiles with conservation");
    assert!(conserved_prog.uses_input_byte_conservation());
    let big_s = "a".repeat(1_600_000);
    let oversized_json = format!(r#"["{big_s}","{big_s}"]"#);
    let oversized_doc = DynDoc::parse_str(&oversized_json).unwrap();
    let oversized_res = conserved_prog.eval_with_context(
        &EvalContext::new(oversized_doc.root_ref(), None),
        &mut scratch,
    );
    match oversized_res {
        Err(err) => assert_eq!(
            err.kind(),
            CelErrorKind::CostBudgetExceeded,
            "expected CostBudgetExceeded for oversized >3MiB input, got {err:?}"
        ),
        Ok(out) => assert!(
            out.cost_used <= conserved_prog.estimated_cost().max,
            "oversized input violated static bound: {} > {}",
            out.cost_used,
            conserved_prog.estimated_cost().max
        ),
    }

    // R2 P1-2: Sound printable-length bound for `string(quantity(...))`, `'%s'.format([quantity(...)])`,
    // and `quantity(...).sub(...)` arithmetic expansion (up to 4096 digits).
    {
        let ones_500 = "1".repeat(500);
        let qty_cases = [
            format!("string(quantity('{ones_500}')).matches('1')"),
            format!("'%s'.format([quantity('{ones_500}')]).matches('1')"),
            "string(quantity('1e4096').sub(quantity('1'))).matches('9')".to_owned(),
            "'%s'.format([quantity('1e4096').sub(quantity('1'))]).matches('9')".to_owned(),
        ];
        for expr in &qty_cases {
            let prog = CompiledProgram::compile(expr, &CompileEnv::default())
                .unwrap_or_else(|e| panic!("compile failed for `{expr}`: {e}"));
            let out = prog
                .eval_with_context(&EvalContext::new(empty_doc.root_ref(), None), &mut scratch)
                .unwrap_or_else(|e| panic!("eval failed for `{expr}`: {e}"));
            assert_eq!(out.value, EvalValue::Bool(true));
            assert!(
                out.cost_used <= prog.estimated_cost().max,
                "R2 P1-2 quantity soundness violation on `{expr}`: runtime {} > static max {}",
                out.cost_used,
                prog.estimated_cost().max
            );
        }
    }

    // R2 P1-3: Always mark & enforce 3 MiB canonical JSON byte cap whenever ANY estimate relies
    // on `MAX_K8S_OBJECT_BYTES` (e.g., 1-item list `maxItems: 1` with unbounded string!).
    {
        let one_list_ty = CelType::list_bounded(CelType::string(), 1);
        let one_prog = CompiledProgram::compile(
            "self.all(x, x.contains('a'))",
            &CompileEnv::new(one_list_ty),
        )
        .expect("1-item unbounded-string list compiles");
        assert!(
            one_prog.uses_input_byte_conservation(),
            "1-item list relying on 3 MiB string cap MUST enforce 3 MiB entry guard"
        );
        let big_3800k = "a".repeat(3_800_000);
        let big_one_doc = DynDoc::parse_str(&format!(r#"["{big_3800k}"]"#)).unwrap();
        let big_one_err = one_prog
            .eval_with_context(
                &EvalContext::new(big_one_doc.root_ref(), None),
                &mut scratch,
            )
            .expect_err("3.8 MB string in 1-item list MUST be rejected at entry");
        assert_eq!(big_one_err.kind(), CelErrorKind::CostBudgetExceeded);

        // Canonical JSON escape-byte accounting: 1,600,000 `"` chars have raw str::len() < 3 MiB
        // but canonical JSON escapes each to `\"` -> 3,200,004 > 3,145,728 bytes!
        let escaped_quotes = r#"\""#.repeat(1_600_000);
        let escaped_doc = DynDoc::parse_str(&format!(r#"["{escaped_quotes}"]"#)).unwrap();
        let escaped_err = one_prog
            .eval_with_context(
                &EvalContext::new(escaped_doc.root_ref(), None),
                &mut scratch,
            )
            .expect_err("escaped canonical JSON > 3 MiB MUST be rejected at entry");
        assert_eq!(escaped_err.kind(), CelErrorKind::CostBudgetExceeded);

        // R3 P1-3 (1): Embedded resource with NO declared fields still enforces 3 MiB entry guard
        // on `self == oldSelf` because implicit `metadata` preserves unknown fields.
        let bare_emb = CelType::object(ObjectSchema::new().with_embedded_resource(true));
        let emb_env = CompileEnv::new(bare_emb);
        let emb_prog = CompiledProgram::compile("self == oldSelf", &emb_env)
            .expect("bare embedded resource equality compiles");
        assert!(
            emb_prog.uses_input_byte_conservation(),
            "bare embedded resource equality MUST enforce 3 MiB entry guard"
        );
        let emb_pad = "x".repeat(3_200_000);
        let emb_doc =
            DynDoc::parse_str(&format!(r#"{{"metadata":{{"pad":"{emb_pad}"}}}}"#)).unwrap();
        let emb_err = emb_prog
            .eval_with_context(
                &EvalContext::new(emb_doc.root_ref(), Some(emb_doc.root_ref())),
                &mut scratch,
            )
            .expect_err("oversized embedded-resource metadata MUST be rejected at entry");
        assert_eq!(emb_err.kind(), CelErrorKind::CostBudgetExceeded);

        // R3 P1-3 (2): Unbounded list of `{"x": <Dyn>}` objects — 360,000 `{"x":0}` objects occupy
        // 2,880,001 canonical bytes (< 3 MiB), pass the entry guard, and MUST satisfy
        // `cost_used <= estimated_cost().max` (Dyn min serialized bytes = 1, not 2!).
        let dyn_item = CelType::object(ObjectSchema::new().with_required_field("x", CelType::Dyn));
        let dyn_list_ty = CelType::list(dyn_item);
        let dyn_list_prog = CompiledProgram::compile_with_config(
            "self.all(x, true)",
            &CompileEnv::new(dyn_list_ty),
            &CompileConfig {
                static_cost_budget: u64::MAX,
                ..CompileConfig::default()
            },
        )
        .expect("unbounded list of required-Dyn objects compiles");
        assert!(dyn_list_prog.uses_input_byte_conservation());
        let mut big_arr = String::with_capacity(360_000 * 8 + 2);
        big_arr.push('[');
        for i in 0..360_000 {
            if i > 0 {
                big_arr.push(',');
            }
            big_arr.push_str(r#"{"x":0}"#);
        }
        big_arr.push(']');
        assert!(big_arr.len() <= 3 * 1024 * 1024);
        let big_arr_doc = DynDoc::parse_str(&big_arr).unwrap();
        let dyn_list_out = dyn_list_prog
            .eval_with_context(
                &EvalContext::new(big_arr_doc.root_ref(), None),
                &mut scratch,
            )
            .expect("360,000 {x:0} objects pass 3 MiB guard and evaluate");
        assert_eq!(dyn_list_out.value, EvalValue::Bool(true));
        assert!(
            dyn_list_out.cost_used <= dyn_list_prog.estimated_cost().max,
            "R3 P1-3 Dyn min-size soundness violation: runtime {} > static max {}",
            dyn_list_out.cost_used,
            dyn_list_prog.estimated_cost().max
        );
    }

    // P1-C3: Linear static estimation on 20-deep nested shadowed & distinct-var comprehensions
    // (must finish in milliseconds, never exponential O(2^20)!).
    let list_ty = CelType::list_bounded(CelType::string(), 4);
    let env = CompileEnv::new(list_ty);
    let mut shadowed_expr = String::from("x.contains('a')");
    for _ in 0..20 {
        shadowed_expr = format!("self.all(x, {shadowed_expr})");
    }
    let mut distinct_expr = String::from("true");
    for i in (0..20).rev() {
        distinct_expr = format!("self.all(x{i}, x{i}.contains('a') && {distinct_expr})");
    }
    let cfg = CompileConfig {
        max_ast_depth: 128,
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let t0 = Instant::now();
    let _p1 = CompiledProgram::compile_with_config(&shadowed_expr, &env, &cfg)
        .expect("20-deep shadowed comprehension compiles linearly");
    let _p2 = CompiledProgram::compile_with_config(&distinct_expr, &env, &cfg)
        .expect("20-deep distinct-var comprehension compiles linearly");
    assert!(
        t0.elapsed().as_secs() < 2,
        "20-deep nested comprehensions took {:?} (exponential blowup!)",
        t0.elapsed()
    );
}
