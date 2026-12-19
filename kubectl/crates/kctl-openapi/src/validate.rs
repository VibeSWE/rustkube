//! Client-side object validation against the schema registry.

use std::fmt;

use kctl_dyndoc::{DynDoc, DynNode, NodeId};

use crate::error::{OpenApiError, OpenApiErrorKind, err_cold};
use crate::gvk::Gvk;
use crate::registry::SchemaRegistry;
use crate::schema::SchemaNode;

/// Category of a validation issue.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ValidationIssueKind {
    /// A required field declared by the schema is absent.
    MissingRequiredField,
    /// A value did not match the schema's primitive or container type.
    TypeMismatch,
    /// An object contained a field not declared in the schema (strict mode only).
    UnknownField,
}

/// A single client-side validation finding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationIssue {
    /// Machine-readable issue category.
    pub kind: ValidationIssueKind,
    /// Dot-separated field path with array indices such as `spec.containers[0].name`.
    pub path: String,
    /// Human-readable description of the problem.
    pub message: String,
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

fn object_gvk(doc: &DynDoc) -> Result<Gvk, OpenApiError> {
    let root = doc.root;
    let api_version = doc
        .get_field(root, "apiVersion")
        .and_then(|id| doc.as_str(id))
        .ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidObject,
                "object is missing string `apiVersion`",
            )
        })?;
    let kind = doc
        .get_field(root, "kind")
        .and_then(|id| doc.as_str(id))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidObject,
                "object is missing string `kind`",
            )
        })?;
    let (group, version) = api_version
        .split_once('/')
        .map_or(("", api_version), |(group, version)| (group, version));
    if version.is_empty() {
        return Err(err_cold(
            OpenApiErrorKind::InvalidObject,
            "object `apiVersion` has an empty version",
        ));
    }
    Ok(Gvk::new(group, version, kind))
}

fn join_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        return key.to_owned();
    }
    let mut path = String::with_capacity(parent.len() + 1 + key.len());
    path.push_str(parent);
    path.push('.');
    path.push_str(key);
    path
}

fn found_type(node: DynNode) -> &'static str {
    match node {
        DynNode::Null => "null",
        DynNode::Bool(_) => "boolean",
        DynNode::Int(_) => "integer",
        DynNode::Float(_) => "number",
        DynNode::Str(_) => "string",
        DynNode::Array { .. } => "array",
        DynNode::Object { .. } => "object",
    }
}

fn matches_type(node: DynNode, expected: &str) -> bool {
    match expected {
        "object" => matches!(node, DynNode::Object { .. }),
        "array" => matches!(node, DynNode::Array { .. }),
        "string" => matches!(node, DynNode::Str(_)),
        "boolean" => matches!(node, DynNode::Bool(_)),
        "integer" => match node {
            DynNode::Int(_) => true,
            DynNode::Float(value) => {
                // Exact IEEE-754 bounds for i64: [-2^63, +2^63).
                const I64_MIN_F64: f64 = f64::from_bits(0xC3E0_0000_0000_0000);
                const I64_UPPER_F64: f64 = f64::from_bits(0x43E0_0000_0000_0000);
                value.is_finite()
                    && value.fract() == 0.0
                    && (I64_MIN_F64..I64_UPPER_F64).contains(&value)
            }
            _ => false,
        },
        "number" => match node {
            DynNode::Int(_) => true,
            DynNode::Float(value) => value.is_finite(),
            _ => false,
        },
        "int-or-string" => matches!(node, DynNode::Str(_) | DynNode::Int(_)),
        _ => true,
    }
}

fn push_issue(
    issues: &mut Vec<ValidationIssue>,
    kind: ValidationIssueKind,
    path: String,
    message: String,
) {
    issues.push(ValidationIssue {
        kind,
        path,
        message,
    });
}

struct ValidationContext<'a> {
    registry: &'a SchemaRegistry,
    doc: &'a DynDoc,
    strict: bool,
}

fn validate_node(
    ctx: &ValidationContext<'_>,
    node_id: NodeId,
    schema: &SchemaNode,
    path: &str,
    issues: &mut Vec<ValidationIssue>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    let Some(node) = ctx.doc.node(node_id).copied() else {
        return;
    };
    if matches!(node, DynNode::Null) {
        return;
    }
    let expected = ctx.registry.resolved_type(schema);
    if !expected.is_empty() && !matches_type(node, expected) {
        push_issue(
            issues,
            ValidationIssueKind::TypeMismatch,
            path.to_owned(),
            format!("expected type `{expected}`, found `{}`", found_type(node)),
        );
        return;
    }
    match node {
        DynNode::Object { .. } => {
            validate_object_node(ctx, node_id, schema, path, issues, depth);
        }
        DynNode::Array { .. } => {
            if let (Some(item_schema), Some(items)) =
                (ctx.registry.resolved_item(schema), ctx.doc.array(node_id))
            {
                for (index, &item_id) in items.iter().enumerate() {
                    let item_path = format!("{path}[{index}]");
                    validate_node(ctx, item_id, item_schema, &item_path, issues, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn validate_object_node(
    ctx: &ValidationContext<'_>,
    node_id: NodeId,
    schema: &SchemaNode,
    path: &str,
    issues: &mut Vec<ValidationIssue>,
    depth: usize,
) {
    let Some(entries) = ctx.doc.object(node_id) else {
        return;
    };
    let effective_fields = ctx.registry.effective_fields(schema);
    let has_declared_fields = !effective_fields.is_empty();
    let has_additional = ctx
        .registry
        .effective_additional_properties(schema)
        .is_some();
    for entry in entries {
        let key = ctx.doc.entry_key(entry);
        let child_path = join_path(path, key);
        if let Some(child_schema) = ctx.registry.find_child(schema, key) {
            validate_node(ctx, entry.val, child_schema, &child_path, issues, depth + 1);
        } else if ctx.strict && has_declared_fields && !has_additional {
            push_issue(
                issues,
                ValidationIssueKind::UnknownField,
                child_path,
                format!("unknown field `{key}`"),
            );
        }
    }
    for child_schema in effective_fields {
        let name = child_schema.descriptor.name.as_str();
        if child_schema.descriptor.required && ctx.doc.get_field(node_id, name).is_none() {
            push_issue(
                issues,
                ValidationIssueKind::MissingRequiredField,
                join_path(path, name),
                format!("missing required field `{name}`"),
            );
        }
    }
}

impl SchemaRegistry {
    /// Validates a Kubernetes object against its registered schema.
    ///
    /// Returns an empty vector when valid. When `strict` is `true`, undeclared
    /// fields on declared object schemas are reported as unknown fields.
    ///
    /// # Errors
    /// Returns [`OpenApiErrorKind::InvalidObject`] when the document lacks a
    /// usable `apiVersion`/`kind`, and [`OpenApiErrorKind::UnknownGvk`] when the
    /// GVK is not registered.
    pub fn validate_object(
        &self,
        doc: &DynDoc,
        strict: bool,
    ) -> Result<Vec<ValidationIssue>, OpenApiError> {
        let gvk = object_gvk(doc)?;
        let entry = self.require_entry(gvk.as_ref())?;
        let mut issues = Vec::new();
        let ctx = ValidationContext {
            registry: self,
            doc,
            strict,
        };
        validate_node(&ctx, doc.root, &entry.root, "", &mut issues, 0);
        Ok(issues)
    }
}
