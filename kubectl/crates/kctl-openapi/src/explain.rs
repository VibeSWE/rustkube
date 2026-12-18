//! Upstream-style `kubectl explain` formatter.

use std::collections::BTreeSet;

use kctl_dyndoc::ScratchBuf;

use crate::error::{OpenApiError, OpenApiErrorKind, err_cold};
use crate::gvk::GvkRef;
use crate::registry::{MAX_SCHEMA_REF_HOPS, SchemaRegistry, normalize_segments_for_lookup};
use crate::schema::SchemaNode;

const MAX_EXPLAIN_DEPTH: usize = 64;

fn push_spaces(out: &mut ScratchBuf, count: usize) {
    const SPACES: &[u8] =
        b"                                                                                ";
    let mut remaining = count;
    while remaining > 0 {
        let chunk = remaining.min(SPACES.len());
        if let Some(slice) = SPACES.get(..chunk) {
            out.push_bytes(slice);
        }
        remaining -= chunk;
    }
}

fn display_type(registry: &SchemaRegistry, node: &SchemaNode, depth: usize) -> String {
    if depth > MAX_EXPLAIN_DEPTH {
        return "Object".to_owned();
    }
    let field_type = registry.resolved_type(node);
    if field_type == "array" {
        return registry.resolved_item(node).map_or_else(
            || "[]Object".to_owned(),
            |item| {
                let mut text = String::from("[]");
                text.push_str(&display_type(registry, item, depth + 1));
                text
            },
        );
    }
    if field_type == "object" || field_type.is_empty() {
        if let Some(additional) = registry.effective_additional_properties(node) {
            let mut text = String::from("map[string]");
            text.push_str(&display_type(registry, additional, depth + 1));
            return text;
        }
        return "Object".to_owned();
    }
    field_type.to_owned()
}

fn version_label(gvk: GvkRef<'_>) -> String {
    if gvk.group.is_empty() {
        gvk.version.to_owned()
    } else {
        let mut version = String::with_capacity(gvk.group.len() + 1 + gvk.version.len());
        version.push_str(gvk.group);
        version.push('/');
        version.push_str(gvk.version);
        version
    }
}

fn push_description(out: &mut ScratchBuf, description: &str, indent: usize) {
    for line in description.lines() {
        push_spaces(out, indent);
        out.push_str(line);
        out.push_byte(b'\n');
    }
    if description.is_empty() {
        push_spaces(out, indent);
        out.push_byte(b'\n');
    }
}

fn render_field<'a>(
    registry: &'a SchemaRegistry,
    out: &mut ScratchBuf,
    node: &'a SchemaNode,
    indent: usize,
    visited: &mut Vec<&'a str>,
    level: usize,
    max_depth: usize,
) {
    push_spaces(out, indent);
    out.push_str(&node.descriptor.name);
    out.push_byte(b'\t');
    out.push_byte(b'<');
    out.push_str(&display_type(registry, node, 0));
    out.push_str(">\n");
    let description = registry.effective_description(node);
    if !description.is_empty() {
        push_description(out, description, indent + 2);
    }
    if level < max_depth {
        render_node_children(
            registry,
            out,
            node,
            indent + 3,
            visited,
            level + 1,
            max_depth,
        );
    }
}

fn unwrap_array<'a>(registry: &'a SchemaRegistry, node: &'a SchemaNode) -> Option<&'a SchemaNode> {
    let mut current = node;
    let mut hops = 0usize;
    while registry.resolved_type(current) == "array" {
        if hops > MAX_SCHEMA_REF_HOPS {
            return None;
        }
        current = registry.resolved_item(current)?;
        hops += 1;
    }
    Some(current)
}

fn render_node_children<'a>(
    registry: &'a SchemaRegistry,
    out: &mut ScratchBuf,
    node: &'a SchemaNode,
    indent: usize,
    visited: &mut Vec<&'a str>,
    level: usize,
    max_depth: usize,
) {
    if level > max_depth || level > MAX_EXPLAIN_DEPTH {
        return;
    }
    let Some(node) = unwrap_array(registry, node) else {
        return;
    };
    let mut names: Vec<&'a str> = Vec::new();
    let mut layers: Vec<&'a SchemaNode> = vec![node];
    let mut current = node;
    for _ in 0..MAX_SCHEMA_REF_HOPS {
        let Some(name) = current.descriptor.target_schema.as_deref() else {
            break;
        };
        if visited.contains(&name) || names.contains(&name) {
            break;
        }
        let Some(mut target) = registry.schema_named(name) else {
            break;
        };
        let mut target_hops = 0usize;
        while registry.resolved_type(target) == "array" {
            if target_hops > MAX_SCHEMA_REF_HOPS {
                break;
            }
            let Some(item) = registry.resolved_item(target) else {
                break;
            };
            target = item;
            target_hops += 1;
        }
        names.push(name);
        layers.push(target);
        current = target;
    }
    let mut seen = BTreeSet::new();
    let mut fields: Vec<&'a SchemaNode> = Vec::new();
    for layer in &layers {
        for field in &layer.fields {
            if seen.insert(field.descriptor.name.as_str()) {
                fields.push(field);
            }
        }
    }
    fields.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
    for name in &names {
        visited.push(*name);
    }
    for field in fields {
        render_field(registry, out, field, indent, visited, level, max_depth);
    }
    for _ in 0..names.len() {
        visited.pop();
    }
}

impl SchemaRegistry {
    /// Renders upstream-style explain text for a resource or field path.
    ///
    /// # Errors
    /// Returns [`OpenApiErrorKind::UnknownGvk`] for an unregistered GVK and
    /// [`OpenApiErrorKind::UnknownFieldPath`] when the path cannot be resolved.
    pub fn explain(
        &self,
        gvk: GvkRef<'_>,
        field_path: &[&str],
        recursive: bool,
        out: &mut ScratchBuf,
    ) -> Result<(), OpenApiError> {
        self.explain_with_depth(gvk, field_path, recursive, None, out)
    }

    /// Renders upstream-style explain text with an optional recursion depth limit.
    ///
    /// The depth counts field levels below the resolved target node: a limit of `1`
    /// renders only the target's direct fields, `2` also renders their immediate
    /// children, and so on. `None` (or `Some(0)`) means unlimited recursion, capped
    /// at the internal safety limit.
    ///
    /// # Errors
    /// Returns [`OpenApiErrorKind::UnknownGvk`] for an unregistered GVK and
    /// [`OpenApiErrorKind::UnknownFieldPath`] when the path cannot be resolved.
    pub fn explain_with_depth(
        &self,
        gvk: GvkRef<'_>,
        field_path: &[&str],
        recursive: bool,
        max_depth: Option<usize>,
        out: &mut ScratchBuf,
    ) -> Result<(), OpenApiError> {
        out.reset();
        let depth_limit = if !recursive {
            1
        } else {
            match max_depth {
                Some(depth) if depth > 0 => depth.min(MAX_EXPLAIN_DEPTH),
                _ => MAX_EXPLAIN_DEPTH,
            }
        };
        let entry = self.require_entry(gvk)?;
        let segments = normalize_segments_for_lookup(field_path);
        let target = if segments.is_empty() {
            &entry.root
        } else {
            self.lookup_segments(gvk, &segments).ok_or_else(|| {
                err_cold(
                    OpenApiErrorKind::UnknownFieldPath,
                    format!(
                        "field path `{}` not found for {}",
                        field_path.join("."),
                        gvk.kind
                    ),
                )
            })?
        };
        out.push_str("KIND:     ");
        out.push_str(gvk.kind);
        out.push_byte(b'\n');
        out.push_str("VERSION:  ");
        out.push_str(&version_label(gvk));
        out.push_str("\n\n");
        out.push_str("FIELD:    ");
        if segments.is_empty() {
            out.push_str(gvk.kind);
        } else {
            out.push_str(&segments.join("."));
        }
        out.push_byte(b' ');
        out.push_byte(b'<');
        out.push_str(&display_type(self, target, 0));
        out.push_str(">\n");
        out.push_str("DESCRIPTION:\n");
        let description = self.effective_description(target);
        push_description(out, description, 5);
        let children = self.effective_fields(target);
        if !children.is_empty() {
            out.push_byte(b'\n');
            out.push_str("FIELDS:\n");
            let mut visited = Vec::new();
            for child in children {
                render_field(self, out, child, 3, &mut visited, 1, depth_limit);
            }
        }
        Ok(())
    }
}
