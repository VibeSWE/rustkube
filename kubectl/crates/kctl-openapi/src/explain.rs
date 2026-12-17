//! Upstream-style `kubectl explain` formatter.

use kctl_dyndoc::ScratchBuf;

use crate::error::{OpenApiError, OpenApiErrorKind, err_cold};
use crate::gvk::GvkRef;
use crate::registry::{SchemaRegistry, normalize_segments_for_lookup};
use crate::schema::SchemaNode;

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

fn display_type(node: &SchemaNode) -> String {
    let field_type = node.descriptor.field_type.as_str();
    if field_type == "array" {
        return node.item.as_deref().map_or_else(
            || "[]Object".to_owned(),
            |item| {
                let mut text = String::from("[]");
                text.push_str(&display_type(item));
                text
            },
        );
    }
    match field_type {
        "object" | "" => "Object".to_owned(),
        other => other.to_owned(),
    }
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

fn render_field(out: &mut ScratchBuf, node: &SchemaNode, indent: usize, recursive: bool) {
    push_spaces(out, indent);
    out.push_str(&node.descriptor.name);
    out.push_byte(b'\t');
    out.push_byte(b'<');
    out.push_str(&display_type(node));
    out.push_str(">\n");
    if !node.descriptor.description.is_empty() {
        push_description(out, &node.descriptor.description, indent + 2);
    }
    if recursive {
        render_children(out, node.child_fields_for_display(), indent + 3, true);
    }
}

fn render_children(out: &mut ScratchBuf, fields: &[SchemaNode], indent: usize, recursive: bool) {
    for field in fields {
        render_field(out, field, indent, recursive);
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
        out.reset();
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
        out.push_str(&display_type(target));
        out.push_str(">\n");
        out.push_str("DESCRIPTION:\n");
        push_description(out, &target.descriptor.description, 5);
        let children = target.child_fields_for_display();
        if !children.is_empty() {
            out.push_byte(b'\n');
            out.push_str("FIELDS:\n");
            render_children(out, children, 3, recursive);
        }
        Ok(())
    }
}
