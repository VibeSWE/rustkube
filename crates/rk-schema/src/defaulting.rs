//! Pass 2: Structural OpenAPI v3 defaulting (`apply_defaults`).
//!
//! Matches upstream `k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting`:
//! - Missing object properties with schema `default` are inserted.
//! - Present `null` values on non-nullable fields with schema `default` are replaced.
//! - Non-nullable object properties and `additionalProperties` values whose value is
//!   `null` with NO default are pruned whatever their schema type (typeless
//!   `x-kubernetes-preserve-unknown-fields` schemas included) and whether or not they are
//!   `required` — validation then reports a missing required field as `Required value`
//!   (upstream `defaulting/prunenulls.go`, `PruneNonNullableNullsWithoutDefaults`).
//! - Applies recursively across objects, `additionalProperties`, array `items`, and
//!   embedded resources, including inside newly inserted default objects/arrays,
//!   guaranteeing strict idempotence (`apply_defaults(apply_defaults(x)) == apply_defaults(x)`).

use rk_dyndoc::{DynDoc, DynNode, NodeId};

use crate::compile::{AdditionalPropsCompiled, CompiledSchema, SchemaNode, SchemaNodeId};
use crate::error::{SchemaError, SchemaErrorKind, schema_err};

const MAX_DEFAULT_DEPTH: usize = 128;

impl CompiledSchema {
    /// **Pass 2:** Recursively applies structural OpenAPI `default` values to `doc` in-place
    /// and prunes optional non-nullable `null` object properties without defaults.
    ///
    /// Returns an explicit [`SchemaError`] if nesting depth exceeds the runtime safety bound
    /// or arena operations fail.
    pub fn apply_defaults(&self, doc: &mut DynDoc) -> Result<(), SchemaError> {
        let root = doc.root();
        apply_defaults_at(self, self.root(), doc, root, true)
    }
}

pub(crate) fn apply_defaults_at(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &mut DynDoc,
    node_id: NodeId,
    prune_nulls: bool,
) -> Result<(), SchemaError> {
    apply_rec(schema, schema_id, doc, node_id, prune_nulls, 0)
}

fn map_arena_err(e: &rk_dyndoc::Error) -> SchemaError {
    let kind = if e.kind() == rk_dyndoc::ErrorKind::DepthLimitExceeded {
        SchemaErrorKind::DepthLimitExceeded
    } else {
        SchemaErrorKind::ArenaOverflow
    };
    schema_err(kind, "", format!("arena error during defaulting: {e}"))
}

/// `isNonNullableNonDefaultableNull` (upstream `prunenulls.go`): any schema that is
/// not `nullable` and has no `default`, typed or not; `required` is not consulted.
fn should_prune_null_for_node(child_sn: &SchemaNode) -> bool {
    !child_sn.is_nullable() && child_sn.default_idx.is_none()
}

fn apply_rec(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &mut DynDoc,
    node_id: NodeId,
    prune_nulls: bool,
    depth: usize,
) -> Result<(), SchemaError> {
    if depth > MAX_DEFAULT_DEPTH {
        return Err(schema_err(
            SchemaErrorKind::DepthLimitExceeded,
            "",
            format!("defaulting nesting depth exceeds limit {MAX_DEFAULT_DEPTH}"),
        ));
    }
    let Some(sn) = schema.node(schema_id) else {
        return Ok(());
    };

    // Step 1: Replace non-nullable `null` with schema `default` (if declared).
    if matches!(doc.node(node_id), Some(DynNode::Null)) && !sn.is_nullable() {
        if let Some(def_idx) = sn.default_idx {
            if let Some(def_doc) = schema.defaults.get(def_idx as usize) {
                doc.replace_node_with_subtree(node_id, def_doc, def_doc.root())
                    .map_err(|e| map_arena_err(&e))?;
            }
        }
    }

    match doc.node(node_id) {
        Some(DynNode::Object(_)) => {
            apply_object_defaults(schema, schema_id, doc, node_id, prune_nulls, depth)
        }
        Some(DynNode::Array(_)) => {
            apply_array_defaults(schema, schema_id, doc, node_id, prune_nulls, depth)
        }
        _ => Ok(()),
    }
}

fn apply_object_defaults(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &mut DynDoc,
    obj_id: NodeId,
    prune_nulls: bool,
    depth: usize,
) -> Result<(), SchemaError> {
    let Some(sn) = schema.node(schema_id) else {
        return Ok(());
    };
    let props = schema.prop_slice(sn.props);

    // 1. Insert missing defaulted properties, replace null non-nullable props with defaults,
    //    or collect optional non-nullable null props without defaults for removal (`prunenulls`).
    let mut additions: Vec<(&str, NodeId)> = Vec::new();
    let mut removals: Vec<&str> = Vec::new();
    for &prop in props {
        let key = schema.str_by_idx(prop.name_idx);
        let Some(child_sn) = schema.node(prop.node) else {
            continue;
        };
        let existing = doc.get(obj_id).and_then(|v| v.field(key));
        match existing {
            None => {
                if let Some(def_idx) = child_sn.default_idx {
                    if let Some(def_doc) = schema.defaults.get(def_idx as usize) {
                        let cloned = doc
                            .clone_subtree_from(def_doc, def_doc.root())
                            .map_err(|e| map_arena_err(&e))?;
                        additions.push((key, cloned));
                    }
                }
            }
            Some(val) if val.is_null() && !child_sn.is_nullable() => {
                if let Some(def_idx) = child_sn.default_idx {
                    if let Some(def_doc) = schema.defaults.get(def_idx as usize) {
                        doc.replace_node_with_subtree(val.node_id(), def_doc, def_doc.root())
                            .map_err(|e| map_arena_err(&e))?;
                    }
                } else if prune_nulls && should_prune_null_for_node(child_sn) {
                    removals.push(key);
                }
            }
            Some(_) => {}
        }
    }

    if !additions.is_empty() {
        doc.set_object_fields_batch(obj_id, &additions)
            .map_err(|e| map_arena_err(&e))?;
    }
    if !removals.is_empty() {
        let _removed = doc
            .remove_object_fields_batch(obj_id, &removals)
            .map_err(|e| map_arena_err(&e))?;
    }

    // 2. Recurse into all present declared properties (including newly inserted defaults).
    for &prop in props {
        let key = schema.str_by_idx(prop.name_idx);
        if let Some(child_id) = doc
            .get(obj_id)
            .and_then(|v| v.field(key))
            .map(rk_dyndoc::ValueRef::node_id)
        {
            apply_rec(schema, prop.node, doc, child_id, prune_nulls, depth + 1)?;
        }
    }

    // 3. Recurse into `additionalProperties` schema for non-declared fields (and prune
    //    non-nullable null values without defaults in a single batch span allocation).
    if let AdditionalPropsCompiled::Schema(add_schema_id) = sn.additional_props {
        let prune_extra_nulls = prune_nulls
            && schema
                .node(add_schema_id)
                .is_some_and(should_prune_null_for_node);
        let mut extra_children: Vec<NodeId> = Vec::new();
        if prune_extra_nulls {
            let _removed = doc
                .retain_object_fields(obj_id, |k, child| {
                    if schema.property(schema_id, k).is_some() {
                        return true;
                    }
                    if child.is_null() {
                        return false;
                    }
                    extra_children.push(child.node_id());
                    true
                })
                .map_err(|e| map_arena_err(&e))?;
        } else if let Some(obj_val) = doc.get(obj_id) {
            for (k, child) in obj_val.object_entries() {
                if schema.property(schema_id, k).is_none() {
                    extra_children.push(child.node_id());
                }
            }
        }
        for child_id in extra_children {
            apply_rec(schema, add_schema_id, doc, child_id, prune_nulls, depth + 1)?;
        }
    }

    Ok(())
}

fn apply_array_defaults(
    schema: &CompiledSchema,
    schema_id: SchemaNodeId,
    doc: &mut DynDoc,
    arr_id: NodeId,
    prune_nulls: bool,
    depth: usize,
) -> Result<(), SchemaError> {
    let Some(sn) = schema.node(schema_id) else {
        return Ok(());
    };
    let Some(item_schema_id) = sn.items else {
        return Ok(());
    };
    let elems: Vec<NodeId> = doc
        .get(arr_id)
        .and_then(rk_dyndoc::ValueRef::as_array_ids)
        .map(<[NodeId]>::to_vec)
        .unwrap_or_default();
    for elem_id in elems {
        apply_rec(schema, item_schema_id, doc, elem_id, prune_nulls, depth + 1)?;
    }
    Ok(())
}
