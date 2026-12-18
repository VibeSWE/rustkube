//! Server-Side Apply field-set helpers: `FieldsV1` extraction and owned
//! field-set diffing using canonical `f:`/`k:` keys.

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId, ScratchBuf, encode_node_json};

use crate::error::{PatchError, PatchErrorKind, err_cold};
use crate::util::{build_doc, map_dyndoc, nodes_equal, push_object, require_node};

/// Result of diffing two `FieldsV1` key-set trees.
#[derive(Debug)]
pub struct FieldSetDiff {
    /// Field paths present in the new tree but absent from the owned tree.
    pub added: DynDoc,
    /// Field paths present in the owned tree but absent from the new tree.
    pub removed: DynDoc,
}

impl FieldSetDiff {
    /// Returns `true` when neither tree has any added or removed leaves.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let added_empty = self
            .added
            .object(self.added.root())
            .is_some_and(<[_]>::is_empty);
        let removed_empty = self
            .removed
            .object(self.removed.root())
            .is_some_and(<[_]>::is_empty);
        added_empty && removed_empty
    }
}

/// Extracts a Kubernetes `FieldsV1` key-set tree from `doc`.
///
/// Object fields use canonical `f:<field>` keys. Arrays whose elements are all
/// objects carrying a string `name` field use `k:{"name":"<value>"}` keys with a
/// `"." : {}` ownership marker per element; other array elements use canonical
/// `v:<json-value>` keys.
///
/// # Errors
/// Returns a cold [`PatchError`] when a node is invalid or the output document
/// cannot be constructed.
pub fn extract_fields_v1(doc: &DynDoc) -> Result<DynDoc, PatchError> {
    build_doc(|builder| extract_node(builder, doc, doc.root()))
}

fn extract_node(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    node_id: NodeId,
) -> Result<NodeId, PatchError> {
    match require_node(doc, node_id)? {
        DynNode::Object { .. } => extract_object_fields(builder, doc, node_id),
        DynNode::Array { .. } => extract_array_fields(builder, doc, node_id),
        DynNode::Null
        | DynNode::Bool(_)
        | DynNode::Int(_)
        | DynNode::Float(_)
        | DynNode::Str(_) => push_object(builder, &[]),
    }
}

fn extract_object_fields(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    object_id: NodeId,
) -> Result<NodeId, PatchError> {
    let entries = doc.object(object_id).unwrap_or(&[]);
    let mut field_keys: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        field_keys.push(format!("f:{}", doc.entry_key(entry)));
    }
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len());
    for (entry, key) in entries.iter().zip(field_keys.iter()) {
        let child = extract_node(builder, doc, entry.val)?;
        pairs.push((key.as_str(), child));
    }
    push_object(builder, &pairs)
}

fn extract_keyed_object(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    object_id: NodeId,
) -> Result<NodeId, PatchError> {
    let entries = doc.object(object_id).unwrap_or(&[]);
    let mut field_keys: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        field_keys.push(format!("f:{}", doc.entry_key(entry)));
    }
    let marker = push_object(builder, &[])?;
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len().saturating_add(1));
    pairs.push((".", marker));
    for (entry, key) in entries.iter().zip(field_keys.iter()) {
        let child = extract_node(builder, doc, entry.val)?;
        pairs.push((key.as_str(), child));
    }
    push_object(builder, &pairs)
}

fn extract_array_fields(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    array_id: NodeId,
) -> Result<NodeId, PatchError> {
    let items = doc.array(array_id).unwrap_or(&[]);
    let all_named = !items.is_empty()
        && items.iter().all(|&item| {
            doc.object(item).is_some()
                && doc
                    .get_field(item, "name")
                    .and_then(|name_id| doc.as_str(name_id))
                    .is_some()
        });
    if all_named {
        let mut keys: Vec<String> = Vec::with_capacity(items.len());
        for &item in items {
            let Some(name_id) = doc.get_field(item, "name") else {
                return Err(err_cold(
                    PatchErrorKind::InvalidNode,
                    "named list item is missing its `name` field",
                ));
            };
            let mut scratch = ScratchBuf::new();
            encode_node_json(doc, name_id, &mut scratch).map_err(|err| map_dyndoc(&err))?;
            keys.push(format!("k:{{\"name\":{}}}", scratch.as_str()));
        }
        let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(items.len());
        for (&item, key) in items.iter().zip(keys.iter()) {
            let child = extract_keyed_object(builder, doc, item)?;
            pairs.push((key.as_str(), child));
        }
        return push_object(builder, &pairs);
    }
    let mut keys: Vec<String> = Vec::with_capacity(items.len());
    for &item in items {
        let mut scratch = ScratchBuf::new();
        encode_node_json(doc, item, &mut scratch).map_err(|err| map_dyndoc(&err))?;
        keys.push(format!("v:{}", scratch.as_str()));
    }
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(items.len());
    for (&item, key) in items.iter().zip(keys.iter()) {
        let child = extract_node(builder, doc, item)?;
        pairs.push((key.as_str(), child));
    }
    push_object(builder, &pairs)
}

/// Computes added and removed field-set subtrees between `owned_v1` and
/// `next_v1` (both in `FieldsV1` form).
///
/// # Errors
/// Returns a cold [`PatchError`] when an input node is invalid or output
/// construction fails.
pub fn diff_fields_v1(owned_v1: &DynDoc, next_v1: &DynDoc) -> Result<FieldSetDiff, PatchError> {
    let mut added = DynDoc::new_null();
    let mut removed = DynDoc::new_null();
    {
        let mut add_builder = added.builder();
        let mut rem_builder = removed.builder();
        let (add_node, rem_node) = diff_v1_trees(
            &mut add_builder,
            &mut rem_builder,
            owned_v1,
            owned_v1.root(),
            next_v1,
            next_v1.root(),
        )?;
        let add_root = match add_node {
            Some(id) => id,
            None => push_object(&mut add_builder, &[])?,
        };
        let rem_root = match rem_node {
            Some(id) => id,
            None => push_object(&mut rem_builder, &[])?,
        };
        add_builder.set_root(add_root);
        rem_builder.set_root(rem_root);
    }
    Ok(FieldSetDiff { added, removed })
}

fn diff_v1_trees(
    add_builder: &mut DocBuilder<'_>,
    rem_builder: &mut DocBuilder<'_>,
    owned_doc: &DynDoc,
    owned_id: NodeId,
    next_doc: &DynDoc,
    next_id: NodeId,
) -> Result<(Option<NodeId>, Option<NodeId>), PatchError> {
    let owned_is_object = matches!(require_node(owned_doc, owned_id)?, DynNode::Object { .. });
    let next_is_object = matches!(require_node(next_doc, next_id)?, DynNode::Object { .. });
    if !owned_is_object || !next_is_object {
        if nodes_equal(owned_doc, owned_id, next_doc, next_id) {
            return Ok((None, None));
        }
        let added = add_builder.copy_subtree(next_doc, next_id);
        let removed = rem_builder.copy_subtree(owned_doc, owned_id);
        return Ok((Some(added), Some(removed)));
    }
    let owned_entries = owned_doc.object(owned_id).unwrap_or(&[]);
    let next_entries = next_doc.object(next_id).unwrap_or(&[]);
    let mut add_pairs: Vec<(&str, NodeId)> = Vec::new();
    let mut rem_pairs: Vec<(&str, NodeId)> = Vec::new();
    for entry in next_entries {
        let key = next_doc.entry_key(entry);
        match owned_doc.get_field(owned_id, key) {
            Some(owned_child) => {
                let (add_child, rem_child) = diff_v1_trees(
                    add_builder,
                    rem_builder,
                    owned_doc,
                    owned_child,
                    next_doc,
                    entry.val,
                )?;
                if let Some(child_id) = add_child {
                    add_pairs.push((key, child_id));
                }
                if let Some(child_id) = rem_child {
                    rem_pairs.push((key, child_id));
                }
            }
            None => {
                let copied = add_builder.copy_subtree(next_doc, entry.val);
                add_pairs.push((key, copied));
            }
        }
    }
    for entry in owned_entries {
        let key = owned_doc.entry_key(entry);
        if next_doc.get_field(next_id, key).is_some() {
            continue;
        }
        let copied = rem_builder.copy_subtree(owned_doc, entry.val);
        rem_pairs.push((key, copied));
    }
    let add_node = if add_pairs.is_empty() {
        None
    } else {
        Some(push_object(add_builder, &add_pairs)?)
    };
    let rem_node = if rem_pairs.is_empty() {
        None
    } else {
        Some(push_object(rem_builder, &rem_pairs)?)
    };
    Ok((add_node, rem_node))
}
