//! RFC 6902 JSON Patch application over [`DynDoc`].

use std::borrow::Cow;

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{PatchError, PatchErrorKind, err_cold};
use crate::pointer::{PatchOp, classify_patch_op, parse_pointer_tokens};
use crate::util::{build_doc, clone_doc, nodes_equal, push_object, require_node};

/// Applies an RFC 6902 JSON Patch document to `target`.
///
/// The operation array is applied atomically: `target` is never mutated, and an
/// error in any operation leaves the caller's original input untouched.
///
/// # Errors
/// Returns a cold [`PatchError`] for malformed patches, missing paths, invalid
/// array bounds, type mismatches, or failed `test` operations.
pub fn apply_json_patch(target: &DynDoc, patch: &DynDoc) -> Result<DynDoc, PatchError> {
    let Some(ops) = patch.array(patch.root()) else {
        return Err(err_cold(
            PatchErrorKind::InvalidPatch,
            "JSON Patch document must be an array of operations",
        ));
    };
    let mut current = clone_doc(target)?;
    for &op_id in ops {
        current = apply_operation(&current, patch, op_id)?;
    }
    Ok(current)
}

fn apply_operation(current: &DynDoc, patch: &DynDoc, op_id: NodeId) -> Result<DynDoc, PatchError> {
    if patch.object(op_id).is_none() {
        return Err(err_cold(
            PatchErrorKind::InvalidOperation,
            "JSON Patch operation must be an object",
        ));
    }
    let op_name = required_str(patch, op_id, "op")?;
    let kind = classify_patch_op(op_name)?;
    let path_text = required_str(patch, op_id, "path")?;
    let path_tokens = parse_pointer_tokens(path_text)?;
    match kind {
        PatchOp::Add => {
            let value_id = required_value(patch, op_id, "value")?;
            apply_add_doc(current, patch, value_id, &path_tokens)
        }
        PatchOp::Remove => apply_remove_doc(current, &path_tokens),
        PatchOp::Replace => {
            let value_id = required_value(patch, op_id, "value")?;
            apply_replace_doc(current, patch, value_id, &path_tokens)
        }
        PatchOp::Move => {
            let from_text = required_str(patch, op_id, "from")?;
            let from_tokens = parse_pointer_tokens(from_text)?;
            apply_move_doc(current, &from_tokens, &path_tokens)
        }
        PatchOp::Copy => {
            let from_text = required_str(patch, op_id, "from")?;
            let from_tokens = parse_pointer_tokens(from_text)?;
            let value_id = resolve_path(current, current.root(), &from_tokens)?;
            apply_add_doc(current, current, value_id, &path_tokens)
        }
        PatchOp::Test => {
            let value_id = required_value(patch, op_id, "value")?;
            let target_id = resolve_path(current, current.root(), &path_tokens)?;
            if !nodes_equal(current, target_id, patch, value_id) {
                return Err(err_cold(
                    PatchErrorKind::TestFailed,
                    format!("test operation failed at `{path_text}`"),
                ));
            }
            Ok(clone_doc(current)?)
        }
    }
}

fn required_str<'a>(doc: &'a DynDoc, object: NodeId, key: &str) -> Result<&'a str, PatchError> {
    let Some(value_id) = doc.get_field(object, key) else {
        return Err(err_cold(
            PatchErrorKind::InvalidOperation,
            format!("operation missing `{key}` field"),
        ));
    };
    doc.as_str(value_id).ok_or_else(|| {
        err_cold(
            PatchErrorKind::InvalidOperation,
            format!("operation `{key}` must be a string"),
        )
    })
}

fn required_value(doc: &DynDoc, object: NodeId, key: &str) -> Result<NodeId, PatchError> {
    doc.get_field(object, key).ok_or_else(|| {
        err_cold(
            PatchErrorKind::InvalidOperation,
            format!("operation missing `{key}` field"),
        )
    })
}

fn parse_array_index(token: &str, len: usize, allow_end: bool) -> Result<usize, PatchError> {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return Err(err_cold(
            PatchErrorKind::IndexOutOfBounds,
            "array index token is empty",
        ));
    }
    if bytes.len() > 1 && bytes.first() == Some(&b'0') {
        return Err(err_cold(
            PatchErrorKind::IndexOutOfBounds,
            format!("array index `{token}` has a leading zero"),
        ));
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(err_cold(
            PatchErrorKind::IndexOutOfBounds,
            format!("array index `{token}` is not a non-negative integer"),
        ));
    }
    let Ok(index) = token.parse::<usize>() else {
        return Err(err_cold(
            PatchErrorKind::IndexOutOfBounds,
            format!("array index `{token}` overflows usize"),
        ));
    };
    let valid = if allow_end { index <= len } else { index < len };
    if !valid {
        return Err(err_cold(
            PatchErrorKind::IndexOutOfBounds,
            format!("array index {index} is out of bounds for length {len}"),
        ));
    }
    Ok(index)
}

fn resolve_path(doc: &DynDoc, root: NodeId, tokens: &[Cow<'_, str>]) -> Result<NodeId, PatchError> {
    let mut current = root;
    for token in tokens {
        let key = token.as_ref();
        match require_node(doc, current)? {
            DynNode::Object { .. } => {
                let Some(next) = doc.get_field(current, key) else {
                    return Err(err_cold(
                        PatchErrorKind::PathNotFound,
                        format!("field `{key}` was not found"),
                    ));
                };
                current = next;
            }
            DynNode::Array { .. } => {
                let Some(items) = doc.array(current) else {
                    return Err(err_cold(
                        PatchErrorKind::TypeMismatch,
                        "array node has invalid bounds",
                    ));
                };
                let index = parse_array_index(key, items.len(), false)?;
                let Some(&next) = items.get(index) else {
                    return Err(err_cold(
                        PatchErrorKind::IndexOutOfBounds,
                        format!("array index {index} is out of bounds"),
                    ));
                };
                current = next;
            }
            _ => {
                return Err(err_cold(
                    PatchErrorKind::TypeMismatch,
                    format!("cannot traverse `{key}` through a scalar value"),
                ));
            }
        }
    }
    Ok(current)
}

fn rebuild_existing_path<'a, F>(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    current: NodeId,
    tokens: &[Cow<'a, str>],
    modify: &mut F,
) -> Result<NodeId, PatchError>
where
    F: for<'b> FnMut(&mut DocBuilder<'b>, NodeId) -> Result<NodeId, PatchError>,
{
    let Some((first, rest)) = tokens.split_first() else {
        return modify(builder, current);
    };
    let key = first.as_ref();
    match require_node(doc, current)? {
        DynNode::Object { .. } => {
            let Some(child) = doc.get_field(current, key) else {
                return Err(err_cold(
                    PatchErrorKind::PathNotFound,
                    format!("field `{key}` was not found"),
                ));
            };
            let new_child = rebuild_existing_path(builder, doc, child, rest, modify)?;
            let Some(entries) = doc.object(current) else {
                return Err(err_cold(
                    PatchErrorKind::TypeMismatch,
                    "object node has invalid bounds",
                ));
            };
            let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len());
            for entry in entries {
                let entry_key = doc.entry_key(entry);
                let value = if entry_key == key {
                    new_child
                } else {
                    builder.copy_subtree(doc, entry.val)
                };
                pairs.push((entry_key, value));
            }
            push_object(builder, &pairs)
        }
        DynNode::Array { .. } => {
            let Some(items) = doc.array(current) else {
                return Err(err_cold(
                    PatchErrorKind::TypeMismatch,
                    "array node has invalid bounds",
                ));
            };
            let index = parse_array_index(key, items.len(), false)?;
            let Some(&child) = items.get(index) else {
                return Err(err_cold(
                    PatchErrorKind::IndexOutOfBounds,
                    format!("array index {index} is out of bounds"),
                ));
            };
            let new_child = rebuild_existing_path(builder, doc, child, rest, modify)?;
            let mut new_items: Vec<NodeId> = Vec::with_capacity(items.len());
            for (position, &item) in items.iter().enumerate() {
                if position == index {
                    new_items.push(new_child);
                } else {
                    new_items.push(builder.copy_subtree(doc, item));
                }
            }
            Ok(builder.push_array(&new_items))
        }
        _ => Err(err_cold(
            PatchErrorKind::TypeMismatch,
            format!("cannot traverse `{key}` through a scalar value"),
        )),
    }
}

fn build_modified_doc<F>(
    target: &DynDoc,
    parent_tokens: &[Cow<'_, str>],
    modify: F,
) -> Result<DynDoc, PatchError>
where
    F: for<'b> FnMut(&mut DocBuilder<'b>, NodeId) -> Result<NodeId, PatchError>,
{
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut modify = modify;
        let root = rebuild_existing_path(
            &mut builder,
            target,
            target.root(),
            parent_tokens,
            &mut modify,
        )?;
        builder.set_root(root);
    }
    Ok(out)
}

fn apply_add_doc(
    target: &DynDoc,
    source: &DynDoc,
    value_id: NodeId,
    tokens: &[Cow<'_, str>],
) -> Result<DynDoc, PatchError> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        return build_doc(|builder| Ok(builder.copy_subtree(source, value_id)));
    };
    let key = last.as_ref();
    build_modified_doc(
        target,
        parent_tokens,
        |builder, parent| match require_node(target, parent)? {
            DynNode::Object { .. } => add_to_object(builder, target, source, value_id, parent, key),
            DynNode::Array { .. } => add_to_array(builder, target, source, value_id, parent, key),
            _ => Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "add parent container must be an object or array",
            )),
        },
    )
}

fn add_to_object(
    builder: &mut DocBuilder<'_>,
    target: &DynDoc,
    source: &DynDoc,
    value_id: NodeId,
    parent: NodeId,
    key: &str,
) -> Result<NodeId, PatchError> {
    let Some(entries) = target.object(parent) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "object parent has invalid bounds",
        ));
    };
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len().saturating_add(1));
    for entry in entries {
        let entry_key = target.entry_key(entry);
        if entry_key != key {
            let copied = builder.copy_subtree(target, entry.val);
            pairs.push((entry_key, copied));
        }
    }
    let new_value = builder.copy_subtree(source, value_id);
    pairs.push((key, new_value));
    push_object(builder, &pairs)
}

fn add_to_array(
    builder: &mut DocBuilder<'_>,
    target: &DynDoc,
    source: &DynDoc,
    value_id: NodeId,
    parent: NodeId,
    key: &str,
) -> Result<NodeId, PatchError> {
    let Some(items) = target.array(parent) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "array parent has invalid bounds",
        ));
    };
    let index = if key == "-" {
        items.len()
    } else {
        parse_array_index(key, items.len(), true)?
    };
    let new_value = builder.copy_subtree(source, value_id);
    let mut new_items: Vec<NodeId> = Vec::with_capacity(items.len().saturating_add(1));
    let mut inserted = false;
    for (position, &item) in items.iter().enumerate() {
        if position == index {
            new_items.push(new_value);
            inserted = true;
        }
        new_items.push(builder.copy_subtree(target, item));
    }
    if !inserted {
        new_items.push(new_value);
    }
    Ok(builder.push_array(&new_items))
}

fn apply_remove_doc(target: &DynDoc, tokens: &[Cow<'_, str>]) -> Result<DynDoc, PatchError> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        return Err(err_cold(
            PatchErrorKind::InvalidOperation,
            "cannot remove the document root",
        ));
    };
    let key = last.as_ref();
    build_modified_doc(
        target,
        parent_tokens,
        |builder, parent| match require_node(target, parent)? {
            DynNode::Object { .. } => remove_from_object(builder, target, parent, key),
            DynNode::Array { .. } => remove_from_array(builder, target, parent, key),
            _ => Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "remove parent container must be an object or array",
            )),
        },
    )
}

fn remove_from_object(
    builder: &mut DocBuilder<'_>,
    target: &DynDoc,
    parent: NodeId,
    key: &str,
) -> Result<NodeId, PatchError> {
    if target.get_field(parent, key).is_none() {
        return Err(err_cold(
            PatchErrorKind::PathNotFound,
            format!("field `{key}` was not found"),
        ));
    }
    let Some(entries) = target.object(parent) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "object parent has invalid bounds",
        ));
    };
    let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entries.len().saturating_sub(1));
    for entry in entries {
        let entry_key = target.entry_key(entry);
        if entry_key != key {
            let copied = builder.copy_subtree(target, entry.val);
            pairs.push((entry_key, copied));
        }
    }
    push_object(builder, &pairs)
}

fn remove_from_array(
    builder: &mut DocBuilder<'_>,
    target: &DynDoc,
    parent: NodeId,
    key: &str,
) -> Result<NodeId, PatchError> {
    let Some(items) = target.array(parent) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "array parent has invalid bounds",
        ));
    };
    let index = parse_array_index(key, items.len(), false)?;
    let mut new_items: Vec<NodeId> = Vec::with_capacity(items.len().saturating_sub(1));
    for (position, &item) in items.iter().enumerate() {
        if position != index {
            new_items.push(builder.copy_subtree(target, item));
        }
    }
    Ok(builder.push_array(&new_items))
}

fn apply_replace_doc(
    target: &DynDoc,
    source: &DynDoc,
    value_id: NodeId,
    tokens: &[Cow<'_, str>],
) -> Result<DynDoc, PatchError> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        return build_doc(|builder| Ok(builder.copy_subtree(source, value_id)));
    };
    let key = last.as_ref();
    build_modified_doc(
        target,
        parent_tokens,
        |builder, parent| match require_node(target, parent)? {
            DynNode::Object { .. } => {
                if target.get_field(parent, key).is_none() {
                    return Err(err_cold(
                        PatchErrorKind::PathNotFound,
                        format!("field `{key}` was not found"),
                    ));
                }
                add_to_object(builder, target, source, value_id, parent, key)
            }
            DynNode::Array { .. } => {
                replace_in_array(builder, target, source, value_id, parent, key)
            }
            _ => Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "replace parent container must be an object or array",
            )),
        },
    )
}

fn replace_in_array(
    builder: &mut DocBuilder<'_>,
    target: &DynDoc,
    source: &DynDoc,
    value_id: NodeId,
    parent: NodeId,
    key: &str,
) -> Result<NodeId, PatchError> {
    let Some(items) = target.array(parent) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "array parent has invalid bounds",
        ));
    };
    let index = parse_array_index(key, items.len(), false)?;
    let new_value = builder.copy_subtree(source, value_id);
    let mut new_items: Vec<NodeId> = Vec::with_capacity(items.len());
    for (position, &item) in items.iter().enumerate() {
        if position == index {
            new_items.push(new_value);
        } else {
            new_items.push(builder.copy_subtree(target, item));
        }
    }
    Ok(builder.push_array(&new_items))
}

fn apply_move_doc(
    current: &DynDoc,
    from_tokens: &[Cow<'_, str>],
    path_tokens: &[Cow<'_, str>],
) -> Result<DynDoc, PatchError> {
    if from_tokens == path_tokens {
        return clone_doc(current);
    }
    let value_id = resolve_path(current, current.root(), from_tokens)?;
    if path_tokens.len() > from_tokens.len()
        && path_tokens
            .get(..from_tokens.len())
            .is_some_and(|prefix| prefix == from_tokens)
    {
        return Err(err_cold(
            PatchErrorKind::InvalidOperation,
            "cannot move a value into one of its own children",
        ));
    }
    let after_remove = apply_remove_doc(current, from_tokens)?;
    apply_add_doc(&after_remove, current, value_id, path_tokens)
}
