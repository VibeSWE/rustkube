//! RFC 7386 JSON Merge Patch application over [`DynDoc`].

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{PatchError, PatchErrorKind, err_cold};
use crate::util::{build_doc, push_object, require_node};

/// Applies an RFC 7386 JSON Merge Patch to `target`.
///
/// Objects merge recursively, `null` values delete object keys, arrays and
/// scalars replace the target wholesale, and a non-object patch replaces the
/// target value. The input `target` is never mutated.
///
/// # Errors
/// Returns a cold [`PatchError`] when the output document cannot be constructed.
pub fn apply_merge_patch(target: &DynDoc, patch: &DynDoc) -> Result<DynDoc, PatchError> {
    build_doc(|builder| merge_value(Some((target, target.root())), patch, patch.root(), builder))
}

fn merge_value(
    target: Option<(&DynDoc, NodeId)>,
    patch: &DynDoc,
    patch_id: NodeId,
    builder: &mut DocBuilder<'_>,
) -> Result<NodeId, PatchError> {
    match require_node(patch, patch_id)? {
        DynNode::Object { .. } => merge_object(target, patch, patch_id, builder),
        _ => Ok(builder.copy_subtree(patch, patch_id)),
    }
}

fn merge_object(
    target: Option<(&DynDoc, NodeId)>,
    patch: &DynDoc,
    patch_id: NodeId,
    builder: &mut DocBuilder<'_>,
) -> Result<NodeId, PatchError> {
    let target_object = target.filter(|(doc, id)| doc.object(*id).is_some());
    let mut pairs: Vec<(&str, NodeId)> = Vec::new();
    if let Some((target_doc, target_id)) = target_object {
        let Some(entries) = target_doc.object(target_id) else {
            return Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "target object has invalid bounds",
            ));
        };
        for entry in entries {
            let key = target_doc.entry_key(entry);
            match patch.get_field(patch_id, key) {
                Some(patch_value) => {
                    if patch.is_null(patch_value) {
                        continue;
                    }
                    let merged =
                        merge_value(Some((target_doc, entry.val)), patch, patch_value, builder)?;
                    pairs.push((key, merged));
                }
                None => {
                    let copied = builder.copy_subtree(target_doc, entry.val);
                    pairs.push((key, copied));
                }
            }
        }
    }
    let Some(patch_entries) = patch.object(patch_id) else {
        return Err(err_cold(
            PatchErrorKind::TypeMismatch,
            "patch object has invalid bounds",
        ));
    };
    for entry in patch_entries {
        let key = patch.entry_key(entry);
        if target_object
            .is_some_and(|(target_doc, target_id)| target_doc.get_field(target_id, key).is_some())
        {
            continue;
        }
        if patch.is_null(entry.val) {
            continue;
        }
        let added = merge_value(None, patch, entry.val, builder)?;
        pairs.push((key, added));
    }
    push_object(builder, &pairs)
}
