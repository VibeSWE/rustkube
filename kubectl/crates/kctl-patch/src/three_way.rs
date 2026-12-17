//! Client-side three-way strategic merge patch computation and application for
//! `kubectl apply`.

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{PatchError, PatchErrorKind, err_cold};
use crate::smp::{SmpFieldStrategy, SmpResolver, apply_strategic_merge_patch};
use crate::util::{nodes_equal, push_object, require_node};

/// Annotation holding the last applied configuration for three-way merges.
pub const LAST_APPLIED_ANNOTATION: &str = "kubectl.kubernetes.io/last-applied-configuration";

/// Computes the strategic delta patch from `original` (last-applied config) to
/// `modified` (new desired config), filtered against the live `current` object.
///
/// Fields removed in `modified` become `null` deletions; fields changed or
/// added in `modified` are emitted recursively so applying the patch to
/// `current` preserves fields managed externally (status, live annotations,
/// HPA replicas, etc.).
///
/// # Errors
/// Returns a cold [`PatchError`] when a document node is invalid or output
/// construction fails.
pub fn compute_three_way_patch<R: SmpResolver + ?Sized>(
    original: &DynDoc,
    modified: &DynDoc,
    current: &DynDoc,
    lookup: &R,
) -> Result<DynDoc, PatchError> {
    let mut out = DynDoc::new_null();
    let mut path: Vec<&str> = Vec::new();
    {
        let mut builder = out.builder();
        let mut differ = ThreeWayDiffer {
            original,
            modified,
            current,
            lookup,
            path: &mut path,
        };
        let root = differ.diff_root(&mut builder)?;
        builder.set_root(root);
    }
    Ok(out)
}

/// Computes and applies a three-way strategic merge patch to `current`.
///
/// # Errors
/// Returns a cold [`PatchError`] when patch computation or application fails.
pub fn apply_three_way_merge<R: SmpResolver + ?Sized>(
    original: &DynDoc,
    modified: &DynDoc,
    current: &DynDoc,
    lookup: &R,
) -> Result<DynDoc, PatchError> {
    let delta = compute_three_way_patch(original, modified, current, lookup)?;
    apply_strategic_merge_patch(current, &delta, lookup)
}

struct ThreeWayDiffer<'a, 'p, R: SmpResolver + ?Sized> {
    original: &'a DynDoc,
    modified: &'a DynDoc,
    current: &'a DynDoc,
    lookup: &'a R,
    path: &'p mut Vec<&'a str>,
}

impl<'a, R: SmpResolver + ?Sized> ThreeWayDiffer<'a, '_, R> {
    fn diff_root(&mut self, builder: &mut DocBuilder<'_>) -> Result<NodeId, PatchError> {
        let original = self.original;
        let modified = self.modified;
        let current = self.current;
        let current_obj = Some(current.root()).filter(|id| current.object(*id).is_some());
        let original_is_object = original.object(original.root()).is_some();
        let modified_is_object = modified.object(modified.root()).is_some();
        if original_is_object && modified_is_object {
            let Some(current_obj) = current_obj else {
                return Ok(builder.copy_subtree(modified, modified.root()));
            };
            let entries = self.diff_object_entries(
                original.root(),
                modified.root(),
                Some(current_obj),
                builder,
            )?;
            return push_object(builder, &entries);
        }
        if let Some(changed) = self.diff_node(
            Some(original.root()),
            modified.root(),
            current_obj,
            SmpFieldStrategy::Replace,
            builder,
        )? {
            Ok(changed)
        } else {
            Ok(builder.copy_subtree(modified, modified.root()))
        }
    }

    fn diff_node(
        &mut self,
        orig_id: Option<NodeId>,
        mod_id: NodeId,
        current_id: Option<NodeId>,
        strategy: SmpFieldStrategy,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        let original = self.original;
        let modified = self.modified;
        let current = self.current;
        let mod_node = require_node(modified, mod_id)?;
        let Some(orig_id) = orig_id else {
            let copied = builder.copy_subtree(modified, mod_id);
            return Ok(Some(copied));
        };
        if nodes_equal(original, orig_id, modified, mod_id) {
            return Ok(None);
        }
        let orig_node = require_node(original, orig_id)?;
        match (orig_node, mod_node) {
            (DynNode::Object { .. }, DynNode::Object { .. }) => {
                let current_obj = current_id.filter(|id| current.object(*id).is_some());
                let Some(current_obj) = current_obj else {
                    let copied = builder.copy_subtree(modified, mod_id);
                    return Ok(Some(copied));
                };
                let entries =
                    self.diff_object_entries(orig_id, mod_id, Some(current_obj), builder)?;
                if entries.is_empty() {
                    return Ok(None);
                }
                Ok(Some(push_object(builder, &entries)?))
            }
            (DynNode::Array { .. }, DynNode::Array { .. }) => {
                if let SmpFieldStrategy::MergeByKey(key) = strategy {
                    let current_is_array = current_id.is_some_and(|id| current.array(id).is_some());
                    if !current_is_array {
                        let copied = builder.copy_subtree(modified, mod_id);
                        return Ok(Some(copied));
                    }
                    return self.diff_list_by_key(orig_id, mod_id, current_id, key, builder);
                }
                let copied = builder.copy_subtree(modified, mod_id);
                Ok(Some(copied))
            }
            _ => {
                let copied = builder.copy_subtree(modified, mod_id);
                Ok(Some(copied))
            }
        }
    }

    fn diff_object_entries(
        &mut self,
        orig_obj_id: NodeId,
        mod_obj_id: NodeId,
        current_obj_id: Option<NodeId>,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Vec<(&'a str, NodeId)>, PatchError> {
        let original = self.original;
        let modified = self.modified;
        let current = self.current;
        let current_obj_id = current_obj_id.filter(|id| current.object(*id).is_some());
        let Some(orig_entries) = original.object(orig_obj_id) else {
            return Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "original object has invalid bounds",
            ));
        };
        let Some(mod_entries) = modified.object(mod_obj_id) else {
            return Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "modified object has invalid bounds",
            ));
        };
        let mut pairs: Vec<(&'a str, NodeId)> = Vec::new();
        for entry in mod_entries {
            let key = modified.entry_key(entry);
            let orig_val = original.get_field(orig_obj_id, key);
            let current_val =
                current_obj_id.and_then(|current_obj| current.get_field(current_obj, key));
            let Some(orig_val_id) = orig_val else {
                let copied = builder.copy_subtree(modified, entry.val);
                pairs.push((key, copied));
                continue;
            };
            if nodes_equal(original, orig_val_id, modified, entry.val) {
                continue;
            }
            let strategy = self.lookup.field_strategy(key, self.path.as_slice());
            self.path.push(key);
            let diff = self.diff_node(Some(orig_val_id), entry.val, current_val, strategy, builder);
            self.path.pop();
            if let Some(child_id) = diff? {
                pairs.push((key, child_id));
            }
        }
        for entry in orig_entries {
            let key = original.entry_key(entry);
            if modified.get_field(mod_obj_id, key).is_some() {
                continue;
            }
            if !self.deletion_present(current_obj_id, key) {
                continue;
            }
            let null_id = builder.push_null();
            pairs.push((key, null_id));
        }
        Ok(pairs)
    }

    fn deletion_present(&self, current_obj_id: Option<NodeId>, key: &str) -> bool {
        let current = self.current;
        let Some(current_obj_id) = current_obj_id else {
            return false;
        };
        if current.object(current_obj_id).is_none() {
            return false;
        }
        current.get_field(current_obj_id, key).is_some()
    }

    fn diff_list_by_key(
        &mut self,
        orig_id: NodeId,
        mod_id: NodeId,
        current_id: Option<NodeId>,
        merge_key: &'a str,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        let original = self.original;
        let modified = self.modified;
        let current = self.current;
        let orig_items = original.array(orig_id).unwrap_or(&[]);
        let mod_items = modified.array(mod_id).unwrap_or(&[]);
        let current_items = current_id.and_then(|id| current.array(id));
        let mut mod_matched = vec![false; mod_items.len()];
        let mut out: Vec<NodeId> = Vec::new();
        for &orig_item in orig_items {
            let Some(orig_key) = original.get_field(orig_item, merge_key) else {
                continue;
            };
            let mut match_index: Option<usize> = None;
            for (index, &mod_item) in mod_items.iter().enumerate() {
                let Some(mod_key) = modified.get_field(mod_item, merge_key) else {
                    continue;
                };
                if nodes_equal(original, orig_key, modified, mod_key) {
                    match_index = Some(index);
                    break;
                }
            }
            let Some(index) = match_index else {
                self.emit_list_deletion(
                    original,
                    orig_key,
                    merge_key,
                    current_items,
                    &mut out,
                    builder,
                )?;
                continue;
            };
            if let Some(flag) = mod_matched.get_mut(index) {
                *flag = true;
            }
            let Some(&mod_item) = mod_items.get(index) else {
                continue;
            };
            if nodes_equal(original, orig_item, modified, mod_item) {
                continue;
            }
            self.emit_list_modification(
                original,
                orig_item,
                modified,
                mod_item,
                merge_key,
                current_items,
                &mut out,
                builder,
            )?;
        }
        for (index, &mod_item) in mod_items.iter().enumerate() {
            if mod_matched.get(index).copied().unwrap_or(false) {
                continue;
            }
            let copied = builder.copy_subtree(modified, mod_item);
            out.push(copied);
        }
        if out.is_empty() {
            return Ok(None);
        }
        Ok(Some(builder.push_array(&out)))
    }

    fn emit_list_deletion(
        &mut self,
        original: &'a DynDoc,
        orig_key: NodeId,
        merge_key: &'a str,
        current_items: Option<&[NodeId]>,
        out: &mut Vec<NodeId>,
        builder: &mut DocBuilder<'_>,
    ) -> Result<(), PatchError> {
        let current = self.current;
        let present = current_items.is_some_and(|items| {
            find_list_item_by_key(current, items, merge_key, original, orig_key).is_some()
        });
        if !present {
            return Ok(());
        }
        let key_node = builder.copy_subtree(original, orig_key);
        let delete_value = builder.push_str("delete");
        let directive = push_object(builder, &[(merge_key, key_node), ("$patch", delete_value)])?;
        out.push(directive);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_list_modification(
        &mut self,
        original: &'a DynDoc,
        orig_item: NodeId,
        modified: &'a DynDoc,
        mod_item: NodeId,
        merge_key: &'a str,
        current_items: Option<&[NodeId]>,
        out: &mut Vec<NodeId>,
        builder: &mut DocBuilder<'_>,
    ) -> Result<(), PatchError> {
        let current = self.current;
        let current_item = current_items
            .and_then(|items| {
                let orig_key = original.get_field(orig_item, merge_key)?;
                find_list_item_by_key(current, items, merge_key, original, orig_key)
            })
            .filter(|id| current.object(*id).is_some());
        let both_objects =
            original.object(orig_item).is_some() && modified.object(mod_item).is_some();
        if both_objects {
            let Some(current_item) = current_item else {
                let copied = builder.copy_subtree(modified, mod_item);
                out.push(copied);
                return Ok(());
            };
            let entries =
                self.diff_object_entries(orig_item, mod_item, Some(current_item), builder)?;
            if entries.is_empty() {
                return Ok(());
            }
            let Some(mod_key) = modified.get_field(mod_item, merge_key) else {
                return Ok(());
            };
            let key_node = builder.copy_subtree(modified, mod_key);
            let mut item_pairs: Vec<(&str, NodeId)> =
                Vec::with_capacity(entries.len().saturating_add(1));
            item_pairs.push((merge_key, key_node));
            for (key, value) in entries {
                if key != merge_key {
                    item_pairs.push((key, value));
                }
            }
            let item_patch = push_object(builder, &item_pairs)?;
            out.push(item_patch);
            return Ok(());
        }
        let copied = builder.copy_subtree(modified, mod_item);
        out.push(copied);
        Ok(())
    }
}

fn find_list_item_by_key(
    target_doc: &DynDoc,
    items: &[NodeId],
    merge_key: &str,
    key_doc: &DynDoc,
    key_id: NodeId,
) -> Option<NodeId> {
    for &item in items {
        let Some(item_key) = target_doc.get_field(item, merge_key) else {
            continue;
        };
        if nodes_equal(target_doc, item_key, key_doc, key_id) {
            return Some(item);
        }
    }
    None
}
