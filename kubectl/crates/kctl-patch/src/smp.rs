//! Kubernetes Strategic Merge Patch (SMP) engine with descriptor-driven merge
//! rules, built-in schema defaults, caller overrides, and SMP directives.

use kctl_dyndoc::{DocBuilder, DynDoc, DynNode, NodeId};

use crate::error::{PatchError, PatchErrorKind, err_cold};
use crate::util::{nodes_equal, push_object, require_node};

/// Strategy for merging a field value during a strategic merge patch.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SmpFieldStrategy {
    /// Replace the target value wholesale with the patch value.
    Replace,
    /// Merge arrays as an ordered, de-duplicated union of values.
    Merge,
    /// Merge arrays of objects by the named merge-key field.
    MergeByKey(&'static str),
}

const _: () = assert!(core::mem::size_of::<SmpFieldStrategy>() <= 24);

/// One field-to-strategy rule in a caller-supplied SMP override table.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct MergeRule<'a> {
    /// Object field name the rule applies to.
    pub field: &'a str,
    /// Merge strategy selected for the field.
    pub strategy: SmpFieldStrategy,
}

const _: () = assert!(core::mem::size_of::<MergeRule<'static>>() <= 48);

/// Resolves strategic merge strategies for object fields.
pub trait SmpResolver {
    /// Returns the strategy for `field` inside an object reached through `path`.
    ///
    /// `path` contains the enclosing field names from the document root up to
    /// (but not including) `field`.
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy;

    /// Returns `true` when `field` carries Kubernetes' `retainKeys` patch
    /// strategy (`patchStrategy: retainKeys` or `merge,retainKeys`).
    ///
    /// The default recognizes the built-in Kubernetes retainKeys fields so
    /// existing resolvers still emit `$retainKeys` directives for Deployments
    /// and pod volumes. Schema-backed resolvers should override this method to
    /// forward `PatchStrategy::MergeRetainKeys` from OpenAPI metadata.
    fn field_retain_keys(&self, field: &str, path: &[&str]) -> bool {
        SmpSchemaLookup::new().retain_keys(field, path)
    }
}

/// Built-in Kubernetes strategic merge rules used when no OpenAPI schema is
/// available.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct SmpSchemaLookup;

impl SmpSchemaLookup {
    /// Creates the built-in lookup table.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns `true` when the built-in Kubernetes schema marks `field` with
    /// `retainKeys` inside the object reached through `path`.
    #[must_use]
    pub fn retain_keys(&self, field: &str, path: &[&str]) -> bool {
        match field {
            "strategy" => path.last().copied() == Some("spec"),
            "volumes" | "resourceClaims" | "resourceClaimStatuses" => true,
            _ => false,
        }
    }
}

impl SmpResolver for SmpSchemaLookup {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        match field {
            "containers"
            | "initContainers"
            | "ephemeralContainers"
            | "env"
            | "volumes"
            | "resourceClaims"
            | "resourceClaimStatuses"
            | "imagePullSecrets" => SmpFieldStrategy::MergeByKey("name"),
            "volumeMounts" => SmpFieldStrategy::MergeByKey("mountPath"),
            "strategy" if path.last().copied() == Some("spec") => SmpFieldStrategy::Merge,
            "ports" => {
                let in_pod_container = path.iter().any(|segment| {
                    matches!(
                        *segment,
                        "containers" | "initContainers" | "ephemeralContainers"
                    )
                });
                if in_pod_container {
                    SmpFieldStrategy::MergeByKey("containerPort")
                } else {
                    SmpFieldStrategy::MergeByKey("port")
                }
            }
            _ => SmpFieldStrategy::Replace,
        }
    }

    fn field_retain_keys(&self, field: &str, path: &[&str]) -> bool {
        self.retain_keys(field, path)
    }
}

/// Caller-supplied SMP rules layered over the built-in Kubernetes defaults.
#[derive(Copy, Clone, Debug)]
pub struct SmpOverrides<'a> {
    rules: &'a [MergeRule<'a>],
    use_defaults: bool,
}

impl<'a> SmpOverrides<'a> {
    /// Creates an override table that falls back to [`SmpSchemaLookup`].
    #[must_use]
    pub const fn new(rules: &'a [MergeRule<'a>]) -> Self {
        Self {
            rules,
            use_defaults: true,
        }
    }

    /// Creates an override table that does not consult built-in defaults.
    #[must_use]
    pub const fn without_defaults(rules: &'a [MergeRule<'a>]) -> Self {
        Self {
            rules,
            use_defaults: false,
        }
    }
}

impl SmpResolver for SmpOverrides<'_> {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        for rule in self.rules {
            if rule.field == field {
                return rule.strategy;
            }
        }
        if self.use_defaults {
            SmpSchemaLookup::new().field_strategy(field, path)
        } else {
            SmpFieldStrategy::Replace
        }
    }

    fn field_retain_keys(&self, field: &str, path: &[&str]) -> bool {
        self.use_defaults && SmpSchemaLookup::new().retain_keys(field, path)
    }
}

/// Result of applying a strategic merge patch to a document root.
#[derive(Debug)]
pub enum SmpOutcome {
    /// The merged document was produced.
    Merged(DynDoc),
    /// A root object carried `$patch: delete` and was removed entirely.
    Deleted,
}

/// Applies a Kubernetes Strategic Merge Patch using `lookup` to `target`.
///
/// A root-level `$patch: delete` produces a [`DynDoc`] containing JSON `null`.
/// The input `target` is never mutated.
///
/// # Errors
/// Returns a cold [`PatchError`] for invalid directives, malformed lists, or
/// document construction failures.
pub fn apply_strategic_merge_patch<R: SmpResolver + ?Sized>(
    target: &DynDoc,
    patch: &DynDoc,
    lookup: &R,
) -> Result<DynDoc, PatchError> {
    match apply_strategic_merge_patch_outcome(target, patch, lookup)? {
        SmpOutcome::Merged(doc) => Ok(doc),
        SmpOutcome::Deleted => Ok(DynDoc::new_null()),
    }
}

/// Applies a Strategic Merge Patch and reports whether the root was deleted.
///
/// # Errors
/// Returns a cold [`PatchError`] for invalid directives, malformed lists, or
/// document construction failures.
pub fn apply_strategic_merge_patch_outcome<R: SmpResolver + ?Sized>(
    target: &DynDoc,
    patch: &DynDoc,
    lookup: &R,
) -> Result<SmpOutcome, PatchError> {
    let mut out = DynDoc::new_null();
    let mut path: Vec<&str> = Vec::new();
    let merged = {
        let mut builder = out.builder();
        let mut merger = SmpMerger {
            target,
            patch,
            lookup,
            path: &mut path,
        };
        let result = merger.merge_node(
            Some(target.root()),
            patch.root(),
            SmpFieldStrategy::Replace,
            &mut builder,
        )?;
        match result {
            Some(root) => {
                builder.set_root(root);
                true
            }
            None => false,
        }
    };
    if merged {
        Ok(SmpOutcome::Merged(out))
    } else {
        Ok(SmpOutcome::Deleted)
    }
}

struct SmpMerger<'a, 'p, R: SmpResolver + ?Sized> {
    target: &'a DynDoc,
    patch: &'a DynDoc,
    lookup: &'a R,
    path: &'p mut Vec<&'a str>,
}

impl<'a, R: SmpResolver + ?Sized> SmpMerger<'a, '_, R> {
    fn merge_node(
        &mut self,
        target_id: Option<NodeId>,
        patch_id: NodeId,
        strategy: SmpFieldStrategy,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        let patch = self.patch;
        match require_node(patch, patch_id)? {
            DynNode::Object { .. } => self.merge_object(target_id, patch_id, builder),
            DynNode::Array { .. } => match strategy {
                SmpFieldStrategy::MergeByKey(key) => {
                    self.merge_list_by_key(target_id, patch_id, key, builder)
                }
                SmpFieldStrategy::Merge => {
                    let id = self.merge_primitive_list(target_id, patch_id, builder)?;
                    Ok(Some(id))
                }
                SmpFieldStrategy::Replace => build_patch_replace(builder, patch, patch_id),
            },
            DynNode::Null
            | DynNode::Bool(_)
            | DynNode::Int(_)
            | DynNode::Float(_)
            | DynNode::Str(_) => Ok(Some(builder.copy_subtree(patch, patch_id))),
        }
    }

    fn merge_field(
        &mut self,
        field: &'a str,
        target_id: Option<NodeId>,
        patch_id: NodeId,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        if self.patch.is_null(patch_id) {
            return Ok(None);
        }
        let strategy = self.lookup.field_strategy(field, self.path.as_slice());
        self.path.push(field);
        let result = self.merge_node(target_id, patch_id, strategy, builder);
        self.path.pop();
        result
    }

    fn merge_object(
        &mut self,
        target_id: Option<NodeId>,
        patch_id: NodeId,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        let target = self.target;
        let patch = self.patch;
        match object_directive(patch, patch_id)? {
            Some("delete") => return Ok(None),
            Some("replace") => return build_patch_replace(builder, patch, patch_id),
            Some(_) => {
                return Err(err_cold(
                    PatchErrorKind::InvalidDirective,
                    "unsupported `$patch` directive",
                ));
            }
            None => {}
        }
        let retain_keys = retain_keys_directive(patch, patch_id)?;
        if let Some(keys) = retain_keys.as_deref() {
            validate_retain_keys(patch, patch_id, keys)?;
        }
        let target_object = target_id.filter(|id| target.object(*id).is_some());
        let mut pairs: Vec<(&'a str, NodeId)> = Vec::new();
        if let Some(target_obj_id) = target_object {
            let entries = target.object(target_obj_id).unwrap_or(&[]);
            for entry in entries {
                let key = target.entry_key(entry);
                if let Some(keys) = retain_keys.as_deref() {
                    if !keys.contains(&key) {
                        continue;
                    }
                }
                match patch.get_field(patch_id, key) {
                    Some(patch_value) => {
                        if patch.is_null(patch_value) {
                            continue;
                        }
                        if let Some(merged) =
                            self.merge_field(key, Some(entry.val), patch_value, builder)?
                        {
                            pairs.push((key, merged));
                        }
                    }
                    None => {
                        let copied = builder.copy_subtree(target, entry.val);
                        pairs.push((key, copied));
                    }
                }
            }
        }
        let patch_entries = patch.object(patch_id).unwrap_or(&[]);
        for entry in patch_entries {
            let key = patch.entry_key(entry);
            if is_directive_key(key) {
                continue;
            }
            if target_object.is_some_and(|obj| target.get_field(obj, key).is_some()) {
                continue;
            }
            if patch.is_null(entry.val) {
                continue;
            }
            if let Some(merged) = self.merge_field(key, None, entry.val, builder)? {
                pairs.push((key, merged));
            }
        }
        self.apply_directives(patch_id, &mut pairs, builder)?;
        Ok(Some(push_object(builder, &pairs)?))
    }

    fn apply_directives(
        &self,
        patch_id: NodeId,
        pairs: &mut Vec<(&'a str, NodeId)>,
        builder: &mut DocBuilder<'_>,
    ) -> Result<(), PatchError> {
        let patch = self.patch;
        let entries = patch.object(patch_id).unwrap_or(&[]);
        for entry in entries {
            let key = patch.entry_key(entry);
            if let Some(field) = key.strip_prefix("$deleteFromPrimitiveList/") {
                let Some(values) = patch.array(entry.val) else {
                    return Err(err_cold(
                        PatchErrorKind::InvalidDirective,
                        format!("`{key}` must be an array"),
                    ));
                };
                let Some(position) = pairs.iter().position(|(name, _)| *name == field) else {
                    continue;
                };
                let Some(&(_, field_id)) = pairs.get(position) else {
                    continue;
                };
                let new_id = delete_primitive_values(builder, field_id, patch, values)?;
                if let Some(slot) = pairs.get_mut(position) {
                    slot.1 = new_id;
                }
            } else if let Some(field) = key.strip_prefix("$setElementOrder/") {
                let Some(values) = patch.array(entry.val) else {
                    return Err(err_cold(
                        PatchErrorKind::InvalidDirective,
                        format!("`{key}` must be an array"),
                    ));
                };
                let Some(position) = pairs.iter().position(|(name, _)| *name == field) else {
                    continue;
                };
                let Some(&(_, field_id)) = pairs.get(position) else {
                    continue;
                };
                let strategy = self.lookup.field_strategy(field, self.path.as_slice());
                let new_id = reorder_array(builder, field_id, patch, values, strategy)?;
                if let Some(slot) = pairs.get_mut(position) {
                    slot.1 = new_id;
                }
            }
        }
        Ok(())
    }

    fn merge_list_by_key(
        &mut self,
        target_id: Option<NodeId>,
        patch_id: NodeId,
        merge_key: &'a str,
        builder: &mut DocBuilder<'_>,
    ) -> Result<Option<NodeId>, PatchError> {
        let target = self.target;
        let patch = self.patch;
        let patch_items = patch.array(patch_id).unwrap_or(&[]);
        for &item in patch_items {
            if is_replace_marker(patch, item)? {
                return build_patch_replace(builder, patch, patch_id);
            }
        }
        let target_items = target_id.and_then(|id| target.array(id)).unwrap_or(&[]);
        let mut matched = vec![false; patch_items.len()];
        let mut out_items: Vec<NodeId> = Vec::with_capacity(target_items.len());
        for &target_item in target_items {
            let Some(target_key) = target.get_field(target_item, merge_key) else {
                out_items.push(builder.copy_subtree(target, target_item));
                continue;
            };
            let mut match_index: Option<usize> = None;
            for (index, &patch_item) in patch_items.iter().enumerate() {
                let Some(patch_key) = patch.get_field(patch_item, merge_key) else {
                    continue;
                };
                if nodes_equal(target, target_key, patch, patch_key) {
                    if match_index.is_some() {
                        return Err(err_cold(
                            PatchErrorKind::InvalidPatch,
                            format!("duplicate patch list item for merge key `{merge_key}`"),
                        ));
                    }
                    match_index = Some(index);
                }
            }
            let Some(index) = match_index else {
                out_items.push(builder.copy_subtree(target, target_item));
                continue;
            };
            if let Some(flag) = matched.get_mut(index) {
                *flag = true;
            }
            let Some(&patch_item) = patch_items.get(index) else {
                continue;
            };
            match object_directive(patch, patch_item)? {
                Some("delete") => {}
                Some("replace") => {
                    if let Some(new_item) = build_patch_replace(builder, patch, patch_item)? {
                        out_items.push(new_item);
                    }
                }
                Some(_) => {
                    return Err(err_cold(
                        PatchErrorKind::InvalidDirective,
                        "unsupported `$patch` directive",
                    ));
                }
                None => {
                    if let Some(merged) = self.merge_node(
                        Some(target_item),
                        patch_item,
                        SmpFieldStrategy::Replace,
                        builder,
                    )? {
                        out_items.push(merged);
                    }
                }
            }
        }
        self.append_unmatched_list_items(patch_items, &matched, builder, &mut out_items)?;
        Ok(Some(builder.push_array(&out_items)))
    }

    fn append_unmatched_list_items(
        &mut self,
        patch_items: &[NodeId],
        matched: &[bool],
        builder: &mut DocBuilder<'_>,
        out_items: &mut Vec<NodeId>,
    ) -> Result<(), PatchError> {
        let patch = self.patch;
        for (index, &patch_item) in patch_items.iter().enumerate() {
            if matched.get(index).copied().unwrap_or(false) {
                continue;
            }
            let directive = if patch.object(patch_item).is_some() {
                object_directive(patch, patch_item)?
            } else {
                None
            };
            match directive {
                Some("delete") => continue,
                Some("replace") => {
                    if is_directive_only(patch, patch_item) {
                        continue;
                    }
                    if let Some(new_item) = build_patch_replace(builder, patch, patch_item)? {
                        out_items.push(new_item);
                    }
                }
                Some(_) => {
                    return Err(err_cold(
                        PatchErrorKind::InvalidDirective,
                        "unsupported `$patch` directive",
                    ));
                }
                None => {
                    if patch.is_null(patch_item) {
                        continue;
                    }
                    if let Some(new_item) =
                        self.merge_node(None, patch_item, SmpFieldStrategy::Replace, builder)?
                    {
                        out_items.push(new_item);
                    }
                }
            }
        }
        Ok(())
    }

    fn merge_primitive_list(
        &mut self,
        target_id: Option<NodeId>,
        patch_id: NodeId,
        builder: &mut DocBuilder<'_>,
    ) -> Result<NodeId, PatchError> {
        let target = self.target;
        let patch = self.patch;
        let patch_items = patch.array(patch_id).unwrap_or(&[]);
        for &item in patch_items {
            if is_replace_marker(patch, item)? {
                return build_patch_replace(builder, patch, patch_id)?.ok_or_else(|| {
                    err_cold(PatchErrorKind::InvalidDirective, "empty replace list")
                });
            }
        }
        let target_items = target_id.and_then(|id| target.array(id)).unwrap_or(&[]);
        let mut out_items: Vec<NodeId> = Vec::with_capacity(target_items.len());
        for &item in target_items {
            out_items.push(builder.copy_subtree(target, item));
        }
        for &patch_item in patch_items {
            if patch.object(patch_item).is_some() {
                match object_directive(patch, patch_item)? {
                    Some("delete") => continue,
                    Some("replace") => {
                        if is_directive_only(patch, patch_item) {
                            continue;
                        }
                        if let Some(new_item) = build_patch_replace(builder, patch, patch_item)? {
                            out_items.push(new_item);
                        }
                        continue;
                    }
                    Some(_) => {
                        return Err(err_cold(
                            PatchErrorKind::InvalidDirective,
                            "unsupported `$patch` directive",
                        ));
                    }
                    None => {}
                }
            }
            if patch.is_null(patch_item) {
                continue;
            }
            let exists = {
                let out_doc = builder.doc();
                out_items
                    .iter()
                    .any(|&existing| nodes_equal(out_doc, existing, patch, patch_item))
            };
            if !exists {
                let copied = builder.copy_subtree(patch, patch_item);
                out_items.push(copied);
            }
        }
        Ok(builder.push_array(&out_items))
    }
}

const RETAIN_KEYS_DIRECTIVE: &str = "$retainKeys";

fn is_directive_key(key: &str) -> bool {
    key == "$patch"
        || key == RETAIN_KEYS_DIRECTIVE
        || key.starts_with("$deleteFromPrimitiveList/")
        || key.starts_with("$setElementOrder/")
}

fn retain_keys_directive(doc: &DynDoc, object_id: NodeId) -> Result<Option<Vec<&str>>, PatchError> {
    let Some(value_id) = doc.get_field(object_id, RETAIN_KEYS_DIRECTIVE) else {
        return Ok(None);
    };
    let Some(items) = doc.array(value_id) else {
        return Err(err_cold(
            PatchErrorKind::InvalidDirective,
            "`$retainKeys` directive must be an array",
        ));
    };
    let mut keys = Vec::with_capacity(items.len());
    for &item in items {
        match require_node(doc, item)? {
            DynNode::Str(_) => {
                if let Some(key) = doc.as_str(item) {
                    keys.push(key);
                }
            }
            DynNode::Null | DynNode::Bool(_) | DynNode::Int(_) | DynNode::Float(_) => {}
            DynNode::Object { .. } | DynNode::Array { .. } => {
                return Err(err_cold(
                    PatchErrorKind::InvalidDirective,
                    "`$retainKeys` entries must be scalar strings",
                ));
            }
        }
    }
    Ok(Some(keys))
}

fn validate_retain_keys(
    patch: &DynDoc,
    object_id: NodeId,
    keys: &[&str],
) -> Result<(), PatchError> {
    let Some(entries) = patch.object(object_id) else {
        return Ok(());
    };
    for entry in entries {
        let key = patch.entry_key(entry);
        if is_directive_key(key) || patch.is_null(entry.val) {
            continue;
        }
        if !keys.contains(&key) {
            return Err(err_cold(
                PatchErrorKind::InvalidDirective,
                format!("`$retainKeys` does not list patch field `{key}`"),
            ));
        }
    }
    Ok(())
}

fn object_directive(doc: &DynDoc, object_id: NodeId) -> Result<Option<&str>, PatchError> {
    let Some(value_id) = doc.get_field(object_id, "$patch") else {
        return Ok(None);
    };
    let Some(text) = doc.as_str(value_id) else {
        return Err(err_cold(
            PatchErrorKind::InvalidDirective,
            "`$patch` directive must be a string",
        ));
    };
    match text {
        "delete" | "replace" => Ok(Some(text)),
        other => Err(err_cold(
            PatchErrorKind::InvalidDirective,
            format!("unsupported `$patch` directive `{other}`"),
        )),
    }
}

fn is_directive_only(doc: &DynDoc, object_id: NodeId) -> bool {
    let Some(entries) = doc.object(object_id) else {
        return false;
    };
    if entries.len() != 1 {
        return false;
    }
    let Some(entry) = entries.first() else {
        return false;
    };
    doc.entry_key(entry) == "$patch"
}

fn is_replace_marker(doc: &DynDoc, item_id: NodeId) -> Result<bool, PatchError> {
    if !is_directive_only(doc, item_id) {
        return Ok(false);
    }
    Ok(object_directive(doc, item_id)? == Some("replace"))
}

fn build_patch_replace(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    id: NodeId,
) -> Result<Option<NodeId>, PatchError> {
    match require_node(doc, id)? {
        DynNode::Object { .. } => {
            if object_directive(doc, id)? == Some("delete") {
                return Ok(None);
            }
            let entries = doc.object(id).unwrap_or(&[]);
            let mut pairs: Vec<(&str, NodeId)> = Vec::new();
            for entry in entries {
                let key = doc.entry_key(entry);
                if is_directive_key(key) || doc.is_null(entry.val) {
                    continue;
                }
                let Some(child) = build_patch_replace(builder, doc, entry.val)? else {
                    continue;
                };
                pairs.push((key, child));
            }
            Ok(Some(push_object(builder, &pairs)?))
        }
        DynNode::Array { .. } => {
            let items = doc.array(id).unwrap_or(&[]);
            let mut out: Vec<NodeId> = Vec::with_capacity(items.len());
            for &item in items {
                if doc.object(item).is_some() {
                    let directive = object_directive(doc, item)?;
                    if directive == Some("delete")
                        || (directive == Some("replace") && is_directive_only(doc, item))
                    {
                        continue;
                    }
                }
                let Some(child) = build_patch_replace(builder, doc, item)? else {
                    continue;
                };
                out.push(child);
            }
            Ok(Some(builder.push_array(&out)))
        }
        DynNode::Null
        | DynNode::Bool(_)
        | DynNode::Int(_)
        | DynNode::Float(_)
        | DynNode::Str(_) => Ok(Some(builder.copy_subtree(doc, id))),
    }
}

fn delete_primitive_values(
    builder: &mut DocBuilder<'_>,
    field_id: NodeId,
    patch: &DynDoc,
    deletes: &[NodeId],
) -> Result<NodeId, PatchError> {
    let items: Vec<NodeId> = match builder.doc().array(field_id) {
        Some(array) => array.to_vec(),
        None => {
            return Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "`$deleteFromPrimitiveList` target must be an array",
            ));
        }
    };
    let mut kept: Vec<NodeId> = Vec::with_capacity(items.len());
    {
        let out_doc = builder.doc();
        for &item in &items {
            let removed = deletes
                .iter()
                .any(|&value| nodes_equal(out_doc, item, patch, value));
            if !removed {
                kept.push(item);
            }
        }
    }
    Ok(builder.push_array(&kept))
}

fn reorder_array(
    builder: &mut DocBuilder<'_>,
    field_id: NodeId,
    patch: &DynDoc,
    order_ids: &[NodeId],
    strategy: SmpFieldStrategy,
) -> Result<NodeId, PatchError> {
    let items: Vec<NodeId> = match builder.doc().array(field_id) {
        Some(array) => array.to_vec(),
        None => {
            return Err(err_cold(
                PatchErrorKind::TypeMismatch,
                "`$setElementOrder` target must be an array",
            ));
        }
    };
    let mut used = vec![false; items.len()];
    let mut out: Vec<NodeId> = Vec::with_capacity(items.len());
    {
        let out_doc = builder.doc();
        for &order_id in order_ids {
            let Some(position) =
                find_order_match(&items, &used, out_doc, patch, order_id, strategy)
            else {
                continue;
            };
            if let Some(flag) = used.get_mut(position) {
                *flag = true;
            }
            if let Some(&item) = items.get(position) {
                out.push(item);
            }
        }
    }
    for (position, &item) in items.iter().enumerate() {
        if !used.get(position).copied().unwrap_or(true) {
            out.push(item);
        }
    }
    Ok(builder.push_array(&out))
}

fn find_order_match(
    items: &[NodeId],
    used: &[bool],
    out_doc: &DynDoc,
    patch: &DynDoc,
    order_id: NodeId,
    strategy: SmpFieldStrategy,
) -> Option<usize> {
    match strategy {
        SmpFieldStrategy::MergeByKey(key) => {
            let order_key = patch.get_field(order_id, key)?;
            for (position, &item) in items.iter().enumerate() {
                if used.get(position).copied().unwrap_or(true) {
                    continue;
                }
                let Some(item_key) = out_doc.get_field(item, key) else {
                    continue;
                };
                if nodes_equal(out_doc, item_key, patch, order_key) {
                    return Some(position);
                }
            }
            None
        }
        SmpFieldStrategy::Replace | SmpFieldStrategy::Merge => {
            for (position, &item) in items.iter().enumerate() {
                if used.get(position).copied().unwrap_or(true) {
                    continue;
                }
                if nodes_equal(out_doc, item, patch, order_id) {
                    return Some(position);
                }
            }
            None
        }
    }
}
