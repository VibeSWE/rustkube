//! Strategic-merge and JSON6902 patch transformers with selectors.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use kctl_openapi::{GvkRef, PatchStrategy, SchemaRegistry};
use kctl_patch::{
    SmpFieldStrategy, SmpOutcome, SmpResolver, SmpSchemaLookup, apply_json_patch,
    apply_strategic_merge_patch_outcome,
};
use kctl_yaml::{YamlLimits, parse_yaml_stream};

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::loader::Loader;
use crate::model::{LegacyJsonPatch, PatchSpec, Resource, SelectorSpec};
use crate::val::Val;

struct RegistryResolver<'a> {
    registry: &'a SchemaRegistry,
    gvk: GvkRef<'a>,
}

fn static_merge_key(key: Option<&str>) -> Option<&'static str> {
    match key? {
        "name" => Some("name"),
        "containerPort" => Some("containerPort"),
        "port" => Some("port"),
        "mountPath" => Some("mountPath"),
        "ip" => Some("ip"),
        "hostname" => Some("hostname"),
        "type" => Some("type"),
        "key" => Some("key"),
        "devicePath" => Some("devicePath"),
        _ => None,
    }
}

impl SmpResolver for RegistryResolver<'_> {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        let mut full = path.join(".");
        if !full.is_empty() {
            full.push('.');
        }
        full.push_str(field);
        if let Some(descriptor) = self.registry.smp(self.gvk, &full) {
            return match descriptor.patch_strategy {
                PatchStrategy::Replace => SmpFieldStrategy::Replace,
                PatchStrategy::Merge | PatchStrategy::MergeRetainKeys => {
                    if let Some(key) = static_merge_key(descriptor.patch_merge_key) {
                        SmpFieldStrategy::MergeByKey(key)
                    } else {
                        SmpFieldStrategy::Merge
                    }
                }
            };
        }
        SmpSchemaLookup::new().field_strategy(field, path)
    }
}

/// Parses a Kubernetes label/annotation selector string.
pub(crate) fn selector_matches(
    selector: &str,
    values: &BTreeMap<String, String>,
) -> Result<bool, KustomizeError> {
    for raw_term in selector.split(',') {
        let term = raw_term.trim();
        if term.is_empty() {
            continue;
        }
        if let Some(rest) = term.strip_prefix('!') {
            let key = rest.trim();
            if values.contains_key(key) {
                return Ok(false);
            }
            continue;
        }
        if let Some((key, set_text)) = term.split_once(" notin ") {
            let key = key.trim();
            let set = parse_selector_set(set_text)?;
            let present = values.get(key);
            if let Some(value) = present {
                if set.iter().any(|candidate| candidate == value) {
                    return Ok(false);
                }
            }
            continue;
        }
        if let Some((key, set_text)) = term.split_once(" in ") {
            let key = key.trim();
            let set = parse_selector_set(set_text)?;
            let matched = values
                .get(key)
                .is_some_and(|value| set.iter().any(|candidate| candidate == value));
            if !matched {
                return Ok(false);
            }
            continue;
        }
        if let Some((key, value)) = term.split_once("!=") {
            let key = key.trim();
            let expected = value.trim();
            if values.get(key).is_some_and(|actual| actual == expected) {
                return Ok(false);
            }
            continue;
        }
        if let Some((key, value)) = term.split_once("==") {
            let key = key.trim();
            let expected = value.trim();
            if values.get(key).map(String::as_str) != Some(expected) {
                return Ok(false);
            }
            continue;
        }
        if let Some((key, value)) = term.split_once('=') {
            let key = key.trim();
            let expected = value.trim();
            if values.get(key).map(String::as_str) != Some(expected) {
                return Ok(false);
            }
            continue;
        }
        if !values.contains_key(term) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn parse_selector_set(text: &str) -> Result<Vec<String>, KustomizeError> {
    let trimmed = text.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .ok_or_else(|| {
            err_cold(
                KustomizeErrorKind::InvalidKustomization,
                format!("invalid selector set `{text}`"),
            )
        })?;
    Ok(inner
        .split(',')
        .map(|item| item.trim().to_owned())
        .collect())
}

/// Returns true when a resource matches a selector including labels/annotations.
pub(crate) fn resource_matches_selector(
    resource: &Resource,
    selector: &SelectorSpec,
) -> Result<bool, KustomizeError> {
    if !resource.matches_selector(selector) {
        return Ok(false);
    }
    if let Some(label_selector) = &selector.label_selector {
        if !selector_matches(label_selector, &resource.labels())? {
            return Ok(false);
        }
    }
    if let Some(annotation_selector) = &selector.annotation_selector {
        if !selector_matches(annotation_selector, &resource.annotations())? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn select_resources(
    resources: &[Resource],
    selector: &SelectorSpec,
) -> Result<Vec<usize>, KustomizeError> {
    let mut matches = Vec::new();
    for (index, resource) in resources.iter().enumerate() {
        if resource_matches_selector(resource, selector)? {
            matches.push(index);
        }
    }
    Ok(matches)
}

enum PatchContent {
    Strategic(Vec<Val>),
    Json(Val),
}

fn classify_patch_text(text: &str, source: &str) -> Result<PatchContent, KustomizeError> {
    let docs = parse_yaml_stream(text, YamlLimits::default()).map_err(|error| {
        err_cold(
            KustomizeErrorKind::Patch,
            format!("unable to parse patch {source}: {error}"),
        )
    })?;
    if let Some(doc) = docs.first() {
        if docs.len() == 1 {
            let val = Val::from_dyn_doc(doc)?;
            if matches!(val, Val::Array(_)) {
                return Ok(PatchContent::Json(val));
            }
        }
    }
    let mut patches = Vec::with_capacity(docs.len());
    for doc in &docs {
        let val = Val::from_dyn_doc(doc)?;
        if matches!(val, Val::Null) {
            continue;
        }
        patches.push(val);
    }
    if patches.is_empty() {
        return Err(err_cold(
            KustomizeErrorKind::Patch,
            format!("empty patch {source}"),
        ));
    }
    Ok(PatchContent::Strategic(patches))
}

fn read_patch_text(
    loader: &Loader,
    base_dir: &std::path::Path,
    path: &Option<String>,
    inline: &Option<String>,
) -> Result<(String, String), KustomizeError> {
    match (path, inline) {
        (Some(_), Some(_)) => Err(err_cold(
            KustomizeErrorKind::Patch,
            "patch and path cannot both be set",
        )),
        (None, None) => Err(err_cold(
            KustomizeErrorKind::Patch,
            "patch entry must set patch or path",
        )),
        (Some(path), None) => {
            let resolved = loader.resolve(base_dir, path)?;
            let text = std::fs::read_to_string(&resolved).map_err(|error| {
                err_cold(
                    KustomizeErrorKind::Patch,
                    format!("cannot read patch file {}: {error}", resolved.display()),
                )
            })?;
            Ok((text, format!("[path: {path}]")))
        }
        (None, Some(patch)) => Ok((patch.clone(), "[inline patch]".to_owned())),
    }
}

fn apply_json_to_indices(
    resources: &mut [Resource],
    indices: &[usize],
    patch_val: &Val,
) -> Result<(), KustomizeError> {
    let patch_doc = patch_val.to_dyn_doc();
    for &index in indices {
        let Some(resource) = resources.get_mut(index) else {
            continue;
        };
        resource.record_previous_id();
        let target_doc = resource.val.to_dyn_doc();
        let patched = apply_json_patch(&target_doc, &patch_doc).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Patch,
                format!("JSON6902 patch failed: {error}"),
            )
        })?;
        resource.val = Val::from_dyn_doc(&patched)?;
    }
    Ok(())
}

fn patch_value_matches_id(resource: &Resource, patch_val: &Val) -> bool {
    let Ok(patch_resource) = Resource::from_val(patch_val.clone()) else {
        return false;
    };
    let target = patch_resource.current_id();
    resource.all_ids().iter().any(|id| {
        id.group == target.group
            && id.version == target.version
            && id.kind == target.kind
            && id.name == target.name
            && (target.namespace.is_empty() || id.namespace == target.namespace)
    })
}

struct ListOrder {
    path: Vec<String>,
    merge_key: String,
    keys: Vec<String>,
}

fn collect_patch_key(item: &Val, merge_key: &str) -> Option<String> {
    item.get(merge_key).and_then(scalar_key)
}

fn scalar_key(value: &Val) -> Option<String> {
    match value {
        Val::Str(text) => Some(text.clone()),
        Val::Int(number) => Some(number.to_string()),
        Val::Bool(flag) => Some(flag.to_string()),
        Val::Float(number) => Some(number.to_string()),
        _ => None,
    }
}

fn collect_list_orders(
    target: Option<&Val>,
    patch: &Val,
    registry: &SchemaRegistry,
    gvk: GvkRef<'_>,
    path: &mut Vec<String>,
    out: &mut Vec<ListOrder>,
) {
    let Some(patch_map) = patch.as_map() else {
        return;
    };
    let target_map = target.and_then(Val::as_map);
    for (field, patch_value) in patch_map {
        path.push(field.clone());
        let target_value = target_map.and_then(|map| map.get(field));
        match patch_value {
            Val::Map(_) => {
                collect_list_orders(target_value, patch_value, registry, gvk, path, out);
            }
            Val::Array(patch_items) => {
                let full_path = path.join(".");
                let merge_key = registry
                    .smp(gvk, &full_path)
                    .filter(|descriptor| descriptor.patch_strategy != PatchStrategy::Replace)
                    .and_then(|descriptor| static_merge_key(descriptor.patch_merge_key));
                let target_items = target_value
                    .and_then(Val::as_array)
                    .filter(|_| merge_key.is_some());
                if let (Some(merge_key), Some(target_items), false) =
                    (merge_key, target_items, patch_items.is_empty())
                {
                    let mut keys = Vec::new();
                    let mut seen = std::collections::BTreeSet::new();
                    for item in patch_items {
                        if let Some(key) = collect_patch_key(item, merge_key) {
                            if seen.insert(key.clone()) {
                                keys.push(key);
                            }
                        }
                    }
                    for item in target_items {
                        if let Some(key) = collect_patch_key(item, merge_key) {
                            if seen.insert(key.clone()) {
                                keys.push(key);
                            }
                        }
                    }
                    out.push(ListOrder {
                        path: path.clone(),
                        merge_key: merge_key.to_owned(),
                        keys,
                    });
                    for patch_item in patch_items {
                        let Some(key) = collect_patch_key(patch_item, merge_key) else {
                            continue;
                        };
                        let matched = target_items.iter().find(|item| {
                            collect_patch_key(item, merge_key).as_deref() == Some(key.as_str())
                        });
                        if let Some(target_item) = matched {
                            collect_list_orders(
                                Some(target_item),
                                patch_item,
                                registry,
                                gvk,
                                path,
                                out,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
        path.pop();
    }
}

fn reorder_array(array: &mut Vec<Val>, merge_key: &str, keys: &[String]) {
    if array.len() <= 1 {
        return;
    }
    let mut ordered = Vec::with_capacity(array.len());
    let mut used = vec![false; array.len()];
    for key in keys {
        for (index, item) in array.iter().enumerate() {
            if used.get(index).copied().unwrap_or(false) {
                continue;
            }
            if collect_patch_key(item, merge_key).as_deref() == Some(key.as_str()) {
                ordered.push(item.clone());
                if let Some(flag) = used.get_mut(index) {
                    *flag = true;
                }
                break;
            }
        }
    }
    for (index, item) in array.iter().enumerate() {
        if !used.get(index).copied().unwrap_or(false) {
            ordered.push(item.clone());
        }
    }
    *array = ordered;
}

fn apply_list_order(value: &mut Val, segments: &[String], order: &ListOrder) {
    let Some((first, rest)) = segments.split_first() else {
        if let Val::Array(items) = value {
            reorder_array(items, &order.merge_key, &order.keys);
        }
        return;
    };
    match value {
        Val::Map(map) => {
            if let Some(child) = map.get_mut(first) {
                apply_list_order(child, rest, order);
            }
        }
        Val::Array(items) => {
            for item in items {
                apply_list_order(item, segments, order);
            }
        }
        _ => {}
    }
}

fn apply_prepend_ordering(
    target: &Val,
    patch: &Val,
    merged: &mut Val,
    registry: &SchemaRegistry,
    gvk: GvkRef<'_>,
) {
    let mut orders = Vec::new();
    let mut path = Vec::new();
    collect_list_orders(Some(target), patch, registry, gvk, &mut path, &mut orders);
    for order in &orders {
        apply_list_order(merged, &order.path, order);
    }
}

fn apply_smp_to_resource(
    resource: &mut Resource,
    patch_val: &Val,
    registry: &SchemaRegistry,
    allow_name_change: bool,
    allow_kind_change: bool,
) -> Result<bool, KustomizeError> {
    let current = resource.current_id();
    let target_doc = resource.val.to_dyn_doc();
    let patch_doc = patch_val.to_dyn_doc();
    let gvk = GvkRef::new(&current.group, &current.version, &current.kind);
    let resolver = RegistryResolver { registry, gvk };
    let outcome = apply_strategic_merge_patch_outcome(&target_doc, &patch_doc, &resolver)
        .map_err(|error| err_cold(KustomizeErrorKind::Patch, format!("SMP failed: {error}")))?;
    match outcome {
        SmpOutcome::Deleted => Ok(false),
        SmpOutcome::Merged(doc) => {
            let mut value = Val::from_dyn_doc(&doc)?;
            apply_prepend_ordering(&resource.val, patch_val, &mut value, registry, gvk);
            restore_patch_identity(&mut value, &current, allow_name_change, allow_kind_change);
            resource.val = value;
            Ok(true)
        }
    }
}

fn restore_patch_identity(
    value: &mut Val,
    current: &crate::model::ResId,
    allow_name_change: bool,
    allow_kind_change: bool,
) {
    let Some(root) = value.as_map_mut() else {
        return;
    };
    if !allow_kind_change {
        root.insert("kind".to_owned(), Val::Str(current.kind.clone()));
    }
    if let Some(metadata) = root.get_mut("metadata").and_then(Val::as_map_mut) {
        if !allow_name_change {
            metadata.insert("name".to_owned(), Val::Str(current.name.clone()));
        }
        if current.namespace.is_empty() {
            metadata.remove("namespace");
        } else {
            metadata.insert("namespace".to_owned(), Val::Str(current.namespace.clone()));
        }
    }
}

fn apply_smp_list(
    resources: &mut Vec<Resource>,
    patches: &[Val],
    target: Option<&SelectorSpec>,
    registry: &SchemaRegistry,
    allow_name_change: bool,
    allow_kind_change: bool,
) -> Result<(), KustomizeError> {
    if let Some(selector) = target {
        if patches.len() > 1 {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "multiple strategic merge patches cannot share one target",
            ));
        }
        let Some(patch) = patches.first() else {
            return Err(err_cold(KustomizeErrorKind::Patch, "empty strategic patch"));
        };
        let indices = select_resources(resources, selector)?;
        if indices.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "strategic merge patch target matched no resources",
            ));
        }
        let mut deleted = Vec::new();
        for &index in &indices {
            let Some(resource) = resources.get_mut(index) else {
                continue;
            };
            if !apply_smp_to_resource(
                resource,
                patch,
                registry,
                allow_name_change,
                allow_kind_change,
            )? {
                deleted.push(index);
            }
        }
        for index in deleted.into_iter().rev() {
            if index < resources.len() {
                resources.remove(index);
            }
        }
        return Ok(());
    }
    for patch in patches {
        let Some(index) = resources
            .iter()
            .position(|resource| patch_value_matches_id(resource, patch))
        else {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "no resource matches strategic merge patch identifier",
            ));
        };
        let Some(resource) = resources.get_mut(index) else {
            continue;
        };
        if !apply_smp_to_resource(
            resource,
            patch,
            registry,
            allow_name_change,
            allow_kind_change,
        )? {
            resources.remove(index);
        }
    }
    Ok(())
}

/// Applies all modern `patches:` entries in declaration order.
pub(crate) fn apply_modern_patches(
    loader: &Loader,
    base_dir: &std::path::Path,
    patches: &[PatchSpec],
    resources: &mut Vec<Resource>,
    registry: &SchemaRegistry,
) -> Result<(), KustomizeError> {
    for patch_spec in patches {
        let (text, source) =
            read_patch_text(loader, base_dir, &patch_spec.path, &patch_spec.patch)?;
        match classify_patch_text(&text, &source)? {
            PatchContent::Strategic(values) => apply_smp_list(
                resources,
                &values,
                patch_spec.target.as_ref(),
                registry,
                patch_spec.allow_name_change,
                patch_spec.allow_kind_change,
            )?,
            PatchContent::Json(patch_val) => {
                let target = patch_spec.target.as_ref().ok_or_else(|| {
                    err_cold(
                        KustomizeErrorKind::Patch,
                        "JSON6902 patch must specify a target",
                    )
                })?;
                let indices = select_resources(resources, target)?;
                if indices.is_empty() {
                    return Err(err_cold(
                        KustomizeErrorKind::Patch,
                        "JSON6902 patch target matched no resources",
                    ));
                }
                apply_json_to_indices(resources, &indices, &patch_val)?;
            }
        }
    }
    Ok(())
}

/// Applies legacy `patchesStrategicMerge` entries.
pub(crate) fn apply_legacy_smp(
    loader: &Loader,
    base_dir: &std::path::Path,
    entries: &[String],
    resources: &mut Vec<Resource>,
    registry: &SchemaRegistry,
) -> Result<(), KustomizeError> {
    for entry in entries {
        let text = match loader.resolve(base_dir, entry) {
            Ok(path) => std::fs::read_to_string(&path).map_err(|error| {
                err_cold(
                    KustomizeErrorKind::Patch,
                    format!("cannot read patch file {}: {error}", path.display()),
                )
            })?,
            Err(error) if error.kind() == KustomizeErrorKind::NotFound => entry.clone(),
            Err(error) if error.kind() == KustomizeErrorKind::TraversalForbidden => {
                return Err(error);
            }
            Err(_) => entry.clone(),
        };
        let PatchContent::Strategic(values) = classify_patch_text(&text, entry)? else {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "patchesStrategicMerge entry must be a strategic merge patch",
            ));
        };
        apply_smp_list(resources, &values, None, registry, false, false)?;
    }
    Ok(())
}

/// Applies legacy `patchesJson6902` entries.
pub(crate) fn apply_legacy_json6902(
    loader: &Loader,
    base_dir: &std::path::Path,
    patches: &[LegacyJsonPatch],
    resources: &mut [Resource],
) -> Result<(), KustomizeError> {
    for entry in patches {
        if entry.target.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "patchesJson6902 entry must define a target",
            ));
        }
        let (text, source) = read_patch_text(loader, base_dir, &entry.path, &entry.patch)?;
        let PatchContent::Json(patch_val) = classify_patch_text(&text, &source)? else {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "patchesJson6902 entry must be a JSON6902 patch",
            ));
        };
        let indices = select_resources(resources, &entry.target)?;
        if indices.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::Patch,
                "JSON6902 patch target matched no resources",
            ));
        }
        apply_json_to_indices(resources, &indices, &patch_val)?;
    }
    Ok(())
}
