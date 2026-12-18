//! Label, annotation, namespace, name, replica, image, hash, name-reference and sort transformers.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use kctl_openapi::{GvkRef, SchemaRegistry};

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::hash::{configmap_hash_suffix, secret_hash_suffix};
use crate::model::{ImageSpec, Kustomization, LabelSpec, ReplicaSpec, ResId, Resource};
use crate::val::{Val, get_string_map};

fn cluster_scoped(kind: &str) -> bool {
    matches!(
        kind,
        "Namespace"
            | "Node"
            | "PersistentVolume"
            | "StorageClass"
            | "ClusterRole"
            | "ClusterRoleBinding"
            | "CustomResourceDefinition"
            | "IngressClass"
            | "PriorityClass"
            | "RuntimeClass"
            | "PodSecurityPolicy"
            | "MutatingWebhookConfiguration"
            | "ValidatingWebhookConfiguration"
            | "APIService"
            | "CertificateSigningRequest"
            | "CSIDriver"
            | "CSINode"
            | "VolumeAttachment"
            | "ComponentStatus"
    )
}

fn ensure_metadata_map(value: &mut Val) -> Option<&mut BTreeMap<String, Val>> {
    let root = value.as_map_mut()?;
    let metadata = root
        .entry("metadata".to_owned())
        .or_insert_with(|| Val::Map(BTreeMap::new()));
    if !matches!(metadata, Val::Map(_)) {
        *metadata = Val::Map(BTreeMap::new());
    }
    metadata.as_map_mut()
}

fn set_metadata_name(value: &mut Val, name: String) {
    if let Some(metadata) = ensure_metadata_map(value) {
        metadata.insert("name".to_owned(), Val::Str(name));
    }
}

fn set_metadata_namespace(value: &mut Val, namespace: String) {
    if let Some(metadata) = ensure_metadata_map(value) {
        metadata.insert("namespace".to_owned(), Val::Str(namespace));
    }
}

/// Applies the `namespace:` transformer to all namespace-scoped resources.
pub(crate) fn apply_namespace(resources: &mut [Resource], namespace: &str) {
    for resource in resources {
        let kind = resource.kind();
        if cluster_scoped(&kind) {
            continue;
        }
        resource.record_previous_id();
        set_metadata_namespace(&mut resource.val, namespace.to_owned());
    }
}

/// Applies `namePrefix:` and `nameSuffix:` to every resource metadata name.
pub(crate) fn apply_name_affixes(resources: &mut [Resource], prefix: &str, suffix: &str) {
    if prefix.is_empty() && suffix.is_empty() {
        return;
    }
    for resource in resources {
        resource.record_previous_id();
        let old = resource.metadata_name();
        let mut name = String::with_capacity(prefix.len() + old.len() + suffix.len());
        name.push_str(prefix);
        name.push_str(&old);
        name.push_str(suffix);
        set_metadata_name(&mut resource.val, name);
    }
}

fn set_entries_at_path(
    value: &mut Val,
    path: &[&str],
    entries: &BTreeMap<String, String>,
    create: bool,
) {
    let Some((first, rest)) = path.split_first() else {
        if let Some(object) = value.as_map_mut() {
            for (key, entry_value) in entries {
                object.insert(key.clone(), Val::Str(entry_value.clone()));
            }
        }
        return;
    };
    let Some(object) = value.as_map_mut() else {
        return;
    };
    if let Some(child) = object.get_mut(*first) {
        set_entries_at_path(child, rest, entries, create);
        return;
    }
    if !create {
        return;
    }
    let mut child = Val::Map(BTreeMap::new());
    set_entries_at_path(&mut child, rest, entries, create);
    object.insert((*first).to_owned(), child);
}

fn apply_label_entries(
    resource: &mut Resource,
    entries: &BTreeMap<String, String>,
    include_selectors: bool,
    include_templates: bool,
) {
    if entries.is_empty() {
        return;
    }
    let kind = resource.kind();
    let api_version = resource.api_version();
    let group = api_version
        .split_once('/')
        .map_or("", |(group, _version)| group);
    set_entries_at_path(&mut resource.val, &["metadata", "labels"], entries, true);
    if include_templates || include_selectors {
        match kind.as_str() {
            "ReplicationController"
            | "Deployment"
            | "ReplicaSet"
            | "DaemonSet"
            | "Job"
            | "StatefulSet" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "template", "metadata", "labels"],
                    entries,
                    true,
                );
            }
            "CronJob" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "jobTemplate", "metadata", "labels"],
                    entries,
                    true,
                );
                set_entries_at_path(
                    &mut resource.val,
                    &[
                        "spec",
                        "jobTemplate",
                        "spec",
                        "template",
                        "metadata",
                        "labels",
                    ],
                    entries,
                    true,
                );
            }
            _ => {}
        }
    }
    if include_selectors {
        match kind.as_str() {
            "Service" | "ReplicationController" => {
                set_entries_at_path(&mut resource.val, &["spec", "selector"], entries, true);
            }
            "Deployment" | "ReplicaSet" | "DaemonSet" | "StatefulSet" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "selector", "matchLabels"],
                    entries,
                    true,
                );
            }
            "Job" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "selector", "matchLabels"],
                    entries,
                    false,
                );
            }
            "CronJob" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "jobTemplate", "spec", "selector", "matchLabels"],
                    entries,
                    false,
                );
            }
            "PodDisruptionBudget" if group == "policy" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "selector", "matchLabels"],
                    entries,
                    false,
                );
            }
            _ => {}
        }
    }
}

/// Applies `labels:` entries followed by legacy `commonLabels:`.
pub(crate) fn apply_labels(resources: &mut [Resource], kustomization: &Kustomization) {
    if kustomization.labels.is_empty() && kustomization.common_labels.is_empty() {
        return;
    }
    for resource in resources {
        for LabelSpec {
            pairs,
            include_selectors,
            include_templates,
        } in &kustomization.labels
        {
            apply_label_entries(resource, pairs, *include_selectors, *include_templates);
        }
        if !kustomization.common_labels.is_empty() {
            apply_label_entries(resource, &kustomization.common_labels, true, true);
        }
    }
}

/// Applies `commonAnnotations:` to metadata and workload templates.
pub(crate) fn apply_common_annotations(
    resources: &mut [Resource],
    annotations: &BTreeMap<String, String>,
) {
    if annotations.is_empty() {
        return;
    }
    for resource in resources {
        let kind = resource.kind();
        set_entries_at_path(
            &mut resource.val,
            &["metadata", "annotations"],
            annotations,
            true,
        );
        match kind.as_str() {
            "ReplicationController"
            | "Deployment"
            | "ReplicaSet"
            | "DaemonSet"
            | "StatefulSet"
            | "Job" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "template", "metadata", "annotations"],
                    annotations,
                    true,
                );
            }
            "CronJob" => {
                set_entries_at_path(
                    &mut resource.val,
                    &["spec", "jobTemplate", "metadata", "annotations"],
                    annotations,
                    true,
                );
                set_entries_at_path(
                    &mut resource.val,
                    &[
                        "spec",
                        "jobTemplate",
                        "spec",
                        "template",
                        "metadata",
                        "annotations",
                    ],
                    annotations,
                    true,
                );
            }
            _ => {}
        }
    }
}

/// Applies `replicas:` entries to workload resources.
pub(crate) fn apply_replicas(
    resources: &mut [Resource],
    replicas: &[ReplicaSpec],
) -> Result<(), KustomizeError> {
    for replica in replicas {
        let mut found = false;
        for resource in resources.iter_mut() {
            let kind = resource.kind();
            if !matches!(
                kind.as_str(),
                "Deployment" | "StatefulSet" | "ReplicaSet" | "ReplicationController"
            ) {
                continue;
            }
            if !resource.matches_name(&replica.name) {
                continue;
            }
            found = true;
            let Some(root) = resource.val.as_map_mut() else {
                continue;
            };
            let spec = root
                .entry("spec".to_owned())
                .or_insert_with(|| Val::Map(BTreeMap::new()));
            if let Some(spec_map) = spec.as_map_mut() {
                spec_map.insert("replicas".to_owned(), Val::Int(replica.count));
            }
        }
        if !found {
            return Err(err_cold(
                KustomizeErrorKind::InvalidResource,
                format!("no workload matches replica override `{}`", replica.name),
            ));
        }
    }
    Ok(())
}

fn split_image(image: &str) -> (String, String, String) {
    let slash_index = image.find('/').unwrap_or(0);
    let search_start = slash_index;
    let search = image.get(search_start..).unwrap_or(image);
    let at_index = search.find('@');
    let colon_index = search.find(':');
    match (at_index, colon_index) {
        (None, None) => (image.to_owned(), String::new(), String::new()),
        (Some(at), Some(colon)) if at < colon => {
            let at = at + search_start;
            let name = image.get(..at).unwrap_or(image).to_owned();
            let digest = image.get(at.saturating_add(1)..).unwrap_or("").to_owned();
            (name, String::new(), digest)
        }
        (Some(at), Some(colon)) => {
            let at = at + search_start;
            let colon = colon + search_start;
            let name = image.get(..colon).unwrap_or(image).to_owned();
            let tag = image
                .get(colon.saturating_add(1)..at)
                .unwrap_or("")
                .to_owned();
            let digest = image.get(at.saturating_add(1)..).unwrap_or("").to_owned();
            (name, tag, digest)
        }
        (Some(at), None) => {
            let at = at + search_start;
            let name = image.get(..at).unwrap_or(image).to_owned();
            let digest = image.get(at.saturating_add(1)..).unwrap_or("").to_owned();
            (name, String::new(), digest)
        }
        (None, Some(colon)) => {
            let colon = colon + search_start;
            let name = image.get(..colon).unwrap_or(image).to_owned();
            let tag = image
                .get(colon.saturating_add(1)..)
                .unwrap_or("")
                .to_owned();
            (name, tag, String::new())
        }
    }
}

fn transform_image_reference(old: &str, spec: &ImageSpec) -> Option<String> {
    let (old_name, mut tag, mut digest) = split_image(old);
    if old_name != spec.name {
        return None;
    }
    let mut name = old_name;
    if !spec.new_name.is_empty() {
        name.clone_from(&spec.new_name);
    }
    if !spec.new_tag.is_empty() && !spec.digest.is_empty() {
        tag.clone_from(&spec.new_tag);
        digest.clone_from(&spec.digest);
    } else if !spec.new_tag.is_empty() {
        tag.clone_from(&spec.new_tag);
        digest.clear();
    } else if !spec.digest.is_empty() {
        tag.clear();
        digest.clone_from(&spec.digest);
    } else if !spec.tag_suffix.is_empty() {
        tag.push_str(&spec.tag_suffix);
        digest.clear();
    }
    if !tag.is_empty() {
        name.push(':');
        name.push_str(&tag);
    }
    if !digest.is_empty() {
        name.push('@');
        name.push_str(&digest);
    }
    Some(name)
}

fn walk_images(value: &mut Val, spec: &ImageSpec, changed: &mut bool) {
    match value {
        Val::Map(map) => {
            let image_key = map.contains_key("image");
            if image_key {
                if let Some(Val::Str(text)) = map.get_mut("image") {
                    if let Some(updated) = transform_image_reference(text, spec) {
                        *text = updated;
                        *changed = true;
                    }
                }
            }
            for child in map.values_mut() {
                walk_images(child, spec, changed);
            }
        }
        Val::Array(items) => {
            for item in items {
                walk_images(item, spec, changed);
            }
        }
        _ => {}
    }
}

/// Applies `images:` entries across all container image fields.
pub(crate) fn apply_images(resources: &mut [Resource], images: &[ImageSpec]) {
    if images.is_empty() {
        return;
    }
    for resource in resources {
        if resource.kind() == "CustomResourceDefinition" {
            continue;
        }
        for spec in images {
            let mut changed = false;
            walk_images(&mut resource.val, spec, &mut changed);
        }
    }
}

fn compute_suffix(resource: &Resource) -> Option<String> {
    let kind = resource.kind();
    match kind.as_str() {
        "ConfigMap" => {
            let data = get_string_map(&resource.val, "data");
            let binary_data = get_string_map(&resource.val, "binaryData");
            Some(configmap_hash_suffix(&data, &binary_data))
        }
        "Secret" => {
            let data = get_string_map(&resource.val, "data");
            let secret_type = resource.val.get_str("type").unwrap_or("");
            Some(secret_hash_suffix(secret_type, &data))
        }
        _ => None,
    }
}

/// Appends content-hash suffixes to generated ConfigMap/Secret resource names.
pub(crate) fn apply_hashes(resources: &mut [Resource]) {
    for resource in resources {
        if !resource.generated || resource.disable_hash {
            continue;
        }
        let Some(suffix) = compute_suffix(resource) else {
            continue;
        };
        resource.record_previous_id();
        let old = resource.metadata_name();
        let mut name = String::with_capacity(old.len() + suffix.len() + 1);
        name.push_str(&old);
        name.push('-');
        name.push_str(&suffix);
        set_metadata_name(&mut resource.val, name);
    }
}

#[derive(Clone, Debug)]
struct NameCandidate {
    current: ResId,
    ids: Vec<ResId>,
}

fn candidate_gvk_matches(candidate: &ResId, target: &kctl_openapi::Gvk) -> bool {
    candidate.group == target.group
        && candidate.version == target.version
        && candidate.kind == target.kind
}

fn find_replacement_name(
    old_name: &str,
    namespace: Option<&str>,
    target: &kctl_openapi::Gvk,
    candidates: &[NameCandidate],
) -> Option<String> {
    let mut matched: Option<&NameCandidate> = None;
    for candidate in candidates {
        if !candidate_gvk_matches(&candidate.current, target) {
            continue;
        }
        if let Some(ns) = namespace {
            if !ns.is_empty()
                && candidate.current.namespace != ns
                && !candidate.ids.iter().any(|id| id.namespace == ns)
            {
                continue;
            }
        }
        if candidate.ids.iter().any(|id| id.name == old_name) || candidate.current.name == old_name
        {
            if matched.is_some() {
                // Prefer an exact current-name match when multiple candidates exist.
                if candidate.current.name == old_name {
                    matched = Some(candidate);
                }
                continue;
            }
            matched = Some(candidate);
        }
    }
    matched.map(|candidate| candidate.current.name.clone())
}

fn rewrite_leaf(node: &mut Val, target: &kctl_openapi::Gvk, candidates: &[NameCandidate]) {
    match node {
        Val::Str(text) => {
            if let Some(new_name) = find_replacement_name(text, None, target, candidates) {
                if &new_name != text {
                    *text = new_name;
                }
            }
        }
        Val::Array(items) => {
            for item in items {
                rewrite_leaf(item, target, candidates);
            }
        }
        Val::Map(map) => {
            let old_name = map.get("name").and_then(Val::as_str).map(str::to_owned);
            let namespace = map
                .get("namespace")
                .and_then(Val::as_str)
                .map(str::to_owned);
            if let Some(old) = old_name {
                if let Some(new_name) =
                    find_replacement_name(&old, namespace.as_deref(), target, candidates)
                {
                    if new_name != old {
                        map.insert("name".to_owned(), Val::Str(new_name));
                    }
                }
            }
        }
        _ => {}
    }
}

fn rewrite_path(
    value: &mut Val,
    segments: &[&str],
    target: &kctl_openapi::Gvk,
    candidates: &[NameCandidate],
) {
    let Some((first, rest)) = segments.split_first() else {
        rewrite_leaf(value, target, candidates);
        return;
    };
    match value {
        Val::Map(map) => {
            if let Some(child) = map.get_mut(*first) {
                rewrite_path(child, rest, target, candidates);
            }
        }
        Val::Array(items) => {
            for item in items {
                rewrite_path(item, segments, target, candidates);
            }
        }
        _ => {}
    }
}

/// Rewrites cross-resource name references after prefixes, suffixes and hashes.
pub(crate) fn fix_name_references(resources: &mut [Resource], registry: &SchemaRegistry) {
    let candidates: Vec<NameCandidate> = resources
        .iter()
        .map(|resource| NameCandidate {
            current: resource.current_id(),
            ids: resource.all_ids(),
        })
        .collect();
    for resource in resources.iter_mut() {
        let current = resource.current_id();
        let gvk_ref = GvkRef::new(&current.group, &current.version, &current.kind);
        let specs: Vec<(String, kctl_openapi::Gvk)> = registry
            .name_refs(gvk_ref)
            .map(|spec| (spec.field_path.clone(), spec.target.clone()))
            .collect();
        for (field_path, target) in specs {
            let segments: Vec<&str> = field_path
                .split('.')
                .map(|segment| segment.split_once('[').map_or(segment, |(base, _)| base))
                .filter(|segment| !segment.is_empty())
                .collect();
            if segments.is_empty() {
                continue;
            }
            rewrite_path(&mut resource.val, &segments, &target, &candidates);
        }
    }
}

const ORDER_FIRST: [&str; 22] = [
    "Namespace",
    "ResourceQuota",
    "StorageClass",
    "CustomResourceDefinition",
    "ServiceAccount",
    "PodSecurityPolicy",
    "Role",
    "ClusterRole",
    "RoleBinding",
    "ClusterRoleBinding",
    "ConfigMap",
    "Secret",
    "Endpoints",
    "Service",
    "LimitRange",
    "PriorityClass",
    "PersistentVolume",
    "PersistentVolumeClaim",
    "Deployment",
    "StatefulSet",
    "CronJob",
    "PodDisruptionBudget",
];

const ORDER_LAST: [&str; 2] = [
    "MutatingWebhookConfiguration",
    "ValidatingWebhookConfiguration",
];

fn kind_order(kind: &str) -> i32 {
    if let Some(index) = ORDER_FIRST.iter().position(|candidate| *candidate == kind) {
        return -(ORDER_FIRST.len() as i32) + index as i32;
    }
    if let Some(index) = ORDER_LAST.iter().position(|candidate| *candidate == kind) {
        return 1 + index as i32;
    }
    0
}

fn legacy_gvk_sort_string(id: &ResId) -> String {
    let group = if id.group.is_empty() { "~G" } else { &id.group };
    let version = if id.version.is_empty() {
        "~V"
    } else {
        &id.version
    };
    let kind = if id.kind.is_empty() { "~K" } else { &id.kind };
    format!("{group}_{version}_{kind}")
}

fn legacy_res_id_sort_string(id: &ResId) -> String {
    let gvk_string = format!(
        "{}.{}.{}",
        if id.kind.is_empty() {
            "[noKind]"
        } else {
            &id.kind
        },
        if id.version.is_empty() {
            "[noVer]"
        } else {
            &id.version
        },
        if id.group.is_empty() {
            "[noGrp]"
        } else {
            &id.group
        }
    );
    let namespace = if id.namespace.is_empty() {
        "~X"
    } else {
        &id.namespace
    };
    let name = if id.name.is_empty() { "~N" } else { &id.name };
    format!("{gvk_string}|{namespace}|{name}")
}

fn legacy_less(left: &ResId, right: &ResId) -> bool {
    let left_gvk = (&left.group, &left.version, &left.kind);
    let right_gvk = (&right.group, &right.version, &right.kind);
    if left_gvk != right_gvk {
        let left_order = kind_order(&left.kind);
        let right_order = kind_order(&right.kind);
        if left_order != right_order {
            return left_order < right_order;
        }
        return legacy_gvk_sort_string(left) < legacy_gvk_sort_string(right);
    }
    legacy_res_id_sort_string(left) < legacy_res_id_sort_string(right)
}

/// Applies Kustomize's legacy deterministic resource ordering.
pub(crate) fn legacy_sort(resources: &mut [Resource]) {
    resources.sort_by(|left, right| {
        let left_id = left.current_id();
        let right_id = right.current_id();
        if legacy_less(&left_id, &right_id) {
            std::cmp::Ordering::Less
        } else if legacy_less(&right_id, &left_id) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });
}
