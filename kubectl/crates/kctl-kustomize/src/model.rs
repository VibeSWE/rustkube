//! Kustomization configuration model, resource identity tracking, and selectors.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::val::{Val, get_string_map, parse_api_version, scalar_to_string};

/// Fully qualified resource identity tracked across transformers.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ResId {
    pub(crate) group: String,
    pub(crate) version: String,
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) namespace: String,
}

impl ResId {
    pub(crate) fn from_val(value: &Val) -> Self {
        let api_version = value.get_str("apiVersion").unwrap_or("");
        let (group, version) = parse_api_version(api_version);
        let kind = value.get_str("kind").unwrap_or("").to_owned();
        let metadata = value.get("metadata");
        let name = metadata
            .and_then(|meta| meta.get_str("name"))
            .unwrap_or("")
            .to_owned();
        let namespace = metadata
            .and_then(|meta| meta.get_str("namespace"))
            .unwrap_or("")
            .to_owned();
        Self {
            group,
            version,
            kind,
            name,
            namespace,
        }
    }

    pub(crate) fn gvk_matches(&self, spec: &SelectorSpec) -> bool {
        if let Some(group) = &spec.group {
            if &self.group != group {
                return false;
            }
        }
        if let Some(version) = &spec.version {
            if &self.version != version {
                return false;
            }
        }
        if let Some(kind) = &spec.kind {
            if &self.kind != kind {
                return false;
            }
        }
        true
    }

    pub(crate) fn selected_by(&self, spec: &SelectorSpec) -> bool {
        self.gvk_matches(spec)
            && spec.name.as_ref().is_none_or(|name| name == &self.name)
            && spec
                .namespace
                .as_ref()
                .is_none_or(|namespace| namespace == &self.namespace)
    }
}

/// Resource tracked through the Kustomize pipeline.
#[derive(Clone, Debug)]
pub(crate) struct Resource {
    pub(crate) val: Val,
    pub(crate) original: ResId,
    pub(crate) previous: Vec<ResId>,
    pub(crate) generated: bool,
    pub(crate) disable_hash: bool,
}

impl Resource {
    pub(crate) fn from_val(val: Val) -> Result<Self, KustomizeError> {
        if val.as_map().is_none() {
            return Err(err_cold(
                KustomizeErrorKind::InvalidResource,
                "resource document root must be a mapping",
            ));
        }
        if val.get_str("kind").is_none() || val.get_str("apiVersion").is_none() {
            return Err(err_cold(
                KustomizeErrorKind::InvalidResource,
                "resource document must define apiVersion and kind",
            ));
        }
        let original = ResId::from_val(&val);
        Ok(Self {
            val,
            original,
            previous: Vec::new(),
            generated: false,
            disable_hash: false,
        })
    }

    pub(crate) fn current_id(&self) -> ResId {
        ResId::from_val(&self.val)
    }

    pub(crate) fn record_previous_id(&mut self) {
        let id = self.current_id();
        if !self.previous.contains(&id) {
            self.previous.push(id);
        }
    }

    pub(crate) fn all_ids(&self) -> Vec<ResId> {
        let mut ids = vec![self.current_id(), self.original.clone()];
        ids.extend(self.previous.iter().cloned());
        ids
    }

    pub(crate) fn matches_selector(&self, selector: &SelectorSpec) -> bool {
        let current = self.current_id();
        if current.selected_by(selector) {
            return true;
        }
        if selector.name.is_none() {
            // GVK-only selectors also match renamed resources by original GVK.
            if self.original.gvk_matches(selector) {
                return true;
            }
        }
        self.previous.iter().any(|id| id.selected_by(selector))
    }

    pub(crate) fn matches_name(&self, name: &str) -> bool {
        self.all_ids().iter().any(|id| id.name == name)
    }

    /// Reads `metadata.labels` as string pairs.
    pub(crate) fn labels(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(metadata) = self.val.get("metadata") {
            merge_map_field(metadata, "labels", &mut out);
        }
        out
    }

    /// Reads `metadata.annotations` as string pairs.
    pub(crate) fn annotations(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(metadata) = self.val.get("metadata") {
            merge_map_field(metadata, "annotations", &mut out);
        }
        out
    }

    pub(crate) fn metadata_name(&self) -> String {
        self.val
            .get("metadata")
            .and_then(|meta| meta.get_str("name"))
            .unwrap_or("")
            .to_owned()
    }

    pub(crate) fn metadata_namespace(&self) -> String {
        self.val
            .get("metadata")
            .and_then(|meta| meta.get_str("namespace"))
            .unwrap_or("")
            .to_owned()
    }

    pub(crate) fn kind(&self) -> String {
        self.val.get_str("kind").unwrap_or("").to_owned()
    }

    pub(crate) fn api_version(&self) -> String {
        self.val.get_str("apiVersion").unwrap_or("").to_owned()
    }
}

fn merge_map_field(value: &Val, key: &str, out: &mut BTreeMap<String, String>) {
    let mut extra = get_string_map(value, key);
    out.append(&mut extra);
}

/// Label transformer entry (`labels:` list item).
#[derive(Clone, Debug, Default)]
pub(crate) struct LabelSpec {
    pub(crate) pairs: BTreeMap<String, String>,
    pub(crate) include_selectors: bool,
    pub(crate) include_templates: bool,
}

/// Generator name-suffix hash behavior.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Behavior {
    Create,
    Merge,
    Replace,
}

/// Generator options (global or per-entry).
#[derive(Clone, Debug, Default)]
pub(crate) struct GeneratorOptions {
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) annotations: BTreeMap<String, String>,
    pub(crate) disable_name_suffix_hash: bool,
    pub(crate) immutable: bool,
}

impl GeneratorOptions {
    fn merge_local(mut local: Self, global: &Self) -> Self {
        for (key, value) in &global.labels {
            local
                .labels
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        for (key, value) in &global.annotations {
            local
                .annotations
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        local.disable_name_suffix_hash |= global.disable_name_suffix_hash;
        local.immutable |= global.immutable;
        local
    }
}

/// ConfigMap/Secret generator entry.
#[derive(Clone, Debug)]
pub(crate) struct GeneratorSpec {
    pub(crate) name: String,
    pub(crate) namespace: Option<String>,
    pub(crate) behavior: Behavior,
    pub(crate) literals: Vec<String>,
    pub(crate) envs: Vec<String>,
    pub(crate) files: Vec<String>,
    pub(crate) secret_type: Option<String>,
    pub(crate) options: GeneratorOptions,
}

/// Replica transformer entry.
#[derive(Clone, Debug)]
pub(crate) struct ReplicaSpec {
    pub(crate) name: String,
    pub(crate) count: i64,
}

/// Image transformer entry.
#[derive(Clone, Debug, Default)]
pub(crate) struct ImageSpec {
    pub(crate) name: String,
    pub(crate) new_name: String,
    pub(crate) new_tag: String,
    pub(crate) digest: String,
    pub(crate) tag_suffix: String,
}

/// Resource selector (patches, legacy JSON6902, replacements).
#[derive(Clone, Debug, Default)]
pub(crate) struct SelectorSpec {
    pub(crate) group: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) namespace: Option<String>,
    pub(crate) label_selector: Option<String>,
    pub(crate) annotation_selector: Option<String>,
}

impl SelectorSpec {
    pub(crate) fn is_empty(&self) -> bool {
        self.group.is_none()
            && self.version.is_none()
            && self.kind.is_none()
            && self.name.is_none()
            && self.namespace.is_none()
            && self.label_selector.is_none()
            && self.annotation_selector.is_none()
    }
}

/// Modern `patches:` list entry.
#[derive(Clone, Debug)]
pub(crate) struct PatchSpec {
    pub(crate) path: Option<String>,
    pub(crate) patch: Option<String>,
    pub(crate) target: Option<SelectorSpec>,
    pub(crate) allow_name_change: bool,
    pub(crate) allow_kind_change: bool,
}

/// Legacy `patchesJson6902:` entry.
#[derive(Clone, Debug)]
pub(crate) struct LegacyJsonPatch {
    pub(crate) path: Option<String>,
    pub(crate) patch: Option<String>,
    pub(crate) target: SelectorSpec,
}

/// Replacement field options.
#[derive(Clone, Debug, Default)]
pub(crate) struct FieldOptions {
    pub(crate) delimiter: Option<String>,
    pub(crate) index: i64,
    pub(crate) create: bool,
}

/// Replacement source selector.
#[derive(Clone, Debug, Default)]
pub(crate) struct SourceSelector {
    pub(crate) selector: SelectorSpec,
    pub(crate) field_path: String,
    pub(crate) options: FieldOptions,
}

/// Replacement target selector.
#[derive(Clone, Debug, Default)]
pub(crate) struct TargetSelector {
    pub(crate) select: SelectorSpec,
    pub(crate) reject: Vec<SelectorSpec>,
    pub(crate) field_paths: Vec<String>,
    pub(crate) options: FieldOptions,
}

/// One `replacements:` entry.
#[derive(Clone, Debug)]
pub(crate) struct ReplacementSpec {
    pub(crate) source: SourceSelector,
    pub(crate) targets: Vec<TargetSelector>,
}

/// Parsed kustomization file.
#[derive(Clone, Debug, Default)]
pub(crate) struct Kustomization {
    pub(crate) kind: String,
    pub(crate) resources: Vec<String>,
    pub(crate) bases: Vec<String>,
    pub(crate) components: Vec<String>,
    pub(crate) namespace: Option<String>,
    pub(crate) name_prefix: String,
    pub(crate) name_suffix: String,
    pub(crate) common_labels: BTreeMap<String, String>,
    pub(crate) labels: Vec<LabelSpec>,
    pub(crate) common_annotations: BTreeMap<String, String>,
    pub(crate) config_map_generator: Vec<GeneratorSpec>,
    pub(crate) secret_generator: Vec<GeneratorSpec>,
    pub(crate) replicas: Vec<ReplicaSpec>,
    pub(crate) images: Vec<ImageSpec>,
    pub(crate) patches: Vec<PatchSpec>,
    pub(crate) patches_strategic_merge: Vec<String>,
    pub(crate) patches_json6902: Vec<LegacyJsonPatch>,
    pub(crate) replacements: Vec<ReplacementSpec>,
}

fn required_map<'a>(
    value: &'a Val,
    what: &str,
) -> Result<&'a BTreeMap<String, Val>, KustomizeError> {
    value.as_map().ok_or_else(|| {
        err_cold(
            KustomizeErrorKind::InvalidKustomization,
            format!("{what} must be a mapping"),
        )
    })
}

fn list_of_maps<'a>(value: &'a Val, key: &str) -> Result<Vec<&'a Val>, KustomizeError> {
    let Some(field) = value.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = field.as_array() else {
        return Err(err_cold(
            KustomizeErrorKind::InvalidKustomization,
            format!("kustomization field `{key}` must be a list"),
        ));
    };
    for item in items {
        if item.as_map().is_none() {
            return Err(err_cold(
                KustomizeErrorKind::InvalidKustomization,
                format!("entries of `{key}` must be mappings"),
            ));
        }
    }
    Ok(items.iter().collect())
}

fn opt_string(value: &Val, key: &str) -> Option<String> {
    value.get(key).and_then(scalar_to_string)
}

fn parse_generator_options(value: Option<&Val>) -> GeneratorOptions {
    let Some(value) = value else {
        return GeneratorOptions::default();
    };
    GeneratorOptions {
        labels: get_string_map(value, "labels"),
        annotations: get_string_map(value, "annotations"),
        disable_name_suffix_hash: value.get_bool("disableNameSuffixHash").unwrap_or(false),
        immutable: value.get_bool("immutable").unwrap_or(false),
    }
}

fn parse_generator(
    entry: &Val,
    global: &GeneratorOptions,
    secret: bool,
) -> Result<GeneratorSpec, KustomizeError> {
    let name = opt_string(entry, "name").unwrap_or_default();
    if name.is_empty() {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            "generator must define a name",
        ));
    }
    let behavior = match opt_string(entry, "behavior").unwrap_or_default().as_str() {
        "" | "create" => Behavior::Create,
        "merge" => Behavior::Merge,
        "replace" => Behavior::Replace,
        other => {
            return Err(err_cold(
                KustomizeErrorKind::Generator,
                format!("unsupported generator behavior `{other}`"),
            ));
        }
    };
    let mut envs = entry.get_str_list("envs");
    if let Some(single) = opt_string(entry, "env") {
        if !single.is_empty() {
            envs.push(single);
        }
    }
    let local = parse_generator_options(entry.get("options"));
    Ok(GeneratorSpec {
        name,
        namespace: opt_string(entry, "namespace").filter(|value| !value.is_empty()),
        behavior,
        literals: entry.get_str_list("literals"),
        envs,
        files: entry.get_str_list("files"),
        secret_type: if secret {
            opt_string(entry, "type").filter(|value| !value.is_empty())
        } else {
            None
        },
        options: GeneratorOptions::merge_local(local, global),
    })
}

fn parse_label_spec(entry: &Val) -> LabelSpec {
    LabelSpec {
        pairs: get_string_map(entry, "pairs"),
        include_selectors: entry.get_bool("includeSelectors").unwrap_or(false),
        include_templates: entry.get_bool("includeTemplates").unwrap_or(false),
    }
}

fn parse_selector(value: Option<&Val>) -> Result<SelectorSpec, KustomizeError> {
    let Some(value) = value else {
        return Ok(SelectorSpec::default());
    };
    required_map(value, "selector")?;
    Ok(SelectorSpec {
        group: opt_string(value, "group"),
        version: opt_string(value, "version"),
        kind: opt_string(value, "kind"),
        name: opt_string(value, "name"),
        namespace: opt_string(value, "namespace"),
        label_selector: opt_string(value, "labelSelector").filter(|v| !v.is_empty()),
        annotation_selector: opt_string(value, "annotationSelector").filter(|v| !v.is_empty()),
    })
}

fn parse_patch_target(value: &Val, key: &str) -> Result<Option<SelectorSpec>, KustomizeError> {
    match value.get(key) {
        Some(target) if !matches!(target, Val::Null) => Ok(Some(parse_selector(Some(target))?)),
        _ => Ok(None),
    }
}

fn parse_field_options(value: Option<&Val>) -> FieldOptions {
    let Some(value) = value else {
        return FieldOptions::default();
    };
    if value.as_map().is_none() {
        return FieldOptions::default();
    }
    FieldOptions {
        delimiter: opt_string(value, "delimiter").filter(|v| !v.is_empty()),
        index: value.get_i64("index").unwrap_or(0),
        create: value.get_bool("create").unwrap_or(false),
    }
}

fn parse_replacement(entry: &Val) -> Result<ReplacementSpec, KustomizeError> {
    let source_val = entry.get("source").ok_or_else(|| {
        err_cold(
            KustomizeErrorKind::Replacement,
            "replacement must specify a source",
        )
    })?;
    required_map(source_val, "replacement source")?;
    let source = SourceSelector {
        selector: parse_selector(Some(source_val))?,
        field_path: opt_string(source_val, "fieldPath").unwrap_or_default(),
        options: parse_field_options(source_val.get("options")),
    };
    let targets_val = entry.get("targets").ok_or_else(|| {
        err_cold(
            KustomizeErrorKind::Replacement,
            "replacement must specify targets",
        )
    })?;
    let Some(target_items) = targets_val.as_array() else {
        return Err(err_cold(
            KustomizeErrorKind::Replacement,
            "replacement targets must be a list",
        ));
    };
    let mut targets = Vec::with_capacity(target_items.len());
    for item in target_items {
        required_map(item, "replacement target")?;
        let select_val = item.get("select").ok_or_else(|| {
            err_cold(
                KustomizeErrorKind::Replacement,
                "replacement target must specify select",
            )
        })?;
        let mut reject = Vec::new();
        if let Some(reject_items) = item.get("reject").and_then(Val::as_array) {
            for reject_item in reject_items {
                reject.push(parse_selector(Some(reject_item))?);
            }
        }
        targets.push(TargetSelector {
            select: parse_selector(Some(select_val))?,
            reject,
            field_paths: item.get_str_list("fieldPaths"),
            options: parse_field_options(item.get("options")),
        });
    }
    Ok(ReplacementSpec { source, targets })
}

/// Parses a kustomization YAML document value.
///
/// # Errors
/// Returns [`KustomizeErrorKind::InvalidKustomization`] or generator/selector errors.
pub(crate) fn parse_kustomization(root: &Val) -> Result<Kustomization, KustomizeError> {
    required_map(root, "kustomization")?;
    let global_options = parse_generator_options(root.get("generatorOptions"));
    let mut config_map_generator = Vec::new();
    for entry in list_of_maps(root, "configMapGenerator")? {
        config_map_generator.push(parse_generator(entry, &global_options, false)?);
    }
    let mut secret_generator = Vec::new();
    for entry in list_of_maps(root, "secretGenerator")? {
        secret_generator.push(parse_generator(entry, &global_options, true)?);
    }
    let mut labels = Vec::new();
    for entry in list_of_maps(root, "labels")? {
        labels.push(parse_label_spec(entry));
    }
    let mut replicas = Vec::new();
    for entry in list_of_maps(root, "replicas")? {
        let name = opt_string(entry, "name").unwrap_or_default();
        let count = entry.get_i64("count").unwrap_or(0);
        replicas.push(ReplicaSpec { name, count });
    }
    let mut images = Vec::new();
    for entry in list_of_maps(root, "images")? {
        images.push(ImageSpec {
            name: opt_string(entry, "name").unwrap_or_default(),
            new_name: opt_string(entry, "newName").unwrap_or_default(),
            new_tag: opt_string(entry, "newTag").unwrap_or_default(),
            digest: opt_string(entry, "digest").unwrap_or_default(),
            tag_suffix: opt_string(entry, "tagSuffix").unwrap_or_default(),
        });
    }
    let mut patches = Vec::new();
    for entry in list_of_maps(root, "patches")? {
        let options = entry.get("options").and_then(Val::as_map);
        let flag = |key: &str| -> bool {
            options
                .and_then(|map| map.get(key))
                .and_then(Val::as_bool)
                .unwrap_or(false)
        };
        patches.push(PatchSpec {
            path: opt_string(entry, "path").filter(|v| !v.is_empty()),
            patch: opt_string(entry, "patch"),
            target: parse_patch_target(entry, "target")?,
            allow_name_change: flag("allowNameChange"),
            allow_kind_change: flag("allowKindChange"),
        });
    }
    let mut patches_json6902 = Vec::new();
    for entry in list_of_maps(root, "patchesJson6902")? {
        let target = parse_selector(entry.get("target"))?;
        patches_json6902.push(LegacyJsonPatch {
            path: opt_string(entry, "path").filter(|v| !v.is_empty()),
            patch: opt_string(entry, "patch"),
            target,
        });
    }
    let mut replacements = Vec::new();
    for entry in list_of_maps(root, "replacements")? {
        replacements.push(parse_replacement(entry)?);
    }

    Ok(Kustomization {
        kind: opt_string(root, "kind").unwrap_or_default(),
        resources: root.get_str_list("resources"),
        bases: root.get_str_list("bases"),
        components: root.get_str_list("components"),
        namespace: opt_string(root, "namespace").filter(|v| !v.is_empty()),
        name_prefix: opt_string(root, "namePrefix")
            .or_else(|| opt_string(root, "nameprefix"))
            .unwrap_or_default(),
        name_suffix: opt_string(root, "nameSuffix")
            .or_else(|| opt_string(root, "namesuffix"))
            .unwrap_or_default(),
        common_labels: get_string_map(root, "commonLabels"),
        labels,
        common_annotations: get_string_map(root, "commonAnnotations"),
        config_map_generator,
        secret_generator,
        replicas,
        images,
        patches,
        patches_strategic_merge: root.get_str_list("patchesStrategicMerge"),
        patches_json6902,
        replacements,
    })
}
