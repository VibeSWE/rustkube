//! ConfigMap and Secret generators with upstream merge/replace behavior.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::hash::base64_encode;
use crate::loader::Loader;
use crate::model::{Behavior, GeneratorSpec, Resource};
use crate::val::Val;

fn parse_literal(source: &str) -> Result<(String, String), KustomizeError> {
    if source.starts_with('=') {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("invalid literal source `{source}`, expected key=value"),
        ));
    }
    let Some((key, value)) = source.split_once('=') else {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("invalid literal source `{source}`, expected key=value"),
        ));
    };
    if key.is_empty() {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("invalid literal source `{source}`, expected key=value"),
        ));
    }
    Ok((key.to_owned(), remove_quotes(value).to_owned()))
}

fn remove_quotes(value: &str) -> &str {
    let bytes = value.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return value;
    };
    if bytes.len() >= 2 && first == last && (first == b'"' || first == b'\'') {
        value.get(1..value.len().saturating_sub(1)).unwrap_or(value)
    } else {
        value
    }
}

fn add_pair(
    pairs: &mut BTreeMap<String, String>,
    name: &str,
    key: String,
    value: String,
) -> Result<(), KustomizeError> {
    if key.is_empty() {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("generator `{name}` produced an empty key"),
        ));
    }
    if pairs.contains_key(&key) {
        return Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("generator `{name}` repeats key `{key}`"),
        ));
    }
    pairs.insert(key, value);
    Ok(())
}

fn parse_env_file(
    loader: &Loader,
    base_dir: &Path,
    generator_name: &str,
    raw_path: &str,
    pairs: &mut BTreeMap<String, String>,
) -> Result<(), KustomizeError> {
    let path = loader.resolve(base_dir, raw_path)?;
    let text = fs::read_to_string(&path).map_err(|error| {
        err_cold(
            KustomizeErrorKind::Generator,
            format!("cannot read env file {}: {error}", path.display()),
        )
    })?;
    for (line_index, raw_line) in text.lines().enumerate() {
        let mut line = raw_line;
        if line_index == 0 {
            line = line.trim_start_matches('\u{feff}');
        }
        line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((key, value)) => (key.trim(), value),
            None => (line.trim(), ""),
        };
        add_pair(pairs, generator_name, key.to_owned(), value.to_owned())?;
    }
    Ok(())
}

fn parse_file_source(source: &str) -> Result<(String, String), KustomizeError> {
    match source.matches('=').count() {
        0 => {
            let base = Path::new(source)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if base.is_empty() {
                return Err(err_cold(
                    KustomizeErrorKind::Generator,
                    format!("invalid file source `{source}`"),
                ));
            }
            Ok((base.to_owned(), source.to_owned()))
        }
        1 => {
            let Some((key, path)) = source.split_once('=') else {
                return Err(err_cold(
                    KustomizeErrorKind::Generator,
                    format!("invalid file source `{source}`"),
                ));
            };
            if key.is_empty() || path.is_empty() {
                return Err(err_cold(
                    KustomizeErrorKind::Generator,
                    format!("invalid file source `{source}`"),
                ));
            }
            Ok((key.to_owned(), path.to_owned()))
        }
        _ => Err(err_cold(
            KustomizeErrorKind::Generator,
            format!("source `{source}` key name or file path contains '='"),
        )),
    }
}

fn load_pairs(
    loader: &Loader,
    base_dir: &Path,
    spec: &GeneratorSpec,
) -> Result<BTreeMap<String, String>, KustomizeError> {
    let mut pairs = BTreeMap::new();
    for env_path in &spec.envs {
        parse_env_file(loader, base_dir, &spec.name, env_path, &mut pairs)?;
    }
    for literal in &spec.literals {
        let (key, value) = parse_literal(literal)?;
        add_pair(&mut pairs, &spec.name, key, value)?;
    }
    for file_source in &spec.files {
        let (key, path_text) = parse_file_source(file_source)?;
        let path = loader.resolve(base_dir, &path_text)?;
        let bytes = fs::read(&path).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Generator,
                format!("cannot read file {}: {error}", path.display()),
            )
        })?;
        let content = String::from_utf8(bytes).map_err(|error| {
            err_cold(
                KustomizeErrorKind::Generator,
                format!("file {} is not valid UTF-8: {error}", path.display()),
            )
        })?;
        add_pair(&mut pairs, &spec.name, key, content)?;
    }
    Ok(pairs)
}

fn build_generated_value(spec: &GeneratorSpec, kind: &str, data: &BTreeMap<String, String>) -> Val {
    let mut metadata = BTreeMap::new();
    metadata.insert("name".to_owned(), Val::Str(spec.name.clone()));
    if let Some(namespace) = &spec.namespace {
        metadata.insert("namespace".to_owned(), Val::Str(namespace.clone()));
    }
    if !spec.options.labels.is_empty() {
        metadata.insert(
            "labels".to_owned(),
            Val::Map(
                spec.options
                    .labels
                    .iter()
                    .map(|(key, value)| (key.clone(), Val::Str(value.clone())))
                    .collect(),
            ),
        );
    }
    if !spec.options.annotations.is_empty() {
        metadata.insert(
            "annotations".to_owned(),
            Val::Map(
                spec.options
                    .annotations
                    .iter()
                    .map(|(key, value)| (key.clone(), Val::Str(value.clone())))
                    .collect(),
            ),
        );
    }
    let mut root = BTreeMap::new();
    root.insert("apiVersion".to_owned(), Val::Str("v1".to_owned()));
    root.insert("kind".to_owned(), Val::Str(kind.to_owned()));
    root.insert("metadata".to_owned(), Val::Map(metadata));
    root.insert(
        "data".to_owned(),
        Val::Map(
            data.iter()
                .map(|(key, value)| (key.clone(), Val::Str(value.clone())))
                .collect(),
        ),
    );
    if kind == "Secret" {
        let secret_type = spec
            .secret_type
            .clone()
            .unwrap_or_else(|| "Opaque".to_owned());
        root.insert("type".to_owned(), Val::Str(secret_type));
    }
    if spec.options.immutable {
        root.insert("immutable".to_owned(), Val::Bool(true));
    }
    Val::Map(root)
}

fn read_data_map(resource: &Resource) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Val::Map(data)) = resource.val.get("data") {
        for (key, value) in data {
            let text = match value {
                Val::Str(text) => text.clone(),
                Val::Int(number) => number.to_string(),
                Val::Bool(flag) => flag.to_string(),
                _ => String::new(),
            };
            out.insert(key.clone(), text);
        }
    }
    out
}

fn set_metadata_map(value: &mut Val, field: &str, entries: &BTreeMap<String, String>) {
    let Some(metadata) = value.as_map_mut().and_then(|map| map.get_mut("metadata")) else {
        return;
    };
    let Some(object) = metadata.as_map_mut() else {
        return;
    };
    if entries.is_empty() {
        object.remove(field);
    } else {
        object.insert(
            field.to_owned(),
            Val::Map(
                entries
                    .iter()
                    .map(|(key, value)| (key.clone(), Val::Str(value.clone())))
                    .collect(),
            ),
        );
    }
}

fn merge_resources(
    mut new_resource: Resource,
    old_resource: &Resource,
    behavior: Behavior,
) -> Resource {
    let old_labels = old_resource.labels();
    let old_annotations = old_resource.annotations();
    let new_labels = new_resource.labels();
    let new_annotations = new_resource.annotations();
    let mut labels = old_labels;
    for (key, value) in new_labels {
        labels.insert(key, value);
    }
    let mut annotations = old_annotations;
    for (key, value) in new_annotations {
        annotations.insert(key, value);
    }
    set_metadata_map(&mut new_resource.val, "labels", &labels);
    set_metadata_map(&mut new_resource.val, "annotations", &annotations);
    let old_name = old_resource.metadata_name();
    let old_namespace = old_resource.metadata_namespace();
    if let Some(metadata) = new_resource
        .val
        .as_map_mut()
        .and_then(|map| map.get_mut("metadata"))
        .and_then(Val::as_map_mut)
    {
        metadata.insert("name".to_owned(), Val::Str(old_name));
        if old_namespace.is_empty() {
            metadata.remove("namespace");
        } else {
            metadata.insert("namespace".to_owned(), Val::Str(old_namespace));
        }
    }
    if behavior == Behavior::Merge {
        let old_data = read_data_map(old_resource);
        let mut merged = old_data;
        for (key, value) in read_data_map(&new_resource) {
            merged.insert(key, value);
        }
        if let Some(root) = new_resource.val.as_map_mut() {
            root.insert(
                "data".to_owned(),
                Val::Map(
                    merged
                        .into_iter()
                        .map(|(key, value)| (key, Val::Str(value)))
                        .collect(),
                ),
            );
        }
    }
    new_resource.previous.clone_from(&old_resource.previous);
    new_resource.original = old_resource.original.clone();
    new_resource
}

fn same_generator_target(old: &Resource, kind: &str, name: &str, namespace: &str) -> bool {
    old.all_ids().iter().any(|id| {
        id.kind == kind
            && id.group.is_empty()
            && (id.version == "v1" || id.version.is_empty())
            && id.name == name
            && effective_namespace(&id.namespace) == effective_namespace(namespace)
    })
}

fn effective_namespace(ns: &str) -> &str {
    if ns.is_empty() || ns == "default" {
        "default"
    } else {
        ns
    }
}

fn absorb_generator(
    resources: &mut Vec<Resource>,
    spec: &GeneratorSpec,
    kind: &str,
    pairs: BTreeMap<String, String>,
) -> Result<(), KustomizeError> {
    let data = if kind == "Secret" {
        pairs
            .into_iter()
            .map(|(key, value)| (key, base64_encode(value.as_bytes())))
            .collect()
    } else {
        pairs
    };
    let mut generated = Resource::from_val(build_generated_value(spec, kind, &data))?;
    generated.generated = true;
    generated.disable_hash = spec.options.disable_name_suffix_hash;
    let namespace = spec.namespace.clone().unwrap_or_default();
    let matching: Vec<usize> = resources
        .iter()
        .enumerate()
        .filter(|(_, resource)| same_generator_target(resource, kind, &spec.name, &namespace))
        .map(|(index, _)| index)
        .collect();
    if matching.len() > 1 {
        return Err(err_cold(
            KustomizeErrorKind::NameConflict,
            format!("multiple resources match generator `{}`", spec.name),
        ));
    }
    if let Some(&index) = matching.first() {
        if spec.behavior == Behavior::Create {
            return Err(err_cold(
                KustomizeErrorKind::NameConflict,
                format!(
                    "generator `{}` conflicts with an existing resource",
                    spec.name
                ),
            ));
        }
        if let Some(old) = resources.get(index) {
            generated = merge_resources(generated, old, spec.behavior);
        }
        if let Some(slot) = resources.get_mut(index) {
            *slot = generated;
        }
    } else {
        if spec.behavior != Behavior::Create {
            return Err(err_cold(
                KustomizeErrorKind::Generator,
                format!(
                    "generator `{}` cannot {} a missing resource",
                    spec.name,
                    if spec.behavior == Behavior::Merge {
                        "merge"
                    } else {
                        "replace"
                    }
                ),
            ));
        }
        resources.push(generated);
    }
    Ok(())
}

/// Runs all ConfigMap generators then Secret generators for one kustomization.
pub(crate) fn run_generators(
    loader: &Loader,
    base_dir: &Path,
    kustomization: &crate::model::Kustomization,
    resources: &mut Vec<Resource>,
) -> Result<(), KustomizeError> {
    for spec in &kustomization.config_map_generator {
        let pairs = load_pairs(loader, base_dir, spec)?;
        absorb_generator(resources, spec, "ConfigMap", pairs)?;
    }
    for spec in &kustomization.secret_generator {
        let pairs = load_pairs(loader, base_dir, spec)?;
        absorb_generator(resources, spec, "Secret", pairs)?;
    }
    Ok(())
}
