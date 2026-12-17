//! Kustomize `replacements:` field-path engine.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use crate::error::{KustomizeError, KustomizeErrorKind, err_cold};
use crate::model::{FieldOptions, ReplacementSpec};
use crate::patch::resource_matches_selector;
use crate::val::{Val, scalar_to_string};

#[derive(Clone, Debug)]
enum Segment {
    Field(String),
    Selector { key: String, expected: String },
    Index(usize),
}

fn split_segments(path: &str) -> Vec<Segment> {
    let mut raw_segments = Vec::new();
    let mut current = String::new();
    let mut bracket_depth = 0usize;
    for ch in path.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                current.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(ch);
            }
            '.' if bracket_depth == 0 => {
                if !current.is_empty() {
                    raw_segments.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        raw_segments.push(current);
    }
    raw_segments
        .into_iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(inner) = trimmed
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
            {
                if let Some((key, value)) = inner.split_once('=') {
                    let expected = value.trim().trim_matches('"').trim_matches('\'').to_owned();
                    return Some(Segment::Selector {
                        key: key.trim().to_owned(),
                        expected,
                    });
                }
                if let Ok(index) = inner.trim().parse::<usize>() {
                    return Some(Segment::Index(index));
                }
                return Some(Segment::Field(inner.trim().to_owned()));
            }
            Some(Segment::Field(trimmed.to_owned()))
        })
        .collect()
}

fn get_first<'a>(value: &'a Val, segments: &[Segment]) -> Option<&'a Val> {
    let Some(segment) = segments.first() else {
        return Some(value);
    };
    let rest = segments.get(1..).unwrap_or(&[]);
    match segment {
        Segment::Field(name) => match value {
            Val::Map(map) => map.get(name).and_then(|child| get_first(child, rest)),
            Val::Array(items) => {
                if let Ok(index) = name.parse::<usize>() {
                    items.get(index).and_then(|item| get_first(item, rest))
                } else {
                    items.iter().find_map(|item| get_first(item, segments))
                }
            }
            _ => None,
        },
        Segment::Index(index) => match value {
            Val::Array(items) => items.get(*index).and_then(|item| get_first(item, rest)),
            _ => None,
        },
        Segment::Selector { key, expected } => match value {
            Val::Array(items) => items.iter().find_map(|item| {
                let matches = item
                    .get(key)
                    .and_then(scalar_to_string)
                    .is_some_and(|actual| &actual == expected);
                if matches { get_first(item, rest) } else { None }
            }),
            _ => None,
        },
    }
}

fn value_string(value: &Val, context: &str) -> Result<String, KustomizeError> {
    scalar_to_string(value).ok_or_else(|| {
        err_cold(
            KustomizeErrorKind::Replacement,
            format!("{context} must be a scalar"),
        )
    })
}

fn assign_value(
    target: &mut Val,
    new_value: &Val,
    options: &FieldOptions,
) -> Result<(), KustomizeError> {
    if let Some(delimiter) = &options.delimiter {
        let target_string = value_string(target, "delimiter target")?;
        let replacement = value_string(new_value, "delimiter replacement value")?;
        let parts: Vec<&str> = target_string.split(delimiter.as_str()).collect();
        let joined = if options.index < 0 {
            let mut merged = String::new();
            merged.push_str(&replacement);
            merged.push_str(delimiter);
            merged.push_str(&target_string);
            merged
        } else if let Ok(index) = usize::try_from(options.index) {
            if index >= parts.len() {
                let mut merged = target_string;
                merged.push_str(delimiter);
                merged.push_str(&replacement);
                merged
            } else {
                let mut merged = String::new();
                for (part_index, part) in parts.iter().enumerate() {
                    if part_index > 0 {
                        merged.push_str(delimiter);
                    }
                    if part_index == index {
                        merged.push_str(&replacement);
                    } else {
                        merged.push_str(part);
                    }
                }
                merged
            }
        } else {
            target_string
        };
        *target = Val::Str(joined);
        return Ok(());
    }
    if let (Val::Str(slot), Val::Str(text)) = (&mut *target, new_value) {
        slot.clone_from(text);
        return Ok(());
    }
    if let Val::Str(text) = new_value {
        if matches!(target, Val::Int(_)) {
            if let Ok(parsed) = text.parse::<i64>() {
                *target = Val::Int(parsed);
            } else {
                *target = Val::Str(text.clone());
            }
            return Ok(());
        }
        if matches!(target, Val::Bool(_)) {
            if text == "true" {
                *target = Val::Bool(true);
            } else if text == "false" {
                *target = Val::Bool(false);
            } else {
                *target = Val::Str(text.clone());
            }
            return Ok(());
        }
    }
    *target = new_value.clone();
    Ok(())
}

fn set_all(
    value: &mut Val,
    segments: &[Segment],
    new_value: &Val,
    options: &FieldOptions,
) -> Result<usize, KustomizeError> {
    let Some(segment) = segments.first() else {
        assign_value(value, new_value, options)?;
        return Ok(1);
    };
    let rest = segments.get(1..).unwrap_or(&[]);
    match segment {
        Segment::Field(name) => match value {
            Val::Map(map) => {
                if let Some(child) = map.get_mut(name) {
                    return set_all(child, rest, new_value, options);
                }
                if !options.create {
                    return Err(err_cold(
                        KustomizeErrorKind::Replacement,
                        format!("unable to find field `{name}` in replacement target"),
                    ));
                }
                if rest.is_empty() {
                    map.insert(name.clone(), new_value.clone());
                    return Ok(1);
                }
                let mut child = Val::Map(BTreeMap::new());
                let count = set_all(&mut child, rest, new_value, options)?;
                map.insert(name.clone(), child);
                Ok(count)
            }
            Val::Array(items) => {
                if let Ok(index) = name.parse::<usize>() {
                    if let Some(item) = items.get_mut(index) {
                        return set_all(item, rest, new_value, options);
                    }
                    if options.create && index == items.len() {
                        let mut item = Val::Map(BTreeMap::new());
                        let count = set_all(&mut item, rest, new_value, options)?;
                        items.push(item);
                        return Ok(count);
                    }
                    return Err(err_cold(
                        KustomizeErrorKind::Replacement,
                        format!("array index `{name}` is out of bounds in replacement target"),
                    ));
                }
                let mut total = 0usize;
                for item in items.iter_mut() {
                    total += set_all(item, segments, new_value, options)?;
                }
                if total == 0 {
                    return Err(err_cold(
                        KustomizeErrorKind::Replacement,
                        format!("unable to find field `{name}` in replacement target"),
                    ));
                }
                Ok(total)
            }
            _ => Err(err_cold(
                KustomizeErrorKind::Replacement,
                format!("unable to traverse field `{name}` in replacement target"),
            )),
        },
        Segment::Index(index) => match value {
            Val::Array(items) => {
                let Some(item) = items.get_mut(*index) else {
                    return Err(err_cold(
                        KustomizeErrorKind::Replacement,
                        format!("array index {index} is out of bounds in replacement target"),
                    ));
                };
                set_all(item, rest, new_value, options)
            }
            _ => Err(err_cold(
                KustomizeErrorKind::Replacement,
                "array index applied to a non-array replacement target",
            )),
        },
        Segment::Selector { key, expected } => match value {
            Val::Array(items) => {
                let mut total = 0usize;
                for item in items.iter_mut() {
                    let matches = item
                        .get(key)
                        .and_then(scalar_to_string)
                        .is_some_and(|actual| &actual == expected);
                    if matches {
                        total += set_all(item, rest, new_value, options)?;
                    }
                }
                if total == 0 {
                    return Err(err_cold(
                        KustomizeErrorKind::Replacement,
                        format!(
                            "unable to find replacement target element with `{key}={expected}`"
                        ),
                    ));
                }
                Ok(total)
            }
            _ => Err(err_cold(
                KustomizeErrorKind::Replacement,
                "element selector applied to a non-array replacement target",
            )),
        },
    }
}

fn refine_source_value(value: &Val, options: &FieldOptions) -> Result<Val, KustomizeError> {
    let Some(delimiter) = &options.delimiter else {
        return Ok(value.clone());
    };
    let text = value_string(value, "delimiter source")?;
    let parts: Vec<&str> = text.split(delimiter.as_str()).collect();
    if options.index < 0 {
        return Err(err_cold(
            KustomizeErrorKind::Replacement,
            "negative delimiter index in replacement source",
        ));
    }
    let index = usize::try_from(options.index).unwrap_or(usize::MAX);
    let Some(part) = parts.get(index) else {
        return Err(err_cold(
            KustomizeErrorKind::Replacement,
            format!("replacement source delimiter index {index} is out of bounds"),
        ));
    };
    Ok(Val::Str((*part).to_owned()))
}

/// Applies all `replacements:` entries to the resource list.
pub(crate) fn apply_replacements(
    resources: &mut [Resource],
    replacements: &[ReplacementSpec],
) -> Result<(), KustomizeError> {
    for replacement in replacements {
        if replacement.source.selector.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::Replacement,
                "replacement source must specify a resource selector",
            ));
        }
        let mut source_matches = Vec::new();
        for (index, resource) in resources.iter().enumerate() {
            if resource_matches_selector(resource, &replacement.source.selector)? {
                source_matches.push(index);
            }
        }
        if source_matches.is_empty() {
            return Err(err_cold(
                KustomizeErrorKind::Replacement,
                "replacement source matched no resources",
            ));
        }
        if source_matches.len() > 1 {
            return Err(err_cold(
                KustomizeErrorKind::Replacement,
                "replacement source matched multiple resources",
            ));
        }
        let Some(&source_index) = source_matches.first() else {
            continue;
        };
        let Some(source_resource) = resources.get(source_index) else {
            continue;
        };
        let field_path = if replacement.source.field_path.is_empty() {
            "metadata.name".to_owned()
        } else {
            replacement.source.field_path.clone()
        };
        let segments = split_segments(&field_path);
        let raw_value = get_first(&source_resource.val, &segments).ok_or_else(|| {
            err_cold(
                KustomizeErrorKind::Replacement,
                format!("replacement source field `{field_path}` is missing"),
            )
        })?;
        if matches!(raw_value, Val::Null) {
            return Err(err_cold(
                KustomizeErrorKind::Replacement,
                format!("replacement source field `{field_path}` is null"),
            ));
        }
        let value = refine_source_value(raw_value, &replacement.source.options)?;
        for target in &replacement.targets {
            if target.select.is_empty() {
                return Err(err_cold(
                    KustomizeErrorKind::Replacement,
                    "replacement target must specify select",
                ));
            }
            let field_paths: Vec<String> = if target.field_paths.is_empty() {
                vec!["metadata.name".to_owned()]
            } else {
                target.field_paths.clone()
            };
            for resource in resources.iter_mut() {
                if !resource_matches_selector(resource, &target.select)? {
                    continue;
                }
                let mut rejected = false;
                for reject in &target.reject {
                    if reject.is_empty() {
                        continue;
                    }
                    if resource_matches_selector(resource, reject)? {
                        rejected = true;
                        break;
                    }
                }
                if rejected {
                    continue;
                }
                for path in &field_paths {
                    let segments = split_segments(path);
                    if segments.is_empty() {
                        continue;
                    }
                    let modified = set_all(&mut resource.val, &segments, &value, &target.options)?;
                    if modified == 0 {
                        return Err(err_cold(
                            KustomizeErrorKind::Replacement,
                            format!("unable to find field `{path}` in replacement target"),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

use crate::model::Resource;
