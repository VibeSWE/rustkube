//! `kctl edit` command: edit a live object as canonical YAML in an external editor.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kctl_client::PatchType;
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_dyndoc::{DynDoc, NodeId};

use crate::util::{
    J, doc_yaml, get_json_with_subresource, j_doc, node_j, object_namespace, parse_yaml_doc,
    patch_object_with_options, singular, stamp_last_applied, usage_error, write_line, write_text,
};

/// Arguments for `edit`.
#[derive(Clone, Debug, Default)]
pub struct EditArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional editor argv override (takes precedence over `$KUBE_EDITOR` and `$EDITOR`).
    pub editor: Option<Vec<String>>,
    /// Optional subresource segment (`status`, `scale`, ...).
    pub subresource: Option<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` on the edited object.
    pub save_config: bool,
}

struct TempFile {
    path: PathBuf,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Err(_error) = fs::remove_file(&self.path) {}
    }
}

fn unique_temp_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let pid = std::process::id();
    std::env::temp_dir().join(format!("kctl-edit-{pid}-{nanos}.yaml"))
}

fn split_editor_string(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_owned).collect()
}

fn resolve_editor(args: &EditArgs) -> Result<Vec<String>, CmdError> {
    if let Some(custom) = &args.editor {
        let parts: Vec<String> = if custom.len() == 1 {
            custom
                .first()
                .map(|value| split_editor_string(value))
                .unwrap_or_default()
        } else {
            custom.clone()
        };
        if !parts.is_empty() {
            return Ok(parts);
        }
    }
    for name in ["KUBE_EDITOR", "EDITOR"] {
        if let Ok(value) = std::env::var(name) {
            let parts = split_editor_string(&value);
            if !parts.is_empty() {
                return Ok(parts);
            }
        }
    }
    Err(usage_error(
        "no editor configured; set KUBE_EDITOR, EDITOR, or pass an editor command",
    ))
}

fn invoke_editor(parts: &[String], path: &Path) -> Result<(), CmdError> {
    let Some(program) = parts.first() else {
        return Err(usage_error("editor command is empty"));
    };
    let status = Command::new(program)
        .args(parts.iter().skip(1))
        .arg(path)
        .status()
        .map_err(|error| usage_error(format!("failed to run editor `{program}`: {error}")))?;
    if !status.success() {
        return Err(usage_error(format!(
            "editor `{program}` exited with status {status}"
        )));
    }
    Ok(())
}

fn merge_patch_between(old: &DynDoc, old_id: NodeId, new: &DynDoc, new_id: NodeId) -> Option<J> {
    if old.node_eq(old_id, new, new_id) {
        return None;
    }
    let (Some(old_entries), Some(new_entries)) = (old.object(old_id), new.object(new_id)) else {
        return Some(node_j(new, new_id));
    };
    let mut old_map: BTreeMap<String, NodeId> = BTreeMap::new();
    for entry in old_entries {
        old_map.insert(old.entry_key(entry).to_owned(), entry.val);
    }
    let mut new_map: BTreeMap<String, NodeId> = BTreeMap::new();
    for entry in new_entries {
        new_map.insert(new.entry_key(entry).to_owned(), entry.val);
    }
    let mut keys: Vec<String> = old_map.keys().chain(new_map.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    let mut pairs: Vec<(String, J)> = Vec::new();
    for key in keys {
        match (old_map.get(&key), new_map.get(&key)) {
            (Some(&old_child), Some(&new_child)) => {
                if let Some(diff) = merge_patch_between(old, old_child, new, new_child) {
                    pairs.push((key, diff));
                }
            }
            (Some(_), None) => pairs.push((key, J::Null)),
            (None, Some(&new_child)) => pairs.push((key, node_j(new, new_child))),
            (None, None) => {}
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(J::Object(pairs))
    }
}

/// Executes `edit` by editing the canonical YAML of a live object in an external editor.
///
/// Unchanged edits print `Edit cancelled, no changes made.` and return `Ok(())`. Changes are
/// checked with a unified diff and submitted as a JSON merge patch.
///
/// # Errors
/// Returns a command error for argument, API, editor, YAML decode, transform, or output failures.
pub async fn run_edit(
    ctx: &CommandContext,
    args: &EditArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.resource.is_empty() || args.name.is_empty() {
        return Err(usage_error("edit requires a resource type and object name"));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    let gvr = resource.gvr();
    let subresource = args.subresource.as_deref().map(str::trim);
    let live =
        get_json_with_subresource(client, &gvr, namespace.as_deref(), &args.name, subresource)
            .await?;
    let original_yaml = doc_yaml(&live)?;
    let temp = TempFile {
        path: unique_temp_path(),
    };
    fs::write(&temp.path, original_yaml.as_bytes())
        .map_err(|error| usage_error(format!("failed to write temporary file: {error}")))?;
    let editor = resolve_editor(args)?;
    invoke_editor(&editor, &temp.path)?;
    let edited_text = fs::read_to_string(&temp.path)
        .map_err(|error| usage_error(format!("failed to read temporary file: {error}")))?;
    let mut edited_doc = parse_yaml_doc(&edited_text)?;
    if args.save_config {
        edited_doc = stamp_last_applied(&edited_doc, true)?;
    }
    let edited_yaml = doc_yaml(&edited_doc)?;
    if edited_yaml == original_yaml {
        return write_line(out, "Edit cancelled, no changes made.");
    }
    let diff = kctl_cmd_core::diff::unified_diff(&original_yaml, &edited_yaml);
    if !diff.is_empty() {
        write_text(out, &diff)?;
    }
    let Some(patch_value) = merge_patch_between(&live, live.root(), &edited_doc, edited_doc.root())
    else {
        return write_line(out, "Edit cancelled, no changes made.");
    };
    let patch = j_doc(&patch_value)?;
    patch_object_with_options(
        client,
        &gvr,
        namespace.as_deref(),
        &args.name,
        &patch,
        PatchType::Merge,
        None,
        subresource,
        Some("kubectl-edit"),
    )
    .await?;
    drop(temp);
    write_line(
        out,
        &format!("{}/{} edited", singular(&resource), args.name),
    )
}
