//! `kctl edit` command: edit a live object as canonical YAML in an external editor.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kctl_client::{ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    collect_all_source_docs, doc_kind, namespace_for, require_doc_name, resolve_doc_resource_async,
};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_wire::MIME_JSON;

use crate::util::{
    J, array_nodes, doc_json_bytes, doc_name, doc_namespace, doc_yaml, get_json_with_subresource,
    j_doc, node_j, object_namespace, parse_yaml_doc, patch_object_with_options, singular,
    stamp_last_applied, usage_error, write_line, write_text,
};

/// Arguments for `edit`.
#[derive(Clone, Debug, Default)]
pub struct EditArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object name (empty to edit all matching objects as a `v1/List`).
    pub name: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional editor argv override (takes precedence over `$KUBE_EDITOR` and `$EDITOR`).
    pub editor: Option<Vec<String>>,
    /// Optional subresource segment (`status`, `scale`, ...).
    pub subresource: Option<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` on the edited object.
    pub save_config: bool,
    /// Write the temporary YAML with Windows CRLF line endings.
    pub windows_line_endings: bool,
    /// Print the JSON merge patch before applying it (`--output-patch`).
    pub output_patch: bool,
    /// Optional manifest file (`-f`/`--filename`) to edit.
    pub filename: Option<PathBuf>,
    /// Additional manifest files (`-f`/`--filename`) to edit.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames (`-R`/`--recursive`).
    pub filename_recursive: bool,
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

struct EditTarget {
    namespace: Option<String>,
    name: String,
    live: DynDoc,
}

fn normalize_edited_text(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "")
}

fn write_editor_yaml(path: &Path, text: &str, windows_line_endings: bool) -> Result<(), CmdError> {
    let content = if windows_line_endings {
        text.replace('\n', "\r\n")
    } else {
        text.to_owned()
    };
    fs::write(path, content.as_bytes())
        .map_err(|error| usage_error(format!("failed to write temporary file: {error}")))
}

fn build_list_doc(docs: &[&DynDoc]) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut items = Vec::with_capacity(docs.len());
        for doc in docs {
            items.push(builder.copy_subtree(doc, doc.root()));
        }
        let items_array = builder.push_array(&items);
        let metadata = builder.push_object(&[])?;
        let api = builder.push_str("v1");
        let kind = builder.push_str("List");
        let root = builder.push_object(&[
            ("apiVersion", api),
            ("items", items_array),
            ("kind", kind),
            ("metadata", metadata),
        ])?;
        builder.set_root(root);
    }
    Ok(out)
}

fn stamp_save_config_doc(doc: &DynDoc, as_list: bool) -> Result<DynDoc, CmdError> {
    if !as_list {
        return stamp_last_applied(doc, true);
    }
    let J::Object(mut pairs) = node_j(doc, doc.root()) else {
        return stamp_last_applied(doc, true);
    };
    for (key, value) in &mut pairs {
        if key.as_str() != "items" {
            continue;
        }
        let J::Array(items) = value else {
            continue;
        };
        let mut stamped = Vec::with_capacity(items.len());
        for item in items.drain(..) {
            let item_doc = j_doc(&item)?;
            let updated = stamp_last_applied(&item_doc, true)?;
            stamped.push(node_j(&updated, updated.root()));
        }
        *items = stamped;
    }
    j_doc(&J::Object(pairs))
}

fn write_patch_line(out: &mut impl std::io::Write, patch: &J) -> Result<(), CmdError> {
    let doc = j_doc(patch)?;
    let bytes = doc_json_bytes(&doc)?;
    let text = String::from_utf8_lossy(&bytes);
    write_line(out, &format!("Patch: {text}"))
}

fn item_name(doc: &DynDoc, item: NodeId) -> Option<&str> {
    let metadata = doc.get_field(item, "metadata")?;
    let name = doc.get_field(metadata, "name")?;
    doc.as_str(name)
}

#[allow(clippy::too_many_arguments)]
async fn edit_session(
    client: &kctl_client::KubeClient,
    resource: &ApiResource,
    targets: &[EditTarget],
    args: &EditArgs,
    force_list: bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let as_list = force_list || targets.len() != 1;
    let original_doc = if as_list {
        let docs: Vec<&DynDoc> = targets.iter().map(|target| &target.live).collect();
        Some(build_list_doc(&docs)?)
    } else {
        None
    };
    let original_yaml = match original_doc.as_ref() {
        Some(doc) => doc_yaml(doc)?,
        None => {
            let Some(first) = targets.first() else {
                return Err(usage_error("edit cancelled, no objects found"));
            };
            doc_yaml(&first.live)?
        }
    };
    let temp = TempFile {
        path: unique_temp_path(),
    };
    write_editor_yaml(&temp.path, &original_yaml, args.windows_line_endings)?;
    let editor = resolve_editor(args)?;
    invoke_editor(&editor, &temp.path)?;
    let raw = fs::read_to_string(&temp.path)
        .map_err(|error| usage_error(format!("failed to read temporary file: {error}")))?;
    let edited_text = normalize_edited_text(&raw);
    let mut edited_doc = parse_yaml_doc(&edited_text)?;
    if args.save_config {
        edited_doc = stamp_save_config_doc(&edited_doc, as_list)?;
    }
    let edited_yaml = doc_yaml(&edited_doc)?;
    if edited_yaml == original_yaml {
        return write_line(out, "Edit cancelled, no changes made.");
    }
    let diff = kctl_cmd_core::diff::unified_diff(&original_yaml, &edited_yaml);
    if !diff.is_empty() {
        write_text(out, &diff)?;
    }
    if !as_list {
        let Some(target) = targets.first() else {
            return Err(usage_error("edit cancelled, no objects found"));
        };
        let Some(patch_value) = merge_patch_between(
            &target.live,
            target.live.root(),
            &edited_doc,
            edited_doc.root(),
        ) else {
            return write_line(out, "Edit cancelled, no changes made.");
        };
        if args.output_patch {
            write_patch_line(out, &patch_value)?;
        }
        let patch = j_doc(&patch_value)?;
        patch_object_with_options(
            client,
            &resource.gvr(),
            target.namespace.as_deref(),
            &target.name,
            &patch,
            PatchType::Merge,
            None,
            args.subresource.as_deref().map(str::trim),
            Some("kubectl-edit"),
        )
        .await?;
        drop(temp);
        return write_line(
            out,
            &format!("{}/{} edited", singular(resource), target.name),
        );
    }
    let edited_items = edited_doc
        .get_field(edited_doc.root(), "items")
        .map(|items| array_nodes(&edited_doc, items))
        .unwrap_or_default();
    for item in edited_items {
        let name = item_name(&edited_doc, item).unwrap_or("").to_owned();
        let Some(target) = targets.iter().find(|target| target.name == name) else {
            return Err(usage_error(format!(
                "no original object found for \"{name}\""
            )));
        };
        let Some(patch_value) =
            merge_patch_between(&target.live, target.live.root(), &edited_doc, item)
        else {
            write_line(
                out,
                &format!("{}/{} skipped", singular(resource), target.name),
            )?;
            continue;
        };
        if args.output_patch {
            write_patch_line(out, &patch_value)?;
        }
        let patch = j_doc(&patch_value)?;
        patch_object_with_options(
            client,
            &resource.gvr(),
            target.namespace.as_deref(),
            &target.name,
            &patch,
            PatchType::Merge,
            None,
            args.subresource.as_deref().map(str::trim),
            Some("kubectl-edit"),
        )
        .await?;
        write_line(
            out,
            &format!("{}/{} edited", singular(resource), target.name),
        )?;
    }
    drop(temp);
    Ok(())
}

async fn edit_live_object(
    client: &kctl_client::KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    args: &EditArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let gvr = resource.gvr();
    let subresource = args.subresource.as_deref().map(str::trim);
    let live = get_json_with_subresource(client, &gvr, namespace, name, subresource).await?;
    let target = EditTarget {
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        live,
    };
    edit_session(client, resource, &[target], args, false, out).await
}

async fn edit_collection(
    client: &kctl_client::KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    args: &EditArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let options = ListOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let docs = client
        .list_all_pages(&resource.gvr(), namespace, &options)
        .await?;
    if docs.is_empty() {
        return Err(usage_error("edit cancelled, no objects found"));
    }
    let targets: Vec<EditTarget> = docs
        .into_iter()
        .map(|doc| {
            let name = doc_name(&doc).unwrap_or("").to_owned();
            let item_namespace = if resource.is_namespaced() {
                Some(
                    doc_namespace(&doc)
                        .map_or_else(|| namespace.unwrap_or_default().to_owned(), str::to_owned),
                )
            } else {
                None
            };
            EditTarget {
                namespace: item_namespace,
                name,
                live: doc,
            }
        })
        .collect();
    edit_session(client, resource, &targets, args, true, out).await
}

async fn run_edit_manifests(
    ctx: &CommandContext,
    args: &EditArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    for doc in &docs {
        if doc_kind(doc).is_none_or(|kind| kind.trim().is_empty()) {
            return Err(usage_error("Object 'Kind' is missing"));
        }
    }
    let mut targets = Vec::with_capacity(docs.len());
    for doc in &docs {
        let resource = resolve_doc_resource_async(ctx, doc).await?;
        let name = require_doc_name(doc)?;
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        targets.push((resource, namespace, name));
    }
    let client = ctx.require_client()?;
    for (resource, namespace, name) in targets {
        edit_live_object(client, &resource, namespace.as_deref(), &name, args, out).await?;
    }
    Ok(())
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
    let has_manifest = args.filename.is_some() || !args.extra_filenames.is_empty();
    if has_manifest {
        return run_edit_manifests(ctx, args, out).await;
    }
    let client = ctx.require_client()?;
    if args.resource.is_empty() {
        return Err(usage_error("edit requires a resource type"));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    if args.name.is_empty() {
        edit_collection(client, &resource, namespace.as_deref(), args, out).await
    } else {
        edit_live_object(
            client,
            &resource,
            namespace.as_deref(),
            &args.name,
            args,
            out,
        )
        .await
    }
}
