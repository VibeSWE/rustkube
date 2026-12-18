//! `kctl diff` command with canonical YAML comparison and pure-Rust unified diffs.

use std::collections::BTreeSet;
use std::path::PathBuf;

use kctl_client::{GetOptions, KubeClient, ListOptions, PatchOptions, PatchType};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_patch::LAST_APPLIED_ANNOTATION;
use kctl_wire::MIME_JSON;

use crate::apply::resolve_prune_targets;
use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, diff_found_error, err_cold};
use crate::manifest::{
    collect_source_docs_async, doc_annotation, doc_name, doc_namespace, doc_to_json_string,
    doc_to_yaml_string, namespace_for, require_doc_name, resolve_doc_resource_async,
    set_metadata_string,
};
use crate::mutate::{manifest_matches_selector, parse_label_selector};

/// Arguments for the `diff` command.
#[derive(Clone, Debug, Default)]
pub struct DiffArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Kustomize directory to build and diff (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Namespace override for namespaced resources.
    pub namespace: Option<String>,
    /// Label selector expression filtering manifests and prune candidates (`-l`).
    pub selector: Option<String>,
    /// Prune live objects carrying the last-applied annotation but absent from the input.
    pub prune: bool,
    /// Explicit prune allowlist entries (`--prune-allowlist`).
    pub prune_allowlist: Vec<String>,
    /// Use server-side apply for the dry-run merged object (`--server-side`).
    pub server_side: bool,
    /// Force field ownership conflicts during server-side apply dry-run (`--force-conflicts`).
    pub force_conflicts: bool,
    /// Field manager name for server-side apply dry-run (`--field-manager`).
    pub field_manager: Option<String>,
}

const OMIT_METADATA_FIELDS: &[&str] = &[
    "resourceVersion",
    "uid",
    "generation",
    "creationTimestamp",
    "managedFields",
    "selfLink",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
];
const OMIT_ANNOTATIONS: &[&str] = &[LAST_APPLIED_ANNOTATION];

struct DiffTarget {
    resource: ApiResource,
    namespace: Option<String>,
    name: String,
    desired: DynDoc,
}

/// Executes `diff` and writes unified diff hunks to `out`.
///
/// Returns `Ok(())` when no differences exist. When differences are present, writes all hunks
/// and returns an error whose [`CmdError::exit_code`] is `1` and kind is
/// [`CmdErrorKind::DiffFound`]. Command and API errors use exit code `2`.
///
/// # Errors
/// Returns a command error for argument, manifest, API, decode, or I/O failures, and the
/// exit-code-1 diff marker when differences are found.
pub async fn run_diff(
    ctx: &CommandContext,
    args: &DiffArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    match run_diff_inner(ctx, args, out).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == CmdErrorKind::DiffFound => Err(error),
        Err(error) => Err(error.with_exit_code(2)),
    }
}

#[allow(clippy::too_many_lines)]
async fn run_diff_inner(
    ctx: &CommandContext,
    args: &DiffArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let docs = collect_source_docs_async(
        args.filename.as_deref(),
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )
    .await?;
    let selector = args
        .selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requirements = match selector {
        Some(raw) => Some(parse_label_selector(raw)?),
        None => None,
    };
    let mut targets = Vec::with_capacity(docs.len());
    for doc in docs {
        if let Some(requirements) = requirements.as_deref() {
            if !manifest_matches_selector(&doc, requirements) {
                continue;
            }
        }
        let resource = resolve_doc_resource_async(ctx, &doc).await?;
        let name = require_doc_name(&doc)?;
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(&doc),
        );
        let mut desired = doc;
        if let Some(ns) = namespace.as_deref() {
            if doc_namespace(&desired) != Some(ns) {
                desired = set_metadata_string(&desired, "namespace", ns)?;
            }
        }
        targets.push(DiffTarget {
            resource,
            namespace,
            name,
            desired,
        });
    }
    let mut output = String::new();
    let mut had_diff = false;
    for target in &targets {
        let gvr = target.resource.gvr();
        let live = fetch_live(client, &gvr, target.namespace.as_deref(), &target.name).await?;
        let live_yaml = match live.as_ref() {
            Some(live_doc) => {
                let sanitized = sanitize_live_doc(live_doc)?;
                doc_to_yaml_string(&sanitized)?
            }
            None => String::new(),
        };
        let desired_yaml = match dry_run_merged(
            client,
            &gvr,
            target.namespace.as_deref(),
            &target.name,
            &target.desired,
            args,
        )
        .await?
        {
            Some(merged) => {
                let sanitized = sanitize_live_doc(&merged)?;
                doc_to_yaml_string(&sanitized)?
            }
            None => doc_to_yaml_string(&target.desired)?,
        };
        if live_yaml != desired_yaml {
            had_diff = true;
            output.push_str(&unified_diff(&live_yaml, &desired_yaml));
        }
    }
    if args.prune {
        append_pruned_diffs(ctx, client, &targets, args, &mut output, &mut had_diff).await?;
    }
    if had_diff {
        out.write_all(output.as_bytes()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write diff: {error}"))
        })?;
        return Err(diff_found_error());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_pruned_diffs(
    ctx: &CommandContext,
    client: &KubeClient,
    targets: &[DiffTarget],
    args: &DiffArgs,
    output: &mut String,
    had_diff: &mut bool,
) -> Result<(), CmdError> {
    if targets.is_empty() {
        return Ok(());
    }
    let applied: BTreeSet<(String, String, Option<String>, String)> = targets
        .iter()
        .map(|target| {
            (
                target.resource.group.clone(),
                target.resource.kind.clone(),
                target.namespace.clone(),
                target.name.clone(),
            )
        })
        .collect();
    let touched_namespaces: BTreeSet<String> = targets
        .iter()
        .filter_map(|target| target.namespace.clone())
        .filter(|namespace| !namespace.is_empty())
        .collect();
    let selector = args
        .selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    for resource in resolve_prune_targets(ctx, &args.prune_allowlist).await? {
        let scopes: Vec<Option<String>> = if resource.is_namespaced() {
            touched_namespaces.iter().cloned().map(Some).collect()
        } else {
            vec![None]
        };
        for namespace in scopes {
            let list_options = ListOptions {
                label_selector: selector.map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                ..ListOptions::default()
            };
            let docs = match client
                .list_all_pages(&resource.gvr(), namespace.as_deref(), &list_options)
                .await
            {
                Ok(docs) => docs,
                Err(error)
                    if matches!(
                        error.kind(),
                        kctl_client::ClientErrorKind::NotFound
                            | kctl_client::ClientErrorKind::MethodNotAllowed
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(CmdError::from(error)),
            };
            for doc in docs {
                if doc_annotation(&doc, LAST_APPLIED_ANNOTATION).is_none() {
                    continue;
                }
                let Some(name) = doc_name(&doc) else {
                    continue;
                };
                let key = (
                    resource.group.clone(),
                    resource.kind.clone(),
                    namespace.clone(),
                    name.to_owned(),
                );
                if applied.contains(&key) {
                    continue;
                }
                let sanitized = sanitize_live_doc(&doc)?;
                let live_yaml = doc_to_yaml_string(&sanitized)?;
                if live_yaml.is_empty() {
                    continue;
                }
                *had_diff = true;
                output.push_str(&unified_diff(&live_yaml, ""));
            }
        }
    }
    Ok(())
}

async fn dry_run_merged(
    client: &KubeClient,
    gvr: &kctl_client::Gvr,
    namespace: Option<&str>,
    name: &str,
    desired: &DynDoc,
    args: &DiffArgs,
) -> Result<Option<DynDoc>, CmdError> {
    let body = doc_to_json_string(desired)?;
    let field_manager = args
        .field_manager
        .clone()
        .unwrap_or_else(|| "kubectl-diff".to_owned());
    let options = PatchOptions {
        patch_type: PatchType::Apply,
        dry_run: Some("All".to_owned()),
        field_manager: Some(field_manager),
        force: true,
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    };
    let response = match client
        .patch(gvr, namespace, name, body.as_bytes(), &options)
        .await
    {
        Ok(response) => response,
        Err(error) if server_side_dry_run_unsupported(&error) => return Ok(None),
        Err(error) => return Err(CmdError::from(error)),
    };
    match response.json_doc() {
        Ok(doc)
            if doc
                .object(doc.root())
                .is_some_and(|entries| !entries.is_empty()) =>
        {
            Ok(Some(doc))
        }
        Ok(_) | Err(_) => Ok(None),
    }
}

fn server_side_dry_run_unsupported(error: &kctl_client::ClientError) -> bool {
    matches!(error.status_code(), Some(404 | 405 | 406 | 415 | 501))
        || matches!(
            error.kind(),
            kctl_client::ClientErrorKind::NotFound
                | kctl_client::ClientErrorKind::MethodNotAllowed
                | kctl_client::ClientErrorKind::NotAcceptable
        )
}

async fn fetch_live(
    client: &KubeClient,
    gvr: &kctl_client::Gvr,
    namespace: Option<&str>,
    name: &str,
) -> Result<Option<DynDoc>, CmdError> {
    let options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    match client.get(gvr, namespace, name, &options).await {
        Ok(response) => Ok(Some(response.json_doc()?)),
        Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => Ok(None),
        Err(error) => Err(CmdError::from(error)),
    }
}

fn sanitize_live_doc(doc: &DynDoc) -> Result<DynDoc, CmdError> {
    let root = doc.root();
    let Some(entries) = doc.object(root) else {
        return copy_root(doc);
    };
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut root_entries: Vec<(&str, NodeId)> = Vec::new();
        for entry in entries {
            let key = doc.entry_key(entry);
            match key {
                "status" => {}
                "metadata" => {
                    if let Some(meta_id) = copy_sanitized_metadata(doc, entry.val, &mut builder)? {
                        root_entries.push(("metadata", meta_id));
                    }
                }
                _ => {
                    let id = builder.copy_subtree(doc, entry.val);
                    root_entries.push((key, id));
                }
            }
        }
        let root_id = builder.push_object(&root_entries)?;
        builder.set_root(root_id);
    }
    Ok(out)
}

fn copy_sanitized_metadata(
    doc: &DynDoc,
    metadata_id: NodeId,
    builder: &mut kctl_dyndoc::DocBuilder<'_>,
) -> Result<Option<NodeId>, CmdError> {
    let Some(entries) = doc.object(metadata_id) else {
        return Ok(None);
    };
    let mut out_entries: Vec<(&str, NodeId)> = Vec::new();
    for entry in entries {
        let key = doc.entry_key(entry);
        if OMIT_METADATA_FIELDS.contains(&key) {
            continue;
        }
        match key {
            "annotations" => {
                if let Some(id) = copy_map_filtered(doc, entry.val, OMIT_ANNOTATIONS, builder)? {
                    out_entries.push(("annotations", id));
                }
            }
            "labels" => {
                if let Some(id) = copy_map_filtered(doc, entry.val, &[], builder)? {
                    out_entries.push(("labels", id));
                }
            }
            _ => {
                let id = builder.copy_subtree(doc, entry.val);
                out_entries.push((key, id));
            }
        }
    }
    if out_entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(builder.push_object(&out_entries)?))
}

fn copy_map_filtered(
    doc: &DynDoc,
    map_id: NodeId,
    omit: &[&str],
    builder: &mut kctl_dyndoc::DocBuilder<'_>,
) -> Result<Option<NodeId>, CmdError> {
    let Some(entries) = doc.object(map_id) else {
        return Ok(None);
    };
    let mut out_entries: Vec<(&str, NodeId)> = Vec::new();
    for entry in entries {
        let key = doc.entry_key(entry);
        if omit.contains(&key) {
            continue;
        }
        let id = builder.copy_subtree(doc, entry.val);
        out_entries.push((key, id));
    }
    if out_entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(builder.push_object(&out_entries)?))
}

fn copy_root(doc: &DynDoc) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    let id = {
        let mut builder = out.builder();
        let id = builder.copy_subtree(doc, doc.root());
        builder.set_root(id);
        id
    };
    let _ = id;
    Ok(out)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Edit {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

fn old_index(edit: Edit) -> Option<usize> {
    match edit {
        Edit::Equal(index, _) | Edit::Delete(index) => Some(index),
        Edit::Insert(_) => None,
    }
}

fn new_index(edit: Edit) -> Option<usize> {
    match edit {
        Edit::Equal(_, index) | Edit::Insert(index) => Some(index),
        Edit::Delete(_) => None,
    }
}

fn dp_get(dp: &[u32], cols: usize, row: usize, col: usize) -> u32 {
    row.checked_mul(cols)
        .and_then(|base| base.checked_add(col))
        .and_then(|index| dp.get(index).copied())
        .unwrap_or(0)
}

/// Produces a pure-Rust unified diff between two canonical YAML documents.
#[must_use]
pub fn unified_diff(old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let edits = compute_edits(&old_lines, &new_lines);
    let mut output = String::new();
    output.push_str("--- live\n+++ merged\n");
    let context = 3usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (index, edit) in edits.iter().enumerate() {
        if matches!(edit, Edit::Equal(_, _)) {
            continue;
        }
        let start = index.saturating_sub(context);
        let end = index
            .saturating_add(context)
            .saturating_add(1)
            .min(edits.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }
    for (start, end) in ranges {
        let old_len = edits
            .get(start..end)
            .unwrap_or(&[])
            .iter()
            .filter(|edit| old_index(**edit).is_some())
            .count();
        let new_len = edits
            .get(start..end)
            .unwrap_or(&[])
            .iter()
            .filter(|edit| new_index(**edit).is_some())
            .count();
        let old_before = edits
            .get(..start)
            .unwrap_or(&[])
            .iter()
            .filter(|edit| old_index(**edit).is_some())
            .count();
        let new_before = edits
            .get(..start)
            .unwrap_or(&[])
            .iter()
            .filter(|edit| new_index(**edit).is_some())
            .count();
        let old_start = if old_len == 0 {
            old_before
        } else {
            old_before + 1
        };
        let new_start = if new_len == 0 {
            new_before
        } else {
            new_before + 1
        };
        output.push_str("@@ -");
        output.push_str(&old_start.to_string());
        output.push(',');
        output.push_str(&old_len.to_string());
        output.push_str(" +");
        output.push_str(&new_start.to_string());
        output.push(',');
        output.push_str(&new_len.to_string());
        output.push_str(" @@\n");
        for edit in edits.get(start..end).unwrap_or(&[]) {
            match *edit {
                Edit::Equal(old_idx, new_idx) => {
                    let _ = new_idx;
                    if let Some(line) = old_lines.get(old_idx) {
                        output.push(' ');
                        output.push_str(line);
                        output.push('\n');
                    }
                }
                Edit::Delete(old_idx) => {
                    if let Some(line) = old_lines.get(old_idx) {
                        output.push('-');
                        output.push_str(line);
                        output.push('\n');
                    }
                }
                Edit::Insert(new_idx) => {
                    if let Some(line) = new_lines.get(new_idx) {
                        output.push('+');
                        output.push_str(line);
                        output.push('\n');
                    }
                }
            }
        }
    }
    output
}

fn compute_edits(old_lines: &[&str], new_lines: &[&str]) -> Vec<Edit> {
    let n = old_lines.len();
    let m = new_lines.len();
    let Some(cells) = (n + 1).checked_mul(m + 1) else {
        return fallback_edits(n, m);
    };
    if cells > 4_000_000 {
        return fallback_edits(n, m);
    }
    let cols = m + 1;
    let mut dp = vec![0u32; cells];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let value = if old_lines.get(i) == new_lines.get(j) {
                dp_get(&dp, cols, i + 1, j + 1).saturating_add(1)
            } else {
                dp_get(&dp, cols, i + 1, j).max(dp_get(&dp, cols, i, j + 1))
            };
            if let Some(slot) = dp.get_mut(i * cols + j) {
                *slot = value;
            }
        }
    }
    let mut edits = Vec::with_capacity(n + m);
    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if old_lines.get(i) == new_lines.get(j) {
            edits.push(Edit::Equal(i, j));
            i += 1;
            j += 1;
        } else if dp_get(&dp, cols, i + 1, j) >= dp_get(&dp, cols, i, j + 1) {
            edits.push(Edit::Delete(i));
            i += 1;
        } else {
            edits.push(Edit::Insert(j));
            j += 1;
        }
    }
    while i < n {
        edits.push(Edit::Delete(i));
        i += 1;
    }
    while j < m {
        edits.push(Edit::Insert(j));
        j += 1;
    }
    edits
}

fn fallback_edits(n: usize, m: usize) -> Vec<Edit> {
    let mut edits = Vec::with_capacity(n + m);
    for index in 0..n {
        edits.push(Edit::Delete(index));
    }
    for index in 0..m {
        edits.push(Edit::Insert(index));
    }
    edits
}
