//! `kctl label` and `kctl annotate` commands implemented via JSON merge patch.

use kctl_client::{GetOptions, KubeClient, PatchOptions, PatchType};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_patch::apply_merge_patch;
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, doc_annotation, doc_labels, doc_to_json_bytes,
    qualified_singular_name, set_annotation, singular_name, write_status_line,
};
use crate::output::{OutputFormat, render_doc_output};

/// Arguments shared by `label` and `annotate`.
#[derive(Clone, Debug, Default)]
pub struct MetaArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object names.
    pub names: Vec<String>,
    /// Key/value updates (`key=value`) and deletions (`key-`).
    pub updates: Vec<String>,
    /// Allow overwriting existing keys with different values.
    pub overwrite: bool,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Record the current command in the `kubernetes.io/change-cause` annotation (`--record`).
    pub record: bool,
    /// Full command string recorded when `record` is `true`.
    pub record_command: Option<String>,
}

/// Alias for [`MetaArgs`] used by `label`.
pub type LabelArgs = MetaArgs;
/// Alias for [`MetaArgs`] used by `annotate`.
pub type AnnotateArgs = MetaArgs;

fn parse_updates(updates: &[String]) -> Result<Vec<(String, Option<String>)>, CmdError> {
    let mut parsed = Vec::with_capacity(updates.len());
    for raw in updates {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if let Some((key, value)) = item.split_once('=') {
            if key.is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    format!("invalid update `{raw}`: empty key"),
                ));
            }
            parsed.push((key.to_owned(), Some(value.to_owned())));
            continue;
        }
        if let Some(key) = item.strip_suffix('-') {
            if !key.is_empty() {
                parsed.push((key.to_owned(), None));
                continue;
            }
        }
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("invalid update `{raw}`: expected key=value or key-"),
        ));
    }
    if parsed.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "at least one label/annotation update is required",
        ));
    }
    Ok(parsed)
}

fn build_patch_doc(
    map_field: &str,
    updates: &[(String, Option<String>)],
) -> Result<DynDoc, CmdError> {
    let mut patch = DynDoc::new_null();
    {
        let mut builder = patch.builder();
        let mut ids: Vec<(String, NodeId)> = Vec::with_capacity(updates.len());
        for (key, value) in updates {
            let id = match value {
                Some(text) => builder.push_str(text),
                None => builder.push_null(),
            };
            ids.push((key.clone(), id));
        }
        let refs: Vec<(&str, NodeId)> = ids.iter().map(|(key, id)| (key.as_str(), *id)).collect();
        let map_id = builder.push_object(&refs)?;
        let metadata = builder.push_object(&[(map_field, map_id)])?;
        let root = builder.push_object(&[("metadata", metadata)])?;
        builder.set_root(root);
    }
    Ok(patch)
}

async fn run_meta_op(
    ctx: &CommandContext,
    args: &MetaArgs,
    map_field: &str,
    verb: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    if args.resource.is_empty() || args.names.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "meta command requires a resource type and at least one name",
        ));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let updates = parse_updates(&args.updates)?;
    let mut patch_doc = build_patch_doc(map_field, &updates)?;
    if args.record {
        if let Some(command) = args
            .record_command
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            patch_doc = set_annotation(&patch_doc, CHANGE_CAUSE_ANNOTATION, command)?;
        }
    }
    let body = doc_to_json_bytes(&patch_doc)?;
    let namespace = if resource.is_namespaced() {
        Some(ctx.effective_namespace(args.namespace.as_deref()))
    } else {
        None
    };
    let resource_name = qualified_singular_name(&resource);
    let field_manager = if map_field == "labels" {
        "kubectl-label"
    } else {
        "kubectl-annotate"
    };
    for name in &args.names {
        if !args.overwrite {
            check_conflicts(
                client,
                &resource,
                namespace.as_deref(),
                name,
                map_field,
                &updates,
            )
            .await?;
        }
        let mut rendered_doc: Option<DynDoc> = None;
        if args.dry_run != DryRunMode::Client {
            let options = PatchOptions {
                patch_type: PatchType::Merge,
                dry_run: args.dry_run.api_value().map(str::to_owned),
                field_manager: Some(field_manager.to_owned()),
                accept: Some(MIME_JSON.to_owned()),
                ..PatchOptions::default()
            };
            let response = client
                .patch(&resource.gvr(), namespace.as_deref(), name, &body, &options)
                .await?;
            if output_format.is_some() {
                rendered_doc = Some(response.json_doc()?);
            }
        } else if output_format.is_some() {
            let options = GetOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..GetOptions::default()
            };
            let response = client
                .get(&resource.gvr(), namespace.as_deref(), name, &options)
                .await?;
            let live = response.json_doc()?;
            rendered_doc = Some(apply_merge_patch(&live, &patch_doc)?);
        }
        if let Some(format) = output_format.clone() {
            if let Some(doc) = rendered_doc {
                render_doc_output(&doc, &resource_name, format, out)?;
            }
            continue;
        }
        let line = format!(
            "{}/{name} {verb}{}",
            singular_name(&resource),
            args.dry_run.status_suffix()
        );
        write_status_line(out, &line)?;
    }
    Ok(())
}

async fn check_conflicts(
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    map_field: &str,
    updates: &[(String, Option<String>)],
) -> Result<(), CmdError> {
    let options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let response = client
        .get(&resource.gvr(), namespace, name, &options)
        .await?;
    let live = response.json_doc()?;
    for (key, value) in updates {
        let Some(new_value) = value else {
            continue;
        };
        let existing = if map_field == "labels" {
            doc_labels(&live, key)
        } else {
            doc_annotation(&live, key)
        };
        if let Some(current) = existing {
            if current != new_value {
                return Err(err_cold(
                    CmdErrorKind::Conflict,
                    format!("'{key}' already has a value ({current}), and --overwrite is false"),
                ));
            }
        }
    }
    Ok(())
}

/// Executes `label` and writes `<resource>/<name> labeled` per object.
///
/// # Errors
/// Returns a command error for argument, conflict, API, or I/O failures.
pub async fn run_label(
    ctx: &CommandContext,
    args: &MetaArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    run_meta_op(ctx, args, "labels", "labeled", out).await
}

/// Executes `annotate` and writes `<resource>/<name> annotated` per object.
///
/// # Errors
/// Returns a command error for argument, conflict, API, or I/O failures.
pub async fn run_annotate(
    ctx: &CommandContext,
    args: &MetaArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    run_meta_op(ctx, args, "annotations", "annotated", out).await
}
