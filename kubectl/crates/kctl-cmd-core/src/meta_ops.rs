//! `kctl label` and `kctl annotate` commands implemented via JSON merge patch.

use std::path::PathBuf;

use kctl_client::{GetOptions, KubeClient, ListOptions, PatchOptions, PatchType};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_patch::apply_merge_patch;
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, collect_all_source_docs_async, doc_annotation, doc_kind,
    doc_labels, doc_name, doc_namespace, doc_to_json_bytes, namespace_for, qualified_singular_name,
    require_doc_name, resolve_doc_resource, resolve_doc_resource_async, set_annotation,
    singular_name, write_status_line,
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
    /// Manifest file, directory, or `-` for stdin (`-f`).
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename` (`-R`).
    pub filename_recursive: bool,
    /// Mutate loaded files locally without contacting the API server (`--local`).
    pub local: bool,
    /// Update every object matching the resource type (`--all`).
    pub all: bool,
    /// List and update matching objects across all namespaces (`--all-namespaces`).
    pub all_namespaces: bool,
}

/// Alias for [`MetaArgs`] used by `label`.
pub type LabelArgs = MetaArgs;
/// Alias for [`MetaArgs`] used by `annotate`.
pub type AnnotateArgs = MetaArgs;

struct MetaTarget {
    resource: ApiResource,
    namespace: Option<String>,
    name: String,
}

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

fn build_meta_patch(
    map_field: &str,
    updates: &[(String, Option<String>)],
    args: &MetaArgs,
) -> Result<DynDoc, CmdError> {
    let mut patch_doc = build_patch_doc(map_field, updates)?;
    if args.record {
        if let Some(command) = args
            .record_command
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            patch_doc = set_annotation(&patch_doc, CHANGE_CAUSE_ANNOTATION, command)?;
        }
    }
    Ok(patch_doc)
}

fn has_file_sources(args: &MetaArgs) -> bool {
    args.filename.is_some() || !args.extra_filenames.is_empty()
}

async fn run_meta_op(
    ctx: &CommandContext,
    args: &MetaArgs,
    map_field: &str,
    verb: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    let updates = parse_updates(&args.updates)?;
    let patch_doc = build_meta_patch(map_field, &updates, args)?;
    if args.local {
        return run_meta_local(
            ctx,
            args,
            map_field,
            verb,
            &updates,
            &patch_doc,
            output_format.as_ref(),
            out,
        )
        .await;
    }
    let client = ctx.require_client()?;
    let (targets, mut errors) = collect_meta_targets(ctx, args).await?;
    let body = doc_to_json_bytes(&patch_doc)?;
    let field_manager = if map_field == "labels" {
        "kubectl-label"
    } else {
        "kubectl-annotate"
    };
    for target in &targets {
        if let Err(error) = apply_meta_target(
            client,
            target,
            args,
            map_field,
            verb,
            field_manager,
            &updates,
            &patch_doc,
            &body,
            output_format.as_ref(),
            out,
        )
        .await
        {
            errors.push(error);
        }
    }
    if let Some(error) = CmdError::aggregate(errors) {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_meta_local(
    ctx: &CommandContext,
    args: &MetaArgs,
    map_field: &str,
    verb: &str,
    updates: &[(String, Option<String>)],
    patch_doc: &DynDoc,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if args.dry_run == DryRunMode::Server {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "cannot specify --local and --dry-run=server - did you mean --dry-run=client?",
        ));
    }
    if !args.resource.is_empty() || !args.names.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "can only use local files by -f rsrc.yaml or --filename=rsrc.json when --local=true is set",
        ));
    }
    if !has_file_sources(args) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "one or more files must be specified as -f rsrc.yaml or --filename=rsrc.json",
        ));
    }
    let docs = collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )
    .await?;
    let mut errors: Vec<CmdError> = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(CmdErrorKind::Plain, "Object 'Kind' is missing"));
            continue;
        }
        if !args.overwrite {
            if let Err(error) = check_doc_conflicts(&doc, map_field, updates) {
                errors.push(error);
                continue;
            }
        }
        let mutated = match apply_merge_patch(&doc, patch_doc) {
            Ok(mutated) => mutated,
            Err(error) => {
                errors.push(CmdError::from(error));
                continue;
            }
        };
        let (resource_name, display_name) = local_doc_identity(ctx, &doc);
        if let Some(format) = output_format {
            render_doc_output(&mutated, &resource_name, format.clone(), out)?;
            continue;
        }
        let name = crate::manifest::doc_name(&mutated).unwrap_or("");
        let line = format!(
            "{display_name}/{name} {verb}{}",
            args.dry_run.status_suffix()
        );
        write_status_line(out, &line)?;
    }
    if let Some(error) = CmdError::aggregate(errors) {
        return Err(error);
    }
    Ok(())
}

fn local_doc_identity(ctx: &CommandContext, doc: &DynDoc) -> (String, String) {
    match resolve_doc_resource(ctx, doc) {
        Ok(resource) => (
            qualified_singular_name(&resource),
            singular_name(&resource).to_owned(),
        ),
        Err(_error) => {
            let lower = doc_kind(doc).unwrap_or("resource").to_ascii_lowercase();
            (lower.clone(), lower)
        }
    }
}

async fn collect_meta_targets(
    ctx: &CommandContext,
    args: &MetaArgs,
) -> Result<(Vec<MetaTarget>, Vec<CmdError>), CmdError> {
    if has_file_sources(args) {
        return Ok(collect_meta_file_targets(ctx, args).await);
    }
    if args.resource.is_empty() || (!args.all && args.names.is_empty()) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "meta command requires a resource type and at least one name",
        ));
    }
    if args.all && !args.names.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "cannot set --all and specify resource names",
        ));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = if resource.is_namespaced() {
        Some(ctx.effective_namespace(args.namespace.as_deref()))
    } else {
        None
    };
    if args.all {
        let list_namespace = if resource.is_namespaced() && !args.all_namespaces {
            namespace.as_deref()
        } else {
            None
        };
        let client = ctx.require_client()?;
        let docs = client
            .list_all_pages(&resource.gvr(), list_namespace, &ListOptions::default())
            .await?;
        let mut targets = Vec::with_capacity(docs.len());
        for doc in &docs {
            let Some(name) = doc_name(doc) else {
                continue;
            };
            let item_namespace = if resource.is_namespaced() {
                doc_namespace(doc)
                    .map(str::to_owned)
                    .or_else(|| list_namespace.map(str::to_owned))
                    .or_else(|| namespace.clone())
            } else {
                None
            };
            targets.push(MetaTarget {
                resource: resource.clone(),
                namespace: item_namespace,
                name: name.to_owned(),
            });
        }
        return Ok((targets, Vec::new()));
    }
    Ok((
        args.names
            .iter()
            .map(|name| MetaTarget {
                resource: resource.clone(),
                namespace: namespace.clone(),
                name: name.clone(),
            })
            .collect(),
        Vec::new(),
    ))
}

async fn collect_meta_file_targets(
    ctx: &CommandContext,
    args: &MetaArgs,
) -> (Vec<MetaTarget>, Vec<CmdError>) {
    let docs = match collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )
    .await
    {
        Ok(docs) => docs,
        Err(error) => return (Vec::new(), vec![error]),
    };
    let mut targets = Vec::with_capacity(docs.len());
    let mut errors = Vec::new();
    for doc in &docs {
        if doc_kind(doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(CmdErrorKind::Plain, "Object 'Kind' is missing"));
            continue;
        }
        let resource = match resolve_doc_resource_async(ctx, doc).await {
            Ok(resource) => resource,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let name = match require_doc_name(doc) {
            Ok(name) => name,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        targets.push(MetaTarget {
            resource,
            namespace,
            name,
        });
    }
    (targets, errors)
}

#[allow(clippy::too_many_arguments)]
async fn apply_meta_target(
    client: &KubeClient,
    target: &MetaTarget,
    args: &MetaArgs,
    map_field: &str,
    verb: &str,
    field_manager: &str,
    updates: &[(String, Option<String>)],
    patch_doc: &DynDoc,
    body: &[u8],
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let resource = &target.resource;
    let namespace = target.namespace.as_deref();
    let name = target.name.as_str();
    if !args.overwrite {
        check_conflicts(client, resource, namespace, name, map_field, updates).await?;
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
            .patch(&resource.gvr(), namespace, name, body, &options)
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
            .get(&resource.gvr(), namespace, name, &options)
            .await?;
        let live = response.json_doc()?;
        rendered_doc = Some(apply_merge_patch(&live, patch_doc)?);
    }
    if let Some(format) = output_format.cloned() {
        if let Some(doc) = rendered_doc {
            render_doc_output(&doc, &qualified_singular_name(resource), format, out)?;
        }
        return Ok(());
    }
    let line = format!(
        "{}/{name} {verb}{}",
        singular_name(resource),
        args.dry_run.status_suffix()
    );
    write_status_line(out, &line)
}

fn check_doc_conflicts(
    doc: &DynDoc,
    map_field: &str,
    updates: &[(String, Option<String>)],
) -> Result<(), CmdError> {
    for (key, value) in updates {
        let Some(new_value) = value else {
            continue;
        };
        let existing = if map_field == "labels" {
            doc_labels(doc, key)
        } else {
            doc_annotation(doc, key)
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
    check_doc_conflicts(&live, map_field, updates)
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
