//! `kctl patch` command supporting strategic merge, JSON merge, and JSON patch bodies.

use std::fs;
use std::path::PathBuf;

use kctl_client::{GetOptions, KubeClient, PatchOptions, PatchType};
use kctl_dyndoc::{DynDoc, ParseLimits, parse_json};
use kctl_patch::{apply_json_patch, apply_merge_patch};
use kctl_wire::MIME_JSON;
use kctl_yaml::{YamlLimits, parse_yaml};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, collect_all_source_docs_async, doc_api_version, doc_kind,
    doc_name, doc_namespace, doc_to_json_bytes, doc_to_json_string, namespace_for,
    normalize_field_validation, qualified_singular_name, require_doc_name, resolve_doc_resource,
    resolve_doc_resource_async, set_annotation, split_api_version, strategic_merge_docs,
    strip_metadata_fields, write_status_line,
};
use crate::output::{OutputFormat, render_doc_output};

/// Patch serialization dialect requested by `--type`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum PatchKind {
    /// Kubernetes strategic merge patch (`strategic`).
    #[default]
    Strategic,
    /// RFC 7386 JSON merge patch (`merge`).
    Merge,
    /// RFC 6902 JSON patch (`json`).
    Json,
}

impl PatchKind {
    /// Parses a `--type` value.
    ///
    /// # Errors
    /// Returns a usage error for unknown patch kinds.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strategic" | "strategic-merge" | "strategic-merge-patch" => Ok(Self::Strategic),
            "merge" | "json-merge" | "merge-patch" => Ok(Self::Merge),
            "json" | "json-patch" => Ok(Self::Json),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid patch type `{other}`; expected strategic, merge, or json"),
            )),
        }
    }

    fn as_client_patch_type(self) -> PatchType {
        match self {
            Self::Strategic => PatchType::StrategicMerge,
            Self::Merge => PatchType::Merge,
            Self::Json => PatchType::Json,
        }
    }
}

/// Arguments for the `patch` command.
#[derive(Clone, Debug, Default)]
pub struct PatchArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Patch dialect.
    pub patch_type: PatchKind,
    /// Inline patch body (`-p`).
    pub patch: Option<String>,
    /// File containing the patch body (`--patch-file`).
    pub patch_file: Option<PathBuf>,
    /// Optional subresource name.
    pub subresource: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Server-side field validation mode (`--validate`).
    pub field_validation: Option<String>,
    /// Record the change cause annotation on object patches.
    pub record: bool,
    /// Explicit change cause recorded by `--record` (`--record-command`).
    pub record_command: Option<String>,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Manifest file, directory, or `-` for stdin (`-f`).
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename` (`-R`).
    pub filename_recursive: bool,
    /// Apply the patch to local file contents without contacting the API server (`--local`).
    pub local: bool,
}

fn load_patch_body(args: &PatchArgs) -> Result<DynDoc, CmdError> {
    let raw = if let Some(inline) = &args.patch {
        inline.clone()
    } else if let Some(path) = &args.patch_file {
        fs::read_to_string(path).map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("failed to read patch file {}: {error}", path.display()),
            )
        })?
    } else {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify -p/--patch or --patch-file",
        ));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "patch body must not be empty",
        ));
    }
    let doc = match parse_json(trimmed.as_bytes(), ParseLimits::default()) {
        Ok(doc) => doc,
        Err(json_error) => match parse_yaml(trimmed, YamlLimits::default()) {
            Ok(doc) => doc,
            Err(_) => {
                return Err(err_cold(
                    CmdErrorKind::Decode,
                    format!("invalid patch body: {json_error}"),
                ));
            }
        },
    };
    Ok(doc)
}

fn is_builtin_strategic_target(ctx: &CommandContext, doc: &DynDoc) -> bool {
    let Some(api_version) = doc_api_version(doc) else {
        return false;
    };
    let Some(kind) = doc_kind(doc) else {
        return false;
    };
    let (group, version) = split_api_version(api_version);
    ctx.schema()
        .gvks()
        .any(|gvk| gvk.group == group && gvk.version == version && gvk.kind == kind)
}

fn apply_patch_locally(
    ctx: &CommandContext,
    live: &DynDoc,
    patch_doc: &DynDoc,
    patch_type: PatchKind,
) -> Result<DynDoc, CmdError> {
    match patch_type {
        PatchKind::Merge => Ok(apply_merge_patch(live, patch_doc)?),
        PatchKind::Json => Ok(apply_json_patch(live, patch_doc)?),
        PatchKind::Strategic => {
            if !is_builtin_strategic_target(ctx, live) {
                let api_version = doc_api_version(live).unwrap_or("");
                let kind = doc_kind(live).unwrap_or("");
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    format!(
                        "strategic merge patch is not supported for {api_version} {kind} locally, try --type merge"
                    ),
                ));
            }
            Ok(strategic_merge_docs(live, patch_doc)?)
        }
    }
}

fn resource_name_for_local(ctx: &CommandContext, doc: &DynDoc) -> String {
    match resolve_doc_resource(ctx, doc) {
        Ok(resource) => qualified_singular_name(&resource),
        Err(_error) => doc_kind(doc).unwrap_or("resource").to_ascii_lowercase(),
    }
}

fn emit_patch_result(
    resource_name: &str,
    name: &str,
    args: &PatchArgs,
    output_format: Option<&OutputFormat>,
    doc: &DynDoc,
    changed: bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if let Some(format) = output_format {
        return render_doc_output(doc, resource_name, format.clone(), out);
    }
    let operation = if changed {
        "patched"
    } else {
        "patched (no change)"
    };
    let line = format!(
        "{resource_name}/{name} {operation}{}",
        args.dry_run.status_suffix()
    );
    write_status_line(out, &line)
}

fn patch_changed(live: &DynDoc, patched: &DynDoc) -> Result<bool, CmdError> {
    let live = strip_metadata_fields(live, &["resourceVersion"])?;
    let patched = strip_metadata_fields(patched, &["resourceVersion"])?;
    Ok(doc_to_json_string(&live)? != doc_to_json_string(&patched)?)
}

fn remote_patch_options(args: &PatchArgs, field_validation: Option<String>) -> PatchOptions {
    PatchOptions {
        subresource: args.subresource.clone(),
        patch_type: args.patch_type.as_client_patch_type(),
        dry_run: args.dry_run.api_value().map(str::to_owned),
        field_manager: Some("kubectl-patch".to_owned()),
        field_validation,
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_patch_from_sources(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &PatchArgs,
    body: &[u8],
    output_format: Option<&OutputFormat>,
    field_validation: Option<String>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let docs = collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )
    .await?;
    let options = remote_patch_options(args, field_validation);
    let get_options = GetOptions {
        subresource: args.subresource.clone(),
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let mut errors: Vec<CmdError> = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(CmdErrorKind::Plain, "Object 'Kind' is missing"));
            continue;
        }
        let resource = match resolve_doc_resource_async(ctx, &doc).await {
            Ok(resource) => resource,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let name = match require_doc_name(&doc) {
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
            doc_namespace(&doc),
        );
        let live = match client
            .get(&resource.gvr(), namespace.as_deref(), &name, &get_options)
            .await
        {
            Ok(response) => match response.json_doc() {
                Ok(doc) => doc,
                Err(error) => {
                    errors.push(CmdError::from(error));
                    continue;
                }
            },
            Err(error) => {
                errors.push(CmdError::from(error));
                continue;
            }
        };
        let response = match client
            .patch(&resource.gvr(), namespace.as_deref(), &name, body, &options)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                errors.push(CmdError::from(error));
                continue;
            }
        };
        let resource_name = qualified_singular_name(&resource);
        let rendered = match response.json_doc() {
            Ok(doc) => doc,
            Err(error) => {
                errors.push(CmdError::from(error));
                continue;
            }
        };
        let changed = patch_changed(&live, &rendered)?;
        emit_patch_result(
            &resource_name,
            &name,
            args,
            output_format,
            &rendered,
            changed,
            out,
        )?;
    }
    if let Some(error) = CmdError::aggregate(errors) {
        return Err(error);
    }
    Ok(())
}

/// Executes `patch` and writes `<resource>/<name> patched` to `out`.
///
/// # Errors
/// Returns a command error for argument, resolution, patch parsing, API, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_patch(
    ctx: &CommandContext,
    args: &PatchArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    let field_validation = normalize_field_validation(args.field_validation.as_deref())?;
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    let doc = load_patch_body(args)?;
    let annotated_doc: Option<DynDoc> =
        if args.record && args.patch_type != PatchKind::Json && doc.object(doc.root()).is_some() {
            Some(set_annotation(
                &doc,
                CHANGE_CAUSE_ANNOTATION,
                args.record_command.as_deref().unwrap_or("kubectl"),
            )?)
        } else {
            None
        };
    let patch_doc = annotated_doc.as_ref().unwrap_or(&doc);
    let body = doc_to_json_bytes(patch_doc)?;
    if args.local {
        if !args.resource.is_empty() || !args.name.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "cannot specify --local and server resources",
            ));
        }
        if args.dry_run == DryRunMode::Server {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "cannot specify --local and --dry-run=server - did you mean --dry-run=client?",
            ));
        }
        if !has_sources {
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
        for live in docs {
            let resource_name = resource_name_for_local(ctx, &live);
            let name = doc_name(&live).unwrap_or("").to_owned();
            let patched = apply_patch_locally(ctx, &live, patch_doc, args.patch_type)?;
            let changed = patch_changed(&live, &patched)?;
            emit_patch_result(
                &resource_name,
                &name,
                args,
                output_format.as_ref(),
                &patched,
                changed,
                out,
            )?;
        }
        return Ok(());
    }
    let client = ctx.require_client()?;
    if has_sources {
        return run_patch_from_sources(
            ctx,
            client,
            args,
            &body,
            output_format.as_ref(),
            field_validation,
            out,
        )
        .await;
    }
    if args.resource.is_empty() || args.name.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "patch requires a resource type and object name",
        ));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = if resource.is_namespaced() {
        Some(ctx.effective_namespace(args.namespace.as_deref()))
    } else {
        None
    };
    let options = remote_patch_options(args, field_validation);
    let resource_name = qualified_singular_name(&resource);
    let get_options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        subresource: args.subresource.clone(),
        ..GetOptions::default()
    };
    if args.dry_run != DryRunMode::Client {
        let live = client
            .get(
                &resource.gvr(),
                namespace.as_deref(),
                &args.name,
                &get_options,
            )
            .await?
            .json_doc()?;
        let response = client
            .patch(
                &resource.gvr(),
                namespace.as_deref(),
                &args.name,
                &body,
                &options,
            )
            .await?;
        let rendered = response.json_doc()?;
        let changed = patch_changed(&live, &rendered)?;
        return emit_patch_result(
            &resource_name,
            &args.name,
            args,
            output_format.as_ref(),
            &rendered,
            changed,
            out,
        );
    }
    let live = client
        .get(
            &resource.gvr(),
            namespace.as_deref(),
            &args.name,
            &get_options,
        )
        .await?
        .json_doc()?;
    let rendered = match args.patch_type {
        PatchKind::Merge => apply_merge_patch(&live, patch_doc)?,
        PatchKind::Json => apply_json_patch(&live, patch_doc)?,
        PatchKind::Strategic => strategic_merge_docs(&live, patch_doc)?,
    };
    let changed = patch_changed(&live, &rendered)?;
    emit_patch_result(
        &resource_name,
        &args.name,
        args,
        output_format.as_ref(),
        &rendered,
        changed,
        out,
    )
}
