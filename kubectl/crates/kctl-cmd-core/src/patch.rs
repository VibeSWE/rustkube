//! `kctl patch` command supporting strategic merge, JSON merge, and JSON patch bodies.

use std::fs;
use std::path::PathBuf;

use kctl_client::{GetOptions, PatchOptions, PatchType};
use kctl_dyndoc::{DynDoc, ParseLimits, parse_json};
use kctl_patch::{apply_json_patch, apply_merge_patch};
use kctl_wire::MIME_JSON;
use kctl_yaml::{YamlLimits, parse_yaml};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, doc_to_json_bytes, normalize_field_validation,
    qualified_singular_name, set_annotation, strategic_merge_docs, write_status_line,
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
}

fn load_patch_body(args: &PatchArgs) -> Result<(DynDoc, Vec<u8>), CmdError> {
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
    let bytes = doc_to_json_bytes(&doc)?;
    Ok((doc, bytes))
}

/// Executes `patch` and writes `<resource>/<name> patched` to `out`.
///
/// # Errors
/// Returns a command error for argument, resolution, patch parsing, API, or I/O failures.
pub async fn run_patch(
    ctx: &CommandContext,
    args: &PatchArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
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
    let field_validation = normalize_field_validation(args.field_validation.as_deref())?;
    let (doc, original_body) = load_patch_body(args)?;
    let mut annotated_doc: Option<DynDoc> = None;
    let body =
        if args.record && args.patch_type != PatchKind::Json && doc.object(doc.root()).is_some() {
            let annotated = set_annotation(
                &doc,
                CHANGE_CAUSE_ANNOTATION,
                args.record_command.as_deref().unwrap_or("kubectl"),
            )?;
            let encoded = doc_to_json_bytes(&annotated)?;
            annotated_doc = Some(annotated);
            encoded
        } else {
            original_body
        };
    let options = PatchOptions {
        subresource: args.subresource.clone(),
        patch_type: args.patch_type.as_client_patch_type(),
        dry_run: args.dry_run.api_value().map(str::to_owned),
        field_manager: Some("kubectl-patch".to_owned()),
        field_validation,
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    };
    let resource_name = qualified_singular_name(&resource);
    if args.dry_run != DryRunMode::Client {
        let response = client
            .patch(
                &resource.gvr(),
                namespace.as_deref(),
                &args.name,
                &body,
                &options,
            )
            .await?;
        if let Some(format) = output_format {
            let rendered = response.json_doc()?;
            return render_doc_output(&rendered, &resource_name, format, out);
        }
    } else if let Some(format) = output_format {
        let get_options = GetOptions {
            accept: Some(MIME_JSON.to_owned()),
            subresource: args.subresource.clone(),
            ..GetOptions::default()
        };
        let response = client
            .get(
                &resource.gvr(),
                namespace.as_deref(),
                &args.name,
                &get_options,
            )
            .await?;
        let live = response.json_doc()?;
        let patch_doc = annotated_doc.as_ref().unwrap_or(&doc);
        let rendered = match args.patch_type {
            PatchKind::Merge => apply_merge_patch(&live, patch_doc)?,
            PatchKind::Json => apply_json_patch(&live, patch_doc)?,
            PatchKind::Strategic => strategic_merge_docs(&live, patch_doc)?,
        };
        return render_doc_output(&rendered, &resource_name, format, out);
    }
    let line = format!(
        "{}/{} patched{}",
        resource_name,
        args.name,
        args.dry_run.status_suffix()
    );
    write_status_line(out, &line)
}
