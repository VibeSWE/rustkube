//! `kctl apply` command with Day-1 native `apply -k`, server-side apply, and three-way merge.

use std::path::PathBuf;

use kctl_client::{
    ApplyBatchOptions, BatchObject, CreateOptions, DEFAULT_BATCH_CONCURRENCY, GetOptions,
    KubeClient, PatchOptions, PatchType, batch_wave_for_gvr,
};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, ParseLimits, parse_json};
use kctl_openapi::{GvkRef, PatchStrategy, SchemaRegistry};
use kctl_patch::{
    LAST_APPLIED_ANNOTATION, SmpFieldStrategy, SmpResolver, SmpSchemaLookup, apply_three_way_merge,
    compute_three_way_patch,
};
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::CmdError;
use crate::manifest::{
    DryRunMode, collect_source_docs, doc_annotation, doc_api_version, doc_kind, doc_namespace,
    doc_to_json_bytes, doc_to_json_string, empty_object_doc, is_empty_object, namespace_for,
    require_doc_name, resolve_doc_resource, set_annotation, set_metadata_string, singular_name,
    split_api_version, write_status_line,
};

/// Arguments for the `apply` command.
#[derive(Clone, Debug, Default)]
pub struct ApplyArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Kustomize directory to build and apply (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Namespace override for namespaced resources.
    pub namespace: Option<String>,
    /// Use server-side apply instead of client-side three-way merge.
    pub server_side: bool,
    /// Force ownership conflicts for server-side apply.
    pub force_conflicts: bool,
    /// Explicit field manager name.
    pub field_manager: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
}

struct Prepared {
    resource: ApiResource,
    namespace: Option<String>,
    name: String,
    desired: DynDoc,
}

struct RegistryResolver<'a> {
    schema: &'a SchemaRegistry,
    gvk: GvkRef<'a>,
}

fn static_merge_key(key: &str) -> Option<&'static str> {
    match key {
        "name" => Some("name"),
        "mountPath" => Some("mountPath"),
        "containerPort" => Some("containerPort"),
        "port" => Some("port"),
        "key" => Some("key"),
        "type" => Some("type"),
        "ip" => Some("ip"),
        _ => None,
    }
}

impl SmpResolver for RegistryResolver<'_> {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        let mut dotted = String::new();
        for segment in path {
            if !dotted.is_empty() {
                dotted.push('.');
            }
            dotted.push_str(segment);
        }
        if !dotted.is_empty() {
            dotted.push('.');
        }
        dotted.push_str(field);
        if let Some(descriptor) = self.schema.smp(self.gvk, &dotted) {
            return match descriptor.patch_strategy {
                PatchStrategy::Replace => SmpFieldStrategy::Replace,
                PatchStrategy::Merge | PatchStrategy::MergeRetainKeys => {
                    match descriptor.patch_merge_key.and_then(static_merge_key) {
                        Some(key) => SmpFieldStrategy::MergeByKey(key),
                        None => SmpFieldStrategy::Merge,
                    }
                }
            };
        }
        SmpSchemaLookup::new().field_strategy(field, path)
    }
}

fn prepare_docs(
    ctx: &CommandContext,
    docs: Vec<DynDoc>,
    namespace_override: Option<&str>,
) -> Result<Vec<Prepared>, CmdError> {
    let mut prepared = Vec::with_capacity(docs.len());
    for doc in docs {
        let resource = resolve_doc_resource(ctx, &doc)?;
        let name = require_doc_name(&doc)?;
        let namespace = namespace_for(
            &resource,
            namespace_override,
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
        prepared.push(Prepared {
            resource,
            namespace,
            name,
            desired,
        });
    }
    Ok(prepared)
}

/// Executes `apply` and writes one status line per object to `out`.
///
/// # Errors
/// Returns a command error for argument, manifest, API, patch, decode, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_apply(
    ctx: &CommandContext,
    args: &ApplyArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let docs = collect_source_docs(
        args.filename.as_deref(),
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )?;
    let prepared = prepare_docs(ctx, docs, args.namespace.as_deref())?;
    if args.server_side {
        run_server_side_apply(client, &prepared, args, out).await
    } else {
        run_client_side_apply(ctx, client, prepared, args, out).await
    }
}

async fn run_server_side_apply(
    client: &KubeClient,
    prepared: &[Prepared],
    args: &ApplyArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    if args.dry_run != DryRunMode::Client {
        let mut objects = Vec::with_capacity(prepared.len());
        for item in prepared {
            let body = doc_to_json_bytes(&item.desired)?;
            objects.push(BatchObject::new(
                item.resource.gvr(),
                item.namespace.clone(),
                item.name.clone(),
                body,
            ));
        }
        let field_manager = args
            .field_manager
            .clone()
            .unwrap_or_else(|| "kctl".to_owned());
        let patch = PatchOptions {
            patch_type: PatchType::Apply,
            field_manager: Some(field_manager),
            force: args.force_conflicts,
            dry_run: args.dry_run.api_value().map(str::to_owned),
            accept: Some(MIME_JSON.to_owned()),
            ..PatchOptions::default()
        };
        let batch_options = ApplyBatchOptions {
            patch,
            concurrency: DEFAULT_BATCH_CONCURRENCY,
        };
        let _responses = client.apply_batch(&objects, &batch_options).await?;
    }
    for item in prepared {
        let line = format!(
            "{}/{} serverside-applied{suffix}",
            singular_name(&item.resource),
            item.name
        );
        write_status_line(out, &line)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_client_side_apply(
    ctx: &CommandContext,
    client: &KubeClient,
    mut prepared: Vec<Prepared>,
    args: &ApplyArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    prepared.sort_by_key(|item| batch_wave_for_gvr(&item.resource.gvr()));
    let suffix = args.dry_run.status_suffix();
    let field_manager = args
        .field_manager
        .clone()
        .unwrap_or_else(|| "kubectl-client-side-apply".to_owned());
    for item in &prepared {
        let gvr = item.resource.gvr();
        let desired_json = doc_to_json_string(&item.desired)?;
        let get_opts = GetOptions {
            accept: Some(MIME_JSON.to_owned()),
            ..GetOptions::default()
        };
        let live = match client
            .get(&gvr, item.namespace.as_deref(), &item.name, &get_opts)
            .await
        {
            Ok(response) => Some(response.json_doc()?),
            Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => None,
            Err(error) => return Err(CmdError::from(error)),
        };
        if live.is_none() {
            if args.dry_run != DryRunMode::Client {
                let create_doc =
                    set_annotation(&item.desired, LAST_APPLIED_ANNOTATION, &desired_json)?;
                let body = doc_to_json_bytes(&create_doc)?;
                let opts = CreateOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.clone()),
                    accept: Some(MIME_JSON.to_owned()),
                    ..CreateOptions::default()
                };
                let _response = client
                    .create(&gvr, item.namespace.as_deref(), &body, &opts)
                    .await?;
            }
            let line = format!(
                "{}/{} created{suffix}",
                singular_name(&item.resource),
                item.name
            );
            write_status_line(out, &line)?;
            continue;
        }
        let live_doc = live.unwrap_or_else(empty_object_doc);
        let previous_json = doc_annotation(&live_doc, LAST_APPLIED_ANNOTATION);
        let original = match previous_json {
            Some(text) => parse_json(text.as_bytes(), ParseLimits::default())
                .unwrap_or_else(|_error| empty_object_doc()),
            None => empty_object_doc(),
        };
        let api_version = doc_api_version(&item.desired).unwrap_or("v1");
        let kind = doc_kind(&item.desired).unwrap_or("");
        let (group, version) = split_api_version(api_version);
        let resolver = RegistryResolver {
            schema: ctx.schema(),
            gvk: GvkRef::new(group, version, kind),
        };
        let _merged = apply_three_way_merge(&original, &item.desired, &live_doc, &resolver)?;
        let mut delta = compute_three_way_patch(&original, &item.desired, &live_doc, &resolver)?;
        if previous_json != Some(desired_json.as_str()) {
            delta = set_annotation(&delta, LAST_APPLIED_ANNOTATION, &desired_json)?;
        }
        let action = if is_empty_object(&delta) {
            "unchanged"
        } else {
            if args.dry_run != DryRunMode::Client {
                let body = doc_to_json_bytes(&delta)?;
                let opts = PatchOptions {
                    patch_type: PatchType::StrategicMerge,
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.clone()),
                    accept: Some(MIME_JSON.to_owned()),
                    ..PatchOptions::default()
                };
                let _response = client
                    .patch(&gvr, item.namespace.as_deref(), &item.name, &body, &opts)
                    .await?;
            }
            "configured"
        };
        let line = format!(
            "{}/{} {action}{suffix}",
            singular_name(&item.resource),
            item.name
        );
        write_status_line(out, &line)?;
    }
    Ok(())
}
