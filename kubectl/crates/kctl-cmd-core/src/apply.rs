//! `kctl apply` command with Day-1 native `apply -k`, server-side apply, and three-way merge.

use std::collections::BTreeSet;
use std::path::PathBuf;

use kctl_client::{
    ApplyBatchOptions, BatchObject, CreateOptions, DEFAULT_BATCH_CONCURRENCY, DeleteOptions,
    GetOptions, KubeClient, ListOptions, PatchOptions, PatchType, RawResponse, batch_wave_for_gvr,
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
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, collect_all_source_docs, copy_doc, doc_annotation,
    doc_api_version, doc_kind, doc_name, doc_namespace, doc_to_json_bytes, doc_to_json_string,
    empty_object_doc, is_crd_resource, is_empty_object, namespace_for, normalize_field_validation,
    qualified_singular_name, remove_root_field, require_doc_name, resolve_doc_resource_async,
    set_annotation, set_metadata_map_value, set_metadata_string, singular_name, split_api_version,
    strip_metadata_fields, write_status_line,
};
use crate::output::{OutputFormat, render_doc_output};

pub(crate) const DEFAULT_PRUNE_TARGETS: &[(&str, &str, &str)] = &[
    ("", "v1", "ConfigMap"),
    ("", "v1", "Endpoints"),
    ("", "v1", "Namespace"),
    ("", "v1", "PersistentVolumeClaim"),
    ("", "v1", "PersistentVolume"),
    ("", "v1", "Pod"),
    ("", "v1", "ReplicationController"),
    ("", "v1", "Secret"),
    ("", "v1", "Service"),
    ("", "v1", "ServiceAccount"),
    ("apps", "v1", "DaemonSet"),
    ("apps", "v1", "Deployment"),
    ("apps", "v1", "ReplicaSet"),
    ("apps", "v1", "StatefulSet"),
    ("networking.k8s.io", "v1", "Ingress"),
    ("batch", "v1", "Job"),
    ("batch", "v1", "CronJob"),
];

/// Optional `apply` subcommand.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ApplySubcommand {
    /// Write the `kubectl.kubernetes.io/last-applied-configuration` annotation.
    SetLastApplied,
    /// Print the `kubectl.kubernetes.io/last-applied-configuration` annotation.
    ViewLastApplied,
}

/// Arguments for the `apply` command.
#[derive(Clone, Debug)]
pub struct ApplyArgs {
    /// Optional `apply` subcommand (`set-last-applied` or `view-last-applied`).
    pub subcommand: Option<ApplySubcommand>,
    /// Create the last-applied annotation when missing (`--create-annotation`).
    pub create_annotation: bool,
    /// Optional subresource segment (`status`, `scale`, ...) for apply patches.
    pub subresource: Option<String>,
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Positional resource references such as `configmap/name` for last-applied subcommands.
    pub resources: Vec<String>,
    /// Positional object names paired with `resources` for last-applied subcommands.
    pub names: Vec<String>,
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
    /// Prune objects with the last-applied annotation that are not present in the applied input.
    pub prune: bool,
    /// Label selector restricting pruned objects.
    pub selector: Option<String>,
    /// Restrict pruned resources to this explicit allowlist of `group/version/kind` entries.
    pub prune_allowlist: Vec<String>,
    /// Allow pruning every resource of the allowlisted kinds when no selector is supplied.
    pub all: bool,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Server-side field validation mode (`--validate`).
    pub field_validation: Option<String>,
    /// Record the change cause annotation on applied manifests.
    pub record: bool,
    /// Explicit change cause recorded by `--record` (`--record-command`).
    pub record_command: Option<String>,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Automatically resolve field conflicts using modified values (`--overwrite`).
    pub overwrite: bool,
    /// Delete and recreate an existing object when a client-side patch fails with a
    /// conflict or validation error (`--force`).
    pub force: bool,
    /// Grace period in seconds forwarded when `--force` deletes an existing object.
    pub grace_period: Option<i64>,
}

impl Default for ApplyArgs {
    fn default() -> Self {
        Self {
            subcommand: None,
            create_annotation: false,
            subresource: None,
            filename: None,
            extra_filenames: Vec::new(),
            filename_recursive: false,
            resources: Vec::new(),
            names: Vec::new(),
            kustomize: None,
            load_restrictor: None,
            namespace: None,
            server_side: false,
            force_conflicts: false,
            field_manager: None,
            prune: false,
            selector: None,
            prune_allowlist: Vec::new(),
            all: false,
            dry_run: DryRunMode::None,
            field_validation: None,
            record: false,
            record_command: None,
            output: None,
            overwrite: true,
            force: false,
            grace_period: None,
        }
    }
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

fn dotted_field_path(field: &str, path: &[&str]) -> String {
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
    dotted
}

impl SmpResolver for RegistryResolver<'_> {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        let dotted = dotted_field_path(field, path);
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

    fn field_retain_keys(&self, field: &str, path: &[&str]) -> bool {
        let dotted = dotted_field_path(field, path);
        if let Some(descriptor) = self.schema.smp(self.gvk, &dotted) {
            return descriptor.patch_strategy == PatchStrategy::MergeRetainKeys;
        }
        SmpSchemaLookup::new().retain_keys(field, path)
    }
}

async fn prepare_docs(
    ctx: &CommandContext,
    docs: Vec<DynDoc>,
    namespace_override: Option<&str>,
) -> Result<Vec<Prepared>, CmdError> {
    let mut prepared = Vec::with_capacity(docs.len());
    for doc in docs {
        let resource = resolve_doc_resource_async(ctx, &doc).await?;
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
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    if let Some(subcommand) = args.subcommand {
        return run_apply_subcommand(ctx, client, args, subcommand, output_format.as_ref(), out)
            .await;
    }
    let field_validation = normalize_field_validation(args.field_validation.as_deref())?;
    let selector = args
        .selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if args.prune && selector.is_none() && !args.all {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--prune requires --selector or --all",
        ));
    }
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )?;
    let mut prepared = prepare_docs(ctx, docs, args.namespace.as_deref()).await?;
    if args.record {
        let reason = args.record_command.as_deref().unwrap_or("kubectl");
        for item in &mut prepared {
            item.desired = set_annotation(&item.desired, CHANGE_CAUSE_ANNOTATION, reason)?;
        }
    }
    prepared.sort_by_key(|item| batch_wave_for_gvr(&item.resource.gvr()));
    if args.server_side {
        run_server_side_apply(
            client,
            &prepared,
            args,
            field_validation.as_deref(),
            output_format.as_ref(),
            out,
        )
        .await?;
    } else {
        run_client_side_apply(
            ctx,
            client,
            &prepared,
            args,
            field_validation.as_deref(),
            output_format.as_ref(),
            out,
        )
        .await?;
    }
    if args.dry_run != DryRunMode::Client
        && prepared.iter().any(|item| is_crd_resource(&item.resource))
    {
        ctx.invalidate_discovery_cache();
    }
    if args.prune {
        prune_applied(ctx, client, &prepared, selector, args, out).await?;
    }
    Ok(())
}

async fn refresh_last_applied_after_ssa(
    client: &KubeClient,
    item: &Prepared,
    response: RawResponse,
    field_manager: &str,
    args: &ApplyArgs,
    field_validation: Option<&str>,
) -> Result<RawResponse, CmdError> {
    if field_manager != "kubectl" || args.subresource.is_some() {
        return Ok(response);
    }
    let live = response.json_doc()?;
    let Some(existing) = doc_annotation(&live, LAST_APPLIED_ANNOTATION) else {
        return Ok(response);
    };
    let desired_json = doc_to_json_string(&item.desired)?;
    if existing == desired_json {
        return Ok(response);
    }
    let patch_doc = set_annotation(&empty_object_doc(), LAST_APPLIED_ANNOTATION, &desired_json)?;
    let body = doc_to_json_bytes(&patch_doc)?;
    let options = PatchOptions {
        patch_type: PatchType::Merge,
        dry_run: args.dry_run.api_value().map(str::to_owned),
        field_manager: Some(field_manager.to_owned()),
        field_validation: field_validation.map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    };
    Ok(client
        .patch(
            &item.resource.gvr(),
            item.namespace.as_deref(),
            &item.name,
            &body,
            &options,
        )
        .await?)
}

async fn run_server_side_apply(
    client: &KubeClient,
    prepared: &[Prepared],
    args: &ApplyArgs,
    field_validation: Option<&str>,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    let mut response_docs: Vec<DynDoc> = Vec::new();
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
            .unwrap_or_else(|| "kubectl".to_owned());
        let patch = PatchOptions {
            subresource: args.subresource.clone(),
            patch_type: PatchType::Apply,
            field_manager: Some(field_manager.clone()),
            field_validation: field_validation.map(str::to_owned),
            force: args.force_conflicts,
            dry_run: args.dry_run.api_value().map(str::to_owned),
            accept: Some(MIME_JSON.to_owned()),
            ..PatchOptions::default()
        };
        if args.subresource.is_some() {
            for object in &objects {
                let response = client
                    .patch(
                        &object.gvr,
                        object.namespace.as_deref(),
                        &object.name,
                        &object.body,
                        &patch,
                    )
                    .await?;
                if output_format.is_some() {
                    response_docs.push(response.json_doc()?);
                }
            }
        } else {
            let batch_options = ApplyBatchOptions {
                patch,
                concurrency: DEFAULT_BATCH_CONCURRENCY,
            };
            let responses = client.apply_batch(&objects, &batch_options).await?;
            for (item, response) in prepared.iter().zip(responses) {
                let response = refresh_last_applied_after_ssa(
                    client,
                    item,
                    response,
                    &field_manager,
                    args,
                    field_validation,
                )
                .await?;
                if output_format.is_some() {
                    response_docs.push(response.json_doc()?);
                }
            }
        }
    } else if output_format.is_some() {
        for item in prepared {
            response_docs.push(copy_doc(&item.desired)?);
        }
    }
    if let Some(format) = output_format {
        for (item, doc) in prepared.iter().zip(response_docs.iter()) {
            render_doc_output(
                doc,
                &qualified_singular_name(&item.resource),
                format.clone(),
                out,
            )?;
        }
        return Ok(());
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_client_side_apply(
    ctx: &CommandContext,
    client: &KubeClient,
    prepared: &[Prepared],
    args: &ApplyArgs,
    field_validation: Option<&str>,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    let field_manager = args
        .field_manager
        .clone()
        .unwrap_or_else(|| "kubectl-client-side-apply".to_owned());
    for item in prepared {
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
            let mut rendered_doc: Option<DynDoc> = None;
            if args.dry_run != DryRunMode::Client {
                let create_doc =
                    set_annotation(&item.desired, LAST_APPLIED_ANNOTATION, &desired_json)?;
                let body = doc_to_json_bytes(&create_doc)?;
                let opts = CreateOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.clone()),
                    field_validation: field_validation.map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..CreateOptions::default()
                };
                let response = client
                    .create(&gvr, item.namespace.as_deref(), &body, &opts)
                    .await?;
                if output_format.is_some() {
                    rendered_doc = Some(response.json_doc()?);
                }
            } else if output_format.is_some() {
                rendered_doc = Some(copy_doc(&item.desired)?);
            }
            if let Some(format) = output_format {
                if let Some(doc) = rendered_doc {
                    render_doc_output(
                        &doc,
                        &qualified_singular_name(&item.resource),
                        format.clone(),
                        out,
                    )?;
                }
                continue;
            }
            let line = format!(
                "{}/{} created{suffix}",
                singular_name(&item.resource),
                item.name
            );
            write_status_line(out, &line)?;
            continue;
        }
        let live_existed = live.is_some();
        let live_doc = live.unwrap_or_else(empty_object_doc);
        let saved_live = if live_existed {
            Some(copy_doc(&live_doc)?)
        } else {
            None
        };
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
        let mut rendered_doc: Option<DynDoc> = None;
        let action = if is_empty_object(&delta) {
            if output_format.is_some() {
                rendered_doc = Some(copy_doc(&live_doc)?);
            }
            "unchanged"
        } else {
            if args.dry_run != DryRunMode::Client {
                let body = doc_to_json_bytes(&delta)?;
                let opts = PatchOptions {
                    subresource: args.subresource.clone(),
                    patch_type: PatchType::StrategicMerge,
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.clone()),
                    field_validation: field_validation.map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..PatchOptions::default()
                };
                let response = match client
                    .patch(&gvr, item.namespace.as_deref(), &item.name, &body, &opts)
                    .await
                {
                    Ok(response) => response,
                    Err(error) if args.force && matches!(error.status_code(), Some(409 | 422)) => {
                        let delete_options = DeleteOptions {
                            dry_run: args.dry_run.api_value().map(str::to_owned),
                            grace_period_seconds: args.grace_period,
                            accept: Some(MIME_JSON.to_owned()),
                            ..DeleteOptions::default()
                        };
                        match client
                            .delete(&gvr, item.namespace.as_deref(), &item.name, &delete_options)
                            .await
                        {
                            Ok(_response) => {}
                            Err(error)
                                if error.kind() == kctl_client::ClientErrorKind::NotFound => {}
                            Err(error) => return Err(CmdError::from(error)),
                        }
                        let cleaned = strip_metadata_fields(
                            &item.desired,
                            &[
                                "resourceVersion",
                                "uid",
                                "creationTimestamp",
                                "generation",
                                "managedFields",
                            ],
                        )?;
                        let cleaned = remove_root_field(&cleaned, "status")?;
                        let create_doc =
                            set_annotation(&cleaned, LAST_APPLIED_ANNOTATION, &desired_json)?;
                        let create_body = doc_to_json_bytes(&create_doc)?;
                        let create_opts = CreateOptions {
                            dry_run: args.dry_run.api_value().map(str::to_owned),
                            field_manager: Some(field_manager.clone()),
                            field_validation: field_validation.map(str::to_owned),
                            accept: Some(MIME_JSON.to_owned()),
                            ..CreateOptions::default()
                        };
                        match client
                            .create(&gvr, item.namespace.as_deref(), &create_body, &create_opts)
                            .await
                        {
                            Ok(response) => response,
                            Err(create_error) => {
                                if let Some(saved) = &saved_live {
                                    let restored = strip_metadata_fields(
                                        saved,
                                        &[
                                            "resourceVersion",
                                            "uid",
                                            "creationTimestamp",
                                            "generation",
                                            "managedFields",
                                        ],
                                    )?;
                                    let restored = remove_root_field(&restored, "status")?;
                                    let restore_body = doc_to_json_bytes(&restored)?;
                                    let restore_opts = CreateOptions {
                                        dry_run: args.dry_run.api_value().map(str::to_owned),
                                        accept: Some(MIME_JSON.to_owned()),
                                        ..CreateOptions::default()
                                    };
                                    drop(
                                        client
                                            .create(
                                                &gvr,
                                                item.namespace.as_deref(),
                                                &restore_body,
                                                &restore_opts,
                                            )
                                            .await,
                                    );
                                }
                                return Err(CmdError::from(create_error));
                            }
                        }
                    }
                    Err(error) => return Err(CmdError::from(error)),
                };
                if output_format.is_some() {
                    rendered_doc = Some(response.json_doc()?);
                }
            } else if output_format.is_some() {
                rendered_doc = Some(copy_doc(&item.desired)?);
            }
            "configured"
        };
        if let Some(format) = output_format {
            if let Some(doc) = rendered_doc {
                render_doc_output(
                    &doc,
                    &qualified_singular_name(&item.resource),
                    format.clone(),
                    out,
                )?;
            }
            continue;
        }
        let line = format!(
            "{}/{} {action}{suffix}",
            singular_name(&item.resource),
            item.name
        );
        write_status_line(out, &line)?;
    }
    Ok(())
}

async fn prepare_resource_refs(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &ApplyArgs,
    subcommand: ApplySubcommand,
) -> Result<Vec<Prepared>, CmdError> {
    let mut prepared = Vec::new();
    for raw in &args.resources {
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            let (resource_token, inline_name) = match token.split_once('/') {
                Some((resource, name)) if !resource.is_empty() && !name.is_empty() => {
                    (resource, Some(name.to_owned()))
                }
                _ => (token, None),
            };
            let resource = ctx.resolve_resource(resource_token).await?;
            let names = match inline_name {
                Some(name) => vec![name],
                None => args.names.clone(),
            };
            if names.is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "resource name may not be empty",
                ));
            }
            for name in names {
                let namespace = namespace_for(
                    &resource,
                    args.namespace.as_deref(),
                    false,
                    ctx.default_namespace(),
                    None,
                );
                let desired = match subcommand {
                    ApplySubcommand::ViewLastApplied => empty_object_doc(),
                    ApplySubcommand::SetLastApplied => {
                        let opts = GetOptions {
                            accept: Some(MIME_JSON.to_owned()),
                            ..GetOptions::default()
                        };
                        let response = client
                            .get(&resource.gvr(), namespace.as_deref(), &name, &opts)
                            .await?;
                        response.json_doc()?
                    }
                };
                prepared.push(Prepared {
                    resource: resource.clone(),
                    namespace,
                    name,
                    desired,
                });
            }
        }
    }
    Ok(prepared)
}

async fn run_apply_subcommand(
    ctx: &CommandContext,
    client: &KubeClient,
    args: &ApplyArgs,
    subcommand: ApplySubcommand,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let has_sources =
        args.filename.is_some() || !args.extra_filenames.is_empty() || args.kustomize.is_some();
    if !has_sources && args.resources.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify one of -f/--filename or -k/--kustomize",
        ));
    }
    let mut prepared = Vec::new();
    if has_sources {
        let docs = collect_all_source_docs(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.kustomize.as_deref(),
            args.load_restrictor.as_deref(),
        )?;
        prepared.extend(prepare_docs(ctx, docs, args.namespace.as_deref()).await?);
    }
    if !args.resources.is_empty() {
        prepared.extend(prepare_resource_refs(ctx, client, args, subcommand).await?);
    }
    match subcommand {
        ApplySubcommand::SetLastApplied => {
            set_last_applied(client, &prepared, args, output_format, out).await
        }
        ApplySubcommand::ViewLastApplied => {
            view_last_applied(client, &prepared, output_format, out).await
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn set_last_applied(
    client: &KubeClient,
    prepared: &[Prepared],
    args: &ApplyArgs,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    let get_options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let field_manager = args
        .field_manager
        .clone()
        .unwrap_or_else(|| "kubectl-client-side-apply".to_owned());
    for item in prepared {
        let response = client
            .get(
                &item.resource.gvr(),
                item.namespace.as_deref(),
                &item.name,
                &get_options,
            )
            .await?;
        let live = response.json_doc()?;
        if doc_annotation(&live, LAST_APPLIED_ANNOTATION).is_none() && !args.create_annotation {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "no last-applied-configuration annotation found on resource: {}; to create it, specify --create-annotation=true",
                    item.name
                ),
            ));
        }
        let mut stripped = copy_doc(&item.desired)?;
        if doc_annotation(&stripped, LAST_APPLIED_ANNOTATION).is_some() {
            stripped =
                set_metadata_map_value(&stripped, "annotations", LAST_APPLIED_ANNOTATION, None)?;
        }
        let last_applied_json = doc_to_json_string(&stripped)?;
        let patch_doc = set_annotation(
            &empty_object_doc(),
            LAST_APPLIED_ANNOTATION,
            &last_applied_json,
        )?;
        let body = doc_to_json_bytes(&patch_doc)?;
        let mut rendered_doc: Option<DynDoc> = None;
        if args.dry_run != DryRunMode::Client {
            let options = PatchOptions {
                subresource: args.subresource.clone(),
                patch_type: PatchType::Merge,
                dry_run: args.dry_run.api_value().map(str::to_owned),
                field_manager: Some(field_manager.clone()),
                accept: Some(MIME_JSON.to_owned()),
                ..PatchOptions::default()
            };
            let response = client
                .patch(
                    &item.resource.gvr(),
                    item.namespace.as_deref(),
                    &item.name,
                    &body,
                    &options,
                )
                .await?;
            if output_format.is_some() {
                rendered_doc = Some(response.json_doc()?);
            }
        } else if output_format.is_some() {
            rendered_doc = Some(set_annotation(
                &stripped,
                LAST_APPLIED_ANNOTATION,
                &last_applied_json,
            )?);
        }
        if let Some(format) = output_format {
            if let Some(doc) = rendered_doc {
                render_doc_output(
                    &doc,
                    &qualified_singular_name(&item.resource),
                    format.clone(),
                    out,
                )?;
            }
            continue;
        }
        let line = format!(
            "{}/{} configured{suffix}",
            qualified_singular_name(&item.resource),
            item.name
        );
        write_status_line(out, &line)?;
    }
    Ok(())
}

async fn view_last_applied(
    client: &KubeClient,
    prepared: &[Prepared],
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let get_options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let format = output_format.cloned().unwrap_or(OutputFormat::Yaml);
    for (index, item) in prepared.iter().enumerate() {
        let response = client
            .get(
                &item.resource.gvr(),
                item.namespace.as_deref(),
                &item.name,
                &get_options,
            )
            .await?;
        let live = response.json_doc()?;
        let Some(annotation) = doc_annotation(&live, LAST_APPLIED_ANNOTATION) else {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "no last-applied-configuration annotation found on resource: {}",
                    item.name
                ),
            ));
        };
        let applied =
            parse_json(annotation.as_bytes(), ParseLimits::default()).map_err(|error| {
                err_cold(
                    CmdErrorKind::Decode,
                    format!("invalid last-applied-configuration annotation: {error}"),
                )
            })?;
        if index > 0 && matches!(&format, OutputFormat::Yaml) {
            out.write_all(b"---\n").map_err(|error| {
                err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
            })?;
        }
        render_doc_output(
            &applied,
            &qualified_singular_name(&item.resource),
            format.clone(),
            out,
        )?;
    }
    Ok(())
}

fn parse_prune_allowlist_entry(raw: &str) -> Result<(String, String, String), CmdError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('/').collect();
    let (group, version, kind) = match parts.as_slice() {
        [version, kind] => (String::new(), (*version).trim(), (*kind).trim()),
        [group, version, kind] => {
            let group = (*group).trim();
            let normalized = if group == "core" { "" } else { group };
            (normalized.to_owned(), (*version).trim(), (*kind).trim())
        }
        _ => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid prune allowlist entry `{raw}`; expected group/version/kind"),
            ));
        }
    };
    if version.is_empty() || kind.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("invalid prune allowlist entry `{raw}`; expected group/version/kind"),
        ));
    }
    Ok((group, version.to_owned(), kind.to_owned()))
}

pub(crate) async fn resolve_prune_targets(
    ctx: &CommandContext,
    prune_allowlist: &[String],
) -> Result<Vec<ApiResource>, CmdError> {
    let explicit_values: Vec<String> = prune_allowlist
        .iter()
        .flat_map(|entry| entry.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect();
    let explicit = !explicit_values.is_empty();
    let targets: Vec<(String, String, String)> = if explicit {
        let mut parsed = Vec::with_capacity(explicit_values.len());
        for raw in &explicit_values {
            parsed.push(parse_prune_allowlist_entry(raw)?);
        }
        parsed
    } else {
        DEFAULT_PRUNE_TARGETS
            .iter()
            .map(|(group, version, kind)| {
                (
                    (*group).to_owned(),
                    (*version).to_owned(),
                    (*kind).to_owned(),
                )
            })
            .collect()
    };
    let mut resources = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (group, version, kind) in targets {
        let resource = match ctx.resolve_gvk(&group, &version, &kind).await {
            Ok(resource) => resource,
            Err(error) => {
                if explicit {
                    return Err(error);
                }
                continue;
            }
        };
        let key = (
            resource.group.clone(),
            resource.version.clone(),
            resource.resource.clone(),
        );
        if seen.insert(key) {
            resources.push(resource);
        }
    }
    Ok(resources)
}

#[allow(clippy::too_many_lines)]
async fn prune_applied(
    ctx: &CommandContext,
    client: &KubeClient,
    prepared: &[Prepared],
    selector: Option<&str>,
    args: &ApplyArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let applied: BTreeSet<(String, String, Option<String>, String)> = prepared
        .iter()
        .map(|item| {
            (
                item.resource.group.clone(),
                item.resource.kind.clone(),
                item.namespace.clone(),
                item.name.clone(),
            )
        })
        .collect();
    let touched_namespaces: BTreeSet<String> = prepared
        .iter()
        .filter_map(|item| item.namespace.clone())
        .filter(|namespace| !namespace.is_empty())
        .collect();
    let list_selector = selector.map(str::to_owned);
    let delete_dry_run = args.dry_run.api_value().map(str::to_owned);
    let suffix = args.dry_run.status_suffix();
    for resource in resolve_prune_targets(ctx, &args.prune_allowlist).await? {
        let scopes: Vec<Option<String>> = if resource.is_namespaced() {
            touched_namespaces.iter().cloned().map(Some).collect()
        } else {
            vec![None]
        };
        for namespace in scopes {
            let list_options = ListOptions {
                label_selector: list_selector.clone(),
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
                if args.dry_run != DryRunMode::Client {
                    let delete_options = DeleteOptions {
                        dry_run: delete_dry_run.clone(),
                        accept: Some(MIME_JSON.to_owned()),
                        ..DeleteOptions::default()
                    };
                    client
                        .delete(&resource.gvr(), namespace.as_deref(), name, &delete_options)
                        .await?;
                }
                let line = format!("{}/{} pruned{suffix}", singular_name(&resource), name);
                write_status_line(out, &line)?;
            }
        }
    }
    Ok(())
}
