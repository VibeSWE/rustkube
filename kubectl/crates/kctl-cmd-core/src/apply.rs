//! `kctl apply` command with Day-1 native `apply -k`, server-side apply, and three-way merge.

use std::collections::BTreeSet;
use std::path::PathBuf;

use kctl_client::{
    ApplyBatchOptions, BatchObject, CreateOptions, DEFAULT_BATCH_CONCURRENCY, DeleteOptions,
    GetOptions, KubeClient, ListOptions, PatchOptions, PatchType, RawResponse,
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
    CHANGE_CAUSE_ANNOTATION, DryRunMode, collect_all_source_docs_async, copy_doc, doc_annotation,
    doc_api_version, doc_kind, doc_name, doc_namespace, doc_resource_version, doc_to_json_bytes,
    doc_to_json_string, empty_object_doc, is_crd_resource, is_empty_object, namespace_for,
    normalize_field_validation, qualified_singular_name, remove_root_field, require_doc_name,
    resolve_doc_resource_async, set_annotation, set_metadata_map_value, set_metadata_string,
    singular_name, split_api_version, strip_metadata_fields, write_status_line,
};
use crate::mutate::{manifest_matches_selector, parse_label_selector};
use crate::output::{OutputFormat, render_doc_output};
use crate::value::Value;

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

/// Resolver that treats every field with plain RFC 7386 merge-patch semantics.
#[derive(Copy, Clone, Debug, Default)]
struct PlainMergeResolver;

impl SmpResolver for PlainMergeResolver {
    fn field_strategy(&self, _field: &str, _path: &[&str]) -> SmpFieldStrategy {
        SmpFieldStrategy::Replace
    }

    fn field_retain_keys(&self, _field: &str, _path: &[&str]) -> bool {
        false
    }
}

fn is_builtin_group(group: &str) -> bool {
    matches!(
        group,
        "" | "apps" | "batch" | "autoscaling" | "policy" | "extensions"
    ) || group.ends_with(".k8s.io")
}

async fn prepare_docs_collect(
    ctx: &CommandContext,
    docs: Vec<DynDoc>,
    namespace_override: Option<&str>,
) -> (Vec<Prepared>, Vec<CmdError>) {
    let mut prepared = Vec::with_capacity(docs.len());
    let mut errors = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(
                CmdErrorKind::Plain,
                "error validating data: kind not set",
            ));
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
        if let Some(override_ns) = namespace_override
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if resource.is_namespaced() {
                if let Some(doc_ns) = doc_namespace(&doc) {
                    if doc_ns != override_ns {
                        errors.push(err_cold(
                            CmdErrorKind::Usage,
                            format!(
                                "the namespace from the provided object \"{doc_ns}\" does not match the namespace \"{override_ns}\"."
                            ),
                        ));
                        continue;
                    }
                }
            }
        }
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
                match set_metadata_string(&desired, "namespace", ns) {
                    Ok(updated) => desired = updated,
                    Err(error) => {
                        errors.push(error);
                        continue;
                    }
                }
            }
        }
        prepared.push(Prepared {
            resource,
            namespace,
            name,
            desired,
        });
    }
    (prepared, errors)
}

async fn prepare_docs(
    ctx: &CommandContext,
    docs: Vec<DynDoc>,
    namespace_override: Option<&str>,
) -> Result<Vec<Prepared>, CmdError> {
    let (prepared, errors) = prepare_docs_collect(ctx, docs, namespace_override).await;
    if let Some(error) = CmdError::aggregate(errors) {
        return Err(error);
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
            "all resources selected for prune without explicitly passing --all",
        ));
    }
    let mut docs = collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        args.kustomize.as_deref(),
        args.load_restrictor.as_deref(),
    )
    .await?;
    if let Some(raw) = selector {
        let requirements = parse_label_selector(raw)?;
        docs.retain(|doc| manifest_matches_selector(doc, &requirements));
    }
    let (mut prepared, mut source_errors) =
        prepare_docs_collect(ctx, docs, args.namespace.as_deref()).await;
    if args.record {
        let reason = args.record_command.as_deref().unwrap_or("kubectl");
        for item in &mut prepared {
            match set_annotation(&item.desired, CHANGE_CAUSE_ANNOTATION, reason) {
                Ok(updated) => item.desired = updated,
                Err(error) => source_errors.push(error),
            }
        }
    }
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
        Box::pin(run_client_side_apply(
            ctx,
            client,
            &prepared,
            args,
            field_validation.as_deref(),
            output_format.as_ref(),
            out,
        ))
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
    if let Some(error) = CmdError::aggregate(source_errors) {
        return Err(error);
    }
    Ok(())
}

const SSA_FIELD_MANAGER: &str = "kubectl";
const LAST_APPLIED_FIELD_MANAGER: &str = "kubectl-last-applied";
const SSA_MIGRATION_RETRIES: usize = 5;

#[allow(clippy::print_stderr)]
fn warn_ssa_migration(message: &str) {
    eprintln!("Warning: {message}");
}

fn doc_managed_fields(doc: &DynDoc) -> Vec<Value> {
    let root = Value::from_doc(doc);
    let Some(metadata) = root.get("metadata") else {
        return Vec::new();
    };
    let Some(fields) = metadata.get("managedFields") else {
        return Vec::new();
    };
    fields.as_array().map(<[Value]>::to_vec).unwrap_or_default()
}

fn fields_v1_owns_last_applied(fields: &Value) -> bool {
    let mut current = fields;
    for segment in ["metadata", "annotations", LAST_APPLIED_ANNOTATION] {
        let key = format!("f:{segment}");
        let Some(next) = current.get(&key) else {
            return false;
        };
        current = next;
    }
    true
}

fn managed_entry_owns_last_applied(entry: &Value) -> bool {
    entry
        .get("fieldsV1")
        .is_some_and(fields_v1_owns_last_applied)
}

fn managed_fields_owners(managed_fields: &[Value], operation: &str) -> Vec<String> {
    let mut owners = Vec::new();
    for entry in managed_fields {
        if entry.get("operation").and_then(Value::as_str) != Some(operation) {
            continue;
        }
        if !managed_entry_owns_last_applied(entry) {
            continue;
        }
        if let Some(manager) = entry.get("manager").and_then(Value::as_str) {
            if !owners.iter().any(|existing| existing == manager) {
                owners.push(manager.to_owned());
            }
        }
    }
    owners
}

fn managed_entry_matches(entry: &Value, manager: &str, operation: &str, subresource: &str) -> bool {
    entry.get("manager").and_then(Value::as_str) == Some(manager)
        && entry.get("operation").and_then(Value::as_str) == Some(operation)
        && entry
            .get("subresource")
            .and_then(Value::as_str)
            .unwrap_or("")
            == subresource
}

fn union_fields(target: Value, source: &Value) -> Value {
    match (target, source) {
        (Value::Object(mut left), Value::Object(right)) => {
            for (key, value) in right {
                if let Some((_, existing)) = left.iter_mut().find(|(name, _)| name == key) {
                    let merged = union_fields(existing.clone(), value);
                    *existing = merged;
                } else {
                    left.push((key.clone(), value.clone()));
                }
            }
            Value::Object(left)
        }
        (_, source) => source.clone(),
    }
}

fn upgrade_managed_fields_for_manager(
    entries: &mut Vec<Value>,
    csa_manager: &str,
    ssa_manager: &str,
    subresource: &str,
) {
    let target_index = match entries
        .iter()
        .position(|entry| managed_entry_matches(entry, ssa_manager, "Apply", subresource))
    {
        Some(index) => index,
        None => {
            let Some(index) = entries
                .iter()
                .position(|entry| managed_entry_matches(entry, csa_manager, "Update", subresource))
            else {
                return;
            };
            if let Some(entry) = entries.get_mut(index) {
                entry.set("manager", Value::s(ssa_manager));
                entry.set("operation", Value::s("Apply"));
            }
            index
        }
    };
    let target_api = entries
        .get(target_index)
        .and_then(|entry| entry.get("apiVersion"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(target_api) = target_api {
        let csa_index = entries.iter().position(|entry| {
            managed_entry_matches(entry, csa_manager, "Update", subresource)
                && entry.get("apiVersion").and_then(Value::as_str) == Some(target_api.as_str())
        });
        if let Some(csa_index) = csa_index {
            let csa_fields = entries
                .get(csa_index)
                .and_then(|entry| entry.get("fieldsV1"))
                .cloned();
            if let Some(csa_fields) = csa_fields {
                if let Some(target) = entries.get_mut(target_index) {
                    let merged = match target.get("fieldsV1").cloned() {
                        Some(existing) => union_fields(existing, &csa_fields),
                        None => csa_fields,
                    };
                    target.set("fieldsV1", merged);
                }
            }
        }
    }
    entries.retain(|entry| !managed_entry_matches(entry, csa_manager, "Update", subresource));
}

fn upgraded_managed_fields(
    managed_fields: &[Value],
    csa_managers: &[String],
    ssa_manager: &str,
    subresource: &str,
) -> Option<Vec<Value>> {
    let mut working = managed_fields.to_vec();
    for manager in csa_managers {
        upgrade_managed_fields_for_manager(&mut working, manager, ssa_manager, subresource);
    }
    (working != managed_fields).then_some(working)
}

fn build_managed_fields_patch(filtered: &[Value], live_doc: &DynDoc) -> Result<DynDoc, CmdError> {
    let mut operations = vec![Value::obj(vec![
        ("op", Value::s("replace")),
        ("path", Value::s("/metadata/managedFields")),
        ("value", Value::Array(filtered.to_vec())),
    ])];
    if let Some(resource_version) = doc_resource_version(live_doc) {
        operations.push(Value::obj(vec![
            ("op", Value::s("replace")),
            ("path", Value::s("/metadata/resourceVersion")),
            ("value", Value::s(resource_version)),
        ]));
    }
    Ok(Value::arr(operations).to_doc()?)
}

async fn save_last_applied_annotation_if_necessary(
    client: &KubeClient,
    item: &Prepared,
    response: &RawResponse,
    field_manager: &str,
    args: &ApplyArgs,
    field_validation: Option<&str>,
) -> Result<Option<RawResponse>, CmdError> {
    if field_manager != SSA_FIELD_MANAGER {
        return Ok(None);
    }
    let live_doc = response.json_doc()?;
    let Some(original_annotation) = doc_annotation(&live_doc, LAST_APPLIED_ANNOTATION) else {
        return Ok(None);
    };
    let managed_fields = doc_managed_fields(&live_doc);
    if !managed_fields_owners(&managed_fields, "Apply").is_empty() {
        return Ok(None);
    }
    let annotations = Value::obj_s(vec![(
        LAST_APPLIED_ANNOTATION.to_owned(),
        Value::s(original_annotation),
    )]);
    let mut metadata_pairs = vec![("name".to_owned(), Value::s(item.name.as_str()))];
    if let Some(namespace) = &item.namespace {
        metadata_pairs.push(("namespace".to_owned(), Value::s(namespace.as_str())));
    }
    metadata_pairs.push(("annotations".to_owned(), annotations));
    let root = Value::obj(vec![
        ("apiVersion", Value::s(item.resource.api_version())),
        ("kind", Value::s(item.resource.kind.as_str())),
        ("metadata", Value::obj_s(metadata_pairs)),
    ]);
    let body = doc_to_json_bytes(&root.to_doc()?)?;
    let options = PatchOptions {
        subresource: args.subresource.clone(),
        patch_type: PatchType::Apply,
        dry_run: args.dry_run.api_value().map(str::to_owned),
        field_manager: Some(LAST_APPLIED_FIELD_MANAGER.to_owned()),
        field_validation: field_validation.map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    };
    let updated = client
        .patch(
            &item.resource.gvr(),
            item.namespace.as_deref(),
            &item.name,
            &body,
            &options,
        )
        .await?;
    Ok(Some(updated))
}

async fn migrate_to_ssa_if_necessary(
    client: &KubeClient,
    item: &Prepared,
    live_doc: &DynDoc,
    field_manager: &str,
    args: &ApplyArgs,
) -> Result<bool, CmdError> {
    let subresource = args.subresource.as_deref().unwrap_or("");
    let mut current_doc = copy_doc(live_doc)?;
    for attempt in 0..SSA_MIGRATION_RETRIES {
        let managed_fields = doc_managed_fields(&current_doc);
        let csa_managers = managed_fields_owners(&managed_fields, "Update");
        if csa_managers.is_empty() {
            return Ok(false);
        }
        let Some(filtered) =
            upgraded_managed_fields(&managed_fields, &csa_managers, field_manager, subresource)
        else {
            return Ok(false);
        };
        let patch_doc = build_managed_fields_patch(&filtered, &current_doc)?;
        let body = doc_to_json_bytes(&patch_doc)?;
        let options = PatchOptions {
            subresource: args.subresource.clone(),
            patch_type: PatchType::Json,
            dry_run: args.dry_run.api_value().map(str::to_owned),
            field_manager: Some(field_manager.to_owned()),
            accept: Some(MIME_JSON.to_owned()),
            ..PatchOptions::default()
        };
        match client
            .patch(
                &item.resource.gvr(),
                item.namespace.as_deref(),
                &item.name,
                &body,
                &options,
            )
            .await
        {
            Ok(_response) => return Ok(true),
            Err(error)
                if error.status_code() == Some(409) && attempt + 1 < SSA_MIGRATION_RETRIES =>
            {
                let get_options = GetOptions {
                    subresource: args.subresource.clone(),
                    accept: Some(MIME_JSON.to_owned()),
                    ..GetOptions::default()
                };
                let response = client
                    .get(
                        &item.resource.gvr(),
                        item.namespace.as_deref(),
                        &item.name,
                        &get_options,
                    )
                    .await?;
                current_doc = response.json_doc()?;
            }
            Err(error) => return Err(CmdError::from(error)),
        }
    }
    Ok(false)
}

async fn finalize_ssa_response(
    client: &KubeClient,
    item: &Prepared,
    response: RawResponse,
    field_manager: &str,
    args: &ApplyArgs,
    field_validation: Option<&str>,
    patch: &PatchOptions,
) -> Result<RawResponse, CmdError> {
    let mut response = response;
    let mut save_failed = false;
    match save_last_applied_annotation_if_necessary(
        client,
        item,
        &response,
        field_manager,
        args,
        field_validation,
    )
    .await
    {
        Ok(Some(updated)) => response = updated,
        Ok(None) => {}
        Err(error) => {
            save_failed = true;
            warn_ssa_migration(&format!(
                "failed to migrate kubectl.kubernetes.io/last-applied-configuration for Server-Side Apply: {error}"
            ));
        }
    }
    if !save_failed {
        let live_doc = response.json_doc()?;
        match migrate_to_ssa_if_necessary(client, item, &live_doc, field_manager, args).await {
            Ok(true) => {
                let body = doc_to_json_bytes(&item.desired)?;
                match client
                    .patch(
                        &item.resource.gvr(),
                        item.namespace.as_deref(),
                        &item.name,
                        &body,
                        patch,
                    )
                    .await
                {
                    Ok(updated) => response = updated,
                    Err(error) => {
                        warn_ssa_migration(&format!(
                            "failed to re-apply manifest after managedFields migration: {error}"
                        ));
                    }
                }
            }
            Ok(false) => {}
            Err(error) => {
                warn_ssa_migration(&format!(
                    "failed to migrate client-side apply managedFields to server-side apply: {error}"
                ));
            }
        }
    }
    refresh_last_applied_after_ssa(
        client,
        item,
        response,
        field_manager,
        args,
        field_validation,
    )
    .await
}

async fn refresh_last_applied_after_ssa(
    client: &KubeClient,
    item: &Prepared,
    response: RawResponse,
    field_manager: &str,
    args: &ApplyArgs,
    field_validation: Option<&str>,
) -> Result<RawResponse, CmdError> {
    if field_manager != SSA_FIELD_MANAGER || args.subresource.is_some() {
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
            .unwrap_or_else(|| SSA_FIELD_MANAGER.to_owned());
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
        let responses = if args.subresource.is_some() {
            let mut responses = Vec::with_capacity(objects.len());
            for object in &objects {
                responses.push(
                    client
                        .patch(
                            &object.gvr,
                            object.namespace.as_deref(),
                            &object.name,
                            &object.body,
                            &patch,
                        )
                        .await?,
                );
            }
            responses
        } else {
            let batch_options = ApplyBatchOptions {
                patch: patch.clone(),
                concurrency: DEFAULT_BATCH_CONCURRENCY,
            };
            client.apply_batch(&objects, &batch_options).await?
        };
        for (item, response) in prepared.iter().zip(responses) {
            let response = finalize_ssa_response(
                client,
                item,
                response,
                &field_manager,
                args,
                field_validation,
                &patch,
            )
            .await?;
            if output_format.is_some() {
                response_docs.push(response.json_doc()?);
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

fn create_body_without_nulls(doc: &DynDoc) -> Result<Vec<u8>, CmdError> {
    let mut value = Value::from_doc(doc);
    value.prune_nulls();
    doc_to_json_bytes(&value.to_doc()?)
}

fn build_apply_delta(
    original: &DynDoc,
    desired: &DynDoc,
    live: &DynDoc,
    resolver: &impl SmpResolver,
    previous_json: Option<&str>,
    desired_json: &str,
) -> Result<DynDoc, CmdError> {
    let _merged = apply_three_way_merge(original, desired, live, resolver)?;
    let mut delta = compute_three_way_patch(original, desired, live, resolver)?;
    if previous_json != Some(desired_json) {
        delta = set_annotation(&delta, LAST_APPLIED_ANNOTATION, desired_json)?;
    }
    Ok(delta)
}

#[allow(clippy::too_many_arguments)]
async fn run_client_side_apply(
    ctx: &CommandContext,
    client: &KubeClient,
    prepared: &[Prepared],
    args: &ApplyArgs,
    field_validation: Option<&str>,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let field_manager = args
        .field_manager
        .clone()
        .unwrap_or_else(|| "kubectl-client-side-apply".to_owned());
    let mut errors = Vec::new();
    for item in prepared {
        if let Err(error) = apply_one_client_side(
            ctx,
            client,
            item,
            args,
            field_validation,
            &field_manager,
            output_format,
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

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
async fn apply_one_client_side(
    ctx: &CommandContext,
    client: &KubeClient,
    item: &Prepared,
    args: &ApplyArgs,
    field_validation: Option<&str>,
    field_manager: &str,
    output_format: Option<&OutputFormat>,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    {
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
                let body = create_body_without_nulls(&create_doc)?;
                let opts = CreateOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.to_owned()),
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
                return Ok(());
            }
            let line = format!(
                "{}/{} created{suffix}",
                singular_name(&item.resource),
                item.name
            );
            write_status_line(out, &line)?;
            return Ok(());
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
        let strategic = is_builtin_group(&item.resource.group);
        let delta = if strategic {
            build_apply_delta(
                &original,
                &item.desired,
                &live_doc,
                &resolver,
                previous_json,
                &desired_json,
            )?
        } else {
            build_apply_delta(
                &original,
                &item.desired,
                &live_doc,
                &PlainMergeResolver,
                previous_json,
                &desired_json,
            )?
        };
        let mut rendered_doc: Option<DynDoc> = None;
        let action = if is_empty_object(&delta) {
            if output_format.is_some() {
                rendered_doc = Some(copy_doc(&live_doc)?);
            }
            "unchanged"
        } else {
            if args.dry_run != DryRunMode::Client {
                let patch_type = if strategic {
                    PatchType::StrategicMerge
                } else {
                    PatchType::Merge
                };
                let body = doc_to_json_bytes(&delta)?;
                let opts = PatchOptions {
                    subresource: args.subresource.clone(),
                    patch_type,
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    field_manager: Some(field_manager.to_owned()),
                    field_validation: field_validation.map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..PatchOptions::default()
                };
                let response = match client
                    .patch(&gvr, item.namespace.as_deref(), &item.name, &body, &opts)
                    .await
                {
                    Ok(response) => response,
                    Err(error)
                        if patch_type == PatchType::StrategicMerge
                            && error.status_code() == Some(415) =>
                    {
                        let merge_delta = build_apply_delta(
                            &original,
                            &item.desired,
                            &live_doc,
                            &PlainMergeResolver,
                            previous_json,
                            &desired_json,
                        )?;
                        let merge_body = doc_to_json_bytes(&merge_delta)?;
                        let merge_opts = PatchOptions {
                            patch_type: PatchType::Merge,
                            ..opts
                        };
                        client
                            .patch(
                                &gvr,
                                item.namespace.as_deref(),
                                &item.name,
                                &merge_body,
                                &merge_opts,
                            )
                            .await
                            .map_err(CmdError::from)?
                    }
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
                        let create_body = create_body_without_nulls(&create_doc)?;
                        let create_opts = CreateOptions {
                            dry_run: args.dry_run.api_value().map(str::to_owned),
                            field_manager: Some(field_manager.to_owned()),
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
            return Ok(());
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
        let docs = collect_all_source_docs_async(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.kustomize.as_deref(),
            args.load_restrictor.as_deref(),
        )
        .await?;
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
