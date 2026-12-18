//! `kctl scale` and `kctl autoscale` commands.

use std::path::PathBuf;

use kctl_client::{CreateOptions, Gvr, ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    DryRunMode, collect_all_source_docs_async, doc_kind, doc_namespace, namespace_for,
    qualified_singular_name, require_doc_name, resolve_doc_resource_async,
};
use kctl_cmd_core::output::{OutputFormat, OutputOptions, render_output};
use kctl_discovery::ApiResource;
use kctl_dyndoc::DynDoc;
use kctl_patch::apply_merge_patch;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, aggregate_errors, doc_json_bytes, doc_name, get_json, j_doc, missing_kind_error,
    object_namespace, patch_object_with_options, render_doc_output, singular, stamp_last_applied,
    usage_error, write_line,
};

/// Arguments for the `scale` command.
#[derive(Clone, Debug, Default)]
pub struct ScaleArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Desired replica count.
    pub replicas: i64,
    /// Optional expected current replica count precondition.
    pub current_replicas: Option<i64>,
    /// Optional expected `resourceVersion` precondition.
    pub resource_version: Option<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format for scaled object documents.
    pub output: Option<String>,
    /// Optional manifest file (`-f`/`--filename`) targeting objects to scale.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects to scale.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames.
    pub filename_recursive: bool,
    /// Scale every object of the target resource in scope (`--all`).
    pub all: bool,
    /// Label selector restricting objects listed when scaling in bulk.
    pub selector: Option<String>,
    /// Additional `kind/name` tokens or object names for the same resource type.
    pub extra_targets: Vec<String>,
}

struct ScaleTarget {
    resource: ApiResource,
    namespace: Option<String>,
    name: String,
}

fn parse_output_format(raw: Option<&str>) -> Result<Option<OutputFormat>, CmdError> {
    let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let format = match value {
        "table" | "default" => OutputFormat::Default,
        "wide" => OutputFormat::Wide,
        "name" => OutputFormat::Name,
        "json" => OutputFormat::Json,
        "yaml" | "yml" => OutputFormat::Yaml,
        other => {
            if let Some(expr) = other.strip_prefix("jsonpath=") {
                OutputFormat::JsonPath(expr.to_owned())
            } else if let Some(expr) = other.strip_prefix("jsonpath-as-json=") {
                OutputFormat::JsonPathAsJson(expr.to_owned())
            } else if other == "jsonpath-as-json" {
                OutputFormat::JsonPathAsJson(String::new())
            } else if let Some(spec) = other.strip_prefix("custom-columns=") {
                OutputFormat::CustomColumns(spec.to_owned())
            } else if let Some(path) = other.strip_prefix("custom-columns-file=") {
                OutputFormat::CustomColumnsFile(PathBuf::from(path))
            } else if let Some(source) = other
                .strip_prefix("go-template=")
                .or_else(|| other.strip_prefix("template="))
            {
                OutputFormat::GoTemplate(source.to_owned())
            } else if let Some(path) = other
                .strip_prefix("go-template-file=")
                .or_else(|| other.strip_prefix("templatefile="))
            {
                OutputFormat::GoTemplateFile(PathBuf::from(path))
            } else {
                return Err(usage_error(format!(
                    "unsupported output format `{other}`; expected table, wide, name, json, yaml, jsonpath=, jsonpath-as-json=, custom-columns=, go-template=, or a *-file variant"
                )));
            }
        }
    };
    Ok(Some(format))
}

fn render_scale_output(
    resource: &ApiResource,
    doc: &DynDoc,
    format: OutputFormat,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let name = qualified_singular_name(resource);
    let options = OutputOptions {
        format,
        ..OutputOptions::default()
    };
    render_output(std::slice::from_ref(doc), None, &name, false, &options, out)
}

fn write_scale_status(
    out: &mut impl std::io::Write,
    resource: &ApiResource,
    name: &str,
    dry_run: DryRunMode,
) -> Result<(), CmdError> {
    write_line(
        out,
        &format!(
            "{}/{} scaled{}",
            singular(resource),
            name,
            dry_run.status_suffix()
        ),
    )
}

/// Arguments for the `autoscale` command.
#[derive(Clone, Debug, Default)]
pub struct AutoscaleArgs {
    /// Scale target resource type token.
    pub resource: String,
    /// Scale target object name.
    pub name: String,
    /// Minimum replica count.
    pub min: i64,
    /// Maximum replica count.
    pub max: i64,
    /// Optional target average CPU utilization percentage.
    pub cpu_percent: Option<i64>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional generated HorizontalPodAutoscaler name override.
    pub hpa_name: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format for the generated HorizontalPodAutoscaler.
    pub output: Option<String>,
    /// Optional manifest file (`-f`/`--filename`) targeting objects to autoscale.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects to autoscale.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames.
    pub filename_recursive: bool,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` on the created HPA.
    pub save_config: bool,
}

async fn resolve_manifest_targets(
    ctx: &CommandContext,
    filename: Option<&std::path::Path>,
    extra_filenames: &[PathBuf],
    filename_recursive: bool,
    namespace_override: Option<&str>,
) -> Result<(Vec<ScaleTarget>, Vec<CmdError>), CmdError> {
    let docs =
        collect_all_source_docs_async(filename, extra_filenames, filename_recursive, None, None)
            .await?;
    let mut targets = Vec::with_capacity(docs.len());
    let mut errors = Vec::new();
    for doc in &docs {
        if doc_kind(doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(missing_kind_error());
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
            namespace_override,
            false,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        targets.push(ScaleTarget {
            resource,
            namespace,
            name,
        });
    }
    Ok((targets, errors))
}

#[allow(clippy::too_many_lines)]
async fn resolve_scale_targets(
    ctx: &CommandContext,
    args: &ScaleArgs,
) -> Result<(Vec<ScaleTarget>, Vec<CmdError>), CmdError> {
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    if has_sources {
        return resolve_manifest_targets(
            ctx,
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.namespace.as_deref(),
        )
        .await;
    }
    let has_explicit_name = !args.name.trim().is_empty();
    if (args.all || args.selector.is_some()) && !has_explicit_name {
        if args.resource.trim().is_empty() {
            return Err(usage_error("scale requires a resource type"));
        }
        let resource = ctx.resolve_resource(&args.resource).await?;
        let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
        let client = ctx.require_client()?;
        let options = ListOptions {
            label_selector: args.selector.clone(),
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let docs = client
            .list_all_pages(&resource.gvr(), namespace.as_deref(), &options)
            .await?;
        let mut names: Vec<String> = docs
            .iter()
            .filter_map(|doc| doc_name(doc).map(str::to_owned))
            .filter(|name| !name.is_empty())
            .collect();
        names.sort();
        names.dedup();
        return Ok((
            names
                .into_iter()
                .map(|name| ScaleTarget {
                    resource: resource.clone(),
                    namespace: namespace.clone(),
                    name,
                })
                .collect(),
            Vec::new(),
        ));
    }
    if !args.extra_targets.is_empty() {
        let base_resource = if args.resource.trim().is_empty() {
            None
        } else {
            Some(ctx.resolve_resource(&args.resource).await?)
        };
        let mut targets = Vec::new();
        if has_explicit_name {
            let Some(resource) = base_resource.as_ref() else {
                return Err(usage_error(
                    "scale requires a resource type and object name",
                ));
            };
            let namespace = object_namespace(ctx, resource, args.namespace.as_deref());
            targets.push(ScaleTarget {
                resource: resource.clone(),
                namespace,
                name: args.name.clone(),
            });
        }
        for raw in &args.extra_targets {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((resource_token, name)) = entry.split_once('/') {
                let resource_token = resource_token.trim();
                let name = name.trim();
                if resource_token.is_empty() || name.is_empty() {
                    return Err(usage_error(format!(
                        "invalid scale target `{raw}`: expected kind/name"
                    )));
                }
                let resource = ctx.resolve_resource(resource_token).await?;
                let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
                targets.push(ScaleTarget {
                    resource,
                    namespace,
                    name: name.to_owned(),
                });
            } else {
                let Some(resource) = base_resource.as_ref() else {
                    return Err(usage_error(
                        "scale requires a resource type and object name",
                    ));
                };
                let namespace = object_namespace(ctx, resource, args.namespace.as_deref());
                targets.push(ScaleTarget {
                    resource: resource.clone(),
                    namespace,
                    name: entry.to_owned(),
                });
            }
        }
        if targets.is_empty() {
            return Err(usage_error(
                "scale requires a resource type and object name",
            ));
        }
        return Ok((targets, Vec::new()));
    }
    if args.resource.trim().is_empty() || !has_explicit_name {
        return Err(usage_error(
            "scale requires a resource type and object name",
        ));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    Ok((
        vec![ScaleTarget {
            resource,
            namespace,
            name: args.name.clone(),
        }],
        Vec::new(),
    ))
}

fn check_scale_preconditions(live_doc: &DynDoc, args: &ScaleArgs) -> Result<(), CmdError> {
    if let Some(expected) = args.current_replicas {
        let current = crate::util::path_i64(live_doc, &["spec", "replicas"]).unwrap_or(0);
        if current != expected {
            return Err(usage_error(format!(
                "current replica count is {current}, expected {expected}"
            )));
        }
    }
    if let Some(expected_rv) = args.resource_version.as_deref() {
        let current_rv =
            crate::util::path_str(live_doc, &["metadata", "resourceVersion"]).unwrap_or("");
        if current_rv != expected_rv {
            return Err(usage_error(format!(
                "resourceVersion mismatch: object is at {current_rv}, expected {expected_rv}"
            )));
        }
    }
    Ok(())
}

/// Executes `scale` and patches `spec.replicas` on the target object.
///
/// # Errors
/// Returns a command error for argument, precondition, API, or output failures.
pub async fn run_scale(
    ctx: &CommandContext,
    args: &ScaleArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.replicas < 0 {
        return Err(usage_error("replica count cannot be negative"));
    }
    let (targets, mut errors) = resolve_scale_targets(ctx, args).await?;
    let output = parse_output_format(args.output.as_deref())?;
    let patch = j_doc(&J::obj(vec![(
        "spec",
        J::obj(vec![("replicas", J::Int(args.replicas))]),
    )]))?;
    let needs_live = args.current_replicas.is_some()
        || args.resource_version.is_some()
        || args.dry_run == DryRunMode::Client
        || output.is_some();
    for target in &targets {
        if let Err(error) = scale_one_target(
            client,
            args,
            &patch,
            output.as_ref(),
            target,
            needs_live,
            out,
        )
        .await
        {
            errors.push(error);
        }
    }
    if let Some(error) = aggregate_errors(errors) {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn scale_one_target(
    client: &kctl_client::KubeClient,
    args: &ScaleArgs,
    patch: &DynDoc,
    output: Option<&OutputFormat>,
    target: &ScaleTarget,
    needs_live: bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let gvr = target.resource.gvr();
    let live = if needs_live {
        Some(get_json(client, &gvr, target.namespace.as_deref(), &target.name).await?)
    } else {
        None
    };
    if let Some(live_doc) = live.as_ref() {
        check_scale_preconditions(live_doc, args)?;
    }
    match args.dry_run {
        DryRunMode::Client => {
            let Some(live_doc) = live.as_ref() else {
                return Err(usage_error("scale client dry-run requires a live object"));
            };
            let updated = apply_merge_patch(live_doc, patch)?;
            if let Some(format) = output {
                render_scale_output(&target.resource, &updated, format.clone(), out)?;
            } else {
                write_scale_status(out, &target.resource, &target.name, args.dry_run)?;
            }
        }
        DryRunMode::Server | DryRunMode::None => {
            let dry_run = if args.dry_run == DryRunMode::Server {
                Some("All")
            } else {
                None
            };
            let response = patch_object_with_options(
                client,
                &gvr,
                target.namespace.as_deref(),
                &target.name,
                patch,
                PatchType::Merge,
                dry_run,
                None,
                Some("kubectl-scale"),
            )
            .await?;
            let returned = response.json_doc()?;
            if let Some(format) = output {
                render_scale_output(&target.resource, &returned, format.clone(), out)?;
            } else {
                write_scale_status(out, &target.resource, &target.name, args.dry_run)?;
            }
        }
    }
    Ok(())
}

/// Executes `autoscale` and creates an `autoscaling/v2` HorizontalPodAutoscaler.
///
/// # Errors
/// Returns a command error for argument, API, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_autoscale(
    ctx: &CommandContext,
    args: &AutoscaleArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_sources && (args.resource.trim().is_empty() || args.name.trim().is_empty()) {
        return Err(usage_error(
            "autoscale requires a resource type and object name",
        ));
    }
    if args.max < 1 || args.min < 0 || args.min > args.max {
        return Err(usage_error(
            "autoscale requires min >= 0, max >= 1, and min <= max",
        ));
    }
    if let Some(percent) = args.cpu_percent {
        if percent <= 0 {
            return Err(usage_error("cpu-percent must be a positive integer"));
        }
    }
    let (targets, mut errors) = if has_sources {
        resolve_manifest_targets(
            ctx,
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.namespace.as_deref(),
        )
        .await?
    } else {
        let resource = ctx.resolve_resource(&args.resource).await?;
        let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
        (
            vec![ScaleTarget {
                resource,
                namespace,
                name: args.name.clone(),
            }],
            Vec::new(),
        )
    };
    let min_replicas = if args.min <= 0 { 1 } else { args.min };
    let resource = match ctx.resolve_resource("horizontalpodautoscaler").await {
        Ok(resource) => Some(resource),
        Err(_) => ctx.resolve_resource("hpa").await.ok(),
    };
    let singular_name = resource
        .as_ref()
        .map_or("horizontalpodautoscaler", |value| singular(value));
    let render_resource = resource.as_ref().map_or_else(
        || "horizontalpodautoscaler".to_owned(),
        qualified_singular_name,
    );
    let gvr = Gvr::new("autoscaling", "v2", "horizontalpodautoscalers");
    for target in &targets {
        let outcome: Result<(), CmdError> = async {
            let hpa_name = args
                .hpa_name
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or(&target.name);
            let mut metadata = vec![("name".to_owned(), J::s(hpa_name))];
            if let Some(ns) = target.namespace.as_deref() {
                metadata.push(("namespace".to_owned(), J::s(ns)));
            }
            let scale_target = J::obj(vec![
                ("apiVersion", J::s(target.resource.api_version())),
                ("kind", J::s(target.resource.kind.as_str())),
                ("name", J::s(target.name.as_str())),
            ]);
            let mut spec_pairs = vec![
                ("scaleTargetRef", scale_target),
                ("minReplicas", J::Int(min_replicas)),
                ("maxReplicas", J::Int(args.max)),
            ];
            if let Some(percent) = args.cpu_percent {
                let metric = J::obj(vec![
                    ("type", J::s("Resource")),
                    (
                        "resource",
                        J::obj(vec![
                            ("name", J::s("cpu")),
                            (
                                "target",
                                J::obj(vec![
                                    ("type", J::s("Utilization")),
                                    ("averageUtilization", J::Int(percent)),
                                ]),
                            ),
                        ]),
                    ),
                ]);
                spec_pairs.push(("metrics", J::arr(vec![metric])));
            }
            let object = J::obj(vec![
                ("apiVersion", J::s("autoscaling/v2")),
                ("kind", J::s("HorizontalPodAutoscaler")),
                ("metadata", J::obj_s(metadata)),
                ("spec", J::obj(spec_pairs)),
            ]);
            let mut doc = j_doc(&object)?;
            if args.save_config {
                doc = stamp_last_applied(&doc, false)?;
            }
            if args.dry_run != DryRunMode::Client {
                let body = doc_json_bytes(&doc)?;
                let response = client
                    .create(
                        &gvr,
                        target.namespace.as_deref(),
                        &body,
                        &CreateOptions {
                            dry_run: args.dry_run.api_value().map(str::to_owned),
                            field_manager: Some("kubectl-autoscale".to_owned()),
                            accept: Some(MIME_JSON.to_owned()),
                            ..CreateOptions::default()
                        },
                    )
                    .await?;
                if args.output.is_some() {
                    let returned = if response.body().is_empty() {
                        doc
                    } else {
                        response.json_doc()?
                    };
                    if render_doc_output(&render_resource, &returned, args.output.as_deref(), out)?
                    {
                        return Ok(());
                    }
                }
            } else if args.output.is_some()
                && render_doc_output(&render_resource, &doc, args.output.as_deref(), out)?
            {
                return Ok(());
            }
            write_line(
                out,
                &format!(
                    "{singular_name}/{hpa_name} autoscaled{}",
                    args.dry_run.status_suffix()
                ),
            )?;
            Ok(())
        }
        .await;
        if let Err(error) = outcome {
            errors.push(error);
        }
    }
    if let Some(error) = aggregate_errors(errors) {
        return Err(error);
    }
    Ok(())
}
