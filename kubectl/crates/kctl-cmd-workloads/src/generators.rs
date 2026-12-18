//! `set`, `expose`, and `run` generator commands.

use std::path::PathBuf;

use kctl_client::{CreateOptions, ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    DryRunMode, collect_all_source_docs, doc_api_version, doc_kind, namespace_for,
    qualified_singular_name, require_doc_name, resolve_doc_resource_async, split_api_version,
};
use kctl_dyndoc::{ParseLimits, parse_json};
use kctl_patch::{
    SmpSchemaLookup, apply_json_patch, apply_merge_patch, apply_strategic_merge_patch,
};
use kctl_wire::MIME_JSON;

use crate::util::{
    J, array_nodes, doc_json_bytes, doc_namespace, field_str, get_json, j_doc, node_j,
    object_namespace, patch_object_with_options, path_node, path_str, render_doc_output, singular,
    stamp_last_applied, usage_error, write_line,
};

/// Action performed by `set`.
#[derive(Clone, Debug)]
pub enum SetAction {
    /// Update container images (`container=image`, `*=image`).
    Image {
        /// `container=image` assignments.
        updates: Vec<String>,
    },
    /// Set or remove container environment variables (`KEY=VALUE`, `KEY-`).
    Env {
        /// Environment assignments or deletions.
        entries: Vec<String>,
    },
    /// Update container resource limits and/or requests.
    Resources {
        /// `cpu=100m,memory=128Mi` limit specifications (comma-separated per entry).
        limits: Vec<String>,
        /// `cpu=100m,memory=128Mi` request specifications.
        requests: Vec<String>,
    },
    /// Replace or delete selector map entries (`key=value`, `key-`).
    Selector {
        /// Selector expression.
        selector: String,
    },
    /// Set the pod template `serviceAccountName`.
    ServiceAccount {
        /// Service account name.
        service_account: String,
    },
    /// Replace RBAC binding subjects (`kind=name` / `serviceaccount=ns:name`).
    Subject {
        /// Subject specifications.
        subjects: Vec<String>,
    },
}

/// Arguments for `set`.
#[derive(Clone, Debug, Default)]
pub struct SetArgs {
    /// Action to perform.
    pub action: Option<SetAction>,
    /// Target resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional container name filter for env/resources actions.
    pub containers: Vec<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Apply the action to every object of the resource in scope (`--all`).
    pub all: bool,
    /// Optional output format applied to mutated manifest documents.
    pub output: Option<String>,
    /// Optional manifest file (`-f`/`--filename`) targeting objects.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames.
    pub filename_recursive: bool,
    /// Mutate loaded manifest documents locally without contacting the API server.
    pub local: bool,
    /// Expected `metadata.resourceVersion` for optimistic concurrency checks (`--resource-version`).
    pub resource_version: Option<String>,
}

/// Arguments for `expose`.
#[derive(Clone, Debug, Default)]
pub struct ExposeArgs {
    /// Target resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Service port.
    pub port: i64,
    /// Optional target port (integer or named port).
    pub target_port: Option<String>,
    /// Optional service port name.
    pub port_name: Option<String>,
    /// Optional port protocol (defaults to TCP).
    pub protocol: Option<String>,
    /// Optional service type (`ClusterIP`, `NodePort`, `LoadBalancer`).
    pub service_type: Option<String>,
    /// Optional generated Service name (`--name`).
    pub service_name: Option<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` on the created Service.
    pub save_config: bool,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format for the exposed Service.
    pub output: Option<String>,
    /// Optional manifest file (`-f`/`--filename`) targeting objects to expose.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects to expose.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames.
    pub filename_recursive: bool,
    /// Optional JSON merge patch applied to the generated Service (`--overrides`).
    pub overrides: Option<String>,
}

/// Arguments for `run`.
#[derive(Clone, Debug, Default)]
pub struct RunArgs {
    /// Pod name.
    pub name: String,
    /// Container image.
    pub image: String,
    /// Optional container port.
    pub port: Option<i64>,
    /// Environment entries (`KEY=VALUE`).
    pub env: Vec<String>,
    /// Label entries (`KEY=VALUE`, comma-separated or repeated).
    pub labels: Vec<String>,
    /// Restart policy (`Always`, `Never`, or `OnFailure`).
    pub restart: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Command arguments forwarded after `--`.
    pub command_args: Vec<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` on the created Pod.
    pub save_config: bool,
    /// Optional output format for the created Pod.
    pub output: Option<String>,
    /// Also create a Service exposing the pod (`--expose`).
    pub expose: bool,
}

fn pod_spec_path(kind: &str) -> Option<Vec<&'static str>> {
    match kind {
        "Pod" => Some(vec!["spec"]),
        "Deployment" | "ReplicaSet" | "StatefulSet" | "DaemonSet" | "Job" => {
            Some(vec!["spec", "template", "spec"])
        }
        "CronJob" => Some(vec!["spec", "jobTemplate", "spec", "template", "spec"]),
        _ => None,
    }
}

fn nested_object(path: &[&str], leaf: J) -> J {
    let mut current = leaf;
    for key in path.iter().rev() {
        current = J::obj(vec![(*key, current)]);
    }
    current
}

fn parse_assignments(raw: &str) -> Result<Vec<(String, String)>, CmdError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let Some((key, value)) = item.split_once('=') else {
            return Err(usage_error(format!(
                "invalid assignment `{item}`: expected key=value"
            )));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(usage_error(format!(
                "invalid assignment `{item}`: empty key"
            )));
        }
        out.push((key.to_owned(), value.trim().to_owned()));
    }
    Ok(out)
}

fn collect_containers(
    doc: &kctl_dyndoc::DynDoc,
    path: &[&str],
) -> Vec<(String, kctl_dyndoc::NodeId)> {
    let mut out = Vec::new();
    let mut keys: Vec<&str> = path.to_vec();
    keys.push("containers");
    let Some(containers) = path_node(doc, &keys) else {
        return out;
    };
    for container in array_nodes(doc, containers) {
        if let Some(name) = field_str(doc, container, "name") {
            out.push((name.to_owned(), container));
        }
    }
    out
}

fn selected_container_names(
    all: &[(String, kctl_dyndoc::NodeId)],
    filter: &[String],
) -> Vec<String> {
    if filter.is_empty() {
        return all.iter().map(|(name, _)| name.clone()).collect();
    }
    all.iter()
        .filter(|(name, _)| filter.iter().any(|wanted| wanted == name))
        .map(|(name, _)| name.clone())
        .collect()
}

fn parse_selector_entries(selector: &str) -> Result<Vec<(String, J)>, CmdError> {
    let mut entries = Vec::new();
    for part in selector.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let key = item
            .strip_suffix('-')
            .filter(|key| !key.is_empty() && !key.contains('='));
        if let Some(key) = key {
            entries.push((key.trim().to_owned(), J::Null));
        } else if let Some((key, value)) = item.split_once('=') {
            let key = key.trim();
            if key.is_empty() {
                return Err(usage_error(format!(
                    "invalid selector entry `{item}`: empty key"
                )));
            }
            entries.push((key.to_owned(), J::s(value.trim())));
        } else {
            return Err(usage_error(format!(
                "invalid selector entry `{item}`: expected key=value or key-"
            )));
        }
    }
    Ok(entries)
}

const IMAGE_CONTAINER_FIELDS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];

fn parse_image_updates(updates: &[String]) -> Result<Vec<(String, String)>, CmdError> {
    if updates.is_empty() {
        return Err(usage_error(
            "set image requires at least one container=image",
        ));
    }
    let mut parsed: Vec<(String, String)> = Vec::new();
    for raw in updates {
        let Some((container, image)) = raw.split_once('=') else {
            return Err(usage_error(format!(
                "invalid image update `{raw}`: expected container=image"
            )));
        };
        let container = container.trim();
        let image = image.trim();
        if container.is_empty() || image.is_empty() {
            return Err(usage_error(format!(
                "invalid image update `{raw}`: expected container=image"
            )));
        }
        if let Some(existing) = parsed
            .iter_mut()
            .find(|(name, _)| name.as_str() == container)
        {
            image.clone_into(&mut existing.1);
        } else {
            parsed.push((container.to_owned(), image.to_owned()));
        }
    }
    Ok(parsed)
}

fn container_names(doc: &kctl_dyndoc::DynDoc, path: &[&str], field_name: &str) -> Vec<String> {
    let mut keys: Vec<&str> = path.to_vec();
    keys.push(field_name);
    let Some(containers) = path_node(doc, &keys) else {
        return Vec::new();
    };
    array_nodes(doc, containers)
        .into_iter()
        .filter_map(|container| field_str(doc, container, "name").map(str::to_owned))
        .collect()
}

fn build_image_patch(
    doc: &kctl_dyndoc::DynDoc,
    path: &[&str],
    updates: &[(String, String)],
) -> Result<kctl_dyndoc::DynDoc, CmdError> {
    let wildcard = updates
        .iter()
        .rev()
        .find(|(name, _)| name == "*")
        .map(|(_, image)| image.clone());
    let mut known_names: Vec<String> = Vec::new();
    for field_name in IMAGE_CONTAINER_FIELDS {
        for name in container_names(doc, path, field_name) {
            if !known_names.iter().any(|existing| existing == &name) {
                known_names.push(name);
            }
        }
    }
    for (container, _) in updates {
        if container != "*" && !known_names.iter().any(|name| name == container) {
            return Err(usage_error(format!(
                "unable to find container named \"{container}\""
            )));
        }
    }
    let mut pod_spec_pairs = Vec::new();
    for field_name in IMAGE_CONTAINER_FIELDS {
        let mut entries = Vec::new();
        for name in container_names(doc, path, field_name) {
            let explicit = updates
                .iter()
                .rev()
                .find(|(container, _)| container == &name)
                .map(|(_, image)| image.clone());
            let image = explicit.or_else(|| wildcard.clone());
            if let Some(image) = image {
                entries.push(J::obj(vec![
                    ("name", J::s(name.as_str())),
                    ("image", J::s(image.as_str())),
                ]));
            }
        }
        if !entries.is_empty() {
            pod_spec_pairs.push((field_name.to_owned(), J::arr(entries)));
        }
    }
    j_doc(&nested_object(path, J::obj_s(pod_spec_pairs)))
}

#[allow(clippy::too_many_lines)]
async fn run_set_image_manifest(
    ctx: &CommandContext,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(SetAction::Image { updates }) = args.action.as_ref() else {
        return Err(usage_error("set requires an action"));
    };
    let parsed = parse_image_updates(updates)?;
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    let local = args.local || args.dry_run == DryRunMode::Client;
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
        let path = pod_spec_path(&resource.kind).ok_or_else(|| {
            usage_error(format!(
                "set image is not supported for resource kind {}",
                resource.kind
            ))
        })?;
        let patch = build_image_patch(doc, &path, &parsed)?;
        let render_resource = qualified_singular_name(&resource);
        if local {
            let updated = apply_patch_locally(doc, &patch, PatchType::StrategicMerge)?;
            if !render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
                write_line(
                    out,
                    &format!(
                        "{}/{} image updated{}",
                        singular(&resource),
                        name,
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
            continue;
        }
        let client = ctx.require_client()?;
        check_set_resource_version(
            client,
            &resource,
            namespace.as_deref(),
            &name,
            args.resource_version.as_deref(),
        )
        .await?;
        let response = patch_object_with_options(
            client,
            &resource.gvr(),
            namespace.as_deref(),
            &name,
            &patch,
            PatchType::StrategicMerge,
            args.dry_run.api_value(),
            None,
            Some("kubectl-set"),
        )
        .await?;
        if args.output.is_some() {
            let rendered_doc = if response.body().is_empty() {
                apply_patch_locally(doc, &patch, PatchType::StrategicMerge)?
            } else {
                response.json_doc()?
            };
            if render_doc_output(&render_resource, &rendered_doc, args.output.as_deref(), out)? {
                continue;
            }
        }
        write_line(
            out,
            &format!(
                "{}/{} image updated{}",
                singular(&resource),
                name,
                args.dry_run.status_suffix()
            ),
        )?;
    }
    Ok(())
}

/// Executes `set` subcommands against workload objects.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_set(
    ctx: &CommandContext,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let has_manifest = args.filename.is_some() || !args.extra_filenames.is_empty();
    if matches!(args.action.as_ref(), Some(SetAction::Selector { .. })) && has_manifest {
        return run_set_selector_manifest(ctx, args, out).await;
    }
    if matches!(args.action.as_ref(), Some(SetAction::Image { .. })) && has_manifest {
        return run_set_image_manifest(ctx, args, out).await;
    }
    let client = ctx.require_client()?;
    if args.resource.trim().is_empty() {
        return Err(usage_error("set requires a resource type and object name"));
    }
    if args.action.is_none() {
        return Err(usage_error("set requires an action"));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    if args.all && args.name.trim().is_empty() {
        let options = ListOptions {
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let docs = client
            .list_all_pages(&resource.gvr(), namespace.as_deref(), &options)
            .await?;
        let mut names: Vec<String> = docs
            .iter()
            .filter_map(|doc| path_str(doc, &["metadata", "name"]).map(str::to_owned))
            .filter(|name| !name.is_empty())
            .collect();
        names.sort();
        names.dedup();
        for name in names {
            let target_args = SetArgs {
                name,
                ..args.clone()
            };
            run_set_one(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                &target_args,
                out,
            )
            .await?;
        }
        return Ok(());
    }
    if args.name.trim().is_empty() {
        return Err(usage_error("set requires a resource type and object name"));
    }
    run_set_one(ctx, client, &resource, namespace.as_deref(), args, out).await
}

fn replace_spec_selector(
    doc: &kctl_dyndoc::DynDoc,
    selector: J,
) -> Result<kctl_dyndoc::DynDoc, CmdError> {
    let J::Object(mut root) = node_j(doc, doc.root()) else {
        return Err(usage_error("cannot set selector on a non-object document"));
    };
    let mut spec_pairs = match root.iter().find(|(key, _)| key == "spec") {
        Some((_, J::Object(pairs))) => pairs.clone(),
        Some(_) => return Err(usage_error("cannot set selector: spec is not an object")),
        None => Vec::new(),
    };
    if let Some(slot) = spec_pairs.iter_mut().find(|(key, _)| key == "selector") {
        slot.1 = selector;
    } else {
        spec_pairs.push(("selector".to_owned(), selector));
    }
    if let Some(slot) = root.iter_mut().find(|(key, _)| key == "spec") {
        slot.1 = J::Object(spec_pairs);
    } else {
        root.push(("spec".to_owned(), J::Object(spec_pairs)));
    }
    j_doc(&J::Object(root))
}

async fn check_set_resource_version(
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    name: &str,
    expected: Option<&str>,
) -> Result<(), CmdError> {
    let Some(expected_rv) = expected.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    let live = get_json(client, &resource.gvr(), namespace, name).await?;
    let current = path_str(&live, &["metadata", "resourceVersion"]).unwrap_or("");
    if current != expected_rv {
        return Err(CmdError::plain(format!(
            "Error from server (Conflict): Operation cannot be fulfilled on {}/{}: the object has been modified (expected resourceVersion {expected_rv})",
            singular(resource),
            name
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_set_selector_manifest(
    ctx: &CommandContext,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(SetAction::Selector { selector }) = args.action.as_ref() else {
        return Err(usage_error("set requires an action"));
    };
    let entries = parse_selector_entries(selector)?;
    if entries.is_empty() {
        return Err(usage_error("set selector requires a non-empty selector"));
    }
    let selector_pairs: Vec<(String, J)> = entries
        .into_iter()
        .filter(|(_, value)| !matches!(value, J::Null))
        .collect();
    let selector_value = J::obj_s(selector_pairs);
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    let local = args.local || args.dry_run == DryRunMode::Client;
    for doc in &docs {
        let api_version = doc_api_version(doc)
            .ok_or_else(|| usage_error("resource manifest is missing apiVersion"))?;
        let kind = doc_kind(doc).ok_or_else(|| usage_error("resource manifest is missing kind"))?;
        let (group, version) = split_api_version(api_version);
        let resource = ctx.resolve_gvk(group, version, kind).await?;
        let name = require_doc_name(doc)?;
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        let render_resource = qualified_singular_name(&resource);
        if local {
            let updated = replace_spec_selector(doc, selector_value.clone())?;
            if !render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
                write_line(
                    out,
                    &format!(
                        "{}/{} selector updated{}",
                        singular(&resource),
                        name,
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
            continue;
        }
        let patch = j_doc(&J::arr(vec![J::obj(vec![
            ("op", J::s("add")),
            ("path", J::s("/spec/selector")),
            ("value", selector_value.clone()),
        ])]))?;
        let client = ctx.require_client()?;
        check_set_resource_version(
            client,
            &resource,
            namespace.as_deref(),
            &name,
            args.resource_version.as_deref(),
        )
        .await?;
        let response = patch_object_with_options(
            client,
            &resource.gvr(),
            namespace.as_deref(),
            &name,
            &patch,
            PatchType::Json,
            args.dry_run.api_value(),
            None,
            Some("kubectl-set"),
        )
        .await?;
        if args.output.is_some() {
            let rendered_doc = if response.body().is_empty() {
                replace_spec_selector(doc, selector_value.clone())?
            } else {
                response.json_doc()?
            };
            if render_doc_output(&render_resource, &rendered_doc, args.output.as_deref(), out)? {
                continue;
            }
        }
        write_line(
            out,
            &format!(
                "{}/{} selector updated{}",
                singular(&resource),
                name,
                args.dry_run.status_suffix()
            ),
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_set_one(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(action) = args.action.as_ref() else {
        return Err(usage_error("set requires an action"));
    };
    let gvr = resource.gvr();
    let verb;
    let mut patch_type = PatchType::StrategicMerge;
    let patch: kctl_dyndoc::DynDoc = match action {
        SetAction::Image { updates } => {
            let parsed = parse_image_updates(updates)?;
            let path = pod_spec_path(&resource.kind).ok_or_else(|| {
                usage_error(format!(
                    "set image is not supported for resource kind {}",
                    resource.kind
                ))
            })?;
            let live = get_json(client, &gvr, namespace, &args.name).await?;
            let patch = build_image_patch(&live, &path, &parsed)?;
            verb = "image updated";
            patch
        }
        SetAction::Env { entries } => {
            if entries.is_empty() {
                return Err(usage_error(
                    "set env requires at least one KEY=VALUE or KEY-",
                ));
            }
            let path = pod_spec_path(&resource.kind).ok_or_else(|| {
                usage_error(format!(
                    "set env is not supported for resource kind {}",
                    resource.kind
                ))
            })?;
            let mut env_patch = Vec::new();
            for raw in entries {
                let item = raw.trim();
                let delete_key = item
                    .strip_suffix('-')
                    .filter(|key| !key.is_empty() && !key.contains('='));
                if let Some(key) = delete_key {
                    env_patch.push(J::obj(vec![
                        ("name", J::s(key)),
                        ("$patch", J::s("delete")),
                    ]));
                    continue;
                }
                let Some((key, value)) = item.split_once('=') else {
                    return Err(usage_error(format!(
                        "invalid env entry `{raw}`: expected KEY=VALUE or KEY-"
                    )));
                };
                if key.is_empty() {
                    return Err(usage_error(format!("invalid env entry `{raw}`: empty key")));
                }
                env_patch.push(J::obj(vec![("name", J::s(key)), ("value", J::s(value))]));
            }
            let live = get_json(client, &gvr, namespace, &args.name).await?;
            let all = collect_containers(&live, &path);
            let names = selected_container_names(&all, &args.containers);
            if names.is_empty() {
                return Err(usage_error("no matching containers found"));
            }
            let containers = names
                .into_iter()
                .map(|name| {
                    J::obj(vec![
                        ("name", J::s(name)),
                        ("env", J::arr(env_patch.clone())),
                    ])
                })
                .collect();
            verb = "env updated";
            j_doc(&nested_object(
                &path,
                J::obj(vec![("containers", J::arr(containers))]),
            ))?
        }
        SetAction::Resources { limits, requests } => {
            let limit_pairs = limits
                .iter()
                .map(|raw| parse_assignments(raw))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let request_pairs = requests
                .iter()
                .map(|raw| parse_assignments(raw))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            if limit_pairs.is_empty() && request_pairs.is_empty() {
                return Err(usage_error(
                    "set resources requires --limits and/or --requests",
                ));
            }
            let path = pod_spec_path(&resource.kind).ok_or_else(|| {
                usage_error(format!(
                    "set resources is not supported for resource kind {}",
                    resource.kind
                ))
            })?;
            let live = get_json(client, &gvr, namespace, &args.name).await?;
            let all = collect_containers(&live, &path);
            let names = selected_container_names(&all, &args.containers);
            if names.is_empty() {
                return Err(usage_error("no matching containers found"));
            }
            let mut resource_pairs = Vec::new();
            if !limit_pairs.is_empty() {
                let map = J::obj_s(
                    limit_pairs
                        .iter()
                        .map(|(key, value)| (key.clone(), J::s(value.as_str())))
                        .collect(),
                );
                resource_pairs.push(("limits", map));
            }
            if !request_pairs.is_empty() {
                let map = J::obj_s(
                    request_pairs
                        .iter()
                        .map(|(key, value)| (key.clone(), J::s(value.as_str())))
                        .collect(),
                );
                resource_pairs.push(("requests", map));
            }
            let containers = names
                .into_iter()
                .map(|name| {
                    J::obj(vec![
                        ("name", J::s(name)),
                        ("resources", J::obj(resource_pairs.clone())),
                    ])
                })
                .collect();
            verb = "resources updated";
            j_doc(&nested_object(
                &path,
                J::obj(vec![("containers", J::arr(containers))]),
            ))?
        }
        SetAction::Selector { selector } => {
            let entries = parse_selector_entries(selector)?;
            if entries.is_empty() {
                return Err(usage_error("set selector requires a non-empty selector"));
            }
            patch_type = PatchType::Merge;
            verb = "selector updated";
            j_doc(&J::obj(vec![(
                "spec",
                J::obj(vec![("selector", J::obj_s(entries))]),
            )]))?
        }
        SetAction::ServiceAccount { service_account } => {
            if service_account.trim().is_empty() {
                return Err(usage_error(
                    "set serviceaccount requires a service account name",
                ));
            }
            let path = pod_spec_path(&resource.kind).ok_or_else(|| {
                usage_error(format!(
                    "set serviceaccount is not supported for resource kind {}",
                    resource.kind
                ))
            })?;
            patch_type = PatchType::Merge;
            verb = "serviceaccount updated";
            j_doc(&nested_object(
                &path,
                J::obj(vec![("serviceAccountName", J::s(service_account.trim()))]),
            ))?
        }
        SetAction::Subject { subjects } => {
            if subjects.is_empty() {
                return Err(usage_error("set subject requires at least one subject"));
            }
            let default_ns = ctx.effective_namespace(args.namespace.as_deref());
            let mut merged = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            if args.dry_run != DryRunMode::Client {
                let live = get_json(client, &gvr, namespace, &args.name).await?;
                if let Some(existing_node) = live.get_field(live.root(), "subjects") {
                    for item in array_nodes(&live, existing_node) {
                        let key = (
                            field_str(&live, item, "kind").unwrap_or("").to_owned(),
                            field_str(&live, item, "name").unwrap_or("").to_owned(),
                            field_str(&live, item, "namespace").unwrap_or("").to_owned(),
                        );
                        if seen.insert(key) {
                            merged.push(node_j(&live, item));
                        }
                    }
                }
            }
            for raw in subjects {
                let item = raw.trim();
                let Some((kind, rest)) = item.split_once('=') else {
                    return Err(usage_error(format!(
                        "invalid subject `{raw}`: expected kind=name"
                    )));
                };
                let kind_lower = kind.trim().to_ascii_lowercase();
                let (key, entry) = match kind_lower.as_str() {
                    "user" => {
                        let name = rest.trim();
                        (
                            ("User".to_owned(), name.to_owned(), String::new()),
                            J::obj(vec![
                                ("kind", J::s("User")),
                                ("apiGroup", J::s("rbac.authorization.k8s.io")),
                                ("name", J::s(name)),
                            ]),
                        )
                    }
                    "group" => {
                        let name = rest.trim();
                        (
                            ("Group".to_owned(), name.to_owned(), String::new()),
                            J::obj(vec![
                                ("kind", J::s("Group")),
                                ("apiGroup", J::s("rbac.authorization.k8s.io")),
                                ("name", J::s(name)),
                            ]),
                        )
                    }
                    "serviceaccount" => {
                        let (ns, name) = match rest.split_once(':') {
                            Some((ns, name)) => (ns.trim().to_owned(), name.trim().to_owned()),
                            None => (default_ns.clone(), rest.trim().to_owned()),
                        };
                        (
                            ("ServiceAccount".to_owned(), name.clone(), ns.clone()),
                            J::obj(vec![
                                ("kind", J::s("ServiceAccount")),
                                ("name", J::s(name)),
                                ("namespace", J::s(ns)),
                            ]),
                        )
                    }
                    other => {
                        return Err(usage_error(format!(
                            "unknown subject kind `{other}`; expected user, group, or serviceaccount"
                        )));
                    }
                };
                if seen.insert(key) {
                    merged.push(entry);
                }
            }
            patch_type = PatchType::Merge;
            verb = "subject updated";
            j_doc(&J::obj(vec![("subjects", J::arr(merged))]))?
        }
    };
    let render_resource = qualified_singular_name(resource);
    if args.dry_run != DryRunMode::Client {
        if matches!(action, SetAction::Selector { .. }) && !args.local {
            check_set_resource_version(
                client,
                resource,
                namespace,
                &args.name,
                args.resource_version.as_deref(),
            )
            .await?;
        }
        let response = patch_object_with_options(
            client,
            &gvr,
            namespace,
            &args.name,
            &patch,
            patch_type,
            args.dry_run.api_value(),
            None,
            Some("kubectl-set"),
        )
        .await?;
        if args.output.is_some() {
            let updated = if response.body().is_empty() {
                let live = get_json(client, &gvr, namespace, &args.name).await?;
                apply_patch_locally(&live, &patch, patch_type)?
            } else {
                response.json_doc()?
            };
            if render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
                return Ok(());
            }
        }
    } else if args.output.is_some() {
        let live = get_json(client, &gvr, namespace, &args.name).await?;
        let updated = apply_patch_locally(&live, &patch, patch_type)?;
        if render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
            return Ok(());
        }
    }
    write_line(
        out,
        &format!(
            "{}/{} {verb}{}",
            singular(resource),
            args.name,
            args.dry_run.status_suffix()
        ),
    )
}

fn apply_patch_locally(
    target: &kctl_dyndoc::DynDoc,
    patch: &kctl_dyndoc::DynDoc,
    patch_type: PatchType,
) -> Result<kctl_dyndoc::DynDoc, CmdError> {
    match patch_type {
        PatchType::Json => Ok(apply_json_patch(target, patch)?),
        PatchType::StrategicMerge => Ok(apply_strategic_merge_patch(
            target,
            patch,
            &SmpSchemaLookup::new(),
        )?),
        PatchType::Merge | PatchType::Apply => Ok(apply_merge_patch(target, patch)?),
    }
}

fn selector_from_target(doc: &kctl_dyndoc::DynDoc, kind: &str) -> Option<J> {
    let labels_node = if kind == "Pod" {
        path_node(doc, &["metadata", "labels"])
    } else {
        path_node(doc, &["spec", "selector", "matchLabels"])
            .or_else(|| path_node(doc, &["spec", "template", "metadata", "labels"]))
            .or_else(|| path_node(doc, &["spec", "selector"]))
    }?;
    if doc.object(labels_node)?.is_empty() {
        return None;
    }
    Some(node_j(doc, labels_node))
}

struct ExposeTarget {
    resource: kctl_discovery::ApiResource,
    namespace: Option<String>,
    name: String,
    manifest_doc: Option<kctl_dyndoc::DynDoc>,
}

async fn resolve_expose_targets(
    ctx: &CommandContext,
    args: &ExposeArgs,
) -> Result<Vec<ExposeTarget>, CmdError> {
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_sources {
        if args.resource.is_empty() || args.name.is_empty() {
            return Err(usage_error(
                "expose requires a resource type and object name",
            ));
        }
        let target = ctx.resolve_resource(&args.resource).await?;
        let namespace = object_namespace(ctx, &target, args.namespace.as_deref());
        return Ok(vec![ExposeTarget {
            resource: target,
            namespace,
            name: args.name.clone(),
            manifest_doc: None,
        }]);
    }
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    let mut targets = Vec::with_capacity(docs.len());
    for doc in docs {
        let resource = resolve_doc_resource_async(ctx, &doc).await?;
        let name = require_doc_name(&doc)?;
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(&doc),
        );
        targets.push(ExposeTarget {
            resource,
            namespace,
            name,
            manifest_doc: Some(doc),
        });
    }
    Ok(targets)
}

/// Executes `expose` by creating a Service targeting a workload or pod.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_expose(
    ctx: &CommandContext,
    args: &ExposeArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.port <= 0 {
        return Err(usage_error("expose requires a positive --port"));
    }
    let service_type = args
        .service_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("ClusterIP");
    if !matches!(service_type, "ClusterIP" | "NodePort" | "LoadBalancer") {
        return Err(usage_error(format!(
            "invalid service type `{service_type}`; expected ClusterIP, NodePort, or LoadBalancer"
        )));
    }
    let targets = resolve_expose_targets(ctx, args).await?;
    let service_resource = ctx.resolve_resource("service").await?;
    let render_resource = qualified_singular_name(&service_resource);
    for target in &targets {
        let live_owned = if target.manifest_doc.is_none() {
            Some(
                get_json(
                    client,
                    &target.resource.gvr(),
                    target.namespace.as_deref(),
                    &target.name,
                )
                .await?,
            )
        } else {
            None
        };
        let Some(live) = target.manifest_doc.as_ref().or(live_owned.as_ref()) else {
            return Err(usage_error("expose target manifest is unavailable"));
        };
        let selector = selector_from_target(live, &target.resource.kind).ok_or_else(|| {
            usage_error(format!(
                "{}/{} has no selector labels to expose",
                singular(&target.resource),
                target.name
            ))
        })?;
        let service_name = args
            .service_name
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or(&target.name)
            .to_owned();
        let mut metadata = vec![("name".to_owned(), J::s(service_name.as_str()))];
        if let Some(ns) = target.namespace.as_deref() {
            metadata.push(("namespace".to_owned(), J::s(ns)));
        }
        let target_port_value = match args.target_port.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => match raw.parse::<i64>() {
                Ok(port) => J::Int(port),
                Err(_) => J::s(raw),
            },
            _ => J::Int(args.port),
        };
        let mut port_pairs = vec![
            ("port".to_owned(), J::Int(args.port)),
            ("targetPort".to_owned(), target_port_value),
            (
                "protocol".to_owned(),
                J::s(
                    args.protocol
                        .as_deref()
                        .filter(|value| !value.is_empty())
                        .unwrap_or("TCP"),
                ),
            ),
        ];
        if let Some(port_name) = args.port_name.as_deref().filter(|value| !value.is_empty()) {
            port_pairs.push(("name".to_owned(), J::s(port_name)));
        }
        let service = J::obj(vec![
            ("apiVersion", J::s("v1")),
            ("kind", J::s("Service")),
            ("metadata", J::obj_s(metadata)),
            (
                "spec",
                J::obj(vec![
                    ("selector", selector),
                    ("type", J::s(service_type)),
                    ("ports", J::arr(vec![J::obj_s(port_pairs)])),
                ]),
            ),
        ]);
        let service_doc = j_doc(&service)?;
        let service_doc = if let Some(raw) = args
            .overrides
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let patch = parse_json(raw.as_bytes(), ParseLimits::default())?;
            apply_merge_patch(&service_doc, &patch)?
        } else {
            service_doc
        };
        let service_doc = if args.save_config {
            stamp_last_applied(&service_doc, false)?
        } else {
            service_doc
        };
        if args.dry_run != DryRunMode::Client {
            let body = doc_json_bytes(&service_doc)?;
            let response = client
                .create(
                    &service_resource.gvr(),
                    target.namespace.as_deref(),
                    &body,
                    &CreateOptions {
                        dry_run: args.dry_run.api_value().map(str::to_owned),
                        field_manager: Some("kubectl-expose".to_owned()),
                        accept: Some(MIME_JSON.to_owned()),
                        ..CreateOptions::default()
                    },
                )
                .await?;
            if args.output.is_some() {
                let returned = if response.body().is_empty() {
                    service_doc
                } else {
                    response.json_doc()?
                };
                if render_doc_output(&render_resource, &returned, args.output.as_deref(), out)? {
                    continue;
                }
            }
        } else if args.output.is_some()
            && render_doc_output(&render_resource, &service_doc, args.output.as_deref(), out)?
        {
            continue;
        }
        write_line(
            out,
            &format!(
                "service/{service_name} exposed{}",
                args.dry_run.status_suffix()
            ),
        )?;
    }
    Ok(())
}

fn run_label_pairs(args: &RunArgs) -> Result<Vec<(String, J)>, CmdError> {
    let mut label_pairs: Vec<(String, J)> = vec![("run".to_owned(), J::s(args.name.trim()))];
    for raw in &args.labels {
        for part in raw.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            let Some((key, value)) = item.split_once('=') else {
                return Err(usage_error(format!(
                    "invalid label `{raw}`: expected KEY=VALUE"
                )));
            };
            let key = key.trim();
            if key.is_empty() {
                return Err(usage_error(format!("invalid label `{raw}`: empty key")));
            }
            if let Some(existing) = label_pairs
                .iter_mut()
                .find(|(existing, _)| existing.as_str() == key)
            {
                existing.1 = J::s(value.trim());
            } else {
                label_pairs.push((key.to_owned(), J::s(value.trim())));
            }
        }
    }
    Ok(label_pairs)
}

fn valid_image_digest(digest: &str) -> bool {
    let Some((algorithm, encoded)) = digest.split_once(':') else {
        return false;
    };
    if algorithm.is_empty() || encoded.is_empty() {
        return false;
    }
    let algorithm_ok = algorithm
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'+'));
    algorithm_ok && encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_image_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn valid_image_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    let edge_ok = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    edge_ok(first)
        && edge_ok(last)
        && bytes.iter().all(|&byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

fn valid_image_reference(raw: &str) -> bool {
    let image = raw.trim();
    if image.is_empty() || image.chars().any(char::is_whitespace) {
        return false;
    }
    let (name_and_tag, digest) = match image.split_once('@') {
        Some((before, digest)) => (before, Some(digest)),
        None => (image, None),
    };
    if let Some(digest) = digest {
        if !valid_image_digest(digest) {
            return false;
        }
    }
    if name_and_tag.is_empty() {
        return false;
    }
    let after_last_slash = name_and_tag.rfind('/').map_or(0, |position| position + 1);
    let mut name_part = name_and_tag;
    if let Some((head, tag)) = name_and_tag.rsplit_once(':') {
        if head.len() >= after_last_slash {
            if !valid_image_tag(tag) {
                return false;
            }
            name_part = head;
        }
    }
    if name_part.is_empty() {
        return false;
    }
    let mut repository = name_part;
    if let Some((first, rest)) = name_part.split_once('/') {
        let is_registry = first.contains('.') || first.contains(':') || first == "localhost";
        if is_registry {
            if first.is_empty() || rest.is_empty() {
                return false;
            }
            let host_ok = first.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'-' | b'_')
            });
            if !host_ok {
                return false;
            }
            repository = rest;
        }
    }
    repository.split('/').all(valid_image_component)
}

/// Executes `run` by creating a Pod.
///
/// # Errors
/// Returns a command error for argument, API, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_run(
    ctx: &CommandContext,
    args: &RunArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.name.trim().is_empty() || args.image.trim().is_empty() {
        return Err(usage_error("run requires a name and an image"));
    }
    if !valid_image_reference(&args.image) {
        return Err(CmdError::plain(format!(
            "invalid image name \"{}\": invalid reference format",
            args.image
        )));
    }
    let restart = args
        .restart
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Always");
    if !matches!(restart, "Always" | "Never" | "OnFailure") {
        return Err(usage_error(format!(
            "invalid restart policy `{restart}`; expected Always, Never, or OnFailure"
        )));
    }
    let expose_port = if args.expose {
        match args.port {
            Some(port) => Some(port),
            None => return Err(usage_error("cannot expose a pod without --port")),
        }
    } else {
        None
    };
    let mut env_items = Vec::new();
    for raw in &args.env {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let Some((key, value)) = item.split_once('=') else {
            return Err(usage_error(format!(
                "invalid env entry `{raw}`: expected KEY=VALUE"
            )));
        };
        if key.is_empty() {
            return Err(usage_error(format!("invalid env entry `{raw}`: empty key")));
        }
        env_items.push(J::obj(vec![("name", J::s(key)), ("value", J::s(value))]));
    }
    let mut container_pairs = vec![
        ("name".to_owned(), J::s(args.name.trim())),
        ("image".to_owned(), J::s(args.image.trim())),
    ];
    if let Some(port) = args.port {
        if port <= 0 || port > 65_535 {
            return Err(usage_error("run port must be between 1 and 65535"));
        }
        container_pairs.push((
            "ports".to_owned(),
            J::arr(vec![J::obj(vec![("containerPort", J::Int(port))])]),
        ));
    }
    if !env_items.is_empty() {
        container_pairs.push(("env".to_owned(), J::arr(env_items)));
    }
    if !args.command_args.is_empty() {
        container_pairs.push((
            "args".to_owned(),
            J::arr(
                args.command_args
                    .iter()
                    .map(|value| J::s(value.as_str()))
                    .collect(),
            ),
        ));
    }
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let label_pairs = run_label_pairs(args)?;
    let labels = J::obj_s(label_pairs);
    let metadata = vec![
        ("name".to_owned(), J::s(args.name.trim())),
        ("namespace".to_owned(), J::s(namespace.as_str())),
        ("labels".to_owned(), labels.clone()),
    ];
    let pod = J::obj(vec![
        ("apiVersion", J::s("v1")),
        ("kind", J::s("Pod")),
        ("metadata", J::obj_s(metadata)),
        (
            "spec",
            J::obj(vec![
                ("containers", J::arr(vec![J::obj_s(container_pairs)])),
                ("restartPolicy", J::s(restart)),
            ]),
        ),
    ]);
    let pod_doc = j_doc(&pod)?;
    let pod_doc = if args.save_config {
        stamp_last_applied(&pod_doc, false)?
    } else {
        pod_doc
    };
    let body = doc_json_bytes(&pod_doc)?;
    let pods = ctx.resolve_resource("pod").await?;
    let render_resource = qualified_singular_name(&pods);
    let mut rendered_output = false;
    if args.dry_run != DryRunMode::Client {
        let options = CreateOptions {
            dry_run: args.dry_run.api_value().map(str::to_owned),
            field_manager: Some("kubectl-run".to_owned()),
            accept: Some(MIME_JSON.to_owned()),
            ..CreateOptions::default()
        };
        let response = client
            .create(&pods.gvr(), Some(namespace.as_str()), &body, &options)
            .await?;
        if args.output.is_some() {
            let returned = if response.body().is_empty() {
                pod_doc
            } else {
                response.json_doc()?
            };
            if render_doc_output(&render_resource, &returned, args.output.as_deref(), out)? {
                rendered_output = true;
            }
        }
    } else if args.output.is_some()
        && render_doc_output(&render_resource, &pod_doc, args.output.as_deref(), out)?
    {
        rendered_output = true;
    }
    if !rendered_output {
        write_line(
            out,
            &format!(
                "pod/{} created{}",
                args.name.trim(),
                args.dry_run.status_suffix()
            ),
        )?;
    }
    if let Some(port) = expose_port {
        let service_name = args.name.trim();
        let service_doc = j_doc(&J::obj(vec![
            ("apiVersion", J::s("v1")),
            ("kind", J::s("Service")),
            (
                "metadata",
                J::obj(vec![
                    ("name", J::s(service_name)),
                    ("namespace", J::s(namespace.as_str())),
                ]),
            ),
            (
                "spec",
                J::obj(vec![
                    ("selector", labels),
                    (
                        "ports",
                        J::arr(vec![J::obj(vec![
                            ("port", J::Int(port)),
                            ("protocol", J::s("TCP")),
                            ("targetPort", J::Int(port)),
                        ])]),
                    ),
                ]),
            ),
        ]))?;
        if args.dry_run == DryRunMode::Client {
            if !rendered_output {
                write_line(
                    out,
                    &format!(
                        "service/{service_name} created{}",
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
        } else {
            let service_resource = ctx.resolve_resource("service").await?;
            let service_body = doc_json_bytes(&service_doc)?;
            let service_options = CreateOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                field_manager: Some("kubectl-run".to_owned()),
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            };
            client
                .create(
                    &service_resource.gvr(),
                    Some(namespace.as_str()),
                    &service_body,
                    &service_options,
                )
                .await?;
            if !rendered_output {
                write_line(
                    out,
                    &format!(
                        "service/{service_name} created{}",
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
        }
    }
    Ok(())
}
