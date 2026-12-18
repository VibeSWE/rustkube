//! `rollout status|restart|pause|resume|history|undo` commands.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use kctl_client::{ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    DryRunMode, collect_all_source_docs_async, doc_kind, namespace_for, require_doc_name,
    resolve_doc_resource_async,
};
use kctl_dyndoc::DynDoc;
use kctl_patch::apply_merge_patch;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, aggregate_errors, doc_namespace, doc_yaml, field, field_bool, field_i64, field_str,
    get_json, j_doc, map_pairs, missing_kind_error, node_j, now_rfc3339, object_namespace,
    patch_object_with_options, path_node, path_str, render_doc_output, singular, usage_error,
    write_line, write_text,
};

/// Revision annotation set on Deployment ReplicaSets.
pub const DEPLOYMENT_REVISION_ANNOTATION: &str = "deployment.kubernetes.io/revision";
/// Change-cause annotation displayed in rollout history.
pub const CHANGE_CAUSE_ANNOTATION: &str = "kubernetes.io/change-cause";

/// Rollout subcommand.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum RolloutAction {
    /// Wait for a rollout to finish (`rollout status`).
    #[default]
    Status,
    /// Trigger a pod template restart annotation update (`rollout restart`).
    Restart,
    /// Pause a Deployment rollout (`rollout pause`).
    Pause,
    /// Resume a paused Deployment rollout (`rollout resume`).
    Resume,
    /// List rollout revisions (`rollout history`).
    History,
    /// Roll back to a previous or explicit revision (`rollout undo`).
    Undo,
}

/// Arguments for `rollout`.
#[derive(Clone, Debug, Default)]
pub struct RolloutArgs {
    /// Rollout action.
    pub action: RolloutAction,
    /// Resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional status timeout (defaults to 60 seconds).
    pub timeout: Option<Duration>,
    /// Optional target revision for `rollout undo`.
    pub to_revision: Option<i64>,
    /// Optional revision whose pod template details are shown by `rollout history`.
    pub revision: Option<u64>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format for the resulting or live workload document.
    pub output: Option<String>,
    /// Optional manifest file (`-f`/`--filename`) targeting objects.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames (`-R`/`--recursive`).
    pub filename_recursive: bool,
}

/// Executes a `rollout` subcommand.
///
/// When `name` is omitted, the action runs against every object of `resource` in the
/// target namespace (or cluster scope).
///
/// # Errors
/// Returns a command error for argument, API, decode, timeout, or output failures.
pub async fn run_rollout(
    ctx: &CommandContext,
    args: &RolloutArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.filename.is_some() || !args.extra_filenames.is_empty() {
        return Box::pin(run_rollout_manifests(ctx, client, args, out)).await;
    }
    if args.resource.trim().is_empty() {
        return Err(usage_error(
            "rollout requires a resource type and object name",
        ));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    let gvr = resource.gvr();
    let names: Vec<String> = if args.name.trim().is_empty() {
        let options = ListOptions {
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let docs = client
            .list_all_pages(&gvr, namespace.as_deref(), &options)
            .await?;
        let mut names: Vec<String> = docs
            .iter()
            .filter_map(|doc| path_str(doc, &["metadata", "name"]).map(str::to_owned))
            .filter(|name| !name.is_empty())
            .collect();
        names.sort();
        names.dedup();
        names
    } else {
        vec![args.name.clone()]
    };
    for name in names {
        let target = RolloutArgs {
            name,
            ..args.clone()
        };
        run_rollout_one(ctx, client, &resource, namespace.as_deref(), &target, out).await?;
    }
    Ok(())
}

async fn run_rollout_manifests(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    args: &RolloutArgs,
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
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(doc),
        );
        let target = RolloutArgs {
            name,
            ..args.clone()
        };
        if let Err(error) =
            run_rollout_one(ctx, client, &resource, namespace.as_deref(), &target, out).await
        {
            errors.push(error);
        }
    }
    if let Some(error) = aggregate_errors(errors) {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_rollout_one(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    args: &RolloutArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let gvr = resource.gvr();
    let name = args.name.as_str();
    match args.action {
        RolloutAction::Restart => {
            if resource.kind == "Deployment" {
                let live = get_json(client, &gvr, namespace, name).await?;
                if deployment_paused(&live) {
                    return Err(usage_error(
                        "can't restart paused deployment (run rollout resume first)",
                    ));
                }
            }
            let patch = j_doc(&J::obj(vec![(
                "spec",
                J::obj(vec![(
                    "template",
                    J::obj(vec![(
                        "metadata",
                        J::obj(vec![(
                            "annotations",
                            J::obj(vec![(
                                "kubectl.kubernetes.io/restartedAt",
                                J::s(now_rfc3339()),
                            )]),
                        )]),
                    )]),
                )]),
            )]))?;
            if apply_rollout_patch(
                client,
                resource,
                namespace,
                name,
                &patch,
                args.dry_run,
                args.output.as_deref(),
                out,
            )
            .await?
            {
                return Ok(());
            }
            write_line(
                out,
                &format!(
                    "{}/{} restarted{}",
                    singular(resource),
                    name,
                    args.dry_run.status_suffix()
                ),
            )
        }
        RolloutAction::Pause | RolloutAction::Resume => {
            let paused = args.action == RolloutAction::Pause;
            if resource.kind != "Deployment" {
                let verb = if paused { "pausing" } else { "resuming" };
                return Err(usage_error(format!(
                    "{} \"{name}\" {verb} is not supported",
                    resource.resource
                )));
            }
            let patch = j_doc(&J::obj(vec![(
                "spec",
                J::obj(vec![("paused", J::b(paused))]),
            )]))?;
            if apply_rollout_patch(
                client,
                resource,
                namespace,
                name,
                &patch,
                args.dry_run,
                args.output.as_deref(),
                out,
            )
            .await?
            {
                return Ok(());
            }
            let verb = if paused { "paused" } else { "resumed" };
            write_line(
                out,
                &format!(
                    "{}/{} {verb}{}",
                    singular(resource),
                    name,
                    args.dry_run.status_suffix()
                ),
            )
        }
        RolloutAction::Status => {
            if resource.kind == "Deployment" {
                if let Some(revision) = args.revision.filter(|&rev| rev > 0) {
                    let live = get_json(client, &gvr, namespace, name).await?;
                    let current_rev = annotation(&live, DEPLOYMENT_REVISION_ANNOTATION)
                        .and_then(|raw| raw.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    if current_rev != revision {
                        return Err(usage_error(format!(
                            "desired revision ({revision}) is different from the running revision ({current_rev})"
                        )));
                    }
                }
            }
            let timeout = args.timeout.unwrap_or_else(|| Duration::from_secs(60));
            wait_for_rollout(client, resource, namespace, name, timeout, out).await
        }
        RolloutAction::History => {
            if args.output.is_some() {
                let live = get_json(client, &gvr, namespace, name).await?;
                if render_doc_output(
                    &qualified_resource_name(resource),
                    &live,
                    args.output.as_deref(),
                    out,
                )? {
                    return Ok(());
                }
            }
            if let Some(revision) = args.revision {
                return print_revision_detail(
                    ctx, client, resource, namespace, name, revision, out,
                )
                .await;
            }
            let rows = history_rows(ctx, client, resource, namespace, name).await?;
            write_line(
                out,
                &format!("{}/{}", qualified_resource_name(resource), name),
            )?;
            write_history_table(out, &rows)
        }
        RolloutAction::Undo => {
            if let Some(updated) = undo_rollout(ctx, client, resource, namespace, args).await? {
                if args.output.is_some()
                    && render_doc_output(
                        &qualified_resource_name(resource),
                        &updated,
                        args.output.as_deref(),
                        out,
                    )?
                {
                    return Ok(());
                }
                let yaml = doc_yaml(&updated)?;
                write_text(out, &yaml)
            } else {
                if args.output.is_some() {
                    let live = get_json(client, &gvr, namespace, name).await?;
                    if render_doc_output(
                        &qualified_resource_name(resource),
                        &live,
                        args.output.as_deref(),
                        out,
                    )? {
                        return Ok(());
                    }
                }
                write_line(
                    out,
                    &format!(
                        "{}/{} rolled back{}",
                        singular(resource),
                        name,
                        args.dry_run.status_suffix()
                    ),
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_rollout_patch(
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    name: &str,
    patch: &DynDoc,
    dry_run: DryRunMode,
    output: Option<&str>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let gvr = resource.gvr();
    if dry_run != DryRunMode::Client {
        let response = patch_object_with_options(
            client,
            &gvr,
            namespace,
            name,
            patch,
            PatchType::Merge,
            dry_run.api_value(),
            None,
            Some("kubectl-rollout"),
        )
        .await?;
        if output.is_some() {
            let updated = if response.body().is_empty() {
                let live = get_json(client, &gvr, namespace, name).await?;
                apply_merge_patch(&live, patch)?
            } else {
                response.json_doc()?
            };
            if render_doc_output(&qualified_resource_name(resource), &updated, output, out)? {
                return Ok(true);
            }
        }
    } else if output.is_some() {
        let live = get_json(client, &gvr, namespace, name).await?;
        let updated = apply_merge_patch(&live, patch)?;
        if render_doc_output(&qualified_resource_name(resource), &updated, output, out)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn write_history_table(
    out: &mut impl std::io::Write,
    rows: &[Vec<String>],
) -> Result<(), CmdError> {
    let max_revision_width = rows
        .iter()
        .filter_map(|row| row.first())
        .map(|revision| revision.chars().count())
        .max()
        .unwrap_or(0);
    let revision_width = max_revision_width.max(8) + 2;
    let mut text = history_row("REVISION", "CHANGE-CAUSE", revision_width);
    for row in rows {
        let revision = row.first().map_or("", String::as_str);
        let cause = row.get(1).map_or("", String::as_str);
        text.push_str(&history_row(revision, cause, revision_width));
    }
    write_text(out, &text)
}

fn history_row(revision: &str, cause: &str, revision_width: usize) -> String {
    let padding = revision_width.saturating_sub(revision.chars().count());
    let mut line = format!("{revision}{}{cause}", " ".repeat(padding));
    line.truncate(line.trim_end().len());
    line.push('\n');
    line
}

async fn wait_for_rollout(
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    name: &str,
    timeout: Duration,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let deadline = Instant::now() + timeout;
    let mut last_message = String::new();
    loop {
        let live = get_json(client, &resource.gvr(), namespace, name).await?;
        let (done, message) = rollout_state(&live, &resource.kind);
        if done {
            return write_line(
                out,
                &format!("{} \"{name}\" successfully rolled out", singular(resource)),
            );
        }
        if !message.is_empty() && message != last_message {
            write_line(
                out,
                &format!(
                    "Waiting for {} \"{name}\" rollout to finish: {message}",
                    singular(resource)
                ),
            )?;
            last_message = message;
        }
        if Instant::now() >= deadline {
            return Err(usage_error(format!(
                "timed out waiting for {} \"{name}\" rollout to finish",
                singular(resource)
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn rollout_state(doc: &DynDoc, kind: &str) -> (bool, String) {
    let generation = path_node(doc, &["metadata"])
        .and_then(|meta| field_i64(doc, meta, "generation"))
        .unwrap_or(0);
    let status = path_node(doc, &["status"]);
    let observed = status
        .and_then(|node| field_i64(doc, node, "observedGeneration"))
        .unwrap_or(generation);
    if observed < generation {
        return (
            false,
            format!("waiting for observedGeneration {observed} to reach {generation}"),
        );
    }
    if let Some(status_node) = status {
        if let Some(conditions) = field(doc, status_node, "conditions") {
            if let Some(conditions_array) = doc.array(conditions) {
                for &condition in conditions_array {
                    let condition_type = field_str(doc, condition, "type").unwrap_or("");
                    let condition_status = field_str(doc, condition, "status").unwrap_or("");
                    let reason = field_str(doc, condition, "reason").unwrap_or("");
                    if condition_type == "Progressing"
                        && condition_status == "False"
                        && reason == "ProgressDeadlineExceeded"
                    {
                        return (
                            false,
                            format!("deployment exceeded its progress deadline ({reason})"),
                        );
                    }
                }
            }
        }
    }
    match kind {
        "Deployment" | "ReplicaSet" | "StatefulSet" => {
            let replicas = path_node(doc, &["spec"])
                .and_then(|spec| field_i64(doc, spec, "replicas"))
                .unwrap_or(1);
            let updated = status
                .and_then(|node| field_i64(doc, node, "updatedReplicas"))
                .unwrap_or(0);
            let ready = status
                .and_then(|node| field_i64(doc, node, "readyReplicas"))
                .unwrap_or(0);
            let available = status
                .and_then(|node| field_i64(doc, node, "availableReplicas"))
                .unwrap_or(ready);
            if updated < replicas {
                return (
                    false,
                    format!("{updated} out of {replicas} new replicas have been updated"),
                );
            }
            if ready < replicas {
                return (
                    false,
                    format!("{ready} out of {replicas} replicas are ready"),
                );
            }
            if available < replicas {
                return (
                    false,
                    format!("{available} out of {replicas} replicas are available"),
                );
            }
            if kind == "StatefulSet" {
                let current = status
                    .and_then(|node| field_str(doc, node, "currentRevision"))
                    .unwrap_or("");
                let update = status
                    .and_then(|node| field_str(doc, node, "updateRevision"))
                    .unwrap_or("");
                if !current.is_empty() && !update.is_empty() && current != update {
                    return (
                        false,
                        format!("waiting for revision {update}, currently {current}"),
                    );
                }
            }
            (true, String::new())
        }
        "DaemonSet" => {
            let desired = status
                .and_then(|node| field_i64(doc, node, "desiredNumberScheduled"))
                .unwrap_or(0);
            let updated = status
                .and_then(|node| field_i64(doc, node, "updatedNumberScheduled"))
                .unwrap_or(0);
            let available = status
                .and_then(|node| field_i64(doc, node, "numberAvailable"))
                .unwrap_or(0);
            if updated < desired {
                return (
                    false,
                    format!("{updated} out of {desired} daemons have been updated"),
                );
            }
            if available < desired {
                return (
                    false,
                    format!("{available} out of {desired} daemons are available"),
                );
            }
            (true, String::new())
        }
        _ => (true, String::new()),
    }
}

struct RevisionEntry {
    revision: i64,
    change_cause: String,
    template: Option<J>,
}

fn annotation<'a>(doc: &'a DynDoc, key: &str) -> Option<&'a str> {
    let metadata = path_node(doc, &["metadata"])?;
    let annotations = field(doc, metadata, "annotations")?;
    field_str(doc, annotations, key)
}

fn selector_from_workload(doc: &DynDoc) -> Option<String> {
    let match_labels = path_node(doc, &["spec", "selector", "matchLabels"])?;
    let pairs = map_pairs(doc, match_labels);
    if pairs.is_empty() {
        return None;
    }
    Some(
        pairs
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(","),
    )
}

async fn list_revision_entries(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    target: &DynDoc,
) -> Result<Vec<RevisionEntry>, CmdError> {
    let owner_uid = path_str(target, &["metadata", "uid"])
        .unwrap_or("")
        .to_owned();
    if resource.kind == "StatefulSet" || resource.kind == "DaemonSet" {
        let revisions = ctx.resolve_resource("controllerrevision").await?;
        let options = ListOptions {
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let docs = client
            .list_all_pages(&revisions.gvr(), namespace, &options)
            .await?;
        let mut entries = Vec::new();
        for doc in &docs {
            let revision = path_node(doc, &["revision"])
                .and_then(|id| doc.as_i64(id))
                .or_else(|| {
                    annotation(doc, DEPLOYMENT_REVISION_ANNOTATION).and_then(|v| v.parse().ok())
                })
                .unwrap_or(0);
            if !owner_uid.is_empty() && !owns_doc(doc, &owner_uid) {
                continue;
            }
            let change_cause = annotation(doc, CHANGE_CAUSE_ANNOTATION)
                .unwrap_or("<none>")
                .to_owned();
            let template = controller_revision_template(doc).map(|id| node_j(doc, id));
            entries.push(RevisionEntry {
                revision,
                change_cause,
                template,
            });
        }
        entries.sort_by_key(|entry| entry.revision);
        return Ok(entries);
    }
    let replicasets = ctx.resolve_resource("replicaset").await?;
    let selector = selector_from_workload(target);
    let options = ListOptions {
        label_selector: selector,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let docs = client
        .list_all_pages(&replicasets.gvr(), namespace, &options)
        .await?;
    let mut entries = Vec::new();
    for doc in &docs {
        let Some(revision_text) = annotation(doc, DEPLOYMENT_REVISION_ANNOTATION) else {
            continue;
        };
        let Ok(revision) = revision_text.parse::<i64>() else {
            continue;
        };
        if !owner_uid.is_empty() && !owns_doc(doc, &owner_uid) {
            continue;
        }
        let template = path_node(doc, &["spec", "template"]).map(|id| node_j(doc, id));
        let change_cause = annotation(doc, CHANGE_CAUSE_ANNOTATION)
            .unwrap_or("<none>")
            .to_owned();
        entries.push(RevisionEntry {
            revision,
            change_cause,
            template,
        });
    }
    entries.sort_by_key(|entry| entry.revision);
    Ok(entries)
}

fn deployment_paused(doc: &DynDoc) -> bool {
    path_node(doc, &["spec"]).and_then(|spec| field_bool(doc, spec, "paused")) == Some(true)
}

fn controller_revision_template(doc: &DynDoc) -> Option<kctl_dyndoc::NodeId> {
    let data = doc.get_field(doc.root(), "data")?;
    if let Some(spec) = doc.get_field(data, "spec") {
        if let Some(template) = doc.get_field(spec, "template") {
            return Some(template);
        }
    }
    if let Some(template) = doc.get_field(data, "template") {
        return Some(template);
    }
    Some(data)
}

fn owns_doc(doc: &DynDoc, uid: &str) -> bool {
    let Some(owners) = path_node(doc, &["metadata", "ownerReferences"]) else {
        return true;
    };
    crate::util::array_nodes(doc, owners)
        .into_iter()
        .any(|owner| field_str(doc, owner, "uid").is_some_and(|value| value == uid))
}

fn qualified_resource_name(resource: &kctl_discovery::ApiResource) -> String {
    let base = if resource.singular_name.is_empty() {
        resource.resource.as_str()
    } else {
        resource.singular_name.as_str()
    };
    if resource.group.is_empty() {
        base.to_owned()
    } else {
        format!("{base}.{}", resource.group)
    }
}

#[allow(clippy::too_many_arguments)]
async fn print_revision_detail(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    name: &str,
    revision: u64,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if resource.kind != "Deployment"
        && resource.kind != "StatefulSet"
        && resource.kind != "DaemonSet"
    {
        return Err(usage_error(format!(
            "rollout history is not supported for resource kind {}",
            resource.kind
        )));
    }
    let live = get_json(client, &resource.gvr(), namespace, name).await?;
    let entries = list_revision_entries(ctx, client, resource, namespace, &live).await?;
    let target = i64::try_from(revision).ok();
    let Some(entry) = entries.iter().find(|entry| Some(entry.revision) == target) else {
        return Err(usage_error(format!(
            "unable to find rollout revision {revision}"
        )));
    };
    let Some(template) = entry.template.as_ref() else {
        return Err(usage_error(format!(
            "rollout revision {revision} does not contain a pod template"
        )));
    };
    write_line(
        out,
        &format!(
            "{}/{name} with revision #{revision}",
            qualified_resource_name(resource)
        ),
    )?;
    let template_doc = j_doc(template)?;
    crate::describe::print_pod_template(&template_doc, template_doc.root(), out)
}

async fn history_rows(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    name: &str,
) -> Result<Vec<Vec<String>>, CmdError> {
    if resource.kind != "Deployment"
        && resource.kind != "StatefulSet"
        && resource.kind != "DaemonSet"
    {
        return Err(usage_error(format!(
            "rollout history is not supported for resource kind {}",
            resource.kind
        )));
    }
    let live = get_json(client, &resource.gvr(), namespace, name).await?;
    let entries = list_revision_entries(ctx, client, resource, namespace, &live).await?;
    Ok(entries
        .into_iter()
        .map(|entry| vec![entry.revision.to_string(), entry.change_cause])
        .collect())
}

async fn undo_rollout(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    namespace: Option<&str>,
    args: &RolloutArgs,
) -> Result<Option<DynDoc>, CmdError> {
    if resource.kind != "Deployment"
        && resource.kind != "StatefulSet"
        && resource.kind != "DaemonSet"
    {
        return Err(usage_error(format!(
            "no rollbacker has been implemented for \"{}\"",
            resource.kind
        )));
    }
    let live = get_json(client, &resource.gvr(), namespace, &args.name).await?;
    if resource.kind == "Deployment" && deployment_paused(&live) {
        return Err(usage_error(
            "you cannot rollback a paused deployment; resume it first with 'kubectl rollout resume' and try again",
        ));
    }
    let entries = list_revision_entries(ctx, client, resource, namespace, &live).await?;
    if entries.is_empty() {
        return Err(usage_error("no rollout history found"));
    }
    let current = entries
        .iter()
        .map(|entry| entry.revision)
        .max()
        .unwrap_or(0);
    let target = args.to_revision.unwrap_or(current - 1);
    if target == current && args.to_revision.is_some() {
        return Ok(None);
    }
    let Some(entry) = entries.iter().find(|entry| entry.revision == target) else {
        return Err(usage_error(format!(
            "unable to find specified revision {target}"
        )));
    };
    let Some(template) = entry.template.clone() else {
        return Err(usage_error(format!(
            "revision {target} does not contain a pod template"
        )));
    };
    let mut patch_pairs = vec![("spec".to_owned(), J::obj(vec![("template", template)]))];
    if target != current && !entry.change_cause.is_empty() && entry.change_cause != "<none>" {
        patch_pairs.push((
            "metadata".to_owned(),
            J::obj(vec![(
                "annotations",
                J::obj(vec![(
                    CHANGE_CAUSE_ANNOTATION,
                    J::s(entry.change_cause.clone()),
                )]),
            )]),
        ));
    }
    let patch = j_doc(&J::Object(patch_pairs))?;
    if args.dry_run == DryRunMode::Client {
        let updated = apply_merge_patch(&live, &patch)?;
        return Ok(Some(updated));
    }
    patch_object_with_options(
        client,
        &resource.gvr(),
        namespace,
        &args.name,
        &patch,
        PatchType::Merge,
        args.dry_run.api_value(),
        None,
        Some("kubectl-rollout"),
    )
    .await?;
    Ok(None)
}
