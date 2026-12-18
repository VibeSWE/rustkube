//! `kctl describe` command with resource-specific upstream-style section printers.

use std::path::PathBuf;

use kctl_client::{Gvr, KubeClient, ListOptions};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    collect_all_source_docs, namespace_for, require_doc_name, resolve_doc_resource_async,
};
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_wire::MIME_JSON;

use crate::util::{
    array_nodes, compact_value, doc_kind, doc_name, doc_namespace, doc_uid, fetch_events, field,
    field_bool, field_i64, field_str, format_age, format_probe, get_json, join_labels, map_pairs,
    node_json_pretty, node_yaml, path_node, path_str, print_events_section, quantity_number,
    usage_error, write_line, write_table, write_text,
};

/// Arguments for `describe`.
#[derive(Clone, Debug)]
pub struct DescribeArgs {
    /// Resource tokens, optionally using `resource/name` syntax and commas.
    pub resources: Vec<String>,
    /// Explicit object names for the requested resources.
    pub names: Vec<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Include objects across all namespaces.
    pub all_namespaces: bool,
    /// Pagination chunk size for list requests (`--chunk-size`).
    pub chunk_size: Option<u32>,
    /// Include associated events in the description (`--show-events`).
    pub show_events: bool,
    /// Optional manifest file (`-f`/`--filename`) targeting objects.
    pub filename: Option<PathBuf>,
    /// Additional manifest files targeting objects.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames (`-R`/`--recursive`).
    pub filename_recursive: bool,
}

impl Default for DescribeArgs {
    fn default() -> Self {
        Self {
            resources: Vec::new(),
            names: Vec::new(),
            namespace: None,
            all_namespaces: false,
            chunk_size: None,
            show_events: true,
            filename: None,
            extra_filenames: Vec::new(),
            filename_recursive: false,
        }
    }
}

#[derive(Default)]
struct Extras {
    show_events: bool,
    events: Vec<DynDoc>,
    endpoints: Option<DynDoc>,
    pods: Vec<DynDoc>,
    replicasets: Vec<DynDoc>,
    resource_quotas: Vec<DynDoc>,
    limit_ranges: Vec<DynDoc>,
}

/// Executes `describe` for one or more objects.
///
/// # Errors
/// Returns a command error for argument, resource-resolution, API, decode, or output failures.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub async fn run_describe(
    ctx: &CommandContext,
    args: &DescribeArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let has_manifest = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_manifest && args.resources.is_empty() {
        return Err(usage_error("describe requires at least one resource type"));
    }
    let client = ctx.require_client()?;
    let limit = match args.chunk_size {
        Some(0) => None,
        Some(size) => Some(size),
        None => Some(500),
    };
    let mut printed = 0usize;
    let mut errors = Vec::new();
    if has_manifest {
        let docs = collect_all_source_docs(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            None,
            None,
        )?;
        for manifest in &docs {
            if let Err(error) =
                describe_manifest_doc(ctx, client, manifest, args, limit, &mut printed, out).await
            {
                errors.push(error);
            }
        }
    }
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
            let namespace = if resource.is_namespaced() {
                if args.all_namespaces {
                    None
                } else {
                    Some(ctx.effective_namespace(args.namespace.as_deref()))
                }
            } else {
                None
            };
            let targets: Vec<(String, DynDoc)> = if let Some(name) = inline_name {
                let doc = get_json(client, &resource.gvr(), namespace.as_deref(), &name).await?;
                vec![(name, doc)]
            } else if args.names.is_empty() {
                let options = ListOptions {
                    limit,
                    accept: Some(MIME_JSON.to_owned()),
                    ..ListOptions::default()
                };
                client
                    .list_all_pages(&resource.gvr(), namespace.as_deref(), &options)
                    .await?
                    .into_iter()
                    .map(|doc| {
                        let name = doc_name(&doc).unwrap_or("").to_owned();
                        (name, doc)
                    })
                    .collect()
            } else {
                let mut targets = Vec::with_capacity(args.names.len());
                for name in &args.names {
                    let doc = get_json(client, &resource.gvr(), namespace.as_deref(), name).await?;
                    targets.push((name.clone(), doc));
                }
                targets
            };
            for (name, doc) in targets {
                let kind = doc_kind(&doc).unwrap_or(resource.kind.as_str()).to_owned();
                describe_live_object(
                    client,
                    &doc,
                    &kind,
                    &name,
                    namespace.as_deref(),
                    args.show_events,
                    limit,
                    &mut printed,
                    out,
                )
                .await?;
            }
        }
    }
    if let Some(error) = aggregate_errors(errors) {
        return Err(error);
    }
    Ok(())
}

fn aggregate_errors(errors: Vec<CmdError>) -> Option<CmdError> {
    if errors.is_empty() {
        return None;
    }
    if errors.len() == 1 {
        return errors.into_iter().next();
    }
    let mut detail = String::new();
    for (index, error) in errors.iter().enumerate() {
        if index > 0 {
            detail.push('\n');
        }
        detail.push_str(&error.to_string());
    }
    Some(CmdError::plain(detail))
}

#[allow(clippy::too_many_arguments)]
async fn describe_manifest_doc(
    ctx: &CommandContext,
    client: &KubeClient,
    manifest: &DynDoc,
    args: &DescribeArgs,
    limit: Option<u32>,
    printed: &mut usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if doc_kind(manifest).is_none_or(|kind| kind.trim().is_empty()) {
        return Err(usage_error("Object 'Kind' is missing"));
    }
    let resource = resolve_doc_resource_async(ctx, manifest).await?;
    let name = require_doc_name(manifest)?;
    let namespace = namespace_for(
        &resource,
        args.namespace.as_deref(),
        false,
        ctx.default_namespace(),
        doc_namespace(manifest),
    );
    let live = get_json(client, &resource.gvr(), namespace.as_deref(), &name).await?;
    let kind = doc_kind(&live).unwrap_or(resource.kind.as_str()).to_owned();
    describe_live_object(
        client,
        &live,
        &kind,
        &name,
        namespace.as_deref(),
        args.show_events,
        limit,
        printed,
        out,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn describe_live_object(
    client: &KubeClient,
    doc: &DynDoc,
    kind: &str,
    name: &str,
    namespace: Option<&str>,
    show_events: bool,
    limit: Option<u32>,
    printed: &mut usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if *printed > 0 {
        write_line(out, "")?;
    }
    *printed += 1;
    let uid = doc_uid(doc).map(str::to_owned);
    let events = if show_events {
        fetch_events(client, namespace, kind, name, uid.as_deref(), limit).await?
    } else {
        Vec::new()
    };
    let mut extras = Extras {
        show_events,
        events,
        ..Extras::default()
    };
    if kind == "Service" {
        extras.endpoints = get_json(client, &Gvr::core("endpoints"), namespace, name)
            .await
            .ok();
    }
    if kind == "Node" {
        let options = ListOptions {
            field_selector: Some(format!("spec.nodeName={name}")),
            limit,
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        extras.pods = client
            .list_all_pages(&Gvr::core("pods"), None, &options)
            .await
            .unwrap_or_default();
    } else if matches!(
        kind,
        "DaemonSet" | "StatefulSet" | "Deployment" | "ReplicaSet" | "ReplicationController" | "Job"
    ) {
        extras.pods = fetch_workload_pods(client, doc, kind, namespace, name, limit).await;
        if kind == "Deployment" {
            let options = ListOptions {
                limit,
                accept: Some(MIME_JSON.to_owned()),
                ..ListOptions::default()
            };
            extras.replicasets = client
                .list_all_pages(&Gvr::new("apps", "v1", "replicasets"), namespace, &options)
                .await
                .unwrap_or_default();
        }
    } else if kind == "PersistentVolumeClaim" {
        let options = ListOptions {
            limit,
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        extras.pods = client
            .list_all_pages(&Gvr::core("pods"), namespace, &options)
            .await
            .unwrap_or_default();
    } else if kind == "Namespace" {
        let options = ListOptions {
            limit,
            accept: Some(MIME_JSON.to_owned()),
            ..ListOptions::default()
        };
        let ns = Some(name);
        extras.resource_quotas = client
            .list_all_pages(&Gvr::core("resourcequotas"), ns, &options)
            .await
            .unwrap_or_default();
        extras.limit_ranges = client
            .list_all_pages(&Gvr::core("limitranges"), ns, &options)
            .await
            .unwrap_or_default();
    }
    print_description(doc, kind, &extras, out)
}

fn workload_pod_selector(doc: &DynDoc, kind: &str, name: &str) -> Option<String> {
    let map_selector = |node: NodeId| -> Option<String> {
        let pairs = map_pairs(doc, node);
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
    };
    match kind {
        "ReplicationController" => path_node(doc, &["spec", "selector"]).and_then(&map_selector),
        "Job" => path_node(doc, &["spec", "selector", "matchLabels"])
            .and_then(&map_selector)
            .or_else(|| {
                if name.is_empty() {
                    None
                } else {
                    Some(format!("job-name={name}"))
                }
            }),
        _ => path_node(doc, &["spec", "selector", "matchLabels"]).and_then(&map_selector),
    }
}

async fn fetch_workload_pods(
    client: &KubeClient,
    doc: &DynDoc,
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    limit: Option<u32>,
) -> Vec<DynDoc> {
    let options = ListOptions {
        label_selector: workload_pod_selector(doc, kind, name),
        limit,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    client
        .list_all_pages(&Gvr::core("pods"), namespace, &options)
        .await
        .unwrap_or_default()
}

fn spaces(count: usize) -> String {
    " ".repeat(count)
}

fn dline(
    out: &mut impl std::io::Write,
    indent: usize,
    label: &str,
    value: &str,
) -> Result<(), CmdError> {
    let mut text = String::new();
    text.push_str(&spaces(indent));
    let label_colon = format!("{label}:");
    let padded = format!("{label_colon:<14} ");
    text.push_str(&padded);
    text.push_str(value);
    text.push('\n');
    write_text(out, &text)
}

fn section(out: &mut impl std::io::Write, indent: usize, title: &str) -> Result<(), CmdError> {
    let text = format!("{}{title}\n", spaces(indent));
    write_text(out, &text)
}

fn print_name(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    dline(out, 0, "Name", doc_name(doc).unwrap_or(""))
}

fn print_namespace_if_present(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    if let Some(ns) = doc_namespace(doc) {
        dline(out, 0, "Namespace", ns)?;
    }
    Ok(())
}

fn print_labels_annotations(
    doc: &DynDoc,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let labels = path_node(doc, &["metadata", "labels"]).map_or_else(
        || "<none>".to_owned(),
        |node| join_labels(&map_pairs(doc, node)),
    );
    let annotations = path_node(doc, &["metadata", "annotations"]).map_or_else(
        || "<none>".to_owned(),
        |node| join_labels(&map_pairs(doc, node)),
    );
    dline(out, indent, "Labels", &labels)?;
    dline(out, indent, "Annotations", &annotations)
}

fn map_compact(doc: &DynDoc, node: Option<NodeId>) -> String {
    match node {
        Some(id) => {
            let pairs = map_pairs(doc, id);
            if pairs.is_empty() {
                "<none>".to_owned()
            } else {
                join_labels(&pairs)
            }
        }
        None => "<none>".to_owned(),
    }
}

fn selector_string(doc: &DynDoc, selector_node: NodeId) -> String {
    if let Some(match_labels) = field(doc, selector_node, "matchLabels") {
        let pairs = map_pairs(doc, match_labels);
        if !pairs.is_empty() {
            return join_labels(&pairs);
        }
    }
    if doc.object(selector_node).is_some() {
        let pairs = map_pairs(doc, selector_node);
        if !pairs.is_empty() {
            return join_labels(&pairs);
        }
    }
    if let Some(exprs) = field(doc, selector_node, "matchExpressions") {
        let parts: Vec<String> = array_nodes(doc, exprs)
            .into_iter()
            .map(|node| compact_value(doc, node))
            .collect();
        if !parts.is_empty() {
            return parts.join(", ");
        }
    }
    "<none>".to_owned()
}

fn print_conditions(
    doc: &DynDoc,
    conditions: Option<NodeId>,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(conditions) = conditions else {
        return Ok(());
    };
    let nodes = array_nodes(doc, conditions);
    if nodes.is_empty() {
        return Ok(());
    }
    let mut rows = Vec::with_capacity(nodes.len());
    for node in nodes {
        let kind = field_str(doc, node, "type").unwrap_or("");
        let status = field_str(doc, node, "status").unwrap_or("");
        let reason = field_str(doc, node, "reason").unwrap_or("");
        let message = field_str(doc, node, "message").unwrap_or("");
        if message.is_empty() {
            rows.push(vec![kind.to_owned(), status.to_owned(), reason.to_owned()]);
        } else {
            rows.push(vec![
                kind.to_owned(),
                status.to_owned(),
                reason.to_owned(),
                message.to_owned(),
            ]);
        }
    }
    let four_columns = rows.iter().any(|row| row.len() > 3);
    section(out, indent, "Conditions:")?;
    if four_columns {
        let normalized: Vec<Vec<String>> = rows
            .into_iter()
            .map(|mut row| {
                if row.len() < 4 {
                    row.push(String::new());
                }
                row
            })
            .collect();
        write_table(
            out,
            &["Type", "Status", "Reason", "Message"],
            &normalized,
            indent + 2,
        )
    } else {
        write_table(out, &["Type", "Status", "Reason"], &rows, indent + 2)
    }
}

fn format_state(doc: &DynDoc, state: Option<NodeId>) -> String {
    let Some(state) = state else {
        return "Waiting".to_owned();
    };
    if let Some(running) = field(doc, state, "running") {
        let started = field_str(doc, running, "startedAt").unwrap_or("");
        if started.is_empty() {
            return "Running".to_owned();
        }
        return format!("Running (started {started})");
    }
    if let Some(terminated) = field(doc, state, "terminated") {
        let reason = field_str(doc, terminated, "reason").unwrap_or("");
        let code = field_i64(doc, terminated, "exitCode").unwrap_or(0);
        let started = field_str(doc, terminated, "startedAt").unwrap_or("");
        let finished = field_str(doc, terminated, "finishedAt").unwrap_or("");
        let mut text = format!("Terminated: {reason} (exit code {code})");
        if !started.is_empty() || !finished.is_empty() {
            let suffix = format!(" (started {started}, finished {finished})");
            text.push_str(&suffix);
        }
        return text;
    }
    if let Some(waiting) = field(doc, state, "waiting") {
        let reason = field_str(doc, waiting, "reason").unwrap_or("");
        return format!("Waiting: {reason}");
    }
    "Waiting".to_owned()
}

fn status_container(doc: &DynDoc, field_name: &str, name: &str) -> Option<NodeId> {
    let status = path_node(doc, &["status"])?;
    let array = field(doc, status, field_name)?;
    array_nodes(doc, array)
        .into_iter()
        .find(|&node| field_str(doc, node, "name") == Some(name))
}

fn format_ports(doc: &DynDoc, container: NodeId) -> String {
    let Some(ports) = field(doc, container, "ports") else {
        return "<none>".to_owned();
    };
    let items: Vec<String> = array_nodes(doc, ports)
        .into_iter()
        .filter_map(|port| {
            let number = field_i64(doc, port, "containerPort")?;
            let protocol = field_str(doc, port, "protocol").unwrap_or("TCP");
            Some(format!("{number}/{protocol}"))
        })
        .collect();
    if items.is_empty() {
        "<none>".to_owned()
    } else {
        items.join(", ")
    }
}

fn print_resource_block(
    doc: &DynDoc,
    resources: Option<NodeId>,
    field_name: &str,
    label: &str,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let pairs = resources
        .and_then(|node| field(doc, node, field_name))
        .map(|node| map_pairs(doc, node))
        .unwrap_or_default();
    if pairs.is_empty() {
        return dline(out, indent, label, "<none>");
    }
    section(out, indent, &format!("{label}:"))?;
    for (key, value) in pairs {
        dline(out, indent + 2, &key, &value)?;
    }
    Ok(())
}

fn resolve_pod_field_ref(pod: &DynDoc, field_path: &str) -> Option<String> {
    let path: &[&str] = match field_path {
        "metadata.name" => &["metadata", "name"],
        "metadata.namespace" => &["metadata", "namespace"],
        "metadata.uid" => &["metadata", "uid"],
        "spec.nodeName" => &["spec", "nodeName"],
        "status.podIP" => &["status", "podIP"],
        "status.hostIP" => &["status", "hostIP"],
        _ => return None,
    };
    path_str(pod, path).map(str::to_owned)
}

fn format_env_value_from(doc: &DynDoc, source: NodeId, pod_doc: Option<&DynDoc>) -> String {
    if let Some(secret) = field(doc, source, "secretKeyRef") {
        let key = field_str(doc, secret, "key").unwrap_or("");
        let name = field_str(doc, secret, "name").unwrap_or("");
        return format!("<set to the key '{key}' in secret '{name}'>");
    }
    if let Some(config_map) = field(doc, source, "configMapKeyRef") {
        let key = field_str(doc, config_map, "key").unwrap_or("");
        let name = field_str(doc, config_map, "name").unwrap_or("");
        return format!("<set to the key '{key}' of config map '{name}'>");
    }
    if let Some(field_ref) = field(doc, source, "fieldRef") {
        let field_path = field_str(doc, field_ref, "fieldPath").unwrap_or("");
        let api_version = field_str(doc, field_ref, "apiVersion")
            .filter(|value| !value.is_empty())
            .unwrap_or("v1");
        let resolved = pod_doc.and_then(|pod| resolve_pod_field_ref(pod, field_path));
        return match resolved {
            Some(value) if !value.is_empty() => {
                format!(" {value} ({api_version}:{field_path})")
            }
            _ => format!(" ({api_version}:{field_path})"),
        };
    }
    compact_value(doc, source)
}

fn print_environment(
    doc: &DynDoc,
    container: NodeId,
    pod_doc: Option<&DynDoc>,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(env) = field(doc, container, "env") else {
        return dline(out, indent, "Environment", "<none>");
    };
    let items = array_nodes(doc, env);
    if items.is_empty() {
        return dline(out, indent, "Environment", "<none>");
    }
    section(out, indent, "Environment:")?;
    let rows: Vec<(String, String)> = items
        .into_iter()
        .map(|item| {
            let key = field_str(doc, item, "name").unwrap_or("").to_owned();
            let value = if let Some(value) = field_str(doc, item, "value") {
                value.to_owned()
            } else if let Some(source) = field(doc, item, "valueFrom") {
                format_env_value_from(doc, source, pod_doc)
            } else {
                "<not set>".to_owned()
            };
            (key, value)
        })
        .collect();
    let width = rows
        .iter()
        .map(|(key, _)| key.len().saturating_add(1))
        .max()
        .unwrap_or(0)
        .saturating_add(2);
    for (key, value) in rows {
        let padding = width.saturating_sub(key.len().saturating_add(1));
        let line = format!("{}{key}:{}{value}", spaces(indent + 2), spaces(padding));
        write_line(out, &line)?;
    }
    Ok(())
}

fn print_mounts(
    doc: &DynDoc,
    container: NodeId,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(mounts) = field(doc, container, "volumeMounts") else {
        return dline(out, indent, "Mounts", "<none>");
    };
    let items = array_nodes(doc, mounts);
    if items.is_empty() {
        return dline(out, indent, "Mounts", "<none>");
    }
    section(out, indent, "Mounts:")?;
    for item in items {
        let path = field_str(doc, item, "mountPath").unwrap_or("");
        let name = field_str(doc, item, "name").unwrap_or("");
        let read_only = field_bool(doc, item, "readOnly").unwrap_or(false);
        let mode = if read_only { "ro" } else { "rw" };
        let line = format!("{}{path} from {name} ({mode})", spaces(indent + 2));
        write_line(out, &line)?;
    }
    Ok(())
}

fn print_containers(
    doc: &DynDoc,
    pod_spec: NodeId,
    field_name: &str,
    title: &str,
    pod_doc: Option<&DynDoc>,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(containers) = field(doc, pod_spec, field_name) else {
        return dline(out, indent, title, "<none>");
    };
    let items = array_nodes(doc, containers);
    if items.is_empty() {
        return dline(out, indent, title, "<none>");
    }
    section(out, indent, &format!("{title}:"))?;
    for container in items {
        let name = field_str(doc, container, "name").unwrap_or("");
        let line = format!("{}{name}:", spaces(indent + 2));
        write_line(out, &line)?;
        let field_indent = indent + 4;
        let image = field_str(doc, container, "image").unwrap_or("");
        dline(out, field_indent, "Image", image)?;
        let ports = format_ports(doc, container);
        dline(out, field_indent, "Ports", &ports)?;
        let status_entry = status_container(doc, "containerStatuses", name);
        let state = status_entry
            .and_then(|node| field(doc, node, "state"))
            .map_or_else(
                || "Waiting".to_owned(),
                |node| format_state(doc, Some(node)),
            );
        dline(out, field_indent, "State", &state)?;
        if let Some(node) = status_entry {
            if let Some(last_state) = field(doc, node, "lastState") {
                if doc
                    .object(last_state)
                    .is_some_and(|entries| !entries.is_empty())
                {
                    let last = format_state(doc, Some(last_state));
                    dline(out, field_indent, "Last State", &last)?;
                }
            }
            let ready = field_bool(doc, node, "ready").unwrap_or(false);
            dline(
                out,
                field_indent,
                "Ready",
                if ready { "True" } else { "False" },
            )?;
            let restarts = field_i64(doc, node, "restartCount").unwrap_or(0);
            dline(out, field_indent, "Restart Count", &restarts.to_string())?;
        }
        let resources = field(doc, container, "resources");
        print_resource_block(doc, resources, "limits", "Limits", field_indent, out)?;
        print_resource_block(doc, resources, "requests", "Requests", field_indent, out)?;
        let liveness = format_probe(field(doc, container, "livenessProbe"), doc);
        dline(out, field_indent, "Liveness", &liveness)?;
        let readiness = format_probe(field(doc, container, "readinessProbe"), doc);
        dline(out, field_indent, "Readiness", &readiness)?;
        print_environment(doc, container, pod_doc, field_indent, out)?;
        print_mounts(doc, container, field_indent, out)?;
    }
    Ok(())
}

fn print_volumes(
    doc: &DynDoc,
    pod_spec: NodeId,
    indent: usize,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(volumes) = field(doc, pod_spec, "volumes") else {
        return dline(out, indent, "Volumes", "<none>");
    };
    let items = array_nodes(doc, volumes);
    if items.is_empty() {
        return dline(out, indent, "Volumes", "<none>");
    }
    let mut rows = Vec::new();
    for volume in items {
        let name = field_str(doc, volume, "name").unwrap_or("").to_owned();
        let kind = doc.object(volume).map_or_else(
            || "Unknown".to_owned(),
            |entries| {
                entries
                    .iter()
                    .map(|entry| doc.entry_key(entry))
                    .find(|key| *key != "name")
                    .map_or("Unknown", volume_type_name)
                    .to_owned()
            },
        );
        rows.push(vec![name, kind]);
    }
    section(out, indent, "Volumes:")?;
    write_table(out, &["Name", "Type"], &rows, indent + 2)
}

fn volume_type_name(key: &str) -> &'static str {
    match key {
        "configMap" => "ConfigMap",
        "secret" => "Secret",
        "emptyDir" => "EmptyDir",
        "persistentVolumeClaim" => "PersistentVolumeClaim",
        "hostPath" => "HostPath",
        "projected" => "Projected",
        "downwardAPI" => "DownwardAPI",
        "csi" => "CSI",
        "nfs" => "NFS",
        "awsElasticBlockStore" => "AWSElasticBlockStore",
        "gcePersistentDisk" => "GCEPersistentDisk",
        "ephemeral" => "Ephemeral",
        _ => "Unknown",
    }
}

pub(crate) fn print_pod_template(
    doc: &DynDoc,
    template: NodeId,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    section(out, 0, "Pod Template:")?;
    if let Some(meta) = field(doc, template, "metadata") {
        let labels = field(doc, meta, "labels").map_or_else(
            || "<none>".to_owned(),
            |node| join_labels(&map_pairs(doc, node)),
        );
        let annotations = field(doc, meta, "annotations").map_or_else(
            || "<none>".to_owned(),
            |node| join_labels(&map_pairs(doc, node)),
        );
        dline(out, 2, "Labels", &labels)?;
        dline(out, 2, "Annotations", &annotations)?;
    }
    let Some(pod_spec) = field(doc, template, "spec") else {
        return Ok(());
    };
    print_containers(
        doc,
        pod_spec,
        "initContainers",
        "Init Containers",
        None,
        2,
        out,
    )?;
    print_containers(doc, pod_spec, "containers", "Containers", None, 2, out)?;
    print_volumes(doc, pod_spec, 2, out)?;
    if let Some(service_account) = field_str(doc, pod_spec, "serviceAccountName") {
        dline(out, 2, "Service Account", service_account)?;
    }
    Ok(())
}

fn event_section(extras: &Extras, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    if !extras.show_events {
        return Ok(());
    }
    if extras.events.is_empty() {
        return write_line(out, "Events:  <none>");
    }
    print_events_section(out, &extras.events)
}

fn print_description(
    doc: &DynDoc,
    kind: &str,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    match kind {
        "Pod" => print_pod(doc, extras, out),
        "Deployment"
        | "ReplicaSet"
        | "ReplicationController"
        | "StatefulSet"
        | "DaemonSet"
        | "Job"
        | "CronJob" => print_workload(doc, kind, extras, out),
        "Service" => print_service(doc, extras, out),
        "Endpoints" => print_endpoints(doc, out),
        "EndpointSlice" => print_endpoint_slice(doc, out),
        "Ingress" => print_ingress(doc, out),
        "NetworkPolicy" => print_network_policy(doc, out),
        "Node" => print_node(doc, extras, out),
        "ConfigMap" => print_configmap(doc, out),
        "Secret" => print_secret(doc, out),
        "ServiceAccount" => print_service_account(doc, out),
        "Namespace" => print_namespace(doc, extras, out),
        "PersistentVolume" => print_persistent_volume(doc, extras, out),
        "PersistentVolumeClaim" => print_pvc(doc, extras, out),
        "StorageClass" => print_storage_class(doc, out),
        "Role" | "ClusterRole" => print_role(doc, out),
        "RoleBinding" | "ClusterRoleBinding" => print_role_binding(doc, out),
        "HorizontalPodAutoscaler" => print_hpa(doc, extras, out),
        "PodDisruptionBudget" => print_pdb(doc, extras, out),
        "Event" => print_event(doc, out),
        _ => print_generic(doc, kind, extras, out),
    }
}

fn print_pod(doc: &DynDoc, extras: &Extras, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    let priority = path_node(doc, &["spec", "priority"])
        .map_or_else(|| "0".to_owned(), |node| compact_value(doc, node));
    dline(out, 0, "Priority", &priority)?;
    dline(
        out,
        0,
        "Node",
        path_str(doc, &["spec", "nodeName"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "Start Time",
        path_str(doc, &["status", "startTime"]).unwrap_or("<none>"),
    )?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "Status",
        path_str(doc, &["status", "phase"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "IP",
        path_str(doc, &["status", "podIP"]).unwrap_or("<none>"),
    )?;
    let controlled_by = path_node(doc, &["metadata", "ownerReferences"]).map_or_else(
        || "<none>".to_owned(),
        |owners| {
            array_nodes(doc, owners).first().map_or_else(
                || "<none>".to_owned(),
                |&owner| {
                    format!(
                        "{}/{}",
                        field_str(doc, owner, "kind").unwrap_or(""),
                        field_str(doc, owner, "name").unwrap_or("")
                    )
                },
            )
        },
    );
    dline(out, 0, "Controlled By", &controlled_by)?;
    if let Some(pod_spec) = path_node(doc, &["spec"]) {
        print_containers(
            doc,
            pod_spec,
            "initContainers",
            "Init Containers",
            Some(doc),
            0,
            out,
        )?;
        print_containers(doc, pod_spec, "containers", "Containers", Some(doc), 0, out)?;
        print_volumes(doc, pod_spec, 0, out)?;
        if let Some(tolerations) = field(doc, pod_spec, "tolerations") {
            let nodes = array_nodes(doc, tolerations);
            if nodes.is_empty() {
                dline(out, 2, "Tolerations", "<none>")?;
            } else {
                let rows: Vec<Vec<String>> = nodes
                    .into_iter()
                    .map(|node| {
                        vec![
                            field_str(doc, node, "key").unwrap_or("").to_owned(),
                            field_str(doc, node, "operator")
                                .unwrap_or("Equal")
                                .to_owned(),
                            field_str(doc, node, "effect").unwrap_or("").to_owned(),
                            field_str(doc, node, "value").unwrap_or("").to_owned(),
                        ]
                    })
                    .collect();
                section(out, 2, "Tolerations:")?;
                write_table(out, &["Key", "Operator", "Effect", "Value"], &rows, 4)?;
            }
        }
    }
    let conditions = path_node(doc, &["status", "conditions"]);
    print_conditions(doc, conditions, 0, out)?;
    dline(
        out,
        0,
        "QoS Class",
        path_str(doc, &["status", "qosClass"]).unwrap_or("<none>"),
    )?;
    event_section(extras, out)
}

#[allow(clippy::too_many_lines)]
fn print_workload(
    doc: &DynDoc,
    kind: &str,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let owners = owner_reference_strings(doc);
    if !owners.is_empty() {
        dline(out, 0, "Controlled By", &owners.join(", "))?;
    }
    let selector = path_node(doc, &["spec", "selector"])
        .map_or_else(|| "<none>".to_owned(), |node| selector_string(doc, node));
    let spec = path_node(doc, &["spec"]);
    let status = path_node(doc, &["status"]);
    if kind == "ReplicaSet" || kind == "ReplicationController" {
        let desired = spec
            .and_then(|node| field_i64(doc, node, "replicas"))
            .unwrap_or(1);
        let current = status
            .and_then(|node| field_i64(doc, node, "replicas"))
            .unwrap_or(0);
        let summary = format!("{current} current / {desired} desired");
        dline(out, 0, "Replicas", &summary)?;
        dline(out, 0, "Pods Status", &pods_status_summary(&extras.pods))?;
    } else if kind == "Deployment" || kind == "StatefulSet" {
        let desired = spec
            .and_then(|node| field_i64(doc, node, "replicas"))
            .unwrap_or(1);
        let updated = status
            .and_then(|node| field_i64(doc, node, "updatedReplicas"))
            .unwrap_or(0);
        let total = status
            .and_then(|node| field_i64(doc, node, "replicas"))
            .unwrap_or(0);
        let available = status
            .and_then(|node| field_i64(doc, node, "availableReplicas"))
            .or_else(|| status.and_then(|node| field_i64(doc, node, "readyReplicas")))
            .unwrap_or(0);
        let unavailable = (desired - available).max(0);
        let summary = format!(
            "{desired} desired | {updated} updated | {total} total | {available} available | {unavailable} unavailable"
        );
        dline(out, 0, "Replicas", &summary)?;
        if kind == "Deployment" {
            let strategy = spec.and_then(|node| field(doc, node, "strategy"));
            let strategy_type = strategy
                .and_then(|node| field_str(doc, node, "type"))
                .unwrap_or("RollingUpdate");
            dline(out, 0, "StrategyType", strategy_type)?;
            let min_ready = spec
                .and_then(|node| field_i64(doc, node, "minReadySeconds"))
                .unwrap_or(0);
            dline(out, 0, "MinReadySeconds", &min_ready.to_string())?;
            if let Some(rolling) = strategy.and_then(|node| field(doc, node, "rollingUpdate")) {
                let max_unavailable = field(doc, rolling, "maxUnavailable")
                    .map_or_else(|| "25%".to_owned(), |node| compact_value(doc, node));
                let max_surge = field(doc, rolling, "maxSurge")
                    .map_or_else(|| "25%".to_owned(), |node| compact_value(doc, node));
                let text = format!("{max_unavailable} max unavailable, {max_surge} max surge");
                dline(out, 0, "RollingUpdateStrategy", &text)?;
            }
            let revision_history = spec
                .and_then(|node| field_i64(doc, node, "revisionHistoryLimit"))
                .unwrap_or(10);
            dline(
                out,
                0,
                "RevisionHistoryLimit",
                &revision_history.to_string(),
            )?;
            let deadline = spec
                .and_then(|node| field_i64(doc, node, "progressDeadlineSeconds"))
                .unwrap_or(600);
            dline(out, 0, "ProgressDeadlineSeconds", &deadline.to_string())?;
        } else if kind == "StatefulSet" {
            let strategy_type = spec
                .and_then(|node| field(doc, node, "updateStrategy"))
                .and_then(|node| field_str(doc, node, "type"))
                .unwrap_or("RollingUpdate");
            dline(out, 0, "Update Strategy", strategy_type)?;
            let management = spec
                .and_then(|node| field_str(doc, node, "podManagementPolicy"))
                .unwrap_or("OrderedReady");
            dline(out, 0, "Pod Management Policy", management)?;
            if let Some(service) = spec.and_then(|node| field_str(doc, node, "serviceName")) {
                dline(out, 0, "Service", service)?;
            }
        }
    } else if kind == "DaemonSet" {
        let desired = status
            .and_then(|node| field_i64(doc, node, "desiredNumberScheduled"))
            .unwrap_or(0);
        let updated = status
            .and_then(|node| field_i64(doc, node, "updatedNumberScheduled"))
            .unwrap_or(0);
        let available = status
            .and_then(|node| field_i64(doc, node, "numberAvailable"))
            .unwrap_or(0);
        let misscheduled = status
            .and_then(|node| field_i64(doc, node, "numberMisscheduled"))
            .unwrap_or(0);
        dline(
            out,
            0,
            "Desired Number of Nodes Scheduled",
            &desired.to_string(),
        )?;
        dline(
            out,
            0,
            "Number of Nodes Scheduled with Up-to-date Pods",
            &updated.to_string(),
        )?;
        dline(
            out,
            0,
            "Number of Nodes Scheduled with Available Pods",
            &available.to_string(),
        )?;
        dline(
            out,
            0,
            "Number of Nodes Misscheduled",
            &misscheduled.to_string(),
        )?;
        let strategy_type = spec
            .and_then(|node| field(doc, node, "updateStrategy"))
            .and_then(|node| field_str(doc, node, "type"))
            .unwrap_or("RollingUpdate");
        dline(out, 0, "Update Strategy", strategy_type)?;
    } else if kind == "Job" {
        let parallelism = spec
            .and_then(|node| field_i64(doc, node, "parallelism"))
            .unwrap_or(1);
        let completions = spec
            .and_then(|node| field_i64(doc, node, "completions"))
            .unwrap_or(1);
        dline(out, 0, "Parallelism", &parallelism.to_string())?;
        dline(out, 0, "Completions", &completions.to_string())?;
        if let Some(start) = status.and_then(|node| field_str(doc, node, "startTime")) {
            dline(out, 0, "Start Time", start)?;
        }
        if let Some(completed) = status.and_then(|node| field_str(doc, node, "completionTime")) {
            dline(out, 0, "Completed At", completed)?;
        }
        let succeeded = status
            .and_then(|node| field_i64(doc, node, "succeeded"))
            .unwrap_or(0);
        dline(out, 0, "Succeeded", &succeeded.to_string())?;
    } else if kind == "CronJob" {
        let schedule = spec
            .and_then(|node| field_str(doc, node, "schedule"))
            .unwrap_or("");
        dline(out, 0, "Schedule", schedule)?;
        let suspend = spec
            .and_then(|node| field_bool(doc, node, "suspend"))
            .unwrap_or(false);
        dline(out, 0, "Suspend", if suspend { "True" } else { "False" })?;
        let concurrency = spec
            .and_then(|node| field_str(doc, node, "concurrencyPolicy"))
            .unwrap_or("Allow");
        dline(out, 0, "Concurrency Policy", concurrency)?;
        if let Some(last) = status.and_then(|node| field_str(doc, node, "lastScheduleTime")) {
            dline(out, 0, "Last Schedule Time", last)?;
        }
    }
    dline(out, 0, "Selector", &selector)?;
    if kind == "Deployment" {
        print_deployment_replicasets(doc, &extras.replicasets, out)?;
    }
    let template = if kind == "CronJob" {
        path_node(doc, &["spec", "jobTemplate", "spec", "template"])
    } else {
        path_node(doc, &["spec", "template"])
    };
    if let Some(template) = template {
        print_pod_template(doc, template, out)?;
    }
    let conditions = status.and_then(|node| field(doc, node, "conditions"));
    if conditions.is_some() {
        print_conditions(doc, conditions, 0, out)?;
    }
    event_section(extras, out)
}

fn owner_reference_strings(doc: &DynDoc) -> Vec<String> {
    let Some(owners) = path_node(doc, &["metadata", "ownerReferences"]) else {
        return Vec::new();
    };
    array_nodes(doc, owners)
        .into_iter()
        .map(|owner| {
            format!(
                "{}/{}",
                field_str(doc, owner, "kind").unwrap_or(""),
                field_str(doc, owner, "name").unwrap_or("")
            )
        })
        .collect()
}

fn pods_status_summary(pods: &[DynDoc]) -> String {
    let mut running = 0usize;
    let mut waiting = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    for pod in pods {
        match path_str(pod, &["status", "phase"]).unwrap_or("") {
            "Running" => running += 1,
            "Succeeded" => succeeded += 1,
            "Failed" => failed += 1,
            _ => waiting += 1,
        }
    }
    format!("{running} Running / {waiting} Waiting / {succeeded} Succeeded / {failed} Failed")
}

fn replicaset_belongs_to_deployment(rs: &DynDoc, deployment: &DynDoc) -> bool {
    let dep_name = doc_name(deployment).unwrap_or("");
    let dep_uid = doc_uid(deployment).unwrap_or("");
    let mut saw_deployment_owner = false;
    if let Some(owners) = path_node(rs, &["metadata", "ownerReferences"]) {
        for owner in array_nodes(rs, owners) {
            let owner_uid = field_str(rs, owner, "uid").unwrap_or("");
            let owner_name = field_str(rs, owner, "name").unwrap_or("");
            let owner_kind = field_str(rs, owner, "kind").unwrap_or("");
            if !dep_uid.is_empty() && owner_uid == dep_uid {
                return true;
            }
            if owner_kind == "Deployment" || owner_kind.is_empty() {
                saw_deployment_owner = true;
                if !dep_name.is_empty() && owner_name == dep_name {
                    return true;
                }
            }
        }
    }
    if saw_deployment_owner {
        return false;
    }
    let Some(match_labels) = path_node(deployment, &["spec", "selector", "matchLabels"])
        .or_else(|| path_node(deployment, &["spec", "selector"]))
    else {
        return false;
    };
    let selector_pairs = map_pairs(deployment, match_labels);
    if selector_pairs.is_empty() {
        return false;
    }
    let Some(rs_labels) = path_node(rs, &["metadata", "labels"]) else {
        return false;
    };
    let rs_pairs = map_pairs(rs, rs_labels);
    selector_pairs
        .iter()
        .all(|(key, value)| rs_pairs.iter().any(|(k, v)| k == key && v == value))
}

fn replicaset_revision(rs: &DynDoc) -> u64 {
    path_str(
        rs,
        &[
            "metadata",
            "annotations",
            "deployment.kubernetes.io/revision",
        ],
    )
    .and_then(|raw| raw.trim().parse::<u64>().ok())
    .unwrap_or(0)
}

fn replicaset_summary(rs: &DynDoc) -> String {
    let name = doc_name(rs).unwrap_or("");
    let desired = path_node(rs, &["spec", "replicas"])
        .and_then(|node| rs.as_i64(node))
        .unwrap_or(1);
    let ready = path_node(rs, &["status", "readyReplicas"])
        .and_then(|node| rs.as_i64(node))
        .unwrap_or(0);
    format!("{name} ({ready}/{desired} replicas created)")
}

fn print_deployment_replicasets(
    deployment: &DynDoc,
    replicasets: &[DynDoc],
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let mut matching: Vec<&DynDoc> = replicasets
        .iter()
        .filter(|rs| replicaset_belongs_to_deployment(rs, deployment))
        .collect();
    matching.sort_by_key(|rs| {
        (
            replicaset_revision(rs),
            path_str(rs, &["metadata", "creationTimestamp"])
                .unwrap_or("")
                .to_owned(),
            doc_name(rs).unwrap_or("").to_owned(),
        )
    });
    let Some(newest) = matching.pop() else {
        write_line(out, "OldReplicaSets:  <none>")?;
        return write_line(out, "NewReplicaSet:   <none>");
    };
    let mut old: Vec<String> = matching
        .into_iter()
        .filter(|rs| {
            let desired = path_node(rs, &["spec", "replicas"])
                .and_then(|node| rs.as_i64(node))
                .unwrap_or(0);
            let current = path_node(rs, &["status", "replicas"])
                .and_then(|node| rs.as_i64(node))
                .unwrap_or(0);
            desired > 0 || current > 0
        })
        .map(replicaset_summary)
        .collect();
    old.sort();
    let old_text = if old.is_empty() {
        "<none>".to_owned()
    } else {
        old.join(", ")
    };
    write_line(out, &format!("OldReplicaSets:  {old_text}"))?;
    write_line(
        out,
        &format!("NewReplicaSet:   {}", replicaset_summary(newest)),
    )
}

fn endpoints_summary(doc: &DynDoc) -> String {
    let Some(subsets) = path_node(doc, &["subsets"]) else {
        return "<none>".to_owned();
    };
    let mut endpoints = Vec::new();
    for subset in array_nodes(doc, subsets) {
        let addresses = field(doc, subset, "addresses")
            .map(|node| {
                array_nodes(doc, node)
                    .into_iter()
                    .filter_map(|addr| field_str(doc, addr, "ip").map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let ports: Vec<String> = field(doc, subset, "ports")
            .map(|node| {
                array_nodes(doc, node)
                    .into_iter()
                    .filter_map(|port| {
                        let number = field_i64(doc, port, "port")?;
                        let protocol = field_str(doc, port, "protocol").unwrap_or("TCP");
                        Some(format!("{number}/{protocol}"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for address in &addresses {
            if ports.is_empty() {
                endpoints.push(address.clone());
            } else {
                for port in &ports {
                    endpoints.push(format!("{address}:{port}"));
                }
            }
        }
    }
    if endpoints.is_empty() {
        "<none>".to_owned()
    } else {
        endpoints.join(", ")
    }
}

fn print_service(
    doc: &DynDoc,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let selector = path_node(doc, &["spec", "selector"])
        .map_or_else(|| "<none>".to_owned(), |node| map_compact(doc, Some(node)));
    dline(out, 0, "Selector", &selector)?;
    let service_type = path_str(doc, &["spec", "type"]).unwrap_or("ClusterIP");
    dline(out, 0, "Type", service_type)?;
    let cluster_ip = path_str(doc, &["spec", "clusterIP"]).unwrap_or("<none>");
    dline(out, 0, "IP", cluster_ip)?;
    if let Some(cluster_ips) = path_node(doc, &["spec", "clusterIPs"]) {
        let text = compact_value(doc, cluster_ips);
        if !text.is_empty() {
            dline(out, 0, "IPs", &text)?;
        }
    }
    if let Some(ingress) = path_node(doc, &["status", "loadBalancer", "ingress"]) {
        let entries: Vec<String> = array_nodes(doc, ingress)
            .into_iter()
            .map(|node| {
                field_str(doc, node, "ip")
                    .or_else(|| field_str(doc, node, "hostname"))
                    .unwrap_or("")
                    .to_owned()
            })
            .collect();
        if !entries.is_empty() {
            dline(out, 0, "LoadBalancer Ingress", &entries.join(", "))?;
        }
    }
    if service_type == "ExternalName" {
        dline(
            out,
            0,
            "ExternalName",
            path_str(doc, &["spec", "externalName"]).unwrap_or("<none>"),
        )?;
    }
    if let Some(ports) = path_node(doc, &["spec", "ports"]) {
        for port in array_nodes(doc, ports) {
            let number = field_i64(doc, port, "port").unwrap_or(0);
            let protocol = field_str(doc, port, "protocol").unwrap_or("TCP");
            dline(out, 0, "Port", &format!("{number}/{protocol}"))?;
            let target = field(doc, port, "targetPort")
                .map_or_else(|| number.to_string(), |node| compact_value(doc, node));
            dline(out, 0, "TargetPort", &format!("{target}/{protocol}"))?;
            if let Some(node_port) = field_i64(doc, port, "nodePort") {
                dline(out, 0, "NodePort", &format!("{node_port}/{protocol}"))?;
            }
            if let Some(name) = field_str(doc, port, "name") {
                dline(out, 0, "Port Name", name)?;
            }
        }
    }
    let endpoints = extras
        .endpoints
        .as_ref()
        .map_or_else(|| "<none>".to_owned(), endpoints_summary);
    dline(out, 0, "Endpoints", &endpoints)?;
    let affinity = path_str(doc, &["spec", "sessionAffinity"]).unwrap_or("None");
    dline(out, 0, "Session Affinity", affinity)?;
    if let Some(policy) = path_str(doc, &["spec", "externalTrafficPolicy"]) {
        dline(out, 0, "External Traffic Policy", policy)?;
    }
    event_section(extras, out)
}

fn print_endpoints(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let Some(subsets) = path_node(doc, &["subsets"]) else {
        return dline(out, 0, "Subsets", "<none>");
    };
    let mut rows = Vec::new();
    for subset in array_nodes(doc, subsets) {
        let addresses = field(doc, subset, "addresses")
            .map(|node| {
                array_nodes(doc, node)
                    .into_iter()
                    .filter_map(|addr| field_str(doc, addr, "ip").map(str::to_owned))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let ports = field(doc, subset, "ports")
            .map(|node| {
                array_nodes(doc, node)
                    .into_iter()
                    .filter_map(|port| {
                        let number = field_i64(doc, port, "port")?;
                        let protocol = field_str(doc, port, "protocol").unwrap_or("TCP");
                        Some(format!("{number}/{protocol}"))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        rows.push(vec![addresses, ports]);
    }
    if rows.is_empty() {
        return dline(out, 0, "Subsets", "<none>");
    }
    section(out, 0, "Subsets:")?;
    write_table(out, &["Addresses", "Ports"], &rows, 2)
}

fn print_endpoint_slice(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "Address Type",
        path_str(doc, &["addressType"]).unwrap_or("<none>"),
    )?;
    if let Some(endpoints) = path_node(doc, &["endpoints"]) {
        let mut rows = Vec::new();
        for endpoint in array_nodes(doc, endpoints) {
            let addresses = field(doc, endpoint, "addresses")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            let conditions = field(doc, endpoint, "conditions")
                .map_or_else(|| "<none>".to_owned(), |node| map_compact(doc, Some(node)));
            let hostname = field_str(doc, endpoint, "hostname").unwrap_or("");
            let target = field(doc, endpoint, "targetRef")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            rows.push(vec![addresses, conditions, hostname.to_owned(), target]);
        }
        if !rows.is_empty() {
            section(out, 0, "Endpoints:")?;
            write_table(
                out,
                &["Addresses", "Conditions", "Hostname", "TargetRef"],
                &rows,
                2,
            )?;
        }
    }
    if let Some(ports) = path_node(doc, &["ports"]) {
        let mut rows = Vec::new();
        for port in array_nodes(doc, ports) {
            rows.push(vec![
                field_str(doc, port, "name").unwrap_or("").to_owned(),
                field_i64(doc, port, "port").map_or_else(String::new, |value| value.to_string()),
                field_str(doc, port, "protocol").unwrap_or("TCP").to_owned(),
                field_i64(doc, port, "appProtocol")
                    .map_or_else(String::new, |value| value.to_string()),
            ]);
        }
        if !rows.is_empty() {
            section(out, 0, "Ports:")?;
            write_table(out, &["Name", "Port", "Protocol", "AppProtocol"], &rows, 2)?;
        }
    }
    Ok(())
}

fn print_ingress(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(class) = path_str(doc, &["spec", "ingressClassName"]) {
        dline(out, 0, "Ingress Class", class)?;
    }
    if let Some(default_backend) = path_node(doc, &["spec", "defaultBackend"]) {
        dline(
            out,
            0,
            "Default Backend",
            &compact_backend(doc, default_backend),
        )?;
    }
    if let Some(rules) = path_node(doc, &["spec", "rules"]) {
        let mut rows = Vec::new();
        for rule in array_nodes(doc, rules) {
            let host = field_str(doc, rule, "host").unwrap_or("*").to_owned();
            let paths = field(doc, rule, "http").and_then(|http| field(doc, http, "paths"));
            if let Some(paths) = paths {
                for path in array_nodes(doc, paths) {
                    let path_text = field_str(doc, path, "path").unwrap_or("/").to_owned();
                    let backend = field(doc, path, "backend")
                        .map_or_else(|| "<none>".to_owned(), |node| compact_backend(doc, node));
                    rows.push(vec![host.clone(), path_text, backend]);
                }
            } else {
                rows.push(vec![host, "*".to_owned(), "<none>".to_owned()]);
            }
        }
        if !rows.is_empty() {
            section(out, 0, "Rules:")?;
            write_table(out, &["Host", "Path", "Backend"], &rows, 2)?;
        }
    }
    if let Some(tls) = path_node(doc, &["spec", "tls"]) {
        let mut rows = Vec::new();
        for entry in array_nodes(doc, tls) {
            let hosts = field(doc, entry, "hosts")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            let secret = field_str(doc, entry, "secretName").unwrap_or("");
            rows.push(vec![hosts, secret.to_owned()]);
        }
        if !rows.is_empty() {
            section(out, 0, "TLS:")?;
            write_table(out, &["Hosts", "Secret"], &rows, 2)?;
        }
    }
    if let Some(ingress) = path_node(doc, &["status", "loadBalancer", "ingress"]) {
        let entries: Vec<String> = array_nodes(doc, ingress)
            .into_iter()
            .map(|node| {
                field_str(doc, node, "ip")
                    .or_else(|| field_str(doc, node, "hostname"))
                    .unwrap_or("")
                    .to_owned()
            })
            .collect();
        if !entries.is_empty() {
            dline(out, 0, "LoadBalancer", &entries.join(", "))?;
        }
    }
    Ok(())
}

fn compact_backend(doc: &DynDoc, backend: NodeId) -> String {
    if let Some(service) = field(doc, backend, "service") {
        let name = field_str(doc, service, "name").unwrap_or("");
        let port = field(doc, service, "port")
            .map(|port| {
                field_i64(doc, port, "number")
                    .or_else(|| field_i64(doc, port, "number"))
                    .map_or_else(
                        || field_str(doc, port, "name").unwrap_or("").to_owned(),
                        |number| number.to_string(),
                    )
            })
            .unwrap_or_default();
        if port.is_empty() {
            return name.to_string();
        }
        return format!("{name}:{port}");
    }
    if let Some(resource) = field(doc, backend, "resource") {
        let kind = field_str(doc, resource, "kind").unwrap_or("");
        let name = field_str(doc, resource, "name").unwrap_or("");
        return format!("{kind}/{name}");
    }
    compact_value(doc, backend)
}

fn print_network_policy(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let selector = path_node(doc, &["spec", "podSelector"])
        .map_or_else(|| "<none>".to_owned(), |node| selector_string(doc, node));
    dline(out, 0, "PodSelector", &selector)?;
    let types = path_node(doc, &["spec", "policyTypes"])
        .map(|node| compact_value(doc, node))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "<none>".to_owned());
    dline(out, 0, "Policy Types", &types)?;
    for (title, field_name) in [("Ingress Rules", "ingress"), ("Egress Rules", "egress")] {
        if let Some(rules) = path_node(doc, &["spec", field_name]) {
            let items = array_nodes(doc, rules);
            if items.is_empty() {
                dline(out, 0, title, "<none>")?;
            } else {
                section(out, 0, &format!("{title}:"))?;
                for rule in items {
                    let peer = field(doc, rule, "from")
                        .or_else(|| field(doc, rule, "to"))
                        .map_or_else(|| "<all>".to_owned(), |node| compact_value(doc, node));
                    let ports = field(doc, rule, "ports")
                        .map_or_else(|| "<all>".to_owned(), |node| compact_value(doc, node));
                    write_line(out, &format!("  Peers: {peer}"))?;
                    write_line(out, &format!("  Ports: {ports}"))?;
                }
            }
        }
    }
    Ok(())
}

fn print_named_map(
    doc: &DynDoc,
    node: Option<NodeId>,
    title: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let pairs = node.map(|id| map_pairs(doc, id)).unwrap_or_default();
    if pairs.is_empty() {
        return dline(out, 0, title, "<none>");
    }
    section(out, 0, &format!("{title}:"))?;
    for (key, value) in pairs {
        dline(out, 2, &key, &value)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn print_node(
    doc: &DynDoc,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    let labels_node = path_node(doc, &["metadata", "labels"]);
    let roles: Vec<String> = labels_node
        .map(|node| {
            map_pairs(doc, node)
                .into_iter()
                .filter_map(|(key, _)| {
                    key.strip_prefix("node-role.kubernetes.io/").map(|role| {
                        if role.is_empty() {
                            "control-plane".to_owned()
                        } else {
                            role.to_owned()
                        }
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    dline(
        out,
        0,
        "Roles",
        &if roles.is_empty() {
            "<none>".to_owned()
        } else {
            roles.join(",")
        },
    )?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "CreationTimestamp",
        path_str(doc, &["metadata", "creationTimestamp"]).unwrap_or("<none>"),
    )?;
    if let Some(taints) = path_node(doc, &["spec", "taints"]) {
        let items = array_nodes(doc, taints);
        if items.is_empty() {
            dline(out, 0, "Taints", "<none>")?;
        } else {
            let rows: Vec<Vec<String>> = items
                .into_iter()
                .map(|taint| {
                    vec![
                        field_str(doc, taint, "key").unwrap_or("").to_owned(),
                        field_str(doc, taint, "value").unwrap_or("").to_owned(),
                        field_str(doc, taint, "effect").unwrap_or("").to_owned(),
                    ]
                })
                .collect();
            section(out, 0, "Taints:")?;
            write_table(out, &["Key", "Value", "Effect"], &rows, 2)?;
        }
    } else {
        dline(out, 0, "Taints", "<none>")?;
    }
    let unschedulable = path_bool_compat(doc, &["spec", "unschedulable"]).unwrap_or(false);
    dline(
        out,
        0,
        "Unschedulable",
        if unschedulable { "true" } else { "false" },
    )?;
    if let Some(conditions) = path_node(doc, &["status", "conditions"]) {
        let items = array_nodes(doc, conditions);
        if !items.is_empty() {
            let rows: Vec<Vec<String>> = items
                .into_iter()
                .map(|condition| {
                    vec![
                        field_str(doc, condition, "type").unwrap_or("").to_owned(),
                        field_str(doc, condition, "status").unwrap_or("").to_owned(),
                        field_str(doc, condition, "lastHeartbeatTime")
                            .unwrap_or("")
                            .to_owned(),
                        field_str(doc, condition, "lastTransitionTime")
                            .unwrap_or("")
                            .to_owned(),
                        field_str(doc, condition, "reason").unwrap_or("").to_owned(),
                        field_str(doc, condition, "message")
                            .unwrap_or("")
                            .to_owned(),
                    ]
                })
                .collect();
            section(out, 0, "Conditions:")?;
            write_table(
                out,
                &[
                    "Type",
                    "Status",
                    "Last Heartbeat Time",
                    "Last Transition Time",
                    "Reason",
                    "Message",
                ],
                &rows,
                2,
            )?;
        } else {
            dline(out, 0, "Conditions", "<none>")?;
        }
    } else {
        dline(out, 0, "Conditions", "<none>")?;
    }
    let addresses = path_node(doc, &["status", "addresses"])
        .map(|node| {
            array_nodes(doc, node)
                .into_iter()
                .map(|address| {
                    vec![
                        field_str(doc, address, "type").unwrap_or("").to_owned(),
                        field_str(doc, address, "address").unwrap_or("").to_owned(),
                    ]
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        dline(out, 0, "Addresses", "<none>")?;
    } else {
        section(out, 0, "Addresses:")?;
        write_table(out, &["Type", "Address"], &addresses, 2)?;
    }
    print_named_map(
        doc,
        path_node(doc, &["status", "capacity"]),
        "Capacity",
        out,
    )?;
    print_named_map(
        doc,
        path_node(doc, &["status", "allocatable"]),
        "Allocatable",
        out,
    )?;
    print_named_map(
        doc,
        path_node(doc, &["status", "nodeInfo"]),
        "System Info",
        out,
    )?;
    print_node_pods(&extras.pods, out)?;
    event_section(extras, out)
}

fn path_bool_compat(doc: &DynDoc, keys: &[&str]) -> Option<bool> {
    path_node(doc, keys).and_then(|id| doc.as_bool(id))
}

fn print_node_pods(pods: &[DynDoc], out: &mut impl std::io::Write) -> Result<(), CmdError> {
    if pods.is_empty() {
        return dline(out, 0, "Non-terminated Pods", "<none>");
    }
    let mut rows = Vec::new();
    for pod in pods {
        let phase = path_str(pod, &["status", "phase"]).unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        let namespace = doc_namespace(pod).unwrap_or("default").to_owned();
        let name = doc_name(pod).unwrap_or("").to_owned();
        let (cpu_req, cpu_lim, mem_req, mem_lim) = pod_resource_totals(pod);
        let age = path_str(pod, &["metadata", "creationTimestamp"])
            .map_or_else(|| "<unknown>".to_owned(), format_age);
        rows.push(vec![
            namespace,
            name,
            format_cpu_millis(cpu_req),
            format_cpu_millis(cpu_lim),
            format_memory_mib(mem_req),
            format_memory_mib(mem_lim),
            age,
        ]);
    }
    if rows.is_empty() {
        return dline(out, 0, "Non-terminated Pods", "<none>");
    }
    rows.sort();
    section(out, 0, "Non-terminated Pods:")?;
    write_table(
        out,
        &[
            "Namespace",
            "Name",
            "CPU Requests",
            "CPU Limits",
            "Memory Requests",
            "Memory Limits",
            "Age",
        ],
        &rows,
        2,
    )
}

fn pod_resource_totals(pod: &DynDoc) -> (f64, f64, f64, f64) {
    let mut cpu_req = 0.0;
    let mut cpu_lim = 0.0;
    let mut mem_req = 0.0;
    let mut mem_lim = 0.0;
    let Some(containers) = path_node(pod, &["spec", "containers"]) else {
        return (0.0, 0.0, 0.0, 0.0);
    };
    for container in array_nodes(pod, containers) {
        if let Some(resources) = field(pod, container, "resources") {
            if let Some(requests) = field(pod, resources, "requests") {
                if let Some(cpu) = field_str(pod, requests, "cpu") {
                    cpu_req += quantity_number(cpu).unwrap_or(0.0);
                }
                if let Some(mem) = field_str(pod, requests, "memory") {
                    mem_req += quantity_number(mem).unwrap_or(0.0);
                }
            }
            if let Some(limits) = field(pod, resources, "limits") {
                if let Some(cpu) = field_str(pod, limits, "cpu") {
                    cpu_lim += quantity_number(cpu).unwrap_or(0.0);
                }
                if let Some(mem) = field_str(pod, limits, "memory") {
                    mem_lim += quantity_number(mem).unwrap_or(0.0);
                }
            }
        }
    }
    (cpu_req, cpu_lim, mem_req, mem_lim)
}

fn format_cpu_millis(cores: f64) -> String {
    let millis = (cores * 1000.0).round() as i64;
    if millis == 0 {
        "0".to_owned()
    } else {
        format!("{millis}m")
    }
}

fn format_memory_mib(bytes: f64) -> String {
    let mib = (bytes / (1024.0 * 1024.0)).round() as i64;
    if mib == 0 {
        "0".to_owned()
    } else {
        format!("{mib}Mi")
    }
}

fn print_configmap(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(data) = path_node(doc, &["data"]) {
        let pairs = map_pairs(doc, data);
        if pairs.is_empty() {
            dline(out, 0, "Data", "<none>")?;
        } else {
            section(out, 0, "Data:")?;
            for (key, value) in pairs {
                dline(out, 2, &key, &value)?;
            }
        }
    }
    if let Some(binary) = path_node(doc, &["binaryData"]) {
        let pairs = map_pairs(doc, binary);
        if !pairs.is_empty() {
            section(out, 0, "BinaryData:")?;
            for (key, value) in pairs {
                dline(out, 2, &key, &format!("{} bytes", value.len()))?;
            }
        }
    }
    Ok(())
}

fn print_secret(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    dline(out, 0, "Type", path_str(doc, &["type"]).unwrap_or("Opaque"))?;
    if let Some(data) = path_node(doc, &["data"]) {
        let pairs = map_pairs(doc, data);
        if pairs.is_empty() {
            dline(out, 0, "Data", "<none>")?;
        } else {
            section(out, 0, "Data:")?;
            for (key, value) in pairs {
                let size =
                    kctl_kubeconfig::decode_base64(&value).map_or(value.len(), |bytes| bytes.len());
                dline(out, 2, &key, &format!("{size} bytes"))?;
            }
        }
    }
    Ok(())
}

fn print_service_account(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let image_pull = path_node(doc, &["imagePullSecrets"])
        .map(|node| {
            array_nodes(doc, node)
                .into_iter()
                .filter_map(|item| field_str(doc, item, "name").map(str::to_owned))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "<none>".to_owned());
    dline(out, 0, "Image pull secrets", &image_pull)?;
    let mountable = path_node(doc, &["secrets"])
        .map(|node| {
            array_nodes(doc, node)
                .into_iter()
                .filter_map(|item| field_str(doc, item, "name").map(str::to_owned))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "<none>".to_owned());
    dline(out, 0, "Mountable secrets", &mountable)?;
    let automount = path_bool_compat(doc, &["automountServiceAccountToken"])
        .map(|value| if value { "true" } else { "false" });
    if let Some(automount) = automount {
        dline(out, 0, "Automount ServiceAccount Token", automount)?;
    }
    Ok(())
}

fn print_namespace(
    doc: &DynDoc,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "Status",
        path_str(doc, &["status", "phase"]).unwrap_or("Active"),
    )?;
    if let Some(conditions) = path_node(doc, &["status", "conditions"]) {
        print_conditions(doc, Some(conditions), 0, out)?;
    }
    if extras.resource_quotas.is_empty() {
        write_line(out, "No resource quota.")?;
    } else {
        section(out, 0, "Resource Quotas:")?;
        for quota in &extras.resource_quotas {
            let name = doc_name(quota).unwrap_or("");
            let hard = path_node(quota, &["spec", "hard"]).map_or_else(
                || "<none>".to_owned(),
                |node| map_compact(quota, Some(node)),
            );
            dline(out, 2, "Name", name)?;
            dline(out, 2, "Hard", &hard)?;
        }
    }
    if extras.limit_ranges.is_empty() {
        write_line(out, "No LimitRange resource.")?;
    } else {
        section(out, 0, "LimitRange:")?;
        for limit_range in &extras.limit_ranges {
            let name = doc_name(limit_range).unwrap_or("");
            let limits = path_node(limit_range, &["spec", "limits"]).map_or_else(
                || "<none>".to_owned(),
                |node| compact_value(limit_range, node),
            );
            dline(out, 2, "Name", name)?;
            dline(out, 2, "Limits", &limits)?;
        }
    }
    Ok(())
}

fn print_persistent_volume(
    doc: &DynDoc,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(finalizers) = path_node(doc, &["metadata", "finalizers"]) {
        let text = compact_value(doc, finalizers);
        dline(
            out,
            0,
            "Finalizers",
            if text.is_empty() { "<none>" } else { &text },
        )?;
    }
    dline(
        out,
        0,
        "StorageClass",
        path_str(doc, &["spec", "storageClassName"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "Status",
        path_str(doc, &["status", "phase"]).unwrap_or("Pending"),
    )?;
    let claim = path_node(doc, &["spec", "claimRef"]).map_or_else(
        || "<none>".to_owned(),
        |claim| {
            format!(
                "{}/{}",
                field_str(doc, claim, "namespace").unwrap_or(""),
                field_str(doc, claim, "name").unwrap_or("")
            )
        },
    );
    dline(out, 0, "Claim", &claim)?;
    dline(
        out,
        0,
        "Reclaim Policy",
        path_str(doc, &["spec", "persistentVolumeReclaimPolicy"]).unwrap_or("Retain"),
    )?;
    dline(
        out,
        0,
        "Access Modes",
        &path_node(doc, &["spec", "accessModes"])
            .map(|node| compact_value(doc, node))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "<none>".to_owned()),
    )?;
    dline(
        out,
        0,
        "Capacity",
        &path_node(doc, &["spec", "capacity"])
            .map_or_else(|| "<none>".to_owned(), |node| map_compact(doc, Some(node))),
    )?;
    if let Some(message) = path_str(doc, &["status", "message"]) {
        dline(out, 0, "Message", message)?;
    }
    if let Some(source) = path_node(doc, &["spec", "persistentVolumeSource"]) {
        dline(out, 0, "Source", &map_compact(doc, Some(source)))?;
    }
    let conditions = path_node(doc, &["status", "conditions"]);
    print_conditions(doc, conditions, 0, out)?;
    event_section(extras, out)
}

fn print_pvc(doc: &DynDoc, extras: &Extras, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "StorageClass",
        path_str(doc, &["spec", "storageClassName"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "Status",
        path_str(doc, &["status", "phase"]).unwrap_or("Pending"),
    )?;
    dline(
        out,
        0,
        "Volume",
        path_str(doc, &["spec", "volumeName"]).unwrap_or(""),
    )?;
    dline(
        out,
        0,
        "Capacity",
        &path_node(doc, &["status", "capacity"])
            .map_or_else(|| "<none>".to_owned(), |node| map_compact(doc, Some(node))),
    )?;
    dline(
        out,
        0,
        "Access Modes",
        &path_node(doc, &["spec", "accessModes"])
            .map(|node| compact_value(doc, node))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "<none>".to_owned()),
    )?;
    dline(
        out,
        0,
        "VolumeMode",
        path_str(doc, &["spec", "volumeMode"]).unwrap_or("Filesystem"),
    )?;
    let claim = doc_name(doc).unwrap_or("");
    let mounted: Vec<String> = extras
        .pods
        .iter()
        .filter(|pod| pod_mounts_claim(pod, claim))
        .filter_map(|pod| doc_name(pod).map(str::to_owned))
        .collect();
    let mounted_by = if mounted.is_empty() {
        "<none>".to_owned()
    } else {
        mounted.join(", ")
    };
    dline(out, 0, "Mounted By", &mounted_by)?;
    let conditions = path_node(doc, &["status", "conditions"]);
    print_conditions(doc, conditions, 0, out)?;
    event_section(extras, out)
}

fn pod_mounts_claim(pod: &DynDoc, claim: &str) -> bool {
    if claim.is_empty() {
        return false;
    }
    let Some(volumes) = path_node(pod, &["spec", "volumes"]) else {
        return false;
    };
    array_nodes(pod, volumes).into_iter().any(|volume| {
        field(pod, volume, "persistentVolumeClaim")
            .and_then(|node| field_str(pod, node, "claimName"))
            == Some(claim)
    })
}

fn print_storage_class(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    let is_default = path_str(
        doc,
        &[
            "metadata",
            "annotations",
            "storageclass.kubernetes.io/is-default-class",
        ],
    ) == Some("true")
        || path_str(
            doc,
            &[
                "metadata",
                "annotations",
                "storageclass.beta.kubernetes.io/is-default-class",
            ],
        ) == Some("true");
    dline(
        out,
        0,
        "IsDefaultClass",
        if is_default { "true" } else { "false" },
    )?;
    print_labels_annotations(doc, 0, out)?;
    dline(
        out,
        0,
        "Provisioner",
        path_str(doc, &["provisioner"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "Parameters",
        &path_node(doc, &["parameters"])
            .map_or_else(|| "<none>".to_owned(), |node| map_compact(doc, Some(node))),
    )?;
    dline(
        out,
        0,
        "AllowVolumeExpansion",
        &path_bool_compat(doc, &["allowVolumeExpansion"]).map_or_else(
            || "<unset>".to_owned(),
            |value| if value { "true" } else { "false" }.to_owned(),
        ),
    )?;
    dline(
        out,
        0,
        "ReclaimPolicy",
        path_str(doc, &["reclaimPolicy"]).unwrap_or("Delete"),
    )?;
    dline(
        out,
        0,
        "VolumeBindingMode",
        path_str(doc, &["volumeBindingMode"]).unwrap_or("Immediate"),
    )
}

fn print_role(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(rules) = path_node(doc, &["rules"]) {
        let mut rows = Vec::new();
        for rule in array_nodes(doc, rules) {
            let resource_names = field(doc, rule, "resourceNames")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            let resources = field(doc, rule, "resources")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            let verbs = field(doc, rule, "verbs")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            let api_groups = field(doc, rule, "apiGroups")
                .map(|node| compact_value(doc, node))
                .unwrap_or_default();
            rows.push(vec![resource_names, resources, verbs, api_groups]);
        }
        if !rows.is_empty() {
            section(out, 0, "PolicyRule:")?;
            write_table(
                out,
                &["Resources Names", "Resources", "Verbs", "APIGroups"],
                &rows,
                2,
            )?;
        }
    }
    Ok(())
}

fn print_role_binding(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let role_ref = path_node(doc, &["roleRef"]).map_or_else(
        || "<none>".to_owned(),
        |node| {
            format!(
                "{}/{}",
                field_str(doc, node, "kind").unwrap_or(""),
                field_str(doc, node, "name").unwrap_or("")
            )
        },
    );
    dline(out, 0, "RoleRef", &role_ref)?;
    if let Some(subjects) = path_node(doc, &["subjects"]) {
        let rows: Vec<Vec<String>> = array_nodes(doc, subjects)
            .into_iter()
            .map(|subject| {
                vec![
                    field_str(doc, subject, "kind").unwrap_or("").to_owned(),
                    field_str(doc, subject, "name").unwrap_or("").to_owned(),
                    field_str(doc, subject, "namespace")
                        .unwrap_or("")
                        .to_owned(),
                ]
            })
            .collect();
        if !rows.is_empty() {
            section(out, 0, "Subjects:")?;
            write_table(out, &["Kind", "Name", "Namespace"], &rows, 2)?;
        }
    }
    Ok(())
}

fn print_hpa(doc: &DynDoc, extras: &Extras, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(target) = path_node(doc, &["spec", "scaleTargetRef"]) {
        let reference = format!(
            "{}/{}",
            field_str(doc, target, "kind").unwrap_or(""),
            field_str(doc, target, "name").unwrap_or("")
        );
        dline(out, 0, "Reference", &reference)?;
    }
    let min = path_i64_compat(doc, &["spec", "minReplicas"]).unwrap_or(1);
    let max = path_i64_compat(doc, &["spec", "maxReplicas"]).unwrap_or(0);
    dline(out, 0, "Min replicas", &min.to_string())?;
    dline(out, 0, "Max replicas", &max.to_string())?;
    if let Some(current) = path_i64_compat(doc, &["status", "currentReplicas"]) {
        dline(out, 0, "Current replicas", &current.to_string())?;
    }
    if let Some(desired) = path_i64_compat(doc, &["status", "desiredReplicas"]) {
        dline(out, 0, "Desired replicas", &desired.to_string())?;
    }
    if let Some(metrics) = path_node(doc, &["spec", "metrics"]) {
        let nodes = array_nodes(doc, metrics);
        if !nodes.is_empty() {
            section(out, 0, "Metrics:")?;
            for metric in nodes {
                let text = node_json_pretty(doc, metric)?;
                for line in text.lines() {
                    write_line(out, &format!("  {line}"))?;
                }
            }
        }
    }
    let conditions = path_node(doc, &["status", "conditions"]);
    print_conditions(doc, conditions, 0, out)?;
    event_section(extras, out)
}

fn path_i64_compat(doc: &DynDoc, keys: &[&str]) -> Option<i64> {
    path_node(doc, keys).and_then(|id| doc.as_i64(id))
}

fn print_pdb(doc: &DynDoc, extras: &Extras, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    let min = path_node(doc, &["spec", "minAvailable"])
        .map_or_else(|| "<unset>".to_owned(), |node| compact_value(doc, node));
    let max = path_node(doc, &["spec", "maxUnavailable"])
        .map_or_else(|| "<unset>".to_owned(), |node| compact_value(doc, node));
    dline(out, 0, "Min available", &min)?;
    dline(out, 0, "Max unavailable", &max)?;
    if let Some(selector) = path_node(doc, &["spec", "selector"]) {
        dline(out, 0, "Selector", &selector_string(doc, selector))?;
    }
    if let Some(status) = path_node(doc, &["status"]) {
        if let Some(expected) = field_i64(doc, status, "expectedPods") {
            dline(out, 0, "Expected", &expected.to_string())?;
        }
        if let Some(healthy) = field_i64(doc, status, "currentHealthy") {
            dline(out, 0, "Current", &healthy.to_string())?;
        }
        if let Some(desired) = field_i64(doc, status, "desiredHealthy") {
            dline(out, 0, "Desired", &desired.to_string())?;
        }
        if let Some(allowed) = field_i64(doc, status, "disruptionsAllowed") {
            dline(out, 0, "Allowed disruptions", &allowed.to_string())?;
        }
    }
    let conditions = path_node(doc, &["status", "conditions"]);
    print_conditions(doc, conditions, 0, out)?;
    event_section(extras, out)
}

fn print_event(doc: &DynDoc, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    dline(out, 0, "Type", path_str(doc, &["type"]).unwrap_or("Normal"))?;
    dline(out, 0, "Reason", path_str(doc, &["reason"]).unwrap_or(""))?;
    dline(out, 0, "Message", path_str(doc, &["message"]).unwrap_or(""))?;
    let involved = match (
        path_str(doc, &["involvedObject", "kind"]),
        path_str(doc, &["involvedObject", "name"]),
    ) {
        (Some(kind), Some(name)) => format!("{kind}/{name}"),
        (_, Some(name)) => name.to_owned(),
        _ => "<none>".to_owned(),
    };
    dline(out, 0, "Involved Object", &involved)?;
    dline(
        out,
        0,
        "Source",
        path_str(doc, &["source", "component"]).unwrap_or(""),
    )?;
    dline(
        out,
        0,
        "First Seen",
        path_str(doc, &["firstTimestamp"]).unwrap_or("<none>"),
    )?;
    dline(
        out,
        0,
        "Last Seen",
        path_str(doc, &["lastTimestamp"]).unwrap_or("<none>"),
    )?;
    if let Some(count) = path_i64_compat(doc, &["count"]) {
        dline(out, 0, "Count", &count.to_string())?;
    }
    Ok(())
}

fn print_indented_yaml(
    doc: &DynDoc,
    node: NodeId,
    title: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    section(out, 0, title)?;
    let yaml = node_yaml(doc, node)?;
    for line in yaml.lines() {
        write_line(out, &format!("  {line}"))?;
    }
    Ok(())
}

fn print_generic(
    doc: &DynDoc,
    kind: &str,
    extras: &Extras,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    print_name(doc, out)?;
    print_namespace_if_present(doc, out)?;
    print_labels_annotations(doc, 0, out)?;
    if let Some(spec) = path_node(doc, &["spec"]) {
        print_indented_yaml(doc, spec, "Spec:", out)?;
    }
    if let Some(status) = path_node(doc, &["status"]) {
        print_indented_yaml(doc, status, "Status:", out)?;
    }
    if path_node(doc, &["spec"]).is_none() && path_node(doc, &["status"]).is_none() {
        let resource_kind = if kind.is_empty() { "Resource" } else { kind };
        dline(out, 0, "Resource", resource_kind)?;
        let root = doc.root();
        let yaml = node_yaml(doc, root)?;
        for line in yaml.lines() {
            write_line(out, &format!("  {line}"))?;
        }
    }
    event_section(extras, out)
}
