//! Node administration commands: `cordon`, `uncordon`, `drain`, and `taint`.

use std::time::Duration;

use kctl_client::{ClientErrorKind, CreateOptions, DeleteOptions, Gvr, ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::DryRunMode;
use kctl_patch::apply_merge_patch;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, array_nodes, doc_json_bytes, doc_name, doc_namespace, field, field_str, get_json, j_doc,
    node_j, now_rfc3339, patch_object, patch_object_with_options, path_bool, path_node, path_str,
    render_doc_output, usage_error, write_line,
};

/// Arguments for `cordon`.
#[derive(Clone, Debug, Default)]
pub struct CordonArgs {
    /// Node name.
    pub node: String,
    /// Label selector selecting nodes to cordon (`--selector`).
    pub selector: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
}

/// Arguments for `uncordon`.
#[derive(Clone, Debug, Default)]
pub struct UncordonArgs {
    /// Node name.
    pub node: String,
    /// Label selector selecting nodes to uncordon (`--selector`).
    pub selector: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
}

/// Arguments for `taint nodes <name> <spec>...`.
#[derive(Clone, Debug, Default)]
pub struct TaintArgs {
    /// Node name.
    pub node: String,
    /// Taint specifications (`key[=value]:Effect`, `key[=value]:Effect-`, or `key-`).
    pub taints: Vec<String>,
    /// Overwrite existing taints with a different value.
    pub overwrite: bool,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format for the updated Node.
    pub output: Option<String>,
}

/// Arguments for `drain <node>`.
#[derive(Clone, Debug, Default)]
pub struct DrainArgs {
    /// Node name.
    pub node: String,
    /// Ignore DaemonSet-managed pods.
    pub ignore_daemonsets: bool,
    /// Delete pods that use local `emptyDir` storage.
    pub delete_emptydir_data: bool,
    /// Force deletion of unmanaged pods.
    pub force: bool,
    /// Grace period in seconds.
    pub grace_period: Option<i64>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Delete pods directly instead of submitting `policy/v1` Eviction objects.
    pub disable_eviction: bool,
    /// Label selector restricting which pods are drained (`--pod-selector`).
    pub pod_selector: Option<String>,
    /// Skip waiting for pod deletion after this timeout in seconds (`--skip-wait-for-delete-timeout`).
    pub skip_wait_for_delete_timeout_secs: u64,
    /// Label selector selecting which nodes to drain (`--selector`).
    pub selector: Option<String>,
    /// Maximum number of objects returned per list page (`--chunk-size`).
    pub chunk_size: Option<u32>,
}

fn normalized_chunk_size(chunk_size: Option<u32>) -> Option<u32> {
    match chunk_size {
        None => Some(500),
        Some(0) => None,
        Some(value) => Some(value),
    }
}

async fn list_node_names(
    ctx: &CommandContext,
    selector: &str,
    chunk_size: Option<u32>,
) -> Result<Vec<String>, CmdError> {
    let client = ctx.require_client()?;
    let resource = ctx.resolve_resource("node").await?;
    let options = ListOptions {
        label_selector: Some(selector.to_owned()),
        chunk_size,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let nodes = client
        .list_all_pages(&resource.gvr(), None, &options)
        .await?;
    let mut names: Vec<String> = nodes
        .iter()
        .filter_map(|node| doc_name(node).map(str::to_owned))
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

async fn patch_unschedulable(
    ctx: &CommandContext,
    node: &str,
    value: bool,
    dry_run: DryRunMode,
) -> Result<bool, CmdError> {
    if node.trim().is_empty() {
        return Err(usage_error("node name is required"));
    }
    let client = ctx.require_client()?;
    let resource = ctx.resolve_resource("node").await?;
    let live = get_json(client, &resource.gvr(), None, node).await?;
    let already = path_bool(&live, &["spec", "unschedulable"]).unwrap_or(false) == value;
    if already {
        return Ok(false);
    }
    if dry_run != DryRunMode::Client {
        let patch = j_doc(&J::obj(vec![(
            "spec",
            J::obj(vec![("unschedulable", J::b(value))]),
        )]))?;
        patch_object(
            client,
            &resource.gvr(),
            None,
            node,
            &patch,
            PatchType::Merge,
            dry_run.api_value(),
        )
        .await?;
    }
    Ok(true)
}

async fn cordon_one(
    ctx: &CommandContext,
    node: &str,
    dry_run: DryRunMode,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let changed = patch_unschedulable(ctx, node, true, dry_run).await?;
    if changed {
        write_line(
            out,
            &format!("node/{node} cordoned{}", dry_run.status_suffix()),
        )
    } else {
        write_line(
            out,
            &format!("node/{node} already cordoned{}", dry_run.status_suffix()),
        )
    }
}

/// Executes `cordon` by patching `spec.unschedulable=true`.
///
/// # Errors
/// Returns a command error for argument, API, or output failures.
pub async fn run_cordon(
    ctx: &CommandContext,
    args: &CordonArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if args.node.trim().is_empty() && args.selector.is_none() {
        return Err(CmdError::plain("error: USAGE: cordon NODE"));
    }
    if let Some(selector) = args.selector.as_deref() {
        if selector.trim().is_empty() {
            return Err(usage_error("must provide one or more resources"));
        }
        let names = list_node_names(ctx, selector, None).await?;
        for node in &names {
            cordon_one(ctx, node, args.dry_run, out).await?;
        }
        return Ok(());
    }
    cordon_one(ctx, &args.node, args.dry_run, out).await
}

fn drain_node_conditions_enabled() -> bool {
    std::env::var("KUBECTL_DRAIN_NODE_CONDITIONS").is_ok_and(|value| value == "true")
}

fn set_j_field(pairs: &mut Vec<(String, J)>, key: &str, value: J) {
    if let Some(slot) = pairs.iter_mut().find(|(existing, _)| existing == key) {
        slot.1 = value;
    } else {
        pairs.push((key.to_owned(), value));
    }
}

async fn upsert_node_conditions(
    client: &kctl_client::KubeClient,
    resource: &kctl_discovery::ApiResource,
    node: &str,
    updates: &[(&str, &str, &str)],
    dry_run: DryRunMode,
) -> Result<(), CmdError> {
    if dry_run == DryRunMode::Client {
        return Ok(());
    }
    let live = get_json(client, &resource.gvr(), None, node).await?;
    let timestamp = now_rfc3339();
    let existing = path_node(&live, &["status", "conditions"])
        .map(|id| array_nodes(&live, id))
        .unwrap_or_default();
    let mut handled = vec![false; updates.len()];
    let mut conditions: Vec<J> = Vec::with_capacity(existing.len() + updates.len());
    for condition in existing {
        let condition_type = field_str(&live, condition, "type").unwrap_or("").to_owned();
        if let Some((index, &(cond_type, status, reason))) = updates
            .iter()
            .enumerate()
            .find(|(_, (cond_type, _, _))| *cond_type == condition_type)
        {
            if let Some(slot) = handled.get_mut(index) {
                *slot = true;
            }
            let J::Object(mut pairs) = node_j(&live, condition) else {
                continue;
            };
            set_j_field(&mut pairs, "type", J::s(cond_type));
            set_j_field(&mut pairs, "status", J::s(status));
            set_j_field(&mut pairs, "reason", J::s(reason));
            set_j_field(&mut pairs, "lastHeartbeatTime", J::s(timestamp.as_str()));
            set_j_field(&mut pairs, "lastTransitionTime", J::s(timestamp.as_str()));
            conditions.push(J::Object(pairs));
        } else {
            conditions.push(node_j(&live, condition));
        }
    }
    for (index, &(cond_type, status, reason)) in updates.iter().enumerate() {
        if handled.get(index).copied().unwrap_or(true) {
            continue;
        }
        conditions.push(J::obj(vec![
            ("type", J::s(cond_type)),
            ("status", J::s(status)),
            ("reason", J::s(reason)),
            ("lastHeartbeatTime", J::s(timestamp.as_str())),
            ("lastTransitionTime", J::s(timestamp.as_str())),
        ]));
    }
    let patch = j_doc(&J::obj(vec![(
        "status",
        J::obj(vec![("conditions", J::arr(conditions))]),
    )]))?;
    patch_object_with_options(
        client,
        &resource.gvr(),
        None,
        node,
        &patch,
        PatchType::Merge,
        dry_run.api_value(),
        Some("status"),
        Some("kubectl-drain"),
    )
    .await?;
    Ok(())
}

async fn uncordon_one(
    ctx: &CommandContext,
    node: &str,
    dry_run: DryRunMode,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let changed = patch_unschedulable(ctx, node, false, dry_run).await?;
    if drain_node_conditions_enabled() {
        let client = ctx.require_client()?;
        let resource = ctx.resolve_resource("node").await?;
        upsert_node_conditions(
            client,
            &resource,
            node,
            &[
                ("DrainInProgress", "False", "KubectlUncordoned"),
                ("Drained", "False", "KubectlUncordoned"),
            ],
            dry_run,
        )
        .await?;
    }
    if changed {
        write_line(
            out,
            &format!("node/{node} uncordoned{}", dry_run.status_suffix()),
        )
    } else {
        write_line(
            out,
            &format!("node/{node} already uncordoned{}", dry_run.status_suffix()),
        )
    }
}

/// Executes `uncordon` by patching `spec.unschedulable=false`.
///
/// # Errors
/// Returns a command error for argument, API, or output failures.
pub async fn run_uncordon(
    ctx: &CommandContext,
    args: &UncordonArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if let Some(selector) = args.selector.as_deref() {
        if selector.trim().is_empty() {
            return Err(usage_error("must provide one or more resources"));
        }
        let names = list_node_names(ctx, selector, None).await?;
        for node in &names {
            uncordon_one(ctx, node, args.dry_run, out).await?;
        }
        return Ok(());
    }
    uncordon_one(ctx, &args.node, args.dry_run, out).await
}

#[derive(Clone, Debug)]
struct TaintSpec {
    key: String,
    value: Option<String>,
    effect: Option<String>,
    remove: bool,
}

fn parse_taint(raw: &str) -> Result<TaintSpec, CmdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(usage_error("taint specification must not be empty"));
    }
    let (body, remove) = match trimmed.strip_suffix('-') {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let (left, effect) = match body.split_once(':') {
        Some((left, effect)) => {
            let effect = effect.trim();
            if !matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute") {
                return Err(usage_error(format!(
                    "invalid taint effect `{effect}`; expected NoSchedule, PreferNoSchedule, or NoExecute"
                )));
            }
            (left, Some(effect.to_owned()))
        }
        None if remove => (body, None),
        None => {
            return Err(usage_error(format!(
                "invalid taint `{raw}`: expected key[=value]:Effect or key-"
            )));
        }
    };
    let (key, value) = match left.split_once('=') {
        Some((key, value)) => (key.trim(), Some(value.trim().to_owned())),
        None => (left.trim(), None),
    };
    if key.is_empty() {
        return Err(usage_error(format!(
            "invalid taint `{raw}`: key must not be empty"
        )));
    }
    Ok(TaintSpec {
        key: key.to_owned(),
        value,
        effect,
        remove,
    })
}

#[derive(Clone, Debug)]
struct TaintEntry {
    key: String,
    value: Option<String>,
    effect: String,
}

impl TaintEntry {
    fn to_j(&self) -> J {
        let mut pairs = vec![
            ("key".to_owned(), J::s(self.key.as_str())),
            ("effect".to_owned(), J::s(self.effect.as_str())),
        ];
        if let Some(value) = self.value.as_deref() {
            pairs.push(("value".to_owned(), J::s(value)));
        }
        J::obj_s(pairs)
    }
}

fn existing_taints(doc: &kctl_dyndoc::DynDoc) -> Vec<TaintEntry> {
    let mut out = Vec::new();
    let Some(taints) = crate::util::path_node(doc, &["spec", "taints"]) else {
        return out;
    };
    for item in array_nodes(doc, taints) {
        let Some(key) = field_str(doc, item, "key") else {
            continue;
        };
        let Some(effect) = field_str(doc, item, "effect") else {
            continue;
        };
        out.push(TaintEntry {
            key: key.to_owned(),
            value: field_str(doc, item, "value").map(str::to_owned),
            effect: effect.to_owned(),
        });
    }
    out
}

/// Executes `taint` by patching the node's `spec.taints` list.
///
/// # Errors
/// Returns a command error for argument, conflict, API, or output failures.
pub async fn run_taint(
    ctx: &CommandContext,
    args: &TaintArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.node.trim().is_empty() {
        return Err(usage_error("taint requires a node name"));
    }
    if args.taints.is_empty() {
        return Err(usage_error(
            "taint requires at least one taint specification",
        ));
    }
    let specs: Vec<TaintSpec> = args
        .taints
        .iter()
        .map(|raw| parse_taint(raw))
        .collect::<Result<_, _>>()?;
    let node_resource = ctx.resolve_resource("node").await?;
    let live = get_json(client, &node_resource.gvr(), None, &args.node).await?;
    let mut entries = existing_taints(&live);
    let mut any_added = false;
    for spec in &specs {
        if spec.remove {
            let before = entries.len();
            entries.retain(|entry| {
                let effect_matches = match spec.effect.as_deref() {
                    Some(effect) => entry.effect == effect,
                    None => true,
                };
                !(entry.key == spec.key
                    && effect_matches
                    && (spec.value.is_none() || entry.value == spec.value))
            });
            if entries.len() == before {
                let target = match spec.effect.as_deref() {
                    Some(effect) => format!("{}:{}", spec.key, effect),
                    None => spec.key.clone(),
                };
                return Err(usage_error(format!(
                    "taint {target} not found on node {}",
                    args.node
                )));
            }
            continue;
        }
        let Some(effect) = spec.effect.as_deref() else {
            return Err(usage_error(format!(
                "invalid taint `{}`: expected key[=value]:Effect",
                spec.key
            )));
        };
        any_added = true;
        let existing = entries
            .iter_mut()
            .find(|entry| entry.key == spec.key && entry.effect == effect);
        match existing {
            Some(entry) => {
                if entry.value == spec.value {
                    continue;
                }
                if !args.overwrite {
                    return Err(usage_error(format!(
                        "node {} already has a taint with key {} and effect {}; use --overwrite to replace it",
                        args.node, spec.key, effect
                    )));
                }
                entry.value.clone_from(&spec.value);
            }
            None => entries.push(TaintEntry {
                key: spec.key.clone(),
                value: spec.value.clone(),
                effect: effect.to_owned(),
            }),
        }
    }
    let taints = entries.iter().map(TaintEntry::to_j).collect();
    let patch = j_doc(&J::obj(vec![(
        "spec",
        J::obj(vec![("taints", J::arr(taints))]),
    )]))?;
    if args.dry_run == DryRunMode::Client {
        if args.output.is_some() {
            let updated = apply_merge_patch(&live, &patch)?;
            if render_doc_output("node", &updated, args.output.as_deref(), out)? {
                return Ok(());
            }
        }
    } else {
        let response = patch_object_with_options(
            client,
            &node_resource.gvr(),
            None,
            &args.node,
            &patch,
            PatchType::Merge,
            args.dry_run.api_value(),
            None,
            Some("kubectl-taint"),
        )
        .await?;
        if args.output.is_some() {
            let updated = if response.body().is_empty() {
                apply_merge_patch(&live, &patch)?
            } else {
                response.json_doc()?
            };
            if render_doc_output("node", &updated, args.output.as_deref(), out)? {
                return Ok(());
            }
        }
    }
    let verb = if any_added { "tainted" } else { "untainted" };
    write_line(
        out,
        &format!("node/{} {verb}{}", args.node, args.dry_run.status_suffix()),
    )
}

/// Executes `drain` by cordoning the node(s) and evicting/deleting their pods.
///
/// # Errors
/// Returns a command error when pod safety guards reject draining, an eviction remains
/// blocked by a PodDisruptionBudget after retries, or API/output operations fail.
pub async fn run_drain(
    ctx: &CommandContext,
    args: &DrainArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if !args.node.trim().is_empty() && args.selector.is_some() {
        return Err(usage_error(
            "cannot specify both a node name and a --selector",
        ));
    }
    let chunk_size = normalized_chunk_size(args.chunk_size);
    if let Some(selector) = args.selector.as_deref() {
        if selector.trim().is_empty() {
            return Ok(());
        }
        let names = list_node_names(ctx, selector, chunk_size).await?;
        for node in names {
            drain_one_node(ctx, &node, chunk_size, args, out).await?;
        }
        return Ok(());
    }
    drain_one_node(ctx, args.node.as_str(), chunk_size, args, out).await
}

#[allow(clippy::too_many_lines)]
async fn drain_one_node(
    ctx: &CommandContext,
    node: &str,
    chunk_size: Option<u32>,
    args: &DrainArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if node.trim().is_empty() {
        return Err(usage_error("drain requires a node name"));
    }
    patch_unschedulable(ctx, node, true, args.dry_run).await?;
    write_line(
        out,
        &format!("node/{node} cordoned{}", args.dry_run.status_suffix()),
    )?;
    let update_conditions = drain_node_conditions_enabled();
    let node_resource = if update_conditions {
        let resource = ctx.resolve_resource("node").await?;
        upsert_node_conditions(
            client,
            &resource,
            node,
            &[("DrainInProgress", "True", "KubectlDrainInProgress")],
            args.dry_run,
        )
        .await?;
        Some(resource)
    } else {
        None
    };
    let pods_resource = ctx.resolve_resource("pods").await?;
    let options = ListOptions {
        field_selector: Some(format!("spec.nodeName={node}")),
        label_selector: args.pod_selector.clone(),
        chunk_size,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let pods = client
        .list_all_pages(&pods_resource.gvr(), None, &options)
        .await?;
    for pod in &pods {
        let name = doc_name(pod).unwrap_or("").to_owned();
        if name.is_empty() {
            continue;
        }
        let namespace = doc_namespace(pod).unwrap_or("default").to_owned();
        let phase = path_str(pod, &["status", "phase"]).unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        if is_mirror_pod(pod) {
            write_line(
                out,
                &format!("warning: Ignoring mirror pod {namespace}/{name}"),
            )?;
            continue;
        }
        let owners = pod_owner_kinds(pod);
        if owners.iter().any(|kind| kind == "DaemonSet") {
            if !args.ignore_daemonsets {
                return Err(usage_error(format!(
                    "cannot delete DaemonSet-managed Pods ({namespace}/{name}); use --ignore-daemonsets to ignore them"
                )));
            }
            write_line(
                out,
                &format!("warning: Ignoring DaemonSet-managed Pods: {namespace}/{name}"),
            )?;
            continue;
        }
        if owners.is_empty() && !args.force {
            return Err(usage_error(format!(
                "cannot delete Pods not managed by ReplicationController, ReplicaSet, Job, DaemonSet, or StatefulSet ({namespace}/{name}); use --force to override"
            )));
        }
        if pod_uses_empty_dir(pod) && !args.delete_emptydir_data {
            return Err(usage_error(format!(
                "cannot delete Pods with local storage ({namespace}/{name}); use --delete-emptydir-data to override"
            )));
        }
        if args.dry_run == DryRunMode::Client {
            write_line(out, &format!("evicting pod {namespace}/{name}"))?;
            continue;
        }
        if args.disable_eviction {
            let delete_options = DeleteOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                grace_period_seconds: args.grace_period,
                accept: Some(MIME_JSON.to_owned()),
                ..DeleteOptions::default()
            };
            client
                .delete(
                    &pods_resource.gvr(),
                    Some(namespace.as_str()),
                    &name,
                    &delete_options,
                )
                .await?;
            write_line(out, &format!("pod/{name} deleted"))?;
        } else {
            write_line(out, &format!("evicting pod {namespace}/{name}"))?;
            evict_pod(client, &namespace, &name, args.grace_period, args.dry_run).await?;
            write_line(out, &format!("pod/{name} evicted"))?;
        }
    }
    if let Some(resource) = node_resource {
        upsert_node_conditions(
            client,
            &resource,
            node,
            &[
                ("DrainInProgress", "False", "KubectlDrainCompleted"),
                ("Drained", "True", "KubectlDrainCompleted"),
            ],
            args.dry_run,
        )
        .await?;
    }
    Ok(())
}

fn is_mirror_pod(pod: &kctl_dyndoc::DynDoc) -> bool {
    path_str(
        pod,
        &["metadata", "annotations", "kubernetes.io/config.mirror"],
    )
    .is_some()
}

fn pod_owner_kinds(pod: &kctl_dyndoc::DynDoc) -> Vec<String> {
    let mut out = Vec::new();
    let Some(owners) = crate::util::path_node(pod, &["metadata", "ownerReferences"]) else {
        return out;
    };
    for owner in array_nodes(pod, owners) {
        if let Some(kind) = field_str(pod, owner, "kind") {
            out.push(kind.to_owned());
        }
    }
    out
}

fn pod_uses_empty_dir(pod: &kctl_dyndoc::DynDoc) -> bool {
    let Some(volumes) = crate::util::path_node(pod, &["spec", "volumes"]) else {
        return false;
    };
    array_nodes(pod, volumes)
        .into_iter()
        .any(|volume| field(pod, volume, "emptyDir").is_some())
}

async fn evict_pod(
    client: &kctl_client::KubeClient,
    namespace: &str,
    name: &str,
    grace_period: Option<i64>,
    dry_run: DryRunMode,
) -> Result<(), CmdError> {
    let mut delete_options = Vec::new();
    if let Some(grace) = grace_period {
        delete_options.push(("gracePeriodSeconds", J::Int(grace)));
    }
    let eviction = J::obj(vec![
        ("apiVersion", J::s("policy/v1")),
        ("kind", J::s("Eviction")),
        (
            "metadata",
            J::obj(vec![("name", J::s(name)), ("namespace", J::s(namespace))]),
        ),
        ("deleteOptions", J::obj(delete_options)),
    ]);
    let body = doc_json_bytes(&j_doc(&eviction)?)?;
    // KubeClient exposes collection POST only; encoding the item path in the resource segment
    // yields the upstream `/pods/{name}/eviction` route after path decoding.
    let gvr = Gvr::new("", "v1", format!("pods/{name}/eviction"));
    let options = CreateOptions {
        dry_run: dry_run.api_value().map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..CreateOptions::default()
    };
    for attempt in 0..=5u8 {
        match client.create(&gvr, Some(namespace), &body, &options).await {
            Ok(_) => return Ok(()),
            Err(error)
                if error.kind() == ClientErrorKind::TooManyRequests
                    || error.status_code() == Some(429) =>
            {
                if attempt == 5 {
                    return Err(CmdError::from(error));
                }
                let delay = error.retry_after_secs().unwrap_or(1).min(5);
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            Err(error) => return Err(CmdError::from(error)),
        }
    }
    Ok(())
}
