//! `set`, `expose`, and `run` generator commands.

use std::io::Read as _;
use std::path::PathBuf;

use kctl_client::{CreateOptions, ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    DryRunMode, collect_all_source_docs, collect_all_source_docs_async, doc_api_version, doc_kind,
    namespace_for, qualified_singular_name, require_doc_name, resolve_doc_resource_async,
    split_api_version,
};
use kctl_dyndoc::{ParseLimits, parse_json};
use kctl_patch::{
    SmpSchemaLookup, apply_json_patch, apply_merge_patch, apply_strategic_merge_patch,
};
use kctl_wire::MIME_JSON;

use crate::util::{
    J, aggregate_errors, array_nodes, doc_json_bytes, doc_namespace, field_i64, field_str,
    get_json, j_doc, missing_kind_error, node_j, object_namespace, patch_object_with_options,
    path_node, path_str, render_doc_output, singular, stamp_last_applied, usage_error, write_line,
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
#[derive(Clone, Debug)]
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
    /// Optional resource limits specification for `set resources` (`--limits`).
    pub limits: Option<String>,
    /// Optional resource requests specification for `set resources` (`--requests`).
    pub requests: Option<String>,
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
    /// Additional environment assignments supplied via `--env`/`-e` for `set env`.
    pub env: Vec<String>,
    /// Source ConfigMap or Secret (`--from=configmap/name` or `secret/name`) for `set env`.
    pub from: Option<String>,
    /// Keys to import from the `--from` source (`--keys`, repeatable or comma-separated).
    pub keys: Vec<String>,
    /// Prefix prepended to imported environment variable names (`--prefix`).
    pub prefix: Option<String>,
    /// List container environment variables instead of mutating (`--list`).
    pub list: bool,
    /// Allow overwriting existing environment variable values (`--overwrite`, default true).
    pub overwrite: bool,
    /// Resolve ConfigMap/Secret references while listing (`--resolve`).
    pub resolve: bool,
}

impl Default for SetArgs {
    fn default() -> Self {
        Self {
            action: None,
            resource: String::new(),
            name: String::new(),
            namespace: None,
            containers: Vec::new(),
            limits: None,
            requests: None,
            dry_run: DryRunMode::None,
            all: false,
            output: None,
            filename: None,
            extra_filenames: Vec::new(),
            filename_recursive: false,
            local: false,
            resource_version: None,
            env: Vec::new(),
            from: None,
            keys: Vec::new(),
            prefix: None,
            list: false,
            overwrite: true,
            resolve: false,
        }
    }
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
    /// Explicit multiple service ports (comma-separated `--port`), used when non-empty.
    pub ports: Vec<i64>,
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
    /// Optional service selector override (`--selector`, `key=value,...`).
    pub selector: Option<String>,
    /// Optional labels applied to the created Service (`--labels`, `key=value,...`).
    pub labels: Vec<String>,
    /// Optional external IP exposed by the Service (`--external-ip`).
    pub external_ip: Option<String>,
    /// Optional LoadBalancer IP assigned when the Service type is `LoadBalancer`.
    pub load_balancer_ip: Option<String>,
    /// Optional session affinity (`None` or `ClientIP`).
    pub session_affinity: Option<String>,
    /// Optional ClusterIP (`None` for a headless Service, or an explicit IP).
    pub cluster_ip: Option<String>,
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
#[allow(clippy::struct_excessive_bools)]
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
    /// Keep stdin open on the container, even if nothing is attached (`-i` / `--stdin`).
    pub stdin: bool,
    /// Allocate a pseudo-TTY for the container (`-t` / `--tty`).
    pub tty: bool,
    /// Attach to the created pod once running (`--attach`).
    ///
    /// `Some(true)` forces attach, `Some(false)` disables attach, and `None`
    /// defers to `stdin` when the caller resolves effective attach.
    pub attach: Option<bool>,
    /// Delete the pod after it exits (`--rm`).
    pub rm: bool,
    /// Leave stdin open after the first attach completes (`--leave-stdin-open`).
    pub leave_stdin_open: bool,
    /// Suppress non-essential prompt messages (`-q` / `--quiet`).
    pub quiet: bool,
    /// Optional timeout in seconds to wait for the pod to be running (`--pod-running-timeout`).
    pub pod_running_timeout_secs: Option<u64>,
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

fn select_string(value: &str, spec: &str) -> bool {
    if spec == "*" {
        return true;
    }
    if !spec.contains('*') {
        return value == spec;
    }
    let parts: Vec<&str> = spec.split('*').collect();
    let Some(first) = parts.first() else {
        return true;
    };
    let Some(last) = parts.last() else {
        return true;
    };
    if !first.is_empty() && !value.starts_with(first) {
        return false;
    }
    if !last.is_empty() && !value.ends_with(last) {
        return false;
    }
    let mut cursor = first.len();
    let Some(end) = value.len().checked_sub(last.len()) else {
        return false;
    };
    if cursor > end {
        return false;
    }
    let middle_count = parts.len().saturating_sub(2);
    for part in parts.iter().skip(1).take(middle_count) {
        if part.is_empty() {
            continue;
        }
        let Some(rest) = value.get(cursor..end) else {
            return false;
        };
        let Some(offset) = rest.find(part) else {
            return false;
        };
        cursor += offset + part.len();
    }
    cursor <= end
}

fn container_matches_filter(name: &str, filter: &[String]) -> bool {
    if filter.is_empty() {
        return true;
    }
    filter.iter().any(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|spec| !spec.is_empty())
            .any(|spec| select_string(name, spec))
    })
}

fn selected_containers(
    all: &[(String, kctl_dyndoc::NodeId)],
    filter: &[String],
) -> Vec<(String, kctl_dyndoc::NodeId)> {
    all.iter()
        .filter(|(name, _)| container_matches_filter(name, filter))
        .cloned()
        .collect()
}

fn selected_container_names(
    all: &[(String, kctl_dyndoc::NodeId)],
    filter: &[String],
) -> Vec<String> {
    selected_containers(all, filter)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

fn effective_resource_specs(
    args: &SetArgs,
    limits: &[String],
    requests: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut limit_specs = limits.to_vec();
    if let Some(extra) = args
        .limits
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        limit_specs.push(extra.to_owned());
    }
    let mut request_specs = requests.to_vec();
    if let Some(extra) = args
        .requests
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        request_specs.push(extra.to_owned());
    }
    (limit_specs, request_specs)
}

fn resource_requirement_pairs(specs: &[String]) -> Result<Vec<(String, String)>, CmdError> {
    let mut pairs = Vec::new();
    for raw in specs {
        pairs.extend(parse_assignments(raw)?);
    }
    Ok(pairs)
}

fn resources_patch_from_doc(
    doc: &kctl_dyndoc::DynDoc,
    kind: &str,
    args: &SetArgs,
    limit_pairs: &[(String, String)],
    request_pairs: &[(String, String)],
) -> Result<kctl_dyndoc::DynDoc, CmdError> {
    let path = pod_spec_path(kind).ok_or_else(|| {
        usage_error(format!(
            "set resources is not supported for resource kind {kind}"
        ))
    })?;
    let all = collect_containers(doc, &path);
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
    j_doc(&nested_object(
        &path,
        J::obj(vec![("containers", J::arr(containers))]),
    ))
}

#[derive(Clone, Debug)]
struct EnvVarSpec {
    name: String,
    value: Option<String>,
    value_from: Option<J>,
}

impl EnvVarSpec {
    fn to_j(&self) -> J {
        let mut pairs = vec![("name", J::s(self.name.as_str()))];
        if let Some(value) = &self.value {
            pairs.push(("value", J::s(value.as_str())));
        }
        if let Some(value_from) = &self.value_from {
            pairs.push(("valueFrom", value_from.clone()));
        }
        J::obj(pairs)
    }

    fn value_text(&self) -> &str {
        self.value.as_deref().unwrap_or("")
    }
}

struct EnvPlan {
    vars: Vec<EnvVarSpec>,
    remove: Vec<String>,
}

const ENV_NAME_RULE: &str = "a valid environment variable name must consist of alphabetic characters, digits, '_', '-', or '.', and must not start with a digit (e.g. 'my.env-name',  or 'MY_ENV.NAME',  or 'MyEnvName1', regex used for validation is '[-._a-zA-Z][-._a-zA-Z0-9]*')";

fn validate_env_var_name(name: &str) -> Result<(), CmdError> {
    if name == "." {
        return Err(usage_error(format!(
            "\"{name}\" is not a valid key name: must not be '.'"
        )));
    }
    if name == ".." {
        return Err(usage_error(format!(
            "\"{name}\" is not a valid key name: must not be '..'"
        )));
    }
    if name.starts_with("..") {
        return Err(usage_error(format!(
            "\"{name}\" is not a valid key name: must not start with '..'"
        )));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(usage_error(format!(
            "\"{name}\" is not a valid key name: must not be empty"
        )));
    };
    let first_ok = first.is_ascii_alphabetic() || matches!(first, '_' | '-' | '.');
    let rest_ok = chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'));
    if first_ok && rest_ok {
        Ok(())
    } else {
        Err(usage_error(format!(
            "\"{name}\" is not a valid key name: {ENV_NAME_RULE}"
        )))
    }
}

fn read_env_stdin() -> Result<Vec<EnvVarSpec>, CmdError> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| {
            usage_error(format!(
                "failed to read environment variables from stdin: {error}"
            ))
        })?;
    let mut vars = Vec::new();
    for line in text.lines() {
        let spec = line.split_once('#').map_or(line, |(before, _)| before);
        if let Some((name, value)) = spec.split_once('=') {
            vars.push(EnvVarSpec {
                name: name.to_owned(),
                value: Some(value.to_owned()),
                value_from: None,
            });
        }
    }
    Ok(vars)
}

fn parse_env_specs(raw_specs: &[String]) -> Result<(Vec<EnvVarSpec>, Vec<String>, bool), CmdError> {
    let mut vars = Vec::new();
    let mut remove = Vec::new();
    let mut used_stdin = false;
    for raw in raw_specs {
        let spec = raw.as_str();
        if spec == "-" {
            vars.extend(read_env_stdin()?);
            used_stdin = true;
            continue;
        }
        if let Some((key, value)) = spec.split_once('=') {
            validate_env_var_name(key)?;
            vars.push(EnvVarSpec {
                name: key.to_owned(),
                value: Some(value.to_owned()),
                value_from: None,
            });
            continue;
        }
        if let Some(key) = spec.strip_suffix('-').filter(|key| !key.is_empty()) {
            remove.push(key.to_owned());
            continue;
        }
        return Err(usage_error(format!("unknown environment variable: {spec}")));
    }
    for key in &remove {
        if vars.iter().any(|var| &var.name == key) {
            return Err(usage_error(
                "can not both modify and remove the same environment variable in the same command",
            ));
        }
    }
    Ok((vars, remove, used_stdin))
}

fn split_key_list(keys: &[String]) -> Vec<String> {
    keys.iter()
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_owned)
        .collect()
}

fn convert_env_var_name(key: &str) -> String {
    key.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn uses_stdin_filename(args: &SetArgs) -> bool {
    let is_stdin = |path: &PathBuf| path.as_os_str() == "-";
    args.filename.as_ref().is_some_and(is_stdin) || args.extra_filenames.iter().any(is_stdin)
}

fn env_spec_uses_stdin(args: &SetArgs, entries: &[String]) -> bool {
    args.env
        .iter()
        .chain(entries.iter())
        .any(|spec| spec == "-")
}

async fn fetch_from_env_vars(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    namespace: Option<&str>,
    args: &SetArgs,
) -> Result<Vec<EnvVarSpec>, CmdError> {
    let raw = args.from.as_deref().map_or("", str::trim);
    let Some((resource_token, name)) = raw.split_once('/') else {
        return Err(usage_error(format!(
            "invalid --from value `{raw}`: expected configmap/<name> or secret/<name>"
        )));
    };
    let resource_token = resource_token.trim();
    let name = name.trim();
    if resource_token.is_empty() || name.is_empty() {
        return Err(usage_error(format!(
            "invalid --from value `{raw}`: expected configmap/<name> or secret/<name>"
        )));
    }
    let resource = ctx.resolve_resource(resource_token).await?;
    let is_config_map = resource.kind.eq_ignore_ascii_case("ConfigMap");
    let is_secret = resource.kind.eq_ignore_ascii_case("Secret");
    if !is_config_map && !is_secret {
        return Err(usage_error("unsupported resource specified in --from"));
    }
    let live = get_json(client, &resource.gvr(), namespace, name).await?;
    let Some(data) = live.get_field(live.root(), "data") else {
        return Ok(Vec::new());
    };
    let mut keys: Vec<String> = live
        .object(data)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| live.entry_key(entry).to_owned())
                .collect()
        })
        .unwrap_or_default();
    keys.sort();
    let selected = split_key_list(&args.keys);
    let mut vars = Vec::new();
    for key in keys {
        if !selected.is_empty() && !selected.iter().any(|wanted| wanted == &key) {
            continue;
        }
        let env_name = convert_env_var_name(&key);
        let value_from = if is_config_map {
            J::obj(vec![(
                "configMapKeyRef",
                J::obj(vec![("name", J::s(name)), ("key", J::s(key.as_str()))]),
            )])
        } else {
            J::obj(vec![(
                "secretKeyRef",
                J::obj(vec![("name", J::s(name)), ("key", J::s(key.as_str()))]),
            )])
        };
        vars.push(EnvVarSpec {
            name: env_name,
            value: None,
            value_from: Some(value_from),
        });
    }
    Ok(vars)
}

async fn prepare_env_plan(
    ctx: &CommandContext,
    client: Option<&kctl_client::KubeClient>,
    namespace: Option<&str>,
    args: &SetArgs,
    entries: &[String],
) -> Result<EnvPlan, CmdError> {
    let mut raw_specs: Vec<String> = Vec::with_capacity(args.env.len() + entries.len());
    raw_specs.extend(args.env.iter().cloned());
    raw_specs.extend(entries.iter().cloned());
    let (mut vars, remove, _used_stdin) = parse_env_specs(&raw_specs)?;
    if args
        .from
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
    {
        let Some(client) = client else {
            return Err(usage_error(
                "set env --from requires an API server connection",
            ));
        };
        let source_vars = Box::pin(fetch_from_env_vars(ctx, client, namespace, args)).await?;
        vars.extend(source_vars);
    }
    if let Some(prefix) = args.prefix.as_deref().filter(|value| !value.is_empty()) {
        for var in &mut vars {
            var.name = format!("{prefix}{}", var.name);
        }
    }
    vars.retain(|var| !remove.iter().any(|key| key == &var.name));
    if vars.is_empty() && remove.is_empty() && !args.list {
        return Err(usage_error(
            "set env requires at least one KEY=VALUE or KEY-",
        ));
    }
    Ok(EnvPlan { vars, remove })
}

fn doc_env_specs(doc: &kctl_dyndoc::DynDoc, container: kctl_dyndoc::NodeId) -> Vec<EnvVarSpec> {
    let Some(env_node) = doc.get_field(container, "env") else {
        return Vec::new();
    };
    array_nodes(doc, env_node)
        .into_iter()
        .map(|item| {
            let name = field_str(doc, item, "name").unwrap_or("").to_owned();
            let value = field_str(doc, item, "value").map(str::to_owned);
            let value_from = doc.get_field(item, "valueFrom").map(|id| node_j(doc, id));
            EnvVarSpec {
                name,
                value,
                value_from,
            }
        })
        .collect()
}

fn validate_no_overwrites(existing: &[EnvVarSpec], updates: &[EnvVarSpec]) -> Result<(), CmdError> {
    for update in updates {
        if let Some(current) = existing.iter().find(|entry| entry.name == update.name) {
            if current.value_text() != update.value_text() {
                return Err(usage_error(format!(
                    "'{}' already has a value ({}), and --overwrite is false",
                    current.name,
                    current.value_text()
                )));
            }
        }
    }
    Ok(())
}

fn merge_env_specs(
    existing: Vec<EnvVarSpec>,
    updates: &[EnvVarSpec],
    remove: &[String],
) -> Vec<EnvVarSpec> {
    let mut covered: std::collections::BTreeSet<String> = remove.iter().cloned().collect();
    let mut out = Vec::new();
    for entry in existing {
        if covered.contains(&entry.name) {
            continue;
        }
        if let Some(newer) = updates.iter().find(|update| update.name == entry.name) {
            covered.insert(entry.name);
            out.push(newer.clone());
            continue;
        }
        out.push(entry);
    }
    for update in updates {
        if covered.contains(&update.name) {
            continue;
        }
        covered.insert(update.name.clone());
        out.push(update.clone());
    }
    out
}

fn build_env_update_patch(
    doc: &kctl_dyndoc::DynDoc,
    path: &[&str],
    args: &SetArgs,
    plan: &EnvPlan,
) -> Result<kctl_dyndoc::DynDoc, CmdError> {
    let all = collect_containers(doc, path);
    let containers = selected_containers(&all, &args.containers);
    if containers.is_empty() {
        return Err(usage_error("no matching containers found"));
    }
    if !args.overwrite {
        for (_, node) in &containers {
            let existing = doc_env_specs(doc, *node);
            validate_no_overwrites(&existing, &plan.vars)?;
        }
    }
    let mut env_patch: Vec<J> = Vec::with_capacity(plan.vars.len() + plan.remove.len());
    for var in &plan.vars {
        env_patch.push(var.to_j());
    }
    for key in &plan.remove {
        env_patch.push(J::obj(vec![
            ("name", J::s(key.as_str())),
            ("$patch", J::s("delete")),
        ]));
    }
    let container_patches = containers
        .into_iter()
        .map(|(name, _)| {
            J::obj(vec![
                ("name", J::s(name)),
                ("env", J::arr(env_patch.clone())),
            ])
        })
        .collect();
    j_doc(&nested_object(
        path,
        J::obj(vec![("containers", J::arr(container_patches))]),
    ))
}

fn j_object_field<'a>(value: &'a J, key: &str) -> Option<&'a J> {
    match value {
        J::Object(pairs) => pairs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, item)| item),
        _ => None,
    }
}

fn j_as_str(value: &J) -> Option<&str> {
    match value {
        J::Str(text) => Some(text),
        _ => None,
    }
}

fn env_ref_string(value_from: &J) -> String {
    if let Some(inner) = j_object_field(value_from, "configMapKeyRef") {
        let name = j_object_field(inner, "name")
            .and_then(j_as_str)
            .unwrap_or("");
        let key = j_object_field(inner, "key")
            .and_then(j_as_str)
            .unwrap_or("");
        return format!("configmap {name}, key {key}");
    }
    if let Some(inner) = j_object_field(value_from, "secretKeyRef") {
        let name = j_object_field(inner, "name")
            .and_then(j_as_str)
            .unwrap_or("");
        let key = j_object_field(inner, "key")
            .and_then(j_as_str)
            .unwrap_or("");
        return format!("secret {name}, key {key}");
    }
    if let Some(inner) = j_object_field(value_from, "fieldRef") {
        let path = j_object_field(inner, "fieldPath")
            .and_then(j_as_str)
            .unwrap_or("");
        return format!("field path {path}");
    }
    if let Some(inner) = j_object_field(value_from, "resourceFieldRef") {
        let container = j_object_field(inner, "containerName")
            .and_then(j_as_str)
            .filter(|value| !value.is_empty())
            .map_or_else(String::new, |value| format!("{value}/"));
        let resource = j_object_field(inner, "resource")
            .and_then(j_as_str)
            .unwrap_or("");
        return format!("resource field {container}{resource}");
    }
    "invalid valueFrom".to_owned()
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_text(raw: &str) -> String {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in raw.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            break;
        }
        let Some(value) = base64_value(byte) else {
            return raw.to_owned();
        };
        buffer = ((buffer << 6) | u32::from(value)) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn doc_data_entry(doc: &kctl_dyndoc::DynDoc, key: &str) -> Option<String> {
    let data = doc.get_field(doc.root(), "data")?;
    let value = doc.get_field(data, key)?;
    doc.as_str(value).map(str::to_owned)
}

async fn resolve_env_value_from(
    ctx: &CommandContext,
    client: &kctl_client::KubeClient,
    namespace: Option<&str>,
    value_from: &J,
) -> Result<String, CmdError> {
    if let Some(inner) = j_object_field(value_from, "configMapKeyRef") {
        let name = j_object_field(inner, "name")
            .and_then(j_as_str)
            .unwrap_or("");
        let key = j_object_field(inner, "key")
            .and_then(j_as_str)
            .unwrap_or("");
        let resource = ctx.resolve_resource("configmap").await?;
        let live = get_json(client, &resource.gvr(), namespace, name).await?;
        return doc_data_entry(&live, key)
            .ok_or_else(|| CmdError::plain(format!("key {key} not found in config map {name}")));
    }
    if let Some(inner) = j_object_field(value_from, "secretKeyRef") {
        let name = j_object_field(inner, "name")
            .and_then(j_as_str)
            .unwrap_or("");
        let key = j_object_field(inner, "key")
            .and_then(j_as_str)
            .unwrap_or("");
        let resource = ctx.resolve_resource("secret").await?;
        let live = get_json(client, &resource.gvr(), namespace, name).await?;
        let raw = doc_data_entry(&live, key)
            .ok_or_else(|| CmdError::plain(format!("key {key} not found in secret {name}")))?;
        return Ok(decode_base64_text(&raw));
    }
    Err(CmdError::plain(
        "failed to retrieve valueFrom reference: unsupported valueFrom source",
    ))
}

#[allow(clippy::too_many_arguments)]
async fn list_env_document(
    ctx: &CommandContext,
    client: Option<&kctl_client::KubeClient>,
    namespace: Option<&str>,
    doc: &kctl_dyndoc::DynDoc,
    path: &[&str],
    args: &SetArgs,
    plan: &EnvPlan,
    kind: &str,
    name: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let all = collect_containers(doc, path);
    let containers = selected_containers(&all, &args.containers);
    if containers.is_empty() {
        return Err(usage_error("no matching containers found"));
    }
    for (container_name, node) in containers {
        let existing = doc_env_specs(doc, node);
        let merged = merge_env_specs(existing, &plan.vars, &plan.remove);
        write_line(out, &format!("# {kind} {name}, container {container_name}"))?;
        for entry in merged {
            if let Some(value_from) = &entry.value_from {
                if args.resolve {
                    let Some(client) = client else {
                        return Err(usage_error(
                            "set env --resolve requires an API server connection",
                        ));
                    };
                    let resolved =
                        Box::pin(resolve_env_value_from(ctx, client, namespace, value_from))
                            .await?;
                    write_line(out, &format!("{}={resolved}", entry.name))?;
                } else {
                    write_line(
                        out,
                        &format!("# {} from {}", entry.name, env_ref_string(value_from)),
                    )?;
                }
            } else {
                write_line(out, &format!("{}={}", entry.name, entry.value_text()))?;
            }
        }
    }
    Ok(())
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

#[allow(clippy::too_many_lines)]
async fn run_set_env_manifest(
    ctx: &CommandContext,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(SetAction::Env { entries }) = args.action.as_ref() else {
        return Err(usage_error("set requires an action"));
    };
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    let local = args.local || args.dry_run == DryRunMode::Client;
    let has_from = args
        .from
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    let needs_client = !local || has_from || (args.list && args.resolve);
    let client = if needs_client {
        Some(ctx.require_client()?)
    } else {
        None
    };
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
                "set env is not supported for resource kind {}",
                resource.kind
            ))
        })?;
        let plan = Box::pin(prepare_env_plan(
            ctx,
            client,
            namespace.as_deref(),
            args,
            entries,
        ))
        .await?;
        if args.list {
            Box::pin(list_env_document(
                ctx,
                client,
                namespace.as_deref(),
                doc,
                &path,
                args,
                &plan,
                &resource.kind,
                &name,
                out,
            ))
            .await?;
            continue;
        }
        let patch = build_env_update_patch(doc, &path, args, &plan)?;
        let render_resource = qualified_singular_name(&resource);
        if local {
            let updated = apply_patch_locally(doc, &patch, PatchType::StrategicMerge)?;
            if !render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
                write_line(
                    out,
                    &format!(
                        "{}/{} env updated{}",
                        singular(&resource),
                        name,
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
            continue;
        }
        let Some(client) = client else {
            return Err(usage_error("set env requires an API server connection"));
        };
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
                "{}/{} env updated{}",
                singular(&resource),
                name,
                args.dry_run.status_suffix()
            ),
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_set_resources_manifest(
    ctx: &CommandContext,
    args: &SetArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let Some(SetAction::Resources { limits, requests }) = args.action.as_ref() else {
        return Err(usage_error("set requires an action"));
    };
    let (limit_specs, request_specs) = effective_resource_specs(args, limits, requests);
    let limit_pairs = resource_requirement_pairs(&limit_specs)?;
    let request_pairs = resource_requirement_pairs(&request_specs)?;
    if limit_pairs.is_empty() && request_pairs.is_empty() {
        return Err(usage_error(
            "set resources requires --limits and/or --requests",
        ));
    }
    let docs = collect_all_source_docs(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )?;
    if args.local {
        for doc in &docs {
            let resource = resolve_doc_resource_async(ctx, doc).await?;
            let name = require_doc_name(doc)?;
            let patch =
                resources_patch_from_doc(doc, &resource.kind, args, &limit_pairs, &request_pairs)?;
            let updated = apply_patch_locally(doc, &patch, PatchType::StrategicMerge)?;
            let render_resource = qualified_singular_name(&resource);
            if !render_doc_output(&render_resource, &updated, args.output.as_deref(), out)? {
                write_line(
                    out,
                    &format!(
                        "{}/{} resources updated{}",
                        singular(&resource),
                        name,
                        args.dry_run.status_suffix()
                    ),
                )?;
            }
        }
        return Ok(());
    }
    let client = ctx.require_client()?;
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
        let mut target_args = args.clone();
        target_args.name = name;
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
    if let Some(SetAction::Env { entries }) = args.action.as_ref() {
        if uses_stdin_filename(args) && env_spec_uses_stdin(args, entries) {
            return Err(usage_error(
                "standard input cannot be used for multiple arguments",
            ));
        }
        if args.list && args.output.is_some() {
            return Err(usage_error(
                "--list and --output may not be specified together",
            ));
        }
        if !args.keys.is_empty()
            && args
                .from
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(usage_error(
                "when specifying --keys, a configmap or secret must be provided with --from",
            ));
        }
    }
    if matches!(args.action.as_ref(), Some(SetAction::Selector { .. })) && has_manifest {
        return run_set_selector_manifest(ctx, args, out).await;
    }
    if matches!(args.action.as_ref(), Some(SetAction::Image { .. })) && has_manifest {
        return run_set_image_manifest(ctx, args, out).await;
    }
    if matches!(args.action.as_ref(), Some(SetAction::Env { .. })) && has_manifest {
        return Box::pin(run_set_env_manifest(ctx, args, out)).await;
    }
    if matches!(args.action.as_ref(), Some(SetAction::Resources { .. })) && has_manifest {
        return Box::pin(run_set_resources_manifest(ctx, args, out)).await;
    }
    if args.local && matches!(args.action.as_ref(), Some(SetAction::Resources { .. })) {
        return Err(usage_error(
            "--local for set resources requires -f/--filename",
        ));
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
            let path = pod_spec_path(&resource.kind).ok_or_else(|| {
                usage_error(format!(
                    "set env is not supported for resource kind {}",
                    resource.kind
                ))
            })?;
            let plan = Box::pin(prepare_env_plan(
                ctx,
                Some(client),
                namespace,
                args,
                entries,
            ))
            .await?;
            let live = get_json(client, &gvr, namespace, &args.name).await?;
            if args.list {
                Box::pin(list_env_document(
                    ctx,
                    Some(client),
                    namespace,
                    &live,
                    &path,
                    args,
                    &plan,
                    &resource.kind,
                    &args.name,
                    out,
                ))
                .await?;
                return Ok(());
            }
            let patch = build_env_update_patch(&live, &path, args, &plan)?;
            verb = "env updated";
            patch
        }
        SetAction::Resources { limits, requests } => {
            let (limit_specs, request_specs) = effective_resource_specs(args, limits, requests);
            let limit_pairs = resource_requirement_pairs(&limit_specs)?;
            let request_pairs = resource_requirement_pairs(&request_specs)?;
            if limit_pairs.is_empty() && request_pairs.is_empty() {
                return Err(usage_error(
                    "set resources requires --limits and/or --requests",
                ));
            }
            if pod_spec_path(&resource.kind).is_none() {
                return Err(usage_error(format!(
                    "set resources is not supported for resource kind {}",
                    resource.kind
                )));
            }
            let live = get_json(client, &gvr, namespace, &args.name).await?;
            let patch = resources_patch_from_doc(
                &live,
                &resource.kind,
                args,
                &limit_pairs,
                &request_pairs,
            )?;
            verb = "resources updated";
            patch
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
    let labels_node = match kind {
        "Pod" => path_node(doc, &["metadata", "labels"]),
        "ReplicationController" | "Service" => path_node(doc, &["spec", "selector"]),
        "Deployment" | "ReplicaSet" | "StatefulSet" | "DaemonSet" => {
            path_node(doc, &["spec", "selector", "matchLabels"])
        }
        _ => None,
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
) -> Result<(Vec<ExposeTarget>, Vec<CmdError>), CmdError> {
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_sources {
        if args.resource.is_empty() || args.name.is_empty() {
            return Err(usage_error(
                "expose requires a resource type and object name",
            ));
        }
        let target = ctx.resolve_resource(&args.resource).await?;
        let namespace = object_namespace(ctx, &target, args.namespace.as_deref());
        return Ok((
            vec![ExposeTarget {
                resource: target,
                namespace,
                name: args.name.clone(),
                manifest_doc: None,
            }],
            Vec::new(),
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
    let mut targets = Vec::with_capacity(docs.len());
    let mut errors = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(missing_kind_error());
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
        targets.push(ExposeTarget {
            resource,
            namespace,
            name,
            manifest_doc: Some(doc),
        });
    }
    Ok((targets, errors))
}

#[derive(Clone, Debug)]
struct ExposePort {
    port: i64,
    target_port: Option<J>,
    protocol: String,
    name: Option<String>,
}

fn can_be_exposed(kind: &str) -> bool {
    matches!(
        kind,
        "Pod"
            | "Service"
            | "ReplicationController"
            | "Deployment"
            | "ReplicaSet"
            | "StatefulSet"
            | "DaemonSet"
    )
}

fn infer_container_ports(doc: &kctl_dyndoc::DynDoc, path: &[&str]) -> Vec<ExposePort> {
    let mut out: Vec<ExposePort> = Vec::new();
    let Some(containers) = path_node(doc, path) else {
        return out;
    };
    for container in array_nodes(doc, containers) {
        let Some(ports) = doc.get_field(container, "ports") else {
            continue;
        };
        for port_node in array_nodes(doc, ports) {
            let Some(port) = field_i64(doc, port_node, "containerPort").filter(|value| *value > 0)
            else {
                continue;
            };
            if out.iter().any(|existing| existing.port == port) {
                continue;
            }
            let protocol = field_str(doc, port_node, "protocol")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("TCP")
                .to_owned();
            let name = field_str(doc, port_node, "name")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            out.push(ExposePort {
                port,
                target_port: None,
                protocol,
                name,
            });
        }
    }
    out
}

fn infer_service_ports(doc: &kctl_dyndoc::DynDoc) -> Vec<ExposePort> {
    let mut out: Vec<ExposePort> = Vec::new();
    let Some(ports) = path_node(doc, &["spec", "ports"]) else {
        return out;
    };
    for port_node in array_nodes(doc, ports) {
        let Some(port) = field_i64(doc, port_node, "port").filter(|value| *value > 0) else {
            continue;
        };
        if out.iter().any(|existing| existing.port == port) {
            continue;
        }
        let protocol = field_str(doc, port_node, "protocol")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("TCP")
            .to_owned();
        let name = field_str(doc, port_node, "name")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let target_port = doc
            .get_field(port_node, "targetPort")
            .map(|id| node_j(doc, id));
        out.push(ExposePort {
            port,
            target_port,
            protocol,
            name,
        });
    }
    out
}

fn infer_expose_ports(doc: &kctl_dyndoc::DynDoc, kind: &str) -> Vec<ExposePort> {
    match kind {
        "Pod" => infer_container_ports(doc, &["spec", "containers"]),
        "Deployment" | "ReplicaSet" | "ReplicationController" | "StatefulSet" | "DaemonSet" => {
            infer_container_ports(doc, &["spec", "template", "spec", "containers"])
        }
        "Service" => infer_service_ports(doc),
        _ => Vec::new(),
    }
}

fn extend_label_pairs(pairs: &mut Vec<(String, J)>, raw: &str) -> Result<(), CmdError> {
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let Some((key, value)) = item.split_once('=') else {
            return Err(usage_error(format!("unexpected label spec: {item}")));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(usage_error("unexpected empty label key"));
        }
        if let Some(existing) = pairs.iter_mut().find(|(existing, _)| existing == key) {
            existing.1 = J::s(value.trim());
        } else {
            pairs.push((key.to_owned(), J::s(value.trim())));
        }
    }
    Ok(())
}

fn parse_target_port_value(raw: &str) -> J {
    match raw.trim().parse::<i64>() {
        Ok(port) => J::Int(port),
        Err(_) => J::s(raw.trim()),
    }
}

fn build_service_ports(inferred: &[ExposePort], explicit: &[i64], args: &ExposeArgs) -> Vec<J> {
    let explicit_mode = !explicit.is_empty();
    let port_numbers: Vec<i64> = if explicit_mode {
        explicit.to_vec()
    } else {
        inferred.iter().map(|port| port.port).collect()
    };
    let total = port_numbers.len();
    let requested_protocol = args
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_target = args
        .target_port
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut out = Vec::new();
    for (index, port) in port_numbers.iter().copied().enumerate() {
        let protocols: Vec<String> = if let Some(protocol) = requested_protocol {
            vec![protocol.to_owned()]
        } else {
            let mut unique: Vec<String> = Vec::new();
            for inferred_port in inferred.iter().filter(|entry| entry.port == port) {
                if !unique.contains(&inferred_port.protocol) {
                    unique.push(inferred_port.protocol.clone());
                }
            }
            if unique.is_empty() {
                unique.push("TCP".to_owned());
            }
            unique
        };
        let source = inferred.iter().find(|entry| entry.port == port);
        for protocol in &protocols {
            let multiple_protocols = protocols.len() > 1;
            let name = if total > 1 {
                if multiple_protocols {
                    Some(format!(
                        "port-{}-{}",
                        index + 1,
                        protocol.to_ascii_lowercase()
                    ))
                } else {
                    Some(format!("port-{}", index + 1))
                }
            } else if let Some(port_name) = args
                .port_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(port_name.to_owned())
            } else if explicit_mode {
                None
            } else {
                source.and_then(|entry| entry.name.clone())
            };
            let target_port = match requested_target {
                Some(raw) => parse_target_port_value(raw),
                None if !explicit_mode => source
                    .and_then(|entry| entry.target_port.clone())
                    .unwrap_or(J::Int(port)),
                None => J::Int(port),
            };
            let mut pairs = vec![
                ("port".to_owned(), J::Int(port)),
                ("targetPort".to_owned(), target_port),
                ("protocol".to_owned(), J::s(protocol.as_str())),
            ];
            if let Some(name) = name.filter(|value| !value.is_empty()) {
                pairs.push(("name".to_owned(), J::s(name)));
            }
            out.push(J::obj_s(pairs));
        }
    }
    out
}

fn valid_service_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    let mut last = first;
    for byte in bytes {
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
            return false;
        }
        last = byte;
    }
    last.is_ascii_alphanumeric()
}

fn validate_service_name(name: &str) -> Result<(), CmdError> {
    if valid_service_name(name) {
        return Ok(());
    }
    let reason = if name.len() > 63 {
        "must be no more than 63 characters"
    } else {
        "must be a lowercase RFC 1123 label"
    };
    Err(usage_error(format!(
        "Service \"{name}\" is invalid: metadata.name: Invalid value: \"{name}\": {reason}"
    )))
}

fn service_labels(
    live: &kctl_dyndoc::DynDoc,
    args: &ExposeArgs,
) -> Result<Vec<(String, J)>, CmdError> {
    let mut labels = Vec::new();
    if !args.labels.is_empty() {
        for raw in &args.labels {
            extend_label_pairs(&mut labels, raw)?;
        }
    } else if let Some(labels_node) = path_node(live, &["metadata", "labels"]) {
        if let Some(entries) = live.object(labels_node) {
            for entry in entries {
                labels.push((live.entry_key(entry).to_owned(), node_j(live, entry.val)));
            }
            labels.sort_by(|left, right| left.0.cmp(&right.0));
        }
    }
    Ok(labels)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn expose_one_target(
    client: &kctl_client::KubeClient,
    args: &ExposeArgs,
    target: &ExposeTarget,
    service_resource: &kctl_discovery::ApiResource,
    render_resource: &str,
    service_type: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if !can_be_exposed(&target.resource.kind) {
        return Err(usage_error(format!(
            "cannot expose a {}",
            target.resource.kind
        )));
    }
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
    let selector = if let Some(raw) = args
        .selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let mut pairs = Vec::new();
        extend_label_pairs(&mut pairs, raw)?;
        if pairs.is_empty() {
            return Err(usage_error("selector must be specified"));
        }
        J::Object(pairs)
    } else {
        selector_from_target(live, &target.resource.kind).ok_or_else(|| {
            usage_error(format!(
                "invalid {}: no selectors",
                singular(&target.resource)
            ))
        })?
    };
    if args.port < 0 || args.ports.iter().any(|port| *port <= 0) {
        return Err(usage_error("expose requires a positive --port"));
    }
    let explicit_ports: Vec<i64> = if args.ports.is_empty() {
        if args.port > 0 {
            vec![args.port]
        } else {
            Vec::new()
        }
    } else {
        args.ports.clone()
    };
    let inferred = infer_expose_ports(live, &target.resource.kind);
    let headless = args
        .cluster_ip
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| value == "None");
    if explicit_ports.is_empty() && inferred.is_empty() && !headless {
        return Err(usage_error(
            "couldn't find port via --port flag or introspection",
        ));
    }
    let ports = build_service_ports(&inferred, &explicit_ports, args);
    let default_name: String = target.name.chars().take(63).collect();
    let service_name = args
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(default_name.as_str())
        .to_owned();
    validate_service_name(&service_name)?;
    let mut metadata = vec![("name".to_owned(), J::s(service_name.as_str()))];
    if let Some(ns) = target.namespace.as_deref() {
        metadata.push(("namespace".to_owned(), J::s(ns)));
    }
    let labels = service_labels(live, args)?;
    if !labels.is_empty() {
        metadata.push(("labels".to_owned(), J::obj_s(labels)));
    }
    let session_affinity = args
        .session_affinity
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(value) = session_affinity {
        if !matches!(value, "None" | "ClientIP") {
            return Err(usage_error(format!("unknown session affinity: {value}")));
        }
    }
    let mut spec_pairs = vec![
        ("selector".to_owned(), selector),
        ("type".to_owned(), J::s(service_type)),
        ("ports".to_owned(), J::arr(ports)),
    ];
    if let Some(external_ip) = args
        .external_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec_pairs.push(("externalIPs".to_owned(), J::arr(vec![J::s(external_ip)])));
    }
    if service_type == "LoadBalancer" {
        if let Some(ip) = args
            .load_balancer_ip
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            spec_pairs.push(("loadBalancerIP".to_owned(), J::s(ip)));
        }
    }
    if let Some(value) = session_affinity {
        spec_pairs.push(("sessionAffinity".to_owned(), J::s(value)));
    }
    if let Some(cluster_ip) = args
        .cluster_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec_pairs.push(("clusterIP".to_owned(), J::s(cluster_ip)));
    }
    let service = J::obj(vec![
        ("apiVersion", J::s("v1")),
        ("kind", J::s("Service")),
        ("metadata", J::obj_s(metadata)),
        ("spec", J::obj_s(spec_pairs)),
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
            if render_doc_output(render_resource, &returned, args.output.as_deref(), out)? {
                return Ok(());
            }
        }
    } else if args.output.is_some()
        && render_doc_output(render_resource, &service_doc, args.output.as_deref(), out)?
    {
        return Ok(());
    }
    write_line(
        out,
        &format!(
            "service/{service_name} exposed{}",
            args.dry_run.status_suffix()
        ),
    )
}

/// Executes `expose` by creating a Service targeting a workload or pod.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures.
pub async fn run_expose(
    ctx: &CommandContext,
    args: &ExposeArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let service_type = args
        .service_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("ClusterIP");
    if !matches!(
        service_type,
        "ClusterIP" | "NodePort" | "LoadBalancer" | "ExternalName"
    ) {
        return Err(usage_error(format!(
            "invalid service type `{service_type}`; expected ClusterIP, NodePort, LoadBalancer, or ExternalName"
        )));
    }
    let (targets, mut errors) = resolve_expose_targets(ctx, args).await?;
    let service_resource = ctx.resolve_resource("service").await?;
    let render_resource = qualified_singular_name(&service_resource);
    for target in &targets {
        if let Err(error) = expose_one_target(
            client,
            args,
            target,
            &service_resource,
            &render_resource,
            service_type,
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
    if args.stdin {
        container_pairs.push(("stdin".to_owned(), J::Bool(true)));
        if !args.leave_stdin_open {
            container_pairs.push(("stdinOnce".to_owned(), J::Bool(true)));
        }
    }
    if args.tty {
        container_pairs.push(("tty".to_owned(), J::Bool(true)));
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
