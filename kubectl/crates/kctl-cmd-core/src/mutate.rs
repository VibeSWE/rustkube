//! `kctl create` and `kctl replace` commands with built-in imperative generators.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kctl_client::{CreateOptions, DeleteOptions, GetOptions, KubeClient, UpdateOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_kubeconfig::encode_base64;
use kctl_patch::LAST_APPLIED_ANNOTATION;
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::delete::parse_cascade;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    CHANGE_CAUSE_ANNOTATION, DryRunMode, collect_all_source_docs_async, doc_kind, doc_name,
    doc_namespace, is_crd_resource, namespace_for, normalize_field_validation, parse_docs_text,
    qualified_singular_name, require_doc_name, resolve_doc_resource_async, set_annotation,
    set_metadata_string, singular_name, strip_metadata_fields, write_status_line,
};
use crate::output::{OutputFormat, OutputOptions, render_output};
use crate::value::Value;

/// Imperative generator specification for `kctl create`.
#[derive(Clone, Debug)]
pub enum CreateSubcommand {
    /// Create a `Deployment`.
    Deployment {
        /// Deployment name.
        name: String,
        /// Container images (`--image`, repeatable).
        image: Vec<String>,
        /// Desired replica count (defaults to `1`).
        replicas: Option<i32>,
        /// Container port exposed by the first container.
        port: Option<i32>,
        /// Container command override applied to the first container.
        command: Vec<String>,
    },
    /// Create a `Service`.
    Service {
        /// Service type (`ClusterIP`, `NodePort`, `LoadBalancer`, or `ExternalName`).
        service_type: String,
        /// Service name.
        name: String,
        /// `port[:targetPort]` mappings (`--tcp`, repeatable).
        tcp: Vec<String>,
        /// Explicit `clusterIP` address (or `None`).
        cluster_ip: Option<String>,
        /// Explicit `nodePort` for a `NodePort` service.
        node_port: Option<i32>,
        /// External DNS name for an `ExternalName` service.
        external_name: Option<String>,
    },
    /// Create a `Job`.
    Job {
        /// Job name.
        name: String,
        /// Container image.
        image: Option<String>,
        /// Source CronJob reference (`cronjob/<name>`).
        from: Option<String>,
        /// Container command override.
        command: Vec<String>,
    },
    /// Create a `CronJob`.
    CronJob {
        /// CronJob name.
        name: String,
        /// Container image.
        image: String,
        /// Cron schedule expression.
        schedule: String,
        /// Job pod restart policy (`OnFailure` or `Never`).
        restart: Option<String>,
        /// Container command override.
        command: Vec<String>,
    },
    /// Create a `ServiceAccount`.
    ServiceAccount {
        /// ServiceAccount name.
        name: String,
    },
    /// Create a networking `Ingress`.
    Ingress {
        /// Ingress name.
        name: String,
        /// `ingressClassName` value.
        class_name: Option<String>,
        /// Rule strings in `host/path=service:port` form.
        rules: Vec<String>,
        /// Default backend string in `service:port` form.
        default_backend: Option<String>,
    },
    /// Create a namespaced RBAC `Role`.
    Role {
        /// Role name.
        name: String,
        /// Allowed verbs.
        verbs: Vec<String>,
        /// Resource specs (`resource` or `resource.group`).
        resources: Vec<String>,
        /// Optional `resourceNames` restriction.
        resource_names: Vec<String>,
    },
    /// Create a cluster-scoped RBAC `ClusterRole`.
    ClusterRole {
        /// ClusterRole name.
        name: String,
        /// Allowed verbs.
        verbs: Vec<String>,
        /// Resource specs (`resource` or `resource.group`).
        resources: Vec<String>,
        /// Optional `resourceNames` restriction.
        resource_names: Vec<String>,
        /// Non-resource URL patterns (`--non-resource-url`).
        non_resource_urls: Vec<String>,
        /// Aggregation rule label pairs (`--aggregation-rule`).
        aggregation_rule: Vec<String>,
    },
    /// Create a namespaced RBAC `RoleBinding`.
    RoleBinding {
        /// RoleBinding name.
        name: String,
        /// Referenced `Role` name.
        role: Option<String>,
        /// Referenced `ClusterRole` name.
        cluster_role: Option<String>,
        /// ServiceAccount subjects in `namespace:name` form.
        service_accounts: Vec<String>,
        /// User subjects.
        users: Vec<String>,
        /// Group subjects.
        groups: Vec<String>,
    },
    /// Create a cluster-scoped RBAC `ClusterRoleBinding`.
    ClusterRoleBinding {
        /// ClusterRoleBinding name.
        name: String,
        /// Referenced `Role` name.
        role: Option<String>,
        /// Referenced `ClusterRole` name.
        cluster_role: Option<String>,
        /// ServiceAccount subjects in `namespace:name` form.
        service_accounts: Vec<String>,
        /// User subjects.
        users: Vec<String>,
        /// Group subjects.
        groups: Vec<String>,
    },
    /// Create a `ResourceQuota`.
    Quota {
        /// ResourceQuota name.
        name: String,
        /// Hard resource limits (`key=value`, repeatable/comma-separated).
        hard: Vec<String>,
        /// Resource quota scopes.
        scopes: Vec<String>,
    },
    /// Create a cluster-scoped `PriorityClass`.
    PriorityClass {
        /// PriorityClass name.
        name: String,
        /// Priority value.
        value: i32,
        /// Mark the class as the global default.
        global_default: bool,
        /// Optional class description.
        description: Option<String>,
        /// Optional preemption policy (`PreemptLowerPriority` or `Never`).
        preemption_policy: Option<String>,
    },
    /// Create a namespaced `PodDisruptionBudget`.
    PodDisruptionBudget {
        /// PodDisruptionBudget name.
        name: String,
        /// Optional label selector (`key=value` pairs or bare keys).
        selector: Option<String>,
        /// Minimum available pods or percentage string.
        min_available: Option<String>,
        /// Maximum unavailable pods or percentage string.
        max_unavailable: Option<String>,
    },
}

/// Arguments for the `create` command.
#[derive(Clone, Debug, Default)]
pub struct CreateArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Generator resource kind (`namespace`, `configmap`, `secret`, `deployment`, ...).
    pub generator: Option<String>,
    /// Generated object name.
    pub name: Option<String>,
    /// Structured imperative generator specification.
    pub subcommand: Option<CreateSubcommand>,
    /// Deployment/Job/CronJob container images (`--image`, repeatable).
    pub image: Vec<String>,
    /// Deployment replica count.
    pub replicas: Option<i32>,
    /// Deployment container port.
    pub port: Option<i32>,
    /// Container command arguments.
    pub command: Vec<String>,
    /// `--from-literal` entries (`key=value`).
    pub literals: Vec<String>,
    /// `--from-file` entries (`path` or `key=path`).
    pub from_files: Vec<String>,
    /// `--from-env-file` paths.
    pub from_env_files: Vec<String>,
    /// Secret type (defaults to `Opaque`).
    pub secret_type: Option<String>,
    /// Secret generator subtype (`generic`, `docker-registry`, or `tls`).
    pub secret_subtype: Option<String>,
    /// Docker registry server (`--docker-server`).
    pub docker_server: Option<String>,
    /// Docker registry username (`--docker-username`).
    pub docker_username: Option<String>,
    /// Docker registry password (`--docker-password`).
    pub docker_password: Option<String>,
    /// Docker registry email (`--docker-email`).
    pub docker_email: Option<String>,
    /// TLS certificate file path (`--cert`).
    pub cert: Option<PathBuf>,
    /// TLS private key file path (`--key`).
    pub key: Option<PathBuf>,
    /// Service `--tcp` mappings (`port[:targetPort]`).
    pub tcp: Vec<String>,
    /// Service `clusterIP` override.
    pub cluster_ip: Option<String>,
    /// Service `nodePort` override.
    pub node_port: Option<i32>,
    /// ExternalName service DNS name.
    pub external_name: Option<String>,
    /// Service type override (`ClusterIP`, `NodePort`, `LoadBalancer`, `ExternalName`).
    pub service_type: Option<String>,
    /// Job `--from` source CronJob reference.
    pub from: Option<String>,
    /// CronJob schedule expression.
    pub schedule: Option<String>,
    /// CronJob restart policy (`OnFailure` or `Never`).
    pub restart: Option<String>,
    /// Ingress class name.
    pub class_name: Option<String>,
    /// Ingress rule specs.
    pub rules: Vec<String>,
    /// Ingress default backend spec.
    pub default_backend: Option<String>,
    /// RBAC allowed verbs.
    pub verbs: Vec<String>,
    /// RBAC resources.
    pub resources: Vec<String>,
    /// RBAC non-resource URL patterns (`--non-resource-url`).
    pub non_resource_urls: Vec<String>,
    /// RBAC aggregation rule label selectors (`--aggregation-rule`, `key=value`).
    pub aggregation_rule: Vec<String>,
    /// RBAC resource names.
    pub resource_names: Vec<String>,
    /// RBAC referenced Role name.
    pub role: Option<String>,
    /// RBAC referenced ClusterRole name.
    pub cluster_role: Option<String>,
    /// RBAC ServiceAccount subjects (`namespace:name`).
    pub service_accounts: Vec<String>,
    /// RBAC user subjects.
    pub users: Vec<String>,
    /// RBAC group subjects.
    pub groups: Vec<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Label selector used to filter manifests supplied via `-f`/`-k`.
    pub selector: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` before creating.
    pub save_config: bool,
    /// Server-side field validation mode (`--validate`).
    pub field_validation: Option<String>,
    /// Record the change cause annotation before creating.
    pub record: bool,
    /// Explicit change cause recorded by `--record` (`--record-command`).
    pub record_command: Option<String>,
    /// Raw API path and query string (`--raw`); bypasses manifest rendering.
    pub raw: Option<String>,
    /// Kustomize directory to build and create resources from (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Edit the object before creating it (`--edit`).
    pub edit: bool,
    /// ResourceQuota hard limits (`--hard key=value`, repeatable/comma-separated).
    pub hard: Vec<String>,
    /// ResourceQuota scopes (`--scopes scope1,scope2`).
    pub scopes: Vec<String>,
    /// PriorityClass value (`--value`).
    pub value: i32,
    /// PriorityClass global default flag (`--global-default`).
    pub global_default: bool,
    /// PriorityClass description (`--description`).
    pub description: Option<String>,
    /// PriorityClass preemption policy (`--preemption-policy`).
    pub preemption_policy: Option<String>,
    /// PodDisruptionBudget minimum available pods (`--min-available`).
    pub min_available: Option<String>,
    /// PodDisruptionBudget maximum unavailable pods (`--max-unavailable`).
    pub max_unavailable: Option<String>,
}

/// Arguments for the `replace` command.
#[derive(Clone, Debug, Default)]
pub struct ReplaceArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Additional manifest source files passed via repeated `-f`.
    pub extra_filenames: Vec<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Delete and recreate the object instead of issuing `PUT`.
    pub force: bool,
    /// Optional subresource segment (`status`, `scale`, ...).
    pub subresource: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Stamp `kubectl.kubernetes.io/last-applied-configuration` before replacing.
    pub save_config: bool,
    /// Server-side field validation mode (`--validate`).
    pub field_validation: Option<String>,
    /// Record the change cause annotation before replacing.
    pub record: bool,
    /// Explicit change cause recorded by `--record` (`--record-command`).
    pub record_command: Option<String>,
    /// Output format override (`-o`/`--output`).
    pub output: Option<String>,
    /// Raw API path and query string (`--raw`); bypasses manifest rendering.
    pub raw: Option<String>,
    /// Deletion propagation policy used when `--force` deletes before recreating (`--cascade`).
    pub cascade: Option<String>,
    /// Grace period in seconds for `--force` delete-and-recreate (`--grace-period`).
    pub grace_period: Option<i64>,
    /// Optional delete timeout for `--force` delete-and-recreate (`--timeout`).
    pub timeout: Option<String>,
}

fn parse_literal(raw: &str) -> Result<(String, String), CmdError> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("literal `{raw}` must be in key=value form"),
        ));
    };
    if key.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("literal `{raw}` has an empty key"),
        ));
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn parse_file_spec(raw: &str) -> Result<(String, PathBuf), CmdError> {
    let (key, path) = match raw.split_once('=') {
        Some((key, path)) if !key.is_empty() => (key.to_owned(), PathBuf::from(path)),
        _ => {
            let path = PathBuf::from(raw);
            let key = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or(raw)
                .to_owned();
            (key, path)
        }
    };
    Ok((key, path))
}

fn parse_optional_file_key(raw: &str) -> (Option<String>, PathBuf) {
    match raw.split_once('=') {
        Some((key, path)) if !key.is_empty() => (Some(key.to_owned()), PathBuf::from(path)),
        _ => (None, PathBuf::from(raw)),
    }
}

enum LabelSelectorOp {
    Exists,
    NotExists,
    Equal(String),
    NotEqual(String),
    In(Vec<String>),
    NotIn(Vec<String>),
}

pub(crate) struct LabelRequirement {
    key: String,
    op: LabelSelectorOp,
}

impl LabelRequirement {
    /// Whether the key and values could name a real label. The parser alone is laxer, so it
    /// accepts terms such as `app!=-web`, which every object would match.
    pub(crate) fn is_valid(&self) -> bool {
        let values = match &self.op {
            LabelSelectorOp::Exists | LabelSelectorOp::NotExists => &[],
            LabelSelectorOp::Equal(value) | LabelSelectorOp::NotEqual(value) => {
                std::slice::from_ref(value)
            }
            LabelSelectorOp::In(values) | LabelSelectorOp::NotIn(values) => values.as_slice(),
        };
        let (prefix, name) = match self.key.split_once('/') {
            Some((prefix, name)) => (Some(prefix), name),
            None => (None, self.key.as_str()),
        };
        let is_name = |text: &str| {
            text.len() <= 63
                && is_label_value(text)
                && text.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && text.ends_with(|ch: char| ch.is_ascii_alphanumeric())
        };
        let is_domain = |text: &str| {
            text.len() <= 253
                && text.split('.').all(|part| {
                    !part.is_empty()
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part
                            .chars()
                            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
                })
        };
        is_name(name)
            && prefix.is_none_or(is_domain)
            && values
                .iter()
                .all(|value| value.is_empty() || is_name(value))
    }
}

fn malformed_selector(term: &str) -> CmdError {
    err_cold(
        CmdErrorKind::Usage,
        format!(
            "invalid label selector term `{term}`; expected k=v, k==v, k!=v, k, !k, k in (a,b), or k notin (a,b)"
        ),
    )
}

fn is_label_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/'))
}

fn is_label_value(value: &str) -> bool {
    value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn strip_selector_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(keyword)?;
    let first = rest.chars().next()?;
    if first.is_whitespace() || first == '(' {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn parse_selector_set(term: &str, after: &str, negated: bool) -> Result<LabelSelectorOp, CmdError> {
    let Some(inner) = after
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return Err(malformed_selector(term));
    };
    if inner.contains('(') || inner.contains(')') {
        return Err(malformed_selector(term));
    }
    let mut values = Vec::new();
    for part in inner.split(',') {
        let value = part.trim();
        if value.is_empty() || !is_label_value(value) {
            return Err(malformed_selector(term));
        }
        values.push(value.to_owned());
    }
    if values.is_empty() {
        return Err(malformed_selector(term));
    }
    if negated {
        Ok(LabelSelectorOp::NotIn(values))
    } else {
        Ok(LabelSelectorOp::In(values))
    }
}

fn parse_label_requirement(term: &str) -> Result<LabelRequirement, CmdError> {
    let text = term.trim();
    if let Some(rest) = text.strip_prefix('!') {
        let key = rest.trim();
        if !is_label_key(key) {
            return Err(malformed_selector(term));
        }
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op: LabelSelectorOp::NotExists,
        });
    }
    let key_end = text
        .char_indices()
        .find(|(_, ch)| ch.is_whitespace() || matches!(ch, '=' | '!' | '(' | ')'))
        .map_or(text.len(), |(index, _)| index);
    let Some(key) = text.get(..key_end) else {
        return Err(malformed_selector(term));
    };
    if !is_label_key(key) {
        return Err(malformed_selector(term));
    }
    let rest = text.get(key_end..).unwrap_or("").trim();
    if rest.is_empty() {
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op: LabelSelectorOp::Exists,
        });
    }
    if let Some(value) = rest.strip_prefix("==") {
        let value = value.trim();
        if !is_label_value(value) {
            return Err(malformed_selector(term));
        }
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op: LabelSelectorOp::Equal(value.to_owned()),
        });
    }
    if let Some(value) = rest.strip_prefix("!=") {
        let value = value.trim();
        if !is_label_value(value) {
            return Err(malformed_selector(term));
        }
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op: LabelSelectorOp::NotEqual(value.to_owned()),
        });
    }
    if let Some(value) = rest.strip_prefix('=') {
        let value = value.trim();
        if !is_label_value(value) {
            return Err(malformed_selector(term));
        }
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op: LabelSelectorOp::Equal(value.to_owned()),
        });
    }
    if let Some(after) = strip_selector_keyword(rest, "notin") {
        let op = parse_selector_set(term, after, true)?;
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op,
        });
    }
    if let Some(after) = strip_selector_keyword(rest, "in") {
        let op = parse_selector_set(term, after, false)?;
        return Ok(LabelRequirement {
            key: key.to_owned(),
            op,
        });
    }
    Err(malformed_selector(term))
}

pub(crate) fn parse_label_selector(raw: &str) -> Result<Vec<LabelRequirement>, CmdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut terms: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for ch in trimmed.chars() {
        match ch {
            '(' => {
                depth = depth.saturating_add(1);
                current.push(ch);
            }
            ')' => {
                if depth == 0 {
                    return Err(malformed_selector(trimmed));
                }
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                let term = current.trim();
                if term.is_empty() {
                    return Err(malformed_selector(trimmed));
                }
                terms.push(term.to_owned());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if depth != 0 {
        return Err(malformed_selector(trimmed));
    }
    let final_term = current.trim();
    if final_term.is_empty() {
        return Err(malformed_selector(trimmed));
    }
    terms.push(final_term.to_owned());
    let mut requirements = Vec::with_capacity(terms.len());
    for term in &terms {
        requirements.push(parse_label_requirement(term)?);
    }
    Ok(requirements)
}

fn doc_label_map(doc: &DynDoc) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    let root = doc.root();
    let Some(metadata) = doc.get_field(root, "metadata") else {
        return labels;
    };
    let Some(labels_id) = doc.get_field(metadata, "labels") else {
        return labels;
    };
    let Some(entries) = doc.object(labels_id) else {
        return labels;
    };
    for entry in entries {
        if let Some(value) = doc.as_str(entry.val) {
            labels.insert(doc.entry_key(entry).to_owned(), value.to_owned());
        }
    }
    labels
}

fn label_requirement_matches(
    labels: &BTreeMap<String, String>,
    requirement: &LabelRequirement,
) -> bool {
    match &requirement.op {
        LabelSelectorOp::Exists => labels.contains_key(&requirement.key),
        LabelSelectorOp::NotExists => !labels.contains_key(&requirement.key),
        LabelSelectorOp::Equal(value) => labels
            .get(&requirement.key)
            .is_some_and(|actual| actual == value),
        LabelSelectorOp::NotEqual(value) => labels
            .get(&requirement.key)
            .is_none_or(|actual| actual != value),
        LabelSelectorOp::In(values) => labels
            .get(&requirement.key)
            .is_some_and(|actual| values.iter().any(|value| value == actual)),
        LabelSelectorOp::NotIn(values) => labels
            .get(&requirement.key)
            .is_none_or(|actual| !values.iter().any(|value| value == actual)),
    }
}

pub(crate) fn manifest_matches_selector(doc: &DynDoc, requirements: &[LabelRequirement]) -> bool {
    if requirements.is_empty() {
        return true;
    }
    labels_match_selector(&doc_label_map(doc), requirements)
}

pub(crate) fn labels_match_selector(
    labels: &BTreeMap<String, String>,
    requirements: &[LabelRequirement],
) -> bool {
    requirements
        .iter()
        .all(|requirement| label_requirement_matches(labels, requirement))
}

fn insert_configmap_bytes(
    data: &mut BTreeMap<String, String>,
    binary_data: &mut BTreeMap<String, String>,
    key: String,
    bytes: &[u8],
) {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            data.insert(key, text.to_owned());
        }
        Err(_) => {
            binary_data.insert(key, encode_base64_bytes(bytes));
        }
    }
}

fn add_configmap_from_file(
    data: &mut BTreeMap<String, String>,
    binary_data: &mut BTreeMap<String, String>,
    spec: &str,
) -> Result<(), CmdError> {
    let (explicit_key, path) = parse_optional_file_key(spec);
    let metadata = fs::metadata(&path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })?;
    if metadata.is_dir() {
        let entries = fs::read_dir(&path).map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("failed to read directory {}: {error}", path.display()),
            )
        })?;
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                err_cold(
                    CmdErrorKind::Io,
                    format!("failed to read directory {}: {error}", path.display()),
                )
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let file_type = entry.file_type().map_err(|error| {
                err_cold(
                    CmdErrorKind::Io,
                    format!("failed to inspect {}: {error}", entry.path().display()),
                )
            })?;
            if !file_type.is_file() {
                continue;
            }
            files.push((name.to_owned(), entry.path()));
        }
        files.sort_by(|left, right| left.0.cmp(&right.0));
        for (name, file_path) in files {
            let bytes = read_bytes_file(&file_path)?;
            insert_configmap_bytes(data, binary_data, name, &bytes);
        }
    } else {
        let key = match explicit_key {
            Some(key) => key,
            None => path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or(spec)
                .to_owned(),
        };
        let bytes = read_bytes_file(&path)?;
        insert_configmap_bytes(data, binary_data, key, &bytes);
    }
    Ok(())
}

fn read_text_file(path: &Path) -> Result<String, CmdError> {
    fs::read_to_string(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })
}

fn read_bytes_file(path: &Path) -> Result<Vec<u8>, CmdError> {
    fs::read(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })
}

fn push_base64_sextet(out: &mut String, value: u8) {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index = usize::from(value & 0x3f);
    if let Some(byte) = TABLE.get(index) {
        out.push(char::from(*byte));
    }
}

fn encode_base64_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        push_base64_sextet(&mut out, first >> 2);
        push_base64_sextet(&mut out, ((first & 0x03) << 4) | (second.unwrap_or(0) >> 4));
        match second {
            Some(second) => {
                push_base64_sextet(&mut out, ((second & 0x0f) << 2) | (third.unwrap_or(0) >> 6));
                match third {
                    Some(third) => push_base64_sextet(&mut out, third & 0x3f),
                    None => out.push('='),
                }
            }
            None => {
                out.push('=');
                out.push('=');
            }
        }
    }
    out
}

fn parse_env_file(content: &str) -> Result<Vec<(String, String)>, CmdError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(err_cold(
                CmdErrorKind::Decode,
                format!("env file line `{trimmed}` is missing `=`"),
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Decode,
                "env file contains an empty key",
            ));
        }
        entries.push((key.to_owned(), value.trim().to_owned()));
    }
    Ok(entries)
}

fn build_generated_doc(
    api_version: &str,
    kind: &str,
    name: &str,
    namespace: Option<&str>,
    type_field: Option<(&str, &str)>,
    data: &BTreeMap<String, String>,
    binary_data: &BTreeMap<String, String>,
) -> Result<DynDoc, CmdError> {
    let mut doc = DynDoc::new_null();
    {
        let mut builder = doc.builder();
        let mut metadata_entries: Vec<(&str, NodeId)> = Vec::new();
        metadata_entries.push(("name", builder.push_str(name)));
        if let Some(ns) = namespace {
            metadata_entries.push(("namespace", builder.push_str(ns)));
        }
        let metadata = builder.push_object(&metadata_entries)?;
        let data_id = if data.is_empty() {
            None
        } else {
            let mut data_ids: Vec<(String, NodeId)> = Vec::with_capacity(data.len());
            for (key, value) in data {
                data_ids.push((key.clone(), builder.push_str(value)));
            }
            let data_refs: Vec<(&str, NodeId)> = data_ids
                .iter()
                .map(|(key, id)| (key.as_str(), *id))
                .collect();
            Some(builder.push_object(&data_refs)?)
        };
        let binary_data_id = if binary_data.is_empty() {
            None
        } else {
            let mut binary_ids: Vec<(String, NodeId)> = Vec::with_capacity(binary_data.len());
            for (key, value) in binary_data {
                binary_ids.push((key.clone(), builder.push_str(value)));
            }
            let binary_refs: Vec<(&str, NodeId)> = binary_ids
                .iter()
                .map(|(key, id)| (key.as_str(), *id))
                .collect();
            Some(builder.push_object(&binary_refs)?)
        };
        let mut root_entries: Vec<(&str, NodeId)> = Vec::new();
        root_entries.push(("apiVersion", builder.push_str(api_version)));
        root_entries.push(("kind", builder.push_str(kind)));
        root_entries.push(("metadata", metadata));
        if let Some((field, value)) = type_field {
            root_entries.push((field, builder.push_str(value)));
        }
        if let Some(data_id) = data_id {
            root_entries.push(("data", data_id));
        }
        if let Some(binary_data_id) = binary_data_id {
            root_entries.push(("binaryData", binary_data_id));
        }
        let root = builder.push_object(&root_entries)?;
        builder.set_root(root);
    }
    Ok(doc)
}

fn body_with_optional_save_config(doc: &DynDoc, save_config: bool) -> Result<Vec<u8>, CmdError> {
    if save_config {
        let last_applied = crate::manifest::doc_to_json_string(doc)?;
        let stamped = set_annotation(doc, LAST_APPLIED_ANNOTATION, &last_applied)?;
        crate::manifest::doc_to_json_bytes(&stamped)
    } else {
        crate::manifest::doc_to_json_bytes(doc)
    }
}

fn copy_doc(doc: &DynDoc) -> DynDoc {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = builder.copy_subtree(doc, doc.root());
        builder.set_root(root);
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn create_doc(
    ctx: &CommandContext,
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    doc: &DynDoc,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    let suffix = args.dry_run.status_suffix();
    let field_validation =
        normalize_field_validation(args.field_validation.as_deref().or(Some("Strict")))?;
    let mut created_doc: Option<DynDoc> = None;
    let mut server_name: Option<String> = None;
    if args.dry_run != DryRunMode::Client {
        let recorded = if args.record {
            Some(set_annotation(
                doc,
                CHANGE_CAUSE_ANNOTATION,
                args.record_command.as_deref().unwrap_or("kubectl"),
            )?)
        } else {
            None
        };
        let doc = recorded.as_ref().unwrap_or(doc);
        let body = body_with_optional_save_config(doc, args.save_config)?;
        let options = CreateOptions {
            dry_run: args.dry_run.api_value().map(str::to_owned),
            field_manager: Some("kubectl-create".to_owned()),
            field_validation,
            accept: Some(MIME_JSON.to_owned()),
            ..CreateOptions::default()
        };
        let response = client
            .create(&resource.gvr(), namespace, &body, &options)
            .await?;
        if name.is_empty() || output_format.is_some() {
            let response_doc = response.json_doc()?;
            if name.is_empty() {
                server_name = doc_name(&response_doc).map(str::to_owned);
            }
            if output_format.is_some() {
                created_doc = Some(response_doc);
            }
        }
        if is_crd_resource(resource) {
            ctx.invalidate_discovery_cache();
        }
    }
    if let Some(format) = output_format {
        let rendered_doc = match created_doc {
            Some(doc) => doc,
            None => copy_doc(doc),
        };
        let options = OutputOptions {
            format,
            ..OutputOptions::default()
        };
        render_output(
            &[rendered_doc],
            None,
            &qualified_singular_name(resource),
            false,
            &options,
            out,
        )?;
        return Ok(());
    }
    let display_name = if name.is_empty() {
        server_name.as_deref().unwrap_or("")
    } else {
        name
    };
    let line = format!(
        "{}/{display_name} created{suffix}",
        qualified_singular_name(resource)
    );
    write_status_line(out, &line)
}

fn require_nonempty(value: &str, what: &str) -> Result<String, CmdError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("create {what} requires a non-empty name"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn flatten_csv(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in values {
        for part in raw.split(',') {
            let item = part.trim();
            if !item.is_empty() {
                out.push(item.to_owned());
            }
        }
    }
    out
}

fn string_array(values: &[String]) -> Value {
    Value::arr(
        values
            .iter()
            .map(|value| Value::s(value.as_str()))
            .collect(),
    )
}

fn labels_value(name: &str) -> Value {
    Value::obj(vec![("app", Value::s(name))])
}

fn metadata_value(name: &str, namespace: Option<&str>, labels: Option<Value>) -> Value {
    let mut pairs: Vec<(String, Value)> = vec![("name".to_owned(), Value::s(name))];
    if let Some(ns) = namespace.filter(|value| !value.is_empty()) {
        pairs.push(("namespace".to_owned(), Value::s(ns)));
    }
    if let Some(labels) = labels {
        pairs.push(("labels".to_owned(), labels));
    }
    Value::obj_s(pairs)
}

fn container_name_for_image(image: &str, fallback: &str) -> String {
    let without_digest = image.split_once('@').map_or(image, |(left, _)| left);
    let last = without_digest.rsplit('/').next().unwrap_or(without_digest);
    let base = last.split(':').next().unwrap_or(last);
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' || lower == '.' {
            out.push(lower);
        } else {
            out.push('-');
        }
    }
    let mut trimmed = out.trim_matches(['-', '.']).to_owned();
    if trimmed.is_empty() {
        fallback.clone_into(&mut trimmed);
    }
    if trimmed.chars().count() > 63 {
        trimmed = trimmed.chars().take(63).collect();
        trimmed = trimmed.trim_end_matches(['-', '.']).to_owned();
    }
    trimmed
}

fn validate_port(port: i32, what: &str) -> Result<i64, CmdError> {
    if !(1..=65_535).contains(&port) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("{what} must be between 1 and 65535"),
        ));
    }
    Ok(i64::from(port))
}

#[allow(clippy::too_many_lines)]
fn build_deployment_doc(
    name: &str,
    namespace: Option<&str>,
    image: &[String],
    replicas: Option<i32>,
    port: Option<i32>,
    command: &[String],
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "deployment")?;
    if image.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "deployment requires at least one --image",
        ));
    }
    if image.len() > 1 && !command.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "cannot specify multiple --image options and command",
        ));
    }
    if let Some(replicas) = replicas {
        if replicas < 0 {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "deployment replicas must be non-negative",
            ));
        }
    }
    let port_value = match port {
        Some(port) => Some(validate_port(port, "deployment port")?),
        None => None,
    };
    let mut containers = Vec::with_capacity(image.len());
    let mut used_names: Vec<String> = Vec::with_capacity(image.len());
    for (index, raw_image) in image.iter().enumerate() {
        let image_text = raw_image.trim();
        if image_text.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "deployment image must not be empty",
            ));
        }
        let mut container_name = container_name_for_image(image_text, &name);
        if used_names
            .iter()
            .any(|existing| existing == &container_name)
        {
            container_name = format!("{container_name}-{}", index + 1);
        }
        used_names.push(container_name.clone());
        let mut pairs: Vec<(String, Value)> = vec![
            ("name".to_owned(), Value::s(container_name)),
            ("image".to_owned(), Value::s(image_text)),
        ];
        if index == 0 && !command.is_empty() {
            pairs.push(("command".to_owned(), string_array(command)));
        }
        if index == 0 {
            if let Some(port_value) = port_value {
                pairs.push((
                    "ports".to_owned(),
                    Value::arr(vec![Value::obj(vec![(
                        "containerPort",
                        Value::i(port_value),
                    )])]),
                ));
            }
        }
        pairs.push(("resources".to_owned(), Value::obj(vec![])));
        containers.push(Value::obj_s(pairs));
    }
    let labels = labels_value(&name);
    let template = Value::obj(vec![
        ("metadata", Value::obj(vec![("labels", labels.clone())])),
        (
            "spec",
            Value::obj(vec![("containers", Value::arr(containers))]),
        ),
    ]);
    let spec = Value::obj(vec![
        ("replicas", Value::i(i64::from(replicas.unwrap_or(1)))),
        (
            "selector",
            Value::obj(vec![("matchLabels", labels.clone())]),
        ),
        ("template", template),
        ("strategy", Value::obj(vec![])),
    ]);
    let root = Value::obj(vec![
        ("apiVersion", Value::s("apps/v1")),
        ("kind", Value::s("Deployment")),
        ("metadata", metadata_value(&name, namespace, Some(labels))),
        ("spec", spec),
        ("status", Value::obj(vec![])),
    ]);
    Ok(root.to_doc()?)
}

#[allow(clippy::too_many_lines)]
fn build_service_doc(
    service_type: &str,
    name: &str,
    namespace: Option<&str>,
    tcp: &[String],
    cluster_ip: Option<&str>,
    node_port: Option<i32>,
    external_name: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "service")?;
    let raw_type = service_type.trim();
    let canonical_type = match raw_type.to_ascii_lowercase().as_str() {
        "" | "clusterip" | "cluster-ip" => "ClusterIP",
        "nodeport" | "node-port" => "NodePort",
        "loadbalancer" | "load-balancer" => "LoadBalancer",
        "externalname" | "external-name" => "ExternalName",
        _ => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "invalid service type `{raw_type}`; expected ClusterIP, NodePort, LoadBalancer, or ExternalName"
                ),
            ));
        }
    };
    if canonical_type == "ExternalName"
        && external_name
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
    {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "ExternalName service requires --external-name",
        ));
    }
    let node_port_value = node_port
        .map(|value| validate_port(value, "service node port"))
        .transpose()?;
    let mut ports: Vec<Value> = Vec::new();
    for raw in tcp {
        let spec = raw.trim();
        if spec.is_empty() {
            continue;
        }
        let (port_text, target_text) = match spec.split_once(':') {
            Some((port, target)) => (port, target),
            None => (spec, spec),
        };
        let port: i32 = port_text.trim().parse().map_err(|_error| {
            err_cold(
                CmdErrorKind::Usage,
                format!("invalid --tcp port `{port_text}`; expected integer"),
            )
        })?;
        let port_value = validate_port(port, "service port")?;
        let target = target_text.trim();
        if target.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid --tcp mapping `{spec}`: empty targetPort"),
            ));
        }
        let target_value = match target.parse::<i64>() {
            Ok(port) => {
                if !(1..=65_535).contains(&port) {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        format!("invalid targetPort `{target}`; expected 1..65535"),
                    ));
                }
                Value::i(port)
            }
            Err(_error) => Value::s(target),
        };
        let mut pairs: Vec<(String, Value)> = vec![
            ("name".to_owned(), Value::s(spec.replacen(':', "-", 1))),
            ("port".to_owned(), Value::i(port_value)),
            ("protocol".to_owned(), Value::s("TCP")),
            ("targetPort".to_owned(), target_value),
        ];
        if let Some(node_port_value) = node_port_value {
            if ports.is_empty() {
                pairs.push(("nodePort".to_owned(), Value::i(node_port_value)));
            }
        }
        ports.push(Value::obj_s(pairs));
    }
    let labels = labels_value(&name);
    let mut spec_pairs: Vec<(String, Value)> = Vec::new();
    if let Some(cluster_ip) = cluster_ip.map(str::trim).filter(|value| !value.is_empty()) {
        spec_pairs.push(("clusterIP".to_owned(), Value::s(cluster_ip)));
    }
    if let Some(external_name) = external_name
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if canonical_type == "ExternalName" {
            spec_pairs.push(("externalName".to_owned(), Value::s(external_name)));
        }
    }
    if !ports.is_empty() {
        spec_pairs.push(("ports".to_owned(), Value::arr(ports)));
    }
    spec_pairs.push(("selector".to_owned(), labels.clone()));
    spec_pairs.push(("type".to_owned(), Value::s(canonical_type)));
    let root = Value::obj(vec![
        ("apiVersion", Value::s("v1")),
        ("kind", Value::s("Service")),
        ("metadata", metadata_value(&name, namespace, Some(labels))),
        ("spec", Value::obj_s(spec_pairs)),
        (
            "status",
            Value::obj(vec![("loadBalancer", Value::obj(vec![]))]),
        ),
    ]);
    Ok(root.to_doc()?)
}

fn build_service_account_doc(name: &str, namespace: Option<&str>) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "serviceaccount")?;
    let root = Value::obj(vec![
        ("apiVersion", Value::s("v1")),
        ("kind", Value::s("ServiceAccount")),
        ("metadata", metadata_value(&name, namespace, None)),
    ]);
    Ok(root.to_doc()?)
}

fn parse_quota_hard(values: &[String]) -> Result<Vec<(String, Value)>, CmdError> {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for item in flatten_csv(values) {
        let Some((key, value)) = item.split_once('=') else {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("hard limit `{item}` must be in key=value form"),
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("hard limit `{item}` has an empty key"),
            ));
        }
        let value = Value::s(value.trim());
        if let Some((_, existing)) = pairs.iter_mut().find(|(name, _)| name == key) {
            *existing = value;
        } else {
            pairs.push((key.to_owned(), value));
        }
    }
    Ok(pairs)
}

fn build_quota_doc(
    name: &str,
    namespace: Option<&str>,
    hard: &[String],
    scopes: &[String],
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "resourcequota")?;
    let hard = parse_quota_hard(hard)?;
    let scopes = flatten_csv(scopes);
    let mut pairs: Vec<(&str, Value)> = vec![
        ("apiVersion", Value::s("v1")),
        ("kind", Value::s("ResourceQuota")),
        ("metadata", metadata_value(&name, namespace, None)),
    ];
    if !hard.is_empty() {
        pairs.push(("hard", Value::obj_s(hard)));
    }
    if !scopes.is_empty() {
        pairs.push(("scopes", string_array(&scopes)));
    }
    Ok(Value::obj(pairs).to_doc()?)
}

fn build_priority_class_doc(
    name: &str,
    value: i32,
    global_default: bool,
    description: Option<&str>,
    preemption_policy: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "priorityclass")?;
    let mut pairs: Vec<(&str, Value)> = vec![
        ("apiVersion", Value::s("scheduling.k8s.io/v1")),
        ("kind", Value::s("PriorityClass")),
        ("metadata", metadata_value(&name, None, None)),
    ];
    if let Some(description) = description.map(str::trim).filter(|value| !value.is_empty()) {
        pairs.push(("description", Value::s(description)));
    }
    if global_default {
        pairs.push(("globalDefault", Value::b(true)));
    }
    if let Some(policy) = preemption_policy
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        pairs.push(("preemptionPolicy", Value::s(policy)));
    }
    pairs.push(("value", Value::i(i64::from(value))));
    Ok(Value::obj(pairs).to_doc()?)
}

fn parse_pdb_selector(raw: &str) -> Result<Value, CmdError> {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for term in raw.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        let (key, value) = match term.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (term, ""),
        };
        if key.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid selector term `{term}`; expected key=value or key"),
            ));
        }
        let value = Value::s(value);
        if let Some((_, existing)) = pairs.iter_mut().find(|(name, _)| name == key) {
            *existing = value;
        } else {
            pairs.push((key.to_owned(), value));
        }
    }
    Ok(Value::obj(vec![("matchLabels", Value::obj_s(pairs))]))
}

fn int_or_string_value(raw: &str) -> Value {
    if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        if let Ok(number) = raw.parse::<i64>() {
            return Value::i(number);
        }
    }
    Value::s(raw)
}

fn build_pdb_doc(
    name: &str,
    namespace: Option<&str>,
    selector: Option<&str>,
    min_available: Option<&str>,
    max_unavailable: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "poddisruptionbudget")?;
    let mut spec_pairs: Vec<(String, Value)> = Vec::new();
    if let Some(selector) = selector.map(str::trim).filter(|value| !value.is_empty()) {
        spec_pairs.push(("selector".to_owned(), parse_pdb_selector(selector)?));
    }
    if let Some(min_available) = min_available
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec_pairs.push((
            "minAvailable".to_owned(),
            int_or_string_value(min_available),
        ));
    }
    if let Some(max_unavailable) = max_unavailable
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec_pairs.push((
            "maxUnavailable".to_owned(),
            int_or_string_value(max_unavailable),
        ));
    }
    let root = Value::obj(vec![
        ("apiVersion", Value::s("policy/v1")),
        ("kind", Value::s("PodDisruptionBudget")),
        ("metadata", metadata_value(&name, namespace, None)),
        ("spec", Value::obj_s(spec_pairs)),
    ]);
    Ok(root.to_doc()?)
}

fn build_job_doc(
    name: &str,
    namespace: Option<&str>,
    image: &str,
    command: &[String],
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "job")?;
    let image = image.trim();
    if image.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "job requires --image or --from",
        ));
    }
    let mut container_pairs: Vec<(String, Value)> = Vec::new();
    if !command.is_empty() {
        container_pairs.push(("command".to_owned(), string_array(command)));
    }
    container_pairs.push(("image".to_owned(), Value::s(image)));
    container_pairs.push(("name".to_owned(), Value::s(&name)));
    container_pairs.push(("resources".to_owned(), Value::obj(vec![])));
    let template = Value::obj(vec![
        ("metadata", Value::obj(vec![])),
        (
            "spec",
            Value::obj(vec![
                (
                    "containers",
                    Value::arr(vec![Value::obj_s(container_pairs)]),
                ),
                ("restartPolicy", Value::s("Never")),
            ]),
        ),
    ]);
    let root = Value::obj(vec![
        ("apiVersion", Value::s("batch/v1")),
        ("kind", Value::s("Job")),
        ("metadata", metadata_value(&name, namespace, None)),
        ("spec", Value::obj(vec![("template", template)])),
        ("status", Value::obj(vec![])),
    ]);
    Ok(root.to_doc()?)
}

async fn build_job_from_cronjob_doc(
    ctx: &CommandContext,
    client: &KubeClient,
    name: &str,
    namespace: Option<&str>,
    from: &str,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "job")?;
    let source = from.trim();
    let (kind_token, source_name) = source.split_once('/').ok_or_else(|| {
        err_cold(
            CmdErrorKind::Usage,
            format!("invalid --from `{source}`; expected cronjob/<name>"),
        )
    })?;
    let kind_token = kind_token.trim().to_ascii_lowercase();
    if !matches!(kind_token.as_str(), "cronjob" | "cronjobs" | "cj") {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("unsupported job --from source `{source}`; expected cronjob/<name>"),
        ));
    }
    let source_name = source_name.trim();
    if source_name.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "job --from source name must not be empty",
        ));
    }
    let resource = ctx.resolve_resource("cronjob").await?;
    let get_options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let lookup_namespace = ctx.effective_namespace(namespace);
    let response = client
        .get(
            &resource.gvr(),
            Some(lookup_namespace.as_str()),
            source_name,
            &get_options,
        )
        .await?;
    let live = response.json_doc()?;
    let root = Value::from_doc(&live);
    let job_spec = root
        .get("spec")
        .and_then(|spec| spec.get("jobTemplate"))
        .and_then(|template| template.get("spec"))
        .cloned()
        .ok_or_else(|| {
            err_cold(
                CmdErrorKind::Decode,
                format!("cronjob `{source_name}` is missing spec.jobTemplate.spec"),
            )
        })?;
    let job = Value::obj(vec![
        ("apiVersion", Value::s("batch/v1")),
        ("kind", Value::s("Job")),
        ("metadata", metadata_value(&name, namespace, None)),
        ("spec", job_spec),
        ("status", Value::obj(vec![])),
    ]);
    Ok(job.to_doc()?)
}

fn normalize_restart_policy(raw: Option<&str>) -> Result<&'static str, CmdError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok("OnFailure"),
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "onfailure" | "on-failure" => Ok("OnFailure"),
            "never" => Ok("Never"),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid cronjob restart policy `{other}`; expected OnFailure or Never"),
            )),
        },
    }
}

#[allow(clippy::too_many_lines)]
fn build_cronjob_doc(
    name: &str,
    namespace: Option<&str>,
    image: &str,
    schedule: &str,
    restart: Option<&str>,
    command: &[String],
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "cronjob")?;
    let image = image.trim();
    if image.is_empty() {
        return Err(err_cold(CmdErrorKind::Usage, "cronjob requires --image"));
    }
    let schedule = schedule.trim();
    if schedule.is_empty() {
        return Err(err_cold(CmdErrorKind::Usage, "cronjob requires --schedule"));
    }
    let restart_policy = normalize_restart_policy(restart)?;
    let mut container_pairs: Vec<(String, Value)> = Vec::new();
    if !command.is_empty() {
        container_pairs.push(("command".to_owned(), string_array(command)));
    }
    container_pairs.push(("image".to_owned(), Value::s(image)));
    container_pairs.push(("name".to_owned(), Value::s(&name)));
    container_pairs.push(("resources".to_owned(), Value::obj(vec![])));
    let job_template = Value::obj(vec![
        ("metadata", Value::obj(vec![("name", Value::s(&name))])),
        (
            "spec",
            Value::obj(vec![(
                "template",
                Value::obj(vec![
                    ("metadata", Value::obj(vec![])),
                    (
                        "spec",
                        Value::obj(vec![
                            (
                                "containers",
                                Value::arr(vec![Value::obj_s(container_pairs)]),
                            ),
                            ("restartPolicy", Value::s(restart_policy)),
                        ]),
                    ),
                ]),
            )]),
        ),
    ]);
    let root = Value::obj(vec![
        ("apiVersion", Value::s("batch/v1")),
        ("kind", Value::s("CronJob")),
        ("metadata", metadata_value(&name, namespace, None)),
        (
            "spec",
            Value::obj(vec![
                ("jobTemplate", job_template),
                ("schedule", Value::s(schedule)),
            ]),
        ),
        ("status", Value::obj(vec![])),
    ]);
    Ok(root.to_doc()?)
}

fn parse_ingress_backend(raw: &str) -> Result<Value, CmdError> {
    let spec = raw.trim();
    let (service, port_text) = spec.split_once(':').ok_or_else(|| {
        err_cold(
            CmdErrorKind::Usage,
            format!("invalid backend `{spec}`; expected service:port"),
        )
    })?;
    let service = service.trim();
    let port_text = port_text.trim();
    if service.is_empty() || port_text.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("invalid backend `{spec}`; expected service:port"),
        ));
    }
    let port = match port_text.parse::<i64>() {
        Ok(number) if (1..=65_535).contains(&number) => {
            Value::obj(vec![("number", Value::i(number))])
        }
        Ok(_) => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid backend port `{port_text}`; expected 1..65535"),
            ));
        }
        Err(_error) => Value::obj(vec![("name", Value::s(port_text))]),
    };
    Ok(Value::obj(vec![(
        "service",
        Value::obj(vec![("name", Value::s(service)), ("port", port)]),
    )]))
}

struct IngressRuleEntry {
    host: String,
    tls: Option<String>,
    path: String,
    path_type: &'static str,
    backend: Value,
}

fn parse_ingress_rule(raw: &str) -> Result<IngressRuleEntry, CmdError> {
    let mut parts = raw.split(',');
    let main = parts.next().unwrap_or("").trim();
    let mut tls = None;
    for option in parts {
        let option = option.trim();
        if option.is_empty() {
            continue;
        }
        if let Some(secret) = option.strip_prefix("tls=") {
            let secret = secret.trim();
            if !secret.is_empty() {
                tls = Some(secret.to_owned());
            }
            continue;
        }
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("unsupported ingress rule option `{option}`; expected tls=<secret>"),
        ));
    }
    let (left, backend_raw) = main.split_once('=').ok_or_else(|| {
        err_cold(
            CmdErrorKind::Usage,
            format!("invalid ingress rule `{raw}`; expected host/path=service:port"),
        )
    })?;
    let left = left.trim();
    let (host, path_raw) = match left.split_once('/') {
        Some((host, path)) => (host.trim(), path.trim()),
        None => (left, "/"),
    };
    let (path, path_type) = if path_raw == "*" {
        ("/".to_owned(), "Prefix")
    } else if let Some(stripped) = path_raw.strip_suffix('*') {
        let path = if stripped.is_empty() { "/" } else { stripped };
        (ensure_leading_slash(path), "Prefix")
    } else if let Some(stripped) = path_raw.strip_prefix('*') {
        let path = if stripped.is_empty() { "/" } else { stripped };
        (ensure_leading_slash(path), "Prefix")
    } else if path_raw.is_empty() {
        ("/".to_owned(), "Exact")
    } else {
        (ensure_leading_slash(path_raw), "Exact")
    };
    let backend = parse_ingress_backend(backend_raw)?;
    Ok(IngressRuleEntry {
        host: host.to_owned(),
        tls,
        path,
        path_type,
        backend,
    })
}

fn ensure_leading_slash(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

#[allow(clippy::too_many_lines)]
fn build_ingress_doc(
    name: &str,
    namespace: Option<&str>,
    class_name: Option<&str>,
    rules: &[String],
    default_backend: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "ingress")?;
    let mut parsed_rules: Vec<IngressRuleEntry> = Vec::new();
    for raw in rules {
        if raw.trim().is_empty() {
            continue;
        }
        parsed_rules.push(parse_ingress_rule(raw)?);
    }
    let mut hosts: Vec<(String, Vec<Value>)> = Vec::new();
    let mut tls_entries: Vec<(String, Vec<String>)> = Vec::new();
    for rule in &parsed_rules {
        let path_item = Value::obj(vec![
            ("backend", rule.backend.clone()),
            ("path", Value::s(rule.path.as_str())),
            ("pathType", Value::s(rule.path_type)),
        ]);
        if let Some((_, paths)) = hosts.iter_mut().find(|(host, _)| host == &rule.host) {
            paths.push(path_item);
        } else {
            hosts.push((rule.host.clone(), vec![path_item]));
        }
        if let Some(secret) = &rule.tls {
            if let Some((_, hosts)) = tls_entries
                .iter_mut()
                .find(|(existing, _)| existing == secret)
            {
                if !hosts.iter().any(|host| host == &rule.host) && !rule.host.is_empty() {
                    hosts.push(rule.host.clone());
                }
            } else {
                let mut tls_hosts = Vec::new();
                if !rule.host.is_empty() {
                    tls_hosts.push(rule.host.clone());
                }
                tls_entries.push((secret.clone(), tls_hosts));
            }
        }
    }
    let mut spec_pairs: Vec<(String, Value)> = Vec::new();
    if let Some(backend) = default_backend
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec_pairs.push(("defaultBackend".to_owned(), parse_ingress_backend(backend)?));
    }
    if let Some(class_name) = class_name.map(str::trim).filter(|value| !value.is_empty()) {
        spec_pairs.push(("ingressClassName".to_owned(), Value::s(class_name)));
    }
    if !hosts.is_empty() {
        let rules_value: Vec<Value> = hosts
            .into_iter()
            .map(|(host, paths)| {
                let mut pairs: Vec<(String, Value)> = Vec::new();
                if !host.is_empty() {
                    pairs.push(("host".to_owned(), Value::s(host)));
                }
                pairs.push((
                    "http".to_owned(),
                    Value::obj(vec![("paths", Value::arr(paths))]),
                ));
                Value::obj_s(pairs)
            })
            .collect();
        spec_pairs.push(("rules".to_owned(), Value::arr(rules_value)));
    }
    if !tls_entries.is_empty() {
        let tls_value: Vec<Value> = tls_entries
            .into_iter()
            .map(|(secret, hosts)| {
                let mut pairs: Vec<(String, Value)> = Vec::new();
                if !hosts.is_empty() {
                    pairs.push((
                        "hosts".to_owned(),
                        Value::arr(hosts.iter().map(|host| Value::s(host.as_str())).collect()),
                    ));
                }
                pairs.push(("secretName".to_owned(), Value::s(secret)));
                Value::obj_s(pairs)
            })
            .collect();
        spec_pairs.push(("tls".to_owned(), Value::arr(tls_value)));
    }
    let root = Value::obj(vec![
        ("apiVersion", Value::s("networking.k8s.io/v1")),
        ("kind", Value::s("Ingress")),
        ("metadata", metadata_value(&name, namespace, None)),
        ("spec", Value::obj_s(spec_pairs)),
        (
            "status",
            Value::obj(vec![("loadBalancer", Value::obj(vec![]))]),
        ),
    ]);
    Ok(root.to_doc()?)
}

fn split_rbac_resource_spec(spec: &str) -> (String, String, Option<String>) {
    let (resource_group, subresource) = match spec.split_once('/') {
        Some((resource, subresource)) => (resource, Some(subresource.to_owned())),
        None => (spec, None),
    };
    let parts: Vec<&str> = resource_group.split('.').collect();
    let (group, resource) = match parts.as_slice() {
        [resource] => (String::new(), (*resource).to_owned()),
        [resource, group] => ((*group).to_owned(), (*resource).to_owned()),
        [resource, _version, rest @ ..] => (rest.join("."), (*resource).to_owned()),
        [] => (String::new(), resource_group.to_owned()),
    };
    (group, resource, subresource)
}

fn split_resource_group(spec: &str) -> (String, String) {
    let (group, resource, subresource) = split_rbac_resource_spec(spec);
    let resource = match subresource.filter(|value| !value.is_empty()) {
        Some(subresource) => format!("{resource}/{subresource}"),
        None => resource,
    };
    (group, resource)
}

async fn validate_role_resources(
    ctx: &CommandContext,
    resources: &[String],
) -> Result<(), CmdError> {
    if ctx.mapper().list_resources().is_empty() {
        return Ok(());
    }
    for raw in flatten_csv(resources) {
        let (group, resource, _subresource) = split_rbac_resource_spec(&raw);
        if resource == "*" {
            continue;
        }
        if group.is_empty() {
            if ctx.mapper().resolve(&resource).is_err() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    format!("the server doesn't have a resource type \"{resource}\""),
                ));
            }
        } else {
            let token = format!("{resource}.{group}");
            if ctx.mapper().resolve(&token).is_err() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    format!(
                        "the server doesn't have a resource type \"{resource}\" in group \"{group}\""
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn parse_aggregation_rule_pairs(values: &[String]) -> Result<Vec<(String, String)>, CmdError> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for item in flatten_csv(values) {
        let Some((key, value)) = item.split_once('=') else {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("aggregation rule `{item}` must be in key=value form"),
            ));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("aggregation rule `{item}` has an empty key"),
            ));
        }
        if let Some((_, existing)) = pairs.iter_mut().find(|(name, _)| name == key) {
            existing.clear();
            existing.push_str(value);
        } else {
            pairs.push((key.to_owned(), value.to_owned()));
        }
    }
    Ok(pairs)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn build_role_doc(
    kind: &str,
    name: &str,
    namespace: Option<&str>,
    verbs: &[String],
    resources: &[String],
    resource_names: &[String],
    non_resource_urls: &[String],
    aggregation_rule: &[String],
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "role")?;
    let is_cluster = kind == "ClusterRole";
    let verbs = flatten_csv(verbs);
    let resources = flatten_csv(resources);
    let non_resource_urls = if is_cluster {
        flatten_csv(non_resource_urls)
    } else {
        Vec::new()
    };
    let aggregation_pairs = if is_cluster {
        parse_aggregation_rule_pairs(aggregation_rule)?
    } else {
        Vec::new()
    };
    let has_aggregation = !aggregation_pairs.is_empty();
    if !has_aggregation {
        if verbs.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "role requires at least one --verb",
            ));
        }
        if resources.is_empty() && non_resource_urls.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "role requires at least one --resource",
            ));
        }
    }
    let resource_names = flatten_csv(resource_names);
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for spec in &resources {
        let (group, resource) = split_resource_group(spec);
        if let Some((_, grouped_resources)) =
            grouped.iter_mut().find(|(existing, _)| existing == &group)
        {
            grouped_resources.push(resource);
        } else {
            grouped.push((group, vec![resource]));
        }
    }
    let mut rule_values = Vec::with_capacity(grouped.len().saturating_add(1));
    for (group, group_resources) in grouped {
        let mut pairs: Vec<(String, Value)> = vec![
            (
                "apiGroups".to_owned(),
                Value::arr(vec![Value::s(group.as_str())]),
            ),
            (
                "resources".to_owned(),
                Value::arr(
                    group_resources
                        .iter()
                        .map(|resource| Value::s(resource.as_str()))
                        .collect(),
                ),
            ),
        ];
        if !resource_names.is_empty() {
            pairs.push(("resourceNames".to_owned(), string_array(&resource_names)));
        }
        pairs.push(("verbs".to_owned(), string_array(&verbs)));
        rule_values.push(Value::obj_s(pairs));
    }
    if !non_resource_urls.is_empty() {
        rule_values.push(Value::obj(vec![
            ("nonResourceURLs", string_array(&non_resource_urls)),
            ("verbs", string_array(&verbs)),
        ]));
    }
    let mut root_pairs: Vec<(&str, Value)> = vec![
        ("apiVersion", Value::s("rbac.authorization.k8s.io/v1")),
        ("kind", Value::s(kind)),
        ("metadata", metadata_value(&name, namespace, None)),
    ];
    if has_aggregation {
        let match_labels = Value::obj_s(
            aggregation_pairs
                .into_iter()
                .map(|(key, value)| (key, Value::s(value)))
                .collect(),
        );
        let selector = Value::obj(vec![("matchLabels", match_labels)]);
        let aggregation = Value::obj(vec![("clusterRoleSelectors", Value::arr(vec![selector]))]);
        root_pairs.push(("aggregationRule", aggregation));
    }
    root_pairs.push(("rules", Value::arr(rule_values)));
    Ok(Value::obj(root_pairs).to_doc()?)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn build_binding_doc(
    kind: &str,
    name: &str,
    namespace: Option<&str>,
    role: Option<&str>,
    cluster_role: Option<&str>,
    service_accounts: &[String],
    users: &[String],
    groups: &[String],
    default_service_account_namespace: &str,
) -> Result<DynDoc, CmdError> {
    let name = require_nonempty(name, "rolebinding")?;
    let role = role.map(str::trim).filter(|value| !value.is_empty());
    let cluster_role = cluster_role
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let (role_ref_kind, role_ref_name) = if kind == "ClusterRoleBinding" {
        let selected = cluster_role.or(role).ok_or_else(|| {
            err_cold(
                CmdErrorKind::Usage,
                "clusterrolebinding requires a cluster role name",
            )
        })?;
        ("ClusterRole", selected)
    } else {
        match (role, cluster_role) {
            (Some(role), None) => ("Role", role),
            (None, Some(cluster_role)) => ("ClusterRole", cluster_role),
            (Some(_), Some(_)) => {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "rolebinding requires only one of --role or --clusterrole",
                ));
            }
            (None, None) => {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "rolebinding requires --role or --clusterrole",
                ));
            }
        }
    };
    let mut subjects = Vec::new();
    for user in flatten_csv(users) {
        subjects.push(Value::obj(vec![
            ("apiGroup", Value::s("rbac.authorization.k8s.io")),
            ("kind", Value::s("User")),
            ("name", Value::s(user)),
        ]));
    }
    for group in flatten_csv(groups) {
        subjects.push(Value::obj(vec![
            ("apiGroup", Value::s("rbac.authorization.k8s.io")),
            ("kind", Value::s("Group")),
            ("name", Value::s(group)),
        ]));
    }
    for account in flatten_csv(service_accounts) {
        let (subject_ns, subject_name) = match account.split_once(':') {
            Some((ns, name)) => (ns.trim(), name.trim()),
            None => (default_service_account_namespace, account.trim()),
        };
        if subject_name.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "service account subject name must not be empty",
            ));
        }
        let subject_ns = if subject_ns.is_empty() {
            default_service_account_namespace
        } else {
            subject_ns
        };
        subjects.push(Value::obj(vec![
            ("kind", Value::s("ServiceAccount")),
            ("name", Value::s(subject_name)),
            ("namespace", Value::s(subject_ns)),
        ]));
    }
    let role_ref = Value::obj(vec![
        ("apiGroup", Value::s("rbac.authorization.k8s.io")),
        ("kind", Value::s(role_ref_kind)),
        ("name", Value::s(role_ref_name)),
    ]);
    let mut root_pairs: Vec<(&str, Value)> = vec![
        ("apiVersion", Value::s("rbac.authorization.k8s.io/v1")),
        ("kind", Value::s(kind)),
        ("metadata", metadata_value(&name, namespace, None)),
        ("roleRef", role_ref),
    ];
    if !subjects.is_empty() {
        root_pairs.push(("subjects", Value::arr(subjects)));
    }
    Ok(Value::obj(root_pairs).to_doc()?)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_subcommand(
    ctx: &CommandContext,
    client: &KubeClient,
    subcommand: &CreateSubcommand,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let effective_namespace = ctx.effective_namespace(args.namespace.as_deref());
    let namespaced_doc_namespace = if args.dry_run == DryRunMode::Client {
        args.namespace
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    } else {
        Some(effective_namespace.clone())
    };
    match subcommand {
        CreateSubcommand::Deployment {
            name,
            image,
            replicas,
            port,
            command,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc =
                build_deployment_doc(name, namespace.as_deref(), image, *replicas, *port, command)?;
            let resource = ctx.resolve_resource("deployment").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::Service {
            service_type,
            name,
            tcp,
            cluster_ip,
            node_port,
            external_name,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_service_doc(
                service_type,
                name,
                namespace.as_deref(),
                tcp,
                cluster_ip.as_deref(),
                *node_port,
                external_name.as_deref(),
            )?;
            let resource = ctx.resolve_resource("service").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::Job {
            name,
            image,
            from,
            command,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let from = from
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let image = image
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let doc = match (from, image) {
                (Some(_), Some(_)) => {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "cannot specify both --from and --image for job",
                    ));
                }
                (Some(from), None) => {
                    if !command.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "cannot specify --from and command for job",
                        ));
                    }
                    build_job_from_cronjob_doc(ctx, client, name, namespace.as_deref(), from)
                        .await?
                }
                (None, Some(image)) => build_job_doc(name, namespace.as_deref(), image, command)?,
                (None, None) => {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "job requires --image or --from",
                    ));
                }
            };
            let resource = ctx.resolve_resource("job").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::CronJob {
            name,
            image,
            schedule,
            restart,
            command,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_cronjob_doc(
                name,
                namespace.as_deref(),
                image,
                schedule,
                restart.as_deref(),
                command,
            )?;
            let resource = ctx.resolve_resource("cronjob").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::ServiceAccount { name } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_service_account_doc(name, namespace.as_deref())?;
            let resource = ctx.resolve_resource("serviceaccount").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::Ingress {
            name,
            class_name,
            rules,
            default_backend,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_ingress_doc(
                name,
                namespace.as_deref(),
                class_name.as_deref(),
                rules,
                default_backend.as_deref(),
            )?;
            let resource = ctx.resolve_resource("ingress").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::Role {
            name,
            verbs,
            resources,
            resource_names,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            validate_role_resources(ctx, resources).await?;
            let doc = build_role_doc(
                "Role",
                name,
                namespace.as_deref(),
                verbs,
                resources,
                resource_names,
                &[],
                &[],
            )?;
            let resource = ctx.resolve_resource("role").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::ClusterRole {
            name,
            verbs,
            resources,
            resource_names,
            non_resource_urls,
            aggregation_rule,
        } => {
            validate_role_resources(ctx, resources).await?;
            let doc = build_role_doc(
                "ClusterRole",
                name,
                None,
                verbs,
                resources,
                resource_names,
                non_resource_urls,
                aggregation_rule,
            )?;
            let resource = ctx.resolve_resource("clusterrole").await?;
            create_doc(ctx, client, &resource, None, name.trim(), &doc, args, out).await
        }
        CreateSubcommand::Quota { name, hard, scopes } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_quota_doc(name, namespace.as_deref(), hard, scopes)?;
            let resource = ctx.resolve_resource("resourcequota").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::PriorityClass {
            name,
            value,
            global_default,
            description,
            preemption_policy,
        } => {
            let doc = build_priority_class_doc(
                name,
                *value,
                *global_default,
                description.as_deref(),
                preemption_policy.as_deref(),
            )?;
            let resource = ctx.resolve_resource("priorityclass").await?;
            create_doc(ctx, client, &resource, None, name.trim(), &doc, args, out).await
        }
        CreateSubcommand::PodDisruptionBudget {
            name,
            selector,
            min_available,
            max_unavailable,
        } => {
            let namespace = namespaced_doc_namespace.clone();
            let doc = build_pdb_doc(
                name,
                namespace.as_deref(),
                selector.as_deref(),
                min_available.as_deref(),
                max_unavailable.as_deref(),
            )?;
            let resource = ctx.resolve_resource("poddisruptionbudget").await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
        CreateSubcommand::RoleBinding {
            name,
            role,
            cluster_role,
            service_accounts,
            users,
            groups,
        }
        | CreateSubcommand::ClusterRoleBinding {
            name,
            role,
            cluster_role,
            service_accounts,
            users,
            groups,
        } => {
            let cluster = matches!(subcommand, CreateSubcommand::ClusterRoleBinding { .. });
            let namespace = if cluster {
                None
            } else {
                namespaced_doc_namespace.clone()
            };
            let kind = if cluster {
                "ClusterRoleBinding"
            } else {
                "RoleBinding"
            };
            let doc = build_binding_doc(
                kind,
                name,
                namespace.as_deref(),
                role.as_deref(),
                cluster_role.as_deref(),
                service_accounts,
                users,
                groups,
                &effective_namespace,
            )?;
            let token = if cluster {
                "clusterrolebinding"
            } else {
                "rolebinding"
            };
            let resource = ctx.resolve_resource(token).await?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name.trim(),
                &doc,
                args,
                out,
            )
            .await
        }
    }
}

fn first_image(images: &[String]) -> Option<String> {
    images
        .iter()
        .map(|image| image.trim())
        .find(|image| !image.is_empty())
        .map(str::to_owned)
}

fn service_subcommand(service_type: &str, name: &str, args: &CreateArgs) -> CreateSubcommand {
    CreateSubcommand::Service {
        service_type: service_type.to_owned(),
        name: name.to_owned(),
        tcp: args.tcp.clone(),
        cluster_ip: args.cluster_ip.clone(),
        node_port: args.node_port,
        external_name: args.external_name.clone(),
    }
}

fn build_subcommand_from_args(
    lowered: &str,
    name: &str,
    args: &CreateArgs,
) -> Result<Option<CreateSubcommand>, CmdError> {
    let subcommand = match lowered {
        "deployment" | "deployments" | "deploy" => CreateSubcommand::Deployment {
            name: name.to_owned(),
            image: args.image.clone(),
            replicas: args.replicas,
            port: args.port,
            command: args.command.clone(),
        },
        "service" => {
            let service_type = args
                .service_type
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("ClusterIP");
            service_subcommand(service_type, name, args)
        }
        "service-clusterip" | "serviceclusterip" | "clusterip" => {
            service_subcommand("ClusterIP", name, args)
        }
        "service-nodeport" | "servicenodeport" | "nodeport" => {
            service_subcommand("NodePort", name, args)
        }
        "service-loadbalancer" | "serviceloadbalancer" | "loadbalancer" | "service-lb" => {
            service_subcommand("LoadBalancer", name, args)
        }
        "service-externalname" | "serviceexternalname" | "externalname" => {
            service_subcommand("ExternalName", name, args)
        }
        "job" | "jobs" => {
            if args.image.len() > 1 {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "job accepts at most one --image",
                ));
            }
            CreateSubcommand::Job {
                name: name.to_owned(),
                image: first_image(&args.image),
                from: args.from.clone(),
                command: args.command.clone(),
            }
        }
        "cronjob" | "cronjobs" | "cj" => {
            if args.image.len() > 1 {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "cronjob accepts only one --image",
                ));
            }
            CreateSubcommand::CronJob {
                name: name.to_owned(),
                image: first_image(&args.image).unwrap_or_default(),
                schedule: args.schedule.clone().unwrap_or_default(),
                restart: args.restart.clone(),
                command: args.command.clone(),
            }
        }
        "serviceaccount" | "serviceaccounts" | "sa" => CreateSubcommand::ServiceAccount {
            name: name.to_owned(),
        },
        "ingress" | "ingresses" | "ing" => CreateSubcommand::Ingress {
            name: name.to_owned(),
            class_name: args.class_name.clone(),
            rules: args.rules.clone(),
            default_backend: args.default_backend.clone(),
        },
        "role" | "roles" => CreateSubcommand::Role {
            name: name.to_owned(),
            verbs: args.verbs.clone(),
            resources: args.resources.clone(),
            resource_names: args.resource_names.clone(),
        },
        "clusterrole" | "clusterroles" => CreateSubcommand::ClusterRole {
            name: name.to_owned(),
            verbs: args.verbs.clone(),
            resources: args.resources.clone(),
            resource_names: args.resource_names.clone(),
            non_resource_urls: args.non_resource_urls.clone(),
            aggregation_rule: args.aggregation_rule.clone(),
        },
        "rolebinding" | "rolebindings" => CreateSubcommand::RoleBinding {
            name: name.to_owned(),
            role: args.role.clone(),
            cluster_role: args.cluster_role.clone(),
            service_accounts: args.service_accounts.clone(),
            users: args.users.clone(),
            groups: args.groups.clone(),
        },
        "clusterrolebinding" | "clusterrolebindings" => CreateSubcommand::ClusterRoleBinding {
            name: name.to_owned(),
            role: args.role.clone(),
            cluster_role: args.cluster_role.clone(),
            service_accounts: args.service_accounts.clone(),
            users: args.users.clone(),
            groups: args.groups.clone(),
        },
        "quota" | "quotas" | "resourcequota" | "resourcequotas" => CreateSubcommand::Quota {
            name: name.to_owned(),
            hard: args.hard.clone(),
            scopes: args.scopes.clone(),
        },
        "priorityclass" | "priorityclasses" | "pc" => CreateSubcommand::PriorityClass {
            name: name.to_owned(),
            value: args.value,
            global_default: args.global_default,
            description: args.description.clone(),
            preemption_policy: args.preemption_policy.clone(),
        },
        "poddisruptionbudget" | "poddisruptionbudgets" | "pdb" => {
            CreateSubcommand::PodDisruptionBudget {
                name: name.to_owned(),
                selector: args.selector.clone(),
                min_available: args.min_available.clone(),
                max_unavailable: args.max_unavailable.clone(),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(subcommand))
}

fn validate_raw_path(path: &str) -> Result<(), CmdError> {
    if path.starts_with('/') {
        Ok(())
    } else {
        Err(err_cold(
            CmdErrorKind::Usage,
            format!("--raw path must start with `/`: `{path}`"),
        ))
    }
}

fn read_raw_input(
    filename: Option<&Path>,
    extra: &[PathBuf],
    command: &str,
) -> Result<Vec<u8>, CmdError> {
    let Some(path) = filename.or_else(|| extra.first().map(PathBuf::as_path)) else {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("{command} --raw requires -f/--filename"),
        ));
    };
    if path.as_os_str() == "-" {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to read stdin: {error}"))
        })?;
        return Ok(bytes);
    }
    fs::read(path).map_err(|error| {
        let kind = if error.kind() == std::io::ErrorKind::NotFound {
            CmdErrorKind::NotFound
        } else {
            CmdErrorKind::Io
        };
        err_cold(kind, format!("failed to read {}: {error}", path.display()))
    })
}

async fn run_raw_create(
    client: &KubeClient,
    path: &str,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    validate_raw_path(path)?;
    let body = read_raw_input(args.filename.as_deref(), &args.extra_filenames, "create")?;
    let response = client.post_raw(path, body).await?;
    if !response.body().is_empty() {
        out.write_all(response.body()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
    }
    Ok(())
}

async fn run_raw_replace(
    client: &KubeClient,
    path: &str,
    args: &ReplaceArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    validate_raw_path(path)?;
    let body = read_raw_input(args.filename.as_deref(), &args.extra_filenames, "replace")?;
    let response = client.put_raw(path, body).await?;
    if !response.body().is_empty() {
        out.write_all(response.body()).map_err(|error| {
            err_cold(CmdErrorKind::Io, format!("failed to write output: {error}"))
        })?;
    }
    Ok(())
}

async fn create_manifest_doc(
    ctx: &CommandContext,
    client: &KubeClient,
    doc: DynDoc,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if crate::manifest::doc_kind(&doc).is_none() {
        return Err(err_cold(
            CmdErrorKind::Decode,
            "error validating data: kind not set",
        ));
    }
    let resource = resolve_doc_resource_async(ctx, &doc).await?;
    let name = doc_name(&doc).unwrap_or("").to_owned();
    let namespace = namespace_for(
        &resource,
        args.namespace.as_deref(),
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
    desired = strip_metadata_fields(&desired, &["resourceVersion", "uid"])?;
    create_doc(
        ctx,
        client,
        &resource,
        namespace.as_deref(),
        &name,
        &desired,
        args,
        out,
    )
    .await
}

fn build_docker_registry_secret_doc(
    name: &str,
    namespace: Option<&str>,
    args: &CreateArgs,
) -> Result<DynDoc, CmdError> {
    let server = args
        .docker_server
        .as_deref()
        .unwrap_or("https://index.docker.io/v1/");
    let username = args.docker_username.as_deref().unwrap_or("");
    let password = args.docker_password.as_deref().unwrap_or("");
    let auth = encode_base64(format!("{username}:{password}").as_bytes());
    let mut auth_pairs: Vec<(String, Value)> = vec![
        ("username".to_owned(), Value::s(username)),
        ("password".to_owned(), Value::s(password)),
        ("auth".to_owned(), Value::s(auth)),
    ];
    if let Some(email) = args.docker_email.as_deref() {
        auth_pairs.push(("email".to_owned(), Value::s(email)));
    }
    let config = Value::obj(vec![(
        "auths",
        Value::obj_s(vec![(server.to_owned(), Value::obj_s(auth_pairs))]),
    )]);
    let config_doc = config.to_doc()?;
    let config_json = crate::manifest::doc_to_json_string(&config_doc)?;
    let mut data = BTreeMap::new();
    data.insert(
        ".dockerconfigjson".to_owned(),
        encode_base64(config_json.as_bytes()),
    );
    build_generated_doc(
        "v1",
        "Secret",
        name,
        namespace,
        Some(("type", "kubernetes.io/dockerconfigjson")),
        &data,
        &BTreeMap::new(),
    )
}

fn build_tls_secret_doc(
    name: &str,
    namespace: Option<&str>,
    args: &CreateArgs,
) -> Result<DynDoc, CmdError> {
    let (Some(cert), Some(key)) = (args.cert.as_deref(), args.key.as_deref()) else {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "create secret tls requires both --cert and --key",
        ));
    };
    let cert_bytes = read_bytes_file(cert)?;
    let key_bytes = read_bytes_file(key)?;
    let mut data = BTreeMap::new();
    data.insert("tls.crt".to_owned(), encode_base64(&cert_bytes));
    data.insert("tls.key".to_owned(), encode_base64(&key_bytes));
    build_generated_doc(
        "v1",
        "Secret",
        name,
        namespace,
        Some(("type", "kubernetes.io/tls")),
        &data,
        &BTreeMap::new(),
    )
}

fn resolve_create_editor() -> Result<Vec<String>, CmdError> {
    for name in ["KUBE_EDITOR", "EDITOR"] {
        if let Ok(value) = std::env::var(name) {
            let parts: Vec<String> = value.split_whitespace().map(str::to_owned).collect();
            if !parts.is_empty() {
                return Ok(parts);
            }
        }
    }
    Err(err_cold(
        CmdErrorKind::Usage,
        "no editor configured; set KUBE_EDITOR or EDITOR",
    ))
}

fn unique_create_edit_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "kctl-create-edit-{}-{nanos}.yaml",
        std::process::id()
    ))
}

#[allow(clippy::print_stderr)]
fn announce_edit_cancelled() {
    eprintln!("Edit cancelled, no changes made.");
}

fn edit_create_manifest_doc(doc: &DynDoc, editor: &[String]) -> Result<Option<DynDoc>, CmdError> {
    let Some(program) = editor.first() else {
        return Err(err_cold(CmdErrorKind::Usage, "editor command is empty"));
    };
    let original_json = crate::manifest::doc_to_json_string(doc)?;
    let path = unique_create_edit_path();
    let yaml = crate::manifest::doc_to_yaml_string(doc)?;
    fs::write(&path, yaml).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to write temporary edit file: {error}"),
        )
    })?;
    let status = Command::new(program)
        .args(editor.iter().skip(1))
        .arg(&path)
        .status()
        .map_err(|error| {
            drop(fs::remove_file(&path));
            err_cold(
                CmdErrorKind::Usage,
                format!("failed to run editor `{program}`: {error}"),
            )
        })?;
    if !status.success() {
        drop(fs::remove_file(&path));
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("editor `{program}` exited with status {status}"),
        ));
    }
    let raw = fs::read_to_string(&path).map_err(|error| {
        drop(fs::remove_file(&path));
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read temporary edit file: {error}"),
        )
    })?;
    drop(fs::remove_file(&path));
    let normalized = raw.replace("\r\n", "\n");
    let docs = parse_docs_text(&normalized)?;
    let edited = docs.into_iter().next().ok_or_else(|| {
        err_cold(
            CmdErrorKind::Decode,
            "edited manifest contains no documents",
        )
    })?;
    if crate::manifest::doc_to_json_string(&edited)? == original_json {
        announce_edit_cancelled();
        return Ok(None);
    }
    Ok(Some(edited))
}

/// Executes `create` from manifests or a built-in generator.
///
/// # Errors
/// Returns a command error for argument, manifest, generator, API, or I/O failures.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub async fn run_create(
    ctx: &CommandContext,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if args.raw.is_some() && args.edit {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "raw and --edit are mutually exclusive",
        ));
    }
    let client = ctx.require_client()?;
    if let Some(raw) = args.raw.as_deref() {
        return Box::pin(run_raw_create(client, raw, args, out)).await;
    }
    if let Some(subcommand) = &args.subcommand {
        return Box::pin(run_subcommand(ctx, client, subcommand, args, out)).await;
    }
    if args.filename.is_some() || !args.extra_filenames.is_empty() || args.kustomize.is_some() {
        let docs = collect_all_source_docs_async(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            args.kustomize.as_deref(),
            args.load_restrictor.as_deref(),
        )
        .await?;
        let requirements = match args.selector.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(parse_label_selector(raw)?),
            _ => None,
        };
        let editor = if args.edit {
            Some(resolve_create_editor()?)
        } else {
            None
        };
        let mut errors: Vec<CmdError> = Vec::new();
        for doc in docs {
            if let Some(requirements) = requirements.as_ref() {
                if !manifest_matches_selector(&doc, requirements) {
                    continue;
                }
            }
            let doc = match &editor {
                Some(parts) => match edit_create_manifest_doc(&doc, parts) {
                    Ok(Some(edited)) => edited,
                    Ok(None) => continue,
                    Err(error) => {
                        errors.push(error);
                        continue;
                    }
                },
                None => doc,
            };
            if let Err(error) = create_manifest_doc(ctx, client, doc, args, out).await {
                errors.push(error);
            }
        }
        if let Some(error) = CmdError::aggregate(errors) {
            return Err(error);
        }
        return Ok(());
    }
    let generator = args
        .generator
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            err_cold(
                CmdErrorKind::Usage,
                "create requires -f/--filename or a generator resource (namespace, configmap, secret, deployment, service, job, cronjob, serviceaccount, ingress, role, clusterrole, rolebinding, clusterrolebinding, resourcequota, priorityclass, poddisruptionbudget)",
            )
        })?;
    let name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| err_cold(CmdErrorKind::Usage, "generator requires a name"))?;
    let lowered = generator.to_ascii_lowercase();
    if let Some(subcommand) = build_subcommand_from_args(&lowered, name, args)? {
        return Box::pin(run_subcommand(ctx, client, &subcommand, args, out)).await;
    }
    match lowered.as_str() {
        "namespace" | "namespaces" | "ns" => {
            let resource = ctx.resolve_resource("namespace").await?;
            let doc = build_generated_doc(
                "v1",
                "Namespace",
                name,
                None,
                None,
                &BTreeMap::new(),
                &BTreeMap::new(),
            )?;
            create_doc(ctx, client, &resource, None, name, &doc, args, out).await
        }
        "configmap" | "configmaps" | "cm" => {
            let resource = ctx.resolve_resource("configmap").await?;
            let namespace = if args.dry_run == DryRunMode::Client {
                args.namespace
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            } else {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            };
            let mut data = BTreeMap::new();
            let mut binary_data = BTreeMap::new();
            for literal in &args.literals {
                let (key, value) = parse_literal(literal)?;
                data.insert(key, value);
            }
            for spec in &args.from_files {
                add_configmap_from_file(&mut data, &mut binary_data, spec)?;
            }
            for env_path in &args.from_env_files {
                let content = read_text_file(Path::new(env_path))?;
                for (key, value) in parse_env_file(&content)? {
                    data.insert(key, value);
                }
            }
            let doc = build_generated_doc(
                "v1",
                "ConfigMap",
                name,
                namespace.as_deref(),
                None,
                &data,
                &binary_data,
            )?;
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name,
                &doc,
                args,
                out,
            )
            .await
        }
        "secret" => {
            let resource = ctx.resolve_resource("secret").await?;
            let namespace = if args.dry_run == DryRunMode::Client {
                args.namespace
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            } else {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            };
            let subtype_raw = args
                .secret_subtype
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("generic");
            let doc = match subtype_raw.to_ascii_lowercase().as_str() {
                "generic" => {
                    let mut data = BTreeMap::new();
                    for literal in &args.literals {
                        let (key, value) = parse_literal(literal)?;
                        data.insert(key, encode_base64(value.as_bytes()));
                    }
                    for spec in &args.from_files {
                        let (key, path) = parse_file_spec(spec)?;
                        let bytes = read_bytes_file(&path)?;
                        data.insert(key, encode_base64(&bytes));
                    }
                    for env_path in &args.from_env_files {
                        let content = read_text_file(Path::new(env_path))?;
                        for (key, value) in parse_env_file(&content)? {
                            data.insert(key, encode_base64(value.as_bytes()));
                        }
                    }
                    let secret_type = args
                        .secret_type
                        .clone()
                        .unwrap_or_else(|| "Opaque".to_owned());
                    build_generated_doc(
                        "v1",
                        "Secret",
                        name,
                        namespace.as_deref(),
                        Some(("type", secret_type.as_str())),
                        &data,
                        &BTreeMap::new(),
                    )?
                }
                "docker-registry" => {
                    build_docker_registry_secret_doc(name, namespace.as_deref(), args)?
                }
                "tls" => build_tls_secret_doc(name, namespace.as_deref(), args)?,
                _ => {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        format!(
                            "unsupported secret subtype `{subtype_raw}`; expected generic, docker-registry, or tls"
                        ),
                    ));
                }
            };
            create_doc(
                ctx,
                client,
                &resource,
                namespace.as_deref(),
                name,
                &doc,
                args,
                out,
            )
            .await
        }
        other => Err(err_cold(
            CmdErrorKind::Usage,
            format!("unsupported create generator `{other}`"),
        )),
    }
}

/// Executes `replace` using `PUT` updates or `--force` delete-and-recreate.
///
/// # Errors
/// Returns a command error for argument, manifest, API, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_replace(
    ctx: &CommandContext,
    args: &ReplaceArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if let Some(raw) = args.raw.as_deref() {
        return run_raw_replace(client, raw, args, out).await;
    }
    if args.grace_period.is_some() && !args.force {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--grace-period must have --force specified",
        ));
    }
    if args.timeout.is_some() && !args.force {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "--timeout must have --force specified",
        ));
    }
    let output_format = match args.output.as_deref() {
        Some(raw) => Some(OutputFormat::parse(raw)?),
        None => None,
    };
    let field_validation = normalize_field_validation(args.field_validation.as_deref())?;
    let propagation_policy = parse_cascade(args.cascade.as_deref())?;
    let docs = collect_all_source_docs_async(
        args.filename.as_deref(),
        &args.extra_filenames,
        args.filename_recursive,
        None,
        None,
    )
    .await?;
    let suffix = args.dry_run.status_suffix();
    let mut errors: Vec<CmdError> = Vec::new();
    for doc in docs {
        if doc_kind(&doc).map(str::trim).is_none_or(str::is_empty) {
            errors.push(err_cold(
                CmdErrorKind::Plain,
                "error validating data: kind not set",
            ));
            continue;
        }
        if let Err(error) = replace_manifest_doc(
            ctx,
            client,
            doc,
            args,
            field_validation.as_deref(),
            propagation_policy.as_deref(),
            output_format.as_ref(),
            suffix,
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn replace_manifest_doc(
    ctx: &CommandContext,
    client: &KubeClient,
    doc: DynDoc,
    args: &ReplaceArgs,
    field_validation: Option<&str>,
    propagation_policy: Option<&str>,
    output_format: Option<&OutputFormat>,
    suffix: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let resource = resolve_doc_resource_async(ctx, &doc).await?;
    let name = require_doc_name(&doc)?;
    let namespace = namespace_for(
        &resource,
        args.namespace.as_deref(),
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
    if args.record {
        desired = set_annotation(
            &desired,
            CHANGE_CAUSE_ANNOTATION,
            args.record_command.as_deref().unwrap_or("kubectl"),
        )?;
    }
    let mut rendered_doc: Option<DynDoc> = None;
    if args.force {
        if args.dry_run != DryRunMode::Client {
            let delete_options = DeleteOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                grace_period_seconds: args.grace_period,
                propagation_policy: propagation_policy.map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                ..DeleteOptions::default()
            };
            match client
                .delete(
                    &resource.gvr(),
                    namespace.as_deref(),
                    &name,
                    &delete_options,
                )
                .await
            {
                Ok(_response) => {}
                Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => {}
                Err(error) => return Err(CmdError::from(error)),
            }
            let cleaned = strip_metadata_fields(
                &desired,
                &[
                    "resourceVersion",
                    "uid",
                    "creationTimestamp",
                    "generation",
                    "managedFields",
                    "selfLink",
                ],
            )?;
            let cleaned = crate::manifest::remove_root_field(&cleaned, "status")?;
            let body = body_with_optional_save_config(&cleaned, args.save_config)?;
            let create_options = CreateOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                field_manager: Some("kubectl-replace".to_owned()),
                field_validation: field_validation.map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            };
            let response = client
                .create(
                    &resource.gvr(),
                    namespace.as_deref(),
                    &body,
                    &create_options,
                )
                .await?;
            if output_format.is_some() {
                rendered_doc = Some(response.json_doc()?);
            }
        } else if output_format.is_some() {
            rendered_doc = Some(copy_doc(&desired));
        }
    } else if args.dry_run != DryRunMode::Client {
        let get_options = GetOptions {
            subresource: args.subresource.clone(),
            accept: Some(MIME_JSON.to_owned()),
            ..GetOptions::default()
        };
        let response = client
            .get(&resource.gvr(), namespace.as_deref(), &name, &get_options)
            .await?;
        let live = response.json_doc()?;
        let desired = match crate::manifest::doc_resource_version(&live) {
            Some(version) if crate::manifest::doc_resource_version(&desired).is_none() => {
                set_metadata_string(&desired, "resourceVersion", version)?
            }
            _ => copy_doc(&desired),
        };
        let body = body_with_optional_save_config(&desired, args.save_config)?;
        let update_options = UpdateOptions {
            subresource: args.subresource.clone(),
            dry_run: args.dry_run.api_value().map(str::to_owned),
            field_manager: Some("kubectl-replace".to_owned()),
            field_validation: field_validation.map(str::to_owned),
            accept: Some(MIME_JSON.to_owned()),
            ..UpdateOptions::default()
        };
        let response = client
            .update(
                &resource.gvr(),
                namespace.as_deref(),
                &name,
                &body,
                &update_options,
            )
            .await?;
        if output_format.is_some() {
            rendered_doc = Some(response.json_doc()?);
        }
    } else if output_format.is_some() {
        rendered_doc = Some(copy_doc(&desired));
    }
    if args.dry_run != DryRunMode::Client && is_crd_resource(&resource) {
        ctx.invalidate_discovery_cache();
    }
    if let Some(format) = output_format.cloned() {
        let rendered = match rendered_doc {
            Some(doc) => doc,
            None => copy_doc(&desired),
        };
        let options = OutputOptions {
            format,
            ..OutputOptions::default()
        };
        render_output(
            &[rendered],
            None,
            &qualified_singular_name(&resource),
            false,
            &options,
            out,
        )?;
    } else {
        let line = format!("{}/{name} replaced{suffix}", singular_name(&resource));
        write_status_line(out, &line)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::edit_create_manifest_doc;
    use crate::manifest::parse_docs_text;

    #[test]
    fn edit_create_manifest_doc_cancels_when_editor_makes_no_changes() {
        let docs = parse_docs_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-unchanged\n  namespace: default\ndata:\n  A: B\n",
        )
        .expect("parse manifest");
        let doc = docs.first().expect("manifest document");
        let edited = edit_create_manifest_doc(doc, &["cat".to_owned()]).expect("run editor");
        assert!(edited.is_none(), "unchanged edit must cancel creation");
    }
}
