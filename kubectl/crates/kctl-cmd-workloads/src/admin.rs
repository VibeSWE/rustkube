//! Admin commands: `auth can-i`, `auth whoami`, `auth reconcile`, `certificate`, and
//! `cluster-info`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use kctl_client::{CreateOptions, Gvr, ListOptions, UpdateOptions};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::{
    DryRunMode, collect_all_source_docs, collect_source_docs, require_doc_name, set_metadata_string,
};
use kctl_dyndoc::ScratchBuf;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, array_nodes, doc_json_bytes, doc_kind, doc_namespace, field, get_json, j_doc, node_j,
    path_bool, path_str, render_doc_output, usage_error, write_line, write_table, write_text,
};

/// Arguments for `auth can-i`.
#[derive(Clone, Debug, Default)]
pub struct AuthCanIArgs {
    /// Verb to check (for example `get`, `list`, `delete`).
    pub verb: String,
    /// Resource token optionally followed by `/name`.
    pub resource: String,
    /// Explicit namespace for namespaced resources.
    pub namespace: Option<String>,
    /// Optional impersonated user (`--as`).
    pub as_user: Option<String>,
    /// When `true`, list all rules via `SelfSubjectRulesReview` instead of one access check.
    pub list: bool,
}

/// Arguments for `auth whoami`.
#[derive(Clone, Debug, Default)]
pub struct AuthWhoamiArgs {
    /// Optional impersonated user hint.
    pub as_user: Option<String>,
    /// Optional output format (`json` or `yaml`).
    pub output: Option<String>,
}

/// Arguments for `auth reconcile`.
#[derive(Clone, Debug, Default)]
pub struct AuthReconcileArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Kustomize directory to build and reconcile (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Explicit namespace override for namespaced RBAC objects.
    pub namespace: Option<String>,
    /// Replace Role/ClusterRole rules with the desired rules instead of unioning.
    pub remove_extra_permissions: bool,
    /// Replace binding subjects with the desired subjects instead of unioning.
    pub remove_extra_subjects: bool,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional output format applied to reconciled RBAC documents.
    pub output: Option<String>,
}

/// Decision applied by `certificate approve|deny`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CertificateDecision {
    /// Approve the CertificateSigningRequest.
    Approve,
    /// Deny the CertificateSigningRequest.
    Deny,
}

/// Arguments for `certificate approve|deny`.
#[derive(Clone, Debug, Default)]
pub struct CertificateArgs {
    /// Approval or denial decision.
    pub decision: Option<CertificateDecision>,
    /// Target CertificateSigningRequest name.
    pub csr_name: String,
    /// Optional approval/denial reason.
    pub reason: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Optional manifest file (`-f`/`--filename`) containing CertificateSigningRequests.
    pub filename: Option<PathBuf>,
    /// Additional manifest files containing CertificateSigningRequests.
    pub extra_filenames: Vec<PathBuf>,
    /// Recurse into directories supplied via filenames.
    pub filename_recursive: bool,
}

/// Executes `auth can-i` and writes `yes`/`no` (or a rules table for `--list`).
///
/// A denied access check writes `no` and returns an error whose exit code is `1`.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures. Denied checks return
/// an error with exit code `1`.
pub async fn run_auth_can_i(
    ctx: &CommandContext,
    args: &AuthCanIArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.verb.trim().is_empty() || args.resource.trim().is_empty() {
        return Err(crate::util::usage_error(
            "auth can-i requires a verb and a resource",
        ));
    }
    let resource_text = args.resource.trim();
    let (resource_token, target_name) = match resource_text.split_once('/') {
        Some((resource, name)) if !resource.is_empty() && !name.is_empty() => {
            (resource, Some(name.to_owned()))
        }
        _ => (resource_text, None),
    };
    if args.list {
        return auth_list(ctx, args, out).await;
    }
    let (group, resource, namespace) = resolve_auth_resource(ctx, resource_token, args).await?;
    let attributes = {
        let mut pairs = vec![
            ("resource", J::s(resource.as_str())),
            ("verb", J::s(args.verb.trim())),
        ];
        if !group.is_empty() {
            pairs.push(("group", J::s(group.as_str())));
        }
        if let Some(name) = target_name.as_deref() {
            pairs.push(("name", J::s(name)));
        }
        if let Some(ns) = namespace.as_deref() {
            pairs.push(("namespace", J::s(ns)));
        }
        J::obj(pairs)
    };
    let (gvr, body) = if let Some(user) = args.as_user.as_deref().filter(|v| !v.is_empty()) {
        let request = J::obj(vec![
            ("apiVersion", J::s("authorization.k8s.io/v1")),
            ("kind", J::s("SubjectAccessReview")),
            (
                "spec",
                J::obj(vec![
                    ("user", J::s(user)),
                    ("resourceAttributes", attributes),
                ]),
            ),
        ]);
        (
            Gvr::new("authorization.k8s.io", "v1", "subjectaccessreviews"),
            doc_json_bytes(&j_doc(&request)?)?,
        )
    } else {
        let request = J::obj(vec![
            ("apiVersion", J::s("authorization.k8s.io/v1")),
            ("kind", J::s("SelfSubjectAccessReview")),
            ("spec", J::obj(vec![("resourceAttributes", attributes)])),
        ]);
        (
            Gvr::new("authorization.k8s.io", "v1", "selfsubjectaccessreviews"),
            doc_json_bytes(&j_doc(&request)?)?,
        )
    };
    let response = client
        .create(
            &gvr,
            None,
            &body,
            &CreateOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            },
        )
        .await?;
    let doc = response.json_doc()?;
    let allowed = path_bool(&doc, &["status", "allowed"]).unwrap_or(false);
    if allowed {
        write_line(out, "yes")
    } else {
        write_line(out, "no")?;
        Err(crate::util::usage_error("access denied").with_exit_code(1))
    }
}

async fn resolve_auth_resource(
    ctx: &CommandContext,
    resource_token: &str,
    args: &AuthCanIArgs,
) -> Result<(String, String, Option<String>), CmdError> {
    match ctx.resolve_resource(resource_token).await {
        Ok(resource) => {
            let namespace = if resource.is_namespaced() {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            } else {
                None
            };
            Ok((resource.group, resource.resource, namespace))
        }
        Err(_) => Ok((String::new(), resource_token.to_owned(), None)),
    }
}

async fn auth_list(
    ctx: &CommandContext,
    args: &AuthCanIArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let namespace = ctx.effective_namespace(args.namespace.as_deref());
    let request = J::obj(vec![
        ("apiVersion", J::s("authorization.k8s.io/v1")),
        ("kind", J::s("SelfSubjectRulesReview")),
        (
            "spec",
            J::obj(vec![("namespace", J::s(namespace.as_str()))]),
        ),
    ]);
    let body = doc_json_bytes(&j_doc(&request)?)?;
    let response = client
        .create(
            &Gvr::new("authorization.k8s.io", "v1", "selfsubjectrulesreviews"),
            None,
            &body,
            &CreateOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            },
        )
        .await?;
    let doc = response.json_doc()?;
    let rules_id = crate::util::path_node(&doc, &["status", "resourceRules"]);
    let mut rows = Vec::new();
    if let Some(rules) = rules_id {
        for rule in array_nodes(&doc, rules) {
            let resources = field(&doc, rule, "resources")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            let resource_names = field(&doc, rule, "resourceNames")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            let verbs = field(&doc, rule, "verbs")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            let api_groups = field(&doc, rule, "apiGroups")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            rows.push(vec![
                resources,
                String::new(),
                resource_names,
                verbs,
                api_groups,
            ]);
        }
    }
    let non_resource_id = crate::util::path_node(&doc, &["status", "nonResourceRules"]);
    if let Some(rules) = non_resource_id {
        for rule in array_nodes(&doc, rules) {
            let urls = field(&doc, rule, "nonResourceURLs")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            let verbs = field(&doc, rule, "verbs")
                .map(|id| crate::util::compact_value(&doc, id))
                .unwrap_or_default();
            rows.push(vec![
                String::new(),
                urls,
                String::new(),
                verbs,
                String::new(),
            ]);
        }
    }
    write_table(
        out,
        &[
            "Resources",
            "Non-Resource URLs",
            "Resource Names",
            "Verbs",
            "API Groups",
        ],
        &rows,
        0,
    )
}

fn canonical_j(value: &J) -> Result<String, CmdError> {
    let doc = j_doc(value)?;
    let mut buffer = ScratchBuf::new();
    kctl_dyndoc::encode_json(&doc, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

fn field_j<'a>(value: &'a J, key: &str) -> Option<&'a J> {
    match value {
        J::Object(pairs) => pairs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, item)| item),
        _ => None,
    }
}

fn array_field(value: &J, key: &str) -> Vec<J> {
    match field_j(value, key) {
        Some(J::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn set_field(value: &mut J, key: &str, replacement: J) {
    if let J::Object(pairs) = value {
        if let Some(slot) = pairs.iter_mut().find(|(name, _)| name == key) {
            slot.1 = replacement;
        } else {
            pairs.push((key.to_owned(), replacement));
        }
    }
}

fn union_j(existing: Vec<J>, desired: Vec<J>) -> Result<Vec<J>, CmdError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in existing.into_iter().chain(desired) {
        let key = canonical_j(&item)?;
        if seen.insert(key) {
            out.push(item);
        }
    }
    Ok(out)
}

fn arrays_equal(left: &[J], right: &[J]) -> Result<bool, CmdError> {
    Ok(canonical_j(&J::arr(left.to_vec()))? == canonical_j(&J::arr(right.to_vec()))?)
}

fn rbac_resource_for_kind(kind: &str) -> Option<(&'static str, bool)> {
    match kind {
        "Role" => Some(("roles", true)),
        "ClusterRole" => Some(("clusterroles", false)),
        "RoleBinding" => Some(("rolebindings", true)),
        "ClusterRoleBinding" => Some(("clusterrolebindings", false)),
        _ => None,
    }
}

/// Executes `auth reconcile`, creating missing RBAC objects and unioning or replacing
/// rules and subjects on existing ones.
///
/// Non-RBAC documents are skipped when the input contains at least one RBAC object.
///
/// # Errors
/// Returns a command error for argument, manifest, API, conflict, decode, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_auth_reconcile(
    ctx: &CommandContext,
    args: &AuthReconcileArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let docs = collect_source_docs(
        args.filename.as_deref(),
        args.filename_recursive,
        args.kustomize.as_deref(),
        None,
    )?;
    let has_rbac = docs
        .iter()
        .any(|doc| doc_kind(doc).is_some_and(|kind| rbac_resource_for_kind(kind).is_some()));
    if !has_rbac {
        if let Some(doc) = docs.first() {
            let kind = doc_kind(doc).ok_or_else(|| usage_error("RBAC manifest is missing kind"))?;
            return Err(usage_error(format!(
                "auth reconcile only supports Role, ClusterRole, RoleBinding, and ClusterRoleBinding; got kind {kind}"
            )));
        }
        return Ok(());
    }
    let suffix = args.dry_run.status_suffix();
    for doc in docs {
        let Some(kind) = doc_kind(&doc)
            .filter(|kind| rbac_resource_for_kind(kind).is_some())
            .map(str::to_owned)
        else {
            continue;
        };
        let Some((plural, namespaced)) = rbac_resource_for_kind(&kind) else {
            continue;
        };
        let api_version = path_str(&doc, &["apiVersion"]).unwrap_or("");
        if !api_version.is_empty() && api_version != "rbac.authorization.k8s.io/v1" {
            return Err(usage_error(format!(
                "auth reconcile requires apiVersion rbac.authorization.k8s.io/v1; got {api_version}"
            )));
        }
        let name = require_doc_name(&doc)?;
        let namespace = if namespaced {
            Some(
                args.namespace
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .or_else(|| doc_namespace(&doc).map(str::to_owned))
                    .unwrap_or_else(|| ctx.default_namespace().to_owned()),
            )
        } else {
            None
        };
        let mut desired = doc;
        if let Some(ns) = namespace.as_deref() {
            if doc_namespace(&desired) != Some(ns) {
                desired = set_metadata_string(&desired, "namespace", ns)?;
            }
        }
        let gvr = Gvr::new("rbac.authorization.k8s.io", "v1", plural);
        let existing = match get_json(client, &gvr, namespace.as_deref(), &name).await {
            Ok(live) => Some(live),
            Err(error) if error.kind() == kctl_cmd_core::CmdErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let result_doc = if let Some(live) = existing {
            let desired_root = node_j(&desired, desired.root());
            let live_root = node_j(&live, live.root());
            let mut updated = live_root.clone();
            let mut changed = false;
            match kind.as_str() {
                "Role" | "ClusterRole" => {
                    let existing_rules = array_field(&live_root, "rules");
                    let desired_rules = array_field(&desired_root, "rules");
                    let rules = if args.remove_extra_permissions {
                        desired_rules
                    } else {
                        union_j(existing_rules.clone(), desired_rules)?
                    };
                    if !arrays_equal(&existing_rules, &rules)? {
                        set_field(&mut updated, "rules", J::arr(rules));
                        changed = true;
                    }
                }
                "RoleBinding" | "ClusterRoleBinding" => {
                    let live_ref = field_j(&live_root, "roleRef");
                    let desired_ref = field_j(&desired_root, "roleRef");
                    let live_key = match live_ref {
                        Some(value) => Some(canonical_j(value)?),
                        None => None,
                    };
                    let desired_key = match desired_ref {
                        Some(value) => Some(canonical_j(value)?),
                        None => None,
                    };
                    if live_key != desired_key {
                        return Err(usage_error(format!(
                            "roleRef is immutable and cannot be changed for {kind}/{name}"
                        )));
                    }
                    let existing_subjects = array_field(&live_root, "subjects");
                    let desired_subjects = array_field(&desired_root, "subjects");
                    let subjects = if args.remove_extra_subjects {
                        desired_subjects
                    } else {
                        union_j(existing_subjects.clone(), desired_subjects)?
                    };
                    if !arrays_equal(&existing_subjects, &subjects)? {
                        set_field(&mut updated, "subjects", J::arr(subjects));
                        changed = true;
                    }
                }
                _ => {}
            }
            let updated_doc = j_doc(&updated)?;
            if changed && args.dry_run != DryRunMode::Client {
                let body = doc_json_bytes(&updated_doc)?;
                let options = UpdateOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..UpdateOptions::default()
                };
                let response = client
                    .update(&gvr, namespace.as_deref(), &name, &body, &options)
                    .await?;
                if response.body().is_empty() {
                    updated_doc
                } else {
                    response.json_doc()?
                }
            } else if changed {
                updated_doc
            } else {
                live
            }
        } else if args.dry_run != DryRunMode::Client {
            let body = doc_json_bytes(&desired)?;
            let options = CreateOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            };
            let response = client
                .create(&gvr, namespace.as_deref(), &body, &options)
                .await?;
            if response.body().is_empty() {
                desired
            } else {
                response.json_doc()?
            }
        } else {
            desired
        };
        let render_resource = format!("{}.rbac.authorization.k8s.io", kind.to_ascii_lowercase());
        if !render_doc_output(&render_resource, &result_doc, args.output.as_deref(), out)? {
            write_line(out, &format!("{render_resource}/{name} reconciled{suffix}"))?;
        }
    }
    Ok(())
}

/// Executes `auth whoami` via `authentication.k8s.io/v1` `SelfSubjectReview`.
///
/// # Errors
/// Returns a command error for API, decode, or output failures.
pub async fn run_auth_whoami(
    ctx: &CommandContext,
    args: &AuthWhoamiArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let request = J::obj(vec![
        ("apiVersion", J::s("authentication.k8s.io/v1")),
        ("kind", J::s("SelfSubjectReview")),
        ("spec", J::obj(vec![])),
    ]);
    let body = doc_json_bytes(&j_doc(&request)?)?;
    let response = client
        .create(
            &Gvr::new("authentication.k8s.io", "v1", "selfsubjectreviews"),
            None,
            &body,
            &CreateOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            },
        )
        .await?;
    let doc = response.json_doc()?;
    if let Some(format) = args
        .output
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return match format {
            "json" => {
                let mut buffer = ScratchBuf::new();
                kctl_dyndoc::encode_json_pretty(&doc, &mut buffer)?;
                buffer.push_byte(b'\n');
                write_text(out, buffer.as_str())
            }
            "yaml" | "yml" => {
                let mut text = crate::util::doc_yaml(&doc)?;
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                write_text(out, &text)
            }
            other => Err(usage_error(format!(
                "unsupported output format `{other}` for auth whoami; expected json or yaml"
            ))),
        };
    }
    let user_info = crate::util::path_node(&doc, &["status", "userInfo"]);
    let mut lines = Vec::new();
    if let Some(info) = user_info {
        let username = field(&doc, info, "username")
            .map(|id| crate::util::compact_value(&doc, id))
            .unwrap_or_default();
        let uid = field(&doc, info, "uid")
            .map(|id| crate::util::compact_value(&doc, id))
            .unwrap_or_default();
        let groups = field(&doc, info, "groups")
            .map(|id| crate::util::compact_value(&doc, id))
            .unwrap_or_default();
        lines.push(format!("Username: {username}"));
        if !uid.is_empty() {
            lines.push(format!("UID: {uid}"));
        }
        if !groups.is_empty() {
            lines.push(format!("Groups: {groups}"));
        }
    }
    if lines.is_empty() {
        lines.push("Username:".to_owned());
    }
    let mut text = lines.join("\n");
    text.push('\n');
    write_text(out, &text)
}

/// Executes `certificate approve|deny` by updating CSR status conditions.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures.
pub async fn run_certificate(
    ctx: &CommandContext,
    args: &CertificateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let decision = args.decision.unwrap_or(CertificateDecision::Approve);
    let has_sources = args.filename.is_some() || !args.extra_filenames.is_empty();
    let names: Vec<String> = if has_sources {
        let docs = collect_all_source_docs(
            args.filename.as_deref(),
            &args.extra_filenames,
            args.filename_recursive,
            None,
            None,
        )?;
        docs.iter()
            .map(require_doc_name)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        if args.csr_name.trim().is_empty() {
            return Err(crate::util::usage_error(
                "certificate requires a CertificateSigningRequest name",
            ));
        }
        vec![args.csr_name.clone()]
    };
    let gvr = Gvr::new("certificates.k8s.io", "v1", "certificatesigningrequests");
    let (condition_type, default_reason) = match decision {
        CertificateDecision::Approve => ("Approved", "KubectlApprove"),
        CertificateDecision::Deny => ("Denied", "KubectlDeny"),
    };
    let reason = args
        .reason
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(default_reason);
    let verb = match decision {
        CertificateDecision::Approve => "approved",
        CertificateDecision::Deny => "denied",
    };
    for csr_name in &names {
        let live = get_json(client, &gvr, None, csr_name).await?;
        let mut conditions: Vec<J> = live
            .get_field(live.root(), "status")
            .and_then(|status| live.get_field(status, "conditions"))
            .map(|conditions| {
                array_nodes(&live, conditions)
                    .into_iter()
                    .map(|node| node_j(&live, node))
                    .collect()
            })
            .unwrap_or_default();
        conditions.push(J::obj(vec![
            ("type", J::s(condition_type)),
            ("status", J::s("True")),
            ("reason", J::s(reason)),
            (
                "message",
                J::s(format!("This CSR was {condition_type} by kctl")),
            ),
            ("lastUpdateTime", J::s(crate::util::now_rfc3339())),
        ]));
        let mut updated = node_j(&live, live.root());
        let mut status = field_j(&updated, "status")
            .cloned()
            .unwrap_or_else(|| J::obj(vec![]));
        set_field(&mut status, "conditions", J::arr(conditions));
        set_field(&mut updated, "status", status);
        if args.dry_run != DryRunMode::Client {
            let updated_doc = j_doc(&updated)?;
            let updated_csr_bytes = doc_json_bytes(&updated_doc)?;
            let options = UpdateOptions {
                subresource: Some("approval".to_owned()),
                dry_run: args.dry_run.api_value().map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                field_manager: Some("kubectl-certificate".to_owned()),
                ..UpdateOptions::default()
            };
            client
                .update(&gvr, None, csr_name, &updated_csr_bytes, &options)
                .await?;
        }
        write_line(
            out,
            &format!(
                "certificatesigningrequest/{csr_name} {verb}{}",
                args.dry_run.status_suffix()
            ),
        )?;
    }
    Ok(())
}

/// Executes `cluster-info` and prints the control plane URL and CoreDNS/metrics services.
///
/// # Errors
/// Returns a command error for I/O failures. Service listing failures are reported inline.
pub async fn run_cluster_info(
    ctx: &CommandContext,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let mut lines = vec![format!(
        "Kubernetes control plane is running at {}",
        client.base_url()
    )];
    let service_gvr = Gvr::core("services");
    let options = ListOptions {
        accept: Some(kctl_wire::MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let services = client
        .list_all_pages(&service_gvr, Some("kube-system"), &options)
        .await;
    let mut coredns: Option<String> = None;
    let mut metrics: Option<String> = None;
    if let Ok(docs) = services {
        for doc in &docs {
            let Some(name) = crate::util::doc_name(doc) else {
                continue;
            };
            let lowered = name.to_ascii_lowercase();
            if coredns.is_none() && (lowered.contains("kube-dns") || lowered.contains("coredns")) {
                coredns = Some(name.to_owned());
            }
            if metrics.is_none() && lowered.contains("metrics") {
                metrics = Some(name.to_owned());
            }
        }
    }
    match coredns {
        Some(name) => lines.push(format!("CoreDNS is running at kube-system/{name}")),
        None => lines.push("CoreDNS is not available".to_owned()),
    }
    match metrics {
        Some(name) => lines.push(format!("metrics-server is running at kube-system/{name}")),
        None => lines.push("metrics-server is not available".to_owned()),
    }
    let mut text = lines.join("\n");
    text.push('\n');
    write_text(out, &text)
}
