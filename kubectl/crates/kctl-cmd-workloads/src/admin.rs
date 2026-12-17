//! Admin commands: `auth can-i`, `auth whoami`, `certificate`, and `cluster-info`.

use kctl_client::{CreateOptions, Gvr, ListOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::DryRunMode;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, array_nodes, doc_json_bytes, field, get_json, j_doc, node_j, patch_object, path_bool,
    write_line, write_table, write_text,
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
    let (group, resource, namespace) = resolve_auth_resource(ctx, resource_token, args)?;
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

fn resolve_auth_resource(
    ctx: &CommandContext,
    resource_token: &str,
    args: &AuthCanIArgs,
) -> Result<(String, String, Option<String>), CmdError> {
    match ctx.mapper().resolve(resource_token) {
        Ok(resource) => {
            let namespace = if resource.is_namespaced() {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            } else {
                None
            };
            Ok((resource.group.clone(), resource.resource.clone(), namespace))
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

/// Executes `auth whoami` via `authentication.k8s.io/v1` `SelfSubjectReview`.
///
/// # Errors
/// Returns a command error for API, decode, or output failures.
pub async fn run_auth_whoami(
    ctx: &CommandContext,
    _args: &AuthWhoamiArgs,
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
    if args.csr_name.trim().is_empty() {
        return Err(crate::util::usage_error(
            "certificate requires a CertificateSigningRequest name",
        ));
    }
    let gvr = Gvr::new("certificates.k8s.io", "v1", "certificatesigningrequests");
    let live = get_json(client, &gvr, None, &args.csr_name).await?;
    let (condition_type, default_reason) = match decision {
        CertificateDecision::Approve => ("Approved", "KubectlApprove"),
        CertificateDecision::Deny => ("Denied", "KubectlDeny"),
    };
    let reason = args
        .reason
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(default_reason);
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
    let patch = j_doc(&J::obj(vec![(
        "status",
        J::obj(vec![("conditions", J::arr(conditions))]),
    )]))?;
    patch_object(
        client,
        &gvr,
        None,
        &args.csr_name,
        &patch,
        PatchType::Merge,
        args.dry_run.api_value(),
    )
    .await?;
    let verb = match decision {
        CertificateDecision::Approve => "approved",
        CertificateDecision::Deny => "denied",
    };
    write_line(
        out,
        &format!(
            "certificatesigningrequest/{}{} {verb}",
            args.csr_name,
            args.dry_run.status_suffix()
        ),
    )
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
