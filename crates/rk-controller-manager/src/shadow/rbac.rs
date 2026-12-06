//! The strictly read-only RBAC identity of shadow mode.
//!
//! * [`SHADOW_RBAC_RULES`]: the ONLY permissions the shadow identity needs
//!   (`get` / `list` / `watch` on the six kinds the shadowed controllers
//!   read, plus `namespaces` for the preflight's per-namespace sweep). A
//!   `const` assertion proves at compile time that no rule carries anything
//!   but [`READ_VERBS`].
//! * [`render_rbac_yaml`]: the canonical manifest
//!   (`tools/dogfood-controllers-shadow-k3s/rbac-readonly.yaml` is checked
//!   against it byte for byte by the test suite).
//! * [`lint_rbac_yaml`]: rejects any manifest granting a non-read verb, a
//!   wildcard, an aggregated role, or binding the shadow subject to another
//!   role.
//! * [`preflight_read_only`]: asks the API server, through a
//!   [`GateMode::AccessReviewPreflight`](super::gate::GateMode) gate, that
//!   every read is allowed and every write is denied for the identity
//!   actually in use: one `SelfSubjectAccessReview` per (resource or
//!   mutating subresource of [`WRITE_PROBES`]) x write verb, then one
//!   `SelfSubjectRulesReview` per namespace of the cluster, so a write
//!   granted only on `deployments/status` or only by a namespace-local
//!   `RoleBinding` can not pass as read-only.
//! * [`EXEC_PROXY_SUBRESOURCES`] (`nodes/proxy`, `pods/exec`, …) execute or
//!   proxy through the workload even for `get`: the preflight requires
//!   EVERY verb on them denied and rejects any rule covering them, wildcards
//!   included, whatever its verbs.

use rk_api_authorization::{
    ResourceAttributes, ResourceRule, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
    SelfSubjectRulesReview, SelfSubjectRulesReviewSpec,
};
use rk_api_core::Namespace;
use rk_api_meta::TypeMeta;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, GroupVersionResource, ListOptions,
    NamespaceScope, RequestContext, RkClient,
};
use serde::Serialize;

use super::gate::{
    ACCESS_REVIEW_GROUP, ACCESS_REVIEW_RESOURCE, RULES_REVIEW_RESOURCE, ReadOnlyClient,
};
use crate::resource::{Kube, decode_message, encode_message};

/// The only verbs the shadow identity may hold.
pub const READ_VERBS: [&str; 3] = ["get", "list", "watch"];
/// Write verbs the preflight proves are DENIED.
pub const WRITE_VERBS: [&str; 5] = ["create", "update", "patch", "delete", "deletecollection"];
/// Namespace of the shadow ServiceAccount.
pub const SHADOW_NAMESPACE: &str = "rustkube-shadow";
/// Shadow ServiceAccount name.
pub const SHADOW_SERVICE_ACCOUNT: &str = "rustkube-controller-shadow";
/// Read-only ClusterRole (and ClusterRoleBinding) name.
pub const SHADOW_CLUSTER_ROLE: &str = "rustkube:controller-shadow:read-only";

/// One RBAC `PolicyRule`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyRule {
    /// `apiGroups[0]`.
    pub api_group: &'static str,
    /// `resources`.
    pub resources: &'static [&'static str],
    /// `verbs`.
    pub verbs: &'static [&'static str],
}

/// Every permission of the shadow identity.
pub const SHADOW_RBAC_RULES: [ReadOnlyRule; 3] = [
    ReadOnlyRule {
        api_group: "",
        resources: &["namespaces", "nodes", "pods", "services"],
        verbs: &READ_VERBS,
    },
    ReadOnlyRule {
        api_group: "apps",
        resources: &["deployments", "replicasets"],
        verbs: &READ_VERBS,
    },
    ReadOnlyRule {
        api_group: "discovery.k8s.io",
        resources: &["endpointslices"],
        verbs: &READ_VERBS,
    },
];

const fn str_eq(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.split_first(), b.split_first()) {
            (None, None) => return true,
            (Some((x, ra)), Some((y, rb))) => {
                if *x != *y {
                    return false;
                }
                a = ra;
                b = rb;
            }
            _ => return false,
        }
    }
}

const fn is_read_verb(verb: &str) -> bool {
    let mut read: &[&str] = &READ_VERBS;
    while let Some((r, rest)) = read.split_first() {
        if str_eq(verb, r) {
            return true;
        }
        read = rest;
    }
    false
}

/// `true` when every verb of every rule is one of [`READ_VERBS`].
#[must_use]
pub const fn rules_are_read_only(rules: &[ReadOnlyRule]) -> bool {
    let mut rules = rules;
    while let Some((rule, rest)) = rules.split_first() {
        let mut verbs = rule.verbs;
        while let Some((v, more)) = verbs.split_first() {
            if !is_read_verb(v) {
                return false;
            }
            verbs = more;
        }
        rules = rest;
    }
    true
}

const _: () = assert!(rules_are_read_only(&SHADOW_RBAC_RULES));

/// A resource whose writes the preflight proves are DENIED: the parent
/// resource AND each of its mutating subresources, for every one of
/// [`WRITE_VERBS`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WriteProbe {
    /// API group.
    pub api_group: &'static str,
    /// Parent resource.
    pub resource: &'static str,
    /// Mutating subresources probed besides the parent.
    pub subresources: &'static [&'static str],
}

/// Every write the shadow identity must NOT hold: the shadowed kinds, the
/// workload kinds next to them, `events`, and their mutating subresources
/// (`/status`, `/scale`, `/finalizers`, `pods/eviction`, `pods/binding`,
/// `serviceaccounts/token`, …).
pub const WRITE_PROBES: [WriteProbe; 15] = [
    WriteProbe {
        api_group: "",
        resource: "pods",
        subresources: &[
            "status",
            "eviction",
            "binding",
            "ephemeralcontainers",
            "resize",
            "exec",
            "attach",
            "portforward",
            "proxy",
        ],
    },
    WriteProbe {
        api_group: "",
        resource: "nodes",
        subresources: &["status", "proxy"],
    },
    WriteProbe {
        api_group: "",
        resource: "services",
        subresources: &["status", "proxy"],
    },
    WriteProbe {
        api_group: "",
        resource: "namespaces",
        subresources: &["status", "finalize"],
    },
    WriteProbe {
        api_group: "",
        resource: "endpoints",
        subresources: &[],
    },
    WriteProbe {
        api_group: "",
        resource: "serviceaccounts",
        subresources: &["token"],
    },
    WriteProbe {
        api_group: "",
        resource: "events",
        subresources: &[],
    },
    WriteProbe {
        api_group: "events.k8s.io",
        resource: "events",
        subresources: &[],
    },
    WriteProbe {
        api_group: "apps",
        resource: "deployments",
        subresources: &["status", "scale", "finalizers"],
    },
    WriteProbe {
        api_group: "apps",
        resource: "replicasets",
        subresources: &["status", "scale", "finalizers"],
    },
    WriteProbe {
        api_group: "apps",
        resource: "statefulsets",
        subresources: &["status", "scale", "finalizers"],
    },
    WriteProbe {
        api_group: "apps",
        resource: "daemonsets",
        subresources: &["status", "finalizers"],
    },
    WriteProbe {
        api_group: "batch",
        resource: "jobs",
        subresources: &["status", "finalizers"],
    },
    WriteProbe {
        api_group: "batch",
        resource: "cronjobs",
        subresources: &["status"],
    },
    WriteProbe {
        api_group: "discovery.k8s.io",
        resource: "endpointslices",
        subresources: &[],
    },
];

/// `(resource, subresource)` pairs of the core group on which even a READ
/// verb is a write: a `get` through `nodes/proxy` reaches the kubelet API
/// (`/exec`, `/run`, …), `pods/proxy` / `services/proxy` forward arbitrary
/// requests to the workload, and `pods/exec` / `attach` / `portforward`
/// open their streams with `get` over a websocket. The preflight asks every
/// [`READ_VERBS`] of each (expected DENIED) on top of [`WRITE_PROBES`], and
/// [`write_grant`] rejects any rule covering one (`*`, `*/proxy`,
/// `pods/*`, …), whatever its verbs.
pub const EXEC_PROXY_SUBRESOURCES: [(&str, &str); 6] = [
    ("nodes", "proxy"),
    ("pods", "proxy"),
    ("services", "proxy"),
    ("pods", "exec"),
    ("pods", "attach"),
    ("pods", "portforward"),
];

const fn count_write_targets(probes: &[WriteProbe]) -> usize {
    let mut n = 0;
    let mut probes = probes;
    while let Some((p, rest)) = probes.split_first() {
        n += 1 + p.subresources.len();
        probes = rest;
    }
    n
}

const fn count_read_targets(rules: &[ReadOnlyRule]) -> usize {
    let mut n = 0;
    let mut rules = rules;
    while let Some((r, rest)) = rules.split_first() {
        n += r.resources.len();
        rules = rest;
    }
    n
}

/// Number of `(resource[/subresource])` write targets in [`WRITE_PROBES`].
pub const WRITE_TARGETS: usize = count_write_targets(&WRITE_PROBES);

/// `SelfSubjectAccessReview`s one preflight sends: every read verb of every
/// [`SHADOW_RBAC_RULES`] resource, every write verb of every
/// [`WRITE_TARGETS`] target, and every read verb of every
/// [`EXEC_PROXY_SUBRESOURCES`] pair. (`SelfSubjectRulesReview`s come on
/// top, one per namespace.)
pub const PREFLIGHT_ACCESS_REVIEWS: usize = count_read_targets(&SHADOW_RBAC_RULES)
    * READ_VERBS.len()
    + WRITE_TARGETS * WRITE_VERBS.len()
    + EXEC_PROXY_SUBRESOURCES.len() * READ_VERBS.len();

const _: () = assert!(WRITE_TARGETS == 45);
const _: () = assert!(PREFLIGHT_ACCESS_REVIEWS == 7 * 3 + 45 * 5 + 6 * 3);

/// `(apiGroup, resource)` pairs every authenticated identity may `create`
/// (upstream `system:basic-user`): virtual self-reviews, never persisted,
/// so they are not write grants.
pub const SELF_REVIEW_RESOURCES: [(&str, &str); 3] = [
    ("authorization.k8s.io", "selfsubjectaccessreviews"),
    ("authorization.k8s.io", "selfsubjectrulesreviews"),
    ("authentication.k8s.io", "selfsubjectreviews"),
];

fn quoted_list(items: &[&str]) -> String {
    let q: Vec<String> = items.iter().map(|s| format!("\"{s}\"")).collect();
    format!("[{}]", q.join(", "))
}

/// The canonical read-only RBAC manifest (Namespace, ServiceAccount,
/// ClusterRole, ClusterRoleBinding).
#[must_use]
pub fn render_rbac_yaml() -> String {
    let rules = SHADOW_RBAC_RULES
        .iter()
        .map(|r| {
            format!(
                "- apiGroups: {}\n  resources: {}\n  verbs: {}\n",
                quoted_list(&[r.api_group]),
                quoted_list(r.resources),
                quoted_list(r.verbs)
            )
        })
        .collect::<Vec<_>>()
        .concat();
    format!(
        "# RustKube controller shadow mode: STRICTLY read-only identity (get/list/watch only).\n\
         # Generated by rk_controller_manager::shadow::rbac::render_rbac_yaml(); the test suite\n\
         # fails if this file drifts from it. Apply with an admin identity; the shadow process\n\
         # itself never writes (its client refuses every POST/PUT/PATCH/DELETE before dispatch).\n\
         apiVersion: v1\n\
         kind: Namespace\n\
         metadata:\n  name: {ns}\n\
         ---\n\
         apiVersion: v1\n\
         kind: ServiceAccount\n\
         metadata:\n  name: {sa}\n  namespace: {ns}\n\
         automountServiceAccountToken: false\n\
         ---\n\
         apiVersion: rbac.authorization.k8s.io/v1\n\
         kind: ClusterRole\n\
         metadata:\n  name: {role}\n  labels:\n    app.kubernetes.io/name: rustkube-controller-shadow\n\
         rules:\n{rules}\
         ---\n\
         apiVersion: rbac.authorization.k8s.io/v1\n\
         kind: ClusterRoleBinding\n\
         metadata:\n  name: {role}\n  labels:\n    app.kubernetes.io/name: rustkube-controller-shadow\n\
         roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: {role}\n\
         subjects:\n- kind: ServiceAccount\n  name: {sa}\n  namespace: {ns}\n",
        ns = SHADOW_NAMESPACE,
        sa = SHADOW_SERVICE_ACCOUNT,
        role = SHADOW_CLUSTER_ROLE,
    )
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'')
}

fn flow_items(v: &str) -> Vec<String> {
    v.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(unquote)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Lints an RBAC manifest for the read-only contract. Returns every
/// violation (empty = read-only). Understands flow (`[a, b]`) and block
/// (`- a`) lists, as written by [`render_rbac_yaml`] or by hand.
#[must_use]
pub fn lint_rbac_yaml(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut list_key: Option<&str> = None;
    let mut in_role_ref = false;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default();
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lineno = n.saturating_add(1);
        let indented = line.starts_with(' ');
        if !indented && !t.starts_with('-') {
            in_role_ref = t.starts_with("roleRef:");
        }
        // A block-list item (`- x`, no `key:`) of the pending list key.
        if let (Some(key), Some(item)) =
            (list_key, t.strip_prefix("- ").filter(|i| !i.contains(':')))
        {
            check_item(key, unquote(item), lineno, &mut problems);
            continue;
        }
        list_key = None;
        let body = t.strip_prefix("- ").unwrap_or(t);
        let Some((k, v)) = body.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "verbs" | "resources" | "apiGroups" if v.is_empty() => list_key = Some(k),
            "verbs" | "resources" | "apiGroups" => {
                for item in flow_items(v) {
                    check_item(k, &item, lineno, &mut problems);
                }
            }
            "aggregationRule" => problems.push(format!(
                "line {lineno}: aggregationRule can silently add write verbs"
            )),
            "nonResourceURLs" => problems.push(format!(
                "line {lineno}: nonResourceURLs are not needed by the shadow identity"
            )),
            "name" if in_role_ref && unquote(v) != SHADOW_CLUSTER_ROLE => problems.push(format!(
                "line {lineno}: roleRef binds the shadow subject to {:?}, not {SHADOW_CLUSTER_ROLE:?}",
                unquote(v)
            )),
            _ => {}
        }
    }
    problems
}

fn check_item(key: &str, item: &str, lineno: usize, problems: &mut Vec<String>) {
    if item == "*" {
        problems.push(format!("line {lineno}: wildcard {key} {item:?}"));
    } else if key == "resources" && covers_exec_proxy("", item) {
        problems.push(format!(
            "line {lineno}: resource {item:?} executes or proxies through the workload even for get"
        ));
    } else if key == "verbs" && !READ_VERBS.contains(&item) {
        problems.push(format!(
            "line {lineno}: verb {item:?} is not read-only (allowed: get, list, watch)"
        ));
    }
}

/// One `SelfSubjectAccessReview` answer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AccessCheck {
    /// API group.
    pub group: String,
    /// Resource.
    pub resource: String,
    /// Subresource (`""` for the parent resource).
    pub subresource: String,
    /// Verb.
    pub verb: String,
    /// Server answer.
    pub allowed: bool,
    /// What the read-only contract requires.
    pub expected: bool,
}

/// One `SelfSubjectRulesReview` of one namespace (it lists the rules of
/// every `RoleBinding` in that namespace AND of every
/// `ClusterRoleBinding`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RulesReviewCheck {
    /// Reviewed namespace.
    pub namespace: String,
    /// The server could not enumerate every rule (an authorizer that can
    /// not list its policy): fail closed, the identity is not provably
    /// read-only.
    pub incomplete: bool,
    /// `status.evaluationError` (informational).
    pub evaluation_error: String,
    /// Rules granting any verb besides `get` / `list` / `watch` (except
    /// the [`SELF_REVIEW_RESOURCES`] creates), or ANY verb on a resource
    /// covering an [`EXEC_PROXY_SUBRESOURCES`] pair, rendered
    /// `verbs on [groups] [resources]` (see [`write_grant`]).
    pub write_grants: Vec<String>,
}

impl RulesReviewCheck {
    /// `true` when this namespace breaks the read-only contract.
    #[must_use]
    pub fn is_violation(&self) -> bool {
        self.incomplete || !self.write_grants.is_empty()
    }
}

/// Result of [`preflight_read_only`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RbacPreflight {
    /// Every `SelfSubjectAccessReview`, in issue order.
    pub checks: Vec<AccessCheck>,
    /// One `SelfSubjectRulesReview` per namespace of the cluster (empty
    /// when the access reviews already proved the identity is NOT
    /// read-only: the sweep can not make that verdict worse).
    pub rules_reviews: Vec<RulesReviewCheck>,
    /// `true` when every read verb is allowed.
    pub reads_allowed: bool,
    /// `true` when every write verb is denied: no access review allowed a
    /// write (parent or subresource) and no namespace's rules grant one.
    pub writes_denied: bool,
    /// `SelfSubjectAccessReview` + `SelfSubjectRulesReview` POSTs sent (the
    /// ONLY non-GET requests a shadow invocation ever issues; none at all
    /// with the preflight off).
    pub access_review_posts: u64,
}

impl RbacPreflight {
    /// Compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        // Plain structs with string keys only: serialization cannot fail.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// `true` when every read is allowed and every write is denied.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.reads_allowed && self.writes_denied
    }

    /// Access checks that do not match the contract.
    pub fn violations(&self) -> impl Iterator<Item = &AccessCheck> {
        self.checks.iter().filter(|c| c.allowed != c.expected)
    }

    /// Namespaces whose rules break the contract.
    pub fn rule_violations(&self) -> impl Iterator<Item = &RulesReviewCheck> {
        self.rules_reviews.iter().filter(|r| r.is_violation())
    }

    /// Every violation (access checks + namespace rule reviews).
    #[must_use]
    pub fn violation_count(&self) -> usize {
        self.violations()
            .count()
            .saturating_add(self.rule_violations().count())
    }

    fn record(&mut self, check: AccessCheck) {
        if check.expected && !check.allowed {
            self.reads_allowed = false;
        }
        if !check.expected && check.allowed {
            self.writes_denied = false;
        }
        self.checks.push(check);
    }

    fn record_rules(&mut self, review: RulesReviewCheck) {
        if review.is_violation() {
            self.writes_denied = false;
        }
        self.rules_reviews.push(review);
    }
}

fn is_self_review(group: &str, resource: &str) -> bool {
    SELF_REVIEW_RESOURCES
        .iter()
        .any(|(g, r)| *g == group && *r == resource)
}

/// `true` when RBAC resource `resource` of API group `group` (as a rule or
/// review lists it) covers an [`EXEC_PROXY_SUBRESOURCES`] pair: the pair
/// itself, `*`, `*/<sub>`, `<parent>/*` or `*/*`, in the core group or `*`.
/// (Upstream RBAC only expands `*` and `*/<sub>`; `<parent>/*` is rejected
/// too so an authorizer that expands it can not slip through.)
#[must_use]
pub fn covers_exec_proxy(group: &str, resource: &str) -> bool {
    if !group.is_empty() && group != "*" {
        return false;
    }
    if resource == "*" {
        return true;
    }
    let Some((parent, sub)) = resource.split_once('/') else {
        return false;
    };
    EXEC_PROXY_SUBRESOURCES
        .iter()
        .any(|(r, s)| (parent == "*" || parent == *r) && (sub == "*" || sub == *s))
}

/// What `rule` grants beyond the read-only contract, rendered, or `None`:
///
/// * ANY verb (read verbs included) on a resource covering an
///   [`EXEC_PROXY_SUBRESOURCES`] pair ([`covers_exec_proxy`]), rendered
///   with every verb of the rule;
/// * otherwise its non-read verbs, unless it only grants the
///   [`SELF_REVIEW_RESOURCES`] creates.
#[must_use]
pub fn write_grant(rule: &ResourceRule) -> Option<String> {
    let verbs: Vec<&str> = rule.verbs.iter().flatten().map(String::as_str).collect();
    let exec_proxy: Vec<&str> = rule
        .resources
        .iter()
        .map(String::as_str)
        .filter(|r| rule.api_groups.iter().any(|g| covers_exec_proxy(g, r)))
        .collect();
    if !verbs.is_empty() && !exec_proxy.is_empty() {
        return Some(format!(
            "{} on apiGroups {:?} resources {:?} (exec/proxy even for get: {})",
            verbs.join(","),
            rule.api_groups,
            rule.resources,
            exec_proxy.join(",")
        ));
    }
    let writes: Vec<&str> = rule
        .verbs
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|v| !READ_VERBS.contains(v))
        .collect();
    if writes.is_empty() {
        return None;
    }
    let self_review_only = writes.iter().all(|v| *v == "create")
        && !rule.api_groups.is_empty()
        && !rule.resources.is_empty()
        && rule
            .api_groups
            .iter()
            .all(|g| rule.resources.iter().all(|r| is_self_review(g, r)));
    if self_review_only {
        return None;
    }
    Some(format!(
        "{} on apiGroups {:?} resources {:?}",
        writes.join(","),
        rule.api_groups,
        rule.resources
    ))
}

/// One access-review question.
struct Probe<'a> {
    group: &'a str,
    resource: &'a str,
    subresource: &'a str,
    verb: &'a str,
}

async fn review<C: RkClient>(
    gate: &ReadOnlyClient<C>,
    ctx: &RequestContext,
    probe: &Probe<'_>,
    namespace: &str,
) -> Result<bool, ClientError> {
    let ssar = SelfSubjectAccessReview {
        type_meta: TypeMeta {
            api_version: format!("{ACCESS_REVIEW_GROUP}/v1"),
            kind: "SelfSubjectAccessReview".to_owned(),
        },
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: Some(Box::new(ResourceAttributes {
                namespace: namespace.to_owned(),
                verb: probe.verb.to_owned(),
                group: probe.group.to_owned(),
                resource: probe.resource.to_owned(),
                subresource: probe.subresource.to_owned(),
                ..ResourceAttributes::default()
            })),
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    let body = encode_message(&ssar, ContentFormat::Json)?;
    let coll = CollectionRef::cluster(GroupVersionResource::new(
        ACCESS_REVIEW_GROUP,
        "v1",
        ACCESS_REVIEW_RESOURCE,
    ));
    let raw = gate
        .create(ctx, &coll, body, &CreateOptions::default())
        .await?;
    let answer: SelfSubjectAccessReview = decode_message(&raw.body)?;
    Ok(answer.status.allowed && !answer.status.denied)
}

async fn rules_review<C: RkClient>(
    gate: &ReadOnlyClient<C>,
    ctx: &RequestContext,
    namespace: &str,
) -> Result<RulesReviewCheck, ClientError> {
    let ssrr = SelfSubjectRulesReview {
        type_meta: TypeMeta {
            api_version: format!("{ACCESS_REVIEW_GROUP}/v1"),
            kind: "SelfSubjectRulesReview".to_owned(),
        },
        spec: SelfSubjectRulesReviewSpec {
            namespace: namespace.to_owned(),
        },
        ..SelfSubjectRulesReview::default()
    };
    let body = encode_message(&ssrr, ContentFormat::Json)?;
    let coll = CollectionRef::cluster(GroupVersionResource::new(
        ACCESS_REVIEW_GROUP,
        "v1",
        RULES_REVIEW_RESOURCE,
    ));
    let raw = gate
        .create(ctx, &coll, body, &CreateOptions::default())
        .await?;
    let answer: SelfSubjectRulesReview = decode_message(&raw.body)?;
    Ok(RulesReviewCheck {
        namespace: namespace.to_owned(),
        incomplete: answer.status.incomplete,
        evaluation_error: answer.status.evaluation_error,
        write_grants: answer
            .status
            .resource_rules
            .iter()
            .flatten()
            .filter_map(write_grant)
            .collect(),
    })
}

/// Every probe of one preflight: reads of [`SHADOW_RBAC_RULES`] (expected
/// allowed), then every write verb of every [`WRITE_PROBES`] target, then
/// every read verb of every [`EXEC_PROXY_SUBRESOURCES`] pair (both
/// expected denied).
fn access_probes() -> impl Iterator<Item = (Probe<'static>, bool)> {
    const RULES: &[ReadOnlyRule] = &SHADOW_RBAC_RULES;
    const PROBES: &[WriteProbe] = &WRITE_PROBES;
    const EXEC_PROXY: &[(&str, &str)] = &EXEC_PROXY_SUBRESOURCES;
    const READS: &[&str] = &READ_VERBS;
    const WRITES: &[&str] = &WRITE_VERBS;
    let reads = RULES.iter().flat_map(|r| {
        r.resources.iter().flat_map(move |res| {
            READS.iter().map(move |verb| {
                let probe = Probe {
                    group: r.api_group,
                    resource: res,
                    subresource: "",
                    verb,
                };
                (probe, true)
            })
        })
    });
    let writes = PROBES.iter().flat_map(|p| {
        core::iter::once("")
            .chain(p.subresources.iter().copied())
            .flat_map(move |sub| {
                WRITES.iter().map(move |verb| {
                    let probe = Probe {
                        group: p.api_group,
                        resource: p.resource,
                        subresource: sub,
                        verb,
                    };
                    (probe, false)
                })
            })
    });
    let exec_proxy = EXEC_PROXY.iter().flat_map(|(resource, subresource)| {
        READS.iter().map(move |verb| {
            let probe = Probe {
                group: "",
                resource,
                subresource,
                verb,
            };
            (probe, false)
        })
    });
    reads.chain(writes).chain(exec_proxy)
}

/// Verifies that the identity of `client` can read every shadowed kind and
/// can write NOTHING:
///
/// 1. one `SelfSubjectAccessReview` per read / write question, scoped
///    to `namespace` (`None` = all namespaces): the parent resources AND
///    their mutating subresources (`deployments/status`, `pods/eviction`,
///    …) for every write verb, and every read verb of the
///    [`EXEC_PROXY_SUBRESOURCES`] (`get nodes/proxy` is a write);
/// 2. if those pass, one `SelfSubjectRulesReview` per namespace of the
///    cluster (whatever `namespace` is): any non-read rule, e.g. from a
///    `RoleBinding` that exists in a single namespace only, fails
///    `writes_denied`, and so does an `incomplete` listing.
///
/// # Errors
///
/// A review (or the namespace LIST) failed.
pub async fn preflight_read_only<C: RkClient + Clone>(
    client: &C,
    ctx: &RequestContext,
    namespace: Option<&str>,
) -> Result<RbacPreflight, ClientError> {
    let gate = ReadOnlyClient::access_review_preflight(client.clone());
    let ns = namespace.unwrap_or_default();
    let mut out = RbacPreflight {
        reads_allowed: true,
        writes_denied: true,
        ..RbacPreflight::default()
    };
    for (probe, expected) in access_probes() {
        let allowed = Box::pin(review(&gate, ctx, &probe, ns)).await?;
        out.record(AccessCheck {
            group: probe.group.to_owned(),
            resource: probe.resource.to_owned(),
            subresource: probe.subresource.to_owned(),
            verb: probe.verb.to_owned(),
            allowed,
            expected,
        });
    }
    if out.is_read_only() {
        let namespaces = Box::pin(gate.list_typed::<Kube<Namespace>>(
            ctx,
            NamespaceScope::cluster(),
            &ListOptions::default(),
        ))
        .await?;
        for n in &namespaces.items {
            let r = Box::pin(rules_review(&gate, ctx, &n.metadata.name)).await?;
            out.record_rules(r);
        }
    }
    out.access_review_posts = gate.stats().summary().access_reviews_forwarded;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn rendered_manifest_is_read_only_and_lint_clean() {
        let y = render_rbac_yaml();
        assert!(lint_rbac_yaml(&y).is_empty(), "{:?}", lint_rbac_yaml(&y));
        for verb in WRITE_VERBS {
            assert!(!y.contains(&format!("\"{verb}\"")), "{verb} in manifest");
        }
        assert!(y.contains("verbs: [\"get\", \"list\", \"watch\"]"));
    }

    #[test]
    fn lint_rejects_write_verbs_wildcards_aggregation_and_foreign_role_refs() {
        let bad = "rules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\", \"create\"]\n\
                   - apiGroups:\n  - apps\n  resources:\n  - '*'\n  verbs:\n  - list\n  - delete\n\
                   aggregationRule:\n  clusterRoleSelectors: []\n\
                   roleRef:\n  kind: ClusterRole\n  name: cluster-admin\n";
        let p = lint_rbac_yaml(bad);
        let joined = p.join("\n");
        assert!(joined.contains("\"create\""), "{joined}");
        assert!(joined.contains("\"delete\""), "{joined}");
        assert!(joined.contains("wildcard resources"), "{joined}");
        assert!(joined.contains("aggregationRule"), "{joined}");
        assert!(joined.contains("cluster-admin"), "{joined}");
        assert_eq!(p.len(), 5, "{joined}");
    }

    fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> ResourceRule {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        ResourceRule {
            verbs: Some(owned(verbs)),
            api_groups: owned(groups),
            resources: owned(resources),
            resource_names: Vec::new(),
        }
    }

    #[test]
    fn write_grants_are_every_non_read_rule_but_the_self_reviews() {
        assert_eq!(
            write_grant(&rule(&["get", "list"], &["apps"], &["*"])),
            None
        );
        assert_eq!(
            write_grant(&rule(
                &["create"],
                &["authorization.k8s.io"],
                &["selfsubjectaccessreviews", "selfsubjectrulesreviews"],
            )),
            None
        );
        assert_eq!(
            write_grant(&rule(
                &["create"],
                &["authentication.k8s.io"],
                &["selfsubjectreviews"]
            )),
            None
        );
        for bad in [
            rule(&["update"], &["apps"], &["deployments/status"]),
            rule(&["get", "patch"], &[""], &["pods"]),
            rule(&["*"], &["*"], &["*"]),
            rule(
                &["create", "delete"],
                &["authorization.k8s.io"],
                &["selfsubjectaccessreviews"],
            ),
            rule(&["create"], &["*"], &["selfsubjectaccessreviews"]),
            rule(&["impersonate"], &[""], &["serviceaccounts"]),
        ] {
            assert!(write_grant(&bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn probes_cover_every_mutating_subresource_with_every_write_verb() {
        let probes: Vec<(Probe<'static>, bool)> = access_probes().collect();
        assert_eq!(probes.len(), PREFLIGHT_ACCESS_REVIEWS);
        for (group, resource, sub) in [
            ("apps", "deployments", "status"),
            ("apps", "deployments", "scale"),
            ("apps", "deployments", "finalizers"),
            ("apps", "replicasets", "status"),
            ("apps", "statefulsets", "status"),
            ("apps", "daemonsets", "status"),
            ("batch", "jobs", "status"),
            ("", "pods", "status"),
            ("", "pods", "eviction"),
            ("", "pods", "binding"),
            ("", "nodes", "status"),
            ("", "services", "status"),
            ("", "serviceaccounts", "token"),
            ("discovery.k8s.io", "endpointslices", ""),
        ] {
            for verb in WRITE_VERBS {
                assert!(
                    probes.iter().any(|(p, expected)| !*expected
                        && p.group == group
                        && p.resource == resource
                        && p.subresource == sub
                        && p.verb == verb),
                    "{group}/{resource}/{sub} {verb} not probed"
                );
            }
        }
        // Reads are expected only of parent resources; every exec/proxy
        // read is probed and expected DENIED.
        assert!(
            probes.iter().all(|(p, expected)| *expected
                == (READ_VERBS.contains(&p.verb) && p.subresource.is_empty()))
        );
        for (resource, sub) in EXEC_PROXY_SUBRESOURCES {
            for verb in READ_VERBS.into_iter().chain(WRITE_VERBS) {
                assert!(
                    probes.iter().any(|(p, expected)| !*expected
                        && p.group.is_empty()
                        && p.resource == resource
                        && p.subresource == sub
                        && p.verb == verb),
                    "{resource}/{sub} {verb} not probed as denied"
                );
            }
        }
    }

    fn preflight_ok() -> RbacPreflight {
        RbacPreflight {
            reads_allowed: true,
            writes_denied: true,
            ..RbacPreflight::default()
        }
    }

    /// The access check the preflight records for `verb` on
    /// `resource/subresource`, answered `allowed`.
    fn answered(resource: &str, subresource: &str, verb: &str, allowed: bool) -> AccessCheck {
        let (probe, expected) = access_probes()
            .find(|(p, _)| p.resource == resource && p.subresource == subresource && p.verb == verb)
            .unwrap();
        AccessCheck {
            group: probe.group.to_owned(),
            resource: probe.resource.to_owned(),
            subresource: probe.subresource.to_owned(),
            verb: probe.verb.to_owned(),
            allowed,
            expected,
        }
    }

    fn rules_check(rules: &[ResourceRule]) -> RulesReviewCheck {
        RulesReviewCheck {
            namespace: "default".to_owned(),
            write_grants: rules.iter().filter_map(write_grant).collect(),
            ..RulesReviewCheck::default()
        }
    }

    /// Astra R2 P1 #1 (a): `get nodes/proxy` (and every other exec/proxy
    /// read) fails `writes_denied`, in an access review AND in a rules
    /// review.
    #[test]
    fn explicit_get_on_an_exec_or_proxy_subresource_fails_writes_denied() {
        for (resource, sub) in EXEC_PROXY_SUBRESOURCES {
            for verb in READ_VERBS {
                let mut p = preflight_ok();
                let check = answered(resource, sub, verb, true);
                assert!(!check.expected, "{resource}/{sub} {verb} expected allowed");
                p.record(check);
                assert!(
                    p.reads_allowed && !p.writes_denied && !p.is_read_only(),
                    "{resource}/{sub} {verb}"
                );
                assert_eq!(p.violation_count(), 1);

                let mut p = preflight_ok();
                let named = format!("{resource}/{sub}");
                p.record_rules(rules_check(&[rule(&[verb], &[""], &[named.as_str()])]));
                assert!(!p.writes_denied, "{named} {verb} rule passed: {p:?}");
                assert_eq!(p.violation_count(), 1);
            }
        }
        let g = write_grant(&rule(&["get"], &[""], &["nodes/proxy"])).unwrap();
        assert!(g.contains("nodes/proxy") && g.starts_with("get on"), "{g}");
        // Denied answers keep the identity read-only.
        let mut p = preflight_ok();
        p.record(answered("nodes", "proxy", "get", false));
        assert!(p.is_read_only());
    }

    /// Astra R2 P1 #1 (b): wildcards covering an exec/proxy subresource
    /// fail `writes_denied` even with only read verbs.
    #[test]
    fn wildcard_read_rules_covering_exec_or_proxy_fail_writes_denied() {
        for bad in [
            rule(&["get"], &[""], &["*"]),
            rule(&["get"], &["*"], &["*"]),
            rule(&["get", "list", "watch"], &[""], &["nodes/*"]),
            rule(&["get"], &[""], &["pods/*"]),
            rule(&["watch"], &["*"], &["services/*"]),
            rule(&["get"], &[""], &["*/proxy"]),
            rule(&["list"], &[""], &["*/exec"]),
            rule(&["get"], &[""], &["*/*"]),
            rule(&["*"], &[""], &["pods/attach"]),
            rule(&["get"], &["*"], &["pods/portforward"]),
            rule(&["get"], &["apps", ""], &["deployments", "pods/exec"]),
        ] {
            assert!(write_grant(&bad).is_some(), "{bad:?}");
            let mut p = preflight_ok();
            p.record_rules(rules_check(core::slice::from_ref(&bad)));
            assert!(!p.writes_denied && !p.is_read_only(), "{bad:?} passed");
        }
        // The same wildcards outside the core group can not reach them.
        assert_eq!(write_grant(&rule(&["get"], &["apps"], &["*"])), None);
        assert_eq!(write_grant(&rule(&["get"], &["apps"], &["*/*"])), None);
        // A rule with no verbs grants nothing.
        assert_eq!(write_grant(&rule(&[], &[""], &["nodes/proxy"])), None);
        // The manifest lint rejects them too.
        let y = "rules:\n- apiGroups: [\"\"]\n  resources: [\"nodes/proxy\", \"pods/*\"]\n  verbs: [\"get\"]\n";
        assert_eq!(lint_rbac_yaml(y).len(), 2, "{:?}", lint_rbac_yaml(y));
    }

    /// Astra R2 P1 #1 (c): ordinary read-only grants still pass.
    #[test]
    fn plain_read_grants_still_pass() {
        let rules = [
            rule(
                &READ_VERBS,
                &[""],
                &["namespaces", "nodes", "pods", "services"],
            ),
            rule(&READ_VERBS, &["apps"], &["deployments", "replicasets"]),
            rule(&READ_VERBS, &["discovery.k8s.io"], &["endpointslices"]),
            rule(
                &["get"],
                &[""],
                &["pods/log", "pods/status", "nodes/status"],
            ),
            rule(&["get", "list"], &["apps"], &["*"]),
            rule(
                &["create"],
                &["authorization.k8s.io"],
                &["selfsubjectaccessreviews", "selfsubjectrulesreviews"],
            ),
        ];
        for r in &rules {
            assert_eq!(write_grant(r), None, "{r:?}");
        }
        let mut p = preflight_ok();
        for (probe, expected) in access_probes() {
            p.record(AccessCheck {
                group: probe.group.to_owned(),
                resource: probe.resource.to_owned(),
                subresource: probe.subresource.to_owned(),
                verb: probe.verb.to_owned(),
                allowed: expected,
                expected,
            });
        }
        p.record_rules(rules_check(&rules));
        assert!(p.is_read_only(), "{p:?}");
        assert_eq!(p.violation_count(), 0);
        assert_eq!(p.checks.len(), PREFLIGHT_ACCESS_REVIEWS);
    }

    #[test]
    fn a_status_grant_or_one_namespace_rule_fails_writes_denied() {
        let mut p = RbacPreflight {
            reads_allowed: true,
            writes_denied: true,
            ..RbacPreflight::default()
        };
        p.record(AccessCheck {
            group: "apps".to_owned(),
            resource: "deployments".to_owned(),
            subresource: "status".to_owned(),
            verb: "update".to_owned(),
            allowed: true,
            expected: false,
        });
        assert!(!p.writes_denied && !p.is_read_only());
        assert_eq!(p.violation_count(), 1);

        let mut p = RbacPreflight {
            reads_allowed: true,
            writes_denied: true,
            ..RbacPreflight::default()
        };
        p.record_rules(RulesReviewCheck {
            namespace: "default".to_owned(),
            ..RulesReviewCheck::default()
        });
        assert!(p.is_read_only());
        p.record_rules(RulesReviewCheck {
            namespace: "team-a".to_owned(),
            write_grants: vec![
                "create on apiGroups [\"apps\"] resources [\"deployments\"]".to_owned(),
            ],
            ..RulesReviewCheck::default()
        });
        assert!(!p.writes_denied && !p.is_read_only());
        p = RbacPreflight {
            reads_allowed: true,
            writes_denied: true,
            ..RbacPreflight::default()
        };
        p.record_rules(RulesReviewCheck {
            namespace: "opaque".to_owned(),
            incomplete: true,
            ..RulesReviewCheck::default()
        });
        assert!(
            !p.writes_denied,
            "an incomplete rules listing must fail closed"
        );
        assert_eq!(p.violation_count(), 1);
    }

    #[test]
    fn const_check_catches_write_verbs() {
        const BAD: [ReadOnlyRule; 1] = [ReadOnlyRule {
            api_group: "",
            resources: &["pods"],
            verbs: &["get", "patch"],
        }];
        assert!(!rules_are_read_only(&BAD));
        assert!(rules_are_read_only(&SHADOW_RBAC_RULES));
    }
}
