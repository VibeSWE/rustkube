//! `escalate` / `bind` privilege-escalation prevention (upstream
//! `pkg/registry/rbac/validation` + `pkg/registry/rbac/*/policybased` +
//! `pkg/registry/rbac/escalation_check.go`).
//!
//! * [`covers`] / [`uncovered_rules`]: upstream `Covers` — every servant rule is
//!   broken down (`BreakdownRule`) into atomic `(group, resource, verb[, name])`
//!   / `(url, verb)` sub-rules, each of which must be covered by one owner rule
//!   (`ruleCovers`): `*` covers concrete groups / resources / verbs, `*/sub`
//!   covers `res/sub`, an owner rule without `resourceNames` covers any name, and
//!   trailing-`*` URLs cover their prefix. The breakdown is visited lazily
//!   (never materialised), so a compact rule with a huge cartesian product costs
//!   no memory, coverage stops at the first uncovered sub-rule, and denial
//!   diagnostics are capped at [`MAX_REPORTED_MISSING`] sub-rules.
//! * [`confirm_no_escalation`]: upstream `ConfirmNoEscalation` with the exact
//!   upstream error text (`CompactRules` + `CompactString`); allocation-free on
//!   the happy path (owner rules are visited through the snapshot's grant
//!   index, [`RbacSnapshot::any_granted_rule`]).
//! * [`check_role_write`]: `Role` / `ClusterRole` create/update — allowed for
//!   `system:masters`, when the **configured authorizer** ([`Authorize`], the
//!   whole chain upstream) allows `escalate` on the *request URL* name (`""` on
//!   create), or when the caller already holds every rule (RBAC coverage; an
//!   `aggregationRule` additionally requires full cluster-admin authority).
//! * [`check_binding_write`]: `RoleBinding` / `ClusterRoleBinding`
//!   create/update — the binding (`roleRef`, namespace) is validated first;
//!   then allowed for `system:masters`, when the configured authorizer allows
//!   `bind` on the referenced role in the *request* namespace, or when the
//!   caller already holds every referenced rule.

use std::collections::BTreeMap;
use std::fmt;

use crate::RBAC_GROUP;
use crate::request::{AuthzRequest, Decision, ResourceAttrs, UserInfo};
use crate::rule::{
    BindingKind, RoleKind, RoleRefSpec, Rule, defaulted_role_ref_group, go_quote_into,
    go_quote_list, validate_role_ref,
};
use crate::snapshot::{RbacSnapshot, aggregate_errors};

/// Maximum number of atomic uncovered sub-rules materialised for a denial
/// message / [`EscalationError::missing_rules`]; further ones are only
/// reported as truncated (never enumerated).
///
/// Upstream (`pkg/registry/rbac/validation/rule.go:69-86`) enumerates EVERY
/// missing sub-rule, compacts them (`CompactRules`) and lists all of them
/// sorted, so the bound sits far above any real role (the aggregated `edit`
/// role is a few hundred sub-rules) and the message is byte-identical below
/// it; it only stops a pathological cartesian product (10^8 sub-rules) from
/// being materialised.
pub const MAX_REPORTED_MISSING: usize = 16_384;

/// The configured authorizer consulted for the explicit `escalate` / `bind`
/// shortcuts (upstream passes the whole authorizer chain, so an earlier
/// webhook / custom `Deny` blocks the shortcut and the write falls back to
/// RBAC rule coverage).
pub trait Authorize {
    /// Decision for `req`.
    fn authorize_request(&self, req: &AuthzRequest<'_>) -> Decision;
}

impl Authorize for RbacSnapshot {
    fn authorize_request(&self, req: &AuthzRequest<'_>) -> Decision {
        self.authorize(req)
    }
}

impl<F> Authorize for F
where
    F: Fn(&AuthzRequest<'_>) -> Decision,
{
    fn authorize_request(&self, req: &AuthzRequest<'_>) -> Decision {
        self(req)
    }
}

/// Why a role / binding write was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EscalationErrorKind {
    /// The caller does not hold every permission being granted.
    PermissionsNotHeld,
    /// The binding's `roleRef` does not resolve.
    RoleRefUnresolved,
    /// Setting an `aggregationRule` requires cluster-admin authority.
    AggregationRuleRequiresClusterAdmin,
    /// The binding itself is invalid (`roleRef` `apiGroup` / `kind` / `name`
    /// for the binding kind, or a `RoleBinding` without a namespace).
    InvalidBinding,
}

#[derive(Debug)]
struct EscalationErrorInner {
    kind: EscalationErrorKind,
    message: String,
    missing: Vec<Rule>,
    truncated: bool,
}

/// Compact (8 B) boxed escalation error carrying the upstream message.
#[derive(Debug)]
pub struct EscalationError(Box<EscalationErrorInner>);

const _: () = assert!(core::mem::size_of::<EscalationError>() <= 24);
const _: () = assert!(core::mem::size_of::<Result<(), EscalationError>>() <= 24);

impl EscalationError {
    /// Error kind.
    #[must_use]
    pub fn kind(&self) -> EscalationErrorKind {
        self.0.kind
    }

    /// Upstream error message (without the `Forbidden` wrapper).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Atomic sub-rules the caller is missing (empty for other kinds), at
    /// most [`MAX_REPORTED_MISSING`].
    #[must_use]
    pub fn missing_rules(&self) -> &[Rule] {
        &self.0.missing
    }

    /// `true` if more than [`MAX_REPORTED_MISSING`] sub-rules are missing
    /// (only the first ones were materialised).
    #[must_use]
    pub fn missing_truncated(&self) -> bool {
        self.0.truncated
    }
}

impl fmt::Display for EscalationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl std::error::Error for EscalationError {}

#[cold]
#[inline(never)]
fn err_cold(kind: EscalationErrorKind, message: String, missing: Vec<Rule>) -> EscalationError {
    EscalationError(Box::new(EscalationErrorInner {
        kind,
        message,
        missing,
        truncated: false,
    }))
}

#[cold]
#[inline(never)]
fn err_invalid(message: String) -> EscalationError {
    err_cold(EscalationErrorKind::InvalidBinding, message, Vec::new())
}

#[cold]
#[inline(never)]
fn err_unresolved(message: String) -> EscalationError {
    err_cold(EscalationErrorKind::RoleRefUnresolved, message, Vec::new())
}

#[cold]
#[inline(never)]
fn err_aggregation() -> EscalationError {
    err_cold(
        EscalationErrorKind::AggregationRuleRequiresClusterAdmin,
        String::from("must have cluster-admin privileges to use the aggregationRule"),
        Vec::new(),
    )
}

/// One atomic servant sub-rule (upstream `BreakdownRule` output).
#[derive(Clone, Copy, Debug)]
enum SubRule<'a> {
    Resource {
        verb: &'a str,
        group: &'a str,
        resource: &'a str,
        name: Option<&'a str>,
    },
    Url {
        verb: &'a str,
        url: &'a str,
    },
}

/// Visits upstream `BreakdownRule(rule)` without allocating; stops (and returns
/// `false`) as soon as `f` returns `false`.
fn for_each_subrule(rule: &Rule, mut f: impl FnMut(SubRule<'_>) -> bool) -> bool {
    for group in &rule.api_groups {
        for resource in &rule.resources {
            for verb in &rule.verbs {
                let mut emit = |name: Option<&str>| {
                    f(SubRule::Resource {
                        verb,
                        group,
                        resource,
                        name,
                    })
                };
                let ok = if rule.resource_names.is_empty() {
                    emit(None)
                } else {
                    rule.resource_names.iter().all(|n| emit(Some(n.as_str())))
                };
                if !ok {
                    return false;
                }
            }
        }
    }
    rule.non_resource_urls
        .iter()
        .all(|url| rule.verbs.iter().all(|verb| f(SubRule::Url { verb, url })))
}

fn has(set: &[String], item: &str) -> bool {
    set.iter().any(|s| s == item)
}

/// Upstream `resourceCoversAll` for one resource path.
fn resource_covers(owner_resources: &[String], path: &str) -> bool {
    if has(owner_resources, "*") || has(owner_resources, path) {
        return true;
    }
    let Some((_, tail)) = path.split_once('/') else {
        return false;
    };
    owner_resources
        .iter()
        .any(|r| r.len() == tail.len() + 2 && r.starts_with("*/") && r.ends_with(tail))
}

/// Upstream `nonResourceURLCovers`.
fn url_covers(owner: &str, sub: &str) -> bool {
    owner == sub || (owner.ends_with('*') && sub.starts_with(owner.trim_end_matches('*')))
}

/// Upstream `ruleCovers(ownerRule, subRule)`.
fn rule_covers(owner: &Rule, sub: SubRule<'_>) -> bool {
    match sub {
        SubRule::Resource {
            verb,
            group,
            resource,
            name,
        } => {
            (has(&owner.verbs, "*") || has(&owner.verbs, verb))
                && (has(&owner.api_groups, "*") || has(&owner.api_groups, group))
                && resource_covers(&owner.resources, resource)
                && (owner.resource_names.is_empty()
                    || name.is_some_and(|n| has(&owner.resource_names, n)))
        }
        SubRule::Url { verb, url } => {
            (has(&owner.verbs, "*") || has(&owner.verbs, verb))
                && owner.resource_names.is_empty()
                && owner.non_resource_urls.iter().any(|o| url_covers(o, url))
        }
    }
}

#[cold]
#[inline(never)]
fn sub_to_rule(sub: SubRule<'_>) -> Rule {
    match sub {
        SubRule::Resource {
            verb,
            group,
            resource,
            name,
        } => Rule::new([verb])
            .groups([group])
            .resources([resource])
            .names(name),
        SubRule::Url { verb, url } => Rule::new([verb]).urls([url]),
    }
}

/// `true` if `held(sub)` for every atomic sub-rule of every servant rule.
/// Allocation-free; stops at the first sub-rule not held.
fn covers_by(servant: &[Rule], mut held: impl FnMut(SubRule<'_>) -> bool) -> bool {
    servant.iter().all(|rule| for_each_subrule(rule, &mut held))
}

/// Upstream `Covers(ownerRules, servantRules)`: `true` if every servant rule is
/// held by the owner rules. Allocation-free; stops at the first uncovered
/// sub-rule.
#[must_use]
pub fn covers(owner: &[&Rule], servant: &[Rule]) -> bool {
    covers_by(servant, |sub| owner.iter().any(|o| rule_covers(o, sub)))
}

/// Upstream `Covers` second result, bounded: the first `limit` atomic
/// sub-rules not held, and whether more exist. The breakdown is visited
/// lazily and stops right after the `limit + 1`-th uncovered sub-rule, so
/// neither memory nor (for a denied caller) time grows with the servant's
/// cartesian product.
#[must_use]
pub fn uncovered_rules_bounded(
    owner: &[&Rule],
    servant: &[Rule],
    limit: usize,
) -> (Vec<Rule>, bool) {
    let mut missing = Vec::new();
    let mut truncated = false;
    covers_by(servant, |sub| {
        if owner.iter().any(|o| rule_covers(o, sub)) {
            return true;
        }
        if missing.len() < limit {
            missing.push(sub_to_rule(sub));
            true
        } else {
            truncated = true;
            false
        }
    });
    (missing, truncated)
}

/// Upstream `Covers` second result: the atomic sub-rules not held (at most
/// [`MAX_REPORTED_MISSING`]; see [`uncovered_rules_bounded`]).
#[must_use]
pub fn uncovered_rules(owner: &[&Rule], servant: &[Rule]) -> Vec<Rule> {
    uncovered_rules_bounded(owner, servant, MAX_REPORTED_MISSING).0
}

type SimpleKey = (String, String, Option<String>);

fn simple_key(rule: &Rule) -> Option<SimpleKey> {
    if rule.resource_names.len() > 1 || !rule.non_resource_urls.is_empty() {
        return None;
    }
    let ([group], [resource]) = (rule.api_groups.as_slice(), rule.resources.as_slice()) else {
        return None;
    };
    Some((
        group.clone(),
        resource.clone(),
        rule.resource_names.first().cloned(),
    ))
}

/// Upstream `CompactRules`: merges the verbs of simple single-group /
/// single-resource / at-most-one-name rules.
#[must_use]
pub fn compact_rules(rules: &[Rule]) -> Vec<Rule> {
    let mut compacted = Vec::with_capacity(rules.len());
    let mut simple: BTreeMap<SimpleKey, Rule> = BTreeMap::new();
    for rule in rules {
        match simple_key(rule) {
            Some(key) => match simple.get_mut(&key) {
                Some(existing) => existing.verbs.extend(rule.verbs.iter().cloned()),
                None => {
                    simple.insert(key, rule.clone());
                }
            },
            None => compacted.push(rule.clone()),
        }
    }
    compacted.extend(simple.into_values());
    compacted
}

/// Upstream `rbacv1helpers.CompactString`.
#[must_use]
pub fn compact_string(rule: &Rule) -> String {
    let fields: [(&str, &[String]); 5] = [
        ("APIGroups:", &rule.api_groups),
        ("Resources:", &rule.resources),
        ("NonResourceURLs:", &rule.non_resource_urls),
        ("ResourceNames:", &rule.resource_names),
        ("Verbs:", &rule.verbs),
    ];
    let mut out = String::from("{");
    let mut first = true;
    for (label, values) in fields {
        if values.is_empty() {
            continue;
        }
        if !first {
            out.push_str(", ");
        }
        first = false;
        out.push_str(label);
        out.push_str(&go_quote_list(values));
    }
    out.push('}');
    out
}

#[cold]
#[inline(never)]
fn err_not_held(
    user: UserInfo<'_>,
    missing: Vec<Rule>,
    truncated: bool,
    resolution_errors: &[String],
) -> EscalationError {
    let mut descriptions: Vec<String> =
        compact_rules(&missing).iter().map(compact_string).collect();
    descriptions.sort_unstable();
    descriptions.dedup();
    let mut msg = String::from("user ");
    go_quote_into(&mut msg, user.name);
    msg.push_str(" (groups=");
    msg.push_str(&go_quote_list(user.groups));
    msg.push_str(") is attempting to grant RBAC permissions not currently held:\n");
    msg.push_str(&descriptions.join("\n"));
    if truncated {
        msg.push_str("\n... (truncated: more than ");
        msg.push_str(&MAX_REPORTED_MISSING.to_string());
        msg.push_str(" missing permissions)");
    }
    if !resolution_errors.is_empty() {
        msg.push_str("; resolution errors: [");
        msg.push_str(&aggregate_errors(resolution_errors));
        msg.push(']');
    }
    EscalationError(Box::new(EscalationErrorInner {
        kind: EscalationErrorKind::PermissionsNotHeld,
        message: msg,
        missing,
        truncated,
    }))
}

/// Upstream `ConfirmNoEscalation`: the caller must already hold every rule
/// (RBAC `RulesFor(user, namespace)` coverage).
///
/// Zero heap allocations when the rules are held: owner rules are visited
/// through [`RbacSnapshot::any_granted_rule`] and servant rules are broken
/// down lazily. Only a denial resolves the ordered `RulesFor` listing (for
/// resolution errors) and at most [`MAX_REPORTED_MISSING`] missing sub-rules.
///
/// # Errors
/// [`EscalationErrorKind::PermissionsNotHeld`] with the upstream message.
pub fn confirm_no_escalation(
    snapshot: &RbacSnapshot,
    user: UserInfo<'_>,
    namespace: &str,
    rules: &[Rule],
) -> Result<(), EscalationError> {
    let held =
        |sub: SubRule<'_>| snapshot.any_granted_rule(user, namespace, |o| rule_covers(o, sub));
    if covers_by(rules, held) {
        return Ok(());
    }
    Err(escalation_denied(snapshot, user, namespace, rules))
}

#[cold]
#[inline(never)]
fn escalation_denied(
    snapshot: &RbacSnapshot,
    user: UserInfo<'_>,
    namespace: &str,
    rules: &[Rule],
) -> EscalationError {
    let owner = snapshot.rules_for(user, namespace);
    let (missing, truncated) = uncovered_rules_bounded(&owner.rules, rules, MAX_REPORTED_MISSING);
    err_not_held(user, missing, truncated, &owner.errors)
}

/// Upstream `EscalationAllowed`: `system:masters` may grant anything.
#[must_use]
pub fn escalation_allowed(user: UserInfo<'_>) -> bool {
    user.is_privileged()
}

/// Upstream `RoleEscalationAuthorized`: the configured authorizer allows
/// `escalate` on the role resource **as named by the request URL**
/// (`request_name` — `""` on a collection `CREATE`, the target name on
/// `UPDATE` / `PATCH`; never the body's `metadata.name`, which would let a
/// name-restricted `escalate` grant skip the coverage check on create).
#[must_use]
pub fn role_escalation_authorized<A: Authorize + ?Sized>(
    authz: &A,
    user: UserInfo<'_>,
    kind: RoleKind,
    request_namespace: &str,
    request_name: &str,
) -> bool {
    let namespace = match kind {
        RoleKind::Role => request_namespace,
        RoleKind::ClusterRole => "",
    };
    let attrs = ResourceAttrs::new(RBAC_GROUP, kind.resource()).name(request_name);
    authz
        .authorize_request(&AuthzRequest::resource(user, "escalate", namespace, attrs))
        .is_allowed()
}

/// Upstream `BindingAuthorized`: the configured authorizer allows `bind` on
/// the referenced role, checked in the binding (request) namespace (`""` for a
/// `ClusterRoleBinding`). An empty `roleRef.apiGroup` is presented as
/// `rbac.authorization.k8s.io` (upstream API defaulting runs before the
/// check), so group-sensitive authorizers never see the core group for an
/// RBAC role.
#[must_use]
pub fn binding_authorized<A: Authorize + ?Sized>(
    authz: &A,
    user: UserInfo<'_>,
    role_ref: &RoleRefSpec,
    binding_namespace: &str,
) -> bool {
    let Some(kind) = RoleKind::from_kind(&role_ref.kind) else {
        return false;
    };
    let group = defaulted_role_ref_group(&role_ref.api_group);
    let attrs = ResourceAttrs::new(group, kind.resource()).name(&role_ref.name);
    authz
        .authorize_request(&AuthzRequest::resource(
            user,
            "bind",
            binding_namespace,
            attrs,
        ))
        .is_allowed()
}

/// Upstream `fullAuthority` (`*` on `*.*` plus `*` on every URL).
#[must_use]
pub fn full_authority() -> Vec<Rule> {
    vec![
        Rule::new(["*"]).groups(["*"]).resources(["*"]),
        Rule::new(["*"]).urls(["*"]),
    ]
}

/// A `Role` / `ClusterRole` create or update under review.
#[derive(Clone, Copy, Debug)]
pub struct RoleWrite<'a> {
    /// `Role` or `ClusterRole`.
    pub kind: RoleKind,
    /// Request namespace from the URL (ignored for `ClusterRole`; upstream
    /// scopes `ConfirmNoEscalation` by the request context, not the body).
    pub request_namespace: &'a str,
    /// Request name from the URL: `""` on a collection `CREATE`, the target
    /// name on `UPDATE` / `PATCH` (used for the `escalate` check only).
    pub request_name: &'a str,
    /// Rules being granted (for an aggregated `ClusterRole`, its stored rules).
    pub rules: &'a [Rule],
    /// `true` if the `ClusterRole` sets an `aggregationRule`.
    pub has_aggregation_rule: bool,
}

const _: () = assert!(core::mem::size_of::<RoleWrite<'static>>() <= 64);

/// `Role` / `ClusterRole` create/update escalation check (upstream
/// `role/policybased` + `clusterrole/policybased`): `authz` is the configured
/// authorizer (chain) for the `escalate` shortcut, `snapshot` the RBAC rule
/// resolver for held-permission coverage.
///
/// # Errors
/// Upstream escalation error when the caller may not grant `write.rules` (or
/// may not set an `aggregationRule`).
pub fn check_role_write<A: Authorize + ?Sized>(
    authz: &A,
    snapshot: &RbacSnapshot,
    user: UserInfo<'_>,
    write: &RoleWrite<'_>,
) -> Result<(), EscalationError> {
    if escalation_allowed(user)
        || role_escalation_authorized(
            authz,
            user,
            write.kind,
            write.request_namespace,
            write.request_name,
        )
    {
        return Ok(());
    }
    let namespace = match write.kind {
        RoleKind::Role => write.request_namespace,
        RoleKind::ClusterRole => "",
    };
    confirm_no_escalation(snapshot, user, namespace, write.rules)?;
    if write.kind == RoleKind::ClusterRole
        && write.has_aggregation_rule
        && confirm_no_escalation(snapshot, user, "", &full_authority()).is_err()
    {
        return Err(err_aggregation());
    }
    Ok(())
}

/// A `RoleBinding` / `ClusterRoleBinding` create or update under review.
#[derive(Clone, Copy, Debug)]
pub struct BindingWrite<'a> {
    /// `RoleBinding` or `ClusterRoleBinding`.
    pub kind: BindingKind,
    /// Request namespace from the URL (upstream `storage.go` scopes by the
    /// request namespace; the body's `metadata.namespace` may still be
    /// empty). Ignored for a `ClusterRoleBinding`.
    pub request_namespace: &'a str,
    /// Referenced role.
    pub role_ref: &'a RoleRefSpec,
}

const _: () = assert!(core::mem::size_of::<BindingWrite<'static>>() <= 40);

/// Validates a binding write before any authorization shortcut: a
/// `RoleBinding` needs a request namespace and every binding a valid
/// [`validate_role_ref`]. Runs even for privileged callers and GC-only updates
/// (upstream validation precedes the escalation checks).
///
/// # Errors
/// [`EscalationErrorKind::InvalidBinding`].
pub fn validate_binding_write(write: &BindingWrite<'_>) -> Result<RoleKind, EscalationError> {
    if write.kind == BindingKind::RoleBinding && write.request_namespace.is_empty() {
        return Err(err_invalid(String::from(
            "metadata.namespace: Required value",
        )));
    }
    validate_role_ref(write.kind, write.role_ref).map_err(err_invalid)
}

/// `RoleBinding` / `ClusterRoleBinding` create/update escalation check
/// (upstream `rolebinding/policybased` + `clusterrolebinding/policybased`):
/// the binding is validated, then `authz` (configured authorizer chain) is
/// asked for `bind`, then `snapshot` coverage of the referenced rules.
///
/// # Errors
/// [`EscalationErrorKind::InvalidBinding`] for an invalid `roleRef` / missing
/// `RoleBinding` namespace, otherwise the upstream escalation error when the
/// caller may not bind `role_ref`.
pub fn check_binding_write<A: Authorize + ?Sized>(
    authz: &A,
    snapshot: &RbacSnapshot,
    user: UserInfo<'_>,
    write: &BindingWrite<'_>,
) -> Result<(), EscalationError> {
    validate_binding_write(write)?;
    let namespace = match write.kind {
        BindingKind::RoleBinding => write.request_namespace,
        BindingKind::ClusterRoleBinding => "",
    };
    if escalation_allowed(user) || binding_authorized(authz, user, write.role_ref, namespace) {
        return Ok(());
    }
    let rules = snapshot
        .role_ref_rules(write.role_ref, namespace)
        .map_err(err_unresolved)?;
    confirm_no_escalation(snapshot, user, namespace, rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakdown_and_cover_semantics() {
        let owner = [
            Rule::new(["*"]).groups([""]).resources(["*/status"]),
            Rule::new(["get"]).groups(["*"]).resources(["pods"]),
            Rule::new(["get"]).urls(["/apis/*"]),
        ];
        let owner: Vec<&Rule> = owner.iter().collect();
        let ok = [
            Rule::new(["update", "patch"])
                .groups([""])
                .resources(["pods/status", "nodes/status"]),
            Rule::new(["get"])
                .groups(["apps", ""])
                .resources(["pods"])
                .names(["a", "b"]),
            Rule::new(["get"]).urls(["/apis/apps", "/apis/*"]),
        ];
        assert!(covers(&owner, &ok));
        assert!(uncovered_rules(&owner, &ok).is_empty());
        let bad = [Rule::new(["list", "get"])
            .groups([""])
            .resources(["pods", "secrets"])];
        let missing = uncovered_rules(&owner, &bad);
        assert_eq!(missing.len(), 3);
        assert!(!covers(&owner, &bad));
        let compact = compact_rules(&missing);
        let mut lines: Vec<String> = compact.iter().map(compact_string).collect();
        lines.sort();
        assert_eq!(
            lines,
            vec![
                "{APIGroups:[\"\"], Resources:[\"pods\"], Verbs:[\"list\"]}",
                "{APIGroups:[\"\"], Resources:[\"secrets\"], Verbs:[\"list\" \"get\"]}",
            ]
        );
    }

    #[test]
    fn resource_names_cover_only_matching_or_unrestricted() {
        let owner = [Rule::new(["get"])
            .groups([""])
            .resources(["secrets"])
            .names(["a"])];
        let owner: Vec<&Rule> = owner.iter().collect();
        assert!(covers(
            &owner,
            &[Rule::new(["get"])
                .groups([""])
                .resources(["secrets"])
                .names(["a"])]
        ));
        assert!(!covers(
            &owner,
            &[Rule::new(["get"]).groups([""]).resources(["secrets"])]
        ));
        assert!(!covers(&owner, &[Rule::new(["get"]).urls(["/healthz"])]));
    }

    #[test]
    fn uncovered_rules_are_bounded_and_lazy() {
        let owner: Vec<&Rule> = Vec::new();
        let names: Vec<String> = (0..100).map(|i| format!("n{i}")).collect();
        let huge = [Rule::new(names.clone())
            .groups(names.clone())
            .resources(names.clone())
            .names(names)];
        let (missing, truncated) = uncovered_rules_bounded(&owner, &huge, 5);
        assert_eq!(missing.len(), 5);
        assert!(truncated);
        assert_eq!(uncovered_rules(&owner, &huge).len(), MAX_REPORTED_MISSING);
        let (all, more) = uncovered_rules_bounded(&owner, &[Rule::new(["get"]).urls(["/a"])], 5);
        assert_eq!(all.len(), 1);
        assert!(!more);
    }
}
