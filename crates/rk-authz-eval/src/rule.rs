//! Owned RBAC inputs ([`Rule`], [`SubjectSpec`], [`BindingSpec`]) and the
//! upstream reference matchers (`rbacv1helpers.*Matches`, `appliesToUser`).
//!
//! These string-level matchers are the semantic definition the compiled
//! [`crate::RbacSnapshot`] index must reproduce; they also back the cold
//! [`crate::RbacSnapshot::explain`] path.

use crate::SERVICE_ACCOUNT_USERNAME_PREFIX;
use crate::request::{AuthzRequest, Target, UserInfo};

/// `rbacv1.UserKind`.
pub const USER_KIND: &str = "User";
/// `rbacv1.GroupKind`.
pub const GROUP_KIND: &str = "Group";
/// `rbacv1.ServiceAccountKind`.
pub const SERVICE_ACCOUNT_KIND: &str = "ServiceAccount";

/// Zero-dependency owned mirror of `rbac/v1.PolicyRule`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rule {
    /// `verbs` (`*` = all).
    pub verbs: Vec<String>,
    /// `apiGroups` (`""` = core, `*` = all).
    pub api_groups: Vec<String>,
    /// `resources` (`pods`, `pods/log`, `*/scale`, `*`).
    pub resources: Vec<String>,
    /// `resourceNames` (empty = any name).
    pub resource_names: Vec<String>,
    /// `nonResourceURLs` (exact, trailing-`*` prefix, or `*`).
    pub non_resource_urls: Vec<String>,
}

const _: () = assert!(core::mem::size_of::<Rule>() == 5 * core::mem::size_of::<Vec<String>>());

fn strings<I, S>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    items.into_iter().map(Into::into).collect()
}

impl Rule {
    /// Starts a rule with `verbs` (upstream `rbacv1helpers.NewRule`).
    #[must_use]
    pub fn new<I, S>(verbs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            verbs: strings(verbs),
            ..Self::default()
        }
    }

    /// Sets `apiGroups`.
    #[must_use]
    pub fn groups<I, S>(mut self, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.api_groups = strings(groups);
        self
    }

    /// Sets `resources`.
    #[must_use]
    pub fn resources<I, S>(mut self, resources: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.resources = strings(resources);
        self
    }

    /// Sets `resourceNames`.
    #[must_use]
    pub fn names<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.resource_names = strings(names);
        self
    }

    /// Sets `nonResourceURLs`.
    #[must_use]
    pub fn urls<I, S>(mut self, urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.non_resource_urls = strings(urls);
        self
    }

    /// Upstream `rbac.RuleAllows`: string-level reference semantics.
    #[must_use]
    pub fn allows(&self, req: &AuthzRequest<'_>) -> bool {
        if !verb_matches(self, req.verb) {
            return false;
        }
        match req.target {
            Target::Resource(attrs) => {
                api_group_matches(self, attrs.group)
                    && resource_matches(self, attrs.resource, attrs.subresource)
                    && resource_name_matches(self, attrs.name)
            }
            Target::NonResource { path } => non_resource_url_matches(self, path),
        }
    }
    /// Upstream `rbac.RuleAllows` for a resource request whose subresource
    /// contains non-UTF-8 raw bytes (e.g. a legacy `Impersonate-Extra-*` key
    /// decoded from `%ff`, upstream `impersonation.go:204-210`).
    ///
    /// Every stored RBAC `PolicyRule.resources` entry is valid UTF-8, so exact
    /// `resource/subresource` and `*/subresource` comparisons against non-UTF-8
    /// bytes can never match; only wildcard `resources: ["*"]` matches.
    #[must_use]
    pub fn allows_non_utf8_subresource(&self, req: &AuthzRequest<'_>) -> bool {
        if !verb_matches(self, req.verb) {
            return false;
        }
        match req.target {
            Target::Resource(attrs) => {
                api_group_matches(self, attrs.group)
                    && self.resources.iter().any(|r| r == "*")
                    && resource_name_matches(self, attrs.name)
            }
            Target::NonResource { path } => non_resource_url_matches(self, path),
        }
    }
}

/// Upstream `rbacv1helpers.VerbMatches`.
#[must_use]
pub fn verb_matches(rule: &Rule, verb: &str) -> bool {
    rule.verbs.iter().any(|v| v == "*" || v == verb)
}

/// Upstream `rbacv1helpers.APIGroupMatches`.
#[must_use]
pub fn api_group_matches(rule: &Rule, group: &str) -> bool {
    rule.api_groups.iter().any(|g| g == "*" || g == group)
}

/// `rule_resource == resource + "/" + subresource` (or `== resource` when
/// `subresource` is empty) without allocating the combined string.
#[must_use]
pub fn combined_resource_eq(rule_resource: &str, resource: &str, subresource: &str) -> bool {
    if subresource.is_empty() {
        return rule_resource == resource;
    }
    rule_resource.len() == resource.len() + 1 + subresource.len()
        && rule_resource.starts_with(resource)
        && rule_resource.as_bytes().get(resource.len()) == Some(&b'/')
        && rule_resource.ends_with(subresource)
}

/// Upstream `rbacv1helpers.ResourceMatches`: `*`, exact `resource[/subresource]`,
/// or `*/subresource`. Note that `pods/*` is **not** a wildcard upstream.
#[must_use]
pub fn resource_matches(rule: &Rule, resource: &str, subresource: &str) -> bool {
    rule.resources.iter().any(|r| {
        r == "*"
            || combined_resource_eq(r, resource, subresource)
            || (!subresource.is_empty()
                && r.len() == subresource.len() + 2
                && r.starts_with("*/")
                && r.ends_with(subresource))
    })
}

/// Upstream `rbacv1helpers.ResourceNameMatches`: empty `resourceNames` matches
/// any name; otherwise the request name must equal one of them (so an empty
/// request name — `list`, `watch`, `create` — never matches a restricted rule).
#[must_use]
pub fn resource_name_matches(rule: &Rule, name: &str) -> bool {
    rule.resource_names.is_empty() || rule.resource_names.iter().any(|n| n == name)
}

/// Upstream `rbacv1helpers.NonResourceURLMatches`.
#[must_use]
pub fn non_resource_url_matches(rule: &Rule, path: &str) -> bool {
    rule.non_resource_urls.iter().any(|u| {
        u == "*" || u == path || (u.ends_with('*') && path.starts_with(u.trim_end_matches('*')))
    })
}

/// `rbac/v1.Subject` (owned).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubjectSpec {
    /// `User`, `Group` or `ServiceAccount`.
    pub kind: String,
    /// Subject name.
    pub name: String,
    /// ServiceAccount namespace (defaults to the binding namespace).
    pub namespace: String,
}

const _: () = assert!(core::mem::size_of::<SubjectSpec>() == 3 * core::mem::size_of::<String>());

impl SubjectSpec {
    /// A `User` subject.
    #[must_use]
    pub fn user(name: impl Into<String>) -> Self {
        Self {
            kind: USER_KIND.into(),
            name: name.into(),
            namespace: String::new(),
        }
    }

    /// A `Group` subject.
    #[must_use]
    pub fn group(name: impl Into<String>) -> Self {
        Self {
            kind: GROUP_KIND.into(),
            name: name.into(),
            namespace: String::new(),
        }
    }

    /// A `ServiceAccount` subject (`namespace` may be empty inside a
    /// `RoleBinding` to default to the binding namespace).
    #[must_use]
    pub fn service_account(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: SERVICE_ACCOUNT_KIND.into(),
            name: name.into(),
            namespace: namespace.into(),
        }
    }
}

/// Resolved RBAC subject key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubjectKey<'a> {
    /// Matches `user.name`.
    User(&'a str),
    /// Matches any of `user.groups`.
    Group(&'a str),
    /// Matches username `system:serviceaccount:<namespace>:<name>`.
    ServiceAccount {
        /// ServiceAccount namespace (never empty).
        namespace: &'a str,
        /// ServiceAccount name.
        name: &'a str,
    },
}

impl<'a> SubjectKey<'a> {
    /// Resolves a binding subject (upstream `appliesToUser` preconditions):
    /// unknown kinds and ServiceAccounts without any namespace resolve to `None`.
    #[must_use]
    pub fn resolve(subject: &'a SubjectSpec, binding_namespace: &'a str) -> Option<Self> {
        match subject.kind.as_str() {
            USER_KIND => Some(Self::User(&subject.name)),
            GROUP_KIND => Some(Self::Group(&subject.name)),
            SERVICE_ACCOUNT_KIND => {
                let namespace = if subject.namespace.is_empty() {
                    binding_namespace
                } else {
                    subject.namespace.as_str()
                };
                (!namespace.is_empty()).then_some(Self::ServiceAccount {
                    namespace,
                    name: &subject.name,
                })
            }
            _ => None,
        }
    }

    /// Upstream `appliesToUser`.
    #[must_use]
    pub fn applies_to(self, user: UserInfo<'_>) -> bool {
        match self {
            Self::User(name) => user.name == name,
            Self::Group(group) => user.in_group(group),
            Self::ServiceAccount { namespace, name } => {
                service_account_username_matches(namespace, name, user.name)
            }
        }
    }
}

/// Upstream `serviceaccount.MatchesUsername` (allocation-free).
#[must_use]
pub fn service_account_username_matches(namespace: &str, name: &str, username: &str) -> bool {
    username
        .strip_prefix(SERVICE_ACCOUNT_USERNAME_PREFIX)
        .and_then(|rest| rest.strip_prefix(namespace))
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|rest| rest == name)
}

/// Kind of a rule-set owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RoleKind {
    /// Namespaced `Role`.
    Role,
    /// Cluster-scoped `ClusterRole`.
    ClusterRole,
}

impl RoleKind {
    /// `Role` / `ClusterRole`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Role => "Role",
            Self::ClusterRole => "ClusterRole",
        }
    }

    /// Plural resource (`roles` / `clusterroles`).
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::Role => "roles",
            Self::ClusterRole => "clusterroles",
        }
    }

    /// Parses a `roleRef.kind`.
    #[must_use]
    pub fn from_kind(kind: &str) -> Option<Self> {
        match kind {
            "Role" => Some(Self::Role),
            "ClusterRole" => Some(Self::ClusterRole),
            _ => None,
        }
    }
}

/// `rbac/v1.RoleRef` (owned).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RoleRefSpec {
    /// `apiGroup` (`rbac.authorization.k8s.io`).
    pub api_group: String,
    /// `Role` or `ClusterRole`.
    pub kind: String,
    /// Referenced role name.
    pub name: String,
}

const _: () = assert!(core::mem::size_of::<RoleRefSpec>() == 3 * core::mem::size_of::<String>());

impl RoleRefSpec {
    /// A `ClusterRole` reference.
    #[must_use]
    pub fn cluster_role(name: impl Into<String>) -> Self {
        Self {
            api_group: crate::RBAC_GROUP.into(),
            kind: RoleKind::ClusterRole.as_str().into(),
            name: name.into(),
        }
    }

    /// A `Role` reference.
    #[must_use]
    pub fn role(name: impl Into<String>) -> Self {
        Self {
            api_group: crate::RBAC_GROUP.into(),
            kind: RoleKind::Role.as_str().into(),
            name: name.into(),
        }
    }
}

/// Kind of a binding (preserved across the compiler boundary so an empty
/// `RoleBinding` namespace is never mistaken for cluster scope).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BindingKind {
    /// Namespaced `RoleBinding` (fail-closed default: requires a namespace).
    #[default]
    RoleBinding,
    /// Cluster-scoped `ClusterRoleBinding`.
    ClusterRoleBinding,
}

impl BindingKind {
    /// `RoleBinding` / `ClusterRoleBinding`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoleBinding => "RoleBinding",
            Self::ClusterRoleBinding => "ClusterRoleBinding",
        }
    }

    /// Plural resource (`rolebindings` / `clusterrolebindings`).
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::RoleBinding => "rolebindings",
            Self::ClusterRoleBinding => "clusterrolebindings",
        }
    }

    /// `roleRef.kind` values this binding kind may reference (upstream
    /// `ValidateRoleBinding` / `ValidateClusterRoleBinding`).
    #[must_use]
    pub const fn allowed_role_kinds(self) -> &'static [&'static str] {
        match self {
            Self::RoleBinding => &["Role", "ClusterRole"],
            Self::ClusterRoleBinding => &["ClusterRole"],
        }
    }
}

#[cold]
#[inline(never)]
fn unsupported_value(field: &str, value: &str, supported: &[&str]) -> String {
    let mut msg = String::with_capacity(64 + value.len());
    msg.push_str(field);
    msg.push_str(": Unsupported value: ");
    go_quote_into(&mut msg, value);
    msg.push_str(": supported values: ");
    for (i, s) in supported.iter().enumerate() {
        if i > 0 {
            msg.push_str(", ");
        }
        go_quote_into(&mut msg, s);
    }
    msg
}

/// Upstream `path.IsValidPathSegmentName` (`ValidateRBACName`): the first
/// violation, if any (`may not be '..'`, `may not contain '/'`, …).
#[must_use]
pub fn path_segment_violation(name: &str) -> Option<&'static str> {
    match name {
        "." => return Some("may not be '.'"),
        ".." => return Some("may not be '..'"),
        _ => {}
    }
    if name.contains('/') {
        Some("may not contain '/'")
    } else if name.contains('%') {
        Some("may not contain '%'")
    } else {
        None
    }
}

/// Upstream defaulting of `roleRef.apiGroup` (`pkg/apis/rbac/v1/defaults.go`
/// `SetDefaults_RoleRef`): an empty group means `rbac.authorization.k8s.io`.
#[must_use]
pub fn defaulted_role_ref_group(api_group: &str) -> &str {
    if api_group.is_empty() {
        crate::RBAC_GROUP
    } else {
        api_group
    }
}

#[cold]
#[inline(never)]
fn invalid_role_ref_name(name: &str, detail: &str) -> String {
    let mut msg = String::with_capacity(48 + name.len() + detail.len());
    msg.push_str("roleRef.name: Invalid value: ");
    go_quote_into(&mut msg, name);
    msg.push_str(": ");
    msg.push_str(detail);
    msg
}

/// Validates a `roleRef` for `binding` (upstream `ValidateRoleBinding` /
/// `ValidateClusterRoleBinding` `roleRef` checks, consistent with
/// `rk-api-rbac` validation): `apiGroup` must be `""` (defaulted to
/// `rbac.authorization.k8s.io`, see [`defaulted_role_ref_group`]) or
/// `rbac.authorization.k8s.io`, `kind` must be `Role` / `ClusterRole` for a
/// `RoleBinding` and `ClusterRole` for a `ClusterRoleBinding`, and `name` must
/// be a non-empty valid path segment ([`path_segment_violation`]).
///
/// # Errors
/// Upstream-style field error text for the first violated constraint.
pub fn validate_role_ref(binding: BindingKind, role_ref: &RoleRefSpec) -> Result<RoleKind, String> {
    if !role_ref.api_group.is_empty() && role_ref.api_group != crate::RBAC_GROUP {
        return Err(unsupported_value(
            "roleRef.apiGroup",
            &role_ref.api_group,
            &[crate::RBAC_GROUP],
        ));
    }
    let allowed = binding.allowed_role_kinds();
    let kind =
        RoleKind::from_kind(&role_ref.kind).filter(|_| allowed.contains(&role_ref.kind.as_str()));
    let Some(kind) = kind else {
        return Err(unsupported_value("roleRef.kind", &role_ref.kind, allowed));
    };
    if role_ref.name.is_empty() {
        return Err(String::from("roleRef.name: Required value"));
    }
    if let Some(detail) = path_segment_violation(&role_ref.name) {
        return Err(invalid_role_ref_name(&role_ref.name, detail));
    }
    Ok(kind)
}

/// A `RoleBinding` or `ClusterRoleBinding` (explicit [`BindingKind`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindingSpec {
    /// Binding kind.
    pub kind: BindingKind,
    /// Binding name.
    pub name: String,
    /// Binding namespace (required for a `RoleBinding`, ignored for a
    /// `ClusterRoleBinding`).
    pub namespace: String,
    /// Referenced role.
    pub role_ref: RoleRefSpec,
    /// Bound subjects.
    pub subjects: Vec<SubjectSpec>,
}

const _: () = assert!(core::mem::size_of::<BindingSpec>() <= 176);

impl BindingSpec {
    /// A `ClusterRoleBinding`.
    #[must_use]
    pub fn cluster(
        name: impl Into<String>,
        role_ref: RoleRefSpec,
        subjects: Vec<SubjectSpec>,
    ) -> Self {
        Self {
            kind: BindingKind::ClusterRoleBinding,
            name: name.into(),
            namespace: String::new(),
            role_ref,
            subjects,
        }
    }

    /// A `RoleBinding` in `namespace`.
    #[must_use]
    pub fn namespaced(
        namespace: impl Into<String>,
        name: impl Into<String>,
        role_ref: RoleRefSpec,
        subjects: Vec<SubjectSpec>,
    ) -> Self {
        Self {
            kind: BindingKind::RoleBinding,
            name: name.into(),
            namespace: namespace.into(),
            role_ref,
            subjects,
        }
    }

    /// `true` for a `ClusterRoleBinding`.
    #[must_use]
    pub fn is_cluster(&self) -> bool {
        self.kind == BindingKind::ClusterRoleBinding
    }

    /// Namespace that scopes this binding's grants and defaults its
    /// ServiceAccount subjects: the binding namespace for a `RoleBinding`,
    /// `""` for a `ClusterRoleBinding`.
    #[must_use]
    pub fn scope_namespace(&self) -> &str {
        match self.kind {
            BindingKind::RoleBinding => &self.namespace,
            BindingKind::ClusterRoleBinding => "",
        }
    }

    /// Validates the binding before any grant is published: a `RoleBinding`
    /// needs a namespace and every binding a valid [`validate_role_ref`].
    ///
    /// # Errors
    /// Upstream-style field error text.
    pub fn validate(&self) -> Result<RoleKind, String> {
        if self.kind == BindingKind::RoleBinding && self.namespace.is_empty() {
            return Err(String::from("metadata.namespace: Required value"));
        }
        validate_role_ref(self.kind, &self.role_ref)
    }

    /// Upstream `appliesTo`: the first subject that applies to `user`, if any.
    #[must_use]
    pub fn applicable_subject(&self, user: UserInfo<'_>) -> Option<&SubjectSpec> {
        let scope = self.scope_namespace();
        self.subjects
            .iter()
            .find(|s| SubjectKey::resolve(s, scope).is_some_and(|k| k.applies_to(user)))
    }
}

/// Go `%q` quoting of one string (`strconv.Quote`, ASCII control escapes).
pub(crate) fn go_quote_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 || u32::from(c) == 0x7f => {
                push_hex_escape(out, u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_hex_escape(out: &mut String, v: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\x");
    for shift in [4u32, 0] {
        let nibble = usize::try_from((v >> shift) & 0xf).unwrap_or(0);
        out.push(char::from(HEX.get(nibble).copied().unwrap_or(b'0')));
    }
}

/// Go `%q` of one string.
#[must_use]
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    go_quote_into(&mut out, s);
    out
}

/// Go `%q` of a `[]string` (`["a" "b"]`).
#[must_use]
pub fn go_quote_list<S: AsRef<str>>(items: &[S]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        go_quote_into(&mut out, s.as_ref());
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ResourceAttrs;

    #[test]
    fn subresource_semantics_match_upstream() {
        let r = |res: &str| Rule::new(["get"]).groups([""]).resources([res]);
        assert!(resource_matches(&r("pods/log"), "pods", "log"));
        assert!(resource_matches(&r("*/log"), "pods", "log"));
        assert!(resource_matches(&r("*"), "pods", "log"));
        assert!(!resource_matches(&r("pods"), "pods", "log"));
        assert!(!resource_matches(&r("pods/*"), "pods", "log"));
        assert!(!resource_matches(&r("*/log"), "pods", ""));
        assert!(resource_matches(&r("*/x"), "*/x", ""));
        assert!(!resource_matches(&r("pods/log"), "pods", ""));
    }

    #[test]
    fn non_resource_urls_match_upstream() {
        let r = |u: &str| Rule::new(["get"]).urls([u]);
        assert!(non_resource_url_matches(&r("*"), "/anything"));
        assert!(non_resource_url_matches(&r("/apis/*"), "/apis/apps/v1"));
        assert!(non_resource_url_matches(&r("/apis/*"), "/apis/"));
        assert!(!non_resource_url_matches(&r("/apis/*"), "/apis"));
        assert!(non_resource_url_matches(&r("/healthz"), "/healthz"));
        assert!(!non_resource_url_matches(&r("/healthz"), "/healthz/etcd"));
    }

    #[test]
    fn service_account_resolution() {
        let sa = SubjectSpec::service_account("", "builder");
        assert_eq!(SubjectKey::resolve(&sa, ""), None);
        let key = SubjectKey::resolve(&sa, "ci").unwrap();
        let groups: Vec<String> = Vec::new();
        assert!(key.applies_to(UserInfo::new("system:serviceaccount:ci:builder", &groups)));
        assert!(!key.applies_to(UserInfo::new("system:serviceaccount:ci:builder2", &groups)));
        assert!(!key.applies_to(UserInfo::new("system:serviceaccount:cix:builder", &groups)));
        let bogus = SubjectSpec {
            kind: "Robot".into(),
            ..SubjectSpec::default()
        };
        assert_eq!(SubjectKey::resolve(&bogus, "ci"), None);
    }

    #[test]
    fn rule_allows_resource_names() {
        let groups: Vec<String> = Vec::new();
        let user = UserInfo::new("u", &groups);
        let rule = Rule::new(["get", "list"])
            .groups([""])
            .resources(["secrets"])
            .names(["a"]);
        let get_a = AuthzRequest::resource(
            user,
            "get",
            "ns",
            ResourceAttrs::new("", "secrets").name("a"),
        );
        let list = AuthzRequest::resource(user, "list", "ns", ResourceAttrs::new("", "secrets"));
        assert!(rule.allows(&get_a));
        assert!(!rule.allows(&list));
    }

    #[test]
    fn role_ref_validation_matches_upstream() {
        let rb = BindingKind::RoleBinding;
        let crb = BindingKind::ClusterRoleBinding;
        assert_eq!(
            validate_role_ref(rb, &RoleRefSpec::role("r")),
            Ok(RoleKind::Role)
        );
        assert_eq!(
            validate_role_ref(crb, &RoleRefSpec::cluster_role("c")),
            Ok(RoleKind::ClusterRole)
        );
        let mut bare = RoleRefSpec::cluster_role("c");
        bare.api_group.clear();
        assert_eq!(validate_role_ref(rb, &bare), Ok(RoleKind::ClusterRole));
        assert_eq!(
            validate_role_ref(crb, &RoleRefSpec::role("r")).unwrap_err(),
            "roleRef.kind: Unsupported value: \"Role\": supported values: \"ClusterRole\""
        );
        let mut foreign = RoleRefSpec::role("r");
        foreign.api_group = "evil.example.com".into();
        assert!(
            validate_role_ref(rb, &foreign)
                .unwrap_err()
                .starts_with("roleRef.apiGroup")
        );
        assert_eq!(
            validate_role_ref(rb, &RoleRefSpec::role("")).unwrap_err(),
            "roleRef.name: Required value"
        );
        for (name, detail) in [
            ("..", "may not be '..'"),
            (".", "may not be '.'"),
            ("a/b", "may not contain '/'"),
            ("a%b", "may not contain '%'"),
        ] {
            assert_eq!(
                validate_role_ref(rb, &RoleRefSpec::role(name)).unwrap_err(),
                format!("roleRef.name: Invalid value: {}: {detail}", go_quote(name)),
                "{name}"
            );
            assert!(validate_role_ref(crb, &RoleRefSpec::cluster_role(name)).is_err());
        }
        assert_eq!(
            validate_role_ref(rb, &RoleRefSpec::role("a..b")),
            Ok(RoleKind::Role)
        );
        assert_eq!(defaulted_role_ref_group(""), crate::RBAC_GROUP);
        assert_eq!(defaulted_role_ref_group("x.io"), "x.io");
        let mut bogus = RoleRefSpec::role("r");
        bogus.kind = "Bogus".into();
        assert!(validate_role_ref(rb, &bogus).is_err());
        let empty_ns = BindingSpec::namespaced("", "b", RoleRefSpec::role("r"), vec![]);
        assert_eq!(
            empty_ns.validate().unwrap_err(),
            "metadata.namespace: Required value"
        );
        let mut crb_spec = BindingSpec::cluster("b", RoleRefSpec::cluster_role("c"), vec![]);
        crb_spec.namespace = "ignored".into();
        assert_eq!(crb_spec.scope_namespace(), "");
        assert!(crb_spec.validate().is_ok());
        assert_eq!(BindingSpec::default().kind, BindingKind::RoleBinding);
    }

    #[test]
    fn empty_non_resource_url_is_an_exact_match() {
        let r = Rule::new(["get"]).urls([""]);
        assert!(non_resource_url_matches(&r, ""));
        assert!(!non_resource_url_matches(&r, "/healthz"));
        let stars = Rule::new(["get"]).urls(["**"]);
        assert!(non_resource_url_matches(&stars, "/anything"));
        assert!(non_resource_url_matches(&stars, ""));
    }

    #[test]
    fn go_quoting() {
        assert_eq!(go_quote("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\x01\"");
        assert_eq!(go_quote_list(&["a", "b"]), "[\"a\" \"b\"]");
        assert_eq!(go_quote_list::<&str>(&[]), "[]");
    }
}
