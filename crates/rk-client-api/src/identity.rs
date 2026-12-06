//! Authenticated caller [`Identity`] and per-request [`RequestContext`].
//!
//! Both `Loopback` (in-process) and `Remote` (HTTP/2 mTLS) transports carry a
//! [`RequestContext`] so converged single-binary control loops still execute the
//! full `AuthN(identity) -> AuthZ -> Admission -> Validation -> Audit` pipeline
//! (ADR-005 / Track 10 §2.2).

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;

use crate::error::ClientError;

fn is_valid_identity_component(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|c| matches!(c, ':' | '/' | '\\') || c.is_whitespace() || c.is_control())
}

fn validate_identity_component(label: &str, value: &str) -> Result<(), ClientError> {
    if !is_valid_identity_component(value) {
        return Err(ClientError::invalid_argument(format!(
            "invalid identity {label} {value:?}: must be non-empty and contain no ':', '/', '\\\\', whitespace, or control characters"
        )));
    }
    Ok(())
}

/// Built-in group assigned to every authenticated caller.
pub const GROUP_SYSTEM_AUTHENTICATED: &str = "system:authenticated";
/// Built-in group assigned to unauthenticated callers.
pub const GROUP_SYSTEM_UNAUTHENTICATED: &str = "system:unauthenticated";
/// Built-in superuser group (`system:masters`).
pub const GROUP_SYSTEM_MASTERS: &str = "system:masters";
/// Built-in group for kubelet node identities (`NodeAuthorizer`).
pub const GROUP_SYSTEM_NODES: &str = "system:nodes";
/// Built-in group covering all service accounts.
pub const GROUP_SYSTEM_SERVICE_ACCOUNTS: &str = "system:serviceaccounts";

/// Canonical anonymous username.
pub const USER_ANONYMOUS: &str = "system:anonymous";
/// Canonical scheduler username.
pub const USER_KUBE_SCHEDULER: &str = "system:kube-scheduler";
/// Canonical controller-manager username.
pub const USER_KUBE_CONTROLLER_MANAGER: &str = "system:kube-controller-manager";
/// Canonical kube-proxy username.
pub const USER_KUBE_PROXY: &str = "system:kube-proxy";
/// Canonical API server internal username.
pub const USER_APISERVER: &str = "system:apiserver";

/// Default `User-Agent` for in-process `kube-controller-manager` loops
/// (upstream `staging/src/k8s.io/client-go/rest/config.go:527-540`,
/// `DefaultKubernetesUserAgent`, whose prefix before `/` becomes the
/// `managedFields` manager `"kube-controller-manager"` via
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/create.go:259-284`).
pub const USER_AGENT_KUBE_CONTROLLER_MANAGER: &str = "kube-controller-manager/v1.37.3";
/// Default `User-Agent` for `kube-scheduler` (manager `"kube-scheduler"`).
pub const USER_AGENT_KUBE_SCHEDULER: &str = "kube-scheduler/v1.37.3";
/// Default `User-Agent` for `kubelet` (manager `"kubelet"`).
pub const USER_AGENT_KUBELET: &str = "kubelet/v1.37.3";
/// Default `User-Agent` for `kube-proxy` (manager `"kube-proxy"`).
pub const USER_AGENT_KUBE_PROXY: &str = "kube-proxy/v1.37.3";
/// Default `User-Agent` for `kube-apiserver` bootstrap / internal loopback
/// writes (manager `"kube-apiserver"`).
pub const USER_AGENT_KUBE_APISERVER: &str = "kube-apiserver/v1.37.3";

/// Prefix for node identities (`system:node:<node-name>`).
pub const NODE_USER_PREFIX: &str = "system:node:";
/// Prefix for service-account usernames (`system:serviceaccount:<ns>:<name>`).
pub const SERVICE_ACCOUNT_USER_PREFIX: &str = "system:serviceaccount:";
/// Prefix for namespace-scoped service-account groups (`system:serviceaccounts:<ns>`).
pub const SERVICE_ACCOUNT_GROUP_PREFIX: &str = "system:serviceaccounts:";

/// Authenticated Kubernetes caller principal (`user.Info` in upstream apiserver).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Identity {
    /// Authenticated username (e.g. `system:kube-scheduler`, `system:node:n1`).
    pub username: String,
    /// Optional stable unique identifier (e.g. service-account UID).
    pub uid: String,
    /// Group memberships evaluated by RBAC / `NodeAuthorizer`.
    pub groups: Vec<String>,
    /// Arbitrary extra attributes from authenticators (sorted by key).
    pub extra: BTreeMap<String, Vec<String>>,
}

impl Identity {
    /// Builds an identity with the given `username` and no groups/UID/extra attributes.
    #[must_use]
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            uid: String::new(),
            groups: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Canonical unauthenticated caller (`system:anonymous`, group `system:unauthenticated`).
    #[must_use]
    pub fn anonymous() -> Self {
        Self {
            username: USER_ANONYMOUS.to_owned(),
            uid: String::new(),
            groups: vec![GROUP_SYSTEM_UNAUTHENTICATED.to_owned()],
            extra: BTreeMap::new(),
        }
    }

    /// Canonical scheduler identity (`system:kube-scheduler`).
    #[must_use]
    pub fn kube_scheduler() -> Self {
        Self {
            username: USER_KUBE_SCHEDULER.to_owned(),
            uid: String::new(),
            groups: vec![GROUP_SYSTEM_AUTHENTICATED.to_owned()],
            extra: BTreeMap::new(),
        }
    }

    /// Canonical controller-manager identity (`system:kube-controller-manager`).
    #[must_use]
    pub fn kube_controller_manager() -> Self {
        Self {
            username: USER_KUBE_CONTROLLER_MANAGER.to_owned(),
            uid: String::new(),
            groups: vec![GROUP_SYSTEM_AUTHENTICATED.to_owned()],
            extra: BTreeMap::new(),
        }
    }

    /// Canonical kubelet node identity (`system:node:<node_name>`, groups
    /// `[system:nodes, system:authenticated]`).
    ///
    /// Validates `node_name` before assigning authenticated system groups:
    /// rejects empty strings, `:`, `/`, `\`, whitespace, and control characters
    /// so constructed principals always round-trip with [`Self::node_name`] and
    /// cannot forge or collide with other usernames.
    pub fn node(node_name: &str) -> Result<Self, ClientError> {
        validate_identity_component("node_name", node_name)?;
        let mut username = String::with_capacity(NODE_USER_PREFIX.len() + node_name.len());
        username.push_str(NODE_USER_PREFIX);
        username.push_str(node_name);
        Ok(Self {
            username,
            uid: String::new(),
            groups: vec![
                GROUP_SYSTEM_NODES.to_owned(),
                GROUP_SYSTEM_AUTHENTICATED.to_owned(),
            ],
            extra: BTreeMap::new(),
        })
    }

    /// Canonical kube-proxy identity (`system:kube-proxy`).
    #[must_use]
    pub fn kube_proxy() -> Self {
        Self {
            username: USER_KUBE_PROXY.to_owned(),
            uid: String::new(),
            groups: vec![GROUP_SYSTEM_AUTHENTICATED.to_owned()],
            extra: BTreeMap::new(),
        }
    }

    /// Canonical service-account identity (`system:serviceaccount:<namespace>:<name>`,
    /// groups `[system:serviceaccounts, system:serviceaccounts:<namespace>, system:authenticated]`).
    ///
    /// Validates both `namespace` and `name` before assigning authenticated
    /// system groups: rejects empty strings, `:`, `/`, `\`, whitespace, and
    /// control characters so constructed principals always round-trip with
    /// [`Self::service_account_parts`] and cannot forge or collide with other
    /// usernames or namespace groups.
    pub fn service_account(namespace: &str, name: &str) -> Result<Self, ClientError> {
        validate_identity_component("namespace", namespace)?;
        validate_identity_component("service_account", name)?;
        let mut username = String::with_capacity(
            SERVICE_ACCOUNT_USER_PREFIX.len() + namespace.len() + 1 + name.len(),
        );
        username.push_str(SERVICE_ACCOUNT_USER_PREFIX);
        username.push_str(namespace);
        username.push(':');
        username.push_str(name);

        let mut ns_group =
            String::with_capacity(SERVICE_ACCOUNT_GROUP_PREFIX.len() + namespace.len());
        ns_group.push_str(SERVICE_ACCOUNT_GROUP_PREFIX);
        ns_group.push_str(namespace);

        Ok(Self {
            username,
            uid: String::new(),
            groups: vec![
                GROUP_SYSTEM_SERVICE_ACCOUNTS.to_owned(),
                ns_group,
                GROUP_SYSTEM_AUTHENTICATED.to_owned(),
            ],
            extra: BTreeMap::new(),
        })
    }

    /// Canonical internal API server identity (`system:apiserver`, groups
    /// `[system:masters, system:authenticated]`).
    #[must_use]
    pub fn apiserver() -> Self {
        Self {
            username: USER_APISERVER.to_owned(),
            uid: String::new(),
            groups: vec![
                GROUP_SYSTEM_MASTERS.to_owned(),
                GROUP_SYSTEM_AUTHENTICATED.to_owned(),
            ],
            extra: BTreeMap::new(),
        }
    }

    /// Attaches a UID to this identity.
    #[must_use]
    pub fn with_uid(mut self, uid: impl Into<String>) -> Self {
        self.uid = uid.into();
        self
    }

    /// Appends a group if not already present.
    #[must_use]
    pub fn with_group(mut self, group: impl Into<String>) -> Self {
        let group = group.into();
        if !self.groups.iter().any(|g| g == &group) {
            self.groups.push(group);
        }
        self
    }

    /// Replaces the group list.
    #[must_use]
    pub fn with_groups(mut self, groups: Vec<String>) -> Self {
        self.groups = groups;
        self
    }

    /// Inserts or replaces an extra attribute key.
    #[must_use]
    pub fn with_extra(mut self, key: impl Into<String>, values: Vec<String>) -> Self {
        self.extra.insert(key.into(), values);
        self
    }

    /// Returns `true` when this identity is `system:anonymous`.
    #[inline]
    #[must_use]
    pub fn is_anonymous(&self) -> bool {
        self.username == USER_ANONYMOUS
    }

    /// Returns `true` when `self.groups` contains `group`.
    #[inline]
    #[must_use]
    pub fn in_group(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }

    /// Extracts `<node-name>` from `system:node:<node-name>` when present and
    /// valid (non-empty and free of `:`, `/`, `\`, whitespace, and controls).
    #[inline]
    #[must_use]
    pub fn node_name(&self) -> Option<&str> {
        self.username
            .strip_prefix(NODE_USER_PREFIX)
            .filter(|name| is_valid_identity_component(name))
    }

    /// Extracts `(namespace, name)` from `system:serviceaccount:<ns>:<name>`
    /// when both components are valid (non-empty and free of `:`, `/`, `\`,
    /// whitespace, and controls).
    #[inline]
    #[must_use]
    pub fn service_account_parts(&self) -> Option<(&str, &str)> {
        let rest = self.username.strip_prefix(SERVICE_ACCOUNT_USER_PREFIX)?;
        let (ns, name) = rest.split_once(':')?;
        if !is_valid_identity_component(ns) || !is_valid_identity_component(name) {
            return None;
        }
        Some((ns, name))
    }
}

/// Audit correlation identifier propagated across loopback and remote hops
/// (`Audit-ID` HTTP header).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AuditId(String);

impl AuditId {
    /// Creates an [`AuditId`] from any string-like value.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Underlying audit identifier string.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` when the identifier is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for AuditId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for AuditId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Display for AuditId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Distributed trace propagation metadata (W3C Trace Context compatible).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TraceContext {
    /// Trace identifier (e.g. 32 lowercase hex characters).
    pub trace_id: String,
    /// Parent span identifier (e.g. 16 lowercase hex characters).
    pub span_id: String,
    /// Whether trace sampling is enabled for this request.
    pub sampled: bool,
}

impl TraceContext {
    /// Creates a new [`TraceContext`].
    #[must_use]
    pub fn new(trace_id: impl Into<String>, span_id: impl Into<String>, sampled: bool) -> Self {
        Self {
            trace_id: trace_id.into(),
            span_id: span_id.into(),
            sampled,
        }
    }

    /// `true` when neither `trace_id` nor `span_id` is populated.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trace_id.is_empty() && self.span_id.is_empty()
    }
}

/// Per-request caller identity, impersonation, timeout, audit, and trace context.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RequestContext {
    /// Authenticated caller identity.
    pub identity: Identity,
    /// Optional **unverified** target identity requested via Kubernetes
    /// impersonation headers (`Impersonate-User` / `Impersonate-Group` /
    /// `Impersonate-Uid` / `Impersonate-Extra-*`).
    ///
    /// # Security
    /// Caller-supplied impersonation is **never** pre-authorized. Matching
    /// upstream `apiserver/pkg/endpoints/filters/impersonation/impersonation.go`,
    /// a server or loopback pipeline **must** authorize [`Self::caller_identity`]
    /// with the `impersonate` verb for the requested user, groups, UID, and
    /// extra attributes **before** switching request execution to the
    /// impersonated identity.
    pub impersonate: Option<Identity>,
    /// Optional end-to-end request timeout.
    pub timeout: Option<Duration>,
    /// Optional caller-supplied `Audit-ID`.
    pub audit_id: Option<AuditId>,
    /// HTTP `User-Agent` / component identifier (e.g. `rustkube-scheduler/v0.0.1`).
    pub user_agent: String,
    /// Optional distributed trace propagation metadata.
    pub trace: Option<TraceContext>,
}

impl RequestContext {
    /// Builds a [`RequestContext`] for the given authenticated [`Identity`].
    #[must_use]
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            impersonate: None,
            timeout: None,
            audit_id: None,
            user_agent: String::new(),
            trace: None,
        }
    }

    /// Requests caller impersonation of `target`.
    ///
    /// This only records the caller's impersonation request; the server or
    /// loopback pipeline must still authorize [`Self::caller_identity`] to
    /// `impersonate` `target` before switching execution to it.
    #[must_use]
    pub fn with_impersonate(mut self, target: Identity) -> Self {
        self.impersonate = Some(target);
        self
    }

    /// Sets an end-to-end request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Attaches an explicit [`AuditId`].
    #[must_use]
    pub fn with_audit_id(mut self, audit_id: impl Into<AuditId>) -> Self {
        self.audit_id = Some(audit_id.into());
        self
    }

    /// Sets the `User-Agent` string.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Attaches distributed trace propagation context.
    #[must_use]
    pub fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = Some(trace);
        self
    }

    /// Returns the authenticated caller identity (`&self.identity`).
    ///
    /// When [`Self::requested_impersonation`] is `Some(_)`, a server or loopback
    /// pipeline **must** authorize this caller identity to `impersonate` the
    /// requested user, groups, UID, and extra attributes (matching upstream
    /// `apiserver/pkg/endpoints/filters/impersonation/impersonation.go`) before
    /// switching execution to the impersonated identity.
    #[inline]
    #[must_use]
    pub fn caller_identity(&self) -> &Identity {
        &self.identity
    }

    /// Returns the caller-requested impersonation target, if any.
    ///
    /// # Security
    /// This identity is **not** pre-authorized. Callers in an API server or
    /// loopback pipeline must verify that [`Self::caller_identity`] holds
    /// `impersonate` permissions for the requested user/groups/UID/extra
    /// attributes before honoring it.
    #[inline]
    #[must_use]
    pub fn requested_impersonation(&self) -> Option<&Identity> {
        self.impersonate.as_ref()
    }

    /// Returns `true` when the caller requested impersonation on this request.
    ///
    /// Does **not** imply that impersonation has been authorized; see
    /// [`Self::requested_impersonation`].
    #[inline]
    #[must_use]
    pub fn is_impersonating(&self) -> bool {
        self.impersonate.is_some()
    }
}
