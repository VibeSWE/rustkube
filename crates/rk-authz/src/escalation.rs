//! `escalate` / `bind` prevention for RBAC object writes (upstream
//! `pkg/registry/rbac/{role,clusterrole,rolebinding,clusterrolebinding}/policybased`).
//!
//! Each check short-circuits exactly like upstream:
//! 1. `system:masters` (`EscalationAllowed`) may write anything;
//! 2. updates that only touch garbage-collection metadata
//!    (`IsOnlyMutatingGCFields`) are allowed;
//! 3. roles: the **configured authorizer chain** allows `escalate` on the role
//!    named by the *request URL* ([`RequestScope::name`], `""` on create —
//!    never the body's `metadata.name`); bindings: the chain allows `bind` on
//!    the referenced role in the *request* namespace. An earlier
//!    webhook / custom `Deny` therefore blocks the shortcut;
//! 4. otherwise the caller must already hold every granted rule according to
//!    the RBAC snapshot (`ConfirmNoEscalation`), and an `aggregationRule`
//!    needs full authority.
//!
//! The authorizer chain receives the **complete** authenticated identity
//! (`uid` and `extra` as well as name / groups) on both `escalate` and `bind`
//! checks, so webhook / custom authorizers keyed on them are honoured.
//!
//! Binding writes validate `roleRef` (`apiGroup` / `kind` / `name`, the name
//! as a path segment) for the binding kind and require a request namespace for
//! a `RoleBinding` **before** any shortcut (privileged caller, GC-only update);
//! the body's `metadata.namespace` may be empty (upstream `storage.go` scopes
//! by the request namespace). An empty `roleRef.apiGroup` reaches the `bind`
//! check as `rbac.authorization.k8s.io` (upstream defaulting).
//!
//! Failures are upstream `Forbidden` errors
//! (`roles.rbac.authorization.k8s.io "name" is forbidden: ...`).

use std::fmt;

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding};
use rk_authz_eval::escalation::{
    BindingWrite, RoleWrite, check_binding_write, check_role_write, validate_binding_write,
};
use rk_authz_eval::{
    AuthzRequest, BindingKind, Decision, EscalationError, EscalationErrorKind, RbacSnapshot,
    RoleKind, Rule,
};
use rk_client_api::Identity;

use crate::compile::{role_ref_spec, rules_from_policy};
use crate::sar::{Attributes, Authorizer, Subject};
use crate::user_info;

/// Request-URL scope of an RBAC write (upstream `RequestInfo`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestScope<'a> {
    /// Request namespace (`""` for cluster-scoped resources).
    pub namespace: &'a str,
    /// Request name: `""` on a collection `CREATE`, the target name on
    /// `UPDATE` / `PATCH`.
    pub name: &'a str,
}

impl<'a> RequestScope<'a> {
    /// A collection `CREATE` in `namespace`.
    #[must_use]
    pub const fn create(namespace: &'a str) -> Self {
        Self {
            namespace,
            name: "",
        }
    }

    /// An `UPDATE` / `PATCH` of `name` in `namespace`.
    #[must_use]
    pub const fn update(namespace: &'a str, name: &'a str) -> Self {
        Self { namespace, name }
    }
}

/// Adapts the configured chain to the kernel's [`rk_authz_eval::Authorize`],
/// carrying the full authenticated [`Subject`] (`uid` / `extra`) that the
/// kernel's RBAC projection ([`AuthzRequest`]) does not hold.
struct Chain<'a> {
    authz: &'a dyn Authorizer,
    subject: Subject<'a>,
}

impl<'a> Chain<'a> {
    fn new(authz: &'a dyn Authorizer, identity: &'a Identity) -> Self {
        Self {
            authz,
            subject: Subject::from_identity(identity),
        }
    }
}

impl rk_authz_eval::Authorize for Chain<'_> {
    fn authorize_request(&self, req: &AuthzRequest<'_>) -> Decision {
        // Upstream escalation checks authorize with the request's full
        // `user.Info` and `APIVersion: "*"`.
        self.authz.decide(&Attributes {
            uid: self.subject.uid,
            extra: self.subject.extra,
            api_version: "*",
            ..Attributes::new(*req)
        })
    }
}

#[derive(Debug)]
struct ForbiddenInner {
    resource: &'static str,
    name: String,
    source: EscalationError,
}

/// Upstream `Forbidden` status error for an RBAC write (boxed, 8 B).
#[derive(Debug)]
pub struct ForbiddenError(Box<ForbiddenInner>);

const _: () = assert!(core::mem::size_of::<ForbiddenError>() <= 24);

impl ForbiddenError {
    fn new(resource: &'static str, name: &str, source: EscalationError) -> Self {
        Self(Box::new(ForbiddenInner {
            resource,
            name: name.to_owned(),
            source,
        }))
    }

    /// Plural resource (`roles`, `clusterrolebindings`, …).
    #[must_use]
    pub fn resource(&self) -> &'static str {
        self.0.resource
    }

    /// Object name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Underlying escalation error.
    #[must_use]
    pub fn escalation(&self) -> &EscalationError {
        &self.0.source
    }

    /// Underlying error kind.
    #[must_use]
    pub fn kind(&self) -> EscalationErrorKind {
        self.0.source.kind()
    }
}

impl fmt::Display for ForbiddenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.rbac.authorization.k8s.io {:?} is forbidden: {}",
            self.0.resource, self.0.name, self.0.source
        )
    }
}

impl std::error::Error for ForbiddenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0.source)
    }
}

/// Objects carrying `ObjectMeta` (for `IsOnlyMutatingGCFields`).
trait HasMeta: Clone + PartialEq {
    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;
}

macro_rules! has_meta {
    ($($t:ty),*) => {$(
        impl HasMeta for $t {
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
        }
    )*};
}

has_meta!(Role, ClusterRole, RoleBinding, ClusterRoleBinding);

/// Upstream `IsOnlyMutatingGCFields`: `true` if `new` differs from `old` only
/// in `ownerReferences`, `finalizers`, `selfLink` or `managedFields`.
fn only_mutating_gc_fields<T: HasMeta>(old: &T, new: &T) -> bool {
    let mut copy = new.clone();
    let (old_meta, meta) = (old.meta(), copy.meta_mut());
    meta.owner_references.clone_from(&old_meta.owner_references);
    meta.finalizers.clone_from(&old_meta.finalizers);
    meta.self_link.clone_from(&old_meta.self_link);
    meta.managed_fields.clone_from(&old_meta.managed_fields);
    copy == *old
}

/// Upstream `rbacregistry.IsOnlyMutatingGCFields` for [`RoleBinding`].
#[must_use]
pub fn is_only_mutating_gc_fields_role_binding(old: &RoleBinding, new: &RoleBinding) -> bool {
    only_mutating_gc_fields(old, new)
}

/// Upstream `rbacregistry.IsOnlyMutatingGCFields` for [`ClusterRoleBinding`].
#[must_use]
pub fn is_only_mutating_gc_fields_cluster_role_binding(
    old: &ClusterRoleBinding,
    new: &ClusterRoleBinding,
) -> bool {
    only_mutating_gc_fields(old, new)
}

fn stored_rules(rules: Option<&[PolicyRule]>) -> Vec<Rule> {
    rules_from_policy(rules.unwrap_or_default())
}

fn role_write(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    object_name: &str,
    write: &RoleWrite<'_>,
) -> Result<(), ForbiddenError> {
    let chain = Chain::new(authz, identity);
    check_role_write(&chain, snapshot, chain.subject.info, write)
        .map_err(|e| ForbiddenError::new(write.kind.resource(), object_name, e))
}

/// `Role` create (`scope` = [`RequestScope::create`]) or the non-GC part of an
/// update (`scope` = [`RequestScope::update`]).
///
/// # Errors
/// Upstream `Forbidden` when the caller would escalate privileges.
pub fn check_role_create(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    role: &Role,
) -> Result<(), ForbiddenError> {
    let rules = stored_rules(role.rules.as_deref());
    role_write(
        authz,
        snapshot,
        identity,
        &role.metadata.name,
        &RoleWrite {
            kind: RoleKind::Role,
            request_namespace: scope.namespace,
            request_name: scope.name,
            rules: &rules,
            has_aggregation_rule: false,
        },
    )
}

/// `Role` update (`scope` = [`RequestScope::update`]).
///
/// # Errors
/// Upstream `Forbidden` when the caller would escalate privileges.
pub fn check_role_update(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    old: &Role,
    new: &Role,
) -> Result<(), ForbiddenError> {
    if identity_is_privileged(identity) || only_mutating_gc_fields(old, new) {
        return Ok(());
    }
    check_role_create(authz, snapshot, identity, scope, new)
}

/// `ClusterRole` create (an `aggregationRule` requires full authority).
///
/// # Errors
/// Upstream `Forbidden` when the caller would escalate privileges.
pub fn check_cluster_role_create(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    role: &ClusterRole,
) -> Result<(), ForbiddenError> {
    cluster_role_write(
        authz,
        snapshot,
        identity,
        scope,
        role,
        role.aggregation_rule.is_some(),
    )
}

fn cluster_role_write(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    role: &ClusterRole,
    has_aggregation_rule: bool,
) -> Result<(), ForbiddenError> {
    let rules = stored_rules(role.rules.as_deref());
    role_write(
        authz,
        snapshot,
        identity,
        &role.metadata.name,
        &RoleWrite {
            kind: RoleKind::ClusterRole,
            request_namespace: "",
            request_name: scope.name,
            rules: &rules,
            has_aggregation_rule,
        },
    )
}

/// `ClusterRole` update (an `aggregationRule` on either version requires full
/// authority).
///
/// # Errors
/// Upstream `Forbidden` when the caller would escalate privileges.
pub fn check_cluster_role_update(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    old: &ClusterRole,
    new: &ClusterRole,
) -> Result<(), ForbiddenError> {
    if identity_is_privileged(identity) || only_mutating_gc_fields(old, new) {
        return Ok(());
    }
    let has_aggregation = new.aggregation_rule.is_some() || old.aggregation_rule.is_some();
    cluster_role_write(authz, snapshot, identity, scope, new, has_aggregation)
}

fn identity_is_privileged(identity: &Identity) -> bool {
    user_info(identity).is_privileged()
}

/// A binding write: kind, request namespace and the referenced role.
struct Binding<'a> {
    kind: BindingKind,
    request_namespace: &'a str,
    object_name: &'a str,
    role_ref: rk_authz_eval::RoleRefSpec,
}

impl<'a> Binding<'a> {
    fn new(
        kind: BindingKind,
        request_namespace: &'a str,
        object_name: &'a str,
        role_ref: &rk_api_rbac::RoleRef,
    ) -> Self {
        Self {
            kind,
            request_namespace,
            object_name,
            role_ref: role_ref_spec(role_ref),
        }
    }

    fn write(&self) -> BindingWrite<'_> {
        BindingWrite {
            kind: self.kind,
            request_namespace: self.request_namespace,
            role_ref: &self.role_ref,
        }
    }

    fn forbidden(&self, e: rk_authz_eval::EscalationError) -> ForbiddenError {
        ForbiddenError::new(self.kind.resource(), self.object_name, e)
    }

    /// Validation only (runs before every shortcut).
    fn validate(&self) -> Result<(), ForbiddenError> {
        validate_binding_write(&self.write())
            .map(drop)
            .map_err(|e| self.forbidden(e))
    }

    /// Validation, then the `bind` / coverage checks.
    fn check(
        &self,
        authz: &dyn Authorizer,
        snapshot: &RbacSnapshot,
        identity: &Identity,
    ) -> Result<(), ForbiddenError> {
        let chain = Chain::new(authz, identity);
        check_binding_write(&chain, snapshot, chain.subject.info, &self.write())
            .map_err(|e| self.forbidden(e))
    }
}

/// `RoleBinding` create in the request namespace (`scope.namespace`; the
/// body's `metadata.namespace` may be empty).
///
/// # Errors
/// Upstream `Forbidden` when the binding is invalid or the caller may not
/// bind the referenced role.
pub fn check_role_binding_create(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    binding: &RoleBinding,
) -> Result<(), ForbiddenError> {
    Binding::new(
        BindingKind::RoleBinding,
        scope.namespace,
        &binding.metadata.name,
        &binding.role_ref,
    )
    .check(authz, snapshot, identity)
}

/// `RoleBinding` update. The request namespace and `roleRef` are validated
/// before the privileged-caller / GC-only shortcuts.
///
/// # Errors
/// Upstream `Forbidden` when the binding is invalid or the caller may not
/// bind the referenced role.
pub fn check_role_binding_update(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    scope: RequestScope<'_>,
    old: &RoleBinding,
    new: &RoleBinding,
) -> Result<(), ForbiddenError> {
    let binding = Binding::new(
        BindingKind::RoleBinding,
        scope.namespace,
        &new.metadata.name,
        &new.role_ref,
    );
    binding.validate()?;
    if identity_is_privileged(identity) || only_mutating_gc_fields(old, new) {
        return Ok(());
    }
    binding.check(authz, snapshot, identity)
}

/// `ClusterRoleBinding` create.
///
/// # Errors
/// Upstream `Forbidden` when the binding is invalid or the caller may not
/// bind the referenced role.
pub fn check_cluster_role_binding_create(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    binding: &ClusterRoleBinding,
) -> Result<(), ForbiddenError> {
    Binding::new(
        BindingKind::ClusterRoleBinding,
        "",
        &binding.metadata.name,
        &binding.role_ref,
    )
    .check(authz, snapshot, identity)
}

/// `ClusterRoleBinding` update. The `roleRef` is validated before the
/// privileged-caller / GC-only shortcuts.
///
/// # Errors
/// Upstream `Forbidden` when the binding is invalid or the caller may not
/// bind the referenced role.
pub fn check_cluster_role_binding_update(
    authz: &dyn Authorizer,
    snapshot: &RbacSnapshot,
    identity: &Identity,
    old: &ClusterRoleBinding,
    new: &ClusterRoleBinding,
) -> Result<(), ForbiddenError> {
    let binding = Binding::new(
        BindingKind::ClusterRoleBinding,
        "",
        &new.metadata.name,
        &new.role_ref,
    );
    binding.validate()?;
    if identity_is_privileged(identity) || only_mutating_gc_fields(old, new) {
        return Ok(());
    }
    binding.check(authz, snapshot, identity)
}
