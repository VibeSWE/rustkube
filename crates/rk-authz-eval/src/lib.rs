//! # `rk-authz-eval` — Tier 1 hot RBAC evaluator kernel (Track 04 §2.3)
//!
//! A zero-dependency, `opt-level = 3` kernel that answers "may this user do this?"
//! against an immutable, pre-indexed [`RbacSnapshot`] with **zero heap allocations
//! and zero storage reads** per decision.
//!
//! * [`SnapshotBuilder`] compiles roles (`Role` / `ClusterRole` rule sets) and
//!   bindings (`RoleBinding` / `ClusterRoleBinding`) into an [`RbacSnapshot`]:
//!   * every string (subjects, namespaces, API groups, resources, verbs, names,
//!     URLs) is interned once into a flat open-addressed string table;
//!   * `SubjectKey` (`User` / `Group` / `ServiceAccount` → username) × namespace
//!     scope (cluster-wide or one namespace) → deduplicated rule-set list;
//!   * per rule set, concrete `(apiGroup, resource[/subresource])` pairs map to a
//!     compact `u16` [`VerbMask`]; wildcard (`*`, `*/sub`), `resourceNames` and
//!     custom-verb rules fall back to a small residual list, and non-resource URL
//!     rules keep exact / trailing-`*` prefix matchers.
//! * [`RbacSnapshot::authorize`] mirrors upstream
//!   `plugin/pkg/auth/authorizer/rbac` exactly (`RuleAllows`, `appliesTo`,
//!   `VisitRulesFor`); the `system:masters` bypass is *not* part of RBAC — it is
//!   a separate first-in-chain privileged-group authorizer (`rk-authz`).
//! * [`RbacSnapshot::rules_for`] / [`RbacSnapshot::list_rules_for`] back
//!   `SelfSubjectRulesReview` and escalation checks; [`RbacSnapshot::explain`]
//!   reproduces upstream decision reasons for `SubjectAccessReview`.
//! * [`escalation`]: upstream `ConfirmNoEscalation` / `Covers` /
//!   `RoleEscalationAuthorized` / `BindingAuthorized` for `escalate` and `bind`
//!   privilege-escalation prevention.
//!
//! Zero dependencies, zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod escalation;
mod intern;
pub mod request;
pub mod rule;
pub mod snapshot;
pub mod verb;

pub use escalation::{Authorize, BindingWrite, EscalationError, EscalationErrorKind, RoleWrite};
pub use request::{AuthzRequest, Decision, ResourceAttrs, Target, UserInfo};
pub use rule::{
    BindingKind, BindingSpec, GROUP_KIND, RoleKind, RoleRefSpec, Rule, SERVICE_ACCOUNT_KIND,
    SubjectKey, SubjectSpec, USER_KIND, defaulted_role_ref_group, path_segment_violation,
    validate_role_ref,
};
pub use snapshot::{
    Explanation, MAX_INDEXED_PAIRS_PER_RULE, NonResourceRuleInfo, RbacSnapshot, ResourceRuleInfo,
    RuleListing, RulesFor, SnapshotBuilder, SnapshotError, SnapshotStats,
};
pub use verb::VerbMask;

/// `system:masters`: the privileged group that bypasses RBAC (upstream
/// `user.SystemPrivilegedGroup`).
pub const SYSTEM_MASTERS: &str = "system:masters";

/// Username prefix of ServiceAccount identities (`system:serviceaccount:<ns>:<name>`).
pub const SERVICE_ACCOUNT_USERNAME_PREFIX: &str = "system:serviceaccount:";

/// API group of the RBAC resources (`rbac.authorization.k8s.io`).
pub const RBAC_GROUP: &str = "rbac.authorization.k8s.io";
