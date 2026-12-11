//! `escalate` / `bind` prevention on `rbac/v1` objects.

use std::sync::{Arc, Mutex};

use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_authz::bootstrap::user;
use rk_authz::escalation::{
    ForbiddenError, RequestScope, check_cluster_role_binding_create,
    check_cluster_role_binding_update, check_cluster_role_create, check_cluster_role_update,
    check_role_binding_create, check_role_binding_update, check_role_create, check_role_update,
};
use rk_authz::{Attributes, Authorizer, AuthorizerChain, Decision, RbacSnapshot};
use rk_authz_eval::EscalationErrorKind;
use rk_client_api::Identity;

use crate::{aggregated_role, cluster_role, crb, identity, rb, realistic_cache, role, rule};

const AUTH: &str = "system:authenticated";

// Thin wrappers: the RBAC snapshot doubles as the configured authorizer and
// the request scope is derived from the object (collection create / update).

fn role_create(snap: &RbacSnapshot, id: &Identity, r: &Role) -> Result<(), ForbiddenError> {
    check_role_create(
        snap,
        snap,
        id,
        RequestScope::create(&r.metadata.namespace),
        r,
    )
}

fn role_update(
    snap: &RbacSnapshot,
    id: &Identity,
    old: &Role,
    new: &Role,
) -> Result<(), ForbiddenError> {
    let scope = RequestScope::update(&new.metadata.namespace, &new.metadata.name);
    check_role_update(snap, snap, id, scope, old, new)
}

fn cluster_role_create(
    snap: &RbacSnapshot,
    id: &Identity,
    r: &ClusterRole,
) -> Result<(), ForbiddenError> {
    check_cluster_role_create(snap, snap, id, RequestScope::create(""), r)
}

fn cluster_role_update(
    snap: &RbacSnapshot,
    id: &Identity,
    old: &ClusterRole,
    new: &ClusterRole,
) -> Result<(), ForbiddenError> {
    let scope = RequestScope::update("", &new.metadata.name);
    check_cluster_role_update(snap, snap, id, scope, old, new)
}

fn role_binding_create(
    snap: &RbacSnapshot,
    id: &Identity,
    b: &RoleBinding,
) -> Result<(), ForbiddenError> {
    check_role_binding_create(
        snap,
        snap,
        id,
        RequestScope::create(&b.metadata.namespace),
        b,
    )
}

fn role_binding_update(
    snap: &RbacSnapshot,
    id: &Identity,
    old: &RoleBinding,
    new: &RoleBinding,
) -> Result<(), ForbiddenError> {
    let scope = RequestScope::update(&new.metadata.namespace, &new.metadata.name);
    check_role_binding_update(snap, snap, id, scope, old, new)
}

fn cluster_role_binding_create(
    snap: &RbacSnapshot,
    id: &Identity,
    b: &ClusterRoleBinding,
) -> Result<(), ForbiddenError> {
    check_cluster_role_binding_create(snap, snap, id, b)
}

#[test]
fn role_create_requires_held_rules_or_escalate() {
    let mut cache = realistic_cache();
    cache.upsert_cluster_role(cluster_role(
        "role-escalator",
        &[],
        vec![rule(
            &["escalate"],
            &["rbac.authorization.k8s.io"],
            &["roles"],
        )],
    ));
    cache.upsert_role_binding(rb(
        "ml",
        "esc",
        "ClusterRole",
        "role-escalator",
        vec![user("eve")],
    ));
    let snap = cache.compile();
    let admin = identity("alice", &[AUTH, "payments-admins"]);
    let pods_role = role(
        "payments",
        "pods",
        vec![
            rule(&["get"], &[""], &["pods", "pods/log"]),
            rule(&["delete"], &[""], &["pods"]),
        ],
    );
    assert!(
        role_create(&snap, &admin, &pods_role).is_ok(),
        "admin holds edit's pod rules"
    );
    let node_role = role("payments", "nodes", vec![rule(&["get"], &[""], &["nodes"])]);
    let err = role_create(&snap, &admin, &node_role).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert_eq!(
        err.to_string(),
        "roles.rbac.authorization.k8s.io \"nodes\" is forbidden: user \"alice\" (groups=[\"system:authenticated\" \"payments-admins\"]) is attempting to grant RBAC permissions not currently held:\n{APIGroups:[\"\"], Resources:[\"nodes\"], Verbs:[\"get\"]}"
    );
    // Same rules in a namespace the admin does not administer.
    let elsewhere = role("search", "pods", vec![rule(&["get"], &[""], &["pods"])]);
    assert!(role_create(&snap, &admin, &elsewhere).is_err());
    // Explicit `escalate` on roles in `ml`.
    let eve = identity("eve", &[AUTH]);
    let ml_nodes = role("ml", "nodes", vec![rule(&["*"], &["*"], &["*"])]);
    assert!(role_create(&snap, &eve, &ml_nodes).is_ok());
    assert!(
        role_create(
            &snap,
            &eve,
            &role("search", "nodes", vec![rule(&["get"], &[""], &["nodes"])])
        )
        .is_err()
    );
    // Superusers and ops-root (cluster-admin) may grant anything.
    assert!(role_create(&snap, &identity("m", &["system:masters"]), &node_role).is_ok());
    assert!(role_create(&snap, &identity("ops-root", &[AUTH]), &node_role).is_ok());
}

#[test]
fn role_update_gc_only_changes_are_always_allowed() {
    let snap = realistic_cache().compile();
    let nobody = identity("nobody", &[AUTH]);
    let old = role("payments", "big", vec![rule(&["*"], &["*"], &["*"])]);
    let mut gc_only: Role = old.clone();
    gc_only
        .metadata
        .finalizers
        .push("example.com/cleanup".into());
    assert!(role_update(&snap, &nobody, &old, &gc_only).is_ok());
    let mut relabelled = old.clone();
    relabelled.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into_iter().collect());
    assert!(role_update(&snap, &nobody, &old, &relabelled).is_err());
}

#[test]
fn cluster_role_aggregation_requires_cluster_admin() {
    let snap = realistic_cache().compile();
    let sre = identity("sam", &[AUTH, "sre"]);
    let metrics = cluster_role(
        "metrics",
        &[],
        vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".into()]),
            non_resource_urls: vec!["/metrics".into()],
            ..rk_api_rbac::PolicyRule::default()
        }],
    );
    assert!(cluster_role_create(&snap, &sre, &metrics).is_ok());
    let agg = aggregated_role("everything", &[("x", "y")]);
    let err = cluster_role_create(&snap, &sre, &agg).unwrap_err();
    assert_eq!(
        err.kind(),
        EscalationErrorKind::AggregationRuleRequiresClusterAdmin
    );
    assert!(
        err.to_string()
            .ends_with("must have cluster-admin privileges to use the aggregationRule")
    );
    let root = identity("ops-root", &[AUTH]);
    assert!(cluster_role_create(&snap, &root, &agg).is_ok());
    // Removing an aggregationRule is equally privileged.
    let plain: ClusterRole = cluster_role("everything", &[], vec![]);
    assert!(cluster_role_update(&snap, &sre, &agg, &plain).is_err());
    assert!(cluster_role_update(&snap, &root, &agg, &plain).is_ok());
}

#[test]
fn binding_create_requires_held_rules_or_bind() {
    let mut cache = realistic_cache();
    cache.upsert_cluster_role(cluster_role(
        "view-binder",
        &[],
        vec![rk_api_rbac::PolicyRule {
            resource_names: vec!["view".into()],
            ..rule(&["bind"], &["rbac.authorization.k8s.io"], &["clusterroles"])
        }],
    ));
    cache.upsert_cluster_role_binding(crb("binder", "view-binder", vec![user("bob")]));
    let snap = cache.compile();
    let admin = identity("alice", &[AUTH, "payments-admins"]);
    // Namespace admin may hand out `edit` / `view` in their namespace (holds the rules)…
    assert!(
        role_binding_create(
            &snap,
            &admin,
            &rb("payments", "x", "ClusterRole", "edit", vec![user("z")])
        )
        .is_ok()
    );
    // …but not `cluster-admin`, nor anything elsewhere.
    let err = role_binding_create(
        &snap,
        &admin,
        &rb(
            "payments",
            "x",
            "ClusterRole",
            "cluster-admin",
            vec![user("z")],
        ),
    )
    .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert!(
        err.to_string().starts_with(
            "rolebindings.rbac.authorization.k8s.io \"x\" is forbidden: user \"alice\""
        )
    );
    assert!(
        role_binding_create(
            &snap,
            &admin,
            &rb("search", "x", "ClusterRole", "view", vec![user("z")])
        )
        .is_err()
    );
    // A ClusterRoleBinding is checked at cluster scope.
    assert!(
        cluster_role_binding_create(&snap, &admin, &crb("x", "view", vec![user("z")])).is_err()
    );
    // `bind` on clusterroles/view (cluster-wide) works in any namespace and cluster-wide, only for `view`.
    let bob = identity("bob", &[AUTH]);
    assert!(
        role_binding_create(
            &snap,
            &bob,
            &rb("search", "v", "ClusterRole", "view", vec![user("z")])
        )
        .is_ok()
    );
    assert!(cluster_role_binding_create(&snap, &bob, &crb("v", "view", vec![user("z")])).is_ok());
    assert!(cluster_role_binding_create(&snap, &bob, &crb("e", "edit", vec![user("z")])).is_err());
    // Unresolvable references are forbidden for non-binders.
    let err = role_binding_create(
        &snap,
        &admin,
        &rb("payments", "x", "Role", "missing", vec![user("z")]),
    )
    .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::RoleRefUnresolved);
    // Binding the namespace's own Role whose rules the caller holds.
    let deployer = identity("system:serviceaccount:ml:deployer", &[AUTH]);
    assert!(
        role_binding_create(
            &snap,
            &deployer,
            &rb("ml", "cfg", "Role", "config-reader", vec![user("z")])
        )
        .is_ok()
    );
    // GC-only update by anyone.
    let old = rb(
        "payments",
        "x",
        "ClusterRole",
        "cluster-admin",
        vec![user("z")],
    );
    let mut new = old.clone();
    new.metadata
        .owner_references
        .push(rk_api_meta::OwnerReference::default());
    assert!(role_binding_update(&snap, &identity("nobody", &[]), &old, &new).is_ok());
}

#[test]
fn escalate_uses_request_url_name_not_body_name() {
    let mut cache = realistic_cache();
    cache.upsert_cluster_role(cluster_role(
        "escalate-target",
        &[],
        vec![rk_api_rbac::PolicyRule {
            resource_names: vec!["target".into()],
            ..rule(
                &["escalate"],
                &["rbac.authorization.k8s.io"],
                &["roles", "clusterroles"],
            )
        }],
    ));
    cache.upsert_cluster_role_binding(crb("esc", "escalate-target", vec![user("eve")]));
    let snap = cache.compile();
    let eve = identity("eve", &[AUTH]);
    let target = role("ml", "target", vec![rule(&["*"], &["*"], &["*"])]);
    // Collection CREATE: URL has no name even though the body is "target".
    let err =
        check_role_create(&snap, &snap, &eve, RequestScope::create("ml"), &target).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert_eq!(err.name(), "target", "errors still name the object");
    // UPDATE of "target" (URL name) is covered by the name-restricted grant.
    let old = role("ml", "target", vec![]);
    assert!(
        check_role_update(
            &snap,
            &snap,
            &eve,
            RequestScope::update("ml", "target"),
            &old,
            &target
        )
        .is_ok()
    );
    let mut cr_target = cluster_role("target", &[], vec![rule(&["*"], &["*"], &["*"])]);
    let err = check_cluster_role_create(&snap, &snap, &eve, RequestScope::create(""), &cr_target)
        .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    let old_cr = cr_target.clone();
    cr_target.metadata.labels = Some([("x".to_owned(), "y".to_owned())].into_iter().collect());
    assert!(
        check_cluster_role_update(
            &snap,
            &snap,
            &eve,
            RequestScope::update("", "target"),
            &old_cr,
            &cr_target
        )
        .is_ok()
    );
}

/// An authorizer placed before RBAC that explicitly denies `escalate` and
/// `bind` (e.g. a webhook).
struct DenyEscalateBind;

impl Authorizer for DenyEscalateBind {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        match attrs.request.verb {
            "escalate" | "bind" => Decision::Deny,
            _ => Decision::NoOpinion,
        }
    }
}

#[test]
fn earlier_authorizer_deny_blocks_escalate_and_bind_shortcuts() {
    let mut cache = realistic_cache();
    cache.upsert_cluster_role(cluster_role(
        "rbac-power",
        &[],
        vec![rule(
            &["escalate", "bind"],
            &["rbac.authorization.k8s.io"],
            &["roles", "clusterroles"],
        )],
    ));
    cache.upsert_role_binding(rb(
        "ml",
        "power",
        "ClusterRole",
        "rbac-power",
        vec![user("eve")],
    ));
    let snap = cache.compile();
    let rbac: Arc<dyn Authorizer> = Arc::new(snap.clone());
    let chain = AuthorizerChain::with_privileged_group(vec![
        (
            "deny-webhook".to_owned(),
            Arc::new(DenyEscalateBind) as Arc<dyn Authorizer>,
        ),
        ("rbac".to_owned(), rbac),
    ])
    .unwrap();
    let eve = identity("eve", &[AUTH]);
    let nodes = role("ml", "nodes", vec![rule(&["get"], &[""], &["nodes"])]);
    // RBAC alone grants the shortcut …
    assert!(check_role_create(&snap, &snap, &eve, RequestScope::create("ml"), &nodes).is_ok());
    // … but the chain denies it, so coverage decides (and eve lacks nodes).
    let err =
        check_role_create(&chain, &snap, &eve, RequestScope::create("ml"), &nodes).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    let admin_binding = rb("ml", "x", "ClusterRole", "admin", vec![user("z")]);
    assert!(
        check_role_binding_create(
            &snap,
            &snap,
            &eve,
            RequestScope::create("ml"),
            &admin_binding
        )
        .is_ok()
    );
    let err = check_role_binding_create(
        &chain,
        &snap,
        &eve,
        RequestScope::create("ml"),
        &admin_binding,
    )
    .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    // Callers who hold the rules still pass through the coverage fallback.
    let ml_admin = identity("amy", &[AUTH, "ml-admins"]);
    let edit = rb("ml", "y", "ClusterRole", "edit", vec![user("z")]);
    assert!(
        check_role_binding_create(&chain, &snap, &ml_admin, RequestScope::create("ml"), &edit)
            .is_ok()
    );
    // system:masters is allowed by the first-in-chain privileged-group authorizer.
    let su = identity("root", &["system:masters"]);
    assert!(check_role_create(&chain, &snap, &su, RequestScope::create("ml"), &nodes).is_ok());
}

#[test]
fn role_binding_scope_comes_from_the_request_and_role_ref_is_validated() {
    let snap = realistic_cache().compile();
    let admin = identity("alice", &[AUTH, "payments-admins"]);
    // Body without metadata.namespace: the request namespace scopes the check.
    let mut body = rb("", "x", "ClusterRole", "edit", vec![user("z")]);
    assert!(
        check_role_binding_create(
            &snap,
            &snap,
            &admin,
            RequestScope::create("payments"),
            &body
        )
        .is_ok()
    );
    assert!(
        check_role_binding_create(&snap, &snap, &admin, RequestScope::create("search"), &body)
            .is_err()
    );
    let err = check_role_binding_create(&snap, &snap, &admin, RequestScope::create(""), &body)
        .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
    body.role_ref.api_group = "evil.example.com".into();
    let err = check_role_binding_create(
        &snap,
        &snap,
        &admin,
        RequestScope::create("payments"),
        &body,
    )
    .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
    assert!(err.to_string().contains("roleRef.apiGroup"));
    let mut crb_role = crb("x", "view", vec![user("z")]);
    crb_role.role_ref.kind = "Role".into();
    let root = identity("ops-root", &[AUTH]);
    let err = check_cluster_role_binding_create(&snap, &snap, &root, &crb_role).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
}

/// Webhook-style authorizer that denies `escalate` / `bind` for a specific
/// authenticated `uid` or `extra` value and records every `bind` group seen.
#[derive(Default)]
struct IdentityKeyedDeny {
    bind_groups: Mutex<Vec<String>>,
}

impl Authorizer for IdentityKeyedDeny {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        if attrs.request.verb == "bind" {
            if let rk_authz::Target::Resource(r) = attrs.request.target {
                self.bind_groups.lock().unwrap().push(r.group.to_owned());
            }
        }
        if !matches!(attrs.request.verb, "escalate" | "bind") {
            return Decision::NoOpinion;
        }
        let revoked_uid = attrs.uid == "uid-revoked";
        let quarantined = attrs
            .extra
            .get("example.com/quarantine")
            .is_some_and(|v| v.iter().any(|x| x == "true"));
        if revoked_uid || quarantined {
            Decision::Deny
        } else {
            Decision::NoOpinion
        }
    }
}

fn power_snapshot() -> RbacSnapshot {
    let mut cache = realistic_cache();
    cache.upsert_cluster_role(cluster_role(
        "rbac-power",
        &[],
        vec![rule(
            &["escalate", "bind"],
            &["rbac.authorization.k8s.io"],
            &["roles", "clusterroles"],
        )],
    ));
    cache.upsert_role_binding(rb(
        "ml",
        "power",
        "ClusterRole",
        "rbac-power",
        vec![user("eve")],
    ));
    cache.compile()
}

#[test]
fn escalate_and_bind_checks_see_full_identity_uid_and_extra() {
    let snap = power_snapshot();
    let webhook = Arc::new(IdentityKeyedDeny::default());
    let chain = AuthorizerChain::with_privileged_group(vec![
        (
            "identity-webhook".to_owned(),
            Arc::clone(&webhook) as Arc<dyn Authorizer>,
        ),
        (
            "rbac".to_owned(),
            Arc::new(snap.clone()) as Arc<dyn Authorizer>,
        ),
    ])
    .unwrap();
    let nodes = role("ml", "nodes", vec![rule(&["get"], &[""], &["nodes"])]);
    let admin_binding = rb("ml", "x", "ClusterRole", "admin", vec![user("z")]);
    let scope = RequestScope::create("ml");

    // Same name / groups: only `uid` / `extra` differ.
    let plain = identity("eve", &[AUTH]);
    let mut revoked = identity("eve", &[AUTH]);
    revoked.uid = "uid-revoked".into();
    let mut quarantined = identity("eve", &[AUTH]);
    quarantined
        .extra
        .insert("example.com/quarantine".into(), vec!["true".into()]);

    assert!(check_role_create(&chain, &snap, &plain, scope, &nodes).is_ok());
    assert!(check_role_binding_create(&chain, &snap, &plain, scope, &admin_binding).is_ok());
    for id in [&revoked, &quarantined] {
        // The webhook's Deny blocks the RBAC shortcut, and eve lacks the
        // granted rules, so both writes are forbidden.
        let err = check_role_create(&chain, &snap, id, scope, &nodes).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
        let err = check_role_binding_create(&chain, &snap, id, scope, &admin_binding).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
        let crb_admin = crb("y", "admin", vec![user("z")]);
        assert!(check_cluster_role_binding_create(&chain, &snap, id, &crb_admin).is_err());
    }
    // Updates go through the same identity-carrying adapter.
    let mut renamed = nodes.clone();
    renamed.rules = Some(vec![rule(&["list"], &[""], &["nodes"])]);
    let update = RequestScope::update("ml", "nodes");
    assert!(check_role_update(&chain, &snap, &plain, update, &nodes, &renamed).is_ok());
    assert!(check_role_update(&chain, &snap, &revoked, update, &nodes, &renamed).is_err());
}

#[test]
fn empty_role_ref_api_group_reaches_bind_authorizer_as_rbac_group() {
    let snap = power_snapshot();
    let webhook = Arc::new(IdentityKeyedDeny::default());
    let chain = AuthorizerChain::with_privileged_group(vec![
        (
            "identity-webhook".to_owned(),
            Arc::clone(&webhook) as Arc<dyn Authorizer>,
        ),
        (
            "rbac".to_owned(),
            Arc::new(snap.clone()) as Arc<dyn Authorizer>,
        ),
    ])
    .unwrap();
    let eve = identity("eve", &[AUTH]);
    let mut binding = rb("ml", "x", "ClusterRole", "admin", vec![user("z")]);
    binding.role_ref.api_group.clear();
    // RBAC grants `bind` only in `rbac.authorization.k8s.io`: the defaulted
    // group lets the shortcut through.
    assert!(
        check_role_binding_create(&chain, &snap, &eve, RequestScope::create("ml"), &binding)
            .is_ok()
    );
    assert_eq!(
        *webhook.bind_groups.lock().unwrap(),
        ["rbac.authorization.k8s.io"]
    );
}

#[test]
fn role_ref_name_must_be_a_valid_path_segment() {
    let snap = realistic_cache().compile();
    let su = identity("root", &["system:masters"]);
    for name in ["..", "a/b", ".", "x%y"] {
        let b = rb("payments", "x", "ClusterRole", name, vec![user("z")]);
        let err =
            check_role_binding_create(&snap, &snap, &su, RequestScope::create("payments"), &b)
                .unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding, "{name}");
        assert!(
            err.to_string().contains("roleRef.name: Invalid value"),
            "{err}"
        );
        let c = crb("x", name, vec![user("z")]);
        let err = check_cluster_role_binding_create(&snap, &snap, &su, &c).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding, "{name}");
    }
}

#[test]
fn privileged_and_gc_only_binding_updates_are_still_validated() {
    let snap = realistic_cache().compile();
    let su = identity("root", &["system:masters"]);
    let alice = identity("alice", &[AUTH, "payments-admins"]);
    let old = rb("payments", "x", "ClusterRole", "edit", vec![user("z")]);
    let mut gc_only = old.clone();
    gc_only.metadata.finalizers = vec!["example.com/keep".into()];
    let mut bad_ref = old.clone();
    bad_ref.role_ref.name = "..".into();
    let mut bad_ref_gc = bad_ref.clone();
    bad_ref_gc.metadata.finalizers = vec!["example.com/keep".into()];

    // Valid: privileged and GC-only shortcuts still apply.
    let scope = RequestScope::update("payments", "x");
    assert!(check_role_binding_update(&snap, &snap, &su, scope, &old, &gc_only).is_ok());
    assert!(check_role_binding_update(&snap, &snap, &alice, scope, &old, &gc_only).is_ok());

    // Empty request namespace: rejected before either shortcut.
    let no_ns = RequestScope::update("", "x");
    for (id, new) in [(&su, &old), (&su, &gc_only), (&alice, &gc_only)] {
        let err = check_role_binding_update(&snap, &snap, id, no_ns, &old, new).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
    }
    // Invalid roleRef (old object already stored with it, GC-only change).
    for (id, o, n) in [
        (&su, &old, &bad_ref),
        (&su, &bad_ref, &bad_ref_gc),
        (&alice, &bad_ref, &bad_ref_gc),
    ] {
        let err = check_role_binding_update(&snap, &snap, id, scope, o, n).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
    }
    let mut foreign = old.clone();
    foreign.role_ref.api_group = "evil.example.com".into();
    let err = check_role_binding_update(&snap, &snap, &su, scope, &old, &foreign).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);

    // ClusterRoleBinding: same ordering.
    let crb_old = crb("x", "view", vec![user("z")]);
    let mut crb_role = crb_old.clone();
    crb_role.role_ref.kind = "Role".into();
    let mut crb_role_gc = crb_role.clone();
    crb_role_gc.metadata.finalizers = vec!["example.com/keep".into()];
    let mut crb_gc = crb_old.clone();
    crb_gc.metadata.finalizers = vec!["example.com/keep".into()];
    assert!(check_cluster_role_binding_update(&snap, &snap, &su, &crb_old, &crb_gc).is_ok());
    for (o, n) in [(&crb_old, &crb_role), (&crb_role, &crb_role_gc)] {
        for id in [&su, &alice] {
            let err = check_cluster_role_binding_update(&snap, &snap, id, o, n).unwrap_err();
            assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
        }
    }
}

// Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml).

/// `is_only_mutating_gc_fields_*` gate the apiserver's escalation skip: a
/// subject or roleRef change is never "GC only" (mutants: `-> true` / `-> false`).
#[test]
fn gc_only_predicates_see_real_binding_changes() {
    use rk_authz::escalation::{
        is_only_mutating_gc_fields_cluster_role_binding, is_only_mutating_gc_fields_role_binding,
    };
    let old = rb("payments", "x", "ClusterRole", "edit", vec![user("z")]);
    let mut gc = old.clone();
    gc.metadata.finalizers = vec!["example.com/keep".into()];
    let mut subjects = old.clone();
    subjects.subjects = vec![user("z"), user("mallory")];
    let mut role_ref = old.clone();
    role_ref.role_ref.name = "admin".into();
    assert!(is_only_mutating_gc_fields_role_binding(&old, &gc));
    assert!(!is_only_mutating_gc_fields_role_binding(&old, &subjects));
    assert!(!is_only_mutating_gc_fields_role_binding(&old, &role_ref));

    let crb_old = crb("x", "view", vec![user("z")]);
    let mut crb_gc = crb_old.clone();
    crb_gc.metadata.finalizers = vec!["example.com/keep".into()];
    let mut crb_subjects = crb_old.clone();
    crb_subjects.subjects = vec![user("mallory")];
    assert!(is_only_mutating_gc_fields_cluster_role_binding(
        &crb_old, &crb_gc
    ));
    assert!(!is_only_mutating_gc_fields_cluster_role_binding(
        &crb_old,
        &crb_subjects
    ));
}

/// A GC-only update needs no privilege at all, for ClusterRoles and
/// ClusterRoleBindings too (mutants: `privileged || gc_only` → `&&`).
#[test]
fn unprivileged_gc_only_cluster_updates_are_allowed() {
    let snap = realistic_cache().compile();
    let nobody = identity("nobody", &[AUTH]);
    let old = cluster_role("big", &[], vec![rule(&["*"], &["*"], &["*"])]);
    let mut gc = old.clone();
    gc.metadata.finalizers = vec!["example.com/cleanup".into()];
    assert!(cluster_role_update(&snap, &nobody, &old, &gc).is_ok());
    let mut relabelled = old.clone();
    relabelled.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into_iter().collect());
    assert!(cluster_role_update(&snap, &nobody, &old, &relabelled).is_err());

    let crb_old = crb("x", "cluster-admin", vec![user("z")]);
    let mut crb_gc = crb_old.clone();
    crb_gc.metadata.finalizers = vec!["example.com/keep".into()];
    assert!(check_cluster_role_binding_update(&snap, &snap, &nobody, &crb_old, &crb_gc).is_ok());
    let mut crb_more = crb_old.clone();
    crb_more.subjects = vec![user("z"), user("nobody")];
    assert!(check_cluster_role_binding_update(&snap, &snap, &nobody, &crb_old, &crb_more).is_err());
}
