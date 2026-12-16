//! Consolidated `rk-authz-eval` integration suite:
//! * hand-written upstream semantics corpus (wildcards, subresources,
//!   `resourceNames`, non-resource URLs, ServiceAccount subjects, scopes);
//! * `escalate` / `bind` privilege-escalation prevention;
//! * `proptest` differential check of the compiled [`RbacSnapshot::authorize`]
//!   against an independent brute-force port of upstream `RBACAuthorizer`, plus
//!   soundness of [`escalation::covers`].

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use proptest::prelude::*;
use proptest::sample::select;

use rk_authz_eval::escalation::{
    BindingWrite, MAX_REPORTED_MISSING, RoleWrite, check_binding_write, check_role_write,
    confirm_no_escalation, covers, uncovered_rules,
};
use rk_authz_eval::{
    AuthzRequest, BindingKind, BindingSpec, Decision, EscalationError, EscalationErrorKind,
    RbacSnapshot, ResourceAttrs, RoleKind, RoleRefSpec, Rule, SnapshotBuilder, SubjectSpec, Target,
    UserInfo,
};

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| String::from(*x)).collect()
}

// ---------------------------------------------------------------------------
// Hand-written corpus
// ---------------------------------------------------------------------------

fn corpus() -> RbacSnapshot {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "cluster-admin",
        vec![
            Rule::new(["*"]).groups(["*"]).resources(["*"]),
            Rule::new(["*"]).urls(["*"]),
        ],
    );
    b.add_cluster_role(
        "pod-reader",
        vec![
            Rule::new(["get", "list", "watch"])
                .groups([""])
                .resources(["pods"]),
            Rule::new(["get"]).groups([""]).resources(["pods/log"]),
        ],
    );
    b.add_cluster_role(
        "scaler",
        vec![
            Rule::new(["update"])
                .groups(["apps"])
                .resources(["*/scale"]),
        ],
    );
    b.add_cluster_role(
        "health",
        vec![Rule::new(["get"]).urls(["/healthz", "/apis/*"])],
    );
    b.add_namespaced_role(
        "prod",
        "cm-one",
        vec![
            Rule::new(["get", "update", "list"])
                .groups([""])
                .resources(["configmaps"])
                .names(["one"]),
        ],
    );
    b.add_binding(BindingSpec::cluster(
        "root",
        RoleRefSpec::cluster_role("cluster-admin"),
        vec![SubjectSpec::user("root")],
    ));
    b.add_binding(BindingSpec::cluster(
        "health",
        RoleRefSpec::cluster_role("health"),
        vec![SubjectSpec::group("system:authenticated")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "dev",
        "readers",
        RoleRefSpec::cluster_role("pod-reader"),
        vec![SubjectSpec::group("devs")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "dev",
        "scalers",
        RoleRefSpec::cluster_role("scaler"),
        vec![SubjectSpec::service_account("", "hpa")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "prod",
        "cm",
        RoleRefSpec::role("cm-one"),
        vec![SubjectSpec::service_account("ops", "agent")],
    ));
    // Cluster-wide ServiceAccount subjects need an explicit namespace.
    b.add_binding(BindingSpec::cluster(
        "bad-sa",
        RoleRefSpec::cluster_role("cluster-admin"),
        vec![SubjectSpec::service_account("", "x")],
    ));
    b.build()
}

#[test]
fn corpus_upstream_semantics() {
    let snap = corpus();
    let devs = s(&["system:authenticated", "devs"]);
    let dev = UserInfo::new("dana", &devs);
    let pods = |verb: &'static str, ns: &'static str, sub: &'static str, name: &'static str| {
        AuthzRequest::resource(
            dev,
            verb,
            ns,
            ResourceAttrs::new("", "pods").subresource(sub).name(name),
        )
    };
    assert!(snap.allows(&pods("list", "dev", "", "")));
    assert!(snap.allows(&pods("get", "dev", "log", "web")));
    assert!(!snap.allows(&pods("get", "dev", "exec", "web")));
    assert!(!snap.allows(&pods("list", "prod", "", "")));
    assert!(
        !snap.allows(&pods("list", "", "", "")),
        "namespaced grant never covers cluster scope"
    );
    assert!(snap.allows(&AuthzRequest::non_resource(dev, "get", "/healthz")));
    assert!(snap.allows(&AuthzRequest::non_resource(dev, "get", "/apis/apps/v1")));
    assert!(!snap.allows(&AuthzRequest::non_resource(dev, "get", "/apis")));
    assert!(!snap.allows(&AuthzRequest::non_resource(dev, "post", "/healthz")));
    assert!(!snap.allows(&AuthzRequest::non_resource(dev, "get", "/metrics")));
}

#[test]
fn corpus_service_accounts_names_and_superusers() {
    let snap = corpus();
    let devs = s(&["system:authenticated", "devs"]);
    let none: Vec<String> = Vec::new();
    let dev = UserInfo::new("dana", &devs);
    let hpa = UserInfo::new("system:serviceaccount:dev:hpa", &none);
    let scale = |res: &'static str, sub: &'static str| {
        AuthzRequest::resource(
            hpa,
            "update",
            "dev",
            ResourceAttrs::new("apps", res).subresource(sub).name("web"),
        )
    };
    assert!(snap.allows(&scale("deployments", "scale")));
    assert!(snap.allows(&scale("statefulsets", "scale")));
    assert!(!snap.allows(&scale("deployments", "")));
    assert!(!snap.allows(&scale("deployments", "status")));

    let agent = UserInfo::new("system:serviceaccount:ops:agent", &none);
    let cm = |verb: &'static str, name: &'static str| {
        AuthzRequest::resource(
            agent,
            verb,
            "prod",
            ResourceAttrs::new("", "configmaps").name(name),
        )
    };
    assert!(snap.allows(&cm("get", "one")));
    assert!(snap.allows(&cm("update", "one")));
    assert!(!snap.allows(&cm("get", "two")));
    assert!(
        !snap.allows(&cm("list", "")),
        "resourceNames never match an empty name"
    );

    let root = UserInfo::new("root", &none);
    assert!(snap.allows(&AuthzRequest::resource(
        root,
        "impersonate",
        "",
        ResourceAttrs::new("", "users").name("x")
    )));
    assert!(snap.allows(&AuthzRequest::non_resource(root, "delete", "/anything")));
    // `system:masters` is a separate first-in-chain authorizer, not RBAC.
    let masters = s(&["system:masters"]);
    let su = UserInfo::new("nobody", &masters);
    assert_eq!(
        snap.authorize(&AuthzRequest::resource(
            su,
            "delete",
            "x",
            ResourceAttrs::new("", "nodes")
        )),
        Decision::NoOpinion
    );
    let x = UserInfo::new("system:serviceaccount::x", &none);
    assert!(!snap.allows(&AuthzRequest::resource(
        x,
        "get",
        "",
        ResourceAttrs::new("", "pods")
    )));

    let e = snap.explain(&AuthzRequest::resource(
        dev,
        "get",
        "dev",
        ResourceAttrs::new("", "pods")
            .subresource("log")
            .name("web"),
    ));
    assert_eq!(e.decision, Decision::Allow);
    assert_eq!(
        e.reason,
        "RBAC: allowed by RoleBinding \"readers/dev\" of ClusterRole \"pod-reader\" to Group \"devs\""
    );
    let e = snap.explain(&AuthzRequest::non_resource(root, "get", "/x"));
    assert_eq!(
        e.reason,
        "RBAC: allowed by ClusterRoleBinding \"root\" of ClusterRole \"cluster-admin\" to User \"root\""
    );
}

#[test]
fn rules_listing_for_self_subject_rules_review() {
    let snap = corpus();
    let devs = s(&["system:authenticated", "devs"]);
    let listing = snap.list_rules_for(UserInfo::new("dana", &devs), "dev");
    assert_eq!(listing.resource_rules.len(), 2);
    assert_eq!(listing.non_resource_rules.len(), 1);
    assert_eq!(
        listing.non_resource_rules[0].non_resource_urls,
        s(&["/healthz", "/apis/*"])
    );
    assert!(listing.evaluation_error.is_empty());
    assert!(!listing.incomplete);
    let masters = s(&["system:masters"]);
    let su = snap.list_rules_for(UserInfo::new("x", &masters), "dev");
    assert!(
        su.resource_rules.is_empty() && su.non_resource_rules.is_empty(),
        "RBAC never synthesises system:masters rules"
    );

    let mut b = SnapshotBuilder::new();
    b.add_binding(BindingSpec::namespaced(
        "a",
        "x",
        RoleRefSpec::role("missing"),
        vec![SubjectSpec::user("u")],
    ));
    b.add_binding(BindingSpec::cluster(
        "y",
        RoleRefSpec::cluster_role("gone"),
        vec![SubjectSpec::user("u")],
    ));
    b.add_binding(BindingSpec::cluster(
        "z",
        RoleRefSpec {
            api_group: "rbac.authorization.k8s.io".into(),
            kind: "Bogus".into(),
            name: "b".into(),
        },
        vec![SubjectSpec::user("u")],
    ));
    let broken = b.build();
    let none: Vec<String> = Vec::new();
    let l = broken.list_rules_for(UserInfo::new("u", &none), "a");
    assert_eq!(
        l.evaluation_error,
        "[clusterrole.rbac.authorization.k8s.io \"gone\" not found, clusterrolebindings.rbac.authorization.k8s.io \"z\" is invalid: roleRef.kind: Unsupported value: \"Bogus\": supported values: \"ClusterRole\", role.rbac.authorization.k8s.io \"missing\" not found]"
    );
}

// ---------------------------------------------------------------------------
// escalate / bind prevention
// ---------------------------------------------------------------------------

fn escalation_snapshot() -> RbacSnapshot {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "pod-admin",
        vec![
            Rule::new(["*"])
                .groups([""])
                .resources(["pods", "pods/log"]),
            Rule::new(["create", "update", "get", "list"])
                .groups(["rbac.authorization.k8s.io"])
                .resources(["roles", "rolebindings"]),
        ],
    );
    b.add_cluster_role(
        "secret-admin",
        vec![Rule::new(["*"]).groups([""]).resources(["secrets"])],
    );
    b.add_cluster_role(
        "escalator",
        vec![
            Rule::new(["escalate"])
                .groups(["rbac.authorization.k8s.io"])
                .resources(["roles"]),
        ],
    );
    b.add_cluster_role(
        "binder",
        vec![
            Rule::new(["bind"])
                .groups(["rbac.authorization.k8s.io"])
                .resources(["clusterroles"])
                .names(["secret-admin"]),
        ],
    );
    b.add_namespaced_role(
        "team",
        "secrets",
        vec![Rule::new(["get"]).groups([""]).resources(["secrets"])],
    );
    b.add_binding(BindingSpec::namespaced(
        "team",
        "lead",
        RoleRefSpec::cluster_role("pod-admin"),
        vec![SubjectSpec::user("lead")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team",
        "esc",
        RoleRefSpec::cluster_role("escalator"),
        vec![SubjectSpec::user("esc")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team",
        "esc-pods",
        RoleRefSpec::cluster_role("pod-admin"),
        vec![SubjectSpec::user("esc")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team",
        "binder",
        RoleRefSpec::cluster_role("binder"),
        vec![SubjectSpec::user("binder")],
    ));
    b.add_binding(BindingSpec::cluster(
        "global-secrets",
        RoleRefSpec::cluster_role("secret-admin"),
        vec![SubjectSpec::user("sec")],
    ));
    b.build()
}

#[test]
fn role_escalation_prevention() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    let pods_only = [Rule::new(["get", "delete"])
        .groups([""])
        .resources(["pods"])
        .names(["a"])];
    let secrets = [Rule::new(["get"]).groups([""]).resources(["secrets"])];
    let write = |rules: &'static [Rule]| RoleWrite {
        kind: RoleKind::Role,
        request_namespace: "team",
        request_name: "",
        rules,
        has_aggregation_rule: false,
    };
    let pods_only: &'static [Rule] = Box::leak(Box::new(pods_only));
    let secrets: &'static [Rule] = Box::leak(Box::new(secrets));

    let lead = UserInfo::new("lead", &none);
    assert!(
        check_role_write(&snap, &snap, lead, &write(pods_only)).is_ok(),
        "subsumed by pods `*`"
    );
    let err = check_role_write(&snap, &snap, lead, &write(secrets)).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert_eq!(
        err.message(),
        "user \"lead\" (groups=[]) is attempting to grant RBAC permissions not currently held:\n{APIGroups:[\"\"], Resources:[\"secrets\"], Verbs:[\"get\"]}"
    );
    // Cluster-wide permission covers namespaced grants.
    let sec = UserInfo::new("sec", &none);
    assert!(check_role_write(&snap, &snap, sec, &write(secrets)).is_ok());
    // …but a namespaced grant does not cover a ClusterRole.
    let cr = RoleWrite {
        kind: RoleKind::ClusterRole,
        request_namespace: "",
        request_name: "",
        rules: pods_only,
        has_aggregation_rule: false,
    };
    assert!(check_role_write(&snap, &snap, lead, &cr).is_err());
    // Explicit `escalate` on roles bypasses the coverage check.
    let esc = UserInfo::new("esc", &none);
    assert!(check_role_write(&snap, &snap, esc, &write(secrets)).is_ok());
    assert!(
        check_role_write(
            &snap,
            &snap,
            esc,
            &RoleWrite {
                request_namespace: "other",
                ..write(secrets)
            }
        )
        .is_err()
    );
    // aggregationRule requires full authority.
    let agg = RoleWrite {
        kind: RoleKind::ClusterRole,
        request_namespace: "",
        request_name: "",
        rules: &[],
        has_aggregation_rule: true,
    };
    let err = check_role_write(&snap, &snap, sec, &agg).unwrap_err();
    assert_eq!(
        err.kind(),
        EscalationErrorKind::AggregationRuleRequiresClusterAdmin
    );
    let masters = s(&["system:masters"]);
    assert!(check_role_write(&snap, &snap, UserInfo::new("m", &masters), &agg).is_ok());
}

/// Binding write through the RBAC snapshot as the configured authorizer
/// (`""` = `ClusterRoleBinding`).
fn bind(
    snap: &RbacSnapshot,
    user: UserInfo<'_>,
    ns: &str,
    role_ref: &RoleRefSpec,
) -> Result<(), EscalationError> {
    let kind = if ns.is_empty() {
        BindingKind::ClusterRoleBinding
    } else {
        BindingKind::RoleBinding
    };
    check_binding_write(
        snap,
        snap,
        user,
        &BindingWrite {
            kind,
            request_namespace: ns,
            role_ref,
        },
    )
}

#[test]
fn escalate_check_uses_request_url_name_not_body_name() {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "escalate-target",
        vec![
            Rule::new(["escalate"])
                .groups(["rbac.authorization.k8s.io"])
                .resources(["roles", "clusterroles"])
                .names(["target"]),
        ],
    );
    b.add_binding(BindingSpec::cluster(
        "esc",
        RoleRefSpec::cluster_role("escalate-target"),
        vec![SubjectSpec::user("eve")],
    ));
    let snap = b.build();
    let none: Vec<String> = Vec::new();
    let eve = UserInfo::new("eve", &none);
    let grant: &'static [Rule] =
        Box::leak(Box::new([Rule::new(["*"]).groups(["*"]).resources(["*"])]));
    for (kind, ns) in [(RoleKind::Role, "team"), (RoleKind::ClusterRole, "")] {
        // Collection CREATE of an object whose body is named "target": the
        // request URL has no name, so `escalate` on "target" does not apply.
        let create = RoleWrite {
            kind,
            request_namespace: ns,
            request_name: "",
            rules: grant,
            has_aggregation_rule: false,
        };
        let err = check_role_write(&snap, &snap, eve, &create).unwrap_err();
        assert_eq!(
            err.kind(),
            EscalationErrorKind::PermissionsNotHeld,
            "{kind:?}"
        );
        // UPDATE of "target" (URL name) is covered by the restricted grant.
        let update = RoleWrite {
            request_name: "target",
            ..create
        };
        assert!(
            check_role_write(&snap, &snap, eve, &update).is_ok(),
            "{kind:?}"
        );
        let other = RoleWrite {
            request_name: "other",
            ..create
        };
        assert!(check_role_write(&snap, &snap, eve, &other).is_err());
    }
}

#[test]
fn explicit_escalate_and_bind_consult_the_configured_authorizer() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    // An earlier authorizer in the chain denies `escalate` / `bind` even
    // though RBAC grants them: the shortcut is blocked and the write falls
    // back to held-permission coverage against the RBAC snapshot.
    let chain = |req: &AuthzRequest<'_>| match req.verb {
        "escalate" | "bind" => Decision::Deny,
        _ => snap.authorize(req),
    };
    let secrets: &'static [Rule] = Box::leak(Box::new([Rule::new(["get"])
        .groups([""])
        .resources(["secrets"])]));
    let pods: &'static [Rule] = Box::leak(Box::new([Rule::new(["get"])
        .groups([""])
        .resources(["pods"])]));
    let write = |rules: &'static [Rule]| RoleWrite {
        kind: RoleKind::Role,
        request_namespace: "team",
        request_name: "",
        rules,
        has_aggregation_rule: false,
    };
    let esc = UserInfo::new("esc", &none);
    assert!(check_role_write(&snap, &snap, esc, &write(secrets)).is_ok());
    let err = check_role_write(&chain, &snap, esc, &write(secrets)).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert!(
        check_role_write(&chain, &snap, esc, &write(pods)).is_ok(),
        "coverage fallback still allows held rules"
    );
    let binder = UserInfo::new("binder", &none);
    let secret_admin = RoleRefSpec::cluster_role("secret-admin");
    let rb = BindingWrite {
        kind: BindingKind::RoleBinding,
        request_namespace: "team",
        role_ref: &secret_admin,
    };
    assert!(check_binding_write(&snap, &snap, binder, &rb).is_ok());
    let err = check_binding_write(&chain, &snap, binder, &rb).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    let sec = UserInfo::new("sec", &none);
    assert!(
        check_binding_write(&chain, &snap, sec, &rb).is_ok(),
        "holder of every referenced rule may still bind"
    );
    // A chain that allows (e.g. a webhook) is honoured without RBAC grants.
    let allow_all = |_: &AuthzRequest<'_>| Decision::Allow;
    let nobody = UserInfo::new("nobody", &none);
    assert!(check_binding_write(&allow_all, &snap, nobody, &rb).is_ok());
}

#[test]
fn binding_writes_validate_namespace_and_role_ref() {
    let snap = escalation_snapshot();
    let masters = s(&["system:masters"]);
    let su = UserInfo::new("root", &masters);
    let role = RoleRefSpec::role("secrets");
    let no_ns = BindingWrite {
        kind: BindingKind::RoleBinding,
        request_namespace: "",
        role_ref: &role,
    };
    assert_eq!(
        check_binding_write(&snap, &snap, su, &no_ns)
            .unwrap_err()
            .kind(),
        EscalationErrorKind::InvalidBinding
    );
    let crb_role = BindingWrite {
        kind: BindingKind::ClusterRoleBinding,
        request_namespace: "",
        role_ref: &role,
    };
    let err = check_binding_write(&snap, &snap, su, &crb_role).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding);
    assert!(err.message().starts_with("roleRef.kind"));
    let mut foreign = RoleRefSpec::cluster_role("secret-admin");
    foreign.api_group = "example.com".into();
    let bad_group = BindingWrite {
        kind: BindingKind::RoleBinding,
        request_namespace: "team",
        role_ref: &foreign,
    };
    assert_eq!(
        check_binding_write(&snap, &snap, su, &bad_group)
            .unwrap_err()
            .kind(),
        EscalationErrorKind::InvalidBinding
    );
    // A RoleBinding body may omit metadata.namespace: the request namespace scopes it.
    let none: Vec<String> = Vec::new();
    let lead = UserInfo::new("lead", &none);
    let pod_admin = RoleRefSpec::cluster_role("pod-admin");
    let scoped = BindingWrite {
        kind: BindingKind::RoleBinding,
        request_namespace: "team",
        role_ref: &pod_admin,
    };
    assert!(check_binding_write(&snap, &snap, lead, &scoped).is_ok());
}

#[test]
fn bind_check_defaults_empty_role_ref_group_to_rbac() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    let nobody = UserInfo::new("nobody", &none);
    // A group-sensitive authorizer that only allows `bind` on RBAC roles: it
    // must see `rbac.authorization.k8s.io`, never the core group `""`.
    let seen = std::cell::RefCell::new(Vec::<String>::new());
    let rbac_only = |req: &AuthzRequest<'_>| {
        if let Target::Resource(r) = req.target {
            seen.borrow_mut().push(r.group.to_owned());
            if req.verb == "bind" && r.group == "rbac.authorization.k8s.io" {
                return Decision::Allow;
            }
        }
        Decision::NoOpinion
    };
    for (kind, ns) in [
        (BindingKind::RoleBinding, "team"),
        (BindingKind::ClusterRoleBinding, ""),
    ] {
        let mut bare = RoleRefSpec::cluster_role("secret-admin");
        bare.api_group.clear();
        let write = BindingWrite {
            kind,
            request_namespace: ns,
            role_ref: &bare,
        };
        assert!(
            check_binding_write(&rbac_only, &snap, nobody, &write).is_ok(),
            "{kind:?}"
        );
    }
    assert_eq!(
        *seen.borrow(),
        ["rbac.authorization.k8s.io", "rbac.authorization.k8s.io"]
    );
}

/// RB5: upstream `ConfirmNoEscalation` (pkg/registry/rbac/validation/
/// rule.go:69-86) lists EVERY missing permission: all atomic sub-rules
/// (`Covers`), compacted per group/resource with the verbs in breakdown order
/// (`CompactRules`), rendered by `CompactString`, de-duplicated and sorted;
/// never truncated for a role of realistic size (an aggregated `edit`-like
/// role: 20 resources x 8 verbs = 160 sub-rules).
#[test]
fn escalation_message_lists_every_missing_rule_like_upstream() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    let verbs = [
        "create",
        "delete",
        "deletecollection",
        "patch",
        "update",
        "get",
        "list",
        "watch",
    ];
    let resources: Vec<String> = (0..20).map(|i| format!("res{i:02}")).collect();
    let rules: &'static [Rule] = Box::leak(Box::new([
        Rule::new(verbs).groups([""]).resources(resources.clone()),
        Rule::new(["get"])
            .groups(["apps"])
            .resources(["deployments"]),
        Rule::new(["get", "list"]).urls(["/metrics"]),
    ]));
    let write = RoleWrite {
        kind: RoleKind::ClusterRole,
        request_namespace: "",
        request_name: "",
        rules,
        has_aggregation_rule: false,
    };
    let err = check_role_write(&snap, &snap, UserInfo::new("lead", &none), &write).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert!(!err.missing_truncated());
    assert_eq!(err.missing_rules().len(), 160 + 1 + 2);
    let mut want: Vec<String> = resources
        .iter()
        .map(|r| {
            format!(
                "{{APIGroups:[\"\"], Resources:[\"{r}\"], Verbs:[\"create\" \"delete\" \"deletecollection\" \"patch\" \"update\" \"get\" \"list\" \"watch\"]}}"
            )
        })
        .collect();
    want.push("{APIGroups:[\"apps\"], Resources:[\"deployments\"], Verbs:[\"get\"]}".to_owned());
    // Non-resource sub-rules are never "simple": one line per verb.
    want.push("{NonResourceURLs:[\"/metrics\"], Verbs:[\"get\"]}".to_owned());
    want.push("{NonResourceURLs:[\"/metrics\"], Verbs:[\"list\"]}".to_owned());
    want.sort_unstable();
    assert_eq!(
        err.message(),
        format!(
            "user \"lead\" (groups=[]) is attempting to grant RBAC permissions not currently held:\n{}",
            want.join("\n")
        )
    );
}

#[test]
fn binding_writes_reject_invalid_role_ref_path_segments() {
    let snap = escalation_snapshot();
    let masters = s(&["system:masters"]);
    let su = UserInfo::new("root", &masters);
    let allow_all = |_: &AuthzRequest<'_>| Decision::Allow;
    for name in ["..", ".", "a/b", "a%2Fb"] {
        let role_ref = RoleRefSpec::cluster_role(name);
        for (kind, ns) in [
            (BindingKind::RoleBinding, "team"),
            (BindingKind::ClusterRoleBinding, ""),
        ] {
            let write = BindingWrite {
                kind,
                request_namespace: ns,
                role_ref: &role_ref,
            };
            // Rejected even for `system:masters` and an allow-all chain.
            let err = check_binding_write(&allow_all, &snap, su, &write).unwrap_err();
            assert_eq!(err.kind(), EscalationErrorKind::InvalidBinding, "{name}");
            assert!(
                err.message().starts_with("roleRef.name: Invalid value: "),
                "{name}: {}",
                err.message()
            );
        }
    }
}

#[test]
fn huge_compact_rules_compile_and_deny_with_bounded_memory() {
    let n = 100usize;
    let words = |p: &str| -> Vec<String> { (0..n).map(|i| format!("{p}{i}")).collect() };
    let huge = Rule::new(words("v"))
        .groups(words("g"))
        .resources(words("r"))
        .names(words("n"));
    let started = std::time::Instant::now();
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role("huge", vec![huge.clone()]);
    b.add_cluster_role(
        "huge-concrete",
        vec![
            Rule::new(words("v"))
                .groups(words("g"))
                .resources(words("r")),
        ],
    );
    b.add_cluster_role(
        "pods",
        vec![Rule::new(["get"]).groups([""]).resources(["pods"])],
    );
    for role in ["huge", "huge-concrete", "pods"] {
        b.add_binding(BindingSpec::cluster(
            role,
            RoleRefSpec::cluster_role(role),
            vec![SubjectSpec::user(role)],
        ));
    }
    let snap = b.build();
    let stats = snap.stats();
    assert_eq!(
        stats.indexed_pairs, 1,
        "only the small rule is indexed: {stats:?}"
    );
    assert!(stats.arena_bytes < 8 * 1024, "{stats:?}");
    let none: Vec<String> = Vec::new();
    let concrete = UserInfo::new("huge-concrete", &none);
    assert!(snap.allows(&AuthzRequest::resource(
        concrete,
        "v99",
        "",
        ResourceAttrs::new("g0", "r99")
    )));
    // 10^8 atomic sub-rules: denial stops after MAX_REPORTED_MISSING + 1.
    let pods = UserInfo::new("pods", &none);
    let err = confirm_no_escalation(&snap, pods, "", std::slice::from_ref(&huge)).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert_eq!(err.missing_rules().len(), MAX_REPORTED_MISSING);
    assert!(err.missing_truncated());
    assert!(err.message().contains(&format!(
        "truncated: more than {MAX_REPORTED_MISSING} missing permissions"
    )));
    let write = RoleWrite {
        kind: RoleKind::ClusterRole,
        request_namespace: "",
        request_name: "",
        rules: std::slice::from_ref(&huge),
        has_aggregation_rule: false,
    };
    assert!(check_role_write(&snap, &snap, pods, &write).is_err());
    assert!(
        bind(&snap, pods, "ns", &RoleRefSpec::cluster_role("huge"))
            .unwrap_err()
            .missing_truncated()
    );
    // Holding the role itself covers it without enumerating the product
    // eagerly (coverage stays lazy; the 10^4 slice keeps the debug run fast).
    let small = Rule::new(words("v").into_iter().take(10))
        .groups(words("g").into_iter().take(10))
        .resources(words("r").into_iter().take(10))
        .names(words("n").into_iter().take(10));
    let holder = UserInfo::new("huge", &none);
    assert!(confirm_no_escalation(&snap, holder, "ns", std::slice::from_ref(&small)).is_ok());
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn empty_non_resource_url_authorize_and_explain_agree() {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role("empty", vec![Rule::new(["get"]).urls([""])]);
    b.add_binding(BindingSpec::cluster(
        "e",
        RoleRefSpec::cluster_role("empty"),
        vec![SubjectSpec::user("u")],
    ));
    let snap = b.build();
    let none: Vec<String> = Vec::new();
    let u = UserInfo::new("u", &none);
    for (path, allowed) in [
        ("", true),
        ("/", false),
        ("/healthz", false),
        ("/api", false),
    ] {
        let req = AuthzRequest::non_resource(u, "get", path);
        assert_eq!(snap.authorize(&req).is_allowed(), allowed, "{path:?}");
        assert_eq!(
            snap.explain(&req).decision,
            snap.authorize(&req),
            "{path:?}"
        );
    }
}

#[test]
fn binding_escalation_prevention() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    let lead = UserInfo::new("lead", &none);
    // Holds every rule of pod-admin in `team` → may bind it there, not elsewhere.
    assert!(bind(&snap, lead, "team", &RoleRefSpec::cluster_role("pod-admin")).is_ok());
    assert!(
        bind(
            &snap,
            lead,
            "other",
            &RoleRefSpec::cluster_role("pod-admin")
        )
        .is_err()
    );
    let err = bind(
        &snap,
        lead,
        "team",
        &RoleRefSpec::cluster_role("secret-admin"),
    )
    .unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld);
    assert_eq!(err.missing_rules().len(), 1);
    // `bind` on the specific ClusterRole name.
    let binder = UserInfo::new("binder", &none);
    assert!(
        bind(
            &snap,
            binder,
            "team",
            &RoleRefSpec::cluster_role("secret-admin")
        )
        .is_ok()
    );
    assert!(
        bind(
            &snap,
            binder,
            "team",
            &RoleRefSpec::cluster_role("pod-admin")
        )
        .is_err()
    );
    assert!(
        bind(
            &snap,
            binder,
            "",
            &RoleRefSpec::cluster_role("secret-admin")
        )
        .is_err()
    );
    // Unresolvable role references are forbidden for non-binders.
    let err = bind(&snap, lead, "team", &RoleRefSpec::role("nope")).unwrap_err();
    assert_eq!(err.kind(), EscalationErrorKind::RoleRefUnresolved);
    assert_eq!(
        err.message(),
        "role.rbac.authorization.k8s.io \"nope\" not found"
    );
    assert!(bind(&snap, lead, "team", &RoleRefSpec::role("secrets")).is_err());
    let sec = UserInfo::new("sec", &none);
    assert!(bind(&snap, sec, "team", &RoleRefSpec::role("secrets")).is_ok());
}

// ---------------------------------------------------------------------------
// Differential property test against a brute-force upstream port
// ---------------------------------------------------------------------------

mod oracle {
    use super::*;

    fn rule_allows(rule: &Rule, req: &AuthzRequest<'_>) -> bool {
        let verb_ok = rule.verbs.iter().any(|v| v == "*" || v == req.verb);
        match req.target {
            Target::Resource(a) => {
                let combined = if a.subresource.is_empty() {
                    a.resource.to_owned()
                } else {
                    format!("{}/{}", a.resource, a.subresource)
                };
                verb_ok
                    && rule.api_groups.iter().any(|g| g == "*" || g == a.group)
                    && rule.resources.iter().any(|r| {
                        r == "*"
                            || *r == combined
                            || (!a.subresource.is_empty() && *r == format!("*/{}", a.subresource))
                    })
                    && (rule.resource_names.is_empty()
                        || rule.resource_names.iter().any(|n| n == a.name))
            }
            Target::NonResource { path } => {
                verb_ok
                    && rule.non_resource_urls.iter().any(|u| {
                        u == "*"
                            || u == path
                            || (u.ends_with('*') && path.starts_with(u.trim_end_matches('*')))
                    })
            }
        }
    }

    fn applies(user: UserInfo<'_>, subject: &SubjectSpec, ns: &str) -> bool {
        match subject.kind.as_str() {
            "User" => user.name == subject.name,
            "Group" => user.groups.contains(&subject.name),
            "ServiceAccount" => {
                let sa_ns = if subject.namespace.is_empty() {
                    ns
                } else {
                    &subject.namespace
                };
                !sa_ns.is_empty()
                    && user.name == format!("system:serviceaccount:{sa_ns}:{}", subject.name)
            }
            _ => false,
        }
    }

    type Roles = [(RoleKind, String, String, Vec<Rule>)];

    fn scope(b: &BindingSpec) -> &str {
        match b.kind {
            BindingKind::ClusterRoleBinding => "",
            BindingKind::RoleBinding => &b.namespace,
        }
    }

    fn valid(b: &BindingSpec) -> bool {
        match b.kind {
            BindingKind::ClusterRoleBinding => b.role_ref.kind == "ClusterRole",
            BindingKind::RoleBinding => !b.namespace.is_empty(),
        }
    }

    fn lookup<'r>(roles: &'r Roles, b: &BindingSpec) -> Option<&'r [Rule]> {
        let (kind, ns) = match b.role_ref.kind.as_str() {
            "Role" => (RoleKind::Role, scope(b)),
            "ClusterRole" => (RoleKind::ClusterRole, ""),
            _ => return None,
        };
        roles
            .iter()
            .rev()
            .find(|(k, n, name, _)| {
                *k == kind && *name == b.role_ref.name && (kind == RoleKind::ClusterRole || n == ns)
            })
            .map(|(_, _, _, rules)| rules.as_slice())
    }

    pub(super) fn authorize(
        roles: &Roles,
        bindings: &[BindingSpec],
        req: &AuthzRequest<'_>,
    ) -> bool {
        // Upstream RBAC: `system:masters` is not special (separate authorizer).
        let visit = |b: &BindingSpec| {
            valid(b)
                && b.subjects.iter().any(|s| applies(req.user, s, scope(b)))
                && lookup(roles, b).is_some_and(|rules| rules.iter().any(|r| rule_allows(r, req)))
        };
        bindings
            .iter()
            .filter(|b| b.kind == BindingKind::ClusterRoleBinding)
            .any(visit)
            || (!req.namespace.is_empty()
                && bindings
                    .iter()
                    .filter(|b| b.kind == BindingKind::RoleBinding && b.namespace == req.namespace)
                    .any(visit))
    }

    pub(super) fn any_rule_allows(rules: &[Rule], req: &AuthzRequest<'_>) -> bool {
        rules.iter().any(|r| rule_allows(r, req))
    }

    /// Role table lookup: last insert wins per `(kind, namespace, name)`, a
    /// `ClusterRole` ignores the namespace it was added with, and a `Role`
    /// without a namespace is dropped.
    pub(super) fn role_rules<'r>(
        roles: &'r Roles,
        kind: RoleKind,
        ns: &str,
        name: &str,
    ) -> Option<&'r [Rule]> {
        roles
            .iter()
            .rev()
            .find(|(k, n, role, _)| {
                *k == kind
                    && role == name
                    && match kind {
                        RoleKind::ClusterRole => true,
                        RoleKind::Role => !n.is_empty() && n == ns,
                    }
            })
            .map(|(_, _, _, rules)| rules.as_slice())
    }

    /// Upstream `GetRoleReferenceRules` with exact error text.
    pub(super) fn role_ref_rules<'r>(
        roles: &'r Roles,
        role_ref: &RoleRefSpec,
        ns: &str,
    ) -> Result<&'r [Rule], String> {
        let name = &role_ref.name;
        match role_ref.kind.as_str() {
            "Role" => role_rules(roles, RoleKind::Role, ns, name)
                .ok_or_else(|| format!("role.rbac.authorization.k8s.io \"{name}\" not found")),
            "ClusterRole" => role_rules(roles, RoleKind::ClusterRole, "", name).ok_or_else(|| {
                format!("clusterrole.rbac.authorization.k8s.io \"{name}\" not found")
            }),
            other => Err(format!("unsupported role reference kind: \"{other}\"")),
        }
    }

    /// Resolution errors of every binding applying to `user` in `ns`, in
    /// upstream visit order (cluster bindings, then the namespace's).
    pub(super) fn rules_for_errors(
        roles: &Roles,
        bindings: &[BindingSpec],
        user: UserInfo<'_>,
        ns: &str,
    ) -> Vec<String> {
        let cluster = bindings
            .iter()
            .filter(|b| b.kind == BindingKind::ClusterRoleBinding);
        let namespaced = bindings
            .iter()
            .filter(|b| b.kind == BindingKind::RoleBinding && !ns.is_empty() && b.namespace == ns);
        cluster
            .chain(namespaced)
            .filter(|b| b.subjects.iter().any(|s| applies(user, s, scope(b))))
            .filter_map(|b| match b.validate() {
                Err(e) => Some(format!(
                    "{}.rbac.authorization.k8s.io \"{}\" is invalid: {e}",
                    b.kind.resource(),
                    b.name
                )),
                Ok(_) => role_ref_rules(roles, &b.role_ref, scope(b)).err(),
            })
            .collect()
    }
}

const VERBS: &[&str] = &[
    "get", "list", "create", "delete", "*", "post", "custom", "escalate",
];
const API_GROUPS: &[&str] = &["", "apps", "*", "batch"];
const RESOURCES: &[&str] = &[
    "pods",
    "pods/log",
    "*/log",
    "*",
    "deployments",
    "pods/status",
    "*/status",
    "secrets",
    "pods/*",
    "*/",
];
const NAMES: &[&str] = &["a", "b", ""];
const URLS: &[&str] = &[
    "/healthz",
    "/apis/*",
    "*",
    "/api",
    "/apis/apps",
    "/hea*",
    "/metrics",
    "**",
    "",
];
const USERS: &[&str] = &[
    "alice",
    // Never a binding subject: the miss-heavy (no grant at all) path.
    "stranger",
    "bob",
    "system:serviceaccount:ns1:sa",
    "system:serviceaccount:ns2:sa",
    "system:serviceaccount:ns1:other",
];
const USER_GROUPS: &[&str] = &["g1", "g2", "system:authenticated", "system:masters"];
const SCOPES: &[&str] = &["", "ns1", "ns2"];
const ROLE_NAMES: &[&str] = &["r1", "r2", "r3", "r4"];
const REQ_RESOURCES: &[&str] = &["pods", "deployments", "secrets", "*", "pods/x"];
const REQ_SUBS: &[&str] = &["", "log", "status", "*", "exec"];
const REQ_NAMES: &[&str] = &["", "a", "b", "c"];
const REQ_PATHS: &[&str] = &[
    "/healthz",
    "/healthz/etcd",
    "/apis",
    "/apis/",
    "/apis/apps",
    "/api",
    "/metrics",
    "/hea",
    "*",
    "/x",
    "",
];

fn strs(v: Vec<&'static str>) -> Vec<String> {
    v.into_iter().map(str::to_owned).collect()
}

fn arb_rule() -> impl Strategy<Value = Rule> {
    (
        prop::collection::vec(select(VERBS), 0..3),
        prop::collection::vec(select(API_GROUPS), 0..3),
        prop::collection::vec(select(RESOURCES), 0..3),
        prop::collection::vec(select(NAMES), 0..2),
        prop::collection::vec(select(URLS), 0..2),
    )
        .prop_map(|(v, g, r, n, u)| Rule {
            verbs: strs(v),
            api_groups: strs(g),
            resources: strs(r),
            resource_names: strs(n),
            non_resource_urls: strs(u),
        })
}

fn arb_subject() -> impl Strategy<Value = SubjectSpec> {
    prop_oneof![
        select(&["alice", "bob"][..]).prop_map(SubjectSpec::user),
        select(&["g1", "g2", "system:authenticated"][..]).prop_map(SubjectSpec::group),
        (
            select(&["", "ns1", "ns2"][..]),
            select(&["sa", "other"][..])
        )
            .prop_map(|(ns, n)| SubjectSpec::service_account(ns, n)),
        Just(SubjectSpec {
            kind: "Robot".into(),
            name: "alice".into(),
            namespace: String::new()
        }),
    ]
}

fn arb_role() -> impl Strategy<Value = (RoleKind, String, String, Vec<Rule>)> {
    (
        prop_oneof![Just(RoleKind::Role), Just(RoleKind::ClusterRole)],
        // `""` exercises the dropped namespace-less `Role`; a `ClusterRole`
        // keeps its (ignored) namespace so `add_role` must normalise it.
        select(&["", "ns1", "ns2"][..]),
        select(ROLE_NAMES),
        prop::collection::vec(arb_rule(), 0..4),
    )
        .prop_map(|(k, ns, name, rules)| (k, ns.to_owned(), name.to_owned(), rules))
}

fn arb_binding() -> impl Strategy<Value = BindingSpec> {
    (
        select(SCOPES),
        prop::bool::weighted(0.15),
        select(&["Role", "ClusterRole", "ClusterRole", "Bogus"][..]),
        select(ROLE_NAMES),
        prop::collection::vec(arb_subject(), 0..3),
    )
        .prop_map(|(ns, flip, kind, role, subjects)| BindingSpec {
            // Mostly well-formed; `flip` yields a namespace-less RoleBinding
            // (must never become cluster-wide) or a ClusterRoleBinding with a
            // stray namespace (still cluster-wide).
            kind: match (ns.is_empty(), flip) {
                (true, false) | (false, true) => BindingKind::ClusterRoleBinding,
                (true, true) | (false, false) => BindingKind::RoleBinding,
            },
            name: format!("b-{role}"),
            namespace: ns.to_owned(),
            role_ref: RoleRefSpec {
                api_group: "rbac.authorization.k8s.io".into(),
                kind: kind.into(),
                name: role.into(),
            },
            subjects,
        })
}

#[derive(Clone, Debug)]
struct Req {
    user: &'static str,
    groups: Vec<String>,
    verb: &'static str,
    namespace: &'static str,
    resource: Option<(&'static str, &'static str, &'static str, &'static str)>,
    path: &'static str,
}

impl Req {
    fn as_request(&self) -> AuthzRequest<'_> {
        let user = UserInfo::new(self.user, &self.groups);
        match self.resource {
            Some((g, r, sub, name)) => AuthzRequest::resource(
                user,
                self.verb,
                self.namespace,
                ResourceAttrs::new(g, r).subresource(sub).name(name),
            ),
            None => AuthzRequest::non_resource(user, self.verb, self.path),
        }
    }
}

fn arb_req() -> impl Strategy<Value = Req> {
    (
        select(USERS),
        prop::collection::vec(select(USER_GROUPS), 0..3),
        select(VERBS),
        select(&["", "ns1", "ns2", "ns3"][..]),
        prop::option::weighted(
            0.8,
            (
                select(&["", "apps", "batch", "*"][..]),
                select(REQ_RESOURCES),
                select(REQ_SUBS),
                select(REQ_NAMES),
            ),
        ),
        select(REQ_PATHS),
    )
        .prop_map(|(user, groups, verb, namespace, resource, path)| Req {
            user,
            // Keep `system:masters` rare so the RBAC paths dominate.
            groups: strs(
                groups
                    .into_iter()
                    .filter(|g| *g != "system:masters" || user == "bob")
                    .collect(),
            ),
            verb,
            namespace: if resource.is_some() { namespace } else { "" },
            resource,
            path,
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

    #[test]
    fn compiled_snapshot_matches_brute_force_oracle(
        roles in prop::collection::vec(arb_role(), 0..7),
        bindings in prop::collection::vec(arb_binding(), 0..9),
        reqs in prop::collection::vec(arb_req(), 1..24),
    ) {
        let mut b = SnapshotBuilder::new();
        for (kind, ns, name, rules) in &roles {
            b.add_role(*kind, ns, name, rules.clone());
        }
        for binding in &bindings {
            b.add_binding(binding.clone());
        }
        let snap = b.build();
        for r in &reqs {
            let req = r.as_request();
            let want = oracle::authorize(&roles, &bindings, &req);
            let got = snap.authorize(&req);
            prop_assert_eq!(got.is_allowed(), want, "request {:?}", r);
            prop_assert!(got != Decision::Deny);
            prop_assert_eq!(snap.explain(&req).decision, got);
            let listed = snap.rules_for(req.user, req.namespace);
            let owned: Vec<Rule> = listed.rules.iter().copied().cloned().collect();
            let via_rules = oracle::any_rule_allows(&owned, &req);
            prop_assert_eq!(via_rules, want);
            // The allocation-free grant visitor sees exactly the listed rules.
            let mut visited = std::collections::BTreeSet::new();
            snap.any_granted_rule(req.user, req.namespace, |r| { visited.insert(r.clone()); false });
            let listed_set: std::collections::BTreeSet<Rule> = owned.iter().cloned().collect();
            prop_assert_eq!(visited, listed_set);
            // A user always holds their own rules (except upstream's quirk:
            // `BreakdownRule` emits URL sub-rules without `resourceNames`, so an
            // owner rule carrying both never covers its own URLs).
            let self_coverable: Vec<Rule> = owned
                .iter()
                .filter(|r| r.resource_names.is_empty() || r.non_resource_urls.is_empty())
                .cloned()
                .collect();
            prop_assert!(confirm_no_escalation(&snap, req.user, req.namespace, &self_coverable).is_ok());
            // Resolution errors: exact text and visit order.
            let want_errors = oracle::rules_for_errors(&roles, &bindings, req.user, req.namespace);
            prop_assert_eq!(&listed.errors, &want_errors);
            if !want {
                prop_assert_eq!(&snap.explain(&req).errors, &want_errors);
            }
        }
        // Role table: last-insert-wins lookups and exact `roleRef` error text.
        let names = ROLE_NAMES.iter().copied().chain(["missing", ""]);
        for name in names {
            for ns in ["", "ns1", "ns2", "ns3"] {
                for kind in [RoleKind::Role, RoleKind::ClusterRole] {
                    prop_assert_eq!(
                        snap.role_rules(kind, ns, name),
                        oracle::role_rules(&roles, kind, ns, name),
                        "role_rules({:?}, {:?}, {:?})", kind, ns, name
                    );
                }
                for ref_kind in ["Role", "ClusterRole", "Bogus", ""] {
                    let role_ref = RoleRefSpec {
                        api_group: "rbac.authorization.k8s.io".into(),
                        kind: ref_kind.into(),
                        name: name.into(),
                    };
                    prop_assert_eq!(
                        snap.role_ref_rules(&role_ref, ns),
                        oracle::role_ref_rules(&roles, &role_ref, ns),
                        "role_ref_rules({:?}, {:?})", role_ref, ns
                    );
                }
            }
        }
    }

    #[test]
    fn covers_is_sound_and_consistent(
        owner in prop::collection::vec(arb_rule(), 0..5),
        servant in prop::collection::vec(arb_rule(), 0..4),
        reqs in prop::collection::vec(arb_req(), 1..24),
    ) {
        let owner_refs: Vec<&Rule> = owner.iter().collect();
        let covered = covers(&owner_refs, &servant);
        prop_assert_eq!(covered, uncovered_rules(&owner_refs, &servant).is_empty());
        if covered {
            for r in &reqs {
                if r.resource.is_some_and(|(_, res, _, _)| res.contains('/')) {
                    continue;
                }
                let req = r.as_request();
                if oracle::any_rule_allows(&servant, &req) {
                    prop_assert!(oracle::any_rule_allows(&owner, &req), "servant grants {:?} beyond owner", r);
                }
            }
        }
    }
}

#[test]
fn raw_non_utf8_subresource_never_matches_fffd_grant_but_matches_wildcard() {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "fffd-extra",
        vec![
            Rule::new(["impersonate"])
                .groups(["authentication.k8s.io"])
                .resources(["userextras/foo\u{FFFD}", "*/foo\u{FFFD}", "userextras/*"]),
        ],
    );
    b.add_cluster_role(
        "wild-extra",
        vec![
            Rule::new(["impersonate"])
                .groups(["authentication.k8s.io"])
                .resources(["*"]),
        ],
    );
    b.add_binding(BindingSpec::cluster(
        "alice-fffd",
        RoleRefSpec::cluster_role("fffd-extra"),
        vec![SubjectSpec::user("alice")],
    ));
    b.add_binding(BindingSpec::cluster(
        "bob-wild",
        RoleRefSpec::cluster_role("wild-extra"),
        vec![SubjectSpec::user("bob")],
    ));
    let snap = b.build();

    let empty_groups: Vec<String> = Vec::new();
    let alice = UserInfo::new("alice", &empty_groups);
    let bob = UserInfo::new("bob", &empty_groups);
    let attrs = ResourceAttrs::new("authentication.k8s.io", "userextras")
        .subresource("foo\u{FFFD}")
        .name("bar");
    let alice_req = AuthzRequest::resource(alice, "impersonate", "", attrs);
    let bob_req = AuthzRequest::resource(bob, "impersonate", "", attrs);

    // Non-UTF-8 raw bytes `foo\xff` and `foo\xfe` must NOT match `userextras/foo\u{FFFD}`.
    assert_eq!(
        snap.authorize_raw_subresource(&alice_req, b"foo\xff"),
        Decision::NoOpinion
    );
    assert_eq!(
        snap.explain_raw_subresource(&alice_req, b"foo\xff")
            .decision,
        Decision::NoOpinion
    );
    assert_eq!(
        snap.authorize_raw_subresource(&alice_req, b"foo\xfe"),
        Decision::NoOpinion
    );
    // Actual UTF-8 U+FFFD bytes (`foo\xef\xbf\xbd`) DO match `userextras/foo\u{FFFD}`.
    assert_eq!(
        snap.authorize_raw_subresource(&alice_req, "foo\u{FFFD}".as_bytes()),
        Decision::Allow
    );
    // Wildcard `resources: ["*"]` matches raw non-UTF-8 bytes just like upstream.
    assert_eq!(
        snap.authorize_raw_subresource(&bob_req, b"foo\xff"),
        Decision::Allow
    );
    assert_eq!(
        snap.explain_raw_subresource(&bob_req, b"foo\xff").decision,
        Decision::Allow
    );
}

// ---------------------------------------------------------------------------
// Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml):
// each test below fails under the named mutant of the decision code.
// ---------------------------------------------------------------------------

/// `push_url_rule`: an exact non-resource URL must not also become a prefix
/// (mutant: `ends_with('*') && !prefix.is_empty()` → `||`).
#[test]
fn exact_non_resource_url_is_not_a_prefix() {
    let snap = corpus();
    let devs = s(&["system:authenticated", "devs"]);
    let dev = UserInfo::new("dana", &devs);
    assert!(snap.allows(&AuthzRequest::non_resource(dev, "get", "/healthz")));
    for path in ["/healthzz", "/healthz/", "/healthz/ready"] {
        assert!(
            !snap.allows(&AuthzRequest::non_resource(dev, "get", path)),
            "{path}"
        );
        assert!(
            !snap
                .explain(&AuthzRequest::non_resource(dev, "get", path))
                .decision
                .is_allowed(),
            "{path}"
        );
    }
}

/// `authorize_raw_subresource` / `explain_raw_subresource` decide on the raw
/// subresource bytes, not on the request's own subresource (mutant: the
/// rewritten `target` field deleted from the struct expression).
#[test]
fn raw_subresource_replaces_the_request_subresource() {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "status-only",
        vec![Rule::new(["get"]).groups([""]).resources(["pods/status"])],
    );
    b.add_binding(BindingSpec::cluster(
        "status-only",
        RoleRefSpec::cluster_role("status-only"),
        vec![SubjectSpec::user("u")],
    ));
    let snap = b.build();
    let none: Vec<String> = Vec::new();
    let u = UserInfo::new("u", &none);
    let req = |sub: &'static str| {
        AuthzRequest::resource(
            u,
            "get",
            "ns",
            ResourceAttrs::new("", "pods").subresource(sub),
        )
    };
    assert!(!snap.allows(&req("")));
    assert!(
        snap.authorize_raw_subresource(&req(""), b"status")
            .is_allowed()
    );
    assert!(
        snap.explain_raw_subresource(&req(""), b"status")
            .decision
            .is_allowed()
    );
    assert!(
        !snap
            .authorize_raw_subresource(&req("status"), b"")
            .is_allowed()
    );
    assert!(
        !snap
            .explain_raw_subresource(&req("status"), b"")
            .decision
            .is_allowed()
    );
    assert!(
        !snap
            .authorize_raw_subresource(&req("status"), b"log")
            .is_allowed()
    );
}

/// `combined_resource_eq`: `nodes/status` never matches `pods/status`, and a
/// same-length `podx/log` never matches `pods/log` (mutants: either `&&` → `||`).
#[test]
fn combined_resource_needs_every_component() {
    use rk_authz_eval::rule::{combined_resource_eq, resource_matches};
    assert!(combined_resource_eq("pods/log", "pods", "log"));
    for (rule, res, sub) in [
        ("nodes/status", "pods", "status"),
        ("podx/log", "pods", "log"),
        ("pods-log", "pods", "log"),
        ("pods/lag", "pods", "log"),
        ("pods/logs", "pods", "log"),
        ("xods/log", "pods", "log"),
    ] {
        assert!(
            !combined_resource_eq(rule, res, sub),
            "{rule} vs {res}/{sub}"
        );
        let r = Rule::new(["get"]).groups([""]).resources([rule]);
        assert!(!resource_matches(&r, res, sub), "{rule} vs {res}/{sub}");
    }
}

/// Escalation `resource_covers`: holding `nodes/log` (or a 5-character
/// resource) does not cover `pods/log`; `*/log` does (mutants: either `&&` → `||`).
#[test]
fn subresource_wildcard_coverage_is_exact() {
    let servant = [Rule::new(["get"]).groups([""]).resources(["pods/log"])];
    for held in ["nodes/log", "abcde", "x/log", "*/lag", "*-log"] {
        let owner = Rule::new(["get"]).groups([""]).resources([held]);
        assert!(
            !covers(&[&owner], &servant),
            "{held} must not cover pods/log"
        );
    }
    let owner = Rule::new(["get"]).groups([""]).resources(["*/log"]);
    assert!(covers(&[&owner], &servant));
}

/// A ClusterRole write without an aggregationRule needs only coverage, not
/// full authority (mutant: `kind == ClusterRole && has_aggregation_rule` → `||`).
#[test]
fn cluster_role_without_aggregation_needs_only_coverage() {
    let snap = escalation_snapshot();
    let none: Vec<String> = Vec::new();
    let sec = UserInfo::new("sec", &none);
    let secrets = [Rule::new(["get"]).groups([""]).resources(["secrets"])];
    let write = RoleWrite {
        kind: RoleKind::ClusterRole,
        request_namespace: "",
        request_name: "",
        rules: &secrets,
        has_aggregation_rule: false,
    };
    assert!(check_role_write(&snap, &snap, sec, &write).is_ok());
    let agg = RoleWrite {
        has_aggregation_rule: true,
        ..write
    };
    assert_eq!(
        check_role_write(&snap, &snap, sec, &agg)
            .unwrap_err()
            .kind(),
        EscalationErrorKind::AggregationRuleRequiresClusterAdmin
    );
}

/// Upstream `nonResourceURLCovers`: a held URL covers a granted one only when
/// equal, or when the held one ends in `*` and is a prefix. Holding some URL
/// never lets a user grant a different one (escalation).
#[test]
fn non_resource_url_grants_need_an_equal_or_star_prefix_url() {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "url-holder",
        vec![
            Rule::new(["get"]).urls(["/healthz", "/apis/*"]),
            Rule::new(["create", "update"])
                .groups(["rbac.authorization.k8s.io"])
                .resources(["clusterroles"]),
        ],
    );
    b.add_binding(BindingSpec::cluster(
        "url-holder",
        RoleRefSpec::cluster_role("url-holder"),
        vec![SubjectSpec::user("u")],
    ));
    let snap = b.build();
    let none: Vec<String> = Vec::new();
    let user = UserInfo::new("u", &none);
    let grant = |url: &'static str| {
        let rules: &'static [Rule] = Box::leak(Box::new([Rule::new(["get"]).urls([url])]));
        check_role_write(
            &snap,
            &snap,
            user,
            &RoleWrite {
                kind: RoleKind::ClusterRole,
                request_namespace: "",
                request_name: "",
                rules,
                has_aggregation_rule: false,
            },
        )
    };
    for ok in ["/healthz", "/apis/", "/apis/apps/v1"] {
        assert!(grant(ok).is_ok(), "{ok}");
    }
    for bad in ["/metrics", "/healthz/ready", "/api", "/apis"] {
        let err = grant(bad).unwrap_err();
        assert_eq!(err.kind(), EscalationErrorKind::PermissionsNotHeld, "{bad}");
    }
}
