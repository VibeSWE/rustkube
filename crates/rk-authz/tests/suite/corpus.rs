//! Realistic multi-namespace corpus on the bootstrap policy.

use rk_authz::{AuthzRequest, Decision, RbacSnapshot, ResourceAttrs, user_info};

use crate::{identity, realistic_cache};

fn allowed(
    snap: &RbacSnapshot,
    who: (&str, &[&str]),
    verb: &str,
    ns: &str,
    attrs: ResourceAttrs<'_>,
) -> bool {
    let id = identity(who.0, who.1);
    let req = AuthzRequest::resource(user_info(&id), verb, ns, attrs);
    let fast = snap.authorize(&req);
    assert_eq!(
        snap.explain(&req).decision,
        fast,
        "explain/authorize disagree for {req:?}"
    );
    fast == Decision::Allow
}

fn url_allowed(snap: &RbacSnapshot, who: (&str, &[&str]), verb: &str, path: &str) -> bool {
    let id = identity(who.0, who.1);
    snap.allows(&AuthzRequest::non_resource(user_info(&id), verb, path))
}

const AUTH: &str = "system:authenticated";

#[test]
fn aggregated_admin_edit_view_per_namespace() {
    let snap = realistic_cache().compile();
    let admin = ("alice", &[AUTH, "payments-admins"][..]);
    let dev = ("dan", &[AUTH, "payments-devs"][..]);
    let auditor = ("audrey", &[AUTH, "auditors"][..]);
    let pods = ResourceAttrs::new("", "pods");
    let deploy = ResourceAttrs::new("apps", "deployments").name("api");

    // view ⊂ edit ⊂ admin, all scoped to `payments`.
    assert!(allowed(&snap, auditor, "list", "payments", pods));
    assert!(allowed(
        &snap,
        auditor,
        "get",
        "search",
        pods.name("x").subresource("log")
    ));
    assert!(!allowed(
        &snap,
        auditor,
        "delete",
        "payments",
        pods.name("x")
    ));
    assert!(!allowed(
        &snap,
        auditor,
        "get",
        "payments",
        ResourceAttrs::new("", "secrets").name("s")
    ));
    assert!(allowed(&snap, dev, "patch", "payments", deploy));
    assert!(allowed(
        &snap,
        dev,
        "create",
        "payments",
        ResourceAttrs::new("", "pods").subresource("exec").name("p")
    ));
    assert!(allowed(
        &snap,
        dev,
        "get",
        "payments",
        ResourceAttrs::new("", "secrets").name("s")
    ));
    assert!(!allowed(&snap, dev, "patch", "search", deploy));
    assert!(!allowed(
        &snap,
        dev,
        "create",
        "payments",
        ResourceAttrs::new("rbac.authorization.k8s.io", "rolebindings")
    ));
    assert!(allowed(
        &snap,
        admin,
        "create",
        "payments",
        ResourceAttrs::new("rbac.authorization.k8s.io", "rolebindings")
    ));
    assert!(allowed(
        &snap,
        admin,
        "create",
        "payments",
        ResourceAttrs::new("authorization.k8s.io", "localsubjectaccessreviews")
    ));
    assert!(!allowed(
        &snap,
        admin,
        "list",
        "",
        ResourceAttrs::new("", "nodes")
    ));
    assert!(!allowed(
        &snap,
        admin,
        "delete",
        "",
        ResourceAttrs::new("", "namespaces").name("payments")
    ));

    // CRD rules aggregated into view/edit (and transitively admin).
    let widgets = ResourceAttrs::new("example.com", "widgets").name("w");
    assert!(allowed(&snap, auditor, "get", "ml", widgets));
    assert!(!allowed(&snap, auditor, "delete", "ml", widgets));
    assert!(allowed(&snap, dev, "delete", "payments", widgets));
    assert!(allowed(&snap, admin, "update", "payments", widgets));

    // Subresource semantics: `pods/status` is view-only; `pods` ≠ `pods/log`.
    assert!(!allowed(
        &snap,
        dev,
        "update",
        "payments",
        ResourceAttrs::new("", "pods")
            .subresource("status")
            .name("p")
    ));
    assert!(allowed(
        &snap,
        dev,
        "update",
        "payments",
        ResourceAttrs::new("apps", "deployments")
            .subresource("scale")
            .name("a")
    ));
}

#[test]
fn service_accounts_resource_names_and_cluster_scope() {
    let snap = realistic_cache().compile();
    let deployer = (
        "system:serviceaccount:search:deployer",
        &[
            "system:serviceaccounts",
            "system:serviceaccounts:search",
            AUTH,
        ][..],
    );
    let app = (
        "system:serviceaccount:ml:app",
        &["system:serviceaccounts", AUTH][..],
    );
    let cm = ResourceAttrs::new("", "configmaps");
    // Unqualified SA subject defaults to the RoleBinding namespace.
    assert!(allowed(
        &snap,
        deployer,
        "update",
        "search",
        ResourceAttrs::new("apps", "deployments").name("x")
    ));
    assert!(!allowed(
        &snap,
        deployer,
        "update",
        "ml",
        ResourceAttrs::new("apps", "deployments").name("x")
    ));
    // resourceNames: only `get`/`watch` of the named object, never `list`.
    assert!(allowed(&snap, app, "get", "ml", cm.name("app-config")));
    assert!(allowed(&snap, app, "watch", "ml", cm.name("app-config")));
    assert!(!allowed(&snap, app, "get", "ml", cm.name("other")));
    assert!(!allowed(&snap, app, "list", "ml", cm));
    assert!(!allowed(&snap, app, "update", "ml", cm.name("app-config")));
    // Bootstrap: ServiceAccount issuer discovery + basic-user.
    assert!(url_allowed(&snap, app, "get", "/openid/v1/jwks"));
    assert!(allowed(
        &snap,
        app,
        "create",
        "",
        ResourceAttrs::new("authorization.k8s.io", "selfsubjectrulesreviews")
    ));
    let anon = ("system:anonymous", &["system:unauthenticated"][..]);
    assert!(url_allowed(&snap, anon, "get", "/healthz"));
    assert!(url_allowed(&snap, anon, "get", "/version"));
    assert!(!url_allowed(&snap, anon, "get", "/apis"));
    assert!(!url_allowed(&snap, anon, "get", "/metrics"));
    let user = ("u", &[AUTH][..]);
    assert!(url_allowed(&snap, user, "get", "/apis/apps/v1"));
    assert!(url_allowed(&snap, user, "get", "/openapi/v3"));
    assert!(!url_allowed(&snap, user, "post", "/apis"));
}

#[test]
fn system_components_and_aggregated_urls() {
    let snap = realistic_cache().compile();
    let sched = ("system:kube-scheduler", &[AUTH][..]);
    assert!(allowed(
        &snap,
        sched,
        "create",
        "default",
        ResourceAttrs::new("", "pods")
            .subresource("binding")
            .name("p")
    ));
    assert!(allowed(
        &snap,
        sched,
        "update",
        "kube-system",
        ResourceAttrs::new("coordination.k8s.io", "leases").name("kube-scheduler")
    ));
    // Upstream `system::leader-locking-kube-scheduler` grants every lease in
    // kube-system (leases + leasecandidates, not configmaps) …
    assert!(allowed(
        &snap,
        sched,
        "update",
        "kube-system",
        ResourceAttrs::new("coordination.k8s.io", "leases").name("other")
    ));
    assert!(allowed(
        &snap,
        sched,
        "create",
        "kube-system",
        ResourceAttrs::new("coordination.k8s.io", "leasecandidates")
    ));
    // … but only there.
    assert!(!allowed(
        &snap,
        sched,
        "update",
        "default",
        ResourceAttrs::new("coordination.k8s.io", "leases").name("other")
    ));
    assert!(allowed(
        &snap,
        sched,
        "get",
        "kube-system",
        ResourceAttrs::new("", "configmaps").name("extension-apiserver-authentication")
    ));
    let kcm = ("system:kube-controller-manager", &[AUTH][..]);
    assert!(allowed(
        &snap,
        kcm,
        "list",
        "",
        ResourceAttrs::new("anything.io", "whatever")
    ));
    assert!(!allowed(
        &snap,
        kcm,
        "delete",
        "x",
        ResourceAttrs::new("apps", "deployments").name("d")
    ));
    // `system:node` has no subjects (NodeAuthorizer handles nodes).
    let node = ("system:node:n1", &["system:nodes", AUTH][..]);
    assert!(!allowed(
        &snap,
        node,
        "get",
        "default",
        ResourceAttrs::new("", "secrets").name("s")
    ));
    let sre = ("sam", &[AUTH, "sre"][..]);
    assert!(url_allowed(&snap, sre, "get", "/metrics"));
    assert!(url_allowed(&snap, sre, "get", "/debug/pprof/heap"));
    assert!(!url_allowed(&snap, sre, "get", "/debug"));
    assert!(allowed(
        &snap,
        sre,
        "watch",
        "",
        ResourceAttrs::new("", "nodes").subresource("status")
    ));
    let root = ("ops-root", &[AUTH][..]);
    assert!(allowed(
        &snap,
        root,
        "escalate",
        "",
        ResourceAttrs::new("rbac.authorization.k8s.io", "clusterroles").name("x")
    ));
    // RBAC grants `system:masters` only through the bootstrap `cluster-admin`
    // ClusterRoleBinding (no built-in bypass) …
    let masters = ("anyone", &["system:masters"][..]);
    assert!(allowed(
        &snap,
        masters,
        "delete",
        "",
        ResourceAttrs::new("", "nodes").name("n")
    ));
    assert!(url_allowed(&snap, masters, "delete", "/anything"));
    let groups = vec!["system:masters".to_owned()];
    let su = rk_authz::UserInfo::new("anyone", &groups);
    assert_eq!(
        snap.explain(&AuthzRequest::non_resource(su, "delete", "/anything"))
            .reason,
        "RBAC: allowed by ClusterRoleBinding \"cluster-admin\" of ClusterRole \"cluster-admin\" to Group \"system:masters\""
    );
    // … so without that binding only the first-in-chain privileged-group
    // authorizer allows it.
    let mut cache = realistic_cache();
    assert!(cache.remove_cluster_role_binding("cluster-admin").is_some());
    let snap = cache.compile();
    assert!(!url_allowed(&snap, masters, "delete", "/anything"));
    let chain = rk_authz::AuthorizerChain::with_privileged_group(vec![(
        "rbac".to_owned(),
        std::sync::Arc::new(snap) as std::sync::Arc<dyn rk_authz::Authorizer>,
    )])
    .unwrap();
    assert!(chain.is_allowed(&AuthzRequest::non_resource(su, "delete", "/anything")));
    assert!(chain.is_allowed(&AuthzRequest::resource(
        su,
        "delete",
        "",
        ResourceAttrs::new("", "nodes").name("n")
    )));
}

#[test]
fn role_bindings_without_namespace_are_never_cluster_wide() {
    let mut cache = realistic_cache();
    cache.upsert_role_binding(crate::rb(
        "",
        "sneaky",
        "ClusterRole",
        "cluster-admin",
        vec![rk_authz::bootstrap::user("mallory")],
    ));
    let snap = cache.compile();
    let none: Vec<String> = Vec::new();
    let mallory = rk_authz::UserInfo::new("mallory", &none);
    for ns in ["", "default", "kube-system"] {
        assert!(!snap.allows(&AuthzRequest::resource(
            mallory,
            "delete",
            ns,
            ResourceAttrs::new("", "secrets").name("s")
        )));
    }
    assert!(snap.stats().rejected_bindings >= 1);
    // A ClusterRoleBinding may only reference a ClusterRole.
    let mut bad = crate::crb("bad", "admin", vec![rk_authz::bootstrap::user("mallory")]);
    bad.role_ref.kind = "Role".into();
    cache.upsert_cluster_role_binding(bad);
    cache.upsert_role(crate::role(
        "",
        "admin",
        vec![crate::rule(&["*"], &["*"], &["*"])],
    ));
    let snap = cache.compile();
    assert!(!snap.allows(&AuthzRequest::resource(
        mallory,
        "get",
        "",
        ResourceAttrs::new("", "nodes")
    )));
    assert!(rk_authz::try_compile_snapshot(&[], &[], &[], &[]).is_ok());
}

#[test]
fn aggregated_cluster_roles_materialise_like_the_controller() {
    let cache = realistic_cache();
    let crs = cache.aggregated_cluster_roles();
    let find = |n: &str| {
        crs.iter()
            .find(|c| c.metadata.name == n)
            .unwrap()
            .rules
            .clone()
            .unwrap_or_default()
    };
    let view = find("view");
    let edit = find("edit");
    let admin = find("admin");
    assert!(!view.is_empty());
    for r in &view {
        assert!(edit.iter().any(|e| e == r), "edit ⊇ view");
    }
    for r in &edit {
        assert!(admin.iter().any(|e| e == r), "admin ⊇ edit");
    }
    assert!(edit.len() > view.len() && admin.len() > edit.len());
    assert!(view.iter().any(|r| r.api_groups == ["example.com"]));
    let mon = find("monitoring-all");
    assert_eq!(mon.len(), 2);
}

/// P0-4: the authorizer evaluates STORED rules for aggregated ClusterRoles
/// (upstream `pkg/registry/rbac/validation/rule.go:254`), never recomputing
/// aggregation recursively. Two mutually-selecting aggregated ClusterRoles
/// that retained `get configmaps` from a deleted leaf still authorize `get
/// configmaps` (matching upstream's aggregation controller fixed point).
#[test]
fn compile_snapshot_uses_stored_rules_for_cyclic_aggregated_roles() {
    let get_cm = crate::rule(&["get"], &[""], &["configmaps"]);
    let mut agg_a = crate::aggregated_role("agg-a", &[("cycle-b", "true")]);
    agg_a.metadata.labels = Some(std::collections::BTreeMap::from([(
        "cycle-a".to_owned(),
        "true".to_owned(),
    )]));
    agg_a.rules = Some(vec![get_cm.clone()]);

    let mut agg_b = crate::aggregated_role("agg-b", &[("cycle-a", "true")]);
    agg_b.metadata.labels = Some(std::collections::BTreeMap::from([(
        "cycle-b".to_owned(),
        "true".to_owned(),
    )]));
    agg_b.rules = Some(vec![get_cm]);

    let binding = crate::crb(
        "bind-agg-a",
        "agg-a",
        vec![rk_authz::bootstrap::user("alice")],
    );
    let snap = rk_authz::compile_snapshot(&[agg_a, agg_b], &[binding], &[], &[]);
    assert!(
        allowed(
            &snap,
            ("alice", &[AUTH]),
            "get",
            "default",
            ResourceAttrs::new("", "configmaps").name("cfg"),
        ),
        "authorizer must read stored rules of aggregated ClusterRole (upstream rule.go:254)"
    );
}

#[test]
fn snapshot_store_swaps_atomically() {
    let mut cache = realistic_cache();
    let store = std::sync::Arc::new(rk_authz::SnapshotStore::new(cache.compile()));
    let id = identity("newbie", &[AUTH]);
    let req_attrs = ResourceAttrs::new("", "pods");
    let before = store.load();
    assert!(!before.allows(&AuthzRequest::resource(
        user_info(&id),
        "list",
        "ml",
        req_attrs
    )));
    cache.upsert_role_binding(crate::rb(
        "ml",
        "newbie",
        "ClusterRole",
        "view",
        vec![rk_authz::bootstrap::user("newbie")],
    ));
    assert_eq!(store.store(cache.compile()), 1);
    assert!(store.load().allows(&AuthzRequest::resource(
        user_info(&id),
        "list",
        "ml",
        req_attrs
    )));
    // Readers holding the previous generation keep a consistent view.
    assert!(!before.allows(&AuthzRequest::resource(
        user_info(&id),
        "list",
        "ml",
        req_attrs
    )));
    assert!(cache.remove_role_binding("ml", "newbie").is_some());
    store.store(cache.compile());
    assert_eq!(store.generation(), 2);
    assert!(!store.load().allows(&AuthzRequest::resource(
        user_info(&id),
        "list",
        "ml",
        req_attrs
    )));
    let stats = store.load().stats();
    assert!(
        stats.indexed_pairs > 100 && stats.bindings > 20,
        "{stats:?}"
    );
    let (snap, generation) = store.load_with_generation();
    assert_eq!(generation, 2);
    assert_eq!(snap.stats(), stats);
}

#[test]
fn snapshot_and_generation_are_published_together() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Snapshot `g` carries exactly `g` bindings, so a reader can verify the
    // pairing it observed.
    fn snapshot_with(bindings: u64) -> rk_authz::RbacSnapshot {
        let mut b = rk_authz_eval::SnapshotBuilder::new();
        for i in 0..bindings {
            b.add_binding(rk_authz_eval::BindingSpec::cluster(
                format!("b{i}"),
                rk_authz_eval::RoleRefSpec::cluster_role("missing"),
                Vec::new(),
            ));
        }
        b.build()
    }
    let store = Arc::new(rk_authz::SnapshotStore::default());
    let done = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let store = Arc::clone(&store);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                let mut checks = 0u64;
                while !done.load(Ordering::Acquire) || checks == 0 {
                    let (snap, generation) = store.load_with_generation();
                    assert_eq!(snap.stats().bindings as u64, generation);
                    checks += 1;
                }
                checks
            })
        })
        .collect();
    let prebuilt: Vec<_> = (1..=200).map(snapshot_with).collect();
    for (i, snap) in prebuilt.into_iter().enumerate() {
        assert_eq!(store.store(snap), i as u64 + 1);
    }
    done.store(true, Ordering::Release);
    for r in readers {
        assert!(r.join().unwrap() > 0);
    }
    assert_eq!(store.generation(), 200);
}

/// `rk-scheduler-preemption-dra` R4 P1-11: the bootstrap
/// `system:kube-scheduler` role covers exactly the `resource.k8s.io` access
/// upstream v1.37 grants (`bootstrappolicy/policy.go`, `kubeSchedulerRules`):
/// it reads `DeviceClass`, `ResourceSlice` and `ResourceClaim`, writes claims
/// and their `status` / `binding`, and has **no** access to
/// `ResourceClaimTemplate` (only the controller manager and the kubelet read
/// templates), so the scheduler must not need a template informer.
#[test]
fn r4_p1_11_scheduler_role_dra_access_matches_upstream_without_templates() {
    use rk_authz::bootstrap;
    const GROUP: &str = "resource.k8s.io";
    let snap = rk_authz::compile_snapshot(
        &bootstrap::cluster_roles(),
        &bootstrap::cluster_role_bindings(),
        &bootstrap::roles(),
        &bootstrap::role_bindings(),
    );
    let sched = ("system:kube-scheduler", &[AUTH][..]);
    let can = |verb: &str, resource: &str, subresource: &str| {
        let mut attrs = ResourceAttrs::new(GROUP, resource);
        if !subresource.is_empty() {
            attrs = attrs.subresource(subresource);
        }
        allowed(&snap, sched, verb, "", attrs) && allowed(&snap, sched, verb, "ns", attrs)
    };
    let granted: &[(&str, &str, &[&str])] = &[
        ("deviceclasses", "", &["get", "list", "watch"]),
        ("resourceslices", "", &["get", "list", "watch"]),
        ("devicetaintrules", "", &["get", "list", "watch"]),
        (
            "resourceclaims",
            "",
            &[
                "get", "list", "watch", "update", "patch", "create", "delete",
            ],
        ),
        (
            "resourceclaims",
            "status",
            &["get", "list", "watch", "update", "patch"],
        ),
        ("resourceclaims", "binding", &["update", "patch"]),
    ];
    for (resource, subresource, verbs) in granted {
        for verb in *verbs {
            assert!(
                can(verb, resource, subresource),
                "{verb} {resource}/{subresource}"
            );
        }
    }
    let all = [
        "get",
        "list",
        "watch",
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
    ];
    let denied: &[(&str, &str, &[&str])] = &[
        ("resourceclaimtemplates", "", &all),
        ("deviceclasses", "", &all[3..]),
        ("resourceslices", "", &all[3..]),
        ("devicetaintrules", "", &all[3..]),
        ("resourceclaims", "", &all[7..]),
        ("resourceclaims", "status", &["create", "delete"]),
        ("resourceclaims", "binding", &["get", "list", "watch"]),
    ];
    for (resource, subresource, verbs) in denied {
        for verb in *verbs {
            assert!(
                !can(verb, resource, subresource),
                "{verb} {resource}/{subresource} must be denied"
            );
        }
    }
}
