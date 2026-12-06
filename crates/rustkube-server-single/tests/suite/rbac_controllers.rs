//! Audit round 2, RB1 + RB2: upstream per-controller bootstrap RBAC and the
//! clusterrole-aggregation controller, exercised end to end through the
//! shipped `SingleNodeServer` over mTLS HTTPS.

use super::*;

use rk_api_rbac::{AggregationRule, PolicyRule, Subject};
use rk_authz::aggregation::{AGGREGATION_FIELD_MANAGER, aggregate_cluster_roles};
use rk_authz::bootstrap::{
    AUTOUPDATE_ANNOTATION, BOOTSTRAPPING_LABEL, controller_role_bindings, controller_roles,
};
use rustkube_server_single::authz::{
    KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER, LEGACY_ROLE_NODE_CONTROLLER,
    LEGACY_ROLE_SA_CONTROLLER, MIGRATION_V1_CONTROLLER_ROLES, ROLE_CLUSTERROLE_AGGREGATION,
    ROLE_NODE_CONTROLLER, ROLE_SA_CONTROLLER, USER_NODE_CONTROLLER, USER_SA_CONTROLLER,
    node_controller_cluster_role, sa_controller_cluster_role,
};

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn kube_system_sa(name: &str) -> Identity {
    Identity::new(format!("system:serviceaccount:kube-system:{name}"))
        .with_group("system:serviceaccounts")
        .with_group("system:serviceaccounts:kube-system")
        .with_group("system:authenticated")
}

async fn get_cr(remote: &RemoteClient, name: &str) -> Option<ClusterRole> {
    remote
        .get_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .ok()
        .map(|o| o.0)
}

async fn get_crb(remote: &RemoteClient, name: &str) -> Option<ClusterRoleBinding> {
    remote
        .get_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .ok()
        .map(|o| o.0)
}

async fn put_cr(remote: &RemoteClient, cr: ClusterRole) {
    remote
        .update_typed(&admin(), &CrObj(cr), &UpdateOptions::default())
        .await
        .unwrap();
}

async fn put_crb(remote: &RemoteClient, crb: ClusterRoleBinding) {
    remote
        .update_typed(&admin(), &CrbObj(crb), &UpdateOptions::default())
        .await
        .unwrap();
}

async fn delete_rbac(remote: &RemoteClient, name: &str) {
    let _crb_gone = remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &DeleteOptions::default(),
        )
        .await;
    let _cr_gone = remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &DeleteOptions::default(),
        )
        .await;
}

fn user(name: &str) -> Subject {
    Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: name.to_owned(),
        namespace: String::new(),
    }
}

fn sa(name: &str) -> Subject {
    Subject {
        kind: "ServiceAccount".to_owned(),
        api_group: String::new(),
        name: name.to_owned(),
        namespace: "kube-system".to_owned(),
    }
}

fn durable(dir: &TempDir) -> ServerConfig {
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg
}

/// RB1: a fresh server stores all 41 upstream `system:controller:*`
/// `ClusterRole`s (exact rules, bootstrap label, autoupdate annotation) and
/// their `ServiceAccount kube-system/<controller>` bindings, which authorize
/// real requests of those ServiceAccounts; RustKube's in-process controllers
/// keep separate `system:rk-*` roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_upstream_controller_rbac_is_bootstrapped_and_authorizes_sas() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    for want in controller_roles() {
        let name = want.metadata.name.clone();
        let got = get_cr(&remote, &name)
            .await
            .unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(got.rules, want.rules, "{name} rules");
        let labels = got.metadata.labels.unwrap_or_default();
        assert_eq!(
            labels.get(BOOTSTRAPPING_LABEL).map(String::as_str),
            Some("rbac-defaults")
        );
        let ann = got.metadata.annotations.unwrap_or_default();
        assert_eq!(
            ann.get(AUTOUPDATE_ANNOTATION).map(String::as_str),
            Some("true")
        );
    }
    for want in controller_role_bindings() {
        let name = want.metadata.name.clone();
        let got = get_crb(&remote, &name)
            .await
            .unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(got.subjects, want.subjects, "{name} subjects");
        assert_eq!(got.role_ref, want.role_ref, "{name} roleRef");
    }
    // `system:controller:node-controller` is upstream's (SA subject), and
    // the in-process controllers' grants live under `system:rk-*`.
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("node-controller")]
    );
    assert!(get_cr(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_none());
    for (role, who) in [
        (ROLE_NODE_CONTROLLER, USER_NODE_CONTROLLER),
        (ROLE_SA_CONTROLLER, USER_SA_CONTROLLER),
    ] {
        assert!(get_cr(&remote, role).await.is_some(), "{role}");
        assert_eq!(
            get_crb(&remote, role).await.unwrap().subjects,
            vec![user(who)]
        );
    }
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some()
    );

    // Real requests of upstream controller ServiceAccounts (impersonated by
    // the admin): node-controller lists Pods cluster-wide, deployment-
    // controller lists ReplicaSets; an unbound kube-system SA is denied.
    let as_sa = |n: &str| admin().with_impersonate(kube_system_sa(n));
    remote
        .list_typed::<PodObj>(
            &as_sa("node-controller"),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .expect("SA node-controller may list pods");
    let replicasets = rk_client_api::CollectionRef::new(
        GroupVersionResource::new("apps", "v1", "replicasets"),
        NamespaceScope::Namespaced("default".to_owned()),
    );
    remote
        .list(
            &as_sa("deployment-controller"),
            &replicasets,
            &ListOptions::default(),
        )
        .await
        .expect("SA deployment-controller may list replicasets");
    let denied = remote
        .list(
            &as_sa("node-controller"),
            &replicasets,
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        denied.status_code(),
        Some(403),
        "node-controller has no replicasets grant"
    );
    let denied = remote
        .list_typed::<PodObj>(
            &as_sa("no-such-controller"),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.status_code(), Some(403));
    h.shutdown().await.unwrap();
}

/// RB1: upstream union auto-reconciliation runs at EVERY start: missing
/// permissions are appended (broken down), extras kept, missing labels and
/// subjects restored, and objects annotated
/// `rbac.authorization.kubernetes.io/autoupdate: "false"` left untouched.
/// Deliberate deviation: an admin-deleted controller role / binding is NOT
/// resurrected (RustKube never recreates deleted bootstrap RBAC).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_controller_rbac_is_union_reconciled_on_restart() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let extra = rule(&["get"], "example.com", &["widgets"], &[]);

    // (a) Drop node-controller's `pods` rule, add an extra, strip labels.
    let mut nc = get_cr(&remote, "system:controller:node-controller")
        .await
        .unwrap();
    let rules = nc.rules.as_mut().unwrap();
    rules.retain(|r| r.resources != ["pods"]);
    rules.push(extra.clone());
    nc.metadata.labels = None;
    put_cr(&remote, nc).await;
    // (b) Protected: emptied and opted out.
    let mut dc = get_cr(&remote, "system:controller:deployment-controller")
        .await
        .unwrap();
    dc.rules = Some(Vec::new());
    dc.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(AUTOUPDATE_ANNOTATION.to_owned(), "false".to_owned());
    put_cr(&remote, dc).await;
    // (c) Deleted role + binding.
    delete_rbac(&remote, "system:controller:job-controller").await;
    // (d) Binding without its subject.
    let mut ttl = get_crb(&remote, "system:controller:ttl-controller")
        .await
        .unwrap();
    ttl.subjects = vec![user("someone")];
    put_crb(&remote, ttl).await;
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let nc = get_cr(&remote, "system:controller:node-controller")
        .await
        .unwrap();
    let got = nc.rules.unwrap();
    assert!(got.contains(&extra), "union keeps extra permissions");
    assert!(
        got.ends_with(&[
            rule(&["delete"], "", &["pods"], &[]),
            rule(&["get"], "", &["pods"], &[]),
            rule(&["list"], "", &["pods"], &[]),
            rule(&["watch"], "", &["pods"], &[]),
        ]),
        "missing permissions appended broken down: {got:?}"
    );
    assert_eq!(
        nc.metadata
            .labels
            .unwrap_or_default()
            .get(BOOTSTRAPPING_LABEL)
            .map(String::as_str),
        Some("rbac-defaults")
    );
    let dc = get_cr(&remote, "system:controller:deployment-controller")
        .await
        .unwrap();
    assert_eq!(
        dc.rules.unwrap_or_default(),
        Vec::<PolicyRule>::new(),
        "autoupdate=false"
    );
    assert!(
        get_cr(&remote, "system:controller:job-controller")
            .await
            .is_none(),
        "admin-deleted role stays deleted"
    );
    assert!(
        get_crb(&remote, "system:controller:job-controller")
            .await
            .is_none(),
        "admin-deleted binding stays deleted"
    );
    assert_eq!(
        get_crb(&remote, "system:controller:ttl-controller")
            .await
            .unwrap()
            .subjects,
        vec![user("someone"), sa("ttl-controller")]
    );
    h.shutdown().await.unwrap();
}

/// RB1 coexistence: a store bootstrapped before the upstream controller
/// roles (RustKube's node-lifecycle role + User binding under upstream's
/// `system:controller:node-controller` name, its SA-controller role under
/// `system:controller:serviceaccount-controller`, no migration marker) is
/// migrated once: grants move to `system:rk-*` (customisations carried
/// over), untouched legacy objects are replaced by upstream's, customised
/// ones are kept, and the in-process node controller still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_legacy_in_process_controller_roles_migrate_once() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let custom = rule(&["list"], "example.com", &["gadgets"], &[]);

    // Rewind to the pre-upgrade shape.
    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    nc.rules = node_controller_cluster_role().rules;
    put_cr(&remote, nc).await;
    let mut ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    ncb.subjects = vec![user(USER_NODE_CONTROLLER)];
    put_crb(&remote, ncb).await;
    let mut legacy_sa = sa_controller_cluster_role();
    legacy_sa.metadata.name = LEGACY_ROLE_SA_CONTROLLER.to_owned();
    legacy_sa.rules.as_mut().unwrap().push(custom.clone());
    remote
        .create_typed(&admin(), &CrObj(legacy_sa), &CreateOptions::default())
        .await
        .unwrap();
    let mut legacy_sa_b = user_binding(
        LEGACY_ROLE_SA_CONTROLLER,
        USER_SA_CONTROLLER,
        LEGACY_ROLE_SA_CONTROLLER,
    );
    legacy_sa_b.0.metadata.labels = Some(BTreeMap::from([(
        BOOTSTRAPPING_LABEL.to_owned(),
        "rbac-defaults".to_owned(),
    )]));
    remote
        .create_typed(&admin(), &legacy_sa_b, &CreateOptions::default())
        .await
        .unwrap();
    for name in [
        ROLE_NODE_CONTROLLER,
        ROLE_SA_CONTROLLER,
        ROLE_CLUSTERROLE_AGGREGATION,
    ] {
        delete_rbac(&remote, name).await;
    }
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Upgrade boot (Ready requires the in-process node controller's grants).
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let upstream_nc = controller_roles()
        .into_iter()
        .find(|r| r.metadata.name == LEGACY_ROLE_NODE_CONTROLLER)
        .unwrap();
    assert_eq!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .rules,
        upstream_nc.rules,
        "untouched legacy role replaced by upstream's"
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("node-controller")]
    );
    assert_eq!(
        get_cr(&remote, ROLE_NODE_CONTROLLER).await.unwrap().rules,
        node_controller_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![user(USER_NODE_CONTROLLER)]
    );
    // Customised legacy SA-controller role: carried over AND kept.
    let carried = get_cr(&remote, ROLE_SA_CONTROLLER)
        .await
        .unwrap()
        .rules
        .unwrap();
    assert!(carried.contains(&custom));
    assert!(get_cr(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_some());
    // Untouched legacy SA-controller binding: carried over and removed.
    assert!(get_crb(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_none());
    assert_eq!(
        get_crb(&remote, ROLE_SA_CONTROLLER).await.unwrap().subjects,
        vec![user(USER_SA_CONTROLLER)]
    );
    assert!(
        get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some()
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    // The in-process node controller (User system:controller:node-controller,
    // now via system:rk-node-controller) can still patch Nodes.
    let nc_ctx = RequestContext::new(node_controller_identity());
    h.loopback()
        .list_typed::<NodeObj>(&nc_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .expect("in-process node controller keeps its grants");

    // Once migrated, an admin-deleted rk role is never recreated.
    delete_rbac(&remote, ROLE_SA_CONTROLLER).await;
    h.shutdown().await.unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(get_cr(&remote, ROLE_SA_CONTROLLER).await.is_none());
    h.shutdown().await.unwrap();
}

fn aggregated(name: &str, selector_label: &str) -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        rules: None,
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![rk_api_meta::LabelSelector {
                match_labels: Some(BTreeMap::from([(
                    selector_label.to_owned(),
                    "true".to_owned(),
                )])),
                match_expressions: Vec::new(),
            }],
        })),
    }
}

fn labelled(name: &str, label: &str, rules: Vec<PolicyRule>) -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(BTreeMap::from([(label.to_owned(), "true".to_owned())])),
            ..ObjectMeta::default()
        },
        rules: Some(rules),
        aggregation_rule: None,
    }
}

async fn rules_of(remote: &RemoteClient, name: &str) -> Vec<PolicyRule> {
    get_cr(remote, name)
        .await
        .and_then(|c| c.rules)
        .unwrap_or_default()
}

/// RB2: the shipped server runs the clusterrole-aggregation controller:
/// `admin` / `edit` / `view` carry their aggregated `.rules` (upstream
/// order, deduplicated, field manager `clusterrole-aggregation-controller`),
/// and a user-defined aggregated role follows label and rule changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb2_aggregated_cluster_roles_get_their_rules_written() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Converged view of the stored roles == what the controller writes.
    let expect = |all: &[ClusterRole], name: &str| {
        let eff = aggregate_cluster_roles(all);
        all.iter()
            .zip(eff)
            .find(|(c, _)| c.metadata.name == name)
            .map(|(_, r)| r)
            .unwrap()
    };
    let list_all = || async {
        remote
            .list_typed::<CrObj>(&admin(), NamespaceScope::Cluster, &ListOptions::default())
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|o| o.0)
            .collect::<Vec<_>>()
    };
    wait_until("admin/edit/view aggregated", || async {
        let all = list_all().await;
        ["admin", "edit", "view"].iter().all(|n| {
            let stored = all
                .iter()
                .find(|c| c.metadata.name == *n)
                .and_then(|c| c.rules.clone())
                .unwrap_or_default();
            !stored.is_empty() && stored == expect(&all, n)
        })
    })
    .await;
    let view = get_cr(&remote, "view").await.unwrap();
    assert!(
        view.metadata
            .managed_fields
            .iter()
            .any(|m| m.manager == AGGREGATION_FIELD_MANAGER && m.operation == "Apply"),
        "rules owned by {AGGREGATION_FIELD_MANAGER}: {:?}",
        view.metadata.managed_fields
    );
    // Upstream order: edit = system:aggregate-to-edit rules, then view's.
    let edit = rules_of(&remote, "edit").await;
    let to_edit = rules_of(&remote, "system:aggregate-to-edit").await;
    assert!(edit.starts_with(&to_edit));

    // A user-defined aggregated role picks up a newly labelled role, a rule
    // change, and drops it when the label goes away.
    remote
        .create_typed(
            &admin(),
            &CrObj(aggregated("widgets-agg", "example.com/agg-widgets")),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let w1 = rule(&["get"], "example.com", &["widgets"], &[]);
    remote
        .create_typed(
            &admin(),
            &CrObj(labelled(
                "widgets-reader",
                "example.com/agg-widgets",
                vec![w1.clone()],
            )),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("widgets-agg picks up widgets-reader", || async {
        rules_of(&remote, "widgets-agg").await == vec![w1.clone()]
    })
    .await;
    let w2 = rule(&["list"], "example.com", &["widgets"], &[]);
    let mut reader = get_cr(&remote, "widgets-reader").await.unwrap();
    reader.rules = Some(vec![w1.clone(), w2.clone()]);
    put_cr(&remote, reader).await;
    wait_until("widgets-agg follows the rule change", || async {
        rules_of(&remote, "widgets-agg").await == vec![w1.clone(), w2.clone()]
    })
    .await;
    // Labelling a role into `view` propagates to view, edit and admin.
    let w3 = rule(&["watch"], "example.com", &["widgets"], &[]);
    remote
        .create_typed(
            &admin(),
            &CrObj(labelled(
                "widgets-view",
                "rbac.authorization.k8s.io/aggregate-to-view",
                vec![w3.clone()],
            )),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("view/edit/admin gain widgets-view", || async {
        let mut all = true;
        for n in ["view", "edit", "admin"] {
            all &= rules_of(&remote, n).await.contains(&w3);
        }
        all
    })
    .await;
    let mut reader = get_cr(&remote, "widgets-reader").await.unwrap();
    reader.metadata.labels = None;
    put_cr(&remote, reader).await;
    wait_until("widgets-agg empties when unlabelled", || async {
        get_cr(&remote, "widgets-agg")
            .await
            .is_some_and(|c| c.rules.unwrap_or_default().is_empty())
    })
    .await;
    h.shutdown().await.unwrap();
}
