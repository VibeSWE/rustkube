//! Audit round 2, RB1 + RB2: upstream per-controller bootstrap RBAC and the
//! clusterrole-aggregation controller, exercised end to end through the
//! shipped `SingleNodeServer` over mTLS HTTPS.

use super::*;

use rk_api_rbac::{AggregationRule, PolicyRule, RoleRef, Subject};
use rk_authz::aggregation::{AGGREGATION_FIELD_MANAGER, aggregate_cluster_roles};
use rk_authz::bootstrap::{
    AGGREGATE_TO_VIEW, AUTOUPDATE_ANNOTATION, BOOTSTRAPPING_LABEL, controller_role_bindings,
    controller_roles,
};
use rustkube_server_single::authz::{
    BINDING_APISERVER_KUBELET_CLIENT, KEY_KUBELET_CLIENT_RBAC_MIGRATION,
    KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER, KEY_RBAC_MIGRATION_MARKER,
    LEGACY_ROLE_NODE_CONTROLLER, LEGACY_ROLE_SA_CONTROLLER, MIGRATION_V1_CONTROLLER_ROLES,
    MIGRATION_V1_KUBELET_CLIENT, MIGRATION_V4_CONTROLLER_MANAGER,
    MIGRATION_V5_WORKLOAD_CONTROLLERS, ROLE_CLUSTERROLE_AGGREGATION, ROLE_CONTROLLER_MANAGER,
    ROLE_DAEMONSET_CONTROLLER, ROLE_NODE_CONTROLLER, ROLE_SA_CONTROLLER, USER_NODE_CONTROLLER,
    USER_SA_CONTROLLER, clusterrole_aggregation_identity, controller_manager_cluster_role,
    controller_manager_cluster_role_v4, legacy_node_controller_cluster_role,
    legacy_node_controller_cluster_role_binding, legacy_sa_controller_cluster_role,
    legacy_sa_controller_cluster_role_binding, node_controller_cluster_role,
    serviceaccount_controller_identity, workload_controller_cluster_roles,
};
use rustkube_server_single::controllers::run_clusterrole_aggregation_controller_with_reporter;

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

    // P0-5: private `system:rk-*` identities hold ONLY what their in-process
    // loops call — never unused `update`/`get` on clusterroles, never `events`
    // writes on node-controller, never direct `get` on namespaces/SAs.
    let agg_ctx = RequestContext::new(clusterrole_aggregation_identity());
    let view_cr = get_cr(&remote, "view").await.unwrap();
    let agg_get = h
        .loopback()
        .get_typed::<CrObj>(
            &agg_ctx,
            NamespaceScope::Cluster,
            "view",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        agg_get.status_code(),
        Some(403),
        "private aggregation user must not have unused `get clusterroles`"
    );
    let agg_upd = h
        .loopback()
        .update_typed(&agg_ctx, &CrObj(view_cr), &UpdateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        agg_upd.status_code(),
        Some(403),
        "private aggregation user must not have unused `update clusterroles`"
    );
    let nc_ctx = RequestContext::new(node_controller_identity());
    let events = rk_client_api::CollectionRef::new(
        GroupVersionResource::new("", "v1", "events"),
        NamespaceScope::Namespaced("default".to_owned()),
    );
    let nc_ev = h
        .loopback()
        .create(
            &nc_ctx,
            &events,
            EncodedBody::json(
                r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"e","namespace":"default"}}"#,
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        nc_ev.status_code(),
        Some(403),
        "private node controller must not have unused `create events`"
    );
    let sa_ctx = RequestContext::new(serviceaccount_controller_identity());
    let sa_ns_get = h
        .loopback()
        .get_typed::<NsObj>(
            &sa_ctx,
            NamespaceScope::Cluster,
            "default",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        sa_ns_get.status_code(),
        Some(403),
        "private default-SA controller must not have unused `get namespaces`"
    );
    h.shutdown().await.unwrap();
}

/// RB1 (P1-1): upstream reconciliation runs at EVERY normal start
/// (`storage_rbac.go:208-260`, `reconcile_rolebindings.go:99`): absent defaults
/// are recreated, missing permissions are appended (broken down), extras kept,
/// missing labels and subjects restored, changed `roleRef` recreated, and
/// objects annotated `rbac.authorization.kubernetes.io/autoupdate: "false"`
/// left untouched.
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
    // (c) Deleted role + binding (upstream restores both on restart, P1-1).
    delete_rbac(&remote, "system:controller:job-controller").await;
    // (d) Binding without its subject.
    let mut ttl = get_crb(&remote, "system:controller:ttl-controller")
        .await
        .unwrap();
    ttl.subjects = vec![user("someone")];
    put_crb(&remote, ttl).await;
    // (e) Binding whose roleRef was tampered with (recreated on restart).
    delete_rbac(&remote, "system:controller:ttl-after-finished-controller").await;
    let mut wrong_ref = user_binding(
        "system:controller:ttl-after-finished-controller",
        "someone",
        "cluster-admin",
    );
    wrong_ref.0.metadata.annotations = Some(BTreeMap::from([(
        AUTOUPDATE_ANNOTATION.to_owned(),
        "true".to_owned(),
    )]));
    remote
        .create_typed(&admin(), &wrong_ref, &CreateOptions::default())
        .await
        .unwrap();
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
    let want_job_role = controller_roles()
        .into_iter()
        .find(|r| r.metadata.name == "system:controller:job-controller")
        .unwrap();
    let want_job_binding = controller_role_bindings()
        .into_iter()
        .find(|b| b.metadata.name == "system:controller:job-controller")
        .unwrap();
    assert_eq!(
        get_cr(&remote, "system:controller:job-controller")
            .await
            .expect("P1-1: deleted upstream controller role restored on restart")
            .rules,
        want_job_role.rules,
    );
    assert_eq!(
        get_crb(&remote, "system:controller:job-controller")
            .await
            .expect("P1-1: deleted upstream controller binding restored on restart")
            .subjects,
        want_job_binding.subjects,
    );
    assert_eq!(
        get_crb(&remote, "system:controller:ttl-controller")
            .await
            .unwrap()
            .subjects,
        vec![user("someone"), sa("ttl-controller")]
    );
    let repaired = get_crb(&remote, "system:controller:ttl-after-finished-controller")
        .await
        .expect("recreated binding");
    assert_eq!(
        repaired.role_ref.name,
        "system:controller:ttl-after-finished-controller"
    );
    assert_eq!(repaired.subjects, vec![sa("ttl-after-finished-controller")]);
    h.shutdown().await.unwrap();
}

/// RB1 coexistence (P0-1, P0-2): a store bootstrapped before the upstream
/// controller roles moves ONLY byte-identical untouched shipped legacy objects
/// to `system:rk-*` (deleting the untouched legacy objects so upstream's
/// `system:controller:node-controller` can be installed cleanly); customised
/// legacy roles/bindings are left completely untouched and never re-pointed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_legacy_in_process_controller_roles_migrate_once() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let custom = rule(&["list"], "example.com", &["gadgets"], &[]);

    // Rewind to the pre-upgrade shape: untouched shipped legacy node-controller
    // pair, and a customised legacy serviceaccount-controller pair.
    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_nc = legacy_node_controller_cluster_role();
    nc.metadata.labels = shipped_nc.metadata.labels;
    nc.metadata.annotations = shipped_nc.metadata.annotations;
    nc.rules = shipped_nc.rules;
    put_cr(&remote, nc).await;
    let mut ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_ncb = legacy_node_controller_cluster_role_binding();
    ncb.metadata.labels = shipped_ncb.metadata.labels;
    ncb.metadata.annotations = shipped_ncb.metadata.annotations;
    ncb.subjects = shipped_ncb.subjects;
    put_crb(&remote, ncb).await;

    let mut legacy_sa = legacy_sa_controller_cluster_role();
    legacy_sa.rules.as_mut().unwrap().push(custom.clone());
    remote
        .create_typed(&admin(), &CrObj(legacy_sa), &CreateOptions::default())
        .await
        .unwrap();
    let legacy_sa_b = legacy_sa_controller_cluster_role_binding();
    remote
        .create_typed(&admin(), &CrbObj(legacy_sa_b), &CreateOptions::default())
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
    // Customised legacy SA-controller role: pair left completely untouched
    // (never deleted, never re-pointed to system:rk-serviceaccount-controller).
    let kept_sa = get_cr(&remote, LEGACY_ROLE_SA_CONTROLLER)
        .await
        .expect("customised legacy SA role kept");
    assert!(kept_sa.rules.unwrap().contains(&custom));
    assert!(
        get_crb(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_some(),
        "binding referencing customised legacy SA role kept"
    );
    assert!(
        get_cr(&remote, ROLE_SA_CONTROLLER).await.is_none(),
        "customised legacy SA role not copied to private role"
    );
    assert!(
        get_crb(&remote, ROLE_SA_CONTROLLER).await.is_none(),
        "binding for customised legacy SA role not re-pointed"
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
    // now via system:rk-node-controller) can still list Nodes.
    let nc_ctx = RequestContext::new(node_controller_identity());
    h.loopback()
        .list_typed::<NodeObj>(&nc_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .expect("in-process node controller keeps its grants");

    // Once migrated, an admin-deleted rk role is never recreated.
    delete_rbac(&remote, ROLE_CLUSTERROLE_AGGREGATION).await;
    h.shutdown().await.unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none()
    );
    h.shutdown().await.unwrap();
}

/// P0-1 & P0-2: metadata-only customisations (`autoupdate=false`, extra /
/// aggregation labels) and extra-subject / custom-roleRef bindings are treated
/// as customised and preserved untouched — never deleted and never re-pointed
/// to `system:rk-*`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_p0_1_p0_2_migration_preserves_metadata_and_custom_bindings() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Case 1 (P0-1 + P0-2): legacy node-controller binding has original
    // subjects PLUS an extra subject `alice` AND `autoupdate=false`; role has
    // original rules + `autoupdate=false`.
    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_nc = legacy_node_controller_cluster_role();
    nc.rules = shipped_nc.rules;
    nc.metadata.labels = shipped_nc.metadata.labels;
    nc.metadata.annotations = Some(BTreeMap::from([(
        AUTOUPDATE_ANNOTATION.to_owned(),
        "false".to_owned(),
    )]));
    put_cr(&remote, nc).await;

    let mut ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    ncb.metadata.labels = legacy_node_controller_cluster_role_binding()
        .metadata
        .labels;
    ncb.metadata.annotations = Some(BTreeMap::from([(
        AUTOUPDATE_ANNOTATION.to_owned(),
        "false".to_owned(),
    )]));
    ncb.subjects = vec![user(USER_NODE_CONTROLLER), user("alice")];
    put_crb(&remote, ncb).await;

    // Case 2 (P0-1): legacy SA-controller role has exact shipped rules, EXCEPT
    // an added aggregation label (metadata-only customisation); binding has
    // exact shipped subjects, EXCEPT `autoupdate=false`.
    let mut legacy_sa = legacy_sa_controller_cluster_role();
    legacy_sa
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(AGGREGATE_TO_VIEW.to_owned(), "true".to_owned());
    remote
        .create_typed(&admin(), &CrObj(legacy_sa), &CreateOptions::default())
        .await
        .unwrap();
    let mut legacy_sa_b = legacy_sa_controller_cluster_role_binding();
    legacy_sa_b
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(AUTOUPDATE_ANNOTATION.to_owned(), "false".to_owned());
    remote
        .create_typed(&admin(), &CrbObj(legacy_sa_b), &CreateOptions::default())
        .await
        .unwrap();

    for name in [ROLE_NODE_CONTROLLER, ROLE_SA_CONTROLLER] {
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

    // Upgrade boot: metadata-customised and extra-subject legacy objects must
    // stay untouched, and `system:rk-*` must NOT inherit `alice` or re-point
    // any binding's roleRef.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    let got_ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
        .await
        .expect("autoupdate=false legacy node binding preserved");
    assert_eq!(
        got_ncb.role_ref.name, LEGACY_ROLE_NODE_CONTROLLER,
        "customised binding roleRef must not be re-pointed"
    );
    assert_eq!(
        got_ncb.subjects,
        vec![user(USER_NODE_CONTROLLER), user("alice")],
        "customised binding subjects preserved"
    );
    assert_eq!(
        got_ncb
            .metadata
            .annotations
            .unwrap_or_default()
            .get(AUTOUPDATE_ANNOTATION)
            .map(String::as_str),
        Some("false")
    );
    assert!(
        get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
        "P0-2: alice must never be copied onto system:rk-node-controller"
    );
    assert!(
        get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
        "P0-1: autoupdate=false legacy node role preserved, not migrated"
    );

    let got_sa = get_cr(&remote, LEGACY_ROLE_SA_CONTROLLER)
        .await
        .expect("P0-1: legacy SA role with aggregation label preserved");
    assert_eq!(
        got_sa
            .metadata
            .labels
            .unwrap_or_default()
            .get(AGGREGATE_TO_VIEW)
            .map(String::as_str),
        Some("true")
    );
    let got_sa_b = get_crb(&remote, LEGACY_ROLE_SA_CONTROLLER)
        .await
        .expect("P0-1: autoupdate=false legacy SA binding preserved");
    assert_eq!(got_sa_b.role_ref.name, LEGACY_ROLE_SA_CONTROLLER);
    assert!(get_cr(&remote, ROLE_SA_CONTROLLER).await.is_none());
    assert!(get_crb(&remote, ROLE_SA_CONTROLLER).await.is_none());
    h.shutdown().await.unwrap();
}

/// P0-3: crash-safe migration. Scenario: legacy node role exists, legacy node
/// binding was deleted, and upstream's `ServiceAccount kube-system/node-controller`
/// binding is ALREADY installed at `system:controller:node-controller` with no
/// migration marker (simulating a crash between installing upstream bindings
/// and committing the marker). Re-running must migrate the untouched legacy
/// role cleanly and MUST NEVER bind the upstream SA to `system:rk-node-controller`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_p0_3_migration_is_crash_safe_when_upstream_binding_exists() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Put untouched legacy node role at `system:controller:node-controller`,
    // keep upstream's SA binding at `system:controller:node-controller`
    // (legacy binding was deleted, upstream SA binding installed before crash),
    // delete `system:rk-node-controller` role+binding, and clear the marker.
    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_nc = legacy_node_controller_cluster_role();
    nc.rules = shipped_nc.rules;
    nc.metadata.labels = shipped_nc.metadata.labels;
    nc.metadata.annotations = shipped_nc.metadata.annotations;
    put_cr(&remote, nc).await;
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("node-controller")],
        "precondition: upstream SA binding already installed"
    );
    delete_rbac(&remote, ROLE_NODE_CONTROLLER).await;
    // Grant an unrelated binding so the in-process node controller still lets
    // the server become Ready while `ClusterRoleBinding/system:rk-node-controller`
    // stays absent (simulating admin-deleted legacy binding).
    let keep_ready = ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "test-keep-node-ready".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![user(USER_NODE_CONTROLLER)],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "cluster-admin".to_owned(),
        },
    };
    remote
        .create_typed(&admin(), &CrbObj(keep_ready), &CreateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Crash-recovery boot.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_some(),
        "untouched legacy node role migrated to system:rk-node-controller"
    );
    assert!(
        get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
        "P0-3: upstream SA binding must NEVER be copied to system:rk-node-controller"
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("node-controller")],
        "upstream SA binding preserved at system:controller:node-controller"
    );
    // Upstream SA `kube-system/node-controller` must NOT have `get nodes/status`
    // (upstream node-controller role only grants patch/update on nodes/status).
    let as_upstream_nc = admin().with_impersonate(kube_system_sa("node-controller"));
    let node_ref = ObjectRef::new(
        GroupVersionResource::new("", "v1", "nodes"),
        NamespaceScope::Cluster,
        h.node_name(),
    );
    let err = remote
        .get_subresource(
            &as_upstream_nc,
            &node_ref,
            &Subresource::Status,
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "P0-3: upstream node-controller SA must not gain `get nodes/status`"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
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
    // P1-2: when the last matching leaf disappears, the empty SSA apply omits
    // `rules` (never `rules: null`), releasing `f:rules` ownership so stripMeta
    // drops the `clusterrole-aggregation-controller` managedFields entry.
    let empty_agg = get_cr(&remote, "widgets-agg").await.unwrap();
    assert!(
        !empty_agg
            .metadata
            .managed_fields
            .iter()
            .any(|m| m.manager == AGGREGATION_FIELD_MANAGER),
        "P1-2: empty aggregate must drop {AGGREGATION_FIELD_MANAGER} managedFields entry: {:?}",
        empty_agg.metadata.managed_fields
    );
    h.shutdown().await.unwrap();
}

/// P0-4 (shipped server E2E): two mutually-selecting aggregated ClusterRoles
/// that retain `get configmaps` from a deleted leaf still authorize `GET
/// configmaps` through the shipped authorizer (upstream `rule.go:254`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb2_p0_4_cyclic_aggregates_keep_deleted_leaf_rules_in_authorizer() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    let get_cm = rule(&["get", "list"], "", &["configmaps"], &[]);
    remote
        .create_typed(
            &admin(),
            &CrObj(labelled(
                "cycle-leaf",
                "example.com/cycle-b",
                vec![get_cm.clone()],
            )),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mut agg_a = aggregated("cycle-agg-a", "example.com/cycle-b");
    agg_a.metadata.labels = Some(BTreeMap::from([(
        "example.com/cycle-a".to_owned(),
        "true".to_owned(),
    )]));
    remote
        .create_typed(&admin(), &CrObj(agg_a), &CreateOptions::default())
        .await
        .unwrap();
    let mut agg_b = aggregated("cycle-agg-b", "example.com/cycle-a");
    agg_b.metadata.labels = Some(BTreeMap::from([(
        "example.com/cycle-b".to_owned(),
        "true".to_owned(),
    )]));
    remote
        .create_typed(&admin(), &CrObj(agg_b), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(
            &admin(),
            &user_binding("bind-cycle-a", "cycle-user", "cycle-agg-a"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    wait_until("cycle-agg-a and cycle-agg-b both converge", || async {
        rules_of(&remote, "cycle-agg-a").await == vec![get_cm.clone()]
            && rules_of(&remote, "cycle-agg-b").await == vec![get_cm.clone()]
    })
    .await;

    // Delete the leaf and create an unrelated role to guarantee another sync pass.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            "cycle-leaf",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &admin(),
            &CrObj(labelled("cycle-tick", "example.com/unrelated", vec![])),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Both cyclic aggregates retain `get/list configmaps` AND the authorizer
    // allows `cycle-user` to list configmaps in `default`.
    assert_eq!(rules_of(&remote, "cycle-agg-a").await, vec![get_cm.clone()]);
    assert_eq!(rules_of(&remote, "cycle-agg-b").await, vec![get_cm]);
    let as_cycle =
        admin().with_impersonate(Identity::new("cycle-user").with_group("system:authenticated"));
    remote
        .list_typed::<CmObj>(
            &as_cycle,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect("P0-4: shipped authorizer must evaluate stored rules of cyclic aggregate");
    h.shutdown().await.unwrap();
}

/// P2-a: an aggregated `ClusterRole` with an invalid `clusterRoleSelectors`
/// entry is reported as an error and retried with rate-limited exponential
/// backoff (upstream `clusterroleaggregation_controller.go:104,215-216`), and
/// stops retrying once deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb2_p2_a_invalid_aggregation_selector_is_reported_and_retried() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Wait for initial bootstrap aggregation (`admin`/`edit`/`view`) to settle
    // so ClusterRole watch events do not perturb the retry backoff timing.
    wait_until("bootstrap aggregated roles settled", || async {
        !rules_of(&remote, "admin").await.is_empty()
    })
    .await;

    let reported: Arc<std::sync::Mutex<Vec<(Instant, String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let reported_cb = Arc::clone(&reported);
    let ctrl_shutdown = ShutdownController::new();
    let ctrl_task = tokio::spawn(run_clusterrole_aggregation_controller_with_reporter(
        h.loopback().clone(),
        ctrl_shutdown.signal(),
        move |name, err| {
            reported_cb
                .lock()
                .unwrap()
                .push((Instant::now(), name.to_owned(), err.to_owned()));
        },
    ));

    let bad = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "p2a-bad-selector".to_owned(),
            ..ObjectMeta::default()
        },
        rules: None,
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![rk_api_meta::LabelSelector {
                match_labels: None,
                match_expressions: vec![rk_api_meta::LabelSelectorRequirement {
                    key: "k".to_owned(),
                    operator: "BogusOp".to_owned(),
                    values: vec![],
                }],
            }],
        })),
    };
    // Persist the invalid-selector ClusterRole directly in storage (HTTP CREATE
    // validation rejects unknown selector operators, so this reproduces an
    // existing/legacy stored object reaching the aggregation controller).
    let mut encoded = Vec::new();
    rk_wire::encode_protobuf(&bad, &mut encoded).unwrap();
    h.store()
        .txn(TxnRequest::put(
            b"/registry/clusterroles/p2a-bad-selector".as_slice(),
            encoded,
        ))
        .await
        .unwrap();

    // Expect at least 3 reports driven by rate-limited retries (~50ms + ~100ms).
    wait_until("invalid selector reported and retried >= 3 times", || {
        let reported = Arc::clone(&reported);
        async move {
            reported
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, n, _)| n == "p2a-bad-selector")
                .count()
                >= 3
        }
    })
    .await;
    {
        let entries = reported.lock().unwrap();
        let bad_entries: Vec<&(Instant, String, String)> = entries
            .iter()
            .filter(|(_, n, _)| n == "p2a-bad-selector")
            .collect();
        assert!(bad_entries.len() >= 3);
        assert!(bad_entries.iter().all(|(_, _, msg)| !msg.is_empty()));
        // Rate-limited: elapsed time from 1st to 3rd report must be >= 100ms
        // (50ms first retry + 100ms second retry, allowing scheduling slack).
        let span = bad_entries[2].0.saturating_duration_since(bad_entries[0].0);
        assert!(
            span >= Duration::from_millis(80),
            "retries must be rate-limited, got span {span:?}"
        );
    }

    // Deleting the invalid role stops retries.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            "p2a-bad-selector",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let count_after_delete = reported
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, n, _)| n == "p2a-bad-selector")
        .count();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let count_later = reported
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, n, _)| n == "p2a-bad-selector")
        .count();
    assert_eq!(count_after_delete, count_later, "retries stop after delete");

    ctrl_shutdown.shutdown();
    ctrl_task.await.unwrap();
    h.shutdown().await.unwrap();
}

/// Stacked rebase invariant (W2-6 + W2-7 + wave5): booting on top of a v4-era
/// store applies `v5-workload-controllers`, `v1-upstream-controller-roles`, and
/// `v1-kubelet-client` exactly once without colliding; subsequent restarts run
/// W2-7's every-start union reconcile for existing `system:controller:*` roles
/// without undoing W2-6's controller-manager role migration or re-running any
/// one-time migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_cd2_v4_store_applies_both_migrations_exactly_once() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // 1. Rewind to a v4-era store (before W2-6 v5 per-controller workload RBAC,
    //    W2-7 controller-roles, and wave5 kubelet-client migrations).
    let mut cm = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    cm.rules = controller_manager_cluster_role_v4().rules;
    put_cr(&remote, cm).await;
    for wr in workload_controller_cluster_roles() {
        delete_rbac(&remote, &wr.metadata.name).await;
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
        ))
        .await
        .unwrap();

    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_nc = legacy_node_controller_cluster_role();
    nc.rules = shipped_nc.rules;
    nc.metadata.labels = shipped_nc.metadata.labels;
    nc.metadata.annotations = shipped_nc.metadata.annotations;
    put_cr(&remote, nc).await;
    let mut ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_ncb = legacy_node_controller_cluster_role_binding();
    ncb.subjects = shipped_ncb.subjects;
    ncb.metadata.labels = shipped_ncb.metadata.labels;
    ncb.metadata.annotations = shipped_ncb.metadata.annotations;
    put_crb(&remote, ncb).await;
    let legacy_sa = legacy_sa_controller_cluster_role();
    remote
        .create_typed(&admin(), &CrObj(legacy_sa), &CreateOptions::default())
        .await
        .unwrap();
    let legacy_sa_b = legacy_sa_controller_cluster_role_binding();
    remote
        .create_typed(&admin(), &CrbObj(legacy_sa_b), &CreateOptions::default())
        .await
        .unwrap();
    for name in [
        ROLE_NODE_CONTROLLER,
        ROLE_SA_CONTROLLER,
        ROLE_CLUSTERROLE_AGGREGATION,
        "system:controller:daemon-set-controller",
    ] {
        delete_rbac(&remote, name).await;
    }
    let _deleted = remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            BINDING_APISERVER_KUBELET_CLIENT,
            &DeleteOptions::default(),
        )
        .await;
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::delete(KEY_KUBELET_CLIENT_RBAC_MIGRATION, None))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 2. Upgrade boot: all three migrations apply cleanly and record their markers.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let cm_after_upgrade = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    assert_eq!(
        cm_after_upgrade.rules,
        controller_manager_cluster_role().rules,
        "W2-6 v4->v5 migration preserves system:rk-controller-manager at v4"
    );
    let cm_rv = cm_after_upgrade.metadata.resource_version.clone();
    let mut workload_rvs = BTreeMap::new();
    for wr in workload_controller_cluster_roles() {
        let cr = get_cr(&remote, &wr.metadata.name)
            .await
            .unwrap_or_else(|| panic!("W2-6 v4->v5 migration must create {}", wr.metadata.name));
        assert_eq!(cr.rules, wr.rules, "rules of {}", wr.metadata.name);
        assert!(
            get_crb(&remote, &wr.metadata.name).await.is_some(),
            "W2-6 v4->v5 migration must create binding {}",
            wr.metadata.name
        );
        workload_rvs.insert(wr.metadata.name, cr.metadata.resource_version);
    }
    assert!(get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_some());
    assert!(get_cr(&remote, ROLE_SA_CONTROLLER).await.is_some());
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some()
    );
    assert!(
        get_cr(&remote, "system:controller:daemon-set-controller")
            .await
            .is_some(),
        "W2-7 migration created missing upstream controller role"
    );
    assert!(
        get_crb(&remote, BINDING_APISERVER_KUBELET_CLIENT)
            .await
            .is_some(),
        "wave5 migration created kubeadm:apiserver-kubelet-client binding"
    );
    let upstream_nc = controller_roles()
        .into_iter()
        .find(|r| r.metadata.name == LEGACY_ROLE_NODE_CONTROLLER)
        .unwrap();
    assert_eq!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .rules,
        upstream_nc.rules
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V5_WORKLOAD_CONTROLLERS.to_vec())
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    assert_eq!(
        stored_value(h.store(), KEY_KUBELET_CLIENT_RBAC_MIGRATION).await,
        Some(MIGRATION_V1_KUBELET_CLIENT.to_vec())
    );
    h.shutdown().await.unwrap();

    // 3. Steady restart (no admin edits): resourceVersion of controller-manager
    //    is untouched (applied exactly once; union reconcile does not touch it).
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let cm_after_restart = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    assert_eq!(
        cm_after_restart.metadata.resource_version, cm_rv,
        "steady restart must not rewrite system:rk-controller-manager"
    );
    for (name, rv) in &workload_rvs {
        let cr = get_cr(&remote, name).await.unwrap();
        assert_eq!(
            &cr.metadata.resource_version, rv,
            "steady restart must not rewrite {name}"
        );
    }

    // 4. Admin edits + deletions: prove one-time migrations never re-run while
    //    every-start union reconcile still heals existing upstream controller roles
    //    without undoing W2-6's per-controller or controller-manager roles.
    let mut cm_custom = cm_after_restart;
    cm_custom.rules.as_mut().unwrap().pop();
    let expected_custom_cm_rules = cm_custom.rules.clone();
    put_cr(&remote, cm_custom).await;

    delete_rbac(&remote, ROLE_DAEMONSET_CONTROLLER).await;
    delete_rbac(&remote, "system:controller:daemon-set-controller").await;
    delete_rbac(&remote, ROLE_SA_CONTROLLER).await;
    let _deleted = remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            BINDING_APISERVER_KUBELET_CLIENT,
            &DeleteOptions::default(),
        )
        .await;

    let mut sts_role = get_cr(&remote, "system:controller:statefulset-controller")
        .await
        .unwrap();
    let original_sts_rule_count = sts_role.rules.as_ref().unwrap().len();
    sts_role.rules.as_mut().unwrap().pop();
    put_cr(&remote, sts_role).await;
    h.shutdown().await.unwrap();

    // 5. Restart after admin edits.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        get_cr(&remote, ROLE_CONTROLLER_MANAGER)
            .await
            .unwrap()
            .rules,
        expected_custom_cm_rules,
        "admin edit to system:rk-controller-manager survives every-start reconcile"
    );
    assert!(
        get_cr(&remote, ROLE_DAEMONSET_CONTROLLER).await.is_none(),
        "deleted private system:rk-daemon-set-controller is not recreated after v5 migration"
    );
    assert!(
        get_cr(&remote, "system:controller:daemon-set-controller")
            .await
            .is_some(),
        "P1-1: deleted upstream controller role is recreated on ordinary restart"
    );
    assert!(
        get_cr(&remote, ROLE_SA_CONTROLLER).await.is_none(),
        "deleted system:rk-serviceaccount-controller is not recreated after migration"
    );
    assert!(
        get_crb(&remote, BINDING_APISERVER_KUBELET_CLIENT)
            .await
            .is_none(),
        "deleted kubeadm:apiserver-kubelet-client binding is not recreated after migration"
    );
    let sts_rules = get_cr(&remote, "system:controller:statefulset-controller")
        .await
        .unwrap()
        .rules
        .unwrap();
    assert!(
        sts_rules.len() >= original_sts_rule_count,
        "existing upstream controller role is union-reconciled on restart: {sts_rules:?}"
    );
    assert!(
        sts_rules.contains(&rule(&["create"], "", &["events"], &[]))
            && sts_rules.contains(&rule(&["update"], "events.k8s.io", &["events"], &[])),
        "dropped events permissions restored broken down on restart: {sts_rules:?}"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V5_WORKLOAD_CONTROLLERS.to_vec())
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    assert_eq!(
        stored_value(h.store(), KEY_KUBELET_CLIENT_RBAC_MIGRATION).await,
        Some(MIGRATION_V1_KUBELET_CLIENT.to_vec())
    );
    h.shutdown().await.unwrap();
}
