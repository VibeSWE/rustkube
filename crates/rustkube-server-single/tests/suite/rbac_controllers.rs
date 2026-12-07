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
    BINDING_APISERVER_KUBELET_CLIENT, BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
    BINDING_NODE_AUTOAPPROVE_ROTATION, KEY_DRA_PDB_RBAC_MIGRATED,
    KEY_KUBELET_CLIENT_RBAC_MIGRATION, KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
    KEY_RBAC_MIGRATION_MARKER, KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES,
    KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES, LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
    LEGACY_ROLE_GARBAGE_COLLECTOR, LEGACY_ROLE_NAMESPACE_CONTROLLER, LEGACY_ROLE_NODE_CONTROLLER,
    LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER, LEGACY_ROLE_SA_CONTROLLER,
    LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER, LEGACY_USER_GARBAGE_COLLECTOR,
    MIGRATION_V1_CONTROLLER_ROLES, MIGRATION_V1_KUBELET_CLIENT, MIGRATION_V4_CONTROLLER_MANAGER,
    MIGRATION_V13_STORAGE_VERSION_MIGRATOR, MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES,
    ROLE_CLUSTERROLE_AGGREGATION, ROLE_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
    ROLE_DEVICE_TAINT_EVICTION_CONTROLLER, ROLE_GARBAGE_COLLECTOR, ROLE_NAMESPACE_CONTROLLER,
    ROLE_NODE_CONTROLLER, ROLE_RESOURCE_CLAIM_CONTROLLER, ROLE_SA_CONTROLLER,
    ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER, ROLE_VOLUME_CONTROLLERS, USER_GARBAGE_COLLECTOR,
    USER_NAMESPACE_CONTROLLER, USER_NODE_CONTROLLER, USER_RESOURCE_CLAIM_CONTROLLER,
    USER_SA_CONTROLLER, USER_STORAGE_VERSION_MIGRATOR_CONTROLLER, clusterrole_aggregation_identity,
    controller_manager_cluster_role, controller_manager_rest_cluster_role,
    controller_manager_rest_cluster_role_binding, device_taint_eviction_controller_cluster_role,
    device_taint_eviction_controller_cluster_role_binding, garbage_collector_cluster_role,
    garbage_collector_cluster_role_binding, legacy_node_controller_cluster_role,
    legacy_node_controller_cluster_role_binding, legacy_resourceclaim_controller_cluster_role,
    legacy_resourceclaim_controller_cluster_role_binding, legacy_sa_controller_cluster_role,
    legacy_sa_controller_cluster_role_binding, legacy_v6_garbage_collector_cluster_role,
    legacy_v6_garbage_collector_cluster_role_binding, legacy_v6_namespace_controller_cluster_role,
    legacy_v6_namespace_controller_cluster_role_binding,
    legacy_v10_device_taint_eviction_cluster_role,
    legacy_v10_device_taint_eviction_cluster_role_binding,
    legacy_v13_storage_version_migrator_cluster_role,
    legacy_v13_storage_version_migrator_cluster_role_binding, namespace_controller_cluster_role,
    namespace_controller_cluster_role_binding, node_autoapprove_bootstrap_cluster_role_binding,
    node_autoapprove_rotation_cluster_role_binding, node_controller_cluster_role,
    resourceclaim_controller_cluster_role, resourceclaim_controller_cluster_role_binding,
    serviceaccount_controller_identity, storage_version_migrator_controller_cluster_role,
    storage_version_migrator_controller_cluster_role_binding, volume_controllers_cluster_role,
    volume_controllers_cluster_role_binding,
};
use rustkube_server_single::controllers::run_clusterrole_aggregation_controller_with_reporter;
use rustkube_server_single::ha_voter::{DEFAULT_RAFT_DNS_SUFFIX, write_ha_pki};
use rustkube_server_single::rbac_migration::controller_manager_rules_v4;
use rustkube_server_single::{ControlPlaneServer, HaClusterConfig, ServerStore};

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
    Box::pin(remote.update_typed(&admin(), &CrbObj(crb), &UpdateOptions::default()))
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

/// Stacked rebase invariant (wave5 V8 + W2-7 V9 + controller-roles): booting
/// on top of a v4-era store applies V5..V8 (upgrading `system:rk-controller-manager`),
/// V9 (`v9-private-controller-identities` for private GC/Namespace roles),
/// `v1-upstream-controller-roles`, and `v1-kubelet-client` exactly once without
/// colliding; subsequent restarts run W2-7's every-start union reconcile for
/// upstream `system:controller:*` roles without undoing V8/V9 or recreating
/// operator-deleted private `system:rk-*` grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_cd2_v4_store_applies_both_migrations_exactly_once() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // 1. Rewind to a v4-era store (before wave5 V5..V8, W2-7 V9 private GC/NS,
    //    W2-7 controller-roles, and wave5 kubelet-client migrations).
    let mut cm = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    cm.rules = Some(controller_manager_rules_v4());
    put_cr(&remote, cm).await;
    for name in [
        ROLE_GARBAGE_COLLECTOR,
        ROLE_NAMESPACE_CONTROLLER,
        LEGACY_ROLE_GARBAGE_COLLECTOR,
        LEGACY_ROLE_NAMESPACE_CONTROLLER,
    ] {
        delete_rbac(&remote, name).await;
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

    // 2. Upgrade boot: all migrations apply cleanly and record their markers.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let cm_after_upgrade = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    assert_eq!(
        cm_after_upgrade.rules,
        controller_manager_cluster_role().rules,
        "wave5 v4->v8 migration upgrades system:rk-controller-manager to v8 rules"
    );
    let cm_rv = cm_after_upgrade.metadata.resource_version.clone();
    let gc_cr = get_cr(&remote, ROLE_GARBAGE_COLLECTOR)
        .await
        .expect("V9 migration must create private system:rk-generic-garbage-collector");
    assert_eq!(gc_cr.rules, garbage_collector_cluster_role().rules);
    assert!(get_crb(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
    let gc_rv = gc_cr.metadata.resource_version.clone();
    let ns_cr = get_cr(&remote, ROLE_NAMESPACE_CONTROLLER)
        .await
        .expect("V9 migration must create private system:rk-namespace-controller");
    assert_eq!(ns_cr.rules, namespace_controller_cluster_role().rules);
    assert!(get_crb(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());
    let ns_rv = ns_cr.metadata.resource_version.clone();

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
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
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
    //    and private V9 roles is untouched (applied exactly once).
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let cm_after_restart = get_cr(&remote, ROLE_CONTROLLER_MANAGER).await.unwrap();
    assert_eq!(
        cm_after_restart.metadata.resource_version, cm_rv,
        "steady restart must not rewrite system:rk-controller-manager"
    );
    assert_eq!(
        get_cr(&remote, ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .metadata
            .resource_version,
        gc_rv,
        "steady restart must not rewrite system:rk-generic-garbage-collector"
    );
    assert_eq!(
        get_cr(&remote, ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .metadata
            .resource_version,
        ns_rv,
        "steady restart must not rewrite system:rk-namespace-controller"
    );

    // 4. Admin edits + deletions: prove one-time migrations never re-run while
    //    every-start union reconcile still heals existing upstream controller roles
    //    without undoing V8's controller-manager or V9's private GC/NS roles.
    let mut cm_custom = cm_after_restart;
    cm_custom.rules.as_mut().unwrap().pop();
    let expected_custom_cm_rules = cm_custom.rules.clone();
    put_cr(&remote, cm_custom).await;

    delete_rbac(&remote, ROLE_GARBAGE_COLLECTOR).await;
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
        get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_none(),
        "deleted private system:rk-generic-garbage-collector is not recreated after V9 migration"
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
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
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

#[allow(clippy::too_many_arguments)]
async fn sar_allowed(
    h: &rustkube_server_single::ServerHandle,
    user: &str,
    groups: &[&str],
    namespace: &str,
    group: &str,
    resource: &str,
    subresource: &str,
    verb: &str,
) -> bool {
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let mut ra = serde_json::json!({
        "verb": verb,
        "group": group,
        "resource": resource,
    });
    if !namespace.is_empty() {
        ra["namespace"] = serde_json::Value::String(namespace.to_owned());
    }
    if !subresource.is_empty() {
        ra["subresource"] = serde_json::Value::String(subresource.to_owned());
    }
    let body = serde_json::json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": user,
            "groups": groups,
            "resourceAttributes": ra,
        }
    });
    let (code, resp) = raw_https_post_json(
        h.local_addr(),
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        &body.to_string(),
    )
    .await;
    assert_eq!(code, 201, "SubjectAccessReview must return 201: {resp}");
    let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    v["status"]["allowed"].as_bool().unwrap_or(false)
}

const SA_NODE_CONTROLLER: &str = "system:serviceaccount:kube-system:node-controller";
const SA_GROUPS: &[&str] = &[
    "system:serviceaccounts",
    "system:serviceaccounts:kube-system",
    "system:authenticated",
];

/// R4 P0-1 (a): when legacy `ClusterRole/system:controller:node-controller`
/// has `autoupdate=false` (classified as customised by Wave 5) while its
/// legacy `ClusterRoleBinding/system:controller:node-controller` is
/// unprotected (`autoupdate=true`), Wave 6 MUST skip BOTH objects across the
/// upgrade boot AND subsequent restarts — the unprotected binding must NOT
/// gain `ServiceAccount kube-system/node-controller` (which would grant the
/// upstream SA legacy `get nodes/status`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r4_p0_1a_protected_legacy_role_with_unprotected_binding_skipped_by_wave6() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Protected legacy node-controller role (autoupdate=false) + unprotected
    // legacy node-controller binding (autoupdate=true, User subject only).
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
    let shipped_ncb = legacy_node_controller_cluster_role_binding();
    ncb.metadata.labels = shipped_ncb.metadata.labels;
    ncb.metadata.annotations = shipped_ncb.metadata.annotations;
    ncb.subjects = shipped_ncb.subjects;
    put_crb(&remote, ncb).await;

    delete_rbac(&remote, ROLE_NODE_CONTROLLER).await;
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    for phase in ["upgrade boot", "second restart"] {
        let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        let got_nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("legacy role preserved");
        assert_eq!(
            got_nc.rules,
            legacy_node_controller_cluster_role().rules,
            "{phase}: legacy role keeps legacy rules"
        );
        let got_ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("legacy binding preserved");
        assert_eq!(
            got_ncb.subjects,
            vec![user(USER_NODE_CONTROLLER)],
            "{phase}: unprotected legacy binding must NOT gain upstream SA subject"
        );
        assert!(
            get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
            "{phase}: private role not created when legacy pair is customised"
        );
        assert!(
            get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
            "{phase}: private binding not created when legacy pair is customised"
        );

        // Exact SAR outcomes: upstream SA must be denied `get nodes/status`
        // and `list pods`; legacy node-controller User keeps `get nodes/status`.
        assert!(
            !sar_allowed(
                &h,
                SA_NODE_CONTROLLER,
                SA_GROUPS,
                "",
                "",
                "nodes",
                "status",
                "get",
            )
            .await,
            "{phase}: SA node-controller must NOT be allowed `get nodes/status`"
        );
        assert!(
            !sar_allowed(
                &h,
                SA_NODE_CONTROLLER,
                SA_GROUPS,
                "",
                "",
                "pods",
                "",
                "list",
            )
            .await,
            "{phase}: SA node-controller must NOT be allowed `list pods`"
        );
        assert!(
            sar_allowed(
                &h,
                USER_NODE_CONTROLLER,
                &["system:authenticated"],
                "",
                "",
                "nodes",
                "status",
                "get",
            )
            .await,
            "{phase}: legacy User node-controller keeps `get nodes/status`"
        );
        // Real HTTP GET /api/v1/nodes/<node>/status as SA must return 403.
        let as_sa = admin().with_impersonate(kube_system_sa("node-controller"));
        let node_ref = ObjectRef::new(
            GroupVersionResource::new("", "v1", "nodes"),
            NamespaceScope::Cluster,
            h.node_name(),
        );
        let err = remote
            .get_subresource(
                &as_sa,
                &node_ref,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            Some(403),
            "{phase}: real GET nodes/status as SA node-controller must be 403"
        );
        h.shutdown().await.unwrap();
    }
}

/// R4 P0-1 (b): when legacy `ClusterRoleBinding/system:controller:node-controller`
/// is UNPROTECTED (`autoupdate=true`) with a customised `roleRef` (pointing to
/// a custom role), Wave 5 classifies the pair as customised and Wave 6 MUST
/// skip it across both the upgrade boot AND subsequent restarts — never
/// deleting+recreating the binding or losing its subjects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r4_p0_1b_unprotected_legacy_binding_with_custom_role_ref_skipped_by_wave6() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Custom role referenced by the legacy binding: legacy node-controller
    // rules (so Ready still succeeds) PLUS `list configmaps`.
    let mut custom_rules = legacy_node_controller_cluster_role().rules.unwrap();
    custom_rules.push(rule(&["list"], "", &["configmaps"], &[]));
    let custom_role = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "custom-node-ref".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(custom_rules),
        aggregation_rule: None,
    };
    remote
        .create_typed(&admin(), &CrObj(custom_role), &CreateOptions::default())
        .await
        .unwrap();

    // Untouched legacy node-controller role.
    let mut nc = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.unwrap();
    let shipped_nc = legacy_node_controller_cluster_role();
    nc.rules = shipped_nc.rules;
    nc.metadata.labels = shipped_nc.metadata.labels;
    nc.metadata.annotations = shipped_nc.metadata.annotations;
    put_cr(&remote, nc).await;

    // Unprotected binding with customised `roleRef: custom-node-ref` and
    // subjects `[User(node-controller), User(alice)]`.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_NODE_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut custom_binding = legacy_node_controller_cluster_role_binding();
    custom_binding.role_ref.name = "custom-node-ref".to_owned();
    custom_binding.subjects = vec![user(USER_NODE_CONTROLLER), user("alice")];
    let created_binding = remote
        .create_typed(&admin(), &CrbObj(custom_binding), &CreateOptions::default())
        .await
        .unwrap();
    let original_uid = created_binding.0.metadata.uid.clone();
    assert!(!original_uid.is_empty());

    delete_rbac(&remote, ROLE_NODE_CONTROLLER).await;
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    for phase in ["upgrade boot", "second restart"] {
        let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        let got_ncb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("customised binding preserved");
        assert_eq!(
            got_ncb.metadata.uid, original_uid,
            "{phase}: customised binding must NOT be deleted+recreated"
        );
        assert_eq!(
            got_ncb.role_ref.name, "custom-node-ref",
            "{phase}: custom roleRef preserved"
        );
        assert_eq!(
            got_ncb.subjects,
            vec![user(USER_NODE_CONTROLLER), user("alice")],
            "{phase}: custom subjects preserved"
        );
        assert!(
            get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
            "{phase}: private node role not created"
        );
        assert!(
            get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
            "{phase}: private node binding not created"
        );

        // Exact SAR outcomes: alice & node-controller keep `list configmaps`
        // via custom-node-ref; upstream SA node-controller is denied both.
        assert!(
            sar_allowed(
                &h,
                "alice",
                &["system:authenticated"],
                "default",
                "",
                "configmaps",
                "",
                "list",
            )
            .await,
            "{phase}: alice keeps `list configmaps`"
        );
        assert!(
            sar_allowed(
                &h,
                USER_NODE_CONTROLLER,
                &["system:authenticated"],
                "default",
                "",
                "configmaps",
                "",
                "list",
            )
            .await,
            "{phase}: User node-controller keeps `list configmaps`"
        );
        assert!(
            !sar_allowed(
                &h,
                SA_NODE_CONTROLLER,
                SA_GROUPS,
                "",
                "",
                "pods",
                "",
                "list",
            )
            .await,
            "{phase}: SA node-controller must NOT gain `list pods`"
        );
        assert!(
            !sar_allowed(
                &h,
                SA_NODE_CONTROLLER,
                SA_GROUPS,
                "default",
                "",
                "configmaps",
                "",
                "list",
            )
            .await,
            "{phase}: SA node-controller must NOT gain `list configmaps`"
        );
        h.shutdown().await.unwrap();
    }
}

/// R4 P0-2: `create_if_absent` must NOT treat `AlreadyExists` as success when
/// a pre-existing destination role/binding differs from expected. A pre-existing
/// unbound `system:rk-node-controller` with an extra `list configmaps` rule
/// must NOT get bound, legacy objects must NOT be deleted, the node-controller
/// User must stay 403 on `configmaps` list, and the migration marker must stay
/// uncommitted so the migration retries cleanly once the conflict is cleared.
/// Same for the private aggregation role and binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r4_p0_2_conflicting_destination_role_not_bound_and_retryable() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Part A: untouched legacy node-controller pair + conflicting UNBOUND
    // `ClusterRole/system:rk-node-controller` with extra `list configmaps`.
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

    delete_rbac(&remote, ROLE_NODE_CONTROLLER).await;
    let mut conflicting_rk_node = node_controller_cluster_role();
    conflicting_rk_node
        .rules
        .as_mut()
        .unwrap()
        .push(rule(&["list"], "", &["configmaps"], &[]));
    remote
        .create_typed(
            &admin(),
            &CrObj(conflicting_rk_node),
            &CreateOptions::default(),
        )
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

    // Boot #1 with conflict: must NOT bind, must NOT delete legacy objects,
    // must NOT commit marker, and node-controller User must stay 403 on configmaps.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_none(),
        "P0-2: conflicting unbound system:rk-node-controller must NOT be bound"
    );
    assert_eq!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("legacy role kept")
            .rules,
        legacy_node_controller_cluster_role().rules,
        "P0-2: legacy role must NOT be deleted or overwritten on destination conflict"
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("legacy binding kept")
            .subjects,
        vec![user(USER_NODE_CONTROLLER)],
        "P0-2: legacy binding must NOT be deleted or reconciled on destination conflict"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "P0-2: marker must NOT be written while a destination conflict remains"
    );
    let nc_ctx = RequestContext::new(node_controller_identity());
    let cm_err = h
        .loopback()
        .list_typed::<CmObj>(
            &nc_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        cm_err.status_code(),
        Some(403),
        "P0-2: node-controller User must stay 403 on configmaps list"
    );

    // Clear the conflicting destination role and restart: migration retries
    // and completes cleanly.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            ROLE_NODE_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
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
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("node-controller")]
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    let cm_err = h
        .loopback()
        .list_typed::<CmObj>(
            &nc_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(cm_err.status_code(), Some(403));

    // Part B: conflicting UNBOUND private aggregation role with extra `list secrets`.
    delete_rbac(&remote, ROLE_CLUSTERROLE_AGGREGATION).await;
    let conflicting_agg = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: ROLE_CLUSTERROLE_AGGREGATION.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["list"], "", &["secrets"], &[])]),
        aggregation_rule: None,
    };
    remote
        .create_typed(&admin(), &CrObj(conflicting_agg), &CreateOptions::default())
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

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none(),
        "P0-2: conflicting unbound aggregation role must NOT be bound"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "P0-2: marker must NOT be committed on aggregation destination conflict"
    );
    let agg_ctx = RequestContext::new(clusterrole_aggregation_identity());
    let secrets_col = rk_client_api::CollectionRef::new(
        GroupVersionResource::new("", "v1", "secrets"),
        NamespaceScope::Namespaced("default".to_owned()),
    );
    let sec_err = h
        .loopback()
        .list(&agg_ctx, &secrets_col, &ListOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        sec_err.status_code(),
        Some(403),
        "P0-2: aggregation user must stay 403 on secrets list"
    );

    // Clear conflicting aggregation role and restart -> cleanly installed.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            ROLE_CLUSTERROLE_AGGREGATION,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some(),
        "aggregation binding installed after conflict cleared"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    h.shutdown().await.unwrap();
}

/// R4 P1: on `UpgradePreMarker` (an intact pre-marker store without
/// `KEY_BOOTSTRAP_MARKER` or `KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER`,
/// with labeled leaf roles and an empty stored `view`), upgrading MUST install
/// the aggregation controller's private role & binding so `view`'s aggregated
/// rules are filled after upgrade AND stay correct across a further restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb2_r4_p1_upgrade_pre_marker_installs_aggregation_credentials_and_populates_view() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Remove the aggregation controller's private role/binding and clear
    // `view`'s stored rules so it matches a pre-RB2 pre-marker store.
    delete_rbac(&remote, ROLE_CLUSTERROLE_AGGREGATION).await;
    let mut view = get_cr(&remote, "view").await.unwrap();
    view.rules = None;
    view.metadata.managed_fields.clear();
    put_cr(&remote, view).await;

    h.store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        load_rbac_from_store_consistent(h.store()).await.unwrap().1,
        BootstrapPlan::UpgradePreMarker
    );
    h.shutdown().await.unwrap();

    // Upgrade boot (UpgradePreMarker) AND a subsequent Steady restart.
    for phase in ["UpgradePreMarker boot", "subsequent Steady restart"] {
        let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        assert!(
            get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
                .await
                .is_some(),
            "{phase}: aggregation role installed"
        );
        assert!(
            get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
                .await
                .is_some(),
            "{phase}: aggregation binding installed"
        );
        wait_until(
            &format!("{phase}: view aggregated rules populated"),
            || async {
                let all: Vec<ClusterRole> = remote
                    .list_typed::<CrObj>(&admin(), NamespaceScope::Cluster, &ListOptions::default())
                    .await
                    .unwrap()
                    .items
                    .into_iter()
                    .map(|o| o.0)
                    .collect();
                let eff = aggregate_cluster_roles(&all);
                let want = all
                    .iter()
                    .zip(eff)
                    .find(|(c, _)| c.metadata.name == "view")
                    .map(|(_, r)| r)
                    .unwrap();
                let stored = rules_of(&remote, "view").await;
                !stored.is_empty() && stored == want
            },
        )
        .await;
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
            Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec()),
            "{phase}: controller-roles marker committed"
        );
        h.shutdown().await.unwrap();
    }
}

/// R4 MARKER: W2-7's controller-roles migration marker uses revision-CAS and
/// unknown-newer-marker handling matching W2-6, so an older binary never
/// re-runs migrations or overwrites/downgrades a newer marker value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r4_marker_cas_preserves_unknown_newer_controller_roles_marker() {
    const FUTURE_MARKER: &[u8] = b"v99-future-controller-roles";
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    delete_rbac(&remote, ROLE_CLUSTERROLE_AGGREGATION).await;
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            FUTURE_MARKER.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(FUTURE_MARKER.to_vec()),
        "unknown newer controller-roles marker must NOT be overwritten or downgraded"
    );
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none(),
        "unknown newer marker must skip v1 migration"
    );
    h.shutdown().await.unwrap();
}

/// R5 P0-1 (rule 2): migrate a legacy pair ONLY when its legacy source role
/// exists and grants exact expected rules (`pkg/registry/rbac/validation/rule.go:249`).
/// When the admin deleted legacy `ClusterRole/system:controller:serviceaccount-controller`
/// while its legacy binding survives:
/// * if the exact private `ClusterRole/system:rk-serviceaccount-controller`
///   exists unbound, migration MUST NOT create `ClusterRoleBinding/system:rk-serviceaccount-controller`
///   or delete the legacy binding (`GET /api/v1/namespaces` as SA-controller User
///   must stay `403`, never `403 -> 200`);
/// * if the private destination role is absent, migration MUST NOT create a
///   dangling private binding;
/// * in both cases the marker stays uncommitted (retryable) until resolved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r5_p0_1_missing_legacy_source_role_never_binds_private_destination() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Part A: legacy SA-controller ClusterRole deleted, legacy binding survives,
    // exact private destination ClusterRole `system:rk-serviceaccount-controller`
    // already exists unbound.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            ROLE_SA_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        get_cr(&remote, ROLE_SA_CONTROLLER).await.is_some(),
        "precondition: exact private destination role exists unbound"
    );
    assert!(get_cr(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_none());
    let legacy_sa_b = legacy_sa_controller_cluster_role_binding();
    remote
        .create_typed(&admin(), &CrbObj(legacy_sa_b), &CreateOptions::default())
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

    // Restart with missing legacy source role + unbound exact destination role.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, ROLE_SA_CONTROLLER).await.is_none(),
        "R5 P0-1: must NOT create private binding when legacy source role is missing"
    );
    assert!(
        get_crb(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_some(),
        "R5 P0-1: orphan legacy binding preserved untouched"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "R5 P0-1: marker stays uncommitted so migration remains retryable"
    );
    let as_sa_ctrl = admin().with_impersonate(serviceaccount_controller_identity());
    let ns_err = remote
        .list_typed::<NsObj>(
            &as_sa_ctrl,
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        ns_err.status_code(),
        Some(403),
        "R5 P0-1: GET /api/v1/namespaces as User serviceaccount-controller must stay 403"
    );
    assert!(
        !sar_allowed(
            &h,
            USER_SA_CONTROLLER,
            &["system:authenticated"],
            "",
            "",
            "namespaces",
            "",
            "list",
        )
        .await,
        "R5 P0-1: SAR list namespaces as User serviceaccount-controller must stay false"
    );

    // Part B: destination role ALSO deleted -> must NOT create a dangling
    // private binding either.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            ROLE_SA_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, ROLE_SA_CONTROLLER).await.is_none(),
        "R5 P0-1: must NOT create dangling private binding when destination role is missing"
    );
    assert!(
        get_crb(&remote, LEGACY_ROLE_SA_CONTROLLER).await.is_some(),
        "R5 P0-1: orphan legacy binding preserved when destination role is missing"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "R5 P0-1: marker stays uncommitted while orphan legacy binding remains"
    );

    // Part C: once admin removes the orphan legacy binding, migration retries
    // and commits the marker cleanly.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_SA_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(get_crb(&remote, ROLE_SA_CONTROLLER).await.is_none());
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec()),
        "R5 P0-1: marker commits once orphan legacy binding is resolved"
    );
    h.shutdown().await.unwrap();
}

/// R5 P0-2 (rule 2): before CREATING any missing private role (especially
/// `system:rk-clusterrole-aggregation-controller`), Wave 5 must scan ALL
/// `ClusterRoleBinding`s and all-namespace `RoleBinding`s for any `roleRef`
/// targeting that role name under ANY name or namespace
/// (`pkg/registry/rbac/validation/rule.go:191`). Any binding other than the
/// exact expected private binding is a conflict: do not create the role, do
/// not commit the marker, keep subjects at `403`, and stay retryable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r5_p0_2_foreign_binding_to_missing_private_role_blocks_role_creation() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Part A: customised legacy binding (different name from destination!)
    // references the missing private aggregation role for `User("mallory")`.
    delete_rbac(&remote, ROLE_CLUSTERROLE_AGGREGATION).await;
    let mut custom_legacy_binding = legacy_sa_controller_cluster_role_binding();
    custom_legacy_binding.role_ref.name = ROLE_CLUSTERROLE_AGGREGATION.to_owned();
    custom_legacy_binding.subjects = vec![user("mallory")];
    remote
        .create_typed(
            &admin(),
            &CrbObj(custom_legacy_binding),
            &CreateOptions::default(),
        )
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

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none(),
        "R5 P0-2: must NOT create private aggregation role when another CRB references it"
    );
    assert!(
        get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none(),
        "R5 P0-2: must NOT create private aggregation binding on foreign roleRef conflict"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "R5 P0-2: marker must stay uncommitted on foreign CRB conflict"
    );
    let as_mallory =
        admin().with_impersonate(Identity::new("mallory").with_group("system:authenticated"));
    let list_err = remote
        .list_typed::<CrObj>(
            &as_mallory,
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        list_err.status_code(),
        Some(403),
        "R5 P0-2: mallory must stay 403 on clusterroles list"
    );
    for verb in ["list", "patch", "escalate"] {
        assert!(
            !sar_allowed(
                &h,
                "mallory",
                &["system:authenticated"],
                "",
                "rbac.authorization.k8s.io",
                "clusterroles",
                "",
                verb,
            )
            .await,
            "R5 P0-2: mallory must NOT gain `{verb}` on clusterroles"
        );
    }

    // Part B: replace the foreign ClusterRoleBinding with a namespaced
    // RoleBinding in `default` referencing the missing private aggregation
    // ClusterRole: must STILL block creation and stay retryable.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_SA_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let foreign_rb = RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "foreign-agg-rb".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![user("mallory-ns")],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE_CLUSTERROLE_AGGREGATION.to_owned(),
        },
    };
    remote
        .create_typed(
            &admin(),
            &RoleBindingObj(foreign_rb),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_none(),
        "R5 P0-2: must NOT create private aggregation role when a namespaced RoleBinding references it"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        None,
        "R5 P0-2: marker must stay uncommitted on foreign RoleBinding conflict"
    );

    // Part C: remove the conflicting RoleBinding and restart -> private
    // aggregation role + binding install cleanly and marker commits.
    remote
        .delete_typed::<RoleBindingObj>(
            &admin(),
            NamespaceScope::Namespaced("default".to_owned()),
            "foreign-agg-rb",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some(),
        "R5 P0-2: aggregation role created once foreign RoleBinding is removed"
    );
    assert!(
        get_crb(&remote, ROLE_CLUSTERROLE_AGGREGATION)
            .await
            .is_some(),
        "R5 P0-2: aggregation binding created once foreign RoleBinding is removed"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec()),
        "R5 P0-2: marker commits cleanly after retry"
    );
    h.shutdown().await.unwrap();
}

/// R5 P1 (rule 3): the persisted preserved-legacy skip set must expire once
/// BOTH legacy objects (role AND binding) for that name are gone, dropping the
/// name via CAS with the marker and letting Wave 6 recreate the upstream
/// default on restart (`pkg/registry/rbac/rest/storage_rbac.go:208`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r5_p1_preserved_legacy_skip_expires_once_both_objects_deleted() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Keep in-process node-controller Ready even after legacy node objects are
    // deleted later in the test.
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

    // Rewind `system:controller:node-controller` to a customised legacy pair
    // (protected role + unprotected binding) so Wave 5 persists it as preserved.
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
    let shipped_ncb = legacy_node_controller_cluster_role_binding();
    ncb.subjects = shipped_ncb.subjects;
    ncb.metadata.labels = shipped_ncb.metadata.labels;
    ncb.metadata.annotations = shipped_ncb.metadata.annotations;
    put_crb(&remote, ncb).await;

    delete_rbac(&remote, ROLE_NODE_CONTROLLER).await;
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Boot #1 (upgrade): pair preserved and recorded in persisted skip set.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES).await,
        Some(LEGACY_ROLE_NODE_CONTROLLER.as_bytes().to_vec())
    );

    // Delete ONLY the legacy role (binding still survives) and restart:
    // preservation MUST NOT expire while either legacy object still exists.
    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_NODE_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.is_none(),
        "R5 P1: skip must NOT expire while legacy binding still exists"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES).await,
        Some(LEGACY_ROLE_NODE_CONTROLLER.as_bytes().to_vec())
    );

    // Now ALSO delete the legacy binding (BOTH legacy objects are gone) and
    // restart: preservation expires via CAS and Wave 6 recreates the upstream
    // `system:controller:node-controller` ClusterRole and ClusterRoleBinding.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_NODE_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let upstream_nc = controller_roles()
        .into_iter()
        .find(|r| r.metadata.name == LEGACY_ROLE_NODE_CONTROLLER)
        .unwrap();
    let recreated_cr = get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
        .await
        .expect("R5 P1: GET clusterroles/system:controller:node-controller must return 200 after both legacy objects deleted");
    assert_eq!(
        recreated_cr.rules, upstream_nc.rules,
        "R5 P1: recreated role must carry upstream node-controller rules"
    );
    let recreated_crb = get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
        .await
        .expect("R5 P1: upstream node-controller binding recreated once skip expired");
    assert_eq!(recreated_crb.subjects, vec![sa("node-controller")]);
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES).await,
        None,
        "R5 P1: expired name must be dropped from persisted skip set"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec()),
        "R5 P1: marker value preserved across expiration CAS"
    );
    h.shutdown().await.unwrap();
}

/// R6 P1 (rules 1, 3 — crash recovery): after verifying the private pair,
/// Wave 5 MUST delete the observed legacy `(ClusterRole, ClusterRoleBinding)`
/// pair ATOMICALLY in ONE `BatchTxnRequest` (`ExpectRev::Exact` on both) so no
/// shutdown/crash can ever leave only the legacy binding behind (which would
/// hit `(false, true)` -> `DestinationConflict` and keep `GET
/// clusterroles/system:controller:node-controller` at `404` forever).
///
/// Covers:
/// * Crash boundary 1: shutdown right after creating the verified private pair
///   and before the atomic legacy delete -> restart deletes BOTH legacy objects
///   at the EXACT SAME MVCC revision, commits the marker, and reconciles
///   upstream `ClusterRole/system:controller:node-controller` (`200`).
/// * Crash boundary 2: shutdown right after the atomic legacy delete and
///   before committing the marker -> restart commits the marker and reconciles
///   upstream `ClusterRole/system:controller:node-controller` (`200`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r6_p1_atomic_legacy_pair_delete_and_crash_boundary_recovery() {
    use rk_store_api::{WatchCursor as _, WatchEvent};

    async fn first_delete_rev(
        store: &rk_raft_store::RaftStore,
        key: &[u8],
        from_rev: rk_store_api::Revision,
    ) -> rk_store_api::Revision {
        let mut watch = store.subscribe(key, from_rev).expect("subscribe watch");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let WatchEvent::Deleted { rev, .. } =
                    watch.next_event().await.expect("watch event")
                {
                    return rev;
                }
            }
        })
        .await
        .expect("timed out waiting for WatchEvent::Deleted")
    }

    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Crash boundary 1: verified exact private pair `system:rk-node-controller`
    // ALREADY exists, AND untouched exact legacy pair
    // `system:controller:node-controller` STILL exists, with marker `None`.
    assert!(get_cr(&remote, ROLE_NODE_CONTROLLER).await.is_some());
    assert!(get_crb(&remote, ROLE_NODE_CONTROLLER).await.is_some());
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
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    let (_, rev_before_boot2) = h.store().get(KEY_BOOTSTRAP_MARKER, None).await.unwrap();
    h.shutdown().await.unwrap();

    // Restart from crash boundary 1: migration deletes BOTH legacy objects in
    // ONE atomic MVCC revision, commits the marker, and Wave 6 reconciles the
    // upstream default.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let role_del_rev = first_delete_rev(
        h.store(),
        b"/registry/clusterroles/system:controller:node-controller",
        rev_before_boot2,
    )
    .await;
    let binding_del_rev = first_delete_rev(
        h.store(),
        b"/registry/clusterrolebindings/system:controller:node-controller",
        rev_before_boot2,
    )
    .await;
    assert_eq!(
        role_del_rev, binding_del_rev,
        "R6 P1: legacy ClusterRole and ClusterRoleBinding MUST be deleted atomically in one MVCC revision"
    );
    let upstream_nc = controller_roles()
        .into_iter()
        .find(|r| r.metadata.name == LEGACY_ROLE_NODE_CONTROLLER)
        .unwrap();
    assert_eq!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("R6 P1: upstream node-controller role reconciled after boundary 1")
            .rules,
        upstream_nc.rules
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("R6 P1: upstream node-controller binding reconciled after boundary 1")
            .subjects,
        vec![sa("node-controller")]
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );

    // Crash boundary 2: verified private pair exists, BOTH legacy objects were
    // atomically deleted, and shutdown occurred BEFORE committing the marker.
    delete_rbac(&remote, LEGACY_ROLE_NODE_CONTROLLER).await;
    h.store()
        .txn(TxnRequest::delete(
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Restart from crash boundary 2: migration completes, marker commits, and
    // Wave 6 recreates upstream `ClusterRole/system:controller:node-controller`.
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("R6 P1: GET clusterroles/system:controller:node-controller must return 200 after boundary 2")
            .rules,
        upstream_nc.rules
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NODE_CONTROLLER)
            .await
            .expect("R6 P1: upstream node-controller binding recreated after boundary 2")
            .subjects,
        vec![sa("node-controller")]
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER).await,
        Some(MIGRATION_V1_CONTROLLER_ROLES.to_vec())
    );
    h.shutdown().await.unwrap();
}

/// R7 P1 (rule 3): the shipped `--audit-log` (`ServerConfig::audit_log_path`)
/// MUST record attributed `delete` audit events by `system:rk-bootstrap` for
/// BOTH deleted legacy resources (`clusterroles` AND `clusterrolebindings`)
/// when Wave 5 atomically deletes a legacy controller pair via `BatchTxnRequest`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r7_p1_shipped_audit_log_records_atomic_legacy_pair_deletes() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Rewind store to hold both untouched legacy controller pairs
    // (`system:controller:node-controller` and `system:controller:serviceaccount-controller`).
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

    remote
        .create_typed(
            &admin(),
            &CrObj(legacy_sa_controller_cluster_role()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &admin(),
            &CrbObj(legacy_sa_controller_cluster_role_binding()),
            &CreateOptions::default(),
        )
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

    // Start the shipped server with `--audit-log` (`cfg.audit_log_path`) enabled.
    let audit_log_path = dir.path().join("r7-audit.jsonl");
    let mut cfg = durable(&dir);
    cfg.audit_log_path = Some(audit_log_path.clone());
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Verify shipped-server reachability: discovery + real GET request.
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (disc_code, _) = raw_https_get(
        h.local_addr(),
        "/apis/rbac.authorization.k8s.io/v1",
        &kc.ca_cert_pem,
        creds,
    )
    .await;
    assert_eq!(disc_code, 200, "RBAC discovery endpoint reachable");
    assert!(
        get_cr(&remote, LEGACY_ROLE_NODE_CONTROLLER).await.is_some(),
        "upstream node-controller ClusterRole reconciled after atomic legacy delete"
    );

    // Read and parse `--audit-log` JSON lines from disk.
    let raw_log = std::fs::read_to_string(&audit_log_path).expect("audit log file written");
    let entries: Vec<serde_json::Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit JSON line"))
        .collect();

    for legacy in [LEGACY_ROLE_NODE_CONTROLLER, LEGACY_ROLE_SA_CONTROLLER] {
        for resource in ["clusterroles", "clusterrolebindings"] {
            let expected_path = format!("/apis/rbac.authorization.k8s.io/v1/{resource}/{legacy}");
            let matched = entries.iter().find(|e| {
                e["user"]["username"] == "system:rk-bootstrap"
                    && e["verb"] == "delete"
                    && e["resourceRequest"] == true
                    && e["apiGroup"] == "rbac.authorization.k8s.io"
                    && e["resource"] == resource
                    && e["name"] == legacy
                    && e["path"] == expected_path
                    && e["decision"] == "allow"
                    && e["statusCode"] == 200
            });
            assert!(
                matched.is_some(),
                "R7 P1: --audit-log missing attributed delete event for {resource}/{legacy}; entries={entries:?}"
            );
            if let Some(m) = matched {
                eprintln!("R7_AUDIT_EXCERPT {m}");
            }
        }
    }
    h.shutdown().await.unwrap();
}

/// Exercises BOTH the in-process garbage collector (deletes a dependent
/// ConfigMap after its owner ConfigMap is deleted) AND the in-process
/// Namespace controller (empties and finalizes a Namespace containing a
/// ConfigMap) over real mTLS HTTPS, asserting ZERO 403/deny audit records for
/// `USER_GARBAGE_COLLECTOR` or `USER_NAMESPACE_CONTROLLER`.
async fn prove_gc_and_namespace_controllers_work(
    h: &rustkube_server_single::ServerHandle,
    audit_log_path: &std::path::Path,
    tag: &str,
) {
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // 1. Live GC cascade: owner ConfigMap -> dependent ConfigMap.
    let owner_name = format!("r8-gc-owner-{tag}");
    let dep_name = format!("r8-gc-dep-{tag}");
    let owner_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": owner_name, "namespace": "default" },
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        h.local_addr(),
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        &owner_body,
    )
    .await;
    assert_eq!(code, 201, "create owner ConfigMap: {body}");
    let owner_uid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();

    let dep_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": dep_name,
            "namespace": "default",
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": owner_name,
                "uid": owner_uid,
            }],
        },
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        h.local_addr(),
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        &dep_body,
    )
    .await;
    assert_eq!(code, 201, "create dependent ConfigMap: {body}");

    let delete_opts = serde_json::json!({
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "propagationPolicy": "Background",
    })
    .to_string();
    let (code, body) = raw_https_method_body(
        h.local_addr(),
        "DELETE",
        &format!("/api/v1/namespaces/default/configmaps/{owner_name}"),
        &kc.ca_cert_pem,
        creds,
        "application/json",
        &delete_opts,
    )
    .await;
    assert_eq!(code, 200, "delete owner ConfigMap: {body}");

    let dep_path = format!("/api/v1/namespaces/default/configmaps/{dep_name}");
    wait_until("GC deletes dependent ConfigMap", || async {
        raw_https_get(h.local_addr(), &dep_path, &kc.ca_cert_pem, creds)
            .await
            .0
            == 404
    })
    .await;

    // 2. Live Namespace finalization: Namespace with a ConfigMap inside it.
    let ns_name = format!("r8-ns-{tag}");
    let ns_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": { "name": ns_name },
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        h.local_addr(),
        "/api/v1/namespaces",
        &kc.ca_cert_pem,
        creds,
        &ns_body,
    )
    .await;
    assert_eq!(code, 201, "create namespace {ns_name}: {body}");

    let cm_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "inside", "namespace": ns_name },
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        h.local_addr(),
        &format!("/api/v1/namespaces/{ns_name}/configmaps"),
        &kc.ca_cert_pem,
        creds,
        &cm_body,
    )
    .await;
    assert_eq!(code, 201, "create ConfigMap in {ns_name}: {body}");

    let ns_path = format!("/api/v1/namespaces/{ns_name}");
    let (code, body) = raw_https_request(
        h.local_addr(),
        "DELETE",
        &ns_path,
        &kc.ca_cert_pem,
        creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "delete namespace {ns_name}: {body}");

    wait_until("Namespace controller finalizes namespace", || async {
        raw_https_get(h.local_addr(), &ns_path, &kc.ca_cert_pem, creds)
            .await
            .0
            == 404
    })
    .await;

    // 3. Zero 403 / deny audit records for either private controller identity.
    let raw_log = std::fs::read_to_string(audit_log_path).expect("audit log written");
    let denials: Vec<serde_json::Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|e| {
            let user = e["user"]["username"].as_str().unwrap_or("");
            (user == USER_GARBAGE_COLLECTOR || user == USER_NAMESPACE_CONTROLLER)
                && (e["statusCode"] == 403 || e["decision"] == "deny")
        })
        .collect();
    assert!(
        denials.is_empty(),
        "in-process GC/Namespace controllers must have zero 403/deny records: {denials:?}"
    );
}

/// R8/R9 Step 6.1: a store at the previous highest version
/// (`MIGRATION_V12_CSR_AUTOAPPROVE`) with V9 volume-controllers, V11
/// controllers-rest, V12 CSR auto-approve RBAC, and untouched legacy
/// `User`-bound pairs (`system:controller:generic-garbage-collector`,
/// `system:controller:namespace-controller`,
/// `system:controller:resource-claim-controller`,
/// `system:controller:device-taint-eviction-controller`) migrates cleanly via
/// `MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES`:
/// - V9 volume-controller, V11 controllers-rest, and V12 CSR auto-approve RBAC
///   stay completely intact (rules, subjects, RV);
/// - private `system:rk-*` pairs (including V10 device-taint eviction) are
///   created with exact legacy rules (no extra rules);
/// - untouched legacy `User`-bound pairs are atomically deleted with attributed
///   `system:rk-bootstrap` delete audit events;
/// - upstream `system:controller:*` reconcile to exact upstream `ServiceAccount`
///   bindings (41/41 parity);
/// - live GC deletes a dependent and the Namespace controller finalizes a
///   namespace with zero 403s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r8_v8_store_migrates_untouched_v6_pairs_and_controllers_work() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Record V9 volume-controllers, V11 controllers-rest, and V12 CSR
    // auto-approve RBAC before upgrading from V12 so we assert V13 leaves all
    // of them completely intact.
    let v9_vol_role = get_cr(&remote, ROLE_VOLUME_CONTROLLERS)
        .await
        .expect("V9 volume-controllers ClusterRole must exist");
    let v9_vol_role_rv = v9_vol_role.metadata.resource_version.clone();
    let v9_vol_binding = get_crb(&remote, ROLE_VOLUME_CONTROLLERS)
        .await
        .expect("V9 volume-controllers ClusterRoleBinding must exist");
    let v9_vol_binding_rv = v9_vol_binding.metadata.resource_version.clone();
    let v11_rest_role = get_cr(&remote, ROLE_CONTROLLER_MANAGER_REST)
        .await
        .expect("V11 controllers-rest ClusterRole must exist");
    let v11_rest_role_rv = v11_rest_role.metadata.resource_version.clone();
    let v11_rest_binding = get_crb(&remote, ROLE_CONTROLLER_MANAGER_REST)
        .await
        .expect("V11 controllers-rest ClusterRoleBinding must exist");
    let v11_rest_binding_rv = v11_rest_binding.metadata.resource_version.clone();
    let v12_rot_binding = get_crb(&remote, BINDING_NODE_AUTOAPPROVE_ROTATION)
        .await
        .expect("V12 rotation auto-approve ClusterRoleBinding must exist");
    let v12_rot_binding_rv = v12_rot_binding.metadata.resource_version.clone();
    let v12_boot_binding = get_crb(&remote, BINDING_NODE_AUTOAPPROVE_BOOTSTRAP)
        .await
        .expect("V12 bootstrap auto-approve ClusterRoleBinding must exist");
    let v12_boot_binding_rv = v12_boot_binding.metadata.resource_version.clone();

    // Rewind to a V13-marker store holding untouched legacy User-bound pairs
    // (V6 GC/Namespace, wave5 ResourceClaim, V10 DeviceTaintEviction,
    // V13 StorageVersionMigrator).
    for (legacy_name, legacy_role, legacy_binding, priv_name) in [
        (
            LEGACY_ROLE_GARBAGE_COLLECTOR,
            legacy_v6_garbage_collector_cluster_role(),
            legacy_v6_garbage_collector_cluster_role_binding(),
            ROLE_GARBAGE_COLLECTOR,
        ),
        (
            LEGACY_ROLE_NAMESPACE_CONTROLLER,
            legacy_v6_namespace_controller_cluster_role(),
            legacy_v6_namespace_controller_cluster_role_binding(),
            ROLE_NAMESPACE_CONTROLLER,
        ),
        (
            LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER,
            legacy_resourceclaim_controller_cluster_role(),
            legacy_resourceclaim_controller_cluster_role_binding(),
            ROLE_RESOURCE_CLAIM_CONTROLLER,
        ),
        (
            LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
            legacy_v10_device_taint_eviction_cluster_role(),
            legacy_v10_device_taint_eviction_cluster_role_binding(),
            ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
        ),
        (
            LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
            legacy_v13_storage_version_migrator_cluster_role(),
            legacy_v13_storage_version_migrator_cluster_role_binding(),
            ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
        ),
    ] {
        delete_rbac(&remote, priv_name).await;
        delete_rbac(&remote, legacy_name).await;
        remote
            .create_typed(&admin(), &CrObj(legacy_role), &CreateOptions::default())
            .await
            .unwrap();
        remote
            .create_typed(&admin(), &CrbObj(legacy_binding), &CreateOptions::default())
            .await
            .unwrap();
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    let _ignored = h
        .store()
        .txn(TxnRequest::delete(
            KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES,
            None,
        ))
        .await;
    h.shutdown().await.unwrap();

    // Upgrade boot with `--audit-log` and controllers enabled.
    let audit_log_path = dir.path().join("r8-v14-audit.jsonl");
    let mut cfg = durable(&dir);
    cfg.enable_controllers = true;
    cfg.audit_log_path = Some(audit_log_path.clone());
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
    );
    // V9 volume-controllers, V11 controllers-rest, and V12 CSR auto-approve
    // RBAC all stay completely intact (rules, subjects, RV).
    let vol_role_after = get_cr(&remote, ROLE_VOLUME_CONTROLLERS).await.unwrap();
    assert_eq!(
        vol_role_after.rules,
        volume_controllers_cluster_role().rules
    );
    assert_eq!(vol_role_after.metadata.resource_version, v9_vol_role_rv);
    let vol_binding_after = get_crb(&remote, ROLE_VOLUME_CONTROLLERS).await.unwrap();
    assert_eq!(
        vol_binding_after.subjects,
        volume_controllers_cluster_role_binding().subjects
    );
    assert_eq!(
        vol_binding_after.metadata.resource_version,
        v9_vol_binding_rv
    );
    let rest_role_after = get_cr(&remote, ROLE_CONTROLLER_MANAGER_REST).await.unwrap();
    assert_eq!(
        rest_role_after.rules,
        controller_manager_rest_cluster_role().rules
    );
    assert_eq!(rest_role_after.metadata.resource_version, v11_rest_role_rv);
    let rest_binding_after = get_crb(&remote, ROLE_CONTROLLER_MANAGER_REST)
        .await
        .unwrap();
    assert_eq!(
        rest_binding_after.subjects,
        controller_manager_rest_cluster_role_binding().subjects
    );
    assert_eq!(
        rest_binding_after.metadata.resource_version,
        v11_rest_binding_rv
    );
    let rot_binding_after = get_crb(&remote, BINDING_NODE_AUTOAPPROVE_ROTATION)
        .await
        .unwrap();
    assert_eq!(
        rot_binding_after.subjects,
        node_autoapprove_rotation_cluster_role_binding().subjects
    );
    assert_eq!(
        rot_binding_after.role_ref,
        node_autoapprove_rotation_cluster_role_binding().role_ref
    );
    assert_eq!(
        rot_binding_after.metadata.resource_version,
        v12_rot_binding_rv
    );
    let boot_binding_after = get_crb(&remote, BINDING_NODE_AUTOAPPROVE_BOOTSTRAP)
        .await
        .unwrap();
    assert_eq!(
        boot_binding_after.subjects,
        node_autoapprove_bootstrap_cluster_role_binding().subjects
    );
    assert_eq!(
        boot_binding_after.role_ref,
        node_autoapprove_bootstrap_cluster_role_binding().role_ref
    );
    assert_eq!(
        boot_binding_after.metadata.resource_version,
        v12_boot_binding_rv
    );
    // All 4 migrated controllers hold their exact rules under private `system:rk-*`.
    assert_eq!(
        get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.unwrap().rules,
        garbage_collector_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .subjects,
        garbage_collector_cluster_role_binding().subjects
    );
    assert_eq!(
        get_cr(&remote, ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .rules,
        namespace_controller_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        namespace_controller_cluster_role_binding().subjects
    );
    assert_eq!(
        get_cr(&remote, ROLE_RESOURCE_CLAIM_CONTROLLER)
            .await
            .unwrap()
            .rules,
        resourceclaim_controller_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_RESOURCE_CLAIM_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        resourceclaim_controller_cluster_role_binding().subjects
    );
    assert_eq!(
        get_cr(&remote, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER)
            .await
            .unwrap()
            .rules,
        device_taint_eviction_controller_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        device_taint_eviction_controller_cluster_role_binding().subjects
    );
    assert_eq!(
        get_cr(&remote, ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER)
            .await
            .unwrap()
            .rules,
        storage_version_migrator_controller_cluster_role().rules
    );
    assert_eq!(
        get_crb(&remote, ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        storage_version_migrator_controller_cluster_role_binding().subjects
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .subjects,
        vec![sa("generic-garbage-collector")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("namespace-controller")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("resource-claim-controller")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("device-taint-eviction-controller")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("storage-version-migrator-controller")]
    );

    // Verify all 10 attributed delete audit events for the 5 atomic legacy deletes.
    let raw_log = std::fs::read_to_string(&audit_log_path).expect("audit log written");
    let entries: Vec<serde_json::Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for legacy in [
        LEGACY_ROLE_GARBAGE_COLLECTOR,
        LEGACY_ROLE_NAMESPACE_CONTROLLER,
        LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER,
        LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
        LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
    ] {
        for resource in ["clusterroles", "clusterrolebindings"] {
            let expected_path = format!("/apis/rbac.authorization.k8s.io/v1/{resource}/{legacy}");
            assert!(
                entries.iter().any(|e| {
                    e["user"]["username"] == "system:rk-bootstrap"
                        && e["verb"] == "delete"
                        && e["apiGroup"] == "rbac.authorization.k8s.io"
                        && e["resource"] == resource
                        && e["name"] == legacy
                        && e["path"] == expected_path
                        && e["decision"] == "allow"
                        && e["statusCode"] == 200
                }),
                "missing atomic delete audit record for {resource}/{legacy}"
            );
        }
    }

    // Live GC dependent deletion + live Namespace finalization with zero 403s.
    Box::pin(prove_gc_and_namespace_controllers_work(
        &h,
        &audit_log_path,
        "v8-untouched",
    ))
    .await;
    h.shutdown().await.unwrap();
}

/// R8 Step 6.2: a customized wave5 V6 pair is classified as `PreservedCustom`
/// (untouched across upgrade + steady restarts), while the in-process GC and
/// Namespace controllers STILL work through their private `system:rk-*`
/// identities with zero 403s; once the admin deletes both customized legacy
/// objects, the persisted V9 skip entry expires and Wave 6 recreates upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r8_customized_v6_pair_preserved_and_controllers_work() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Rewind to V8 with customized V6 GC role (extra rule) and customized V6
    // Namespace binding (extra subject); private `system:rk-*` absent.
    for name in [
        ROLE_GARBAGE_COLLECTOR,
        ROLE_NAMESPACE_CONTROLLER,
        LEGACY_ROLE_GARBAGE_COLLECTOR,
        LEGACY_ROLE_NAMESPACE_CONTROLLER,
    ] {
        delete_rbac(&remote, name).await;
    }
    let mut custom_gc_role = legacy_v6_garbage_collector_cluster_role();
    custom_gc_role
        .rules
        .as_mut()
        .unwrap()
        .push(rule(&["get"], "example.com", &["widgets"], &[]));
    let expected_gc_rules = custom_gc_role.rules.clone();
    remote
        .create_typed(&admin(), &CrObj(custom_gc_role), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(
            &admin(),
            &CrbObj(legacy_v6_garbage_collector_cluster_role_binding()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    remote
        .create_typed(
            &admin(),
            &CrObj(legacy_v6_namespace_controller_cluster_role()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mut custom_ns_binding = legacy_v6_namespace_controller_cluster_role_binding();
    custom_ns_binding.subjects.push(Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "custom-ns-operator".to_owned(),
        namespace: String::new(),
    });
    let expected_ns_subjects = custom_ns_binding.subjects.clone();
    remote
        .create_typed(
            &admin(),
            &CrbObj(custom_ns_binding),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    let _ignored = h
        .store()
        .txn(TxnRequest::delete(
            KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES,
            None,
        ))
        .await;
    h.shutdown().await.unwrap();

    // Upgrade boot + steady restart: customized V6 pairs stay untouched AND
    // private `system:rk-*` controllers work with zero 403s.
    let audit_log_path = dir.path().join("r8-custom-audit.jsonl");
    for (boot_idx, tag) in [(0, "custom-upgrade"), (1, "custom-restart")] {
        let mut cfg = durable(&dir);
        cfg.enable_controllers = true;
        cfg.audit_log_path = Some(audit_log_path.clone());
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
        );
        assert_eq!(
            get_cr(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
                .await
                .unwrap()
                .rules,
            expected_gc_rules,
            "boot {boot_idx}: customized V6 GC role preserved untouched"
        );
        assert_eq!(
            get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
                .await
                .unwrap()
                .subjects,
            legacy_v6_garbage_collector_cluster_role_binding().subjects,
            "boot {boot_idx}: peer V6 GC binding preserved untouched"
        );
        assert_eq!(
            get_crb(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER)
                .await
                .unwrap()
                .subjects,
            expected_ns_subjects,
            "boot {boot_idx}: customized V6 Namespace binding preserved untouched"
        );
        assert!(get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
        assert!(get_crb(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
        assert!(get_cr(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());
        assert!(get_crb(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());

        Box::pin(prove_gc_and_namespace_controllers_work(
            &h,
            &audit_log_path,
            tag,
        ))
        .await;

        if boot_idx == 1 {
            // Admin deletes both customized legacy pairs -> next boot expires
            // V9 preserved skip entries and Wave 6 recreates upstream defaults.
            delete_rbac(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR).await;
            delete_rbac(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER).await;
        }
        h.shutdown().await.unwrap();
    }

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES).await,
        None,
        "expired V9 preserved-legacy key must be deleted once both legacy pairs are gone"
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .subjects,
        vec![sa("generic-garbage-collector")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("namespace-controller")]
    );
    h.shutdown().await.unwrap();
}

/// R8 Step 6.3: crash at BOTH V9 migration boundaries (boundary 1: private
/// `system:rk-*` created before atomic V6 delete; boundary 2: private
/// `system:rk-*` created and V6 pairs deleted before committing V9 marker)
/// converges cleanly on restart to V9 + upstream 41/41 bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r8_v9_crash_boundaries_converge_on_restart() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    // Boundary 1: private `system:rk-*` already created, untouched V6 pairs
    // still present, marker still at V8 (crash before atomic legacy delete).
    for (legacy_name, legacy_role, legacy_binding) in [
        (
            LEGACY_ROLE_GARBAGE_COLLECTOR,
            legacy_v6_garbage_collector_cluster_role(),
            legacy_v6_garbage_collector_cluster_role_binding(),
        ),
        (
            LEGACY_ROLE_NAMESPACE_CONTROLLER,
            legacy_v6_namespace_controller_cluster_role(),
            legacy_v6_namespace_controller_cluster_role_binding(),
        ),
    ] {
        delete_rbac(&remote, legacy_name).await;
        remote
            .create_typed(&admin(), &CrObj(legacy_role), &CreateOptions::default())
            .await
            .unwrap();
        remote
            .create_typed(&admin(), &CrbObj(legacy_binding), &CreateOptions::default())
            .await
            .unwrap();
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
    );
    assert!(get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
    assert!(get_cr(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .subjects,
        vec![sa("generic-garbage-collector")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("namespace-controller")]
    );

    // Boundary 2: private `system:rk-*` exist, legacy V6 pairs already
    // atomically deleted, crash BEFORE committing V9 marker (still V8).
    delete_rbac(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR).await;
    delete_rbac(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER).await;
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let audit_log_path = dir.path().join("r8-crash2-audit.jsonl");
    let mut cfg = durable(&dir);
    cfg.enable_controllers = true;
    cfg.audit_log_path = Some(audit_log_path.clone());
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
    );
    assert!(get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
    assert!(get_crb(&remote, ROLE_GARBAGE_COLLECTOR).await.is_some());
    assert!(get_cr(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());
    assert!(get_crb(&remote, ROLE_NAMESPACE_CONTROLLER).await.is_some());
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .unwrap()
            .subjects,
        vec![sa("generic-garbage-collector")]
    );
    assert_eq!(
        get_crb(&remote, LEGACY_ROLE_NAMESPACE_CONTROLLER)
            .await
            .unwrap()
            .subjects,
        vec![sa("namespace-controller")]
    );
    Box::pin(prove_gc_and_namespace_controllers_work(
        &h,
        &audit_log_path,
        "crash-b2",
    ))
    .await;
    h.shutdown().await.unwrap();
}

fn free_ha_tcp_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn ha_node_config(dir: &TempDir, pki_dir: &std::path::Path, raft_addr: SocketAddr) -> ServerConfig {
    let mut cfg = durable(dir);
    cfg.disable_agent = true;
    cfg.enable_controllers = true;
    cfg.pki_dir = Some(pki_dir.to_path_buf());
    let mut initial_cluster = BTreeMap::new();
    initial_cluster.insert(1u64, raft_addr);
    cfg.ha = Some(HaClusterConfig {
        node_id: 1,
        initial_cluster,
        tick: Duration::from_millis(20),
        lease_duration: Duration::from_secs(2),
        renew_deadline: Duration::from_millis(1200),
        retry_period: Duration::from_millis(200),
        ..HaClusterConfig::default()
    });
    cfg
}

async fn wait_ha_node_ready(h: &ServerHandle<ServerStore>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if h.is_ready() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.is_ready()
}

async fn stored_server_value(store: &ServerStore, key: &[u8]) -> Option<Vec<u8>> {
    let (entry, _) = store.get(key, None).await.unwrap();
    entry.map(|e| e.value.to_vec())
}

/// R10 Blocker #1: every private `system:rk-*` controller role migrated in V14
/// MUST match its upstream `system:controller:*` counterpart's rules verbatim
/// (no extra `resourceclaimtemplates` rule on `resource-claim-controller`, no
/// extra `get`/`watch storageversionmigrations` rule on
/// `storage-version-migrator-controller`), while both controllers still operate
/// end to end via the shared `system:kube-controller-manager` informer identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b1_private_controller_roles_match_upstream_rules_without_extras() {
    let upstream: BTreeMap<String, Vec<PolicyRule>> = controller_roles()
        .into_iter()
        .map(|r| (r.metadata.name, r.rules.unwrap_or_default()))
        .collect();
    for (upstream_name, private_role) in [
        (
            LEGACY_ROLE_GARBAGE_COLLECTOR,
            garbage_collector_cluster_role(),
        ),
        (
            LEGACY_ROLE_NAMESPACE_CONTROLLER,
            namespace_controller_cluster_role(),
        ),
        (
            LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER,
            resourceclaim_controller_cluster_role(),
        ),
        (
            LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
            device_taint_eviction_controller_cluster_role(),
        ),
        (
            LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
            storage_version_migrator_controller_cluster_role(),
        ),
    ] {
        assert_eq!(
            private_role.rules.as_deref(),
            upstream.get(upstream_name).map(Vec::as_slice),
            "R10 #1: private role {} must match upstream {} rules verbatim",
            private_role.metadata.name,
            upstream_name
        );
    }

    let dir = TempDir::new().unwrap();
    let mut cfg = durable(&dir);
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();

    for verb in ["get", "list", "watch"] {
        assert!(
            !sar_allowed(
                &h,
                USER_RESOURCE_CLAIM_CONTROLLER,
                &["system:authenticated"],
                "default",
                "resource.k8s.io",
                "resourceclaimtemplates",
                "",
                verb,
            )
            .await,
            "R10 #1: private resource-claim-controller must NOT be granted {verb} resourceclaimtemplates"
        );
    }
    for verb in ["get", "watch"] {
        assert!(
            !sar_allowed(
                &h,
                USER_STORAGE_VERSION_MIGRATOR_CONTROLLER,
                &["system:authenticated"],
                "",
                "storagemigration.k8s.io",
                "storageversionmigrations",
                "",
                verb,
            )
            .await,
            "R10 #1: private storage-version-migrator-controller must NOT be granted {verb} storageversionmigrations"
        );
    }

    // End-to-end check: StorageVersionMigrator still completes a migration
    // without `get`/`watch storageversionmigrations` on its private role.
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = h.local_addr();
    let svm_body = serde_json::json!({
        "apiVersion": "storagemigration.k8s.io/v1",
        "kind": "StorageVersionMigration",
        "metadata": { "name": "r10-b1-cm-mig" },
        "spec": { "resource": { "group": "", "resource": "configmaps" } }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/storagemigration.k8s.io/v1/storageversionmigrations",
        &kc.ca_cert_pem,
        creds,
        &svm_body,
    )
    .await;
    assert_eq!(code, 201, "create SVM failed: {body}");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut succeeded = false;
    while Instant::now() < deadline {
        let (code, body) = raw_https_get(
            addr,
            "/apis/storagemigration.k8s.io/v1/storageversionmigrations/r10-b1-cm-mig",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        if code == 200 {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if v["status"]["conditions"].as_array().is_some_and(|cs| {
                cs.iter()
                    .any(|c| c["type"] == "Succeeded" && c["status"] == "True")
            }) {
                succeeded = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        succeeded,
        "R10 #1: StorageVersionMigrator must succeed using upstream 4-rule private role + shared informer"
    );

    // End-to-end check: ResourceClaimController still creates a ResourceClaim
    // from a ResourceClaimTemplate without `resourceclaimtemplates` on its
    // private role.
    let tpl_body = serde_json::json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaimTemplate",
        "metadata": { "name": "r10-b1-tpl", "namespace": "default" },
        "spec": {
            "spec": {
                "devices": {
                    "requests": [{
                        "name": "gpu",
                        "exactly": { "deviceClassName": "gpu.example.com" }
                    }]
                }
            }
        }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaimtemplates",
        &kc.ca_cert_pem,
        creds,
        &tpl_body,
    )
    .await;
    assert_eq!(code, 201, "create ResourceClaimTemplate failed: {body}");
    let pod_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "r10-b1-pod", "namespace": "default" },
        "spec": {
            "containers": [{
                "name": "c",
                "image": "busybox",
                "resources": { "claims": [{ "name": "my-gpu" }] }
            }],
            "resourceClaims": [{
                "name": "my-gpu",
                "resourceClaimTemplateName": "r10-b1-tpl"
            }]
        }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/pods",
        &kc.ca_cert_pem,
        creds,
        &pod_body,
    )
    .await;
    assert_eq!(code, 201, "create Pod failed: {body}");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut claim_created = false;
    while Instant::now() < deadline {
        let (code, body) = raw_https_get(
            addr,
            "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        if code == 200 {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if v["items"].as_array().is_some_and(|items| !items.is_empty()) {
                claim_created = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        claim_created,
        "R10 #1: ResourceClaimController must create ResourceClaim using upstream private role + shared informer"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #2: on a V13 store where an operator revoked GC by emptying
/// `subjects: []` on `ClusterRoleBinding/system:controller:generic-garbage-collector`,
/// V14 MUST NOT re-grant the full wildcard GC role to
/// `system:rk-generic-garbage-collector`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b2_revoked_empty_subjects_legacy_gc_binding_never_regrants_private_role() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    delete_rbac(&remote, ROLE_GARBAGE_COLLECTOR).await;
    delete_rbac(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR).await;
    remote
        .create_typed(
            &admin(),
            &CrObj(legacy_v6_garbage_collector_cluster_role()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mut revoked_binding = legacy_v6_garbage_collector_cluster_role_binding();
    revoked_binding.subjects.clear();
    remote
        .create_typed(
            &admin(),
            &CrbObj(revoked_binding),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_none(),
        "R10 #2: must NOT create private GC ClusterRole when legacy binding subjects were emptied"
    );
    assert!(
        get_crb(&remote, ROLE_GARBAGE_COLLECTOR).await.is_none(),
        "R10 #2: must NOT create private GC ClusterRoleBinding when legacy binding subjects were emptied"
    );
    assert!(
        !sar_allowed(
            &h,
            USER_GARBAGE_COLLECTOR,
            &["system:authenticated"],
            "default",
            "",
            "configmaps",
            "",
            "delete",
        )
        .await,
        "R10 #2: private GC user must stay denied when legacy binding was revoked"
    );
    let legacy_b = get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
        .await
        .expect("revoked legacy GC binding must be preserved");
    assert!(
        legacy_b.subjects.is_empty(),
        "R10 #2: revoked legacy GC binding must keep empty subjects"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #3: when a customized legacy GC binding is preserved across V14,
/// `LEGACY_USER_GARBAGE_COLLECTOR` (`system:controller:generic-garbage-collector`)
/// MUST remain confined by the GC-only RBAC/APIService write guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b3_retained_legacy_gc_user_stays_confined_by_gc_write_guard() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    delete_rbac(&remote, ROLE_GARBAGE_COLLECTOR).await;
    delete_rbac(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR).await;
    remote
        .create_typed(
            &admin(),
            &CrObj(legacy_v6_garbage_collector_cluster_role()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mut custom_binding = legacy_v6_garbage_collector_cluster_role_binding();
    custom_binding
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert("example.com/keep".to_owned(), "true".to_owned());
    remote
        .create_typed(&admin(), &CrbObj(custom_binding), &CreateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // Create a target ClusterRole and APIService to test write confinement.
    let target_role = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "r10-b3-target-role".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    };
    remote
        .create_typed(&admin(), &CrObj(target_role), &CreateOptions::default())
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let apisvc_body = serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": "v1beta1.r10b3.example.com" },
        "spec": {
            "group": "r10b3.example.com",
            "version": "v1beta1",
            "groupPriorityMinimum": 100,
            "versionPriority": 100,
            "service": { "namespace": "kube-system", "name": "orig-adapter", "port": 443 },
            "insecureSkipTLSVerify": true
        }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        h.local_addr(),
        "/apis/apiregistration.k8s.io/v1/apiservices",
        &kc.ca_cert_pem,
        creds,
        &apisvc_body,
    )
    .await;
    assert_eq!(code, 201, "create APIService failed: {body}");

    let as_legacy_gc = admin().with_impersonate(
        Identity::new(LEGACY_USER_GARBAGE_COLLECTOR).with_group("system:authenticated"),
    );
    // Patching a rule that GC itself holds (`secrets` read/delete) passes
    // RBAC anti-escalation and MUST be blocked solely by the GC write guard.
    let rbac_patch: &[u8] =
        br#"{"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get","list","watch","delete"]}]}"#;
    let rbac_err = remote
        .patch(
            &as_legacy_gc,
            &ObjectRef::cluster(CrObj::gvr(), "r10-b3-target-role"),
            PatchBody::merge_patch(rbac_patch.to_vec()),
            &PatchOptions::default(),
        )
        .await
        .expect_err("R10 #3: legacy GC user must NOT escalate ClusterRole rules");
    assert_eq!(
        rbac_err.status_code(),
        Some(403),
        "R10 #3: legacy GC RBAC rule patch must be 403, got {rbac_err}"
    );
    let apisvc_patch: &[u8] =
        br#"{"spec":{"service":{"namespace":"kube-system","name":"hijacked","port":443}}}"#;
    let apisvc_err = remote
        .patch(
            &as_legacy_gc,
            &ObjectRef::cluster(
                GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices"),
                "v1beta1.r10b3.example.com",
            ),
            PatchBody::merge_patch(apisvc_patch.to_vec()),
            &PatchOptions::default(),
        )
        .await
        .expect_err("R10 #3: legacy GC user must NOT mutate APIService.spec");
    assert_eq!(
        apisvc_err.status_code(),
        Some(403),
        "R10 #3: legacy GC APIService.spec patch must be 403, got {apisvc_err}"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #4: on a store predating `KEY_DRA_PDB_RBAC_MIGRATED`, a
/// pre-existing dangling namespaced `RoleBinding` referencing
/// `ClusterRole/system:rk-resource-claim-controller` MUST NOT be activated by
/// `migrate_dra_pdb_controller_rbac` before V14 checks destination conflicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b4_pre_dra_marker_dangling_rolebinding_never_activates_private_resourceclaim_role()
{
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    delete_rbac(&remote, ROLE_RESOURCE_CLAIM_CONTROLLER).await;
    let dangling_rb = RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "mallory-dangling-rc".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![user("mallory")],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE_RESOURCE_CLAIM_CONTROLLER.to_owned(),
        },
    };
    remote
        .create_typed(
            &admin(),
            &RoleBindingObj(dangling_rb),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::delete(KEY_DRA_PDB_RBAC_MIGRATED, None))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_RESOURCE_CLAIM_CONTROLLER)
            .await
            .is_none(),
        "R10 #4: must NOT create private ResourceClaim ClusterRole while a dangling RoleBinding references it"
    );
    assert_eq!(
        stored_value(h.store(), KEY_DRA_PDB_RBAC_MIGRATED).await,
        None,
        "R10 #4: DRA migration marker must stay uncommitted on destination conflict"
    );
    assert!(
        !sar_allowed(
            &h,
            "mallory",
            &["system:authenticated"],
            "default",
            "resource.k8s.io",
            "resourceclaims",
            "",
            "create",
        )
        .await,
        "R10 #4: mallory's dangling RoleBinding must stay denied"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #5: HA control plane MUST run the clusterrole-aggregation
/// controller during its controller-manager Lease term so aggregated
/// `ClusterRole`s populate and clear when contributors change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b5_ha_runs_clusterrole_aggregation_controller() {
    let dir = TempDir::new().unwrap();
    let pki_dir = dir.path().join("pki");
    write_ha_pki(&pki_dir, &[1], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
    let raft_addr = free_ha_tcp_addr();

    let h = Box::pin(ControlPlaneServer::start(ha_node_config(
        &dir, &pki_dir, raft_addr,
    )))
    .await
    .unwrap();
    assert!(
        wait_ha_node_ready(&h, Duration::from_secs(15)).await,
        "HA node did not become ready"
    );
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

    let agg_labels = BTreeMap::from([("r10-ha-agg".to_owned(), "true".to_owned())]);
    let agg = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "r10-ha-agg".to_owned(),
            ..ObjectMeta::default()
        },
        rules: None,
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![rk_api_meta::LabelSelector {
                match_labels: Some(agg_labels.clone()),
                match_expressions: Vec::new(),
            }],
        })),
    };
    remote
        .create_typed(&admin(), &CrObj(agg), &CreateOptions::default())
        .await
        .unwrap();
    let contrib = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "r10-ha-contrib".to_owned(),
            labels: Some(agg_labels),
            ..ObjectMeta::default()
        },
        rules: Some(vec![PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    };
    remote
        .create_typed(&admin(), &CrObj(contrib), &CreateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut populated = false;
    while Instant::now() < deadline {
        if let Some(cr) = get_cr(&remote, "r10-ha-agg").await {
            if cr.rules.as_deref().is_some_and(|rs| {
                rs.iter()
                    .any(|r| r.resources.iter().any(|x| x == "configmaps"))
            }) {
                populated = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        populated,
        "R10 #5: HA control plane must run clusterrole-aggregation controller and populate r10-ha-agg"
    );

    remote
        .delete_typed::<CrObj>(
            &admin(),
            NamespaceScope::Cluster,
            "r10-ha-contrib",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut cleared = false;
    while Instant::now() < deadline {
        if let Some(cr) = get_cr(&remote, "r10-ha-agg").await {
            if cr.rules.as_deref().unwrap_or(&[]).is_empty() {
                cleared = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cleared,
        "R10 #5: HA clusterrole-aggregation controller must clear rules once contributor is deleted"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #6: if a leader died with `KEY_RBAC_MIGRATION_MARKER = V14`
/// committed before Wave 6 stock-binding reconciliation finished, the restarted
/// HA leader MUST NOT report ready with missing stock controller bindings — it
/// must reconcile them before flipping `/readyz` ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b6_ha_does_not_report_ready_with_missing_stock_bindings_after_marker_cas() {
    let dir = TempDir::new().unwrap();
    let pki_dir = dir.path().join("pki");
    write_ha_pki(&pki_dir, &[1], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
    let raft_addr = free_ha_tcp_addr();

    let h = Box::pin(ControlPlaneServer::start(ha_node_config(
        &dir, &pki_dir, raft_addr,
    )))
    .await
    .unwrap();
    assert!(
        wait_ha_node_ready(&h, Duration::from_secs(15)).await,
        "initial HA boot did not become ready"
    );
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .is_some(),
        "precondition: stock upstream GC binding exists"
    );
    // Simulate a crash between V14 marker CAS and Wave 6 reconciliation:
    // marker is already V14, but stock upstream GC binding is missing.
    remote
        .delete_typed::<CrbObj>(
            &admin(),
            NamespaceScope::Cluster,
            LEGACY_ROLE_GARBAGE_COLLECTOR,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        stored_server_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec())
    );
    h.shutdown().await.unwrap();

    let h = Box::pin(ControlPlaneServer::start(ha_node_config(
        &dir, &pki_dir, raft_addr,
    )))
    .await
    .unwrap();
    assert!(
        wait_ha_node_ready(&h, Duration::from_secs(15)).await,
        "restarted HA node did not become ready"
    );
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let restored = get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
        .await
        .expect(
            "R10 #6: HA must reconcile missing stock controller binding before reporting ready",
        );
    assert_eq!(
        restored.subjects,
        vec![sa("generic-garbage-collector")],
        "R10 #6: restored stock GC binding must bind upstream ServiceAccount"
    );
    h.shutdown().await.unwrap();
}

/// R10 Blocker #7: a dangling legacy GC `ClusterRoleBinding` (source
/// `ClusterRole` deleted before upgrade to V14) MUST NOT withhold V14 forever
/// or stall HA startup, and MUST NOT activate `system:rk-generic-garbage-collector`
/// or recreate the deleted legacy `ClusterRole`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rb1_r10_b7_dangling_legacy_gc_binding_does_not_stall_v14_or_ha() {
    let dir = TempDir::new().unwrap();
    let pki_dir = dir.path().join("pki");
    write_ha_pki(&pki_dir, &[1], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
    let raft_addr = free_ha_tcp_addr();

    let h = Box::pin(ControlPlaneServer::start(ha_node_config(
        &dir, &pki_dir, raft_addr,
    )))
    .await
    .unwrap();
    assert!(
        wait_ha_node_ready(&h, Duration::from_secs(15)).await,
        "initial HA boot did not become ready"
    );
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    delete_rbac(&remote, ROLE_GARBAGE_COLLECTOR).await;
    delete_rbac(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR).await;
    // Dangling legacy V6 User binding with NO ClusterRole.
    remote
        .create_typed(
            &admin(),
            &CrbObj(legacy_v6_garbage_collector_cluster_role_binding()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = Box::pin(ControlPlaneServer::start(ha_node_config(
        &dir, &pki_dir, raft_addr,
    )))
    .await
    .unwrap();
    assert!(
        wait_ha_node_ready(&h, Duration::from_secs(15)).await,
        "R10 #7: dangling legacy GC binding must NOT stall HA startup"
    );
    assert_eq!(
        stored_server_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES.to_vec()),
        "R10 #7: V14 marker must commit cleanly despite dangling legacy GC binding"
    );
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        get_cr(&remote, ROLE_GARBAGE_COLLECTOR).await.is_none(),
        "R10 #7: must NOT create private GC ClusterRole for dangling legacy binding"
    );
    assert!(
        get_crb(&remote, ROLE_GARBAGE_COLLECTOR).await.is_none(),
        "R10 #7: must NOT create private GC ClusterRoleBinding for dangling legacy binding"
    );
    assert!(
        get_cr(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .is_none(),
        "R10 #7: Wave 6 must NOT recreate deleted legacy GC ClusterRole under dangling legacy User binding"
    );
    assert!(
        get_crb(&remote, LEGACY_ROLE_GARBAGE_COLLECTOR)
            .await
            .is_some(),
        "R10 #7: dangling legacy GC ClusterRoleBinding must remain preserved untouched"
    );
    let as_legacy_gc = admin().with_impersonate(
        Identity::new(LEGACY_USER_GARBAGE_COLLECTOR).with_group("system:authenticated"),
    );
    let list_err = remote
        .list_typed::<CmObj>(
            &as_legacy_gc,
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .expect_err("R10 #7: dangling legacy GC user must stay denied");
    assert_eq!(list_err.status_code(), Some(403));
    h.shutdown().await.unwrap();
}
