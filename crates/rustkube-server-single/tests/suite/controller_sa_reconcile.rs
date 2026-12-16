//! F-030: the in-process `system:controller:*` controllers act as upstream's
//! `kube-system` ServiceAccounts, and their stock roles and bindings are
//! reconciled the upstream way (`pkg/registry/rbac/reconciliation`,
//! `RemoveExtraSubjects = false`, `Confirm = true`).
//!
//! * A store imported from K3s / upstream (stock SA-subject bindings, no
//!   RustKube markers) boots cleanly, gains only the rules it misses, keeps
//!   its extra rules, and every in-process controller identity is authorized
//!   (`SubjectAccessReview`).
//! * An existing RustKube store at the V13 marker (legacy `User` subjects)
//!   gains the SA subject and KEEPS the `User` one (a pre-V14 binary rolled
//!   back onto it is still authorized); a custom `roleRef` is recreated
//!   upstream-style as exactly the stock binding, so its displaced subjects
//!   never gain the controller role (F-041, also proven on the shipped
//!   server binary); `autoupdate: "false"` roles and bindings (even with
//!   extra subjects) are never touched.

use std::collections::BTreeMap;

use rk_api_rbac::{PolicyRule, RoleRef, Subject};
use rk_authz::bootstrap::{AUTOUPDATE_ANNOTATION, user};
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, KUBE_SYSTEM_SA_NAMESPACE, LEGACY_ROLE_SA_CONTROLLER,
    LEGACY_USER_DEVICE_TAINT_EVICTION_CONTROLLER, LEGACY_USER_GARBAGE_COLLECTOR,
    LEGACY_USER_NAMESPACE_CONTROLLER, LEGACY_USER_NODE_CONTROLLER,
    LEGACY_USER_RESOURCE_CLAIM_CONTROLLER, LEGACY_USER_SA_CONTROLLER,
    LEGACY_USER_STORAGE_VERSION_MIGRATOR_CONTROLLER, MIGRATION_V13_STORAGE_VERSION_MIGRATOR,
    ROLE_DEVICE_TAINT_EVICTION_CONTROLLER, ROLE_GARBAGE_COLLECTOR, ROLE_NAMESPACE_CONTROLLER,
    ROLE_SA_CONTROLLER, device_taint_eviction_controller_cluster_role,
    device_taint_eviction_controller_cluster_role_binding,
    device_taint_eviction_controller_identity, garbage_collector_cluster_role,
    garbage_collector_cluster_role_binding, garbage_collector_identity,
    namespace_controller_cluster_role, namespace_controller_cluster_role_binding,
    namespace_controller_identity, node_controller_cluster_role,
    node_controller_cluster_role_binding, node_controller_identity,
    resourceclaim_controller_cluster_role, resourceclaim_controller_cluster_role_binding,
    resourceclaim_controller_identity, sa_controller_cluster_role,
    sa_controller_cluster_role_binding, serviceaccount_controller_identity,
    storage_version_migrator_controller_cluster_role,
    storage_version_migrator_controller_cluster_role_binding,
    storage_version_migrator_controller_identity,
};
use rustkube_server_single::rbac_migration::latest_marker;
use serde_json::json;

use super::served_r2::Https;
use super::*;

/// One in-process controller: its stock role + binding (same name), its
/// identity, and the plain `User` it was before V14.
struct Stock {
    role: fn() -> ClusterRole,
    binding: fn() -> ClusterRoleBinding,
    identity: fn() -> Identity,
    legacy_user: &'static str,
}

const STOCK: [Stock; 7] = [
    Stock {
        role: node_controller_cluster_role,
        binding: node_controller_cluster_role_binding,
        identity: node_controller_identity,
        legacy_user: LEGACY_USER_NODE_CONTROLLER,
    },
    Stock {
        role: sa_controller_cluster_role,
        binding: sa_controller_cluster_role_binding,
        identity: serviceaccount_controller_identity,
        legacy_user: LEGACY_USER_SA_CONTROLLER,
    },
    Stock {
        role: resourceclaim_controller_cluster_role,
        binding: resourceclaim_controller_cluster_role_binding,
        identity: resourceclaim_controller_identity,
        legacy_user: LEGACY_USER_RESOURCE_CLAIM_CONTROLLER,
    },
    Stock {
        role: garbage_collector_cluster_role,
        binding: garbage_collector_cluster_role_binding,
        identity: garbage_collector_identity,
        legacy_user: LEGACY_USER_GARBAGE_COLLECTOR,
    },
    Stock {
        role: namespace_controller_cluster_role,
        binding: namespace_controller_cluster_role_binding,
        identity: namespace_controller_identity,
        legacy_user: LEGACY_USER_NAMESPACE_CONTROLLER,
    },
    Stock {
        role: device_taint_eviction_controller_cluster_role,
        binding: device_taint_eviction_controller_cluster_role_binding,
        identity: device_taint_eviction_controller_identity,
        legacy_user: LEGACY_USER_DEVICE_TAINT_EVICTION_CONTROLLER,
    },
    Stock {
        role: storage_version_migrator_controller_cluster_role,
        binding: storage_version_migrator_controller_cluster_role_binding,
        identity: storage_version_migrator_controller_identity,
        legacy_user: LEGACY_USER_STORAGE_VERSION_MIGRATOR_CONTROLLER,
    },
];

/// A rule no RustKube controller role holds: stands for the extra rules a
/// K3s / upstream stock role (or an operator) may carry.
fn extra_rule() -> PolicyRule {
    PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["f030.example.com".to_owned()],
        resources: vec!["widgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }
}

/// The labels + annotation upstream's bootstrap policy stamps on its stock
/// RBAC objects.
fn stock_meta(meta: &mut ObjectMeta) {
    meta.labels = Some(BTreeMap::from([(
        "kubernetes.io/bootstrapping".to_owned(),
        "rbac-defaults".to_owned(),
    )]));
    meta.annotations = Some(BTreeMap::from([(
        AUTOUPDATE_ANNOTATION.to_owned(),
        "true".to_owned(),
    )]));
}

fn opted_out(meta: &mut ObjectMeta) {
    meta.annotations = Some(BTreeMap::from([(
        AUTOUPDATE_ANNOTATION.to_owned(),
        "false".to_owned(),
    )]));
}

fn rbac_role_ref(name: &str) -> RoleRef {
    RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: name.to_owned(),
    }
}

fn sa_subject(binding: &ClusterRoleBinding) -> Subject {
    let sa = binding
        .subjects
        .first()
        .cloned()
        .expect("stock binding subject");
    assert_eq!(sa.kind, "ServiceAccount", "{}", binding.metadata.name);
    assert_eq!(sa.namespace, KUBE_SYSTEM_SA_NAMESPACE);
    sa
}

/// Replaces (or creates) a cluster-scoped object, ignoring what is stored.
async fn put<T: ResourceObject + Clone>(remote: &RemoteClient, name: &str, mut want: T) {
    let ctx = RequestContext::new(Identity::apiserver());
    match remote
        .get_typed::<T>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
    {
        Ok(have) => {
            want.metadata_mut()
                .resource_version
                .clone_from(&have.metadata().resource_version);
            remote
                .update_typed(&ctx, &want, &UpdateOptions::default())
                .await
                .unwrap();
        }
        Err(e) => {
            assert!(e.is_not_found(), "{name}: {e}");
            remote
                .create_typed(&ctx, &want, &CreateOptions::default())
                .await
                .unwrap();
        }
    }
}

async fn remove<T: ResourceObject>(remote: &RemoteClient, name: &str) {
    let ctx = RequestContext::new(Identity::apiserver());
    if let Err(e) = remote
        .delete_typed::<T>(
            &ctx,
            NamespaceScope::Cluster,
            name,
            &DeleteOptions::default(),
        )
        .await
    {
        assert!(e.is_not_found(), "{name}: {e}");
    }
}

async fn get_role(remote: &RemoteClient, name: &str) -> ClusterRole {
    let ctx = RequestContext::new(Identity::apiserver());
    remote
        .get_typed::<CrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
        .unwrap_or_else(|e| panic!("ClusterRole/{name}: {e}"))
        .0
}

async fn get_binding(remote: &RemoteClient, name: &str) -> ClusterRoleBinding {
    let ctx = RequestContext::new(Identity::apiserver());
    remote
        .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
        .unwrap_or_else(|e| panic!("ClusterRoleBinding/{name}: {e}"))
        .0
}

/// `SubjectAccessReview` of `id` for the first atomic request `rule` grants.
async fn allowed(admin: &Https, id: &Identity, rule: &PolicyRule) -> bool {
    let verb = rule
        .verbs
        .as_deref()
        .and_then(<[String]>::first)
        .cloned()
        .unwrap_or_default();
    let mut spec = json!({ "user": id.username, "groups": id.groups });
    if let (Some(group), Some(resource)) = (rule.api_groups.first(), rule.resources.first()) {
        let (resource, subresource) = resource.split_once('/').unwrap_or((resource.as_str(), ""));
        spec["resourceAttributes"] = json!({
            "verb": verb,
            "group": group,
            "resource": resource,
            "subresource": subresource,
            "name": rule.resource_names.first().cloned().unwrap_or_default(),
        });
    } else {
        spec["nonResourceAttributes"] = json!({
            "verb": verb,
            "path": rule.non_resource_urls.first().cloned().unwrap_or_default(),
        });
    }
    let reply = admin
        .post(
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            &json!({
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SubjectAccessReview",
                "spec": spec,
            }),
        )
        .await
        .expect(201);
    reply.json["status"]["allowed"].as_bool() == Some(true)
}

fn durable(dir: &TempDir) -> ServerConfig {
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg
}

/// A K3s / upstream-shaped store: every stock `system:controller:*` binding
/// names the `kube-system` ServiceAccount, every stock role lacks one of
/// RustKube's rules and holds an extra one, and NO RustKube bootstrap or
/// RBAC migration marker exists (what an etcd import carries). The boot
/// succeeds, each role regains exactly the missing rule and keeps the extra
/// one, each binding keeps exactly its SA subject (no RustKube `User` is
/// added), and every in-process controller identity is authorized for the
/// rule that had been missing (`SubjectAccessReview`). Stable across one
/// more restart.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k3s_shaped_import_boots_and_authorizes_every_controller_service_account() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let mut missing = Vec::new();
    for s in &STOCK {
        let mut role = (s.role)();
        let name = role.metadata.name.clone();
        let mut rules = role.rules.take().unwrap_or_default();
        let dropped = rules.pop().expect("stock role has rules");
        rules.push(extra_rule());
        role.rules = Some(rules);
        stock_meta(&mut role.metadata);
        Box::pin(put(&remote, &name, CrObj(role))).await;

        let mut binding = (s.binding)();
        assert_eq!(binding.metadata.name, name);
        sa_subject(&binding);
        assert_eq!(binding.subjects.len(), 1, "{name}: stock SA subject only");
        stock_meta(&mut binding.metadata);
        Box::pin(put(&remote, &name, CrbObj(binding))).await;
        missing.push((name, dropped));
    }
    // RustKube-only legacy objects an import never carries.
    Box::pin(remove::<CrbObj>(&remote, LEGACY_ROLE_SA_CONTROLLER)).await;
    Box::pin(remove::<CrObj>(&remote, LEGACY_ROLE_SA_CONTROLLER)).await;
    h.store()
        .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    for boot in ["import boot", "restart after it"] {
        let h = SingleNodeServer::start(durable(&dir))
            .await
            .unwrap_or_else(|e| panic!("{boot}: an imported stock store must boot: {e}"));
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let admin = Https::admin(&h);
        assert_eq!(
            bootstrap_and_migration_markers(h.store()).await,
            (
                Some(MARKER_V3_COMPLETE.to_vec()),
                Some(latest_marker().to_vec())
            ),
            "{boot}"
        );
        for (s, (name, dropped)) in STOCK.iter().zip(&missing) {
            let role = Box::pin(get_role(&remote, name)).await;
            let rules = role.rules.unwrap_or_default();
            assert!(
                rules.contains(&extra_rule()),
                "{boot}: {name}: extra rule kept"
            );
            let binding = Box::pin(get_binding(&remote, name)).await;
            assert_eq!(
                binding.subjects,
                (s.binding)().subjects,
                "{boot}: {name}: exactly the stock SA subject"
            );
            let id = (s.identity)();
            assert!(
                id.username
                    .starts_with("system:serviceaccount:kube-system:"),
                "{}",
                id.username
            );
            assert!(
                Box::pin(allowed(&admin, &id, dropped)).await,
                "{boot}: {} must be authorized for {dropped:?}",
                id.username
            );
        }
        h.shutdown().await.unwrap();
    }
}

/// An existing RustKube store at the V13 marker: every binding names the
/// legacy `User`. The V14 boot appends the SA subject and keeps the `User`
/// (rollback); the legacy `serviceaccount-controller` role and binding stay
/// as they were, and upstream's `service-account-controller` pair is created.
/// A binding with a custom `roleRef` is recreated as exactly the stock binding
/// (F-041: its displaced subjects are dropped, never granted the controller
/// role). Operator choices otherwise win: an `autoupdate: "false"`
/// role (narrowed) and an `autoupdate: "false"` binding naming an extra
/// subject are left exactly as they were. Stable across one more restart.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v13_store_gains_sa_subjects_keeps_legacy_users_and_operator_choices() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    for s in &STOCK {
        let mut binding = (s.binding)();
        let name = binding.metadata.name.clone();
        if name == ROLE_SA_CONTROLLER {
            // Pre-V14 RustKube used its own name for this pair.
            Box::pin(remove::<CrbObj>(&remote, ROLE_SA_CONTROLLER)).await;
            Box::pin(remove::<CrObj>(&remote, ROLE_SA_CONTROLLER)).await;
            let mut role = (s.role)();
            role.metadata.name = LEGACY_ROLE_SA_CONTROLLER.to_owned();
            Box::pin(put(&remote, LEGACY_ROLE_SA_CONTROLLER, CrObj(role))).await;
            binding.metadata.name = LEGACY_ROLE_SA_CONTROLLER.to_owned();
            binding.role_ref = rbac_role_ref(LEGACY_ROLE_SA_CONTROLLER);
            binding.subjects = vec![user(s.legacy_user)];
            Box::pin(put(&remote, LEGACY_ROLE_SA_CONTROLLER, CrbObj(binding))).await;
            continue;
        }
        binding.subjects = vec![user(s.legacy_user)];
        match name.as_str() {
            ROLE_NAMESPACE_CONTROLLER => {
                // Operator re-pointed it (roleRef is immutable: recreate).
                Box::pin(remove::<CrbObj>(&remote, &name)).await;
                binding.role_ref = rbac_role_ref("view");
                binding.subjects.push(user("f030-ops"));
            }
            ROLE_DEVICE_TAINT_EVICTION_CONTROLLER => {
                opted_out(&mut binding.metadata);
                binding.subjects.push(user("f030-ops"));
            }
            _ => {}
        }
        Box::pin(put(&remote, &name, CrbObj(binding))).await;
    }
    let mut narrowed = garbage_collector_cluster_role();
    narrowed.rules = Some(vec![extra_rule()]);
    opted_out(&mut narrowed.metadata);
    Box::pin(put(&remote, ROLE_GARBAGE_COLLECTOR, CrObj(narrowed))).await;
    let ns_uid_before = Box::pin(get_binding(&remote, ROLE_NAMESPACE_CONTROLLER))
        .await
        .metadata
        .uid;
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    for boot in ["upgrade boot", "restart after it"] {
        let h = SingleNodeServer::start(durable(&dir))
            .await
            .unwrap_or_else(|e| panic!("{boot}: {e}"));
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let admin = Https::admin(&h);
        assert_eq!(
            bootstrap_and_migration_markers(h.store()).await,
            (
                Some(MARKER_V3_COMPLETE.to_vec()),
                Some(latest_marker().to_vec())
            ),
            "{boot}"
        );
        for s in &STOCK {
            let stock = (s.binding)();
            let name = stock.metadata.name.as_str();
            let sa = sa_subject(&stock);
            let legacy = user(s.legacy_user);
            let got = Box::pin(get_binding(&remote, name)).await;
            let ops = user("f030-ops");
            let want = match name {
                // SA controller: recreated by the V13 legacy-role rename.
                // Namespace controller: custom roleRef, so recreated as
                // exactly the stock binding (F-041).
                ROLE_SA_CONTROLLER | ROLE_NAMESPACE_CONTROLLER => vec![sa.clone()],
                ROLE_DEVICE_TAINT_EVICTION_CONTROLLER => vec![legacy.clone(), ops],
                _ => vec![legacy.clone(), sa.clone()],
            };
            assert_eq!(got.subjects, want, "{boot}: {name}: subjects");
            assert_eq!(got.role_ref, stock.role_ref, "{boot}: {name}: roleRef");
            if name == ROLE_DEVICE_TAINT_EVICTION_CONTROLLER {
                continue;
            }
            // Both the new SA identity and (rollback) the legacy User are
            // authorized for the role's first rule.
            let role = Box::pin(get_role(&remote, name)).await;
            let first = role.rules.unwrap_or_default().into_iter().next().unwrap();
            assert!(
                Box::pin(allowed(&admin, &(s.identity)(), &first)).await,
                "{boot}: {name}: SA identity"
            );
            if name == ROLE_NAMESPACE_CONTROLLER {
                // F-041: neither displaced subject gained the controller role.
                for displaced in ["f030-ops", s.legacy_user] {
                    let id = Identity::new(displaced).with_group("system:authenticated");
                    assert!(
                        !Box::pin(allowed(&admin, &id, &first)).await,
                        "{boot}: {name}: displaced {displaced} must not be authorized"
                    );
                }
            } else if name != ROLE_SA_CONTROLLER {
                let legacy_id = Identity::new(s.legacy_user).with_group("system:authenticated");
                assert!(
                    Box::pin(allowed(&admin, &legacy_id, &first)).await,
                    "{boot}: {name}: legacy User still authorized (rollback)"
                );
            }
        }
        // The legacy pair is untouched, its User still bound.
        let legacy_binding = Box::pin(get_binding(&remote, LEGACY_ROLE_SA_CONTROLLER)).await;
        assert_eq!(
            legacy_binding.subjects,
            vec![user(LEGACY_USER_SA_CONTROLLER)],
            "{boot}"
        );
        assert_eq!(
            legacy_binding.role_ref,
            rbac_role_ref(LEGACY_ROLE_SA_CONTROLLER),
            "{boot}"
        );
        // The custom roleRef was recreated (new uid), never left pointing at `view`.
        let ns = Box::pin(get_binding(&remote, ROLE_NAMESPACE_CONTROLLER)).await;
        assert_ne!(ns.metadata.uid, ns_uid_before, "{boot}: recreated");
        // The opted-out narrowed role is exactly as the operator left it.
        let gc = Box::pin(get_role(&remote, ROLE_GARBAGE_COLLECTOR)).await;
        assert_eq!(gc.rules, Some(vec![extra_rule()]), "{boot}: opted-out role");
        assert_eq!(
            gc.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(AUTOUPDATE_ANNOTATION))
                .map(String::as_str),
            Some("false"),
            "{boot}"
        );
        h.shutdown().await.unwrap();
    }
}

/// F-041 (Astra rc1 #1, policy 21), on the shipped `rustkube-server-single`
/// binary (`RUSTKUBE_SERVER_SINGLE_BIN` overrides it for a release build). A
/// V13 store whose `system:controller:namespace-controller` binding an
/// operator re-pointed at `view` and gave an extra subject is migrated by the
/// binary. The binding is recreated as exactly the stock binding (new uid,
/// stock `roleRef`, stock subjects only). Real requests through the shipped
/// listener show neither displaced subject gained the controller's
/// `delete */*`, while the controller's ServiceAccount identity has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roleref_change_on_the_server_binary_never_grants_the_displaced_subjects() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || std::path::PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        std::path::PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::apiserver());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());
    let probe = |name: &str| {
        CmObj(ConfigMap {
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..ConfigMap::default()
        })
    };

    let h = SingleNodeServer::start(durable(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    Box::pin(remove::<CrbObj>(&remote, ROLE_NAMESPACE_CONTROLLER)).await;
    let mut custom = namespace_controller_cluster_role_binding();
    custom.role_ref = rbac_role_ref("view");
    custom.subjects = vec![user(LEGACY_USER_NAMESPACE_CONTROLLER), user("f041-ops")];
    Box::pin(put(&remote, ROLE_NAMESPACE_CONTROLLER, CrbObj(custom))).await;
    for name in ["f041-a", "f041-b", "f041-c"] {
        remote
            .create_typed(&admin, &probe(name), &CreateOptions::default())
            .await
            .unwrap();
    }
    let uid_before = Box::pin(get_binding(&remote, ROLE_NAMESPACE_CONTROLLER))
        .await
        .metadata
        .uid;
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V13_STORAGE_VERSION_MIGRATOR.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let srv = super::store_recovery::SpawnedSingleNode::start(&bin, dir.path(), "f041-node").await;
    let remote = RemoteClient::from_kubeconfig_file(dir.path().join("admin.kubeconfig")).unwrap();
    let stock = namespace_controller_cluster_role_binding();
    let got = Box::pin(get_binding(&remote, ROLE_NAMESPACE_CONTROLLER)).await;
    assert_ne!(got.metadata.uid, uid_before, "recreated");
    assert_eq!(got.role_ref, stock.role_ref);
    assert_eq!(got.subjects, stock.subjects, "exactly the stock subjects");

    let as_id = |id: Identity| RequestContext::new(Identity::default()).with_impersonate(id);
    for (displaced, cm) in [
        ("f041-ops", "f041-a"),
        (LEGACY_USER_NAMESPACE_CONTROLLER, "f041-b"),
    ] {
        let id = Identity::new(displaced).with_group("system:authenticated");
        let err = remote
            .delete_typed::<CmObj>(&as_id(id), default_ns(), cm, &DeleteOptions::default())
            .await
            .expect_err("a displaced subject must not hold the controller's delete");
        assert!(err.is_forbidden(), "{displaced}: {err}");
        remote
            .get_typed::<CmObj>(&admin, default_ns(), cm, &GetOptions::default())
            .await
            .unwrap_or_else(|e| panic!("{cm} must survive the denied delete: {e}"));
    }
    remote
        .delete_typed::<CmObj>(
            &as_id(namespace_controller_identity()),
            default_ns(),
            "f041-c",
            &DeleteOptions::default(),
        )
        .await
        .expect("the namespace controller's ServiceAccount identity is authorized");
    srv.stop_gracefully().await;
}
