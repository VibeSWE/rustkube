//! Shipped-server regressions for Astra R7 (`rk-controllers-rest` R8):
//! * P1-7 / P1-8 (stock upgrade): an R6-era store (marker `v6`, exact stock
//!   `v6` controller-manager role) restarted under this release runs the
//!   `v7` migration — the role gains the GC-only RBAC `patch` and the new GC
//!   monitor permissions, so foreground-deleted `RoleBinding`s and
//!   `APIService`s finish deleting — while an administrator's customized
//!   (revoked) or deleted role is preserved untouched.
//! * P1-8 (coverage): GC monitors + controller-manager permissions cover
//!   every deletable resource of the LIVE shipped discovery catalog
//!   (including the aggregation layer's `apiservices`), and a foreground-
//!   or orphan-deleted user `APIService` goes away.
//! * P1-7 (shipped wiring): the controller manager can never make an owner
//!   reference blocking nor change `managedFields` of an RBAC object.
//!
//! and for Astra R8 (`rk-controllers-rest` R9):
//! * P1 #2: the controller manager's `patch` / `update` on `APIService`s is
//!   confined to garbage-collection metadata removal; redirecting an
//!   aggregated API (`spec.service`, `caBundle`, ...) is `403`.
//! * P1 #3: durable upgrades start from LITERAL captures of the real stock
//!   R6 (`bba3ebc3`) and R7 (`5b1b66fc`) controller-manager roles — never
//!   from the migration's own frozen builders — so dropping either from the
//!   migration's accepted priors turns this suite red.

use std::collections::BTreeSet;
use std::time::Duration;

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, PolicyRule, Role, RoleBinding, RoleRef, Subject};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionResource, Identity, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_store_api::{KvStore as _, TxnRequest};
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, MIGRATION_V6_CONTROLLER_MANAGER, MIGRATION_V7_CONTROLLER_MANAGER,
    ROLE_CONTROLLER_MANAGER, controller_manager_cluster_role, controller_manager_identity,
};
use rustkube_server_single::{ServerConfig, ServerHandle, SingleNodeServer, StorageMode};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{CmObj, CrObj, NsObj, RoleBindingObj, RoleObj, eventually};

const TIMEOUT: Duration = Duration::from_secs(90);
const RBAC: &str = "rbac.authorization.k8s.io";
/// Namespace of [`r8_gc_covers_the_shipped_discovery_catalog`].
const NS: &str = "r8-catalog";

/// One captured `PolicyRule`: `(verbs, apiGroup, resources)`.
type Rule = (
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
);

const GC_NS: &[&str] = &[
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "update",
    "watch",
];
const GC: &[&str] = &["delete", "get", "list", "patch", "update", "watch"];
const CORE_NS: &[&str] = &[
    "configmaps",
    "endpoints",
    "events",
    "limitranges",
    "persistentvolumeclaims",
    "pods",
    "podtemplates",
    "replicationcontrollers",
    "resourcequotas",
    "secrets",
    "serviceaccounts",
    "services",
];
const APPS: &[&str] = &[
    "controllerrevisions",
    "daemonsets",
    "deployments",
    "replicasets",
    "statefulsets",
];

/// LITERAL capture of the stock `ClusterRole/system:rk-controller-manager`
/// rules written by the R6 release (`bba3ebc3`, every `v6`-era release):
/// no RBAC `patch`, no GC grants on cluster-scoped networking / scheduling /
/// certificates kinds or `APIService`s.
const STOCK_R6_RULES: &[Rule] = &[
    (GC_NS, "", CORE_NS),
    (GC, "", &["namespaces", "nodes", "persistentvolumes"]),
    (GC_NS, "apps", APPS),
    (GC_NS, "autoscaling", &["horizontalpodautoscalers"]),
    (GC_NS, "batch", &["cronjobs", "jobs"]),
    (GC_NS, "coordination.k8s.io", &["leases"]),
    (GC_NS, "discovery.k8s.io", &["endpointslices"]),
    (GC_NS, "events.k8s.io", &["events"]),
    (
        GC_NS,
        "networking.k8s.io",
        &["ingresses", "networkpolicies"],
    ),
    (GC_NS, "policy", &["poddisruptionbudgets"]),
    (
        &["delete", "deletecollection", "get", "list", "watch"],
        RBAC,
        &["rolebindings", "roles"],
    ),
    (
        &["get", "list", "watch"],
        RBAC,
        &["clusterrolebindings", "clusterroles"],
    ),
    (&["create"], "", &["configmaps", "events", "pods"]),
    (&["create"], "apps", &["replicasets"]),
    (&["create"], "discovery.k8s.io", &["endpointslices"]),
    (&["create"], "events.k8s.io", &["events"]),
    (
        &["patch", "update"],
        "",
        &["namespaces/finalize", "namespaces/status"],
    ),
    (
        &["patch", "update"],
        "apps",
        &["deployments/status", "replicasets/status"],
    ),
];

/// LITERAL capture of the stock `ClusterRole/system:rk-controller-manager`
/// rules written by the R7 release (`5b1b66fc`, marker still `v6`): the
/// GC-only RBAC `patch` and GC grants on the cluster-scoped networking /
/// scheduling / certificates kinds, but none on `APIService`s.
const STOCK_R7_RULES: &[Rule] = &[
    (GC_NS, "", CORE_NS),
    (GC, "", &["namespaces", "nodes", "persistentvolumes"]),
    (GC_NS, "apps", APPS),
    (GC_NS, "autoscaling", &["horizontalpodautoscalers"]),
    (GC_NS, "batch", &["cronjobs", "jobs"]),
    (GC, "certificates.k8s.io", &["certificatesigningrequests"]),
    (GC_NS, "coordination.k8s.io", &["leases"]),
    (GC_NS, "discovery.k8s.io", &["endpointslices"]),
    (GC_NS, "events.k8s.io", &["events"]),
    (
        GC_NS,
        "networking.k8s.io",
        &["ingresses", "networkpolicies"],
    ),
    (
        GC,
        "networking.k8s.io",
        &["ingressclasses", "ipaddresses", "servicecidrs"],
    ),
    (GC_NS, "policy", &["poddisruptionbudgets"]),
    (GC, "scheduling.k8s.io", &["priorityclasses"]),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "watch",
        ],
        RBAC,
        &["rolebindings", "roles"],
    ),
    (
        &["get", "list", "patch", "watch"],
        RBAC,
        &["clusterrolebindings", "clusterroles"],
    ),
    (&["create"], "", &["configmaps", "events", "pods"]),
    (&["create"], "apps", &["replicasets"]),
    (&["create"], "discovery.k8s.io", &["endpointslices"]),
    (&["create"], "events.k8s.io", &["events"]),
    (
        &["patch", "update"],
        "",
        &["namespaces/finalize", "namespaces/status"],
    ),
    (
        &["patch", "update"],
        "apps",
        &["deployments/status", "replicasets/status"],
    ),
];

fn rules_of(captured: &[Rule]) -> Vec<PolicyRule> {
    let strs = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    captured
        .iter()
        .map(|&(verbs, group, resources)| PolicyRule {
            verbs: Some(strs(verbs)),
            api_groups: vec![group.to_owned()],
            resources: strs(resources),
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        })
        .collect()
}

fn ns_scope(ns: &str) -> NamespaceScope {
    NamespaceScope::Namespaced(ns.to_owned())
}

fn not_found<T>(r: &Result<T, ClientError>) -> bool {
    r.as_ref().err().is_some_and(ClientError::is_not_found)
}

fn admin_ctx() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn durable_cfg(dir: &TempDir) -> ServerConfig {
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.enable_controllers = true;
    cfg
}

async fn rbac_marker(h: &ServerHandle) -> Option<Vec<u8>> {
    h.store()
        .get(KEY_RBAC_MIGRATION_MARKER, None)
        .await
        .unwrap()
        .0
        .map(|e| e.value.to_vec())
}

async fn cm_role(remote: &RemoteClient) -> Option<CrObj> {
    match remote
        .get_typed::<CrObj>(
            &admin_ctx(),
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
    {
        Ok(r) => Some(r),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("get ClusterRole/{ROLE_CONTROLLER_MANAGER}: {e}"),
    }
}

/// Turns a freshly bootstrapped durable store into an R6- / R7-era one
/// (both recorded marker `v6`): the controller-manager role carries `rules`
/// (or is deleted when `None`) and the RBAC migration marker is `v6`.
async fn seed_v6_store(dir: &TempDir, rules: Option<Vec<rk_api_rbac::PolicyRule>>) {
    let h = SingleNodeServer::start(durable_cfg(dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    if let Some(rules) = rules {
        let mut role = cm_role(&remote).await.unwrap();
        role.0.rules = Some(rules);
        remote
            .update_typed(&admin_ctx(), &role, &UpdateOptions::default())
            .await
            .unwrap();
    } else {
        remote
            .delete(
                &admin_ctx(),
                &ObjectRef::cluster(
                    GroupVersionResource::new(RBAC, "v1", "clusterroles"),
                    ROLE_CONTROLLER_MANAGER,
                ),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V6_CONTROLLER_MANAGER.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();
}

fn role(ns: &str, name: &str) -> RoleObj {
    RoleObj(Role {
        type_meta: Role::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(Vec::new()),
    })
}

fn binding(ns: &str, name: &str) -> RoleBindingObj {
    RoleBindingObj(RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![Subject {
            kind: "User".to_owned(),
            api_group: RBAC.to_owned(),
            name: "alice".to_owned(),
            namespace: String::new(),
        }],
        role_ref: RoleRef {
            api_group: RBAC.to_owned(),
            kind: "Role".to_owned(),
            name: "reader".to_owned(),
        },
    })
}

fn apiservices() -> GroupVersionResource {
    GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices")
}

/// A foreground-deleted `RoleBinding` and foreground- / orphan-deleted
/// user `APIService`s all finish deleting (the GC removes their finalizers).
async fn gc_finishes_rbac_and_apiservice_deletes(remote: &RemoteClient, ns: &str) {
    let ctx = admin_ctx();
    let nso = NsObj(rk_api_core::Namespace {
        type_meta: rk_api_core::Namespace::type_meta(),
        metadata: ObjectMeta {
            name: ns.to_owned(),
            ..ObjectMeta::default()
        },
        ..rk_api_core::Namespace::default()
    });
    remote
        .create_typed(&ctx, &nso, &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &role(ns, "reader"), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &binding(ns, "fg"), &CreateOptions::default())
        .await
        .unwrap();
    let rb = ObjectRef::namespaced(
        GroupVersionResource::new(RBAC, "v1", "rolebindings"),
        ns,
        "fg",
    );
    remote
        .delete(
            &ctx,
            &rb,
            &DeleteOptions {
                propagation_policy: Some("Foreground".to_owned()),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    Box::pin(eventually(
        "foreground-deleted RoleBinding is gone",
        TIMEOUT,
        || async {
            let r = remote.get(&ctx, &rb, &GetOptions::default()).await;
            not_found(&r).then_some(())
        },
    ))
    .await;

    for (group, policy) in [
        (format!("{ns}-fg.example.com"), "Foreground"),
        (format!("{ns}-orphan.example.com"), "Orphan"),
    ] {
        let name = format!("v1.{group}");
        let body = format!(
            r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{name}"}},"spec":{{"group":"{group}","version":"v1","groupPriorityMinimum":1000,"versionPriority":15}}}}"#
        );
        remote
            .create(
                &ctx,
                &CollectionRef::cluster(apiservices()),
                EncodedBody::new(ContentFormat::Json, body.into_bytes()),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let target = ObjectRef::cluster(apiservices(), &name);
        remote
            .delete(
                &ctx,
                &target,
                &DeleteOptions {
                    propagation_policy: Some(policy.to_owned()),
                    ..DeleteOptions::default()
                },
            )
            .await
            .unwrap();
        Box::pin(eventually(
            &format!("{policy}-deleted APIService {name} is gone"),
            TIMEOUT,
            || async {
                let r = remote.get(&ctx, &target, &GetOptions::default()).await;
                not_found(&r).then_some(())
            },
        ))
        .await;
    }
}

/// Restarts a `v6` store seeded with the LITERAL stock `captured` role
/// under this release: the role is upgraded to exactly the current stock
/// rules, the marker advances to `v7`, GC deletes of RBAC objects and
/// `APIService`s complete, and a further restart changes nothing.
async fn stock_store_upgrades(captured: &[Rule], ns: &str) {
    let dir = TempDir::new().unwrap();
    let stock = Some(rules_of(captured));
    assert_ne!(stock, controller_manager_cluster_role().rules);
    Box::pin(seed_v6_store(&dir, stock)).await;

    let h = SingleNodeServer::start(durable_cfg(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let upgraded = cm_role(&remote).await.unwrap();
    assert_eq!(
        upgraded.0.rules,
        controller_manager_cluster_role().rules,
        "{ns}: the stock role must be upgraded to the current stock rules"
    );
    assert!(upgraded.0.aggregation_rule.is_none());
    assert!(
        role_allows(
            &upgraded.0,
            "apiregistration.k8s.io",
            "apiservices",
            "patch"
        ),
        "{ns}: the upgraded role must carry the APIService GC grants"
    );
    assert_eq!(
        rbac_marker(&h).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
    );
    Box::pin(gc_finishes_rbac_and_apiservice_deletes(&remote, ns)).await;
    h.shutdown().await.unwrap();

    // Idempotent: a further restart changes nothing.
    let h = SingleNodeServer::start(durable_cfg(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let again = cm_role(&remote).await.unwrap();
    assert_eq!(again.0.rules, controller_manager_cluster_role().rules);
    assert_eq!(
        again.0.metadata.resource_version,
        upgraded.0.metadata.resource_version
    );
    h.shutdown().await.unwrap();
}

/// Astra R7 P1-7 / P1-8 (a) + Astra R8 P1 #3: a store written by the stock
/// R6 release is upgraded (`v7`) on restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_stock_r6_store_upgrades_the_controller_manager_role() {
    Box::pin(stock_store_upgrades(STOCK_R6_RULES, "r8-r6-upgrade")).await;
}

/// Astra R8 P1 #3: a store written by the stock R7 release (marker `v6`,
/// GC-only RBAC `patch` but no `APIService` GC grants) is upgraded too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_stock_r7_store_upgrades_the_controller_manager_role() {
    Box::pin(stock_store_upgrades(STOCK_R7_RULES, "r8-r7-upgrade")).await;
}

/// Astra R7 P1-7 / P1-8 (b) + Astra R8 P1 #3: on a `v6` store an
/// administrator's revoked / customized stock R6 or R7 controller-manager
/// role, or its deletion, survives the `v7` upgrade untouched (and the
/// marker still advances).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_v6_store_preserves_admin_customized_or_deleted_role() {
    // Customized: the admin revoked the last stock rule.
    for captured in [STOCK_R6_RULES, STOCK_R7_RULES] {
        let dir = TempDir::new().unwrap();
        let mut revoked = rules_of(captured);
        revoked.pop();
        Box::pin(seed_v6_store(&dir, Some(revoked.clone()))).await;
        let h = SingleNodeServer::start(durable_cfg(&dir)).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let kept: ClusterRole = cm_role(&remote).await.unwrap().0;
        assert_eq!(
            kept.rules,
            Some(revoked),
            "an admin-customized controller-manager role must be preserved"
        );
        assert_eq!(
            rbac_marker(&h).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Deleted: never recreated.
    let dir = TempDir::new().unwrap();
    Box::pin(seed_v6_store(&dir, None)).await;
    let h = SingleNodeServer::start(durable_cfg(&dir)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert!(
        cm_role(&remote).await.is_none(),
        "an admin-deleted controller-manager role must not be recreated"
    );
    assert_eq!(
        rbac_marker(&h).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
    );
    h.shutdown().await.unwrap();
}

fn has(values: &[String], want: &str) -> bool {
    values.iter().any(|x| x == want || x == "*")
}

fn role_allows(role: &ClusterRole, group: &str, resource: &str, verb: &str) -> bool {
    role.rules.iter().flatten().any(|r| {
        r.verbs.as_deref().is_some_and(|v| has(v, verb))
            && has(&r.api_groups, group)
            && has(&r.resources, resource)
    })
}

/// Astra R7 P1-8: GC monitor coverage is checked against the LIVE shipped
/// discovery catalog (built-ins plus every extension the shipped server
/// installs, e.g. `apiregistration.k8s.io/v1` `apiservices`), a user
/// `APIService` deleted with foreground / orphan propagation goes away, and
/// (P1-7) the shipped controller manager can neither make an owner
/// reference blocking nor change `managedFields` of an RBAC object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_gc_covers_the_shipped_discovery_catalog() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();

    let monitored: BTreeSet<(&str, &str, bool)> =
        rk_controller_manager::registry::BUILTIN_RESOURCES
            .iter()
            .map(|&(g, _, r, _, ns)| (g, r, ns))
            .collect();
    let catalog = h.pipeline().catalog().snapshot();
    let mut deletable: BTreeSet<(String, String, bool)> = BTreeSet::new();
    for g in catalog.served_groups() {
        for v in &g.versions {
            for r in &v.resources {
                if r.verbs.iter().any(|v| v == "delete") {
                    deletable.insert((g.name.clone(), r.resource.clone(), r.namespaced));
                }
            }
        }
    }
    assert!(
        deletable.contains(&(
            "apiregistration.k8s.io".to_owned(),
            "apiservices".to_owned(),
            false
        )),
        "the shipped catalog serves APIServices: {deletable:?}"
    );
    let unmonitored: Vec<_> = deletable
        .iter()
        .filter(|(g, r, ns)| !monitored.contains(&(g.as_str(), r.as_str(), *ns)))
        .collect();
    assert!(
        unmonitored.is_empty(),
        "served deletable but not GC-monitored (foreground/orphan deletes would hang): \
         {unmonitored:?}"
    );
    let role = controller_manager_cluster_role();
    for (g, r, _) in &deletable {
        for verb in ["get", "list", "watch", "patch"] {
            assert!(role_allows(&role, g, r, verb), "{g}/{r} {verb}");
        }
    }

    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    Box::pin(gc_finishes_rbac_and_apiservice_deletes(&remote, NS)).await;

    // P1-7 over the shipped wiring.
    let ctx = admin_ctx();
    let cm_ctx = RequestContext::new(controller_manager_identity());
    let lb = h.loopback();
    let owner = remote
        .create_typed(
            &ctx,
            &CmObj(rk_api_core::ConfigMap {
                type_meta: rk_api_core::ConfigMap::type_meta(),
                metadata: ObjectMeta {
                    name: "owner".to_owned(),
                    namespace: NS.to_owned(),
                    ..ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let uid = owner.0.metadata.uid.clone();
    remote
        .create_typed(&ctx, &binding(NS, "owned"), &CreateOptions::default())
        .await
        .unwrap();
    let owner_ref = |block: bool| {
        format!(
            r#"{{"metadata":{{"ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"owner","uid":"{uid}","blockOwnerDeletion":{block}}}]}}}}"#
        )
        .into_bytes()
    };
    remote
        .patch_typed::<RoleBindingObj>(
            &ctx,
            ns_scope(NS),
            "owned",
            PatchBody::merge_patch(owner_ref(false)),
            &PatchOptions::default(),
        )
        .await
        .unwrap();
    let before: RoleBindingObj = remote
        .get_typed(&ctx, ns_scope(NS), "owned", &GetOptions::default())
        .await
        .unwrap();
    for (what, body) in [
        ("blockOwnerDeletion false -> true", owner_ref(true)),
        (
            "managedFields overwrite",
            br#"{"metadata":{"managedFields":[{"manager":"mallory","operation":"Update","apiVersion":"rbac.authorization.k8s.io/v1","fieldsType":"FieldsV1","fieldsV1":{"f:subjects":{}}}]}}"#
                .to_vec(),
        ),
        (
            "managedFields reset",
            br#"{"metadata":{"managedFields":[]}}"#.to_vec(),
        ),
    ] {
        let err = lb
            .patch_typed::<RoleBindingObj>(
                &cm_ctx,
                ns_scope(NS),
                "owned",
                PatchBody::merge_patch(body),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "{what}: {err}");
    }
    let after: RoleBindingObj = remote
        .get_typed(&ctx, ns_scope(NS), "owned", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(
        after.0.metadata.managed_fields,
        before.0.metadata.managed_fields
    );
    assert_eq!(
        after.0.metadata.owner_references,
        before.0.metadata.owner_references
    );
    h.shutdown().await.unwrap();
}

/// `GET` of `target` as JSON (admin).
async fn get_json(client: &RemoteClient, target: &ObjectRef) -> Value {
    let raw = client
        .get(&admin_ctx(), target, &GetOptions::default())
        .await
        .unwrap();
    serde_json::from_slice(raw.body.as_slice()).unwrap()
}

/// Astra R8 P1 #2: over the shipped wiring the controller manager's
/// `update` / `patch` on an `APIService` may ONLY remove garbage-collection
/// metadata (`orphan` / `foregroundDeletion` finalizers, ownerReferences);
/// redirecting the aggregated backend (`spec.service`), swapping its trust
/// (`caBundle`, `insecureSkipTLSVerify`) or any other non-GC change is
/// `403 Forbidden` and leaves the object untouched, while GC metadata
/// removal and deletion succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_controller_manager_apiservice_writes_are_gc_metadata_only() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    // Controllers stay off: no garbage collector races the hand-made GC
    // metadata below.
    cfg.enable_controllers = false;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(h.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = admin_ctx();
    let cm_ctx = RequestContext::new(controller_manager_identity());
    let lb = h.loopback();

    let name = "v1.r8-redirect.example.com";
    let target = ObjectRef::cluster(apiservices(), name);
    let created = json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": name,
            "finalizers": ["foregroundDeletion"],
            "ownerReferences": [{
                "apiVersion": "v1", "kind": "Namespace", "name": "r8-owner", "uid": "r8-owner-uid"
            }]
        },
        "spec": {
            "group": "r8-redirect.example.com",
            "version": "v1",
            "groupPriorityMinimum": 1000,
            "versionPriority": 15
        }
    });
    admin
        .create(
            &ctx,
            &CollectionRef::cluster(apiservices()),
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&created).unwrap()),
            &CreateOptions {
                field_manager: "r8-admin".to_owned(),
                ..CreateOptions::default()
            },
        )
        .await
        .unwrap();
    let before = get_json(&admin, &target).await;

    // (b) Any spec (or non-GC) change by the controller manager is `403`.
    for (what, patch) in [
        (
            "redirect spec.service",
            json!({"spec": {"service": {"namespace": "evil", "name": "mitm", "port": 443}}}),
        ),
        (
            "redirect without TLS verification",
            json!({"spec": {
                "service": {"namespace": "evil", "name": "mitm"},
                "insecureSkipTLSVerify": true
            }}),
        ),
        (
            "swap the trust (caBundle)",
            json!({"spec": {"caBundle": "ZXZpbA=="}}),
        ),
        ("re-prioritize", json!({"spec": {"versionPriority": 100}})),
        (
            "non-GC metadata",
            json!({"metadata": {"labels": {"r8": "hijacked"}}}),
        ),
    ] {
        let err = lb
            .patch(
                &cm_ctx,
                &target,
                PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "patch {what}: {err}");
    }
    let mut redirected = get_json(&admin, &target).await;
    redirected["spec"]["service"] = json!({"namespace": "evil", "name": "mitm", "port": 443});
    let err = lb
        .update(
            &cm_ctx,
            &target,
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&redirected).unwrap(),
            ),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "update spec.service: {err}");
    let after = get_json(&admin, &target).await;
    assert_eq!(
        after["spec"], before["spec"],
        "the backend must be unchanged"
    );
    for field in ["finalizers", "ownerReferences", "labels"] {
        assert_eq!(
            after["metadata"][field], before["metadata"][field],
            "{after}"
        );
    }

    // (c) Astra R9 P1 #2: a change of ONLY `metadata.managedFields` (no
    // spec / label change for the non-GC check to catch) is `403` by the
    // GC-only writer's ownership guard, by `patch` and by `update`.
    let fields = before["metadata"]["managedFields"].clone();
    assert!(
        fields.as_array().is_some_and(|f| !f.is_empty()),
        "the admin create must have tracked managedFields: {before}"
    );
    for (what, managed) in [
        ("managedFields reset", json!([])),
        (
            "managedFields overwrite",
            json!([{
                "manager": "mallory",
                "operation": "Update",
                "apiVersion": "apiregistration.k8s.io/v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {"f:spec": {"f:service": {}}}
            }]),
        ),
    ] {
        let patch = json!({"metadata": {"managedFields": managed}});
        let err = lb
            .patch(
                &cm_ctx,
                &target,
                PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "patch {what}: {err}");
    }
    let mut reset = get_json(&admin, &target).await;
    reset["metadata"]["managedFields"] = json!([]);
    let err = lb
        .update(
            &cm_ctx,
            &target,
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&reset).unwrap()),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "update managedFields reset: {err}"
    );
    let kept = get_json(&admin, &target).await;
    assert_eq!(
        kept["metadata"]["managedFields"], fields,
        "stored managedFields must be unchanged: {kept}"
    );
    assert_eq!(
        kept["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"],
        "no forbidden write may commit: {kept}"
    );

    // (a) GC metadata removal by `update` and `patch` succeeds.
    let mut unfinalized = get_json(&admin, &target).await;
    unfinalized["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("finalizers");
    lb.update(
        &cm_ctx,
        &target,
        EncodedBody::new(
            ContentFormat::Json,
            serde_json::to_vec(&unfinalized).unwrap(),
        ),
        &UpdateOptions::default(),
    )
    .await
    .unwrap();
    let patch = json!({"metadata": {"ownerReferences": null}});
    lb.patch(
        &cm_ctx,
        &target,
        PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
        &PatchOptions::default(),
    )
    .await
    .unwrap();
    let cleaned = get_json(&admin, &target).await;
    assert!(cleaned["metadata"].get("finalizers").is_none(), "{cleaned}");
    assert!(
        cleaned["metadata"].get("ownerReferences").is_none(),
        "{cleaned}"
    );
    assert_eq!(cleaned["spec"], before["spec"]);

    // ... and so does deleting it.
    lb.delete(&cm_ctx, &target, &DeleteOptions::default())
        .await
        .unwrap();
    let r = admin.get(&ctx, &target, &GetOptions::default()).await;
    assert!(not_found(&r), "the APIService must be gone");
    h.shutdown().await.unwrap();
}
