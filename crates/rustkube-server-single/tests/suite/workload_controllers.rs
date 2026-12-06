//! Audit round 2 CD2 / EK7: the shipped server runs the upstream default
//! DaemonSet, StatefulSet, Disruption and NodeLifecycle controllers
//! (`cmd/kube-controller-manager/app/apps.go:35,67`, `policy.go:30`,
//! `core.go:164` at v1.37.3) with exactly the RBAC they need, and the
//! `system:rk-controller-manager` role of an older store is upgraded once.
//!
//! Every request here goes over real mTLS HTTPS with the admin kubeconfig.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_api_rbac::PolicyRule;
use rk_apiserver::{ApiPipeline, LoopbackClient};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, Identity, ListOptions, NamespaceScope, ObjectRef, RequestContext,
    RkClient, UpdateOptions, WatchOptions, WatchStream as _,
};
use rk_client_remote::RemoteClient;
use rk_controller_manager::{ControllerManager, ControllerManagerConfig, ControllerName};
use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, TxnRequest};
use rk_wal::{Geometry, MemStore};
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER, MIGRATION_V5_WORKLOAD_CONTROLLERS,
    MIGRATION_V6_ISOLATED_WORKLOAD_CONTROLLERS, ROLE_CONTROLLER_MANAGER, ROLE_DAEMONSET_CONTROLLER,
    ROLE_DISRUPTION_CONTROLLER, ROLE_NODELIFECYCLE_CONTROLLER, ROLE_STATEFULSET_CONTROLLER,
    USER_DAEMONSET_CONTROLLER, USER_DISRUPTION_CONTROLLER, USER_NODELIFECYCLE_CONTROLLER,
    USER_STATEFULSET_CONTROLLER, cas_rbac_migration_marker, controller_manager_cluster_role,
    controller_manager_cluster_role_r1, controller_manager_cluster_role_v4,
    controller_manager_cluster_role_v5_broad, read_rbac_migration_marker_with_rev,
    workload_controller_cluster_role_bindings, workload_controller_cluster_roles,
};
use rustkube_server_single::config::AgentJoin;
use rustkube_server_single::server::discovery_backed_registry;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use serde_json::Value;
use tempfile::TempDir;

use super::{CrObj, raw_https_get, raw_https_http1_write};

const WAIT: Duration = Duration::from_secs(30);

struct Api {
    addr: SocketAddr,
    ca: String,
    cert: String,
    key: String,
}

impl Api {
    fn new(addr: SocketAddr, kubeconfig: &std::path::Path) -> Self {
        let yaml = std::fs::read_to_string(kubeconfig).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&yaml).unwrap();
        Self {
            addr,
            ca: kc.ca_cert_pem.clone(),
            cert: kc.client_cert_pem.clone(),
            key: kc.client_key_pem.to_string(),
        }
    }

    fn creds(&self) -> Option<(&str, &str)> {
        Some((self.cert.as_str(), self.key.as_str()))
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let (st, body) = raw_https_get(self.addr, path, &self.ca, self.creds()).await;
        (st, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn write(&self, method: &str, path: &str, ct: &str, body: &str) -> Value {
        let (st, out) =
            raw_https_http1_write(self.addr, method, path, ct, &self.ca, self.creds(), body).await;
        assert!((200..300).contains(&st), "{method} {path}: {st} {out}");
        serde_json::from_str(&out).unwrap()
    }

    async fn create(&self, path: &str, body: &Value) -> Value {
        self.write("POST", path, "application/json", &body.to_string())
            .await
    }

    async fn merge_patch(&self, path: &str, body: &Value) -> Value {
        self.write(
            "PATCH",
            path,
            "application/merge-patch+json",
            &body.to_string(),
        )
        .await
    }

    /// Polls `path` until `check` returns `Some`.
    async fn until<T>(&self, what: &str, path: &str, check: impl Fn(&Value) -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            let (st, v) = self.get(path).await;
            if st == 200 {
                if let Some(t) = check(&v) {
                    return t;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out: {what}; last {st} {v}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn pod_template(app: &str) -> Value {
    serde_json::json!({
        "metadata": {"labels": {"app": app}},
        "spec": {
            "automountServiceAccountToken": false,
            "terminationGracePeriodSeconds": 0,
            "containers": [{"name": "c", "image": "busybox:1.36"}],
        },
    })
}

fn items(v: &Value) -> Vec<Value> {
    v["items"].as_array().cloned().unwrap_or_default()
}

fn taint_keys(node: &Value, effect: &str) -> Vec<String> {
    node["spec"]["taints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| t["effect"] == effect)
        .filter_map(|t| t["key"].as_str().map(str::to_owned))
        .collect()
}

/// CD2 + EK7 through the shipped server: a StatefulSet scales up with
/// ordinal pods, a DaemonSet puts one pod on the node, a PDB gets
/// `currentHealthy` / `disruptionsAllowed`, `cordon` adds the
/// `node.kubernetes.io/unschedulable:NoSchedule` taint and `uncordon`
/// removes it (upstream `doNoScheduleTaintingPass`,
/// `node_lifecycle_controller.go:539-576`). NodeLifecycle owns the
/// condition taints alone: the server's own node reconciler no longer
/// re-adds `not-ready` to an extra (abandoned) Node, so the two never
/// fight over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_cd2_ek7_workload_and_node_lifecycle_controllers_run_in_shipped_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let node = cfg.node_name.clone();
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    api.create(
        "/api/v1/namespaces",
        &serde_json::json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "wl"}}),
    )
    .await;

    // StatefulSet: ordinal pods web-0, web-1 (OrderedReady), revisions.
    api.create(
        "/apis/apps/v1/namespaces/wl/statefulsets",
        &serde_json::json!({
            "apiVersion": "apps/v1", "kind": "StatefulSet",
            "metadata": {"name": "web"},
            "spec": {
                "replicas": 2, "serviceName": "web",
                "selector": {"matchLabels": {"app": "web"}},
                "template": pod_template("web"),
            },
        }),
    )
    .await;
    for ordinal in ["web-0", "web-1"] {
        api.until(
            &format!("{ordinal} Running"),
            &format!("/api/v1/namespaces/wl/pods/{ordinal}"),
            |p| {
                (p["status"]["phase"] == "Running"
                    && p["metadata"]["ownerReferences"][0]["kind"] == "StatefulSet"
                    && p["metadata"]["labels"]["statefulset.kubernetes.io/pod-name"] == ordinal)
                    .then_some(())
            },
        )
        .await;
    }
    let sts = api
        .until(
            "StatefulSet status",
            "/apis/apps/v1/namespaces/wl/statefulsets/web",
            |s| {
                (s["status"]["replicas"] == 2
                    && s["status"]["readyReplicas"] == 2
                    && s["status"]["currentRevision"]
                        .as_str()
                        .is_some_and(|r| !r.is_empty()))
                .then(|| s.clone())
            },
        )
        .await;
    assert_eq!(
        sts["status"]["currentRevision"], sts["status"]["updateRevision"],
        "{sts}"
    );

    // DaemonSet: exactly one pod, on the node.
    api.create(
        "/apis/apps/v1/namespaces/wl/daemonsets",
        &serde_json::json!({
            "apiVersion": "apps/v1", "kind": "DaemonSet",
            "metadata": {"name": "ds"},
            "spec": {
                "selector": {"matchLabels": {"app": "ds"}},
                "template": pod_template("ds"),
            },
        }),
    )
    .await;
    api.until(
        "DaemonSet status",
        "/apis/apps/v1/namespaces/wl/daemonsets/ds",
        |d| {
            (d["status"]["desiredNumberScheduled"] == 1
                && d["status"]["currentNumberScheduled"] == 1
                && d["status"]["numberReady"] == 1)
                .then_some(())
        },
    )
    .await;
    let ds_pods = items(
        &api.get("/api/v1/namespaces/wl/pods?labelSelector=app%3Dds")
            .await
            .1,
    );
    assert_eq!(ds_pods.len(), 1, "{ds_pods:?}");
    assert_eq!(ds_pods[0]["spec"]["nodeName"], node.as_str());
    let revisions = items(
        &api.get("/apis/apps/v1/namespaces/wl/controllerrevisions")
            .await
            .1,
    );
    assert_eq!(revisions.len(), 2, "one revision per set: {revisions:?}");

    // PodDisruptionBudget over the StatefulSet's two pods.
    api.create(
        "/apis/policy/v1/namespaces/wl/poddisruptionbudgets",
        &serde_json::json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "web"},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
        }),
    )
    .await;
    api.until(
        "PDB status",
        "/apis/policy/v1/namespaces/wl/poddisruptionbudgets/web",
        |p| {
            let s = &p["status"];
            (s["currentHealthy"] == 2
                && s["desiredHealthy"] == 1
                && s["expectedPods"] == 2
                && s["disruptionsAllowed"] == 1
                && s["observedGeneration"] == p["metadata"]["generation"]
                && s["conditions"][0]["type"] == "DisruptionAllowed"
                && s["conditions"][0]["status"] == "True")
                .then_some(())
        },
    )
    .await;

    // kubectl cordon / uncordon (a merge patch of spec.unschedulable).
    let node_path = format!("/api/v1/nodes/{node}");
    api.merge_patch(
        &node_path,
        &serde_json::json!({"spec": {"unschedulable": true}}),
    )
    .await;
    api.until("cordon taint", &node_path, |n| {
        taint_keys(n, "NoSchedule")
            .iter()
            .any(|k| k == "node.kubernetes.io/unschedulable")
            .then_some(())
    })
    .await;
    api.merge_patch(
        &node_path,
        &serde_json::json!({"spec": {"unschedulable": false}}),
    )
    .await;
    let n = api
        .until("uncordon removes the taint", &node_path, |n| {
            taint_keys(n, "NoSchedule").is_empty().then(|| n.clone())
        })
        .await;
    assert!(taint_keys(&n, "NoExecute").is_empty(), "{n}");

    // An extra Node (no kubelet): the server cordons it as abandoned and
    // NodeLifecycle mirrors the cordon; nobody re-adds `not-ready` while
    // its `Ready` condition is absent, so its taints settle and stay put.
    api.create(
        "/api/v1/nodes",
        &serde_json::json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "ghost"}}),
    )
    .await;
    let settled = api
        .until("ghost node settles", "/api/v1/nodes/ghost", |n| {
            (n["spec"]["unschedulable"] == true
                && taint_keys(n, "NoSchedule") == ["node.kubernetes.io/unschedulable"])
            .then(|| n["metadata"]["resourceVersion"].clone())
        })
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, ghost) = api.get("/api/v1/nodes/ghost").await;
    assert_eq!(
        ghost["metadata"]["resourceVersion"], settled,
        "the node reconciler and NodeLifecycle must not fight: {ghost}"
    );

    // The single node itself was never tainted or evicted from.
    let (_, n) = api.get(&node_path).await;
    assert!(taint_keys(&n, "NoExecute").is_empty(), "{n}");
    for p in ["web-0", "web-1"] {
        let (st, pod) = api.get(&format!("/api/v1/namespaces/wl/pods/{p}")).await;
        assert_eq!(st, 200, "{p}");
        assert!(pod["metadata"]["deletionTimestamp"].is_null(), "{pod}");
    }
    h.shutdown().await.unwrap();
}

/// The `v5-workload-controllers` migration creates the four dedicated
/// per-controller `ClusterRole`s and `ClusterRoleBinding`s once on a v4 store,
/// leaves `system:rk-controller-manager` at v4 (preserving customised or R1
/// roles in a v4 store), and never recreates admin-deleted roles after the v5
/// marker is committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_cd2_v4_controller_manager_role_upgraded_once_custom_preserved() {
    let v4 = controller_manager_cluster_role_v4();
    let r1 = controller_manager_cluster_role_r1();
    let current = controller_manager_cluster_role();
    assert_eq!(v4.rules, current.rules);
    let mut custom = v4.rules.clone().unwrap();
    custom.push(PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["example.com".to_owned()],
        resources: vec!["widgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    });
    let admin = RequestContext::new(Identity::apiserver());
    for (prior, want, what) in [
        (v4.rules.clone(), v4.rules.clone(), "exact v4"),
        (Some(custom.clone()), Some(custom.clone()), "customised"),
        (r1.rules.clone(), r1.rules.clone(), "R1 in a v4 store"),
    ] {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let get_role = |remote: RemoteClient, name: String| async move {
            remote
                .get_typed::<CrObj>(
                    &RequestContext::new(Identity::apiserver()),
                    NamespaceScope::Cluster,
                    &name,
                    &GetOptions::default(),
                )
                .await
        };
        // Make the store look like a `381ebd1` (v4) cluster without the 4
        // dedicated workload controller roles.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = get_role(remote.clone(), ROLE_CONTROLLER_MANAGER.to_owned())
            .await
            .unwrap();
        assert_eq!(role.0.rules, current.rules, "fresh bootstrap");
        role.0.rules = prior;
        remote
            .update_typed(&admin, &role, &UpdateOptions::default())
            .await
            .unwrap();
        for wr in workload_controller_cluster_roles() {
            drop(
                remote
                    .delete_typed::<CrObj>(
                        &admin,
                        NamespaceScope::Cluster,
                        &wr.metadata.name,
                        &DeleteOptions::default(),
                    )
                    .await,
            );
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        for boot in ["upgrade", "restart"] {
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            assert_eq!(
                get_role(remote.clone(), ROLE_CONTROLLER_MANAGER.to_owned())
                    .await
                    .unwrap()
                    .0
                    .rules,
                want,
                "{what} after {boot}"
            );
            for wr in workload_controller_cluster_roles() {
                assert!(
                    get_role(remote.clone(), wr.metadata.name.clone())
                        .await
                        .is_ok(),
                    "v5 migration must create {} ({what} after {boot})",
                    wr.metadata.name
                );
            }
            let (m, _) = h
                .store()
                .get(KEY_RBAC_MIGRATION_MARKER, None)
                .await
                .unwrap();
            assert_eq!(
                m.map(|e| e.value.to_vec()),
                Some(MIGRATION_V6_ISOLATED_WORKLOAD_CONTROLLERS.to_vec()),
                "{what} after {boot}"
            );
            h.shutdown().await.unwrap();
        }
    }
}

/// W2-6 P0-4: upgrading from a store that ran intermediate commit `f3612bf0`
/// (carries `v5-workload-controllers`, the broad shared
/// `system:rk-controller-manager` role, and NONE of the four per-controller
/// roles/bindings) MUST narrow the broad shared role back to least-privilege,
/// create all four isolated roles and bindings, commit the v6 marker via CAS,
/// and allow DaemonSet reconciliation without 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_4_upgrade_from_f3612bf0_v5_broad_store_isolates_workload_rbac() {
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = true;
        cfg
    };
    let admin = RequestContext::new(Identity::apiserver());
    let v5_broad = controller_manager_cluster_role_v5_broad();
    let least_priv = controller_manager_cluster_role();
    assert_ne!(v5_broad.rules, least_priv.rules);

    // 1. Seed a durable store in the EXACT intermediate `f3612bf0` state:
    //    `v5-workload-controllers` marker, broad shared role, NO per-controller
    //    roles or bindings.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let mut shared = remote
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    shared.0.rules.clone_from(&v5_broad.rules);
    remote
        .update_typed(&admin, &shared, &UpdateOptions::default())
        .await
        .unwrap();
    for wr in workload_controller_cluster_roles() {
        remote
            .delete_typed::<CrObj>(
                &admin,
                NamespaceScope::Cluster,
                &wr.metadata.name,
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }
    for wb in workload_controller_cluster_role_bindings() {
        api.write(
            "DELETE",
            &format!(
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{}",
                wb.metadata.name
            ),
            "application/json",
            "",
        )
        .await;
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V5_WORKLOAD_CONTROLLERS.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 2. Restart at the new head: v6 migration runs, narrows broad role,
    //    creates all 4 isolated roles + bindings, and commits v6 marker.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let migrated_shared = remote
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        migrated_shared.0.rules, least_priv.rules,
        "f3612bf0 broad shared role must be narrowed back to least privilege"
    );
    for wr in workload_controller_cluster_roles() {
        assert!(
            remote
                .get_typed::<CrObj>(
                    &admin,
                    NamespaceScope::Cluster,
                    &wr.metadata.name,
                    &GetOptions::default(),
                )
                .await
                .is_ok(),
            "missing isolated ClusterRole {}",
            wr.metadata.name
        );
    }
    for wb in workload_controller_cluster_role_bindings() {
        let (st, _) = api
            .get(&format!(
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{}",
                wb.metadata.name
            ))
            .await;
        assert_eq!(
            st, 200,
            "missing isolated ClusterRoleBinding {}",
            wb.metadata.name
        );
    }
    let (m, _) = h
        .store()
        .get(KEY_RBAC_MIGRATION_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        m.map(|e| e.value.to_vec()),
        Some(MIGRATION_V6_ISOLATED_WORKLOAD_CONTROLLERS.to_vec())
    );

    // 3. Prove DaemonSet controller writes succeed (no 403) after upgrade.
    api.create(
        "/api/v1/namespaces",
        &serde_json::json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "v6up"}}),
    )
    .await;
    api.create(
        "/apis/apps/v1/namespaces/v6up/daemonsets",
        &serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "ds-up"},
            "spec": {
                "selector": {"matchLabels": {"app": "ds-up"}},
                "template": pod_template("ds-up")
            }
        }),
    )
    .await;
    api.until(
        "DaemonSet creates ControllerRevision after f3612bf0 upgrade",
        "/apis/apps/v1/namespaces/v6up/controllerrevisions",
        |list| {
            list["items"]
                .as_array()
                .filter(|items| {
                    items.iter().any(|cr| {
                        cr["metadata"]["name"]
                            .as_str()
                            .is_some_and(|n| n.starts_with("ds-up-"))
                    })
                })
                .cloned()
        },
    )
    .await;
    h.shutdown().await.unwrap();
}

/// P0-5: An unknown NEWER marker written by a newer server on
/// `KEY_RBAC_MIGRATION_MARKER` MUST skip this binary's v5 migration and NEVER
/// be overwritten or downgraded; `cas_rbac_migration_marker` must reject a
/// stale `mod_rev` with conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_5_unknown_newer_marker_skips_migration_and_cas_rejects_stale_rev() {
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = true;
        cfg
    };
    let admin = RequestContext::new(Identity::apiserver());
    let newer_marker = b"v99-future-server";

    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // Simulate a newer server having written `v99-future-server` and an admin
    // having deleted one of the workload roles and narrowed `system:rk-controller-manager`.
    let (_, rev_before) = read_rbac_migration_marker_with_rev(h.store())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cas_rbac_migration_marker(h.store(), Some(rev_before), newer_marker)
            .await
            .unwrap()
            .is_ok()
    );
    // CAS with the stale pre-update revision MUST fail with Conflict and keep
    // `v99-future-server` intact.
    let stale_res = cas_rbac_migration_marker(
        h.store(),
        Some(rev_before),
        MIGRATION_V6_ISOLATED_WORKLOAD_CONTROLLERS,
    )
    .await
    .unwrap();
    assert!(
        matches!(stale_res, Err(Some((ref v, _))) if v.as_slice() == newer_marker),
        "stale CAS must fail with newer marker: {stale_res:?}"
    );
    remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_DAEMONSET_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Restarting THIS older binary MUST skip the v5 migration: the deleted role
    // stays absent and `v99-future-server` is NOT overwritten.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let res = remote
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_DAEMONSET_CONTROLLER,
            &GetOptions::default(),
        )
        .await;
    assert!(
        res.is_err_and(|e| e.is_not_found()),
        "newer marker must prevent v5 migration from recreating deleted role"
    );
    let current_marker = read_rbac_migration_marker_with_rev(h.store())
        .await
        .unwrap()
        .map(|(v, _)| v);
    assert_eq!(current_marker.as_deref(), Some(newer_marker.as_slice()));
    h.shutdown().await.unwrap();
}

/// P0-4: Each newly wired workload controller runs under its own private
/// `system:rk-*` identity with exact upstream `controller_policy.go` grants
/// (verified via live `SubjectAccessReview` over mTLS HTTPS and end-to-end
/// DaemonSet orphan pod adoption via PATCH).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_4_each_workload_controller_runs_under_isolated_upstream_rbac() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    let sar = |user: &str, group: &str, resource: &str, sub: &str, verb: &str| {
        serde_json::json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {
                "user": user,
                "groups": ["system:authenticated"],
                "resourceAttributes": {
                    "namespace": "default",
                    "verb": verb,
                    "group": group,
                    "resource": resource,
                    "subresource": sub,
                }
            }
        })
    };
    let check = [
        (
            USER_DAEMONSET_CONTROLLER,
            "apps",
            "daemonsets",
            "status",
            "update",
            true,
        ),
        (
            USER_DAEMONSET_CONTROLLER,
            "apps",
            "daemonsets",
            "status",
            "patch",
            false,
        ),
        (
            USER_DAEMONSET_CONTROLLER,
            "apps",
            "daemonsets",
            "finalizers",
            "update",
            true,
        ),
        (USER_DAEMONSET_CONTROLLER, "", "pods", "", "patch", true),
        (USER_DAEMONSET_CONTROLLER, "", "pods", "", "update", false),
        (
            USER_DAEMONSET_CONTROLLER,
            "",
            "persistentvolumeclaims",
            "",
            "create",
            false,
        ),
        (
            USER_STATEFULSET_CONTROLLER,
            "apps",
            "statefulsets",
            "status",
            "update",
            true,
        ),
        (
            USER_STATEFULSET_CONTROLLER,
            "apps",
            "statefulsets",
            "status",
            "patch",
            false,
        ),
        (
            USER_STATEFULSET_CONTROLLER,
            "apps",
            "statefulsets",
            "finalizers",
            "update",
            true,
        ),
        (
            USER_STATEFULSET_CONTROLLER,
            "",
            "pods",
            "finalizers",
            "update",
            true,
        ),
        (
            USER_STATEFULSET_CONTROLLER,
            "",
            "persistentvolumeclaims",
            "",
            "create",
            true,
        ),
        (
            USER_DISRUPTION_CONTROLLER,
            "policy",
            "poddisruptionbudgets",
            "status",
            "update",
            true,
        ),
        (
            USER_DISRUPTION_CONTROLLER,
            "policy",
            "poddisruptionbudgets",
            "status",
            "patch",
            false,
        ),
        (
            USER_DISRUPTION_CONTROLLER,
            "",
            "pods",
            "status",
            "update",
            true,
        ),
        (
            USER_DISRUPTION_CONTROLLER,
            "example.com",
            "widgets",
            "scale",
            "get",
            true,
        ),
        (
            USER_NODELIFECYCLE_CONTROLLER,
            "",
            "nodes",
            "status",
            "update",
            true,
        ),
        (
            USER_NODELIFECYCLE_CONTROLLER,
            "",
            "pods",
            "status",
            "update",
            true,
        ),
        (
            USER_NODELIFECYCLE_CONTROLLER,
            "",
            "persistentvolumeclaims",
            "",
            "create",
            false,
        ),
    ];
    for (user, group, resource, sub, verb, want) in check {
        let resp = api
            .create(
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                &sar(user, group, resource, sub, verb),
            )
            .await;
        assert_eq!(
            resp["status"]["allowed"].as_bool().unwrap_or(false),
            want,
            "SAR mismatch for {user} {verb} {group}/{resource}/{sub}: {resp}"
        );
    }

    // Verify all 4 private roles exist and DaemonSet can adopt an orphan pod
    // via PATCH under `system:rk-daemon-set-controller` (which has NO pod update!).
    for role in [
        ROLE_DAEMONSET_CONTROLLER,
        ROLE_STATEFULSET_CONTROLLER,
        ROLE_DISRUPTION_CONTROLLER,
        ROLE_NODELIFECYCLE_CONTROLLER,
    ] {
        let (st, _) = api
            .get(&format!(
                "/apis/rbac.authorization.k8s.io/v1/clusterroles/{role}"
            ))
            .await;
        assert_eq!(st, 200, "missing role {role}");
    }
    api.create(
        "/api/v1/namespaces",
        &serde_json::json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "adopt"}}),
    )
    .await;
    api.create(
        "/api/v1/namespaces/adopt/pods",
        &serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "orphan-ds-pod", "labels": {"app": "adopt-ds"}},
            "spec": {"nodeName": h.node_name(), "containers": [{"name": "c", "image": "busybox:1.36"}]}
        }),
    )
    .await;
    api.create(
        "/apis/apps/v1/namespaces/adopt/daemonsets",
        &serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "adopt-ds"},
            "spec": {
                "selector": {"matchLabels": {"app": "adopt-ds"}},
                "updateStrategy": {"type": "OnDelete"},
                "template": pod_template("adopt-ds")
            }
        }),
    )
    .await;
    api.until(
        "DaemonSet adopts orphan pod using PATCH only",
        "/api/v1/namespaces/adopt/pods/orphan-ds-pod",
        |p| {
            p["metadata"]["ownerReferences"]
                .as_array()
                .is_some_and(|refs| {
                    refs.iter()
                        .any(|r| r["kind"] == "DaemonSet" && r["name"] == "adopt-ds")
                })
                .then_some(())
        },
    )
    .await;
    h.shutdown().await.unwrap();
}

/// P0-1: A joined worker that stops renewing its Lease but keeps posting fresh
/// `Ready=True` status heartbeats MUST stay `Ready=True` (no false `Unknown`,
/// no eviction), and when a worker DOES stop both Lease and status heartbeats
/// (tested under `--no-controllers` too), `NetworkUnavailable` and custom
/// conditions are NEVER overwritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_1_status_heartbeat_without_lease_renewal_keeps_node_ready_and_preserves_custom_conditions()
 {
    // Part A: controllers enabled (`TaintOwner::NodeLifecycle`) with short
    // agent-join `node_lease_grace = 1s`. Server-side Lease check must NOT
    // override NodeLifecycle or clobber custom/NetworkUnavailable conditions.
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    cfg.agent_join = Some(AgentJoin {
        bootstrap_tokens: Vec::new(),
        kubelet_cert_ttl: Duration::from_secs(3600),
        node_lease_grace: Duration::from_secs(1),
    });
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    api.create(
        "/api/v1/nodes",
        &serde_json::json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "worker-1"}}),
    )
    .await;
    // Expired Lease (from year 2020) + fresh Ready=True heartbeat + NetworkUnavailable + custom condition.
    api.create(
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
        &serde_json::json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": "worker-1"},
            "spec": {"holderIdentity": "worker-1", "renewTime": "2020-01-01T00:00:00.000000Z"}
        }),
    )
    .await;
    let mut rfc_buf = Vec::new();
    rk_api_meta::Time::from_system_time(std::time::SystemTime::now()).write_rfc3339(&mut rfc_buf);
    let now_rfc3339 = String::from_utf8(rfc_buf).unwrap();
    api.merge_patch(
        "/api/v1/nodes/worker-1/status",
        &serde_json::json!({
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "lastHeartbeatTime": now_rfc3339, "lastTransitionTime": now_rfc3339},
                    {"type": "NetworkUnavailable", "status": "False", "lastHeartbeatTime": now_rfc3339, "lastTransitionTime": now_rfc3339},
                    {"type": "CustomHealth", "status": "True", "lastHeartbeatTime": now_rfc3339, "lastTransitionTime": now_rfc3339}
                ]
            }
        }),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (st, w1) = api.get("/api/v1/nodes/worker-1").await;
    assert_eq!(st, 200);
    let cond = |ty: &str| {
        w1["status"]["conditions"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["type"] == ty))
            .and_then(|c| c["status"].as_str())
            .unwrap_or("")
            .to_owned()
    };
    assert_eq!(cond("Ready"), "True", "worker-1 must stay Ready=True: {w1}");
    assert_eq!(cond("NetworkUnavailable"), "False");
    assert_eq!(cond("CustomHealth"), "True");
    h.shutdown().await.unwrap();

    // Part B: `--no-controllers` (`TaintOwner::Server`) with `node_lease_grace = 1s`:
    // (1) expired Lease + fresh Ready heartbeat stays Ready=True;
    // (2) expired Lease + stale Ready heartbeat marks ONLY the 4 standard
    // conditions Unknown, preserving NetworkUnavailable & CustomHealth.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.enable_controllers = false;
    cfg2.agent_join = Some(AgentJoin {
        bootstrap_tokens: Vec::new(),
        kubelet_cert_ttl: Duration::from_secs(3600),
        node_lease_grace: Duration::from_secs(1),
    });
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let api2 = Api::new(h2.local_addr(), h2.kubeconfig_path());
    api2.create(
        "/api/v1/nodes",
        &serde_json::json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "worker-2"}}),
    )
    .await;
    api2.create(
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
        &serde_json::json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": "worker-2"},
            "spec": {"holderIdentity": "worker-2", "renewTime": "2020-01-01T00:00:00.000000Z"}
        }),
    )
    .await;
    api2.merge_patch(
        "/api/v1/nodes/worker-2/status",
        &serde_json::json!({
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "lastHeartbeatTime": "2020-01-01T00:00:00Z", "lastTransitionTime": "2020-01-01T00:00:00Z"},
                    {"type": "NetworkUnavailable", "status": "False", "lastHeartbeatTime": "2020-01-01T00:00:00Z", "lastTransitionTime": "2020-01-01T00:00:00Z"},
                    {"type": "CustomHealth", "status": "True", "lastHeartbeatTime": "2020-01-01T00:00:00Z", "lastTransitionTime": "2020-01-01T00:00:00Z"}
                ]
            }
        }),
    )
    .await;
    let w2 = api2
        .until(
            "worker-2 Ready marked Unknown",
            "/api/v1/nodes/worker-2",
            |n| {
                n["status"]["conditions"]
                    .as_array()
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|c| c["type"] == "Ready" && c["status"] == "Unknown")
                    })
                    .then(|| n.clone())
            },
        )
        .await;
    let cond2 = |ty: &str| {
        w2["status"]["conditions"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["type"] == ty))
            .and_then(|c| c["status"].as_str())
            .unwrap_or("")
            .to_owned()
    };
    assert_eq!(cond2("Ready"), "Unknown");
    assert_eq!(
        cond2("NetworkUnavailable"),
        "False",
        "NetworkUnavailable must never be overwritten: {w2}"
    );
    assert_eq!(
        cond2("CustomHealth"),
        "True",
        "custom conditions must never be overwritten: {w2}"
    );
    h2.shutdown().await.unwrap();
}

/// P2-c: An `unschedulable:NoSchedule` taint persisted while controllers ran
/// is removed by the server reconciler when the node is uncordoned under
/// `--no-controllers`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_c_no_controllers_uncordon_removes_persisted_unschedulable_taint() {
    let dir = TempDir::new().unwrap();
    let cfg_with = |enable_controllers: bool| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = enable_controllers;
        cfg
    };

    // Boot WITH controllers, cordon node so NodeLifecycle persists unschedulable:NoSchedule.
    let h = SingleNodeServer::start(cfg_with(true)).await.unwrap();
    let node_path = format!("/api/v1/nodes/{}", h.node_name());
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    api.merge_patch(
        &node_path,
        &serde_json::json!({"spec": {"unschedulable": true}}),
    )
    .await;
    api.until("unschedulable taint persisted", &node_path, |n| {
        taint_keys(n, "NoSchedule")
            .iter()
            .any(|k| k == "node.kubernetes.io/unschedulable")
            .then_some(())
    })
    .await;
    h.shutdown().await.unwrap();

    // Restart with `--no-controllers` and uncordon: server reconciler removes
    // the persisted `node.kubernetes.io/unschedulable:NoSchedule` taint.
    let h = SingleNodeServer::start(cfg_with(false)).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    api.merge_patch(
        &node_path,
        &serde_json::json!({"spec": {"unschedulable": false}}),
    )
    .await;
    api.until(
        "uncordon under --no-controllers removes unschedulable taint",
        &node_path,
        |n| {
            (!taint_keys(n, "NoSchedule")
                .iter()
                .any(|k| k == "node.kubernetes.io/unschedulable"))
            .then_some(())
        },
    )
    .await;
    h.shutdown().await.unwrap();
}

/// P1-1: `discovery_backed_registry` wired to `ApiPipeline::catalog()` lets
/// the Disruption controller resolve a CRD `/scale` owner established at
/// runtime (no SyncFailed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_discovery_backed_registry_resolves_crd_scale_for_disruption() {
    let geo = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    let mem_wal = MemStore::new(geo).unwrap();
    let (store, _) = RaftStore::open(
        mem_wal,
        MemCheckpointStore::default(),
        RaftConfig::default(),
    )
    .unwrap();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()).with_crds());
    let client = LoopbackClient::new(Arc::clone(&pipeline));
    let ctx = RequestContext::new(Identity::apiserver());

    // Create default namespace.
    let ns_body = EncodedBody::new(
        ContentFormat::Json,
        br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}"#.to_vec(),
    );
    client
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("", "v1", "namespaces"),
                NamespaceScope::Cluster,
            ),
            ns_body,
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Start Disruption controller with `discovery_backed_registry(&pipeline)` BEFORE CRD exists.
    let cfg = ControllerManagerConfig {
        controllers: vec![ControllerName::Disruption],
        request: ctx.clone(),
        registry: discovery_backed_registry(&pipeline),
        ..ControllerManagerConfig::default()
    };
    let mgr = ControllerManager::new(client.clone(), cfg).start().unwrap();

    // Create a CRD with `/scale` subresource after manager start.
    let crd_json = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "subresources": {
                    "scale": {
                        "specReplicasPath": ".spec.replicas",
                        "statusReplicasPath": ".status.replicas"
                    }
                },
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {"type": "object", "properties": {"replicas": {"type": "integer"}}},
                            "status": {"type": "object", "properties": {"replicas": {"type": "integer"}}}
                        }
                    }
                }
            }]
        }
    });
    client
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new(
                    "apiextensions.k8s.io",
                    "v1",
                    "customresourcedefinitions",
                ),
                NamespaceScope::Cluster,
            ),
            EncodedBody::new(ContentFormat::Json, crd_json.to_string().into_bytes()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Create a Widget CR with replicas = 4.
    let cr_raw = client
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("example.com", "v1", "widgets"),
                NamespaceScope::namespaced("default"),
            ),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::json!({
                    "apiVersion": "example.com/v1",
                    "kind": "Widget",
                    "metadata": {"name": "w1"},
                    "spec": {"replicas": 4}
                })
                .to_string()
                .into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let cr_val: Value = serde_json::from_slice(cr_raw.body.as_slice()).unwrap();

    // W2-6 P1: default protobuf LoopbackClient listing and watching a JSON-only
    // CRD MUST tag list items and watch objects with the negotiated Json format
    // (`client-go/rest/request.go:1214`).
    let widgets_col = CollectionRef::new(
        GroupVersionResource::new("example.com", "v1", "widgets"),
        NamespaceScope::namespaced("default"),
    );
    let listed = client
        .list(&ctx, &widgets_col, &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(
        listed.items[0].body.format,
        ContentFormat::Json,
        "CRD list item must carry negotiated Json format"
    );
    let list_item_json: Value = serde_json::from_slice(listed.items[0].body.as_slice()).unwrap();
    assert_eq!(list_item_json["metadata"]["name"], "w1");

    let mut watch = client
        .watch(
            &ctx,
            &widgets_col,
            &WatchOptions {
                resource_version: listed.metadata.resource_version.clone(),
                timeout_seconds: Some(5),
                ..WatchOptions::default()
            },
        )
        .await
        .unwrap();
    client
        .create(
            &ctx,
            &widgets_col,
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::json!({
                    "apiVersion": "example.com/v1",
                    "kind": "Widget",
                    "metadata": {"name": "w2"},
                    "spec": {"replicas": 1}
                })
                .to_string()
                .into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), watch.next_event())
        .await
        .expect("CRD watch event arrived")
        .expect("watch stream not closed")
        .expect("CRD watch event decoded");
    let watch_obj = ev.object().expect("watch event carries object");
    assert_eq!(
        watch_obj.body.format,
        ContentFormat::Json,
        "CRD watch object must carry negotiated Json format"
    );
    let watch_json: Value = serde_json::from_slice(watch_obj.body.as_slice()).unwrap();
    assert_eq!(watch_json["metadata"]["name"], "w2");
    let cr_uid = cr_val["metadata"]["uid"].as_str().unwrap().to_owned();

    // Create a Pod owned by the Widget CR and a percentage PDB selecting it.
    client
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("", "v1", "pods"),
                NamespaceScope::namespaced("default"),
            ),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "w1-pod",
                        "labels": {"app": "w1"},
                        "ownerReferences": [{
                            "apiVersion": "example.com/v1",
                            "kind": "Widget",
                            "name": "w1",
                            "uid": cr_uid,
                            "controller": true
                        }]
                    },
                    "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
                })
                .to_string()
                .into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    client
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("policy", "v1", "poddisruptionbudgets"),
                NamespaceScope::namespaced("default"),
            ),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::json!({
                    "apiVersion": "policy/v1",
                    "kind": "PodDisruptionBudget",
                    "metadata": {"name": "w1-pdb"},
                    "spec": {
                        "minAvailable": "50%",
                        "selector": {"matchLabels": {"app": "w1"}}
                    }
                })
                .to_string()
                .into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Poll via JSON loopback (while the Disruption controller itself runs over
    // the default protobuf LoopbackClient, proving protobuf->JSON fallback for
    // CRD `/scale`) until Disruption computes expectedPods=4, desiredHealthy=2.
    let json_client = LoopbackClient::new(Arc::clone(&pipeline)).with_format(ContentFormat::Json);
    let deadline = Instant::now() + WAIT;
    loop {
        let raw = json_client
            .get(
                &ctx,
                &ObjectRef::new(
                    GroupVersionResource::new("policy", "v1", "poddisruptionbudgets"),
                    NamespaceScope::namespaced("default"),
                    "w1-pdb",
                ),
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(raw.body.as_slice()).unwrap();
        let s = &v["status"];
        if s["expectedPods"] == 4
            && s["desiredHealthy"] == 2
            && s["conditions"]
                .as_array()
                .is_some_and(|cs| cs.iter().any(|c| c["reason"] == "InsufficientPods"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Disruption controller failed to resolve CRD /scale: {v}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = mgr.shutdown().await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

/// R3: Shipped server end-to-end verification of:
/// 1. DaemonSet pod label `pod-template-generation` emitted whenever
///    `deprecated.daemonset.template.generation` is seeded (and omitted when
///    absent), plus controller-specific ControllerRevision hash labels
///    (`controller-revision-hash` only on DS, `controller.kubernetes.io/hash`
///    only on STS).
/// 2. PDB `UnmanagedPods` Warning Event deduplicated by `EventCorrelator` into
///    a single Event object with `count >= 2`, `series == null`, and
///    `firstTimestamp`/`lastTimestamp` across repeated syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_daemonset_pod_template_generation_annotation_and_event_dedup() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    api.create(
        "/api/v1/namespaces",
        &serde_json::json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "r3"}}),
    )
    .await;

    // 1a. DaemonSet WITH deprecated.daemonset.template.generation seeded.
    api.create(
        "/apis/apps/v1/namespaces/r3/daemonsets",
        &serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {
                "name": "ds-ann",
                "annotations": {"deprecated.daemonset.template.generation": "3"}
            },
            "spec": {
                "selector": {"matchLabels": {"app": "ds-ann"}},
                "template": pod_template("ds-ann")
            }
        }),
    )
    .await;
    api.until(
        "ds-ann pod gets pod-template-generation=3",
        "/api/v1/namespaces/r3/pods",
        |list| {
            list["items"].as_array().and_then(|items| {
                items.iter().find(|p| {
                    p["metadata"]["labels"]["app"] == "ds-ann"
                        && p["metadata"]["labels"]["pod-template-generation"] == "3"
                        && p["metadata"]["labels"]["controller-revision-hash"].is_string()
                })
            })?;
            Some(())
        },
    )
    .await;

    // 1b. DaemonSet WITHOUT the annotation omits pod-template-generation.
    api.create(
        "/apis/apps/v1/namespaces/r3/daemonsets",
        &serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "ds-plain"},
            "spec": {
                "selector": {"matchLabels": {"app": "ds-plain"}},
                "template": pod_template("ds-plain")
            }
        }),
    )
    .await;
    let plain_pod = api
        .until(
            "ds-plain pod created with controller-revision-hash",
            "/api/v1/namespaces/r3/pods",
            |list| {
                list["items"]
                    .as_array()
                    .and_then(|items| {
                        items
                            .iter()
                            .find(|p| p["metadata"]["labels"]["app"] == "ds-plain")
                    })
                    .cloned()
            },
        )
        .await;
    assert!(
        plain_pod["metadata"]["labels"]["controller-revision-hash"]
            .as_str()
            .is_some_and(|h| !h.is_empty()),
        "ds-plain pod must carry controller-revision-hash: {plain_pod}"
    );

    // 1c. ControllerRevision label exclusivity (DS: controller-revision-hash only;
    //     STS: controller.kubernetes.io/hash only).
    api.create(
        "/apis/apps/v1/namespaces/r3/statefulsets",
        &serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "sts-lbl"},
            "spec": {
                "serviceName": "sts-lbl",
                "replicas": 0,
                "selector": {"matchLabels": {"app": "sts-lbl"}},
                "template": pod_template("sts-lbl")
            }
        }),
    )
    .await;
    api.until(
        "both DS and STS ControllerRevisions carry exclusive hash labels",
        "/apis/apps/v1/namespaces/r3/controllerrevisions",
        |list| {
            let items = list["items"].as_array()?;
            let ds_cr = items.iter().find(|c| {
                c["metadata"]["ownerReferences"]
                    .as_array()
                    .is_some_and(|rs| rs.iter().any(|r| r["kind"] == "DaemonSet"))
            })?;
            let sts_cr = items.iter().find(|c| {
                c["metadata"]["ownerReferences"]
                    .as_array()
                    .is_some_and(|rs| rs.iter().any(|r| r["kind"] == "StatefulSet"))
            })?;
            (ds_cr["metadata"]["labels"]["controller-revision-hash"].is_string()
                && ds_cr["metadata"]["labels"]["controller.kubernetes.io/hash"].is_null()
                && sts_cr["metadata"]["labels"]["controller.kubernetes.io/hash"].is_string()
                && sts_cr["metadata"]["labels"]["controller-revision-hash"].is_null())
            .then_some(())
        },
    )
    .await;

    // 2. PDB UnmanagedPods Warning Event deduplication across repeated syncs.
    api.create(
        "/api/v1/namespaces/r3/pods",
        &serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "unmanaged", "labels": {"app": "r3-pdb"}},
            "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
        }),
    )
    .await;
    api.create(
        "/apis/policy/v1/namespaces/r3/poddisruptionbudgets",
        &serde_json::json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "r3-pdb"},
            "spec": {
                "minAvailable": "50%",
                "selector": {"matchLabels": {"app": "r3-pdb"}}
            }
        }),
    )
    .await;
    api.until(
        "initial UnmanagedPods Warning event recorded",
        "/api/v1/namespaces/r3/events",
        |list| {
            list["items"]
                .as_array()
                .is_some_and(|items| {
                    items.iter().any(|e| {
                        e["involvedObject"]["name"] == "r3-pdb"
                            && e["reason"] == "UnmanagedPods"
                            && e["type"] == "Warning"
                    })
                })
                .then_some(())
        },
    )
    .await;
    // Trigger an additional sync of the PDB via an annotation patch.
    api.merge_patch(
        "/apis/policy/v1/namespaces/r3/poddisruptionbudgets/r3-pdb",
        &serde_json::json!({"metadata": {"annotations": {"resync": "1"}}}),
    )
    .await;
    let ev = api
        .until(
            "deduplicated UnmanagedPods Event reaches count >= 2",
            "/api/v1/namespaces/r3/events",
            |list| {
                let matching: Vec<&Value> = list["items"]
                    .as_array()?
                    .iter()
                    .filter(|e| {
                        e["involvedObject"]["name"] == "r3-pdb"
                            && e["reason"] == "UnmanagedPods"
                            && e["type"] == "Warning"
                    })
                    .collect();
                (matching.len() == 1 && matching[0]["count"].as_i64().unwrap_or(0) >= 2)
                    .then(|| matching[0].clone())
            },
        )
        .await;
    assert!(
        ev["series"].is_null(),
        "legacy Event must not set series: {ev}"
    );
    assert!(
        ev["firstTimestamp"].is_string(),
        "missing firstTimestamp: {ev}"
    );
    assert!(
        ev["lastTimestamp"].is_string(),
        "missing lastTimestamp: {ev}"
    );

    h.shutdown().await.unwrap();
}
