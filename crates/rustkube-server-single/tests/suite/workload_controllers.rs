//! Audit round 2 CD2 / EK7: the shipped server runs the upstream default
//! DaemonSet, StatefulSet, Disruption and NodeLifecycle controllers
//! (`cmd/kube-controller-manager/app/apps.go:35,67`, `policy.go:30`,
//! `core.go:164` at v1.37.3) with exactly the RBAC they need, and the
//! `system:rk-controller-manager` role of an older store is upgraded once.
//!
//! Every request here goes over real mTLS HTTPS with the admin kubeconfig.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rk_api_rbac::PolicyRule;
use rk_client_api::{
    GetOptions, Identity, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rk_store_api::{KvStore as _, TxnRequest};
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER, MIGRATION_V5_WORKLOAD_CONTROLLERS,
    ROLE_CONTROLLER_MANAGER, controller_manager_cluster_role, controller_manager_cluster_role_r1,
    controller_manager_cluster_role_v4,
};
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

/// The `v5-workload-controllers` migration upgrades an EXACT frozen v4
/// `system:rk-controller-manager` role in place; a customised role, and an
/// R1 role in a store already past `v4-controller-manager` (an
/// administrator's choice by then), are preserved. Restarts after the v5
/// marker never touch the role again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_cd2_v4_controller_manager_role_upgraded_once_custom_preserved() {
    let v4 = controller_manager_cluster_role_v4();
    let r1 = controller_manager_cluster_role_r1();
    let current = controller_manager_cluster_role();
    assert_ne!(v4.rules, current.rules);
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
        (v4.rules.clone(), current.rules.clone(), "exact v4"),
        (Some(custom.clone()), Some(custom.clone()), "customised"),
        (r1.rules.clone(), r1.rules.clone(), "R1 in a v4 store"),
    ] {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let get_role = |remote: RemoteClient| async move {
            remote
                .get_typed::<CrObj>(
                    &RequestContext::new(Identity::apiserver()),
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER,
                    &GetOptions::default(),
                )
                .await
                .unwrap()
        };
        // Make the store look like a `381ebd1` (v4) cluster.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = get_role(remote.clone()).await;
        assert_eq!(role.0.rules, current.rules, "fresh bootstrap");
        role.0.rules = prior;
        remote
            .update_typed(&admin, &role, &UpdateOptions::default())
            .await
            .unwrap();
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
            assert_eq!(get_role(remote).await.0.rules, want, "{what} after {boot}");
            let (m, _) = h
                .store()
                .get(KEY_RBAC_MIGRATION_MARKER, None)
                .await
                .unwrap();
            assert_eq!(
                m.map(|e| e.value.to_vec()),
                Some(MIGRATION_V5_WORKLOAD_CONTROLLERS.to_vec()),
                "{what} after {boot}"
            );
            h.shutdown().await.unwrap();
        }
    }
}
