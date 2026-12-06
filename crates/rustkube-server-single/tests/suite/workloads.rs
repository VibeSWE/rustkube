//! `rk-controllers-workloads` in the shipped server: the DaemonSet,
//! StatefulSet, Disruption and NodeLifecycle controllers (with the Job
//! controller, which `served_surface` covers) run inside
//! [`SingleNodeServer::start`] — the construction path of the release
//! binary's `main` — and reconcile objects written over HTTPS by an
//! ordinary client. The release-binary gate with real `kubectl` v1.37 is
//! `tools/controllers-workloads/run.sh`.

use rustkube_server_single::AgentJoin;
use serde_json::{Value, json};

use super::served_r2::Https;
use super::*;

const WAIT: Duration = Duration::from_secs(45);
const NS: &str = "default";

/// Polls `probe` until it yields a value (panics after [`WAIT`]).
async fn until<T>(what: &str, mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(v) = probe().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn items(v: &Value) -> Vec<Value> {
    v["items"].as_array().cloned().unwrap_or_default()
}

fn owned_by(obj: &Value, kind: &str, uid: &str) -> bool {
    obj["metadata"]["ownerReferences"]
        .as_array()
        .is_some_and(|refs| refs.iter().any(|r| r["kind"] == kind && r["uid"] == uid))
}

fn has_taint(node: &Value, key: &str, effect: &str) -> bool {
    node["spec"]["taints"]
        .as_array()
        .is_some_and(|ts| ts.iter().any(|t| t["key"] == key && t["effect"] == effect))
}

fn template(app: &str) -> Value {
    json!({
        "metadata": {"labels": {"app": app}},
        "spec": {"containers": [{"name": "c", "image": "registry.invalid/workloads/c:1"}]},
    })
}

/// Sets the node's `Ready` condition through `nodes/status` (a kubelet's
/// heartbeat), retrying on write conflicts.
async fn set_ready(admin: &Https, node: &str, status: &str) {
    let path = format!("/api/v1/nodes/{node}");
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        // Any valid RFC 3339 time: NodeLifecycle times heartbeats on its own
        // clock, by observing the condition change.
        let now = n["metadata"]["creationTimestamp"].clone();
        n["status"]["conditions"] = json!([{
            "type": "Ready",
            "status": status,
            "reason": if status == "True" { "KubeletReady" } else { "KubeletNotReady" },
            "message": "set by the test",
            "lastHeartbeatTime": now,
            "lastTransitionTime": now,
        }]);
        let r = admin.put(&format!("{path}/status"), &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node}/status kept conflicting");
}

/// The workload controllers are started by the shipped server and drive
/// DaemonSet placement across node add / NotReady / removal (with
/// `ControllerRevision` history), StatefulSet pods + claim-template PVCs +
/// revisions, PodDisruptionBudget status, and NodeLifecycle `not-ready`
/// taints.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workloads_controllers_run_in_the_shipped_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "wl-node-1".to_owned();
    cfg.enable_controllers = true;
    // Joined-worker mode: a second Node is a live cluster member.
    cfg.agent_join = Some(AgentJoin::default());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);

    // --- DaemonSet: one pod per eligible node + ControllerRevision --------
    let ds = admin
        .post(
            &format!("/apis/apps/v1/namespaces/{NS}/daemonsets"),
            &json!({
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "wl-ds"},
                "spec": {"selector": {"matchLabels": {"app": "wl-ds"}}, "template": template("wl-ds")},
            }),
        )
        .await
        .expect(201)
        .json;
    let ds_uid = ds["metadata"]["uid"].as_str().unwrap().to_owned();
    let ds_path = format!("/apis/apps/v1/namespaces/{NS}/daemonsets/wl-ds");
    let desired = async |n: i64| {
        let ds = admin.get(&ds_path).await.expect(200).json;
        (ds["status"]["desiredNumberScheduled"] == n).then_some(())
    };
    until("DaemonSet desiredNumberScheduled=1", async || {
        desired(1).await
    })
    .await;
    until("a DaemonSet pod", async || {
        let pods = admin
            .get(&format!("/api/v1/namespaces/{NS}/pods"))
            .await
            .json;
        items(&pods)
            .iter()
            .any(|p| owned_by(p, "DaemonSet", &ds_uid))
            .then_some(())
    })
    .await;
    until("a DaemonSet ControllerRevision", async || {
        let crs = admin
            .get(&format!(
                "/apis/apps/v1/namespaces/{NS}/controllerrevisions"
            ))
            .await
            .json;
        items(&crs)
            .iter()
            .any(|c| owned_by(c, "DaemonSet", &ds_uid))
            .then_some(())
    })
    .await;

    // --- a second (joined) node: placed, then tainted NotReady ------------
    admin
        .post(
            "/api/v1/nodes",
            &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "wl-node-2"}}),
        )
        .await
        .expect(201);
    set_ready(&admin, "wl-node-2", "True").await;
    until("DaemonSet desiredNumberScheduled=2", async || {
        desired(2).await
    })
    .await;
    set_ready(&admin, "wl-node-2", "False").await;
    until(
        "NodeLifecycle not-ready NoSchedule + NoExecute taints",
        async || {
            let n = admin.get("/api/v1/nodes/wl-node-2").await.json;
            (has_taint(&n, "node.kubernetes.io/not-ready", "NoSchedule")
                && has_taint(&n, "node.kubernetes.io/not-ready", "NoExecute"))
            .then_some(())
        },
    )
    .await;
    admin.delete("/api/v1/nodes/wl-node-2").await.expect(200);
    until("DaemonSet desiredNumberScheduled=1 again", async || {
        desired(1).await
    })
    .await;

    // --- StatefulSet: pods, claim-template PVCs, ControllerRevision -------
    let sts = admin
        .post(
            &format!("/apis/apps/v1/namespaces/{NS}/statefulsets"),
            &json!({
                "apiVersion": "apps/v1", "kind": "StatefulSet",
                "metadata": {"name": "wl-sts"},
                "spec": {
                    "replicas": 2,
                    "podManagementPolicy": "Parallel",
                    "serviceName": "wl-sts",
                    "selector": {"matchLabels": {"app": "wl-sts"}},
                    "template": template("wl-sts"),
                    "volumeClaimTemplates": [{
                        "metadata": {"name": "data"},
                        "spec": {
                            "accessModes": ["ReadWriteOnce"],
                            "resources": {"requests": {"storage": "1Gi"}},
                        },
                    }],
                },
            }),
        )
        .await
        .expect(201)
        .json;
    let sts_uid = sts["metadata"]["uid"].as_str().unwrap().to_owned();
    for ordinal in 0..2 {
        until(&format!("pod wl-sts-{ordinal}"), async || {
            let r = admin
                .get(&format!("/api/v1/namespaces/{NS}/pods/wl-sts-{ordinal}"))
                .await;
            (r.code == 200 && owned_by(&r.json, "StatefulSet", &sts_uid)).then_some(())
        })
        .await;
        until(&format!("PVC data-wl-sts-{ordinal}"), async || {
            let r = admin
                .get(&format!(
                    "/api/v1/namespaces/{NS}/persistentvolumeclaims/data-wl-sts-{ordinal}"
                ))
                .await;
            (r.code == 200).then_some(())
        })
        .await;
    }
    until("a StatefulSet ControllerRevision + status", async || {
        let crs = admin
            .get(&format!(
                "/apis/apps/v1/namespaces/{NS}/controllerrevisions"
            ))
            .await
            .json;
        let s = admin
            .get(&format!(
                "/apis/apps/v1/namespaces/{NS}/statefulsets/wl-sts"
            ))
            .await
            .json;
        (items(&crs)
            .iter()
            .any(|c| owned_by(c, "StatefulSet", &sts_uid))
            && s["status"]["replicas"] == 2
            && s["status"]["updateRevision"]
                .as_str()
                .is_some_and(|r| !r.is_empty()))
        .then_some(())
    })
    .await;

    // --- PodDisruptionBudget status ---------------------------------------
    admin
        .post(
            &format!("/apis/policy/v1/namespaces/{NS}/poddisruptionbudgets"),
            &json!({
                "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                "metadata": {"name": "wl-pdb"},
                "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "wl-sts"}}},
            }),
        )
        .await
        .expect(201);
    until("PodDisruptionBudget status", async || {
        let p = admin
            .get(&format!(
                "/apis/policy/v1/namespaces/{NS}/poddisruptionbudgets/wl-pdb"
            ))
            .await
            .json;
        let st = &p["status"];
        (st["observedGeneration"] == p["metadata"]["generation"]
            && st["expectedPods"] == 2
            && st["desiredHealthy"] == 1)
            .then_some(())
    })
    .await;

    handle.shutdown().await.unwrap();
}
