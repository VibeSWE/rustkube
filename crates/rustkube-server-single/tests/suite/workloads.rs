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

// ---------------------------------------------------------------------------
// Astra R1 regressions (node health ownership across restarts and modes)
// ---------------------------------------------------------------------------

const TAINT_NOT_READY: &str = "node.kubernetes.io/not-ready";
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const TAINT_UNSCHEDULABLE: &str = "node.kubernetes.io/unschedulable";
const TAINT_DISK_PRESSURE: &str = "node.kubernetes.io/disk-pressure";
const TAINT_NETWORK_UNAVAILABLE: &str = "node.kubernetes.io/network-unavailable";
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

/// A durable, controller-enabled server profile (optionally agent-join).
fn durable(dir: &std::path::Path, node: &str, join: bool) -> ServerConfig {
    let mut cfg = ServerConfig::for_tests(dir);
    cfg.storage = StorageMode::Durable;
    node.clone_into(&mut cfg.node_name);
    cfg.enable_controllers = true;
    cfg.startup_timeout = Duration::from_secs(30);
    if join {
        cfg.agent_join = Some(AgentJoin::default());
    }
    cfg
}

fn micro_time(unix: i64) -> String {
    rk_api_meta::MicroTime::from_unix(unix, 0).to_string()
}

fn rfc3339_time(unix: i64) -> String {
    rk_api_meta::Time::from_unix_seconds(unix).to_string()
}

fn node_cond<'a>(node: &'a Value, ty: &str) -> Option<&'a Value> {
    node["status"]["conditions"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == ty))
}

/// Replaces `status.conditions` on `node` via a conflict-retried `PUT /status`.
async fn set_node_conditions(admin: &Https, node: &str, conditions: &Value) {
    let path = format!("/api/v1/nodes/{node}");
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        n["status"]["conditions"] = conditions.clone();
        let r = admin.put(&format!("{path}/status"), &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node}/status kept conflicting");
}

/// Merges `conditions` into the live `status.conditions` of `node` by type
/// (other conditions are kept) unless every one of them already holds there
/// with the same `status`; conflict-retried `PUT /status`.
///
/// The embedded kubelet owns `Ready` and `DiskPressure`: its status write
/// (every 10 s once its view of the node changed, sooner on a health
/// change) recomputes them from the real host, so a condition a test fakes
/// can be overwritten before NodeLifecycle has acted on it, and the kubelet
/// then stays quiet until its 300 s report frequency. A wait on a faked
/// condition therefore re-asserts it on every probe (F-263).
async fn merge_node_conditions(admin: &Https, node: &str, conditions: &Value) {
    let path = format!("/api/v1/nodes/{node}");
    let want = conditions.as_array().cloned().unwrap_or_default();
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        let live = n["status"]["conditions"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let holds = want.iter().all(|w| {
            live.iter()
                .any(|c| c["type"] == w["type"] && c["status"] == w["status"])
        });
        if holds {
            return;
        }
        let mut merged: Vec<Value> = live
            .into_iter()
            .filter(|c| !want.iter().any(|w| w["type"] == c["type"]))
            .collect();
        merged.extend(want.iter().cloned());
        n["status"]["conditions"] = Value::Array(merged);
        let r = admin.put(&format!("{path}/status"), &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node}/status kept conflicting");
}

fn unix_now() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    i64::try_from(secs).unwrap()
}

/// Registers a worker Node labelled `wl-role=<node>` and publishes its
/// capacity (`conditions`: what its kubelet reports, possibly nothing).
async fn register_worker(admin: &Https, node: &str, conditions: &Value) {
    admin
        .post(
            "/api/v1/nodes",
            &json!({
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": node, "labels": {"wl-role": node}},
            }),
        )
        .await
        .expect(201);
    let path = format!("/api/v1/nodes/{node}");
    let cap = json!({"cpu": "4", "memory": "8Gi", "pods": "110"});
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        n["status"]["capacity"] = cap.clone();
        n["status"]["allocatable"] = cap.clone();
        n["status"]["conditions"] = conditions.clone();
        let r = admin.put(&format!("{path}/status"), &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node}/status kept conflicting");
}

async fn put_lease(admin: &Https, node: &str, renew_unix: i64) {
    let path = format!("{LEASES}/{node}");
    let r = admin.get(&path).await;
    let spec = json!({
        "holderIdentity": node,
        "leaseDurationSeconds": 40,
        "renewTime": micro_time(renew_unix),
    });
    if r.code == 404 {
        admin
            .post(
                LEASES,
                &json!({
                    "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                    "metadata": {"name": node, "namespace": "kube-node-lease"},
                    "spec": spec,
                }),
            )
            .await
            .expect(201);
    } else {
        let mut l = r.json;
        l["spec"] = spec;
        admin.put(&path, &l).await.expect(200);
    }
}

/// Creates a Pod that only the `wl-role=<node>` worker can host.
async fn pod_for(admin: &Https, name: &str, node: &str) {
    let mut spec = template(name)["spec"].clone();
    spec["nodeSelector"] = json!({"wl-role": node});
    admin
        .post(
            &format!("/api/v1/namespaces/{NS}/pods"),
            &json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}),
        )
        .await
        .expect(201);
}

async fn bound_node(admin: &Https, pod: &str) -> String {
    let p = admin
        .get(&format!("/api/v1/namespaces/{NS}/pods/{pod}"))
        .await
        .expect(200)
        .json;
    p["spec"]["nodeName"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Mutates the Node's spec through a conflict-retried `PUT`.
async fn update_node(admin: &Https, node: &str, f: impl Fn(&mut Value)) {
    let path = format!("/api/v1/nodes/{node}");
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        f(&mut n);
        let r = admin.put(&path, &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node} kept conflicting");
}

/// Astra R1 P1-1: a joined worker that was Ready and untainted when the
/// server stopped, and whose Lease expired while it was down, is NOT
/// schedulable after the restart: the startup barrier (before the
/// scheduler starts) marks it `Unknown` + `unreachable:NoSchedule`, and
/// NodeLifecycle judges its persisted Lease age instead of granting a fresh
/// 40s window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_worker_lease_is_not_schedulable_after_restart() {
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h1);
    // Its kubelet last posted status long ago (NodeLifecycle in THIS run
    // still grants the newly created node a full grace period).
    let long_ago = "2020-01-01T00:00:00Z";
    register_worker(
        &admin,
        "wl-dead",
        &json!([{
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "set by the test", "lastHeartbeatTime": long_ago,
            "lastTransitionTime": long_ago,
        }]),
    )
    .await;
    // Its kubelet last renewed the Lease 10 minutes ago.
    put_lease(&admin, "wl-dead", unix_now() - 600).await;
    until("wl-dead Ready and untainted", async || {
        let n = admin.get("/api/v1/nodes/wl-dead").await.json;
        let untainted = n["spec"]["taints"].as_array().is_none_or(Vec::is_empty);
        (untainted && n["status"]["conditions"][0]["status"] == "True").then_some(())
    })
    .await;
    h1.shutdown().await.unwrap();

    let h2 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h2);
    // `start` returned: the scheduler is running, so the barrier has
    // already run.
    let n = admin.get("/api/v1/nodes/wl-dead").await.expect(200).json;
    assert!(
        has_taint(&n, TAINT_UNREACHABLE, "NoSchedule"),
        "expired worker must be unreachable:NoSchedule before the scheduler starts: {n}"
    );
    let ready = n["status"]["conditions"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == "Ready").cloned())
        .unwrap_or_default();
    assert_eq!(ready["status"], "Unknown", "{ready}");
    pod_for(&admin, "wl-for-dead", "wl-dead").await;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        assert_eq!(
            bound_node(&admin, "wl-for-dead").await,
            "",
            "a Pod was bound to a worker whose Lease expired during the outage"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // NodeLifecycle itself honours the persisted Lease age: it confirms the
    // node unresponsive right away (marking the conditions the kubelet
    // never posted `NodeStatusNeverUpdated`) instead of after a fresh 40s
    // grace period, and the NoExecute taint follows.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let n = admin.get("/api/v1/nodes/wl-dead").await.json;
        let never_updated = n["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "DiskPressure" && c["reason"] == "NodeStatusNeverUpdated")
        });
        if never_updated && has_taint(&n, TAINT_UNREACHABLE, "NoExecute") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "NodeLifecycle granted the dead worker a fresh grace period: {n}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(bound_node(&admin, "wl-for-dead").await, "");
    h2.shutdown().await.unwrap();
}

/// Astra R1 P1-2: a registered worker that publishes capacity and keeps
/// renewing its Lease but never reports a `Ready` condition keeps the
/// admission-added `not-ready:NoSchedule` taint, so ordinary Pods are never
/// scheduled onto it; `Ready=True` then lifts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_without_ready_condition_keeps_not_ready_taint() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable(dir.path(), "wl-cp", true);
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    register_worker(&admin, "wl-silent", &json!([])).await;
    put_lease(&admin, "wl-silent", unix_now()).await;
    pod_for(&admin, "wl-for-silent", "wl-silent").await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        // The Lease keeps being renewed: NodeLifecycle sees a live node.
        put_lease(&admin, "wl-silent", unix_now()).await;
        let n = admin.get("/api/v1/nodes/wl-silent").await.expect(200).json;
        assert!(
            has_taint(&n, TAINT_NOT_READY, "NoSchedule"),
            "a node that never reported Ready lost not-ready:NoSchedule: {n}"
        );
        assert_eq!(bound_node(&admin, "wl-for-silent").await, "");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let now =
        admin.get("/api/v1/nodes/wl-silent").await.json["metadata"]["creationTimestamp"].clone();
    register_worker_status_ready(&admin, "wl-silent", &now).await;
    until("Ready=True lifts not-ready and the Pod binds", async || {
        let n = admin.get("/api/v1/nodes/wl-silent").await.json;
        (!has_taint(&n, TAINT_NOT_READY, "NoSchedule")
            && bound_node(&admin, "wl-for-silent").await == "wl-silent")
            .then_some(())
    })
    .await;
    handle.shutdown().await.unwrap();
}

async fn register_worker_status_ready(admin: &Https, node: &str, now: &Value) {
    let path = format!("/api/v1/nodes/{node}");
    for _ in 0..20 {
        let mut n = admin.get(&path).await.expect(200).json;
        n["status"]["conditions"] = json!([{
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "set by the test", "lastHeartbeatTime": now, "lastTransitionTime": now,
        }]);
        let r = admin.put(&format!("{path}/status"), &n).await;
        if r.code == 200 {
            return;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    panic!("nodes/{node}/status kept conflicting");
}

/// Astra R1 P1-3 + Astra R2 P1-3: a cordon taint AND pressure condition taints
/// NodeLifecycle added while the controllers ran are reconciled after a
/// restart with `--no-controllers` (stale `unschedulable:NoSchedule` and
/// `disk-pressure:NoSchedule` are lifted on uncordon / `DiskPressure=False`,
/// unrelated custom taints are strictly preserved, and a Pod actually binds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uncordon_under_no_controllers_lifts_a_stale_unschedulable_taint() {
    let custom_key = "example.com/custom";
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "wl-cp", false))
        .await
        .unwrap();
    let admin = Https::admin(&h1);
    update_node(&admin, "wl-cp", |n| {
        n["spec"]["unschedulable"] = json!(true);
        let taints = n["spec"]["taints"].as_array_mut();
        let custom = json!({"key": custom_key, "value": "keep", "effect": "NoSchedule"});
        match taints {
            Some(ts) => {
                if !ts.iter().any(|t| t["key"] == custom_key) {
                    ts.push(custom);
                }
            }
            None => n["spec"]["taints"] = json!([custom]),
        }
    })
    .await;
    let now = rfc3339_time(unix_now());
    let disk_full = json!([
        {
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "set by the test", "lastHeartbeatTime": now, "lastTransitionTime": now,
        },
        {
            "type": "DiskPressure", "status": "True", "reason": "KubeletHasDiskPressure",
            "message": "disk full", "lastHeartbeatTime": now, "lastTransitionTime": now,
        },
    ]);
    set_node_conditions(&admin, "wl-cp", &disk_full).await;
    // F-263: what the embedded kubelet's due status write does to the faked
    // condition when it lands first (seen on a loaded CI runner); the wait
    // below must still converge within the same 45 s bound.
    merge_node_conditions(
        &admin,
        "wl-cp",
        &json!([{
            "type": "DiskPressure", "status": "False", "reason": "KubeletHasNoDiskPressure",
            "message": "kubelet has no disk pressure",
            "lastHeartbeatTime": now, "lastTransitionTime": now,
        }]),
    )
    .await;
    until(
        "NodeLifecycle unschedulable:NoSchedule + disk-pressure:NoSchedule",
        async || {
            merge_node_conditions(&admin, "wl-cp", &disk_full).await;
            let n = admin.get("/api/v1/nodes/wl-cp").await.json;
            (has_taint(&n, TAINT_UNSCHEDULABLE, "NoSchedule")
                && has_taint(&n, TAINT_DISK_PRESSURE, "NoSchedule")
                && has_taint(&n, custom_key, "NoSchedule"))
            .then_some(())
        },
    )
    .await;
    h1.shutdown().await.unwrap();

    let mut cfg = durable(dir.path(), "wl-cp", false);
    cfg.enable_controllers = false;
    let h2 = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&h2);
    let now = rfc3339_time(unix_now());
    set_node_conditions(
        &admin,
        "wl-cp",
        &json!([
            {
                "type": "Ready", "status": "True", "reason": "KubeletReady",
                "message": "set by the test", "lastHeartbeatTime": now, "lastTransitionTime": now,
            },
            {
                "type": "DiskPressure", "status": "False", "reason": "KubeletHasNoDiskPressure",
                "message": "disk ok", "lastHeartbeatTime": now, "lastTransitionTime": now,
            },
        ]),
    )
    .await;
    update_node(&admin, "wl-cp", |n| {
        n["spec"]["unschedulable"] = json!(false);
    })
    .await;
    until(
        "uncordon + DiskPressure=False lifts stale managed taints while keeping custom taint",
        async || {
            let n = admin.get("/api/v1/nodes/wl-cp").await.json;
            (!has_taint(&n, TAINT_UNSCHEDULABLE, "NoSchedule")
                && !has_taint(&n, TAINT_DISK_PRESSURE, "NoSchedule")
                && has_taint(&n, custom_key, "NoSchedule"))
            .then_some(())
        },
    )
    .await;
    // Cordoning and setting DiskPressure again in `--no-controllers` mode
    // mirrors both taints bidirectionally too.
    update_node(&admin, "wl-cp", |n| {
        n["spec"]["unschedulable"] = json!(true);
    })
    .await;
    let disk_full_again = json!([
        {
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "set by the test", "lastHeartbeatTime": now, "lastTransitionTime": now,
        },
        {
            "type": "DiskPressure", "status": "True", "reason": "KubeletHasDiskPressure",
            "message": "disk full again", "lastHeartbeatTime": now, "lastTransitionTime": now,
        },
    ]);
    set_node_conditions(&admin, "wl-cp", &disk_full_again).await;
    until(
        "cordon + DiskPressure=True adds both taints under --no-controllers",
        async || {
            merge_node_conditions(&admin, "wl-cp", &disk_full_again).await;
            let n = admin.get("/api/v1/nodes/wl-cp").await.json;
            (has_taint(&n, TAINT_UNSCHEDULABLE, "NoSchedule")
                && has_taint(&n, TAINT_DISK_PRESSURE, "NoSchedule")
                && has_taint(&n, custom_key, "NoSchedule"))
            .then_some(())
        },
    )
    .await;
    update_node(&admin, "wl-cp", |n| {
        n["spec"]["unschedulable"] = json!(false);
    })
    .await;
    set_node_conditions(
        &admin,
        "wl-cp",
        &json!([
            {
                "type": "Ready", "status": "True", "reason": "KubeletReady",
                "message": "set by the test", "lastHeartbeatTime": now, "lastTransitionTime": now,
            },
            {
                "type": "DiskPressure", "status": "False", "reason": "KubeletHasNoDiskPressure",
                "message": "disk recovered", "lastHeartbeatTime": now, "lastTransitionTime": now,
            },
        ]),
    )
    .await;
    until(
        "uncordon + DiskPressure=False lifts both again",
        async || {
            let n = admin.get("/api/v1/nodes/wl-cp").await.json;
            (!has_taint(&n, TAINT_UNSCHEDULABLE, "NoSchedule")
                && !has_taint(&n, TAINT_DISK_PRESSURE, "NoSchedule")
                && has_taint(&n, custom_key, "NoSchedule"))
            .then_some(())
        },
    )
    .await;
    // A Pod tolerating ONLY the unrelated custom taint (NOT disk-pressure or
    // unschedulable) must actually bind to the recovered node.
    let mut spec = template("wl-after-pressure")["spec"].clone();
    spec["tolerations"] = json!([{
        "key": custom_key,
        "operator": "Equal",
        "value": "keep",
        "effect": "NoSchedule",
    }]);
    admin
        .post(
            &format!("/api/v1/namespaces/{NS}/pods"),
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "wl-after-pressure"},
                "spec": spec,
            }),
        )
        .await
        .expect(201);
    until(
        "Pod binds to recovered node under --no-controllers",
        async || (bound_node(&admin, "wl-after-pressure").await == "wl-cp").then_some(()),
    )
    .await;
    let n = admin.get("/api/v1/nodes/wl-cp").await.expect(200).json;
    assert!(
        has_taint(&n, custom_key, "NoSchedule"),
        "unrelated custom taint must still be preserved: {n}"
    );
    h2.shutdown().await.unwrap();
}

/// Astra R2 P1-1: a joined worker with a fresh `Ready=True` heartbeat (5s old)
/// and an expired Lease (exceeding the 40s grace) stays `Ready=True` without
/// `unreachable` across a durable restart, keeps accepting Lease-only renewals
/// afterwards, and its Pods remain eligible to schedule and run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_ready_heartbeat_survives_restart_with_expired_lease() {
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h1);
    let recent = rfc3339_time(unix_now() - 5);
    register_worker(
        &admin,
        "wl-fresh-cond",
        &json!([{
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "fresh Ready heartbeat", "lastHeartbeatTime": recent,
            "lastTransitionTime": recent,
        }]),
    )
    .await;
    put_lease(&admin, "wl-fresh-cond", unix_now() - 600).await;
    until("wl-fresh-cond Ready and untainted", async || {
        let n = admin.get("/api/v1/nodes/wl-fresh-cond").await.json;
        let untainted = n["spec"]["taints"].as_array().is_none_or(Vec::is_empty);
        (untainted && node_cond(&n, "Ready").is_some_and(|c| c["status"] == "True")).then_some(())
    })
    .await;
    // Schedule and mark a Pod Running/Ready on wl-fresh-cond before restart.
    pod_for(&admin, "wl-pre-pod", "wl-fresh-cond").await;
    until("wl-pre-pod bound to wl-fresh-cond", async || {
        (bound_node(&admin, "wl-pre-pod").await == "wl-fresh-cond").then_some(())
    })
    .await;
    let pod_path = format!("/api/v1/namespaces/{NS}/pods/wl-pre-pod");
    for _ in 0..20 {
        let mut p = admin.get(&pod_path).await.expect(200).json;
        p["status"]["phase"] = json!("Running");
        p["status"]["conditions"] = json!([{
            "type": "Ready", "status": "True",
            "lastTransitionTime": rfc3339_time(unix_now()),
        }]);
        let r = admin.put(&format!("{pod_path}/status"), &p).await;
        if r.code == 200 {
            break;
        }
        assert_eq!(r.code, 409, "{}", r.text);
    }
    // Refresh Ready=True 5s old right before shutdown while Lease stays expired.
    let recent = rfc3339_time(unix_now() - 5);
    set_node_conditions(
        &admin,
        "wl-fresh-cond",
        &json!([{
            "type": "Ready", "status": "True", "reason": "KubeletReady",
            "message": "fresh Ready heartbeat", "lastHeartbeatTime": recent,
            "lastTransitionTime": recent,
        }]),
    )
    .await;
    h1.shutdown().await.unwrap();

    let h2 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h2);
    // Startup barrier has already run: worker must STILL be Ready=True and untainted.
    let n = admin
        .get("/api/v1/nodes/wl-fresh-cond")
        .await
        .expect(200)
        .json;
    assert_eq!(
        node_cond(&n, "Ready").and_then(|c| c["status"].as_str()),
        Some("True"),
        "fresh Ready=True worker was wrongly marked Unknown on restart: {n}"
    );
    assert!(
        !has_taint(&n, TAINT_UNREACHABLE, "NoSchedule"),
        "fresh Ready=True worker was wrongly tainted unreachable: {n}"
    );

    // Lease-only renewals after restart (zero nodes/status writes): worker
    // stays Ready=True without unreachable, new Pods bind, pre-existing Pod
    // stays Ready and is never evicted.
    put_lease(&admin, "wl-fresh-cond", unix_now()).await;
    pod_for(&admin, "wl-post-pod", "wl-fresh-cond").await;
    until("wl-post-pod binds to wl-fresh-cond", async || {
        put_lease(&admin, "wl-fresh-cond", unix_now()).await;
        (bound_node(&admin, "wl-post-pod").await == "wl-fresh-cond").then_some(())
    })
    .await;
    let hold_until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < hold_until {
        put_lease(&admin, "wl-fresh-cond", unix_now()).await;
        let n = admin
            .get("/api/v1/nodes/wl-fresh-cond")
            .await
            .expect(200)
            .json;
        assert_eq!(
            node_cond(&n, "Ready").and_then(|c| c["status"].as_str()),
            Some("True"),
            "{n}"
        );
        assert!(!has_taint(&n, TAINT_UNREACHABLE, "NoSchedule"), "{n}");
        assert!(!has_taint(&n, TAINT_UNREACHABLE, "NoExecute"), "{n}");
        assert!(!has_taint(&n, TAINT_NOT_READY, "NoSchedule"), "{n}");
        let p = admin.get(&pod_path).await.expect(200).json;
        assert!(
            p["metadata"]["deletionTimestamp"].is_null(),
            "pre-existing Pod on healthy worker was deleted: {p}"
        );
        assert_eq!(
            node_cond(&p, "Ready").and_then(|c| c["status"].as_str()),
            Some("True"),
            "pre-existing Pod on healthy worker was marked not Ready: {p}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    h2.shutdown().await.unwrap();
}

/// Astra R2 P1-2: an externally owned condition (`NetworkUnavailable=True`
/// with its custom reason and message) and its `network-unavailable:NoSchedule`
/// taint survive an expired-heartbeat restart outage AND subsequent
/// `Ready=True` recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_unavailable_survives_expired_worker_restart_and_recovery() {
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h1);
    let long_ago = "2020-01-01T00:00:00Z";
    let net_cond = json!({
        "type": "NetworkUnavailable",
        "status": "True",
        "reason": "NoRouteCreated",
        "message": "route controller has not configured a route",
        "lastHeartbeatTime": long_ago,
        "lastTransitionTime": long_ago,
    });
    register_worker(
        &admin,
        "wl-net",
        &json!([
            {
                "type": "Ready", "status": "True", "reason": "KubeletReady",
                "message": "set by the test", "lastHeartbeatTime": long_ago,
                "lastTransitionTime": long_ago,
            },
            net_cond,
        ]),
    )
    .await;
    put_lease(&admin, "wl-net", unix_now() - 600).await;
    until(
        "wl-net Ready with network-unavailable:NoSchedule taint",
        async || {
            let n = admin.get("/api/v1/nodes/wl-net").await.json;
            (!has_taint(&n, TAINT_NOT_READY, "NoSchedule")
                && has_taint(&n, TAINT_NETWORK_UNAVAILABLE, "NoSchedule"))
            .then_some(())
        },
    )
    .await;
    h1.shutdown().await.unwrap();

    let h2 = SingleNodeServer::start(durable(dir.path(), "wl-cp", true))
        .await
        .unwrap();
    let admin = Https::admin(&h2);
    let assert_net_intact = |n: &Value, ctx: &str| {
        let c = node_cond(n, "NetworkUnavailable")
            .unwrap_or_else(|| panic!("{ctx}: NetworkUnavailable missing: {n}"));
        assert_eq!(c["status"], "True", "{ctx}: {c}");
        assert_eq!(c["reason"], "NoRouteCreated", "{ctx}: {c}");
        assert_eq!(
            c["message"], "route controller has not configured a route",
            "{ctx}: {c}"
        );
        assert!(
            has_taint(n, TAINT_NETWORK_UNAVAILABLE, "NoSchedule"),
            "{ctx}: network-unavailable:NoSchedule dropped: {n}"
        );
    };

    // Immediately after startup barrier: Ready is Unknown + unreachable:NoSchedule,
    // while NetworkUnavailable=True and network-unavailable:NoSchedule survive.
    let n = admin.get("/api/v1/nodes/wl-net").await.expect(200).json;
    assert_eq!(
        node_cond(&n, "Ready").and_then(|c| c["status"].as_str()),
        Some("Unknown"),
        "{n}"
    );
    assert!(has_taint(&n, TAINT_UNREACHABLE, "NoSchedule"), "{n}");
    assert_net_intact(&n, "after startup barrier");

    // NodeLifecycle runs and adds unreachable:NoExecute while keeping NetworkUnavailable intact.
    until(
        "NodeLifecycle unreachable:NoExecute on wl-net",
        async || {
            let n = admin.get("/api/v1/nodes/wl-net").await.json;
            has_taint(&n, TAINT_UNREACHABLE, "NoExecute").then_some(())
        },
    )
    .await;
    let n = admin.get("/api/v1/nodes/wl-net").await.expect(200).json;
    assert_net_intact(&n, "after NodeLifecycle outage sync");

    // Kubelet recovers: renews Lease and posts Ready=True while preserving
    // foreign conditions (as kubelet merge_conditions does).
    let now = rfc3339_time(unix_now());
    put_lease(&admin, "wl-net", unix_now()).await;
    set_node_conditions(
        &admin,
        "wl-net",
        &json!([
            {
                "type": "Ready", "status": "True", "reason": "KubeletReady",
                "message": "kubelet recovered", "lastHeartbeatTime": now,
                "lastTransitionTime": now,
            },
            net_cond,
        ]),
    )
    .await;
    until(
        "wl-net recovers Ready=True without unreachable taints",
        async || {
            let n = admin.get("/api/v1/nodes/wl-net").await.json;
            (node_cond(&n, "Ready").is_some_and(|c| c["status"] == "True")
                && !has_taint(&n, TAINT_UNREACHABLE, "NoSchedule")
                && !has_taint(&n, TAINT_UNREACHABLE, "NoExecute"))
            .then_some(())
        },
    )
    .await;
    let n = admin.get("/api/v1/nodes/wl-net").await.expect(200).json;
    assert_net_intact(&n, "after Ready=True recovery");
    h2.shutdown().await.unwrap();
}

/// Astra R1 P1-4: revoking the `system:rk-controller-manager`
/// ClusterRoleBinding never turns into a control-plane outage: restarted
/// with controllers enabled under a NEW node name (whose admission-added
/// `not-ready` taint NodeLifecycle can no longer clear), the server still
/// starts, serves HTTPS and reports its Ready node schedulable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_controller_manager_binding_does_not_block_startup() {
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "wl-a", false))
        .await
        .unwrap();
    let admin = Https::admin(&h1);
    admin
        .delete(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-controller-manager",
        )
        .await
        .expect(200);
    h1.shutdown().await.unwrap();

    let h2 = SingleNodeServer::start(durable(dir.path(), "wl-b", false))
        .await
        .expect("startup must not depend on the controller-manager binding");
    let admin = Https::admin(&h2);
    assert_eq!(
        admin
            .get("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-controller-manager")
            .await
            .code,
        404,
        "the revoked binding stays revoked"
    );
    assert_eq!(admin.get("/readyz").await.code, 200);
    let n = admin.get("/api/v1/nodes/wl-b").await.expect(200).json;
    assert!(!has_taint(&n, TAINT_NOT_READY, "NoSchedule"), "{n}");
    h2.shutdown().await.unwrap();
}

/// A2-W2-6: shipped-server verification of:
/// 1. CRD WITH `/scale`: Disruption resolves the CR `/scale` owner through
///    PR #7 discovery + loopback JSON fallback (`expectedPods=4, desiredHealthy=2`).
/// 2. CRD WITHOUT `/scale`: `set_scale_lookup` wired in `start_core_controllers`
///    distinguishes missing `/scale` (`disruption.go:394-401`) and emits a
///    `Warning/CalculateExpectedPodCountFailed` Event citing `does not implement
///    the scale subresource`.
/// 3. PDB `UnmanagedPods` Warning Events are deduplicated by `EventCorrelator`
///    into one `core/v1` Event with `count >= 2` and `series == null`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_w2_6_crd_scale_lookup_and_pdb_event_dedup_in_shipped_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&h);

    // 1. CRD WITH `/scale`.
    admin
        .post(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &json!({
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
            }),
        )
        .await
        .expect(201);

    // 2. CRD WITHOUT `/scale`.
    admin
        .post(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "noscales.example.com"},
                "spec": {
                    "group": "example.com",
                    "names": {"plural": "noscales", "singular": "noscale", "kind": "NoScale"},
                    "scope": "Namespaced",
                    "versions": [{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {"openAPIV3Schema": {"type": "object"}}
                    }]
                }
            }),
        )
        .await
        .expect(201);

    until(
        "example.com/v1 discovery serves widgets/scale and noscales",
        || async {
            let r = admin.get("/apis/example.com/v1").await;
            if r.code != 200 {
                return None;
            }
            let rs = r.json["resources"].as_array()?;
            (rs.iter().any(|x| x["name"] == "widgets/scale")
                && rs.iter().any(|x| x["name"] == "noscales"))
            .then_some(())
        },
    )
    .await;

    let w_uid = admin
        .post(
            "/apis/example.com/v1/namespaces/default/widgets",
            &json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "w1"},
                "spec": {"replicas": 4}
            }),
        )
        .await
        .expect(201)
        .json["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();
    let ns_uid = admin
        .post(
            "/apis/example.com/v1/namespaces/default/noscales",
            &json!({
                "apiVersion": "example.com/v1",
                "kind": "NoScale",
                "metadata": {"name": "ns1"}
            }),
        )
        .await
        .expect(201)
        .json["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pod + PDB for Widget (with /scale).
    admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "w1-pod",
                    "labels": {"app": "w1"},
                    "ownerReferences": [{
                        "apiVersion": "example.com/v1",
                        "kind": "Widget",
                        "name": "w1",
                        "uid": w_uid,
                        "controller": true
                    }]
                },
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
            &json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "w1-pdb"},
                "spec": {
                    "minAvailable": "50%",
                    "selector": {"matchLabels": {"app": "w1"}}
                }
            }),
        )
        .await
        .expect(201);

    // Pod + PDB for NoScale (without /scale).
    admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "ns1-pod",
                    "labels": {"app": "ns1"},
                    "ownerReferences": [{
                        "apiVersion": "example.com/v1",
                        "kind": "NoScale",
                        "name": "ns1",
                        "uid": ns_uid,
                        "controller": true
                    }]
                },
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
            &json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "ns1-pdb"},
                "spec": {
                    "minAvailable": "50%",
                    "selector": {"matchLabels": {"app": "ns1"}}
                }
            }),
        )
        .await
        .expect(201);

    // Unmanaged pod + PDB to verify EventCorrelator deduplication.
    admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "unm-pod", "labels": {"app": "unm-dedup"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
            &json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "unm-pdb"},
                "spec": {
                    "minAvailable": "50%",
                    "selector": {"matchLabels": {"app": "unm-dedup"}}
                }
            }),
        )
        .await
        .expect(201);

    until("Disruption resolves Widget /scale", || async {
        let r = admin
            .get("/apis/policy/v1/namespaces/default/poddisruptionbudgets/w1-pdb")
            .await
            .expect(200)
            .json;
        let s = &r["status"];
        (s["expectedPods"] == 4
            && s["desiredHealthy"] == 2
            && s["conditions"]
                .as_array()
                .is_some_and(|cs| cs.iter().any(|c| c["reason"] == "InsufficientPods")))
        .then_some(())
    })
    .await;

    until(
        "Disruption reports NoScaleSubresource for NoScale CRD",
        || async {
            let evs = admin
                .get("/api/v1/namespaces/default/events")
                .await
                .expect(200)
                .json;
            evs["items"].as_array()?.iter().find_map(|e| {
                (e["involvedObject"]["name"] == "ns1-pdb"
                    && e["reason"] == "CalculateExpectedPodCountFailed"
                    && e["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("does not implement the scale subresource")))
                .then_some(())
            })
        },
    )
    .await;

    // Trigger a second sync on unm-pdb so EventCorrelator deduplicates to count >= 2.
    until("first UnmanagedPods event recorded", || async {
        let evs = admin
            .get("/api/v1/namespaces/default/events")
            .await
            .expect(200)
            .json;
        evs["items"].as_array()?.iter().find_map(|e| {
            (e["involvedObject"]["name"] == "unm-pdb" && e["reason"] == "UnmanagedPods")
                .then_some(())
        })
    })
    .await;
    // The disruption controller writes this PDB's status concurrently.
    let unm = "/apis/policy/v1/namespaces/default/poddisruptionbudgets/unm-pdb";
    let (code, resp) = retry_on_conflict(
        "annotate unm-pdb",
        async || admin.get(unm).await.expect(200).json,
        |pdb| pdb["metadata"]["annotations"] = json!({"resync": "1"}),
        async |pdb| {
            let r = admin.put(unm, pdb).await;
            (r.code, r.json)
        },
    )
    .await;
    assert_eq!(code, 200, "{resp}");
    let ev = until("UnmanagedPods event deduplicated to count >= 2", || async {
        let evs = admin
            .get("/api/v1/namespaces/default/events")
            .await
            .expect(200)
            .json;
        let matching: Vec<&Value> = evs["items"]
            .as_array()?
            .iter()
            .filter(|e| {
                e["involvedObject"]["name"] == "unm-pdb"
                    && e["reason"] == "UnmanagedPods"
                    && e["type"] == "Warning"
            })
            .collect();
        (matching.len() == 1 && matching[0]["count"].as_i64().unwrap_or(0) >= 2)
            .then(|| matching[0].clone())
    })
    .await;
    assert!(
        ev["series"].is_null(),
        "legacy Event must not set series: {ev}"
    );

    h.shutdown().await.unwrap();
}

/// REG-1 verification (NOT-REPRO): pre-seeding a durable Node with `Ready=True`
/// and `node.kubernetes.io/not-ready:NoSchedule` (plus a user taint) with
/// `system:rk-controller-manager` revoked exercises `LOCAL_NOT_READY_FALLBACK`
/// (`server.rs:2269-2316`) and confirms:
/// 1. `wait_node_schedulable` only clears `node.kubernetes.io/not-ready:NoSchedule`
///    after `kubelet.is_healthy_and_published() && node_is_ready(&node.0)` and
///    only returns `Ok` once the taint is actually removed from storage (matching
///    pre-`7967ea5f` `49a26e75` `controllers.rs:568-576`);
/// 2. unrelated user taints (`example.com/custom:NoSchedule`) are preserved;
/// 3. an unready Node (`Ready=False`) carrying `not-ready:NoSchedule` never has
///    its taint cleared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reg1_not_ready_fallback_preserves_readiness_gate_and_user_taints() {
    let dir = TempDir::new().unwrap();
    let h1 = SingleNodeServer::start(durable(dir.path(), "reg1-n", false))
        .await
        .unwrap();
    let admin = Https::admin(&h1);

    // Seed an unready Node with `not-ready:NoSchedule` that must keep its taint.
    admin
        .post(
            "/api/v1/nodes",
            &json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {"name": "reg1-unready"},
                "spec": {
                    "taints": [{"key": TAINT_NOT_READY, "effect": "NoSchedule"}],
                },
            }),
        )
        .await
        .expect(201);
    set_ready(&admin, "reg1-unready", "False").await;

    // Revoke controller-manager binding so NodeLifecycle cannot clear taints on
    // restart, forcing `wait_node_schedulable` through `LOCAL_NOT_READY_FALLBACK`.
    admin
        .delete(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-controller-manager",
        )
        .await
        .expect(200);
    // Wait until RBAC syncer observes the deletion, then pre-seed `reg1-n`
    // (already `Ready=True`) with `not-ready:NoSchedule` + a user taint.
    until(
        "reg1-n keeps pre-seeded not-ready taint before shutdown",
        || async {
            let mut n = admin.get("/api/v1/nodes/reg1-n").await.expect(200).json;
            n["spec"]["taints"] = json!([
                {"key": TAINT_NOT_READY, "effect": "NoSchedule"},
                {"key": "example.com/custom", "value": "keep", "effect": "NoSchedule"},
            ]);
            if admin.put("/api/v1/nodes/reg1-n", &n).await.code != 200 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            let check = admin.get("/api/v1/nodes/reg1-n").await.expect(200).json;
            (has_taint(&check, TAINT_NOT_READY, "NoSchedule")
                && has_taint(&check, "example.com/custom", "NoSchedule")
                && node_cond(&check, "Ready").is_some_and(|c| c["status"] == "True"))
            .then_some(())
        },
    )
    .await;
    h1.shutdown().await.unwrap();

    // Restart with controllers enabled on the same durable data dir.
    let h2 = SingleNodeServer::start(durable(dir.path(), "reg1-n", false))
        .await
        .expect("Ready=True local node clears stale not-ready taint via fallback");
    let admin = Https::admin(&h2);
    assert_eq!(admin.get("/readyz").await.code, 200);

    let local = admin.get("/api/v1/nodes/reg1-n").await.expect(200).json;
    assert!(
        node_cond(&local, "Ready").is_some_and(|c| c["status"] == "True"),
        "local node must be Ready=True: {local}"
    );
    assert!(
        !has_taint(&local, TAINT_NOT_READY, "NoSchedule"),
        "not-ready:NoSchedule must actually be removed from storage before startup returns: {local}"
    );
    assert!(
        has_taint(&local, "example.com/custom", "NoSchedule"),
        "fallback must preserve unrelated user taints: {local}"
    );

    let unready = admin
        .get("/api/v1/nodes/reg1-unready")
        .await
        .expect(200)
        .json;
    assert!(
        has_taint(&unready, TAINT_NOT_READY, "NoSchedule"),
        "unready node must keep not-ready:NoSchedule: {unready}"
    );
    h2.shutdown().await.unwrap();
}
