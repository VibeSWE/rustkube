//! F-326 D29 on the shipped HA binary (agent join, with and without
//! `--no-controllers`): a joined worker imported from before a durable
//! restart of every voter (untainted, `Ready=True` and its Lease ten
//! minutes old, an admission policy refusing every taint on it) is no
//! candidate for any scheduler term (after the restart, and after the
//! scheduler moves to another voter) until that term sees its Lease
//! renewed; then a Pod pinned to it binds there.

use super::*;

const TOKEN: &str = "abcdef.0123456789abcdef";
const W: &str = "d29-w";
const POLICY: &str = "d29-hold-barrier";
const VAP: &str = "/apis/admissionregistration.k8s.io/v1";
const NODE: &str = "/api/v1/nodes/d29-w";
const LEASE: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/d29-w";
const SCHED_LEASE: &str =
    "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-scheduler";
const PODS: &str = "/api/v1/namespaces/default/pods";

struct Api<'a> {
    kc: &'a AdminKubeconfig,
}

impl Api<'_> {
    /// `(code, body)` of one request, `None` on a transport error.
    async fn call(
        &self,
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Option<(u16, String)> {
        let creds = Some((
            self.kc.client_cert_pem.as_str(),
            self.kc.client_key_pem.as_str(),
        ));
        let body = body.map(Value::to_string);
        Box::pin(https_call(
            addr,
            method,
            path,
            &self.kc.ca_cert_pem,
            creds,
            None,
            body.as_deref().map(str::as_bytes),
        ))
        .await
        .ok()
        .map(|(code, _, body)| (code, body))
    }

    async fn get(&self, addr: SocketAddr, path: &str) -> Value {
        let res = Box::pin(self.call(addr, "GET", path, None)).await;
        match res {
            Some((200, body)) => serde_json::from_str(&body).unwrap(),
            other => panic!("GET {path}: {other:?}"),
        }
    }

    async fn post(&self, addr: SocketAddr, path: &str, body: &Value) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let res = Box::pin(self.call(addr, "POST", path, Some(body))).await;
            if matches!(res, Some((201, _))) {
                return;
            }
            assert!(Instant::now() < deadline, "POST {path}: {res:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Read-modify-write of `path` until it lands (conflicts retried).
    async fn modify(&self, addr: SocketAddr, path: &str, edit: impl Fn(&mut Value)) {
        for _ in 0..20 {
            let mut obj = Box::pin(self.get(addr, path)).await;
            edit(&mut obj);
            match Box::pin(self.call(addr, "PUT", path, Some(&obj))).await {
                Some((200, _)) => return,
                Some((409, _)) => {}
                other => panic!("PUT {path}: {other:?}"),
            }
        }
        panic!("PUT {path}: conflicts never ended");
    }

    /// The Pod's `spec.nodeName` (empty while pending or unreadable).
    async fn bound_to(&self, addr: SocketAddr) -> String {
        let path = format!("{PODS}/to-d29-w");
        match Box::pin(self.call(addr, "GET", &path, None)).await {
            Some((200, body)) => {
                serde_json::from_str::<Value>(&body).unwrap_or_default()["spec"]["nodeName"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned()
            }
            _ => String::new(),
        }
    }

    /// Asserts the Pod stays unbound for `secs` seconds.
    async fn stays_pending(&self, addr: SocketAddr, secs: u64, case: &str) {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            let node = Box::pin(self.bound_to(addr)).await;
            assert!(
                node.is_empty(),
                "D29 {case}: the Pod bound to {node} before this scheduler term saw a renewal"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The voter id holding the `kube-scheduler` Lease.
    async fn scheduler_holder(&self, addr: SocketAddr) -> Option<u64> {
        let (code, body) = Box::pin(self.call(addr, "GET", SCHED_LEASE, None)).await?;
        (code == 200).then_some(())?;
        let lease = serde_json::from_str::<Value>(&body).ok()?;
        lease["spec"]["holderIdentity"]
            .as_str()?
            .strip_prefix("node-")?
            .split('-')
            .next()?
            .parse()
            .ok()
    }
}

fn unix_now() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    i64::try_from(now).unwrap()
}

fn spawn_voters(cluster: &mut HaCluster, controllers: bool, round: u32) {
    let mut extra = vec!["--bootstrap-token", TOKEN];
    if !controllers {
        extra.push("--no-controllers");
    }
    for id in [1u64, 2, 3] {
        let child = cluster.spawn_voter_logged(
            id,
            &cluster.kms_args,
            &extra,
            &format!("d29-voter-{id}-{controllers}-{round}"),
        );
        cluster.procs.insert(id, child);
    }
}

/// Imports `d29-w` as a worker from before the restart: untainted (the
/// policy refuses every taint on it from then on), `Ready=True` and its
/// Lease ten minutes old, with capacity.
async fn import_worker(api: &Api<'_>, addr: SocketAddr, case: &str) {
    let policy = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": POLICY},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [""], "apiVersions": ["v1"],
                "operations": ["UPDATE"], "resources": ["nodes"]
            }]},
            "validations": [{
                "expression": "object.metadata.name != 'd29-w' || !has(object.spec.taints) || size(object.spec.taints) == 0",
                "message": "d29: taint refused"
            }]
        }
    });
    let binding = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": POLICY},
        "spec": {"policyName": POLICY, "validationActions": ["Deny"]}
    });
    Box::pin(api.post(addr, &format!("{VAP}/validatingadmissionpolicies"), &policy)).await;
    Box::pin(api.post(
        addr,
        &format!("{VAP}/validatingadmissionpolicybindings"),
        &binding,
    ))
    .await;
    let node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": W, "labels": {"kubernetes.io/hostname": W}},
    });
    Box::pin(api.post(addr, "/api/v1/nodes", &node)).await;
    // The policy is active once it refuses a taint on d29-w; then the
    // taints `TaintNodesByCondition` added are cleared (allowed).
    let deadline = Instant::now() + Duration::from_secs(20);
    for i in 0.. {
        let mut probe = Box::pin(api.get(addr, NODE)).await;
        probe["spec"]["taints"] =
            json!([{"key": "d29.example/probe", "value": format!("{i}"), "effect": "NoSchedule"}]);
        let res = Box::pin(api.call(addr, "PUT", NODE, Some(&probe))).await;
        if res
            .as_ref()
            .is_some_and(|(_, b)| b.contains("d29: taint refused"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{case}: the policy never refused a taint on d29-w: {res:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Box::pin(api.modify(addr, NODE, |n| {
        n["spec"].as_object_mut().unwrap().remove("taints");
    }))
    .await;
    let old = unix_now() - 600;
    let old_time = rk_api_meta::Time::from_unix_seconds(old).to_string();
    Box::pin(api.modify(addr, &format!("{NODE}/status"), |n| {
        n["status"]["conditions"] = json!([{
            "type": "Ready", "status": "True",
            "lastHeartbeatTime": old_time, "lastTransitionTime": old_time,
            "reason": "KubeletReady", "message": "kubelet is posting ready status"
        }]);
        let res = json!({"cpu": "4", "memory": "8Gi", "pods": "110"});
        n["status"]["allocatable"] = res.clone();
        n["status"]["capacity"] = res;
    }))
    .await;
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": W, "namespace": "kube-node-lease"},
        "spec": {
            "holderIdentity": W,
            "leaseDurationSeconds": 40,
            "renewTime": rk_api_meta::MicroTime::from_unix(old, 0).to_string(),
        }
    });
    Box::pin(api.post(
        addr,
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
        &lease,
    ))
    .await;
    let w = Box::pin(api.get(addr, NODE)).await;
    assert!(
        w["spec"]["taints"].as_array().is_none_or(Vec::is_empty),
        "{case}: d29-w untainted: {w}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d29_no_scheduler_term_trusts_an_imported_worker_before_its_renewal() {
    for controllers in [false, true] {
        let case = format!("controllers={controllers}");
        let mut cluster =
            HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
        spawn_voters(&mut cluster, controllers, 0);
        let kc_deadline = Instant::now() + Duration::from_secs(15);
        while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
            assert!(Instant::now() < kc_deadline, "admin.kubeconfig not written");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let kc = cluster.load_admin_kubeconfig(1);
        let api = Api { kc: &kc };
        let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
        Box::pin(import_worker(&api, cluster.api_addrs[&leader], &case)).await;

        // A durable restart of every voter: the new scheduler term
        // snapshots d29-w.
        for id in [1u64, 2, 3] {
            cluster.kill_node(id);
        }
        spawn_voters(&mut cluster, controllers, 1);
        let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
        let addr = cluster.api_addrs[&leader];
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "to-d29-w", "namespace": "default"},
            "spec": {
                "nodeSelector": {"kubernetes.io/hostname": W},
                "automountServiceAccountToken": false,
                "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10"}]
            }
        });
        Box::pin(api.post(addr, PODS, &pod)).await;
        Box::pin(api.stays_pending(addr, 8, &format!("{case} after the restart"))).await;

        // The scheduler moves to another voter: that term holds d29-w too.
        let deadline = Instant::now() + Duration::from_secs(15);
        let holder = loop {
            if let Some(id) = Box::pin(api.scheduler_holder(addr)).await {
                break id;
            }
            assert!(
                Instant::now() < deadline,
                "{case}: no scheduler Lease holder"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        cluster.kill_node(holder);
        let addr = [1u64, 2, 3]
            .into_iter()
            .find(|id| *id != holder)
            .map(|id| cluster.api_addrs[&id])
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let now = Box::pin(api.scheduler_holder(addr)).await;
            if now.is_some_and(|id| id != holder) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{case}: the scheduler Lease never moved off voter {holder}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Box::pin(api.stays_pending(addr, 8, &format!("{case} after the scheduler moved"))).await;

        // A renewal this term sees releases d29-w.
        let renewed = rk_api_meta::MicroTime::from_unix(unix_now(), 500_000_000).to_string();
        Box::pin(api.modify(addr, LEASE, |l| {
            l["spec"]["renewTime"] = json!(renewed);
        }))
        .await;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let node = Box::pin(api.bound_to(addr)).await;
            if node == W {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "D29 {case}: the Pod never bound to d29-w after its renewal ({node:?})"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}
