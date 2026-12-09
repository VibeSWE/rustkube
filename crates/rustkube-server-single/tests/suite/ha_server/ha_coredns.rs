//! F-104: a 3-voter HA control plane (`--disable-agent`, workers join later)
//! gets the cluster DNS add-on from the elected controller manager.
//!
//! 1. `kube-system/deployments/coredns`, `services/kube-dns` (at the
//!    `--cluster-dns` ClusterIP) and `ClusterRole/system:coredns` appear, created
//!    exactly once (one `201` across all three voters' audit rings) by
//!    `system:rk-bootstrap`.
//! 2. A voter that takes over the Lease re-checks and leaves the objects alone;
//!    one that takes over after the Deployment was deleted re-creates it.
//! 3. `--no-coredns`: nothing is created.

use rustkube_server_single::{HaClusterConfig, ServerHandle, ServerStore, StorageMode, WalTuning};

use super::*;

type Voter = ServerHandle<ServerStore>;

const DEP: &str = "/apis/apps/v1/namespaces/kube-system/deployments/coredns";
const SVC: &str = "/api/v1/namespaces/kube-system/services/kube-dns";
const ROLE: &str = "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:coredns";

async fn boot(root: &Path, coredns: bool) -> Vec<Voter> {
    let pki_dir = root.join("pki");
    let out = Command::new(BIN)
        .args(["ha-pki", "--out"])
        .arg(&pki_dir)
        .args(["--voters", "1,2,3"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ha-pki: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raft: BTreeMap<u64, SocketAddr> = (1..=3).map(|id| (id, free_addr())).collect();
    let cfg = |id: u64| {
        let mut cfg = ServerConfig::for_tests(root.join(format!("node-{id}")));
        cfg.node_name = format!("cp-{id}");
        cfg.bind_addr = free_addr();
        cfg.metrics_bind_addr = None;
        cfg.disable_agent = true;
        cfg.enable_controllers = true;
        cfg.coredns = coredns;
        cfg.audit_capacity = 1 << 18;
        cfg.storage = StorageMode::Durable;
        cfg.pki_dir = Some(pki_dir.clone());
        cfg.wal = WalTuning {
            segment_bytes: 4 << 20,
            slots: 4,
            sync: rustkube_server_single::WalSync::Fdatasync,
            allow_volatile: true,
        };
        cfg.ha = Some(HaClusterConfig {
            node_id: id,
            initial_cluster: raft.clone(),
            tick: Duration::from_millis(50),
            lease_duration: Duration::from_secs(2),
            renew_deadline: Duration::from_millis(1500),
            retry_period: Duration::from_millis(400),
            ..HaClusterConfig::default()
        });
        cfg
    };
    let (r1, r2, r3) = tokio::join!(
        Box::pin(ControlPlaneServer::start(cfg(1))),
        Box::pin(ControlPlaneServer::start(cfg(2))),
        Box::pin(ControlPlaneServer::start(cfg(3))),
    );
    let hs = vec![r1.unwrap(), r2.unwrap(), r3.unwrap()];
    let deadline = Instant::now() + Duration::from_secs(30);
    while !hs.iter().all(Voter::is_ready) || leading(&hs).is_none() {
        assert!(
            Instant::now() < deadline,
            "HA cluster never ready + leading"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    hs
}

/// Index of the voter holding the controller-manager Lease.
fn leading(hs: &[Voter]) -> Option<usize> {
    hs.iter().position(Voter::controllers_leading)
}

async fn get(h: &Voter, path: &str) -> (u16, Value) {
    let kc = AdminKubeconfig::parse_yaml(&std::fs::read_to_string(h.kubeconfig_path()).unwrap())
        .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, _, body) = https_call(
        h.local_addr(),
        "GET",
        path,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    (code, serde_json::from_str(&body).unwrap_or(Value::Null))
}

async fn delete(h: &Voter, path: &str) -> u16 {
    let kc = AdminKubeconfig::parse_yaml(&std::fs::read_to_string(h.kubeconfig_path()).unwrap())
        .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    https_call(
        h.local_addr(),
        "DELETE",
        path,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap()
    .0
}

/// Successful creates of the add-on Deployment across every voter's audit ring.
fn deployment_creates(hs: &[Voter]) -> usize {
    hs.iter()
        .flat_map(|h| h.audit().snapshot())
        .filter(|r| {
            r.verb == "create"
                && r.resource == "deployments"
                && r.namespace == "kube-system"
                && r.status_code == 201
        })
        .inspect(|r| assert_eq!(r.username, "system:rk-bootstrap", "{r:?}"))
        .count()
}

/// `true` once any voter's audit ring holds the add-on's successful write of
/// `resource`/`name` (a `POST` create or the named create-on-update `PUT`),
/// recorded after the write was acknowledged.
///
/// F-172: the add-on objects are created CONCURRENTLY (one task each,
/// `coredns::ensure`), so seeing the Deployment says nothing about the
/// ClusterRole or the Service; only their own acknowledged writes do. After
/// one, a GET through ANY voter must see the object (linearizable read).
fn acked_write(hs: &[Voter], resource: &str, name: &str) -> bool {
    hs.iter().any(|h| {
        h.audit().any(|r| {
            matches!(r.verb.as_str(), "create" | "update")
                && r.resource == resource
                && r.name == name
                && r.username == "system:rk-bootstrap"
                && matches!(r.status_code, 200 | 201)
        })
    })
}

/// Waits (bounded) for [`acked_write`].
async fn until_acked(hs: &[Voter], resource: &str, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !acked_write(hs, resource, name) {
        assert!(
            Instant::now() < deadline,
            "{resource}/{name} write never acknowledged"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `true` once voter `h`'s add-on reconcile looked at the Deployment.
fn reconcile_checked(h: &Voter) -> bool {
    h.audit().any(|r| {
        r.verb == "get"
            && r.resource == "deployments"
            && r.name == "coredns"
            && r.username == "system:rk-bootstrap"
            && r.status_code == 200
    })
}

/// Polls the add-on Deployment until it exists with a uid other than `not`.
async fn until_present(h: &Voter, not: &str, what: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, body) = get(h, DEP).await;
        if code == 200 && body["metadata"]["uid"] != not {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: Deployment never appeared ({code})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Moves Raft leadership (and with it the controller-manager Lease) to `to`.
async fn hand_over(hs: &[Voter], to: usize) {
    let target = u64::try_from(to + 1).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !hs[to].controllers_leading() {
        assert!(
            Instant::now() < deadline,
            "voter {target} never took the Lease"
        );
        let raft_leader = hs[to].ha_store().unwrap().leader_hint();
        if raft_leader != target {
            if let Some(cur) = hs
                .iter()
                .find(|h| h.ha_store().unwrap().id() == raft_leader)
            {
                let _moved = cur.ha_store().unwrap().transfer_leadership(target).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_elected_controller_manager_reconciles_coredns_once_and_on_takeover() {
    let root = TempDir::new().unwrap();
    let hs = Box::pin(boot(root.path(), true)).await;
    let first = leading(&hs).unwrap();

    let dep = until_present(&hs[0], "", "first term").await;
    let uid = dep["metadata"]["uid"].as_str().unwrap().to_owned();
    // F-172: each object only after its own acknowledged write; then any
    // voter must serve it at once.
    until_acked(&hs, "services", "kube-dns").await;
    until_acked(&hs, "clusterroles", "system:coredns").await;
    let (code, svc) = get(&hs[1], SVC).await;
    assert_eq!(code, 200, "{svc}");
    assert_eq!(
        svc["spec"]["clusterIP"], "10.96.0.10",
        "--cluster-dns default"
    );
    assert_eq!(svc["metadata"]["labels"]["rustkube.io/addon"], "coredns");
    let (code, role) = get(&hs[2], ROLE).await;
    assert_eq!(code, 200, "{role}");
    assert_eq!(deployment_creates(&hs), 1, "exactly one voter created it");

    // Takeover with the add-on present: re-checked, left alone.
    let second = (first + 1) % 3;
    hand_over(&hs, second).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !reconcile_checked(&hs[second]) {
        assert!(
            Instant::now() < deadline,
            "new Lease holder never reconciled"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, dep) = get(&hs[0], DEP).await;
    assert_eq!(dep["metadata"]["uid"], uid.as_str());
    assert_eq!(deployment_creates(&hs), 1, "takeover never re-creates");

    // Takeover with the Deployment gone: the new holder repairs it.
    let code = delete(&hs[0], DEP).await;
    assert!(matches!(code, 200 | 202), "DELETE {code}");
    let third = (second + 1) % 3;
    hand_over(&hs, third).await;
    let _repaired = until_present(&hs[0], &uid, "repair").await;
    assert_eq!(deployment_creates(&hs), 2);

    for h in hs {
        h.shutdown().await.unwrap();
    }
}

/// F-172 repro: write A, then B (each acknowledged before the next), through
/// one voter; a GET of B through a second voter and then of A through a third
/// must both be served (`200`): a follower GET without `resourceVersion` is a
/// linearizable read (ReadIndex barrier), so it never lags a write that was
/// acknowledged before an object the client already saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_follower_gets_never_lag_an_earlier_acknowledged_write() {
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    let root = TempDir::new().unwrap();
    let hs = Box::pin(boot(root.path(), false)).await;
    let kc =
        AdminKubeconfig::parse_yaml(&std::fs::read_to_string(hs[0].kubeconfig_path()).unwrap())
            .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    for round in 0..20_usize {
        let writer = round % 3;
        let (x, y) = ((writer + 1) % 3, (writer + 2) % 3);
        let names = [format!("f172-a-{round}"), format!("f172-b-{round}")];
        for name in &names {
            let cm = serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": "default"},
                "data": {"round": round.to_string()},
            });
            let (code, _, body) = https_call(
                hs[writer].local_addr(),
                "POST",
                CMS,
                &kc.ca_cert_pem,
                creds,
                None,
                Some(cm.to_string().as_bytes()),
            )
            .await
            .unwrap();
            assert_eq!(code, 201, "round {round}: create {name}: {body}");
        }
        let [a, b] = &names;
        let (code, body) = get(&hs[x], &format!("{CMS}/{b}")).await;
        assert_eq!(code, 200, "round {round}: B via voter {}: {body}", x + 1);
        let (code, body) = get(&hs[y], &format!("{CMS}/{a}")).await;
        assert_eq!(
            code,
            200,
            "round {round}: A via voter {} after B was seen: {body}",
            y + 1
        );
    }
    for h in hs {
        h.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_no_coredns_opt_out_creates_nothing() {
    let root = TempDir::new().unwrap();
    let hs = Box::pin(boot(root.path(), false)).await;
    // Well past a term's reconcile (it is the first term task).
    tokio::time::sleep(Duration::from_secs(3)).await;
    for path in [DEP, SVC, ROLE] {
        assert_eq!(get(&hs[0], path).await.0, 404, "{path}");
    }
    assert_eq!(deployment_creates(&hs), 0);
    for h in hs {
        h.shutdown().await.unwrap();
    }
}
