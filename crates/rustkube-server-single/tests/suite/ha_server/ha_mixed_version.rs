//! Mixed-version HA rolling upgrade across an RBAC migration bump:
//!
//! 1. An upgraded follower joins a 3-voter Raft quorum whose leader is still on
//!    an older binary (does not apply `v20-resourcequota-controller` /
//!    `v21-pvc-protection-unused-status`).
//! 2. While waiting, the follower stays healthy in Raft (`/livez` `200`,
//!    `/raft/status` `role=follower`, `poisoned=false`, `applied` caught up) and
//!    deliberately holds `/readyz` at `503`, reporting `[+]raft-ha ok` plus
//!    `[-]startup failed: waiting for leader (node <id>) to apply pending RBAC
//!    migrations: v20-resourcequota-controller,
//!    v21-pvc-protection-unused-status` on `/readyz?verbose`, and emits one
//!    rate-limited `WARN` (`component=ha-bringup event=rbac_migrations_waiting`).
//! 3. Once leadership transfers to the upgraded voter, it applies the pending
//!    migrations and flips `/readyz?verbose` to `200` (`readyz check passed`).

use rk_store_api::{KvStore as _, TxnRequest};
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, MIGRATION_V19_VAP_STATUS, MIGRATION_V21_PVC_UNUSED_STATUS,
    read_rbac_migration_marker,
};
use rustkube_server_single::log::{LogLevel, cursor as log_cursor, entries_since};
use rustkube_server_single::{HaClusterConfig, HaVoter, StorageMode, WalSync, WalTuning};

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_mixed_version_follower_reports_pending_rbac_migrations_until_leader_transfers() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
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
    let wal = WalTuning {
        segment_bytes: 4 << 20,
        slots: 4,
        sync: WalSync::Fdatasync,
        allow_volatile: true,
    };
    let ha_cfg = |id: u64| HaClusterConfig {
        node_id: id,
        initial_cluster: raft.clone(),
        tick: Duration::from_millis(50),
        lease_duration: Duration::from_secs(2),
        renew_deadline: Duration::from_millis(1500),
        retry_period: Duration::from_millis(400),
        ..HaClusterConfig::default()
    };
    let server_cfg = |id: u64| {
        let mut cfg = ServerConfig::for_tests(root.join(format!("node-{id}")));
        cfg.node_name = format!("cp-{id}");
        cfg.metrics_bind_addr = None;
        cfg.disable_agent = true;
        cfg.enable_controllers = true;
        cfg.coredns = false;
        cfg.audit_capacity = 1 << 16;
        cfg.storage = StorageMode::Durable;
        cfg.pki_dir = Some(pki_dir.clone());
        cfg.wal = wal;
        cfg.ha = Some(ha_cfg(id));
        cfg
    };

    // 1. Bootstrap a normal 3-voter HA cluster, then rewind the replicated RBAC
    //    migration marker to v19 so restarting voter 3 against raw Raft voters
    //    1 & 2 reproduces a live v19 -> v20 rolling upgrade.
    let (r1, r2, r3) = tokio::join!(
        Box::pin(ControlPlaneServer::start(server_cfg(1))),
        Box::pin(ControlPlaneServer::start(server_cfg(2))),
        Box::pin(ControlPlaneServer::start(server_cfg(3))),
    );
    let (h1, h2, h3) = (r1.unwrap(), r2.unwrap(), r3.unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(h1.is_ready() && h2.is_ready() && h3.is_ready()) {
        assert!(Instant::now() < deadline, "initial 3-voter HA never ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    h1.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V19_VAP_STATUS.to_vec(),
        ))
        .await
        .expect("rewind RBAC migration marker to v19");
    for h in [&h1, &h2, &h3] {
        let marker = read_rbac_migration_marker(h.store()).await.unwrap();
        assert_eq!(marker.as_deref(), Some(MIGRATION_V19_VAP_STATUS));
    }
    let (s1, s2, s3) = tokio::join!(
        Box::pin(h1.shutdown()),
        Box::pin(h2.shutdown()),
        Box::pin(h3.shutdown()),
    );
    s1.unwrap();
    s2.unwrap();
    s3.unwrap();

    // 2. Start voters 1 & 2 as raw Raft voters (simulating older v19 binaries
    //    that maintain Raft quorum and lead, without applying v20 migrations).
    let voter_cfg = |id: u64| {
        let mut v = ha_cfg(id).to_voter_config(&root.join(format!("node-{id}")), &pki_dir, wal);
        v.client_bind_addr = "127.0.0.1:0".parse().unwrap();
        v
    };
    let (v1, v2) = tokio::join!(
        Box::pin(HaVoter::start(voter_cfg(1))),
        Box::pin(HaVoter::start(voter_cfg(2))),
    );
    let (v1, v2) = (v1.unwrap(), v2.unwrap());

    let leader_deadline = Instant::now() + Duration::from_secs(15);
    let old_leader = loop {
        let l1 = v1.store().leader_hint();
        let l2 = v2.store().leader_hint();
        if (l1 == 1 || l1 == 2) && l1 == l2 {
            break l1;
        }
        assert!(
            Instant::now() < leader_deadline,
            "older voters 1 & 2 never elected a leader (l1={l1}, l2={l2})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // 3. Boot upgraded follower 3 and verify `/livez`, `/raft/status`,
    //    `/readyz?verbose`, and rate-limited `WARN` diagnostics.
    let mark = log_cursor();
    let node3 = Box::pin(ControlPlaneServer::start(server_cfg(3)))
        .await
        .unwrap();
    let kc =
        AdminKubeconfig::parse_yaml(&std::fs::read_to_string(node3.kubeconfig_path()).unwrap())
            .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr3 = node3.local_addr();

    let expected_reason = format!(
        "[-]startup failed: waiting for leader (node {old_leader}) to apply pending RBAC migrations: v20-resourcequota-controller, v21-pvc-protection-unused-status"
    );
    let diag_deadline = Instant::now() + Duration::from_secs(15);
    let readyz_body = loop {
        let (code, _, body) = https_call(
            addr3,
            "GET",
            "/readyz?verbose",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        if code == 503 && body.contains(&expected_reason) && body.contains("[+]raft-ha ok\n") {
            break body;
        }
        assert!(
            Instant::now() < diag_deadline,
            "voter 3 /readyz?verbose never reported pending migration diagnostic (code={code}):\n{body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        readyz_body.ends_with("readyz check failed\n"),
        "unexpected /readyz?verbose body:\n{readyz_body}"
    );
    assert!(
        !node3.is_ready() && !node3.bootstrap_reconciled(),
        "safety invariant: upgraded follower must stay unready while v20 migration is pending"
    );

    let (live_code, _, live_body) =
        https_call(addr3, "GET", "/livez", &kc.ca_cert_pem, creds, None, None)
            .await
            .unwrap();
    assert_eq!(live_code, 200, "/livez: {live_body}");

    let (raft_code, _, raft_body) = https_call(
        addr3,
        "GET",
        "/raft/status",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(raft_code, 200, "/raft/status: {raft_body}");
    let raft_json: Value = serde_json::from_str(&raft_body).unwrap();
    assert_eq!(raft_json["role"], "follower", "{raft_json}");
    assert_eq!(raft_json["leader"], old_leader, "{raft_json}");
    assert_eq!(raft_json["poisoned"], false, "{raft_json}");
    assert_eq!(raft_json["applied"], raft_json["commit"], "{raft_json}");

    // Hold past two retry-max polls (2 * 500ms) and confirm the WARN log is
    // rate-limited (emitted once, not every poll) and readiness stays 503.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let warns: Vec<_> = entries_since(mark)
        .into_iter()
        .filter(|e| {
            e.level == LogLevel::Warn
                && e.component == "ha-bringup"
                && e.event == "rbac_migrations_waiting"
        })
        .collect();
    let [warn] = warns.as_slice() else {
        panic!(
            "expected exactly one rate-limited WARN while waiting on leader {old_leader}: {warns:?}"
        );
    };
    assert!(
        warn.detail.contains(&format!("leader={old_leader}"))
            && warn.detail.contains("v20-resourcequota-controller")
            && warn.detail.contains("v21-pvc-protection-unused-status"),
        "warn detail missing leader/migration: {warn:?}"
    );
    assert!(!node3.is_ready());

    // 4. Transfer leadership from the older leader to upgraded voter 3:
    //    voter 3 applies v20 and flips `/readyz?verbose` to `200` within ~1-2s.
    let leader_voter = if old_leader == 1 { &v1 } else { &v2 };
    let new_leader = leader_voter
        .store()
        .transfer_leadership(3)
        .await
        .expect("transfer leadership to upgraded voter 3");
    assert_eq!(new_leader, 3);

    let ready_deadline = Instant::now() + Duration::from_secs(15);
    let pass_body = loop {
        let (code, _, body) = https_call(
            addr3,
            "GET",
            "/readyz?verbose",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        if code == 200 && node3.is_ready() {
            break body;
        }
        assert!(
            Instant::now() < ready_deadline,
            "voter 3 never became ready after leadership transfer (code={code}):\n{body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        pass_body.ends_with("readyz check passed\n"),
        "expected verbose readyz pass:\n{pass_body}"
    );
    assert!(node3.bootstrap_reconciled());
    let applied_marker = read_rbac_migration_marker(node3.store()).await.unwrap();
    assert_eq!(
        applied_marker.as_deref(),
        Some(MIGRATION_V21_PVC_UNUSED_STATUS)
    );
    assert!(
        entries_since(mark).iter().any(|e| {
            e.level == LogLevel::Info
                && e.component == "ha-bringup"
                && e.event == "bootstrap_reconciled"
        }),
        "expected bootstrap_reconciled INFO log after migration wait resolved"
    );

    Box::pin(node3.shutdown()).await.unwrap();
    tokio::join!(Box::pin(v1.shutdown()), Box::pin(v2.shutdown()));
}
