use super::*;
use rk_store_api::KvStore as _;
use rustkube_server_single::{
    ControlPlaneServer, HaClusterConfig, ServerConfig, ha_voter::write_ha_pki,
};
use std::time::Duration;

const CLUSTER: &str = "rollback-test";

fn seed_voters(root: &std::path::Path, dirs: &[PathBuf], marker: &str) {
    let src = root.join("original");
    let store = super::super::super::open(&src);
    write(&store, BASELINE_COMPLETE_KEY, marker.as_bytes().to_vec());
    let auth = EXTENSION_AUTH_KEY;
    let bytes = pb(cm(auth));
    write(&store, auth, bytes.clone());
    write(
        &store,
        &rustkube::migrate::import_baseline::record_key(auth).unwrap(),
        bytes,
    );
    store.shutdown();
    let snap = root.join("seed.rksnap");
    let saved = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--data-dir",
        s(&src),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(saved.code, 0, "{saved:?}");
    let paths = dirs.iter().map(|d| s(d)).collect::<Vec<_>>().join(",");
    let restored = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--ha-seed",
        "--initial-cluster",
        "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
        "--cluster-token",
        CLUSTER,
        "--unsafe-allow-volatile",
        "--data-dirs",
        &paths,
    ]);
    assert_eq!(restored.code, 0, "{restored:?}");
}

fn exercise_voters(tag: &str, seed: Option<&str>) -> (PathBuf, Vec<PathBuf>) {
    let root = test_dir(tag);
    let pki = root.join("pki");
    let ha = HaClusterConfig::default();
    write_ha_pki(&pki, &[1, 2, 3], &ha.dns_suffix).unwrap();
    let reserved: Vec<_> = (1..=3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: BTreeMap<_, _> = (1..=3)
        .zip(reserved.iter().map(|s| s.local_addr().unwrap()))
        .collect();
    let dirs: Vec<_> = (1..=3).map(|id| root.join(format!("voter-{id}"))).collect();
    if let Some(marker) = seed {
        seed_voters(&root, &dirs, marker);
    }
    let configs: Vec<_> = (1..=3)
        .zip(&dirs)
        .map(|(id, dir)| {
            let mut config = ServerConfig::for_tests(dir);
            config.node_name = format!("voter-{id}");
            config.startup_timeout = Duration::from_secs(60);
            config.pki_dir = Some(pki.clone());
            config.disable_agent = true;
            config.ha = Some(HaClusterConfig {
                node_id: id,
                cluster_token: CLUSTER.to_owned(),
                initial_cluster: peers.clone(),
                tick: Duration::from_millis(50),
                ..HaClusterConfig::default()
            });
            config
        })
        .collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(6)
        .enable_all()
        .build()
        .unwrap();
    drop(reserved);
    rt.block_on(async {
        let mut jobs = tokio::task::JoinSet::new();
        for config in configs.clone() {
            jobs.spawn(ControlPlaneServer::start(config));
        }
        let mut voters = Vec::new();
        while let Some(result) = jobs.join_next().await {
            voters.push(result.unwrap().unwrap());
        }
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            while !voters
                .iter()
                .all(rustkube_server_single::ServerHandle::is_ready)
            {
                tick.tick().await;
            }
        })
        .await
        .unwrap();
        // Stop the leader, elect another voter, then re-open the former
        // leader. Neither admission can refresh or synthesize the marker.
        let old = voters
            .iter()
            .position(|v| {
                let h = v.ha_store().unwrap();
                h.leader_hint() == h.id()
            })
            .unwrap();
        let leader = voters.remove(old);
        let retired = leader.ha_store().unwrap().id();
        Box::pin(leader.shutdown()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(45), async {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            while !voters.iter().any(|v| {
                let h = v.ha_store().unwrap();
                h.leader_hint() == h.id() && h.id() != retired
            }) {
                tick.tick().await;
            }
        })
        .await
        .unwrap();
        let config = configs
            .into_iter()
            .find(|cfg| cfg.ha.as_ref().unwrap().node_id == retired)
            .unwrap();
        voters.push(Box::pin(ControlPlaneServer::start(config)).await.unwrap());
        for voter in &voters {
            let history = voter
                .store()
                .raw_get(BASELINE_COMPLETE_KEY.as_bytes(), None)
                .await
                .unwrap()
                .0
                .unwrap();
            assert_eq!(
                history.value.as_ref(),
                seed.unwrap_or("rustkube.io/import-baseline/v2/0")
                    .as_bytes()
            );
            assert_eq!(history.version, 1);
            assert_eq!(history.mod_rev.get(), rk_store_api::INITIAL_REVISION + 1);
        }
        let mut stop = tokio::task::JoinSet::new();
        for voter in voters {
            stop.spawn(voter.shutdown());
        }
        while let Some(result) = stop.join_next().await {
            result.unwrap().unwrap();
        }
    });
    drop(rt);
    (root, dirs)
}

#[test]
fn restored_v1_and_v2_history_survives_leader_change_and_consumed_seed_restart() {
    exercise_voters("seeded-v1", Some("rustkube.io/import-baseline/v1"));
    exercise_voters("seeded-v2", Some("rustkube.io/import-baseline/v2/1"));
}

#[test]
fn fresh_ha_first_commit_covers_stopped_export() {
    let (root, dirs) = exercise_voters("fresh-ha-rollback", None);
    let snap = root.join("stopped.rksnap");
    let paths = dirs.iter().map(|dir| s(dir)).collect::<Vec<_>>().join(",");
    let fence = (rk_store_api::INITIAL_REVISION + 1).to_string();
    let saved = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--ha-data-dirs",
        &paths,
        "--fence-rev",
        &fence,
        "--ha-voter-count",
        "3",
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(saved.code, 0, "{saved:?}");
    let out = root.join("ha.db");
    let result = cli(&[
        "migrate",
        "export-snapshot",
        s(&snap),
        "--fence-rev",
        &fence,
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(
        result.code, 0,
        "fresh HA export needs first-cluster history: {result:?}"
    );
    let snapshot = rk_raft_store_snapshot::load_verified(&snap).unwrap();
    let marker = snapshot
        .entries
        .iter()
        .find(|e| e.key.as_ref() == BASELINE_COMPLETE_KEY.as_bytes())
        .unwrap();
    assert_eq!(marker.value.as_ref(), b"rustkube.io/import-baseline/v2/0");
    assert_eq!(marker.mod_rev.get(), rk_store_api::INITIAL_REVISION + 1);
    assert!(value(&out, ROLE).is_none());
}

#[test]
fn ha_rollback_skips_vtep_peers_and_rejects_unknown_keys() {
    let vtep_keys = [
        (
            "/registry/masterleases-vtep-peers/192.0.2.1",
            b"192.0.2.10,192.0.2.11".as_slice(),
        ),
        (
            "/registry/masterleases-vtep-peers/192.0.2.2",
            b"192.0.2.10".as_slice(),
        ),
        (
            "/registry/masterleases-vtep-peers/192.0.2.3",
            b"".as_slice(),
        ),
    ];
    let (root, dirs) = {
        let root = test_dir("ha-vtep-peers-rollback");
        let pki = root.join("pki");
        let ha = HaClusterConfig::default();
        write_ha_pki(&pki, &[1, 2, 3], &ha.dns_suffix).unwrap();
        let reserved: Vec<_> = (1..=3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers: BTreeMap<_, _> = (1..=3)
            .zip(reserved.iter().map(|s| s.local_addr().unwrap()))
            .collect();
        let dirs: Vec<_> = (1..=3).map(|id| root.join(format!("voter-{id}"))).collect();
        let configs: Vec<_> = (1..=3)
            .zip(&dirs)
            .map(|(id, dir)| {
                let mut config = ServerConfig::for_tests(dir);
                config.node_name = format!("voter-{id}");
                config.advertise_host = Some(format!("192.0.2.{id}"));
                config.startup_timeout = Duration::from_secs(60);
                config.pki_dir = Some(pki.clone());
                config.disable_agent = true;
                config.ha = Some(HaClusterConfig {
                    node_id: id,
                    cluster_token: CLUSTER.to_owned(),
                    initial_cluster: peers.clone(),
                    tick: Duration::from_millis(50),
                    ..HaClusterConfig::default()
                });
                config
            })
            .collect();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(6)
            .enable_all()
            .build()
            .unwrap();
        drop(reserved);
        rt.block_on(async {
            let mut jobs = tokio::task::JoinSet::new();
            for config in configs {
                jobs.spawn(ControlPlaneServer::start(config));
            }
            let mut voters = Vec::new();
            while let Some(result) = jobs.join_next().await {
                voters.push(result.unwrap().unwrap());
            }
            tokio::time::timeout(Duration::from_secs(60), async {
                let mut tick = tokio::time::interval(Duration::from_millis(50));
                while !voters
                    .iter()
                    .all(rustkube_server_single::ServerHandle::is_ready)
                {
                    tick.tick().await;
                }
            })
            .await
            .unwrap();
            let leader = voters
                .iter()
                .find(|v| {
                    let h = v.ha_store().unwrap();
                    h.leader_hint() == h.id()
                })
                .unwrap();
            for (k, v) in vtep_keys {
                let out = leader
                    .store()
                    .txn(rk_store_api::TxnRequest::put(
                        k.as_bytes().to_vec(),
                        v.to_vec(),
                    ))
                    .await
                    .unwrap();
                assert!(matches!(out, rk_store_api::TxnOutcome::Committed { .. }));
            }
            let mut stop = tokio::task::JoinSet::new();
            for voter in voters {
                stop.spawn(voter.shutdown());
            }
            while let Some(result) = stop.join_next().await {
                result.unwrap().unwrap();
            }
        });
        drop(rt);
        (root, dirs)
    };
    let snap = root.join("stopped.rksnap");
    let paths = dirs.iter().map(|dir| s(dir)).collect::<Vec<_>>().join(",");
    let fence = (rk_store_api::INITIAL_REVISION + 1).to_string();
    let saved = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--ha-data-dirs",
        &paths,
        "--fence-rev",
        &fence,
        "--ha-voter-count",
        "3",
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(saved.code, 0, "{saved:?}");
    let out = root.join("ha.db");
    let result = cli(&[
        "migrate",
        "export-snapshot",
        s(&snap),
        "--fence-rev",
        &fence,
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(
        result.code, 0,
        "strict HA export must skip /registry/masterleases-vtep-peers/<ip> without --skip-rejects: {result:?}"
    );
    let report: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    let skipped = report["skipped"].as_u64().unwrap();
    assert!(
        skipped >= 3,
        "expected >= 3 skipped keys (vtep-peers), got {skipped}: {report}"
    );
    let snapshot = rk_raft_store_snapshot::load_verified(&snap).unwrap();
    for (k, _) in vtep_keys {
        assert!(
            snapshot
                .entries
                .iter()
                .any(|e| e.key.as_ref() == k.as_bytes()),
            "expected {k} to be present in the HA snapshot"
        );
        assert!(value(&out, k).is_none(), "{k} must not be exported to K3s");
    }
    // Adjacent unknown key must still be strictly rejected without --skip-rejects.
    let bad_root = test_dir("ha-vtep-peers-unknown-reject");
    let bad_in = bad_root.join("source.db");
    let bad_dd = bad_root.join("store");
    let bad_key = "/registry/masterleases-vtep-peers-unknown/192.0.2.1";
    fs::write(
        &bad_in,
        etcd_snapshot(&[put(
            5,
            "/registry/configmaps/default/keep",
            pb(cm("/registry/configmaps/default/keep")),
        )]),
    )
    .unwrap();
    let (imp_code, imp_v, imp_err) = import(&[s(&bad_in), "--data-dir", s(&bad_dd)]);
    assert_eq!(imp_code, 0, "{imp_v} {imp_err}");
    let bad_store = open_imported(&bad_dd);
    write(&bad_store, bad_key, b"unexpected".to_vec());
    bad_store.shutdown();
    let bad_snap = bad_root.join("bad.rksnap");
    let bad_saved = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&bad_snap),
        "--data-dir",
        s(&bad_dd),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(bad_saved.code, 0, "{bad_saved:?}");
    let bad_out = bad_root.join("bad.db");
    let bad_res = cli(&[
        "migrate",
        "export-snapshot",
        s(&bad_snap),
        "--fence-rev",
        "1",
        "--out",
        s(&bad_out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(
        bad_res.code, 6,
        "strict export must reject unknown adjacent key without --skip-rejects: {bad_res:?}"
    );
    assert!(!bad_out.exists());
}
