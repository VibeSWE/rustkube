use super::*;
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
