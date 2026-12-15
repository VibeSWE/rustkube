//! F-060 on the shipped binary: HA voters seeded (`seed_ha`, what `rustkube ctl
//! snapshot restore --ha-seed` runs) from a KMS-encrypted single-node archive.
//!
//! 1. A seed for another `--cluster-id` token: voter 1 refuses before writing (the seed
//!    record stays pending, no kubeconfig), and the single-node server refuses the dir.
//! 2. Seeded for the right token: the 3 voters elect, serve the archived ConfigMap and
//!    KMS-encrypted Secret, accept writes, and every seed record is consumed.
//! 3. Three voters seeded one by one with three different tokens: no leader ever, and
//!    each logs `foreign_peer_rejected mismatch=cluster_id`.
//!
//! F-098 (Astra rc2 #1): an incomplete copy (the seeded checkpoint missing) and a
//! valid-but-foreign copy (another seed's checkpoint in its place) are refused before
//! the record is consumed or anything is written; and a consumed voter restarted on
//! emptied checkpoint media refuses instead of starting an empty history.

use rk_raft_store::RaftConfig;
use rk_raft_store_snapshot::{
    DataDirOptions, HaSeedOptions, HaSeedTarget, SEED_CONSUMED_FILE, SEED_FILE, SaveOptions,
    save_data_dir, seed_ha,
};
use rk_wal::{SyncChoice, SyncMode};
use rustkube_server_single::ha_voter::fnv1a_64_nonzero;

use super::*;
use crate::compaction::{AdminTls, ShippedServer};

const TOKEN: &str = "f060-seed";
const CMS: &str = "/api/v1/namespaces/default/configmaps";
const SECRETS: &str = "/api/v1/namespaces/default/secrets";

/// A single-node archive (KMS key = the cluster's) holding an acknowledged ConfigMap
/// and Secret.
async fn kms_archive(root: &Path, kms_key: &Path) -> PathBuf {
    let src = root.join("src");
    let key = kms_key.display().to_string();
    let args = ["--compaction-interval", "0", "--kms-key-file", key.as_str()];
    let server = ShippedServer::start(&src, &args).await;
    let tls = AdminTls::load(&src);
    for (path, body) in [
        (
            CMS,
            json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "f060"}, "data": {"k": "acked"}}),
        ),
        (
            SECRETS,
            json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "f060"}, "stringData": {"pw": "s3cret"}}),
        ),
    ] {
        let (status, resp) = Box::pin(crate::raw_https_post_json(
            server.addr,
            path,
            &tls.ca,
            tls.auth(),
            &body.to_string(),
        ))
        .await;
        assert_eq!(status, 201, "{path}: {resp}");
    }
    server.stop().await;
    let snap = root.join("src.rksnap");
    let dopts = DataDirOptions {
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        raft: RaftConfig::default(),
    };
    save_data_dir(&src, &snap, &dopts, &SaveOptions::default()).expect("cold save");
    snap
}

pub(super) fn seed(cluster: &HaCluster, snap: &Path, token: &str, ids: &[u64]) {
    let targets: Vec<HaSeedTarget> = ids
        .iter()
        .map(|&voter| HaSeedTarget {
            voter,
            data_dir: cluster.data_dirs[&voter].clone(),
        })
        .collect();
    let opts = HaSeedOptions {
        cluster_id: fnv1a_64_nonzero(token.as_bytes()),
        voters: vec![1, 2, 3],
        max_checkpoint_bytes: 1 << 30,
        allow_volatile: true,
        expect_sha256: None,
    };
    seed_ha(snap, &targets, &opts).unwrap();
}

/// Starts voter `id` with `--cluster-id TOKEN` and returns its log once it exited
/// unsuccessfully (it must refuse).
async fn refused_start(cluster: &HaCluster, id: u64) -> String {
    let mut child = cluster
        .voter_command(id, &cluster.kms_args)
        .args(["--cluster-id", TOKEN])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = wait_exit(&mut child, Duration::from_secs(60)).await;
    let out = child.wait_with_output().unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!status.expect(&log).success(), "voter {id} started:\n{log}");
    log
}

/// The `.chk` files of a data dir's `ha/checkpoints/`.
fn checkpoint_files(data_dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(data_dir.join("ha").join("checkpoints"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "chk"))
        .collect();
    out.sort();
    out
}

fn wipe(cluster: &mut HaCluster) {
    for id in [1u64, 2, 3] {
        cluster.kill_node(id);
        drop(std::fs::remove_dir_all(&cluster.data_dirs[&id]));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn f060_seeded_voters_gate_on_identity_serve_the_archive_and_fence_foreign_tokens() {
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let scratch = TempDir::new().unwrap();
    let snap = kms_archive(scratch.path(), &cluster.kms_key).await;

    // 1. Seeded for another token: refused before anything is written.
    seed(&cluster, &snap, "another-token", &[1, 2, 3]);
    let dir = cluster.data_dirs[&1].clone();
    let mut child = cluster
        .voter_command(1, &cluster.kms_args)
        .args(["--cluster-id", TOKEN])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = wait_exit(&mut child, Duration::from_secs(60)).await;
    let out = child.wait_with_output().unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!status.expect(&log).success(), "{log}");
    assert!(log.contains("seeded for cluster ID"), "{log}");
    assert!(log.contains("--cluster-id token"), "{log}");
    assert!(dir.join(SEED_FILE).exists() && !dir.join(SEED_CONSUMED_FILE).exists());
    assert!(!dir.join("admin.kubeconfig").exists(), "{log}");
    let single = crate::restore_gate::shipped_single_node_must_refuse(&dir).await;
    assert!(single.contains("seeded for an HA cluster"), "{single}");
    assert!(
        !dir.join("pki").exists(),
        "single-node PKI bootstrap ran:\n{single}"
    );

    // F-098: an incomplete copy (voter 1: its seeded checkpoint is missing) and a
    // valid-but-foreign one (voter 2: another seed's checkpoint under the same name)
    // are refused before the record is consumed or anything is written.
    wipe(&mut cluster);
    seed(&cluster, &snap, TOKEN, &[1, 2, 3]);
    let foreign_dir = scratch.path().join("foreign-2");
    seed_ha(
        &snap,
        &[HaSeedTarget {
            voter: 2,
            data_dir: foreign_dir.clone(),
        }],
        &HaSeedOptions {
            cluster_id: fnv1a_64_nonzero(b"another-token"),
            voters: vec![1, 2, 3],
            max_checkpoint_bytes: 1 << 30,
            allow_volatile: true,
            expect_sha256: None,
        },
    )
    .unwrap();
    let ours = checkpoint_files(&cluster.data_dirs[&2]);
    let theirs = checkpoint_files(&foreign_dir);
    assert_eq!((ours.len(), theirs.len()), (1, 1), "{ours:?} {theirs:?}");
    let (ours, theirs) = (ours.first().unwrap(), theirs.first().unwrap());
    assert_eq!(ours.file_name(), theirs.file_name(), "same archive index");
    std::fs::copy(theirs, ours).unwrap();
    for f in checkpoint_files(&cluster.data_dirs[&1]) {
        std::fs::remove_file(f).unwrap();
    }
    for (id, why) in [(1u64, "is missing"), (2, "incomplete or foreign")] {
        let log = refused_start(&cluster, id).await;
        assert!(
            log.contains("seeded checkpoint") && log.contains(why),
            "voter {id}: {log}"
        );
        let d = &cluster.data_dirs[&id];
        assert!(d.join(SEED_FILE).exists() && !d.join(SEED_CONSUMED_FILE).exists());
        assert!(!d.join("admin.kubeconfig").exists(), "{log}");
        assert_eq!(
            std::fs::read_dir(d.join("ha").join("wal")).unwrap().count(),
            0,
            "voter {id} wrote its WAL before refusing"
        );
    }

    // 2. Seeded for the right token: the archive is served and the seeds are consumed.
    wipe(&mut cluster);
    seed(&cluster, &snap, TOKEN, &[1, 2, 3]);
    for id in [1u64, 2, 3] {
        let child = cluster.spawn_voter_logged(
            id,
            &cluster.kms_args,
            &["--cluster-id", TOKEN],
            &format!("ok-{id}"),
        );
        cluster.procs.insert(id, child);
    }
    let (kc, leader) = Box::pin(ready_cluster(&cluster)).await;
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = cluster.api_addrs[&leader];
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move { https_call(addr, "GET", &path, &ca, creds, None, None).await }
    };
    let (st, _, body) = get(format!("{CMS}/f060")).await.unwrap();
    assert_eq!(st, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["data"]["k"],
        "acked"
    );
    let (st, _, body) = get(format!("{SECRETS}/f060")).await.unwrap();
    assert_eq!(st, 200, "{body}");
    // base64("s3cret"): decrypted with the cluster KMS key.
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["data"]["pw"],
        "czNjcmV0"
    );
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "after"}});
    let (st, _, body) = https_call(
        addr,
        "POST",
        CMS,
        &kc.ca_cert_pem,
        creds,
        None,
        Some(cm.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(st, 201, "write after seeding: {body}");
    for id in [1u64, 2, 3] {
        let d = &cluster.data_dirs[&id];
        assert!(!d.join(SEED_FILE).exists(), "voter {id} seed not consumed");
        assert!(d.join(SEED_CONSUMED_FILE).exists(), "voter {id}");
    }
    // F-098 restart-time guard: a consumed voter whose checkpoint media was emptied
    // refuses to start rather than electing on an empty history.
    let victim = [1u64, 2, 3].into_iter().find(|&id| id != leader).unwrap();
    cluster.kill_node(victim);
    for f in std::fs::read_dir(cluster.data_dirs[&victim].join("ha").join("checkpoints")).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let log = refused_start(&cluster, victim).await;
    assert!(
        log.contains("no authoritative snapshot"),
        "voter {victim}: {log}"
    );

    // 3. One token per voter (seeded host by host): never a leader, and a clear log line.
    wipe(&mut cluster);
    for id in [1u64, 2, 3] {
        let token = format!("{TOKEN}-{id}");
        seed(&cluster, &snap, &token, &[id]);
        let child = cluster.spawn_voter_logged(
            id,
            &cluster.kms_args,
            &["--cluster-id", token.as_str()],
            &format!("split-{id}"),
        );
        cluster.procs.insert(id, child);
    }
    let log_of = |id: u64| {
        let l = format!("split-{id}");
        format!("{}{}", cluster.log(&l, "out"), cluster.log(&l, "err"))
    };
    let has = |log: &str, event: &str, field: &str| {
        log.lines()
            .any(|line| raft_event(line) == Some(event) && line.contains(field))
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while ![1u64, 2, 3]
        .iter()
        .all(|&id| has(&log_of(id), "foreign_peer_rejected", "mismatch=cluster_id"))
    {
        assert!(
            Instant::now() < deadline,
            "no foreign_peer_rejected line:\n{}\n{}\n{}",
            log_of(1),
            log_of(2),
            log_of(3)
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Many election timeouts later, still nobody leads.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for id in [1u64, 2, 3] {
        let log = log_of(id);
        assert!(
            !has(&log, "leader_elected", ""),
            "voter {id} won an election without a same-token quorum:\n{log}"
        );
    }
    wipe(&mut cluster);
}
