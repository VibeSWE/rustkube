//! F-043 (Astra rc1 #3) negative tests on the shipped `rustkube-server-single`
//! binary: a restored data dir becomes ready only with its archived state readable.
//!
//! 1. An acknowledged marker (`201` from the shipped server) is saved cold and
//!    restored into a 1-voter data dir: the shipped server becomes ready on it and
//!    serves the marker.
//! 2. The same restore with its only checkpoint missing: the shipped server exits
//!    non-zero, never reports ready and creates no PKI (bootstrap never ran).
//! 3. A multi-voter restore started as an HA cluster: voter 1 refuses before writing
//!    (no `ha/` replica), and the restored checkpoint and manifest are untouched.
//!
//! F-064: a restored dir whose restore checkpoint was compacted past and pruned (two
//! later checkpoints, retention 2) restarts on the shipped server through the
//! "continues the restored cluster" verification and serves the marker.
//!
//! F-061: while a sibling snapshot operation holds the restore parent's `flock`, the
//! shipped server waits (bounded) instead of failing startup; a `SIGTERM` during the
//! wait exits cleanly before bootstrap, and releasing the lock lets it become ready.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rk_raft_store::{RaftConfig, RaftStore};
use rk_raft_store_snapshot::{
    CHECKPOINT_SUBDIR, DataDirOptions, MANIFEST_FILE, RestoreOptions, SaveOptions,
    open_restored_single_voter, parse_initial_cluster, restore_all_voters, save_data_dir,
};
use rk_store_api::{KvStore as _, Revision, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
use tempfile::TempDir;

use super::compaction::{AdminTls, ShippedServer};
use super::ha_server::{HaCluster, wait_exit};

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const MARKER: &str = "f043-marker";
const NO_COMPACTION: [&str; 2] = ["--compaction-interval", "0"];

/// Writes the marker through the shipped server (acknowledged by `201`), stops it,
/// and saves its data dir cold into `<root>/acked.rksnap`.
async fn acked_marker_archive(root: &Path) -> PathBuf {
    let src = root.join("src");
    let server = ShippedServer::start(&src, &NO_COMPACTION).await;
    let tls = AdminTls::load(&src);
    let body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": MARKER},
        "data": {"k": "acked"},
    })
    .to_string();
    let (status, resp) = Box::pin(super::raw_https_post_json(
        server.addr,
        CMS,
        &tls.ca,
        tls.auth(),
        &body,
    ))
    .await;
    assert_eq!(status, 201, "create marker: {resp}");
    server.stop().await;

    let snap = root.join("acked.rksnap");
    let dopts = DataDirOptions {
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        raft: RaftConfig::default(),
    };
    save_data_dir(&src, &snap, &dopts, &SaveOptions::default()).expect("cold save");
    snap
}

/// The shipped single-node server on `data_dir`, expected to fail startup.
pub(super) async fn shipped_single_node_must_refuse(data_dir: &Path) -> String {
    let mut child = spawn_single_node(data_dir);
    let status = wait_exit(&mut child, Duration::from_secs(90)).await;
    let log = output_log(child);
    let status = status.unwrap_or_else(|| panic!("still running after 90s:\n{log}"));
    assert!(!status.success(), "restored dir must be refused:\n{log}");
    assert!(!log.contains(" ready in "), "reported ready:\n{log}");
    log
}

fn output_log(child: Child) -> String {
    let out = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The shipped single-node server on `data_dir` (output piped, not drained).
fn spawn_single_node(data_dir: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--no-metrics",
            "--no-controllers",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
            "--allow-volatile-wal",
            "--wal-segment-mib",
            "4",
            "--wal-slots",
            "4",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustkube-server-single")
}

/// Takes the exclusive `flock` a cold save, a restore or a manifest-aware open of any
/// data dir under `parent` holds on `parent` for its whole run.
fn hold_parent_lock(parent: &Path) -> std::fs::File {
    let dir = std::fs::File::open(parent).unwrap();
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .expect("parent flock");
    dir
}

fn checkpoint_files(data_dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(data_dir.join(CHECKPOINT_SUBDIR))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f043_restored_single_node_is_ready_only_with_the_acked_marker() {
    let root = TempDir::new().unwrap();
    let snap = acked_marker_archive(root.path()).await;
    let one = parse_initial_cluster("n1=https://127.0.0.1:2380").unwrap();

    // 1. Intact restore: ready implies the acknowledged marker is readable.
    let intact_root = root.path().join("intact");
    restore_all_voters(&snap, &one, &intact_root, &RestoreOptions::default()).unwrap();
    let intact = intact_root.join("n1");
    let server = ShippedServer::start(&intact, &NO_COMPACTION).await;
    assert!(
        server.log().contains("info: opened restored data dir"),
        "{}",
        server.log()
    );
    let tls = AdminTls::load(&intact);
    let (status, body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("{CMS}/{MARKER}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "restored marker: {body}\n{}", server.log());
    let cm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cm["data"]["k"], "acked");
    server.stop().await;

    // A restart on the same (now running-and-written) restored dir still opens.
    let server = ShippedServer::start(&intact, &NO_COMPACTION).await;
    server.stop().await;

    // 2. Missing checkpoint: refused before bootstrap, never ready, nothing created.
    let missing_root = root.path().join("missing");
    restore_all_voters(&snap, &one, &missing_root, &RestoreOptions::default()).unwrap();
    let missing = missing_root.join("n1");
    for (name, _) in checkpoint_files(&missing) {
        std::fs::remove_file(missing.join(CHECKPOINT_SUBDIR).join(name)).unwrap();
    }
    let log = shipped_single_node_must_refuse(&missing).await;
    assert!(log.contains("refusing restored data dir"), "{log}");
    assert!(log.contains("no restore checkpoint"), "{log}");
    assert!(!missing.join("pki").exists(), "PKI bootstrap ran:\n{log}");
    assert!(checkpoint_files(&missing).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f043_ha_voter_refuses_a_restored_multi_voter_dir_before_writing() {
    let scratch = TempDir::new().unwrap();
    let snap = acked_marker_archive(scratch.path()).await;

    let cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    // `<root>/node-<id>` is each voter's `--data-dir`.
    let voters = parse_initial_cluster(
        "node-1=https://127.0.0.1:2380,node-2=https://127.0.0.2:2380,node-3=https://127.0.0.3:2380",
    )
    .unwrap();
    restore_all_voters(
        &snap,
        &voters,
        cluster.root.path(),
        &RestoreOptions::default(),
    )
    .unwrap();
    let dir = cluster.data_dirs[&1].clone();
    let manifest = std::fs::read(dir.join(MANIFEST_FILE)).unwrap();
    let ckpts = checkpoint_files(&dir);
    assert!(!ckpts.is_empty());

    let mut child = cluster
        .voter_command(1, &cluster.kms_args)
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
    let status = status.unwrap_or_else(|| panic!("HA voter kept running:\n{log}"));
    assert!(!status.success(), "{log}");
    assert!(
        log.contains("cannot consume a restored archive"),
        "unexpected refusal:\n{log}"
    );
    assert!(!dir.join("ha").exists(), "an empty HA replica was created");
    assert!(!dir.join("admin.kubeconfig").exists());
    assert_eq!(std::fs::read(dir.join(MANIFEST_FILE)).unwrap(), manifest);
    assert_eq!(checkpoint_files(&dir), ckpts);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f061_restored_single_node_waits_for_a_sibling_snapshot_lock() {
    let root = TempDir::new().unwrap();
    let snap = acked_marker_archive(root.path()).await;
    let one = parse_initial_cluster("n1=https://127.0.0.1:2380").unwrap();
    let parent = root.path().join("restored");
    restore_all_voters(&snap, &one, &parent, &RestoreOptions::default()).unwrap();
    let dir = parent.join("n1");
    let ckpts = checkpoint_files(&dir);

    // 1. Held for the whole run: the server keeps waiting (no refusal), and `SIGTERM`
    //    ends the wait cleanly with nothing bootstrapped.
    let held = hold_parent_lock(&parent);
    let mut child = spawn_single_node(&dir);
    let early = wait_exit(&mut child, Duration::from_secs(3)).await;
    if early.is_some() {
        panic!(
            "server gave up on a held sibling lock instead of waiting:\n{}",
            output_log(child)
        );
    }
    let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM");
    let status = wait_exit(&mut child, Duration::from_secs(15)).await;
    let log = output_log(child);
    assert!(
        status.is_some(),
        "SIGTERM did not end the lock wait:\n{log}"
    );
    assert!(log.contains("waiting for the lock"), "{log}");
    assert!(log.contains("startup cancelled"), "{log}");
    assert!(!log.contains(" ready in "), "reported ready:\n{log}");
    assert!(!dir.join("pki").exists(), "PKI bootstrap ran:\n{log}");
    assert_eq!(checkpoint_files(&dir), ckpts);

    // 2. Released while the server waits: it opens the restored dir and serves the
    //    acknowledged marker.
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(held);
    });
    let server = ShippedServer::start(&dir, &NO_COMPACTION).await;
    release.await.unwrap();
    let log = server.log();
    assert!(log.contains("waiting for the lock"), "{log}");
    assert!(log.contains("info: opened restored data dir"), "{log}");
    let tls = AdminTls::load(&dir);
    let (status, body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("{CMS}/{MARKER}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "restored marker: {body}\n{}", server.log());
    server.stop().await;
}

async fn put(store: &RaftStore, key: &str) -> Revision {
    store
        .txn(TxnRequest::put(key.to_owned(), "x".to_owned()))
        .await
        .unwrap()
        .committed_rev()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f064_restored_dir_restarts_after_its_restore_checkpoint_was_pruned() {
    let root = TempDir::new().unwrap();
    let snap = acked_marker_archive(root.path()).await;
    let one = parse_initial_cluster("n1=https://127.0.0.1:2380").unwrap();
    let parent = root.path().join("restored");
    restore_all_voters(&snap, &one, &parent, &RestoreOptions::default()).unwrap();
    let dir = parent.join("n1");
    let restore_ckpts: Vec<String> = checkpoint_files(&dir).into_iter().map(|c| c.0).collect();
    assert_eq!(restore_ckpts.len(), 1, "{restore_ckpts:?}");

    // Run 1 on the shipped server (the restore checkpoint is still the newest).
    ShippedServer::start(&dir, &NO_COMPACTION)
        .await
        .stop()
        .await;

    // A long-running deployment, condensed: compact through the head, then two later
    // checkpoints; retention 2 prunes the restore checkpoint. Keys stay outside
    // `/registry` so no server cache ever decodes them.
    let mut wal = LinuxStoreConfig::new(dir.join("store").join("wal"));
    wal.geometry = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    wal.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    wal.allow_volatile = true;
    let cfg = RaftConfig {
        checkpoint_every_entries: 0,
        retain_checkpoints: 2,
        ..RaftConfig::default()
    };
    let (_manifest, store, _report) = open_restored_single_voter(&dir, wal, cfg).unwrap();
    for i in 0..4 {
        put(&store, &format!("/f064/filler-{i}")).await;
    }
    let head = put(&store, "/f064/head").await;
    assert!(store.compact(head).await.unwrap() >= head);
    store.checkpoint().await.unwrap();
    put(&store, "/f064/after-first-checkpoint").await;
    store.checkpoint().await.unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
    let now: Vec<String> = checkpoint_files(&dir).into_iter().map(|c| c.0).collect();
    assert_eq!(now.len(), 2, "{now:?}");
    assert!(
        restore_ckpts.iter().all(|c| !now.contains(c)),
        "restore checkpoint not pruned: {now:?}"
    );

    // Run 2: the shipped restart verifies the continuation and serves the marker.
    let server = ShippedServer::start(&dir, &NO_COMPACTION).await;
    let tls = AdminTls::load(&dir);
    let (status, body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("{CMS}/{MARKER}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(
        status,
        200,
        "marker after pruning: {body}\n{}",
        server.log()
    );
    let cm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cm["data"]["k"], "acked");
    server.stop().await;
}
