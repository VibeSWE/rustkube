//! End-to-end integration tests for periodic time-based MVCC compaction in
//! `SingleNodeServer` (`RaftStore`), including a gate through the shipped
//! `rustkube-server-single` binary.

use std::io::{BufRead as _, BufReader, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_apiserver::{CompactionEvent, PeriodicCompactor};
use rk_raft_store::{OpenReport, RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, Revision, StoreError, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
use rustkube_server_single::{CompactionConfig, ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn single_node_periodic_compaction_reclaims_aged_revisions_and_preserves_recent() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.compaction = CompactionConfig::new(Duration::from_millis(30), Duration::from_millis(120));

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Commit an early wave of writes that should age past the 120ms retention window.
    let old_rev_1 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-a",
            "v1",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();
    let old_rev_2 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-a",
            "v2",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    // Wait briefly (< retention), then write a newer revision that should survive
    // the compaction of `old_rev_1` / `old_rev_2`.
    tokio::time::sleep(Duration::from_millis(70)).await;
    let recent_rev = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-b",
            "fresh",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    // Wait for the periodic compactor to advance the replicated floor and
    // record the completed compaction stats through `old_rev_2`.
    let deadline = Instant::now() + Duration::from_secs(3);
    while (handle.store().compacted_revision() < old_rev_2
        || handle.compaction_stats().last_compacted_rev < old_rev_2.get())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let floor = handle.store().compacted_revision();
    assert!(
        floor >= old_rev_2,
        "expected periodic compaction to reach old_rev_2={old_rev_2}, got floor={floor}"
    );
    assert!(
        handle.store().compacted_rev() >= old_rev_2,
        "replicated compaction floor must advance durably"
    );
    assert!(
        matches!(
            handle
                .store()
                .get(b"/registry/configmaps/default/compact-a", Some(old_rev_1))
                .await,
            Err(StoreError::Compacted { .. })
        ),
        "history older than retention must return 410 Compacted"
    );

    // Recent write (or latest head) remains readable without error.
    let (latest, got_rev) = handle
        .store()
        .get(b"/registry/configmaps/default/compact-b", None)
        .await
        .unwrap();
    assert_eq!(latest.unwrap().value.as_ref(), b"fresh");
    assert!(got_rev >= recent_rev);

    let stats = handle.compaction_stats();
    assert!(stats.compactions >= 1, "expected >=1 compaction: {stats:?}");
    assert_eq!(stats.errors, 0, "unexpected compaction errors: {stats:?}");
    assert!(stats.last_compacted_rev >= old_rev_2.get());

    // Graceful shutdown must drain the compactor before closing RaftStore.
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn single_node_periodic_compaction_disabled_never_compacts() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.compaction = CompactionConfig::disabled();

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let r1 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/disabled",
            "v1",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();
    let _r2 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/disabled",
            "v2",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;

    let stats = handle.compaction_stats();
    assert_eq!(stats.ticks, 0);
    assert_eq!(stats.compactions, 0);
    assert_eq!(
        handle.store().compacted_rev(),
        rk_raft_store::NEVER_COMPACTED
    );
    let (entry, _) = handle
        .store()
        .get(b"/registry/configmaps/default/disabled", Some(r1))
        .await
        .unwrap();
    assert_eq!(entry.unwrap().value.as_ref(), b"v1");

    handle.shutdown().await.unwrap();
}

/// Opens a durable single-voter `RaftStore` in `root` (both checkpoints retained,
/// no periodic checkpoints, so only the explicit ones below exist).
fn open_raft(root: &Path) -> (RaftStore, OpenReport) {
    let mut wal = LinuxStoreConfig::new(root.join("wal"));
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
    RaftStore::open_linux(wal, root.join("checkpoints"), cfg).unwrap()
}

async fn close_raft(store: RaftStore) {
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

async fn put(store: &RaftStore, key: &str, value: &str) -> Revision {
    store
        .txn(TxnRequest::put(key.to_owned(), value.to_owned()))
        .await
        .unwrap()
        .committed_rev()
        .unwrap()
}

/// Astra R1 P1-1: restore checkpoint B (live floor = B's head) over a lower
/// replicated floor and leave the store idle for the retention window. The
/// periodic compactor (the `PeriodicCompactor<RaftStore>` that
/// `SingleNodeServer` runs) must still propose `Compact(head)` and raise the
/// *replicated* floor to the head, so a later fallback to the older checkpoint A
/// + WAL replay keeps every revision that returned `410 Expired` under B expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_compaction_after_checkpoint_restore_survives_fallback_to_older_checkpoint() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Phase 1: history with a replicated floor below checkpoint A, then B.
    let mut revs = Vec::new();
    let (a, b) = {
        let (store, _) = open_raft(root);
        for i in 0..5 {
            revs.push(put(&store, "/registry/configmaps/default/k", &format!("v{i}")).await);
        }
        let replicated = revs[1];
        assert!(store.compact(replicated).await.unwrap() >= replicated);
        assert_eq!(store.compacted_rev(), replicated);
        let a = store.checkpoint().await.unwrap();
        for i in 5..8 {
            revs.push(put(&store, "/registry/configmaps/default/k", &format!("v{i}")).await);
        }
        let b = store.checkpoint().await.unwrap();
        assert!(b > a);
        close_raft(store).await;
        (a, b)
    };
    let (replicated, head) = (revs[1], revs[7]);

    // Phase 2: restored from B. The live floor already hides everything below the
    // head; the replicated floor is still `replicated`. Idle store + compactor.
    {
        let (store, report) = open_raft(root);
        assert_eq!(report.checkpoint_index, Some(b));
        assert_eq!(store.current_revision(), head);
        assert!(
            store.compacted_revision() >= head,
            "restore floor = B's head"
        );
        assert_eq!(store.compacted_rev(), replicated);

        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&targets);
        let (stop_tx, stop_rx) = watch::channel(false);
        let compactor = PeriodicCompactor::new(
            store.clone(),
            CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(80)),
        )
        .with_observer(move |ev| {
            if let CompactionEvent::Compacted { target, .. } = ev {
                seen.lock().unwrap().push(*target);
            }
        });
        let task = tokio::spawn(compactor.run(stop_rx));
        // Wait for BOTH the durable floor and the observer callback (which runs
        // after `compact` returned) so the assertions below never race it.
        let deadline = Instant::now() + Duration::from_secs(5);
        while (store.compacted_rev() < head || !targets.lock().unwrap().contains(&head))
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            store.compacted_rev(),
            head,
            "the idle restored head must be compacted durably once it ages past retention"
        );
        assert!(
            targets.lock().unwrap().contains(&head),
            "Compact(head) proposed"
        );
        let _sent = stop_tx.send(true);
        let stats = task.await.unwrap();
        assert_eq!(stats.errors, 0);
        assert_eq!(
            store.current_revision(),
            head,
            "compaction wrote no revision"
        );
        close_raft(store).await;
    }

    // Phase 3: B rots; recovery falls back to A + WAL replay, which reproduces the
    // replicated `Compact(head)`: revisions expired under B stay expired.
    let b_file = root
        .join("checkpoints")
        .join(format!("checkpoint-{b:020}.chk"));
    let mut raw = std::fs::read(&b_file).unwrap();
    raw[20] ^= 0x10;
    std::fs::write(&b_file, &raw).unwrap();
    let (store, report) = open_raft(root);
    assert_eq!(report.checkpoint_index, Some(a));
    assert!(report.skipped_checkpoints.contains(&b), "{report:?}");
    assert_eq!(store.current_revision(), head);
    assert_eq!(store.compacted_rev(), head);
    assert!(store.compacted_revision() >= head);
    for &old in &revs[1..7] {
        let err = store
            .get(b"/registry/configmaps/default/k", Some(old))
            .await
            .expect_err("revision expired under B must stay expired after the fallback");
        assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
        assert_eq!(err.http_status(), 410);
    }
    let (latest, _) = store
        .get(b"/registry/configmaps/default/k", None)
        .await
        .unwrap();
    assert_eq!(latest.unwrap().value.as_ref(), b"v7");
    close_raft(store).await;
}

/// Bounded capture of a spawned server's output (failure diagnostics only).
const LOG_CAP_BYTES: usize = 64 * 1024;

fn append_log(log: &Mutex<String>, line: &str) {
    let mut s = log.lock().unwrap_or_else(PoisonError::into_inner);
    if s.len() + line.len() < LOG_CAP_BYTES {
        s.push_str(line);
    }
}

/// `key=<u64>` token of a log line.
fn log_field(line: &str, key: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key))
        .and_then(|v| v.parse().ok())
}

/// Drains `pipe` line by line (lossy UTF-8, never stalls the child) into `on_line`.
fn drain_lines(
    pipe: impl Read + Send + 'static,
    mut on_line: impl FnMut(&str) + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => on_line(&String::from_utf8_lossy(&buf)),
            }
        }
    })
}

/// The shipped `rustkube-server-single` binary
/// (`CARGO_BIN_EXE_rustkube-server-single`) on a durable `--data-dir`, stopped
/// with `SIGTERM`. Records every `info: mvcc compaction completed` line that the
/// production compactor (spawned by `SingleNodeServer::start`) prints.
pub(super) struct ShippedServer {
    child: Child,
    pub(super) addr: SocketAddr,
    /// `target=` of every completed scheduled compaction.
    compacted: Arc<Mutex<Vec<u64>>>,
    log: Arc<Mutex<String>>,
    drains: Vec<std::thread::JoinHandle<()>>,
}

impl ShippedServer {
    pub(super) async fn start(data_dir: &Path, compaction: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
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
            .args(compaction)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rustkube-server-single");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let compacted = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::new(Mutex::new(String::new()));

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<String>();
        let mut ready_tx = Some(ready_tx);
        let out_log = Arc::clone(&log);
        let out = drain_lines(stdout, move |line| {
            append_log(&out_log, line);
            if let Some(tx) = ready_tx.take_if(|_| line.contains(" ready in ")) {
                let _sent = tx.send(line.to_owned());
            }
        });
        let err_log = Arc::clone(&log);
        let seen = Arc::clone(&compacted);
        let err = drain_lines(stderr, move |line| {
            append_log(&err_log, line);
            let target = line
                .contains("mvcc compaction completed:")
                .then(|| log_field(line, "target="))
                .flatten();
            if let Some(t) = target {
                seen.lock().unwrap_or_else(PoisonError::into_inner).push(t);
            }
        });
        let mut server = Self {
            child,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            compacted,
            log,
            drains: vec![out, err],
        };
        let ready = match tokio::time::timeout(Duration::from_secs(90), ready_rx).await {
            Ok(Ok(line)) => line,
            other => panic!(
                "rustkube-server-single never became ready ({other:?}):\n{}",
                server.log()
            ),
        };
        let api = ready
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("api="))
            .unwrap_or_else(|| panic!("missing api= in ready line {ready:?}"));
        server.addr = api
            .strip_prefix("https://")
            .unwrap_or(api)
            .parse()
            .unwrap_or_else(|e| panic!("bad api address {api:?}: {e}"));
        server
    }

    pub(super) fn log(&self) -> String {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits until the running process itself completed a scheduled compaction
    /// with `target >= at_least`; returns that target.
    async fn wait_compacted(&self, at_least: Revision) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let best = self
                .compacted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .copied()
                .max();
            if let Some(t) = best.filter(|&t| t >= at_least.get()) {
                return t;
            }
            assert!(
                Instant::now() < deadline,
                "the shipped server never compacted through {at_least} (seen {best:?}):\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// `SIGTERM`, then waits for a clean (zero) exit.
    pub(super) async fn stop(mut self) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap())
            .expect("server pid");
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM");
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "no exit within 60s of SIGTERM:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        for drain in self.drains.drain(..) {
            let _joined = drain.join();
        }
        assert!(
            status.success(),
            "unclean SIGTERM shutdown ({status:?}):\n{}",
            self.log()
        );
    }
}

impl Drop for ShippedServer {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Admin mTLS material the server generated under `<data-dir>/pki`.
pub(super) struct AdminTls {
    pub(super) ca: String,
    cert: String,
    key: String,
}

impl AdminTls {
    pub(super) fn load(data_dir: &Path) -> Self {
        let read = |name: &str| std::fs::read_to_string(data_dir.join("pki").join(name)).unwrap();
        Self {
            ca: read("ca.crt"),
            cert: read("admin.crt"),
            key: read("admin.key"),
        }
    }

    pub(super) fn auth(&self) -> Option<(&str, &str)> {
        Some((self.cert.as_str(), self.key.as_str()))
    }
}

const GATE_CMS: &str = "/api/v1/namespaces/default/configmaps";
const GATE_CM: &str = "ckpt-fallback";
const GATE_KEY: &[u8] = b"/registry/configmaps/default/ckpt-fallback";

fn body_rv(status: u16, body: &str) -> Revision {
    let v: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("{status} {e}: {body}"));
    let rv = v["metadata"]["resourceVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("no resourceVersion ({status}): {body}"));
    Revision(rv.parse().unwrap())
}

async fn gate_create(server: &ShippedServer, tls: &AdminTls, value: &str) -> Revision {
    let body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": GATE_CM},
        "data": {"k": value},
    })
    .to_string();
    let (status, resp) = Box::pin(super::raw_https_post_json(
        server.addr,
        GATE_CMS,
        &tls.ca,
        tls.auth(),
        &body,
    ))
    .await;
    assert_eq!(status, 201, "create ConfigMap: {resp}");
    body_rv(status, &resp)
}

async fn gate_patch(server: &ShippedServer, tls: &AdminTls, value: &str) -> Revision {
    let body = serde_json::json!({"data": {"k": value}}).to_string();
    let (status, resp) = Box::pin(super::raw_https_http1_write(
        server.addr,
        "PATCH",
        &format!("{GATE_CMS}/{GATE_CM}"),
        "application/merge-patch+json",
        &tls.ca,
        tls.auth(),
        &body,
    ))
    .await;
    assert_eq!(status, 200, "patch ConfigMap: {resp}");
    body_rv(status, &resp)
}

/// `LIST configmaps?resourceVersion=<rv>&resourceVersionMatch=Exact`.
async fn gate_list_exact(server: &ShippedServer, tls: &AdminTls, rv: Revision) -> (u16, String) {
    Box::pin(super::raw_https_get(
        server.addr,
        &format!("{GATE_CMS}?resourceVersion={rv}&resourceVersionMatch=Exact"),
        &tls.ca,
        tls.auth(),
    ))
    .await
}

/// Astra R2 P1 (Rule 4): the checkpoint-fallback guarantee through the shipped
/// `rustkube-server-single` binary, not a hand-built `PeriodicCompactor`.
///
/// 1. Runs 1 and 2 of the binary (compaction off) write ConfigMap revisions
///    `rv1, rv2` / `rv3, rv4`; checkpoint A is taken between them and checkpoint
///    B (head `head_b`, no replicated floor) after them.
/// 2. Run 3 (`--compaction-interval 100ms --compaction-retention 400ms`) restores
///    B, whose live floor already hides `rv3`; the running process itself must
///    still propose `Compact(>= head_b)` (observed on its stderr), then exits on
///    `SIGTERM`.
/// 3. With B deleted, an offline open falls back to A + WAL replay and keeps the
///    floor; run 4 of the binary (compaction off, so it cannot re-compact) still
///    answers `410` for an Exact list at `rv3` over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_binary_periodic_compaction_survives_fallback_to_older_checkpoint() {
    const OFF: [&str; 2] = ["--compaction-interval", "0"];
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let store_dir = data_dir.join("store");

    // Run 1: two revisions before checkpoint A.
    let server = ShippedServer::start(&data_dir, &OFF).await;
    let tls = AdminTls::load(&data_dir);
    let rv1 = gate_create(&server, &tls, "v1").await;
    let rv2 = gate_patch(&server, &tls, "v2").await;
    server.stop().await;
    let a = {
        let (store, _) = open_raft(&store_dir);
        let a = store.checkpoint().await.unwrap();
        close_raft(store).await;
        a
    };

    // Run 2: two revisions between A and B, readable at their exact revision.
    let server = ShippedServer::start(&data_dir, &OFF).await;
    let rv3 = gate_patch(&server, &tls, "v3").await;
    let rv4 = gate_patch(&server, &tls, "v4").await;
    assert!(rv1 < rv2 && rv2 < rv3 && rv3 < rv4);
    let (status, body) = gate_list_exact(&server, &tls, rv3).await;
    assert_eq!(status, 200, "uncompacted history is readable: {body}");
    server.stop().await;
    let (b, head_b) = {
        let (store, report) = open_raft(&store_dir);
        assert_eq!(report.checkpoint_index, Some(a));
        assert_eq!(store.compacted_rev(), rk_raft_store::NEVER_COMPACTED);
        let b = store.checkpoint().await.unwrap();
        let head = store.current_revision();
        close_raft(store).await;
        (b, head)
    };
    assert!(b > a && head_b >= rv4);

    // Run 3: restored from B; the production compactor must advance the
    // replicated floor through B's head.
    let server = ShippedServer::start(
        &data_dir,
        &[
            "--compaction-interval",
            "100ms",
            "--compaction-retention",
            "400ms",
        ],
    )
    .await;
    let target = server.wait_compacted(head_b).await;
    let (status, body) = gate_list_exact(&server, &tls, rv3).await;
    assert_eq!(status, 410, "compacted history: {body}");
    server.stop().await;

    // B is lost: recovery falls back to A + WAL replay, which reproduces the
    // replicated `Compact(target)` the shipped process proposed.
    let b_file = store_dir
        .join("checkpoints")
        .join(format!("checkpoint-{b:020}.chk"));
    std::fs::remove_file(&b_file).unwrap();
    {
        let (store, report) = open_raft(&store_dir);
        assert_eq!(report.checkpoint_index, Some(a), "{report:?}");
        assert!(
            store.compacted_rev().get() >= target,
            "replicated floor {} below the shipped compaction target {target}",
            store.compacted_rev()
        );
        for old in [rv1, rv2, rv3] {
            let err = store
                .get(GATE_KEY, Some(old))
                .await
                .expect_err("revision expired under B must stay expired after the fallback");
            assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
        }
        close_raft(store).await;
    }

    // Run 4: the restarted shipped binary serves the same floor over HTTPS.
    let server = ShippedServer::start(&data_dir, &OFF).await;
    let (status, body) = gate_list_exact(&server, &tls, rv3).await;
    assert_eq!(status, 410, "expired after A + WAL replay: {body}");
    let (status, body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("{GATE_CMS}/{GATE_CM}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "{body}");
    let cm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cm["data"]["k"], "v4");
    server.stop().await;
}

/// LEAK-1 shipped-server proof: `--event-ttl` is wired through the shipped
/// `rustkube-server-single` binary, reachable over HTTPS discovery + client
/// Event requests, and expired Events vanish from GET, LIST, and the durable
/// on-disk checkpoint entry table while non-TTL ConfigMaps remain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_binary_event_ttl_expires_events_from_api_and_checkpoint() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let store_dir = data_dir.join("store");

    let server = ShippedServer::start(
        &data_dir,
        &["--compaction-interval", "0", "--event-ttl", "2s"],
    )
    .await;
    let tls = AdminTls::load(&data_dir);

    // 1. Discovery check: `/api/v1` advertises `events`.
    let (status, disc_body) = Box::pin(super::raw_https_get(
        server.addr,
        "/api/v1",
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "GET /api/v1 discovery failed: {disc_body}");
    let disc: serde_json::Value = serde_json::from_str(&disc_body).unwrap();
    assert!(
        disc["resources"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["name"] == "events")),
        "discovery /api/v1 must advertise events: {disc_body}"
    );

    // 2. Real client writes: one Event (TTL 2s) and one ConfigMap (no TTL).
    let ev_name = "ev-shipped-ttl";
    let ev_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": { "name": ev_name, "namespace": "default" },
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": "demo-pod",
            "namespace": "default"
        },
        "reason": "Scheduled",
        "message": "LEAK-1 shipped-server TTL test",
        "type": "Normal"
    })
    .to_string();
    let (status, resp) = Box::pin(super::raw_https_post_json(
        server.addr,
        "/api/v1/namespaces/default/events",
        &tls.ca,
        tls.auth(),
        &ev_body,
    ))
    .await;
    assert_eq!(status, 201, "POST event failed: {resp}");

    let _cm_rv = gate_create(&server, &tls, "keep-me").await;

    // Immediately visible via GET and LIST.
    let (status, get_body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("/api/v1/namespaces/default/events/{ev_name}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "fresh Event must be readable: {get_body}");

    // 3. Wait past the 2s TTL: GET must turn 404 and LIST must omit the Event.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut expired_status = 200u16;
    while Instant::now() < deadline {
        let (st, _) = Box::pin(super::raw_https_get(
            server.addr,
            &format!("/api/v1/namespaces/default/events/{ev_name}"),
            &tls.ca,
            tls.auth(),
        ))
        .await;
        expired_status = st;
        if st == 404 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        expired_status, 404,
        "expired Event must return 404 from shipped server"
    );

    let (status, list_body) = Box::pin(super::raw_https_get(
        server.addr,
        "/api/v1/namespaces/default/events",
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "LIST events failed: {list_body}");
    let list_json: serde_json::Value = serde_json::from_str(&list_body).unwrap();
    let has_ev = list_json["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|i| i["metadata"]["name"] == ev_name));
    assert!(
        !has_ev,
        "expired Event must be absent from LIST: {list_body}"
    );

    let (status, cm_body) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("{GATE_CMS}/{GATE_CM}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "non-TTL ConfigMap must remain: {cm_body}");

    server.stop().await;

    // 4. Verify the persisted checkpoint entry table omits the expired Event
    //    and retains the ConfigMap.
    let (store, _) = open_raft(&store_dir);
    let ckpt_idx = store.checkpoint().await.unwrap();
    close_raft(store).await;

    let ckpt_path = store_dir
        .join("checkpoints")
        .join(format!("checkpoint-{ckpt_idx:020}.chk"));
    let raw = std::fs::read(&ckpt_path).unwrap();
    let decoded = rk_raft_store::decode_checkpoint(&raw).unwrap();
    let ev_key = format!("/registry/events/default/{ev_name}");
    assert!(
        !decoded
            .entries
            .iter()
            .any(|e| e.key.as_ref() == ev_key.as_bytes()),
        "expired Event key {ev_key} must be absent from persisted checkpoint"
    );
    assert!(
        decoded.entries.iter().any(|e| e.key.as_ref() == GATE_KEY),
        "non-TTL ConfigMap must remain in persisted checkpoint"
    );
}

/// LEAK-1 R2 P0 regression: an Event created while `--event-ttl=0` is active
/// must NEVER be retroactively leased or expired when the same data dir is
/// checkpointed and reopened with a positive `--event-ttl=2s`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_binary_zero_ttl_event_survives_reopen_with_positive_ttl() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let store_dir = data_dir.join("store");

    // 1. Boot with --event-ttl=0, verify discovery, POST core Event, stop cleanly.
    let server = ShippedServer::start(
        &data_dir,
        &["--compaction-interval", "0", "--event-ttl", "0"],
    )
    .await;
    let tls = AdminTls::load(&data_dir);

    let (status, disc_body) = Box::pin(super::raw_https_get(
        server.addr,
        "/api/v1",
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(status, 200, "GET /api/v1 discovery failed: {disc_body}");

    let zero_ev = "ev-zero-ttl-keep";
    let ev_json = |name: &str| {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": { "name": name, "namespace": "default" },
            "involvedObject": {
                "apiVersion": "v1",
                "kind": "Pod",
                "name": "demo-pod",
                "namespace": "default"
            },
            "reason": "Scheduled",
            "message": "LEAK-1 zero-TTL survival test",
            "type": "Normal"
        })
        .to_string()
    };
    let (status, resp) = Box::pin(super::raw_https_post_json(
        server.addr,
        "/api/v1/namespaces/default/events",
        &tls.ca,
        tls.auth(),
        &ev_json(zero_ev),
    ))
    .await;
    assert_eq!(status, 201, "POST zero-TTL event failed: {resp}");
    server.stop().await;

    // 2. Persist a flags == 0 checkpoint containing the zero-TTL Event.
    let (store, _) = open_raft(&store_dir);
    let ckpt_idx = store.checkpoint().await.unwrap();
    close_raft(store).await;
    let ckpt_path = store_dir
        .join("checkpoints")
        .join(format!("checkpoint-{ckpt_idx:020}.chk"));
    let raw = std::fs::read(&ckpt_path).unwrap();
    assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0);

    // 3. Reopen the SAME data-dir with --event-ttl=2s, post a fresh 2s-leased
    //    Event as a positive control, wait > 3s, and verify the zero-TTL Event
    //    still returns 200 while the 2s-leased Event returns 404.
    let server = ShippedServer::start(
        &data_dir,
        &["--compaction-interval", "0", "--event-ttl", "2s"],
    )
    .await;
    let leased_ev = "ev-two-sec-expire";
    let (status, resp) = Box::pin(super::raw_https_post_json(
        server.addr,
        "/api/v1/namespaces/default/events",
        &tls.ca,
        tls.auth(),
        &ev_json(leased_ev),
    ))
    .await;
    assert_eq!(status, 201, "POST 2s-leased event failed: {resp}");

    tokio::time::sleep(Duration::from_millis(3_300)).await;

    let (status_zero, body_zero) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("/api/v1/namespaces/default/events/{zero_ev}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(
        status_zero, 200,
        "zero-TTL Event must still return 200 after reopen with --event-ttl=2s: {body_zero}"
    );

    let (status_leased, body_leased) = Box::pin(super::raw_https_get(
        server.addr,
        &format!("/api/v1/namespaces/default/events/{leased_ev}"),
        &tls.ca,
        tls.auth(),
    ))
    .await;
    assert_eq!(
        status_leased, 404,
        "2s-leased Event posted after reopen must expire (404): {body_leased}"
    );
    server.stop().await;
}

/// `POST` (`name` new) or `PUT` (unconditional update) ConfigMap `name`.
async fn write_cm(server: &ShippedServer, tls: &AdminTls, name: &str, value: &str, create: bool) {
    let body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name},
        "data": {"k": value},
    })
    .to_string();
    let (status, resp) = if create {
        Box::pin(super::raw_https_post_json(
            server.addr,
            GATE_CMS,
            &tls.ca,
            tls.auth(),
            &body,
        ))
        .await
    } else {
        Box::pin(super::raw_https_http1_write(
            server.addr,
            "PUT",
            &format!("{GATE_CMS}/{name}"),
            "application/json",
            &tls.ca,
            tls.auth(),
            &body,
        ))
        .await
    };
    assert_eq!(status, if create { 201 } else { 200 }, "{name}: {resp}");
}

/// F-075 through the shipped binary. With the default `--history-*` budget, ~3 MiB
/// of ConfigMap overwrites (more than the old 2 MiB ring) leave an older RV
/// readable (Exact LIST), watchable and its `continue` token valid. Negative: a
/// 1 MiB hard cap still evicts that young history (`410`, warned), while the
/// snapshot-backed `continue` lease survives; an inconsistent budget is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_binary_history_budget_keeps_fresh_rvs_and_meters_the_hard_cap() {
    let dir = TempDir::new().unwrap();
    let blob = "x".repeat(600 << 10);
    for tight in [false, true] {
        let data_dir = dir.path().join(if tight { "tight" } else { "default" });
        let flags: &[&str] = if tight {
            &["--history-soft-mib=1", "--history-hard-mib=1"]
        } else {
            &[]
        };
        let server = ShippedServer::start(&data_dir, flags).await;
        let tls = AdminTls::load(&data_dir);
        assert!(server.log().contains("min_age=75s"), "{}", server.log());
        let get = async |path: String| {
            Box::pin(super::raw_https_get(
                server.addr,
                &path,
                &tls.ca,
                tls.auth(),
            ))
            .await
        };
        let rv = gate_create(&server, &tls, "v0").await;
        write_cm(&server, &tls, "f075-a", "a", true).await;
        let (status, page1) = get(format!("{GATE_CMS}?limit=1")).await;
        assert_eq!(status, 200, "{page1}");
        let page1: serde_json::Value = serde_json::from_str(&page1).unwrap();
        let token = page1["metadata"]["continue"].as_str().unwrap().to_owned();
        for i in 0..6 {
            write_cm(&server, &tls, "f075-big", &format!("{i}{blob}"), i == 0).await;
        }
        let (exact, body) = gate_list_exact(&server, &tls, rv).await;
        let (cont, cbody) = get(format!("{GATE_CMS}?limit=1&continue={token}")).await;
        assert_eq!(cont, 200, "snapshot-backed continue lease: {cbody}");
        if tight {
            assert_eq!(exact, 410, "hard cap evicts young history: {body}");
            assert!(server.log().contains("hard-cap"), "{}", server.log());
        } else {
            assert_eq!(exact, 200, "F-075: rv {rv} within the minimum age: {body}");
            let (ws, events) = get(format!(
                "{GATE_CMS}?watch=true&resourceVersion={rv}&timeoutSeconds=1"
            ))
            .await;
            assert_eq!(ws, 200, "{events}");
            assert!(!events.contains("\"ERROR\""), "{events}");
            assert_eq!(
                events.matches("\"MODIFIED\"").count(),
                5,
                "watch from rv {rv}"
            );
        }
        server.stop().await;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args(["server", "--single-node", "--fake-runtime", "--ephemeral"])
        .args(["--history-soft-mib=1024", "--history-hard-mib=512"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("--history-soft-mib"),
        "{err}"
    );
}

/// F-062 (policy 21, shipped binary): `--compaction-retention` shorter than
/// `--compaction-interval` is a usage error (exit 2, before any data dir is
/// created), never silently raised to one interval of history. Equal values,
/// and a disabled compactor with any retention, still start up.
#[test]
fn shipped_binary_rejects_compaction_retention_below_interval() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let out = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--no-metrics",
            "--no-controllers",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
            "--compaction-interval",
            "10m",
            "--compaction-retention",
            "1m",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .output()
        .expect("run rustkube-server-single");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("--compaction-retention") && stderr.contains("shorter than"),
        "{stderr}"
    );
    assert!(!data_dir.exists(), "refused before touching the data dir");
}

/// F-062 positive control: `retention == interval` (and a disabled compactor
/// with a short retention) are accepted by the shipped binary's parser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shipped_binary_accepts_retention_equal_to_interval() {
    for flags in [
        &[
            "--compaction-interval",
            "2m",
            "--compaction-retention",
            "2m",
        ][..],
        &["--compaction-interval", "0", "--compaction-retention", "1s"][..],
    ] {
        let dir = TempDir::new().unwrap();
        let server = ShippedServer::start(&dir.path().join("data"), flags).await;
        server.stop().await;
    }
}
