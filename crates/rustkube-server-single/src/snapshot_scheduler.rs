//! Periodic online `RKSNAP` snapshot scheduler with atomic verification and retention.
//!
//! Runs in the background for both single-node (`RaftStore`) and HA (`HaRaftStore`)
//! servers when `--snapshot-interval <DUR>` is non-zero. Each tick:
//! 1. Captures an atomic point-in-time snapshot of the underlying raw store (linearizable
//!    `ReadIndex` in HA mode; `k8s:enc:` envelopes remain opaque).
//! 2. Streams, fully verifies (CRC32C + SHA-256 + EOF), `fsync`s, and atomically
//!    publishes `rk-snapshot-<unix_secs:020>-rev<head_rev:020>-n<node_id>.rksnap` (mode
//!    `0600`) via [`save_verified_stream`].
//! 3. **Only after step 2 succeeds**, prunes the oldest `rk-snapshot-*.rksnap` files in
//!    the target directory beyond `retention`. Non-matching files are never touched.

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_informer::ShutdownSignal;
use rk_raft_store::ha::ReadConsistency;
use rk_raft_store_snapshot::{
    CaptureMeta, SaveReport, SourceIdentity, SourceKind, save_verified_stream, write_mvcc_snapshot,
};
use tokio::task::JoinHandle;

use crate::store::ControlPlaneStore;

/// Default number of scheduled snapshots retained per directory.
pub const DEFAULT_SNAPSHOT_RETENTION: usize = 5;
/// Maximum wait for an online capture during a scheduled tick.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);
/// Filename prefix identifying snapshots managed by the scheduler.
const FILE_PREFIX: &str = "rk-snapshot-";
/// Filename suffix identifying snapshots managed by the scheduler.
const FILE_SUFFIX: &str = ".rksnap";

/// Periodic online snapshot schedule (`--snapshot-interval`, `--snapshot-dir`,
/// `--snapshot-retention`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotScheduleConfig {
    /// Interval between scheduled online snapshots (`Duration::ZERO` disables).
    pub interval: Duration,
    /// Target directory (`None` defaults to `<data-dir>/snapshots`).
    pub dir: Option<PathBuf>,
    /// Number of newest `rk-snapshot-*.rksnap` files to keep after each successful save.
    pub retention: usize,
}

impl Default for SnapshotScheduleConfig {
    fn default() -> Self {
        Self {
            interval: Duration::ZERO,
            dir: None,
            retention: DEFAULT_SNAPSHOT_RETENTION,
        }
    }
}

impl SnapshotScheduleConfig {
    /// `true` when periodic online snapshots are enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !self.interval.is_zero()
    }

    /// Resolves the destination directory (`self.dir`, or `data_dir/snapshots`).
    #[must_use]
    pub fn resolved_dir(&self, data_dir: &Path) -> PathBuf {
        self.dir
            .clone()
            .unwrap_or_else(|| data_dir.join("snapshots"))
    }
}

/// Parses `--snapshot-interval`, `--snapshot-dir`, and `--snapshot-retention`.
pub(crate) fn apply(
    cfg: &mut crate::config::ServerConfig,
    flag: &str,
    value: &str,
) -> Option<Result<(), crate::error::ServerError>> {
    let cfg = &mut cfg.snapshot_schedule;
    match flag {
        "--snapshot-interval" => {
            Some(crate::cli::parse_duration(flag, value).map(|d| cfg.interval = d))
        }
        "--snapshot-dir" => Some(if value.is_empty() {
            Err(crate::error::err_config("--snapshot-dir must not be empty"))
        } else {
            cfg.dir = Some(PathBuf::from(value));
            Ok(())
        }),
        "--snapshot-retention" => Some(value.parse::<usize>().map(|n| cfg.retention = n).map_err(
            |e| crate::error::err_config(format!("invalid --snapshot-retention {value:?}: {e}")),
        )),
        _ => None,
    }
}

/// Ensures `dir` exists with owner-only `0700` permissions (snapshots may hold Secrets).
fn ensure_dir(dir: &Path) -> io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Runs one capture → verified-save → retention cycle.
pub(crate) async fn run_once<S: ControlPlaneStore>(
    store: &S,
    dir: &Path,
    retention: usize,
) -> Result<(SaveReport, usize), String> {
    ensure_dir(dir).map_err(|e| format!("create snapshot dir `{}`: {e}", dir.display()))?;

    let (capture, meta, identity, node_label) = if let Some(ha) = store.ha_store() {
        let cap = tokio::time::timeout(
            CAPTURE_TIMEOUT,
            ha.capture_with(ReadConsistency::Linearizable),
        )
        .await
        .map_err(|_e| "timed out waiting for HA snapshot capture".to_owned())?
        .map_err(|e| format!("HA snapshot capture failed: {e}"))?;
        let head = cap.capture.snapshot.revision();
        let meta = CaptureMeta {
            head_rev: head,
            compacted_rev: cap.capture.compacted_rev.min(head),
            term: cap.term,
            applied_index: cap.applied_index,
            source: SourceKind::Live,
        };
        let identity = SourceIdentity {
            cluster_id: if cap.cluster_id != 0 {
                format!("{:016x}", cap.cluster_id)
            } else {
                String::new()
            },
            node_id: cap.node_id.to_string(),
            voters: cap
                .membership
                .voters()
                .iter()
                .map(ToString::to_string)
                .collect(),
        };
        (cap.capture, meta, identity, format!("n{}", cap.node_id))
    } else if let Some(single) = store.raft_store() {
        if single.is_fenced() {
            return Err("store is shut down or poisoned".to_owned());
        }
        let cloned = single.clone();
        let cap = tokio::time::timeout(
            CAPTURE_TIMEOUT,
            tokio::task::spawn_blocking(move || cloned.capture_blocking()),
        )
        .await
        .map_err(|_e| "timed out waiting for snapshot capture".to_owned())?
        .map_err(|e| format!("snapshot capture task aborted: {e}"))?
        .map_err(|e| format!("snapshot capture failed: {e}"))?;
        let head = cap.snapshot.revision();
        let meta = CaptureMeta {
            head_rev: head,
            compacted_rev: cap.compacted_rev.min(head),
            term: 0,
            applied_index: 0,
            source: SourceKind::Live,
        };
        (cap, meta, SourceIdentity::default(), "single".to_owned())
    } else {
        return Err("scheduled snapshots require a RaftStore or HaRaftStore".to_owned());
    };

    let created = unix_now();
    let filename = format!(
        "{FILE_PREFIX}{created:020}-rev{:020}-{node_label}{FILE_SUFFIX}",
        meta.head_rev.get()
    );
    let dest = dir.join(filename);
    let dir_for_prune = dir.to_path_buf();
    let (report, pruned) =
        tokio::task::spawn_blocking(move || -> Result<(SaveReport, usize), String> {
            let rep = save_verified_stream(&dest, true, Some(meta.head_rev), &mut |w| {
                write_mvcc_snapshot(w, &capture, &meta, &identity, created)?;
                Ok(())
            })
            .map_err(|e| format!("save scheduled snapshot `{}`: {e}", dest.display()))?;
            let pruned = prune_old(&dir_for_prune, retention)?;
            Ok((rep, pruned))
        })
        .await
        .map_err(|e| format!("snapshot save task aborted: {e}"))??;

    Ok((report, pruned))
}

/// Removes the oldest managed `rk-snapshot-*.rksnap` files in `dir` exceeding `keep`.
pub(crate) fn prune_old(dir: &Path, keep: usize) -> Result<usize, String> {
    if keep == 0 {
        return Ok(0);
    }
    let mut names: Vec<String> = Vec::new();
    let rd =
        fs::read_dir(dir).map_err(|e| format!("read snapshot dir `{}`: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("scan snapshot dir `{}`: {e}", dir.display()))?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s.starts_with(FILE_PREFIX) && s.ends_with(FILE_SUFFIX) {
            names.push(s.to_owned());
        }
    }
    names.sort();
    let excess = names.len().saturating_sub(keep);
    let mut removed = 0usize;
    for old in names.into_iter().take(excess) {
        let p = dir.join(&old);
        match fs::remove_file(&p) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let mut stderr = io::stderr().lock();
                let _ignored = writeln!(
                    stderr,
                    "warning: failed to prune old snapshot `{}`: {e}",
                    p.display()
                );
            }
        }
    }
    Ok(removed)
}

/// Spawns the periodic online snapshot task when `config.is_enabled()`.
pub(crate) fn spawn_snapshot_scheduler<S: ControlPlaneStore>(
    store: S,
    config: &SnapshotScheduleConfig,
    data_dir: &Path,
    mut shutdown: ShutdownSignal,
) -> Option<JoinHandle<()>> {
    if !config.is_enabled() {
        return None;
    }
    let dir = config.resolved_dir(data_dir);
    let interval = config.interval;
    let retention = config.retention;
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Wait one full interval before taking the first scheduled snapshot.
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = ticker.tick() => {}
        }
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let t0 = Instant::now();
            match run_once(&store, &dir, retention).await {
                Ok((rep, pruned)) => {
                    let mut stderr = io::stderr().lock();
                    let _ignored = writeln!(
                        stderr,
                        "info: scheduled snapshot saved: path={} head_rev={} bytes={} pruned={} elapsed_ms={}",
                        rep.path.display(),
                        rep.header.head_rev.get(),
                        rep.file_len,
                        pruned,
                        t0.elapsed().as_millis(),
                    );
                }
                Err(err) => {
                    let mut stderr = io::stderr().lock();
                    let _ignored = writeln!(
                        stderr,
                        "warning: scheduled snapshot failed: dir={} err={err} elapsed_ms={}",
                        dir.display(),
                        t0.elapsed().as_millis(),
                    );
                }
            }
        }
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use bytes::Bytes;
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_raft_store_snapshot::{SourceKind, load_verified, verify_file};
    use rk_store_api::{KvStore as _, TxnRequest};
    use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn prune_old_keeps_newest_and_ignores_unmanaged_files() {
        let tmp = TempDir::new().unwrap();
        for i in 1..=6u64 {
            let name = format!(
                "rk-snapshot-{:020}-rev{:020}-n1.rksnap",
                1_700_000_000 + i,
                i
            );
            fs::write(tmp.path().join(name), b"snap").unwrap();
        }
        fs::write(tmp.path().join("manual-backup.rksnap"), b"keep").unwrap();
        fs::write(tmp.path().join("notes.txt"), b"keep").unwrap();

        let removed = prune_old(tmp.path(), 3).unwrap();
        assert_eq!(removed, 3);

        let mut remaining: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(
            remaining,
            vec![
                "manual-backup.rksnap",
                "notes.txt",
                "rk-snapshot-00000000001700000004-rev00000000000000000004-n1.rksnap",
                "rk-snapshot-00000000001700000005-rev00000000000000000005-n1.rksnap",
                "rk-snapshot-00000000001700000006-rev00000000000000000006-n1.rksnap",
            ]
        );
    }

    #[tokio::test]
    async fn run_once_saves_verified_0600_snapshot_and_enforces_retention() {
        let tmp = TempDir::new().unwrap();
        let wal_dir = tmp.path().join("wal");
        fs::create_dir_all(&wal_dir).unwrap();
        let wal = rk_wal::LinuxDirectStore::open(LinuxStoreConfig {
            geometry: Geometry {
                segment_len: 256 * 1024,
                slots: 4,
            },
            sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
            allow_volatile: true,
            ..LinuxStoreConfig::new(wal_dir)
        })
        .unwrap();
        let (store, _) =
            RaftStore::open(wal, MemCheckpointStore::default(), RaftConfig::default()).unwrap();
        let snap_dir = tmp.path().join("snapshots");

        for i in 1..=3u64 {
            store
                .txn(TxnRequest::put(
                    Bytes::from(format!("/registry/sched/k{i}")),
                    Bytes::from(format!("v{i}")),
                ))
                .await
                .unwrap();
            let (rep, _pruned) = run_once(&store, &snap_dir, 2).await.unwrap();
            assert_eq!(rep.header.source, SourceKind::Live);
            assert_eq!(
                fs::metadata(&rep.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            verify_file(&rep.path).unwrap();
        }

        let mut managed: Vec<PathBuf> = fs::read_dir(&snap_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rksnap"))
            .collect();
        managed.sort();
        assert_eq!(managed.len(), 2, "expected retention=2, got {managed:?}");
        let latest = load_verified(managed.last().unwrap()).unwrap();
        assert!(
            latest
                .entries
                .iter()
                .any(|e| e.key.as_ref() == b"/registry/sched/k3")
        );

        store.shutdown();
    }
}
