//! Offline single-key store repair for `rustkube-server-single`.
//!
//! Upstream Kubernetes does not implement `rest.CorruptObjectDeleterProvider`
//! for `namespaces`, `roles`, `rolebindings`, `clusterroles`, or
//! `clusterrolebindings` (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:147`,
//! `pkg/registry/core/namespace/storage/storage.go:44`,
//! `pkg/registry/rbac/rest/storage_rbac.go:110-125`), so operators repair a
//! corrupt RBAC or Namespace entry by deleting that single raw key directly in
//! the backing KV store (`test/integration/examples/apiserver_test.go:214`).
//!
//! `rustkube-server-single store delete-key` provides the equivalent offline
//! operator path for the shipped single-node native store layout
//! (`<data-dir>/store/{wal,checkpoints}`):
//! - Refuses immediately if the server (or another process) holds the
//!   `<data-dir>/.init.lock` or `<data-dir>/store/wal` exclusive `flock`.
//! - Infers the existing WAL ring geometry directly from `seg-NNNN.wal` files
//!   instead of guessing or creating/growing segments.
//! - Supports `--dry-run` (reports key, value size, and `mod_revision` without
//!   deleting).
//! - Deletes exactly one key through the normal `RaftStore` / `rk-wal`
//!   transaction path and flushes/shuts down cleanly (crash-safe; never edits
//!   WAL or checkpoint files by hand).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, TxnRequest};
use rk_wal::device::{SegmentName, parse_segment_name};
use rk_wal::{Geometry, LinuxStoreConfig, ProbeConfig, SyncChoice, SyncMode};

use crate::config::WalSync;
use crate::error::{ServerError, err_config, err_io, err_storage};
use crate::pki::try_acquire_init_lock;

/// Configuration for `rustkube-server-single store delete-key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreDeleteKeyConfig {
    /// Server data directory (`<data-dir>/store/{wal,checkpoints}`).
    pub data_dir: PathBuf,
    /// Exact raw storage key to inspect or delete (e.g. `/registry/clusterroles/bad`).
    pub key: String,
    /// When `true`, inspect and report key + value size without deleting.
    pub dry_run: bool,
    /// WAL durability mode used when opening the durable store.
    pub wal_sync: WalSync,
    /// Permit opening a WAL on a volatile filesystem (`tmpfs`/`ramfs`; tests only).
    pub allow_volatile_wal: bool,
}

impl StoreDeleteKeyConfig {
    /// Creates a default config targeting `data_dir` and `key`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>, key: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            key: key.into(),
            dry_run: false,
            wal_sync: WalSync::Probe,
            allow_volatile_wal: false,
        }
    }

    /// Validates configuration invariants before touching disk.
    ///
    /// # Errors
    /// [`ServerError`] when `data_dir` or `key` is empty or contains NUL bytes.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(err_config("--data-dir must not be empty"));
        }
        if self.key.is_empty() {
            return Err(err_config("key must not be empty"));
        }
        if self.key.as_bytes().contains(&0) {
            return Err(err_config("key must not contain NUL bytes"));
        }
        Ok(())
    }
}

/// Outcome of `rustkube-server-single store delete-key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteKeyOutcome {
    /// Exact raw key that was inspected or deleted.
    pub key: String,
    /// Length in bytes of the stored value before deletion.
    pub value_bytes: usize,
    /// Previous `mod_rev` of the key.
    pub prev_mod_revision: u64,
    /// New store revision after deletion, or `None` when `--dry-run` was set.
    pub delete_revision: Option<u64>,
}

fn require_existing_dir(path: &Path, label: &str) -> Result<(), ServerError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        err_storage(format!(
            "{label} {} does not exist or cannot be stated: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_dir() {
        return Err(err_storage(format!(
            "{label} {} must be a real directory (not a symlink or file)",
            path.display()
        )));
    }
    Ok(())
}

/// Infers the existing WAL ring [`Geometry`] from `<data-dir>/store/wal`
/// without creating or modifying any files.
///
/// # Errors
/// [`ServerError`] if `wal_dir` has no canonical `seg-NNNN.wal` ring, a hole,
/// symlinked/non-regular segment files, or mismatched segment lengths.
pub(crate) fn infer_wal_geometry(wal_dir: &Path) -> Result<Geometry, ServerError> {
    require_existing_dir(wal_dir, "WAL directory")?;
    let mut slots_seen: BTreeSet<u32> = BTreeSet::new();
    let mut seg_len: Option<u64> = None;

    let entries = fs::read_dir(wal_dir)
        .map_err(|e| err_io(format!("read WAL directory {}: {e}", wal_dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| err_io(format!("read WAL entry in {}: {e}", wal_dir.display())))?;
        let name = entry.file_name();
        #[cfg(unix)]
        let raw_name = {
            use std::os::unix::ffi::OsStrExt as _;
            name.as_bytes()
        };
        #[cfg(not(unix))]
        let raw_name = name.to_string_lossy().into_owned();
        #[cfg(not(unix))]
        let raw_name = raw_name.as_bytes();

        let slot = match parse_segment_name(raw_name) {
            None => continue,
            Some(SegmentName::NonCanonical) => {
                return Err(err_storage(format!(
                    "non-canonical seg-*.wal name in WAL directory {}",
                    wal_dir.display()
                )));
            }
            Some(SegmentName::Slot(slot)) => slot,
        };

        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| err_io(format!("stat WAL segment {}: {e}", entry.path().display())))?;
        if !meta.file_type().is_file() {
            return Err(err_storage(format!(
                "WAL segment {} must be a regular file",
                entry.path().display()
            )));
        }
        let len = meta.len();
        if let Some(prev) = seg_len {
            if prev != len {
                return Err(err_storage(format!(
                    "WAL segment {} length {len} differs from expected {prev}",
                    entry.path().display()
                )));
            }
        } else {
            seg_len = Some(len);
        }
        slots_seen.insert(slot);
    }

    let (Some(&max_slot), Some(segment_len)) = (slots_seen.iter().next_back(), seg_len) else {
        return Err(err_storage(format!(
            "no WAL segments found in {}; refusing to open uninitialized store",
            wal_dir.display()
        )));
    };
    let slots = max_slot
        .checked_add(1)
        .ok_or_else(|| err_storage("WAL slot index overflow"))?;
    if usize::try_from(slots).ok() != Some(slots_seen.len()) {
        return Err(err_storage(format!(
            "WAL segments in {} are not a contiguous ring 0..{slots} ({} present)",
            wal_dir.display(),
            slots_seen.len()
        )));
    }
    Geometry { segment_len, slots }.validate().map_err(|e| {
        err_storage(format!(
            "invalid WAL geometry in {}: {e}",
            wal_dir.display()
        ))
    })
}

/// Refuses immediately if a running server holds `<data-dir>/store/wal`'s
/// exclusive `flock`.
#[cfg(unix)]
fn check_wal_unlocked(wal_dir: &Path) -> Result<(), ServerError> {
    use rustix::fs::{FlockOperation, Mode, OFlags};

    let fd = rustix::fs::open(
        wal_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| err_io(format!("open WAL directory {}: {e}", wal_dir.display())))?;
    loop {
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(err_storage(format!(
                    "data-dir WAL lock on {} is held by a running server; stop rustkube-server-single before running store delete-key",
                    wal_dir.display()
                )));
            }
            Err(e) => {
                return Err(err_io(format!(
                    "flock WAL directory {}: {e}",
                    wal_dir.display()
                )));
            }
        }
    }
}

async fn shutdown_store_blocking(store: RaftStore) {
    let _joined = tokio::task::spawn_blocking(move || {
        store.shutdown();
    })
    .await;
}

/// Opens `<data-dir>/store` offline under the exclusive data-dir and WAL locks,
/// looks up `cfg.key`, and either reports its size (`--dry-run`) or deletes
/// that single key through the crash-safe `RaftStore` / `rk-wal` write path.
///
/// # Errors
/// [`ServerError`] when validation fails, the data directory is missing or
/// locked by a running server, the key does not exist, or storage I/O fails.
pub async fn delete_key(cfg: &StoreDeleteKeyConfig) -> Result<DeleteKeyOutcome, ServerError> {
    cfg.validate()?;

    let data_dir = cfg.data_dir.clone();
    let wal_sync = cfg.wal_sync;
    let allow_volatile = cfg.allow_volatile_wal;

    // Hold `_init_lock` across the entire open -> get -> delete -> shutdown
    // lifecycle so no server can race startup against this offline operation.
    let (init_lock, store) = tokio::task::spawn_blocking(move || {
        require_existing_dir(&data_dir, "data-dir")?;
        let store_dir = data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        require_existing_dir(&store_dir, "store directory")?;
        require_existing_dir(&wal_dir, "WAL directory")?;
        require_existing_dir(&ckpt_dir, "checkpoint directory")?;

        let init_lock = try_acquire_init_lock(&data_dir)?;
        #[cfg(unix)]
        check_wal_unlocked(&wal_dir)?;
        let geometry = infer_wal_geometry(&wal_dir)?;

        let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
        wal_cfg.geometry = geometry;
        wal_cfg.sync = match wal_sync {
            WalSync::Probe => SyncChoice::Probe(ProbeConfig::default()),
            WalSync::Fdatasync => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        };
        wal_cfg.allow_volatile = allow_volatile;
        let (store, _report) = RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default())
            .map_err(|e| err_storage(format!("open durable RaftStore: {e}")))?;
        Ok::<_, ServerError>((init_lock, store))
    })
    .await
    .map_err(|e| err_storage(format!("store open task failed: {e}")))??;

    let result = delete_key_on_open_store(&store, cfg).await;
    shutdown_store_blocking(store).await;
    drop(init_lock);
    result
}

async fn delete_key_on_open_store(
    store: &RaftStore,
    cfg: &StoreDeleteKeyConfig,
) -> Result<DeleteKeyOutcome, ServerError> {
    let (existing, _rev) = store
        .get(cfg.key.as_bytes(), None)
        .await
        .map_err(|e| err_storage(format!("read key {:?}: {e}", cfg.key)))?;
    let Some(kv) = existing else {
        return Err(err_storage(format!("key not found: {:?}", cfg.key)));
    };
    let value_bytes = kv.value.len();
    let prev_mod_rev = kv.mod_rev;

    if cfg.dry_run {
        return Ok(DeleteKeyOutcome {
            key: cfg.key.clone(),
            value_bytes,
            prev_mod_revision: prev_mod_rev.0,
            delete_revision: None,
        });
    }

    let outcome = store
        .txn(TxnRequest::delete(
            bytes::Bytes::copy_from_slice(cfg.key.as_bytes()),
            Some(prev_mod_rev),
        ))
        .await
        .map_err(|e| err_storage(format!("delete key {:?}: {e}", cfg.key)))?;
    let Some(delete_rev) = outcome.committed_rev() else {
        return Err(err_storage(format!(
            "delete key {:?} did not commit (mod_revision {prev_mod_rev} changed concurrently)",
            cfg.key
        )));
    };
    Ok(DeleteKeyOutcome {
        key: cfg.key.clone(),
        value_bytes,
        prev_mod_revision: prev_mod_rev.0,
        delete_revision: Some(delete_rev.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::acquire_init_lock;

    async fn seed_store(data_dir: &Path, pairs: &[(&[u8], &[u8])]) {
        let store_dir = data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        fs::create_dir_all(&wal_dir).unwrap();
        fs::create_dir_all(&ckpt_dir).unwrap();

        let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _report) =
            RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default()).unwrap();
        for (k, v) in pairs {
            store
                .txn(TxnRequest::put(
                    bytes::Bytes::copy_from_slice(k),
                    bytes::Bytes::copy_from_slice(v),
                ))
                .await
                .unwrap();
        }
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    async fn read_key(data_dir: &Path, key: &[u8]) -> Option<Vec<u8>> {
        let store_dir = data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = infer_wal_geometry(&wal_dir).unwrap();
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _report) =
            RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default()).unwrap();
        let val = store
            .get(key, None)
            .await
            .unwrap()
            .0
            .map(|kv| kv.value.to_vec());
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
        val
    }

    fn repair_cfg(data_dir: &Path, key: &str, dry_run: bool) -> StoreDeleteKeyConfig {
        StoreDeleteKeyConfig {
            data_dir: data_dir.to_path_buf(),
            key: key.to_owned(),
            dry_run,
            wal_sync: WalSync::Fdatasync,
            allow_volatile_wal: true,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dry_run_reports_size_and_delete_removes_exactly_one_key_durably() {
        let dir = tempfile::tempdir().unwrap();
        let corrupt = b"\xff\xff\xff\xff\x00corrupt-protobuf";
        let keeper = b"{\"kind\":\"ClusterRole\"}";
        seed_store(
            dir.path(),
            &[
                (b"/registry/clusterroles/bad", corrupt),
                (b"/registry/clusterroles/good", keeper),
            ],
        )
        .await;

        // --dry-run inspects without deleting.
        let dry = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap();
        assert_eq!(dry.key, "/registry/clusterroles/bad");
        assert_eq!(dry.value_bytes, corrupt.len());
        assert!(dry.delete_revision.is_none());
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/bad")
                .await
                .as_deref(),
            Some(corrupt.as_slice())
        );

        // Real delete removes ONLY the requested key through the WAL.
        let del = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", false))
            .await
            .unwrap();
        assert_eq!(del.key, "/registry/clusterroles/bad");
        assert_eq!(del.value_bytes, corrupt.len());
        assert_eq!(del.prev_mod_revision, dry.prev_mod_revision);
        assert!(
            del.delete_revision
                .is_some_and(|r| r > dry.prev_mod_revision)
        );

        // Reopen store: deleted key is gone, sibling key survives untouched.
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/bad").await,
            None
        );
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/good")
                .await
                .as_deref(),
            Some(keeper.as_slice())
        );

        // Deleting a missing key fails cleanly without touching siblings.
        let missing = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", false))
            .await
            .unwrap_err();
        assert!(missing.message().contains("key not found"), "{missing}");
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/good")
                .await
                .as_deref(),
            Some(keeper.as_slice())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_while_wal_or_init_lock_is_held_and_on_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        // Uninitialized dir is refused without creating WAL files.
        let uninit = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/x", true))
            .await
            .unwrap_err();
        assert!(
            uninit.message().contains("does not exist"),
            "unexpected error: {uninit}"
        );
        assert!(!dir.path().join("store").exists());

        seed_store(dir.path(), &[(b"/registry/clusterroles/bad", b"corrupt")]).await;

        // 1. Holding the WAL lock (running RaftStore) must refuse both dry-run and delete.
        let store_dir = dir.path().join("store");
        let wal_dir = store_dir.join("wal");
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = infer_wal_geometry(&wal_dir).unwrap();
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (live_store, _) = RaftStore::open_linux(
            wal_cfg,
            store_dir.join("checkpoints"),
            RaftConfig::default(),
        )
        .unwrap();

        for dry in [true, false] {
            let err = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", dry))
                .await
                .unwrap_err();
            assert!(
                err.message().contains("lock"),
                "dry={dry}: expected lock error, got {err}"
            );
        }
        tokio::task::spawn_blocking(move || live_store.shutdown())
            .await
            .unwrap();

        // 2. Holding `.init.lock` (server initializing) must also refuse immediately.
        let init_guard = acquire_init_lock(dir.path()).unwrap();
        let err = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap_err();
        assert!(err.message().contains("lock"), "{err}");
        drop(init_guard);

        // Once locks are released, dry-run succeeds.
        let ok = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap();
        assert_eq!(ok.value_bytes, 7);
    }
}
