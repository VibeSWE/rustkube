//! # `rk-raft-store-snapshot` — portable, checksummed snapshots (`tool-rk-snapshot-restore`)
//!
//! Save the full keyspace of an `rk-raft-store` data dir into one portable `RKSNAP`
//! archive and restore it into fresh 1-voter or N-voter data dirs that
//! `RaftStore::open_linux` opens immediately with **every object and every revision
//! reproduced bit-for-bit**. The CLI is `rustkube ctl snapshot save|restore|verify|status`
//! (crate `rustkube`).
//!
//! | piece | where |
//! | :--- | :--- |
//! | archive format: header CRC32C, per-record CRC32C frames, whole-file SHA-256 trailer | [`format`] |
//! | cold / read-only checkpoint / live save, WAL geometry inference | [`save`] |
//! | staged, `fsync`ed, refusal-first restore into 1..=9 voters | [`restore`] |
//! | restored cluster identity + explicit voter set (`rk-cluster.manifest`) | [`manifest`] |
//!
//! ## What is preserved exactly
//!
//! * every key and its **raw value bytes** — `rk-crypto-kms` `k8s:enc:` envelopes are
//!   copied verbatim; saving, verifying and restoring never need (or see) a KMS / AEAD
//!   key, and no plaintext is ever produced. The header carries only an inventory
//!   (encrypted-value counts per provider prefix, plaintext Secret count);
//! * per key `create_rev`, `mod_rev` and `version`;
//! * the store's head revision (`current_revision()`) and its replicated compaction floor
//!   (`RaftStore::compacted_rev()`, including "never compacted").
//!
//! The live MVCC floor of the restored store is its head (no history exists before a
//! snapshot — exactly what a restart from a checkpoint gives), and lease TTLs are not
//! part of `rk-raft-store`'s applied state; the format reserves a per-record TTL
//! ([`SnapshotRecord::ttl_secs`]) and restore refuses rather than drops one.
//!
//! ## Restore drill
//!
//! Run it against a scratch host at least once per release; every step has a stable exit
//! code (`0` ok, `1` I/O / store, `2` usage, `3` corrupt, `4` refused, `5` unsupported)
//! and `--output json`.
//!
//! 1. **Save.** Cold, from a stopped node (exclusive lock; refused while the node runs):
//!    `rustkube ctl snapshot save /backup/rk-$(date +%F).rksnap --data-dir /var/lib/rustkube`.
//!    Next to a running node, read-only from its newest checkpoint:
//!    add `--from-checkpoint`. In-process (API server admin path): [`save_live`].
//! 2. **Verify** — off-host, after every copy:
//!    `rustkube ctl snapshot verify /backup/rk-….rksnap` checks the header CRC, every
//!    record CRC, key order, revision sanity, the record count, total value bytes, the
//!    SHA-256 and EOF. `rustkube ctl snapshot status …` adds the header, the encryption
//!    inventory and per-resource key counts (compare against `kubectl get -A | wc -l`).
//! 3. **Restore, one voter:** on the fresh node, with the node **stopped**:
//!    `rustkube ctl snapshot restore /backup/rk-….rksnap --data-dir /var/lib/rustkube
//!    --name n1 --initial-cluster n1=https://10.0.0.1:2380`.
//!    A non-empty data dir is refused unless `--force`, which moves it to
//!    `<data-dir>.pre-restore-<nonce>` (never deleted).
//! 4. **Restore, three voters:** run the *same* command on each node with its own
//!    `--name` (`n1`, `n2`, `n3`) and the *same*
//!    `--initial-cluster n1=…,n2=…,n3=…` (and optional `--initial-cluster-token`):
//!    every node derives the same fresh `cluster_id` ([`derive_cluster_id`]) and writes
//!    byte-identical checkpoints. Or restore all three on one host with
//!    `--data-dir-root /srv/restore` (→ `/srv/restore/n1`, `…/n2`, `…/n3`) and ship them.
//! 5. **Start** the node(s) on the restored data dir(s). Check
//!    `<data-dir>/rk-cluster.manifest` (`cluster_id`, `node_id`, `voter=` lines, the
//!    archive SHA-256), then that the API server lists the expected objects at the
//!    snapshot's `head_rev` and that Secrets decrypt with the **same** encryption
//!    configuration (KMS plugin / AEAD keys) the source used.
//! 6. **Never** point restored voters at the source cluster's peers: the fresh
//!    `cluster_id` makes them a different cluster (a restore that would reuse the source
//!    cluster ID recorded in the archive is refused).
//!
//! ## Layout of a restored data dir
//!
//! ```text
//! <data-dir>/rk-checkpoints/checkpoint-00000000000000000001.chk   RKCK v2, term 1, index 1
//! <data-dir>/rk-cluster.manifest                                  ClusterManifest (CRC32C)
//! <data-dir>/rk-wal/                                              created by the first open
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod error;
pub mod format;
pub(crate) mod fsx;
pub mod manifest;
pub mod restore;
pub mod save;

pub use crate::error::{Error, ErrorKind, Result};
pub use crate::format::{
    FORMAT_VERSION, Finished, Inventory, InventoryBuilder, MAGIC, SnapshotHeader, SnapshotReader,
    SnapshotRecord, SnapshotWriter, SourceIdentity, SourceKind, TOOL, VerifyReport, hex,
    verify_reader,
};
pub use crate::manifest::{
    ClusterManifest, MANIFEST_FILE, MAX_VOTERS, Voter, parse_initial_cluster, validate_voters,
};
pub use crate::restore::{
    DEFAULT_CLUSTER_TOKEN, LoadedSnapshot, RESTORE_INDEX, RESTORE_TERM, RestoreOptions,
    RestoreReport, RestoreTarget, RestoredVoter, derive_cluster_id, load_verified, restore,
    restore_all_voters,
};
pub use crate::save::{
    CHECKPOINT_SUBDIR, CaptureMeta, DataDirOptions, SaveOptions, SaveReport, WAL_SUBDIR,
    infer_wal_geometry, save_checkpoint_only, save_data_dir, save_live, save_mvcc_snapshot,
    write_archive,
};
/// Re-exported so CLI callers configure a cold save without depending on `rk-wal`.
pub use rk_wal::{SyncChoice, SyncMode};

/// Opens and fully verifies the archive at `path` (header, every record, SHA-256, EOF).
pub fn verify_file(path: &std::path::Path) -> Result<VerifyReport> {
    let f = std::fs::File::open(path).map_err(|e| error::io_err("open snapshot", path, e))?;
    let mut inp = std::io::BufReader::with_capacity(256 * 1024, f);
    verify_reader(&mut inp)
}

/// Opens a restored (or any) data dir the way the server does: `rk-wal` in
/// `<data_dir>/rk-wal` with `wal`'s geometry / sync mode, checkpoints in
/// `<data_dir>/rk-checkpoints`.
pub fn open_data_dir(
    data_dir: &std::path::Path,
    mut wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> core::result::Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport), rk_raft_store::Error>
{
    wal.dir = data_dir.join(WAL_SUBDIR);
    rk_raft_store::RaftStore::open_linux(wal, data_dir.join(CHECKPOINT_SUBDIR), raft)
}
