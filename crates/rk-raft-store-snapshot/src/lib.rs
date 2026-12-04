//! # `rk-raft-store-snapshot` — portable, checksummed snapshots (`tool-rk-snapshot-restore`)
//!
//! Save the full keyspace of an `rk-raft-store` data dir into one portable `RKSNAP`
//! archive and restore it into fresh 1-voter or N-voter data dirs holding **every object
//! and every revision reproduced bit-for-bit**. The CLI is
//! `rustkube ctl snapshot save|restore|verify|status` (crate `rustkube`).
//!
//! ## Startup contract (the exact boundary)
//!
//! | restore | what the data dir is | how it starts |
//! | :--- | :--- | :--- |
//! | **1 voter** | a complete single-voter store | immediately: [`open_restored_single_voter`] (single-voter `RaftStore`) |
//! | **N > 1 voters** | an **offline bootstrap directory**: byte-identical RKCK v2 checkpoint + CRC-sealed `rk-cluster.manifest` + one deterministic fresh cluster ID | only by the multi-voter HA Raft server (`rk-raft-store-ha`, which reads [`ClusterManifest::load`]) |
//!
//! A single-voter `RaftStore` never claims to run a multi-voter quorum: opening one of
//! the N voter directories as an independent, writable single-voter store would fork the
//! restored cluster, so [`open_restored_single_voter`] / [`verify_single_voter_manifest`]
//! refuse ([`ErrorKind::Refused`]) any manifest with more than one voter. The raw
//! [`open_data_dir`] does not read the manifest; use it only for data dirs you know are
//! single-voter (sources, tests).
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
//!    A non-empty data dir is refused unless `--force`, which (only while no store holds
//!    its `rk-wal` lock) atomically exchanges it with the restored dir and keeps the
//!    previous contents as `<data-dir>.pre-restore-<nonce>` (never deleted). A
//!    checkpoint larger than `--max-checkpoint-bytes` (default 8 GiB, the store's own
//!    read bound) is refused before any target is touched.
//! 4. **Restore, three voters:** run the *same* command on each node with its own
//!    `--name` (`n1`, `n2`, `n3`) and the *same*
//!    `--initial-cluster n1=…,n2=…,n3=…` (and optional `--initial-cluster-token`):
//!    every node derives the same fresh `cluster_id` ([`derive_cluster_id`]) and writes
//!    byte-identical checkpoints. Or restore all three on one host with
//!    `--data-dir-root /srv/restore` (→ `/srv/restore/n1`, `…/n2`, `…/n3`) and ship them.
//!    These are bootstrap directories for the HA Raft server only (see the startup
//!    contract above): never start a single-voter store on one of them.
//! 5. **Start** the node(s) on the restored data dir(s) — a 1-voter dir with
//!    [`open_restored_single_voter`], voter dirs with the HA Raft server. Check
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
    DEFAULT_CLUSTER_TOKEN, DEFAULT_MAX_CHECKPOINT_BYTES, LoadedSnapshot, RESTORE_INDEX,
    RESTORE_TERM, RestoreOptions, RestoreReport, RestoreTarget, RestoredVoter, derive_cluster_id,
    load_verified, restore, restore_all_voters,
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

/// Opens a data dir the way the single-voter server does: `rk-wal` in
/// `<data_dir>/rk-wal` with `wal`'s geometry / sync mode, checkpoints in
/// `<data_dir>/rk-checkpoints`. It does **not** read `rk-cluster.manifest`: for a
/// restored data dir use [`open_restored_single_voter`].
pub fn open_data_dir(
    data_dir: &std::path::Path,
    mut wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> core::result::Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport), rk_raft_store::Error>
{
    wal.dir = data_dir.join(WAL_SUBDIR);
    rk_raft_store::RaftStore::open_linux(wal, data_dir.join(CHECKPOINT_SUBDIR), raft)
}

/// Loads `<data_dir>/rk-cluster.manifest` and checks that it describes a **1-voter**
/// cluster whose only voter is this data dir's node.
///
/// [`ErrorKind::Refused`] for a multi-voter manifest (an offline HA bootstrap directory
/// that only the multi-voter Raft server may start) and for a data dir without a
/// manifest (not a restored data dir); [`ErrorKind::Corrupt`] for a damaged manifest.
pub fn verify_single_voter_manifest(data_dir: &std::path::Path) -> Result<ClusterManifest> {
    match std::fs::symlink_metadata(data_dir.join(MANIFEST_FILE)) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(error::err(
                ErrorKind::Refused,
                format!(
                    "`{}` has no {MANIFEST_FILE}: not a restored data dir",
                    data_dir.display()
                ),
            ));
        }
        Err(e) => return Err(error::io_err("stat", &data_dir.join(MANIFEST_FILE), e)),
    }
    let m = ClusterManifest::load(data_dir)?;
    if !m.is_single_voter() {
        return Err(error::err(
            ErrorKind::Refused,
            format!(
                "`{}` is voter `{}` of a {}-voter restored cluster `{}`: an offline bootstrap directory for the HA Raft server (rk-raft-store-ha), never a standalone single-voter store",
                data_dir.display(),
                m.node_id,
                m.voters.len(),
                m.cluster_id
            ),
        ));
    }
    Ok(m)
}

/// Opens a **1-voter** restored data dir as a single-voter `RaftStore` after
/// [`verify_single_voter_manifest`]; refuses (before touching the store) a voter
/// directory of a multi-voter restore.
pub fn open_restored_single_voter(
    data_dir: &std::path::Path,
    wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> Result<(
    ClusterManifest,
    rk_raft_store::RaftStore,
    rk_raft_store::OpenReport,
)> {
    let m = verify_single_voter_manifest(data_dir)?;
    let (store, report) = open_data_dir(data_dir, wal, raft)
        .map_err(|e| error::store_err("open restored store", &e))?;
    Ok((m, store, report))
}
