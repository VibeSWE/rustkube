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
//! | **N > 1 voters** | an **offline bootstrap directory**: byte-identical RKCK v2 checkpoint + CRC-sealed `rk-cluster.manifest` + one deterministic fresh cluster ID | only by a multi-voter HA Raft server that reads [`ClusterManifest::load`] (`rk-raft-store-ha`, not yet part of this revision): the directories are ready for it, nothing in this build starts them |
//!
//! A single-voter `RaftStore` never claims to run a multi-voter quorum: opening one of
//! the N voter directories as an independent, writable single-voter store would fork the
//! restored cluster, so [`open_restored_single_voter`] / [`verify_single_voter_manifest`]
//! refuse ([`ErrorKind::Refused`]) any manifest with more than one voter. The raw
//! [`open_data_dir`] does not read the manifest; use it only for data dirs you know are
//! single-voter (sources, tests).
//!
//! [`open_restored_single_voter`] is fail-closed and race-free against
//! `restore --force`: it pins the data dir as one fd, takes its **parent's** and its own
//! exclusive `flock`s (a forced restore holds the parent lock across every swap), then
//! re-verifies `stat(path) == fstat(fd)` under them — so the path-based `RaftStore::open`
//! can never run on a directory exchanged in meanwhile. It verifies the manifest and, on
//! **every** open, the newest checkpoint (present, within
//! `RaftConfig::max_checkpoint_bytes`, decoding cleanly) through that fd **before**
//! `RaftStore` could skip it and start empty, and after the open requires the store to
//! have loaded exactly that checkpoint and to stand at or above the restored head
//! revision — a store that skipped the checkpoint anyway (e.g. a transient read error) is
//! shut down and refused, never returned empty.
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
//!    These are offline bootstrap directories for a multi-voter HA Raft server only
//!    (see the startup contract above): never start a single-voter store on one of them.
//! 5. **Start** the node(s) on the restored data dir(s) — a 1-voter dir with
//!    [`open_restored_single_voter`], voter dirs with the multi-voter HA Raft server once
//!    it is deployed (not part of this revision). Check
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
//! <data-dir>/rk-wal/                                              empty, 0700 (the store's lock dir)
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
    let dir = fsx::open_dir_path(data_dir, false).map_err(|e| match e {
        rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => no_manifest(data_dir),
        e => error::io_err("open data dir", data_dir, e.into()),
    })?;
    single_voter_manifest_at(std::os::fd::AsFd::as_fd(&dir), data_dir)
}

#[cold]
#[inline(never)]
fn no_manifest(data_dir: &std::path::Path) -> Error {
    error::err(
        ErrorKind::Refused,
        format!(
            "`{}` has no {MANIFEST_FILE}: not a restored data dir",
            data_dir.display()
        ),
    )
}

fn single_voter_manifest_at(
    dir: std::os::fd::BorrowedFd<'_>,
    data_dir: &std::path::Path,
) -> Result<ClusterManifest> {
    if fsx::stat_at(dir, MANIFEST_FILE, &data_dir.join(MANIFEST_FILE))?.is_none() {
        return Err(no_manifest(data_dir));
    }
    let m = ClusterManifest::load_at(dir, data_dir)?;
    if !m.is_single_voter() {
        return Err(error::err(
            ErrorKind::Refused,
            format!(
                "`{}` is voter `{}` of a {}-voter restored cluster `{}`: an offline bootstrap directory for a multi-voter HA Raft server, never a standalone single-voter store",
                data_dir.display(),
                m.node_id,
                m.voters.len(),
                m.cluster_id
            ),
        ));
    }
    Ok(m)
}

/// Opens a **1-voter** restored data dir as a single-voter `RaftStore`, fail-closed:
///
/// 1. pins `data_dir` as one fd, then takes — in the global lock order — the exclusive
///    `flock` of its parent (`..` of the fd) and of the data dir itself, and only then
///    re-verifies that `data_dir` still names the pinned directory (Astra 6.2 R3 P1-3).
///    `restore --force` holds the parent lock across every exchange, so from here on the
///    path cannot be swapped ([`ErrorKind::Refused`] while a restore holds a lock, or
///    when the path was exchanged before the locks were taken);
/// 2. [`verify_single_voter_manifest`] through that fd (a multi-voter bootstrap
///    directory is refused before anything is touched);
/// 3. makes sure `rk-wal/` exists;
/// 4. verifies — on **every** open, also when `rk-wal` already holds an allocated (even
///    empty) segment (Astra 6.2 R3 P1-1) — the newest checkpoint through the fd:
///    present, at most `raft.max_checkpoint_bytes`, decoding cleanly, and the manifest's
///    `(term, index, head, compaction floor)` while it is the restore checkpoint — a
///    missing, oversized or corrupt one fails closed **before** `RaftStore::open` could
///    skip it and initialize an empty store (the checkpoint is left untouched);
/// 5. re-verifies, under the held locks, that `data_dir` and `data_dir/rk-wal` are the
///    pinned directories, then opens the store (which takes `rk-wal`'s `flock`);
/// 6. re-verifies that `data_dir` and its `rk-wal` are still the pinned directories, that
///    the manifest is unchanged, that the store loaded exactly the checkpoint step 4
///    verified and that it stands at or above the restored head revision (Astra 6.2 R3
///    P1-2) — otherwise the store is shut down and the open fails, never returning an
///    empty store for a non-empty restored snapshot.
pub fn open_restored_single_voter(
    data_dir: &std::path::Path,
    wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> Result<(
    ClusterManifest,
    rk_raft_store::RaftStore,
    rk_raft_store::OpenReport,
)> {
    use std::os::fd::AsFd;
    let lock = fsx::DataDirLock::acquire(data_dir)?;
    let m = single_voter_manifest_at(lock.fd.as_fd(), data_dir)?;
    lock.ensure_wal_dir(data_dir)?;
    let verified = restore::verify_bootstrap_checkpoint(
        lock.fd.as_fd(),
        data_dir,
        &m,
        raft.max_checkpoint_bytes,
    )?;
    // Under the held parent + data-dir locks: the path the store opens is the pinned one.
    lock.verify_pinned(data_dir)?;
    fsx::fault::hit("open:before-store", data_dir)?;
    let (store, report) = open_data_dir(data_dir, wal, raft)
        .map_err(|e| error::store_err("open restored store", &e))?;
    let checked = recheck_after_open(&lock, data_dir, &m)
        .and_then(|()| check_loaded(&store, &report, &m, verified, data_dir));
    if let Err(e) = checked {
        store.shutdown();
        drop(store);
        return Err(e);
    }
    // The store now holds `rk-wal`'s lock, which a forced restore also needs.
    drop(lock);
    Ok((m, store, report))
}

/// [`ErrorKind::Store`] unless the opened store loaded exactly the checkpoint the
/// pre-open check verified and stands at or above the restored head revision: a store
/// that skipped (or lost) that checkpoint during its own read — e.g. on a transient I/O
/// error — and started empty is never handed out (Astra 6.2 R3 P1-2).
fn check_loaded(
    store: &rk_raft_store::RaftStore,
    report: &rk_raft_store::OpenReport,
    m: &ClusterManifest,
    verified: u64,
    data_dir: &std::path::Path,
) -> Result<()> {
    let head = store.mvcc().current_revision();
    if report.checkpoint_index == Some(verified) && head >= m.restored_head_rev {
        return Ok(());
    }
    Err(error::err(
        ErrorKind::Store,
        format!(
            "the store opened `{}` from checkpoint {:?} (skipped {:?}) at revision {}, but the verified checkpoint is {verified} and the restored head is {}: it did not load the restored state — refusing to run a non-empty restored snapshot empty (retry the open; the checkpoint was verified intact before the open)",
            data_dir.display(),
            report.checkpoint_index,
            report.skipped_checkpoints,
            head.get(),
            m.restored_head_rev.get()
        ),
    ))
}

fn recheck_after_open(
    lock: &fsx::DataDirLock,
    data_dir: &std::path::Path,
    m: &ClusterManifest,
) -> Result<()> {
    use std::os::fd::AsFd;
    let swapped = || {
        error::err(
            ErrorKind::Refused,
            format!(
                "`{}` was replaced while the restored store was opening: refusing to run on it",
                data_dir.display()
            ),
        )
    };
    if fsx::path_id(data_dir)? != Some(lock.id) {
        return Err(swapped());
    }
    let wal_path = data_dir.join(WAL_SUBDIR);
    let pinned_wal = fsx::open_subdir_at(lock.fd.as_fd(), WAL_SUBDIR)
        .map_err(|e| error::io_err("open WAL directory", &wal_path, e.into()))?;
    if fsx::path_id(&wal_path)? != Some(fsx::fd_id(pinned_wal.as_fd(), &wal_path)?) {
        return Err(swapped());
    }
    if single_voter_manifest_at(lock.fd.as_fd(), data_dir)? != *m {
        return Err(swapped());
    }
    Ok(())
}
