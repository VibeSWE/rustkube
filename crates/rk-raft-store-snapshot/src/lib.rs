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
//! `restore --force` and against re-pointed symlink aliases: it pins the data dir as one
//! fd, takes its **parent's** and its own exclusive `flock`s (a forced restore holds the
//! parent lock across every swap), re-verifies `stat(path) == fstat(fd)` under them, and
//! from then on never resolves a path again — `store/`, `store/wal/` and
//! `store/checkpoints/` are opened component-wise with `O_NOFOLLOW` relative to the locked
//! fd and handed to the store as descriptors, so neither startup
//! nor the running store's checkpoint thread can ever be redirected to another voter's
//! directory (Astra 6.2 R4 P1-2). It verifies the manifest and, on **every** open, the
//! newest checkpoint (present, within `RaftConfig::max_checkpoint_bytes`, decoding
//! cleanly, and — while it is the restore checkpoint — byte-for-byte the one the
//! manifest's `bootstrap_checkpoint_sha256` names) through that fd; the store then opens
//! with `RaftConfig::strict_checkpoint_recovery` and re-verifies the very bytes it
//! decodes, so a checkpoint that turns unreadable (`EIO`) or is swapped after the
//! pre-check fails the open **before** any checkpoint is pruned or a WAL record written
//! (R4 P1-1 / P1-4). After the open it requires the store to have loaded exactly that
//! checkpoint and to stand at or above the restored head revision and compaction floor.
//! A cold save of a restored data dir runs the very same open (R4 P1-3).
//!
//! | piece | where |
//! | :--- | :--- |
//! | archive format: header CRC32C, per-record CRC32C frames, whole-file SHA-256 trailer | [`format`] |
//! | cold / read-only checkpoint / live save, WAL geometry inference | [`save`] |
//! | HA cold save: quorum-committed state of stopped voters, fenced by head revision | [`ha_save`] |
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
//!    its `store/wal` lock) atomically exchanges it with the restored dir and keeps the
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
//! ## Data-dir layouts (F-031)
//!
//! `ctl snapshot save` reads the layout the shipped binaries write, detected through the
//! pinned data-dir fd (`AT_SYMLINK_NOFOLLOW`, then component-wise `O_NOFOLLOW` opens):
//!
//! | layout | written by | cold save | `--from-checkpoint` |
//! | :--- | :--- | :--- | :--- |
//! | `store/{wal,checkpoints}` | `rustkube-server-single`, `migrate import-snapshot`, `restore` | yes | yes |
//! | `ha/{wal,checkpoints}` | `rustkube-server-single` HA voter | refused (HA) | yes (`RKHS`) |
//! | `{rk-wal,rk-checkpoints}` | `rk-etcd-shim` (`raft`, `raft-ha`) | yes; refused for a `raft-ha` voter (hard-state sidecar present) or next to `rk-cluster.manifest` | yes (`RKCK` or `RKHS`) |
//!
//! A data dir holding more than one of them (`store/` + `ha/`, or either of them next to
//! `rk-wal`/`rk-checkpoints`) is ambiguous and refused, as is a dir holding none; refusals
//! write nothing. `restore` only ever writes the `store/` layout.
//!
//! ## Layout of a restored data dir
//!
//! ```text
//! <data-dir>/store/checkpoints/checkpoint-00000000000000000001.chk   RKCK v2, term 1, index 1
//! <data-dir>/store/wal/                                              empty, 0700 (the store's lock dir)
//! <data-dir>/rk-cluster.manifest                                     ClusterManifest (CRC32C)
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
pub mod etcd_bolt;
pub mod format;
pub(crate) mod fsx;
pub(crate) mod guard;
pub mod ha_save;
pub mod manifest;
pub mod restore;
pub mod save;

pub use crate::error::{Error, ErrorKind, Result};
pub use crate::format::{
    FORMAT_VERSION, Finished, Inventory, InventoryBuilder, MAGIC, SnapshotHeader, SnapshotReader,
    SnapshotRecord, SnapshotWriter, SourceIdentity, SourceKind, TOOL, VerifyReport, hex,
    verify_reader,
};
pub use crate::ha_save::{HaSaveOptions, record_voter_identity, save_ha_data_dirs};
pub use crate::manifest::{
    ClusterManifest, IMPORT_PENDING_FILE, MANIFEST_FILE, MAX_VOTERS, Voter, parse_initial_cluster,
    validate_voters,
};
pub use crate::restore::{
    DEFAULT_CLUSTER_TOKEN, DEFAULT_MAX_CHECKPOINT_BYTES, HaSeedOptions, HaSeedRecord, HaSeedReport,
    HaSeedTarget, LoadedSnapshot, RESTORE_INDEX, RESTORE_TERM, RestoreOptions, RestoreReport,
    RestoreTarget, RestoredVoter, SEED_CONSUMED_FILE, SEED_FILE, derive_cluster_id, load_verified,
    restore, restore_all_voters, seed_ha,
};
pub use crate::save::{
    CHECKPOINT_DIR_NAME, CHECKPOINT_SUBDIR, CaptureMeta, DataDirOptions, HA_SUBDIR,
    LEGACY_CHECKPOINT_SUBDIR, LEGACY_WAL_SUBDIR, STORE_SUBDIR, SaveOptions, SaveReport,
    WAL_DIR_NAME, WAL_SUBDIR, infer_wal_geometry, save_checkpoint_only, save_data_dir, save_live,
    save_mvcc_snapshot, save_verified_stream, write_archive, write_mvcc_snapshot,
};
/// Re-exported so CLI callers configure a cold save without depending on `rk-wal`.
pub use rk_wal::{SyncChoice, SyncMode};

/// Opens and fully verifies the archive at `path` (header, every record, SHA-256, EOF).
pub fn verify_file(path: &std::path::Path) -> Result<VerifyReport> {
    let f = std::fs::File::open(path).map_err(|e| error::io_err("open snapshot", path, e))?;
    let mut inp = std::io::BufReader::with_capacity(256 * 1024, f);
    verify_reader(&mut inp)
}

/// Opens a data dir the way `rustkube-server-single` does: `rk-wal` in
/// `<data_dir>/store/wal` with `wal`'s geometry / sync mode, checkpoints in
/// `<data_dir>/store/checkpoints`. It does **not** read `rk-cluster.manifest`: for a
/// restored data dir use [`open_restored_single_voter`].
pub fn open_data_dir(
    data_dir: &std::path::Path,
    mut wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> core::result::Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport), rk_raft_store::Error>
{
    let store_dir = data_dir.join(STORE_SUBDIR);
    if std::fs::symlink_metadata(&store_dir).is_err() && fsx::create_private_dir(&store_dir).is_ok()
    {
        drop(fsx::sync_dir(data_dir));
    }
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
    require_single_voter(&m, data_dir)?;
    Ok(m)
}

/// [`ErrorKind::Refused`] for a multi-voter manifest: only the multi-voter Raft server
/// may start such a directory, never a standalone single-voter store (its term-start
/// `Noop` would fork the restored cluster's log).
fn require_single_voter(m: &ClusterManifest, data_dir: &std::path::Path) -> Result<()> {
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
    Ok(())
}

/// Opens a **1-voter** restored data dir as a single-voter `RaftStore`, fail-closed:
///
/// 1. pins `data_dir` as one fd, then takes — in the global lock order — the exclusive
///    `flock` of its parent (`..` of the fd) and of the data dir itself, and only then
///    re-verifies that `data_dir` still names the pinned directory (Astra 6.2 R3 P1-3).
///    `restore --force` holds the parent lock across every exchange, so from here on the
///    pinned directory cannot be swapped ([`ErrorKind::Refused`] while a restore holds a
///    lock, or when the path was exchanged before the locks were taken);
/// 2. [`verify_single_voter_manifest`] through that fd (a multi-voter bootstrap
///    directory is refused before anything is touched);
/// 3. makes sure `store/wal/` exists (created through the fd);
/// 4. runs [`open_restored_pinned`]: the pre-open checkpoint check through the fd
///    (exact `bootstrap_checkpoint_sha256` while it is the restore checkpoint), then the
///    **descriptor-pinned, strict** store open, then the post-open check.
///
/// From step 1 on, no path is ever resolved again: `store/`, `store/wal` and
/// `store/checkpoints` are opened component-wise `openat(O_NOFOLLOW)` relative to the locked data-dir fd and handed to the store
/// as fds, so re-pointing an ancestor symlink alias (voter A → voter B) during or after
/// the open can neither race startup onto B nor make A's checkpoint thread publish into
/// B's directory (Astra 6.2 R4 P1-2).
pub fn open_restored_single_voter(
    data_dir: &std::path::Path,
    wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> Result<(
    ClusterManifest,
    rk_raft_store::RaftStore,
    rk_raft_store::OpenReport,
)> {
    open_restored_single_voter_with_options(
        data_dir,
        wal,
        rk_raft_store::RaftOpenOptions::from(raft),
    )
}

/// Like [`open_restored_single_voter`], forwarding [`rk_raft_store::RaftOpenOptions`]
/// (such as a secondary label index) while preserving all pinned-fd checkpoint
/// verification guarantees.
pub fn open_restored_single_voter_with_options(
    data_dir: &std::path::Path,
    wal: rk_wal::LinuxStoreConfig,
    raft_opts: rk_raft_store::RaftOpenOptions,
) -> Result<(
    ClusterManifest,
    rk_raft_store::RaftStore,
    rk_raft_store::OpenReport,
)> {
    use std::os::fd::AsFd;
    let lock = fsx::DataDirLock::acquire(data_dir)?;
    let m = single_voter_manifest_at(lock.fd.as_fd(), data_dir)?;
    lock.ensure_wal_dir(data_dir)?;
    let (store, report) = open_restored_pinned_with_options(&lock, data_dir, &m, wal, raft_opts)?;
    // The store now holds `store/wal`'s lock, which a forced restore also needs.
    drop(lock);
    Ok((m, store, report))
}

/// The shared restored-store open of [`open_restored_single_voter`] and of a cold save
/// of a restored data dir ([`save_data_dir`]), on the already pinned and locked data dir:
///
/// 0. a multi-voter manifest is [`ErrorKind::Refused`] before anything is opened, so a
///    cold save can never write a standalone `Noop` into an HA voter (Astra 6.2 R5 P1-2);
/// 1. the pre-open check ([`restore::verify_bootstrap_checkpoint`]) through the fd:
///    the newest checkpoint present, within `raft.max_checkpoint_bytes`, decoding
///    cleanly, carrying the manifest's header **and exact SHA-256** while it is the
///    restore checkpoint, or continuing it (term, head, monotonic compaction floor) once
///    the store wrote a later one — fails closed before anything is touched;
/// 2. `store/`, then `store/wal/` and `store/checkpoints/` opened `O_NOFOLLOW`
///    **relative to the locked data-dir fd** (`store/` and the data dir are `fsync`ed so
///    every entry is durable) and handed to
///    `RaftStore` as fds (`LinuxDirectStore::open_pinned`,
///    `DirCheckpointStore::open_pinned`): no path is ever re-resolved (Astra 6.2 R4
///    P1-2);
/// 3. the store opens with `RaftConfig::strict_checkpoint_recovery` through a
///    [`guard::GuardedCheckpoints`]: every checkpoint it reads is re-verified against the
///    manifest (by SHA-256 for the restore checkpoint) on the very bytes it decodes, and
///    a newest checkpoint that fails to read (`EIO` after the pre-open check), vanished,
///    or no longer matches — or whose newest index is not the preflighted one
///    (`RaftConfig::required_checkpoint_index`, Astra 6.2 R5 P1-1) — makes the open fail
///    **before** any checkpoint is pruned or a term-start `Noop` is written (R4 P1-1);
/// 4. post-open: the manifest is unchanged (through the fd) and the store loaded exactly
///    the verified checkpoint — the one the guard served (its SHA-256 equal to the
///    manifest's while it is the restore checkpoint) — standing at or above the restored
///    head and compaction floor; otherwise the store is shut down and the open fails,
///    never handing out an empty store for a non-empty restored snapshot.
pub(crate) fn open_restored_pinned(
    lock: &fsx::DataDirLock,
    data_dir: &std::path::Path,
    m: &ClusterManifest,
    wal: rk_wal::LinuxStoreConfig,
    raft: rk_raft_store::RaftConfig,
) -> Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport)> {
    open_restored_pinned_with_options(
        lock,
        data_dir,
        m,
        wal,
        rk_raft_store::RaftOpenOptions::from(raft),
    )
}

fn open_restored_pinned_with_options(
    lock: &fsx::DataDirLock,
    data_dir: &std::path::Path,
    m: &ClusterManifest,
    mut wal: rk_wal::LinuxStoreConfig,
    mut raft_opts: rk_raft_store::RaftOpenOptions,
) -> Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport)> {
    use std::os::fd::AsFd;
    // Astra 6.2 R5 P1-2: every caller (cold save included) is refused a multi-voter
    // directory before any writable storage is opened.
    require_single_voter(m, data_dir)?;
    let verified = restore::verify_bootstrap_checkpoint(
        lock.fd.as_fd(),
        data_dir,
        m,
        raft_opts.config.max_checkpoint_bytes,
    )?;
    fsx::fault::hit("open:before-store", data_dir)?;
    let store_path = data_dir.join(STORE_SUBDIR);
    let wal_path = data_dir.join(WAL_SUBDIR);
    let ck_path = data_dir.join(CHECKPOINT_SUBDIR);
    let store_fd = fsx::open_subdir_at(lock.fd.as_fd(), STORE_SUBDIR)
        .map_err(|e| error::io_err("open store directory", &store_path, e.into()))?;
    let wal_fd = fsx::open_subdir_at(store_fd.as_fd(), WAL_DIR_NAME)
        .map_err(|e| error::io_err("open WAL directory", &wal_path, e.into()))?;
    let ck_fd = fsx::open_subdir_at(store_fd.as_fd(), CHECKPOINT_DIR_NAME)
        .map_err(|e| error::io_err("open checkpoint directory", &ck_path, e.into()))?;
    // Both leaves exist: re-`fsync` their parents (what `create_dir_durable` does).
    fsx::sync_fd(store_fd.as_fd(), &store_path)?;
    fsx::sync_fd(lock.fd.as_fd(), data_dir)?;
    let ck_opts = rk_raft_store::DirCheckpointOptions {
        allow_volatile: wal.allow_volatile,
    };
    wal.dir = wal_path;
    let wal_store = rk_wal::LinuxDirectStore::open_pinned(wal_fd, wal)
        .map_err(|e| error::wal_store_err("open restored store", &e))?;
    let ckpts = rk_raft_store::DirCheckpointStore::open_pinned(ck_fd, ck_path, ck_opts)
        .map_err(|e| error::store_err("open restored store", &e))?;
    let served = guard::ServedLog::default();
    let guarded = guard::GuardedCheckpoints::new(ckpts, m.clone(), served.clone());
    raft_opts.config.strict_checkpoint_recovery = true;
    // Astra 6.2 R5 P1-1: exactly the preflighted checkpoint, or nothing is touched.
    raft_opts.config.required_checkpoint_index = Some(verified);
    let (store, report) =
        rk_raft_store::RaftStore::open_with_options(wal_store, guarded, raft_opts)
            .map_err(|e| error::store_err("open restored store", &e))?;
    let checked = recheck_manifest(lock, data_dir, m)
        .and_then(|()| check_loaded(&store, &report, m, verified, &served, data_dir));
    if let Err(e) = checked {
        store.shutdown();
        drop(store);
        return Err(e);
    }
    Ok((store, report))
}

/// [`ErrorKind::Store`] unless the opened store loaded exactly the checkpoint the
/// pre-open check verified — one the guard served, by the manifest's exact SHA-256 while
/// it is the restore checkpoint — and stands at or above the restored head revision and
/// compaction floor: a store that skipped (or lost) that checkpoint during its own read
/// and started empty is never handed out (Astra 6.2 R3 P1-2, R4 P1-4).
fn check_loaded(
    store: &rk_raft_store::RaftStore,
    report: &rk_raft_store::OpenReport,
    m: &ClusterManifest,
    verified: u64,
    served: &guard::ServedLog,
    data_dir: &std::path::Path,
) -> Result<()> {
    let head = store.mvcc().current_revision();
    let floor = store.compacted_rev();
    let digest_ok = match served.get(verified) {
        Some(Some(sha)) => verified == m.restore_index && sha == m.bootstrap_checkpoint_sha256,
        Some(None) => verified > m.restore_index,
        None => false,
    };
    if report.checkpoint_index == Some(verified)
        && digest_ok
        && head >= m.restored_head_rev
        && floor >= m.restored_compacted_rev
    {
        return Ok(());
    }
    Err(error::err(
        ErrorKind::Store,
        format!(
            "the store opened `{}` from checkpoint {:?} (skipped {:?}, content verified: {digest_ok}) at revision {} / compaction floor {}, but the verified checkpoint is {verified} and the restored head / floor are {} / {}: it did not load the restored state — refusing to run a non-empty restored snapshot empty (retry the open; the checkpoint was verified intact before the open)",
            data_dir.display(),
            report.checkpoint_index,
            report.skipped_checkpoints,
            head.get(),
            floor.get(),
            m.restored_head_rev.get(),
            m.restored_compacted_rev.get()
        ),
    ))
}

/// [`ErrorKind::Refused`] unless the manifest read through the pinned fd is unchanged.
fn recheck_manifest(
    lock: &fsx::DataDirLock,
    data_dir: &std::path::Path,
    m: &ClusterManifest,
) -> Result<()> {
    use std::os::fd::AsFd;
    if ClusterManifest::load_at(lock.fd.as_fd(), data_dir)? != *m {
        return Err(error::err(
            ErrorKind::Refused,
            format!(
                "the manifest of `{}` changed while the restored store was opening: refusing to run on it",
                data_dir.display()
            ),
        ));
    }
    Ok(())
}
