//! HA cold save at a rollback fence ([`save_ha_data_dirs`], F-046).
//!
//! An HA voter's data dir (`ha/{wal,checkpoints}`, or an `rk-etcd-shim` raft-ha voter's
//! `{rk-wal,rk-checkpoints}`) cannot be cold-opened as a single-voter store, and its
//! newest snapshot alone omits the committed WAL tail. This save reads **every given
//! stopped voter** read-only and captures the cluster's quorum-committed state
//! ([`rk_raft_store::ha::offline`]: the newest snapshot any voter holds, plus the
//! committed log above it proven across voters, applied like the replica applies it).
//!
//! * **Locks:** every data dir's parent (each distinct parent once) and data-dir
//!   `flock` (`DataDirLocks`), then every WAL directory's `flock` (the one
//!   a running voter holds: [`ErrorKind::Refused`]), all held until the state is read.
//! * **Read-only:** the WAL is scanned through `rk-raft-store`'s read-only adapter and
//!   the snapshot store is only listed and read; no voter dir gains, loses or changes a
//!   byte.
//! * **Identity / majority:** one cluster lineage and cluster ID across voters; at least
//!   a majority of the cluster's voters (from the newest snapshot's membership, or
//!   [`HaSaveOptions::voter_count`] when no voter holds a snapshot).
//! * **Distinct members (F-100, Astra rc2 #3):** every input must be a different voter
//!   store (no two with the same `(dev, inode)`: a repeated path, a symlink or a bind
//!   mount) and must record its member identity
//!   ([`rk_raft_store::ha::identity::VOTER_ID_FILE`], written by the server). Each
//!   member ID counts once and must be a voter of the membership
//!   ([`check_distinct_members`]). A copied or moved voter directory carries its
//!   original ID and is refused as a duplicate, never counted as a second vote.
//! * **Fence:** the archive is written only when its head revision (the RKSNAP header's
//!   `head_rev`, the exporter's fence evidence) is at least [`HaSaveOptions::fence_rev`];
//!   otherwise [`ErrorKind::Refused`] and nothing is written.
//!
//! The header records `source = data-dir`, `(source_term, source_applied_index)` = the
//! last committed entry, and the replicated compaction floor; live TTLs are carried
//! like the HA apply path tracks them.

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rk_raft_store::ha::identity::{
    VOTER_ID_FILE, VoterIdentity, read_voter_identity, write_voter_identity,
};
use rk_raft_store::ha::offline::{
    OfflineError, OfflineFailure, OfflineVoterMeta, check_distinct_members_meta,
    decode_snapshot_from_store, recover_committed_with,
};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore};
use rk_store_api::Revision;
use rk_wal::{LinuxDirectStore, LinuxStoreConfig, SyncChoice, SyncMode};

use crate::error::{ErrorKind, Result, err, store_err, wal_store_err};
use crate::format::SourceKind;
use crate::fsx::{DataDirLocks, OutputFile, SourceDir, open_subdir_checked};
use crate::save::{
    CaptureMeta, Entries, SaveOptions, SaveReport, StoreLayout, TtlSource, detect_layout,
    identity_for, infer_wal_geometry_at, save_to,
};

/// How [`save_ha_data_dirs`] reads the voters and when it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HaSaveOptions {
    /// Refuse (nothing written) unless the captured head revision reaches this one
    /// (RKSNAP `head_rev` units, as `snapshot status` prints them).
    pub fence_rev: Revision,
    /// The cluster's voter count: required when no voter holds an HA snapshot (the
    /// membership is then recorded nowhere on disk), and checked against the newest
    /// snapshot's membership otherwise.
    pub voter_count: Option<usize>,
    /// Permit a volatile filesystem (tests only).
    pub allow_volatile: bool,
    /// Largest snapshot file (and decompressed snapshot) read.
    pub max_snapshot_bytes: u64,
}

impl HaSaveOptions {
    /// Options with fence `fence_rev` and every other field at its default.
    #[must_use]
    pub const fn new(fence_rev: Revision) -> Self {
        HaSaveOptions {
            fence_rev,
            voter_count: None,
            allow_volatile: false,
            max_snapshot_bytes: crate::restore::DEFAULT_MAX_CHECKPOINT_BYTES,
        }
    }
}

#[cold]
#[inline(never)]
fn offline_err(e: &OfflineError) -> crate::Error {
    let kind = match e.kind() {
        OfflineFailure::Refused => ErrorKind::Refused,
        OfflineFailure::Unprovable => ErrorKind::Corrupt,
        OfflineFailure::Store => ErrorKind::Store,
    };
    err(kind, format!("HA committed state: {e}"))
}

#[cold]
#[inline(never)]
fn voter_err(dir: &Path, e: &OfflineError) -> crate::Error {
    let kind = match e.kind() {
        OfflineFailure::Refused => ErrorKind::Refused,
        OfflineFailure::Unprovable | OfflineFailure::Store => ErrorKind::Store,
    };
    err(kind, format!("HA voter `{}`: {e}", dir.display()))
}

/// Cold save of the quorum-committed state of the HA cluster whose stopped voters keep
/// their data in `data_dirs` (module docs) to `path`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for no data dir; [`ErrorKind::Refused`] (nothing
/// written) for a missing / non-HA / single-node data dir, a locked (running) voter, an
/// output inside a data dir, mixed lineages, too few voters, an unknown voter count or a
/// head revision below the fence; [`ErrorKind::Corrupt`] when the committed state cannot
/// be proven; [`ErrorKind::Store`] / [`ErrorKind::Io`] for read failures.
pub fn save_ha_data_dirs(
    data_dirs: &[PathBuf],
    path: &Path,
    hopts: &HaSaveOptions,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    if data_dirs.is_empty() {
        return Err(err(
            ErrorKind::InvalidArgument,
            "at least one HA voter data dir is required",
        ));
    }
    let out = OutputFile::open(path, opts.overwrite)?;
    let (pinned, lock_fds) = pin_ha_dirs(data_dirs, &out)?;
    let locks = DataDirLocks::lock_pinned(lock_fds)?;
    let loaded = load_all_voters(&pinned, hopts)?;
    let (voters, wal_locks, mut ckpt_stores, members, cluster) = loaded;
    check_distinct_members_meta(&voters, &members, cluster).map_err(|e| offline_err(&e))?;
    let max_snap = hopts.max_snapshot_bytes;
    let state = recover_committed_with(&voters, hopts.voter_count, |winner_idx, snap_idx| {
        let ck = ckpt_stores.get_mut(winner_idx).ok_or_else(|| {
            rk_raft_store::ha::offline::OfflineError::new(
                OfflineFailure::Store,
                "winner voter index out of range",
            )
        })?;
        decode_snapshot_from_store(ck, snap_idx, max_snap)
    })
    .map_err(|e| offline_err(&e))?;
    drop(ckpt_stores);
    drop(wal_locks);
    drop(locks);
    drop(voters);
    let cap = &state.capture;
    let head = cap.snapshot.revision();
    if head < hopts.fence_rev {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "the provable committed head revision {} is below the fence revision {}: \
                 nothing written",
                head.get(),
                hopts.fence_rev.get()
            ),
        ));
    }
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: cap.compacted_rev.min(head),
        term: state.term,
        applied_index: state.index,
        source: SourceKind::DataDir,
    };
    let identity = identity_for(None, opts);
    let ttl_src = cap.ttls.as_deref().map_or(TtlSource::None, TtlSource::Map);
    save_to(
        &out,
        path,
        &Entries::Snap(&cap.snapshot),
        ttl_src,
        &meta,
        &identity,
        opts,
    )
}

type PinnedHaDirs = (Vec<(SourceDir, StoreLayout)>, Vec<(OwnedFd, PathBuf)>);
type LoadedVoters = (
    Vec<OfflineVoterMeta>,
    Vec<LinuxDirectStore>,
    Vec<DirCheckpointStore>,
    Vec<u64>,
    Option<u64>,
);

fn pin_ha_dirs(data_dirs: &[PathBuf], out: &OutputFile) -> Result<PinnedHaDirs> {
    let mut pinned: Vec<(SourceDir, StoreLayout)> = Vec::with_capacity(data_dirs.len());
    let mut lock_fds: Vec<(OwnedFd, PathBuf)> = Vec::with_capacity(data_dirs.len());
    for dir in data_dirs {
        let src = SourceDir::open(dir)?;
        let layout = detect_layout(&src)?;
        if layout == StoreLayout::Single {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "`{}` holds a single-node store, not an HA voter: save it with --data-dir",
                    dir.display()
                ),
            ));
        }
        out.refuse_inside(&src)?;
        let fd = src
            .fd
            .try_clone()
            .map_err(|e| crate::error::io_err("duplicate data dir fd", dir, e))?;
        lock_fds.push((fd, dir.clone()));
        pinned.push((src, layout));
    }
    Ok((pinned, lock_fds))
}

fn load_all_voters(
    pinned: &[(SourceDir, StoreLayout)],
    hopts: &HaSaveOptions,
) -> Result<LoadedVoters> {
    let mut voters = Vec::with_capacity(pinned.len());
    let mut wal_locks = Vec::with_capacity(pinned.len());
    let mut ckpt_stores = Vec::with_capacity(pinned.len());
    let mut members = Vec::with_capacity(pinned.len());
    let mut stores: Vec<(u64, u64)> = Vec::with_capacity(pinned.len());
    let mut cluster: Option<u64> = None;
    for (src, layout) in pinned {
        let (voter, wal, ckpts, id, store) = load_voter(src, *layout, hopts)?;
        let dir = src.path.as_path();
        if stores.contains(&store) {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "HA voter `{}` is the same store as another input (same inode): one voter \
                     is never two votes",
                    dir.display()
                ),
            ));
        }
        let Some(id) = id else {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "HA voter `{}` records no member identity ({VOTER_ID_FILE}, written on \
                     every voter's first start since rc3): record it once with `rustkube ctl \
                     snapshot voter-id {} --voter-id N --cluster-token T` before a cold \
                     save, so copies of one voter cannot count as votes",
                    dir.display(),
                    dir.display()
                ),
            ));
        };
        if cluster.is_some_and(|c| c != id.cluster_id) {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "HA voter `{}` records cluster {:#x}, another input {:#x}",
                    dir.display(),
                    id.cluster_id,
                    cluster.unwrap_or_default()
                ),
            ));
        }
        cluster = Some(id.cluster_id);
        members.push(id.node_id);
        stores.push(store);
        voters.push(voter);
        wal_locks.push(wal);
        ckpt_stores.push(ckpts);
    }
    Ok((voters, wal_locks, ckpt_stores, members, cluster))
}

/// F-120: records which member of which cluster the stopped HA voter in `data_dir` is,
/// for a store written before [`VOTER_ID_FILE`] existed: the server never guesses that
/// (a copied directory would start as another member and its votes count twice), so
/// it refuses such a store until this records it once.
///
/// Verified offline against the store's own evidence, as a cold save checks it: an
/// established voter (assigned lineage) whose newest snapshot, if any, belongs to
/// `id.cluster_id`, with `id.node_id` a voter of that snapshot's membership or of a
/// membership change logged above it. Holds the data dir's and the WAL's locks (a
/// running voter is refused). Recording the identity the store already has is a no-op.
///
/// # Errors
///
/// [`ErrorKind::Refused`] (nothing written) for a missing, single-node or running data
/// dir, a store that records another identity, or evidence that contradicts `id`;
/// [`ErrorKind::Store`] / [`ErrorKind::Io`] for read or write failures.
pub fn record_voter_identity(
    data_dir: &Path,
    id: VoterIdentity,
    allow_volatile: bool,
) -> Result<()> {
    let src = SourceDir::open(data_dir)?;
    let layout = detect_layout(&src)?;
    if layout == StoreLayout::Single {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` holds a single-node store, not an HA voter",
                data_dir.display()
            ),
        ));
    }
    let fd = src
        .fd
        .try_clone()
        .map_err(|e| crate::error::io_err("duplicate data dir fd", data_dir, e))?;
    let locks = DataDirLocks::lock_pinned(vec![(fd, data_dir.to_path_buf())])?;
    let hopts = HaSaveOptions {
        allow_volatile,
        ..HaSaveOptions::new(Revision(0))
    };
    let (voter, wal, _ckpts, recorded, _) = load_voter(&src, layout, &hopts)?;
    match recorded {
        Some(r) if r == id => return Ok(()),
        Some(r) => {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "HA voter `{}` already records voter {} of cluster {:016x}: nothing written",
                    data_dir.display(),
                    r.node_id,
                    r.cluster_id
                ),
            ));
        }
        None => {}
    }
    check_distinct_members_meta(
        core::slice::from_ref(&voter),
        &[id.node_id],
        Some(id.cluster_id),
    )
    .map_err(|e| voter_err(data_dir, &e))?;
    let store_dir = layout.base_path(data_dir);
    write_voter_identity(&store_dir, &id)
        .map_err(|e| crate::error::io_err("write HA voter identity in", &store_dir, e))?;
    drop((wal, locks));
    Ok(())
}

/// One loaded voter: its lightweight metadata + log, its WAL store (holding the WAL
/// directory's `flock`), its pinned checkpoint store (for decoding only the single
/// winning base snapshot), its recorded member identity and its store directory's
/// `(dev, inode)`.
type LoadedVoter = (
    OfflineVoterMeta,
    LinuxDirectStore,
    DirCheckpointStore,
    Option<VoterIdentity>,
    (u64, u64),
);

/// Loads one locked voter read-only ([`LoadedVoter`]).
fn load_voter(src: &SourceDir, layout: StoreLayout, hopts: &HaSaveOptions) -> Result<LoadedVoter> {
    let data_dir = src.path.as_path();
    let (wal_name, ckpt_name) = layout.leaves();
    let store_dir = layout.base_path(data_dir);
    let wal_dir = store_dir.join(wal_name);
    let ckpt_dir = store_dir.join(ckpt_name);
    let base_fd = layout.open_base(src, data_dir)?;
    let st = rustix::fs::fstat(&base_fd)
        .map_err(|e| crate::error::io_err("stat HA store directory", &store_dir, e.into()))?;
    let store_inode = crate::fsx::file_id(&st);
    let identity = read_voter_identity(&store_dir).map_err(|e| {
        err(
            ErrorKind::Refused,
            format!("HA voter `{}`: member identity: {e}", data_dir.display()),
        )
    })?;
    let wal_fd = open_subdir_checked(base_fd.as_fd(), wal_name, &wal_dir, "HA WAL directory")?;
    let ck_fd = open_subdir_checked(
        base_fd.as_fd(),
        ckpt_name,
        &ckpt_dir,
        "HA checkpoint directory",
    )?;
    let geometry = infer_wal_geometry_at(wal_fd.as_fd(), &wal_dir)?;
    let cfg = LinuxStoreConfig {
        geometry,
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: hopts.allow_volatile,
        ..LinuxStoreConfig::new(&wal_dir)
    };
    // Takes the WAL directory's exclusive `flock` (a running voter holds it: refused)
    // and opens every segment read-only; nothing here prepares the store for writes.
    let mut wal =
        LinuxDirectStore::open_pinned(wal_fd, cfg).map_err(|e| wal_store_err("open HA WAL", &e))?;
    let mut ckpts = DirCheckpointStore::open_pinned(
        ck_fd,
        &ckpt_dir,
        DirCheckpointOptions {
            allow_volatile: hopts.allow_volatile,
        },
    )
    .map_err(|e| store_err("open HA checkpoint directory", &e))?;
    let voter = OfflineVoterMeta::load(&mut wal, &mut ckpts, hopts.max_snapshot_bytes)
        .map_err(|e| voter_err(data_dir, &e))?;
    Ok((voter, wal, ckpts, identity, store_inode))
}
