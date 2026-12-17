//! Restoring an archive into one or more fresh `rk-raft-store` data dirs.
//!
//! Restore never replays writes (that would renumber revisions). It writes the
//! archive's exact keyspace as the store's own canonical `RKCK` v2 checkpoint at
//! `(term, index) = (RESTORE_TERM, RESTORE_INDEX)` plus a sealed
//! [`ClusterManifest`]; `rk-wal` starts the empty log at `RESTORE_INDEX + 1`, so
//! `RaftStore::open_linux` recovers every key with its exact `create_rev`, `mod_rev`,
//! `version` and value bytes, the exact head revision and the exact replicated compaction
//! floor, and the next write commits at `head + 1`.
//!
//! **Startup boundary.** A **1-voter** restore opens immediately as a single-voter
//! `RaftStore` ([`crate::open_restored_single_voter`]). A **multi-voter** restore only
//! *prepares offline bootstrap directories* — byte-identical checkpoint, CRC-sealed
//! `rk-cluster.manifest`, one deterministic fresh cluster ID — ready for a multi-voter
//! HA Raft server that reads [`ClusterManifest::load`] (`rk-raft-store-ha`, not part of
//! this revision); such a directory must never be opened as an independent writable
//! single-voter store, and the manifest-aware opener refuses to.
//!
//! **Protocol** (every voter, all before any swap):
//! 1. validate voters, targets and refusals (symlink, `..`, non-empty target without
//!    `force`) — before reading a byte of the archive. Targets are compared by
//!    descriptor-resolved identity — `(parent dev, parent ino, name)`, the existing
//!    target's `(dev, ino)`, the `(dev, ino)` of every directory inside an existing
//!    target and its parent's whole `..` chain — so no alias (symlinked parent, `.`
//!    components, a bind mount of the target or of any directory inside it) can name one
//!    directory twice or one inside another. Then, in the global lock order of
//!    [`crate::fsx`], **every target's parent directory** is pinned and locked
//!    (deduplicated, `(dev, ino)` order — a second restore, a cold save or a
//!    manifest-aware open in the same directory is [`ErrorKind::Refused`], even when
//!    every target is initially absent), and with `force` every existing directory
//!    target: its own `flock` plus its `rk-wal` `flock` (created first when missing, so no
//!    store can create-and-lock it in a window, and removed again — error-checked — when
//!    the restore releases it); a running store makes this [`ErrorKind::Refused`]. The
//!    locks are held until the **last** swap finished, so no voter can start on its old
//!    data while another voter was already swapped;
//! 2. verify the header and refuse an archive whose checkpoint provably exceeds
//!    [`RestoreOptions::max_checkpoint_bytes`] — before creating anything;
//! 3. **stream** every record (CRC-checked, ordered) straight into one private staged
//!    checkpoint file — the archive's keyspace is never held in memory — computing the
//!    checkpoint CRC32C incrementally and failing closed as soon as the file would exceed
//!    `max_checkpoint_bytes`; then the trailer, record count, value total, inventory,
//!    SHA-256 and EOF (a TTL record is reported as unsupported only after all of that
//!    verified);
//! 4. re-read the staged checkpoint in one bounded streaming pass that checks exactly
//!    what the store's decoder checks (CRC, header, order, revision sanity, count, EOF);
//!    copy it (kernel copy, re-verified) into every other voter's staging dir with its
//!    manifest and an empty private `store/wal/`, `fsync`ing every file and directory;
//! 5. swap, per target, every step `*at` the **one** pinned, locked parent fd (staging
//!    dirs are created through it too, so re-pointing a symlinked parent mid-restore
//!    redirects nothing): `renameat(staging, target)` for an absent or empty target; with
//!    `force` and a non-empty target (directory **or** regular file),
//!    `renameat2(RENAME_EXCHANGE)` the staging dir with the target under the held locks
//!    (the target path never goes missing), then move the swapped-out previous contents
//!    to `<name>.pre-restore-<nonce>` (never deleted) and `fsync` that same fd. A failure
//!    after a target was swapped names it as restored and says exactly where its
//!    previous contents are (staging path or backup).

use std::ffi::CString;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use ring::digest;
use rk_raft_store::CheckpointMeta;
use rk_raft_store::checkpoint::{
    CHECKPOINT_FLAG_TTLS, CHECKPOINT_MAGIC, CHECKPOINT_VERSION, checkpoint_entry_valid,
    checkpoint_file_name, checkpoint_revisions_valid, parse_checkpoint_file_name,
};
use rk_store_api::{KvEntry, Revision};
use rk_wal::crc32c_append;
use rustix::fs::{FileType, RenameFlags};

use crate::error::{ErrorKind, Result, err, io_err};
use crate::format::{SnapshotHeader, SnapshotReader, hex};
use crate::fsx::{
    FileId, ParentLock, TargetLock, TreeScan, absent_or_empty_at, ancestor_ids, check_target,
    create_dir_all_durable, create_file_at, fault, fd_path, file_id, is_dir, leaf_name, list_names,
    mkdir_at, open_dir_path, open_file_at, open_subdir_at, parent_of, remove_tree_at, rename_in,
    scan_tree, stat_at, sync_fd, sync_parent_fd, unique_suffix, write_new_file_at,
};
use crate::manifest::{
    ClusterManifest, MANIFEST_FILE, Voter, is_valid_cluster_id, validate_voters,
};
use crate::save::{CHECKPOINT_DIR_NAME, CHECKPOINT_SUBDIR, STORE_SUBDIR, WAL_DIR_NAME, WAL_SUBDIR};

mod ha_seed;
pub use ha_seed::{
    HaSeedOptions, HaSeedRecord, HaSeedReport, HaSeedTarget, SEED_CONSUMED_FILE, SEED_FILE, seed_ha,
};

/// Raft term of every restored checkpoint (a brand-new cluster's first term).
pub const RESTORE_TERM: u64 = 1;
/// Raft log index of every restored checkpoint (the new log starts at index 2).
pub const RESTORE_INDEX: u64 = 1;
/// Default `--initial-cluster-token` mixed into a derived cluster ID.
pub const DEFAULT_CLUSTER_TOKEN: &str = "rustkube-restore";
/// Default bound on the restored checkpoint file: the destination store's own default
/// read bound (`rk_raft_store::RaftConfig::max_checkpoint_bytes`), so a restored
/// checkpoint is never one its store would skip as oversized.
pub const DEFAULT_MAX_CHECKPOINT_BYTES: u64 =
    rk_raft_store::checkpoint::DEFAULT_MAX_CHECKPOINT_BYTES;

const _: () = assert!(DEFAULT_MAX_CHECKPOINT_BYTES == 8 * 1024 * 1024 * 1024);

/// Fixed checkpoint bytes: 48-byte header + trailing CRC32C.
const CKPT_FIXED: u64 = 48 + 4;
/// Fixed checkpoint bytes per entry besides key and value.
const CKPT_ENTRY_FIXED: u64 = 4 + 4 + 24;

/// Restore knobs.
#[derive(Clone, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Exchange a non-empty target with the restored dir and keep its previous contents
    /// as `<name>.pre-restore-<nonce>` instead of refusing (never while its store runs).
    pub force: bool,
    /// Explicit new cluster ID; `None` derives one ([`derive_cluster_id`]).
    pub cluster_id: Option<String>,
    /// Token mixed into a derived cluster ID (default [`DEFAULT_CLUSTER_TOKEN`]): restore
    /// the same archive into two independent clusters with two different tokens.
    pub cluster_token: Option<String>,
    /// Largest checkpoint file the restore may produce: set it to the destination
    /// store's `RaftConfig::max_checkpoint_bytes` (default
    /// [`DEFAULT_MAX_CHECKPOINT_BYTES`]). A larger one is refused before any target is
    /// created or swapped — the store would otherwise skip it and start empty.
    pub max_checkpoint_bytes: u64,
}

impl std::fmt::Debug for RestoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreOptions")
            .field("force", &self.force)
            .field("cluster_id", &self.cluster_id)
            .field(
                "cluster_token",
                &self.cluster_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_checkpoint_bytes", &self.max_checkpoint_bytes)
            .finish()
    }
}

impl Default for RestoreOptions {
    fn default() -> Self {
        RestoreOptions {
            force: false,
            cluster_id: None,
            cluster_token: None,
            max_checkpoint_bytes: DEFAULT_MAX_CHECKPOINT_BYTES,
        }
    }
}

/// One data dir to produce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreTarget {
    /// The voter this data dir belongs to.
    pub node: String,
    /// The data dir (absent, an empty directory, or anything with `force`).
    pub data_dir: PathBuf,
}

/// One produced data dir.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredVoter {
    /// Its voter.
    pub node_id: String,
    /// Its data dir.
    pub data_dir: PathBuf,
    /// Where a previous non-empty data dir was moved (`force` only).
    pub replaced: Option<PathBuf>,
}

/// What a restore produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// The archive's verified header.
    pub header: SnapshotHeader,
    /// The archive's verified SHA-256.
    pub sha256: [u8; 32],
    /// The new cluster ID.
    pub cluster_id: String,
    /// The new voter set.
    pub voters: Vec<Voter>,
    /// The data dirs written.
    pub restored: Vec<RestoredVoter>,
    /// Size of the (identical) checkpoint file written into each data dir.
    pub checkpoint_bytes: u64,
}

impl RestoreReport {
    /// `true` for a 1-voter restore: the data dir opens immediately as a single-voter
    /// `RaftStore` ([`crate::open_restored_single_voter`]). `false`: the data dirs are
    /// offline bootstrap directories for the multi-voter HA Raft server and must not be
    /// opened as standalone single-voter stores.
    #[must_use]
    pub fn opens_as_single_voter(&self) -> bool {
        self.voters.len() == 1
    }
}

/// A fully verified archive's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedSnapshot {
    /// Header.
    pub header: SnapshotHeader,
    /// SHA-256.
    pub sha256: [u8; 32],
    /// Every record, ascending keys.
    pub entries: Vec<KvEntry>,
    /// Positive `(entry_index, ttl_secs)` leases preserved in the archive.
    pub ttls: Vec<(u64, u32)>,
}

#[cold]
#[inline(never)]
fn ttl_unsupported() -> crate::Error {
    err(
        ErrorKind::Unsupported,
        "snapshot record carries a zero lease TTL, which rk-raft-store cannot persist",
    )
}

/// Reads and fully verifies `path` into memory, returning every entry and its
/// positive TTL table (small archives, tools and tests; [`restore`] streams
/// instead). A record carrying a zero TTL (`Some(0)`) is
/// [`ErrorKind::Unsupported`] — reported only once the whole archive verified,
/// so a damaged archive is always [`ErrorKind::Corrupt`].
pub fn load_verified(path: &Path) -> Result<LoadedSnapshot> {
    let f = fs::File::open(path).map_err(|e| io_err("open snapshot", path, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let cap = usize::try_from(r.header().key_count)
        .unwrap_or(0)
        .min(1 << 20);
    let mut entries = Vec::with_capacity(cap);
    let mut ttls = Vec::new();
    let mut saw_zero_ttl = false;
    let mut idx = 0u64;
    while let Some(rec) = r.next_record()? {
        match rec.ttl_secs {
            Some(0) => saw_zero_ttl = true,
            Some(t) => ttls.push((idx, t)),
            None => {}
        }
        if !saw_zero_ttl {
            entries.push(rec.entry);
        }
        idx = idx.saturating_add(1);
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    if saw_zero_ttl {
        return Err(ttl_unsupported());
    }
    Ok(LoadedSnapshot {
        header: r.header().clone(),
        sha256,
        entries,
        ttls,
    })
}

/// Deterministic new cluster ID: the first 16 bytes (32 hex digits) of
/// `SHA-256("rk-snapshot-restore/v1" ‖ archive SHA-256 ‖ token ‖ voters)`. Every node
/// restoring the same archive with the same `--initial-cluster` and token derives the
/// same ID independently; a different token yields an unrelated cluster.
#[must_use]
pub fn derive_cluster_id(sha256: &[u8; 32], token: &str, voters: &[Voter]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"rk-snapshot-restore/v1\0");
    ctx.update(sha256);
    ctx.update(b"\0");
    ctx.update(token.as_bytes());
    for v in voters {
        ctx.update(b"\0");
        ctx.update(v.to_string().as_bytes());
    }
    let d = ctx.finish();
    hex(d.as_ref().get(..16).unwrap_or_default())
}

fn check_explicit_cluster_id(opts: &RestoreOptions) -> Result<()> {
    match &opts.cluster_id {
        Some(id) if !is_valid_cluster_id(id) => Err(err(
            ErrorKind::InvalidArgument,
            "cluster ID must match [A-Za-z0-9._-]{1,64}",
        )),
        _ => Ok(()),
    }
}

fn check_not_source_cluster(header: &SnapshotHeader, cluster_id: &str) -> Result<()> {
    if !header.identity.cluster_id.is_empty() && header.identity.cluster_id == cluster_id {
        return Err(err(
            ErrorKind::Refused,
            "the restored cluster ID equals the source cluster's (split-brain risk): choose another --cluster-id",
        ));
    }
    Ok(())
}

/// Smallest checkpoint `header` can produce (every key empty).
fn checkpoint_lower_bound(header: &SnapshotHeader) -> u64 {
    CKPT_FIXED
        .saturating_add(header.key_count.saturating_mul(CKPT_ENTRY_FIXED))
        .saturating_add(header.value_bytes)
}

#[cold]
#[inline(never)]
fn too_large(what: &str, max: u64) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "{what} exceeds the destination checkpoint limit of {max} bytes (the store would skip it and start empty): raise max_checkpoint_bytes / --max-checkpoint-bytes to the destination store's RaftConfig::max_checkpoint_bytes"
        ),
    )
}

/// Header-only refusals, checked before anything is created.
fn precheck_header(header: &SnapshotHeader, opts: &RestoreOptions) -> Result<()> {
    if checkpoint_lower_bound(header) > opts.max_checkpoint_bytes {
        return Err(too_large(
            "the restored checkpoint (at least header + records)",
            opts.max_checkpoint_bytes,
        ));
    }
    if let Some(id) = &opts.cluster_id {
        check_not_source_cluster(header, id)?;
    }
    Ok(())
}

/// A restore target's descriptor-resolved identity.
struct TargetIdent {
    /// The pinned parent directory (moved into a [`ParentLock`] by [`preflight`]).
    parent: Option<OwnedFd>,
    /// The parent as the operator named it (errors only).
    parent_path: PathBuf,
    /// The final name inside the parent.
    name: String,
    /// `(dev, ino)` of the parent directory + the final name.
    slot: (FileId, String),
    /// `(dev, ino)` of the existing target (not followed).
    existing: Option<FileId>,
    /// Every directory identity inside an existing directory target (multi-target only).
    subtree: Option<TreeScan>,
    /// The parent and every ancestor up to `/` (by `..` descriptor walk).
    chain: Vec<FileId>,
}

/// Identifies target `t`. With `root` (a [`restore_all_voters`] `--data-dir-root`
/// pinned once), the target's parent **is** that fd (duplicated, never re-resolved by
/// path), so every voter of one restore lands in the one pinned root (Astra 6.2 R4
/// P1-5); otherwise the parent path is opened here.
fn identify(t: &RestoreTarget, scan: bool, root: Option<BorrowedFd<'_>>) -> Result<TargetIdent> {
    fault::hit("identify:target", &t.data_dir)?;
    check_target(&t.data_dir)?;
    let name = leaf_name(&t.data_dir)?;
    let parent = parent_of(&t.data_dir);
    let pfd = match root {
        Some(fd) => fd
            .try_clone_to_owned()
            .map_err(|e| io_err("duplicate the pinned data dir root fd", &parent, e))?,
        None => open_dir_path(&parent, false).map_err(|e| match e {
            rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => err(
                ErrorKind::InvalidArgument,
                format!(
                    "parent `{}` of the data dir does not exist",
                    parent.display()
                ),
            ),
            e => io_err("open directory", &parent, e.into()),
        })?,
    };
    let chain = ancestor_ids(pfd.as_fd(), &parent)?;
    let parent_id = chain.first().copied().unwrap_or_default();
    let st = stat_at(pfd.as_fd(), &name, &t.data_dir)?;
    let subtree = match &st {
        Some(st) if scan && is_dir(st) => {
            let fd = open_subdir_at(pfd.as_fd(), name.as_str())
                .map_err(|e| io_err("open data dir", &t.data_dir, e.into()))?;
            Some(scan_tree(fd.as_fd(), &t.data_dir, None)?)
        }
        _ => None,
    };
    Ok(TargetIdent {
        parent: Some(pfd),
        parent_path: parent,
        slot: (parent_id, name.clone()),
        name,
        existing: st.as_ref().map(file_id),
        subtree,
        chain,
    })
}

/// `true` when `y` lies inside the existing directory target `x`: `y`'s parent or any
/// directory on its `..` chain, or `y` itself, is a directory of `x`'s subtree — compared
/// by `(dev, ino)`, so a bind mount of any strict descendant of `x` (whose own `..` chain
/// escapes `x`) is caught too (Astra 6.2 R3 P1-5).
fn inside(x: &TargetIdent, y: &TargetIdent) -> bool {
    x.subtree
        .as_ref()
        .is_some_and(|s| s.hits(&y.chain) || y.existing.is_some_and(|id| s.dirs.contains(&id)))
}

/// Everything a restore holds from [`preflight`] until its last swap finished, in the
/// global lock order of [`crate::fsx`]: (1) the exclusive `flock` of **every** target's
/// parent directory (pinned fds; every rename, exchange and `fsync` of a publication goes
/// through them), (2)+(3) with `force`, every existing directory target and its `rk-wal`.
/// Field order is drop order: target locks go before the parent locks; normal paths
/// release them explicitly with [`Held::release`].
struct Held {
    targets: Vec<TargetLock>,
    parents: Vec<ParentLock>,
    /// Per restore target (in `targets` argument order): index into `parents`.
    slot_parent: Vec<usize>,
}

fn parent_lock<'a>(
    parents: &'a [ParentLock],
    slot_parent: &[usize],
    i: usize,
) -> Result<&'a ParentLock> {
    slot_parent
        .get(i)
        .and_then(|&k| parents.get(k))
        .ok_or_else(|| {
            err(
                ErrorKind::InvalidArgument,
                "restore target without a parent lock",
            )
        })
}

impl Held {
    fn parent(&self, i: usize) -> Result<&ParentLock> {
        parent_lock(&self.parents, &self.slot_parent, i)
    }

    /// Releases every target lock (removing, error-checked, any `rk-wal` a lock created
    /// — Astra 6.2 R3 P2-8), then the parent locks. Every failure is reported.
    fn release(self) -> Result<()> {
        let Held {
            targets, parents, ..
        } = self;
        let mut failed: Vec<crate::Error> = Vec::new();
        for t in targets {
            if let Err(e) = t.release() {
                failed.push(e);
            }
        }
        drop(parents);
        match failed.len() {
            0 => Ok(()),
            1 => Err(failed.swap_remove(0)),
            _ => {
                let kind = failed.first().map_or(ErrorKind::Io, crate::Error::kind);
                let all: Vec<String> = failed.iter().map(ToString::to_string).collect();
                Err(err(kind, all.join("; ")))
            }
        }
    }
}

/// `e`, plus whatever releasing `held` reported.
fn release_into(held: Held, e: crate::Error) -> crate::Error {
    match held.release() {
        Ok(()) => e,
        Err(r) => err(e.kind(), format!("{e}; additionally: {r}")),
    }
}

/// Validates every target, then locks — in the global order, non-blocking — every
/// target's **parent** directory (deduplicated, `(dev, ino)` order), and, with `force`,
/// every existing directory target (`(dev, ino)` order). The parent locks serialize
/// concurrent restores into one directory even when every target is initially absent:
/// two restores of `[A, B]` and `[B, A]` can never interleave into a mixed voter set,
/// the second is [`ErrorKind::Refused`] (Astra 6.2 R3 P1-4). The returned locks must be
/// held until every swap finished.
fn preflight(
    voters: &[Voter],
    targets: &[RestoreTarget],
    force: bool,
    root: Option<BorrowedFd<'_>>,
) -> Result<Held> {
    validate_voters(voters)?;
    if targets.is_empty() {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    }
    let scan = targets.len() > 1;
    let mut idents: Vec<TargetIdent> = Vec::with_capacity(targets.len());
    for t in targets {
        if !voters.iter().any(|v| v.name == t.node) {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("node `{}` is not in the initial cluster", t.node),
            ));
        }
        idents.push(identify(t, scan, root)?);
    }
    for (i, (t, a)) in targets.iter().zip(&idents).enumerate() {
        for (o, b) in targets.iter().zip(&idents).skip(i + 1) {
            let same_dir = a.existing.is_some() && a.existing == b.existing;
            if o.node == t.node || a.slot == b.slot || same_dir {
                return Err(err(
                    ErrorKind::InvalidArgument,
                    format!(
                        "duplicate restore target node or data dir `{}` / `{}` (same directory)",
                        t.data_dir.display(),
                        o.data_dir.display()
                    ),
                ));
            }
            if inside(a, b) || inside(b, a) {
                return Err(err(
                    ErrorKind::InvalidArgument,
                    format!(
                        "restore targets `{}` and `{}` overlap (one inside the other)",
                        t.data_dir.display(),
                        o.data_dir.display()
                    ),
                ));
            }
        }
    }
    // Level 1: every target's parent directory, deduplicated, in `(dev, ino)` order.
    let mut by_parent: Vec<(FileId, usize)> = idents
        .iter()
        .enumerate()
        .map(|(i, x)| (x.slot.0, i))
        .collect();
    by_parent.sort_unstable();
    let mut parents: Vec<ParentLock> = Vec::new();
    let mut slot_parent = vec![0usize; idents.len()];
    for (pid, i) in by_parent {
        if parents.last().map(|p| p.id) != Some(pid) {
            let x = idents
                .get_mut(i)
                .ok_or_else(|| err(ErrorKind::InvalidArgument, "restore target index"))?;
            let fd = x
                .parent
                .take()
                .ok_or_else(|| err(ErrorKind::InvalidArgument, "restore target parent"))?;
            parents.push(ParentLock::lock(fd, &x.parent_path)?);
        }
        if let Some(s) = slot_parent.get_mut(i) {
            *s = parents.len().saturating_sub(1);
        }
    }
    // Levels 2 + 3 (`force`): every existing non-empty directory target, in `(dev, ino)`
    // order — checked through the pinned, locked parent fds.
    let mut to_lock: Vec<(FileId, usize)> = Vec::new();
    for (i, (t, x)) in targets.iter().zip(&idents).enumerate() {
        let pfd = parent_lock(&parents, &slot_parent, i)?.fd.as_fd();
        if absent_or_empty_at(pfd, &x.name, &t.data_dir)? {
            continue;
        }
        if !force {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "data dir `{}` exists and is not empty (pass --force to move it aside)",
                    t.data_dir.display()
                ),
            ));
        }
        // A regular file (or other non-directory) target hosts no store: no lock to take.
        if let Some(st) = stat_at(pfd, &x.name, &t.data_dir)? {
            if is_dir(&st) {
                to_lock.push((file_id(&st), i));
            }
        }
    }
    to_lock.sort_unstable();
    let mut held = Held {
        targets: Vec::with_capacity(to_lock.len()),
        parents,
        slot_parent,
    };
    for (id, i) in to_lock {
        let (Some(t), Some(x)) = (targets.get(i), idents.get(i)) else {
            continue;
        };
        let lock = match held.parent(i) {
            Ok(p) => TargetLock::acquire_at(p.fd.as_fd(), &x.name, &t.data_dir, Some(id)),
            Err(e) => Err(e),
        };
        match lock {
            Ok(l) => held.targets.push(l),
            Err(e) => return Err(release_into(held, e)),
        }
    }
    Ok(held)
}

// ------------------------------------------------------------ streaming checkpoint

/// Incremental `RKCK` v2 writer: CRC32C and SHA-256 over every byte, bounded length.
struct CkptOut<W: Write> {
    out: W,
    crc: u32,
    sha: digest::Context,
    len: u64,
    max: u64,
}

impl<W: Write> CkptOut<W> {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.len = self
            .len
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        // `+ 4`: the trailing CRC must fit too.
        if self.len.saturating_add(4) > self.max {
            return Err(too_large("the restored checkpoint", self.max));
        }
        self.crc = crc32c_append(self.crc, bytes);
        self.sha.update(bytes);
        self.out
            .write_all(bytes)
            .map_err(|e| crate::error::io_op("write checkpoint", e))
    }

    fn put_bytes(&mut self, b: &[u8]) -> Result<()> {
        let n = u32::try_from(b.len())
            .map_err(|_overflow| err(ErrorKind::Corrupt, "record field over 4 GiB"))?;
        self.put(&n.to_le_bytes())?;
        self.put(b)
    }

    fn header(&mut self, meta: &CheckpointMeta, count: u64, has_ttls: bool) -> Result<()> {
        let flags = if has_ttls { CHECKPOINT_FLAG_TTLS } else { 0 };
        self.put(&CHECKPOINT_MAGIC)?;
        self.put(&CHECKPOINT_VERSION.to_le_bytes())?;
        self.put(&flags.to_le_bytes())?;
        for v in [
            meta.term,
            meta.applied_index,
            meta.current_rev.get(),
            meta.compacted_rev.get(),
            count,
        ] {
            self.put(&v.to_le_bytes())?;
        }
        Ok(())
    }

    fn entry(&mut self, e: &KvEntry) -> Result<()> {
        self.put_bytes(&e.key)?;
        self.put_bytes(&e.value)?;
        for v in [e.create_rev.get(), e.mod_rev.get(), e.version] {
            self.put(&v.to_le_bytes())?;
        }
        Ok(())
    }

    fn ttls(&mut self, ttls: &[(u64, u32)]) -> Result<()> {
        let n = u64::try_from(ttls.len()).unwrap_or(u64::MAX);
        self.put(&n.to_le_bytes())?;
        for &(idx, ttl_secs) in ttls {
            self.put(&idx.to_le_bytes())?;
            self.put(&ttl_secs.to_le_bytes())?;
        }
        Ok(())
    }

    /// Appends the CRC; returns the writer, the total length and the SHA-256 of every
    /// byte written (the manifest's `bootstrap_checkpoint_sha256`).
    fn finish(mut self) -> Result<(W, u64, [u8; 32])> {
        let crc = self.crc.to_le_bytes();
        self.sha.update(&crc);
        self.out
            .write_all(&crc)
            .map_err(|e| crate::error::io_op("write checkpoint", e))?;
        Ok((self.out, self.len.saturating_add(4), sha_bytes(self.sha)))
    }
}

/// What streaming the archive produced.
struct Streamed {
    header: SnapshotHeader,
    sha256: [u8; 32],
    meta: CheckpointMeta,
    checkpoint_bytes: u64,
    /// SHA-256 of the staged checkpoint file's bytes.
    checkpoint_sha256: [u8; 32],
}

fn sha_bytes(ctx: digest::Context) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(ctx.finish().as_ref()) {
        *o = *b;
    }
    out
}

/// Pre-verified archive metadata used to stream the restored checkpoint with
/// the exact header flags (`CHECKPOINT_FLAG_TTLS` iff `ttl_count > 0`) and
/// detect any TOCTOU archive modification between verification and streaming.
struct VerifiedArchive {
    sha256: [u8; 32],
    ttl_count: u64,
}

/// Streams and fully verifies `snapshot` into the new, empty checkpoint file `file`
/// (`ckpt_path` names it in errors; never holding the keyspace in memory).
fn stream_checkpoint(
    snapshot: &Path,
    file: fs::File,
    ckpt_path: &Path,
    opts: &RestoreOptions,
    verified: &VerifiedArchive,
) -> Result<Streamed> {
    let f = fs::File::open(snapshot).map_err(|e| io_err("open snapshot", snapshot, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let header = r.header().clone();
    precheck_header(&header, opts)?;
    let meta = CheckpointMeta {
        term: RESTORE_TERM,
        applied_index: RESTORE_INDEX,
        current_rev: header.head_rev,
        compacted_rev: header.compacted_rev,
    };
    let has_ttls = verified.ttl_count > 0;
    let mut w = CkptOut {
        out: BufWriter::with_capacity(256 * 1024, file),
        crc: 0,
        sha: digest::Context::new(&digest::SHA256),
        len: 0,
        max: opts.max_checkpoint_bytes,
    };
    // `key_count` is exact: the reader refuses any other number of records.
    w.header(&meta, header.key_count, has_ttls)?;
    let mut ttls: Vec<(u64, u32)> = Vec::with_capacity(
        usize::try_from(verified.ttl_count)
            .unwrap_or(0)
            .min(1 << 20),
    );
    let mut saw_zero_ttl = false;
    let mut idx = 0u64;
    while let Some(rec) = r.next_record()? {
        match rec.ttl_secs {
            Some(0) => saw_zero_ttl = true,
            Some(t) => ttls.push((idx, t)),
            None => {}
        }
        if !saw_zero_ttl {
            w.entry(&rec.entry)?;
        }
        idx = idx.saturating_add(1);
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    // Integrity first: only a fully verified archive is reported as unsupported.
    if saw_zero_ttl {
        return Err(ttl_unsupported());
    }
    if sha256 != verified.sha256
        || u64::try_from(ttls.len()).unwrap_or(u64::MAX) != verified.ttl_count
    {
        return Err(err(
            ErrorKind::Corrupt,
            "the archive changed between its verification and the restore (SHA-256 differs)",
        ));
    }
    if has_ttls {
        w.ttls(&ttls)?;
    }
    let (out, checkpoint_bytes, checkpoint_sha256) = w.finish()?;
    let file = out
        .into_inner()
        .map_err(|e| io_err("flush", ckpt_path, e.into_error()))?;
    file.sync_all().map_err(|e| io_err("fsync", ckpt_path, e))?;
    Ok(Streamed {
        header,
        sha256,
        meta,
        checkpoint_bytes,
        checkpoint_sha256,
    })
}

/// CRC32C- and SHA-256-tracking exact reader.
struct CrcIn<R: Read> {
    inp: R,
    crc: u32,
    sha: digest::Context,
    left: u64,
}

impl<R: Read> CrcIn<R> {
    fn exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let n = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if n > self.left {
            return Err(err(ErrorKind::Corrupt, "checkpoint self-check: truncated"));
        }
        self.inp
            .read_exact(buf)
            .map_err(|e| crate::error::io_op("read staged checkpoint", e))?;
        self.left -= n;
        self.crc = crc32c_append(self.crc, buf);
        self.sha.update(buf);
        Ok(())
    }

    fn u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn bytes(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut n = [0u8; 4];
        self.exact(&mut n)?;
        let n = u64::from(u32::from_le_bytes(n));
        if n > self.left {
            return Err(err(ErrorKind::Corrupt, "checkpoint self-check: truncated"));
        }
        out.clear();
        out.resize(usize::try_from(n).unwrap_or(0), 0);
        self.exact(out)
    }
}

#[cold]
#[inline(never)]
fn self_check(why: &str) -> crate::Error {
    err(ErrorKind::Corrupt, format!("checkpoint self-check: {why}"))
}

/// One bounded streaming pass over the open staged checkpoint `f` that checks exactly
/// what `rk_raft_store::checkpoint::decode_checkpoint` checks — CRC32C, magic, version,
/// flags, the expected header, entry revision sanity, strictly ascending keys, the exact
/// entry count, no trailing bytes — plus the size bound, holding one key at a time.
fn verify_staged_checkpoint(
    f: fs::File,
    path: &Path,
    meta: &CheckpointMeta,
    count: u64,
    max: u64,
) -> Result<(u64, [u8; 32])> {
    verify_checkpoint_file(
        f,
        path,
        Some((meta, Some(count))),
        max,
        "the staged checkpoint",
    )
    .map(|v| (v.len, v.sha256))
}

/// What [`verify_checkpoint_file`] read.
pub(crate) struct VerifiedFile {
    /// File length.
    pub(crate) len: u64,
    /// The header actually read.
    pub(crate) meta: CheckpointMeta,
    /// SHA-256 of every byte of the file.
    pub(crate) sha256: [u8; 32],
}

/// [`verify_staged_checkpoint`] over an already open file. `expect` is the header it
/// must carry (with `None` as the count: whatever entry count the header states); with
/// `expect: None` any self-consistent header is accepted. Returns the length and the
/// header actually read and the SHA-256 of every byte.
fn verify_checkpoint_file(
    f: fs::File,
    path: &Path,
    expect: Option<(&CheckpointMeta, Option<u64>)>,
    max: u64,
    what: &str,
) -> Result<VerifiedFile> {
    let m = f.metadata().map_err(|e| io_err("stat", path, e))?;
    if !m.is_file() {
        return Err(self_check("not a regular file"));
    }
    let len = m.len();
    if len > max {
        return Err(too_large(what, max));
    }
    let body = len
        .checked_sub(4)
        .filter(|&b| b >= CKPT_FIXED - 4)
        .ok_or_else(|| self_check("shorter than its header"))?;
    let mut r = CrcIn {
        inp: BufReader::with_capacity(256 * 1024, f),
        crc: 0,
        sha: digest::Context::new(&digest::SHA256),
        left: body,
    };
    let mut head = [0u8; 8];
    r.exact(&mut head)?;
    let [m0, m1, m2, m3, v0, v1, f0, f1] = head;
    let version = u16::from_le_bytes([v0, v1]);
    let flags = u16::from_le_bytes([f0, f1]);
    let has_ttls = match (version, flags) {
        (CHECKPOINT_VERSION, 0) => false,
        (CHECKPOINT_VERSION, CHECKPOINT_FLAG_TTLS) => true,
        _ => return Err(self_check("magic, version or flags")),
    };
    if [m0, m1, m2, m3] != CHECKPOINT_MAGIC {
        return Err(self_check("magic, version or flags"));
    }
    let got = (r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?);
    if let Some((meta, count)) = expect {
        let want = (
            meta.term,
            meta.applied_index,
            meta.current_rev.get(),
            meta.compacted_rev.get(),
            count.unwrap_or(got.4),
        );
        if got != want {
            return Err(self_check("header differs from the archive"));
        }
    }
    let (term, applied_index, head, floor, count) = got;
    // Exactly the store decoder's predicate (Astra 6.2 R4 P2-6): `head <= MAX_REVISION`
    // (fixed-width) and `floor <= head` — never a checkpoint the store would skip.
    if !checkpoint_revisions_valid(Revision(head), Revision(floor)) {
        return Err(self_check(
            "checkpoint revisions (head outside the fixed-width revision space or compaction floor above it)",
        ));
    }
    let (mut key, mut prev, mut value) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..count {
        r.bytes(&mut key)?;
        r.bytes(&mut value)?;
        let (create, modr, version) = (r.u64()?, r.u64()?, r.u64()?);
        if !checkpoint_entry_valid(Revision(create), Revision(modr), version, Revision(head)) {
            return Err(self_check("entry revisions"));
        }
        if i > 0 && prev >= key {
            return Err(self_check("keys not strictly ascending"));
        }
        core::mem::swap(&mut prev, &mut key);
    }
    if has_ttls {
        let ttl_count = r.u64()?;
        if ttl_count == 0 || ttl_count > count {
            return Err(self_check("checkpoint ttl count"));
        }
        let mut prev_idx: Option<u64> = None;
        for _ in 0..ttl_count {
            let idx = r.u64()?;
            let ttl_secs = r.u32()?;
            if idx >= count || ttl_secs == 0 {
                return Err(self_check("checkpoint ttl entry"));
            }
            if prev_idx.is_some_and(|p| p >= idx) {
                return Err(self_check("checkpoint ttl indices not strictly ascending"));
            }
            prev_idx = Some(idx);
        }
    }
    if r.left != 0 {
        return Err(self_check("trailing bytes"));
    }
    let mut crc = [0u8; 4];
    r.inp
        .read_exact(&mut crc)
        .map_err(|e| crate::error::io_op("read staged checkpoint", e))?;
    if u32::from_le_bytes(crc) != r.crc {
        return Err(self_check("CRC32C mismatch"));
    }
    r.sha.update(&crc);
    let mut probe = [0u8; 1];
    loop {
        match r.inp.read(&mut probe) {
            Ok(0) => break,
            Ok(_) => return Err(self_check("file grew past its length")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(crate::error::io_op("read staged checkpoint", e)),
        }
    }
    let meta = CheckpointMeta {
        term,
        applied_index,
        current_rev: Revision(head),
        compacted_rev: Revision(floor),
    };
    Ok(VerifiedFile {
        len,
        meta,
        sha256: sha_bytes(r.sha),
    })
}

/// The pre-open check of [`crate::open_restored_single_voter`] (and of a cold save of a
/// restored data dir), relative to the pinned (and locked) data dir `dir`; returns the
/// index of the checkpoint it verified.
///
/// `RaftStore::open` (non-strict) silently **skips** a missing, oversized or corrupt
/// checkpoint and initializes an empty store over the restored data — also when `rk-wal`
/// already holds an allocated (even empty) segment from an earlier open that stopped
/// before its first commit. So this check runs on **every** open, never skipped because
/// of WAL segments (Astra 6.2 R3 P1-1): the newest published checkpoint must exist, fit
/// `max` (the store's `RaftConfig::max_checkpoint_bytes`) and pass the full streaming
/// decode check ([`continues_manifest`]): while it is the restore checkpoint, the
/// manifest's `(term, index, head, compaction floor)` **and its exact SHA-256**
/// (`bootstrap_checkpoint_sha256`, Astra 6.2 R4 P1-4: a valid checkpoint of another
/// snapshot with an identical header but different keys or values is refused); once the
/// store wrote a later one, an index above the restore index, a term at least the restore
/// term, a head at least the restored head and a compaction floor at least the restored
/// floor (monotonic: never below the restored state). Otherwise this fails closed before
/// the store touches anything.
pub(crate) fn verify_bootstrap_checkpoint(
    dir: BorrowedFd<'_>,
    data_dir: &Path,
    m: &ClusterManifest,
    max: u64,
) -> Result<u64> {
    let store_path = data_dir.join(STORE_SUBDIR);
    let ck_path = data_dir.join(CHECKPOINT_SUBDIR);
    let missing = || {
        err(
            ErrorKind::Corrupt,
            format!(
                "restored data dir `{}` has no restore checkpoint (the store would start empty)",
                data_dir.display()
            ),
        )
    };
    let store = match open_subdir_at(dir, STORE_SUBDIR) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
            return Err(missing());
        }
        Err(e) => return Err(io_err("open store directory", &store_path, e.into())),
    };
    let ck = match open_subdir_at(store.as_fd(), CHECKPOINT_DIR_NAME) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
            return Err(missing());
        }
        Err(e) => return Err(io_err("open checkpoint directory", &ck_path, e.into())),
    };
    let newest = list_names(ck.as_fd(), &ck_path)?
        .into_iter()
        .filter_map(|n| match parse_checkpoint_file_name(&n) {
            Some((index, false)) => Some((index, n)),
            _ => None,
        })
        .max();
    let Some((index, name)) = newest else {
        return Err(missing());
    };
    let path = ck_path.join(&name);
    let f = open_file_at(ck.as_fd(), name.as_str()).map_err(|e| match e {
        rustix::io::Errno::LOOP => self_check("restore checkpoint is a symlink"),
        e => io_err("open", &path, e.into()),
    })?;
    let expect = (index == m.restore_index).then(|| manifest_meta(m));
    let what = if expect.is_some() {
        "the restored checkpoint"
    } else {
        "the newest checkpoint"
    };
    let got = verify_checkpoint_file(f, &path, expect.as_ref().map(|e| (e, None)), max, what)?;
    continues_manifest(index, &got.meta, Some(&got.sha256), m)
        .map_err(|why| not_restored(&path, &why))?;
    Ok(index)
}

/// The restore checkpoint's header as the manifest records it.
pub(crate) fn manifest_meta(m: &ClusterManifest) -> CheckpointMeta {
    CheckpointMeta {
        term: m.restore_term,
        applied_index: m.restore_index,
        current_rev: m.restored_head_rev,
        compacted_rev: m.restored_compacted_rev,
    }
}

/// The one continuity predicate between a restored data dir's checkpoint `index` (header
/// `got`, file digest `sha256` when known) and its manifest — shared by the pre-open
/// check, the store's own checkpoint reads ([`crate::guard`]) and the post-open check:
///
/// * `index == restore_index`: the exact restore header **and** the exact
///   `bootstrap_checkpoint_sha256` (required: `sha256` must be given);
/// * `index > restore_index`: `applied_index == index`, `term >= restore_term`,
///   `current_rev >= restored_head_rev` and `compacted_rev >= restored_compacted_rev`
///   (Astra 6.2 R4 P1-4: the compaction floor is monotonic across a restore);
/// * anything older than the restore checkpoint is refused.
pub(crate) fn continues_manifest(
    index: u64,
    got: &CheckpointMeta,
    sha256: Option<&[u8; 32]>,
    m: &ClusterManifest,
) -> core::result::Result<(), String> {
    if index < m.restore_index {
        return Err(format!(
            "index {index} is older than the manifest's restore checkpoint (index {})",
            m.restore_index
        ));
    }
    if index == m.restore_index {
        if *got != manifest_meta(m) {
            return Err(format!(
                "its header {got:?} differs from the manifest's restore checkpoint"
            ));
        }
        return match sha256 {
            Some(d) if *d == m.bootstrap_checkpoint_sha256 => Ok(()),
            Some(d) => Err(format!(
                "its SHA-256 {} differs from the manifest's bootstrap_checkpoint_sha256 {} (a different snapshot's checkpoint)",
                hex(d),
                hex(&m.bootstrap_checkpoint_sha256)
            )),
            None => Err("its SHA-256 was not verified".to_owned()),
        };
    }
    if got.applied_index != index
        || got.term < m.restore_term
        || got.current_rev < m.restored_head_rev
        || got.compacted_rev < m.restored_compacted_rev
    {
        return Err(format!(
            "it does not continue the restored cluster (index {}, term {}, head {}, compaction floor {} vs restored head {}, floor {})",
            got.applied_index,
            got.term,
            got.current_rev.get(),
            got.compacted_rev.get(),
            m.restored_head_rev.get(),
            m.restored_compacted_rev.get()
        ));
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn not_restored(path: &Path, why: &str) -> crate::Error {
    err(
        ErrorKind::Corrupt,
        format!(
            "`{}` is not this data dir's restored state: {why}",
            path.display()
        ),
    )
}

// ------------------------------------------------------------ staging and swap

/// One staged data dir, created through its target's pinned parent fd.
struct Staged {
    /// Index of its target (in `targets` / [`Held`] order).
    index: usize,
    /// Its name inside the pinned parent.
    staging_name: String,
    target: RestoreTarget,
}

fn ckpt_path_in(staging: &Path) -> PathBuf {
    staging
        .join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(RESTORE_INDEX, false))
}

/// Creates target `i`'s private staging dir, its `store/` and `store/checkpoints/`
/// **through the pinned parent fd** (`mkdirat`), records it in `staged`, and returns all
/// three fds.
fn new_staging(
    held: &Held,
    i: usize,
    t: &RestoreTarget,
    staged: &mut Vec<Staged>,
) -> Result<(OwnedFd, OwnedFd, OwnedFd)> {
    let p = held.parent(i)?;
    let staging_name = format!(
        ".{}.rk-restore-{}",
        leaf_name(&t.data_dir)?,
        unique_suffix()
    );
    let staging = parent_of(&t.data_dir).join(&staging_name);
    let sfd = mkdir_at(p.fd.as_fd(), &staging_name, &staging)?;
    staged.push(Staged {
        index: i,
        staging_name,
        target: t.clone(),
    });
    let store_fd = mkdir_at(sfd.as_fd(), STORE_SUBDIR, &staging.join(STORE_SUBDIR))?;
    let ck = mkdir_at(
        store_fd.as_fd(),
        CHECKPOINT_DIR_NAME,
        &staging.join(CHECKPOINT_SUBDIR),
    )?;
    Ok((sfd, store_fd, ck))
}

/// Seals a staging dir, entirely through pinned fds: checkpoint dir `fsync`ed, manifest
/// written, an empty private `store/wal/` created (so the restored dir never has a window
/// without the directory a store locks), `store/`, the staging dir and its parent `fsync`ed.
fn finish_staging(
    sfd: BorrowedFd<'_>,
    store_fd: BorrowedFd<'_>,
    ck: BorrowedFd<'_>,
    staging: &Path,
    parent: &ParentLock,
    parent_display: &Path,
    manifest: &str,
) -> Result<()> {
    sync_fd(ck, &staging.join(CHECKPOINT_SUBDIR))?;
    write_new_file_at(
        sfd,
        MANIFEST_FILE,
        &staging.join(MANIFEST_FILE),
        manifest.as_bytes(),
    )?;
    let wal_path = staging.join(WAL_SUBDIR);
    let wal = mkdir_at(store_fd, WAL_DIR_NAME, &wal_path)?;
    sync_fd(wal.as_fd(), &wal_path)?;
    sync_fd(store_fd, &staging.join(STORE_SUBDIR))?;
    sync_fd(sfd, staging)?;
    sync_fd(parent.fd.as_fd(), parent_display)
}

/// Kernel-copies the checkpoint `name` from the pinned `from` dir into a new private file
/// in the pinned `to` dir and `fsync`s it.
fn copy_checkpoint(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    name: &str,
    from_display: &Path,
    to_display: &Path,
) -> Result<u64> {
    let mut src = open_file_at(from, name).map_err(|e| io_err("open", from_display, e.into()))?;
    let mut dst = create_file_at(to, name, to_display)?;
    let n = io::copy(&mut src, &mut dst).map_err(|e| io_err("copy file", to_display, e))?;
    dst.sync_all().map_err(|e| io_err("fsync", to_display, e))?;
    Ok(n)
}

/// A failed [`swap`], by how far it got.
enum SwapFail {
    /// Nothing moved: the staged dir is still at its staging path (clean it up).
    Untouched(crate::Error),
    /// The target already holds the restored dir; the error names exactly where the
    /// previous contents are (the staging path is never cleaned up).
    Restored(crate::Error),
}

/// Swaps one staged dir into place; returns where the previous contents went. Every
/// `renameat2` (plain, `RENAME_EXCHANGE`, `RENAME_NOREPLACE`) and every `fsync` runs on
/// the **same** pinned, locked parent fd — the parent is never re-opened by path, so
/// re-pointing a symlinked parent mid-restore can never redirect a publication or make
/// the `fsync` hit another directory (Astra 6.2 R3 P2-6). `held.targets` holds every
/// target lock taken so far (a newly needed one is added, never released here).
fn swap(
    s: &Staged,
    force: bool,
    held: &mut Held,
) -> core::result::Result<Option<PathBuf>, SwapFail> {
    let target = &s.target.data_dir;
    let parent = parent_of(target);
    let untouched = SwapFail::Untouched;
    fault::hit("swap:start", target).map_err(untouched)?;
    let pfd = parent_lock(&held.parents, &held.slot_parent, s.index)
        .map_err(untouched)?
        .fd
        .as_fd();
    let locks = &mut held.targets;
    let name = leaf_name(target).map_err(untouched)?;
    let st = stat_at(pfd, &name, target).map_err(untouched)?;
    if st
        .as_ref()
        .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
    {
        return Err(untouched(err(
            ErrorKind::Refused,
            format!("`{}` is a symlink (refused)", target.display()),
        )));
    }
    if absent_or_empty_at(pfd, &name, target).map_err(untouched)? {
        // `rename(2)` atomically replaces an absent or *empty* directory (and fails on
        // one that became non-empty meanwhile).
        rename_in(pfd, &s.staging_name, &name, RenameFlags::empty(), &parent).map_err(untouched)?;
        // The rename happened: the target is restored, nothing is left at `staging`.
        fault::hit("swap:sync-after-rename", &parent)
            .and_then(|()| sync_fd(pfd, &parent))
            .map_err(|e| {
                SwapFail::Restored(err(
                    e.kind(),
                    format!(
                        "`{}` was restored, but `fsync` of `{}` failed (the rename may not be durable yet): {e}",
                        target.display(),
                        parent.display()
                    ),
                ))
            })?;
        return Ok(None);
    }
    if !force {
        return Err(untouched(err(
            ErrorKind::Refused,
            format!(
                "data dir `{}` became non-empty during the restore",
                target.display()
            ),
        )));
    }
    let backup_name = format!("{name}.pre-restore-{}", unique_suffix());
    // Astra 6.2 R4 P2-8: every location reported from here on is spelled from the
    // **pinned** parent (its kernel path), never re-derived from the operator's possibly
    // re-pointed `link/...` spelling — the swap happened in the pinned directory.
    let pinned = fd_path(pfd).unwrap_or_else(|| parent.clone());
    let backup = pinned.join(&backup_name);
    let staging_now = pinned.join(&s.staging_name);
    let locked = match &st {
        Some(st) if is_dir(st) => {
            // Normally locked since preflight; a target that only became non-empty
            // meanwhile is locked now (and held to the end, like every other).
            let id = file_id(st);
            if !locks.iter().any(|l| l.id == id) {
                locks
                    .push(TargetLock::acquire_at(pfd, &name, target, Some(id)).map_err(untouched)?);
            }
            Some(id)
        }
        _ => None,
    };
    let mut relocate = |to: &Path| {
        if let Some(l) = locked.and_then(|id| locks.iter_mut().find(|l| l.id == id)) {
            l.relocated(to);
        }
    };
    rename_in(pfd, &s.staging_name, &name, RenameFlags::EXCHANGE, &parent).map_err(untouched)?;
    // From here on the target is restored and the staging entry holds its previous
    // contents.
    relocate(&staging_now);
    let at_staging = |e: crate::Error| {
        SwapFail::Restored(err(
            e.kind(),
            format!(
                "`{}` was restored, but its previous contents are still at `{}` (move them to `{}` by hand): {e}",
                target.display(),
                staging_now.display(),
                backup.display()
            ),
        ))
    };
    fault::hit("swap:sync-after-exchange", &parent)
        .and_then(|()| sync_fd(pfd, &parent))
        .map_err(at_staging)?;
    rename_in(
        pfd,
        &s.staging_name,
        &backup_name,
        RenameFlags::NOREPLACE,
        &parent,
    )
    .map_err(at_staging)?;
    // The backup rename happened: the previous contents are at `backup` now.
    relocate(&backup);
    fault::hit("swap:sync-after-backup", &parent)
        .and_then(|()| sync_fd(pfd, &parent))
        .map_err(|e| {
            SwapFail::Restored(err(
                e.kind(),
                format!(
                    "`{}` was restored and its previous contents moved to `{}`, but `fsync` of `{}` failed (the renames may not be durable yet): {e}",
                    target.display(),
                    backup.display(),
                    pinned.display()
                ),
            ))
        })?;
    Ok(Some(backup))
}

/// Removes staged dirs (through their pinned parent fds).
fn cleanup(staged: &[Staged], held: &Held) {
    for s in staged {
        if let (Ok(p), Ok(name)) = (held.parent(s.index), CString::new(s.staging_name.as_str())) {
            remove_tree_at(p.fd.as_fd(), &name, 4);
        }
    }
}

/// Restores `snapshot` into `targets` (a subset — usually one, or all — of `voters`).
///
/// All targets get bit-identical checkpoints and manifests that differ only in
/// `node_id`. Fails before touching any target when a refusal applies (including a
/// checkpoint over [`RestoreOptions::max_checkpoint_bytes`], a concurrent restore into
/// the same parent directory and, with `force`, a running store on a target); on a
/// failure mid-way, staged directories are removed and already swapped targets are
/// reported in the error detail.
///
/// With more than one voter the targets are **offline bootstrap directories** for the
/// HA Raft server, not standalone stores (see the module docs).
pub fn restore(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    restore_inner(snapshot, voters, targets, opts, None, None)
}

fn restore_inner(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
    verified: Option<&VerifiedArchive>,
    root: Option<BorrowedFd<'_>>,
) -> Result<RestoreReport> {
    check_explicit_cluster_id(opts)?;
    // Held from here until the last swap finished, then released explicitly.
    let mut held = preflight(voters, targets, opts.force, root)?;
    let mut staged: Vec<Staged> = Vec::with_capacity(targets.len());
    let res = match stage_all(
        snapshot,
        voters,
        targets,
        opts,
        verified,
        &held,
        &mut staged,
    ) {
        Ok((streamed, cluster_id)) => {
            swap_all(streamed, cluster_id, voters, &staged, opts, &mut held)
        }
        Err(e) => {
            cleanup(&staged, &held);
            Err(e)
        }
    };
    match (res, held.release()) {
        (res, Ok(())) => res,
        (Ok(rep), Err(e)) => {
            let done: Vec<String> = rep
                .restored
                .iter()
                .map(|r| r.data_dir.display().to_string())
                .collect();
            Err(err(
                e.kind(),
                format!("every target was restored ([{}]), but {e}", done.join(", ")),
            ))
        }
        (Err(e), Err(r)) => Err(err(e.kind(), format!("{e}; additionally: {r}"))),
    }
}

fn stage_all(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
    verified: Option<&VerifiedArchive>,
    held: &Held,
    staged: &mut Vec<Staged>,
) -> Result<(Streamed, String)> {
    let Some((first, rest)) = targets.split_first() else {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    };
    // 0. Verify archive integrity, TTL count, size bound and source-cluster
    //    refusal before any staging directory is created.
    let local_verified;
    let verified = match verified {
        Some(v) => v,
        None => {
            local_verified = verify_for_restore(snapshot, opts)?;
            &local_verified
        }
    };
    // 1. One private staged checkpoint, streamed straight from the archive.
    let ck_name = checkpoint_file_name(RESTORE_INDEX, false);
    let (sfd, first_store, first_ck) = new_staging(held, 0, first, staged)?;
    let first_staging = parent_of(&first.data_dir).join(
        staged
            .last()
            .map(|s| s.staging_name.as_str())
            .unwrap_or_default(),
    );
    let first_ckpt = ckpt_path_in(&first_staging);
    let file = create_file_at(first_ck.as_fd(), &ck_name, &first_ckpt)?;
    let streamed = stream_checkpoint(snapshot, file, &first_ckpt, opts, verified)?;
    let count = streamed.header.key_count;
    let max = opts.max_checkpoint_bytes;
    let reopen = |dir: BorrowedFd<'_>, display: &Path| {
        open_file_at(dir, ck_name.as_str()).map_err(|e| io_err("open", display, e.into()))
    };
    let (len, sha) = verify_staged_checkpoint(
        reopen(first_ck.as_fd(), &first_ckpt)?,
        &first_ckpt,
        &streamed.meta,
        count,
        max,
    )?;
    if len != streamed.checkpoint_bytes || sha != streamed.checkpoint_sha256 {
        return Err(self_check(
            "length or SHA-256 differs from what was written",
        ));
    }
    // 2. The new identity (derived from the verified SHA-256).
    let token = opts
        .cluster_token
        .as_deref()
        .unwrap_or(DEFAULT_CLUSTER_TOKEN);
    let cluster_id = opts
        .cluster_id
        .clone()
        .unwrap_or_else(|| derive_cluster_id(&streamed.sha256, token, voters));
    if !is_valid_cluster_id(&cluster_id) {
        return Err(err(
            ErrorKind::InvalidArgument,
            "cluster ID must match [A-Za-z0-9._-]{1,64}",
        ));
    }
    check_not_source_cluster(&streamed.header, &cluster_id)?;
    let manifest_for = |node: &str| {
        ClusterManifest {
            cluster_id: cluster_id.clone(),
            node_id: node.to_owned(),
            voters: voters.to_vec(),
            restored_from_sha256: hex(&streamed.sha256),
            restored_head_rev: streamed.header.head_rev,
            restored_compacted_rev: streamed.header.compacted_rev,
            restore_term: RESTORE_TERM,
            restore_index: RESTORE_INDEX,
            bootstrap_checkpoint_sha256: streamed.checkpoint_sha256,
        }
        .encode()
    };
    finish_staging(
        sfd.as_fd(),
        first_store.as_fd(),
        first_ck.as_fd(),
        &first_staging,
        held.parent(0)?,
        &parent_of(&first.data_dir),
        &manifest_for(&first.node)?,
    )?;
    // 3. Every other voter: a verified kernel copy of the same bytes + its manifest.
    for (k, t) in rest.iter().enumerate() {
        let i = k + 1;
        let (sfd, store_fd, ck) = new_staging(held, i, t, staged)?;
        let st = parent_of(&t.data_dir).join(
            staged
                .last()
                .map(|s| s.staging_name.as_str())
                .unwrap_or_default(),
        );
        let ckpt = ckpt_path_in(&st);
        copy_checkpoint(first_ck.as_fd(), ck.as_fd(), &ck_name, &first_ckpt, &ckpt)?;
        if verify_staged_checkpoint(
            reopen(ck.as_fd(), &ckpt)?,
            &ckpt,
            &streamed.meta,
            count,
            max,
        )? != (len, sha)
        {
            return Err(self_check("copied checkpoint length or SHA-256 differs"));
        }
        finish_staging(
            sfd.as_fd(),
            store_fd.as_fd(),
            ck.as_fd(),
            &st,
            held.parent(i)?,
            &parent_of(&t.data_dir),
            &manifest_for(&t.node)?,
        )?;
    }
    Ok((streamed, cluster_id))
}

fn swap_all(
    streamed: Streamed,
    cluster_id: String,
    voters: &[Voter],
    staged: &[Staged],
    opts: &RestoreOptions,
    held: &mut Held,
) -> Result<RestoreReport> {
    let mut restored = Vec::with_capacity(staged.len());
    for (i, s) in staged.iter().enumerate() {
        let voter = |replaced| RestoredVoter {
            node_id: s.target.node.clone(),
            data_dir: s.target.data_dir.clone(),
            replaced,
        };
        match swap(s, opts.force, held) {
            Ok(replaced) => restored.push(voter(replaced)),
            Err(fail) => {
                // Once a target is swapped it counts as restored and `s.staging` (which
                // may hold its previous contents, named in `e`) is kept; otherwise the
                // staged dir goes too.
                let (e, from) = match fail {
                    SwapFail::Untouched(e) => (e, i),
                    SwapFail::Restored(e) => {
                        restored.push(voter(None));
                        (e, i + 1)
                    }
                };
                cleanup(staged.get(from..).unwrap_or_default(), held);
                let done: Vec<String> = restored
                    .iter()
                    .map(|r| r.data_dir.display().to_string())
                    .collect();
                return Err(err(
                    e.kind(),
                    format!("{e} (already restored: [{}])", done.join(", ")),
                ));
            }
        }
    }
    // Every swap is done: the caller releases the locks only now, so no target's (old or
    // new) store can start before.
    Ok(RestoreReport {
        header: streamed.header,
        sha256: streamed.sha256,
        cluster_id,
        voters: voters.to_vec(),
        restored,
        checkpoint_bytes: streamed.checkpoint_bytes,
    })
}

/// Streams and fully verifies `snapshot` without writing anything: the SHA-256
/// and positive TTL record count, after the zero-TTL, size and source-cluster
/// refusals.
fn verify_for_restore(snapshot: &Path, opts: &RestoreOptions) -> Result<VerifiedArchive> {
    let f = fs::File::open(snapshot).map_err(|e| io_err("open snapshot", snapshot, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let header = r.header().clone();
    precheck_header(&header, opts)?;
    let mut saw_zero_ttl = false;
    let mut ttl_count = 0u64;
    let mut key_bytes = 0u64;
    while let Some(rec) = r.next_record()? {
        match rec.ttl_secs {
            Some(0) => saw_zero_ttl = true,
            Some(_) => ttl_count = ttl_count.saturating_add(1),
            None => {}
        }
        key_bytes = key_bytes.saturating_add(u64::try_from(rec.entry.key.len()).unwrap_or(0));
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    if saw_zero_ttl {
        return Err(ttl_unsupported());
    }
    let ttl_bytes = if ttl_count > 0 {
        8u64.saturating_add(ttl_count.saturating_mul(12))
    } else {
        0
    };
    if checkpoint_lower_bound(&header)
        .saturating_add(key_bytes)
        .saturating_add(ttl_bytes)
        > opts.max_checkpoint_bytes
    {
        return Err(too_large(
            "the restored checkpoint",
            opts.max_checkpoint_bytes,
        ));
    }
    Ok(VerifiedArchive { sha256, ttl_count })
}

/// Restores every voter into `<root>/<voter name>` — the whole cluster on one host
/// (drills, tests) or a shared staging area to copy from.
///
/// When `root` is missing, the archive is verified completely **first** (a corrupt,
/// unsupported or oversized archive leaves no directory behind), then every missing
/// component of `root` is created and `fsync`ed together with its parent. An existing
/// `root` (e.g. left by an interrupted attempt) is `fsync`ed with its parent too.
///
/// `root` is then **pinned once** as one directory fd (`O_NOFOLLOW`), `fsync`ed together
/// with its `..` (by descriptor) and used as the parent of **every** voter: identified,
/// locked (one parent `flock` for the whole restore), staged, swapped and `fsync`ed
/// relative to that single fd. Re-pointing an ancestor symlink alias between two voters
/// can therefore never split the restored voters across two physical roots (Astra 6.2
/// R4 P1-5).
pub fn restore_all_voters(
    snapshot: &Path,
    voters: &[Voter],
    root: &Path,
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    validate_voters(voters)?;
    check_explicit_cluster_id(opts)?;
    check_target(root)?;
    let expect = if root.is_dir() {
        // A crash after an earlier attempt's `mkdir` may have left the entry unsynced.
        create_dir_all_durable(root)?;
        None
    } else {
        let sha = verify_for_restore(snapshot, opts)?;
        create_dir_all_durable(root)?;
        Some(sha)
    };
    let root_fd = match open_dir_path(root, true) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return Err(err(
                ErrorKind::Refused,
                format!("`{}` is not a directory (or a symlink)", root.display()),
            ));
        }
        Err(e) => return Err(io_err("open data dir root", root, e.into())),
    };
    sync_fd(root_fd.as_fd(), root)?;
    sync_parent_fd(root_fd.as_fd(), root)?;
    let targets: Vec<RestoreTarget> = voters
        .iter()
        .map(|v| RestoreTarget {
            node: v.name.clone(),
            data_dir: root.join(&v.name),
        })
        .collect();
    restore_inner(
        snapshot,
        voters,
        &targets,
        opts,
        expect.as_ref(),
        Some(root_fd.as_fd()),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use std::cell::RefCell;
    use std::rc::Rc;

    use bytes::Bytes;
    use rk_store_api::{INITIAL_REVISION, Revision};

    use super::*;
    use crate::format::{SourceIdentity, SourceKind};
    use crate::fsx::DataDirLock;
    use crate::manifest::parse_initial_cluster;
    use crate::save::{CaptureMeta, write_archive};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-restore-{name}-{}", unique_suffix()));
        fs::create_dir_all(&d).unwrap();
        // Canonical: locations are reported from the pinned fd's kernel path.
        fs::canonicalize(&d).unwrap()
    }

    fn snap(dir: &Path) -> PathBuf {
        snap_with(dir, "s.rksnap", "v", 0)
    }

    /// Three keys valued `<prefix><i>`, head `base + 10`, compaction floor `floor`
    /// (`0` = never): two calls with different prefixes produce archives (and restore
    /// checkpoints) with **identical** `(term, index, head, floor)` headers and key sets
    /// but different values.
    fn snap_with(dir: &Path, file: &str, prefix: &str, floor: u64) -> PathBuf {
        let base = INITIAL_REVISION;
        let entries: Vec<KvEntry> = (0..3u64)
            .map(|i| KvEntry {
                key: Bytes::from(format!("/registry/things/ns/k{i}")),
                value: Bytes::from(format!("{prefix}{i}")),
                create_rev: Revision(base + 1 + i),
                mod_rev: Revision(base + 1 + i),
                version: 1,
            })
            .collect();
        let meta = CaptureMeta {
            head_rev: Revision(base + 10),
            compacted_rev: Revision(floor),
            term: 0,
            applied_index: 0,
            source: SourceKind::Other,
        };
        let mut buf = Vec::new();
        write_archive(&mut buf, &entries, &meta, &SourceIdentity::default(), 1).unwrap();
        let p = dir.join(file);
        fs::write(&p, buf).unwrap();
        p
    }

    fn target(node: &str, dir: &Path) -> RestoreTarget {
        RestoreTarget {
            node: node.into(),
            data_dir: dir.to_path_buf(),
        }
    }

    fn old_dir(dir: &Path) {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("keep"), b"old").unwrap();
    }

    fn force() -> RestoreOptions {
        RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Astra 6.2 R2 P2-5: every forced target stays locked (its own `flock` and its
    /// `rk-wal` `flock`) until the **last** swap finished, so no voter can start on its
    /// old data after another voter was already swapped; all locks are released after.
    #[test]
    fn every_forced_target_stays_locked_until_the_last_swap() {
        let dir = scratch("hold");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1,b=http://b:1,c=http://c:1").unwrap();
        let dirs: Vec<PathBuf> = ["a", "b", "c"].iter().map(|n| dir.join(n)).collect();
        for d in &dirs {
            old_dir(d);
        }
        let targets: Vec<RestoreTarget> = ["a", "b", "c"]
            .iter()
            .zip(&dirs)
            .map(|(n, d)| target(n, d))
            .collect();
        let seen = Rc::new(RefCell::new(0usize));
        let (seen2, pending) = (Rc::clone(&seen), dirs);
        fault::set_hook(move |point| {
            if point != "swap:sync-after-backup" {
                return;
            }
            let mut k = seen2.borrow_mut();
            *k += 1;
            // After swap k, the targets not yet swapped are still locked: their old data
            // dir (and its rk-wal) can be neither opened by a store nor by
            // `open_restored_single_voter`.
            for d in pending.iter().skip(*k) {
                assert_eq!(
                    DataDirLock::acquire(d).unwrap_err().kind(),
                    ErrorKind::Refused,
                    "{} unlocked after swap {k}",
                    d.display()
                );
                let wal = crate::fsx::open_dir_path(&d.join(WAL_SUBDIR), true).unwrap();
                assert_eq!(
                    rustix::fs::flock(&wal, rustix::fs::FlockOperation::NonBlockingLockExclusive),
                    Err(rustix::io::Errno::WOULDBLOCK)
                );
            }
        });
        let rep = restore(&s, &voters, &targets, &force());
        fault::clear_hook();
        let rep = rep.unwrap();
        assert_eq!(*seen.borrow(), 3);
        for r in &rep.restored {
            let backup = r.replaced.clone().unwrap();
            // The rk-wal the lock created is gone again: the backup is what was there.
            assert_eq!(names(&backup), ["keep"]);
            drop(DataDirLock::acquire(&backup).unwrap());
            drop(DataDirLock::acquire(&r.data_dir).unwrap());
        }
    }

    /// Astra 6.2 R2 P2-6: a failed `fsync` after a target's rename into place reports
    /// that target as already restored (nothing is left at the staging path).
    #[test]
    fn fsync_failure_after_rename_reports_the_target_as_restored() {
        let dir = scratch("diag-rename");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1").unwrap();
        let t = dir.join("t");
        fault::arm("swap:sync-after-rename");
        let e = restore(&s, &voters, &[target("a", &t)], &RestoreOptions::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io, "{e}");
        let msg = e.to_string();
        assert!(msg.contains("was restored"), "{msg}");
        assert!(
            msg.contains(&format!("already restored: [{}]", t.display())),
            "{msg}"
        );
        assert!(t.join(MANIFEST_FILE).is_file());
        assert!(names(&dir).iter().all(|n| !n.contains(".rk-restore-")));
    }

    /// Astra 6.2 R2 P2-6: once the backup rename succeeded, a failed parent `fsync`
    /// names the backup (never the now-absent staging path) and the target as restored.
    #[test]
    fn fsync_failure_after_backup_rename_names_the_backup() {
        let dir = scratch("diag-backup");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1").unwrap();
        let t = dir.join("t");
        old_dir(&t);
        fault::arm("swap:sync-after-backup");
        let e = restore(&s, &voters, &[target("a", &t)], &force()).unwrap_err();
        let msg = e.to_string();
        let backup = names(&dir)
            .into_iter()
            .find(|n| n.starts_with("t.pre-restore-"))
            .unwrap();
        assert!(msg.contains(&backup), "{msg}");
        assert!(msg.contains("moved to"), "{msg}");
        assert!(!msg.contains(".rk-restore-"), "{msg}");
        assert!(
            msg.contains(&format!("already restored: [{}]", t.display())),
            "{msg}"
        );
        assert_eq!(names(&dir.join(&backup)), ["keep"]);
        assert!(t.join(MANIFEST_FILE).is_file());
    }

    /// Astra 6.2 R2 P2-6: between the exchange and the backup rename, the previous
    /// contents are named at the staging path (kept, never cleaned up).
    #[test]
    fn fsync_failure_after_exchange_names_the_staging_path() {
        let dir = scratch("diag-exchange");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1").unwrap();
        let t = dir.join("t");
        old_dir(&t);
        fault::arm("swap:sync-after-exchange");
        let e = restore(&s, &voters, &[target("a", &t)], &force()).unwrap_err();
        let msg = e.to_string();
        let staging = names(&dir)
            .into_iter()
            .find(|n| n.contains(".rk-restore-"))
            .unwrap();
        assert!(msg.contains(&staging), "{msg}");
        assert!(msg.contains("still at"), "{msg}");
        assert!(
            msg.contains(&format!("already restored: [{}]", t.display())),
            "{msg}"
        );
        assert_eq!(names(&dir.join(&staging)), ["keep"]);
    }

    /// Astra 6.2 R2 P2-7 / R3 P2-7: an already existing `--data-dir-root` `base/a/b`
    /// (left by an interrupted attempt) gets **every** component `fsync`ed — `base`,
    /// `base/a`, `base/a/b` — and the directory holding `base`.
    #[test]
    fn existing_data_dir_root_is_synced_with_every_ancestor() {
        let dir = scratch("root-sync");
        let s = snap(&dir);
        let root = dir.join("base").join("a").join("b");
        fs::create_dir_all(&root).unwrap();
        let voters = parse_initial_cluster("a=http://a:1,b=http://b:1").unwrap();
        drop(fault::take_synced());
        restore_all_voters(&s, &voters, &root, &RestoreOptions::default()).unwrap();
        let synced = fault::take_synced();
        for d in [
            root,
            dir.join("base").join("a"),
            dir.join("base"),
            dir.clone(),
        ] {
            assert!(
                synced.contains(&d),
                "{} not synced: {synced:?}",
                d.display()
            );
        }
    }

    fn wal() -> rk_wal::LinuxStoreConfig {
        rk_wal::LinuxStoreConfig {
            geometry: rk_wal::Geometry {
                segment_len: 256 * 1024,
                slots: 4,
            },
            sync: rk_wal::SyncChoice::Fixed(rk_wal::SyncMode::BufferedFdatasync),
            allow_volatile: true,
            ..rk_wal::LinuxStoreConfig::new("unused")
        }
    }

    fn wal_entries(d: &Path) -> usize {
        fs::read_dir(d.join(WAL_SUBDIR)).map_or(0, Iterator::count)
    }

    /// Astra 6.2 R3 P1-3: a forced restore exchanged the data dir **after** startup pinned
    /// it but **before** startup took its locks (and released its own). Startup takes the
    /// parent + data-dir locks, re-verifies `stat(path) == fstat(fd)` under them and
    /// refuses — before `RaftStore::open(path)` could write a single-voter WAL + `Noop`
    /// into the replacement 3-voter HA directory (which keeps zero WAL segments).
    #[test]
    fn restored_open_rejects_a_dir_swapped_before_its_locks_without_touching_it() {
        let dir = scratch("swap-before-lock");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let three = parse_initial_cluster("n1=http://a:1,n2=http://b:1,n3=http://c:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        restore_all_voters(&s, &three, &dir.join("ha"), &RestoreOptions::default()).unwrap();
        let ha = dir.join("ha").join("n1");
        let (d2, ha2) = (d.clone(), ha.clone());
        let fired = Rc::new(RefCell::new(false));
        let fired2 = Rc::clone(&fired);
        fault::set_hook(move |point| {
            if point == "lock:pinned" && !*fired2.borrow() {
                *fired2.borrow_mut() = true;
                crate::fsx::exchange(&d2, &ha2).unwrap();
            }
        });
        let res =
            crate::open_restored_single_voter(&d, wal(), rk_raft_store::RaftConfig::default());
        fault::clear_hook();
        assert!(*fired.borrow());
        let e = res.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        // `d` is now the 3-voter replacement: not a single WAL segment was created in it,
        // nor in the swapped-out single-voter directory.
        assert_eq!(ClusterManifest::load(&d).unwrap().voters.len(), 3);
        assert_eq!(wal_entries(&d), 0, "replacement HA dir touched");
        assert_eq!(wal_entries(&ha), 0);
        // Every lock was released: the swapped-out single-voter dir opens fine.
        let (_, st, _) =
            crate::open_restored_single_voter(&ha, wal(), rk_raft_store::RaftConfig::default())
                .unwrap();
        st.shutdown();
    }

    /// Astra 6.2 R3 P1-2: the checkpoint passed the pre-open check, but the store could
    /// not read it during its own open (simulated: it is gone exactly then) and started
    /// empty. The opener sees the store did not load the verified checkpoint and stands
    /// below the restored head: it shuts the store down and refuses — never returns an
    /// empty store for a non-empty restored snapshot.
    #[test]
    fn restored_open_rejects_a_store_that_skipped_the_verified_checkpoint() {
        let dir = scratch("skipped-ckpt");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        let ck = ckpt_path_in(&d);
        let away = dir.join("away.chk");
        let before = fs::read(&ck).unwrap();
        let (ck2, away2) = (ck.clone(), away.clone());
        fault::set_hook(move |point| {
            if point == "open:before-store" {
                fs::rename(&ck2, &away2).unwrap();
            }
        });
        let res =
            crate::open_restored_single_voter(&d, wal(), rk_raft_store::RaftConfig::default());
        fault::clear_hook();
        let e = res.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Store, "{e}");
        assert!(e.detail().contains("strict checkpoint recovery"), "{e}");
        // Astra 6.2 R4 P1-1: the strict open refused before the WAL was opened at all.
        assert_eq!(wal_entries(&d), 0, "no WAL segment, no term-start Noop");
        fs::rename(&away, &ck).unwrap();
        assert_eq!(fs::read(&ck).unwrap(), before, "checkpoint untouched");
        // The store was shut down: its `rk-wal` lock is free again.
        let w = crate::fsx::open_dir_path(&d.join(WAL_SUBDIR), true).unwrap();
        rustix::fs::flock(&w, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    }

    /// Astra 6.2 R3 P1-4: two restores of initially **absent** voters `a`, `b` in
    /// opposite orders. The first holds the parent directory's lock from preflight across
    /// every swap, so the second (`[b, a]`) is refused up front — never a mixed voter set
    /// from two different restores. A manifest-aware open and a cold save of anything in
    /// that directory are refused meanwhile too.
    #[test]
    fn concurrent_restores_into_one_parent_are_serialized_even_for_absent_targets() {
        let dir = scratch("parent-lock");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1,b=http://b:1").unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        let other = dir.join("other");
        let one = parse_initial_cluster("o=http://o:1").unwrap();
        restore(&s, &one, &[target("o", &other)], &RestoreOptions::default()).unwrap();
        let second: Rc<RefCell<Vec<Result<RestoreReport>>>> = Rc::new(RefCell::new(Vec::new()));
        let opened: Rc<RefCell<Vec<ErrorKind>>> = Rc::new(RefCell::new(Vec::new()));
        let (s2, v2, a2, b2, o2) = (s.clone(), voters.clone(), a.clone(), b.clone(), other);
        let (sec, op) = (Rc::clone(&second), Rc::clone(&opened));
        fault::set_hook(move |point| {
            if point != "swap:start" || !sec.borrow().is_empty() {
                return;
            }
            sec.borrow_mut().push(restore(
                &s2,
                &v2,
                &[target("b", &b2), target("a", &a2)],
                &force(),
            ));
            let e =
                crate::open_restored_single_voter(&o2, wal(), rk_raft_store::RaftConfig::default())
                    .err()
                    .unwrap();
            op.borrow_mut().push(e.kind());
            let e = crate::fsx::DataDirLock::acquire(&o2).unwrap_err();
            op.borrow_mut().push(e.kind());
        });
        let first = restore(&s, &voters, &[target("a", &a), target("b", &b)], &force());
        fault::clear_hook();
        let first = first.unwrap();
        let second = second.borrow_mut().pop().unwrap();
        let e = second.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(*opened.borrow(), [ErrorKind::Refused, ErrorKind::Refused]);
        // One voter set, from one restore.
        for d in [&a, &b] {
            let m = ClusterManifest::load(d).unwrap();
            assert_eq!(m.cluster_id, first.cluster_id);
            assert_eq!(m.voters, voters);
        }
        assert!(names(&dir).iter().all(|n| !n.contains(".rk-restore-")));
        // Released afterwards: the next restore into that directory proceeds.
        restore(&s, &voters, &[target("b", &b), target("a", &a)], &force()).unwrap();
    }

    /// Astra 6.2 R3 P1-5: a second restore target reached through a bind mount of a
    /// strict descendant of target 1 shares that descendant's `(dev, ino)` while its `..`
    /// chain never passes through target 1 (simulated identities: exactly what `fstat` +
    /// `..` report for such a bind mount). The subtree scan refuses the overlap.
    #[test]
    fn overlap_check_catches_a_bind_mount_of_a_target_subdirectory() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("overlap");
        let t1 = dir.join("t1");
        let sub = t1.join("rk-checkpoints").join("x");
        fs::create_dir_all(&sub).unwrap();
        fs::write(t1.join("keep"), b"x").unwrap();
        let x = identify(&target("a", &t1), true, None).unwrap();
        let id = |p: &Path| {
            let m = fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let (sub_id, root_id) = (id(&sub), id(Path::new("/")));
        let alias = |existing: Option<FileId>, chain: Vec<FileId>| TargetIdent {
            parent: None,
            parent_path: PathBuf::from("/mnt/bind"),
            name: "t2".into(),
            slot: (chain.first().copied().unwrap(), "t2".into()),
            existing,
            subtree: None,
            chain,
        };
        // `/mnt/bind/t2` with `/mnt/bind` a bind mount of `t1/rk-checkpoints/x`.
        let below = alias(None, vec![sub_id, root_id]);
        assert!(
            !below.chain.contains(&x.existing.unwrap()),
            "`..` chain alone misses it"
        );
        assert!(inside(&x, &below));
        // The target `/mnt/bind` itself is that bind mount.
        let itself = alias(Some(sub_id), vec![root_id]);
        assert!(inside(&x, &itself));
        // A real sibling never overlaps.
        let y = identify(&target("b", &dir.join("t2")), true, None).unwrap();
        assert!(!inside(&x, &y) && !inside(&y, &x));
    }

    /// Astra 6.2 R3 P2-6: the target's parent is a symlink re-pointed mid-restore (after
    /// preflight pinned it). Every rename, exchange and `fsync` runs on the pinned parent
    /// fd: the publication lands in the original parent and the new one is untouched.
    #[test]
    fn rotating_a_symlinked_parent_mid_restore_redirects_nothing() {
        for forced in [false, true] {
            let dir = scratch("rotate");
            let s = snap(&dir);
            let voters = parse_initial_cluster("a=http://a:1").unwrap();
            let (p1, p2) = (dir.join("p1"), dir.join("p2"));
            fs::create_dir(&p1).unwrap();
            fs::create_dir(&p2).unwrap();
            if forced {
                old_dir(&p1.join("t"));
                old_dir(&p2.join("t"));
            }
            let link = dir.join("link");
            std::os::unix::fs::symlink(&p1, &link).unwrap();
            let (l2, p2b) = (link.clone(), p2.clone());
            fault::set_hook(move |point| {
                if point == "swap:start" {
                    fs::remove_file(&l2).unwrap();
                    std::os::unix::fs::symlink(&p2b, &l2).unwrap();
                }
            });
            let opts = if forced {
                force()
            } else {
                RestoreOptions::default()
            };
            let rep = restore(&s, &voters, &[target("a", &link.join("t"))], &opts);
            fault::clear_hook();
            let rep = rep.unwrap();
            assert!(p1.join("t").join(MANIFEST_FILE).is_file());
            if forced {
                assert_eq!(names(&p2), ["t"]);
                assert_eq!(names(&p2.join("t")), ["keep"], "p2/t untouched");
                let backup = names(&p1)
                    .into_iter()
                    .find(|n| n.starts_with("t.pre-restore-"))
                    .unwrap();
                // Astra 6.2 R4 P2-8: reported at the pinned parent, never as
                // `link/t.pre-restore-*` (which now resolves into `p2`).
                assert_eq!(
                    rep.restored[0].replaced.as_deref(),
                    Some(p1.join(&backup).as_path())
                );
                assert_eq!(names(&p1.join(backup)), ["keep"]);
            } else {
                assert!(names(&p2).is_empty(), "nothing published into p2");
            }
            for p in [&p1, &p2] {
                assert!(names(p).iter().all(|n| !n.contains(".rk-restore-")));
            }
        }
    }

    /// Astra 6.2 R3 P2-8: the temporary `rk-wal` a forced restore created inside a
    /// target that had none is removed explicitly and error-checked — a failed removal is
    /// reported with the exact backup path (never silently left in a backup reported as
    /// the previous contents) — and the backup is `fsync`ed after a successful removal.
    #[test]
    fn temporary_wal_removal_from_the_backup_is_error_checked_and_synced() {
        let dir = scratch("wal-release");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1").unwrap();
        let t = dir.join("t");
        old_dir(&t);
        fault::arm("tlock:remove-wal");
        let e = restore(&s, &voters, &[target("a", &t)], &force()).unwrap_err();
        let msg = e.to_string();
        let backup = names(&dir)
            .into_iter()
            .find(|n| n.starts_with("t.pre-restore-"))
            .unwrap();
        let backup = dir.join(backup);
        assert!(msg.contains("every target was restored"), "{msg}");
        assert!(
            msg.contains(&backup.join(WAL_SUBDIR).display().to_string()),
            "{msg}"
        );
        assert_eq!(names(&backup), ["keep", STORE_SUBDIR]);
        assert_eq!(names(&backup.join(STORE_SUBDIR)), [WAL_DIR_NAME]);
        assert!(t.join(MANIFEST_FILE).is_file());
        // Success: removed, and the backup directory itself is synced afterwards.
        let t2 = dir.join("t2");
        old_dir(&t2);
        drop(fault::take_synced());
        let rep = restore(&s, &voters, &[target("a", &t2)], &force()).unwrap();
        let backup = rep.restored[0].replaced.clone().unwrap();
        assert_eq!(names(&backup), ["keep"]);
        assert!(fault::take_synced().contains(&backup));
    }

    /// Astra 6.2 R2 P1-3: every restored dir already holds an empty, private `store/wal/`.
    #[test]
    fn restored_dirs_ship_an_empty_private_wal_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("wal-dir");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1,b=http://b:1").unwrap();
        let rep =
            restore_all_voters(&s, &voters, &dir.join("r"), &RestoreOptions::default()).unwrap();
        for r in &rep.restored {
            let wal = r.data_dir.join(WAL_SUBDIR);
            assert_eq!(fs::read_dir(&wal).unwrap().count(), 0);
            assert_eq!(
                fs::metadata(&wal).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    fn block_on<F: core::future::Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        loop {
            if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn open1(d: &Path) -> Result<(rk_raft_store::RaftStore, rk_raft_store::OpenReport)> {
        crate::open_restored_single_voter(d, wal(), rk_raft_store::RaftConfig::default())
            .map(|(_, st, rep)| (st, rep))
    }

    fn value_of(st: &rk_raft_store::RaftStore, key: &str) -> Vec<u8> {
        st.mvcc()
            .snapshot()
            .get(key.as_bytes())
            .map(|e| e.value.to_vec())
            .unwrap()
    }

    /// Astra 6.2 R4 P1-1: the pre-open check passed, then the store's own read of the
    /// checkpoint fails with a real `EIO` (injected at the store's read) or `EACCES`
    /// (`chmod 000` after the pre-open check — the file stays in place). The strict open
    /// fails **before** the checkpoint is pruned and before any WAL record (no segment
    /// is even allocated); once the error clears, the voter opens from the untouched
    /// checkpoint with zero replayed entries — no `Noop` was committed meanwhile.
    #[test]
    fn transient_checkpoint_read_failure_fails_before_pruning_or_writing_the_wal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("eio");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        let ck = ckpt_path_in(&d);
        let before = fs::read(&ck).unwrap();
        // 1. Injected `EIO` exactly at the store's read (after the pre-open check).
        fault::arm("guard:read");
        let e = open1(&d).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Store, "{e}");
        assert!(e.detail().contains("strict checkpoint recovery"), "{e}");
        assert_eq!(
            fs::read(&ck).unwrap(),
            before,
            "checkpoint present and untouched"
        );
        assert_eq!(wal_entries(&d), 0, "no WAL segment, no Noop");
        // 2. `chmod 000` after the pre-open check (meaningless as root: skipped there).
        if !rustix::process::geteuid().is_root() {
            let ck2 = ck.clone();
            fault::set_hook(move |point| {
                if point == "open:before-store" {
                    fs::set_permissions(&ck2, fs::Permissions::from_mode(0o000)).unwrap();
                }
            });
            let res = open1(&d);
            fault::clear_hook();
            fs::set_permissions(&ck, fs::Permissions::from_mode(0o644)).unwrap();
            let e = res.err().unwrap();
            assert_eq!(e.kind(), ErrorKind::Store, "{e}");
            assert_eq!(
                fs::read(&ck).unwrap(),
                before,
                "checkpoint present and untouched"
            );
            assert_eq!(wal_entries(&d), 0, "no WAL segment, no Noop");
        }
        // The transient error is gone: the untouched checkpoint loads, nothing replays.
        let (st, rep) = open1(&d).unwrap();
        assert_eq!(rep.checkpoint_index, Some(RESTORE_INDEX));
        assert_eq!(rep.replayed_entries, 0, "a refused open committed nothing");
        assert_eq!(rep.term, RESTORE_TERM + 1);
        assert_eq!(value_of(&st, "/registry/things/ns/k1"), b"v1");
        st.shutdown();
    }

    /// Astra 6.2 R4 P1-4: two archives whose restore checkpoints share `(term, index,
    /// head, compaction floor)` and keys but differ in values. Swapping one voter's
    /// bootstrap checkpoint for the other's is refused by the pre-open SHA-256 check;
    /// swapping it **after** the pre-open check is refused by the store-side guard (the
    /// strict open fails before writing the WAL). The manifest binds the contents.
    #[test]
    fn a_swapped_bootstrap_checkpoint_with_an_identical_header_is_refused() {
        let dir = scratch("swap-ckpt");
        let (sa, sb) = (
            snap_with(&dir, "a.rksnap", "from-a-", 0),
            snap_with(&dir, "b.rksnap", "from-b-", 0),
        );
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let (da, db) = (dir.join("da"), dir.join("db"));
        restore(&sa, &one, &[target("a", &da)], &RestoreOptions::default()).unwrap();
        restore(&sb, &one, &[target("a", &db)], &RestoreOptions::default()).unwrap();
        let (ma, mb) = (
            ClusterManifest::load(&da).unwrap(),
            ClusterManifest::load(&db).unwrap(),
        );
        assert_eq!(manifest_meta(&ma), manifest_meta(&mb), "identical headers");
        assert_ne!(
            ma.bootstrap_checkpoint_sha256,
            mb.bootstrap_checkpoint_sha256
        );
        let (cka, ckb) = (ckpt_path_in(&da), ckpt_path_in(&db));
        let original = fs::read(&cka).unwrap();
        // Before the open: the pre-open check refuses (by digest).
        fs::copy(&ckb, &cka).unwrap();
        let e = open1(&da).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert!(e.detail().contains("bootstrap_checkpoint_sha256"), "{e}");
        assert_eq!(wal_entries(&da), 0);
        // After the pre-open check: the store-side guard refuses the very bytes it reads.
        fs::write(&cka, &original).unwrap();
        let (from, to) = (ckb, cka.clone());
        fault::set_hook(move |point| {
            if point == "open:before-store" {
                fs::copy(&from, &to).unwrap();
            }
        });
        let res = open1(&da);
        fault::clear_hook();
        let e = res.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Store, "{e}");
        assert_eq!(wal_entries(&da), 0, "no WAL segment, no Noop");
        // The genuine checkpoint opens with voter A's values.
        fs::write(&cka, &original).unwrap();
        let (st, _) = open1(&da).unwrap();
        assert_eq!(value_of(&st, "/registry/things/ns/k0"), b"from-a-0");
        st.shutdown();
    }

    /// Astra 6.2 R4 P1-4: a later checkpoint whose compaction floor is **below** the
    /// manifest's restored floor never continues the restored cluster (pre-open check and
    /// the shared predicate alike), even with a valid CRC and a head above the restored
    /// head; one at the floor does.
    #[test]
    fn a_later_checkpoint_below_the_restored_compaction_floor_is_refused() {
        use rk_raft_store::checkpoint::{decode_checkpoint, encode_checkpoint};
        let dir = scratch("floor");
        let floor = INITIAL_REVISION + 2;
        let s = snap_with(&dir, "f.rksnap", "v", floor);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        let m = ClusterManifest::load(&d).unwrap();
        assert_eq!(m.restored_compacted_rev, Revision(floor));
        let boot = decode_checkpoint(&fs::read(ckpt_path_in(&d)).unwrap()).unwrap();
        let later = |compacted: u64| CheckpointMeta {
            term: RESTORE_TERM + 1,
            applied_index: 5,
            current_rev: Revision(m.restored_head_rev.get() + 3),
            compacted_rev: Revision(compacted),
        };
        assert!(continues_manifest(5, &later(floor), None, &m).is_ok());
        let why = continues_manifest(5, &later(floor - 1), None, &m).unwrap_err();
        assert!(why.contains("compaction floor"), "{why}");
        let mut raw = Vec::new();
        encode_checkpoint(&later(floor - 1), &mut boot.entries.iter(), &mut raw).unwrap();
        fs::write(
            d.join(CHECKPOINT_SUBDIR)
                .join(checkpoint_file_name(5, false)),
            raw,
        )
        .unwrap();
        let e = open1(&d).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert!(e.detail().contains("does not continue"), "{e}");
        assert_eq!(wal_entries(&d), 0);
        // Older than the restore checkpoint, or the restore index with a foreign digest:
        // refused by the same predicate.
        assert!(continues_manifest(0, &later(floor), None, &m).is_err());
        assert!(continues_manifest(RESTORE_INDEX, &manifest_meta(&m), Some(&[0; 32]), &m).is_err());
        assert!(continues_manifest(RESTORE_INDEX, &manifest_meta(&m), None, &m).is_err());
    }

    /// Astra 6.2 R6 P1: a valid **empty** checkpoint with the manifest's exact restore
    /// header is swapped in at the restore index of a nonempty restored dir. It passes the
    /// decoder and the file-name check, but the read-only checkpoint save binds it to the
    /// manifest it read for the identity (`bootstrap_checkpoint_sha256`): refused, and no
    /// archive (nor temp file) is written — never an empty archive under this cluster.
    #[test]
    fn a_checkpoint_only_save_refuses_a_swapped_empty_bootstrap_checkpoint() {
        use rk_raft_store::checkpoint::encode_checkpoint;

        use crate::save::{SaveOptions, save_checkpoint_only};
        let dir = scratch("ckpt-only-swap");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let (d, out_dir) = (dir.join("d"), dir.join("out"));
        fs::create_dir(&out_dir).unwrap();
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        let m = ClusterManifest::load(&d).unwrap();
        // Control: the genuine restore checkpoint exports its three keys.
        let good = out_dir.join("good.rksnap");
        save_checkpoint_only(&d, &good, 1 << 20, &SaveOptions::default()).unwrap();
        assert_eq!(load_verified(&good).unwrap().entries.len(), 3);
        fs::remove_file(&good).unwrap();
        // Swap in a valid empty checkpoint with the identical restore header.
        let mut raw = Vec::new();
        encode_checkpoint(
            &manifest_meta(&m),
            &mut core::iter::empty::<&KvEntry>(),
            &mut raw,
        )
        .unwrap();
        rk_raft_store::checkpoint::decode_checkpoint(&raw).unwrap();
        fs::write(ckpt_path_in(&d), &raw).unwrap();
        let out = out_dir.join("out.rksnap");
        let e = save_checkpoint_only(&d, &out, 1 << 20, &SaveOptions::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert!(e.detail().contains("bootstrap_checkpoint_sha256"), "{e}");
        assert!(
            names(&out_dir).is_empty(),
            "no archive or temp file written"
        );
        drop(fs::remove_dir_all(&dir));
    }

    /// Astra 6.2 R4 P1-2: voter A is opened through a symlink alias that is re-pointed
    /// at voter B **after** the open returned. The running store's WAL and its
    /// checkpoint thread are pinned to A's descriptors: a write and a checkpoint land in
    /// A's physical directory, never in B's.
    #[test]
    fn a_rotated_alias_never_redirects_a_running_restored_store() {
        let dir = scratch("alias-run");
        let (sa, sb) = (
            snap_with(&dir, "a.rksnap", "from-a-", 0),
            snap_with(&dir, "b.rksnap", "from-b-", 0),
        );
        let one = parse_initial_cluster("v=http://v:1").unwrap();
        let (pa, pb) = (dir.join("pa"), dir.join("pb"));
        fs::create_dir(&pa).unwrap();
        fs::create_dir(&pb).unwrap();
        restore(
            &sa,
            &one,
            &[target("v", &pa.join("v"))],
            &RestoreOptions::default(),
        )
        .unwrap();
        restore(
            &sb,
            &one,
            &[target("v", &pb.join("v"))],
            &RestoreOptions::default(),
        )
        .unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&pa, &link).unwrap();
        let (st, _) = open1(&link.join("v")).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&pb, &link).unwrap();
        st.txn_blocking(rk_store_api::TxnRequest::put(
            "/registry/things/ns/new".to_owned(),
            b"written-to-a".to_vec(),
        ))
        .unwrap();
        let idx = block_on(st.checkpoint()).unwrap();
        assert!(idx > RESTORE_INDEX);
        st.shutdown();
        let ck_names = |p: &Path| names(&p.join("v").join(CHECKPOINT_SUBDIR));
        assert!(ck_names(&pa).contains(&checkpoint_file_name(idx, false)));
        assert_eq!(
            ck_names(&pb),
            [checkpoint_file_name(RESTORE_INDEX, false)],
            "B's checkpoints untouched"
        );
        assert_eq!(wal_entries(&pb.join("v")), 0, "B's WAL untouched");
        assert!(wal_entries(&pa.join("v")) > 0);
        // B still opens as B; A reopens with the write.
        let (b, _) = open1(&pb.join("v")).unwrap();
        assert_eq!(value_of(&b, "/registry/things/ns/k0"), b"from-b-0");
        assert!(
            b.mvcc()
                .snapshot()
                .get(b"/registry/things/ns/new")
                .is_none()
        );
        b.shutdown();
        let (a, _) = open1(&pa.join("v")).unwrap();
        assert_eq!(value_of(&a, "/registry/things/ns/new"), b"written-to-a");
        a.shutdown();
    }

    /// Astra 6.2 R4 P1-2: a cold save through a symlink alias that is re-pointed at
    /// voter B right before the store opens still captures A — the WAL and checkpoint
    /// directories are opened relative to the locked data-dir fd, never by path.
    #[test]
    fn a_rotated_alias_never_redirects_a_cold_save() {
        use crate::save::{DataDirOptions, SaveOptions, save_data_dir};
        let dir = scratch("alias-save");
        let (sa, sb) = (
            snap_with(&dir, "a.rksnap", "from-a-", 0),
            snap_with(&dir, "b.rksnap", "from-b-", 0),
        );
        let one = parse_initial_cluster("v=http://v:1").unwrap();
        let (pa, pb) = (dir.join("pa"), dir.join("pb"));
        fs::create_dir(&pa).unwrap();
        fs::create_dir(&pb).unwrap();
        for (s, p) in [(&sa, &pa), (&sb, &pb)] {
            restore(
                s,
                &one,
                &[target("v", &p.join("v"))],
                &RestoreOptions::default(),
            )
            .unwrap();
            open1(&p.join("v")).unwrap().0.shutdown();
        }
        let link = dir.join("link");
        std::os::unix::fs::symlink(&pa, &link).unwrap();
        let (l2, pb2) = (link.clone(), pb);
        fault::set_hook(move |point| {
            if point == "save:before-store" {
                fs::remove_file(&l2).unwrap();
                std::os::unix::fs::symlink(&pb2, &l2).unwrap();
            }
        });
        let dopts = DataDirOptions {
            sync: rk_wal::SyncChoice::Fixed(rk_wal::SyncMode::BufferedFdatasync),
            allow_volatile: true,
            ..DataDirOptions::default()
        };
        let out = dir.join("out.rksnap");
        let res = save_data_dir(&link.join("v"), &out, &dopts, &SaveOptions::default());
        fault::clear_hook();
        res.unwrap();
        let loaded = load_verified(&out).unwrap();
        assert_eq!(&loaded.entries[0].value[..], b"from-a-0");
    }

    /// Every `store/wal/` file of `d` with its bytes (sorted by name).
    fn wal_bytes(d: &Path) -> Vec<(String, Vec<u8>)> {
        let w = d.join(WAL_SUBDIR);
        names(&w)
            .into_iter()
            .map(|n| (n.clone(), fs::read(w.join(&n)).unwrap()))
            .collect()
    }

    fn cold_save_opts() -> crate::save::DataDirOptions {
        crate::save::DataDirOptions {
            sync: rk_wal::SyncChoice::Fixed(rk_wal::SyncMode::BufferedFdatasync),
            allow_volatile: true,
            ..crate::save::DataDirOptions::default()
        }
    }

    /// Astra 6.2 R5 P1-1: two valid checkpoints (the restore checkpoint `idx1` and a
    /// later `idx2`); the pre-open check verifies `idx2`, which then vanishes. The store
    /// would load `idx1` (it verifies too) — `required_checkpoint_index` refuses before
    /// the WAL is opened: no term-start `Noop`, `idx1` untouched, nothing pruned.
    #[test]
    fn a_vanished_preflighted_checkpoint_never_falls_back_to_an_older_one() {
        let dir = scratch("required-idx");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        let (st, _) = open1(&d).unwrap();
        st.txn_blocking(rk_store_api::TxnRequest::put(
            "/registry/things/ns/new".to_owned(),
            b"later".to_vec(),
        ))
        .unwrap();
        let idx2 = block_on(st.checkpoint()).unwrap();
        st.shutdown();
        let ck_dir = d.join(CHECKPOINT_SUBDIR);
        let (n1, n2) = (
            checkpoint_file_name(RESTORE_INDEX, false),
            checkpoint_file_name(idx2, false),
        );
        assert!(idx2 > RESTORE_INDEX);
        assert_eq!(names(&ck_dir), [n1.clone(), n2.clone()], "two valid");
        let idx1_bytes = fs::read(ck_dir.join(&n1)).unwrap();
        let wal_before = wal_bytes(&d);
        let (gone, away) = (ck_dir.join(&n2), dir.join("away.chk"));
        let (g2, a2) = (gone.clone(), away.clone());
        fault::set_hook(move |point| {
            if point == "open:before-store" {
                fs::rename(&g2, &a2).unwrap();
            }
        });
        let res = open1(&d);
        fault::clear_hook();
        let e = res.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::Store, "{e}");
        assert!(e.detail().contains("strict checkpoint recovery"), "{e}");
        assert_eq!(
            wal_bytes(&d),
            wal_before,
            "no WAL write, no term-start Noop"
        );
        assert_eq!(
            names(&ck_dir),
            core::slice::from_ref(&n1),
            "idx1 not pruned"
        );
        assert_eq!(
            fs::read(ck_dir.join(&n1)).unwrap(),
            idx1_bytes,
            "idx1 intact"
        );
        fs::rename(&away, &gone).unwrap();
        let (st, rep) = open1(&d).unwrap();
        assert_eq!(rep.checkpoint_index, Some(idx2));
        assert_eq!(value_of(&st, "/registry/things/ns/new"), b"later");
        st.shutdown();
    }

    /// Astra 6.2 R5 P1-2: a cold save of a **3-voter** restored voter whose WAL ring is
    /// allocated but empty is refused inside the shared `open_restored_pinned` before any
    /// writable storage opens: no archive, and its WAL bytes are exactly as they were
    /// (no standalone single-voter `Noop` forked into the HA log).
    #[test]
    fn a_cold_save_never_writes_a_standalone_noop_into_a_multi_voter_dir() {
        use rk_wal::BlockStore as _;
        let dir = scratch("multi-voter-save");
        let s = snap(&dir);
        let three = parse_initial_cluster("n1=http://a:1,n2=http://b:1,n3=http://c:1").unwrap();
        restore_all_voters(&s, &three, &dir.join("ha"), &RestoreOptions::default()).unwrap();
        let v = dir.join("ha").join("n1");
        {
            let mut w = rk_wal::LinuxDirectStore::open(rk_wal::LinuxStoreConfig {
                dir: v.join(WAL_SUBDIR),
                ..wal()
            })
            .unwrap();
            w.prepare_for_writes().unwrap();
        }
        let before = wal_bytes(&v);
        assert!(!before.is_empty(), "WAL ring allocated");
        let ck = fs::read(ckpt_path_in(&v)).unwrap();
        let out = dir.join("out.rksnap");
        let opts = crate::save::SaveOptions::default();
        let e = crate::save::save_data_dir(&v, &out, &cold_save_opts(), &opts).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert!(e.detail().contains("3-voter"), "{e}");
        assert!(!out.exists(), "no archive");
        assert_eq!(wal_bytes(&v), before, "zero WAL writes, no standalone Noop");
        assert_eq!(fs::read(ckpt_path_in(&v)).unwrap(), ck);
    }

    /// Astra 6.2 R5 P1-3: `save_data_dir` reads the manifest **once**; it vanishing right
    /// after that read never downgrades the save to a lenient open carrying the restored
    /// identity — the strict path (chosen from the same read) re-checks it and refuses,
    /// writing no archive.
    #[test]
    fn a_cold_save_derives_identity_and_recovery_from_one_manifest_read() {
        let dir = scratch("one-manifest-read");
        let s = snap(&dir);
        let one = parse_initial_cluster("a=http://a:1").unwrap();
        let d = dir.join("d");
        restore(&s, &one, &[target("a", &d)], &RestoreOptions::default()).unwrap();
        open1(&d).unwrap().0.shutdown();
        let (mf, away) = (d.join(MANIFEST_FILE), dir.join("away.manifest"));
        let (m2, a2) = (mf.clone(), away.clone());
        let manifest_reads = Rc::new(RefCell::new(0u32));
        let seen = Rc::clone(&manifest_reads);
        fault::set_hook(move |point| {
            if point == "save:after-manifest" {
                *seen.borrow_mut() += 1;
                fs::rename(&m2, &a2).unwrap();
            }
        });
        let out = dir.join("out.rksnap");
        let opts = crate::save::SaveOptions::default();
        let res = crate::save::save_data_dir(&d, &out, &cold_save_opts(), &opts);
        fault::clear_hook();
        assert_eq!(*manifest_reads.borrow(), 1);
        assert!(res.is_err(), "lenient fallback after the manifest vanished");
        assert!(!out.exists(), "no archive with the restored identity");
        fs::rename(&away, &mf).unwrap();
        let rep = crate::save::save_data_dir(&d, &out, &cold_save_opts(), &opts).unwrap();
        drop(rep);
        let loaded = load_verified(&out).unwrap();
        assert_eq!(&loaded.entries[0].value[..], b"v0");
    }

    /// Astra 6.2 R4 P1-5: `--data-dir-root` is reached through a symlinked ancestor that
    /// is re-pointed **between** two voters. The root is pinned once and every voter is
    /// identified, locked, staged and swapped relative to that one fd: all voters land
    /// in the original physical root, none in the other.
    #[test]
    fn restore_all_voters_pins_the_root_once() {
        let dir = scratch("root-pin");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1,b=http://b:1,c=http://c:1").unwrap();
        let (p1, p2) = (dir.join("p1"), dir.join("p2"));
        fs::create_dir_all(p1.join("root")).unwrap();
        fs::create_dir_all(p2.join("root")).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&p1, &link).unwrap();
        let hits = Rc::new(RefCell::new(0u32));
        let (h2, l2, p2b) = (Rc::clone(&hits), link.clone(), p2.clone());
        fault::set_hook(move |point| {
            if point == "identify:target" {
                *h2.borrow_mut() += 1;
                if *h2.borrow() == 2 {
                    fs::remove_file(&l2).unwrap();
                    std::os::unix::fs::symlink(&p2b, &l2).unwrap();
                }
            }
        });
        let rep = restore_all_voters(&s, &voters, &link.join("root"), &RestoreOptions::default());
        fault::clear_hook();
        rep.unwrap();
        assert_eq!(*hits.borrow(), 3);
        let mut got = names(&p1.join("root"));
        got.sort();
        assert_eq!(got, ["a", "b", "c"], "every voter in the pinned root");
        assert!(
            names(&p2.join("root")).is_empty(),
            "nothing in the other root"
        );
        let ids: Vec<String> = ["a", "b", "c"]
            .iter()
            .map(|n| {
                ClusterManifest::load(&p1.join("root").join(n))
                    .unwrap()
                    .cluster_id
            })
            .collect();
        assert!(ids.iter().all(|i| *i == ids[0]));
    }

    /// Astra 6.2 R4 P2-8: a successful removal of the temporary `rk-wal` followed by a
    /// failed `fsync` is reported as exactly that — removed, maybe not durable, nothing
    /// to remove by hand — at the backup's pinned location.
    #[test]
    fn wal_removal_fsync_failure_is_told_apart_from_a_failed_removal() {
        let dir = scratch("wal-sync");
        let s = snap(&dir);
        let voters = parse_initial_cluster("a=http://a:1").unwrap();
        let t = dir.join("t");
        old_dir(&t);
        fault::arm("tlock:sync-after-remove");
        let msg = restore(&s, &voters, &[target("a", &t)], &force())
            .unwrap_err()
            .to_string();
        let backup = names(&dir)
            .into_iter()
            .find(|n| n.starts_with("t.pre-restore-"))
            .unwrap();
        assert!(msg.contains("was removed, but `fsync`"), "{msg}");
        assert!(!msg.contains("by hand —"), "{msg}");
        assert!(
            msg.contains(&dir.join(&backup).display().to_string()),
            "{msg}"
        );
        assert_eq!(names(&dir.join(backup)), ["keep"], "rk-wal removed");
    }

    /// Mutation-testing survivors (cargo-mutants): a later checkpoint continues
    /// the restored cluster at an EQUAL term, head and floor, and only when its
    /// `applied_index` is the file's index (mutants: `term <` → `<=`, the
    /// first `||` → `&&`); the restore checkpoint itself needs its digest.
    #[test]
    fn continuity_boundaries_of_a_later_checkpoint() {
        let m = ClusterManifest {
            cluster_id: "c".into(),
            node_id: "a".into(),
            voters: parse_initial_cluster("a=http://a:1").unwrap(),
            restored_from_sha256: "00".into(),
            restored_head_rev: Revision(INITIAL_REVISION + 10),
            restored_compacted_rev: Revision(INITIAL_REVISION + 2),
            restore_term: 3,
            restore_index: 4,
            bootstrap_checkpoint_sha256: [1; 32],
        };
        let meta = |applied_index, term, head, floor| CheckpointMeta {
            term,
            applied_index,
            current_rev: Revision(INITIAL_REVISION + head),
            compacted_rev: Revision(INITIAL_REVISION + floor),
        };
        assert_eq!(continues_manifest(5, &meta(5, 3, 10, 2), None, &m), Ok(()));
        assert_eq!(continues_manifest(9, &meta(9, 4, 11, 3), None, &m), Ok(()));
        for (what, got) in [
            ("older term", meta(5, 2, 10, 2)),
            ("older head", meta(5, 3, 9, 2)),
            ("older floor", meta(5, 3, 10, 1)),
            ("applied index is not the file index", meta(6, 3, 10, 2)),
        ] {
            assert!(continues_manifest(5, &got, None, &m).is_err(), "{what}");
        }
        assert!(continues_manifest(3, &meta(3, 3, 10, 2), None, &m).is_err());
        let boot = manifest_meta(&m);
        assert_eq!(continues_manifest(4, &boot, Some(&[1; 32]), &m), Ok(()));
        assert!(continues_manifest(4, &boot, Some(&[2; 32]), &m).is_err());
        assert!(continues_manifest(4, &boot, None, &m).is_err());
        assert!(continues_manifest(4, &meta(4, 3, 11, 2), Some(&[1; 32]), &m).is_err());
    }
}
