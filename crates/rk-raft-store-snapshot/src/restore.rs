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
//!    manifest and an empty private `rk-wal/`, `fsync`ing every file and directory;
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
use rk_mvcc_cacher::MAX_KEY_VERSION;
use rk_raft_store::CheckpointMeta;
use rk_raft_store::checkpoint::{
    CHECKPOINT_MAGIC, CHECKPOINT_VERSION, checkpoint_file_name, parse_checkpoint_file_name,
};
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};
use rk_wal::crc32c_append;
use rustix::fs::{FileType, RenameFlags};

use crate::error::{ErrorKind, Result, err, io_err};
use crate::format::{SnapshotHeader, SnapshotReader, hex};
use crate::fsx::{
    FileId, ParentLock, TargetLock, TreeScan, absent_or_empty_at, ancestor_ids, check_target,
    create_dir_all_durable, create_file_at, fault, file_id, is_dir, leaf_name, list_names,
    mkdir_at, open_dir_path, open_file_at, open_subdir_at, parent_of, remove_tree_at, rename_in,
    scan_tree, stat_at, sync_fd, unique_suffix, write_new_file_at,
};
use crate::manifest::{
    ClusterManifest, MANIFEST_FILE, Voter, is_valid_cluster_id, validate_voters,
};
use crate::save::{CHECKPOINT_SUBDIR, WAL_SUBDIR};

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
#[derive(Clone, Debug, PartialEq, Eq)]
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
}

#[cold]
#[inline(never)]
fn ttl_unsupported() -> crate::Error {
    err(
        ErrorKind::Unsupported,
        "snapshot record carries a lease TTL, which this rk-raft-store cannot persist",
    )
}

/// Reads and fully verifies `path` into memory, returning every entry (small archives,
/// tools and tests; [`restore`] streams instead). A record carrying a TTL is
/// [`ErrorKind::Unsupported`] — reported only once the whole archive verified, so a
/// damaged archive is always [`ErrorKind::Corrupt`].
pub fn load_verified(path: &Path) -> Result<LoadedSnapshot> {
    let f = fs::File::open(path).map_err(|e| io_err("open snapshot", path, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let cap = usize::try_from(r.header().key_count)
        .unwrap_or(0)
        .min(1 << 20);
    let mut entries = Vec::with_capacity(cap);
    let mut saw_ttl = false;
    while let Some(rec) = r.next_record()? {
        saw_ttl |= rec.ttl_secs.is_some();
        if !saw_ttl {
            entries.push(rec.entry);
        }
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    if saw_ttl {
        return Err(ttl_unsupported());
    }
    Ok(LoadedSnapshot {
        header: r.header().clone(),
        sha256,
        entries,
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

fn identify(t: &RestoreTarget, scan: bool) -> Result<TargetIdent> {
    check_target(&t.data_dir)?;
    let name = leaf_name(&t.data_dir)?;
    let parent = parent_of(&t.data_dir);
    let pfd = open_dir_path(&parent, false).map_err(|e| match e {
        rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => err(
            ErrorKind::InvalidArgument,
            format!(
                "parent `{}` of the data dir does not exist",
                parent.display()
            ),
        ),
        e => io_err("open directory", &parent, e.into()),
    })?;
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
fn preflight(voters: &[Voter], targets: &[RestoreTarget], force: bool) -> Result<Held> {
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
        idents.push(identify(t, scan)?);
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

/// Incremental `RKCK` v2 writer: CRC32C over every byte, bounded length.
struct CkptOut<W: Write> {
    out: W,
    crc: u32,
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

    fn header(&mut self, meta: &CheckpointMeta, count: u64) -> Result<()> {
        self.put(&CHECKPOINT_MAGIC)?;
        self.put(&CHECKPOINT_VERSION.to_le_bytes())?;
        self.put(&0u16.to_le_bytes())?;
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

    /// Appends the CRC; returns the writer and the total length.
    fn finish(mut self) -> Result<(W, u64)> {
        let crc = self.crc.to_le_bytes();
        self.out
            .write_all(&crc)
            .map_err(|e| crate::error::io_op("write checkpoint", e))?;
        Ok((self.out, self.len.saturating_add(4)))
    }
}

/// What streaming the archive produced.
struct Streamed {
    header: SnapshotHeader,
    sha256: [u8; 32],
    meta: CheckpointMeta,
    checkpoint_bytes: u64,
}

/// Streams and fully verifies `snapshot` into the new, empty checkpoint file `file`
/// (`ckpt_path` names it in errors; never holding the keyspace in memory).
fn stream_checkpoint(
    snapshot: &Path,
    file: fs::File,
    ckpt_path: &Path,
    opts: &RestoreOptions,
    expect_sha: Option<&[u8; 32]>,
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
    let mut w = CkptOut {
        out: BufWriter::with_capacity(256 * 1024, file),
        crc: 0,
        len: 0,
        max: opts.max_checkpoint_bytes,
    };
    // `key_count` is exact: the reader refuses any other number of records.
    w.header(&meta, header.key_count)?;
    let mut saw_ttl = false;
    while let Some(rec) = r.next_record()? {
        saw_ttl |= rec.ttl_secs.is_some();
        if !saw_ttl {
            w.entry(&rec.entry)?;
        }
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    // Integrity first: only a fully verified archive is reported as unsupported.
    if saw_ttl {
        return Err(ttl_unsupported());
    }
    if expect_sha.is_some_and(|s| *s != sha256) {
        return Err(err(
            ErrorKind::Corrupt,
            "the archive changed between its verification and the restore (SHA-256 differs)",
        ));
    }
    let (out, checkpoint_bytes) = w.finish()?;
    let file = out
        .into_inner()
        .map_err(|e| io_err("flush", ckpt_path, e.into_error()))?;
    file.sync_all().map_err(|e| io_err("fsync", ckpt_path, e))?;
    Ok(Streamed {
        header,
        sha256,
        meta,
        checkpoint_bytes,
    })
}

/// CRC32C-tracking exact reader.
struct CrcIn<R: Read> {
    inp: R,
    crc: u32,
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
        Ok(())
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
) -> Result<u64> {
    verify_checkpoint_file(
        f,
        path,
        Some((meta, Some(count))),
        max,
        "the staged checkpoint",
    )
    .map(|(len, _)| len)
}

/// [`verify_staged_checkpoint`] over an already open file. `expect` is the header it
/// must carry (with `None` as the count: whatever entry count the header states); with
/// `expect: None` any self-consistent header is accepted. Returns the length and the
/// header actually read.
fn verify_checkpoint_file(
    f: fs::File,
    path: &Path,
    expect: Option<(&CheckpointMeta, Option<u64>)>,
    max: u64,
    what: &str,
) -> Result<(u64, CheckpointMeta)> {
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
        left: body,
    };
    let mut head = [0u8; 8];
    r.exact(&mut head)?;
    let mut expect_head = [0u8; 8];
    for (dst, src) in expect_head.iter_mut().zip(
        CHECKPOINT_MAGIC
            .iter()
            .chain(&CHECKPOINT_VERSION.to_le_bytes())
            .chain(&0u16.to_le_bytes()),
    ) {
        *dst = *src;
    }
    if head != expect_head {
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
    if floor > head {
        return Err(self_check("compaction floor above the head revision"));
    }
    let (mut key, mut prev, mut value) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..count {
        r.bytes(&mut key)?;
        r.bytes(&mut value)?;
        let (create, modr, version) = (r.u64()?, r.u64()?, r.u64()?);
        let sane = create > INITIAL_REVISION
            && create <= modr
            && modr <= head
            && (1..=MAX_KEY_VERSION).contains(&version);
        if !sane {
            return Err(self_check("entry revisions"));
        }
        if i > 0 && prev >= key {
            return Err(self_check("keys not strictly ascending"));
        }
        core::mem::swap(&mut prev, &mut key);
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
    Ok((len, meta))
}

/// The pre-open check of [`crate::open_restored_single_voter`], relative to the pinned
/// (and locked) data dir `dir`; returns the index of the checkpoint it verified.
///
/// `RaftStore::open` silently **skips** a missing, oversized or corrupt checkpoint and
/// initializes an empty store over the restored data — also when `rk-wal` already holds
/// an allocated (even empty) segment from an earlier open that stopped before its first
/// commit. So this check runs on **every** open, never skipped because of WAL segments
/// (Astra 6.2 R3 P1-1): the newest published checkpoint must exist, fit `max` (the
/// store's `RaftConfig::max_checkpoint_bytes`) and pass the full streaming decode check —
/// against the manifest's `(term, index, head, compaction floor)` while it is the restore
/// checkpoint, and, once the store wrote a later one, for an index above the restore
/// index, a term at least the restore term and a head at least the restored head.
/// Otherwise this fails closed before the store touches anything.
pub(crate) fn verify_bootstrap_checkpoint(
    dir: BorrowedFd<'_>,
    data_dir: &Path,
    m: &ClusterManifest,
    max: u64,
) -> Result<u64> {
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
    let ck = match open_subdir_at(dir, CHECKPOINT_SUBDIR) {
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
    if index < m.restore_index {
        return Err(err(
            ErrorKind::Corrupt,
            format!(
                "`{}` is older than the manifest's restore checkpoint (index {})",
                path.display(),
                m.restore_index
            ),
        ));
    }
    let f = open_file_at(ck.as_fd(), name.as_str()).map_err(|e| match e {
        rustix::io::Errno::LOOP => self_check("restore checkpoint is a symlink"),
        e => io_err("open", &path, e.into()),
    })?;
    if index == m.restore_index {
        let meta = CheckpointMeta {
            term: m.restore_term,
            applied_index: m.restore_index,
            current_rev: m.restored_head_rev,
            compacted_rev: m.restored_compacted_rev,
        };
        verify_checkpoint_file(
            f,
            &path,
            Some((&meta, None)),
            max,
            "the restored checkpoint",
        )?;
        return Ok(index);
    }
    let (_, got) = verify_checkpoint_file(f, &path, None, max, "the newest checkpoint")?;
    if got.applied_index != index
        || got.term < m.restore_term
        || got.current_rev < m.restored_head_rev
    {
        return Err(err(
            ErrorKind::Corrupt,
            format!(
                "`{}` does not continue the restored cluster (index {}, term {}, head {} vs restored head {})",
                path.display(),
                got.applied_index,
                got.term,
                got.current_rev.get(),
                m.restored_head_rev.get()
            ),
        ));
    }
    Ok(index)
}

// ------------------------------------------------------------ staging and swap

/// One staged data dir, created through its target's pinned parent fd.
struct Staged {
    /// Index of its target (in `targets` / [`Held`] order).
    index: usize,
    /// `<parent>/.<name>.rk-restore-<nonce>` (errors only).
    staging: PathBuf,
    /// Its name inside the pinned parent.
    staging_name: String,
    target: RestoreTarget,
}

fn ckpt_path_in(staging: &Path) -> PathBuf {
    staging
        .join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(RESTORE_INDEX, false))
}

/// Creates target `i`'s private staging dir and its `rk-checkpoints/` **through the
/// pinned parent fd** (`mkdirat`), records it in `staged`, and returns both fds.
fn new_staging(
    held: &Held,
    i: usize,
    t: &RestoreTarget,
    staged: &mut Vec<Staged>,
) -> Result<(OwnedFd, OwnedFd)> {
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
        staging: staging.clone(),
        staging_name,
        target: t.clone(),
    });
    let ck = mkdir_at(
        sfd.as_fd(),
        CHECKPOINT_SUBDIR,
        &staging.join(CHECKPOINT_SUBDIR),
    )?;
    Ok((sfd, ck))
}

/// Seals a staging dir, entirely through pinned fds: checkpoint dir `fsync`ed, manifest
/// written, an empty private `rk-wal/` created (so the restored dir never has a window
/// without the directory a store locks), the staging dir and its parent `fsync`ed.
fn finish_staging(
    sfd: BorrowedFd<'_>,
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
    let wal = mkdir_at(sfd, WAL_SUBDIR, &wal_path)?;
    sync_fd(wal.as_fd(), &wal_path)?;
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
    let backup = parent.join(&backup_name);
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
    // From here on the target is restored and `s.staging` holds its previous contents.
    relocate(&s.staging);
    let at_staging = |e: crate::Error| {
        SwapFail::Restored(err(
            e.kind(),
            format!(
                "`{}` was restored, but its previous contents are still at `{}` (move them to `{}` by hand): {e}",
                target.display(),
                s.staging.display(),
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
                    parent.display()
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
    restore_inner(snapshot, voters, targets, opts, None)
}

fn restore_inner(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
    expect_sha: Option<&[u8; 32]>,
) -> Result<RestoreReport> {
    check_explicit_cluster_id(opts)?;
    // Held from here until the last swap finished, then released explicitly.
    let mut held = preflight(voters, targets, opts.force)?;
    let mut staged: Vec<Staged> = Vec::with_capacity(targets.len());
    let res = match stage_all(
        snapshot,
        voters,
        targets,
        opts,
        expect_sha,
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
    expect_sha: Option<&[u8; 32]>,
    held: &Held,
    staged: &mut Vec<Staged>,
) -> Result<(Streamed, String)> {
    let Some((first, rest)) = targets.split_first() else {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    };
    // 0. Header-only refusals (size lower bound, reused source cluster ID) before
    //    anything is created.
    precheck_header(&read_header(snapshot)?, opts)?;
    // 1. One private staged checkpoint, streamed straight from the archive.
    let ck_name = checkpoint_file_name(RESTORE_INDEX, false);
    let (sfd, first_ck) = new_staging(held, 0, first, staged)?;
    let first_staging = parent_of(&first.data_dir).join(
        staged
            .last()
            .map(|s| s.staging_name.as_str())
            .unwrap_or_default(),
    );
    let first_ckpt = ckpt_path_in(&first_staging);
    let file = create_file_at(first_ck.as_fd(), &ck_name, &first_ckpt)?;
    let streamed = stream_checkpoint(snapshot, file, &first_ckpt, opts, expect_sha)?;
    let count = streamed.header.key_count;
    let max = opts.max_checkpoint_bytes;
    let reopen = |dir: BorrowedFd<'_>, display: &Path| {
        open_file_at(dir, ck_name.as_str()).map_err(|e| io_err("open", display, e.into()))
    };
    let len = verify_staged_checkpoint(
        reopen(first_ck.as_fd(), &first_ckpt)?,
        &first_ckpt,
        &streamed.meta,
        count,
        max,
    )?;
    if len != streamed.checkpoint_bytes {
        return Err(self_check("length differs from what was written"));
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
        }
        .encode()
    };
    finish_staging(
        sfd.as_fd(),
        first_ck.as_fd(),
        &first_staging,
        held.parent(0)?,
        &parent_of(&first.data_dir),
        &manifest_for(&first.node)?,
    )?;
    // 3. Every other voter: a verified kernel copy of the same bytes + its manifest.
    for (k, t) in rest.iter().enumerate() {
        let i = k + 1;
        let (sfd, ck) = new_staging(held, i, t, staged)?;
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
        )? != len
        {
            return Err(self_check("copied checkpoint length differs"));
        }
        finish_staging(
            sfd.as_fd(),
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

/// The verified header of `snapshot` (envelope + header CRC only).
fn read_header(snapshot: &Path) -> Result<SnapshotHeader> {
    let f = fs::File::open(snapshot).map_err(|e| io_err("open snapshot", snapshot, e))?;
    let mut inp = BufReader::with_capacity(64 * 1024, f);
    Ok(SnapshotReader::open(&mut inp)?.header().clone())
}

/// Streams and fully verifies `snapshot` without writing anything: the SHA-256, after
/// the TTL, size and source-cluster refusals.
fn verify_for_restore(snapshot: &Path, opts: &RestoreOptions) -> Result<[u8; 32]> {
    let f = fs::File::open(snapshot).map_err(|e| io_err("open snapshot", snapshot, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let header = r.header().clone();
    precheck_header(&header, opts)?;
    let mut saw_ttl = false;
    let mut key_bytes = 0u64;
    while let Some(rec) = r.next_record()? {
        saw_ttl |= rec.ttl_secs.is_some();
        key_bytes = key_bytes.saturating_add(u64::try_from(rec.entry.key.len()).unwrap_or(0));
    }
    let sha = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    if saw_ttl {
        return Err(ttl_unsupported());
    }
    if checkpoint_lower_bound(&header).saturating_add(key_bytes) > opts.max_checkpoint_bytes {
        return Err(too_large(
            "the restored checkpoint",
            opts.max_checkpoint_bytes,
        ));
    }
    Ok(sha)
}

/// Restores every voter into `<root>/<voter name>` — the whole cluster on one host
/// (drills, tests) or a shared staging area to copy from.
///
/// When `root` is missing, the archive is verified completely **first** (a corrupt,
/// unsupported or oversized archive leaves no directory behind), then every missing
/// component of `root` is created and `fsync`ed together with its parent. An existing
/// `root` (e.g. left by an interrupted attempt) is `fsync`ed with its parent too.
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
    let targets: Vec<RestoreTarget> = voters
        .iter()
        .map(|v| RestoreTarget {
            node: v.name.clone(),
            data_dir: root.join(&v.name),
        })
        .collect();
    restore_inner(snapshot, voters, &targets, opts, expect.as_ref())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use std::cell::RefCell;
    use std::rc::Rc;

    use bytes::Bytes;
    use rk_store_api::Revision;

    use super::*;
    use crate::format::{SourceIdentity, SourceKind};
    use crate::fsx::DataDirLock;
    use crate::manifest::parse_initial_cluster;
    use crate::save::{CaptureMeta, write_archive};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-restore-{name}-{}", unique_suffix()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn snap(dir: &Path) -> PathBuf {
        let base = INITIAL_REVISION;
        let entries: Vec<KvEntry> = (0..3u64)
            .map(|i| KvEntry {
                key: Bytes::from(format!("/registry/things/ns/k{i}")),
                value: Bytes::from(format!("v{i}")),
                create_rev: Revision(base + 1 + i),
                mod_rev: Revision(base + 1 + i),
                version: 1,
            })
            .collect();
        let meta = CaptureMeta {
            head_rev: Revision(base + 10),
            compacted_rev: Revision(0),
            term: 0,
            applied_index: 0,
            source: SourceKind::Other,
        };
        let mut buf = Vec::new();
        write_archive(&mut buf, &entries, &meta, &SourceIdentity::default(), 1).unwrap();
        let p = dir.join("s.rksnap");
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
        let (seen2, pending) = (Rc::clone(&seen), dirs.clone());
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
            root.clone(),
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
        assert!(
            e.detail().contains("did not load the restored state"),
            "{e}"
        );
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
        let (s2, v2, a2, b2, o2) = (
            s.clone(),
            voters.clone(),
            a.clone(),
            b.clone(),
            other.clone(),
        );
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
        let x = identify(&target("a", &t1), true).unwrap();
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
        let y = identify(&target("b", &dir.join("t2")), true).unwrap();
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
            rep.unwrap();
            assert!(p1.join("t").join(MANIFEST_FILE).is_file());
            if forced {
                assert_eq!(names(&p2), ["t"]);
                assert_eq!(names(&p2.join("t")), ["keep"], "p2/t untouched");
                let backup = names(&p1)
                    .into_iter()
                    .find(|n| n.starts_with("t.pre-restore-"))
                    .unwrap();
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
        assert_eq!(names(&backup), ["keep", WAL_SUBDIR]);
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

    /// Astra 6.2 R2 P1-3: every restored dir already holds an empty, private `rk-wal/`.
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
}
