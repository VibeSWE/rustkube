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
//! `rk-cluster.manifest`, one deterministic fresh cluster ID — for the HA Raft server
//! (`rk-raft-store-ha`, which reads [`ClusterManifest::load`]); such a directory must
//! never be opened as an independent writable single-voter store, and the manifest-aware
//! opener refuses to.
//!
//! **Protocol** (every voter, all before any swap):
//! 1. validate voters, targets (canonical paths: no duplicate, no target inside another)
//!    and refusals (symlink, `..`, non-empty target without `force`, a target whose
//!    store is running) — before reading a byte of the archive;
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
//!    manifest, `fsync`ing every file and directory;
//! 5. swap, per target: `rename(staging, target)` for an absent or empty target; with
//!    `force` and a non-empty target, take the target's `rk-wal` `flock` (a running store
//!    makes this [`ErrorKind::Refused`]), **hold it**, `renameat2(RENAME_EXCHANGE)` the
//!    staging dir with the target (the target path never goes missing), then move the
//!    swapped-out previous contents to `<name>.pre-restore-<nonce>` (never deleted) and
//!    `fsync(parent)`.

use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use ring::digest;
use rk_mvcc_cacher::MAX_KEY_VERSION;
use rk_raft_store::CheckpointMeta;
use rk_raft_store::checkpoint::{CHECKPOINT_MAGIC, CHECKPOINT_VERSION, checkpoint_file_name};
use rk_store_api::{INITIAL_REVISION, KvEntry};
use rk_wal::crc32c_append;

use crate::error::{ErrorKind, Result, err, io_err};
use crate::format::{SnapshotHeader, SnapshotReader, hex};
use crate::fsx::{
    canonical_target, check_target, copy_new_file, create_dir_all_durable, create_new_file,
    create_private_dir, exchange, is_absent_or_empty_dir, leaf_name, lock_wal_dir, parent_of,
    rename_noreplace, sync_dir, unique_suffix, write_new_file,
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

fn preflight(voters: &[Voter], targets: &[RestoreTarget], force: bool) -> Result<()> {
    validate_voters(voters)?;
    if targets.is_empty() {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    }
    let mut canon: Vec<PathBuf> = Vec::with_capacity(targets.len());
    for t in targets {
        if !voters.iter().any(|v| v.name == t.node) {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("node `{}` is not in the initial cluster", t.node),
            ));
        }
        check_target(&t.data_dir)?;
        leaf_name(&t.data_dir)?;
        let parent = parent_of(&t.data_dir);
        if !parent.is_dir() {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!(
                    "parent `{}` of the data dir does not exist",
                    parent.display()
                ),
            ));
        }
        canon.push(canonical_target(&t.data_dir)?);
    }
    for (i, (t, c)) in targets.iter().zip(&canon).enumerate() {
        for (o, oc) in targets.iter().zip(&canon).skip(i + 1) {
            if o.node == t.node || oc == c {
                return Err(err(
                    ErrorKind::InvalidArgument,
                    format!(
                        "duplicate restore target node or data dir `{}` (`{}`)",
                        t.node,
                        c.display()
                    ),
                ));
            }
            if oc.starts_with(c) || c.starts_with(oc) {
                return Err(err(
                    ErrorKind::InvalidArgument,
                    format!(
                        "restore targets `{}` and `{}` overlap (one inside the other)",
                        c.display(),
                        oc.display()
                    ),
                ));
            }
        }
    }
    for t in targets {
        if !is_absent_or_empty_dir(&t.data_dir)? {
            if !force {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "data dir `{}` exists and is not empty (pass --force to move it aside)",
                        t.data_dir.display()
                    ),
                ));
            }
            // Fail fast while nothing is written; the swap re-takes and holds the lock.
            drop(lock_wal_dir(&t.data_dir.join(WAL_SUBDIR))?);
        }
    }
    Ok(())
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

/// Streams and fully verifies `snapshot` into the new checkpoint file `ckpt_path`
/// (never holding the keyspace in memory).
fn stream_checkpoint(
    snapshot: &Path,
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
    let file = create_new_file(ckpt_path)?;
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

/// One bounded streaming pass over a staged checkpoint that checks exactly what
/// `rk_raft_store::checkpoint::decode_checkpoint` checks — CRC32C, magic, version,
/// flags, the expected header, entry revision sanity, strictly ascending keys, the exact
/// entry count, no trailing bytes — plus the size bound, holding one key at a time.
fn verify_staged_checkpoint(
    path: &Path,
    meta: &CheckpointMeta,
    count: u64,
    max: u64,
) -> Result<u64> {
    let f = crate::fsx::open_nofollow(path)?;
    let len = f.metadata().map_err(|e| io_err("stat", path, e))?.len();
    if len > max {
        return Err(too_large("the staged checkpoint", max));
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
    let want = (
        meta.term,
        meta.applied_index,
        meta.current_rev.get(),
        meta.compacted_rev.get(),
        count,
    );
    if got != want {
        return Err(self_check("header differs from the archive"));
    }
    let (mut key, mut prev, mut value) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..count {
        r.bytes(&mut key)?;
        r.bytes(&mut value)?;
        let (create, modr, version) = (r.u64()?, r.u64()?, r.u64()?);
        let sane = create > INITIAL_REVISION
            && create <= modr
            && modr <= meta.current_rev.get()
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
    Ok(len)
}

// ------------------------------------------------------------ staging and swap

struct Staged {
    staging: PathBuf,
    target: RestoreTarget,
}

fn staging_dir_for(t: &RestoreTarget) -> Result<PathBuf> {
    Ok(parent_of(&t.data_dir).join(format!(
        ".{}.rk-restore-{}",
        leaf_name(&t.data_dir)?,
        unique_suffix()
    )))
}

fn ckpt_path_in(staging: &Path) -> PathBuf {
    staging
        .join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(RESTORE_INDEX, false))
}

fn finish_staging(staging: &Path, parent: &Path, manifest: &str) -> Result<()> {
    sync_dir(&staging.join(CHECKPOINT_SUBDIR))?;
    write_new_file(&staging.join(MANIFEST_FILE), manifest.as_bytes())?;
    sync_dir(staging)?;
    sync_dir(parent)
}

/// A failed [`swap`]: the error, and whether `staging` must be **kept** (it holds the
/// target's previous contents after a completed exchange).
type SwapError = (crate::Error, bool);

/// Swaps one staged dir into place; returns where the previous contents went.
fn swap(s: &Staged, force: bool) -> core::result::Result<Option<PathBuf>, SwapError> {
    let target = &s.target.data_dir;
    let parent = parent_of(target);
    let staged_only = |e: crate::Error| (e, false);
    check_target(target).map_err(staged_only)?;
    if is_absent_or_empty_dir(target).map_err(staged_only)? {
        // `rename(2)` atomically replaces an absent or *empty* directory (and fails on
        // one that became non-empty meanwhile).
        fs::rename(&s.staging, target)
            .map_err(|e| (io_err("rename into place", target, e), false))?;
        // The rename happened: nothing is left at `staging` either way.
        sync_dir(&parent).map_err(|e| (e, true))?;
        return Ok(None);
    }
    if !force {
        return Err(staged_only(err(
            ErrorKind::Refused,
            format!(
                "data dir `{}` became non-empty during the restore",
                target.display()
            ),
        )));
    }
    let backup = parent.join(format!(
        "{}.pre-restore-{}",
        leaf_name(target).map_err(staged_only)?,
        unique_suffix()
    ));
    // Held until this function returns: no store can start on the old WAL while it is
    // being exchanged out, and a running one makes this a refusal before any move.
    let lock = lock_wal_dir(&target.join(WAL_SUBDIR)).map_err(staged_only)?;
    exchange(&s.staging, target).map_err(staged_only)?;
    // From here on `s.staging` holds the previous data dir: never clean it up.
    let moved = sync_dir(&parent)
        .and_then(|()| rename_noreplace(&s.staging, &backup))
        .and_then(|()| sync_dir(&parent));
    drop(lock);
    match moved {
        Ok(()) => Ok(Some(backup)),
        Err(e) => Err((
            err(
                e.kind(),
                format!(
                    "`{}` was restored, but its previous contents are still at `{}` (move them to `{}` by hand): {e}",
                    target.display(),
                    s.staging.display(),
                    backup.display()
                ),
            ),
            true,
        )),
    }
}

fn cleanup(staged: &[Staged]) {
    for s in staged {
        drop(fs::remove_dir_all(&s.staging));
    }
}

/// Restores `snapshot` into `targets` (a subset — usually one, or all — of `voters`).
///
/// All targets get bit-identical checkpoints and manifests that differ only in
/// `node_id`. Fails before touching any target when a refusal applies (including a
/// checkpoint over [`RestoreOptions::max_checkpoint_bytes`] and, with `force`, a running
/// store on a target); on a failure mid-way, staged directories are removed and already
/// swapped targets are reported in the error detail.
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
    preflight(voters, targets, opts.force)?;
    let mut staged: Vec<Staged> = Vec::with_capacity(targets.len());
    match stage_all(snapshot, voters, targets, opts, expect_sha, &mut staged) {
        Ok((streamed, cluster_id)) => swap_all(streamed, cluster_id, voters, &staged, opts),
        Err(e) => {
            cleanup(&staged);
            Err(e)
        }
    }
}

fn stage_all(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
    expect_sha: Option<&[u8; 32]>,
    staged: &mut Vec<Staged>,
) -> Result<(Streamed, String)> {
    let Some((first, rest)) = targets.split_first() else {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    };
    // 0. Header-only refusals (size lower bound, reused source cluster ID) before
    //    anything is created.
    precheck_header(&read_header(snapshot)?, opts)?;
    // 1. One private staged checkpoint, streamed straight from the archive.
    let staging = staging_dir_for(first)?;
    create_private_dir(&staging)?;
    staged.push(Staged {
        staging: staging.clone(),
        target: first.clone(),
    });
    create_private_dir(&staging.join(CHECKPOINT_SUBDIR))?;
    let first_ckpt = ckpt_path_in(&staging);
    let streamed = stream_checkpoint(snapshot, &first_ckpt, opts, expect_sha)?;
    let count = streamed.header.key_count;
    let max = opts.max_checkpoint_bytes;
    let len = verify_staged_checkpoint(&first_ckpt, &streamed.meta, count, max)?;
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
        &staging,
        &parent_of(&first.data_dir),
        &manifest_for(&first.node)?,
    )?;
    // 3. Every other voter: a verified kernel copy of the same bytes + its manifest.
    for t in rest {
        let st = staging_dir_for(t)?;
        create_private_dir(&st)?;
        staged.push(Staged {
            staging: st.clone(),
            target: t.clone(),
        });
        create_private_dir(&st.join(CHECKPOINT_SUBDIR))?;
        let ckpt = ckpt_path_in(&st);
        copy_new_file(&first_ckpt, &ckpt)?;
        if verify_staged_checkpoint(&ckpt, &streamed.meta, count, max)? != len {
            return Err(self_check("copied checkpoint length differs"));
        }
        finish_staging(&st, &parent_of(&t.data_dir), &manifest_for(&t.node)?)?;
    }
    Ok((streamed, cluster_id))
}

fn swap_all(
    streamed: Streamed,
    cluster_id: String,
    voters: &[Voter],
    staged: &[Staged],
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    let mut restored = Vec::with_capacity(staged.len());
    for (i, s) in staged.iter().enumerate() {
        match swap(s, opts.force) {
            Ok(replaced) => restored.push(RestoredVoter {
                node_id: s.target.node.clone(),
                data_dir: s.target.data_dir.clone(),
                replaced,
            }),
            Err((e, keep)) => {
                // After an exchange `s.staging` holds the previous contents (named in
                // `e`) and is kept; otherwise it is still just staged and goes too.
                let from = if keep { i + 1 } else { i };
                cleanup(staged.get(from..).unwrap_or_default());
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
/// component of `root` is created and `fsync`ed together with its parent.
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
