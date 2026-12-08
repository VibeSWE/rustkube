//! Atomic CRC32C checkpoints: format, [`CheckpointStore`] seam, the real
//! [`DirCheckpointStore`] and recovery selection.
//!
//! ```text
//!  "RKCK" | version u16 | flags u16 | term u64 | applied_index u64 | current_rev u64
//!         | compacted_rev u64 | entry_count u64
//!         | entry_count × (key, value, create_rev u64, mod_rev u64, version u64)
//!         | crc32c u32                      (bytes = len u32, raw; little-endian)
//! ```
//!
//! **Version contract** (N ↔ N+1 upgrade / rollback): `version` is the incompatible format
//! version (v1 and v2 are read, v2 is written) and `flags` must be zero. Both sit under the
//! CRC, so a CRC-valid file with another version or a flag set was written by another
//! (newer) binary: [`load_latest`] refuses it with [`ErrorKind::UnsupportedFormat`] before
//! anything is synced, pruned or replayed — it is never skipped as "corrupt" and then
//! deleted, which would let a rollback destroy the newer binary's checkpoint. The bytes this
//! build writes are pinned by `tests/format_golden/` (committed fixtures, run by `linux_e2e`).
//!
//! Entries are in strictly ascending key order (the snapshot's order); the decoder
//! enforces it, so a checkpoint can never smuggle in a duplicate key.
//!
//! **Publication protocol** ([`DirCheckpointStore::publish`]): write
//! `checkpoint-<index>.tmp` → `sync_all` → `rename` to `checkpoint-<index>.chk` →
//! `fsync(dir)`. A crash leaves either no `.chk` or a complete one; leftover `.tmp`
//! files are never read and are swept via [`CheckpointStore::sweep_tmp`] only after
//! compatibility validation succeeds under the store's exclusive lock. A crash between
//! the `rename` and the `fsync(dir)` can leave a `.chk` that is visible but not yet
//! durable, so every open re-`fsync`s the directory ([`CheckpointStore::sync`]) **before**
//! any discovered checkpoint becomes the WAL recovery floor. Reads are bounded by
//! [`crate::RaftConfig::max_checkpoint_bytes`] (checked against the file length before a
//! byte is read): a huge non-checkpoint sparse file is skipped after an 8-byte magic
//! peek without exhausting memory, while an oversized file carrying checkpoint magic or
//! an unreadable file refuses open so an uninspected file is never deleted.
//! A `.chk` that fails its CRC (bit rot, a
//! filesystem that broke the protocol) is skipped by [`load_latest`], which falls back
//! to the next-newest valid checkpoint — the store retains
//! [`crate::RaftConfig::retain_checkpoints`] of them and never lets the WAL recycle a
//! record any retained checkpoint still needs.
//!
//! **Floor invariant:** every checkpoint file on disk has an index `>=` the WAL
//! compaction floor. An open passes the WAL the minimum over all of them (capped at the
//! restored one) and prunes corrupt and out-of-window ones only after the WAL accepted;
//! a checkpoint job folds any removal that failed into the floor it advances to. So
//! whichever checkpoints a later open selects — even after the newest rots — the WAL
//! still holds every record above them.

use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use rk_mvcc_cacher::MAX_KEY_VERSION;
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};
use rk_wal::crc32c;

use crate::codec::{CodecError, Reader, put_bytes, put_u64};
use crate::error::{ErrorKind, Result, codec_err, io_err};

/// Checkpoint magic.
pub const CHECKPOINT_MAGIC: [u8; 4] = *b"RKCK";
/// Legacy v1 checkpoint format version (predated [`crate::NEVER_COMPACTED`]: an empty
/// store's checkpoint recorded `compacted_rev == INITIAL_REVISION` even when never
/// compacted).
pub const CHECKPOINT_VERSION_V1: u16 = 1;
/// Current v2 checkpoint format version: stores `compacted_rev = NEVER_COMPACTED (0)`
/// when never compacted, preserving an explicit `Compact(INITIAL_REVISION)` verbatim.
pub const CHECKPOINT_VERSION_V2: u16 = 2;
/// Current checkpoint format version written by [`encode_checkpoint`].
pub const CHECKPOINT_VERSION: u16 = CHECKPOINT_VERSION_V2;
/// Checkpoint header flag bit: a trailing TTL table
/// (`ttl_count u64 | ttl_count × (entry_index u64, ttl_secs u32)`) follows the
/// entry table before the CRC32C (`CHECKPOINT_VERSION_V2` only).
pub const CHECKPOINT_FLAG_TTLS: u16 = 1;
/// Fixed header length.
pub const CHECKPOINT_HEADER_LEN: usize = 48;
/// Smallest encoded entry (two empty byte fields + three `u64`s).
const MIN_ENTRY_LEN: usize = 4 + 4 + 24;
/// Encoded length of one TTL record (`entry_index u64` + `ttl_secs u32`).
const TTL_RECORD_LEN: usize = 8 + 4;
/// Default bound on one checkpoint file ([`crate::RaftConfig::max_checkpoint_bytes`]).
pub const DEFAULT_MAX_CHECKPOINT_BYTES: u64 = 8 << 30;

/// Checkpoint header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointMeta {
    /// Term of the last applied entry.
    pub term: u64,
    /// Last log index whose effects the checkpoint contains.
    pub applied_index: u64,
    /// Head revision of the checkpointed keyspace.
    pub current_rev: Revision,
    /// Explicit (replicated) compaction floor at `applied_index`.
    pub compacted_rev: Revision,
}

/// A decoded, verified checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Header.
    pub meta: CheckpointMeta,
    /// Live keyspace in ascending key order.
    pub entries: Vec<KvEntry>,
    /// Optional per-entry TTL table `(entry_index, ttl_secs)` in strictly
    /// ascending `entry_index` order (thin-pointer boxed so `Checkpoint` stays
    /// `<= 64 B` with zero heap allocation when no entries carry a TTL).
    #[allow(clippy::box_collection)]
    ttls: Option<Box<Vec<(u64, u32)>>>,
}

impl Checkpoint {
    /// Per-entry TTL metadata `(entry_index, ttl_secs)` in strictly ascending
    /// `entry_index` order (empty when no entries carried a TTL).
    #[must_use]
    pub fn ttls(&self) -> &[(u64, u32)] {
        self.ttls.as_deref().map_or(&[], Vec::as_slice)
    }

    /// `true` when this checkpoint carried [`CHECKPOINT_FLAG_TTLS`].
    #[must_use]
    pub fn has_ttl_table(&self) -> bool {
        self.ttls.is_some()
    }
}

/// Validates checkpoint header `flags` for `version`, returning whether
/// [`CHECKPOINT_FLAG_TTLS`] is set (`Err(CodecError::BadFlags(flags))` on any
/// unknown flag bit so rollbacks and future flags fail closed with
/// [`ErrorKind::UnsupportedFormat`]).
fn parse_checkpoint_flags(version: u16, flags: u16) -> core::result::Result<bool, CodecError> {
    match flags {
        0 => Ok(false),
        CHECKPOINT_FLAG_TTLS if version == CHECKPOINT_VERSION_V2 => Ok(true),
        _ => Err(CodecError::BadFlags(flags)),
    }
}

const _: () = assert!(core::mem::size_of::<CheckpointMeta>() <= 32);
const _: () = assert!(core::mem::size_of::<Checkpoint>() <= 64);

/// The header revision predicate [`decode_checkpoint`] enforces — a head revision that
/// fits the fixed-width revision space (`<= MAX_REVISION`) and a compaction floor at or
/// below it. Exported so streaming verifiers (`rk-raft-store-snapshot`'s restore
/// preflight) accept **exactly** the checkpoints the store's own decoder accepts (Astra
/// 6.2 R4 P2-6): one predicate, never two copies that could drift apart.
#[inline]
#[must_use]
pub const fn checkpoint_revisions_valid(current_rev: Revision, compacted_rev: Revision) -> bool {
    current_rev.is_fixed_width() && compacted_rev.get() <= current_rev.get()
}

/// The per-entry predicate [`decode_checkpoint`] enforces against the checkpoint head
/// `current_rev`: `INITIAL_REVISION < create_rev <= mod_rev <= current_rev` and exactly
/// the versions a write can commit (`1..=rk_mvcc_cacher::MAX_KEY_VERSION`) — every
/// committed entry checkpoints and restores, nothing else decodes. Shared with streaming
/// verifiers like [`checkpoint_revisions_valid`].
#[inline]
#[must_use]
pub const fn checkpoint_entry_valid(
    create_rev: Revision,
    mod_rev: Revision,
    version: u64,
    current_rev: Revision,
) -> bool {
    create_rev.get() > INITIAL_REVISION
        && create_rev.get() <= mod_rev.get()
        && mod_rev.get() <= current_rev.get()
        && version >= 1
        && version <= MAX_KEY_VERSION
}

/// Appends the encoded checkpoint of `entries` (ascending key order) to `out`.
pub fn encode_checkpoint(
    meta: &CheckpointMeta,
    entries: &mut dyn Iterator<Item = &KvEntry>,
    out: &mut Vec<u8>,
) -> core::result::Result<(), CodecError> {
    encode_checkpoint_with_ttls(meta, entries, None, out)
}

/// Appends the encoded checkpoint of `entries` (ascending key order) plus
/// optional per-key TTL metadata (`ttls: key -> ttl_secs`) to `out`.
///
/// When no emitted entry carries a nonzero TTL, header `flags` stays `0` and
/// the output is byte-for-byte identical to [`encode_checkpoint`].
pub(crate) fn encode_checkpoint_with_ttls(
    meta: &CheckpointMeta,
    entries: &mut dyn Iterator<Item = &KvEntry>,
    ttls: Option<&BTreeMap<Bytes, u32>>,
    out: &mut Vec<u8>,
) -> core::result::Result<(), CodecError> {
    let start = out.len();
    out.extend_from_slice(&CHECKPOINT_MAGIC);
    out.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
    let flags_at = out.len();
    out.extend_from_slice(&0u16.to_le_bytes());
    put_u64(out, meta.term);
    put_u64(out, meta.applied_index);
    put_u64(out, meta.current_rev.get());
    put_u64(out, meta.compacted_rev.get());
    let count_at = out.len();
    put_u64(out, 0);
    let mut count: u64 = 0;
    let mut ttl_records: Vec<(u64, u32)> = Vec::new();
    for e in entries {
        if let Err(err) = put_bytes(out, &e.key).and_then(|()| put_bytes(out, &e.value)) {
            out.truncate(start);
            return Err(err);
        }
        put_u64(out, e.create_rev.get());
        put_u64(out, e.mod_rev.get());
        put_u64(out, e.version);
        if let Some(ttl) = ttls.and_then(|m| m.get(&e.key).copied()).filter(|&t| t > 0) {
            ttl_records.push((count, ttl));
        }
        count = count.saturating_add(1);
    }
    if let Some(slot) = out.get_mut(count_at..count_at + 8) {
        slot.copy_from_slice(&count.to_le_bytes());
    }
    if !ttl_records.is_empty() {
        if let Some(slot) = out.get_mut(flags_at..flags_at + 2) {
            slot.copy_from_slice(&CHECKPOINT_FLAG_TTLS.to_le_bytes());
        }
        put_u64(out, u64::try_from(ttl_records.len()).unwrap_or(u64::MAX));
        for &(entry_idx, ttl_secs) in &ttl_records {
            put_u64(out, entry_idx);
            out.extend_from_slice(&ttl_secs.to_le_bytes());
        }
    }
    let crc = crc32c(out.get(start..).unwrap_or_default());
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Decodes and fully verifies a checkpoint (CRC, header, ascending keys, revision
/// sanity, exact entry count, optional TTL table, no trailing bytes). Never panics.
pub fn decode_checkpoint(buf: &[u8]) -> core::result::Result<Checkpoint, CodecError> {
    let mut r = Reader::checked(buf)?;
    if r.take(4)? != CHECKPOINT_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let version = r.u16()?;
    if version != CHECKPOINT_VERSION_V1 && version != CHECKPOINT_VERSION_V2 {
        return Err(CodecError::BadVersion(version));
    }
    let flags = r.u16()?;
    let has_ttls = parse_checkpoint_flags(version, flags)?;
    let term = r.u64()?;
    let applied_index = r.u64()?;
    let current_rev = Revision(r.u64()?);
    let raw_compacted_rev = Revision(r.u64()?);
    if !checkpoint_revisions_valid(current_rev, raw_compacted_rev) {
        return Err(CodecError::Invalid("checkpoint revisions"));
    }
    // Legacy v1 checkpoints predated `NEVER_COMPACTED` (`0`) and recorded
    // `compacted_rev == INITIAL_REVISION` on an empty store even when no `Compact`
    // was ever committed. Normalize that legacy marker to `NEVER_COMPACTED`, while v2
    // checkpoints preserve an explicit `Compact(INITIAL_REVISION)` verbatim.
    let compacted_rev = if version == CHECKPOINT_VERSION_V1
        && current_rev.get() == INITIAL_REVISION
        && raw_compacted_rev.get() == INITIAL_REVISION
    {
        crate::NEVER_COMPACTED
    } else {
        raw_compacted_rev
    };
    let meta = CheckpointMeta {
        term,
        applied_index,
        current_rev,
        compacted_rev,
    };
    let count = usize::try_from(r.u64()?)
        .ok()
        .ok_or(CodecError::Truncated)?;
    let mut entries: Vec<KvEntry> = Vec::with_capacity(count.min(r.remaining() / MIN_ENTRY_LEN));
    for _ in 0..count {
        let e = KvEntry {
            key: r.bytes()?,
            value: r.bytes()?,
            create_rev: Revision(r.u64()?),
            mod_rev: Revision(r.u64()?),
            version: r.u64()?,
        };
        if !checkpoint_entry_valid(e.create_rev, e.mod_rev, e.version, meta.current_rev) {
            return Err(CodecError::Invalid("checkpoint entry revisions"));
        }
        if entries.last().is_some_and(|p| p.key >= e.key) {
            return Err(CodecError::Invalid(
                "checkpoint keys not strictly ascending",
            ));
        }
        entries.push(e);
    }
    let ttls = if has_ttls {
        let ttl_count = usize::try_from(r.u64()?)
            .ok()
            .ok_or(CodecError::Truncated)?;
        if ttl_count == 0 || ttl_count > entries.len() {
            return Err(CodecError::Invalid("checkpoint ttl count"));
        }
        let mut parsed = Vec::with_capacity(ttl_count.min(r.remaining() / TTL_RECORD_LEN));
        for _ in 0..ttl_count {
            let idx = r.u64()?;
            let ttl_secs = r.u32()?;
            let idx_valid = usize::try_from(idx).is_ok_and(|i| i < entries.len());
            if !idx_valid || ttl_secs == 0 {
                return Err(CodecError::Invalid("checkpoint ttl entry"));
            }
            if parsed.last().is_some_and(|&(prev, _)| prev >= idx) {
                return Err(CodecError::Invalid(
                    "checkpoint ttl indices not strictly ascending",
                ));
            }
            parsed.push((idx, ttl_secs));
        }
        Some(Box::new(parsed))
    } else {
        None
    };
    r.finish()?;
    Ok(Checkpoint {
        meta,
        entries,
        ttls,
    })
}

/// Length of one in-place hard-state mark slot (`crate::ha::persist`, design C of the
/// HA durability ledger): a whole 4 KiB block, so the two slots never share a sector.
pub const MARK_SLOT_LEN: usize = 4096;
/// Length of the two-slot mark file ([`CheckpointStore::read_mark_slots`]).
pub const MARK_FILE_LEN: usize = 2 * MARK_SLOT_LEN;
/// [`MARK_FILE_LEN`] as a file length.
const MARK_FILE_LEN_U64: u64 = 2 * 4096;
/// Name of [`DirCheckpointStore`]'s mark file (never a checkpoint name: listing, pruning
/// and the `.tmp` sweep ignore it).
pub const MARK_FILE_NAME: &str = "hard-state.marks";
/// Temporary name the zero-filled mark file is created under before its `rename`.
const MARK_TMP_NAME: &str = "hard-state.marks.tmp";

/// Byte offset of mark slot `slot` for a `len`-byte write, refusing anything outside it.
fn mark_slot_offset(slot: u8, len: usize) -> io::Result<u64> {
    if slot > 1 || len > MARK_SLOT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mark slot write out of range",
        ));
    }
    Ok(u64::from(slot) * 4096)
}

/// Where checkpoints live. Implementations must make [`Self::publish`] **atomic and
/// durable**: after `Ok`, a power cut never loses the checkpoint; after an error or a
/// crash mid-call, [`Self::list`] shows either nothing new or the complete checkpoint.
///
/// **Binding:** [`crate::RaftCore::open`] binds the handle it recovered from to its own
/// instance ([`Self::bind`]); a [`crate::CheckpointJob`] refuses
/// ([`crate::ErrorKind::ForeignCheckpoint`]) to publish through any handle not bound to
/// the core that began it, so a job of core A can never publish into B's store and mint
/// a token A would accept. Implementations just remember the last owner they were given
/// (`0` = unbound; a fresh or cloned handle is unbound).
pub trait CheckpointStore {
    /// Binds this handle to the [`crate::RaftCore`] instance `owner` (replacing any
    /// earlier binding).
    fn bind(&mut self, owner: u64);
    /// The instance this handle is bound to (`0` = unbound).
    fn bound_owner(&self) -> u64;
    /// Indexes of every published checkpoint (any order; never partial ones).
    fn list(&mut self) -> io::Result<Vec<u64>>;
    /// Raw bytes of the checkpoint at `index`, failing (`InvalidData`) **without
    /// reading it into memory** when it is longer than `max_len` bytes.
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>>;
    /// Reads at most the first `len` bytes of the checkpoint at `index` without loading
    /// the whole file into memory (used when [`Self::read`] reports an oversized file to
    /// distinguish non-checkpoint garbage such as a sparse zero file from an oversized
    /// checkpoint whose format cannot be verified within the memory limit). Default:
    /// `Ok(None)` (caller cannot inspect the header and fails closed).
    fn read_prefix(&mut self, _index: u64, _len: usize) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Atomically and durably publish `bytes` as the checkpoint at `index` (replacing one
    /// already there). A failure after the file may have become visible is reported as an
    /// [`AmbiguousPublish`] ([`is_ambiguous_publish`]); any other error means nothing
    /// became visible.
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()>;
    /// Durably remove the checkpoint at `index` (absent is not an error).
    fn remove(&mut self, index: u64) -> io::Result<()>;
    /// Makes every entry [`Self::list`] reports durable (e.g. `fsync(dir)` after a crash
    /// between a `rename` and its directory `fsync`). Recovery calls it before trusting
    /// any listed checkpoint as the WAL floor. Default: nothing to do.
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Unlinks leftover temporary checkpoint files (`.tmp`) and durably syncs the
    /// directory. Store open calls this **only after** checkpoint and WAL compatibility
    /// validation succeed under the exclusive store lock, so a refused open never mutates
    /// the checkpoint directory. Default: nothing to do.
    fn sweep_tmp(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// `true` when this store holds the two in-place hard-state mark slots
    /// ([`Self::read_mark_slots`], [`Self::write_mark_slot`]). Default: `false` — the HA
    /// writer then keeps publishing its watermark through the sidecar ([`Self::publish`]).
    fn supports_mark_slots(&self) -> bool {
        false
    }
    /// The whole mark file ([`MARK_FILE_LEN`] bytes when intact), or `Ok(None)` when it
    /// does not exist. Never creates or modifies anything. Default: `Ok(None)`.
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Durably writes `bytes` (`<=` [`MARK_SLOT_LEN`]) **in place** at the start of slot
    /// `slot` (`0` or `1`) and returns only once they are durable. The first write
    /// creates the zero-filled file durably first (tmp, `fsync`, `rename`,
    /// `fsync(dir)`); every later write is one in-place write + `fdatasync`, never
    /// touching the other slot. A crash mid-write may tear only this slot. Default:
    /// `Unsupported`.
    fn write_mark_slot(&mut self, _slot: u8, _bytes: &[u8]) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

impl<C: CheckpointStore + ?Sized> CheckpointStore for &mut C {
    fn bind(&mut self, owner: u64) {
        (**self).bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        (**self).bound_owner()
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        (**self).list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        (**self).read(index, max_len)
    }
    fn read_prefix(&mut self, index: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
        (**self).read_prefix(index, len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        (**self).publish(index, bytes)
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        (**self).remove(index)
    }
    fn sync(&mut self) -> io::Result<()> {
        (**self).sync()
    }
    fn sweep_tmp(&mut self) -> io::Result<()> {
        (**self).sweep_tmp()
    }
    fn supports_mark_slots(&self) -> bool {
        (**self).supports_mark_slots()
    }
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        (**self).read_mark_slots()
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        (**self).write_mark_slot(slot, bytes)
    }
}

/// Every file a cold copy of `store` must carry, in restore order: the mark file
/// ([`MARK_FILE_NAME`]) first when it exists, then every published checkpoint
/// ([`checkpoint_file_name`]) by ascending index. The HA hard-state sidecar
/// (`crate::ha::persist::HARD_STATE_INDEX`, `u64::MAX`) therefore comes last, so a
/// restore that follows this order never makes an `"HK"` sidecar visible before the mark
/// file it requires. In-flight `.tmp` files are never listed.
///
/// This is the one shared list for backup / restore tooling: the mark file is not a
/// checkpoint ([`CheckpointStore::list`] never returns it), so a copy of only the listed
/// checkpoints drops it, and an `"HK"` replica restored from that copy fails closed
/// (`CheckpointCorrupt`). `crate::ha::backup::copy_snapshot_store` copies exactly these.
pub fn durable_file_names(store: &mut dyn CheckpointStore) -> io::Result<Vec<String>> {
    let mut indexes = store.list()?;
    indexes.sort_unstable();
    let mut names = Vec::with_capacity(indexes.len() + 1);
    if store.read_mark_slots()?.is_some() {
        names.push(MARK_FILE_NAME.to_owned());
    }
    names.extend(indexes.into_iter().map(|i| checkpoint_file_name(i, false)));
    Ok(names)
}

/// Payload of the `io::Error` a [`CheckpointStore::publish`] returns when it failed
/// **after** the new file may already have become visible under its final name (the
/// `rename` succeeded, the directory `fsync` failed): unlike a failure before the
/// `rename`, the published bytes may be what the next open recovers. Callers that rely
/// on "failed ⇒ not published" (an installed HA snapshot whose WAL reset marker must
/// follow it) must treat it as fatal ([`is_ambiguous_publish`]).
#[derive(Debug)]
pub struct AmbiguousPublish(pub io::Error);

impl core::fmt::Display for AmbiguousPublish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "publish failed after the file became visible: {}",
            self.0
        )
    }
}

impl std::error::Error for AmbiguousPublish {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Wraps a post-`rename` publish failure as an [`AmbiguousPublish`] (same `kind`).
#[cold]
#[inline(never)]
#[must_use]
pub fn ambiguous_publish(cause: io::Error) -> io::Error {
    io::Error::new(cause.kind(), AmbiguousPublish(cause))
}

/// `true` when a [`CheckpointStore::publish`] error may have left the file visible.
#[must_use]
pub fn is_ambiguous_publish(e: &io::Error) -> bool {
    matches!(e.get_ref(), Some(inner) if inner.is::<AmbiguousPublish>())
}

#[derive(Debug)]
struct TooLarge;

impl core::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("checkpoint exceeds max_checkpoint_bytes")
    }
}

impl std::error::Error for TooLarge {}

/// The `InvalidData` error of a checkpoint longer than the configured bound.
#[cold]
#[inline(never)]
pub(crate) fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, TooLarge)
}

fn is_too_large(e: &io::Error) -> bool {
    matches!(e.get_ref(), Some(inner) if inner.is::<TooLarge>())
}

/// Volatile in-memory checkpoint store (unit tests; never durable).
#[derive(Debug, Default)]
pub struct MemCheckpointStore {
    files: std::collections::BTreeMap<u64, Vec<u8>>,
    owner: u64,
    /// The two-slot mark file ([`CheckpointStore::read_mark_slots`]), if created.
    marks: Option<Vec<u8>>,
}

impl Clone for MemCheckpointStore {
    /// A copy is a different store: it starts unbound.
    fn clone(&self) -> Self {
        MemCheckpointStore {
            files: self.files.clone(),
            owner: 0,
            marks: self.marks.clone(),
        }
    }
}

impl MemCheckpointStore {
    /// Mutable raw bytes of a checkpoint (corruption tests).
    pub fn bytes_mut(&mut self, index: u64) -> Option<&mut Vec<u8>> {
        self.files.get_mut(&index)
    }

    /// Mutable raw bytes of the mark file (torn-write / corruption tests).
    pub fn marks_mut(&mut self) -> Option<&mut Vec<u8>> {
        self.marks.as_mut()
    }

    /// Deletes the mark file (deletion tests).
    pub fn remove_marks(&mut self) {
        self.marks = None;
    }
}

impl CheckpointStore for MemCheckpointStore {
    fn bind(&mut self, owner: u64) {
        self.owner = owner;
    }
    fn bound_owner(&self) -> u64 {
        self.owner
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        Ok(self.files.keys().copied().collect())
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        let f = self
            .files
            .get(&index)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if u64::try_from(f.len()).unwrap_or(u64::MAX) > max_len {
            return Err(too_large());
        }
        Ok(f.clone())
    }
    fn read_prefix(&mut self, index: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
        let f = self
            .files
            .get(&index)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let take = f.len().min(len);
        Ok(Some(f.get(..take).unwrap_or_default().to_vec()))
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        self.files.insert(index, bytes.to_vec());
        Ok(())
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        self.files.remove(&index);
        Ok(())
    }
    fn supports_mark_slots(&self) -> bool {
        true
    }
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.marks.clone())
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        let off = usize::try_from(mark_slot_offset(slot, bytes.len())?)
            .map_err(|_overflow| io::Error::from(io::ErrorKind::InvalidInput))?;
        let file = self.marks.get_or_insert_with(|| vec![0u8; MARK_FILE_LEN]);
        let dst = file
            .get_mut(off..off + bytes.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        dst.copy_from_slice(bytes);
        Ok(())
    }
}

const NAME_PREFIX: &str = "checkpoint-";
const CHK_SUFFIX: &str = ".chk";
const TMP_SUFFIX: &str = ".tmp";

/// Canonical file name: `checkpoint-<20-digit index>.chk` (sorts by index).
#[must_use]
pub fn checkpoint_file_name(index: u64, tmp: bool) -> String {
    let suffix = if tmp { TMP_SUFFIX } else { CHK_SUFFIX };
    format!("{NAME_PREFIX}{index:020}{suffix}")
}

/// Parses a canonical name back to `(index, is_tmp)`.
#[must_use]
pub fn parse_checkpoint_file_name(name: &str) -> Option<(u64, bool)> {
    let rest = name.strip_prefix(NAME_PREFIX)?;
    let (digits, tmp) = if let Some(d) = rest.strip_suffix(CHK_SUFFIX) {
        (d, false)
    } else {
        (rest.strip_suffix(TMP_SUFFIX)?, true)
    };
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().map(|i| (i, tmp))
}

/// Real-filesystem [`CheckpointStore`]: tmp + `sync_all` + `rename` + `fsync(dir)`.
///
/// **Descriptor-pinned** (Astra 6.2 R4 P1-2): the checkpoint directory is opened **once**
/// into an fd and every later operation — listing, reading, creating the temp file,
/// `fsync`ing it, the `rename` into place, `unlink`, the directory `fsync` — runs
/// `*at(2)` relative to that fd (`O_NOFOLLOW` on every name). No path is ever resolved
/// again for the store's lifetime, so re-pointing an ancestor symlink alias (voter A →
/// voter B) can never make a live store publish A's checkpoints into B's directory.
///
/// Blocking I/O: only ever called from the store's dedicated checkpoint / writer OS
/// threads or from synchronous open, never inside an `async fn`.
#[derive(Debug)]
pub struct DirCheckpointStore {
    /// Diagnostics only (never resolved after open).
    dir: PathBuf,
    fd: OwnedFd,
    owner: u64,
    /// The mark file, opened read-write on the first [`CheckpointStore::write_mark_slot`].
    mark: Option<File>,
}

/// [`DirCheckpointStore::open_with`] options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirCheckpointOptions {
    /// Permit a volatile filesystem (`tmpfs` / `ramfs`) — in-memory tests only, never
    /// in production. Mirrors [`rk_wal::LinuxStoreConfig::allow_volatile`]; the
    /// production [`crate::RaftStore::open_linux`] applies the WAL's setting to both.
    pub allow_volatile: bool,
}

const FILE_RDONLY: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

impl DirCheckpointStore {
    /// [`Self::open_with`] with the default options (a volatile filesystem is refused).
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with(dir, DirCheckpointOptions::default())
    }

    /// Creates the **leaf** `dir` durably, exactly like `rk-wal` creates its WAL directory
    /// ([`rk_wal::device::create_dir_durable`]): `dir`'s immediate parent must already
    /// exist (no recursive `mkdir -p`, whose intermediate ancestors could survive a crash
    /// unsynced and would never be re-synced on retry), and that parent is **always**
    /// re-`fsync`ed — also when `dir` already exists, because an earlier `mkdir` may have
    /// crashed before its parent `fsync`. Then opens it (`O_NOFOLLOW`) **once** and
    /// continues as [`Self::open_pinned`].
    pub fn open_with(dir: impl Into<PathBuf>, opts: DirCheckpointOptions) -> Result<Self> {
        let dir = dir.into();
        rk_wal::device::create_dir_durable(&dir)
            .map_err(|e| crate::error::wal_err("checkpoint dir creation", e))?;
        let fd = rk_wal::device::open_dir(&dir)
            .map_err(|e| crate::error::wal_err("open checkpoint dir", e))?;
        Self::open_pinned(fd, dir, opts)
    }

    /// Takes the **already opened** checkpoint directory `fd` (`display` only names it in
    /// diagnostics; it is never resolved): refuses a volatile filesystem unless
    /// `opts.allow_volatile` ([`ErrorKind::VolatileFs`]) and `fsync`s the directory so a
    /// `.chk` whose `rename` was not yet durable when a previous run crashed is durable
    /// before recovery trusts it as the WAL floor. The caller owns the leaf's durable
    /// creation (its parent `fsync`).
    ///
    /// Leftover `.tmp` files are **not** unlinked here: call [`CheckpointStore::sweep_tmp`]
    /// only after checkpoint and WAL format validation succeed under the exclusive store
    /// lock so a refused open never modifies the checkpoint directory.
    pub fn open_pinned(
        fd: OwnedFd,
        display: impl Into<PathBuf>,
        opts: DirCheckpointOptions,
    ) -> Result<Self> {
        let fs = rk_wal::device::fs_kind(&fd)
            .map_err(|e| crate::error::wal_err("checkpoint dir filesystem", e))?;
        if fs.is_volatile() && !opts.allow_volatile {
            return Err(crate::error::err(
                ErrorKind::VolatileFs,
                "volatile filesystem (tmpfs/ramfs) cannot host durable checkpoints",
            ));
        }
        let store = Self {
            dir: display.into(),
            fd,
            owner: 0,
            mark: None,
        };
        store
            .sync_dir()
            .map_err(|e| io_err("fsync checkpoint dir", e))?;
        Ok(store)
    }

    /// The directory as it was named when opened (diagnostics only: the store never
    /// resolves it again).
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The pinned directory fd every operation runs relative to.
    #[must_use]
    pub fn dir_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Every canonical checkpoint name in the pinned directory as `(name, is_tmp)`.
    fn names(&self) -> io::Result<Vec<(String, bool)>> {
        let mut out = Vec::new();
        for entry in Dir::read_from(&self.fd)? {
            let entry = entry?;
            if let Some((_, tmp)) = entry
                .file_name()
                .to_str()
                .ok()
                .and_then(parse_checkpoint_file_name)
            {
                if let Ok(name) = entry.file_name().to_str() {
                    out.push((name.to_owned(), tmp));
                }
            }
        }
        Ok(out)
    }

    fn unlink(&self, name: &str) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(&self.fd, name, AtFlags::empty())?)
    }

    fn sync_dir(&self) -> io::Result<()> {
        Ok(rustix::fs::fsync(&self.fd)?)
    }

    /// Opens the existing mark file read-write, or creates it zero-filled and durable
    /// (tmp + `sync_all` + `rename` + `fsync(dir)`, so it never exists with a partial
    /// length). An existing file of any other length or type is refused (`InvalidData`).
    fn open_or_create_marks(&self) -> io::Result<File> {
        let rw = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match rustix::fs::openat(&self.fd, MARK_FILE_NAME, rw, Mode::empty()) {
            Ok(fd) => return checked_mark_file(File::from(fd)),
            Err(e) if e == rustix::io::Errno::NOENT => {}
            Err(e) => return Err(e.into()),
        }
        // A `.tmp` left by a crashed creation is never read: replace it.
        match self.unlink(MARK_TMP_NAME) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut tmp = File::from(rustix::fs::openat(
            &self.fd,
            MARK_TMP_NAME,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        tmp.write_all(&[0u8; MARK_FILE_LEN])?;
        tmp.sync_all()?;
        drop(tmp);
        rustix::fs::renameat(&self.fd, MARK_TMP_NAME, &self.fd, MARK_FILE_NAME)?;
        self.sync_dir()?;
        let fd = rustix::fs::openat(&self.fd, MARK_FILE_NAME, rw, Mode::empty())?;
        checked_mark_file(File::from(fd))
    }
}

/// `f` if it is a regular file of exactly [`MARK_FILE_LEN`] bytes, else `InvalidData`.
fn checked_mark_file(f: File) -> io::Result<File> {
    let m = f.metadata()?;
    if !m.is_file() || m.len() != MARK_FILE_LEN_U64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hard-state mark file is not a regular file of the mark length",
        ));
    }
    Ok(f)
}

impl CheckpointStore for DirCheckpointStore {
    fn bind(&mut self, owner: u64) {
        self.owner = owner;
    }
    fn bound_owner(&self) -> u64 {
        self.owner
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        Ok(self
            .names()?
            .into_iter()
            .filter(|(_, tmp)| !tmp)
            .filter_map(|(n, _)| parse_checkpoint_file_name(&n).map(|(i, _)| i))
            .collect())
    }

    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        let name = checkpoint_file_name(index, false);
        let f = File::from(rustix::fs::openat(
            &self.fd,
            name.as_str(),
            FILE_RDONLY,
            Mode::empty(),
        )?);
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint is not a regular file",
            ));
        }
        let len = m.len();
        if len > max_len {
            return Err(too_large());
        }
        let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        f.take(max_len.saturating_add(1)).read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_len {
            // Grew between `metadata` and the read: still bounded by `take`.
            return Err(too_large());
        }
        Ok(buf)
    }

    fn read_prefix(&mut self, index: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
        let name = checkpoint_file_name(index, false);
        let f = File::from(rustix::fs::openat(
            &self.fd,
            name.as_str(),
            FILE_RDONLY,
            Mode::empty(),
        )?);
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint is not a regular file",
            ));
        }
        let want = u64::try_from(len).unwrap_or(u64::MAX);
        let cap = len.min(usize::try_from(m.len()).unwrap_or(len));
        let mut buf = Vec::with_capacity(cap);
        f.take(want).read_to_end(&mut buf)?;
        Ok(Some(buf))
    }

    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        let tmp = checkpoint_file_name(index, true);
        let target = checkpoint_file_name(index, false);
        // Astra 6.2 R5 P1-4: exclusive creation, never `O_TRUNC` — a `.tmp` name that is
        // already occupied (e.g. hard-linked to a durable `.chk` after the startup sweep)
        // fails with `EEXIST` instead of truncating that inode.
        let mut f = File::from(rustix::fs::openat(
            &self.fd,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        let replaced =
            rustix::fs::statat(&self.fd, target.as_str(), AtFlags::SYMLINK_NOFOLLOW).is_ok();
        let written = f
            .write_all(bytes)
            .and_then(|()| f.sync_all())
            .and_then(|()| {
                rustix::fs::renameat(&self.fd, tmp.as_str(), &self.fd, target.as_str())
                    .map_err(io::Error::from)
            });
        drop(f);
        if let Err(e) = written {
            // The `.tmp` is ours (created `O_EXCL`): unlink it so a retry can recreate it.
            drop(self.unlink(&tmp));
            return Err(e);
        }
        self.sync_dir().map_err(|e| {
            // The file is visible (maybe durably): roll a brand-new one back, best effort.
            // Even a rollback that seems to succeed cannot prove the rename never reached
            // the media after a failed directory `fsync`, so the error stays ambiguous.
            if !replaced {
                drop(self.unlink(&target));
                drop(self.sync_dir());
            }
            ambiguous_publish(e)
        })
    }

    fn remove(&mut self, index: u64) -> io::Result<()> {
        match self.unlink(&checkpoint_file_name(index, false)) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_dir()
    }

    fn sweep_tmp(&mut self) -> io::Result<()> {
        let mut swept = false;
        for (name, is_tmp) in self.names()? {
            if is_tmp {
                self.unlink(&name)?;
                swept = true;
            }
        }
        if swept {
            self.sync_dir()?;
        }
        Ok(())
    }

    fn supports_mark_slots(&self) -> bool {
        true
    }

    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        let fd = match rustix::fs::openat(&self.fd, MARK_FILE_NAME, FILE_RDONLY, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) if e == rustix::io::Errno::NOENT => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let f = checked_mark_file(File::from(fd))?;
        let mut buf = Vec::with_capacity(MARK_FILE_LEN);
        f.take(MARK_FILE_LEN_U64.saturating_add(1))
            .read_to_end(&mut buf)?;
        Ok(Some(buf))
    }

    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        let off = mark_slot_offset(slot, bytes.len())?;
        if self.mark.is_none() {
            self.mark = Some(self.open_or_create_marks()?);
        }
        let Some(f) = self.mark.as_ref() else {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        };
        f.write_all_at(bytes, off)?;
        // In place inside a preallocated file: no size or name change, so `fdatasync`
        // makes it durable without a directory `fsync`.
        f.sync_data()
    }
}

/// Verifies the trailing CRC32C and header format (magic, version, flags) of a
/// checkpoint buffer without allocating or decoding its entry table.
pub(crate) fn check_checkpoint_format(buf: &[u8]) -> core::result::Result<(), CodecError> {
    let mut r = Reader::checked(buf)?;
    if r.take(4)? != CHECKPOINT_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let version = r.u16()?;
    if version != CHECKPOINT_VERSION_V1 && version != CHECKPOINT_VERSION_V2 {
        return Err(CodecError::BadVersion(version));
    }
    let flags = r.u16()?;
    let _has_ttls = parse_checkpoint_flags(version, flags)?;
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn unsupported_checkpoint_format(e: CodecError) -> crate::error::Error {
    codec_err(
        ErrorKind::UnsupportedFormat,
        "checkpoint was written in another on-disk format (a newer RustKube); \
         refusing to start (nothing modified): run the newer binary again, or \
         restore a snapshot taken with this version (this build reads checkpoint \
         format v1-v2)",
        e,
    )
}

/// What [`load_latest`] found.
#[derive(Debug, Default)]
pub struct LoadedCheckpoints {
    /// The newest checkpoint that decoded and verified.
    pub latest: Option<Checkpoint>,
    /// Indexes of the newest `retain` checkpoints that verified (descending).
    pub retained_valid: Vec<u64>,
    /// Published checkpoints skipped because they failed verification or could not be
    /// read (newest first).
    pub skipped: Vec<u64>,
    /// Checkpoints older than every retained one (descending): prunable after open
    /// verifies that none of them carries an unsupported on-disk format.
    pub stale: Vec<u64>,
}

/// HA snapshot envelope magic (`"RKHS"`): checked during bounded oversize peeks so an
/// oversized HA snapshot is never misclassified as non-checkpoint garbage.
const HA_SNAPSHOT_MAGIC: [u8; 4] = *b"RKHS";

enum ReadOutcome {
    Bytes(Vec<u8>),
    Missing,
    OversizeNonCheckpoint,
}

fn read_for_scan(
    store: &mut dyn CheckpointStore,
    index: u64,
    max_bytes: u64,
) -> Result<ReadOutcome> {
    match store.read(index, max_bytes) {
        Ok(raw) => Ok(ReadOutcome::Bytes(raw)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ReadOutcome::Missing),
        Err(e) if is_too_large(&e) => match store.read_prefix(index, 8) {
            Ok(Some(prefix))
                if prefix.get(..4) != Some(&CHECKPOINT_MAGIC)
                    && prefix.get(..4) != Some(&HA_SNAPSHOT_MAGIC) =>
            {
                Ok(ReadOutcome::OversizeNonCheckpoint)
            }
            Ok(_) => Err(io_err(
                "checkpoint exceeds max_checkpoint_bytes; refusing open without modifying \
                 checkpoints",
                e,
            )),
            Err(pe) if pe.kind() == io::ErrorKind::NotFound => Ok(ReadOutcome::Missing),
            Err(pe) => Err(io_err("read checkpoint header", pe)),
        },
        Err(e) => Err(io_err("read checkpoint", e)),
    }
}

/// Picks the highest-index checkpoint that reads and verifies, skipping genuinely corrupt
/// ones (and non-checkpoint oversized files proven by an 8-byte header peek without
/// exceeding `max_bytes`), and collects the newest `retain` (at least one) valid
/// checkpoints. Every checkpoint on disk — including ones outside the retention window —
/// has its CRC and format header checked so a valid-CRC future-version or unknown-flag
/// checkpoint always refuses startup with [`ErrorKind::UnsupportedFormat`] before anything
/// is synced, pruned or written. Any file whose format cannot be established (read error or
/// oversized file carrying checkpoint/snapshot magic) also fails closed without modifying
/// or deleting any file.
pub fn load_latest(
    store: &mut dyn CheckpointStore,
    retain: usize,
    max_bytes: u64,
) -> Result<LoadedCheckpoints> {
    let mut all = store.list().map_err(|e| io_err("list checkpoints", e))?;
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.dedup();
    let keep = retain.max(1);
    let mut out = LoadedCheckpoints::default();
    for index in all {
        let raw = match read_for_scan(store, index, max_bytes)? {
            ReadOutcome::Bytes(raw) => raw,
            ReadOutcome::Missing => continue,
            ReadOutcome::OversizeNonCheckpoint => {
                if out.retained_valid.len() >= keep {
                    out.stale.push(index);
                } else {
                    out.skipped.push(index);
                }
                continue;
            }
        };
        if out.retained_valid.len() >= keep {
            match check_checkpoint_format(&raw) {
                Err(e) if e.is_unsupported_format() => {
                    return Err(unsupported_checkpoint_format(e));
                }
                Ok(()) | Err(_) => {}
            }
            out.stale.push(index);
            continue;
        }
        match decode_checkpoint(&raw) {
            Err(e) if e.is_unsupported_format() => {
                return Err(unsupported_checkpoint_format(e));
            }
            Ok(c) if c.meta.applied_index == index => {
                out.retained_valid.push(index);
                if out.latest.is_none() {
                    out.latest = Some(c);
                }
            }
            _ => out.skipped.push(index),
        }
    }
    Ok(out)
}

/// Reads and decodes the checkpoint at `index`, bounded by `max_bytes` (helper for
/// tools and tests).
pub fn read_checkpoint(
    store: &mut dyn CheckpointStore,
    index: u64,
    max_bytes: u64,
) -> Result<Checkpoint> {
    let raw = store
        .read(index, max_bytes)
        .map_err(|e| io_err("read checkpoint", e))?;
    let c = decode_checkpoint(&raw).map_err(|e| {
        if e.is_unsupported_format() {
            unsupported_checkpoint_format(e)
        } else {
            codec_err(ErrorKind::CheckpointCorrupt, "decode checkpoint", e)
        }
    })?;
    Ok(c)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use proptest::prelude::*;

    use super::*;

    fn entries_strategy() -> impl Strategy<Value = Vec<KvEntry>> {
        prop::collection::btree_map(
            prop::collection::vec(any::<u8>(), 0..24),
            (
                prop::collection::vec(any::<u8>(), 0..64),
                1u64..1000,
                0u64..1000,
                1u64..50,
            ),
            0..24,
        )
        .prop_map(|m| {
            m.into_iter()
                .map(|(k, (v, c, d, ver))| KvEntry {
                    key: Bytes::from(k),
                    value: Bytes::from(v),
                    create_rev: Revision(INITIAL_REVISION + c),
                    mod_rev: Revision(INITIAL_REVISION + c + d),
                    version: ver,
                })
                .collect()
        })
    }

    fn meta(index: u64) -> CheckpointMeta {
        CheckpointMeta {
            term: 3,
            applied_index: index,
            current_rev: Revision(INITIAL_REVISION + 5000),
            compacted_rev: Revision(INITIAL_REVISION + 10),
        }
    }

    fn encode(m: &CheckpointMeta, es: &[KvEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_checkpoint(m, &mut es.iter(), &mut out).unwrap();
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        #[test]
        fn checkpoint_round_trips(es in entries_strategy(), idx in 1u64..1 << 40) {
            let raw = encode(&meta(idx), &es);
            let c = decode_checkpoint(&raw).unwrap();
            prop_assert_eq!(c.meta, meta(idx));
            prop_assert_eq!(c.entries, es);
        }

        #[test]
        fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..512)) {
            drop(decode_checkpoint(&raw));
        }

        #[test]
        fn corruption_is_detected(es in entries_strategy(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
            let raw = encode(&meta(7), &es);
            let i = at.index(raw.len());
            let mut bad = raw.clone();
            bad[i] ^= 1 << bit;
            prop_assert!(decode_checkpoint(&bad).is_err());
            prop_assert!(decode_checkpoint(&raw[..i]).is_err());
        }
    }

    #[test]
    fn names_round_trip_and_reject_junk() {
        assert_eq!(
            checkpoint_file_name(42, false),
            "checkpoint-00000000000000000042.chk"
        );
        assert_eq!(
            parse_checkpoint_file_name(&checkpoint_file_name(u64::MAX, true)),
            Some((u64::MAX, true))
        );
        for junk in [
            "checkpoint-42.chk",
            "checkpoint-0000000000000000004x.chk",
            "checkpoint-00000000000000000042.chk~",
            "seg-00000000.wal",
        ] {
            assert_eq!(parse_checkpoint_file_name(junk), None, "{junk}");
        }
    }

    #[test]
    fn load_latest_skips_corrupt_and_reports_retained() {
        let mut s = MemCheckpointStore::default();
        for idx in [5u64, 9, 12] {
            s.publish(idx, &encode(&meta(idx), &[])).unwrap();
        }
        s.bytes_mut(12).unwrap()[10] ^= 1;
        let l = load_latest(&mut s, 2, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        assert_eq!(l.latest.unwrap().meta.applied_index, 9);
        assert_eq!(l.skipped, vec![12]);
        // Retention counts *valid* checkpoints: a corrupt newest one never shrinks the
        // window (it would let the WAL floor jump past a checkpoint the next open uses).
        assert_eq!(l.retained_valid, vec![9, 5]);
        assert!(l.stale.is_empty());
        let l = load_latest(&mut s, 1, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        assert_eq!(l.retained_valid, vec![9]);
        assert_eq!(l.stale, vec![5]);
        // A checkpoint stored under the wrong index is rejected.
        let raw = encode(&meta(1), &[]);
        s.publish(20, &raw).unwrap();
        assert_eq!(
            load_latest(&mut s, 1, DEFAULT_MAX_CHECKPOINT_BYTES)
                .unwrap()
                .skipped,
            vec![20, 12]
        );
    }

    const VOLATILE_OK: DirCheckpointOptions = DirCheckpointOptions {
        allow_volatile: true,
    };

    #[test]
    fn dir_store_publishes_atomically_and_sweeps_tmp() {
        let dir = std::env::temp_dir().join(format!("rk-raft-ckpt-unit-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        s.publish(3, b"abc").unwrap();
        fs::write(dir.join(checkpoint_file_name(4, true)), b"torn").unwrap();
        assert_eq!(s.list().unwrap(), vec![3]);
        drop(s);
        // Re-opening an existing directory re-syncs it without unlinking `.tmp` files
        // until `sweep_tmp` runs after compatibility validation succeeds.
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        assert!(dir.join(checkpoint_file_name(4, true)).exists());
        s.sweep_tmp().unwrap();
        assert!(!dir.join(checkpoint_file_name(4, true)).exists());
        assert_eq!(s.read(3, 3).unwrap(), b"abc");
        // Bounded read: a file over the limit is refused before being read.
        let e = s.read(3, 2).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        s.sync().unwrap();
        s.remove(3).unwrap();
        s.remove(3).unwrap();
        assert!(s.list().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Astra 6.2 R4 P1-2: the store is opened through a symlink alias `link -> a`; the
    /// alias is re-pointed at `b` afterwards. Every later publish, list, read, remove and
    /// directory `fsync` runs relative to the pinned fd: nothing ever lands in `b`.
    #[test]
    fn pinned_dir_store_never_follows_a_rotated_alias() {
        let root = std::env::temp_dir().join(format!("rk-raft-ckpt-pin-{}", std::process::id()));
        drop(fs::remove_dir_all(&root));
        let (a, b) = (root.join("a"), root.join("b"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let mut s = DirCheckpointStore::open_with(link.join("ckpt"), VOLATILE_OK).unwrap();
        fs::create_dir(b.join("ckpt")).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&b, &link).unwrap();
        s.publish(7, b"seven").unwrap();
        s.publish(9, b"nine").unwrap();
        s.remove(7).unwrap();
        s.sync().unwrap();
        assert_eq!(s.list().unwrap(), vec![9]);
        assert_eq!(s.read(9, 64).unwrap(), b"nine");
        assert!(
            a.join("ckpt")
                .join(checkpoint_file_name(9, false))
                .is_file()
        );
        assert_eq!(
            fs::read_dir(b.join("ckpt")).unwrap().count(),
            0,
            "b untouched"
        );
        // A symlink planted under a checkpoint name is never followed.
        std::os::unix::fs::symlink(
            a.join("ckpt").join(checkpoint_file_name(9, false)),
            a.join("ckpt").join(checkpoint_file_name(11, false)),
        )
        .unwrap();
        assert!(s.read(11, 64).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Astra 6.2 R5 P1-4: a `.tmp` publication name hard-linked to a durable `.chk`
    /// after the startup sweep makes `publish` fail with `EEXIST` — never `O_TRUNC` the
    /// shared inode — and leaves the durable checkpoint's bytes intact.
    #[test]
    fn publish_never_truncates_a_hard_linked_tmp_name() {
        let dir = std::env::temp_dir().join(format!("rk-raft-ckpt-excl-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        let durable = encode(&meta(5), &[]);
        s.publish(5, &durable).unwrap();
        let chk = dir.join(checkpoint_file_name(5, false));
        let tmp = dir.join(checkpoint_file_name(9, true));
        fs::hard_link(&chk, &tmp).unwrap();
        let e = s.publish(9, &encode(&meta(9), &[])).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(fs::read(&chk).unwrap(), durable, "durable bytes intact");
        assert_eq!(fs::read(&tmp).unwrap(), durable, "planted link untouched");
        assert_eq!(s.list().unwrap(), vec![5]);
        fs::remove_file(&tmp).unwrap();
        s.publish(9, &encode(&meta(9), &[])).unwrap();
        assert_eq!(fs::read(&chk).unwrap(), durable);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Design C mark slots on a real directory: created zero-filled on the first write,
    /// written in place (the other slot untouched), invisible to listing and the `.tmp`
    /// sweep, and an existing file of the wrong length is refused, never resized.
    #[test]
    fn dir_mark_slots_write_in_place_and_stay_out_of_the_listing() {
        let dir = std::env::temp_dir().join(format!("rk-raft-ckpt-marks-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        assert!(s.supports_mark_slots());
        assert_eq!(s.read_mark_slots().unwrap(), None);
        // A `.tmp` of a crashed creation is replaced, never read.
        fs::write(dir.join(MARK_TMP_NAME), b"junk").unwrap();
        s.write_mark_slot(1, b"second").unwrap();
        assert!(!dir.join(MARK_TMP_NAME).exists());
        s.write_mark_slot(0, b"first").unwrap();
        let file = s.read_mark_slots().unwrap().unwrap();
        assert_eq!(file.len(), MARK_FILE_LEN);
        assert_eq!(&file[..5], b"first");
        assert!(file[5..MARK_SLOT_LEN].iter().all(|&b| b == 0));
        assert_eq!(&file[MARK_SLOT_LEN..MARK_SLOT_LEN + 6], b"second");
        assert!(file[MARK_SLOT_LEN + 6..].iter().all(|&b| b == 0));
        // In place: rewriting slot 0 leaves slot 1 alone.
        s.write_mark_slot(0, b"FIRST").unwrap();
        let again = s.read_mark_slots().unwrap().unwrap();
        assert_eq!(&again[..5], b"FIRST");
        assert_eq!(&again[MARK_SLOT_LEN..], &file[MARK_SLOT_LEN..]);
        assert!(s.write_mark_slot(2, b"x").is_err());
        assert!(s.write_mark_slot(0, &[1u8; MARK_SLOT_LEN + 1]).is_err());
        s.sweep_tmp().unwrap();
        assert!(s.list().unwrap().is_empty());
        // A reopened handle reads the same bytes.
        drop(s);
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        assert_eq!(s.read_mark_slots().unwrap().unwrap(), again);
        // A mark file of another length (truncated by hand) is refused, never resized.
        drop(s);
        let f = fs::OpenOptions::new()
            .write(true)
            .open(dir.join(MARK_FILE_NAME))
            .unwrap();
        f.set_len(100).unwrap();
        drop(f);
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        assert_eq!(
            s.read_mark_slots().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            s.write_mark_slot(0, b"x").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The in-memory mark slots behave like the directory's, and a clone (a crash image)
    /// carries them.
    #[test]
    fn mem_mark_slots_match_the_directory_semantics() {
        let mut s = MemCheckpointStore::default();
        assert!(s.supports_mark_slots());
        assert_eq!(s.read_mark_slots().unwrap(), None);
        s.write_mark_slot(1, b"b").unwrap();
        s.write_mark_slot(0, b"a").unwrap();
        let file = s.read_mark_slots().unwrap().unwrap();
        assert_eq!(file.len(), MARK_FILE_LEN);
        assert_eq!((file[0], file[MARK_SLOT_LEN]), (b'a', b'b'));
        assert!(s.write_mark_slot(2, b"x").is_err());
        let mut image = s.clone();
        assert_eq!(image.read_mark_slots().unwrap(), Some(file));
        image.remove_marks();
        assert_eq!(image.read_mark_slots().unwrap(), None);
        assert!(s.list().unwrap().is_empty());
    }

    #[test]
    fn huge_sparse_checkpoint_falls_back_without_reading_it() {
        let dir = std::env::temp_dir().join(format!("rk-raft-ckpt-huge-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let mut s = DirCheckpointStore::open_with(&dir, VOLATILE_OK).unwrap();
        s.publish(5, &encode(&meta(5), &[])).unwrap();
        // A sparse 64 GiB "checkpoint": reading it would exhaust memory.
        let huge = File::create(dir.join(checkpoint_file_name(9, false))).unwrap();
        huge.set_len(64 << 30).unwrap();
        drop(huge);
        let l = load_latest(&mut s, 2, 1 << 20).unwrap();
        assert_eq!(l.latest.unwrap().meta.applied_index, 5);
        assert_eq!(l.skipped, vec![9]);
        let e = read_checkpoint(&mut s, 9, 1 << 20).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_ceiling_matches_the_write_path() {
        let e = KvEntry {
            key: Bytes::from_static(b"/k"),
            value: Bytes::new(),
            create_rev: Revision(INITIAL_REVISION + 1),
            mod_rev: Revision(INITIAL_REVISION + 1),
            version: MAX_KEY_VERSION,
        };
        // The highest version a write can commit decodes …
        let raw = encode(&meta(1), core::slice::from_ref(&e));
        assert_eq!(decode_checkpoint(&raw).unwrap().entries, vec![e.clone()]);
        // … one past it never does.
        let raw = encode(
            &meta(1),
            &[KvEntry {
                version: u64::MAX,
                ..e
            }],
        );
        assert!(matches!(
            decode_checkpoint(&raw),
            Err(CodecError::Invalid(_))
        ));
    }

    #[test]
    fn leaf_dir_requires_an_existing_parent() {
        let root = std::env::temp_dir().join(format!("rk-raft-ckpt-leaf-{}", std::process::id()));
        drop(fs::remove_dir_all(&root));
        // No recursive creation: a missing parent is refused, nothing created.
        let e = DirCheckpointStore::open_with(root.join("ckpt"), VOLATILE_OK).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Wal, "{e}");
        assert!(!root.exists());
        fs::create_dir(&root).unwrap();
        let s = DirCheckpointStore::open_with(root.join("ckpt"), VOLATILE_OK).unwrap();
        assert_eq!(s.bound_owner(), 0, "a fresh handle is unbound");
        assert!(root.join("ckpt").is_dir());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ambiguous_publish_errors_are_told_apart() {
        let plain = io::Error::other("ENOSPC before rename");
        assert!(!is_ambiguous_publish(&plain));
        let amb = ambiguous_publish(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(is_ambiguous_publish(&amb));
        assert_eq!(amb.kind(), io::ErrorKind::PermissionDenied);
        // Wrapped into the crate error, the payload is still recognizable.
        let e = io_err("publish snapshot", amb);
        assert!(e.io().is_some_and(is_ambiguous_publish));
    }

    #[test]
    fn mem_store_bounds_reads() {
        let mut s = MemCheckpointStore::default();
        s.publish(1, &[0u8; 100]).unwrap();
        assert_eq!(s.read(1, 100).unwrap().len(), 100);
        assert_eq!(
            s.read(1, 99).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn version_v1_normalizes_empty_compacted_rev_while_v2_preserves_explicit_initial() {
        let initial = Revision(INITIAL_REVISION);
        let empty_explicit = CheckpointMeta {
            term: 1,
            applied_index: 1,
            current_rev: initial,
            compacted_rev: initial,
        };
        let v2_raw = encode(&empty_explicit, &[]);
        assert_eq!(
            u16::from_le_bytes([v2_raw[4], v2_raw[5]]),
            CHECKPOINT_VERSION_V2
        );
        // v2 preserves explicit `Compact(INITIAL_REVISION)` on a fresh store verbatim.
        assert_eq!(
            decode_checkpoint(&v2_raw).unwrap().meta.compacted_rev,
            initial
        );

        // v2 also round-trips `NEVER_COMPACTED` verbatim.
        let empty_never = CheckpointMeta {
            compacted_rev: crate::NEVER_COMPACTED,
            ..empty_explicit
        };
        let v2_never = encode(&empty_never, &[]);
        assert_eq!(
            decode_checkpoint(&v2_never).unwrap().meta.compacted_rev,
            crate::NEVER_COMPACTED
        );

        // Legacy v1 empty checkpoint with `compacted_rev == INITIAL_REVISION` normalizes to
        // `NEVER_COMPACTED`.
        let mut v1_raw = v2_raw.clone();
        v1_raw[4..6].copy_from_slice(&CHECKPOINT_VERSION_V1.to_le_bytes());
        let body_len = v1_raw.len() - 4;
        let crc = crc32c(&v1_raw[..body_len]);
        v1_raw[body_len..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            decode_checkpoint(&v1_raw).unwrap().meta.compacted_rev,
            crate::NEVER_COMPACTED
        );

        // Unknown version is rejected with `BadVersion`.
        let mut v3_raw = v2_raw;
        v3_raw[4..6].copy_from_slice(&3u16.to_le_bytes());
        let crc = crc32c(&v3_raw[..body_len]);
        v3_raw[body_len..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_checkpoint(&v3_raw),
            Err(CodecError::BadVersion(3))
        ));
    }

    #[test]
    fn load_latest_refuses_unsupported_format_outside_retention_window() {
        let reseal = |raw: &mut [u8]| {
            let body = raw.len() - 4;
            let crc = crc32c(&raw[..body]);
            raw[body..].copy_from_slice(&crc.to_le_bytes());
        };
        // Valid-CRC future version sitting below `retain = 1` (and `retain = 2`) valid checkpoints.
        let mut s = MemCheckpointStore::default();
        s.publish(20, &encode(&meta(20), &[])).unwrap();
        s.publish(15, &encode(&meta(15), &[])).unwrap();
        let mut future_ver = encode(&meta(5), &[]);
        future_ver[4..6].copy_from_slice(&3u16.to_le_bytes());
        reseal(&mut future_ver);
        s.publish(5, &future_ver).unwrap();

        for retain in [1usize, 2] {
            let e = load_latest(&mut s, retain, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::UnsupportedFormat,
                "retain={retain}: {e}"
            );
            assert_eq!(e.codec(), Some(CodecError::BadVersion(3)));
            assert_eq!(s.read(5, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap(), future_ver);
        }

        // Valid-CRC unknown flags outside the retention window also refuse cleanly.
        let mut future_flags = encode(&meta(5), &[]);
        future_flags[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
        reseal(&mut future_flags);
        s.publish(5, &future_flags).unwrap();
        let e = load_latest(&mut s, 1, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
        assert_eq!(e.codec(), Some(CodecError::BadFlags(0x0100)));

        // Positive control: bit rot (invalid CRC) outside the retention window stays stale.
        let mut rotted = encode(&meta(5), &[]);
        rotted[4] ^= 0x40;
        s.publish(5, &rotted).unwrap();
        let l = load_latest(&mut s, 1, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        assert_eq!(l.latest.unwrap().meta.applied_index, 20);
        assert_eq!(l.retained_valid, vec![20]);
        assert_eq!(l.stale, vec![15, 5]);
    }

    #[test]
    fn load_latest_refuses_oversize_checkpoint_and_read_error_outside_retention() {
        let mut s = MemCheckpointStore::default();
        let small_v2 = encode(&meta(20), &[]);
        let big_entry = KvEntry {
            key: Bytes::from_static(b"/k"),
            value: Bytes::from(vec![b'x'; 512]),
            create_rev: Revision(INITIAL_REVISION + 1),
            mod_rev: Revision(INITIAL_REVISION + 1),
            version: 1,
        };
        let mut big_v3 = encode(&meta(5), &[big_entry]);
        big_v3[4..6].copy_from_slice(&3u16.to_le_bytes());
        let body = big_v3.len() - 4;
        let crc = crc32c(&big_v3[..body]);
        big_v3[body..].copy_from_slice(&crc.to_le_bytes());
        assert!(big_v3.len() > small_v2.len() + 256);

        s.publish(20, &small_v2).unwrap();
        s.publish(5, &big_v3).unwrap();
        let cap = u64::try_from(small_v2.len() + 64).unwrap();
        // `retain = 1`: older CRC-valid v3 checkpoint exceeds `cap` -> must refuse open,
        // never classify as stale, and leave every file intact.
        let e = load_latest(&mut s, 1, cap).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(s.list().unwrap(), vec![5, 20]);
        assert_eq!(s.read(5, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap(), big_v3);

        // Read error (`EIO`) on an older checkpoint outside `retain = 1` also refuses open.
        struct ReadFailOnce {
            inner: MemCheckpointStore,
            fail: u64,
        }
        impl CheckpointStore for ReadFailOnce {
            fn bind(&mut self, owner: u64) {
                self.inner.bind(owner);
            }
            fn bound_owner(&self) -> u64 {
                self.inner.bound_owner()
            }
            fn list(&mut self) -> io::Result<Vec<u64>> {
                self.inner.list()
            }
            fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
                if index == self.fail {
                    return Err(io::Error::from_raw_os_error(5));
                }
                self.inner.read(index, max_len)
            }
            fn read_prefix(&mut self, index: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
                self.inner.read_prefix(index, len)
            }
            fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
                self.inner.publish(index, bytes)
            }
            fn remove(&mut self, index: u64) -> io::Result<()> {
                self.inner.remove(index)
            }
        }
        let mut failing = ReadFailOnce { inner: s, fail: 5 };
        let e = load_latest(&mut failing, 1, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(failing.inner.list().unwrap(), vec![5, 20]);
    }

    #[test]
    fn checkpoint_ttls_roundtrip_and_empty_map_stays_flag_zero() {
        let m = CheckpointMeta {
            term: 1,
            applied_index: 5,
            current_rev: Revision(INITIAL_REVISION + 2),
            compacted_rev: crate::NEVER_COMPACTED,
        };
        let entries = vec![
            KvEntry {
                key: Bytes::from_static(b"/a"),
                value: Bytes::from_static(b"1"),
                create_rev: Revision(INITIAL_REVISION + 1),
                mod_rev: Revision(INITIAL_REVISION + 1),
                version: 1,
            },
            KvEntry {
                key: Bytes::from_static(b"/b"),
                value: Bytes::from_static(b"2"),
                create_rev: Revision(INITIAL_REVISION + 2),
                mod_rev: Revision(INITIAL_REVISION + 2),
                version: 1,
            },
        ];

        // Empty TTL map produces byte-identical flags=0 output.
        let plain = encode(&m, &entries);
        let mut with_empty = Vec::new();
        let empty = BTreeMap::new();
        encode_checkpoint_with_ttls(&m, &mut entries.iter(), Some(&empty), &mut with_empty)
            .unwrap();
        assert_eq!(plain, with_empty);
        assert_eq!(u16::from_le_bytes([plain[6], plain[7]]), 0);

        // Non-empty TTL map sets CHECKPOINT_FLAG_TTLS and round-trips.
        let mut map = BTreeMap::new();
        map.insert(Bytes::from_static(b"/b"), 60u32);
        let mut raw = Vec::new();
        encode_checkpoint_with_ttls(&m, &mut entries.iter(), Some(&map), &mut raw).unwrap();
        assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), CHECKPOINT_FLAG_TTLS);
        let decoded = decode_checkpoint(&raw).unwrap();
        assert_eq!(decoded.entries, entries);
        assert_eq!(decoded.ttls(), &[(1u64, 60u32)]);
        assert!(decoded.has_ttl_table());
        // Older TTL-bearing checkpoint outside retention also passes format scan.
        check_checkpoint_format(&raw).unwrap();
        // Unknown flag bit 0x0002 fails closed with BadFlags (UnsupportedFormat).
        let mut bad = raw.clone();
        bad[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
        let body = bad.len() - 4;
        let crc = crc32c(&bad[..body]);
        bad[body..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_checkpoint(&bad), Err(CodecError::BadFlags(0x0002)));
        assert_eq!(
            check_checkpoint_format(&bad),
            Err(CodecError::BadFlags(0x0002))
        );
    }
}
