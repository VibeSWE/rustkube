//! HA snapshots: the zstd-compressed, checksummed envelope around a single-voter
//! checkpoint, used both as the crash-recovery checkpoint and as the
//! `InstallSnapshot` payload.
//!
//! ```text
//!  "RKHS" | v1 u16 | flags u16 | cluster u64 | index u64 | term u64 | wal_floor u64
//!  | [min_replay_lsn u64]                                         (flag bit 1 only)
//!  | [lineage_id u64]                                             (flag bit 2 only)
//!  | raw_len u64 | z_len u64 | membership | payload_crc32c u32 | header_crc32c u32
//!  | zstd(encode_checkpoint(..))                                   (z_len bytes)
//! ```
//!
//! Integrity is layered: per-chunk frame CRC32C on the wire, CRC32C of the whole blob
//! after reassembly, header + payload CRC32C here, and the inner checkpoint's own
//! CRC32C plus full structural verification ([`decode_checkpoint`]). Decompression is
//! bounded by the declared `raw_len`, itself bounded by the caller's limit (no
//! decompression bomb).
//!
//! `wal_floor` is the `rk-wal` record index this snapshot allows the WAL to recycle up
//! to (every record at or below it only holds entries the snapshot covers). Recovery
//! reopens the WAL with the floor of the **newest verified** snapshot only: an obsolete
//! snapshot whose removal failed never pulls the floor below what the WAL recycled.
//! Flag bit 0 ([`HaSnapMeta::requires_reset`]) marks a snapshot installed from a leader
//! whose WAL suffix only counts after its reset marker (see [`crate::ha::persist`]).
//! Flag bit 1 ([`HaSnapMeta::min_replay_lsn`], local snapshots only) carries the WAL
//! record index below which replay skips entries: the start of the log run holding the
//! snapshot's own last entry, so a pre-overwrite suffix whose overwrite a
//! `TruncateToPrefix` dropped is never re-attached. Envelopes without it (every snapshot
//! of earlier releases) decode with `0`.
//! Flag bit 2 ([`HaSnapMeta::lineage_id`], local files *and* the wire) carries the
//! producing replica's nonzero cluster lineage ([`crate::ha::lineage`]): recovery restores
//! it, and a receiver whose own nonzero lineage differs refuses the snapshot. It is
//! **mandatory** on every authoritative HA snapshot and every wire snapshot: no released
//! binary ever wrote an HA snapshot without one (the shipped single-node store only
//! writes raw `RKCK` checkpoints), so a lineage-free authoritative file is never
//! published ([`publish_blob`]) and fails the open closed ([`load_snapshots`],
//! [`ErrorKind::CheckpointCorrupt`], every file left in place), and a lineage-free wire
//! snapshot is never streamed ([`wire_blob`]) nor installed
//! ([`crate::ha::Replica`]) — an established voter never boots or installs at lineage `0`.
//! Flag bit 3 ([`HaSnapMeta::authoritative_membership`], local snapshots only) proves
//! that the snapshot carries authoritative HA membership: set on every HA snapshot
//! published locally and on every snapshot installed from a peer. A snapshot without this
//! bit is only accepted when upgrading an empty-membership single-node checkpoint with
//! `initial_voters == [self.id]` (see [`crate::ha::Replica`]); any uncertified snapshot
//! carrying non-empty membership fails closed on open. Only an authoritative snapshot
//! with at least one voter has a wire form ([`wire_blob`]), which strips local-only bits;
//! a peer snapshot carrying any local-only membership bit is refused
//! ([`carries_local_membership_flags`]).
//!
//! **Fail closed:** a snapshot over the raw / file size limits is never published (the
//! WAL floor never advances on it); at recovery only a genuine decode failure (magic,
//! CRC, structure) removes a file — an I/O error, an oversize file or a foreign cluster
//! stops the open instead, leaving every file in place. Once a publish succeeded, a
//! failure to list or prune older snapshots never turns it into a failed snapshot.
//! [`SnapshotTask::run`] only runs against the snapshot store its replica is bound to,
//! and only that replica accepts the resulting (opaque) [`SnapshotRun`].

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use rk_mvcc_cacher::Snapshot;
use rk_store_api::{KvEntry, Revision};
use rk_wal::crc32c_append;

use crate::checkpoint::{
    CHECKPOINT_MAGIC, Checkpoint, CheckpointMeta, CheckpointStore, FormatFastCheck,
    ScannedCheckpoint, check_checkpoint_format, decode_checkpoint, decode_checkpoint_reader,
    encode_checkpoint_stream, scan_checkpoint_reader, verify_checkpoint_format_fast_reader,
};
use crate::codec::CodecError;
use crate::error::{ErrorKind, Result, codec_err, err, io_err};
use crate::ha::conf::Membership;
use crate::ha::persist::HARD_STATE_INDEX;
use crate::ha::wire::{Rd, put_u32, put_u64};

/// Envelope magic.
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"RKHS";
/// Envelope version.
pub const SNAPSHOT_VERSION: u16 = 1;
/// Flag bit: [`HaSnapMeta::requires_reset`].
const FLAG_REQUIRES_RESET: u16 = 1;
/// Flag bit: a [`HaSnapMeta::min_replay_lsn`] field follows `wal_floor`.
const FLAG_MIN_REPLAY: u16 = 2;
/// Flag bit: a nonzero [`HaSnapMeta::lineage_id`] field follows (local and wire).
const FLAG_LINEAGE: u16 = 4;
/// Flag bit: [`HaSnapMeta::authoritative_membership`] (local only, never on the wire).
const FLAG_AUTHORITATIVE_MEMBERSHIP: u16 = 8;
/// Every flag bit this release understands.
const KNOWN_FLAGS: u16 =
    FLAG_REQUIRES_RESET | FLAG_MIN_REPLAY | FLAG_LINEAGE | FLAG_AUTHORITATIVE_MEMBERSHIP;

/// Snapshot header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaSnapMeta {
    /// Cluster the snapshot belongs to.
    pub cluster_id: u64,
    /// Last log index covered.
    pub index: u64,
    /// Term of [`Self::index`].
    pub term: u64,
    /// WAL record index the snapshot lets the producing replica recycle up to.
    pub wal_floor: u64,
    /// Membership at [`Self::index`].
    pub membership: Membership,
    /// Installed from a leader with a log reset: the local WAL suffix above
    /// [`Self::index`] only counts after the reset marker `(index, term)`.
    pub requires_reset: bool,
    /// Replay of the producing replica's WAL skips entries and reset markers in records
    /// below this index (`0`: none; see [`crate::ha::persist::ReplayBase::min_replay_lsn`]).
    pub min_replay_lsn: u64,
    /// [`Self::membership`] is authoritative HA membership (local files only, never on
    /// the wire): always `true` on every HA snapshot published locally or installed from
    /// a peer. A snapshot with `false` is only accepted when upgrading an empty-membership
    /// single-node checkpoint with `initial_voters == [self.id]`; any other uncertified
    /// checkpoint fails closed on open.
    pub authoritative_membership: bool,
    /// Cluster lineage of the producing replica ([`crate::ha::lineage`]; `0`: none, e.g.
    /// a raw single-node checkpoint). Kept on the wire: a receiver with a different
    /// nonzero lineage refuses the snapshot.
    pub lineage_id: u64,
}

/// An encoded snapshot ready to publish / stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotBlob {
    /// Last log index covered.
    pub index: u64,
    /// Term of [`Self::index`].
    pub term: u64,
    /// CRC32C of [`Self::bytes`] (checked by receivers after reassembly).
    pub crc: u32,
    /// The whole envelope.
    pub bytes: Bytes,
}

/// Lightweight metadata of a published or installed snapshot, stored on `Replica` and
/// `RaftNode` instead of pinning the full compressed `RKHS` bytes in RAM when no peer
/// is actively receiving a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Last log index covered.
    pub index: u64,
    /// Term of [`Self::index`].
    pub term: u64,
    /// Byte length of the wire form of this snapshot (exact, without materializing it).
    pub wire_len: u64,
    /// `true` when this snapshot has authoritative membership with at least one voter
    /// and a nonzero lineage, so it can be converted to wire form for streaming.
    pub streamable: bool,
}

impl SnapshotInfo {
    /// Computes lightweight metadata from a local envelope header and total file length.
    #[must_use]
    pub fn from_local(meta: &HaSnapMeta, local_len: u64) -> Self {
        // Stripping `FLAG_MIN_REPLAY` removes the 8-byte `min_replay_lsn` field when
        // present; stripping `FLAG_AUTHORITATIVE_MEMBERSHIP` changes only a flag bit.
        let wire_len = local_len.saturating_sub(if meta.min_replay_lsn > 0 { 8 } else { 0 });
        let streamable = meta.authoritative_membership
            && !meta.membership.voters().is_empty()
            && meta.lineage_id != 0;
        Self {
            index: meta.index,
            term: meta.term,
            wire_len,
            streamable,
        }
    }

    /// Computes lightweight metadata from an already-wire [`SnapshotBlob`].
    #[must_use]
    pub fn from_wire_blob(blob: &SnapshotBlob) -> Self {
        Self {
            index: blob.index,
            term: blob.term,
            wire_len: u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
            streamable: true,
        }
    }
}

const _: () = assert!(core::mem::size_of::<SnapshotInfo>() <= 32);

/// Size limits a snapshot must respect to be published (and later recovered).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotLimits {
    /// Largest decompressed checkpoint ([`crate::ha::HaConfig::max_snapshot_raw_bytes`]).
    pub max_raw: u64,
    /// Largest envelope file ([`crate::ha::HaConfig::max_snapshot_file_bytes`]).
    pub max_file: u64,
}

impl SnapshotLimits {
    /// No limit.
    pub const UNBOUNDED: SnapshotLimits = SnapshotLimits {
        max_raw: u64::MAX,
        max_file: u64::MAX,
    };
}

#[cold]
#[inline(never)]
fn oversize(what: &'static str) -> crate::error::Error {
    err(ErrorKind::InvalidConfig, what)
}

/// Encodes the pinned `snapshot` (keyspace at `meta.index`) into an envelope.
pub fn encode_snapshot(
    meta: &HaSnapMeta,
    current_rev: Revision,
    compacted_rev: Revision,
    snapshot: &Snapshot,
    level: i32,
) -> Result<SnapshotBlob> {
    encode_bounded(
        meta,
        current_rev,
        compacted_rev,
        snapshot,
        level,
        SnapshotLimits::UNBOUNDED,
    )
}

/// [`encode_snapshot`] refusing (before compressing / publishing anything) a snapshot
/// recovery would reject: raw size over `limits.max_raw`, envelope over `limits.max_file`.
pub fn encode_bounded(
    meta: &HaSnapMeta,
    current_rev: Revision,
    compacted_rev: Revision,
    snapshot: &Snapshot,
    level: i32,
    limits: SnapshotLimits,
) -> Result<SnapshotBlob> {
    encode_bounded_with_ttls(
        meta,
        current_rev,
        compacted_rev,
        snapshot,
        None,
        level,
        limits,
    )
}

struct LimitedCrcVecWriter<'a> {
    out: &'a mut Vec<u8>,
    crc: u32,
    max_file: u64,
    file_overflow: bool,
}

impl io::Write for LimitedCrcVecWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = u64::try_from(self.out.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        if next > self.max_file {
            self.file_overflow = true;
            return Err(crate::checkpoint::too_large());
        }
        self.out.extend_from_slice(buf);
        self.crc = crc32c_append(self.crc, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes the `RKHS` header for `meta` into `out`, returning the byte offsets of
/// `(raw_len, z_len, payload_crc, header_crc)`.
pub(crate) fn encode_rkhs_header_placeholder(
    meta: &HaSnapMeta,
    out: &mut Vec<u8>,
) -> (usize, usize, usize, usize) {
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    let mut flags = 0;
    if meta.requires_reset {
        flags |= FLAG_REQUIRES_RESET;
    }
    if meta.min_replay_lsn > 0 {
        flags |= FLAG_MIN_REPLAY;
    }
    if meta.lineage_id != 0 {
        flags |= FLAG_LINEAGE;
    }
    if meta.authoritative_membership {
        flags |= FLAG_AUTHORITATIVE_MEMBERSHIP;
    }
    out.extend_from_slice(&flags.to_le_bytes());
    put_u64(out, meta.cluster_id);
    put_u64(out, meta.index);
    put_u64(out, meta.term);
    put_u64(out, meta.wal_floor);
    if meta.min_replay_lsn > 0 {
        put_u64(out, meta.min_replay_lsn);
    }
    if meta.lineage_id != 0 {
        put_u64(out, meta.lineage_id);
    }
    let raw_len_at = out.len();
    put_u64(out, 0);
    let z_len_at = out.len();
    put_u64(out, 0);
    meta.membership.encode(out);
    let payload_crc_at = out.len();
    put_u32(out, 0);
    let header_crc_at = out.len();
    put_u32(out, 0);
    (raw_len_at, z_len_at, payload_crc_at, header_crc_at)
}

/// Finalizes a header written by [`encode_rkhs_header_placeholder`] with exact sizes and
/// header CRC32C.
pub(crate) fn finalize_rkhs_header(
    out: &mut [u8],
    offsets: (usize, usize, usize, usize),
    raw_len: u64,
    z_len: u64,
    payload_crc: u32,
) {
    let (raw_len_at, z_len_at, payload_crc_at, header_crc_at) = offsets;
    if let Some(s) = out.get_mut(raw_len_at..raw_len_at + 8) {
        s.copy_from_slice(&raw_len.to_le_bytes());
    }
    if let Some(s) = out.get_mut(z_len_at..z_len_at + 8) {
        s.copy_from_slice(&z_len.to_le_bytes());
    }
    if let Some(s) = out.get_mut(payload_crc_at..payload_crc_at + 4) {
        s.copy_from_slice(&payload_crc.to_le_bytes());
    }
    let header_crc = rk_wal::crc32c(out.get(..header_crc_at).unwrap_or_default());
    if let Some(s) = out.get_mut(header_crc_at..header_crc_at + 4) {
        s.copy_from_slice(&header_crc.to_le_bytes());
    }
}

/// [`encode_bounded`] preserving live per-key TTL metadata in the inner
/// checkpoint (`CHECKPOINT_FLAG_TTLS`) when `ttls` is non-empty.
///
/// Streams the inner `RKCK` checkpoint directly through `zstd::stream::Encoder` into the
/// final `RKHS` envelope buffer (no separate full-dataset uncompressed `raw` or
/// intermediate `z` allocations).
pub(crate) fn encode_bounded_with_ttls(
    meta: &HaSnapMeta,
    current_rev: Revision,
    compacted_rev: Revision,
    snapshot: &Snapshot,
    ttls: Option<&BTreeMap<Bytes, u32>>,
    level: i32,
    limits: SnapshotLimits,
) -> Result<SnapshotBlob> {
    let ck = CheckpointMeta {
        term: meta.term,
        applied_index: meta.index,
        current_rev,
        compacted_rev,
    };
    let mut out = Vec::with_capacity(128);
    let offsets = encode_rkhs_header_placeholder(meta, &mut out);
    let header_len = out.len();
    if u64::try_from(header_len).unwrap_or(u64::MAX) > limits.max_file {
        return Err(oversize("snapshot exceeds max_snapshot_file_bytes"));
    }
    let z_writer = LimitedCrcVecWriter {
        out: &mut out,
        crc: 0,
        max_file: limits.max_file,
        file_overflow: false,
    };
    let mut encoder = zstd::stream::write::Encoder::new(z_writer, level)
        .map_err(|e| io_err("zstd compress snapshot", e))?;
    let raw_len = match encode_checkpoint_stream(&ck, snapshot, ttls, limits.max_raw, &mut encoder)
    {
        Ok(n) => n,
        Err(e) => {
            if encoder.get_ref().file_overflow {
                return Err(oversize("snapshot exceeds max_snapshot_file_bytes"));
            }
            if let Some(ce) = e.get_ref().and_then(|r| r.downcast_ref::<CodecError>()) {
                return Err(codec_err(
                    ErrorKind::CheckpointCorrupt,
                    "encode snapshot",
                    *ce,
                ));
            }
            if e.kind() == io::ErrorKind::InvalidData {
                return Err(oversize("snapshot exceeds max_snapshot_raw_bytes"));
            }
            return Err(io_err("zstd compress snapshot", e));
        }
    };
    let z_writer = match encoder.finish() {
        Ok(w) => w,
        Err(e) => {
            if e.kind() == io::ErrorKind::InvalidData {
                return Err(oversize("snapshot exceeds max_snapshot_file_bytes"));
            }
            return Err(io_err("zstd compress snapshot", e));
        }
    };
    let payload_crc = z_writer.crc;
    let z_len = u64::try_from(out.len().saturating_sub(header_len)).unwrap_or(u64::MAX);
    finalize_rkhs_header(&mut out, offsets, raw_len, z_len, payload_crc);
    let crc = rk_wal::crc32c(&out);
    Ok(SnapshotBlob {
        index: meta.index,
        term: meta.term,
        crc,
        bytes: Bytes::from(out),
    })
}

pub(crate) fn envelope_with_payload_crc(
    meta: &HaSnapMeta,
    raw_len: u64,
    payload_crc: u32,
    z: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(z.len() + 128);
    let offsets = encode_rkhs_header_placeholder(meta, &mut out);
    finalize_rkhs_header(
        &mut out,
        offsets,
        raw_len,
        u64::try_from(z.len()).unwrap_or(u64::MAX),
        payload_crc,
    );
    out.extend_from_slice(z);
    out
}

pub(crate) fn envelope(meta: &HaSnapMeta, raw_len: u64, z: &[u8]) -> Vec<u8> {
    let payload_crc = rk_wal::crc32c(z);
    envelope_with_payload_crc(meta, raw_len, payload_crc, z)
}

/// Re-seals a verified envelope with replica-local `wal_floor`,
/// [`HaSnapMeta::requires_reset`], [`HaSnapMeta::authoritative_membership`] and the
/// receiver's [`HaSnapMeta::lineage_id`] (an installed snapshot carries the *sender's*
/// wire header; the payload is reused, not recompressed). The sender's
/// [`HaSnapMeta::min_replay_lsn`] names records of *its* WAL: it is cleared.
pub fn rewrite_wal_floor(
    buf: &[u8],
    wal_floor: u64,
    requires_reset: bool,
    authoritative_membership: bool,
    lineage_id: u64,
) -> core::result::Result<Bytes, CodecError> {
    let (mut meta, raw_len, payload) = decode_snapshot_meta(buf)?;
    meta.wal_floor = wal_floor;
    meta.requires_reset = requires_reset;
    meta.min_replay_lsn = 0;
    meta.authoritative_membership = authoritative_membership;
    meta.lineage_id = lineage_id;
    Ok(Bytes::from(envelope(&meta, raw_len, payload)))
}

/// `true` when `flags` mark an authoritative HA snapshot that lacks its mandatory
/// cluster lineage (module docs).
const fn authoritative_without_lineage(flags: u16) -> bool {
    flags & FLAG_AUTHORITATIVE_MEMBERSHIP != 0 && flags & FLAG_LINEAGE == 0
}

/// Raw flag word of an envelope (header not verified).
fn raw_flags(buf: &[u8]) -> core::result::Result<u16, CodecError> {
    match buf.get(6..8) {
        Some(&[lo, hi]) => Ok(u16::from_le_bytes([lo, hi])),
        _ => Err(CodecError::Truncated),
    }
}

/// `true` when `buf` carries a local-only membership bit (or is too short to tell): a
/// snapshot received from a peer that does is refused — the wire form never carries one,
/// and only the receiver itself decides that what it installs is authoritative.
#[must_use]
pub fn carries_local_membership_flags(buf: &[u8]) -> bool {
    !raw_flags(buf).is_ok_and(|f| f & FLAG_AUTHORITATIVE_MEMBERSHIP == 0)
}

/// Converts an owned local `RKHS` envelope buffer into its wire form **in place**
/// (no second allocation or duplicate payload buffer; shifts the compressed payload left
/// by 0 or 8 bytes when `min_replay_lsn` is stripped).
pub fn wire_blob_from_vec(mut raw: Vec<u8>) -> core::result::Result<SnapshotBlob, CodecError> {
    let flags = raw_flags(&raw)?;
    if flags & FLAG_AUTHORITATIVE_MEMBERSHIP == 0 {
        return Err(CodecError::Invalid(
            "a snapshot without authoritative membership is never streamed",
        ));
    }
    let (mut meta, raw_len, payload_off, payload_crc, z_len) = {
        let (meta, raw_len, payload) = decode_snapshot_meta(&raw)?;
        let z_len = payload.len();
        let payload_off = raw.len().saturating_sub(z_len);
        // `decode_snapshot_meta` verified `payload_crc` matches `payload`, and it sits
        // right before the 4-byte `header_crc` at `payload_off - 8..payload_off - 4`.
        let payload_crc = raw
            .get(payload_off.saturating_sub(8)..payload_off.saturating_sub(4))
            .and_then(read_u32_le)
            .ok_or(CodecError::Truncated)?;
        (meta, raw_len, payload_off, payload_crc, z_len)
    };
    if meta.membership.voters().is_empty() {
        return Err(CodecError::Invalid(
            "a snapshot without voters is never streamed",
        ));
    }
    if meta.lineage_id == 0 {
        return Err(CodecError::Invalid(
            "a snapshot without a cluster lineage is never streamed",
        ));
    }
    meta.min_replay_lsn = 0;
    meta.authoritative_membership = false;
    let mut hdr = Vec::with_capacity(payload_off);
    let offsets = encode_rkhs_header_placeholder(&meta, &mut hdr);
    finalize_rkhs_header(
        &mut hdr,
        offsets,
        raw_len,
        u64::try_from(z_len).unwrap_or(u64::MAX),
        payload_crc,
    );
    let new_off = hdr.len();
    if new_off <= payload_off {
        if new_off < payload_off {
            raw.copy_within(payload_off..payload_off + z_len, new_off);
            raw.truncate(new_off + z_len);
        }
        if let Some(dst) = raw.get_mut(..new_off) {
            dst.copy_from_slice(&hdr);
        }
    } else {
        let mut out = Vec::with_capacity(new_off + z_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(
            raw.get(payload_off..payload_off + z_len)
                .unwrap_or_default(),
        );
        raw = out;
    }
    let crc = rk_wal::crc32c(&raw);
    Ok(SnapshotBlob {
        index: meta.index,
        term: meta.term,
        crc,
        bytes: Bytes::from(raw),
    })
}

/// The wire form of `blob`, the only form ever streamed to a peer: the replica-local
/// [`HaSnapMeta::min_replay_lsn`] (flag bit 1) and
/// [`HaSnapMeta::authoritative_membership`] (flag bit 3) are stripped. Only an
/// authoritative snapshot with at least one voter has a wire form.
pub fn wire_blob(blob: &Arc<SnapshotBlob>) -> core::result::Result<Arc<SnapshotBlob>, CodecError> {
    let flags = raw_flags(&blob.bytes)?;
    if flags & FLAG_AUTHORITATIVE_MEMBERSHIP == 0 {
        return Err(CodecError::Invalid(
            "a snapshot without authoritative membership is never streamed",
        ));
    }
    let (mut meta, raw_len, payload) = decode_snapshot_meta(&blob.bytes)?;
    if meta.membership.voters().is_empty() {
        return Err(CodecError::Invalid(
            "a snapshot without voters is never streamed",
        ));
    }
    if meta.lineage_id == 0 {
        return Err(CodecError::Invalid(
            "a snapshot without a cluster lineage is never streamed",
        ));
    }
    meta.min_replay_lsn = 0;
    meta.authoritative_membership = false;
    let bytes = Bytes::from(envelope(&meta, raw_len, payload));
    Ok(Arc::new(SnapshotBlob {
        index: blob.index,
        term: blob.term,
        crc: rk_wal::crc32c(&bytes),
        bytes,
    }))
}

/// Re-seals a verified envelope with a lower [`HaSnapMeta::min_replay_lsn`] (recovery,
/// after a `TruncateToPrefix` cut the WAL below it: `rk-wal` reuses the dropped record
/// indexes, and the records written there must replay).
pub fn rewrite_min_replay_lsn(
    buf: &[u8],
    min_replay_lsn: u64,
) -> core::result::Result<Bytes, CodecError> {
    let (mut meta, raw_len, payload) = decode_snapshot_meta(buf)?;
    meta.min_replay_lsn = min_replay_lsn;
    Ok(Bytes::from(envelope(&meta, raw_len, payload)))
}

/// Re-seals a verified local snapshot envelope with updated replica-local `wal_floor`,
/// `requires_reset`, and `min_replay_lsn` while preserving its payload, `membership`,
/// `lineage_id` and `authoritative_membership` bit (no recompression): a snapshot
/// recovered above today's publication cap can still raise its WAL floor.
pub fn rewrite_local_meta(
    buf: &[u8],
    wal_floor: u64,
    requires_reset: bool,
    min_replay_lsn: u64,
) -> core::result::Result<Bytes, CodecError> {
    let (mut meta, raw_len, payload) = decode_snapshot_meta(buf)?;
    meta.wal_floor = wal_floor;
    meta.requires_reset = requires_reset;
    meta.min_replay_lsn = min_replay_lsn;
    Ok(Bytes::from(envelope(&meta, raw_len, payload)))
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// Minimum byte length of any valid `"RKHS"` envelope header (magic + version + flags +
/// 4 fixed u64s + raw/z lengths + empty membership + payload & header CRCs).
const MIN_RKHS_ENVELOPE_LEN: usize = 72;
/// Maximum number of `ZSTD_MAGIC` CRC probes in a foreign envelope to bound CPU on
/// adversarial inputs containing repeated magic bytes.
const MAX_FOREIGN_ZSTD_PROBES: usize = 64;

fn read_u32_le(slice: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

enum V1Layout {
    ValidCrc,
    BadCrc,
    NotV1,
}

/// Checks whether `buf` structurally matches the v1 `"RKHS"` layout to the exact end of
/// the slice, and if so whether its header and payload CRCs verify.
fn check_v1_layout(buf: &[u8], flags: u16) -> V1Layout {
    let mut r = Rd::new(buf);
    if r.take(8).is_err() {
        return V1Layout::NotV1;
    }
    for _ in 0..4 {
        if r.u64().is_err() {
            return V1Layout::NotV1;
        }
    }
    if flags & FLAG_MIN_REPLAY != 0 && r.u64().is_err() {
        return V1Layout::NotV1;
    }
    if flags & FLAG_LINEAGE != 0 && r.u64().is_err() {
        return V1Layout::NotV1;
    }
    if r.u64().is_err() {
        return V1Layout::NotV1;
    }
    let Ok(z_len) = r.u64() else {
        return V1Layout::NotV1;
    };
    if Membership::decode(&mut r).is_err() {
        return V1Layout::NotV1;
    }
    let Ok(payload_crc) = r.u32() else {
        return V1Layout::NotV1;
    };
    let header_len = buf.len().saturating_sub(r.remaining());
    let Ok(header_crc) = r.u32() else {
        return V1Layout::NotV1;
    };
    let Ok(z_len) = usize::try_from(z_len) else {
        return V1Layout::NotV1;
    };
    let Ok(payload) = r.take(z_len) else {
        return V1Layout::NotV1;
    };
    if r.finish().is_err() {
        return V1Layout::NotV1;
    }
    if rk_wal::crc32c(buf.get(..header_len).unwrap_or_default()) == header_crc
        && rk_wal::crc32c(payload) == payload_crc
    {
        V1Layout::ValidCrc
    } else {
        V1Layout::BadCrc
    }
}

enum ForeignRkhs {
    /// CRC32C positively verified (v1 layout, trailing CRC, or extended-header zstd).
    ValidCrc,
    /// Structurally a v1 envelope whose header or payload CRC failed (version/flag bit rot).
    BitRotV1,
    /// Shorter than the minimum `"RKHS"` header (truncated garbage).
    Truncated,
    /// Unrecognized envelope whose integrity cannot be determined: preserve fail-closed.
    Indeterminate,
}

/// Whether the last 4 bytes of `buf` are a valid whole-file CRC32C of everything before them.
fn trailing_crc_ok(buf: &[u8]) -> bool {
    let Some(split) = buf.len().checked_sub(4).filter(|&s| s >= 8) else {
        return false;
    };
    match (buf.get(..split), buf.get(split..).and_then(read_u32_le)) {
        (Some(body), Some(crc)) => rk_wal::crc32c(body) == crc,
        _ => false,
    }
}

/// Classifies a `"RKHS"` buffer with an unrecognized version or flag bit: distinguishes
/// genuine version/flag bit rot of a v1 envelope (`BitRotV1`) and short truncated garbage
/// (`Truncated`) from valid-CRC or unrecognized future envelopes (`ValidCrc` /
/// `Indeterminate`, both preserved fail-closed).
///
/// Every positive integrity proof (v1 CRCs, whole-file trailing CRC, extended-header zstd
/// CRCs) is checked BEFORE a failed v1 CRC is treated as bit rot: a future envelope that
/// merely happens to parse with v1 field lengths but carries a valid trailing CRC must
/// never be classified `BitRotV1` (prunable).
#[cold]
#[inline(never)]
fn classify_foreign_rkhs(buf: &[u8], flags: u16) -> ForeignRkhs {
    let v1 = check_v1_layout(buf, flags);
    if matches!(v1, V1Layout::ValidCrc) || trailing_crc_ok(buf) {
        return ForeignRkhs::ValidCrc;
    }
    let mut probes = 0usize;
    for (i, w) in buf.windows(4).enumerate() {
        if i < 16 || w != ZSTD_MAGIC {
            continue;
        }
        probes = probes.saturating_add(1);
        if probes > MAX_FOREIGN_ZSTD_PROBES {
            break;
        }
        let hdr_end = i - 4;
        let pcrc_at = i - 8;
        let matched = match (
            buf.get(..hdr_end),
            buf.get(hdr_end..i).and_then(read_u32_le),
            buf.get(pcrc_at..hdr_end).and_then(read_u32_le),
            buf.get(i..),
        ) {
            (Some(hdr), Some(hcrc), Some(pcrc), Some(payload)) => {
                rk_wal::crc32c(hdr) == hcrc && rk_wal::crc32c(payload) == pcrc
            }
            _ => false,
        };
        if matched {
            return ForeignRkhs::ValidCrc;
        }
    }
    if matches!(v1, V1Layout::BadCrc) {
        return ForeignRkhs::BitRotV1;
    }
    if buf.len() < MIN_RKHS_ENVELOPE_LEN {
        ForeignRkhs::Truncated
    } else {
        ForeignRkhs::Indeterminate
    }
}

/// Decodes the header only (CRC-verified), returning the payload slice.
pub fn decode_snapshot_meta(
    buf: &[u8],
) -> core::result::Result<(HaSnapMeta, u64, &[u8]), CodecError> {
    let mut r = Rd::new(buf);
    if r.take(4)? != SNAPSHOT_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let v = r.u16()?;
    let flags = r.u16()?;
    if v != SNAPSHOT_VERSION || flags & !KNOWN_FLAGS != 0 {
        match classify_foreign_rkhs(buf, flags) {
            ForeignRkhs::BitRotV1 => return Err(CodecError::BadCrc),
            ForeignRkhs::Truncated => return Err(CodecError::Truncated),
            ForeignRkhs::ValidCrc | ForeignRkhs::Indeterminate => {
                if v != SNAPSHOT_VERSION {
                    return Err(CodecError::BadVersion(v));
                }
                return Err(CodecError::BadFlags(flags));
            }
        }
    }
    let cluster_id = r.u64()?;
    let index = r.u64()?;
    let term = r.u64()?;
    let wal_floor = r.u64()?;
    let min_replay_lsn = if flags & FLAG_MIN_REPLAY != 0 {
        let v = r.u64()?;
        if v == 0 {
            return Err(CodecError::Invalid("snapshot min_replay_lsn"));
        }
        v
    } else {
        0
    };
    let lineage_id = if flags & FLAG_LINEAGE != 0 {
        let v = r.u64()?;
        if v == 0 {
            return Err(CodecError::Invalid("snapshot lineage_id"));
        }
        v
    } else {
        0
    };
    let raw_len = r.u64()?;
    let z_len = r.u64()?;
    let membership = Membership::decode(&mut r)?;
    let payload_crc = r.u32()?;
    let header_len = buf.len() - r.remaining();
    let header_crc = r.u32()?;
    if rk_wal::crc32c(buf.get(..header_len).unwrap_or_default()) != header_crc {
        return Err(CodecError::BadCrc);
    }
    let z_len = usize::try_from(z_len).map_err(|_big| CodecError::TooLarge)?;
    let payload = r.take(z_len)?;
    r.finish()?;
    if rk_wal::crc32c(payload) != payload_crc {
        return Err(CodecError::BadCrc);
    }
    let meta = HaSnapMeta {
        cluster_id,
        index,
        term,
        wal_floor,
        membership,
        requires_reset: flags & FLAG_REQUIRES_RESET != 0,
        min_replay_lsn,
        authoritative_membership: flags & FLAG_AUTHORITATIVE_MEMBERSHIP != 0,
        lineage_id,
    };
    Ok((meta, raw_len, payload))
}

/// Decoded `RKHS` v1 envelope header (verified against `header_crc32c`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RkhsHeader {
    pub(crate) meta: HaSnapMeta,
    pub(crate) raw_len: u64,
    pub(crate) z_len: u64,
    pub(crate) payload_crc: u32,
    pub(crate) header_len: usize,
}

enum HeaderRead {
    V1(RkhsHeader),
    /// Unknown version or flag bits: caller must inspect the whole buffer via
    /// [`classify_foreign_rkhs`] to distinguish bit rot from a future format.
    Foreign {
        version: u16,
        flags: u16,
    },
}

fn read_exact_hdr(
    r: &mut dyn io::Read,
    buf: &mut [u8],
) -> io::Result<core::result::Result<(), CodecError>> {
    let mut off = 0usize;
    while off < buf.len() {
        let Some(dst) = buf.get_mut(off..) else {
            break;
        };
        match r.read(dst) {
            Ok(0) => return Ok(Err(CodecError::Truncated)),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(()))
}

fn read_rkhs_header(
    r: &mut dyn io::Read,
) -> io::Result<core::result::Result<HeaderRead, CodecError>> {
    let mut hdr = Vec::with_capacity(128);
    let mut p8 = [0u8; 8];
    if let Err(e) = read_exact_hdr(r, &mut p8)? {
        return Ok(Err(e));
    }
    let [m0, m1, m2, m3, v0, v1, f0, f1] = p8;
    if [m0, m1, m2, m3] != SNAPSHOT_MAGIC {
        return Ok(Err(CodecError::BadMagic));
    }
    let version = u16::from_le_bytes([v0, v1]);
    let flags = u16::from_le_bytes([f0, f1]);
    if version != SNAPSHOT_VERSION || flags & !KNOWN_FLAGS != 0 {
        return Ok(Ok(HeaderRead::Foreign { version, flags }));
    }
    hdr.extend_from_slice(&p8);
    let fixed_u64s =
        4 + usize::from(flags & FLAG_MIN_REPLAY != 0) + usize::from(flags & FLAG_LINEAGE != 0) + 2;
    let fixed_len = fixed_u64s * 8;
    let start = hdr.len();
    hdr.resize(start + fixed_len, 0);
    if let Err(e) = read_exact_hdr(r, hdr.get_mut(start..).unwrap_or_default())? {
        return Ok(Err(e));
    }
    // Membership: `voters_len u32 | learners_len u32 | voters | learners` (bounded by MAX_MEMBERS).
    let mut cnt_buf = [0u8; 8];
    if let Err(e) = read_exact_hdr(r, &mut cnt_buf)? {
        return Ok(Err(e));
    }
    let n_voters = usize::try_from(u32::from_le_bytes(
        cnt_buf
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 4]),
    ))
    .unwrap_or(usize::MAX);
    let n_learners = usize::try_from(u32::from_le_bytes(
        cnt_buf
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 4]),
    ))
    .unwrap_or(usize::MAX);
    let Some(n_members) = n_voters.checked_add(n_learners) else {
        return Ok(Err(CodecError::Invalid("membership too large")));
    };
    if n_members > crate::ha::conf::MAX_MEMBERS {
        return Ok(Err(CodecError::Invalid("membership too large")));
    }
    hdr.extend_from_slice(&cnt_buf);
    let tail_start = hdr.len();
    hdr.resize(tail_start + n_members * 8 + 8, 0); // members + payload_crc u32 + header_crc u32
    if let Err(e) = read_exact_hdr(r, hdr.get_mut(tail_start..).unwrap_or_default())? {
        return Ok(Err(e));
    }
    let mut rd = Rd::new(&hdr);
    let parsed = (|| -> core::result::Result<RkhsHeader, CodecError> {
        let _ = rd.take(8)?;
        let cluster_id = rd.u64()?;
        let index = rd.u64()?;
        let term = rd.u64()?;
        let wal_floor = rd.u64()?;
        let min_replay_lsn = if flags & FLAG_MIN_REPLAY != 0 {
            let v = rd.u64()?;
            if v == 0 {
                return Err(CodecError::Invalid("snapshot min_replay_lsn"));
            }
            v
        } else {
            0
        };
        let lineage_id = if flags & FLAG_LINEAGE != 0 {
            let v = rd.u64()?;
            if v == 0 {
                return Err(CodecError::Invalid("snapshot lineage_id"));
            }
            v
        } else {
            0
        };
        let raw_len = rd.u64()?;
        let z_len = rd.u64()?;
        let membership = Membership::decode(&mut rd)?;
        let payload_crc = rd.u32()?;
        let header_crc_at = hdr.len().saturating_sub(rd.remaining());
        let header_crc = rd.u32()?;
        rd.finish()?;
        if rk_wal::crc32c(hdr.get(..header_crc_at).unwrap_or_default()) != header_crc {
            return Err(CodecError::BadCrc);
        }
        Ok(RkhsHeader {
            meta: HaSnapMeta {
                cluster_id,
                index,
                term,
                wal_floor,
                membership,
                requires_reset: flags & FLAG_REQUIRES_RESET != 0,
                min_replay_lsn,
                authoritative_membership: flags & FLAG_AUTHORITATIVE_MEMBERSHIP != 0,
                lineage_id,
            },
            raw_len,
            z_len,
            payload_crc,
            header_len: hdr.len(),
        })
    })();
    Ok(parsed.map(HeaderRead::V1))
}

/// Bounded payload reader that computes incremental CRC32C of compressed bytes and
/// distinguishes underlying I/O errors from zstd decode errors.
struct PayloadCrcReader<'a> {
    r: &'a mut dyn io::Read,
    remaining: u64,
    crc: u32,
    io_error: Option<io::Error>,
}

impl<'a> PayloadCrcReader<'a> {
    fn new(r: &'a mut dyn io::Read, z_len: u64) -> Self {
        Self {
            r,
            remaining: z_len,
            crc: 0,
            io_error: None,
        }
    }

    /// Finishes reading any unconsumed payload bytes, checks exact `z_len` and EOF, and
    /// verifies `payload_crc`.
    fn finish(mut self, expected_crc: u32) -> io::Result<core::result::Result<(), CodecError>> {
        if let Some(e) = self.io_error.take() {
            return Err(e);
        }
        let mut scratch = [0u8; 16 * 1024];
        while self.remaining > 0 {
            let want = usize::try_from(self.remaining)
                .unwrap_or(scratch.len())
                .min(scratch.len());
            let Some(dst) = scratch.get_mut(..want) else {
                break;
            };
            match self.r.read(dst) {
                Ok(0) => return Ok(Err(CodecError::Truncated)),
                Ok(n) => {
                    self.crc = crc32c_append(self.crc, dst.get(..n).unwrap_or_default());
                    self.remaining = self
                        .remaining
                        .saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        // Check exact EOF after the compressed payload.
        let mut extra = [0u8; 1];
        loop {
            match self.r.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Ok(Err(CodecError::TrailingBytes)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if self.crc != expected_crc {
            return Ok(Err(CodecError::BadCrc));
        }
        Ok(Ok(()))
    }
}

impl io::Read for PayloadCrcReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let Some(dst) = buf.get_mut(..want) else {
            return Ok(0);
        };
        match self.r.read(dst) {
            Ok(n) => {
                self.crc = crc32c_append(self.crc, dst.get(..n).unwrap_or_default());
                self.remaining = self
                    .remaining
                    .saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) => {
                let kind = e.kind();
                self.io_error = Some(e);
                Err(io::Error::new(kind, "underlying snapshot read error"))
            }
        }
    }
}

/// Streams and verifies an `RKHS` v1 envelope from `r` (up to `max_file` / `max_raw`),
/// invoking `on_entry` for every entry of the inner checkpoint without buffering the full
/// file or full uncompressed payload in RAM.
pub fn scan_rkhs_reader<F>(
    r: &mut dyn io::Read,
    max_file: u64,
    max_raw: u64,
    need_values: bool,
    on_entry: F,
) -> io::Result<core::result::Result<(HaSnapMeta, ScannedCheckpoint, u64), CodecError>>
where
    F: FnMut(&[u8], &[u8], Revision, Revision, u64) -> core::result::Result<(), CodecError>,
{
    let hdr = match read_rkhs_header(r)? {
        Ok(HeaderRead::V1(h)) => h,
        Ok(HeaderRead::Foreign { version, flags }) => {
            return Ok(Err(if version != SNAPSHOT_VERSION {
                CodecError::BadVersion(version)
            } else {
                CodecError::BadFlags(flags)
            }));
        }
        Err(e) => return Ok(Err(e)),
    };
    let total_len = u64::try_from(hdr.header_len)
        .unwrap_or(u64::MAX)
        .saturating_add(hdr.z_len);
    if total_len > max_file || hdr.raw_len > max_raw {
        return Ok(Err(CodecError::TooLarge));
    }
    let pr = PayloadCrcReader::new(r, hdr.z_len);
    let Ok(mut dec) = zstd::stream::read::Decoder::new(pr) else {
        return Ok(Err(CodecError::Invalid("zstd")));
    };
    let scan_res = scan_checkpoint_reader(&mut dec, hdr.raw_len, need_values, on_entry);
    let pr = dec.finish().into_inner();
    let payload_ok = pr.finish(hdr.payload_crc)?;
    if let Err(e) = payload_ok {
        return Ok(Err(e));
    }
    let scanned = match scan_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Ok(Err(e)),
        Err(_) => return Ok(Err(CodecError::Invalid("zstd"))),
    };
    if scanned.bytes != hdr.raw_len {
        return Ok(Err(CodecError::Invalid("snapshot raw length")));
    }
    if scanned.meta.applied_index != hdr.meta.index || scanned.meta.term != hdr.meta.term {
        return Ok(Err(CodecError::Invalid(
            "snapshot header differs from its checkpoint",
        )));
    }
    Ok(Ok((hdr.meta, scanned, total_len)))
}

/// Streams and decodes a full `(HaSnapMeta, Checkpoint, total_len)` from an `RKHS` reader
/// without buffering the compressed file or uncompressed checkpoint in RAM.
pub(crate) fn decode_rkhs_reader(
    r: &mut dyn io::Read,
    max_file: u64,
    max_raw: u64,
) -> io::Result<core::result::Result<(HaSnapMeta, Checkpoint, u64), CodecError>> {
    let mut entries = Vec::new();
    let (meta, scanned, total_len) = match scan_rkhs_reader(
        r,
        max_file,
        max_raw,
        true,
        |key, value, create_rev, mod_rev, version| {
            entries.push(KvEntry {
                key: Bytes::copy_from_slice(key),
                value: Bytes::copy_from_slice(value),
                create_rev,
                mod_rev,
                version,
            });
            Ok(())
        },
    )? {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    Ok(Ok((
        meta,
        Checkpoint::from_scanned(scanned.meta, entries, scanned.ttls),
        total_len,
    )))
}

/// Decodes and verifies a snapshot, also returning `(raw_len, payload_crc, payload)` so
/// callers that re-seal the envelope locally (`prepare_snapshot_install`) reuse the
/// already-verified payload CRC instead of re-hashing the compressed payload.
pub(crate) fn decode_snapshot_with_payload(
    buf: &[u8],
    max_raw: u64,
) -> core::result::Result<(HaSnapMeta, u64, u32, &[u8], Checkpoint), CodecError> {
    let (meta, raw_len, payload) = decode_snapshot_meta(buf)?;
    let payload_off = buf.len().saturating_sub(payload.len());
    let payload_crc = buf
        .get(payload_off.saturating_sub(8)..payload_off.saturating_sub(4))
        .and_then(read_u32_le)
        .ok_or(CodecError::Truncated)?;
    if raw_len > max_raw {
        return Err(CodecError::TooLarge);
    }
    let mut dec = zstd::stream::read::Decoder::new(io::Cursor::new(payload))
        .map_err(|_zstd| CodecError::Invalid("zstd"))?;
    let (ck, decoded_bytes) = decode_checkpoint_reader(&mut dec, raw_len)
        .map_err(|_zstd| CodecError::Invalid("zstd"))??;
    if decoded_bytes != raw_len {
        return Err(CodecError::Invalid("snapshot raw length"));
    }
    if ck.meta.applied_index != meta.index || ck.meta.term != meta.term {
        return Err(CodecError::Invalid(
            "snapshot header differs from its checkpoint",
        ));
    }
    Ok((meta, raw_len, payload_crc, payload, ck))
}

/// Fully decodes and verifies a snapshot, decompressing at most `max_raw` bytes via a
/// streaming zstd decoder (never materializing the full uncompressed `raw` buffer).
pub fn decode_snapshot(
    buf: &[u8],
    max_raw: u64,
) -> core::result::Result<(HaSnapMeta, Checkpoint), CodecError> {
    let (meta, _, _, _, ck) = decode_snapshot_with_payload(buf, max_raw)?;
    Ok((meta, ck))
}

/// Result of [`SnapshotTask::run`]: opaque, so only a real run can produce one, and only
/// the replica that issued the task accepts it
/// ([`crate::ha::Replica::on_snapshot_done`]). It cannot be forged:
///
/// ```compile_fail,E0423
/// use rk_raft_store::ha::snapshot::SnapshotRun;
/// fn forge(r: SnapshotRun) -> SnapshotRun {
///     SnapshotRun(r.0)
/// }
/// ```
#[derive(Clone, Debug)]
pub struct SnapshotRun(pub(crate) RunOutcome);

#[derive(Clone, Debug)]
pub(crate) enum RunOutcome {
    /// Durable: lightweight snapshot metadata (the compressed bytes are dropped right
    /// after publication and reloaded on demand only when a peer streams a snapshot), its
    /// WAL floor and the replica instance that issued it. A background snapshot is never
    /// [`HaSnapMeta::requires_reset`]: it covers durable, committed entries only and
    /// skips superseded WAL records through [`HaSnapMeta::min_replay_lsn`] instead, so
    /// publishing it never discards an acknowledged suffix.
    Published {
        info: SnapshotInfo,
        floor: u64,
        owner: u64,
    },
    /// A newer snapshot was published meanwhile; nothing written.
    Superseded,
    /// A transfer-only re-encode ([`SnapshotTask::transfer_only`]): nothing written, the
    /// blob is only a send source for peers.
    Encoded { blob: Arc<SnapshotBlob>, owner: u64 },
}

impl SnapshotRun {
    /// Index of the published snapshot (`None`: superseded, nothing written).
    #[must_use]
    pub fn published_index(&self) -> Option<u64> {
        match &self.0 {
            RunOutcome::Published { info, .. } => Some(info.index),
            RunOutcome::Superseded | RunOutcome::Encoded { .. } => None,
        }
    }
}

/// Snapshot work pinned by the replica, run on any thread.
#[derive(Debug)]
pub struct SnapshotTask {
    pub(crate) meta: HaSnapMeta,
    pub(crate) current_rev: Revision,
    pub(crate) compacted_rev: Revision,
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) ttls: Option<Arc<BTreeMap<Bytes, u32>>>,
    pub(crate) level: i32,
    pub(crate) keep: Vec<u64>,
    pub(crate) gate: Arc<AtomicU64>,
    pub(crate) limits: SnapshotLimits,
    /// Replica instance the task belongs to (its snapshot store is bound to it).
    pub(crate) owner: u64,
    /// Re-encode the snapshot the replica already holds on disk at [`Self::index`] (one
    /// over the publication cap, e.g. recovered after the cap was lowered) as a send
    /// source only: nothing is published, the WAL floor and the recovery snapshot stay.
    pub(crate) transfer_only: bool,
}

#[cold]
#[inline(never)]
fn foreign_store() -> crate::error::Error {
    err(
        ErrorKind::ForeignCheckpoint,
        "snapshot task run against a store its replica is not bound to",
    )
}

impl SnapshotTask {
    /// Index the snapshot covers.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.meta.index
    }

    /// Encodes, publishes atomically + durably, then prunes snapshots outside the
    /// retained set. Never publishes below a newer snapshot already published, never
    /// publishes one over the size limits, and refuses a store its replica is not bound
    /// to ([`crate::error::ErrorKind::ForeignCheckpoint`]).
    pub fn run(self, store: &mut dyn CheckpointStore) -> Result<SnapshotRun> {
        if store.bound_owner() != self.owner {
            return Err(foreign_store());
        }
        match self.build()? {
            Some(built) => built.publish(store),
            None => Ok(SnapshotRun(RunOutcome::Superseded)),
        }
    }

    /// The CPU-heavy half (encode + zstd), touching no store; `None` when superseded.
    pub fn build(self) -> Result<Option<BuiltSnapshot>> {
        if self.meta.index < self.gate.load(Ordering::Acquire) {
            return Ok(None);
        }
        let blob = encode_bounded_with_ttls(
            &self.meta,
            self.current_rev,
            self.compacted_rev,
            &self.snapshot,
            self.ttls.as_deref(),
            self.level,
            self.limits,
        )?;
        let info = SnapshotInfo::from_local(
            &self.meta,
            u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
        );
        Ok(Some(BuiltSnapshot {
            blob,
            info,
            floor: self.meta.wal_floor,
            keep: self.keep,
            gate: self.gate,
            owner: self.owner,
            transfer_only: self.transfer_only,
        }))
    }
}

/// An encoded snapshot waiting for [`BuiltSnapshot::publish`].
#[derive(Debug)]
pub struct BuiltSnapshot {
    blob: SnapshotBlob,
    info: SnapshotInfo,
    floor: u64,
    keep: Vec<u64>,
    gate: Arc<AtomicU64>,
    owner: u64,
    transfer_only: bool,
}

impl BuiltSnapshot {
    /// The I/O half: atomic durable publish + pruning (see [`SnapshotTask::run`]).
    pub fn publish(self, store: &mut dyn CheckpointStore) -> Result<SnapshotRun> {
        if store.bound_owner() != self.owner {
            return Err(foreign_store());
        }
        if self.transfer_only {
            return Ok(SnapshotRun(RunOutcome::Encoded {
                blob: Arc::new(self.blob),
                owner: self.owner,
            }));
        }
        let published = publish_blob(store, &self.gate, &self.blob, &self.keep)?;
        let info = self.info;
        // Drop the full compressed blob immediately after publishing to disk so idle
        // replicas never retain the snapshot in RAM.
        drop(self.blob);
        Ok(SnapshotRun(match published {
            Some(()) => RunOutcome::Published {
                info,
                floor: self.floor,
                owner: self.owner,
            },
            None => RunOutcome::Superseded,
        }))
    }

    /// Stages `.tmp` creation, full file write, and `sync_all()` completely outside
    /// `ckpts`'s mutex when `stager` is available, acquiring `ckpts` only for the brief
    /// owner check and final atomic `rename` + `sync_dir` + pruning.
    pub(crate) fn publish_unlocked<C: CheckpointStore>(
        self,
        ckpts: &std::sync::Mutex<C>,
        stager: Option<&dyn crate::checkpoint::CheckpointStager>,
    ) -> Result<SnapshotRun> {
        let Some(stager) = stager else {
            let mut guard = ckpts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return self.publish(&mut *guard);
        };
        if self.transfer_only {
            let bound = ckpts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .bound_owner();
            if bound != self.owner {
                return Err(foreign_store());
            }
            return Ok(SnapshotRun(RunOutcome::Encoded {
                blob: Arc::new(self.blob),
                owner: self.owner,
            }));
        }
        // Quick preflight before writing `.tmp` (no I/O under the mutex).
        {
            let bound = ckpts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .bound_owner();
            if bound != self.owner {
                return Err(foreign_store());
            }
        }
        if self.blob.index < self.gate.load(Ordering::Acquire) {
            return Ok(SnapshotRun(RunOutcome::Superseded));
        }
        if raw_flags(&self.blob.bytes).is_ok_and(authoritative_without_lineage) {
            return Err(lineage_free_authoritative());
        }
        // Heavy I/O (`.tmp` create, write, `sync_all`) runs completely lock-free!
        let staged = stager
            .stage(self.blob.index, &self.blob.bytes)
            .map_err(|e| io_err("stage snapshot", e))?;
        let index = self.blob.index;
        let info = self.info;
        // Free the compressed buffer before taking the commit lock.
        drop(self.blob);
        let published = {
            let mut store = ckpts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if store.bound_owner() != self.owner {
                drop(staged);
                return Err(foreign_store());
            }
            if index < self.gate.load(Ordering::Acquire) {
                drop(staged);
                None
            } else {
                store
                    .commit_staged(staged)
                    .map_err(|e| io_err("publish snapshot", e))?;
                self.gate.fetch_max(index, Ordering::AcqRel);
                if let Ok(all) = store.list() {
                    for old in all {
                        if old < index && !self.keep.contains(&old) {
                            drop(store.remove(old));
                        }
                    }
                }
                Some(())
            }
        };
        Ok(SnapshotRun(match published {
            Some(()) => RunOutcome::Published {
                info,
                floor: self.floor,
                owner: self.owner,
            },
            None => RunOutcome::Superseded,
        }))
    }
}

/// Publishes `blob` (unless superseded) and removes every snapshot strictly older
/// than it that is not in `keep`. `Ok(None)` when superseded. Once the publish itself
/// succeeded the result is `Ok(Some(()))`: listing / pruning is best effort (a snapshot
/// that refuses removal stays; recovery's WAL floor never relies on it being gone).
pub(crate) fn publish_blob(
    store: &mut dyn CheckpointStore,
    gate: &AtomicU64,
    blob: &SnapshotBlob,
    keep: &[u64],
) -> Result<Option<()>> {
    if blob.index < gate.load(Ordering::Acquire) {
        return Ok(None);
    }
    // Recovery would refuse it (module docs): never publish it.
    if raw_flags(&blob.bytes).is_ok_and(authoritative_without_lineage) {
        return Err(lineage_free_authoritative());
    }
    store
        .publish(blob.index, &blob.bytes)
        .map_err(|e| io_err("publish snapshot", e))?;
    gate.fetch_max(blob.index, Ordering::AcqRel);
    if let Ok(all) = store.list() {
        for old in all {
            if old < blob.index && !keep.contains(&old) {
                drop(store.remove(old));
            }
        }
    }
    Ok(Some(()))
}

/// Lock-free-staging variant of [`publish_blob`]: when `stager` is available, writes and
/// `sync_all()`s the `.tmp` file completely outside `ckpts`'s mutex, locking `ckpts` only
/// for the owner check and atomic `commit_staged` + prune.
pub(crate) fn publish_blob_unlocked<C: CheckpointStore>(
    ckpts: &std::sync::Mutex<C>,
    stager: Option<&dyn crate::checkpoint::CheckpointStager>,
    gate: &AtomicU64,
    owner: u64,
    blob: &SnapshotBlob,
    keep: &[u64],
) -> Result<Option<()>> {
    let Some(stager) = stager else {
        let mut store = ckpts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if store.bound_owner() != owner {
            return Err(foreign_store());
        }
        return publish_blob(&mut *store, gate, blob, keep);
    };
    {
        let bound = ckpts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .bound_owner();
        if bound != owner {
            return Err(foreign_store());
        }
    }
    if blob.index < gate.load(Ordering::Acquire) {
        return Ok(None);
    }
    if raw_flags(&blob.bytes).is_ok_and(authoritative_without_lineage) {
        return Err(lineage_free_authoritative());
    }
    let staged = stager
        .stage(blob.index, &blob.bytes)
        .map_err(|e| io_err("stage snapshot", e))?;
    let mut store = ckpts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if store.bound_owner() != owner {
        drop(staged);
        return Err(foreign_store());
    }
    if blob.index < gate.load(Ordering::Acquire) {
        drop(staged);
        return Ok(None);
    }
    store
        .commit_staged(staged)
        .map_err(|e| io_err("publish snapshot", e))?;
    gate.fetch_max(blob.index, Ordering::AcqRel);
    if let Ok(all) = store.list() {
        for old in all {
            if old < blob.index && !keep.contains(&old) {
                drop(store.remove(old));
            }
        }
    }
    Ok(Some(()))
}

/// What [`load_snapshots`] found.
#[derive(Debug, Default)]
pub struct LoadedSnapshots {
    /// Newest verified snapshot: header, verified checkpoint and the raw blob.
    pub latest: Option<(HaSnapMeta, Checkpoint, Arc<SnapshotBlob>)>,
    /// The newest verified snapshot's index → its WAL floor (the only floor recovery
    /// trusts: older, possibly obsolete snapshots never lower it).
    pub retained: BTreeMap<u64, u64>,
    /// Newer snapshots that failed decoding (genuinely corrupt; removed when possible).
    pub skipped: Vec<u64>,
}

#[cold]
#[inline(never)]
fn fail_closed(what: &'static str) -> crate::error::Error {
    err(ErrorKind::CheckpointIo, what)
}

#[cold]
#[inline(never)]
fn lineage_free_authoritative() -> crate::error::Error {
    err(
        ErrorKind::CheckpointCorrupt,
        "authoritative HA snapshot without a cluster lineage",
    )
}

#[cold]
#[inline(never)]
fn unsupported_snapshot_format(e: CodecError) -> crate::error::Error {
    codec_err(
        ErrorKind::UnsupportedFormat,
        "snapshot/checkpoint was written in another on-disk format (a newer RustKube); \
         refusing to start (nothing modified): run the newer binary again, or restore a \
         snapshot taken with this version",
        e,
    )
}

/// Format-only check for snapshots older than the selected `latest` (no entry table
/// allocation, streaming zstd decode): detects valid-CRC or indeterminate future-version
/// / unknown-flag `"RKCK"` / `"RKHS"` envelopes (including an inner `"RKCK"` payload
/// inside `"RKHS"`), and refuses (`CodecError::TooLarge`) whenever the raw payload
/// exceeds `max_raw` so an uninspected file is never treated as safe to prune.
fn check_snapshot_format(bytes: &[u8], max_raw: u64) -> core::result::Result<(), CodecError> {
    if bytes.starts_with(&CHECKPOINT_MAGIC) {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_raw {
            return Err(CodecError::TooLarge);
        }
        return check_checkpoint_format(bytes);
    }
    let (_, raw_len, payload) = decode_snapshot_meta(bytes)?;
    if raw_len > max_raw {
        return Err(CodecError::TooLarge);
    }
    let mut dec = zstd::stream::read::Decoder::new(io::Cursor::new(payload))
        .map_err(|_zstd| CodecError::Invalid("zstd"))?;
    let _ = verify_checkpoint_format_fast_reader(&mut dec, raw_len)
        .map_err(|_zstd| CodecError::Invalid("zstd"))??;
    Ok(())
}

/// Streams a format-only check of an older snapshot from `store` without buffering either
/// the compressed file or the uncompressed payload in RAM (falling back to full-buffer
/// [`check_snapshot_format`] only on the rare foreign-version / unknown-flag `RKHS`
/// header that needs [`classify_foreign_rkhs`]).
fn check_older_snapshot_stream(
    store: &mut dyn CheckpointStore,
    index: u64,
    max_file: u64,
    max_raw: u64,
) -> Result<()> {
    let (mut reader, file_len) = match store.open_read(index, max_file) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err("read snapshot", e)),
    };
    let mut magic = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let Some(dst) = magic.get_mut(got..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err("read snapshot", e)),
        }
    }
    if got < 4 {
        return Ok(());
    }
    let mut chained = io::Cursor::new(magic).chain(reader);
    if magic == CHECKPOINT_MAGIC {
        if file_len > max_raw {
            return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
        }
        match verify_checkpoint_format_fast_reader(&mut chained, max_raw)
            .map_err(|e| io_err("read snapshot", e))?
        {
            Ok(FormatFastCheck::SupportedHeader) => return Ok(()),
            Err(CodecError::TooLarge) => {
                return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
            }
            Err(e) if e.is_unsupported_format() => {
                return Err(unsupported_snapshot_format(e));
            }
            Err(_corrupt) => return Ok(()),
        }
    }
    if magic != SNAPSHOT_MAGIC {
        return Ok(());
    }
    let hdr = match read_rkhs_header(&mut chained).map_err(|e| io_err("read snapshot", e))? {
        Ok(HeaderRead::V1(h)) => h,
        Ok(HeaderRead::Foreign { .. }) => {
            drop(chained);
            let bytes = match store.read(index, max_file) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(io_err("read snapshot", e)),
            };
            return match check_snapshot_format(&bytes, max_raw) {
                Ok(()) => Ok(()),
                Err(CodecError::TooLarge) => {
                    Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"))
                }
                Err(e) if e.is_unsupported_format() => Err(unsupported_snapshot_format(e)),
                Err(_corrupt) => Ok(()),
            };
        }
        Err(_corrupt) => return Ok(()),
    };
    let total_len = u64::try_from(hdr.header_len)
        .unwrap_or(u64::MAX)
        .saturating_add(hdr.z_len);
    if total_len > max_file {
        return Err(fail_closed("snapshot exceeds max_snapshot_file_bytes"));
    }
    if hdr.raw_len > max_raw {
        return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
    }
    let pr = PayloadCrcReader::new(&mut chained, hdr.z_len);
    let Ok(mut dec) = zstd::stream::read::Decoder::new(pr) else {
        return Ok(());
    };
    let fmt_res = verify_checkpoint_format_fast_reader(&mut dec, hdr.raw_len);
    if matches!(fmt_res, Ok(Ok(FormatFastCheck::SupportedHeader))) {
        return Ok(());
    }
    let pr = dec.finish().into_inner();
    match pr
        .finish(hdr.payload_crc)
        .map_err(|e| io_err("read snapshot", e))?
    {
        Ok(()) => {}
        Err(_bad_crc_or_len) => return Ok(()),
    }
    match fmt_res {
        Ok(Err(CodecError::TooLarge)) => {
            Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"))
        }
        Ok(Err(e)) if e.is_unsupported_format() => Err(unsupported_snapshot_format(e)),
        Ok(Ok(_) | Err(_)) | Err(_) => Ok(()),
    }
}

/// Streaming variant of [`LoadedSnapshots`] for [`crate::ha::Replica::open`]: returns
/// lightweight [`SnapshotInfo`] instead of keeping the compressed `RKHS` bytes in RAM.
#[derive(Debug, Default)]
pub(crate) struct ScannedSnapshots {
    pub(crate) latest: Option<(HaSnapMeta, Checkpoint, SnapshotInfo)>,
    pub(crate) retained: BTreeMap<u64, u64>,
    pub(crate) skipped: Vec<u64>,
}

/// Streams recovery snapshot scanning for [`crate::ha::Replica::open`]: decodes the
/// newest valid snapshot directly from `open_read` (never buffering compressed +
/// uncompressed copies simultaneously) and stream-verifies every older snapshot on disk.
pub(crate) fn scan_snapshots_streaming(
    store: &mut dyn CheckpointStore,
    cluster_id: u64,
    max_file: u64,
    max_raw: u64,
) -> Result<ScannedSnapshots> {
    let mut all = store.list().map_err(|e| io_err("list snapshots", e))?;
    all.retain(|&i| i != HARD_STATE_INDEX);
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.dedup();
    let mut out = ScannedSnapshots::default();
    for index in all {
        if out.latest.is_some() {
            check_older_snapshot_stream(store, index, max_file, max_raw)?;
            continue;
        }
        let (mut reader, file_len) = match store.open_read(index, max_file) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err("read snapshot", e)),
        };
        let mut magic = [0u8; 4];
        let mut got = 0usize;
        while got < 4 {
            let Some(dst) = magic.get_mut(got..) else {
                break;
            };
            match reader.read(dst) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_err("read snapshot", e)),
            }
        }
        if got < 4 {
            out.skipped.push(index);
            continue;
        }
        let mut chained = io::Cursor::new(magic).chain(reader);
        let (meta, ck, local_len) = if magic == CHECKPOINT_MAGIC {
            if file_len > max_raw {
                return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
            }
            let (ck, ck_len) = match decode_checkpoint_reader(&mut chained, max_raw)
                .map_err(|e| io_err("read snapshot", e))?
            {
                Ok(v) => v,
                Err(CodecError::TooLarge) => {
                    return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
                }
                Err(e) if e.is_unsupported_format() => {
                    return Err(unsupported_snapshot_format(e));
                }
                Err(_corrupt) => {
                    out.skipped.push(index);
                    continue;
                }
            };
            let meta = HaSnapMeta {
                cluster_id,
                index: ck.meta.applied_index,
                term: ck.meta.term,
                wal_floor: ck.meta.applied_index,
                membership: Membership::default(),
                requires_reset: false,
                min_replay_lsn: 0,
                authoritative_membership: false,
                lineage_id: 0,
            };
            (meta, ck, ck_len)
        } else if magic == SNAPSHOT_MAGIC {
            match decode_rkhs_reader(&mut chained, max_file, max_raw)
                .map_err(|e| io_err("read snapshot", e))?
            {
                Ok(v) => v,
                Err(CodecError::TooLarge) => {
                    return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
                }
                Err(e) if e.is_unsupported_format() => {
                    // Distinguish version/flag bit rot from a genuine future envelope.
                    drop(chained);
                    let bytes = match store.read(index, max_file) {
                        Ok(b) => b,
                        Err(re) if re.kind() == io::ErrorKind::NotFound => continue,
                        Err(re) => return Err(io_err("read snapshot", re)),
                    };
                    match decode_snapshot(&bytes, max_raw) {
                        Ok((m, ck)) => (m, ck, u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
                        Err(CodecError::TooLarge) => {
                            return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
                        }
                        Err(fe) if fe.is_unsupported_format() => {
                            return Err(unsupported_snapshot_format(fe));
                        }
                        Err(_corrupt) => {
                            out.skipped.push(index);
                            continue;
                        }
                    }
                }
                Err(_corrupt) => {
                    out.skipped.push(index);
                    continue;
                }
            }
        } else {
            out.skipped.push(index);
            continue;
        };
        if meta.cluster_id != cluster_id {
            return Err(err(ErrorKind::InvalidConfig, "snapshot of another cluster"));
        }
        if meta.authoritative_membership && meta.lineage_id == 0 {
            return Err(lineage_free_authoritative());
        }
        if meta.index != index {
            return Err(fail_closed("snapshot stored under another index"));
        }
        out.retained.insert(index, meta.wal_floor);
        let info = SnapshotInfo::from_local(&meta, local_len);
        out.latest = Some((meta, ck, info));
    }
    store.sync().map_err(|e| io_err("sync snapshot store", e))?;
    Ok(out)
}

/// Scans every checkpoint / snapshot on disk without modifying or deleting any file.
///
/// Picks the newest snapshot that verifies completely and inspects **every** remaining
/// checkpoint file on disk for unsupported on-disk formats before returning. Any
/// valid-CRC future-version or unknown-flag file (`"RKCK"`, outer `"RKHS"`, or inner
/// `"RKCK"` payload) fails closed with [`ErrorKind::UnsupportedFormat`] without touching
/// disk; genuinely torn / bit-rotted files are recorded in [`LoadedSnapshots::skipped`]
/// for the caller to prune only once recovery has accepted the WAL.
pub(crate) fn scan_snapshots(
    store: &mut dyn CheckpointStore,
    cluster_id: u64,
    max_file: u64,
    max_raw: u64,
) -> Result<LoadedSnapshots> {
    let mut all = store.list().map_err(|e| io_err("list snapshots", e))?;
    all.retain(|&i| i != HARD_STATE_INDEX);
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.dedup();
    let mut out = LoadedSnapshots::default();
    for index in all {
        if out.latest.is_some() {
            check_older_snapshot_stream(store, index, max_file, max_raw)?;
            continue;
        }
        let bytes = match store.read(index, max_file) {
            Ok(b) => b,
            // Listed, then gone (a concurrent prune): nothing to verify or remove.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err("read snapshot", e)),
        };
        let (meta, ck) = if bytes.starts_with(&CHECKPOINT_MAGIC) {
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_raw {
                return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
            }
            let ck = match decode_checkpoint(&bytes) {
                Ok(ck) => ck,
                Err(e) if e.is_unsupported_format() => {
                    return Err(unsupported_snapshot_format(e));
                }
                Err(_corrupt) => {
                    out.skipped.push(index);
                    continue;
                }
            };
            let meta = HaSnapMeta {
                cluster_id,
                index: ck.meta.applied_index,
                term: ck.meta.term,
                wal_floor: ck.meta.applied_index,
                membership: Membership::default(),
                requires_reset: false,
                min_replay_lsn: 0,
                authoritative_membership: false,
                lineage_id: 0,
            };
            (meta, ck)
        } else {
            match decode_snapshot(&bytes, max_raw) {
                Ok(v) => v,
                Err(CodecError::TooLarge) => {
                    return Err(fail_closed("snapshot exceeds max_snapshot_raw_bytes"));
                }
                Err(e) if e.is_unsupported_format() => {
                    return Err(unsupported_snapshot_format(e));
                }
                Err(_corrupt) => {
                    out.skipped.push(index);
                    continue;
                }
            }
        };
        if meta.cluster_id != cluster_id {
            return Err(err(ErrorKind::InvalidConfig, "snapshot of another cluster"));
        }
        if meta.authoritative_membership && meta.lineage_id == 0 {
            return Err(lineage_free_authoritative());
        }
        if meta.index != index {
            return Err(fail_closed("snapshot stored under another index"));
        }
        out.retained.insert(index, meta.wal_floor);
        let blob = SnapshotBlob {
            index,
            term: meta.term,
            crc: rk_wal::crc32c(&bytes),
            bytes: Bytes::from(bytes),
        };
        out.latest = Some((meta, ck, Arc::new(blob)));
    }
    store.sync().map_err(|e| io_err("sync snapshot store", e))?;
    Ok(out)
}

/// Loads the newest snapshot that verifies completely. Only a genuine decode failure
/// (magic / CRC / structure) skips — and removes — a file; a valid-CRC future format
/// version or unknown flag ([`ErrorKind::UnsupportedFormat`]), an I/O error (`EIO`,
/// `EMFILE`, …), a file over `max_file` / `max_raw`, a foreign cluster ID, a misnamed
/// file or an authoritative HA snapshot without a cluster lineage
/// ([`ErrorKind::CheckpointCorrupt`]) stop the load with an error and leave every file in
/// place.
pub fn load_snapshots(
    store: &mut dyn CheckpointStore,
    cluster_id: u64,
    max_file: u64,
    max_raw: u64,
) -> Result<LoadedSnapshots> {
    let out = scan_snapshots(store, cluster_id, max_file, max_raw)?;
    for &bad in &out.skipped {
        drop(store.remove(bad));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::TxnRequest;

    use super::*;
    use crate::checkpoint::{MemCheckpointStore, encode_checkpoint};

    fn sample(n: usize) -> MvccCacher {
        let m = MvccCacher::new();
        for i in 0..n {
            m.txn_sync(TxnRequest::put(format!("/k/{i:05}"), vec![b'x'; 300]))
                .unwrap();
        }
        m
    }

    fn meta(index: u64) -> HaSnapMeta {
        HaSnapMeta {
            cluster_id: 7,
            index,
            term: 2,
            wal_floor: index / 2,
            membership: Membership::with_voters(&[1, 2, 3]),
            requires_reset: false,
            min_replay_lsn: 0,
            authoritative_membership: true,
            lineage_id: 0,
        }
    }

    /// [`meta`] carrying its mandatory cluster lineage (publishable / streamable).
    fn lmeta(index: u64) -> HaSnapMeta {
        HaSnapMeta {
            lineage_id: 0x5EED,
            ..meta(index)
        }
    }

    #[test]
    fn envelope_roundtrips_compresses_and_rejects_corruption() {
        let m = sample(200);
        let snap = m.snapshot();
        let blob = encode_snapshot(&meta(10), snap.revision(), Revision(0), &snap, 1).unwrap();
        assert!(
            blob.bytes.len() < 200 * 300 / 4,
            "zstd compresses repetitive values"
        );
        let (h, ck) = decode_snapshot(&blob.bytes, 1 << 30).unwrap();
        assert_eq!(h, meta(10));
        assert_eq!(ck.entries.len(), 200);
        assert_eq!(ck.meta.current_rev, snap.revision());
        assert_eq!(
            decode_snapshot(&blob.bytes, 64).unwrap_err(),
            CodecError::TooLarge,
            "bounded decompression"
        );
        for i in (0..blob.bytes.len()).step_by(7) {
            let mut bad = blob.bytes.to_vec();
            bad[i] ^= 0x10;
            assert!(decode_snapshot(&bad, 1 << 30).is_err(), "flip at {i}");
        }
    }

    #[test]
    fn publish_prunes_and_gate_orders() {
        let m = sample(3);
        let snap = m.snapshot();
        let mut store = MemCheckpointStore::default();
        let gate = Arc::new(AtomicU64::new(0));
        for idx in [5, 9, 12] {
            let blob =
                encode_snapshot(&lmeta(idx), snap.revision(), Revision(0), &snap, 1).unwrap();
            let keep = if idx == 12 { vec![9] } else { vec![] };
            assert!(
                publish_blob(&mut store, &gate, &blob, &keep)
                    .unwrap()
                    .is_some()
            );
        }
        let mut l = store.list().unwrap();
        l.sort_unstable();
        assert_eq!(l, vec![9, 12]);
        let stale = encode_snapshot(&meta(8), snap.revision(), Revision(0), &snap, 1).unwrap();
        assert!(
            publish_blob(&mut store, &gate, &stale, &[])
                .unwrap()
                .is_none()
        );
        let loaded = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap();
        assert_eq!(loaded.latest.as_ref().unwrap().0.index, 12);
        assert_eq!(
            loaded.retained.into_iter().collect::<Vec<_>>(),
            vec![(12, 6)],
            "only the newest verified snapshot's floor is trusted"
        );
        // Another cluster's snapshots stop the load and stay on disk.
        let foreign = load_snapshots(&mut store, 8, 1 << 30, 1 << 30);
        assert_eq!(foreign.unwrap_err().kind(), ErrorKind::InvalidConfig);
        // Over the raw limit: fail closed, nothing removed.
        assert!(load_snapshots(&mut store, 7, 1 << 30, 16).is_err());
        assert_eq!(store.list().unwrap().len(), 2);
    }

    /// R16: an authoritative HA snapshot without its mandatory cluster lineage is never
    /// published, and one found on disk fails the load closed (`CheckpointCorrupt`)
    /// without removing it or falling back to an older snapshot; a raw `RKCK` single-node
    /// checkpoint (no lineage, never authoritative) still loads.
    #[test]
    fn lineage_free_authoritative_snapshots_fail_closed() {
        let m = sample(3);
        let snap = m.snapshot();
        let mut store = MemCheckpointStore::default();
        let gate = Arc::new(AtomicU64::new(0));
        let good = encode_snapshot(&lmeta(5), snap.revision(), Revision(0), &snap, 1).unwrap();
        publish_blob(&mut store, &gate, &good, &[])
            .unwrap()
            .unwrap();
        let bad = encode_snapshot(&meta(9), snap.revision(), Revision(0), &snap, 1).unwrap();
        let e = publish_blob(&mut store, &gate, &bad, &[5]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        assert_eq!(store.list().unwrap(), vec![5], "nothing published");
        // Planted anyway (e.g. by an unreleased draft): the open stops, nothing removed.
        store.publish(9, &bad.bytes).unwrap();
        let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        let mut l = store.list().unwrap();
        l.sort_unstable();
        assert_eq!(l, vec![5, 9]);
        // A raw single-node checkpoint above it is the shipped upgrade source.
        let ck = CheckpointMeta {
            term: 2,
            applied_index: 11,
            current_rev: snap.revision(),
            compacted_rev: Revision(0),
        };
        let mut raw = Vec::new();
        let mut entries = snap.iter_prefix(b"").map(|e| &**e);
        encode_checkpoint(&ck, &mut entries, &mut raw).unwrap();
        store.publish(11, &raw).unwrap();
        let loaded = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap();
        let (lm, _, _) = loaded.latest.unwrap();
        assert_eq!((lm.index, lm.lineage_id), (11, 0));
        assert!(!lm.authoritative_membership);
    }

    /// The envelope decoder of releases before the replay floor: flag bit 0 only, no
    /// `min_replay_lsn` field.
    fn pre_r4_decodes(buf: &[u8]) -> bool {
        pre_r4_decode(buf).is_ok()
    }

    fn pre_r4_decode(buf: &[u8]) -> core::result::Result<(), CodecError> {
        let mut r = Rd::new(buf);
        if r.take(4)? != SNAPSHOT_MAGIC || r.u16()? != SNAPSHOT_VERSION {
            return Err(CodecError::BadMagic);
        }
        if r.u16()? & !FLAG_REQUIRES_RESET != 0 {
            return Err(CodecError::Invalid("snapshot flags"));
        }
        for _ in 0..4 {
            r.u64()?; // cluster, index, term, wal_floor
        }
        r.u64()?; // raw_len
        let z_len = usize::try_from(r.u64()?).map_err(|_big| CodecError::TooLarge)?;
        Membership::decode(&mut r)?;
        let payload_crc = r.u32()?;
        let header_len = buf.len() - r.remaining();
        let header_crc = r.u32()?;
        if rk_wal::crc32c(&buf[..header_len]) != header_crc {
            return Err(CodecError::BadCrc);
        }
        if rk_wal::crc32c(r.take(z_len)?) != payload_crc {
            return Err(CodecError::BadCrc);
        }
        r.finish()
    }

    #[test]
    fn bounded_encode_refuses_oversize_and_flags_roundtrip() {
        let m = sample(50);
        let snap = m.snapshot();
        let mut installed = meta(10);
        installed.requires_reset = true;
        let tight = SnapshotLimits {
            max_raw: 1024,
            max_file: u64::MAX,
        };
        let e = encode_bounded(&installed, snap.revision(), Revision(0), &snap, 1, tight);
        assert_eq!(e.unwrap_err().kind(), ErrorKind::InvalidConfig);
        let tiny_file = SnapshotLimits {
            max_raw: u64::MAX,
            max_file: 64,
        };
        let e = encode_bounded(
            &installed,
            snap.revision(),
            Revision(0),
            &snap,
            1,
            tiny_file,
        );
        assert_eq!(e.unwrap_err().kind(), ErrorKind::InvalidConfig);
        installed.min_replay_lsn = 77;
        let blob = encode_snapshot(&installed, snap.revision(), Revision(0), &snap, 1).unwrap();
        let (m1, _, _) = decode_snapshot_meta(&blob.bytes).unwrap();
        assert!(m1.requires_reset);
        assert_eq!(m1.min_replay_lsn, 77, "min_replay_lsn roundtrips");
        let local = rewrite_wal_floor(&blob.bytes, 3, false, true, 0).unwrap();
        let (m2, _, _) = decode_snapshot_meta(&local).unwrap();
        assert_eq!(
            (m2.wal_floor, m2.requires_reset, m2.min_replay_lsn),
            (3, false, 0),
            "an installed copy never carries the sender's WAL record indexes"
        );
        assert!(
            m2.authoritative_membership,
            "installed copy not authoritative"
        );
        // A lineage-free authoritative snapshot has no wire form (R16).
        let lineage_free =
            Arc::new(encode_snapshot(&installed, snap.revision(), Revision(0), &snap, 1).unwrap());
        assert_eq!(lineage_free.bytes[6..8], [11, 0]);
        assert!(wire_blob(&lineage_free).is_err());
        // The wire form never carries flag bit 1 (nor 3); the lineage (bit 2) stays.
        installed.lineage_id = 0x5EED;
        let local = encode_snapshot(&installed, snap.revision(), Revision(0), &snap, 1).unwrap();
        let local = Arc::new(local);
        assert_eq!(
            local.bytes[6..8],
            [15, 0],
            "local file keeps its replay floor, lineage and authoritative bit"
        );
        let wire = wire_blob(&local).unwrap();
        assert_eq!(
            wire.bytes[6..8],
            [5, 0],
            "a local-only bit sent on the wire"
        );
        assert_eq!(wire.crc, rk_wal::crc32c(&wire.bytes));
        assert_eq!((wire.index, wire.term), (local.index, local.term));
        let (mw, _, _) = decode_snapshot_meta(&wire.bytes).unwrap();
        assert_eq!((mw.min_replay_lsn, mw.requires_reset), (0, true));
        assert!(!mw.authoritative_membership);
        assert!(!carries_local_membership_flags(&wire.bytes));
        assert!(carries_local_membership_flags(&local.bytes));
        assert!(!pre_r4_decodes(&local.bytes));
        // Envelopes of earlier releases (no flag bit 1) still decode with `0`.
        let mut legacy = meta(10);
        legacy.authoritative_membership = false;
        let old = encode_snapshot(&legacy, snap.revision(), Revision(0), &snap, 1).unwrap();
        assert_eq!(old.bytes[6..8], [0, 0]);
        assert_eq!(
            decode_snapshot_meta(&old.bytes).unwrap().0.min_replay_lsn,
            0
        );
    }

    /// Flag bit 2 (lineage) round-trips locally, survives every reseal and stays on the
    /// wire; a zero lineage behind the flag is refused.
    #[test]
    fn lineage_round_trips_and_stays_on_the_wire() {
        let m = sample(5);
        let snap = m.snapshot();
        let mut local = meta(10);
        local.lineage_id = 0xFEED;
        local.min_replay_lsn = 3;
        let blob =
            Arc::new(encode_snapshot(&local, snap.revision(), Revision(0), &snap, 1).unwrap());
        assert_eq!(blob.bytes[6..8], [2 | 4 | 8, 0]);
        assert_eq!(decode_snapshot(&blob.bytes, 1 << 30).unwrap().0, local);
        let wire = wire_blob(&blob).unwrap();
        let (mw, _, _) = decode_snapshot_meta(&wire.bytes).unwrap();
        assert_eq!((mw.lineage_id, mw.min_replay_lsn), (0xFEED, 0));
        let resealed = rewrite_local_meta(&blob.bytes, 7, false, 4).unwrap();
        assert_eq!(
            decode_snapshot_meta(&resealed).unwrap().0.lineage_id,
            0xFEED
        );
        let installed = rewrite_wal_floor(&wire.bytes, 2, true, true, 0xBEEF).unwrap();
        assert_eq!(
            decode_snapshot_meta(&installed).unwrap().0.lineage_id,
            0xBEEF
        );
        // Flag set with a zero field: non-canonical, refused.
        let (meta0, raw_len, payload) = decode_snapshot_meta(&wire.bytes).unwrap();
        let mut zero = meta0;
        zero.lineage_id = 0;
        let mut buf = envelope(&zero, raw_len, payload);
        let flags = u16::from_le_bytes([buf[6], buf[7]]) | FLAG_LINEAGE;
        buf[6..8].copy_from_slice(&flags.to_le_bytes());
        // Header up to (and including) the payload CRC, without the header CRC.
        let mut hdr = buf[..buf.len() - payload.len() - 4].to_vec();
        // Insert an explicit zero lineage right before raw_len (after wal_floor).
        let at = 4 + 2 + 2 + 8 * 4;
        hdr.splice(at..at, 0u64.to_le_bytes());
        let crc = rk_wal::crc32c(&hdr);
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(payload);
        assert_eq!(
            decode_snapshot_meta(&hdr).unwrap_err(),
            CodecError::Invalid("snapshot lineage_id")
        );
    }

    /// Flag bit 3 (authoritative membership) is local-only: it round-trips through the
    /// file and a replay-floor reseal; wire blobs strip it, non-authoritative or
    /// empty-voter blobs have no wire form, and unknown flag bits are rejected.
    #[test]
    fn authoritative_membership_is_affirmative_and_local_only() {
        let m = sample(5);
        let snap = m.snapshot();
        let mut local = meta(10);
        local.min_replay_lsn = 9;
        let blob =
            Arc::new(encode_snapshot(&local, snap.revision(), Revision(0), &snap, 1).unwrap());
        assert_eq!(blob.bytes[6..8], [10, 0]);
        let (m1, _, _) = decode_snapshot_meta(&blob.bytes).unwrap();
        assert!(m1.authoritative_membership);
        let resealed = rewrite_min_replay_lsn(&blob.bytes, 4).unwrap();
        let (m2, _, _) = decode_snapshot_meta(&resealed).unwrap();
        assert!(m2.authoritative_membership && m2.min_replay_lsn == 4);
        assert!(!pre_r4_decodes(&blob.bytes));

        // Snapshot without bit 3: non-authoritative, never streamed.
        local.authoritative_membership = false;
        let uncert =
            Arc::new(encode_snapshot(&local, snap.revision(), Revision(0), &snap, 1).unwrap());
        assert_eq!(uncert.bytes[6..8], [2, 0]);
        assert!(
            !decode_snapshot_meta(&uncert.bytes)
                .unwrap()
                .0
                .authoritative_membership
        );
        assert!(
            wire_blob(&uncert).is_err(),
            "uncertified snapshot has a wire form"
        );
        assert!(!carries_local_membership_flags(&uncert.bytes));

        // Authoritative snapshot with empty voters: never streamed either.
        let mut empty_voters = meta(10);
        empty_voters.membership = Membership::default();
        let empty_blob = Arc::new(
            encode_snapshot(&empty_voters, snap.revision(), Revision(0), &snap, 1).unwrap(),
        );
        assert!(wire_blob(&empty_blob).is_err());

        // Unknown flag bits (e.g. bit 4 = 16) with valid CRC are rejected as `BadFlags`,
        // while bit rot in the version or flag bytes (invalid CRC) stays `BadCrc`.
        for bad_flags in [16u16, 24u16, 32u16] {
            let (mut meta, raw_len, payload) = decode_snapshot_meta(&uncert.bytes).unwrap();
            meta.min_replay_lsn = 0;
            let mut buf = envelope(&meta, raw_len, payload);
            buf[6..8].copy_from_slice(&bad_flags.to_le_bytes());
            assert_eq!(
                decode_snapshot_meta(&buf).unwrap_err(),
                CodecError::BadCrc,
                "unsealed flag flip {bad_flags:#x} must be BadCrc"
            );
            let header_len = buf.len() - payload.len() - 4;
            let crc = rk_wal::crc32c(&buf[..header_len]);
            buf[header_len..header_len + 4].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(
                decode_snapshot_meta(&buf).unwrap_err(),
                CodecError::BadFlags(bad_flags),
                "flags {bad_flags:#x}"
            );
        }
    }

    fn future_snapshot_variants(
        good: &SnapshotBlob,
        snap: &Snapshot,
    ) -> [(&'static str, Vec<u8>); 4] {
        let (_, _, payload) = decode_snapshot_meta(&good.bytes).unwrap();
        let hdr_len = good.bytes.len() - payload.len() - 4;

        let mut rkhs_v2 = good.bytes.to_vec();
        rkhs_v2[4..6].copy_from_slice(&2u16.to_le_bytes());
        let hcrc = rk_wal::crc32c(&rkhs_v2[..hdr_len]);
        rkhs_v2[hdr_len..hdr_len + 4].copy_from_slice(&hcrc.to_le_bytes());

        let mut rkhs_flag = good.bytes.to_vec();
        let fl = u16::from_le_bytes([rkhs_flag[6], rkhs_flag[7]]) | 0x0010;
        rkhs_flag[6..8].copy_from_slice(&fl.to_le_bytes());
        let hcrc = rk_wal::crc32c(&rkhs_flag[..hdr_len]);
        rkhs_flag[hdr_len..hdr_len + 4].copy_from_slice(&hcrc.to_le_bytes());

        let ck = CheckpointMeta {
            term: 2,
            applied_index: 10,
            current_rev: snap.revision(),
            compacted_rev: Revision(0),
        };
        let mut raw_v3 = Vec::new();
        let mut entries = snap.iter_prefix(b"").map(|e| &**e);
        encode_checkpoint(&ck, &mut entries, &mut raw_v3).unwrap();
        raw_v3[4..6].copy_from_slice(&3u16.to_le_bytes());
        let body = raw_v3.len() - 4;
        let ccrc = rk_wal::crc32c(&raw_v3[..body]);
        raw_v3[body..].copy_from_slice(&ccrc.to_le_bytes());
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let z = zstd::bulk::compress(&raw_v3, 1).unwrap();
        let rkhs_inner_v3 = envelope(&lmeta(10), u64::try_from(raw_v3.len()).unwrap(), &z);

        [
            ("rkhs-v2", rkhs_v2),
            ("rkhs-flag", rkhs_flag),
            ("rkhs-inner-v3", rkhs_inner_v3),
            ("raw-rkck-v3", raw_v3),
        ]
    }

    #[test]
    fn load_snapshots_refuses_unsupported_format_without_removing_any_file() {
        let m = sample(3);
        let snap = m.snapshot();
        let good = encode_snapshot(&lmeta(10), snap.revision(), Revision(0), &snap, 1).unwrap();
        let corrupt = b"RKHS-truncated-garbage".to_vec();

        for (label, future_bytes) in future_snapshot_variants(&good, &snap) {
            // Newest is corrupt, middle is future-format: neither may be removed!
            let mut store = MemCheckpointStore::default();
            store.publish(12, &corrupt).unwrap();
            store.publish(10, &future_bytes).unwrap();
            let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{label}: {e}");
            let mut idx = store.list().unwrap();
            idx.sort_unstable();
            assert_eq!(idx, vec![10, 12], "{label}: must not delete any file");
            assert_eq!(store.read(10, 1 << 30).unwrap(), future_bytes);
            assert_eq!(store.read(12, 1 << 30).unwrap(), corrupt);

            // Older future-format below a newer valid snapshot: still refuses and keeps all!
            let mut store = MemCheckpointStore::default();
            let newer =
                encode_snapshot(&lmeta(20), snap.revision(), Revision(0), &snap, 1).unwrap();
            store.publish(22, &corrupt).unwrap();
            store.publish(20, &newer.bytes).unwrap();
            store.publish(10, &future_bytes).unwrap();
            let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{label} older: {e}");
            let mut idx = store.list().unwrap();
            idx.sort_unstable();
            assert_eq!(
                idx,
                vec![10, 20, 22],
                "{label} older: must not delete any file"
            );
            assert_eq!(store.read(10, 1 << 30).unwrap(), future_bytes);
            assert_eq!(store.read(22, 1 << 30).unwrap(), corrupt);
        }

        // Positive control: bit rot in version byte (invalid CRC) is skipped and removed,
        // falling back to the older valid snapshot.
        let mut store = MemCheckpointStore::default();
        let older = encode_snapshot(&lmeta(5), snap.revision(), Revision(0), &snap, 1).unwrap();
        let mut rotted = good.bytes.to_vec();
        rotted[4] ^= 0x04;
        store.publish(5, &older.bytes).unwrap();
        store.publish(10, &rotted).unwrap();
        let loaded = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap();
        assert_eq!(loaded.latest.unwrap().0.index, 5);
        assert_eq!(loaded.skipped, vec![10]);
        assert_eq!(store.list().unwrap(), vec![5]);
    }

    #[test]
    fn extended_header_and_indeterminate_future_rkhs_are_preserved() {
        let m = sample(3);
        let snap = m.snapshot();
        let older = encode_snapshot(&lmeta(5), snap.revision(), Revision(0), &snap, 1).unwrap();
        let (_, _, payload) = decode_snapshot_meta(&older.bytes).unwrap();

        // Future v2 RKHS envelope whose extended header pushes the zstd payload past byte
        // 4096 (5 KiB of extra header fields) with valid separate header & payload CRCs.
        let mut ext_zstd = Vec::new();
        ext_zstd.extend_from_slice(&SNAPSHOT_MAGIC);
        ext_zstd.extend_from_slice(&2u16.to_le_bytes());
        ext_zstd.extend_from_slice(&0u16.to_le_bytes());
        ext_zstd.extend_from_slice(&[0xA5u8; 5120]);
        put_u32(&mut ext_zstd, rk_wal::crc32c(payload));
        let hcrc = rk_wal::crc32c(&ext_zstd);
        put_u32(&mut ext_zstd, hcrc);
        ext_zstd.extend_from_slice(payload);
        assert!(ext_zstd.len() - payload.len() > 4096);
        assert_eq!(
            decode_snapshot_meta(&ext_zstd).unwrap_err(),
            CodecError::BadVersion(2)
        );

        // Future v2 RKHS envelope with an extended header AND a non-zstd payload (integrity
        // indeterminate to a v1 reader): must STILL fail closed and never be deleted.
        let mut ext_other = Vec::new();
        ext_other.extend_from_slice(&SNAPSHOT_MAGIC);
        ext_other.extend_from_slice(&2u16.to_le_bytes());
        ext_other.extend_from_slice(&0u16.to_le_bytes());
        ext_other.extend_from_slice(&[0x5Au8; 5120]);
        ext_other.extend_from_slice(b"LZ4-future-compressed-payload-bytes");
        assert_eq!(
            decode_snapshot_meta(&ext_other).unwrap_err(),
            CodecError::BadVersion(2)
        );

        for (label, future) in [("ext-zstd", ext_zstd), ("ext-indeterminate", ext_other)] {
            let mut store = MemCheckpointStore::default();
            store.publish(5, &older.bytes).unwrap();
            store.publish(10, &future).unwrap();
            let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{label}: {e}");
            assert_eq!(store.list().unwrap(), vec![5, 10], "{label}: file deleted");
            assert_eq!(store.read(10, 1 << 30).unwrap(), future);
        }

        // Positive control: version-byte bit rot on a v1 envelope still stays BadCrc and is
        // skipped/removed.
        let mut rotted = older.bytes.to_vec();
        rotted[4] ^= 0x04;
        assert_eq!(
            decode_snapshot_meta(&rotted).unwrap_err(),
            CodecError::BadCrc
        );
    }

    #[test]
    fn future_rkhs_with_v1_lengths_and_valid_trailing_crc_is_never_pruned() {
        let m = sample(3);
        let snap = m.snapshot();
        let older = encode_snapshot(&lmeta(5), snap.revision(), Revision(0), &snap, 1).unwrap();
        let good = encode_snapshot(&lmeta(10), snap.revision(), Revision(0), &snap, 1).unwrap();
        let newer = encode_snapshot(&lmeta(20), snap.revision(), Revision(0), &snap, 1).unwrap();

        // Future v2 envelope reusing v1 field lengths (parses structurally as v1 to the exact
        // end) whose v1 header & payload CRCs fail, but whose last 4 bytes are a valid
        // whole-file trailing CRC32C.
        let mut future = good.bytes.to_vec();
        future[4..6].copy_from_slice(&2u16.to_le_bytes());
        let body = future.len() - 4;
        let tcrc = rk_wal::crc32c(&future[..body]);
        future[body..].copy_from_slice(&tcrc.to_le_bytes());
        let flags = u16::from_le_bytes([future[6], future[7]]);
        assert!(
            matches!(check_v1_layout(&future, flags), V1Layout::BadCrc),
            "fixture must parse with v1 lengths and fail v1 CRCs"
        );
        assert!(trailing_crc_ok(&future));
        assert_eq!(
            decode_snapshot_meta(&future).unwrap_err(),
            CodecError::BadVersion(2)
        );

        // Newest file is the future snapshot above an older valid one.
        let mut store = MemCheckpointStore::default();
        store.publish(5, &older.bytes).unwrap();
        store.publish(10, &future).unwrap();
        let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "newest: {e}");
        assert_eq!(store.list().unwrap(), vec![5, 10], "newest: file deleted");
        assert_eq!(store.read(10, 1 << 30).unwrap(), future);
        assert_eq!(store.read(5, 1 << 30).unwrap(), older.bytes.as_ref());

        // Older future snapshot below a newer valid one: still refuses, zero deletes.
        let mut store = MemCheckpointStore::default();
        store.publish(20, &newer.bytes).unwrap();
        store.publish(10, &future).unwrap();
        let e = load_snapshots(&mut store, 7, 1 << 30, 1 << 30).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "older: {e}");
        assert_eq!(store.list().unwrap(), vec![10, 20], "older: file deleted");
        assert_eq!(store.read(10, 1 << 30).unwrap(), future);
        assert_eq!(store.read(20, 1 << 30).unwrap(), newer.bytes.as_ref());
    }

    #[test]
    fn load_snapshots_refuses_older_over_limit_or_unreadable_snapshot_preserving_all_files() {
        let m_small = sample(1);
        let snap_small = m_small.snapshot();
        let m_big = sample(40);
        let snap_big = m_big.snapshot();

        let newer_small = encode_snapshot(
            &lmeta(20),
            snap_small.revision(),
            Revision(0),
            &snap_small,
            1,
        )
        .unwrap();
        let older_big =
            encode_snapshot(&lmeta(10), snap_big.revision(), Revision(0), &snap_big, 1).unwrap();
        let (_, small_raw, _) = decode_snapshot_meta(&newer_small.bytes).unwrap();
        let (_, big_raw, _) = decode_snapshot_meta(&older_big.bytes).unwrap();
        assert!(big_raw > small_raw);

        // Case 1: older RKHS payload exceeds `max_raw` while `latest` (20) fits -> refuse,
        // leaving every file intact.
        let mut store = MemCheckpointStore::default();
        store.publish(20, &newer_small.bytes).unwrap();
        store.publish(10, &older_big.bytes).unwrap();
        let e = load_snapshots(&mut store, 7, 1 << 30, small_raw).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(store.list().unwrap(), vec![10, 20]);
        assert_eq!(store.read(10, 1 << 30).unwrap(), older_big.bytes.as_ref());

        // Case 2: older RKHS file exceeds `max_file` while `latest` (20) fits -> refuse,
        // leaving every file intact.
        assert!(older_big.bytes.len() > newer_small.bytes.len());
        let max_file = u64::try_from(newer_small.bytes.len()).unwrap();
        let e = load_snapshots(&mut store, 7, max_file, 1 << 30).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(store.list().unwrap(), vec![10, 20]);

        // Case 3: read error (`EIO`) on an older snapshot after `latest` is selected ->
        // refuse, leaving every file intact.
        struct ReadErrStore {
            inner: MemCheckpointStore,
            fail: u64,
        }
        impl CheckpointStore for ReadErrStore {
            fn bind(&mut self, owner: u64) {
                self.inner.bind(owner);
            }
            fn bound_owner(&self) -> u64 {
                self.inner.bound_owner()
            }
            fn list(&mut self) -> std::io::Result<Vec<u64>> {
                self.inner.list()
            }
            fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
                if index == self.fail {
                    return Err(std::io::Error::from_raw_os_error(5));
                }
                self.inner.read(index, max_len)
            }
            fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
                self.inner.publish(index, bytes)
            }
            fn remove(&mut self, index: u64) -> std::io::Result<()> {
                self.inner.remove(index)
            }
        }
        let mut failing = ReadErrStore {
            inner: store,
            fail: 10,
        };
        let e = load_snapshots(&mut failing, 7, 1 << 30, 1 << 30).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(failing.inner.list().unwrap(), vec![10, 20]);
    }

    #[test]
    fn wire_blob_from_vec_matches_wire_blob_and_stream_reads_learners() {
        let mvcc = sample(2);
        let snap = mvcc.snapshot();
        let mem = Membership::with_voters(&[1, 2, 3])
            .apply(crate::ha::conf::ConfChange::AddLearner(4))
            .unwrap()
            .apply(crate::ha::conf::ConfChange::AddLearner(9))
            .unwrap();
        for min_replay_lsn in [0u64, 77u64] {
            let meta = HaSnapMeta {
                cluster_id: 7,
                index: 15,
                term: 3,
                wal_floor: 12,
                membership: mem.clone(),
                requires_reset: false,
                min_replay_lsn,
                authoritative_membership: true,
                lineage_id: 0xDEAD_BEEF,
            };
            let blob =
                Arc::new(encode_snapshot(&meta, snap.revision(), Revision(0), &snap, 1).unwrap());
            let w1 = wire_blob(&blob).unwrap();
            let w2 = wire_blob_from_vec(blob.bytes.to_vec()).unwrap();
            assert_eq!(w1.bytes, w2.bytes);
            assert_eq!(w1.crc, w2.crc);
            assert_eq!(
                SnapshotInfo::from_local(&meta, blob.bytes.len() as u64).wire_len,
                w2.bytes.len() as u64
            );
            let mut cur = io::Cursor::new(blob.bytes.as_ref());
            let (dm, dck, total_len) = decode_rkhs_reader(&mut cur, 1 << 20, 1 << 20)
                .unwrap()
                .unwrap();
            assert_eq!(dm, meta);
            assert_eq!(dck.entries.len(), 2);
            assert_eq!(total_len, blob.bytes.len() as u64);
        }
    }

    #[test]
    fn scan_snapshots_streaming_skips_decompressing_older_supported_snapshots() {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct CountingReader {
            data: Vec<u8>,
            pos: usize,
            bytes_read: Rc<RefCell<usize>>,
        }
        impl io::Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let rem = self.data.len().saturating_sub(self.pos);
                let n = rem.min(buf.len());
                if n > 0 {
                    buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                    self.pos += n;
                    *self.bytes_read.borrow_mut() += n;
                }
                Ok(n)
            }
        }
        struct CountingCkptStore {
            inner: MemCheckpointStore,
            per_index: BTreeMap<u64, Rc<RefCell<usize>>>,
        }
        impl CheckpointStore for CountingCkptStore {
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
                self.inner.read(index, max_len)
            }
            fn open_read(
                &mut self,
                index: u64,
                max_len: u64,
            ) -> io::Result<(Box<dyn io::Read>, u64)> {
                let data = self.inner.read(index, max_len)?;
                let len = data.len() as u64;
                let counter = Rc::clone(self.per_index.entry(index).or_default());
                Ok((
                    Box::new(CountingReader {
                        data,
                        pos: 0,
                        bytes_read: counter,
                    }),
                    len,
                ))
            }
            fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
                self.inner.publish(index, bytes)
            }
            fn remove(&mut self, index: u64) -> io::Result<()> {
                self.inner.remove(index)
            }
        }

        // Build two sizable snapshots with incompressible payloads so the compressed file
        // spans many zstd blocks (> 256 KiB).
        let m = MvccCacher::new();
        for i in 0..400u32 {
            let mut val = vec![0u8; 1024];
            let mut x = i.wrapping_mul(0x9E37_79B9) ^ 0xA5A5_5A5A;
            for b in &mut val {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x.to_le_bytes()[0];
            }
            m.txn_sync(TxnRequest::put(format!("/k/{i:04}"), val))
                .unwrap();
        }
        let snap = m.snapshot();
        let older = encode_snapshot(&lmeta(10), snap.revision(), Revision(0), &snap, 1).unwrap();
        let newer = encode_snapshot(&lmeta(20), snap.revision(), Revision(0), &snap, 1).unwrap();
        assert!(older.bytes.len() > 256 * 1024);

        let mut store = CountingCkptStore {
            inner: MemCheckpointStore::default(),
            per_index: BTreeMap::new(),
        };
        store.publish(10, &older.bytes).unwrap();
        store.publish(20, &newer.bytes).unwrap();

        let scanned = scan_snapshots_streaming(&mut store, 7, 1 << 30, 1 << 30).unwrap();
        assert_eq!(scanned.latest.as_ref().unwrap().0.index, 20);
        assert_eq!(scanned.latest.as_ref().unwrap().1.entries.len(), 400);

        let newest_read = *store.per_index[&20].borrow();
        let older_read = *store.per_index[&10].borrow();
        assert_eq!(newest_read, newer.bytes.len());
        assert!(
            older_read < older.bytes.len() / 2,
            "older supported snapshot should not be fully read/decompressed: read {older_read} of {} bytes",
            older.bytes.len()
        );
    }
}
