//! On-disk format v2: a 4 KiB segment header block + epoch-tagged, 4 KiB-aligned CRC32C frames
//! of typed, length-prefixed records. Pure functions over byte slices; zero heap allocations on
//! encode/decode (`tests/alloc.rs`). Layout pinned by the `golden_bytes_v2` unit test.
//!
//! ```text
//! segment (preallocated + zero-filled, recycled in place)
//! ┌──────────── block 0: SegmentHeader (52 B used, rest zero) ────────────┐
//! │ 0 magic "RKWS" │ 4 ver=2 │ 5 minor │ 6 hdr_len=52 │ 8 epoch u64      │
//! │ 16 slot u32 │ 20 rsvd u32 │ 24 base_seq u64 │ 32 base_index u64        │
//! │ 40 segment_len u64 │ 48 crc32c(0..48) u32                             │
//! ├──────────── block 1..: frames, each a multiple of 4096 bytes ─────────┤
//! │ 0 magic "RKWF" │ 4 ver=2 │ 5 flags=0 │ 6 hdr_len=48 │ 8 epoch u64      │
//! │ 16 seq u64 │ 24 first_index u64 │ 32 payload_len u32 │ 36 records u32  │
//! │ 40 frame_len u32 │ 44 crc32c(header[0..44] ++ payload) u32            │
//! │ 48 payload: records = (prefix u32 LE = kind << 24 | len, bytes)*       │
//! │    zero padding to the next 4 KiB boundary (not covered by the CRC)    │
//! └───────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! **Version contract** (N ↔ N+1 upgrade / rollback; `format_contract_*` unit tests,
//! `rk-raft-store` golden fixtures, `tools/upgrade-rollback-format`):
//! * **Recorded in every segment:** byte 4 of every segment header is the incompatible format
//!   version ([`FORMAT_VERSION`]). Seal-on-open means every frame in a segment was written by
//!   the binary that activated it, so the segment header speaks for all of its frames.
//! * **Large-frame segments (v3):** a frame longer than [`LEGACY_MAX_FRAME_BYTES`] (1 MiB, the
//!   cap of every pre-v3 reader) is only ever written into a segment whose header carries
//!   [`FORMAT_VERSION_LARGE`]; the writer seals a v2 segment first when it must. A pre-v3
//!   binary therefore refuses such a segment as [`HeaderState::Unsupported`] (nothing
//!   modified) instead of cutting the log at the big frame as a torn tail. Every segment
//!   without such a frame stays v2, so a rollback keeps working until a > 1 MiB record (an
//!   object near the 1.5 MiB Kubernetes limit) is written. Frame headers keep
//!   [`FORMAT_VERSION`] in either segment: the frame layout itself is unchanged.
//! * **Stable envelope:** every future segment header keeps `magic "RKWS" | version u8 |
//!   minor u8 | hdr_len u16` at bytes 0..8, `hdr_len <= 512` (one sector) and a CRC32C of
//!   bytes `[0, hdr_len - 4)` in its last four bytes, so this build can tell a header written
//!   in another format from a torn or garbled block (which stays corrupt).
//! * **Major = incompatible:** a well-formed segment header with another version is
//!   [`HeaderState::Unsupported`]; recovery refuses with
//!   [`crate::WalErrorKind::UnsupportedFormat`] under **every** [`crate::ChainBreakPolicy`] and
//!   before any byte is written (it is never scrubbed as "corrupt", so a rollback can never
//!   destroy a newer binary's log). Any change an older reader cannot decode (frame layout,
//!   frame flags, a new [`WalRecordKind`]) MUST bump [`FORMAT_VERSION`].
//! * **Minor = compatible:** byte 5 ([`FORMAT_MINOR`]) is covered by the header CRC and never
//!   changes how a header or frame decodes, so a newer binary may record an additive revision
//!   there and an older one still opens the ring. Recovery reads it for one promise only: a
//!   minor `>=` [`MINOR_ZEROED`] segment was zero before its header was written (every later
//!   minor must keep that promise), which lets the tail rule treat leftover bytes as damage.
//! * **Defense in depth:** a CRC-valid frame carrying a record kind this build does not know is
//!   [`FrameError::UnknownRecordKind`] (a newer writer, never bit rot), which recovery also
//!   refuses instead of treating it as a torn tail.
//!
//! Invariants (each enforced by [`decode_frame`] and covered by unit / property tests):
//! * **Alignment:** every frame starts and ends on a [`BLOCK`] boundary, so frames never share a
//!   sector with another durable write and a torn write can only damage its own frame.
//! * **Cap:** `frame_len <= MAX_FRAME_BYTES` (4 MiB) and `<= segment_len - BLOCK`. Group
//!   commit packs records into frames of at most [`LEGACY_MAX_FRAME_BYTES`] (1 MiB); only a
//!   single record that does not fit one alone gets a longer frame (in a v3 segment).
//! * **Epoch fence:** a frame is valid only under a segment header with the *same* `epoch`.
//!   Epochs strictly increase across the whole WAL directory, so a recycled segment fences every
//!   leftover frame of its previous life even though those frames keep a valid CRC.
//! * **Gap-free chain:** `seq` (+1 per frame) and `first_index` (+`record_count` per frame) must
//!   continue exactly; all arithmetic is checked.
//! * **Torn-write detection:** the CRC sits in the first 512-byte sector and covers header +
//!   payload, so any mix of old and new sectors fails the CRC or the epoch / seq / index checks.
//! * **Typed records:** the prefix packs a [`WalRecordKind`] in the top 8 bits and the length in
//!   the low 24 bits; an unknown kind or a length past the payload is `BadRecords`.

use crate::crc32c::{crc32c, crc32c_append};

/// Alignment and padding unit of every durable write (`O_DIRECT` logical block, LUKS2
/// `--sector-size 4096`, NVMe 4Kn).
pub const BLOCK: usize = 4096;
/// [`BLOCK`] as `u64`.
pub const BLOCK_U64: u64 = BLOCK as u64;
/// Frame magic (`"RKWF"` little-endian).
pub const FRAME_MAGIC: u32 = u32::from_le_bytes(*b"RKWF");
/// Segment header magic (`"RKWS"` little-endian).
pub const SEGMENT_MAGIC: u32 = u32::from_le_bytes(*b"RKWS");
/// On-disk (incompatible, "major") format version, recorded in byte 4 of every frame and of
/// every segment header whose frames are all `<= LEGACY_MAX_FRAME_BYTES` (v1 was the
/// `rk-wal-spike` untyped-record format).
pub const FORMAT_VERSION: u8 = 2;
/// Segment-header format version of a segment that may hold frames longer than
/// [`LEGACY_MAX_FRAME_BYTES`] (module docs: large-frame segments). The newest major this build
/// reads; frames inside keep [`FORMAT_VERSION`].
pub const FORMAT_VERSION_LARGE: u8 = 3;
/// Compatible ("minor") format revision written into byte 5 of every segment header. Readers
/// of the same [`FORMAT_VERSION`] accept any value (module docs: version contract).
///
/// * `0` (rc16 and earlier): the slot's data region was **not** cleared before activation, so
///   bytes after the last frame may be leftovers of a previous life.
/// * `1` ([`MINOR_ZEROED`]): the whole data region (`block 1 ..`) was durably zero before this
///   header was written, so every non-zero byte after the last frame was written in this
///   epoch. Recovery applies the stricter tail rule of [`crate::recovery`] (step 3a) only to
///   such segments.
pub const FORMAT_MINOR: u8 = MINOR_ZEROED;
/// [`FORMAT_MINOR`] revision promising a zero-initialised data region.
pub const MINOR_ZEROED: u8 = 1;
/// Bytes of frame header before the payload.
pub const FRAME_HEADER_LEN: usize = 48;
/// Bytes of block 0 that carry the segment header (the rest of the block is zero).
pub const SEGMENT_HEADER_LEN: usize = 52;
/// Per-record prefix (`kind << 24 | len`).
pub const RECORD_PREFIX_LEN: usize = 4;
/// Largest length the 24-bit record length field can carry.
pub const RECORD_LEN_FIELD_MAX: usize = (1 << 24) - 1;
/// Hard cap on one on-disk frame (header + payload + padding): 4 MiB, so one record of a
/// `rk-raft-store` entry holding a 1.5 MiB (`1_572_864` B, the etcd / Kubernetes request
/// limit) object plus its Raft / MVCC envelope (capped at 2 MiB upstream of the WAL) fits a
/// single frame with > 2x headroom. Bounded by the 24-bit record length field (16 MiB).
pub const MAX_FRAME_BYTES: usize = 4 << 20;
/// Frame cap of every pre-v3 reader, and the packing cap of group commit (records are
/// batched into frames up to this size). A longer frame only carries one oversized record and
/// is only written into a [`FORMAT_VERSION_LARGE`] segment.
pub const LEGACY_MAX_FRAME_BYTES: usize = 1 << 20;
/// Largest accepted segment (keeps `frame_len` / buffers within `u32` / 32-bit `usize`).
pub const MAX_SEGMENT_LEN: u64 = 1 << 30;
/// Smallest accepted segment: the header block plus one frame block.
pub const MIN_SEGMENT_LEN: u64 = 2 * BLOCK_U64;

const _: () = assert!(MAX_FRAME_BYTES.is_multiple_of(BLOCK) && MAX_FRAME_BYTES > FRAME_HEADER_LEN);
const _: () = assert!(LEGACY_MAX_FRAME_BYTES.is_multiple_of(BLOCK));
const _: () = assert!(LEGACY_MAX_FRAME_BYTES > FRAME_HEADER_LEN);
const _: () = assert!(LEGACY_MAX_FRAME_BYTES <= MAX_FRAME_BYTES);
// A 1.5 MiB object + 512 KiB envelope (a 2 MiB Raft entry) fits one maximal frame.
const _: () = assert!(MAX_FRAME_BYTES - FRAME_HEADER_LEN - RECORD_PREFIX_LEN >= 2 << 20);
const _: () = assert!(FORMAT_VERSION_LARGE > FORMAT_VERSION);
const _: () =
    assert!(MAX_FRAME_BYTES - FRAME_HEADER_LEN - RECORD_PREFIX_LEN <= RECORD_LEN_FIELD_MAX);
const _: () = assert!(MAX_SEGMENT_LEN <= u32::MAX as u64);
const _: () = assert!(SEGMENT_HEADER_LEN <= 512 && FRAME_HEADER_LEN <= 512);

/// [`FRAME_HEADER_LEN`] as its on-disk `u16` header-length field.
#[allow(clippy::cast_possible_truncation)] // 48 <= 512 (const-asserted above): lossless.
const FRAME_HEADER_LEN_U16: u16 = FRAME_HEADER_LEN as u16;
/// [`SEGMENT_HEADER_LEN`] as its on-disk `u16` header-length field.
#[allow(clippy::cast_possible_truncation)] // 52 <= 512 (const-asserted above): lossless.
const SEGMENT_HEADER_LEN_U16: u16 = SEGMENT_HEADER_LEN as u16;
const _: () = assert!(FRAME_HEADER_LEN_U16 as usize == FRAME_HEADER_LEN);
const _: () = assert!(SEGMENT_HEADER_LEN_U16 as usize == SEGMENT_HEADER_LEN);

/// Kind of a WAL record (top 8 bits of the record prefix).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum WalRecordKind {
    /// A Raft log entry / MVCC mutation batch (opaque payload).
    Entry = 1,
    /// Raft `HardState` (term, vote, commit) — the latest one wins on replay.
    HardState = 2,
    /// Checkpoint / snapshot marker written by the store after a durable snapshot.
    Checkpoint = 3,
}

impl WalRecordKind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Entry, Self::HardState, Self::Checkpoint];

    /// Decodes the on-disk tag.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Entry),
            2 => Some(Self::HardState),
            3 => Some(Self::Checkpoint),
            _ => None,
        }
    }
}

/// One record as stored in a frame (borrowed from the frame buffer: zero-copy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRef<'a> {
    /// Global log index.
    pub index: u64,
    /// Record kind.
    pub kind: WalRecordKind,
    /// Payload bytes.
    pub data: &'a [u8],
}

/// Decoded frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Segment epoch this frame was written under.
    pub epoch: u64,
    /// Global gap-free frame sequence number.
    pub seq: u64,
    /// Global log index of the first record.
    pub first_index: u64,
    /// Bytes of record payload following the header.
    pub payload_len: u32,
    /// Number of records in the payload.
    pub record_count: u32,
    /// Total aligned frame length.
    pub frame_len: u32,
}

/// Decoded segment header (block 0 of every activated segment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Activation epoch; strictly increasing across the WAL directory.
    pub epoch: u64,
    /// Ring slot of this segment file.
    pub slot: u32,
    /// `seq` of the first frame in this segment.
    pub base_seq: u64,
    /// `first_index` of the first frame in this segment.
    pub base_index: u64,
    /// Segment length in bytes.
    pub segment_len: u64,
}

/// Expected position of the next frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    /// Segment epoch.
    pub epoch: u64,
    /// Next frame sequence.
    pub seq: u64,
    /// Next record index.
    pub index: u64,
}

const _: () = assert!(core::mem::size_of::<FrameHeader>() <= 64);
const _: () = assert!(core::mem::size_of::<SegmentHeader>() <= 64);
const _: () = assert!(core::mem::size_of::<Expect>() <= 64);
const _: () = assert!(core::mem::size_of::<RecordRef<'static>>() <= 32);
const _: () = assert!(core::mem::size_of::<FrameError>() <= 24);
const _: () = assert!(core::mem::size_of::<HeaderState>() <= 64);
const _: () = assert!(core::mem::size_of::<Records<'static>>() <= 32);
const _: () = assert!(core::mem::size_of::<BatchBuf>() <= 32);

/// Why a frame at a given offset is not accepted. Every variant ends the log at that offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Header block is all zero: the clean end of written data.
    CleanEnd,
    /// Wrong magic (garbage or a torn write that left the header sector unwritten).
    BadMagic,
    /// Unknown format version.
    BadVersion(u8),
    /// Inconsistent lengths (`frame_len` unaligned, too small, over the cap, flags set).
    BadLength,
    /// The frame claims more bytes than the segment holds from this offset.
    Truncated,
    /// CRC32C mismatch (torn multi-sector write or media corruption).
    BadCrc,
    /// Valid CRC, but written under another epoch: leftover of a recycled segment.
    StaleEpoch,
    /// Valid frame of the right epoch, but not the next sequence number.
    SeqMismatch,
    /// Valid frame, but its first index does not continue the log.
    IndexMismatch,
    /// CRC-valid payload whose record framing does not add up.
    BadRecords,
    /// CRC-valid payload carrying a record kind this build does not know: written by a newer
    /// binary (a CRC cannot be produced by bit rot), so recovery refuses instead of cutting the
    /// log here.
    UnknownRecordKind(u8),
    /// `seq + 1` or `first_index + record_count` overflows `u64`.
    Overflow,
}

#[inline]
fn le_array<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut a = [0u8; N];
    if let Some(src) = at.checked_add(N).and_then(|end| b.get(at..end)) {
        a.copy_from_slice(src);
    }
    a
}
#[inline]
fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(le_array(b, at))
}
#[inline]
fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(le_array(b, at))
}
#[inline]
fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(le_array(b, at))
}

/// Sequential little-endian writer over a fixed header array (no indexing, no allocation).
struct Put<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Put<'_> {
    #[inline]
    fn bytes(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        if let Some(dst) = self.buf.get_mut(self.at..end) {
            dst.copy_from_slice(b);
        }
        self.at = end;
    }
}

/// Rounds `n` up to a multiple of [`BLOCK`]; `None` on overflow.
#[must_use]
#[inline]
pub const fn align_up(n: usize) -> Option<usize> {
    match n.checked_add(BLOCK - 1) {
        Some(v) => Some(v / BLOCK * BLOCK),
        None => None,
    }
}

/// On-disk length of a frame carrying `payload_len` bytes; `None` on overflow.
#[must_use]
#[inline]
pub const fn frame_len_for(payload_len: usize) -> Option<usize> {
    match FRAME_HEADER_LEN.checked_add(payload_len) {
        Some(n) => align_up(n),
        None => None,
    }
}

/// Largest frame for `segment_len`: `min(MAX_FRAME_BYTES, segment_len - BLOCK)`.
#[must_use]
pub const fn max_frame_len(segment_len: u64) -> u64 {
    let room = segment_len.saturating_sub(BLOCK_U64);
    if room < MAX_FRAME_BYTES as u64 {
        room
    } else {
        MAX_FRAME_BYTES as u64
    }
}

/// Largest frame group commit packs several records into for `segment_len`:
/// `min(LEGACY_MAX_FRAME_BYTES, segment_len - BLOCK)`.
#[must_use]
pub const fn max_packed_frame_len(segment_len: u64) -> u64 {
    let room = segment_len.saturating_sub(BLOCK_U64);
    if room < LEGACY_MAX_FRAME_BYTES as u64 {
        room
    } else {
        LEGACY_MAX_FRAME_BYTES as u64
    }
}

/// Largest record payload accepted for `segment_len` (alone in a maximal frame).
#[must_use]
pub const fn max_single_record_len(segment_len: u64) -> u64 {
    max_frame_len(segment_len).saturating_sub((FRAME_HEADER_LEN + RECORD_PREFIX_LEN) as u64)
}

/// Packing budget of one frame for `segment_len` (`max_packed_frame_len - FRAME_HEADER_LEN`):
/// group commit splits a batch at record boundaries into frames of at most this payload, and
/// a single record above it travels alone in a frame of up to [`max_frame_len`].
#[must_use]
#[allow(clippy::cast_possible_truncation)] // <= LEGACY_MAX_FRAME_BYTES (1 MiB): lossless.
pub const fn frame_payload_cap(segment_len: u64) -> usize {
    max_packed_frame_len(segment_len).saturating_sub(FRAME_HEADER_LEN as u64) as usize
}

/// `true` when a frame of `frame_len` bytes may only be written into a
/// [`FORMAT_VERSION_LARGE`] segment (it is over every pre-v3 reader's cap).
#[must_use]
#[inline]
pub const fn needs_large_segment(frame_len: usize) -> bool {
    frame_len > LEGACY_MAX_FRAME_BYTES
}

/// Encodes a record prefix; `None` when `len` exceeds the 24-bit field.
#[must_use]
#[inline]
pub const fn record_prefix(kind: WalRecordKind, len: usize) -> Option<[u8; 4]> {
    if len > RECORD_LEN_FIELD_MAX {
        return None;
    }
    // len <= RECORD_LEN_FIELD_MAX (24 bits), checked above: lossless.
    #[allow(clippy::cast_possible_truncation)]
    let len = len as u32;
    Some((((kind as u32) << 24) | len).to_le_bytes())
}

/// Decodes a record prefix into `(kind, len)`.
#[must_use]
#[inline]
pub fn parse_record_prefix(prefix: u32) -> Option<(WalRecordKind, usize)> {
    let kind = WalRecordKind::from_u8(prefix.to_le_bytes()[3])?;
    let len = usize::try_from(prefix & 0x00FF_FFFF).ok()?;
    Some((kind, len))
}

/// Reusable group-commit payload builder (`AGENTS.md` template 4): records are appended as
/// `(prefix, bytes)` and the buffer drops capacity above [`SCRATCH_KEEP`] on [`Self::reset`].
#[derive(Debug, Default)]
pub struct BatchBuf {
    bytes: Vec<u8>,
    records: u32,
}

/// Capacity an idle scratch buffer may keep (64 KiB).
pub const SCRATCH_KEEP: usize = 64 << 10;

impl BatchBuf {
    /// Empty batch (no allocation until the first push).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            records: 0,
        }
    }

    /// Pre-sized batch.
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(bytes),
            records: 0,
        }
    }

    /// Appends one record. `false` (nothing appended) when `data` does not fit the 24-bit
    /// length field or the batch already holds `u32::MAX` records.
    #[must_use]
    pub fn push(&mut self, kind: WalRecordKind, data: &[u8]) -> bool {
        let (Some(prefix), Some(n)) =
            (record_prefix(kind, data.len()), self.records.checked_add(1))
        else {
            return false;
        };
        self.bytes.extend_from_slice(&prefix);
        self.bytes.extend_from_slice(data);
        self.records = n;
        true
    }

    /// Encodes one record directly into the batch buffer via `encode`, avoiding an
    /// intermediate scratch copy. Returns `Ok(false)` (rolling back any bytes
    /// written by `encode`) when the encoded record exceeds `max_record_len`, does
    /// not fit the 24-bit length field, or the batch already holds `u32::MAX` records.
    pub fn push_with<E>(
        &mut self,
        kind: WalRecordKind,
        max_record_len: usize,
        encode: impl FnOnce(&mut Vec<u8>) -> core::result::Result<(), E>,
    ) -> core::result::Result<bool, E> {
        let Some(n) = self.records.checked_add(1) else {
            return Ok(false);
        };
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&[0u8; RECORD_PREFIX_LEN]);
        if let Err(e) = encode(&mut self.bytes) {
            self.bytes.truncate(start);
            return Err(e);
        }
        let data_len = self
            .bytes
            .len()
            .saturating_sub(start.saturating_add(RECORD_PREFIX_LEN));
        let Some(prefix) = (data_len <= max_record_len)
            .then(|| record_prefix(kind, data_len))
            .flatten()
        else {
            self.bytes.truncate(start);
            return Ok(false);
        };
        let Some(slot) = self.bytes.get_mut(start..start + RECORD_PREFIX_LEN) else {
            self.bytes.truncate(start);
            return Ok(false);
        };
        slot.copy_from_slice(&prefix);
        self.records = n;
        Ok(true)
    }

    /// Encoded payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of records.
    #[must_use]
    pub fn records(&self) -> u32 {
        self.records
    }

    /// `true` when no record is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records == 0
    }

    /// Clears the batch; releases capacity above [`SCRATCH_KEEP`].
    pub fn reset(&mut self) {
        self.clear();
        self.shrink_idle();
    }

    /// Clears the batch and keeps its capacity (the caller owns the retention policy, e.g.
    /// [`crate::Wal`]'s idle-round hysteresis).
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.records = 0;
    }

    /// Releases capacity above [`SCRATCH_KEEP`] (template 4); contents are kept only when they
    /// fit, so call it on an empty batch.
    pub fn shrink_idle(&mut self) {
        if self.bytes.capacity() > SCRATCH_KEEP && self.bytes.is_empty() {
            self.bytes = Vec::new();
        }
    }

    /// Rollback point: `(records, payload bytes)` (see [`Self::truncate`]).
    #[must_use]
    pub fn mark(&self) -> (u32, usize) {
        (self.records, self.bytes.len())
    }

    /// Rolls the batch back to a [`Self::mark`] taken earlier (no-op for a later / foreign
    /// mark that is not a prefix of the current contents).
    pub fn truncate(&mut self, mark: (u32, usize)) {
        let (records, bytes) = mark;
        if records <= self.records && bytes <= self.bytes.len() {
            self.bytes.truncate(bytes);
            self.records = records;
        }
    }

    /// Current capacity (scratch-retention tests).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

/// Splits a batch payload at a record boundary: `(bytes, records)` of the longest prefix whose
/// length is `<= cap`, but always at least one record. `None` for an empty or malformed payload.
#[must_use]
pub fn split_frame_payload(payload: &[u8], cap: usize) -> Option<(usize, u32)> {
    let mut off = 0usize;
    let mut n = 0u32;
    while let Some(rest) = payload.get(off..).filter(|r| !r.is_empty()) {
        let (_, len) = parse_record_prefix(le_u32(rest.get(..RECORD_PREFIX_LEN)?, 0))?;
        let size = RECORD_PREFIX_LEN.checked_add(len)?;
        if size > rest.len() {
            return None;
        }
        let end = off.checked_add(size)?;
        if n > 0 && end > cap {
            break;
        }
        off = end;
        n = n.checked_add(1)?;
    }
    (n > 0).then_some((off, n))
}

/// Encodes a frame into `out[..frame_len_for(payload.len())]`, zeroing the padding, and returns
/// the frame length. `None` when `out` is too small or the payload is over the cap.
#[must_use]
pub fn encode_frame(
    out: &mut [u8],
    epoch: u64,
    seq: u64,
    first_index: u64,
    record_count: u32,
    payload: &[u8],
) -> Option<usize> {
    let len = frame_len_for(payload.len()).filter(|&l| l <= MAX_FRAME_BYTES)?;
    let payload_len = u32::try_from(payload.len()).ok()?;
    let frame_len = u32::try_from(len).ok()?;
    let out = out.get_mut(..len)?;
    let (hdr, rest) = out.split_at_mut(FRAME_HEADER_LEN);
    let (body, pad) = rest.split_at_mut(payload.len());
    let mut p = Put { buf: hdr, at: 0 };
    p.bytes(&FRAME_MAGIC.to_le_bytes());
    p.bytes(&[FORMAT_VERSION, 0]);
    p.bytes(&FRAME_HEADER_LEN_U16.to_le_bytes());
    p.bytes(&epoch.to_le_bytes());
    p.bytes(&seq.to_le_bytes());
    p.bytes(&first_index.to_le_bytes());
    p.bytes(&payload_len.to_le_bytes());
    p.bytes(&record_count.to_le_bytes());
    p.bytes(&frame_len.to_le_bytes());
    let crc = crc32c_append(crc32c(hdr.get(..44)?), payload);
    hdr.get_mut(44..48)?.copy_from_slice(&crc.to_le_bytes());
    body.copy_from_slice(payload);
    pad.fill(0);
    Some(len)
}

/// Validated `frame_len` announced by a frame header (structure only, no CRC), or `None` when
/// the header is not a structurally valid v2 frame header.
#[must_use]
pub fn peek_frame_len(hdr: &[u8]) -> Option<usize> {
    let hdr = hdr.get(..FRAME_HEADER_LEN)?;
    if le_u32(hdr, 0) != FRAME_MAGIC
        || hdr.get(4).copied() != Some(FORMAT_VERSION)
        || hdr.get(5).copied() != Some(0)
        || usize::from(le_u16(hdr, 6)) != FRAME_HEADER_LEN
    {
        return None;
    }
    let flen = usize::try_from(le_u32(hdr, 40)).ok()?;
    let plen = usize::try_from(le_u32(hdr, 32)).ok()?;
    (flen <= MAX_FRAME_BYTES && frame_len_for(plen) == Some(flen)).then_some(flen)
}

/// Decodes and fully validates the frame at the start of `buf` (the rest of the segment, or at
/// least the announced frame).
///
/// Check order is deliberate: structure → CRC → epoch → seq → index → overflow → records, so a
/// leftover frame of a recycled segment reports [`FrameError::StaleEpoch`] (valid CRC) while a
/// torn write reports [`FrameError::BadCrc`].
pub fn decode_frame(buf: &[u8], expect: Expect) -> Result<(FrameHeader, &[u8]), FrameError> {
    let Some(hdr) = buf.get(..FRAME_HEADER_LEN) else {
        return Err(FrameError::Truncated);
    };
    if le_u32(hdr, 0) != FRAME_MAGIC {
        return Err(if hdr.iter().all(|&b| b == 0) {
            FrameError::CleanEnd
        } else {
            FrameError::BadMagic
        });
    }
    let version = hdr.get(4).copied().unwrap_or(0);
    if version != FORMAT_VERSION {
        return Err(FrameError::BadVersion(version));
    }
    let Some(flen) = peek_frame_len(hdr) else {
        return Err(FrameError::BadLength);
    };
    let Some(frame) = buf.get(..flen) else {
        return Err(FrameError::Truncated);
    };
    let h = FrameHeader {
        epoch: le_u64(hdr, 8),
        seq: le_u64(hdr, 16),
        first_index: le_u64(hdr, 24),
        payload_len: le_u32(hdr, 32),
        record_count: le_u32(hdr, 36),
        frame_len: le_u32(hdr, 40),
    };
    let plen = usize::try_from(h.payload_len).map_err(|_e| FrameError::BadLength)?;
    let Some(payload) = FRAME_HEADER_LEN
        .checked_add(plen)
        .and_then(|end| frame.get(FRAME_HEADER_LEN..end))
    else {
        return Err(FrameError::BadLength);
    };
    let computed = crc32c_append(crc32c(hdr.get(..44).unwrap_or_default()), payload);
    if le_u32(hdr, 44) != computed {
        return Err(FrameError::BadCrc);
    }
    if h.epoch != expect.epoch {
        return Err(FrameError::StaleEpoch);
    }
    if h.seq != expect.seq {
        return Err(FrameError::SeqMismatch);
    }
    if h.first_index != expect.index {
        return Err(FrameError::IndexMismatch);
    }
    if h.seq.checked_add(1).is_none()
        || h.first_index
            .checked_add(u64::from(h.record_count))
            .is_none()
    {
        return Err(FrameError::Overflow);
    }
    if Records::new(payload, h.first_index).count_checked() != Some(h.record_count) {
        return Err(bad_records(payload));
    }
    Ok((h, payload))
}

/// Fields of a structurally valid v2 frame header at the start of `hdr` (magic, version,
/// flags, header length and a `frame_len` consistent with `payload_len`, as
/// [`peek_frame_len`]), **without** any CRC check: the header of a frame whose payload or CRC
/// field is damaged still parses.
#[must_use]
pub fn peek_frame_header(hdr: &[u8]) -> Option<FrameHeader> {
    peek_frame_len(hdr)?;
    let hdr = hdr.get(..FRAME_HEADER_LEN)?;
    Some(FrameHeader {
        epoch: le_u64(hdr, 8),
        seq: le_u64(hdr, 16),
        first_index: le_u64(hdr, 24),
        payload_len: le_u32(hdr, 32),
        record_count: le_u32(hdr, 36),
        frame_len: le_u32(hdr, 40),
    })
}

/// Header of the frame at the start of `buf` when it is a **CRC-valid frame of segment epoch
/// `epoch` with `seq >= min_seq`**, else `None` (structure, length and CRC are checked; record
/// framing is not).
///
/// Recovery probes the blocks after the first invalid frame of the newest segment with this
/// (`crate::recovery`, interior damage). Frames are appended strictly in order and each write is
/// durable before the next one starts, and an epoch names exactly one activation of one slot,
/// so such a frame proves the invalid frame before it was once durable: media damage, not a
/// torn tail. A leftover frame of the slot's previous life carries another epoch and never
/// matches.
#[must_use]
pub fn decode_successor(buf: &[u8], epoch: u64, min_seq: u64) -> Option<FrameHeader> {
    let h = peek_frame_header(buf)?;
    if h.epoch != epoch || h.seq < min_seq {
        return None;
    }
    crc_valid_frame(buf)
}

/// Header of the frame at the start of `buf` when it is a structurally valid, CRC-valid frame
/// of **any** epoch (record framing is not checked), else `None`.
#[must_use]
pub fn crc_valid_frame(buf: &[u8]) -> Option<FrameHeader> {
    let h = peek_frame_header(buf)?;
    let frame = buf.get(..usize::try_from(h.frame_len).ok()?)?;
    let hdr = frame.get(..FRAME_HEADER_LEN)?;
    let plen = usize::try_from(h.payload_len).ok()?;
    let payload = frame.get(FRAME_HEADER_LEN..FRAME_HEADER_LEN.checked_add(plen)?)?;
    let computed = crc32c_append(crc32c(hdr.get(..44)?), payload);
    (le_u32(hdr, 44) == computed).then_some(h)
}

/// Bytes per device sector: the unit a cut write is assumed to persist whole (old or new).
pub const SECTOR: usize = 512;

/// `true` when `frame` (header `fh`, CRC failed, its first sector intact) is an extent this
/// writer could have emitted, judged only from record prefixes that lie in sectors holding
/// data: a positive `record_count`, and every readable prefix names a known kind with a length
/// that stays inside `payload_len`. When all `record_count` prefixes are readable the records
/// must add up to exactly `payload_len` (for one record: prefix + record length). A prefix
/// that touches an all-zero sector ends the walk (that part of a torn write never landed), so
/// a genuine torn append passes while consistently inflated length fields over intact records
/// (audit RC16FA-01-R3-2) do not.
#[must_use]
pub fn torn_frame_consistent(frame: &[u8], fh: &FrameHeader) -> bool {
    let Ok(plen) = usize::try_from(fh.payload_len) else {
        return false;
    };
    if fh.record_count == 0 || FRAME_HEADER_LEN.saturating_add(plen) > frame.len() {
        return false;
    }
    let written = |from: usize, to: usize| {
        (from / SECTOR..=to.saturating_sub(1) / SECTOR).all(|s| {
            let start = s.saturating_mul(SECTOR);
            frame
                .get(start..start.saturating_add(SECTOR).min(frame.len()))
                .is_some_and(|sector| sector.iter().any(|&b| b != 0))
        })
    };
    let mut pos = 0usize;
    for _ in 0..fh.record_count {
        let at = FRAME_HEADER_LEN.saturating_add(pos);
        let end = at.saturating_add(RECORD_PREFIX_LEN);
        if pos.saturating_add(RECORD_PREFIX_LEN) > plen {
            return false;
        }
        if !written(at, end) {
            return true;
        }
        let Some(p) = frame.get(at..end) else {
            return false;
        };
        let Some((_, len)) = parse_record_prefix(le_u32(p, 0)) else {
            return false;
        };
        pos = pos.saturating_add(RECORD_PREFIX_LEN).saturating_add(len);
        if pos > plen {
            return false;
        }
    }
    pos == plen
}

/// The extent of the one write that can be outstanding at the stop of a zero-initialised
/// newest segment ([`inflight_extent`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InflightExtent {
    /// Its `payload_len` never landed: the write may reach one frame cap.
    Unknown,
    /// Its header gives the frame length (bytes from the stop).
    Frame(u32),
    /// A byte the writer wrote contradicts the expected frame: no power cut leaves this.
    Contradicts,
}

/// Reads the extent of the write outstanding at a zero-initialised segment's stop from
/// `bytes` (the stop onward: at least its first block, the whole frame once its length is
/// known). Under a power cut each 512-byte sector of that write lands whole, as a byte
/// prefix followed by the zeros it never overwrote, or not at all, in any order; so a byte
/// is **known** (written) when a non-zero byte follows it in its own sector, and a zero byte
/// with only zeros after it in its sector may never have landed. Only known bytes are
/// judged, and only to bound the write (audit RC16FA-01-R5-A1 ruling: the stop itself is
/// never classified as damage by its shape):
/// * the fixed header fields and exactly the expected epoch, `seq` and first index;
/// * once `payload_len` is known, a positive length whose frame fits `max_len` and a
///   `frame_len` that agrees with it;
/// * once `record_count` is known, the record prefixes that are known (a known kind, inside
///   the payload, room for the rest, summing to `payload_len` when all are known); the walk
///   stops at the first prefix with an unknown byte.
///
/// Any disagreement is [`InflightExtent::Contradicts`] (for example a zeroed header over a
/// sector that still holds data, audit R3-1, or lengths a known record prefix contradicts,
/// audit R3-2).
#[must_use]
pub fn inflight_extent(bytes: &[u8], expect: Expect, max_len: usize) -> InflightExtent {
    let n = bytes.len();
    let known = |p: usize| {
        let end = (p / SECTOR).saturating_add(1).saturating_mul(SECTOR).min(n);
        bytes
            .get(p..end)
            .is_some_and(|rest| rest.iter().any(|&b| b != 0))
    };
    let agrees = |at: usize, want: &[u8]| {
        want.iter().enumerate().all(|(i, w)| {
            let p = at.saturating_add(i);
            !known(p) || bytes.get(p) == Some(w)
        })
    };
    let mut header = [0u8; 32];
    let fixed = FRAME_MAGIC
        .to_le_bytes()
        .into_iter()
        .chain([FORMAT_VERSION, 0])
        .chain(FRAME_HEADER_LEN_U16.to_le_bytes())
        .chain(expect.epoch.to_le_bytes())
        .chain(expect.seq.to_le_bytes())
        .chain(expect.index.to_le_bytes());
    for (dst, b) in header.iter_mut().zip(fixed) {
        *dst = b;
    }
    if !agrees(0, &header) {
        return InflightExtent::Contradicts;
    }
    let field = |at: usize| {
        let end = at.saturating_add(4);
        if (at..end).all(known) {
            bytes.get(at..end).map(|b| le_u32(b, 0))
        } else {
            None
        }
    };
    let Some(plen) = field(32).and_then(|p| usize::try_from(p).ok()) else {
        return InflightExtent::Unknown;
    };
    let Some(flen) = frame_len_for(plen)
        .filter(|&f| plen > 0 && f <= max_len)
        .and_then(|f| u32::try_from(f).ok())
    else {
        return InflightExtent::Contradicts;
    };
    if !agrees(40, &flen.to_le_bytes()) {
        return InflightExtent::Contradicts;
    }
    let Some(count) = field(36) else {
        return InflightExtent::Frame(flen);
    };
    let mut pos = 0usize;
    let mut walked = 0u32;
    while walked < count {
        let need = usize::try_from(count.saturating_sub(walked))
            .unwrap_or(usize::MAX)
            .saturating_mul(RECORD_PREFIX_LEN);
        if plen.saturating_sub(pos) < need {
            return InflightExtent::Contradicts;
        }
        let Some(prefix) = field(FRAME_HEADER_LEN.saturating_add(pos)) else {
            return InflightExtent::Frame(flen);
        };
        let Some((_, len)) = parse_record_prefix(prefix) else {
            return InflightExtent::Contradicts;
        };
        pos = pos.saturating_add(RECORD_PREFIX_LEN).saturating_add(len);
        if pos > plen {
            return InflightExtent::Contradicts;
        }
        walked = walked.saturating_add(1);
    }
    if pos == plen {
        InflightExtent::Frame(flen)
    } else {
        InflightExtent::Contradicts
    }
}

/// Classifies a CRC-valid payload whose records do not add up: the first malformed prefix
/// naming an unknown kind is [`FrameError::UnknownRecordKind`], anything else `BadRecords`.
#[cold]
#[inline(never)]
fn bad_records(payload: &[u8]) -> FrameError {
    let mut rest = payload;
    while let Some(p) = rest.get(..RECORD_PREFIX_LEN) {
        let prefix = le_u32(p, 0);
        let kind = prefix.to_le_bytes()[3];
        if WalRecordKind::from_u8(kind).is_none() {
            return FrameError::UnknownRecordKind(kind);
        }
        let Some(next) = usize::try_from(prefix & 0x00FF_FFFF)
            .ok()
            .and_then(|len| RECORD_PREFIX_LEN.checked_add(len))
            .and_then(|end| rest.get(end..))
        else {
            break;
        };
        rest = next;
    }
    FrameError::BadRecords
}

/// Zero-copy iterator over the typed records of a frame payload.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    rest: &'a [u8],
    next_index: u64,
    malformed: bool,
}

impl<'a> Records<'a> {
    /// Iterates `payload`, numbering records from `first_index`.
    #[must_use]
    pub fn new(payload: &'a [u8], first_index: u64) -> Self {
        Self {
            rest: payload,
            next_index: first_index,
            malformed: false,
        }
    }

    /// `true` once a malformed prefix (unknown kind, length past the payload) was hit.
    #[must_use]
    pub fn is_malformed(&self) -> bool {
        self.malformed
    }

    fn count_checked(mut self) -> Option<u32> {
        let mut n = 0u32;
        while self.next().is_some() {
            n = n.checked_add(1)?;
        }
        (!self.malformed).then_some(n)
    }

    fn fail(&mut self) -> Option<RecordRef<'a>> {
        self.malformed = true;
        None
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = RecordRef<'a>;

    fn next(&mut self) -> Option<RecordRef<'a>> {
        if self.rest.is_empty() || self.malformed {
            return None;
        }
        let Some((kind, len)) = self
            .rest
            .get(..RECORD_PREFIX_LEN)
            .and_then(|p| parse_record_prefix(le_u32(p, 0)))
        else {
            return self.fail();
        };
        let Some((data, rest)) = RECORD_PREFIX_LEN.checked_add(len).and_then(|end| {
            Some((
                self.rest.get(RECORD_PREFIX_LEN..end)?,
                self.rest.get(end..)?,
            ))
        }) else {
            return self.fail();
        };
        let index = self.next_index;
        self.next_index = index.saturating_add(1);
        self.rest = rest;
        Some(RecordRef { index, kind, data })
    }
}

/// Encodes `h` as a [`FORMAT_VERSION`] segment header (frames `<= LEGACY_MAX_FRAME_BYTES`
/// only) into the first [`SEGMENT_HEADER_LEN`] bytes of `block` and zeroes the rest.
pub fn encode_segment_header(block: &mut [u8], h: &SegmentHeader) {
    encode_segment_header_versioned(block, h, false);
}

/// Like [`encode_segment_header`]; `large` writes a [`FORMAT_VERSION_LARGE`] header (the
/// segment may hold frames up to [`MAX_FRAME_BYTES`]; pre-v3 binaries refuse it).
pub fn encode_segment_header_versioned(block: &mut [u8], h: &SegmentHeader, large: bool) {
    encode_segment_header_minor(block, h, large, FORMAT_MINOR);
}

/// Like [`encode_segment_header_versioned`] with an explicit [`FORMAT_MINOR`] byte (tests and
/// tools that build a legacy minor-0 image; the engine always writes [`FORMAT_MINOR`]).
pub fn encode_segment_header_minor(block: &mut [u8], h: &SegmentHeader, large: bool, minor: u8) {
    let version = if large {
        FORMAT_VERSION_LARGE
    } else {
        FORMAT_VERSION
    };
    block.fill(0);
    let Some(hdr) = block.get_mut(..SEGMENT_HEADER_LEN) else {
        return;
    };
    let mut p = Put { buf: hdr, at: 0 };
    p.bytes(&SEGMENT_MAGIC.to_le_bytes());
    p.bytes(&[version, minor]);
    p.bytes(&SEGMENT_HEADER_LEN_U16.to_le_bytes());
    p.bytes(&h.epoch.to_le_bytes());
    p.bytes(&h.slot.to_le_bytes());
    p.bytes(&[0; 4]);
    p.bytes(&h.base_seq.to_le_bytes());
    p.bytes(&h.base_index.to_le_bytes());
    p.bytes(&h.segment_len.to_le_bytes());
    let crc = crc32c(hdr.get(..48).unwrap_or_default());
    if let Some(dst) = hdr.get_mut(48..52) {
        dst.copy_from_slice(&crc.to_le_bytes());
    }
}

/// `true` for a segment-header major this build reads ([`FORMAT_VERSION`] or
/// [`FORMAT_VERSION_LARGE`]).
#[must_use]
#[inline]
pub const fn is_supported_segment_version(v: u8) -> bool {
    v == FORMAT_VERSION || v == FORMAT_VERSION_LARGE
}

/// Decodes a segment header; `None` for a zero or corrupt header block (or another format
/// version: see [`classify_segment_header`]). A CRC-valid header with `epoch`, `base_seq` or
/// `base_index == 0` is corrupt (all three start at 1). Byte 5 ([`FORMAT_MINOR`]) is ignored;
/// v2 and v3 headers decode alike (the version only gates pre-v3 readers).
#[must_use]
pub fn decode_segment_header(block: &[u8]) -> Option<SegmentHeader> {
    let b = block.get(..SEGMENT_HEADER_LEN)?;
    if le_u32(b, 0) != SEGMENT_MAGIC
        || !b.get(4).copied().is_some_and(is_supported_segment_version)
        || usize::from(le_u16(b, 6)) != SEGMENT_HEADER_LEN
        || le_u32(b, 48) != crc32c(b.get(..48)?)
    {
        return None;
    }
    let h = SegmentHeader {
        epoch: le_u64(b, 8),
        slot: le_u32(b, 16),
        base_seq: le_u64(b, 24),
        base_index: le_u64(b, 32),
        segment_len: le_u64(b, 40),
    };
    (h.epoch >= 1 && h.base_seq >= 1 && h.base_index >= 1).then_some(h)
}

/// The [`FORMAT_MINOR`] byte of a segment header block (meaningful only for a header that
/// [`decode_segment_header`] accepts).
#[must_use]
#[inline]
pub fn segment_header_minor(block: &[u8]) -> u8 {
    block.get(5).copied().unwrap_or(0)
}

/// What block 0 of a segment holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderState {
    /// All zero: a preallocated slot that was never activated (or was scrubbed).
    Unused,
    /// A valid header.
    Valid(SegmentHeader),
    /// Non-zero but not a valid header: media corruption (the 52-byte header sits in one
    /// 512-byte sector, whose power-fail atomicity is the device assumption), never "unused".
    Corrupt,
    /// A well-formed (stable-envelope, CRC-valid) header of another format version (the
    /// payload): written by a newer (or a pre-release) binary. Never decoded, never scrubbed:
    /// recovery refuses to start.
    Unsupported(u8),
}

/// Classifies block 0 of a segment.
#[must_use]
pub fn classify_segment_header(block0: &[u8]) -> HeaderState {
    let block0 = block0.get(..BLOCK).unwrap_or(block0);
    if let Some(h) = decode_segment_header(block0) {
        HeaderState::Valid(h)
    } else if let Some(v) = foreign_version(block0) {
        HeaderState::Unsupported(v)
    } else if block0.iter().all(|&b| b == 0) {
        HeaderState::Unused
    } else {
        HeaderState::Corrupt
    }
}

/// The version byte of a **well-formed** segment header of another format version: the
/// stable envelope (module docs) — segment magic, a version this build does not read, a
/// header length in `16..=512` and a CRC32C over `[0, hdr_len - 4)` stored in the header's
/// last four bytes. A torn or garbled block 0 fails the CRC and stays
/// [`HeaderState::Corrupt`] (crash recovery is unchanged); only a header a binary actually
/// wrote in another format is [`HeaderState::Unsupported`].
#[inline]
fn foreign_version(block0: &[u8]) -> Option<u8> {
    let v = block0.get(4).copied()?;
    if le_u32(block0, 0) != SEGMENT_MAGIC || is_supported_segment_version(v) {
        return None;
    }
    let hdr_len = usize::from(le_u16(block0, 6));
    if !(16..=512).contains(&hdr_len) {
        return None;
    }
    let crc_at = hdr_len.checked_sub(4)?;
    let body = block0.get(..crc_at)?;
    (le_u32(block0, crc_at) == crc32c(body)).then_some(v)
}
