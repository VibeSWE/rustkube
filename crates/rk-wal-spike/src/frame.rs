//! On-disk layout: 4 KiB segment header block + epoch-tagged, 4 KiB-aligned CRC32C frames.
//!
//! ```text
//! segment (64 MiB, preallocated + zero-filled, recycled round-robin)
//! ┌──────────── block 0: SegmentHeader (52 B used, rest zero) ────────────┐
//! │ 0 magic "RKWS" │ 4 ver │ 5 rsvd │ 6 hdr_len=52 │ 8 epoch u64        │
//! │ 16 slot u32 │ 20 rsvd u32 │ 24 base_seq u64 │ 32 base_index u64        │
//! │ 40 segment_len u64 │ 48 crc32c(0..48) u32                             │
//! ├──────────── block 1..: frames, each a multiple of 4096 bytes ─────────┤
//! │ 0 magic "RKWF" │ 4 ver │ 5 flags │ 6 hdr_len=48 │ 8 epoch u64         │
//! │ 16 seq u64 │ 24 first_index u64 │ 32 payload_len u32 │ 36 records u32  │
//! │ 40 frame_len u32 │ 44 crc32c(header[0..44] ++ payload) u32            │
//! │ 48 payload: records = (len u32 LE, bytes)*  │ zero padding to 4 KiB   │
//! └───────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! * One frame == one group-commit batch == one durable write (`pwritev2`/`pwrite`).
//! * `epoch` is bumped every time a segment slot is (re)activated; a frame is only valid in a
//!   segment whose header carries the **same** epoch. A recycled segment therefore fences every
//!   leftover frame from its previous life even though those frames still carry a valid CRC.
//! * `seq` is a global, gap-free frame counter; `first_index` is the global record (log) index
//!   of the frame's first record. Both must continue exactly from the previous frame.
//! * The CRC lives in the first 512-byte sector of the frame and covers header + payload, so any
//!   torn multi-sector write (new header, stale tail — or stale header, new tail) fails either the
//!   CRC or the epoch/seq check.

use crate::crc32c::{crc32c, crc32c_append};

/// Alignment and padding unit for every durable write (`O_DIRECT` logical block, LUKS2
/// `--sector-size 4096`, NVMe LBA format 4Kn).
pub const BLOCK: usize = 4096;
/// Frame magic (`"RKWF"` little-endian).
pub const FRAME_MAGIC: u32 = u32::from_le_bytes(*b"RKWF");
/// Segment header magic (`"RKWS"` little-endian).
pub const SEGMENT_MAGIC: u32 = u32::from_le_bytes(*b"RKWS");
/// Format version written by this spike.
pub const VERSION: u8 = 1;
/// Bytes of frame header before the payload.
pub const FRAME_HEADER_LEN: usize = 48;
/// Bytes of the segment header that are meaningful (the rest of block 0 is zero).
pub const SEGMENT_HEADER_LEN: usize = 52;
/// Per-record length prefix inside a frame payload.
pub const RECORD_PREFIX_LEN: usize = 4;

/// Largest segment (and therefore largest frame / aligned buffer) the spike accepts: 1 GiB.
///
/// Keeps every frame length representable in the on-disk `u32` `frame_len` field and every
/// buffer length (`segment_len + BLOCK`) representable in a 32-bit `usize`.
pub const MAX_SEGMENT_LEN: u64 = 1 << 30;

/// Hard cap on one on-disk frame (1 MiB: header + payload + padding). The leader splits a
/// larger queue into several consecutive frames, and a single record is only accepted when it
/// fits one capped frame on its own ([`max_single_record_len`]), so no frame ever exceeds
/// [`max_frame_len`].
pub const MAX_FRAME_BYTES: usize = 1 << 20;

const _: () = assert!(MAX_SEGMENT_LEN <= u32::MAX as u64);
const _: () = assert!(MAX_FRAME_BYTES % BLOCK == 0 && MAX_FRAME_BYTES > FRAME_HEADER_LEN);
const _: () = assert!(
    SEGMENT_HEADER_LEN <= 512,
    "segment header must sit in one sector"
);

/// Rounds `n` up to the next multiple of [`BLOCK`]; `None` on `usize` overflow (malformed
/// lengths on 32-bit targets must not panic or wrap).
#[must_use]
pub const fn align_up(n: usize) -> Option<usize> {
    match n.checked_add(BLOCK - 1) {
        Some(v) => Some(v / BLOCK * BLOCK),
        None => None,
    }
}

/// Total on-disk frame length (header + payload, padded to [`BLOCK`]); `None` on overflow.
#[must_use]
pub const fn frame_len_for(payload_len: usize) -> Option<usize> {
    match FRAME_HEADER_LEN.checked_add(payload_len) {
        Some(n) => align_up(n),
        None => None,
    }
}

/// Largest on-disk frame for `segment_len`: `min(MAX_FRAME_BYTES, segment_len - BLOCK)` (a
/// frame must fit a freshly activated segment after its header block). `0` for a degenerate
/// `segment_len`.
#[must_use]
pub const fn max_frame_len(segment_len: u64) -> u64 {
    let room = segment_len.saturating_sub(BLOCK as u64);
    if room < MAX_FRAME_BYTES as u64 {
        room
    } else {
        MAX_FRAME_BYTES as u64
    }
}

/// Largest record [`crate::wal::Wal::append`] accepts for `segment_len`: one record alone in a
/// frame of [`max_frame_len`] bytes (`min(MAX_FRAME_BYTES, segment_len - BLOCK) -
/// FRAME_HEADER_LEN - RECORD_PREFIX_LEN`). Both caps are [`BLOCK`] multiples, so padding never
/// pushes such a frame over the cap. `0` for a degenerate `segment_len`.
#[must_use]
pub const fn max_single_record_len(segment_len: u64) -> u64 {
    max_frame_len(segment_len).saturating_sub((FRAME_HEADER_LEN + RECORD_PREFIX_LEN) as u64)
}

/// Payload budget of one batched frame for `segment_len`:
/// `min(MAX_FRAME_BYTES, segment_len - BLOCK) - FRAME_HEADER_LEN`
/// (`== max_single_record_len + RECORD_PREFIX_LEN`).
#[must_use]
pub const fn frame_payload_cap(segment_len: u64) -> usize {
    // <= MAX_FRAME_BYTES (1 MiB), so the cast is lossless on 32-bit.
    max_frame_len(segment_len).saturating_sub(FRAME_HEADER_LEN as u64) as usize
}

/// Decoded frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Segment epoch this frame was written under.
    pub epoch: u64,
    /// Global gap-free frame sequence number.
    pub seq: u64,
    /// Global log index of the first record in the frame.
    pub first_index: u64,
    /// Bytes of record payload following the header.
    pub payload_len: u32,
    /// Number of records in the payload.
    pub record_count: u32,
    /// Total aligned frame length.
    pub frame_len: u32,
}

/// Decoded segment header (block 0 of every segment file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Activation epoch; strictly increasing across the whole WAL directory.
    pub epoch: u64,
    /// Ring slot number of this segment file.
    pub slot: u32,
    /// `seq` of the first frame expected in this segment.
    pub base_seq: u64,
    /// `first_index` of the first frame expected in this segment.
    pub base_index: u64,
    /// Segment file length in bytes.
    pub segment_len: u64,
}

/// Why a frame at a given offset is not accepted. Every variant ends the log at that offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Header block is all zeroes: the clean end of a preallocated segment.
    CleanEnd,
    /// Wrong magic (garbage, or a torn write that left the header sector unwritten).
    BadMagic,
    /// Unknown format version.
    BadVersion(u8),
    /// Header lengths are inconsistent (`frame_len` not aligned / too small / too large).
    BadLength,
    /// Frame claims more bytes than the segment holds (truncated file or torn length field).
    Truncated {
        /// Bytes the frame needs.
        needed: usize,
        /// Bytes available in the segment from this offset.
        available: usize,
    },
    /// CRC32C mismatch (torn multi-sector write or media corruption).
    BadCrc {
        /// CRC stored in the header.
        stored: u32,
        /// CRC computed over header + payload.
        computed: u32,
    },
    /// Valid CRC but written under a different segment epoch: leftover from a recycled segment.
    StaleEpoch {
        /// Epoch found in the frame.
        found: u64,
        /// Epoch of the segment header.
        expected: u64,
    },
    /// Valid frame of the right epoch but not the next sequence number.
    SeqMismatch {
        /// Sequence found.
        found: u64,
        /// Sequence expected.
        expected: u64,
    },
    /// Valid frame but its first record index does not continue the log.
    IndexMismatch {
        /// Index found.
        found: u64,
        /// Index expected.
        expected: u64,
    },
    /// CRC-valid payload whose record framing does not add up (encoder bug).
    BadRecords,
    /// CRC-valid frame whose `seq + 1` or `first_index + record_count` overflows `u64`.
    Overflow,
}

fn le_array<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut a = [0u8; N];
    if let Some(src) = at.checked_add(N).and_then(|end| b.get(at..end)) {
        a.copy_from_slice(src);
    }
    a
}
fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(le_array(b, at))
}
fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(le_array(b, at))
}
fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(le_array(b, at))
}

/// Appends one length-prefixed record to a frame payload under construction.
///
/// Returns `None` (and appends nothing) when the record length does not fit the `u32` prefix,
/// so a length is never silently truncated.
#[must_use]
pub fn push_record(payload: &mut Vec<u8>, record: &[u8]) -> Option<()> {
    let len = u32::try_from(record.len()).ok()?;
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(record);
    Some(())
}

/// Splits a queued group-commit payload at a record boundary: returns `(bytes, records)` of
/// the longest prefix whose length is `<= cap`, but always at least one record (the WAL only
/// queues records that fit `cap` alone, see [`max_single_record_len`]). `None` for an empty or malformed payload.
#[must_use]
pub fn split_frame_payload(payload: &[u8], cap: usize) -> Option<(usize, u32)> {
    let mut off = 0usize;
    let mut n = 0u32;
    while off < payload.len() {
        let len_end = off.checked_add(RECORD_PREFIX_LEN)?;
        let len = usize::try_from(le_u32(payload.get(off..len_end)?, 0)).ok()?;
        let end = len_end.checked_add(len)?;
        if end > payload.len() {
            return None;
        }
        if n > 0 && end > cap {
            break;
        }
        off = end;
        n = n.checked_add(1)?;
    }
    (n > 0).then_some((off, n))
}

/// Encodes a frame into `out[..frame_len_for(payload.len())]` and returns that length.
///
/// The padding bytes are zeroed so a frame never leaks stale buffer contents to disk.
/// Returns `None` when `out` is too small or the payload exceeds `u32`.
#[must_use]
pub fn encode_frame(
    out: &mut [u8],
    epoch: u64,
    seq: u64,
    first_index: u64,
    record_count: u32,
    payload: &[u8],
) -> Option<usize> {
    let len = frame_len_for(payload.len())?;
    let payload_len = u32::try_from(payload.len()).ok()?;
    let frame_len = u32::try_from(len).ok()?;
    let out = out.get_mut(..len)?;
    let (hdr, rest) = out.split_at_mut(FRAME_HEADER_LEN);
    hdr[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
    hdr[4] = VERSION;
    hdr[5] = 0;
    hdr[6..8].copy_from_slice(&(FRAME_HEADER_LEN as u16).to_le_bytes());
    hdr[8..16].copy_from_slice(&epoch.to_le_bytes());
    hdr[16..24].copy_from_slice(&seq.to_le_bytes());
    hdr[24..32].copy_from_slice(&first_index.to_le_bytes());
    hdr[32..36].copy_from_slice(&payload_len.to_le_bytes());
    hdr[36..40].copy_from_slice(&record_count.to_le_bytes());
    hdr[40..44].copy_from_slice(&frame_len.to_le_bytes());
    let crc = crc32c_append(crc32c(&hdr[..44]), payload);
    hdr[44..48].copy_from_slice(&crc.to_le_bytes());
    let (body, pad) = rest.split_at_mut(payload.len());
    body.copy_from_slice(payload);
    pad.fill(0);
    Some(len)
}

/// Expected position of the next frame in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    /// Segment epoch.
    pub epoch: u64,
    /// Next frame sequence.
    pub seq: u64,
    /// Next record index.
    pub index: u64,
}

/// Decodes and fully validates the frame at the start of `buf` (the rest of the segment).
///
/// Check order is deliberate: structural bounds → CRC → epoch → seq → index → record framing,
/// so a leftover frame from a recycled segment is reported as [`FrameError::StaleEpoch`] (its CRC
/// is valid) while a torn write is reported as [`FrameError::BadCrc`].
pub fn decode_frame(buf: &[u8], expect: Expect) -> Result<(FrameHeader, &[u8]), FrameError> {
    let Some(hdr) = buf.get(..FRAME_HEADER_LEN) else {
        return Err(FrameError::Truncated {
            needed: FRAME_HEADER_LEN,
            available: buf.len(),
        });
    };
    let magic = le_u32(hdr, 0);
    if magic != FRAME_MAGIC {
        return Err(if hdr.iter().all(|&b| b == 0) {
            FrameError::CleanEnd
        } else {
            FrameError::BadMagic
        });
    }
    let version = hdr.get(4).copied().unwrap_or(0);
    if version != VERSION {
        return Err(FrameError::BadVersion(version));
    }
    let h = FrameHeader {
        epoch: le_u64(hdr, 8),
        seq: le_u64(hdr, 16),
        first_index: le_u64(hdr, 24),
        payload_len: le_u32(hdr, 32),
        record_count: le_u32(hdr, 36),
        frame_len: le_u32(hdr, 40),
    };
    // `u32 -> usize` may truncate only on 16-bit targets; `try_from` keeps that explicit.
    let (Ok(flen), Ok(plen)) = (usize::try_from(h.frame_len), usize::try_from(h.payload_len))
    else {
        return Err(FrameError::BadLength);
    };
    if usize::from(le_u16(hdr, 6)) != FRAME_HEADER_LEN
        || flen % BLOCK != 0
        || frame_len_for(plen) != Some(flen)
    {
        return Err(FrameError::BadLength);
    }
    if flen > buf.len() {
        return Err(FrameError::Truncated {
            needed: flen,
            available: buf.len(),
        });
    }
    let Some(payload) = FRAME_HEADER_LEN
        .checked_add(plen)
        .and_then(|end| buf.get(FRAME_HEADER_LEN..end))
    else {
        return Err(FrameError::BadLength);
    };
    let stored = le_u32(hdr, 44);
    let computed = crc32c_append(crc32c(hdr.get(..44).unwrap_or_default()), payload);
    if stored != computed {
        return Err(FrameError::BadCrc { stored, computed });
    }
    if h.epoch != expect.epoch {
        return Err(FrameError::StaleEpoch {
            found: h.epoch,
            expected: expect.epoch,
        });
    }
    if h.seq != expect.seq {
        return Err(FrameError::SeqMismatch {
            found: h.seq,
            expected: expect.seq,
        });
    }
    if h.first_index != expect.index {
        return Err(FrameError::IndexMismatch {
            found: h.first_index,
            expected: expect.index,
        });
    }
    if h.seq.checked_add(1).is_none()
        || h.first_index
            .checked_add(u64::from(h.record_count))
            .is_none()
    {
        return Err(FrameError::Overflow);
    }
    if Records::new(payload).count_checked() != Some(h.record_count) {
        return Err(FrameError::BadRecords);
    }
    Ok((h, payload))
}

/// Iterator over the length-prefixed records of a frame payload.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    rest: &'a [u8],
    malformed: bool,
}

impl<'a> Records<'a> {
    /// Iterates `payload`.
    #[must_use]
    pub fn new(payload: &'a [u8]) -> Self {
        Self {
            rest: payload,
            malformed: false,
        }
    }

    /// Counts records, `None` if the framing is malformed or the count overflows `u32`.
    fn count_checked(mut self) -> Option<u32> {
        let mut n = 0u32;
        while self.next().is_some() {
            n = n.checked_add(1)?;
        }
        (!self.malformed).then_some(n)
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() || self.malformed {
            return None;
        }
        let end = self
            .rest
            .get(..RECORD_PREFIX_LEN)
            .and_then(|b| usize::try_from(le_u32(b, 0)).ok())
            .and_then(|len| len.checked_add(RECORD_PREFIX_LEN));
        let Some((rec, rest)) = end.and_then(|end| {
            Some((
                self.rest.get(RECORD_PREFIX_LEN..end)?,
                self.rest.get(end..)?,
            ))
        }) else {
            self.malformed = true;
            return None;
        };
        self.rest = rest;
        Some(rec)
    }
}

/// Encodes a segment header into the first [`SEGMENT_HEADER_LEN`] bytes of `block` and zeroes
/// the rest of the block.
pub fn encode_segment_header(block: &mut [u8], h: &SegmentHeader) {
    block.fill(0);
    if block.len() < SEGMENT_HEADER_LEN {
        return;
    }
    block[0..4].copy_from_slice(&SEGMENT_MAGIC.to_le_bytes());
    block[4] = VERSION;
    block[6..8].copy_from_slice(&(SEGMENT_HEADER_LEN as u16).to_le_bytes());
    block[8..16].copy_from_slice(&h.epoch.to_le_bytes());
    block[16..20].copy_from_slice(&h.slot.to_le_bytes());
    block[24..32].copy_from_slice(&h.base_seq.to_le_bytes());
    block[32..40].copy_from_slice(&h.base_index.to_le_bytes());
    block[40..48].copy_from_slice(&h.segment_len.to_le_bytes());
    let crc = crc32c(&block[..48]);
    block[48..52].copy_from_slice(&crc.to_le_bytes());
}

/// Decodes a segment header; `None` for a never-activated (zero) or corrupt header block.
///
/// A header whose CRC is valid but whose `epoch`, `base_seq` or `base_index` is `0` is treated
/// as corrupt: every activation uses `epoch >= 1`, and `seq` / record indexes start at `1`.
#[must_use]
pub fn decode_segment_header(block: &[u8]) -> Option<SegmentHeader> {
    let b = block.get(..SEGMENT_HEADER_LEN)?;
    if le_u32(b, 0) != SEGMENT_MAGIC
        || b.get(4).copied() != Some(VERSION)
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

/// What block 0 of a segment file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderState {
    /// Block 0 is entirely zero: a preallocated slot that was never activated.
    Unused,
    /// A valid segment header.
    Valid(SegmentHeader),
    /// Block 0 is **non-zero** but not a valid header (bit flip, foreign data, `base_index == 0`,
    /// short file). The 52-byte header sits inside one 512-byte sector, whose power-fail
    /// atomicity is the standard device assumption, so this is media corruption — never a torn
    /// activation — and recovery must report it instead of treating the slot as unused.
    Corrupt,
}

/// Classifies block 0 of a segment image (see [`HeaderState`]).
#[must_use]
pub fn classify_segment_header(block0: &[u8]) -> HeaderState {
    let block0 = block0.get(..BLOCK).unwrap_or(block0);
    if let Some(h) = decode_segment_header(block0) {
        HeaderState::Valid(h)
    } else if block0.iter().all(|&b| b == 0) {
        HeaderState::Unused
    } else {
        HeaderState::Corrupt
    }
}
