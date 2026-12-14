//! Recovery vocabulary: per-slot state, per-segment chain info, the recovery report, the
//! chain-break policy, and the read window used by the streaming scanner.
//!
//! **Recovery contract** (implemented by [`crate::WalEngine::open`], read-only until step 7):
//! 1. Classify every slot's block 0 ([`crate::frame::classify_segment_header`]): all-zero →
//!    [`SlotState::Unused`]; a valid header whose `slot` / `segment_len` match → candidate; a
//!    non-zero invalid block → [`SlotState::Corrupt`] (never "unused": the newest segment's
//!    acknowledged records would silently vanish). Segment magic with another format version →
//!    [`crate::WalErrorKind::UnsupportedFormat`] at once, under every policy (a rollback never
//!    scrubs a newer binary's segment; see the version contract in [`crate::frame`]).
//!    * **Interrupted slot transition (step 1a)** (audit RC16FA-01-R4-A3): a header write or
//!      header zeroing may persist any byte prefix of its block, so a corrupt block 0 is
//!      [`SlotState::Unused`] instead when the slot's data region is all zero (an activation
//!      or scrub cut: no frame, so no acknowledged record), or when it is a retirement cut:
//!      the recovered chain starts at or below the caller's verified compaction floor + 1
//!      (so it needs nothing from this slot) and every CRC-valid frame left in the slot holds
//!      only records at or below that floor. Any other corrupt header stays corrupt.
//! 2. Order candidates by `epoch` (strictly increasing; a duplicate is a chain break).
//! 3. Scan each candidate from offset 4096 with a **bounded** read window (1 MiB, grown to
//!    one frame — at most 4 MiB — only when a large-frame segment holds a longer frame; never
//!    a whole segment image), expecting `(epoch, base_seq, base_index)` and advancing `seq += 1`,
//!    `index += record_count` per frame. The segment ends at the **first** frame that fails
//!    any check — a bad frame is never skipped. A CRC-valid frame with an unknown record kind
//!    ([`crate::frame::FrameError::UnknownRecordKind`]) is refused like an unsupported header.
//!    * **Tail damage (step 3a)** (newest live segment only, still read-only): when its scan
//!      stops on anything but [`StopReason::SegmentFull`], recovery decides whether the stop is
//!      a torn final append or damage that may hide acknowledged records. Frames are appended
//!      in order and each is durable before the next starts, so only one write is ever in
//!      flight. In a **zero-initialised** segment (header minor
//!      [`crate::frame::MINOR_ZEROED`]: its data region was durably zero before activation)
//!      the stop is torn only if (a) it is a clean end whose whole first 512-byte sector is
//!      zero, or an identity-intact frame with a bad CRC, lengths its readable record
//!      prefixes agree with and an all-zero 512-byte sector (etcd's torn-entry rule), and
//!      every byte after that in-flight write is zero; or (b) **interrupted-append rule**
//!      (audit R4-A1 and its r5 follow-up): a power cut leaves each sector of the write
//!      whole, a byte prefix followed by zeros, or absent, in any combination, so the stop
//!      is torn when everything from it to the end of the slot is such a landing of the
//!      expected frame ([`crate::frame::plausible_interrupted_frame`]: no known byte
//!      contradicts the expected header or the record framing, nothing is written past the
//!      frame, and the payload did not land whole). A complete final
//!      frame with a flipped bit lands whole and refuses (single voter) by design. A
//!      **legacy** minor-0 segment (activated by rc16 or earlier, over a recycled slot whose
//!      leftovers were never cleared) keeps the weaker rule: damage only when a CRC-valid
//!      frame of the same epoch with `seq >= next_seq` ([`crate::frame::decode_successor`])
//!      follows the in-flight write (the stop frame's extent when its header is credible,
//!      else one frame cap) and no intact frame of an older epoch that starts after the stop
//!      encloses it (audit R4-A2: such bytes are old user data). The
//!      exact rule is on `WalEngine::scan_tail`; what it still cannot see is listed on
//!      [`InteriorDamage`]. Damage is recorded as [`RecoveryReport::interior_damage`]. Under
//!      [`ChainBreakPolicy::Refuse`] (single voter) open refuses with
//!      [`crate::WalErrorKind::Corrupt`] naming the slot and offset, before any byte is
//!      written, unless every hidden record is proven to lie at or below the compaction floor
//!      (only CRC-valid later frames prove an index; anything else counts as `u64::MAX`;
//!      [`crate::WalEngine::open_read_only`] uses floor 0).
//!      [`ChainBreakPolicy::TruncateToPrefix`] (HA voter) keeps the valid prefix exactly as
//!      for a chain break: its durable vote watermark (`rk-raft-store` `ha::durability`)
//!      already covers post-ack loss of durable frames and the leader re-replicates the
//!      suffix.
//! 4. Every later segment must start exactly at the previous segment's `(next_seq,
//!    next_index)`; otherwise it and everything after it is an [`SlotState::Orphan`] and
//!    [`RecoveryReport::chain_break`] is set.
//! 5. [`ChainBreakPolicy::Refuse`] (single voter, default): a chain break, a corrupt header or
//!    interior damage (step 3a) refuses start-up with [`crate::WalErrorKind::Corrupt`]
//!    **before any byte is written**.
//! 6. Compaction floor (still read-only): a log starting above `compacted_index + 1` is
//!    refused with [`crate::WalErrorKind::MissingPrefix`] under every policy; a floor above the
//!    durable index of an intact, non-empty chain with
//!    [`crate::WalErrorKind::IndexRegression`]. A broken (truncated) or record-less chain below
//!    the floor is reset to restart at `compacted_index + 1` (see [`crate::engine`]).
//! 7. Only then [`crate::BlockStore::prepare_for_writes`] runs. With
//!    [`ChainBreakPolicy::TruncateToPrefix`] (HA voter that re-fetches from the leader) every
//!    orphan / corrupt slot is scrubbed in **two durable phases across all slots** — first every
//!    data block, then every block 0 — so no stale frame can ever be re-validated by a later
//!    epoch and no crash point can turn an orphan into a valid chain segment that still holds
//!    records.
//! 8. **Seal on open:** the writer never appends into a recovered segment. The first commit
//!    activates a fresh slot with `max_epoch + 1`, fencing every torn-tail leftover without
//!    zeroing it.

use crate::frame::{Expect, FrameError, FrameHeader, SegmentHeader};

/// What a recovering HA / single voter does on a chain break or a corrupt segment header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainBreakPolicy {
    /// Refuse to start and leave every byte on disk untouched (single voter; operator decides).
    #[default]
    Refuse,
    /// Keep the valid prefix and durably scrub every orphan / corrupt slot (HA voter: the
    /// suffix is re-fetched from the leader).
    TruncateToPrefix,
}

/// Where a segment's valid frames end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Valid frames fill the segment to its last byte.
    SegmentFull,
    /// The frame at the end offset failed validation.
    Frame(FrameError),
}

/// One segment of the recovered / live chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentInfo {
    /// Ring slot.
    pub slot: u32,
    /// Activation epoch.
    pub epoch: u64,
    /// First frame sequence.
    pub base_seq: u64,
    /// First record index.
    pub base_index: u64,
    /// Offset of the first byte past the last valid frame.
    pub end_offset: u64,
    /// Sequence the next frame in this segment would carry.
    pub next_seq: u64,
    /// Index the next record would carry.
    pub next_index: u64,
}

const _: () = assert!(core::mem::size_of::<SegmentInfo>() <= 64);
const _: () = assert!(core::mem::size_of::<SlotState>() <= 64);
const _: () = assert!(core::mem::size_of::<RecoveryReport>() <= 96);
const _: () = assert!(core::mem::size_of::<InteriorDamage>() <= 24);

/// Damage at the tail of the newest live segment (module docs, step 3a): the frame at
/// `offset` failed validation and a torn final append cannot explain what recovery found.
///
/// **Remaining gaps.** Recovery has no durable record of how far the log was acknowledged
/// (a durable commit mark is post-cutover backlog), so it can only judge the bytes it finds.
/// In a zero-initialised (minor [`crate::frame::MINOR_ZEROED`]) segment:
/// * **Fully erased suffix (hidden, truncated):** if the last acknowledged frames are erased
///   to zeros entirely, the media looks exactly like a log that ended earlier.
/// * **Zeroed sector tails of the last frame (hidden, truncated):** if any 512-byte sector
///   of the *last* written frame reads as zero from some byte to its end (a sub-sector
///   tail, a whole sector, or the frame's own suffix) while the rest agrees with the
///   expected header and record framing, the media is identical to an interrupted write of
///   that frame (audit R4-A1 and its r5 follow-up), so it is truncated: this extends the
///   fully erased suffix above to a partly erased last frame. In particular a complete
///   final frame that fails its CRC is hidden when one of its sectors happens to end in a
///   zero byte; only a non-zero last byte in every sector of its header + payload proves
///   it landed whole.
/// * **Damaged last frame with a zero sector (hidden, truncated):** if the *last* written
///   frame is damaged so that a 512-byte sector of its header + payload reads as all zero
///   (sector erasure, or length fields grown together over zero padding where no readable
///   record prefix contradicts them), while its header keeps the expected epoch, `seq` and
///   first index, it looks like a torn append. The same holds when its whole first 512-byte
///   sector reads as zero, and then for any later frames within one frame cap of it (1 MiB
///   in a v2 segment, up to 4 MiB in a large-frame one), because the in-flight write's
///   extent is then unknown: a payload may legitimately carry byte-exact frames of another
///   WAL (audit RC16FA-01-R2-1). One group-commit frame may carry several separately
///   answered proposals. (A zero frame header over a first sector that still holds data,
///   audit R3-1, and length fields contradicted by a readable record prefix, audit R3-2,
///   are refused: no torn write leaves either.)
/// * **Complete last frame with a flipped bit (refused, by design):** a final frame whose
///   header and payload provably all landed (every sector of it ends in a non-zero byte)
///   but whose CRC fails is damage, not an interrupted write,
///   so a single voter refuses rather than drop a frame that may have been acknowledged (an
///   HA voter truncates and re-replicates).
/// * **Garbled in-flight sectors (refused, false alarm):** the torn rule assumes a cut write
///   leaves each sector either old (zero) or new. A device that persists a sector of the
///   in-flight write half-written or bit-flipped makes a genuine torn append look like
///   damage, so a single voter refuses to start and the operator must check the device (an
///   HA voter truncates). The DST power-cut model garbles in-flight writes and checks this
///   path (`dst_wal_crash`).
/// * **Unwritten-area bit rot (refused, false alarm):** any non-zero byte after the in-flight
///   write is treated as a later write.
///
/// A legacy (minor 0) newest segment, possible only on the first open over an rc16 ring and
/// gone after that open's first activation, keeps the weaker rule: only a CRC-valid later
/// frame of the same epoch proves damage, so a damaged run, a damaged `seq` or a garbled
/// successor header can still be hidden there. Its leftovers make "unwritten" unknowable,
/// so when the stop has no credible current-epoch header (missing, a previous life's, or
/// lengths its record prefixes contradict) the in-flight write is assumed to reach one
/// frame cap (audit RC16FA-01-R3-3: a torn rc16 write whose header sector never landed must
/// not be refused on the first upgrade), and any frame inside that window is not evidence:
/// damage there with successors within one frame cap is hidden on that first open. Beyond
/// the window, a CRC-valid current-epoch frame that an intact older-epoch frame starting
/// after the stop encloses is old user data of the slot's previous life, not evidence
/// (audit R4-A2); a payload that carries such an older frame over a real successor hides it
/// on that first open as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InteriorDamage {
    /// Byte offset of the first invalid frame (where the chain scan stopped).
    pub offset: u64,
    /// Highest record index proven by a CRC-valid frame after the damage, or `u64::MAX` when
    /// the evidence proves no index (a damaged frame with no unwritten sector, a garbled
    /// header, or an unattributable later write in a zero-initialised segment).
    pub last_hidden_index: u64,
    /// Ring slot of the damaged segment.
    pub slot: u32,
}

impl SegmentInfo {
    /// Empty segment right after activation with `h`.
    #[must_use]
    pub fn activated(h: &SegmentHeader) -> Self {
        Self {
            slot: h.slot,
            epoch: h.epoch,
            base_seq: h.base_seq,
            base_index: h.base_index,
            end_offset: crate::frame::BLOCK_U64,
            next_seq: h.base_seq,
            next_index: h.base_index,
        }
    }

    /// Expectation for the next frame.
    #[must_use]
    pub fn expect(&self) -> Expect {
        Expect {
            epoch: self.epoch,
            seq: self.next_seq,
            index: self.next_index,
        }
    }

    /// Highest record index held (`base_index - 1` when empty).
    #[must_use]
    pub fn last_index(&self) -> u64 {
        self.next_index.saturating_sub(1)
    }

    /// Accounts one validated frame.
    pub(crate) fn advance(&mut self, h: &FrameHeader) {
        self.end_offset = self.end_offset.saturating_add(u64::from(h.frame_len));
        self.next_seq = h.seq.saturating_add(1);
        self.next_index = h.first_index.saturating_add(u64::from(h.record_count));
    }
}

/// State of one ring slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    /// Block 0 is zero: free.
    Unused,
    /// Part of the chain.
    Live(SegmentInfo),
    /// Valid header that does not continue the chain (pre-scrub only).
    Orphan(SegmentHeader),
    /// Non-zero block 0 that is not a valid header (pre-scrub only).
    Corrupt,
}

/// What recovery found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Oldest retained record index (`== next_index` when the log is empty).
    pub first_index: u64,
    /// Next record index to assign (always `>= 1`).
    pub next_index: u64,
    /// Next frame sequence (always `>= 1`).
    pub next_seq: u64,
    /// Highest valid header epoch in the directory.
    pub max_epoch: u64,
    /// Records in the recovered chain.
    pub records: u64,
    /// Frames in the recovered chain.
    pub frames: u64,
    /// Live segments.
    pub segments: u32,
    /// Slots with a corrupt block 0.
    pub corrupt_headers: u32,
    /// Valid segments that did not continue the chain.
    pub orphan_segments: u32,
    /// How the newest segment ended (`None` for an empty log).
    pub tail_stop: Option<StopReason>,
    /// Valid frames found after the newest segment's stop (step 3a); `None` for a clean or
    /// genuinely torn tail.
    pub interior_damage: Option<InteriorDamage>,
}

impl RecoveryReport {
    /// `true` when durable data may have been lost (corrupt header or chain break).
    #[must_use]
    pub fn chain_break(&self) -> bool {
        self.corrupt_headers > 0 || self.orphan_segments > 0
    }

    /// Durable index at recovery (`next_index - 1`).
    #[must_use]
    pub fn durable_index(&self) -> u64 {
        self.next_index.saturating_sub(1)
    }
}

impl Default for RecoveryReport {
    fn default() -> Self {
        Self {
            first_index: 1,
            next_index: 1,
            next_seq: 1,
            max_epoch: 0,
            records: 0,
            frames: 0,
            segments: 0,
            corrupt_headers: 0,
            orphan_segments: 0,
            tail_stop: None,
            interior_damage: None,
        }
    }
}

/// Which segment bytes the engine's scratch buffer currently holds
/// (`buf[..len] == segment[slot][start .. start + len]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) slot: u32,
    pub(crate) start: u64,
    pub(crate) len: usize,
    pub(crate) valid: bool,
}

impl Window {
    pub(crate) fn covers(&self, slot: u32, off: u64, need: usize) -> bool {
        let end = off.saturating_add(need as u64);
        self.valid
            && self.slot == slot
            && off >= self.start
            && end <= self.start.saturating_add(self.len as u64)
    }

    /// `need` bytes at segment offset `off` (caller ensured [`Self::covers`]).
    pub(crate) fn view<'b>(&self, buf: &'b [u8], off: u64, need: usize) -> &'b [u8] {
        let rel = usize::try_from(off.saturating_sub(self.start)).unwrap_or(usize::MAX);
        rel.checked_add(need)
            .and_then(|end| buf.get(rel..end))
            .unwrap_or_default()
    }
}
