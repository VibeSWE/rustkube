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
//! 2. Order candidates by `epoch` (strictly increasing; a duplicate is a chain break).
//! 3. Scan each candidate from offset 4096 with a **bounded** read window (1 MiB, grown to
//!    one frame — at most 4 MiB — only when a large-frame segment holds a longer frame; never
//!    a whole segment image), expecting `(epoch, base_seq, base_index)` and advancing `seq += 1`,
//!    `index += record_count` per frame. The segment ends at the **first** frame that fails
//!    any check — a bad frame is never skipped. A CRC-valid frame with an unknown record kind
//!    ([`crate::frame::FrameError::UnknownRecordKind`]) is refused like an unsupported header.
//!    * **Interior damage (step 3a)** (newest live segment only, still read-only): when its scan
//!      stops on anything but [`StopReason::SegmentFull`], every later 4 KiB block of that segment
//!      is probed for evidence of a later frame of the **same epoch**: a CRC-valid frame with `seq`
//!      at least `next_seq` ([`crate::frame::decode_successor`]), or a structurally valid header
//!      ([`crate::frame::peek_frame_header`]) whose CRC or payload is damaged but whose `seq` above
//!      `next_seq`, first index and offset can only follow the stop. Frames are appended in order,
//!      each is durable before the next starts, every frame spans at least one block and one
//!      record, and an epoch names one activation of one slot, so such a frame proves the stopping
//!      frame was once durable: the stop is media damage hiding acknowledged records, not a torn
//!      tail (etcd likewise treats a CRC mismatch before the last record as corruption). A **run**
//!      of damaged frames is therefore caught as long as any later header survives. It is recorded
//!      as [`RecoveryReport::interior_damage`]. Under [`ChainBreakPolicy::Refuse`] (single voter)
//!      open refuses with [`crate::WalErrorKind::Corrupt`] naming the slot and offset, before any
//!      byte is written, whenever a hidden record lies above the compaction floor (always, for
//!      [`crate::WalEngine::open_read_only`]). Hidden records all at or below the floor are covered
//!      by the checkpoint, which is what a cut in the middle of a reset scrub leaves behind, so
//!      that case keeps converging. [`ChainBreakPolicy::TruncateToPrefix`] (HA voter) keeps the
//!      valid prefix exactly as for a chain break: its durable vote watermark (`rk-raft-store`
//!      `ha::durability`) already covers post-ack loss of durable frames and the leader
//!      re-replicates the suffix. **Known limit:** when nothing recognisable survives after the
//!      stop (a damaged last frame, or a suffix erased entirely), the stop stays indistinguishable
//!      from a torn append and is truncated; one group-commit frame may carry several separately
//!      answered proposals. Closing that needs a durable commit boundary (an on-disk format
//!      change).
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

/// Interior damage in the newest live segment (module docs, step 3a): the frame at `offset`
/// failed validation, yet CRC-valid frames of the same epoch follow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InteriorDamage {
    /// Byte offset of the first invalid frame (where the chain scan stopped).
    pub offset: u64,
    /// Highest record index carried by a frame after the damage.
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
