//! [`WalEngine`]: the single-threaded WAL core — recovery, seal-on-open, compaction-gated
//! segment recycling, bounded multi-frame commits and streaming range replay — generic over a
//! [`BlockStore`] (static dispatch). [`crate::Wal`] adds the timer-free group commit on top.
//!
//! **Commit (one batch):**
//! 1. Plan without writing: split the batch at record boundaries into frames of at most
//!    `min(1 MiB, segment_len - 4 KiB)` (one record above that travels alone in a frame of up
//!    to `min(4 MiB, segment_len - 4 KiB)`) and count the segment activations the batch
//!    needs. A frame over 1 MiB needs a [`crate::FORMAT_VERSION_LARGE`] segment: when the
//!    active segment is a v2 one, it is sealed and a v3 segment activated first (the
//!    rollback-safety rule of [`crate::frame`]); the next activation not caused by such a
//!    frame writes a v2 header again.
//! 2. Gate: each activation takes an *unused* slot, else the **oldest** chain segment, and only
//!    when every record in it is `<= compacted_index`. If the ring cannot supply enough slots
//!    the batch fails with [`WalErrorKind::RingFull`] **before any byte is written** and the
//!    engine is unchanged (non-sticky backpressure).
//! 3. Write: activation = one durable 4 KiB header write (new epoch, minor
//!    [`crate::frame::MINOR_ZEROED`]) over a slot whose data region is already durably zero
//!    (prepared ahead by [`WalEngine::prepare_step`] or at open, else synchronously first);
//!    then one durable write per frame. A store error poisons the engine (sticky); frames already completed stay
//!    durable and are reflected in [`WalEngine::durable_index`]. A non-store failure after the
//!    first durable write also poisons it and surfaces as [`WalErrorKind::PartialWrite`] (never
//!    `RingFull`), so a group-commit layer can never release indexes that are on media.
//!
//! **Error contract of [`WalEngine::commit`]:** `Err` with [`WalEngine::is_poisoned`] still
//! `false` means **no frame and no header was written** (pre-write `RecordTooLarge` /
//! `InvalidConfig` / `RingFull` / `IndexExhausted`, or a read error while verifying the next
//! slot is clear); the batch may be retried or its indexes reused.
//!
//! **Compaction floor at open** ([`EngineOptions::compacted_index`], the index covered by the
//! caller's durable checkpoint):
//! * `first_index > compacted_index + 1` → [`WalErrorKind::MissingPrefix`] under every
//!   policy: uncompacted history is never silently dropped (e.g. a damaged oldest header).
//! * `compacted_index > durable_index` and the recovered chain is broken (only reachable under
//!   [`ChainBreakPolicy::TruncateToPrefix`]) or holds no record: the truncated tail was already
//!   checkpointed, so the ring is **reset** — every slot is scrubbed (two-phase, below) and the
//!   log restarts empty at `next_index = compacted_index + 1` (never reusing a checkpointed
//!   index). An empty directory opened with a restored snapshot takes the same path.
//! * `compacted_index > durable_index` with an intact chain that holds records →
//!   [`WalErrorKind::IndexRegression`] (refused before any byte is written).
//!
//! **Two-phase scrub** (open time, after [`BlockStore::prepare_for_writes`]): phase 1 durably
//! zeroes the data blocks (`block 1..`) of every orphan / corrupt slot (1a) **before** those of
//! the compacted live chain (1b, reset only) while all headers stay intact, so a power cut
//! leaves the chain break detectable; phase 2 durably zeroes block 0 of every orphan / corrupt
//! slot (2a), then (2b, reset only) of the compacted live chain, oldest first. Every data
//! region is zeroed **head-first**: block 1 (where the segment's first frame starts) alone,
//! then the rest in ascending chunks, so the first durable write — even a torn one — empties
//! the segment for every later scan. At any crash point a surviving orphan header therefore
//! covers zero records — even when a shortened live chain makes it look contiguous — so no
//! orphan record can ever be resurrected by a later open, whatever the epoch ties among
//! orphans; and a cut mid-reset never leaves an intact chain with records under the floor (no
//! stuck `IndexRegression`; proof on `scrub_slots`).
//!
//! All loops run over locals or `self` method calls (no `self` field aliasing), and the
//! steady-state commit path allocates nothing (`tests/alloc.rs`).

use core::ops::ControlFlow;
use std::collections::VecDeque;

use crate::error::{Result, WalError, WalErrorKind, err, interior_damage, unsupported_format};
use crate::frame::{
    BLOCK, BLOCK_U64, BatchBuf, FORMAT_VERSION_LARGE, FRAME_HEADER_LEN, FrameError, FrameHeader,
    HeaderState, InflightExtent, LEGACY_MAX_FRAME_BYTES, MINOR_ZEROED, RecordRef, Records,
    SegmentHeader, classify_segment_header, crc_valid_frame, decode_frame, decode_successor,
    encode_frame, encode_segment_header_versioned, frame_len_for, frame_payload_cap,
    inflight_extent, max_frame_len, max_single_record_len, needs_large_segment, peek_frame_header,
    peek_frame_len, segment_header_minor, split_frame_payload, torn_frame_consistent,
};
use crate::io::{AlignedBuf, BlockStore, Geometry};
use crate::recovery::{
    ChainBreakPolicy, InteriorDamage, RecoveryReport, SegmentInfo, SlotState, StopReason, Window,
};

/// Options for [`WalEngine::open`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineOptions {
    /// Chain-break handling (default: refuse to start).
    pub chain_break: ChainBreakPolicy,
    /// Records `<= compacted_index` are covered by a durable checkpoint, so segments holding
    /// only such records may be recycled. Raise later with
    /// [`WalEngine::advance_compacted_index`].
    pub compacted_index: u64,
}

/// Result of one committed batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitInfo {
    /// Index of the batch's first record.
    pub first_index: u64,
    /// Index of the batch's last record (`first_index - 1` for an empty batch).
    pub last_index: u64,
    /// Durable frame writes.
    pub frames: u32,
    /// Segment activations (each one extra durable 4 KiB header write).
    pub activations: u32,
}

/// Engine counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Committed batches.
    pub batches: u64,
    /// Durable frame writes.
    pub frames: u64,
    /// Committed records.
    pub records: u64,
    /// Segment activations.
    pub activations: u64,
    /// Compacted chain segments retired for reuse (header zeroed, then cleared and taken by
    /// a later activation; see [`WalEngine::prepare_step`]).
    pub recycled: u64,
    /// Batches refused with [`WalErrorKind::RingFull`].
    pub ring_full: u64,
}

/// Replay counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayStats {
    /// Frames read and re-validated.
    pub frames: u64,
    /// Records delivered to the callback.
    pub records: u64,
    /// Index of the last delivered record (`0` when none).
    pub last_index: u64,
}

const _: () = assert!(core::mem::size_of::<EngineOptions>() <= 16);
const _: () = assert!(core::mem::size_of::<CommitInfo>() <= 24);
const _: () = assert!(core::mem::size_of::<EngineStats>() <= 64);
const _: () = assert!(core::mem::size_of::<ReplayStats>() <= 24);
const _: () = assert!(core::mem::size_of::<ReplayCursor>() <= 256);
const _: () = assert!(core::mem::size_of::<WalEngine<crate::io::MemStore>>() <= 512);

const _: () = assert!(core::mem::size_of::<Prep>() <= 24);

/// Fast word-wise all-zero check (zero inner bounds checks, auto-vectorizes to AVX2).
#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let chunks = bytes.chunks_exact(8);
    let rem = chunks.remainder();
    for c in chunks {
        if let Ok(arr) = <[u8; 8]>::try_from(c) {
            if u64::from_ne_bytes(arr) != 0 {
                return false;
            }
        }
    }
    rem.iter().all(|&b| b == 0)
}

/// Preparation of the slot the next activation takes ([`WalEngine::prepare_step`]): its old
/// header is already durably zero (the slot is [`SlotState::Unused`]) and its data region is
/// cleared up to `next`; the slot is **ready** once `next >= segment_len`.
#[derive(Clone, Copy, Debug, Default)]
struct Prep {
    slot: Option<u32>,
    next: u64,
    /// The slot's contents are unknown (unused at open, or left by a cut mid-preparation):
    /// read each chunk and write zeros only where it is not already zero.
    verify: bool,
    /// At least one chunk in this slot has been staged with `write_staged` and awaits the
    /// final `sync_slot` barrier when `next >= segment_len`.
    dirty: bool,
}

/// Largest preparation write ([`WalEngine::prepare_step`]): bounds how long one background
/// step can hold the writer (one durable 1 MiB write) and the buffer it keeps (allocated on
/// the first preparation, then reused; never on the steady-state commit path).
const PREP_CHUNK: usize = 1 << 20;

/// One validated frame located in the read window.
#[derive(Clone, Copy, Debug)]
struct FrameSpan {
    header: FrameHeader,
    offset: u64,
}

enum Step {
    Frame(FrameHeader),
    Stop(StopReason),
}

/// Streaming replay position (one segment, one frame at a time; bounded memory).
#[derive(Clone, Copy, Debug)]
struct ReplayCursor {
    chain_pos: usize,
    seg: SegmentInfo,
    at: SegmentInfo,
    win: Window,
    from: u64,
    to: u64,
}

/// The single-threaded WAL core (see the module docs).
#[derive(Debug)]
pub struct WalEngine<S: BlockStore> {
    store: S,
    geo: Geometry,
    slots: Vec<SlotState>,
    chain: VecDeque<u32>,
    /// `true` once a slot was activated by this writer (the newest chain segment accepts
    /// appends); `false` right after open (seal-on-open).
    active: bool,
    /// The active segment carries a [`crate::FORMAT_VERSION_LARGE`] header (accepts frames
    /// over [`LEGACY_MAX_FRAME_BYTES`]). Meaningful only while `active`.
    active_large: bool,
    poisoned: bool,
    max_epoch: u64,
    next_seq: u64,
    next_index: u64,
    compacted_index: u64,
    frame_cap: usize,
    max_record: u64,
    buf: AlignedBuf,
    report: RecoveryReport,
    stats: EngineStats,
    prep: Prep,
    /// All zero between preparation steps: a verified chunk read back as zeros, and a dirty
    /// one is zero-filled before it is written.
    prep_buf: AlignedBuf,
}

impl<S: BlockStore> WalEngine<S> {
    /// Recovers the ring (read-only), refuses on a chain break unless
    /// [`ChainBreakPolicy::TruncateToPrefix`], then calls
    /// [`BlockStore::prepare_for_writes`]. The recovered tail is **sealed**: the first commit
    /// activates a fresh slot with a new epoch; that slot is prepared (cleared or verified
    /// zero, [`Self::prepare_step`]) before `open` returns, an open-time cost of at most one
    /// segment of I/O, so the first commit pays only the 4 KiB header write.
    pub fn open(store: S, opts: EngineOptions) -> Result<Self> {
        let mut eng = Self::recovered(store, opts.chain_break, Some(opts.compacted_index))?;
        eng.check_interior_damage(opts.chain_break, opts.compacted_index)?;
        let reset_to = eng.check_compaction_floor(opts.compacted_index)?;
        eng.compacted_index = opts.compacted_index;
        eng.store.prepare_for_writes()?;
        eng.clear_transition_headers()?;
        eng.scrub_slots(reset_to.is_some())?;
        if let Some(next) = reset_to {
            eng.chain.clear();
            eng.next_index = next;
        }
        eng.prepare_all()?;
        eng.buf.shrink_idle();
        Ok(eng)
    }

    /// Like [`Self::open`], but streams every surviving record in the recovered chain (and
    /// every independently readable record in orphan segments) to `validate` **before**
    /// [`BlockStore::prepare_for_writes`] or any slot scrub — during the single recovery
    /// scan pass so segments are never read or CRC-checked twice. If `validate` returns
    /// [`ControlFlow::Break`], open stops immediately with zero bytes written and returns
    /// `Ok(None)`.
    pub fn open_checked(
        store: S,
        opts: EngineOptions,
        mut validate: impl FnMut(RecordRef<'_>) -> ControlFlow<()>,
    ) -> Result<Option<Self>> {
        let mut cb = |rec: RecordRef<'_>, _live: bool| validate(rec);
        Self::open_with_scan(store, opts, &mut cb)
    }

    /// Single-pass open + format validation + live-record replay: streams every record of
    /// every live segment (`live == true`, in ascending log order `first_index..=durable_index`)
    /// and every independently readable record of every orphan segment (`live == false`) to
    /// `on_record` **during** the single recovery scan pass, before
    /// [`BlockStore::prepare_for_writes`] or any slot scrub.
    ///
    /// If `on_record` returns [`ControlFlow::Break`], recovery finishes its read-only header,
    /// chain-break, interior-damage, and compaction-floor checks (preserving exact error
    /// precedence) and then returns `Ok(None)` with zero bytes written.
    pub fn open_checked_and_replay(
        store: S,
        opts: EngineOptions,
        mut on_record: impl FnMut(RecordRef<'_>, bool) -> ControlFlow<()>,
    ) -> Result<Option<Self>> {
        Self::open_with_scan(store, opts, &mut on_record)
    }

    fn open_with_scan(
        store: S,
        opts: EngineOptions,
        on_record: &mut dyn FnMut(RecordRef<'_>, bool) -> ControlFlow<()>,
    ) -> Result<Option<Self>> {
        let mut aborted = false;
        let mut sink = |rec: RecordRef<'_>, live: bool| {
            if !aborted && on_record(rec, live).is_break() {
                aborted = true;
            }
        };
        let mut eng = Self::recovered_with(
            store,
            opts.chain_break,
            Some(opts.compacted_index),
            &mut sink,
        )?;
        eng.check_interior_damage(opts.chain_break, opts.compacted_index)?;
        let reset_to = eng.check_compaction_floor(opts.compacted_index)?;
        if aborted {
            return Ok(None);
        }
        eng.compacted_index = opts.compacted_index;
        eng.store.prepare_for_writes()?;
        eng.clear_transition_headers()?;
        eng.scrub_slots(reset_to.is_some())?;
        if let Some(next) = reset_to {
            eng.chain.clear();
            eng.next_index = next;
        }
        eng.prepare_all()?;
        eng.buf.shrink_idle();
        Ok(Some(eng))
    }

    /// Read-only inspection (offline tooling): recovers the ring exactly like
    /// [`Self::open`] but performs **no** compaction-floor check, never calls
    /// [`BlockStore::prepare_for_writes`], and never scrubs or writes a byte. Its
    /// [`Self::compacted_index`] is `first_index - 1`, so [`Self::replay`] serves every
    /// surviving record even when the ring already recycled its prefix (where
    /// [`Self::open`] with a lower floor fails with [`WalErrorKind::MissingPrefix`]).
    /// The engine is poisoned: every [`Self::commit`] fails. Under
    /// [`ChainBreakPolicy::Refuse`], interior damage ([`crate::recovery`], step 3a) is refused
    /// like in [`Self::open`] with no floor: a read-only consumer (cold snapshot save, repair
    /// preflight, export) must never publish a log that silently lost acknowledged records.
    pub fn open_read_only(store: S, chain_break: ChainBreakPolicy) -> Result<Self> {
        let mut eng = Self::recovered(store, chain_break, None)?;
        eng.check_interior_damage(chain_break, 0)?;
        eng.compacted_index = eng.first_index().saturating_sub(1);
        eng.poisoned = true;
        eng.buf.shrink_idle();
        Ok(eng)
    }

    /// Builds the engine and runs the read-only recovery (no writes), refusing a chain
    /// break under [`ChainBreakPolicy::Refuse`]. `floor` is the caller's verified compaction
    /// floor (`None` when unknown: a read-only open), used only to recognise an interrupted
    /// slot transition.
    fn recovered(store: S, chain_break: ChainBreakPolicy, floor: Option<u64>) -> Result<Self> {
        let mut noop = |_: RecordRef<'_>, _: bool| {};
        Self::recovered_with(store, chain_break, floor, &mut noop)
    }

    fn recovered_with(
        store: S,
        chain_break: ChainBreakPolicy,
        floor: Option<u64>,
        on_record: &mut dyn FnMut(RecordRef<'_>, bool),
    ) -> Result<Self> {
        let geo = store.geometry().validate()?;
        let slots = usize::try_from(geo.slots)
            .map_err(|_e| err(WalErrorKind::InvalidConfig, "slots over usize"))?;
        // The initial read window stays at the packing cap; `read_frame` grows it only for a
        // longer (large-segment) frame, so recovery memory is unchanged without such frames.
        let window = usize::try_from(geo.segment_len.min(LEGACY_MAX_FRAME_BYTES as u64))
            .map_err(|_e| err(WalErrorKind::InvalidConfig, "segment_len over usize"))?;
        // `window >= BLOCK` (geometry floor), so one buffer allocation replaces the old
        // `zeroed(BLOCK)` followed by `ensure(window)` (a second allocation + re-zero).
        let buf = AlignedBuf::zeroed(window);
        let mut eng = Self {
            store,
            geo,
            slots: vec![SlotState::Unused; slots],
            chain: VecDeque::with_capacity(slots),
            active: false,
            active_large: false,
            poisoned: false,
            max_epoch: 0,
            next_seq: 1,
            next_index: 1,
            compacted_index: 0,
            frame_cap: frame_payload_cap(geo.segment_len),
            max_record: max_single_record_len(geo.segment_len),
            buf,
            report: RecoveryReport::default(),
            stats: EngineStats::default(),
            prep: Prep::default(),
            prep_buf: AlignedBuf::zeroed(BLOCK),
        };
        eng.recover(floor, on_record)?;
        if eng.report.chain_break() && chain_break == ChainBreakPolicy::Refuse {
            return Err(err(
                WalErrorKind::Corrupt,
                "WAL chain break or corrupt segment header; refusing to start (nothing modified)",
            ));
        }
        Ok(eng)
    }

    /// Under [`ChainBreakPolicy::Refuse`], refuses (read-only, nothing modified) when interior
    /// damage in the newest segment hides a record above `compacted` ([`crate::recovery`],
    /// step 3a). [`ChainBreakPolicy::TruncateToPrefix`] keeps the valid prefix, as for a chain
    /// break, and leaves the finding in [`RecoveryReport::interior_damage`].
    fn check_interior_damage(&self, policy: ChainBreakPolicy, compacted: u64) -> Result<()> {
        match self.report.interior_damage {
            Some(d) if policy == ChainBreakPolicy::Refuse && d.last_hidden_index > compacted => {
                Err(interior_damage(d.slot, d.offset))
            }
            _ => Ok(()),
        }
    }

    /// Read-only compaction-floor checks (module docs). `Some(next_index)` when the ring must
    /// be reset to restart at `compacted + 1`.
    fn check_compaction_floor(&self, compacted: u64) -> Result<Option<u64>> {
        if compacted > self.durable_index() {
            if !self.report.chain_break() && self.report.records > 0 {
                return Err(err(
                    WalErrorKind::IndexRegression,
                    "compacted_index is above the durable index of an intact WAL (nothing modified)",
                ));
            }
            let next = compacted
                .checked_add(1)
                .filter(|n| n.checked_add(1).is_some())
                .ok_or_else(|| err(WalErrorKind::IndexExhausted, "compacted_index exhausted"))?;
            return Ok(Some(next));
        }
        if self.first_index() > compacted.saturating_add(1) {
            return Err(err(
                WalErrorKind::MissingPrefix,
                "recovered log starts above compacted_index + 1: uncompacted history is missing (nothing modified)",
            ));
        }
        Ok(None)
    }

    /// Read-only recovery (steps 1–4 of [`crate::recovery`]).
    fn recover(
        &mut self,
        floor: Option<u64>,
        on_record: &mut dyn FnMut(RecordRef<'_>, bool),
    ) -> Result<()> {
        // (epoch, slot, header, (minor, large-frame segment)).
        let mut candidates: Vec<(u64, u32, SegmentHeader, (u8, bool))> =
            Vec::with_capacity(self.slots.len());
        let mut corrupt = 0u32;
        for slot in 0..self.geo.slots {
            match self.read_header(slot)? {
                HeaderState::Unused => {}
                HeaderState::Valid(h)
                    if h.slot == slot && h.segment_len == self.geo.segment_len =>
                {
                    let block = self.buf.as_slice();
                    let large = block.get(4) == Some(&FORMAT_VERSION_LARGE);
                    candidates.push((h.epoch, slot, h, (segment_header_minor(block), large)));
                }
                HeaderState::Unsupported(v) => return Err(unsupported_format(Some(v))),
                HeaderState::Valid(_) | HeaderState::Corrupt => {
                    corrupt = corrupt.saturating_add(1);
                    self.set_slot(slot, SlotState::Corrupt);
                }
            }
        }
        candidates.sort_unstable_by_key(|&(epoch, slot, _, _)| (epoch, slot));
        let mut rep = RecoveryReport {
            corrupt_headers: corrupt,
            max_epoch: candidates.last().map_or(0, |c| c.0),
            ..RecoveryReport::default()
        };
        let mut prev: Option<SegmentInfo> = None;
        let mut newest: Option<(SegmentHeader, (u8, bool))> = None;
        let mut newest_win = Window::default();
        for &(_, slot, h, kind) in &candidates {
            let continues = prev.is_none_or(|p| {
                h.epoch > p.epoch && h.base_seq == p.next_seq && h.base_index == p.next_index
            });
            if !continues || rep.orphan_segments > 0 {
                let (_, stop, _, _) = self.scan_segment(&h, false, on_record)?;
                newest_win = Window::default();
                if let StopReason::Frame(FrameError::UnknownRecordKind(_)) = stop {
                    return Err(unsupported_format(None));
                }
                rep.orphan_segments = rep.orphan_segments.saturating_add(1);
                self.set_slot(slot, SlotState::Orphan(h));
                continue;
            }
            let (info, stop, frames, win) = self.scan_segment(&h, true, on_record)?;
            if let StopReason::Frame(FrameError::UnknownRecordKind(_)) = stop {
                return Err(unsupported_format(None));
            }
            if prev.is_none() {
                rep.first_index = info.base_index;
            }
            rep.frames = rep.frames.saturating_add(frames);
            rep.records = rep
                .records
                .saturating_add(info.next_index.saturating_sub(info.base_index));
            rep.segments = rep.segments.saturating_add(1);
            rep.tail_stop = Some(stop);
            self.set_slot(slot, SlotState::Live(info));
            self.chain.push_back(slot);
            prev = Some(info);
            newest = Some((h, kind));
            newest_win = win;
        }
        // The recovered chain's index range (its first index, its next index).
        let span = prev.map(|p| (rep.first_index, p.next_index));
        for slot in 0..self.geo.slots {
            if matches!(self.slot_state(slot), SlotState::Corrupt) {
                newest_win = Window::default();
                if self.interrupted_transition(slot, span, rep.max_epoch, floor)? {
                    self.set_slot(slot, SlotState::Unused);
                    rep.corrupt_headers = rep.corrupt_headers.saturating_sub(1);
                }
            }
        }
        rep.interior_damage = match (prev, newest, rep.tail_stop) {
            (Some(p), Some((h, kind)), Some(StopReason::Frame(e))) => {
                self.scan_tail(&h, kind, &p, e, newest_win)?
            }
            _ => None,
        };
        if let Some(p) = prev {
            rep.next_seq = p.next_seq;
            rep.next_index = p.next_index;
        } else {
            rep.first_index = 1;
        }
        if rep.next_index == 0 || rep.next_seq == 0 {
            return Err(err(WalErrorKind::Corrupt, "recovered index 0"));
        }
        self.max_epoch = rep.max_epoch;
        self.next_seq = rep.next_seq;
        self.next_index = rep.next_index;
        self.report = rep;
        Ok(())
    }

    /// Step 1a of [`crate::recovery`] (audits RC16FA-01-R4-A3, R5-A3): `true` when the
    /// corrupt block 0 of `slot` is a slot transition cut by a power loss rather than damage
    /// the log needs, so the slot is unused:
    /// * **unactivated**: every byte after block 0 is zero (an activation cut while writing
    ///   the header over a prepared slot, or a scrub cut while zeroing it); no record can have
    ///   been acknowledged without a frame;
    /// * **retired**: a retirement cut while zeroing the header of the oldest segment
    ///   ([`Self::retire_front`]). It is recognised by the chain alone, never by the slot's
    ///   contents: the recovered chain (`span`: its first and next index) is non-empty and
    ///   starts at `S <= floor + 1`, for a **known** floor (the writable open's verified
    ///   compaction index, `0` included; audit R6-A2: the writer retires a logically empty
    ///   oldest segment even at floor 0), so the floor and the chain hold every record from
    ///   `floor + 1` on without this slot. Only a
    ///   compacted chain segment is ever retired, and its header is zeroed before any byte of
    ///   its data region changes, so its body is old frames (and any frame images their
    ///   payloads carry) of records that are all `<= floor`.
    ///
    /// Guard: the same corrupt block 0 over the **newest** segment of a full ring (header rot
    /// after its frames were acknowledged) also sits beside a chain that starts low enough,
    /// so the slot is not retired when its block 1 holds a CRC-valid frame that continues the
    /// chain (an epoch above every recovered segment's, `max_epoch`, or a first index at or
    /// above the chain's next index): an old segment's first frame is older on both counts,
    /// and nothing but a segment's first frame is ever written at block 1. A corrupt header
    /// beside no chain, a chain starting above `floor + 1`, a read-only open (`None`) or a
    /// continuing first frame stays corrupt and is refused. Media-only residual (documented on
    /// [`InteriorDamage`]): header rot on the newest segment plus damage to its first frame is
    /// retired. Open-time only, and only for a corrupt slot: one read of its data region until
    /// its first written block.
    fn interrupted_transition(
        &mut self,
        slot: u32,
        span: Option<(u64, u64)>,
        max_epoch: u64,
        floor: Option<u64>,
    ) -> Result<bool> {
        let seg_len = self.geo.segment_len;
        let mut win = Window::default();
        let mut off = BLOCK_U64;
        while seg_len.saturating_sub(off) >= BLOCK_U64 {
            self.fill(&mut win, slot, off, BLOCK)?;
            if !is_all_zero(win.view(self.buf.as_slice(), off, BLOCK)) {
                break;
            }
            off = off.saturating_add(BLOCK_U64);
        }
        if seg_len.saturating_sub(off) < BLOCK_U64 {
            return Ok(true);
        }
        let (Some((first, next)), Some(floor)) = (span, floor) else {
            return Ok(false);
        };
        if first > floor.saturating_add(1) {
            return Ok(false);
        }
        self.fill(&mut win, slot, BLOCK_U64, BLOCK)?;
        let avail = seg_len.saturating_sub(BLOCK_U64).min(self.frame_cap(true));
        let Some(fh) = peek_frame_header(win.view(self.buf.as_slice(), BLOCK_U64, BLOCK))
            .filter(|fh| u64::from(fh.frame_len) <= avail)
        else {
            return Ok(true);
        };
        let flen = usize::try_from(fh.frame_len).unwrap_or(usize::MAX);
        if flen > self.buf.len() {
            self.buf.ensure(flen)?;
        }
        let mut whole = Window::default();
        self.fill(&mut whole, slot, BLOCK_U64, flen)?;
        let continues = crc_valid_frame(whole.view(self.buf.as_slice(), BLOCK_U64, flen))
            .is_some_and(|fh| fh.epoch > max_epoch || fh.first_index >= next);
        Ok(!continues)
    }

    fn read_header(&mut self, slot: u32) -> Result<HeaderState> {
        let block = self
            .buf
            .as_mut_slice()
            .get_mut(..BLOCK)
            .ok_or_else(|| err(WalErrorKind::InvalidConfig, "scratch buffer too small"))?;
        self.store.read_at(slot, 0, block)?;
        Ok(classify_segment_header(
            self.buf.as_slice().get(..BLOCK).unwrap_or_default(),
        ))
    }

    fn set_slot(&mut self, slot: u32, state: SlotState) {
        if let Some(s) = usize::try_from(slot)
            .ok()
            .and_then(|s| self.slots.get_mut(s))
        {
            *s = state;
        }
    }

    fn slot_state(&self, slot: u32) -> SlotState {
        usize::try_from(slot)
            .ok()
            .and_then(|s| self.slots.get(s))
            .copied()
            .unwrap_or(SlotState::Corrupt)
    }

    /// Scans one segment from block 1 to its first invalid frame, delivering every
    /// validated record to `on_record` directly from the in-memory read window.
    fn scan_segment(
        &mut self,
        h: &SegmentHeader,
        live: bool,
        on_record: &mut dyn FnMut(RecordRef<'_>, bool),
    ) -> Result<(SegmentInfo, StopReason, u64, Window)> {
        let mut info = SegmentInfo::activated(h);
        let mut win = Window::default();
        let mut frames = 0u64;
        loop {
            let off = info.end_offset;
            match self.read_frame(&mut win, info.slot, off, &info)? {
                Step::Frame(fh) => {
                    info.advance(&fh);
                    frames = frames.saturating_add(1);
                    let plen = usize::try_from(fh.payload_len).unwrap_or(0);
                    let frame = win.view(
                        self.buf.as_slice(),
                        off,
                        FRAME_HEADER_LEN.saturating_add(plen),
                    );
                    let payload = frame.get(FRAME_HEADER_LEN..).unwrap_or_default();
                    for rec in Records::new(payload, fh.first_index) {
                        on_record(rec, live);
                    }
                }
                Step::Stop(stop) => return Ok((info, stop, frames, win)),
            }
        }
    }

    /// Step 3a of [`crate::recovery`]: decides whether the newest segment's stop at
    /// `at.end_offset` (frame error `stop`) is the one possibly outstanding append (`None`:
    /// the valid prefix is the log) or damage that hides acknowledged records (`Some`).
    /// Read-only and open-time only, nothing on the commit path: it reads the rest of the
    /// segment in window-sized chunks, and frame CRC checks, the provenance check of a legacy
    /// successor candidate ([`Self::enclosed_by_older`]) and resuming the probe after either
    /// may reread overlapping windows (audit RC16FA-01-R5-B1).
    ///
    /// Only one write is ever in flight (frames are written one durable write at a time), and
    /// it is at most one frame cap long ([`Self::frame_cap`]: 1 MiB in a v2 segment,
    /// `max_frame_len` in a large-frame one), so the first undecodable frame is the only
    /// possible outstanding append (audit RC16FA-01-R5 ruling). Its shape decides nothing but
    /// its extent; it is truncated unless later writes prove it was not the last:
    ///
    /// * **Zero-initialised segment** (`minor >= MINOR_ZEROED`): every non-zero byte after the
    ///   last frame was written in this epoch. The extent is the stop frame's `frame_len`
    ///   when its known bytes give it, one frame cap when its length never landed, and the
    ///   stop is damage outright when a written byte contradicts the expected frame
    ///   ([`inflight_extent`]: no power cut leaves that). After the extent every byte must be
    ///   zero: a CRC-valid later frame proves the hidden index, any other written byte is a
    ///   later write that cannot be attributed (`u64::MAX`).
    /// * **Legacy segment** (minor 0, activated by rc16 or earlier over a recycled slot that
    ///   was not cleared): damage only when a CRC-valid frame of the same epoch with
    ///   `seq >= next_seq` ([`decode_successor`]) follows the in-flight extent: the stop
    ///   frame's own extent when its header is credible (structurally intact with exactly the
    ///   expected epoch, `seq` and first index, a bad CRC, a `frame_len` within the cap and
    ///   record prefixes in written sectors that agree with its lengths,
    ///   [`torn_frame_consistent`]), else one frame cap (missing, a previous life's, or
    ///   inconsistent: audit RC16FA-01-R3-3), since bytes inside the last attempted write are
    ///   never taken as a successor; nor is a frame an intact older-epoch frame encloses
    ///   ([`Self::enclosed_by_older`], audit R4-A2).
    fn scan_tail(
        &mut self,
        h: &SegmentHeader,
        (minor, large): (u8, bool),
        at: &SegmentInfo,
        stop: FrameError,
        mut win: Window,
    ) -> Result<Option<InteriorDamage>> {
        let off = at.end_offset;
        let cap = self.frame_cap(large);
        let avail = self.geo.segment_len.saturating_sub(off);
        let damage = |last_hidden_index| {
            Some(InteriorDamage {
                offset: off,
                last_hidden_index,
                slot: at.slot,
            })
        };
        if minor < MINOR_ZEROED {
            self.fill(&mut win, at.slot, off, BLOCK)?;
            let first = win.view(self.buf.as_slice(), off, BLOCK);
            let announced = peek_frame_header(first).filter(|fh| {
                stop == FrameError::BadCrc
                    && fh.epoch == h.epoch
                    && fh.seq == at.next_seq
                    && fh.first_index == at.next_index
                    && u64::from(fh.frame_len) <= cap.min(avail)
            });
            let credible = match announced {
                Some(fh) => {
                    let ok = self.torn_extent(at.slot, off, &fh)?;
                    win = Window::default();
                    ok.then_some(fh)
                }
                None => None,
            };
            let from = credible.map_or(off.saturating_add(cap), |fh| {
                off.saturating_add(u64::from(fh.frame_len))
            });
            return Ok(self
                .evidence_after(h, at, from, false, win)?
                .and_then(damage));
        }
        let from = match self.inflight(&mut win, at, cap.min(avail))? {
            InflightExtent::Unknown => off.saturating_add(cap),
            InflightExtent::Frame(flen) => off.saturating_add(u64::from(flen)),
            InflightExtent::Contradicts => return Ok(damage(u64::MAX)),
        };
        Ok(self
            .evidence_after(h, at, from, true, win)?
            .and_then(damage))
    }

    /// [`inflight_extent`] of the stop of a zero-initialised newest segment: judged on its
    /// first block, then on the whole frame once its length is known (at most `max_len`).
    fn inflight(
        &mut self,
        win: &mut Window,
        at: &SegmentInfo,
        max_len: u64,
    ) -> Result<InflightExtent> {
        let off = at.end_offset;
        let max = usize::try_from(max_len).unwrap_or(usize::MAX);
        self.fill(win, at.slot, off, BLOCK)?;
        let first = inflight_extent(win.view(self.buf.as_slice(), off, BLOCK), at.expect(), max);
        let flen = match first {
            InflightExtent::Frame(flen) if flen as usize > BLOCK => flen as usize,
            other => return Ok(other),
        };
        if flen > self.buf.len() {
            self.buf.ensure(flen)?;
            *win = Window::default();
        }
        self.fill(win, at.slot, off, flen)?;
        let bytes = win.view(self.buf.as_slice(), off, flen);
        Ok(inflight_extent(bytes, at.expect(), max))
    }

    /// The longest single write this segment can hold: [`max_frame_len`], limited to
    /// [`LEGACY_MAX_FRAME_BYTES`] for a v2 (not large-frame) segment.
    fn frame_cap(&self, large: bool) -> u64 {
        let cap = max_frame_len(self.geo.segment_len);
        if large {
            cap
        } else {
            cap.min(LEGACY_MAX_FRAME_BYTES as u64)
        }
    }

    /// For a legacy stop frame `fh` at `off` whose header is identity-intact: `true` when its
    /// lengths agree with its readable record prefixes ([`torn_frame_consistent`]).
    fn torn_extent(&mut self, slot: u32, off: u64, fh: &FrameHeader) -> Result<bool> {
        let flen = usize::try_from(fh.frame_len).unwrap_or(usize::MAX);
        if flen > self.buf.len() {
            self.buf.ensure(flen)?;
        }
        let mut win = Window::default();
        self.fill(&mut win, slot, off, flen)?;
        Ok(torn_frame_consistent(
            win.view(self.buf.as_slice(), off, flen),
            fh,
        ))
    }

    /// Probes `[from, segment_len)` of the newest segment for writes later than its stop
    /// `at`, block by block: returns the highest record index proven by a CRC-valid frame of
    /// epoch `h.epoch` with `seq >= at.next_seq` ([`decode_successor`]; such a frame is skipped
    /// whole), or `u64::MAX` as soon as `strict` meets any other block holding a non-zero byte
    /// (a later write that cannot be attributed, in a zero-initialised segment); `None` when
    /// there is no evidence.
    fn evidence_after(
        &mut self,
        h: &SegmentHeader,
        at: &SegmentInfo,
        from: u64,
        strict: bool,
        mut win: Window,
    ) -> Result<Option<u64>> {
        let seg_len = self.geo.segment_len;
        let mut off = from;
        let mut last_hidden: Option<u64> = None;
        while seg_len.saturating_sub(off) >= BLOCK_U64 {
            self.fill(&mut win, at.slot, off, BLOCK)?;
            let block = win.view(self.buf.as_slice(), off, BLOCK);
            let mut step = BLOCK_U64;
            if !is_all_zero(block) {
                let avail = seg_len.saturating_sub(off);
                let mut proven = None;
                if let Some(fh) = peek_frame_header(block).filter(|fh| {
                    fh.epoch == h.epoch && fh.seq >= at.next_seq && u64::from(fh.frame_len) <= avail
                }) {
                    let flen = usize::try_from(fh.frame_len).unwrap_or(usize::MAX);
                    if flen > self.buf.len() {
                        self.buf.ensure(flen)?;
                        win = Window::default();
                    }
                    self.fill(&mut win, at.slot, off, flen)?;
                    let bytes = win.view(self.buf.as_slice(), off, flen);
                    proven = decode_successor(bytes, h.epoch, at.next_seq);
                }
                if proven.is_some() && !strict {
                    // The provenance check reads through the same buffer.
                    let enclosed = self.enclosed_by_older(h, at, off)?;
                    win = Window::default();
                    if enclosed {
                        proven = None;
                    }
                }
                match proven {
                    Some(fh) => {
                        let last = fh
                            .first_index
                            .saturating_add(u64::from(fh.record_count))
                            .saturating_sub(1);
                        last_hidden = Some(last_hidden.map_or(last, |m| m.max(last)));
                        step = u64::from(fh.frame_len);
                    }
                    None if strict => return Ok(Some(u64::MAX)),
                    None => {}
                }
            }
            off = off.saturating_add(step);
        }
        Ok(last_hidden)
    }

    /// Legacy provenance (audit RC16FA-01-R4-A2): `true` when an intact frame of an **older**
    /// epoch than `h` starts at a block between the stop `at.end_offset` and `x` and extends
    /// past `x`, so the apparent successor at `x` is bytes of that frame's payload (old user
    /// data a recycled rc16 slot never cleared), not a later write. Frames before the stop lie
    /// inside the recovered chain's own frames, so they are never taken as the enclosing one.
    /// Legacy open only, and only for a CRC-valid successor candidate. Per candidate it scans
    /// the range of possible enclosing frame starts (at most one frame cap of block headers,
    /// forward); checking an enclosing frame's CRC can reread up to one buffer, and the caller
    /// then resumes its probe with a fresh window, so windows may be reread (audit
    /// RC16FA-01-R5-B1).
    fn enclosed_by_older(&mut self, h: &SegmentHeader, at: &SegmentInfo, x: u64) -> Result<bool> {
        let seg_len = self.geo.segment_len;
        let reach = max_frame_len(seg_len);
        let lo = at.end_offset.max(x.saturating_sub(reach));
        let mut win = Window::default();
        let mut y = lo;
        while y < x {
            self.fill(&mut win, at.slot, y, BLOCK)?;
            let block = win.view(self.buf.as_slice(), y, BLOCK);
            let encloses = peek_frame_header(block).filter(|fh| {
                let end = y.saturating_add(u64::from(fh.frame_len));
                fh.epoch < h.epoch && end > x && end <= seg_len
            });
            if let Some(fh) = encloses {
                let flen = usize::try_from(fh.frame_len).unwrap_or(usize::MAX);
                if flen > self.buf.len() {
                    self.buf.ensure(flen)?;
                }
                let mut whole = Window::default();
                self.fill(&mut whole, at.slot, y, flen)?;
                if crc_valid_frame(whole.view(self.buf.as_slice(), y, flen)).is_some() {
                    return Ok(true);
                }
                win = Window::default();
            }
            y = y.saturating_add(BLOCK_U64);
        }
        Ok(false)
    }

    /// Makes the window hold `need` bytes at `off` of `slot` (reads up to one buffer,
    /// shifting any `BLOCK`-aligned unread suffix already buffered to avoid re-reading
    /// overlapping bytes across window boundaries).
    fn fill(&mut self, win: &mut Window, slot: u32, off: u64, need: usize) -> Result<()> {
        if win.covers(slot, off, need) {
            return Ok(());
        }
        let avail = self.geo.segment_len.saturating_sub(off);
        let want = usize::try_from(avail.min(self.buf.len() as u64)).unwrap_or(0);
        if want < need {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "read window smaller than frame",
            ));
        }
        if win.valid && win.slot == slot && off > win.start {
            let win_end = win.start.saturating_add(win.len as u64);
            if off < win_end {
                let rel = usize::try_from(off - win.start).unwrap_or(usize::MAX);
                let keep = win.len.saturating_sub(rel);
                if keep > 0
                    && keep < want
                    && keep.is_multiple_of(BLOCK)
                    && (want - keep).is_multiple_of(BLOCK)
                {
                    let buf = self.buf.as_mut_slice();
                    if rel.saturating_add(keep) <= buf.len() {
                        buf.copy_within(rel..rel + keep, 0);
                        let tail = buf.get_mut(keep..want).unwrap_or_default();
                        self.store
                            .read_at(slot, off.saturating_add(keep as u64), tail)?;
                        *win = Window {
                            slot,
                            start: off,
                            len: want,
                            valid: true,
                        };
                        return Ok(());
                    }
                }
            }
        }
        let dst = self.buf.as_mut_slice().get_mut(..want).unwrap_or_default();
        self.store.read_at(slot, off, dst)?;
        *win = Window {
            slot,
            start: off,
            len: want,
            valid: true,
        };
        Ok(())
    }

    /// Reads and validates the frame at `off` against `at.expect()`.
    fn read_frame(
        &mut self,
        win: &mut Window,
        slot: u32,
        off: u64,
        at: &SegmentInfo,
    ) -> Result<Step> {
        let avail = self.geo.segment_len.saturating_sub(off);
        if avail < BLOCK_U64 {
            return Ok(Step::Stop(StopReason::SegmentFull));
        }
        self.fill(win, slot, off, BLOCK)?;
        let need = match peek_frame_len(win.view(self.buf.as_slice(), off, BLOCK)) {
            Some(flen) if flen as u64 <= avail => flen,
            Some(_) => return Ok(Step::Stop(StopReason::Frame(FrameError::Truncated))),
            None => BLOCK,
        };
        if need > self.buf.len() {
            // A frame over the current window (only a large-segment frame, bounded by
            // `MAX_FRAME_BYTES` in `peek_frame_len`): grow once. Growing reallocates, so the
            // window no longer describes the buffer and is re-read below.
            self.buf.ensure(need)?;
            *win = Window::default();
        }
        self.fill(win, slot, off, need)?;
        let bytes = win.view(self.buf.as_slice(), off, need);
        Ok(match decode_frame(bytes, at.expect()) {
            Ok((h, _)) => Step::Frame(h),
            Err(e) => Step::Stop(StopReason::Frame(e)),
        })
    }

    /// Two-phase durable scrub (module docs) of every orphan / corrupt slot — and, when
    /// `reset`, of the whole live chain. A no-op on a clean ring.
    ///
    /// Strict sub-phase order (each write durable before the next):
    /// * **1a** data blocks of every *broken* (orphan / corrupt) slot. From here on every
    ///   surviving orphan header covers zero records.
    /// * **1b** (`reset`) data blocks of the live chain `L0 .. Lk`, oldest first.
    /// * **2a** headers of every broken slot.
    /// * **2b** (`reset`) headers of the live chain, oldest first.
    ///
    /// Each data region is cleared head-first ([`Self::zero_data_blocks`]): its first write is
    /// block 1 alone, so once it lands — whole or torn at any sector boundary, since a block is
    /// the atomic unit — the segment's first frame is gone and the frame scan (which stops at
    /// the first invalid frame) sees **zero** records in it, never a shorter non-empty prefix.
    ///
    /// Cut-safety proof (reset with floor `C > D`, the recovered durable index; headers only
    /// change in phase 2). Recovery sorts valid headers by `(epoch, slot)`; `L0` sorts first,
    /// every orphan sorts after `Lk`, and a header joins the chain only if its `base_seq` /
    /// `base_index` equal its predecessor's scanned `next_seq` / `next_index`:
    /// * **During 1a** only broken data changes, so the live scan, the orphan set, and hence
    ///   the reset condition (`chain_break` or `records == 0`) are exactly those of this open.
    /// * **During 1b** let `Li` be the first segment (at or before the one being cleared) that
    ///   held records. If there is none, no scan result changed (state ≡ this open). Otherwise
    ///   its first write has landed, so `Li` now scans `next_* = base_*`, strictly below the
    ///   recorded `base_*` of `L(i+1)` (a record implies a frame, so *both* seq and index
    ///   moved): `L(i+1)` and everything after it are orphans. If `i == k` the candidates after
    ///   `Lk` are orphans whose data 1a already emptied, so whichever of them join the chain
    ///   add no record. Either way the chain is `L0 ..= Li` (+ empty orphans) with **zero**
    ///   records — e.g. live `[1:A]` can never sit next to an orphan with `base_index = 2`, and
    ///   an emptied `L0` next to an empty orphan with the same `base_index = 1` is an intact
    ///   chain with no record, which resets rather than regresses.
    /// * **During 2a / 2b** every data region is empty, so every chain holds zero records.
    /// * Floor: the scanned chain `next_index` never exceeds `D + 1 <= C` — live segments only
    ///   shrink, and an orphan joins only at a `base_index` equal to its predecessor's
    ///   `next_index`, with zero records (1a precedes every scan change). So `durable < C` at
    ///   every cut and the floor check picks the reset path again — never `IndexRegression`
    ///   (needs an intact chain *with* records) and never `MissingPrefix` (needs `C <= D`).
    ///
    /// Hence every cut converges on the next `TruncateToPrefix` open to an empty log at
    /// `C + 1`, and `Refuse` either refuses a break or opens a chain with no orphan record
    /// (`scrub_cut_at_every_write_never_regresses_or_resurrects`).
    fn scrub_slots(&mut self, reset: bool) -> Result<()> {
        let slots = self.geo.slots;
        let broken = |st: SlotState| matches!(st, SlotState::Orphan(_) | SlotState::Corrupt);
        // Phase 1a: data blocks of orphan / corrupt slots; every header stays intact.
        for slot in 0..slots {
            if broken(self.slot_state(slot)) {
                self.zero_data_blocks(slot)?;
            }
        }
        // Phase 1b (reset): data blocks of the compacted live chain, oldest first.
        if reset {
            for pos in 0..self.chain.len() {
                if let Some(slot) = self.chain_slot(pos) {
                    self.zero_data_blocks(slot)?;
                }
            }
        }
        // Phase 2a: headers of orphan / corrupt slots (none remains on media afterwards).
        for slot in 0..slots {
            if broken(self.slot_state(slot)) {
                self.zero_header(slot)?;
            }
        }
        // Phase 2b (reset): headers of the compacted live chain, oldest first.
        if reset {
            for pos in 0..self.chain.len() {
                if let Some(slot) = self.chain_slot(pos) {
                    self.zero_header(slot)?;
                }
            }
        }
        Ok(())
    }

    fn chain_slot(&self, pos: usize) -> Option<u32> {
        self.chain.get(pos).copied()
    }

    /// Durably zeroes `slot`'s data region **head-first**: block 1 (the first frame's header)
    /// in a durable write of its own, then `block 2 ..` staged in ascending buffer-sized
    /// chunks followed by a single [`BlockStore::sync_slot`]. The first write alone empties
    /// the segment for every later scan, even if a power cut tears or reorders later writes,
    /// and the trailing `sync_slot` makes the whole data region durable before Phase 2 clears
    /// block 0 (see [`Self::scrub_slots`]).
    fn zero_data_blocks(&mut self, slot: u32) -> Result<()> {
        let chunk = (self.buf.len() as u64).max(BLOCK_U64);
        self.buf.as_mut_slice().fill(0);
        let end = self.geo.segment_len;
        if BLOCK_U64 >= end {
            return Ok(());
        }
        let block1_len = usize::try_from(BLOCK_U64.min(end - BLOCK_U64)).unwrap_or(0);
        let block1 = self.buf.as_slice().get(..block1_len).unwrap_or_default();
        self.store.write_durable(slot, BLOCK_U64, block1)?;
        let mut start = BLOCK_U64.saturating_add(block1_len as u64);
        let mut staged = false;
        while start < end {
            let stop = start.saturating_add(chunk).min(end);
            let len = usize::try_from(stop - start).unwrap_or(0);
            let zeros = self.buf.as_slice().get(..len).unwrap_or_default();
            self.store.write_staged(slot, start, zeros)?;
            staged = true;
            start = stop;
        }
        if staged {
            self.store.sync_slot(slot)?;
        }
        Ok(())
    }

    /// Durably zeroes block 0 of every slot recovery accepted as unused over a block 0 that
    /// is not all zero: an interrupted slot transition (step 1a of [`crate::recovery`]), whose
    /// leftover header bytes a later header write cut after a few bytes would otherwise
    /// complete into the old, CRC-valid header (audit RC16FA-01-R6-A1). Runs on the writable
    /// open paths after every read-only gate and before any other write (scrub, preparation,
    /// activation), so a header is only ever written over a durably all-zero block 0. A cut
    /// of this zeroing persists a prefix of zeros over the same leftover bytes, which recovery
    /// classifies exactly as before (the same chain and floor; the data region is untouched).
    /// Open-time only: one 4 KiB read per unused slot, and one 4 KiB write per dirty one.
    fn clear_transition_headers(&mut self) -> Result<()> {
        for slot in 0..self.geo.slots {
            if matches!(self.slot_state(slot), SlotState::Unused)
                && !self.store.is_slot_freshly_zero(slot)
                && self.read_header(slot)? != HeaderState::Unused
            {
                self.zero_header(slot)?;
            }
        }
        Ok(())
    }

    /// Refuses (poisoning the engine, nothing written) to write a segment header over a
    /// block 0 that does not read back all zero ([`Self::clear_transition_headers`] keeps that
    /// invariant; this re-check at activation, audit RC16FA-01-R6-A1, costs one 4 KiB read per
    /// activated segment).
    fn check_header_block_zero(&mut self, slot: u32) -> Result<()> {
        if let Err(e) = self.read_header(slot) {
            self.poisoned = true;
            return Err(e);
        }
        let zero = self.buf.as_slice().get(..BLOCK).is_some_and(is_all_zero);
        if zero {
            return Ok(());
        }
        self.poisoned = true;
        Err(err(
            WalErrorKind::Corrupt,
            "slot header block is not zero before activation; refusing to write a header over it",
        ))
    }

    fn zero_header(&mut self, slot: u32) -> Result<()> {
        let block = self.buf.as_mut_slice().get_mut(..BLOCK).unwrap_or_default();
        block.fill(0);
        let zeros = self.buf.as_slice().get(..BLOCK).unwrap_or_default();
        self.store.write_durable(slot, 0, zeros)?;
        self.set_slot(slot, SlotState::Unused);
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Accessors
    // -----------------------------------------------------------------------------------------

    /// What recovery found at open.
    #[must_use]
    pub fn recovery(&self) -> &RecoveryReport {
        &self.report
    }

    /// Ring geometry.
    #[must_use]
    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// Highest durable record index (`0` when the log is empty).
    #[must_use]
    pub fn durable_index(&self) -> u64 {
        self.next_index.saturating_sub(1)
    }

    /// Index the next committed record receives.
    #[must_use]
    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Oldest record index still held by the ring (`next_index` when empty).
    #[must_use]
    pub fn first_index(&self) -> u64 {
        self.chain
            .front()
            .and_then(|&s| match self.slot_state(s) {
                SlotState::Live(i) => Some(i.base_index),
                _ => None,
            })
            .unwrap_or(self.next_index)
    }

    /// Current compaction floor.
    #[must_use]
    pub fn compacted_index(&self) -> u64 {
        self.compacted_index
    }

    /// Largest record payload accepted.
    #[must_use]
    pub fn max_record_len(&self) -> u64 {
        self.max_record
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> EngineStats {
        self.stats
    }

    /// `true` after a sticky I/O failure.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Live chain segments, oldest first.
    pub fn segments(&self) -> impl Iterator<Item = SegmentInfo> + '_ {
        self.chain.iter().filter_map(|&s| match self.slot_state(s) {
            SlotState::Live(i) => Some(i),
            _ => None,
        })
    }

    /// State of every slot.
    #[must_use]
    pub fn slots(&self) -> &[SlotState] {
        &self.slots
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The store, mutably (tests / fault injection).
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Consumes the engine, returning the store.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// Scratch capacity in bytes (template-4 regression tests).
    #[must_use]
    pub fn scratch_len(&self) -> usize {
        self.buf.len()
    }

    /// Releases a grown frame / read buffer back to [`crate::frame::SCRATCH_KEEP`] (explicit;
    /// [`crate::Wal`] calls it only after a run of idle rounds, see its scratch policy).
    pub fn release_scratch(&mut self) {
        self.buf.shrink_idle();
    }

    /// Raises the compaction floor: segments whose records are all `<= index` may be recycled.
    /// The caller must have made the covering checkpoint durable first. Lower values are
    /// ignored; an index beyond the durable index is refused.
    pub fn advance_compacted_index(&mut self, index: u64) -> Result<()> {
        if index > self.durable_index() {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "compacted_index beyond the durable index",
            ));
        }
        self.compacted_index = self.compacted_index.max(index);
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Commit path
    // -----------------------------------------------------------------------------------------

    /// Durably commits `batch` as one or more bounded frames (see the module docs). On success
    /// every record in the batch is durable and numbered `first_index ..= last_index`.
    pub fn commit(&mut self, batch: &BatchBuf) -> Result<CommitInfo> {
        self.commit_or_full(batch)?.ok_or_else(ring_full)
    }

    /// [`Self::commit`] reporting [`WalErrorKind::RingFull`] as `Ok(None)` (nothing written),
    /// so the group-commit layer's backpressure path builds no error of its own.
    pub(crate) fn commit_or_full(&mut self, batch: &BatchBuf) -> Result<Option<CommitInfo>> {
        if self.poisoned {
            return Err(err(WalErrorKind::Poisoned, "WAL writer failed earlier"));
        }
        let first_index = self.next_index;
        let count = batch.records();
        if count == 0 {
            return Ok(Some(CommitInfo {
                first_index,
                last_index: first_index.saturating_sub(1),
                ..CommitInfo::default()
            }));
        }
        let last_index = first_index
            .checked_add(u64::from(count) - 1)
            .filter(|l| l.checked_add(1).is_some())
            .ok_or_else(|| err(WalErrorKind::IndexExhausted, "record index exhausted"))?;
        let (needed, tail_used) = self.plan_activations(batch.as_bytes())?;
        if needed > self.reclaimable_slots(tail_used) {
            self.stats.ring_full = self.stats.ring_full.saturating_add(1);
            return Ok(None);
        }
        let mark = (self.next_seq, self.stats.activations);
        let (frames, activations) = match self.write_batch(batch.as_bytes(), count) {
            Ok(done) => done,
            Err(e) => return Err(self.fail_commit(e, mark)),
        };
        self.stats.batches = self.stats.batches.saturating_add(1);
        self.stats.records = self.stats.records.saturating_add(u64::from(count));
        Ok(Some(CommitInfo {
            first_index,
            last_index,
            frames,
            activations,
        }))
    }

    /// Classifies a failed [`Self::write_batch`] (module docs, error contract): store errors
    /// already poisoned the engine; any other failure after the first durable write poisons it
    /// as [`WalErrorKind::PartialWrite`]; a failure before any write is returned unchanged.
    #[cold]
    #[inline(never)]
    fn fail_commit(&mut self, e: WalError, mark: (u64, u64)) -> WalError {
        if self.poisoned {
            return e;
        }
        if (self.next_seq, self.stats.activations) != mark {
            self.poisoned = true;
            return err(
                WalErrorKind::PartialWrite,
                "commit failed after part of the batch became durable",
            );
        }
        e
    }

    /// Counts the activations `payload` needs and validates its framing (no I/O). Also returns
    /// whether the first frame appends into the current active segment.
    fn plan_activations(&self, payload: &[u8]) -> Result<(u32, bool)> {
        let (seg_len, cap) = (self.geo.segment_len, self.frame_cap);
        let max_frame = max_frame_len(seg_len);
        let mut off = if self.active {
            self.tail_offset()
        } else {
            u64::MAX
        };
        let mut large = self.active && self.active_large;
        let mut rest = payload;
        let mut needed = 0u32;
        let mut tail_used = None;
        while !rest.is_empty() {
            let (bytes, _) = split_frame_payload(rest, cap)
                .ok_or_else(|| err(WalErrorKind::InvalidConfig, "malformed batch payload"))?;
            let flen = frame_len_for(bytes)
                .filter(|&l| l as u64 <= max_frame)
                .ok_or_else(|| err(WalErrorKind::RecordTooLarge, "record exceeds the frame cap"))?;
            let activate = Self::must_activate(off, flen, large, seg_len);
            tail_used.get_or_insert(!activate);
            if activate {
                needed = needed.saturating_add(1);
                off = BLOCK_U64;
                large = needs_large_segment(flen);
            }
            off = off.saturating_add(flen as u64);
            rest = rest.get(bytes..).unwrap_or_default();
        }
        Ok((needed, tail_used.unwrap_or(false)))
    }

    /// `true` when a frame of `flen` bytes cannot append at `off` of the active segment
    /// (`large`: it carries a v3 header): it does not fit, or it is over the pre-v3 frame cap
    /// and the active segment is a v2 one (sealed so that no pre-v3 reader ever meets it).
    fn must_activate(off: u64, flen: usize, large: bool, seg_len: u64) -> bool {
        let end = off.checked_add(flen as u64);
        end.is_none_or(|e| e > seg_len) || (needs_large_segment(flen) && !large)
    }

    /// Slots the batch's activations may take, in [`Self::next_activation_slot`] order: every
    /// unused slot, then the chain segments from the oldest whose records are all
    /// `<= compacted_index`. The current newest segment counts too: once an earlier activation
    /// of the same batch made it non-newest it is recyclable (so two fully compacted one-frame
    /// segments accept a two-frame batch) — except when the batch's first frame appends into it
    /// (`tail_used`: it then holds records above the floor) or when it is the only candidate
    /// (no unused slot and a one-segment chain: nothing can make it non-newest).
    fn reclaimable_slots(&self, tail_used: bool) -> u32 {
        let unused = self
            .slots
            .iter()
            .filter(|s| matches!(s, SlotState::Unused))
            .count();
        let newest = self.chain.back().copied();
        let newest_ok = !tail_used && (unused > 0 || self.chain.len() > 1);
        let compacted = self.compacted_index;
        let recyclable = self
            .chain
            .iter()
            .take_while(|&&s| newest_ok || Some(s) != newest)
            .map(|&s| self.slot_state(s))
            .take_while(|st| matches!(st, SlotState::Live(i) if i.last_index() <= compacted))
            .count();
        u32::try_from(unused.saturating_add(recyclable)).unwrap_or(u32::MAX)
    }

    /// The slot the next activation takes (same order as [`Self::reclaimable_slots`]; the slot
    /// under preparation first, which is unused).
    fn next_activation_slot(&self) -> Option<u32> {
        if let Some(s) = self.prep.slot {
            if matches!(self.slot_state(s), SlotState::Unused) {
                return Some(s);
            }
        }
        let slots = self.geo.slots;
        let start = self
            .chain
            .back()
            .map_or(0, |&s| s.saturating_add(1) % slots);
        let unused = (0..slots)
            .map(|i| (start + i) % slots)
            .find(|&s| matches!(self.slot_state(s), SlotState::Unused));
        unused.or_else(|| {
            let front = *self.chain.front()?;
            let reclaimable = self.chain.len() > 1
                && matches!(self.slot_state(front), SlotState::Live(i) if i.last_index() <= self.compacted_index);
            reclaimable.then_some(front)
        })
    }

    fn tail_offset(&self) -> u64 {
        self.chain
            .back()
            .and_then(|&s| match self.slot_state(s) {
                SlotState::Live(i) => Some(i.end_offset),
                _ => None,
            })
            .unwrap_or(u64::MAX)
    }

    /// Writes the planned frames, batching consecutive frames within the same
    /// segment behind a single durability barrier per touched segment. Returns
    /// `(frames, activations)`.
    fn write_batch(&mut self, payload: &[u8], count: u32) -> Result<(u32, u32)> {
        let mut rest = payload;
        let mut left = count;
        let (mut frames, mut activations) = (0u32, 0u32);
        let mut dirty_slot: Option<u32> = None;
        while !rest.is_empty() {
            let (bytes, n) = self.split(rest, left)?;
            let (chunk, tail) = rest.split_at(bytes);
            let is_last = tail.is_empty();
            activations =
                activations.saturating_add(self.write_frame(chunk, n, is_last, &mut dirty_slot)?);
            left -= n;
            frames = frames.saturating_add(1);
            rest = tail;
        }
        if let Some(slot) = dirty_slot.take() {
            if let Err(e) = self.store.sync_slot(slot) {
                self.poisoned = true;
                return Err(e);
            }
        }
        if left != 0 {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "batch record count mismatch",
            ));
        }
        self.stats.frames = self.stats.frames.saturating_add(u64::from(frames));
        Ok((frames, activations))
    }

    fn split(&self, rest: &[u8], left: u32) -> Result<(usize, u32)> {
        split_frame_payload(rest, self.frame_cap)
            .filter(|&(_, n)| n <= left)
            .ok_or_else(|| err(WalErrorKind::InvalidConfig, "malformed batch payload"))
    }

    /// Writes one frame, activating the next slot first when it does not fit.
    /// When `is_last && dirty_slot.is_none()`, uses [`BlockStore::write_durable`]
    /// directly (preserving the zero-extra-syscall single-frame fast path);
    /// otherwise stages frames on the active segment and flushes via
    /// [`BlockStore::sync_slot`] before any segment rollover and at batch end.
    /// Returns the number of activations (0 or 1).
    fn write_frame(
        &mut self,
        chunk: &[u8],
        n: u32,
        is_last: bool,
        dirty_slot: &mut Option<u32>,
    ) -> Result<u32> {
        let flen = frame_len_for(chunk.len())
            .ok_or_else(|| err(WalErrorKind::RecordTooLarge, "frame length overflow"))?;
        let mut activated = 0;
        let off = if self.active {
            self.tail_offset()
        } else {
            u64::MAX
        };
        let large = self.active && self.active_large;
        let off = if Self::must_activate(off, flen, large, self.geo.segment_len) {
            // Flush staged frames on the prior segment before activating a newer epoch
            // so the new segment header can never become durable ahead of prior frames.
            if let Some(prev) = dirty_slot.take() {
                if let Err(e) = self.store.sync_slot(prev) {
                    self.poisoned = true;
                    return Err(e);
                }
            }
            self.activate_next(needs_large_segment(flen))?;
            activated = 1;
            BLOCK_U64
        } else {
            off
        };
        let slot = self.chain.back().copied().unwrap_or(u32::MAX);
        self.buf.ensure(flen)?;
        let len = encode_frame(
            self.buf.as_mut_slice(),
            self.max_epoch,
            self.next_seq,
            self.next_index,
            n,
            chunk,
        )
        .ok_or_else(|| err(WalErrorKind::RecordTooLarge, "frame over the cap"))?;
        let frame = self.buf.as_slice().get(..len).unwrap_or_default();
        let io_res = if is_last && dirty_slot.is_none() {
            self.store.write_durable(slot, off, frame)
        } else {
            let r = self.store.write_staged(slot, off, frame);
            if r.is_ok() {
                *dirty_slot = Some(slot);
            }
            r
        };
        if let Err(e) = io_res {
            self.poisoned = true;
            return Err(e);
        }
        let header = FrameHeader {
            epoch: self.max_epoch,
            seq: self.next_seq,
            first_index: self.next_index,
            payload_len: u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            record_count: n,
            frame_len: u32::try_from(len).unwrap_or(u32::MAX),
        };
        if let SlotState::Live(mut info) = self.slot_state(slot) {
            info.advance(&header);
            self.set_slot(slot, SlotState::Live(info));
        }
        self.next_seq = header.seq.saturating_add(1);
        self.next_index = header.first_index.saturating_add(u64::from(n));
        Ok(activated)
    }

    /// Activates the next slot (gated): finishes its preparation if [`Self::prepare_step`] has
    /// not ([`Self::prepare_now`]), then writes the new epoch's durable header at offset 0 —
    /// [`crate::FORMAT_VERSION_LARGE`] when `large` (the triggering frame is over
    /// [`LEGACY_MAX_FRAME_BYTES`]), else [`crate::FORMAT_VERSION`]; always minor
    /// [`MINOR_ZEROED`], since the data region below it is durably zero.
    fn activate_next(&mut self, large: bool) -> Result<()> {
        let epoch = self
            .max_epoch
            .checked_add(1)
            .ok_or_else(|| err(WalErrorKind::IndexExhausted, "epoch exhausted"))?;
        let slot = self.prepare_now()?;
        self.check_header_block_zero(slot)?;
        let header = SegmentHeader {
            epoch,
            slot,
            base_seq: self.next_seq,
            base_index: self.next_index,
            segment_len: self.geo.segment_len,
        };
        let block = self
            .buf
            .as_mut_slice()
            .get_mut(..BLOCK)
            .ok_or_else(|| err(WalErrorKind::InvalidConfig, "scratch buffer too small"))?;
        encode_segment_header_versioned(block, &header, large);
        let block = self.buf.as_slice().get(..BLOCK).unwrap_or_default();
        if let Err(e) = self.store.write_durable(slot, 0, block) {
            self.poisoned = true;
            return Err(e);
        }
        self.prep = Prep::default();
        self.set_slot(slot, SlotState::Live(SegmentInfo::activated(&header)));
        self.chain.push_back(slot);
        self.max_epoch = epoch;
        self.active = true;
        self.active_large = large;
        self.stats.activations = self.stats.activations.saturating_add(1);
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Next-slot preparation (pre-zeroing)
    // -----------------------------------------------------------------------------------------

    /// One bounded unit of background work: durably clears at most one 1 MiB chunk of the
    /// slot the next activation will take, so that activation finds it
    /// ready and costs only its 4 KiB header write. Returns `Ok(true)` while preparation work
    /// remains, `Ok(false)` when the next slot is ready or none can be prepared yet (ring full
    /// until compaction advances; poisoned or read-only engine). Call it when idle (no commit
    /// waiting) until it returns `false`; [`Self::needs_prepare`] says when to start again.
    ///
    /// **Durable order** (each write durable before the next): a recycled chain segment (all
    /// its records `<= compacted_index`) first gets its **header** zeroed, so it leaves the
    /// chain and the slot is unused (what recycling it would do anyway, one activation
    /// early); then its data region is zeroed in ascending chunks; only then may an activation
    /// write the new [`MINOR_ZEROED`] header. A cut at any point leaves either the old segment
    /// (header intact, data untouched) or an unused slot, never a header over stale data. A
    /// header write or zeroing cut partway leaves a corrupt block 0 over a zero data region
    /// or over a compacted segment's frames, which recovery reads as unused (step 1a of
    /// [`crate::recovery`]); the next writable open zeroes that block 0 before anything else
    /// writes ([`Self::clear_transition_headers`]). A
    /// slot that is unused at open (fresh, scrubbed, or left by a cut mid-preparation) is
    /// **verified** instead: each chunk is read and only a non-zero one is overwritten.
    ///
    /// [`Self::open`] prepares the first activation's slot before returning. A commit that
    /// finds its slot not ready finishes the preparation synchronously (always correct, but it
    /// then pays for the clearing on its own latency). A store error poisons the engine like a
    /// failed commit write.
    pub fn prepare_step(&mut self) -> Result<bool> {
        if self.poisoned {
            return Ok(false);
        }
        let Some(slot) = self.prep_target()? else {
            return Ok(false);
        };
        if self.prep.next < self.geo.segment_len {
            self.prep_chunk(slot)?;
        }
        Ok(self.prep.next < self.geo.segment_len)
    }

    /// `true` when [`Self::prepare_step`] has work to do: the next activation's slot is known
    /// and not ready yet.
    #[must_use]
    pub fn needs_prepare(&self) -> bool {
        if self.poisoned {
            return false;
        }
        match self.prep.slot {
            Some(s) if matches!(self.slot_state(s), SlotState::Unused) => {
                self.prep.next < self.geo.segment_len
            }
            _ => self.next_activation_slot().is_some(),
        }
    }

    fn prepare_all(&mut self) -> Result<()> {
        while self.prepare_step()? {}
        Ok(())
    }

    /// The prepared slot for the next activation, finishing its preparation synchronously
    /// when [`Self::prepare_step`] has not (the fallback for a caller that is never idle).
    fn prepare_now(&mut self) -> Result<u32> {
        loop {
            let slot = self
                .prep_target()?
                .ok_or_else(|| err(WalErrorKind::RingFull, "ring full: no reclaimable slot"))?;
            if self.prep.next >= self.geo.segment_len {
                return Ok(slot);
            }
            self.prep_chunk(slot)?;
        }
    }

    /// The slot under preparation, starting on [`Self::next_activation_slot`] (retiring it
    /// first when it is a compacted chain segment) when there is none.
    fn prep_target(&mut self) -> Result<Option<u32>> {
        if let Some(s) = self.prep.slot {
            if matches!(self.slot_state(s), SlotState::Unused) {
                return Ok(Some(s));
            }
        }
        self.prep = Prep::default();
        let Some(slot) = self.next_activation_slot() else {
            return Ok(None);
        };
        let verify = match self.slot_state(slot) {
            SlotState::Unused => true,
            SlotState::Live(_) => {
                self.retire_front(slot)?;
                false
            }
            SlotState::Orphan(_) | SlotState::Corrupt => return Ok(None),
        };
        let next = if verify && self.store.is_slot_freshly_zero(slot) {
            self.geo.segment_len
        } else {
            BLOCK_U64
        };
        self.prep = Prep {
            slot: Some(slot),
            next,
            verify,
            dirty: false,
        };
        Ok(Some(slot))
    }

    /// Durably zeroes the header of the oldest chain segment `slot` (every record in it is
    /// `<= compacted_index`) and drops it from the chain: the first step of recycling it.
    fn retire_front(&mut self, slot: u32) -> Result<()> {
        if let Err(e) = self.zero_header(slot) {
            self.poisoned = true;
            return Err(e);
        }
        self.chain.pop_front();
        self.stats.recycled = self.stats.recycled.saturating_add(1);
        Ok(())
    }

    /// Clears the next chunk (`<= PREP_CHUNK`) of the slot under preparation (read first when
    /// verifying; a chunk already zero is not rewritten).
    fn prep_chunk(&mut self, slot: u32) -> Result<()> {
        let start = self.prep.next;
        let room = self.geo.segment_len.saturating_sub(BLOCK_U64);
        let chunk = usize::try_from(room).map_or(PREP_CHUNK, |r| r.min(PREP_CHUNK));
        self.prep_buf.ensure(chunk)?;
        let stop = start.saturating_add(chunk as u64).min(self.geo.segment_len);
        let len = usize::try_from(stop.saturating_sub(start)).unwrap_or(0);
        let Some(bytes) = self.prep_buf.as_mut_slice().get_mut(..len) else {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "preparation buffer too small",
            ));
        };
        let dirty = if self.prep.verify {
            if let Err(e) = self.store.read_at(slot, start, bytes) {
                bytes.fill(0);
                return Err(e);
            }
            !is_all_zero(bytes)
        } else {
            true
        };
        if dirty {
            bytes.fill(0);
            if let Err(e) = self.store.write_staged(slot, start, bytes) {
                self.poisoned = true;
                return Err(e);
            }
            self.prep.dirty = true;
        }
        self.prep.next = stop;
        if self.prep.next >= self.geo.segment_len && self.prep.dirty {
            if let Err(e) = self.store.sync_slot(slot) {
                self.poisoned = true;
                return Err(e);
            }
            self.prep.dirty = false;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Replay
    // -----------------------------------------------------------------------------------------

    /// Streams every record with index in `from ..= to` (clamped to the durable index) to `f`
    /// in log order, re-reading and re-validating each frame (CRC, epoch, seq, index) with a
    /// bounded read window — the WAL never materialises the log in memory. `f` returning
    /// [`ControlFlow::Break`] stops early.
    ///
    /// Errors: [`WalErrorKind::IndexUnavailable`] when `from` is below
    /// [`Self::first_index`] (the records were recycled); [`WalErrorKind::Corrupt`] when a
    /// frame that validated at open no longer does.
    pub fn replay(
        &mut self,
        from: u64,
        to: u64,
        f: impl FnMut(RecordRef<'_>) -> ControlFlow<()>,
    ) -> Result<ReplayStats> {
        let res = self.replay_inner(from, to, f);
        self.buf.shrink_idle();
        res
    }

    fn replay_inner(
        &mut self,
        from: u64,
        to: u64,
        mut f: impl FnMut(RecordRef<'_>) -> ControlFlow<()>,
    ) -> Result<ReplayStats> {
        let mut stats = ReplayStats::default();
        let Some(mut cur) = self.replay_start(from, to)? else {
            return Ok(stats);
        };
        while let Some(span) = self.replay_next(&mut cur)? {
            stats.frames = stats.frames.saturating_add(1);
            let payload = cur.payload(self.buf.as_slice(), &span);
            for rec in Records::new(payload, span.header.first_index) {
                if rec.index < cur.from {
                    continue;
                }
                if rec.index > cur.to {
                    return Ok(stats);
                }
                stats.records = stats.records.saturating_add(1);
                stats.last_index = rec.index;
                if f(rec).is_break() {
                    return Ok(stats);
                }
            }
        }
        Ok(stats)
    }

    fn replay_start(&mut self, from: u64, to: u64) -> Result<Option<ReplayCursor>> {
        let to = to.min(self.durable_index());
        let from = from.max(1);
        if from > to {
            return Ok(None);
        }
        if from < self.first_index() {
            return Err(err(
                WalErrorKind::IndexUnavailable,
                "replay start is below the oldest retained record",
            ));
        }
        let Some(seg) = self.segments().next() else {
            return Ok(None);
        };
        let window = usize::try_from(self.geo.segment_len.min(LEGACY_MAX_FRAME_BYTES as u64))
            .map_err(|_e| err(WalErrorKind::InvalidConfig, "segment_len over usize"))?;
        self.buf.ensure(window)?;
        Ok(Some(ReplayCursor {
            chain_pos: 0,
            seg,
            at: SegmentInfo {
                end_offset: BLOCK_U64,
                next_seq: seg.base_seq,
                next_index: seg.base_index,
                ..seg
            },
            win: Window::default(),
            from,
            to,
        }))
    }

    /// Next frame overlapping the cursor's range, or `None` when done.
    fn replay_next(&mut self, cur: &mut ReplayCursor) -> Result<Option<FrameSpan>> {
        loop {
            if cur.at.next_index > cur.to {
                return Ok(None);
            }
            if cur.at.end_offset >= cur.seg.end_offset || cur.seg.next_index <= cur.from {
                if !self.replay_advance_segment(cur) {
                    return Ok(None);
                }
                continue;
            }
            let off = cur.at.end_offset;
            let at = cur.at;
            match self.read_frame(&mut cur.win, cur.seg.slot, off, &at)? {
                Step::Frame(h) => {
                    cur.at.advance(&h);
                    if cur.at.next_index > cur.from {
                        return Ok(Some(FrameSpan {
                            header: h,
                            offset: off,
                        }));
                    }
                }
                Step::Stop(_) => {
                    return Err(err(
                        WalErrorKind::Corrupt,
                        "frame changed on media since recovery",
                    ));
                }
            }
        }
    }

    fn replay_advance_segment(&mut self, cur: &mut ReplayCursor) -> bool {
        let pos = cur.chain_pos.saturating_add(1);
        let Some(seg) = self.chain.get(pos).and_then(|&s| match self.slot_state(s) {
            SlotState::Live(i) => Some(i),
            _ => None,
        }) else {
            return false;
        };
        cur.chain_pos = pos;
        cur.seg = seg;
        cur.at = SegmentInfo {
            end_offset: BLOCK_U64,
            next_seq: seg.base_seq,
            next_index: seg.base_index,
            ..seg
        };
        true
    }
}

impl ReplayCursor {
    fn payload<'b>(&self, buf: &'b [u8], span: &FrameSpan) -> &'b [u8] {
        let plen = usize::try_from(span.header.payload_len).unwrap_or(0);
        let frame = self
            .win
            .view(buf, span.offset, FRAME_HEADER_LEN.saturating_add(plen));
        frame.get(FRAME_HEADER_LEN..).unwrap_or_default()
    }
}

#[cold]
#[inline(never)]
fn ring_full() -> WalError {
    err(
        WalErrorKind::RingFull,
        "ring full: next segment holds records above compacted_index",
    )
}
