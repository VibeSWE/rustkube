//! Crash recovery: pure, allocation-light scan of segment images.
//!
//! The scan is a pure function over `&[u8]` segment images so torn-write / recycled-segment
//! scenarios are unit-tested byte-for-byte without a filesystem; [`crate::wal::Wal::open`] feeds
//! it the real segment files.
//!
//! **Recovery contract (handed to `rk-wal`):**
//! 1. Classify every slot's block 0 ([`classify_segment_header`]): an **all-zero** block is an
//!    unused slot; a **non-zero** block that is not a valid [`SegmentHeader`] (bit flip,
//!    `base_index == 0`, wrong `slot` / `segment_len`) is corruption and sets
//!    [`Recovered::chain_break`] — it is never silently treated as "unused", because the newest
//!    segment's acknowledged records would then vanish as a clean end.
//! 2. Order active segments by `epoch` (strictly increasing across the directory; a duplicate
//!    epoch is a chain break).
//! 3. Walk frames from offset [`BLOCK`] expecting `(epoch, base_seq, base_index)` and advance
//!    `seq += 1`, `index += record_count` per frame. The log ends at the **first** frame that
//!    fails any check ([`FrameError`]) — never skip over a bad frame.
//! 4. The next segment in epoch order must start exactly at `(next_seq, next_index)`. A
//!    mismatch ([`Recovered::chain_break`]) means a durable suffix was lost (media corruption):
//!    a single voter must refuse to start (`Wal::open` does, **before** writing anything); an
//!    HA voter may truncate and re-fetch from the leader.
//! 5. After recovery the writer **never appends into a recovered segment**: it seals it and
//!    activates the next ring slot with `max_epoch + 1` (see [`crate::wal::Wal::open`]). This
//!    makes torn-tail leftovers of the recovered segment unreachable without zeroing them.

use crate::frame::{
    BLOCK, Expect, FrameError, FrameHeader, HeaderState, Records, SegmentHeader,
    classify_segment_header, decode_frame, decode_segment_header,
};

/// Why a segment scan stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Every byte of the segment was consumed by valid frames.
    SegmentFull,
    /// A frame failed validation at `end_offset`.
    Frame(FrameError),
}

/// One validated frame inside a segment image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameAt<'a> {
    /// Decoded header.
    pub header: FrameHeader,
    /// Byte offset of the frame in the segment.
    pub offset: usize,
    /// Record payload.
    pub payload: &'a [u8],
}

/// Result of scanning one segment image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentScan<'a> {
    /// The segment header.
    pub header: SegmentHeader,
    /// Valid frames in order.
    pub frames: Vec<FrameAt<'a>>,
    /// Offset of the first byte not covered by a valid frame (the truncation point).
    pub end_offset: usize,
    /// Why the scan stopped.
    pub stop: StopReason,
    /// `(epoch, seq, index)` the next frame would need.
    pub next: Expect,
}

/// Scans one segment image. `None` if block 0 is not a valid segment header.
#[must_use]
pub fn scan_segment(seg: &[u8]) -> Option<SegmentScan<'_>> {
    let header = decode_segment_header(seg)?;
    let mut next = Expect {
        epoch: header.epoch,
        seq: header.base_seq,
        index: header.base_index,
    };
    let mut frames = Vec::new();
    let mut off = BLOCK;
    let stop = loop {
        let Some(rest) = seg.get(off..).filter(|r| !r.is_empty()) else {
            break StopReason::SegmentFull;
        };
        match decode_frame(rest, next) {
            Ok((h, payload)) => {
                // `decode_frame` already proved these cannot overflow; stay checked anyway.
                let (Some(o), Some(seq), Some(index)) = (
                    usize::try_from(h.frame_len)
                        .ok()
                        .and_then(|l| off.checked_add(l)),
                    next.seq.checked_add(1),
                    next.index.checked_add(u64::from(h.record_count)),
                ) else {
                    break StopReason::Frame(FrameError::Overflow);
                };
                frames.push(FrameAt {
                    header: h,
                    offset: off,
                    payload,
                });
                off = o;
                next.seq = seq;
                next.index = index;
            }
            Err(e) => break StopReason::Frame(e),
        }
    };
    Some(SegmentScan {
        header,
        frames,
        end_offset: off,
        stop,
        next,
    })
}

/// Where the recovered log ends and where the writer resumes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// `(index, record)` in log order. Empty when the caller asked for a summary only
    /// ([`crate::wal::Wal::open`] keeps no payloads; use
    /// [`crate::wal::Wal::open_with_records`] to receive them once).
    pub records: Vec<(u64, Vec<u8>)>,
    /// Records accepted (counted even when `records` is not materialised).
    pub record_count: u64,
    /// Next frame sequence to write.
    pub next_seq: u64,
    /// Next record index to assign (always `>= 1`).
    pub next_index: u64,
    /// Highest valid segment epoch in the directory (new activations use `max_epoch + 1`).
    pub max_epoch: u64,
    /// Slot of the newest (highest-epoch) segment in the recovered chain.
    pub newest_slot: Option<u32>,
    /// How the newest segment ended (`None` for an empty directory).
    pub tail_stop: Option<StopReason>,
    /// Durable data may have been lost: a later segment did not continue the chain, two
    /// segments share an epoch, or a slot's block 0 is non-zero but not a valid header.
    pub chain_break: bool,
    /// Slots whose block 0 is non-zero but not a valid, self-consistent header.
    pub corrupt_headers: u32,
    /// Frames accepted.
    pub frames: u64,
}

impl Recovered {
    /// A copy without the record payloads (what a long-lived writer may keep).
    #[must_use]
    pub fn summary(&self) -> Self {
        Self {
            records: Vec::new(),
            ..*self
        }
    }
}

/// Streaming chain builder: feed segment scans in epoch order; payloads are copied out only
/// when `keep_records`, so a summary-only recovery never holds more than one segment image.
#[derive(Debug)]
pub(crate) struct Recoverer {
    out: Recovered,
    started: bool,
    last_epoch: u64,
    keep_records: bool,
}

impl Recoverer {
    pub(crate) fn new(max_epoch: u64, corrupt_headers: u32, keep_records: bool) -> Self {
        Self {
            out: Recovered {
                next_seq: 1,
                next_index: 1,
                max_epoch,
                corrupt_headers,
                chain_break: corrupt_headers > 0,
                ..Recovered::default()
            },
            started: false,
            last_epoch: 0,
            keep_records,
        }
    }

    /// Marks the chain broken (e.g. a header changed between classification and scan).
    pub(crate) fn mark_chain_break(&mut self) {
        self.out.chain_break = true;
    }

    /// Appends one segment (epoch order). Returns `false` once the chain is broken.
    pub(crate) fn feed(&mut self, scan: &SegmentScan<'_>) -> bool {
        let h = &scan.header;
        if self.started
            && (h.epoch <= self.last_epoch
                || h.base_seq != self.out.next_seq
                || h.base_index != self.out.next_index)
        {
            self.out.chain_break = true;
            return false;
        }
        self.started = true;
        self.last_epoch = h.epoch;
        for f in &scan.frames {
            self.out.record_count += u64::from(f.header.record_count);
            if self.keep_records {
                for (idx, rec) in (f.header.first_index..).zip(Records::new(f.payload)) {
                    self.out.records.push((idx, rec.to_vec()));
                }
            }
        }
        self.out.frames += scan.frames.len() as u64;
        self.out.next_seq = scan.next.seq;
        self.out.next_index = scan.next.index;
        self.out.newest_slot = Some(h.slot);
        self.out.tail_stop = Some(scan.stop);
        true
    }

    pub(crate) fn finish(self) -> Recovered {
        self.out
    }
}

/// Recovers the log from segment images (any slot order). An image whose header claims a
/// `segment_len` different from the image length counts as a corrupt header.
#[must_use]
pub fn recover_images(images: &[&[u8]]) -> Recovered {
    let mut corrupt = 0u32;
    let mut valid: Vec<(u64, &[u8])> = Vec::with_capacity(images.len());
    for img in images {
        match classify_segment_header(img.get(..BLOCK).unwrap_or(img)) {
            HeaderState::Unused => {}
            HeaderState::Valid(h) if h.segment_len == img.len() as u64 => {
                valid.push((h.epoch, img));
            }
            HeaderState::Valid(_) | HeaderState::Corrupt => corrupt = corrupt.saturating_add(1),
        }
    }
    valid.sort_by_key(|(epoch, _)| *epoch);
    let max_epoch = valid.last().map_or(0, |(e, _)| *e);
    let mut rec = Recoverer::new(max_epoch, corrupt, true);
    for (_, img) in valid {
        let Some(scan) = scan_segment(img) else {
            rec.mark_chain_break();
            break;
        };
        if !rec.feed(&scan) {
            break;
        }
    }
    rec.finish()
}
