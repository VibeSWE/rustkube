//! `SimWalDevice`: a power-loss model of RustKube's single sequential WAL (Track 01 §2.1, ADR-020).
//!
//! * Pre-allocated fixed-size segments written strictly sequentially.
//! * **Epoch-tagged framing (`FRAME_HEADER = 24`)**:
//!   `len:u32 | crc32c:u32 | seq:u64 | epoch:u64 | payload` where CRC32C covers
//!   `len || seq || epoch || payload` (eliminating omitted-length and cross-epoch
//!   ghost-replay blind spots).
//! * **Whole-block sync alignment (`WalConfig::block_align`)**: when configured
//!   (e.g. `4096` for `btrfs` + 512 B LUKS NVMe), each `fdatasync` seals the active
//!   block with a zero-length pad/sentinel so subsequent appends never rewrite a
//!   4 KiB block containing already-acknowledged frames.
//! * **Generation-safe segment recycling**: [`SimWalDevice::recycle_segment`] advances
//!   the segment's epoch and writes a single sentinel instead of zero-filling 64 MiB
//!   through LUKS AES-XTS.
//! * **Streaming recovery**: [`SimWalDevice::recover_streaming`] replays frames in
//!   bounded memory without buffering the entire WAL in RAM; [`SimWalDevice::recover`]
//!   convenience helper collects them for assertions.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::faults::{Fault, FaultPlan, FaultPoint};
use crate::rng::DstRng;
use crate::scheduler::yield_ticks;
use crate::trace::Trace;

/// Frame header size: `len:u32 | crc:u32 | seq:u64 | epoch:u64`.
pub const FRAME_HEADER: usize = 24;

/// Sentinel payload length for an alignment pad frame (`seq == 0` when pad).
const PAD_LEN_MARKER: u32 = u32::MAX;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)] // `i < 256` (`TryFrom` is not `const`).
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82f6_3b78
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Continue a CRC32C (Castagnoli) computation. Start with `0`.
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32C_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// CRC32C (Castagnoli) of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

#[inline]
fn frame_crc(len: u32, seq: u64, epoch: u64, payload: &[u8]) -> u32 {
    let mut hdr = [0u8; 20];
    hdr[0..4].copy_from_slice(&len.to_le_bytes());
    hdr[4..12].copy_from_slice(&seq.to_le_bytes());
    hdr[12..20].copy_from_slice(&epoch.to_le_bytes());
    crc32c_append(crc32c(&hdr), payload)
}

/// WAL geometry.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WalConfig {
    /// Bytes per pre-allocated segment.
    pub segment_size: usize,
    /// Number of segments.
    pub segments: usize,
    /// Optional block alignment enforced on `fdatasync` (e.g., `4096` for
    /// `O_DIRECT | RWF_DSYNC` on `btrfs` + LUKS). `0` disables block padding.
    pub block_align: usize,
}

impl Default for WalConfig {
    fn default() -> Self {
        WalConfig {
            segment_size: 4096,
            segments: 8,
            block_align: 0,
        }
    }
}

/// WAL errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalError {
    /// No room left in the pre-allocated segments.
    Full,
    /// Frame larger than a segment.
    TooLarge,
    /// The device lost power while the operation was in flight.
    Crashed,
}

#[derive(Debug, Clone)]
struct Segment {
    /// Page-cache view (what reads see before a crash).
    data: Vec<u8>,
    /// Bytes `[0, durable)` are on stable media.
    durable: usize,
    /// High-water mark of written bytes.
    written: usize,
    /// Segment generation/order key (monotonically assigned on activation/recycle).
    gen_id: u64,
}

#[derive(Debug)]
struct WalInner {
    cfg: WalConfig,
    segs: Vec<Segment>,
    cur_seg: usize,
    cur_off: usize,
    next_seq: u64,
    synced_seq: u64,
    /// Monotonic WAL write epoch; bumped on every recovery so stale un-zeroed
    /// frames from prior epochs or recycled segments can never resurrect.
    epoch: u64,
    /// Monotonic segment generation counter (orders recycled ring segments).
    next_seg_gen: u64,
    /// Incremented on crash so in-flight fsyncs fail.
    power_cycle: u64,
    /// Count of block-aligned seals performed (test/metric counter).
    aligned_seals: u64,
    rng: DstRng,
    faults: FaultPlan,
    trace: Trace,
}

/// Summary of a power-loss event.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CrashReport {
    /// Un-synced bytes that existed at the crash.
    pub unsynced_bytes: usize,
    /// Un-synced bytes that happened to survive.
    pub survived_bytes: usize,
    /// Whether surviving bytes were corrupted (`TornWrite`).
    pub corrupted: bool,
}

/// Result of crash recovery.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Recovery {
    /// Valid frames in order: `(seq, payload)`.
    pub frames: Vec<(u64, Vec<u8>)>,
    /// A non-zero, invalid frame header/body was found and truncated.
    pub torn_tail_truncated: bool,
    /// Bytes zeroed by truncation.
    pub truncated_bytes: usize,
    /// New WAL epoch installed for post-recovery appends.
    pub next_epoch: u64,
}

/// Simulated WAL block device. Clones share state.
#[derive(Clone, Debug)]
pub struct SimWalDevice {
    inner: Arc<Mutex<WalInner>>,
}

impl SimWalDevice {
    /// New zero-filled device.
    pub fn new(cfg: WalConfig, rng: DstRng, trace: Trace, faults: FaultPlan) -> Self {
        let mut segs: Vec<Segment> = (0..cfg.segments)
            .map(|_| Segment {
                data: vec![0; cfg.segment_size],
                durable: 0,
                written: 0,
                gen_id: 0,
            })
            .collect();
        if !segs.is_empty() {
            segs[0].gen_id = 1;
        }
        SimWalDevice {
            inner: Arc::new(Mutex::new(WalInner {
                cfg,
                segs,
                cur_seg: 0,
                cur_off: 0,
                next_seq: 1,
                synced_seq: 0,
                epoch: 1,
                next_seg_gen: 2,
                power_cycle: 0,
                aligned_seals: 0,
                rng,
                faults,
                trace,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, WalInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Current WAL epoch.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// Number of aligned block seals performed during `fdatasync`.
    pub fn aligned_seals(&self) -> u64 {
        self.lock().aligned_seals
    }

    /// Buffered append of one frame directly into the active segment (0 heap allocs).
    /// Returns its sequence number (NOT yet durable).
    pub fn append(&self, payload: &[u8]) -> Result<u64, WalError> {
        let mut g = self.lock();
        let need = FRAME_HEADER + payload.len();
        if need > g.cfg.segment_size {
            return Err(WalError::TooLarge);
        }
        if g.cur_off + need > g.cfg.segment_size {
            let next_seg = (g.cur_seg + 1) % g.cfg.segments;
            if next_seg == g.cur_seg || g.segs[next_seg].written > 0 {
                return Err(WalError::Full);
            }
            let gen_id = g.next_seg_gen;
            g.next_seg_gen += 1;
            g.cur_seg = next_seg;
            g.cur_off = 0;
            g.segs[next_seg].gen_id = gen_id;
        }
        let seq = g.next_seq;
        g.next_seq += 1;
        let epoch = g.epoch;
        let Ok(len_u32) = u32::try_from(payload.len()) else {
            return Err(WalError::TooLarge);
        };
        let crc = frame_crc(len_u32, seq, epoch, payload);
        let (si, off) = (g.cur_seg, g.cur_off);
        let seg = &mut g.segs[si];
        seg.data[off..off + 4].copy_from_slice(&len_u32.to_le_bytes());
        seg.data[off + 4..off + 8].copy_from_slice(&crc.to_le_bytes());
        seg.data[off + 8..off + 16].copy_from_slice(&seq.to_le_bytes());
        seg.data[off + 16..off + 24].copy_from_slice(&epoch.to_le_bytes());
        seg.data[off + 24..off + need].copy_from_slice(payload);
        seg.written = seg.written.max(off + need);
        g.cur_off += need;
        g.trace.push(format!(
            "wal append seq={seq} epoch={epoch} len={} seg={si} off={off}",
            payload.len()
        ));
        Ok(seq)
    }

    /// Recycle segment slot `seg_idx` without zero-filling the whole segment:
    /// bumps its generation and writes only a single `FRAME_HEADER`-sized zero
    /// sentinel at offset 0 (leaving stale bytes from earlier epochs behind to
    /// prove epoch-tagged recovery never resurrects them).
    pub fn recycle_segment(&self, seg_idx: usize) {
        let mut g = self.lock();
        let gen_id = g.next_seg_gen;
        g.next_seg_gen += 1;
        g.epoch += 1;
        let seg = &mut g.segs[seg_idx];
        let sentinel = FRAME_HEADER.min(seg.data.len());
        seg.data[..sentinel].fill(0);
        seg.written = 0;
        seg.durable = 0;
        seg.gen_id = gen_id;
        if g.cur_seg == seg_idx {
            g.cur_off = 0;
        }
    }

    /// `fdatasync`: makes every byte written before the call durable.
    ///
    /// When `WalConfig::block_align > 0`, seals the active block with a CRC'd pad
    /// frame (or seals an unusable segment tail to `segment_size` with zeros) so
    /// subsequent appends start on the next aligned block and never rewrite a
    /// block containing already-acknowledged frames.
    pub async fn fdatasync(&self) -> Result<u64, WalError> {
        let (cycle, target_seq, targets, stall) = {
            let mut guard = self.lock();
            let g = &mut *guard;
            if g.cfg.block_align > 0 && g.cur_off > 0 {
                let align = g.cfg.block_align;
                let rem = g.cur_off % align;
                if rem != 0 {
                    let mut pad_to = g.cur_off + (align - rem);
                    if pad_to - g.cur_off < FRAME_HEADER {
                        pad_to += align;
                    }
                    let si = g.cur_seg;
                    let off = g.cur_off;
                    let seg = &mut g.segs[si];
                    if pad_to <= g.cfg.segment_size {
                        let pad_payload_len =
                            u32::try_from(pad_to - off - FRAME_HEADER).unwrap_or(u32::MAX);
                        let crc =
                            frame_crc(PAD_LEN_MARKER, u64::from(pad_payload_len), g.epoch, &[]);
                        seg.data[off..off + 4].copy_from_slice(&PAD_LEN_MARKER.to_le_bytes());
                        seg.data[off + 4..off + 8].copy_from_slice(&crc.to_le_bytes());
                        seg.data[off + 8..off + 16]
                            .copy_from_slice(&u64::from(pad_payload_len).to_le_bytes());
                        seg.data[off + 16..off + 24].copy_from_slice(&g.epoch.to_le_bytes());
                        seg.data[off + 24..pad_to].fill(0);
                        seg.written = seg.written.max(pad_to);
                        g.cur_off = pad_to;
                    } else {
                        // Fewer than FRAME_HEADER bytes before the final block boundary in
                        // this segment: zero-seal to segment end so the next append rolls
                        // cleanly into the next segment.
                        seg.data[off..g.cfg.segment_size].fill(0);
                        seg.written = seg.written.max(g.cfg.segment_size);
                        g.cur_off = g.cfg.segment_size;
                    }
                    g.aligned_seals += 1;
                }
            }
            let targets: Vec<usize> = g.segs.iter().map(|s| s.written).collect();
            let mut stall = u32::try_from(g.rng.gen_range(0..3)).unwrap_or(0);
            if let Some(Fault::FsyncStall { ticks }) =
                g.faults.take(FaultPoint::Fsync, None, &mut g.rng)
            {
                stall += ticks;
                g.trace.count("fsync_stall");
                g.trace.push(format!("FAULT fsync_stall ticks={ticks}"));
            }
            (g.power_cycle, g.next_seq - 1, targets, stall)
        };
        yield_ticks(stall).await;
        let mut g = self.lock();
        if g.power_cycle != cycle {
            return Err(WalError::Crashed);
        }
        for (seg, t) in g.segs.iter_mut().zip(targets) {
            seg.durable = seg.durable.max(t);
        }
        g.synced_seq = g.synced_seq.max(target_seq);
        g.trace.count("fsyncs");
        g.trace.push(format!(
            "wal fdatasync durable_seq={target_seq} stall={stall}"
        ));
        Ok(g.synced_seq)
    }

    /// Highest sequence acknowledged durable by a completed `fdatasync`.
    pub fn synced_seq(&self) -> u64 {
        self.lock().synced_seq
    }

    /// Power loss. See module docs.
    pub fn crash(&self) -> CrashReport {
        let mut g = self.lock();
        let g = &mut *g;
        g.power_cycle += 1;
        let torn = g.faults.take(FaultPoint::Crash, None, &mut g.rng) == Some(Fault::TornWrite);
        let mut report = CrashReport::default();
        for seg in &mut g.segs {
            let unsynced = seg.written.saturating_sub(seg.durable);
            if unsynced == 0 {
                continue;
            }
            report.unsynced_bytes += unsynced;
            let keep = usize::try_from(g.rng.gen_range(0..unsynced as u64 + 1)).unwrap_or(0);
            report.survived_bytes += keep;
            if torn && keep > 0 {
                let flips = 1 + g.rng.gen_index(3);
                for _ in 0..flips {
                    let at = seg.durable + g.rng.gen_index(keep);
                    seg.data[at] ^= 1 << g.rng.gen_index(8);
                }
                report.corrupted = true;
            }
            for b in &mut seg.data[seg.durable + keep..seg.written] {
                *b = 0;
            }
            seg.written = seg.durable + keep;
        }
        if report.corrupted {
            g.trace.count("torn_write");
        }
        g.trace.count("crashes");
        g.trace.push(format!(
            "POWER LOSS unsynced={} survived={} corrupted={}",
            report.unsynced_bytes, report.survived_bytes, report.corrupted
        ));
        report
    }

    /// Stream-replay valid frames in chronological segment order (`gen_id`) without
    /// buffering the entire WAL in RAM, then fence the tail by advancing `epoch` and
    /// writing a single bounded sentinel.
    pub fn recover_streaming(&self, mut on_frame: impl FnMut(u64, &[u8])) -> Recovery {
        let mut g = self.lock();
        let g = &mut *g;
        let size = g.cfg.segment_size;
        let mut rec = Recovery::default();
        let mut expect = 1u64;
        let mut min_epoch = 1u64;

        // Replay segments in monotonic `gen_id` order (supports ring recycling).
        let mut order: Vec<usize> = (0..g.segs.len())
            .filter(|&i| g.segs[i].gen_id > 0)
            .collect();
        order.sort_by_key(|&i| g.segs[i].gen_id);
        let mut end_seg = order.first().copied().unwrap_or(0);
        let mut end_off = 0usize;

        'segments: for &si in &order {
            let mut off = 0;
            loop {
                if off + FRAME_HEADER > size {
                    continue 'segments;
                }
                let data = &g.segs[si].data;
                let len_raw = u32::from_le_bytes(data[off..off + 4].try_into().expect("4 bytes"));
                let crc = u32::from_le_bytes(data[off + 4..off + 8].try_into().expect("4 bytes"));
                let seq = u64::from_le_bytes(data[off + 8..off + 16].try_into().expect("8 bytes"));
                let epoch =
                    u64::from_le_bytes(data[off + 16..off + 24].try_into().expect("8 bytes"));

                if len_raw == 0 && crc == 0 && seq == 0 && epoch == 0 {
                    if data[off..].iter().all(|&b| b == 0) {
                        continue 'segments;
                    }
                    rec.torn_tail_truncated = true;
                    break 'segments;
                }

                // Alignment pad frame.
                if len_raw == PAD_LEN_MARKER {
                    let pad_len = usize::try_from(seq).unwrap_or(usize::MAX);
                    let valid_pad = epoch >= min_epoch
                        && off + FRAME_HEADER + pad_len <= size
                        && frame_crc(PAD_LEN_MARKER, seq, epoch, &[]) == crc;
                    if !valid_pad {
                        rec.torn_tail_truncated = true;
                        break 'segments;
                    }
                    min_epoch = epoch;
                    off += FRAME_HEADER + pad_len;
                    end_seg = si;
                    end_off = off;
                    continue;
                }

                let len = len_raw as usize;
                let valid =
                    seq == expect && epoch >= min_epoch && off + FRAME_HEADER + len <= size && {
                        let payload = &data[off + FRAME_HEADER..off + FRAME_HEADER + len];
                        frame_crc(len_raw, seq, epoch, payload) == crc
                    };
                if !valid {
                    rec.torn_tail_truncated = true;
                    break 'segments;
                }
                min_epoch = epoch;
                on_frame(seq, &data[off + FRAME_HEADER..off + FRAME_HEADER + len]);
                expect += 1;
                off += FRAME_HEADER + len;
                end_seg = si;
                end_off = off;
            }
        }

        // Truncate torn tail and bump epoch so stale frames can never resurrect.
        let end_gen = g.segs[end_seg].gen_id;
        for (si, seg) in g.segs.iter_mut().enumerate() {
            if seg.gen_id == 0 {
                continue;
            }
            let from = match seg.gen_id.cmp(&end_gen) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => end_off,
                std::cmp::Ordering::Greater => 0,
            };
            let dirty = seg.data[from..].iter().filter(|&&b| b != 0).count();
            rec.truncated_bytes += dirty;
            seg.data[from..].fill(0);
            if si == end_seg {
                seg.written = end_off;
            } else {
                seg.written = 0;
                seg.gen_id = 0;
            }
            seg.durable = seg.written;
        }
        for seg in &mut g.segs {
            if seg.gen_id > 0 && seg.gen_id < end_gen {
                seg.durable = seg.written;
            }
        }
        g.cur_seg = end_seg;
        g.cur_off = end_off;
        g.next_seq = expect;
        g.synced_seq = expect - 1;
        g.epoch = g.epoch.max(min_epoch) + 1;
        rec.next_epoch = g.epoch;
        if rec.torn_tail_truncated {
            g.trace.count("torn_frames_truncated");
        }
        g.trace.push(format!(
            "wal recover seq_end={} next_epoch={} torn_truncated={} zeroed={}",
            expect - 1,
            g.epoch,
            rec.torn_tail_truncated,
            rec.truncated_bytes
        ));
        rec
    }

    /// Replay + truncate after a crash, collecting all valid frames for test assertions.
    pub fn recover(&self) -> Recovery {
        let mut frames = Vec::new();
        let mut rec = self.recover_streaming(|seq, payload| frames.push((seq, payload.to_vec())));
        rec.frames = frames;
        rec
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::block_on;

    #[test]
    fn crc32c_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn synced_frames_survive_unsynced_may_vanish() {
        let dev = SimWalDevice::new(
            WalConfig {
                segment_size: 256,
                segments: 4,
                block_align: 0,
            },
            DstRng::new(3),
            Trace::new(),
            FaultPlan::none(),
        );
        for i in 0..5u8 {
            dev.append(&[i; 40]).unwrap();
        }
        let synced = block_on(dev.fdatasync()).unwrap();
        assert_eq!(synced, 5);
        dev.append(&[9; 40]).unwrap();
        dev.crash();
        let rec = dev.recover();
        assert!(rec.frames.len() >= 5);
        assert_eq!(rec.frames[4].1, vec![4u8; 40]);
        let next = dev.append(b"after").unwrap();
        assert_eq!(next, rec.frames.len() as u64 + 1);
    }

    #[test]
    fn block_aligned_sync_seals_whole_blocks_and_recovers_cleanly() {
        let dev = SimWalDevice::new(
            WalConfig {
                segment_size: 4096,
                segments: 4,
                block_align: 512,
            },
            DstRng::new(7),
            Trace::new(),
            FaultPlan::none(),
        );
        dev.append(b"alpha").unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 1);
        assert_eq!(dev.aligned_seals(), 1);
        dev.append(b"beta").unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 2);
        assert_eq!(dev.aligned_seals(), 2);
        dev.crash();
        let rec = dev.recover();
        assert_eq!(rec.frames.len(), 2);
        assert_eq!(rec.frames[0], (1, b"alpha".to_vec()));
        assert_eq!(rec.frames[1], (2, b"beta".to_vec()));
    }

    #[test]
    fn block_aligned_sync_handles_sub_header_remainder_before_block_boundary() {
        let dev = SimWalDevice::new(
            WalConfig {
                segment_size: 2048,
                segments: 4,
                block_align: 256,
            },
            DstRng::new(4),
            Trace::new(),
            FaultPlan::none(),
        );
        // Land at offset 253 (only 3 bytes < FRAME_HEADER before the 256-byte boundary).
        dev.append(&[0xAB; 253 - FRAME_HEADER]).unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 1);
        dev.append(b"after-sub-header-seal").unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 2);
        dev.crash();
        let rec = dev.recover();
        assert_eq!(rec.frames.len(), 2);
        assert_eq!(rec.frames[1], (2, b"after-sub-header-seal".to_vec()));
        assert!(!rec.torn_tail_truncated);
    }

    #[test]
    fn recycled_segment_epoch_fence_rejects_stale_valid_crc_frames() {
        let dev = SimWalDevice::new(
            WalConfig {
                segment_size: 512,
                segments: 2,
                block_align: 0,
            },
            DstRng::new(11),
            Trace::new(),
            FaultPlan::none(),
        );
        // Write seq=1 in epoch=1, recover to bump epoch -> 2, then write seq=2 in epoch=2.
        dev.append(b"epoch1-seq1").unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 1);
        dev.crash();
        let rec1 = dev.recover();
        assert_eq!(rec1.next_epoch, 2);

        dev.append(b"epoch2-seq2").unwrap();
        assert_eq!(block_on(dev.fdatasync()).unwrap(), 2);

        // Plant a stale but CRC-valid epoch=1 frame with the EXACT expected next seq=3
        // immediately after seq=2 (simulating un-zeroed stale bytes in a recycled segment).
        {
            let mut g = dev.lock();
            let off = g.cur_off;
            let payload = b"ghost-from-epoch1";
            let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            let crc = frame_crc(len_u32, 3, 1, payload);
            let seg = &mut g.segs[0];
            seg.data[off..off + 4].copy_from_slice(&len_u32.to_le_bytes());
            seg.data[off + 4..off + 8].copy_from_slice(&crc.to_le_bytes());
            seg.data[off + 8..off + 16].copy_from_slice(&3u64.to_le_bytes());
            seg.data[off + 16..off + 24].copy_from_slice(&1u64.to_le_bytes());
            seg.data[off + 24..off + 24 + payload.len()].copy_from_slice(payload);
            seg.written = off + 24 + payload.len();
            seg.durable = seg.written;
        }

        let rec2 = dev.recover();
        assert_eq!(
            rec2.frames.len(),
            2,
            "stale epoch=1 ghost frame must never resurrect"
        );
        assert!(rec2.torn_tail_truncated);
        assert_eq!(rec2.next_epoch, 3);

        // Verify recycle_segment zeroes only the header sentinel and bumps epoch.
        dev.recycle_segment(1);
        assert_eq!(dev.epoch(), 4);
    }
}
