//! `SimWalDevice`: a power-loss model of RustKube's single sequential WAL (Track 01 §2.1).
//!
//! * Pre-allocated, zero-filled fixed-size segments written strictly sequentially.
//! * `append` is a buffered `pwrite` into the page cache; nothing is durable until
//!   [`SimWalDevice::fdatasync`] completes. A sync covers exactly the bytes written
//!   before it *started* (group commit), may stall (`FsyncStall`, DRAM-less NVMe), and
//!   acknowledges a sequence number only on completion.
//! * [`SimWalDevice::crash`] models power loss: durable bytes survive; for the
//!   un-synced tail of each segment a seeded prefix survives (possibly ending
//!   mid-frame — a torn write), optionally with corrupted bytes (`TornWrite`); the
//!   rest reverts to zeros. Segments are torn independently (disks reorder writes).
//! * [`SimWalDevice::recover`] replays frames — `len:u32 | crc32c:u32 | seq:u64 | payload`,
//!   CRC32C over `seq ‖ payload` — stopping at the first zero header, CRC mismatch,
//!   impossible length, or sequence gap, then truncates (zeroes) everything after the
//!   last valid frame so stale bytes can never be resurrected.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::faults::{Fault, FaultPlan, FaultPoint};
use crate::rng::DstRng;
use crate::scheduler::yield_ticks;
use crate::trace::Trace;

/// Frame header size: `len:u32 | crc:u32 | seq:u64`.
pub const FRAME_HEADER: usize = 16;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82f6_3b78 } else { c >> 1 };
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

fn frame_crc(seq: u64, payload: &[u8]) -> u32 {
    crc32c_append(crc32c(&seq.to_le_bytes()), payload)
}

/// WAL geometry.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WalConfig {
    /// Bytes per pre-allocated segment.
    pub segment_size: usize,
    /// Number of segments.
    pub segments: usize,
}

impl Default for WalConfig {
    fn default() -> Self {
        WalConfig { segment_size: 4096, segments: 8 }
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
}

#[derive(Debug)]
struct WalInner {
    cfg: WalConfig,
    segs: Vec<Segment>,
    cur_seg: usize,
    cur_off: usize,
    next_seq: u64,
    synced_seq: u64,
    /// Incremented on crash so in-flight fsyncs fail.
    power_cycle: u64,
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
}

/// Simulated WAL block device. Clones share state.
#[derive(Clone, Debug)]
pub struct SimWalDevice {
    inner: Arc<Mutex<WalInner>>,
}

impl SimWalDevice {
    /// New zero-filled device.
    pub fn new(cfg: WalConfig, rng: DstRng, trace: Trace, faults: FaultPlan) -> Self {
        let segs = (0..cfg.segments).map(|_| Segment { data: vec![0; cfg.segment_size], durable: 0, written: 0 }).collect();
        SimWalDevice {
            inner: Arc::new(Mutex::new(WalInner {
                cfg,
                segs,
                cur_seg: 0,
                cur_off: 0,
                next_seq: 1,
                synced_seq: 0,
                power_cycle: 0,
                rng,
                faults,
                trace,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, WalInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Buffered append of one frame. Returns its sequence number (NOT yet durable).
    pub fn append(&self, payload: &[u8]) -> Result<u64, WalError> {
        let mut g = self.lock();
        let need = FRAME_HEADER + payload.len();
        if need > g.cfg.segment_size {
            return Err(WalError::TooLarge);
        }
        if g.cur_off + need > g.cfg.segment_size {
            if g.cur_seg + 1 >= g.cfg.segments {
                return Err(WalError::Full);
            }
            g.cur_seg += 1;
            g.cur_off = 0;
        }
        let seq = g.next_seq;
        g.next_seq += 1;
        let mut frame = Vec::with_capacity(need);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&frame_crc(seq, payload).to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(payload);
        let (si, off) = (g.cur_seg, g.cur_off);
        let seg = &mut g.segs[si];
        seg.data[off..off + need].copy_from_slice(&frame);
        seg.written = seg.written.max(off + need);
        g.cur_off += need;
        g.trace.push(format!("wal append seq={seq} len={} seg={si} off={off}", payload.len()));
        Ok(seq)
    }

    /// `fdatasync`: makes every byte written before the call durable. Returns the
    /// highest durable sequence number. May stall; fails if power is lost meanwhile.
    pub async fn fdatasync(&self) -> Result<u64, WalError> {
        let (cycle, target_seq, targets, stall) = {
            let mut guard = self.lock();
            let g = &mut *guard;
            let targets: Vec<usize> = g.segs.iter().map(|s| s.written).collect();
            let mut stall = g.rng.gen_range(0..3) as u32;
            if let Some(Fault::FsyncStall { ticks }) = g.faults.take(FaultPoint::Fsync, None, &mut g.rng) {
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
        g.trace.push(format!("wal fdatasync durable_seq={target_seq} stall={stall}"));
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
            let keep = g.rng.gen_range(0..unsynced as u64 + 1) as usize;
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

    /// Replay + truncate after a crash; resets the writer after the last valid frame.
    pub fn recover(&self) -> Recovery {
        let mut g = self.lock();
        let g = &mut *g;
        let size = g.cfg.segment_size;
        let mut rec = Recovery::default();
        let mut expect = 1u64;
        let (mut end_seg, mut end_off) = (0usize, 0usize);
        'segments: for si in 0..g.segs.len() {
            let mut off = 0;
            loop {
                if off + FRAME_HEADER > size {
                    continue 'segments;
                }
                let data = &g.segs[si].data;
                let len = u32::from_le_bytes(data[off..off + 4].try_into().expect("4 bytes")) as usize;
                let crc = u32::from_le_bytes(data[off + 4..off + 8].try_into().expect("4 bytes"));
                let seq = u64::from_le_bytes(data[off + 8..off + 16].try_into().expect("8 bytes"));
                if len == 0 && crc == 0 && seq == 0 {
                    if data[off..].iter().all(|&b| b == 0) {
                        // Clean end of this segment; the writer may have rolled over.
                        continue 'segments;
                    }
                    rec.torn_tail_truncated = true;
                    break 'segments;
                }
                let valid = seq == expect && off + FRAME_HEADER + len <= size && {
                    let payload = &data[off + FRAME_HEADER..off + FRAME_HEADER + len];
                    frame_crc(seq, payload) == crc
                };
                if !valid {
                    // A frame with the next sequence number but bad contents is torn;
                    // anything else non-zero is a torn header or stale garbage.
                    rec.torn_tail_truncated = true;
                    break 'segments;
                }
                rec.frames.push((seq, data[off + FRAME_HEADER..off + FRAME_HEADER + len].to_vec()));
                expect += 1;
                off += FRAME_HEADER + len;
                end_seg = si;
                end_off = off;
            }
        }
        // Truncate: zero everything after the last valid frame and make it durable.
        for (si, seg) in g.segs.iter_mut().enumerate() {
            let from = match si.cmp(&end_seg) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => end_off,
                std::cmp::Ordering::Greater => 0,
            };
            let dirty = seg.data[from..].iter().filter(|&&b| b != 0).count();
            rec.truncated_bytes += dirty;
            seg.data[from..].fill(0);
            seg.written = if si == end_seg { end_off } else if si < end_seg { seg.written } else { 0 };
            seg.durable = seg.written;
        }
        for seg in g.segs.iter_mut().take(end_seg) {
            seg.durable = seg.written;
        }
        g.cur_seg = end_seg;
        g.cur_off = end_off;
        g.next_seq = expect;
        g.synced_seq = expect - 1;
        if rec.torn_tail_truncated {
            g.trace.count("torn_frames_truncated");
        }
        g.trace.push(format!(
            "wal recover frames={} torn_truncated={} zeroed={}",
            rec.frames.len(),
            rec.torn_tail_truncated,
            rec.truncated_bytes
        ));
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
        let dev = SimWalDevice::new(WalConfig { segment_size: 128, segments: 4 }, DstRng::new(3), Trace::new(), FaultPlan::none());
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
}
