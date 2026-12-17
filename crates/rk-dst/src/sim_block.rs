//! `SimBlockDevice`: a **sector-granular** power-loss model of a set of preallocated,
//! fixed-size files (the WAL segment ring), for engines that own their on-disk format.
//!
//! [`crate::SimWalDevice`] models a WAL that *it* frames (24-byte frames, its own CRC). Production
//! `rk-wal` has its own 4 KiB-aligned, epoch-tagged frame format, block-0 segment headers and
//! in-place segment recycling, so its DST harness needs the layer underneath: raw positioned
//! writes, an explicit flush barrier, and a power cut that resolves every **unflushed sector**
//! independently. That is this device.
//!
//! Model (per file):
//! * `cache` is what reads observe (the page cache / device write cache).
//! * `durable` is what survives a power cut.
//! * [`SimBlockDevice::write`] updates `cache` and marks each touched sector dirty;
//!   [`SimBlockDevice::write_sectors`] / [`SimBlockDevice::read_sectors`] additionally refuse
//!   any transfer that does not start and end on a sector boundary
//!   ([`SimIoError::Misaligned`]), the `O_DIRECT` contract of a real block device.
//! * [`SimBlockDevice::flush`] (`fdatasync` / FUA completion) copies every dirty sector of that
//!   file to `durable`.
//! * [`SimBlockDevice::crash`] cuts power: **each** dirty sector independently either reaches
//!   media (new content) or is lost (old durable content). Sectors therefore persist out of
//!   order and multi-sector writes tear at sector boundaries (512 B or 4 KiB, see
//!   [`SimBlockConfig::sector`]). With a [`Fault::TornWrite`] planned at [`FaultPoint::Crash`],
//!   sectors that did reach media are additionally garbled with 1–3 bit flips (a non-atomic
//!   in-flight sector). Flushed sectors are never touched by a crash.
//! * [`SimBlockDevice::flip_bit`] injects media corruption into durable data directly
//!   (negative tests: detection, not survival).
//!
//! Everything is driven by one seeded [`DstRng`], so a seed replays bit-for-bit;
//! [`SimBlockDevice::digest`] fingerprints the durable media for determinism checks.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::faults::{Fault, FaultPlan, FaultPoint};
use crate::rng::DstRng;
use crate::trace::Trace;

/// Geometry of a [`SimBlockDevice`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SimBlockConfig {
    /// Number of files (ring slots).
    pub files: usize,
    /// Length of every file in bytes (multiple of `sector`).
    pub file_len: usize,
    /// Power-fail atomic unit in bytes (`512` or `4096`).
    pub sector: usize,
}

/// I/O failure surfaced by the simulated device.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SimIoError {
    /// File index or byte range outside the device.
    OutOfRange,
    /// A sector-granular transfer that does not start and end on a sector boundary.
    Misaligned,
}

/// Outcome of one power cut.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BlockCrashReport {
    /// Dirty (unflushed) sectors at the instant of the cut.
    pub dirty_sectors: usize,
    /// Dirty sectors whose new content reached media.
    pub persisted_sectors: usize,
    /// Persisted sectors that were additionally garbled.
    pub garbled_sectors: usize,
    /// `(file, byte offset)` of every garbled sector.
    pub garbled: Vec<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct SimFile {
    cache: Vec<u8>,
    durable: Vec<u8>,
    dirty: Vec<bool>,
    dirty_list: Vec<usize>,
}

#[derive(Debug)]
struct Inner {
    cfg: SimBlockConfig,
    files: Vec<SimFile>,
    rng: DstRng,
    faults: FaultPlan,
    trace: Trace,
    writes: u64,
    flushes: u64,
    crashes: u64,
}

/// Simulated block device (clones share state).
#[derive(Clone, Debug)]
pub struct SimBlockDevice {
    inner: Arc<Mutex<Inner>>,
}

impl SimBlockDevice {
    /// A zero-filled device (every file preallocated, everything durable).
    ///
    /// # Panics
    /// When `sector` is zero or `file_len` is not a multiple of `sector`.
    #[allow(clippy::panic)]
    pub fn new(cfg: SimBlockConfig, rng: DstRng, trace: Trace, faults: FaultPlan) -> Self {
        if cfg.sector == 0 || !cfg.file_len.is_multiple_of(cfg.sector) {
            panic!("SimBlockConfig: file_len must be a non-zero multiple of sector");
        }
        let sectors = cfg.file_len / cfg.sector;
        let file = SimFile {
            cache: vec![0; cfg.file_len],
            durable: vec![0; cfg.file_len],
            dirty: vec![false; sectors],
            dirty_list: Vec::new(),
        };
        SimBlockDevice {
            inner: Arc::new(Mutex::new(Inner {
                cfg,
                files: vec![file; cfg.files],
                rng,
                faults,
                trace,
                writes: 0,
                flushes: 0,
                crashes: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Geometry.
    pub fn config(&self) -> SimBlockConfig {
        self.lock().cfg
    }

    /// `(writes, flushes, crashes)` so far.
    pub fn counters(&self) -> (u64, u64, u64) {
        let g = self.lock();
        (g.writes, g.flushes, g.crashes)
    }

    /// Reads `buf.len()` bytes at `offset` of `file` from the cache view.
    pub fn read(&self, file: usize, offset: usize, buf: &mut [u8]) -> Result<(), SimIoError> {
        let g = self.lock();
        let end = offset
            .checked_add(buf.len())
            .ok_or(SimIoError::OutOfRange)?;
        let src = g
            .files
            .get(file)
            .and_then(|f| f.cache.get(offset..end))
            .ok_or(SimIoError::OutOfRange)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    /// Buffered positioned write: updates the cache view and marks every touched sector dirty.
    /// Nothing is durable until [`Self::flush`].
    pub fn write(&self, file: usize, offset: usize, data: &[u8]) -> Result<(), SimIoError> {
        let mut guard = self.lock();
        let g = &mut *guard;
        let sector = g.cfg.sector;
        let end = offset
            .checked_add(data.len())
            .ok_or(SimIoError::OutOfRange)?;
        let f = g.files.get_mut(file).ok_or(SimIoError::OutOfRange)?;
        f.cache
            .get_mut(offset..end)
            .ok_or(SimIoError::OutOfRange)?
            .copy_from_slice(data);
        if !data.is_empty() {
            for s in offset / sector..=(end - 1) / sector {
                if !f.dirty[s] {
                    f.dirty[s] = true;
                    f.dirty_list.push(s);
                }
            }
        }
        g.writes += 1;
        let trace = g.trace.clone();
        drop(guard);
        trace.count("blk_writes");
        trace.push(format!(
            "blk write file={file} off={offset} len={}",
            data.len()
        ));
        Ok(())
    }

    /// [`Self::write`] restricted to whole sectors: `offset` and `data.len()` must be multiples
    /// of [`SimBlockConfig::sector`], else [`SimIoError::Misaligned`] (nothing written).
    pub fn write_sectors(&self, file: usize, offset: usize, data: &[u8]) -> Result<(), SimIoError> {
        self.check_aligned(offset, data.len())?;
        self.write(file, offset, data)
    }

    /// [`Self::read`] restricted to whole sectors (see [`Self::write_sectors`]).
    pub fn read_sectors(
        &self,
        file: usize,
        offset: usize,
        buf: &mut [u8],
    ) -> Result<(), SimIoError> {
        self.check_aligned(offset, buf.len())?;
        self.read(file, offset, buf)
    }

    fn check_aligned(&self, offset: usize, len: usize) -> Result<(), SimIoError> {
        let sector = self.lock().cfg.sector;
        if !offset.is_multiple_of(sector) || !len.is_multiple_of(sector) {
            return Err(SimIoError::Misaligned);
        }
        Ok(())
    }

    /// Durability barrier for `file`: every dirty sector of it reaches media.
    pub fn flush(&self, file: usize) -> Result<(), SimIoError> {
        let mut guard = self.lock();
        let g = &mut *guard;
        let sector = g.cfg.sector;
        let f = g.files.get_mut(file).ok_or(SimIoError::OutOfRange)?;
        for s in std::mem::take(&mut f.dirty_list) {
            let r = s * sector..(s + 1) * sector;
            f.durable[r.clone()].copy_from_slice(&f.cache[r]);
            f.dirty[s] = false;
        }
        g.flushes += 1;
        let trace = g.trace.clone();
        drop(guard);
        trace.count("blk_flushes");
        trace.push(format!("blk flush file={file}"));
        Ok(())
    }

    /// Number of dirty (unflushed) sectors across the device.
    pub fn dirty_sectors(&self) -> usize {
        self.lock().files.iter().map(|f| f.dirty_list.len()).sum()
    }

    /// Power cut. Every dirty sector independently persists or is lost (see module docs).
    pub fn crash(&self) -> BlockCrashReport {
        let mut guard = self.lock();
        let g = &mut *guard;
        let sector = g.cfg.sector;
        let garble = g.faults.take(FaultPoint::Crash, None, &mut g.rng) == Some(Fault::TornWrite);
        let mut report = BlockCrashReport::default();
        for (fi, f) in g.files.iter_mut().enumerate() {
            let mut dirty = std::mem::take(&mut f.dirty_list);
            // Deterministic order independent of write order, then a seeded verdict each.
            dirty.sort_unstable();
            for s in dirty {
                f.dirty[s] = false;
                report.dirty_sectors += 1;
                let r = s * sector..(s + 1) * sector;
                if g.rng.gen_bool() {
                    f.durable[r.clone()].copy_from_slice(&f.cache[r.clone()]);
                    report.persisted_sectors += 1;
                    if garble && g.rng.chance(1, 3) {
                        let flips = 1 + g.rng.gen_index(3);
                        for _ in 0..flips {
                            let at = r.start + g.rng.gen_index(sector);
                            f.durable[at] ^= 1 << g.rng.gen_index(8);
                        }
                        report.garbled_sectors += 1;
                        report.garbled.push((fi, r.start));
                    }
                }
            }
            f.cache.copy_from_slice(&f.durable);
        }
        g.crashes += 1;
        let trace = g.trace.clone();
        drop(guard);
        trace.count("blk_crashes");
        if report.garbled_sectors > 0 {
            trace.count("blk_garbled_crashes");
        }
        trace.push(format!(
            "POWER LOSS dirty={} persisted={} garbled={}",
            report.dirty_sectors, report.persisted_sectors, report.garbled_sectors
        ));
        report
    }

    /// Flips bit `bit` of durable byte `offset` in `file` (and its cache view): media
    /// corruption for negative tests.
    pub fn flip_bit(&self, file: usize, offset: usize, bit: u8) -> Result<(), SimIoError> {
        let mut g = self.lock();
        let f = g.files.get_mut(file).ok_or(SimIoError::OutOfRange)?;
        let mask = 1u8 << (bit % 8);
        *f.durable.get_mut(offset).ok_or(SimIoError::OutOfRange)? ^= mask;
        *f.cache.get_mut(offset).ok_or(SimIoError::OutOfRange)? ^= mask;
        Ok(())
    }

    /// Copy of the durable media of `file`.
    pub fn durable_image(&self, file: usize) -> Option<Vec<u8>> {
        self.lock().files.get(file).map(|f| f.durable.clone())
    }

    /// 64-bit FNV-1a fingerprint of every file's durable media (determinism checks).
    pub fn digest(&self) -> u64 {
        let g = self.lock();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for f in &g.files {
            for &b in &f.durable {
                h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(seed: u64, faults: FaultPlan) -> SimBlockDevice {
        SimBlockDevice::new(
            SimBlockConfig {
                files: 2,
                file_len: 4096,
                sector: 512,
            },
            DstRng::new(seed),
            Trace::new(),
            faults,
        )
    }

    #[test]
    fn flushed_sectors_survive_and_unflushed_resolve_per_sector() {
        let d = dev(1, FaultPlan::none());
        d.write(0, 0, &[7u8; 1024]).unwrap();
        d.flush(0).unwrap();
        d.write(0, 1024, &[9u8; 2048]).unwrap();
        d.write(1, 0, &[5u8; 512]).unwrap();
        assert_eq!(d.dirty_sectors(), 5);
        let r = d.crash();
        assert_eq!(r.dirty_sectors, 5);
        let img = d.durable_image(0).unwrap();
        assert!(img[..1024].iter().all(|&b| b == 7));
        for s in 2..6 {
            let sec = &img[s * 512..(s + 1) * 512];
            assert!(sec.iter().all(|&b| b == 9) || sec.iter().all(|&b| b == 0));
        }
        let mut buf = [0u8; 1024];
        d.read(0, 0, &mut buf).unwrap();
        assert_eq!(buf, [7u8; 1024]);
        assert_eq!(d.dirty_sectors(), 0);
    }

    #[test]
    fn same_seed_same_media() {
        let run = |seed| {
            let d = dev(seed, FaultPlan::none().rate(Fault::TornWrite, 1, 1));
            for i in 0..8 {
                d.write(
                    i % 2,
                    (i * 512) % 3072,
                    &[u8::try_from(i).unwrap_or(0) + 1; 700],
                )
                .unwrap();
            }
            d.crash();
            d.digest()
        };
        assert_eq!(run(42), run(42));
    }

    #[test]
    fn out_of_range_is_an_error() {
        let d = dev(3, FaultPlan::none());
        assert_eq!(d.write(0, 4000, &[1; 200]), Err(SimIoError::OutOfRange));
        assert_eq!(d.write(2, 0, &[1; 1]), Err(SimIoError::OutOfRange));
        assert_eq!(d.flip_bit(0, 4096, 0), Err(SimIoError::OutOfRange));
    }

    #[test]
    fn sector_transfers_must_be_aligned() {
        let d = dev(4, FaultPlan::none());
        assert_eq!(
            d.write_sectors(0, 100, &[1; 512]),
            Err(SimIoError::Misaligned)
        );
        assert_eq!(
            d.write_sectors(0, 512, &[1; 700]),
            Err(SimIoError::Misaligned)
        );
        assert_eq!(d.counters().0, 0, "a refused transfer writes nothing");
        d.write_sectors(0, 512, &[1; 1024]).unwrap();
        let mut buf = [0u8; 512];
        assert_eq!(d.read_sectors(0, 1, &mut buf), Err(SimIoError::Misaligned));
        d.read_sectors(0, 1024, &mut buf).unwrap();
        assert_eq!(buf, [1u8; 512]);
    }
}
