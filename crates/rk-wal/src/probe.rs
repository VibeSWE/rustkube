//! Start-up sync-mode probe (runs inside [`crate::LinuxDirectStore`]'s prepare step on every
//! start unless the mode is fixed).
//!
//! 0. Refuse a **volatile** filesystem (`tmpfs`, `ramfs`) unless
//!    [`ProbeConfig::allow_volatile`] ([`WalErrorKind::VolatileFs`]), and refuse
//!    `iterations == 0` ([`WalErrorKind::InvalidConfig`]): zero samples never read as durable.
//! 1. In the (already `FS_NOCOW_FL`-marked, **`flock`ed**) WAL directory create — relative to
//!    the directory fd — a **uniquely named, private** probe file
//!    (`.rk-wal-probe-<pid>-<random>-<n>`, `0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW`),
//!    zero-filled to `(warmup + iterations) × 4 KiB`: same filesystem, NOCOW inheritance,
//!    dm/LUKS stack and extent state as a real segment. An RAII guard ([`ProbeFile`]) unlinks
//!    exactly that entry on every exit path (including `ENOSPC`); a probe killed before its
//!    guard ran leaves a file that the next [`crate::LinuxDirectStore`] open removes
//!    ([`crate::device::sweep_stale_probes`], under the same `flock`).
//! 2. For each [`SyncMode`] in preference order: `open` failure → `OpenRejected`; write or
//!    barrier failure → `WriteRejected`; otherwise `warmup` untimed + `iterations` timed 4 KiB
//!    epoch-tagged v2 frames, each followed by the mode's durability barrier; then read every
//!    frame back through an independent buffered fd and fully validate it (magic, CRC32C,
//!    epoch, seq). A mismatch → `VerifyFailed`. This is a **coherency** check (it catches
//!    stacks that silently drop `O_DIRECT` writes or serve stale page-cache data), not a
//!    power-loss proof.
//! 3. [`select_mode`]: every durable mode whose p50 is within `tie_tolerance_pct` of the
//!    lowest p50 is in the band; band members with p99 ≤ 2× the band's lowest p99 are
//!    candidates (never empty); the first candidate in preference order is picked (ties go
//!    to `RWF_DSYNC`: one syscall, per-write FUA).
//! 4. Nothing durable → [`WalErrorKind::NoDurableMode`]: there is no non-durable fallback.

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rustix::fs::{Mode, OFlags};

use crate::device::{
    DurableFile, FsKind, SyncMode, create_private_file_at, unlink_at, zero_fill_new,
};
use crate::error::{Result, WalErrorKind, err};
use crate::frame::{BLOCK, BatchBuf, Expect, WalRecordKind, decode_frame, encode_frame};
use crate::io::AlignedBuf;
use crate::probe_cache::{CHECK_ITERATIONS, CHECK_WARMUP, ProbeCache};
use crate::stats::LatencyStats;

/// Name prefix of probe files.
pub const PROBE_FILE_PREFIX: &str = ".rk-wal-probe-";

/// Probe knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Untimed writes per mode.
    pub warmup: u32,
    /// Timed writes per mode.
    pub iterations: u32,
    /// p50 band (percent) inside which preference order wins.
    pub tie_tolerance_pct: u64,
    /// Permit a volatile filesystem (in-memory tests only).
    pub allow_volatile: bool,
    /// Reuse of a persisted pick ([`crate::probe_cache`]); the per-start coherency check
    /// of a reused mode always runs.
    pub cache: ProbeCache,
}

const _: () = assert!(core::mem::size_of::<ProbeConfig>() <= 24);
const _: () = assert!(core::mem::size_of::<ProbeReport>() <= 64);
const _: () = assert!(core::mem::size_of::<ProbeFile>() <= 32);
const _: () = assert!(core::mem::size_of::<ProbeOutcome>() <= 64);

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            warmup: 8,
            iterations: 64,
            tie_tolerance_pct: 15,
            allow_volatile: false,
            cache: ProbeCache::Use,
        }
    }
}

/// Step-0 checks.
pub fn check_probe_preconditions(fs: FsKind, cfg: &ProbeConfig) -> Result<()> {
    if cfg.iterations == 0 {
        return Err(err(
            WalErrorKind::InvalidConfig,
            "probe iterations must be > 0",
        ));
    }
    if fs.is_volatile() && !cfg.allow_volatile {
        return Err(err(
            WalErrorKind::VolatileFs,
            "volatile filesystem (tmpfs/ramfs) cannot host a durable WAL",
        ));
    }
    Ok(())
}

/// RAII owner of one uniquely named probe file inside a directory fd: unlinks exactly that
/// entry (relative to the same fd) on drop.
#[derive(Debug)]
pub struct ProbeFile {
    dir: OwnedFd,
    name: CString,
}

impl ProbeFile {
    /// Creates a private, uniquely named, zero-filled probe file of `len` bytes in the
    /// directory `dir` (relative to the fd; the fd is duplicated for the guard).
    pub fn create(dir: BorrowedFd<'_>, len: u64, want_nocow: bool) -> Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut nonce = [0u8; 8];
        // Best effort: pid + counter are unique per host; the random part guards pid reuse
        // across containers sharing the volume.
        let _ignored =
            rustix::rand::getrandom(&mut nonce[..], rustix::rand::GetRandomFlags::empty());
        let name = CString::new(format!(
            "{PROBE_FILE_PREFIX}{}-{:016x}-{}",
            std::process::id(),
            u64::from_le_bytes(nonce),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ))
        .map_err(|_e| err(WalErrorKind::InvalidConfig, "probe name contains NUL"))?;
        let dir = dir.try_clone_to_owned()?;
        let mut f = create_private_file_at(dir.as_fd(), &name)?;
        let guard = Self { dir, name };
        zero_fill_new(&mut f, len, want_nocow)?;
        Ok(guard)
    }

    /// The directory holding the probe file.
    #[must_use]
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    /// The probe file's entry name.
    #[must_use]
    pub fn name(&self) -> &core::ffi::CStr {
        &self.name
    }
}

impl Drop for ProbeFile {
    fn drop(&mut self) {
        drop(unlink_at(self.dir.as_fd(), &self.name));
    }
}

/// Result of probing one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Durable and verified, with its single-writer latency.
    Durable(LatencyStats),
    /// `open(2)` rejected the flags (errno, `-1` when unknown).
    OpenRejected(i32),
    /// A write or barrier failed (errno, `-1` when unknown).
    WriteRejected(i32),
    /// Read-back validation failed.
    VerifyFailed,
}

/// Full probe report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    /// Filesystem of the probed directory.
    pub fs: FsKind,
    /// Per-mode results in preference order.
    pub results: Vec<(SyncMode, ProbeOutcome)>,
    /// Selected mode.
    pub selected: SyncMode,
}

/// Pure selection rule (module docs, step 3).
#[must_use]
pub fn select_mode(
    results: &[(SyncMode, ProbeOutcome)],
    tie_tolerance_pct: u64,
) -> Option<SyncMode> {
    let durable = || {
        results.iter().filter_map(|(m, o)| match o {
            ProbeOutcome::Durable(s) => Some((*m, *s)),
            _ => None,
        })
    };
    let best_p50 = durable().map(|(_, s)| s.p50).min()?;
    let p50_cap = best_p50.saturating_add(best_p50.saturating_mul(tie_tolerance_pct) / 100);
    let band = || durable().filter(move |(_, s)| s.p50 <= p50_cap);
    // The band always holds the lowest-p50 mode, and its lowest-p99 member passes its own
    // guard, so a durable result always yields a pick.
    let p99_cap = band().map(|(_, s)| s.p99).min()?.saturating_mul(2);
    band()
        .filter(|(_, s)| s.p99 <= p99_cap)
        .map(|(m, _)| m)
        .min()
}

fn probe_one(
    probe: &ProbeFile,
    mode: SyncMode,
    cfg: &ProbeConfig,
    buf: &mut AlignedBuf,
) -> ProbeOutcome {
    let file = match DurableFile::open_at(probe.dir(), probe.name(), mode) {
        Ok(f) => f,
        Err(e) => return ProbeOutcome::OpenRejected(e.raw_os_error().unwrap_or(-1)),
    };
    let epoch = mode as u64 + 1;
    let total = cfg.warmup.saturating_add(cfg.iterations);
    let mut batch = BatchBuf::with_capacity(512);
    if !batch.push(WalRecordKind::Entry, &[0xA5u8; 508]) {
        return ProbeOutcome::WriteRejected(-1);
    }
    let mut samples = Vec::with_capacity(usize::try_from(cfg.iterations).unwrap_or(0));
    // PERF-ALLOW(durable-write-in-loop): startup sync-mode latency probe intentionally times individual durable writes.
    for i in 0..total {
        let seq = u64::from(i) + 1;
        let Some(n) = encode_frame(buf.as_mut_slice(), epoch, seq, 1, 1, batch.as_bytes()) else {
            return ProbeOutcome::WriteRejected(-1);
        };
        let data = buf.as_slice().get(..n).unwrap_or_default();
        let t = Instant::now();
        if let Err(e) = file.write_durable(data, u64::from(i) * BLOCK as u64) {
            return ProbeOutcome::WriteRejected(e.raw_os_error().unwrap_or(-1));
        }
        if i >= cfg.warmup {
            samples.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
    }
    drop(file);
    if !verify(probe, epoch, total) {
        return ProbeOutcome::VerifyFailed;
    }
    ProbeOutcome::Durable(LatencyStats::from_samples(&mut samples))
}

fn verify(probe: &ProbeFile, epoch: u64, total: u32) -> bool {
    let Ok(fd) = rustix::fs::openat(
        probe.dir(),
        probe.name(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let f = File::from(fd);
    let mut block = [0u8; BLOCK];
    (0..total).all(|i| {
        let expect = Expect {
            epoch,
            seq: u64::from(i) + 1,
            index: 1,
        };
        f.read_exact_at(&mut block, u64::from(i) * BLOCK as u64)
            .is_ok()
            && decode_frame(&block, expect).is_ok()
    })
}

/// Runs the probe in an existing, already prepared WAL directory (an fd whose `flock` the
/// caller holds) on filesystem `fs`.
pub fn probe_in_dir(
    dir: BorrowedFd<'_>,
    fs: FsKind,
    want_nocow: bool,
    cfg: &ProbeConfig,
) -> Result<ProbeReport> {
    check_probe_preconditions(fs, cfg)?;
    let total = u64::from(cfg.warmup.saturating_add(cfg.iterations)) * BLOCK as u64;
    let file = ProbeFile::create(dir, total, want_nocow)?;
    let mut buf = AlignedBuf::zeroed(BLOCK);
    let mut results = Vec::with_capacity(SyncMode::ALL.len());
    for m in SyncMode::ALL {
        results.push((m, probe_one(&file, m, cfg, &mut buf)));
    }
    drop(file);
    let selected = select_mode(&results, cfg.tie_tolerance_pct).ok_or_else(|| {
        err(
            WalErrorKind::NoDurableMode,
            "no durable sync mode on this volume",
        )
    })?;
    Ok(ProbeReport {
        fs,
        results,
        selected,
    })
}

/// The per-start **coherency check** of one (cached) mode: the same durable-write +
/// independent read-back validation as one probe step, with [`CHECK_WARMUP`] untimed and
/// [`CHECK_ITERATIONS`] timed 4 KiB frames, in a fresh private probe file in `dir` (an fd
/// whose `flock` the caller holds). [`ProbeOutcome::Durable`] means every frame was written
/// with `mode`'s durability barrier and read back intact.
pub fn check_mode(
    dir: BorrowedFd<'_>,
    fs: FsKind,
    want_nocow: bool,
    mode: SyncMode,
    allow_volatile: bool,
) -> Result<ProbeOutcome> {
    let cfg = ProbeConfig {
        warmup: CHECK_WARMUP,
        iterations: CHECK_ITERATIONS,
        allow_volatile,
        ..ProbeConfig::default()
    };
    check_probe_preconditions(fs, &cfg)?;
    let total = u64::from(cfg.warmup.saturating_add(cfg.iterations)) * BLOCK as u64;
    let file = ProbeFile::create(dir, total, want_nocow)?;
    let mut buf = AlignedBuf::zeroed(BLOCK);
    Ok(probe_one(&file, mode, &cfg, &mut buf))
}

/// Standalone probe: creates `dir` durably, takes the same non-blocking exclusive `flock` a
/// [`crate::LinuxDirectStore`] holds ([`WalErrorKind::Locked`] while a WAL is open there, so
/// the store's stale-probe sweep can never remove a live probe file), applies `FS_NOCOW_FL`
/// when `want_nocow`, then [`probe_in_dir`].
pub fn probe_sync_modes(dir: &Path, want_nocow: bool, cfg: &ProbeConfig) -> Result<ProbeReport> {
    if cfg.iterations == 0 {
        return Err(err(
            WalErrorKind::InvalidConfig,
            "probe iterations must be > 0",
        ));
    }
    crate::device::create_dir_durable(dir)?;
    let d = crate::device::open_dir(dir)?;
    crate::device::lock_exclusive(&d)?;
    let fs = crate::device::fs_kind(&d)?;
    check_probe_preconditions(fs, cfg)?;
    if want_nocow {
        let _ = crate::device::set_nocow(&d);
    }
    probe_in_dir(d.as_fd(), fs, want_nocow, cfg)
}
