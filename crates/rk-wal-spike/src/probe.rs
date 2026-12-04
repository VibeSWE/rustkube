//! Startup hardware sync-mode probe.
//!
//! **Algorithm (the contract `rk-wal` implements at every start-up):**
//! 0. Refuse to certify anything on a **volatile** filesystem (`tmpfs`, `ramfs`) unless the
//!    caller explicitly opts in with [`ProbeConfig::allow_volatile`] (in-memory tests only), and
//!    refuse `iterations == 0` (`InvalidInput`): zero samples must never read as "durable".
//! 1. In the (already `FS_NOCOW_FL`-marked) WAL directory create a **uniquely named, private**
//!    probe file (`.rk-wal-probe-<pid>-<random>-<n>`, `0o600`,
//!    `O_CREAT | O_EXCL | O_NOFOLLOW`) zero-filled to `(warmup + iterations) × 4 KiB` — same
//!    filesystem, same NOCOW inheritance, same LUKS/dm stack and same extent state as a real
//!    recycled segment. An RAII guard unlinks exactly that file on every exit path (including
//!    `ENOSPC` during preallocation), so concurrent probes never collide or delete each
//!    other's files and no probe file is ever leaked.
//! 2. For each [`SyncMode`] in preference order (`RWF_DSYNC` → `O_DSYNC` → `O_DIRECT` +
//!    `fdatasync` → buffered + `fdatasync`):
//!    * `open` failure (`EINVAL` for `O_DIRECT`) → [`ProbeOutcome::OpenRejected`];
//!    * any write/sync failure (`EOPNOTSUPP` for `RWF_DSYNC` on pre-4.7 kernels, `EINVAL` for a
//!      misaligned dm/LUKS sector size) → [`ProbeOutcome::WriteRejected`];
//!    * `warmup` untimed + `iterations` timed sequential 4 KiB epoch-tagged frames, each
//!      followed by that mode's durability barrier;
//!    * read every frame back through an independent *buffered* fd and fully validate it
//!      (magic, CRC32C, mode-specific epoch, seq). Any mismatch → [`ProbeOutcome::VerifyFailed`].
//!      This is a **coherency check** (it catches stacks that silently drop `O_DIRECT` writes
//!      or serve stale page-cache data), **not** a power-loss durability proof: only a real
//!      power cut can prove that. "Durable" below means "the syscall contract for durability
//!      completed without error and the data reads back coherently".
//! 3. [`select_mode`]: among durable modes take the lowest p50; every mode whose p50 is within
//!    `tie_tolerance_pct` of that best **and** whose p99 is no worse than 2× the best mode's
//!    p99 is a candidate; pick the first candidate in preference order. Preference breaks ties
//!    toward `RWF_DSYNC` because it needs one syscall and lets the block layer issue a
//!    per-write FUA when the device advertises one, instead of flushing the whole device cache.
//!    The probe only selects the **fastest syscall strategy on this stack**; whether the device
//!    honours native FUA is block-layer evidence (`/sys/block/<dev>/queue/fua`, the dm table)
//!    that the probe does not and cannot observe.
//! 4. If nothing is durable the WAL refuses to start (`ErrorKind::Unsupported`): there is no
//!    non-durable fallback. Buffered + `fdatasync` works on every POSIX filesystem, so in
//!    practice this only fires on a read-only or broken volume.
//! 5. The probe file is deleted; the selected mode and every probe line are logged once.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::frame::{BLOCK, Expect, decode_frame, encode_frame};
use crate::io::{
    AlignedBuf, DirInfo, DurableFile, FsKind, NocowIntent, SyncMode, create_private_file,
    prepare_wal_dir, zero_fill_new,
};
use crate::stats::LatencyStats;

/// Name prefix of probe files (`.rk-wal-probe-<pid>-<nonce>-<n>`).
pub const PROBE_FILE_PREFIX: &str = ".rk-wal-probe-";

/// Probe knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Untimed writes per mode.
    pub warmup: usize,
    /// Timed writes per mode.
    pub iterations: usize,
    /// p50 band (percent) inside which preference order wins.
    pub tie_tolerance_pct: u64,
    /// Permit probing a volatile filesystem (`tmpfs`/`ramfs`). **Default `false`**: only
    /// in-memory unit tests may set it; a production WAL must never be certified on RAM.
    pub allow_volatile: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            warmup: 8,
            iterations: 64,
            tie_tolerance_pct: 15,
            allow_volatile: false,
        }
    }
}

/// Pre-flight checks (step 0 of the module docs): `iterations > 0`, and no volatile
/// filesystem unless `allow_volatile`.
pub fn check_probe_preconditions(fs: FsKind, cfg: &ProbeConfig) -> io::Result<()> {
    if cfg.iterations == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe iterations must be > 0",
        ));
    }
    if fs.is_volatile() && !cfg.allow_volatile {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volatile filesystem (tmpfs/ramfs) cannot host a durable WAL",
        ));
    }
    Ok(())
}

/// RAII owner of one uniquely named probe file: unlinks exactly that path on drop.
#[derive(Debug)]
pub struct ProbeFile {
    path: PathBuf,
}

impl ProbeFile {
    /// Creates a new private, uniquely named, zero-filled probe file of `len` bytes in `dir`.
    /// On any failure (including `ENOSPC` while filling) the file is already removed.
    pub fn create(dir: &Path, len: u64, want_nocow: bool) -> io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut nonce = [0u8; 8];
        // Best effort: pid + process-local counter already make the name unique per host; the
        // random part only guards against pid reuse across containers sharing the volume.
        #[allow(clippy::let_underscore_must_use)]
        let _ = rustix::rand::getrandom(&mut nonce[..], rustix::rand::GetRandomFlags::empty());
        let path = dir.join(format!(
            "{PROBE_FILE_PREFIX}{}-{:016x}-{}",
            std::process::id(),
            u64::from_le_bytes(nonce),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut f = create_private_file(&path)?;
        // From here on the guard owns the path, so every error below unlinks it.
        let guard = Self { path };
        let intent = if want_nocow {
            NocowIntent::Set
        } else {
            NocowIntent::Clear
        };
        zero_fill_new(&mut f, len, intent)?;
        Ok(guard)
    }

    /// The probe file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ProbeFile {
    fn drop(&mut self) {
        // Best-effort cleanup of probe file on Drop.
        drop(fs::remove_file(&self.path));
    }
}

/// Result of probing one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Durable and verified, with its single-writer latency.
    Durable(LatencyStats),
    /// `open(2)` rejected the flags (errno).
    OpenRejected(i32),
    /// A write or barrier failed (errno, or `-1` when the error carried none).
    WriteRejected(i32),
    /// Read-back validation failed.
    VerifyFailed,
}

/// Full probe report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    /// Filesystem / NOCOW of the probed directory.
    pub dir: DirInfo,
    /// Per-mode results in preference order.
    pub results: Vec<(SyncMode, ProbeOutcome)>,
    /// Selected mode.
    pub selected: SyncMode,
}

fn errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(-1)
}

/// Pure selection rule (see module docs, step 3).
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
    let (_, best) = durable().min_by_key(|(m, s)| (s.p50, *m))?;
    let p50_cap = best
        .p50
        .saturating_add(best.p50.saturating_mul(tie_tolerance_pct) / 100);
    let p99_cap = best.p99.saturating_mul(2);
    durable()
        .filter(|(_, s)| s.p50 <= p50_cap && s.p99 <= p99_cap)
        .map(|(m, _)| m)
        .min()
}

fn probe_one(path: &Path, mode: SyncMode, cfg: &ProbeConfig, buf: &mut AlignedBuf) -> ProbeOutcome {
    let file = match DurableFile::open(path, mode) {
        Ok(f) => f,
        Err(e) => return ProbeOutcome::OpenRejected(errno(&e)),
    };
    let epoch = mode as u64 + 1;
    let total = cfg.warmup.saturating_add(cfg.iterations);
    let mut payload = Vec::with_capacity(512);
    if crate::frame::push_record(&mut payload, &[0xA5u8; 508]).is_none() {
        return ProbeOutcome::WriteRejected(-1);
    }
    let mut samples = Vec::with_capacity(cfg.iterations);
    for i in 0..total {
        let Some(n) = encode_frame(buf.as_mut_slice(), epoch, i as u64 + 1, 1, 1, &payload) else {
            return ProbeOutcome::WriteRejected(-1);
        };
        let t = Instant::now();
        let data = buf.as_slice().get(..n).unwrap_or_default();
        if let Err(e) = file.write_durable(data, (i as u64).saturating_mul(BLOCK as u64)) {
            return ProbeOutcome::WriteRejected(errno(&e));
        }
        if i >= cfg.warmup {
            samples.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
    }
    drop(file);
    if !verify(path, epoch, total) {
        return ProbeOutcome::VerifyFailed;
    }
    ProbeOutcome::Durable(LatencyStats::from_samples(&mut samples))
}

fn verify(path: &Path, epoch: u64, total: usize) -> bool {
    let Ok(f) = File::open(path) else {
        return false;
    };
    let mut block = vec![0u8; BLOCK];
    (0..total).all(|i| {
        f.read_exact_at(&mut block, (i as u64).saturating_mul(BLOCK as u64))
            .is_ok()
            && decode_frame(
                &block,
                Expect {
                    epoch,
                    seq: i as u64 + 1,
                    index: 1,
                },
            )
            .is_ok()
    })
}

/// Runs the probe in `dir` (see module docs).
pub fn probe_sync_modes(
    dir: &Path,
    want_nocow: bool,
    cfg: &ProbeConfig,
) -> io::Result<ProbeReport> {
    // Reject zero iterations before touching the filesystem at all.
    if cfg.iterations == 0 {
        check_probe_preconditions(FsKind::Other(0), cfg)?;
    }
    let info = prepare_wal_dir(dir, want_nocow)?;
    check_probe_preconditions(info.fs, cfg)?;
    let total = cfg
        .warmup
        .checked_add(cfg.iterations)
        .and_then(|t| u64::try_from(t).ok())
        .and_then(|t| t.checked_mul(BLOCK as u64))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "probe too large"))?;
    let file = ProbeFile::create(dir, total, want_nocow)?;
    let mut buf = AlignedBuf::zeroed(BLOCK);
    let results: Vec<_> = SyncMode::ALL
        .into_iter()
        .map(|m| (m, probe_one(file.path(), m, cfg, &mut buf)))
        .collect();
    drop(file);
    let selected = select_mode(&results, cfg.tie_tolerance_pct)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no durable sync mode"))?;
    Ok(ProbeReport {
        dir: info,
        results,
        selected,
    })
}
