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

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rustix::fs::{FileType, Mode, OFlags};

use crate::crc32c::crc32c;
use crate::device::{
    DurableFile, FsKind, SyncMode, create_private_file_at, inode_id, unlink_at, zero_fill_new,
};
use crate::error::{Result, WalErrorKind, err};
use crate::frame::{BLOCK, BatchBuf, Expect, WalRecordKind, decode_frame, encode_frame};
use crate::io::AlignedBuf;
use crate::stats::LatencyStats;

/// Name prefix of probe files.
pub const PROBE_FILE_PREFIX: &str = ".rk-wal-probe-";
/// Name of the CRC32C-authenticated sync-mode probe cache inside the WAL directory.
pub const PROBE_CACHE_FILE: &str = ".rk-wal-sync-cache";
const PROBE_CACHE_FILE_CSTR: &CStr = c".rk-wal-sync-cache";
const PROBE_CACHE_TMP_CSTR: &CStr = c".rk-wal-sync-cache.tmp";
const CACHE_MAGIC: [u8; 8] = *b"RKWSCAC1";
const KERNEL_RELEASE_CAP: usize = 64;
const CACHE_LEN: usize = 8 + 4 + 8 + 8 + 8 + 1 + 1 + 2 + 1 + KERNEL_RELEASE_CAP + 4;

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
}

const _: () = assert!(core::mem::size_of::<ProbeConfig>() <= 24);
const _: () = assert!(core::mem::size_of::<ProbeReport>() <= 64);
const _: () = assert!(core::mem::size_of::<ProbeFile>() <= 32);
const _: () = assert!(core::mem::size_of::<ProbeOutcome>() <= 64);

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            warmup: 2,
            iterations: 16,
            tie_tolerance_pct: 15,
            allow_volatile: false,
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

/// Runs the probe in an existing, already prepared WAL directory (an fd whose `flock` the
/// caller holds) on filesystem `fs`, using a persisted CRC32C-authenticated cache keyed on
/// storage + filesystem + kernel + policy identity.
///
/// On a cache hit, the cached [`SyncMode`] is **not** trusted blindly: a fresh 1-block
/// durable write and independent buffered read-back decode (`verify_cached_mode`) still runs
/// before the mode is accepted. Any mismatch, corrupt cache, identity drift, or failed
/// live verification falls back transparently to a full [`probe_in_dir`] and refreshes the
/// cache file (caller `fsync`s `dir`).
///
/// Returns `(report, from_cache)`.
pub fn probe_in_dir_cached(
    dir: BorrowedFd<'_>,
    fs: FsKind,
    want_nocow: bool,
    dir_nocow: Option<bool>,
    cfg: &ProbeConfig,
) -> Result<(ProbeReport, bool)> {
    check_probe_preconditions(fs, cfg)?;
    let key = ProbeCacheKey::from_dir(dir, fs, want_nocow, dir_nocow, cfg);
    if let Some(ref k) = key {
        if let Some(cached_mode) = read_probe_cache(dir, k) {
            if let Some(stats) = verify_cached_mode(dir, cached_mode, want_nocow) {
                let rep = ProbeReport {
                    fs,
                    results: vec![(cached_mode, ProbeOutcome::Durable(stats))],
                    selected: cached_mode,
                };
                return Ok((rep, true));
            }
        }
    }
    let rep = probe_in_dir(dir, fs, want_nocow, cfg)?;
    if let Some(ref k) = key {
        let _ignored = write_probe_cache(dir, k, rep.selected);
    }
    Ok((rep, false))
}

/// Storage, filesystem, kernel, and policy identity that gates probe cache reuse.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeCacheKey {
    fs_magic: u32,
    fs_id: u64,
    st_dev: u64,
    tie_tolerance_pct: u64,
    flags: u8,
    kernel_len: u8,
    kernel_release: [u8; KERNEL_RELEASE_CAP],
}

impl ProbeCacheKey {
    fn from_dir(
        dir: BorrowedFd<'_>,
        fs: FsKind,
        want_nocow: bool,
        dir_nocow: Option<bool>,
        cfg: &ProbeConfig,
    ) -> Option<Self> {
        let st = rustix::fs::fstat(dir).ok()?;
        let st_dev = inode_id(&st).0;
        let fs_id = rustix::fs::fstatvfs(dir).ok()?.f_fsid;
        let (kernel_len, kernel_release) = read_kernel_release()?;
        let flags = pack_cache_flags(want_nocow, cfg.allow_volatile, dir_nocow);
        Some(Self {
            fs_magic: fs.to_magic(),
            fs_id,
            st_dev,
            tie_tolerance_pct: cfg.tie_tolerance_pct,
            flags,
            kernel_len,
            kernel_release,
        })
    }

    fn encode_with_mode(&self, selected: SyncMode) -> [u8; CACHE_LEN] {
        let mut buf = [0u8; CACHE_LEN];
        let mut pos = 0usize;
        {
            let mut push = |bytes: &[u8]| {
                if let Some(dst) = buf.get_mut(pos..pos + bytes.len()) {
                    dst.copy_from_slice(bytes);
                }
                pos += bytes.len();
            };
            push(&CACHE_MAGIC);
            push(&self.fs_magic.to_le_bytes());
            push(&self.fs_id.to_le_bytes());
            push(&self.st_dev.to_le_bytes());
            push(&self.tie_tolerance_pct.to_le_bytes());
            push(&[self.flags, selected.to_u8(), 0, 0, self.kernel_len]);
            push(&self.kernel_release);
        }
        let checksum = crc32c(buf.get(..pos).unwrap_or_default());
        if let Some(dst) = buf.get_mut(pos..pos + 4) {
            dst.copy_from_slice(&checksum.to_le_bytes());
        }
        buf
    }

    fn decode_matching(&self, raw: &[u8; CACHE_LEN]) -> Option<SyncMode> {
        let payload = raw.get(..CACHE_LEN - 4)?;
        let stored_crc = u32::from_le_bytes(raw.get(CACHE_LEN - 4..CACHE_LEN)?.try_into().ok()?);
        if crc32c(payload) != stored_crc {
            return None;
        }
        if raw.get(..8)? != CACHE_MAGIC {
            return None;
        }
        let fs_magic = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?);
        let fs_id = u64::from_le_bytes(raw.get(12..20)?.try_into().ok()?);
        let st_dev = u64::from_le_bytes(raw.get(20..28)?.try_into().ok()?);
        let tie_tolerance_pct = u64::from_le_bytes(raw.get(28..36)?.try_into().ok()?);
        let flags = *raw.get(36)?;
        let selected = SyncMode::from_u8(*raw.get(37)?)?;
        let reserved = raw.get(38..40)?;
        let kernel_len = *raw.get(40)?;
        let kernel_release = raw.get(41..41 + KERNEL_RELEASE_CAP)?;
        if reserved != [0, 0]
            || fs_magic != self.fs_magic
            || fs_id != self.fs_id
            || st_dev != self.st_dev
            || tie_tolerance_pct != self.tie_tolerance_pct
            || flags != self.flags
            || kernel_len != self.kernel_len
            || kernel_release != self.kernel_release
        {
            return None;
        }
        Some(selected)
    }
}

fn pack_cache_flags(want_nocow: bool, allow_volatile: bool, dir_nocow: Option<bool>) -> u8 {
    let mut f = 0u8;
    if want_nocow {
        f |= 1 << 0;
    }
    if allow_volatile {
        f |= 1 << 1;
    }
    let dn = match dir_nocow {
        None => 0u8,
        Some(false) => 1u8,
        Some(true) => 2u8,
    };
    f | (dn << 2)
}

fn read_kernel_release() -> Option<(u8, [u8; KERNEL_RELEASE_CAP])> {
    let raw = std::fs::read("/proc/sys/kernel/osrelease").ok()?;
    let mut trimmed = raw.as_slice();
    while let Some(rest) = trimmed
        .strip_suffix(b"\n")
        .or_else(|| trimmed.strip_suffix(b"\r"))
    {
        trimmed = rest;
    }
    if trimmed.is_empty() {
        return None;
    }
    let n = trimmed.len().min(KERNEL_RELEASE_CAP);
    let mut out = [0u8; KERNEL_RELEASE_CAP];
    out.get_mut(..n)?.copy_from_slice(trimmed.get(..n)?);
    let len = u8::try_from(n).ok()?;
    Some((len, out))
}

fn read_probe_cache(dir: BorrowedFd<'_>, key: &ProbeCacheKey) -> Option<SyncMode> {
    let fd = rustix::fs::openat(
        dir,
        PROBE_CACHE_FILE_CSTR,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if !FileType::from_raw_mode(st.st_mode).is_file() {
        return None;
    }
    if u64::try_from(st.st_size).ok()? != CACHE_LEN as u64 {
        return None;
    }
    let mut file = File::from(fd);
    let mut raw = [0u8; CACHE_LEN];
    file.read_exact(&mut raw).ok()?;
    key.decode_matching(&raw)
}

fn write_probe_cache(dir: BorrowedFd<'_>, key: &ProbeCacheKey, selected: SyncMode) -> Result<()> {
    let bytes = key.encode_with_mode(selected);
    let _ignored = unlink_at(dir, PROBE_CACHE_TMP_CSTR);
    let write_res = (|| -> Result<()> {
        let mut f = create_private_file_at(dir, PROBE_CACHE_TMP_CSTR)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ignored = unlink_at(dir, PROBE_CACHE_TMP_CSTR);
        return Err(e);
    }
    if let Err(e) = rustix::fs::renameat(dir, PROBE_CACHE_TMP_CSTR, dir, PROBE_CACHE_FILE_CSTR) {
        let _ignored = unlink_at(dir, PROBE_CACHE_TMP_CSTR);
        return Err(e.into());
    }
    Ok(())
}

/// Live 1-block durable write + independent buffered read-back validation of a cached
/// [`SyncMode`]. Returns `Some(stats)` only if open, durable write, and full frame decode
/// (magic, CRC32C, epoch, seq) all succeed.
fn verify_cached_mode(
    dir: BorrowedFd<'_>,
    mode: SyncMode,
    want_nocow: bool,
) -> Option<LatencyStats> {
    let probe = ProbeFile::create(dir, BLOCK as u64, want_nocow).ok()?;
    let mut buf = AlignedBuf::zeroed(BLOCK);
    let cfg = ProbeConfig {
        warmup: 0,
        iterations: 1,
        tie_tolerance_pct: 15,
        allow_volatile: true,
    };
    match probe_one(&probe, mode, &cfg, &mut buf) {
        ProbeOutcome::Durable(stats) => Some(stats),
        ProbeOutcome::OpenRejected(_)
        | ProbeOutcome::WriteRejected(_)
        | ProbeOutcome::VerifyFailed => None,
    }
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
