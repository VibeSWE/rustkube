//! Persisted start-up sync-mode pick (`.rk-wal-sync-cache` in the WAL directory).
//!
//! The start-up probe ([`crate::probe`]) does two separate jobs:
//!
//! 1. **Coherency:** a mode whose durable writes do not read back exactly (a stack that
//!    silently drops `O_DIRECT` writes or serves stale page-cache data) is never selected.
//! 2. **Timing:** among the coherent, durable modes, pick the fastest (`select_mode`).
//!
//! Only job 2 is cached. Job 1 runs on **every** start: before a cached mode is used, the
//! store writes [`CHECK_WARMUP`]` + `[`CHECK_ITERATIONS`] epoch-tagged frames with exactly that
//! mode, each followed by the mode's durability barrier, and validates every frame read back
//! through an independent buffered fd ([`crate::probe::check_mode`]). Any failure falls back to
//! the full probe and rewrites the cache.
//!
//! **Durability is unchanged by construction:** every [`SyncMode`] the probe can select
//! acknowledges a write only after its durability barrier, whichever one is picked, so the
//! cache can only change *which* durable mode runs, never *whether* writes are durable.
//!
//! **Identity** (any difference is a miss, so the full probe runs): the cache format version,
//! the set of modes, the probe knobs, the filesystem magic, `statvfs` `f_fsid` and mount
//! flags, the WAL directory's `st_dev` and inode (a restored, copied or recreated directory
//! re-probes), the requested and effective `FS_NOCOW_FL`, the backing block queue's
//! `write_cache` / `fua` / block sizes / `rotational` (when `/sys/dev/block` exposes them) and
//! the running kernel release.
//!
//! **File:** small text (`key=value` lines) ending in a `crc32c=` trailer over everything
//! before it. It is written as [`CACHE_TMP_NAME`] (which starts with
//! [`crate::probe::PROBE_FILE_PREFIX`], so the stale-probe sweep removes a torn leftover),
//! `fsync`ed and renamed over [`CACHE_FILE_NAME`]; the store's unconditional directory `fsync`
//! that follows persists the rename. A missing, torn, corrupt, foreign or stale file is a
//! cache **miss**, never an error, and a failed cache write never fails the open.
//!
//! **Forcing a full probe:** delete `.rk-wal-sync-cache` from the WAL directory while the
//! server is stopped (or open with [`ProbeCache::Refresh`]); the next start probes and
//! persists the new pick.

use std::ffi::CStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::BorrowedFd;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::device::{FsKind, SyncMode, create_private_file_at, unlink_at};
use crate::probe::{ProbeConfig, ProbeOutcome, ProbeReport};

/// Cache file name inside the WAL directory.
pub const CACHE_FILE_NAME: &CStr = c".rk-wal-sync-cache";
/// Temporary name while writing (prefix shared with probe files: swept on the next open).
pub const CACHE_TMP_NAME: &CStr = c".rk-wal-probe-cache.tmp";
/// Untimed writes of the per-start coherency check of a cached mode.
pub const CHECK_WARMUP: u32 = 2;
/// Timed writes of the per-start coherency check of a cached mode.
pub const CHECK_ITERATIONS: u32 = 14;

const HEADER: &str = "rk-wal-sync-cache v1";
/// Upper bound on the cache file size (a valid one is well under 1 KiB).
const MAX_LEN: u64 = 4096;

/// Whether the probe may reuse a persisted pick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProbeCache {
    /// Reuse a matching cached pick after the per-start coherency check; write the cache
    /// after every full probe (production default).
    #[default]
    Use,
    /// Ignore any cached pick, run the full probe and rewrite the cache.
    Refresh,
    /// Never read or write the cache file.
    Off,
}

/// Identity field whose change invalidated a cached pick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityField {
    /// The set (or order) of sync modes changed.
    Modes,
    /// The probe knobs changed.
    Probe,
    /// Filesystem type.
    Fs,
    /// `statvfs` `f_fsid`.
    Fsid,
    /// `statvfs` mount flags.
    MountFlags,
    /// `st_dev` of the WAL directory.
    Device,
    /// Inode of the WAL directory.
    DirInode,
    /// Requested or effective `FS_NOCOW_FL`.
    Nocow,
    /// Block queue attributes (write cache, FUA, block sizes, rotational).
    Queue,
    /// Kernel release.
    Kernel,
}

impl IdentityField {
    /// Short label (the `key` in the cache file).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Modes => "modes",
            Self::Probe => "probe",
            Self::Fs => "fs",
            Self::Fsid => "fsid",
            Self::MountFlags => "mount_flags",
            Self::Device => "dev",
            Self::DirInode => "dir_ino",
            Self::Nocow => "nocow",
            Self::Queue => "queue",
            Self::Kernel => "kernel",
        }
    }

    const ALL: [Self; 10] = [
        Self::Modes,
        Self::Probe,
        Self::Fs,
        Self::Fsid,
        Self::MountFlags,
        Self::Device,
        Self::DirInode,
        Self::Nocow,
        Self::Queue,
        Self::Kernel,
    ];
}

/// Why a cached pick was not used (the full probe ran).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMiss {
    /// No cache file.
    Absent,
    /// The cache file could not be read (errno, `-1` when unknown).
    Unreadable(i32),
    /// Torn, corrupt or foreign content (bad header, CRC, field or mode).
    Corrupt,
    /// The storage identity changed.
    Stale(IdentityField),
    /// The cached mode failed the per-start coherency check.
    CheckFailed(CheckFailure),
    /// [`ProbeCache::Refresh`] was requested.
    Refresh,
}

impl CacheMiss {
    /// Short label for logs.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unreadable(_) => "unreadable",
            Self::Corrupt => "corrupt",
            Self::Stale(_) => "stale",
            Self::CheckFailed(_) => "check_failed",
            Self::Refresh => "refresh",
        }
    }
}

/// How the per-start coherency check of a cached mode failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckFailure {
    /// `open(2)` rejected the mode's flags (errno).
    OpenRejected(i32),
    /// A write or barrier failed (errno).
    WriteRejected(i32),
    /// A frame did not read back intact.
    VerifyFailed,
}

/// What the store did with the cache on this open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheOutcome {
    /// The cache was not consulted (fixed mode, or [`ProbeCache::Off`]).
    #[default]
    NotUsed,
    /// A cached pick was reused after a passing coherency check.
    Hit {
        /// p50 (ns) the full probe measured for this mode when it was cached.
        cached_p50: u64,
        /// p50 (ns) of this start's coherency check.
        check_p50: u64,
    },
    /// The full probe ran.
    Miss(CacheMiss),
}

/// Result of writing the cache after a full probe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheWrite {
    /// No write was attempted.
    #[default]
    NotAttempted,
    /// The new pick was written (and its rename is persisted by the directory `fsync`).
    Stored,
    /// Writing failed (errno, `-1` when unknown); the next open probes again.
    Failed(i32),
}

const _: () = assert!(core::mem::size_of::<CacheOutcome>() <= 24);
const _: () = assert!(core::mem::size_of::<CachedPick>() <= 24);
const _: () = assert!(core::mem::size_of::<StorageIdentity>() <= 24);
const _: () = assert!(core::mem::size_of::<CacheWrite>() <= 8);

/// A cached pick that matched the current identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachedPick {
    /// The mode the full probe selected.
    pub mode: SyncMode,
    /// Its single-writer p50 (ns) at that probe.
    pub p50: u64,
    /// Its single-writer p99 (ns) at that probe.
    pub p99: u64,
}

/// The storage identity a cached pick is bound to, rendered as `(field, value)` pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageIdentity {
    fields: Vec<(IdentityField, String)>,
}

impl StorageIdentity {
    /// Captures the identity of the WAL directory `dir` (filesystem `fs`) for a probe with
    /// `cfg`. `want_nocow` is the requested `FS_NOCOW_FL`, `dir_nocow` the effective one read
    /// back. Anything that cannot be read is recorded as `-` (a later read that succeeds is a
    /// difference, so it re-probes).
    #[must_use]
    pub fn capture(
        dir: BorrowedFd<'_>,
        fs: FsKind,
        want_nocow: bool,
        dir_nocow: Option<bool>,
        cfg: &ProbeConfig,
    ) -> Self {
        let st = rustix::fs::fstat(dir).ok();
        let vfs = rustix::fs::fstatvfs(dir)
            .ok()
            .map(|v| (v.f_fsid, v.f_flag.bits()));
        let dev = st.map(|s| s.st_dev);
        let mut fields = Vec::with_capacity(IdentityField::ALL.len());
        for f in IdentityField::ALL {
            let value = match f {
                IdentityField::Modes => SyncMode::ALL
                    .into_iter()
                    .map(SyncMode::label)
                    .collect::<Vec<_>>()
                    .join(","),
                IdentityField::Probe => format!(
                    "{}/{}/{}",
                    cfg.warmup, cfg.iterations, cfg.tie_tolerance_pct
                ),
                IdentityField::Fs => format!("{}:{:08x}", fs.label(), fs_magic(fs)),
                IdentityField::Fsid => vfs.map_or_else(dash, |(fsid, _)| format!("{fsid:016x}")),
                IdentityField::MountFlags => {
                    vfs.map_or_else(dash, |(_, flags)| format!("{flags:x}"))
                }
                IdentityField::Device => dev.map_or_else(dash, |d| {
                    format!("{}:{}", rustix::fs::major(d), rustix::fs::minor(d))
                }),
                IdentityField::DirInode => st.map_or_else(dash, |s| s.st_ino.to_string()),
                IdentityField::Nocow => format!("{want_nocow}/{}", tri(dir_nocow)),
                IdentityField::Queue => dev.map_or_else(dash, block_queue),
                IdentityField::Kernel => read_small("/proc/sys/kernel/osrelease"),
            };
            fields.push((f, value));
        }
        Self { fields }
    }

    /// The `(field, value)` pairs in file order.
    #[must_use]
    pub fn fields(&self) -> &[(IdentityField, String)] {
        &self.fields
    }

    /// The cache file content for `pick` under this identity.
    #[must_use]
    pub fn render(&self, pick: &CachedPick) -> String {
        let mut body = String::with_capacity(512);
        body.push_str(HEADER);
        body.push('\n');
        for (f, v) in &self.fields {
            body.push_str(f.label());
            body.push('=');
            body.push_str(v);
            body.push('\n');
        }
        body.push_str("mode=");
        body.push_str(pick.mode.label());
        body.push('\n');
        let _ignored = write!(body, "p50_ns={}\np99_ns={}\n", pick.p50, pick.p99);
        let crc = crate::crc32c(body.as_bytes());
        let _ignored = writeln!(body, "crc32c={crc:08x}");
        body
    }
}

fn dash() -> String {
    "-".to_owned()
}

fn tri(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "true",
        Some(false) => "false",
        None => "-",
    }
}

fn fs_magic(fs: FsKind) -> u32 {
    match fs {
        FsKind::Btrfs => 0x9123_683E,
        FsKind::Ext4 => 0xEF53,
        FsKind::Xfs => 0x5846_5342,
        FsKind::Tmpfs => 0x0102_1994,
        FsKind::Ramfs => 0x8584_58F6,
        FsKind::Other(m) => m,
    }
}

/// One trimmed line of a small sysfs / procfs file with control characters replaced, or `-`.
fn read_small(path: &str) -> String {
    let mut s = String::new();
    let ok = File::open(path)
        .and_then(|f| f.take(256).read_to_string(&mut s))
        .is_ok();
    if !ok {
        return dash();
    }
    let v: String = s
        .trim()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if v.is_empty() { dash() } else { v }
}

/// Block queue attributes of the device behind `dev` (the device's own `queue/`, or its
/// parent's for a partition); `-` when `/sys/dev/block` has nothing (e.g. btrfs anonymous
/// devices, masked sysfs in a container).
fn block_queue(dev: u64) -> String {
    let (maj, min) = (rustix::fs::major(dev), rustix::fs::minor(dev));
    if maj == 0 {
        return dash();
    }
    let base = format!("/sys/dev/block/{maj}:{min}");
    let own = format!("{base}/queue");
    let queue = if std::path::Path::new(&own).is_dir() {
        own
    } else {
        format!("{base}/../queue")
    };
    let attrs = [
        "write_cache",
        "fua",
        "logical_block_size",
        "physical_block_size",
        "rotational",
    ];
    let vals: Vec<String> = attrs
        .iter()
        .map(|a| format!("{a}:{}", read_small(&format!("{queue}/{a}"))))
        .collect();
    vals.join(";")
}

/// Reads the cached pick in `dir` and returns it only when the file is intact and its
/// identity equals `id` field by field.
pub fn load(
    dir: BorrowedFd<'_>,
    id: &StorageIdentity,
) -> core::result::Result<CachedPick, CacheMiss> {
    let fd = match rustix::fs::openat(
        dir,
        CACHE_FILE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(CacheMiss::Absent),
        Err(e) => return Err(CacheMiss::Unreadable(e.raw_os_error())),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| CacheMiss::Unreadable(e.raw_os_error()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || !matches!(u64::try_from(st.st_size), Ok(n) if n <= MAX_LEN)
    {
        return Err(CacheMiss::Corrupt);
    }
    let mut text = String::new();
    File::from(fd)
        .take(MAX_LEN)
        .read_to_string(&mut text)
        .map_err(|_e| CacheMiss::Corrupt)?;
    parse(&text, id)
}

/// Parses cache file `text` and returns its pick only when the trailer CRC, the header and
/// every identity field match `id`.
pub fn parse(text: &str, id: &StorageIdentity) -> core::result::Result<CachedPick, CacheMiss> {
    let body_end = text
        .trim_end_matches('\n')
        .rfind('\n')
        .map(|i| i + 1)
        .ok_or(CacheMiss::Corrupt)?;
    let (body, trailer) = (
        text.get(..body_end).ok_or(CacheMiss::Corrupt)?,
        text.get(body_end..).ok_or(CacheMiss::Corrupt)?,
    );
    let want = format!("crc32c={:08x}\n", crate::crc32c(body.as_bytes()));
    if trailer != want {
        return Err(CacheMiss::Corrupt);
    }
    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(CacheMiss::Corrupt);
    }
    for (field, value) in id.fields() {
        let (k, v) = lines
            .next()
            .and_then(|l| l.split_once('='))
            .ok_or(CacheMiss::Corrupt)?;
        if k != field.label() {
            return Err(CacheMiss::Corrupt);
        }
        if v != value {
            return Err(CacheMiss::Stale(*field));
        }
    }
    let mut kv = |key: &str| {
        lines
            .next()
            .and_then(|l| l.split_once('='))
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .ok_or(CacheMiss::Corrupt)
    };
    let mode = SyncMode::from_label(kv("mode")?).ok_or(CacheMiss::Corrupt)?;
    let p50 = kv("p50_ns")?.parse().map_err(|_e| CacheMiss::Corrupt)?;
    let p99 = kv("p99_ns")?.parse().map_err(|_e| CacheMiss::Corrupt)?;
    if lines.next().is_some() {
        return Err(CacheMiss::Corrupt);
    }
    Ok(CachedPick { mode, p50, p99 })
}

/// The pick to cache from a full probe: the selected mode with its measured latency.
#[must_use]
pub fn pick_of(rep: &ProbeReport) -> Option<CachedPick> {
    rep.results.iter().find_map(|(m, o)| match o {
        ProbeOutcome::Durable(s) if *m == rep.selected => Some(CachedPick {
            mode: *m,
            p50: s.p50,
            p99: s.p99,
        }),
        _ => None,
    })
}

/// Writes `pick` for `id` into `dir` (caller holds the directory `flock`): temp file,
/// `fsync`, rename over the old file. The caller's following directory `fsync` persists the
/// rename. Never fails the caller: the outcome is reported.
pub fn store(dir: BorrowedFd<'_>, id: &StorageIdentity, pick: &CachedPick) -> CacheWrite {
    match store_inner(dir, id, pick) {
        Ok(()) => CacheWrite::Stored,
        Err(e) => {
            drop(unlink_at(dir, CACHE_TMP_NAME));
            CacheWrite::Failed(e.raw_os_error().unwrap_or(-1))
        }
    }
}

fn store_inner(dir: BorrowedFd<'_>, id: &StorageIdentity, pick: &CachedPick) -> crate::Result<()> {
    let text = id.render(pick);
    unlink_at(dir, CACHE_TMP_NAME)?;
    let mut f = create_private_file_at(dir, CACHE_TMP_NAME)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    rustix::fs::renameat(dir, CACHE_TMP_NAME, dir, CACHE_FILE_NAME)?;
    rustix::fs::fsync(dir)?;
    Ok(())
}

/// Removes the cache file (forces a full probe on the next open). A missing file is fine.
pub fn remove(dir: BorrowedFd<'_>) -> crate::Result<()> {
    match rustix::fs::unlinkat(dir, CACHE_FILE_NAME, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// [`CheckFailure`] of a non-durable [`ProbeOutcome`] (`None` when it passed).
#[must_use]
pub fn check_failure(o: &ProbeOutcome) -> Option<CheckFailure> {
    match *o {
        ProbeOutcome::Durable(_) => None,
        ProbeOutcome::OpenRejected(e) => Some(CheckFailure::OpenRejected(e)),
        ProbeOutcome::WriteRejected(e) => Some(CheckFailure::WriteRejected(e)),
        ProbeOutcome::VerifyFailed => Some(CheckFailure::VerifyFailed),
    }
}

/// Unit-test hook: replaces the outcome of the per-start coherency check (after the real
/// check ran), so every failure kind can be driven on any filesystem.
#[cfg(test)]
pub(crate) mod test_hook {
    thread_local! {
        pub(crate) static FORCE_CHECK: core::cell::Cell<Option<crate::ProbeOutcome>> =
            const { core::cell::Cell::new(None) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{LinuxDirectStore, LinuxStoreConfig, SyncChoice};
    use crate::io::{BlockStore, Geometry};
    use crate::probe::ProbeConfig;
    use crate::{CacheOutcome, StoreReport};

    fn prepared(dir: &std::path::Path) -> StoreReport {
        let cfg = LinuxStoreConfig {
            geometry: Geometry {
                segment_len: 64 * 1024,
                slots: 2,
            },
            sync: SyncChoice::Probe(ProbeConfig {
                warmup: 1,
                iterations: 4,
                ..ProbeConfig::default()
            }),
            allow_volatile: true,
            ..LinuxStoreConfig::new(dir)
        };
        let mut s = LinuxDirectStore::open(cfg).unwrap();
        s.prepare_for_writes().unwrap();
        s.report().clone()
    }

    /// Every way the per-start check can fail makes the store ignore the cached mode, run
    /// the full probe, use the probe's pick and rewrite the cache.
    #[test]
    fn any_check_failure_means_full_probe_never_the_cached_mode() {
        let dir = std::env::temp_dir().join(format!("rk-wal-check-hook-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        assert!(prepared(&dir).probe.is_some(), "first open probes");
        assert!(matches!(prepared(&dir).cache, CacheOutcome::Hit { .. }));
        for (forced, want) in [
            (
                ProbeOutcome::OpenRejected(22),
                CheckFailure::OpenRejected(22),
            ),
            (
                ProbeOutcome::WriteRejected(5),
                CheckFailure::WriteRejected(5),
            ),
            (ProbeOutcome::VerifyFailed, CheckFailure::VerifyFailed),
        ] {
            test_hook::FORCE_CHECK.with(|c| c.set(Some(forced)));
            let r = prepared(&dir);
            test_hook::FORCE_CHECK.with(|c| c.set(None));
            assert_eq!(
                r.cache,
                CacheOutcome::Miss(CacheMiss::CheckFailed(want)),
                "{forced:?}"
            );
            let probe = r.probe.as_ref().expect("the full probe ran");
            assert_eq!(r.mode, Some(probe.selected), "{forced:?}");
            assert_eq!(r.cache_write, CacheWrite::Stored, "{forced:?}");
        }
        assert!(
            matches!(prepared(&dir).cache, CacheOutcome::Hit { .. }),
            "cache usable again"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn id() -> StorageIdentity {
        StorageIdentity {
            fields: IdentityField::ALL
                .into_iter()
                .map(|f| (f, format!("v-{}", f.label())))
                .collect(),
        }
    }

    const PICK: CachedPick = CachedPick {
        mode: SyncMode::DirectFdatasync,
        p50: 772_000,
        p99: 1_763_000,
    };

    fn with_crc(body: &str) -> String {
        format!("{body}crc32c={:08x}\n", crate::crc32c(body.as_bytes()))
    }

    fn body_of(text: &str) -> &str {
        text.get(..text.find("crc32c=").unwrap_or(0))
            .unwrap_or_default()
    }

    #[test]
    fn render_parse_round_trip() {
        let text = id().render(&PICK);
        assert!(
            text.starts_with("rk-wal-sync-cache v1\nmodes=v-modes\n"),
            "{text}"
        );
        assert_eq!(parse(&text, &id()), Ok(PICK));
    }

    #[test]
    fn every_identity_field_change_is_a_stale_miss_naming_it() {
        let text = id().render(&PICK);
        for f in IdentityField::ALL {
            let mut now = id();
            for (k, v) in &mut now.fields {
                if *k == f {
                    v.push('x');
                }
            }
            assert_eq!(
                parse(&text, &now),
                Err(CacheMiss::Stale(f)),
                "{}",
                f.label()
            );
        }
    }

    #[test]
    fn torn_flipped_foreign_or_extended_files_are_corrupt() {
        let text = id().render(&PICK);
        let half = text.get(..text.len() / 2).unwrap_or_default();
        assert_eq!(parse(half, &id()), Err(CacheMiss::Corrupt), "torn");
        let flipped = text.replacen("p50_ns=772000", "p50_ns=772001", 1);
        assert_eq!(parse(&flipped, &id()), Err(CacheMiss::Corrupt), "CRC");
        let v2 = with_crc(&body_of(&text).replacen(" v1", " v2", 1));
        assert_eq!(parse(&v2, &id()), Err(CacheMiss::Corrupt), "version");
        let mode = with_crc(&body_of(&text).replacen("mode=direct+fdatasync", "mode=none", 1));
        assert_eq!(parse(&mode, &id()), Err(CacheMiss::Corrupt), "mode");
        let extra = with_crc(&format!("{}extra=1\n", body_of(&text)));
        assert_eq!(
            parse(&extra, &id()),
            Err(CacheMiss::Corrupt),
            "trailing field"
        );
        let renamed = with_crc(&body_of(&text).replacen("kernel=", "kernal=", 1));
        assert_eq!(
            parse(&renamed, &id()),
            Err(CacheMiss::Corrupt),
            "unknown key"
        );
        assert_eq!(parse("", &id()), Err(CacheMiss::Corrupt), "empty");
    }

    #[test]
    fn check_failures_map_and_a_durable_check_is_no_failure() {
        assert_eq!(
            check_failure(&ProbeOutcome::OpenRejected(22)),
            Some(CheckFailure::OpenRejected(22))
        );
        assert_eq!(
            check_failure(&ProbeOutcome::WriteRejected(5)),
            Some(CheckFailure::WriteRejected(5))
        );
        assert_eq!(
            check_failure(&ProbeOutcome::VerifyFailed),
            Some(CheckFailure::VerifyFailed)
        );
        assert_eq!(
            check_failure(&ProbeOutcome::Durable(crate::LatencyStats::default())),
            None
        );
    }

    #[test]
    fn mode_labels_round_trip() {
        for m in SyncMode::ALL {
            assert_eq!(SyncMode::from_label(m.label()), Some(m));
        }
        assert_eq!(SyncMode::from_label("direct"), None);
    }
}
