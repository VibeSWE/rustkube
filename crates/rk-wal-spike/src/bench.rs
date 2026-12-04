//! Benchmark workloads and background stressors (used by the `rk-wal-spike-bench` binary and
//! the `RK_WAL_SPIKE_BENCH=1`-gated test; never by the unit tests).
//!
//! * **sparse** — one closed-loop writer: append, wait durable, repeat. Every append is its own
//!   group-commit batch, so this is the pure per-commit floor of a sync mode.
//! * **burst** — `W` closed-loop writers hammering concurrently. Latency is per append
//!   (enqueue → durable), so it includes queueing behind the in-flight sync: this is the
//!   number the apiserver sees under a write storm.
//! * **stress** — while measuring, background threads on the *same* filesystem keep
//!   (1) buffered sequential 4 MiB writes with an `fdatasync` every 256 MiB (image pulls / log
//!   bursts → dirty-page writeback + btrfs transaction commits), (2) 4 KiB random `O_DIRECT`
//!   writes with an `fdatasync` every 32 writes (another database), and (3) an anonymous memory
//!   hog that pins `mem_pct` % of `MemAvailable` and keeps re-dirtying it (page-cache eviction,
//!   reclaim, and — when zram swap exists — compression).
//!
//! Every thread is spawned through `std::thread::Builder` with a name and an explicit
//! [`BENCH_THREAD_STACK`] (256 KiB) stack instead of the 8 MiB default. [`Stress`] stops and
//! joins its threads on `Drop` too, so an early `?` return never leaks running stressors, and
//! [`Stress::stop`] surfaces the first stressor I/O error instead of discarding it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

/// Stack size of every benchmark / stressor thread (all buffers live on the heap).
pub const BENCH_THREAD_STACK: usize = 256 * 1024;

fn builder(name: &str) -> thread::Builder {
    thread::Builder::new()
        .name(name.to_owned())
        .stack_size(BENCH_THREAD_STACK)
}
use std::time::{Duration, Instant};

use crate::frame::BLOCK;
use crate::io::{AlignedBuf, DurableFile, SyncMode};
use crate::stats::LatencyStats;
use crate::wal::Wal;

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Single closed-loop writer.
pub fn run_sparse(wal: &Wal, ops: usize, record: &[u8]) -> io::Result<LatencyStats> {
    let mut samples = Vec::with_capacity(ops);
    for _ in 0..ops {
        let t = Instant::now();
        wal.append(record)?;
        samples.push(nanos(t.elapsed()));
    }
    Ok(LatencyStats::from_samples(&mut samples))
}

/// `writers` concurrent closed-loop writers, `ops` appends each.
pub fn run_burst(wal: &Wal, writers: usize, ops: usize, record: &[u8]) -> io::Result<LatencyStats> {
    let per_thread: Vec<io::Result<Vec<u64>>> = thread::scope(|s| {
        let mut hs = Vec::with_capacity(writers);
        for _ in 0..writers {
            let h = builder("rk-wal-burst").spawn_scoped(s, move || {
                let mut v = Vec::with_capacity(ops);
                for _ in 0..ops {
                    let t = Instant::now();
                    wal.append(record)?;
                    v.push(nanos(t.elapsed()));
                }
                Ok(v)
            });
            hs.push(h);
        }
        hs.into_iter()
            .map(|h| {
                h.and_then(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(io::Error::other("writer panicked")))
                })
            })
            .collect()
    });
    let mut all = Vec::with_capacity(writers * ops);
    for r in per_thread {
        all.extend(r?);
    }
    Ok(LatencyStats::from_samples(&mut all))
}

/// Parses one `--stress` condition token: `none`, or a `+`-joined set of `io` / `mem` (each
/// at most once, any order). Returns `(io, mem)`, or `None` for anything else (`typo`, `io+`,
/// `io+io`, an empty token), so the bench refuses it at parse time instead of silently running
/// an unstressed "stressed" condition.
#[must_use]
pub fn parse_stress_token(tok: &str) -> Option<(bool, bool)> {
    if tok == "none" {
        return Some((false, false));
    }
    let (mut io, mut mem) = (false, false);
    for part in tok.split('+') {
        let flag = match part {
            "io" => &mut io,
            "mem" => &mut mem,
            _ => return None,
        };
        if std::mem::replace(flag, true) {
            return None;
        }
    }
    Some((io, mem))
}

/// Background stress knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StressConfig {
    /// Sequential + random writers.
    pub io: bool,
    /// Anonymous memory hog.
    pub mem: bool,
    /// Percent of `MemAvailable` the hog pins.
    pub mem_pct: u64,
    /// Sequential writer file size (MiB) before it wraps.
    pub seq_file_mib: u64,
    /// Random writer file size (MiB).
    pub rand_file_mib: u64,
}

impl Default for StressConfig {
    fn default() -> Self {
        Self {
            io: true,
            mem: true,
            mem_pct: 75,
            seq_file_mib: 2048,
            rand_file_mib: 256,
        }
    }
}

/// What the stressors achieved (reported next to the latency table).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StressReport {
    /// MiB written by the sequential writer.
    pub seq_mib: u64,
    /// Random 4 KiB writes completed.
    pub rand_writes: u64,
    /// MiB pinned by the memory hog.
    pub mem_mib: u64,
    /// Wall-clock seconds the stress ran.
    pub secs: u64,
}

/// Running stressors; [`Stress::stop`] (or `Drop`) stops and joins them.
#[derive(Debug)]
pub struct Stress {
    stop: Arc<AtomicBool>,
    seq_bytes: Arc<AtomicU64>,
    rand_ops: Arc<AtomicU64>,
    mem_bytes: Arc<AtomicU64>,
    handles: Vec<JoinHandle<io::Result<()>>>,
    files: Vec<PathBuf>,
    started: Instant,
}

fn mib(v: u64) -> io::Result<u64> {
    v.checked_mul(1 << 20)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MiB size overflows u64"))
}

/// `MemAvailable` from `/proc/meminfo`, in bytes.
#[must_use]
pub fn mem_available() -> Option<u64> {
    let s = fs::read_to_string("/proc/meminfo").ok()?;
    let line = s.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

fn seq_writer(path: &Path, size: u64, stop: &AtomicBool, bytes: &AtomicU64) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    let chunk = vec![0x5Au8; 4 << 20];
    let (mut off, mut since_sync) = (0u64, 0u64);
    while !stop.load(Ordering::Relaxed) {
        f.write_all_at(&chunk, off)?;
        off = (off + chunk.len() as u64) % size.max(chunk.len() as u64);
        since_sync += chunk.len() as u64;
        bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        if since_sync >= 256 << 20 {
            f.sync_data()?;
            since_sync = 0;
        }
    }
    f.flush()
}

fn rand_writer(path: &Path, size: u64, stop: &AtomicBool, ops: &AtomicU64) -> io::Result<()> {
    File::create(path)?.set_len(size)?;
    let file = DurableFile::open(path, SyncMode::DirectFdatasync)
        .or_else(|_| DurableFile::open(path, SyncMode::BufferedFdatasync))?;
    let mut buf = AlignedBuf::zeroed(BLOCK);
    buf.as_mut_slice().fill(0xC3);
    let blocks = (size / BLOCK as u64).max(1);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut n = 0u64;
    while !stop.load(Ordering::Relaxed) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let off = (x % blocks) * BLOCK as u64;
        n += 1;
        if n % 32 == 0 {
            file.write_durable(&buf.as_slice()[..BLOCK], off)?;
        } else {
            rustix::io::pwrite(file.fd(), &buf.as_slice()[..BLOCK], off)?;
        }
        ops.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

fn mem_hog(target: u64, stop: &AtomicBool, pinned: &AtomicU64) -> io::Result<()> {
    const CHUNK: usize = 64 << 20;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut round = 0u8;
    while !stop.load(Ordering::Relaxed) {
        if (chunks.len() as u64) * (CHUNK as u64) < target {
            chunks.push(vec![1u8; CHUNK]);
            pinned.fetch_add(CHUNK as u64, Ordering::Relaxed);
            continue;
        }
        round = round.wrapping_add(1);
        for c in &mut chunks {
            for page in c.iter_mut().step_by(BLOCK) {
                *page = round;
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
        }
    }
    Ok(())
}

impl Stress {
    /// Starts the configured stressors writing into `dir`. If any thread fails to spawn, the
    /// already running ones are stopped and joined (via `Drop`) before the error is returned.
    pub fn start(dir: &Path, cfg: StressConfig) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let (seq_size, rand_size) = (mib(cfg.seq_file_mib)?, mib(cfg.rand_file_mib)?);
        let mut s = Self {
            stop: Arc::new(AtomicBool::new(false)),
            seq_bytes: Arc::new(AtomicU64::new(0)),
            rand_ops: Arc::new(AtomicU64::new(0)),
            mem_bytes: Arc::new(AtomicU64::new(0)),
            handles: Vec::new(),
            files: Vec::new(),
            started: Instant::now(),
        };
        if cfg.io {
            let (seq, rnd) = (dir.join("stress-seq.dat"), dir.join("stress-rand.dat"));
            s.files.extend([seq.clone(), rnd.clone()]);
            let (stop, bytes) = (Arc::clone(&s.stop), Arc::clone(&s.seq_bytes));
            s.handles.push(
                builder("rk-wal-stress-seq")
                    .spawn(move || seq_writer(&seq, seq_size, &stop, &bytes))?,
            );
            let (stop, ops) = (Arc::clone(&s.stop), Arc::clone(&s.rand_ops));
            s.handles.push(
                builder("rk-wal-stress-rand")
                    .spawn(move || rand_writer(&rnd, rand_size, &stop, &ops))?,
            );
        }
        if cfg.mem {
            let target = mem_available()
                .unwrap_or(0)
                .saturating_mul(cfg.mem_pct.min(100))
                / 100;
            let (stop, pinned) = (Arc::clone(&s.stop), Arc::clone(&s.mem_bytes));
            s.handles
                .push(builder("rk-wal-stress-mem").spawn(move || mem_hog(target, &stop, &pinned))?);
        }
        Ok(s)
    }

    /// Current counters.
    #[must_use]
    pub fn report(&self) -> StressReport {
        StressReport {
            seq_mib: self.seq_bytes.load(Ordering::Relaxed) >> 20,
            rand_writes: self.rand_ops.load(Ordering::Relaxed),
            mem_mib: self.mem_bytes.load(Ordering::Relaxed) >> 20,
            secs: self.started.elapsed().as_secs(),
        }
    }

    /// `true` once any stressor thread has exited (normally only after a stop): a stressor
    /// that died early (e.g. `ENOSPC`) would otherwise silently turn a "stressed" run into an
    /// unstressed one.
    #[must_use]
    pub fn any_exited(&self) -> bool {
        self.handles.iter().any(JoinHandle::is_finished)
    }

    /// Blocks until any stressor exits — while running they only exit on failure (open /
    /// write error or panic) — then stops and joins the rest and returns that failure. Used by
    /// `--stress-only` so a broken stressor exits the process non-zero within `poll` instead of
    /// idling until the outer timeout. Returns immediately when no stressor is running.
    pub fn wait_failure(self, poll: Duration) -> io::Error {
        if self.handles.is_empty() {
            return io::Error::new(io::ErrorKind::InvalidInput, "no stressor running");
        }
        while !self.any_exited() {
            thread::sleep(poll);
        }
        match self.stop() {
            Err(e) => e,
            Ok(_) => io::Error::other("stressor exited early without an error"),
        }
    }

    /// Stops and joins all stressors, deletes their files, and returns the counters — or the
    /// first stressor error (I/O failure or panic).
    pub fn stop(mut self) -> io::Result<StressReport> {
        let report = self.report();
        self.shutdown().map(|()| report)
    }

    fn shutdown(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        let mut first_err = None;
        for h in self.handles.drain(..) {
            let r = h
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("stressor panicked")));
            if let Err(e) = r {
                first_err.get_or_insert(e);
            }
        }
        for f in self.files.drain(..) {
            // Best-effort cleanup of benchmark stressor temp files.
            drop(fs::remove_file(f));
        }
        first_err.map_or(Ok(()), Err)
    }
}

impl Drop for Stress {
    fn drop(&mut self) {
        // Best-effort teardown in Drop.
        drop(self.shutdown());
    }
}
