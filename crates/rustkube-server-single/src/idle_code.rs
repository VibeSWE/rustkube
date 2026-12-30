//! Extra F-096 releases for an idle single-node server.
//!
//! The steady cadence (30 s after start, then every 600 s) is unconditional, so
//! code that a rare burst faults in right after a release (the full node status
//! report every 5 minutes, say) stays resident for up to 10 minutes although
//! nothing runs it. [`IdleCodeTrim`] adds a release for that case only. It sits on
//! the existing 15 s heap-trim tick, never moves the steady cadence, and asks for
//! a release only when all of these hold:
//!
//! * **Residency grew:** file-backed resident memory is [`GROWTH_BYTES`] above the
//!   level the process settles at by itself. That level is learned, not assumed:
//!   it is what refaulted within [`SETTLE_TICKS`] of a release. Code in regular
//!   use is therefore part of it and never a reason to release.
//! * **The burst is over:** residency stopped growing, and the process used less
//!   than [`QUIET_CPU_MS`] of CPU in each of the last [`QUIET_TICKS`] ticks.
//!   Under sustained load only the steady cadence runs.
//! * **Not too often:** [`MIN_GAP_TICKS`] passed since the last release of any kind.
//! * **Refaults are cheap:** they come from the page cache. If the pages dropped
//!   by an extra release had to be read from disk again, the host is short of
//!   memory and extra releases pause for one steady interval.
//!
//! A release that was not worth it is not repeated for long. A burst can land in
//! a settling window (every time, if its period divides the steady one), so a
//! higher level is believed only when two extra releases in a row settle there:
//! those run away from bursts. A lasting increase (more pods, more controllers in
//! use) therefore costs two releases. Any window can lower the level.

use crate::heap_trim::PERIODIC_TRIM_INTERVAL;

/// Growth of file-backed resident memory above the settled level that is worth a
/// release (2 MiB; a full node status report faults in about 4 MiB).
const GROWTH_BYTES: u64 = 2 * 1024 * 1024;
/// Growth within one tick that means the burst is still running (1 MiB).
const RISING_BYTES: u64 = 1024 * 1024;
/// Ticks after a release in which regularly used code refaults (60 s).
const SETTLE_TICKS: u32 = 4;
/// Minimum ticks between a release and the next extra one (120 s): at most five
/// releases, steady one included, per 600 s.
const MIN_GAP_TICKS: u32 = 8;
/// Consecutive quiet ticks required before an extra release (30 s).
const QUIET_TICKS: u32 = 2;
/// CPU time per tick, all threads, below which the process is quiet: 5 % of one
/// core. The idle budget of the server is 3 % (`track10_idle_cpu_percent`).
const QUIET_CPU_MS: u64 = 750;
/// Major faults since the last extra release that mean its pages left the page
/// cache.
const MAX_MAJOR_FAULTS: u64 = 32;
/// Pause after [`MAX_MAJOR_FAULTS`] was exceeded (600 s, one steady interval).
const DISK_PAUSE_TICKS: u32 = 40;

const _: () = assert!(PERIODIC_TRIM_INTERVAL.as_secs() == 15);
const _: () = assert!(SETTLE_TICKS < MIN_GAP_TICKS && QUIET_TICKS < MIN_GAP_TICKS);

/// Counters of this process at one tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Sample {
    /// File-backed (and shmem) resident bytes.
    file_bytes: u64,
    /// CPU time used since the process started, all threads.
    cpu_ms: u64,
    /// Major page faults since the process started.
    major_faults: u64,
}

impl Sample {
    /// Samples this process; `None` when procfs is unavailable or unreadable.
    pub(crate) fn read() -> Option<Self> {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let page_size = u64::try_from(rustix::param::page_size()).ok()?;
        Self::parse(
            &statm,
            &stat,
            page_size,
            rustix::param::clock_ticks_per_second(),
        )
    }

    /// Parses `/proc/<pid>/statm` and `/proc/<pid>/stat` documents.
    fn parse(statm: &str, stat: &str, page_size: u64, clock_hz: u64) -> Option<Self> {
        let shared: u64 = statm.split_whitespace().nth(2)?.parse().ok()?;
        // The command name may hold spaces and parentheses: fields start after
        // the last `)`, with `state` (field 3).
        let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
        let major_faults = fields.nth(9)?.parse().ok()?; // field 12
        let utime: u64 = fields.nth(1)?.parse().ok()?; // field 14
        let stime: u64 = fields.next()?.parse().ok()?; // field 15
        Some(Self {
            file_bytes: shared.saturating_mul(page_size),
            cpu_ms: utime
                .saturating_add(stime)
                .saturating_mul(1000)
                .checked_div(clock_hz)?,
            major_faults,
        })
    }
}

/// Decides when an idle process gets a release besides the steady cadence.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IdleCodeTrim {
    prev: Option<Sample>,
    /// Consecutive quiet ticks up to now.
    quiet: u32,
    /// Ticks since the last release of any kind.
    since_release: u32,
    /// Highest residency in the current settling window.
    window_peak: u64,
    /// The last release was an extra one.
    after_extra: bool,
    /// Level the process settles at by itself.
    settled: u64,
    /// Level the last extra release settled at.
    settled_after_extra: u64,
    /// Major-fault counter at the last extra release.
    major_faults_at_extra: Option<u64>,
    /// Ticks left of a [`DISK_PAUSE_TICKS`] pause.
    pause: u32,
}

impl Default for IdleCodeTrim {
    fn default() -> Self {
        Self {
            prev: None,
            quiet: 0,
            since_release: 0,
            window_peak: 0,
            after_extra: false,
            settled: u64::MAX,
            settled_after_extra: 0,
            major_faults_at_extra: None,
            pause: 0,
        }
    }
}

impl IdleCodeTrim {
    /// Records this tick's sample. `remaining` is the number of ticks
    /// until the next scheduled release, zero when it runs now. Returns
    /// `true` when the caller should run an extra release on this tick.
    pub(crate) fn due(&mut self, now: Sample, remaining: u64) -> bool {
        let prev = self.prev.replace(now);
        self.pause = self.pause.saturating_sub(1);
        self.since_release = self.since_release.saturating_add(1);
        let Some(prev) = prev else {
            if remaining == 0 {
                self.restart_window(false);
            }
            return false;
        };
        self.quiet = if now.cpu_ms.saturating_sub(prev.cpu_ms) < QUIET_CPU_MS {
            self.quiet.saturating_add(1)
        } else {
            0
        };
        if self.since_release <= SETTLE_TICKS {
            self.window_peak = self.window_peak.max(now.file_bytes);
            if self.since_release == SETTLE_TICKS {
                self.learn_level();
            }
        }
        // Released elsewhere (after OpenAPI rendering, or by kernel reclaim):
        // what comes back is a refault, not a burst.
        let dropped = now.file_bytes.saturating_add(GROWTH_BYTES) <= prev.file_bytes;
        // A drop in the first sample after our own release is expected.
        // Keep the window attributed to that release, even if the hot
        // pages take more than one sample to return.
        if remaining == 0 || (dropped && self.since_release > 1) {
            self.restart_window(false);
            return false;
        }
        // Avoid faulting hot pages back in just to discard them again
        // at the next scheduled release. Wait if it is within 30 seconds.
        if remaining <= 2 {
            return false;
        }
        let grown = now.file_bytes >= self.settled.saturating_add(GROWTH_BYTES);
        let rising = now.file_bytes >= prev.file_bytes.saturating_add(RISING_BYTES);
        if !grown
            || rising
            || self.quiet < QUIET_TICKS
            || self.since_release < MIN_GAP_TICKS
            || self.pause > 0
        {
            return false;
        }
        if self
            .major_faults_at_extra
            .take()
            .is_some_and(|before| now.major_faults.saturating_sub(before) > MAX_MAJOR_FAULTS)
        {
            self.pause = DISK_PAUSE_TICKS;
            return false;
        }
        self.major_faults_at_extra = Some(now.major_faults);
        self.restart_window(true);
        true
    }

    /// Takes over the peak of a complete settling window.
    fn learn_level(&mut self) {
        let mut limit = self.settled;
        if self.after_extra {
            limit = limit.max(self.settled_after_extra);
            self.settled_after_extra = self.window_peak;
        }
        self.settled = self.window_peak.min(limit);
    }

    fn restart_window(&mut self, extra: bool) {
        self.after_extra = extra;
        self.since_release = 0;
        self.window_peak = 0;
    }
}

#[cfg(test)]
#[path = "idle_code_tests.rs"]
mod tests;
