//! Best-effort heap trimming for long-running RustKube processes.
//!
//! * **Default (`feature = "mimalloc"`):** `mimalloc` v3 uses per-thread
//!   lock-free heaps and purges freed pages via `madvise(MADV_DONTNEED)` once
//!   its purge delay (1 s) elapses on subsequent allocator activity or on
//!   [`trim_heap`] (`mi_collect(true)`). Because `mimalloc` does not spawn a
//!   background purge thread, [`spawn_periodic_heap_trim`] runs a lightweight
//!   adaptive RSS-gated check every [`PERIODIC_TRIM_INTERVAL`] (15 s) that
//!   invokes `mi_collect(true)` only after a transient burst has settled,
//!   reclaiming idle RSS without interrupting active request bursts.
//! * **System-allocator fallback (`--no-default-features` on Linux/glibc):**
//!   GNU `glibc`'s `ptmalloc2` retains freed small/medium allocations inside
//!   per-arena bins unless `malloc_trim(0)` is called. The same adaptive
//!   RSS-gated state machine replaces blind 5 s arena-lock sweeps so
//!   `malloc_trim(0)` runs only when RSS grew materially above the settled
//!   baseline and stabilized (or crossed the high-water force threshold).

use std::time::Duration;

/// Cadence for adaptive background heap-trim checks (0.067 wakeups/s,
/// well below ADR-024's 6.0 wakeups/s ceiling and 3x quieter than the
/// historical 5 s blind `malloc_trim(0)` loop).
pub const PERIODIC_TRIM_INTERVAL: Duration = Duration::from_secs(15);

/// Periodic tick index at which F-096 clean executable page release first runs
/// (`2 * 15s = 30s`, matching `rustkube_anchor::trim::FIRST`).
#[cfg(target_os = "linux")]
const EXE_TRIM_FIRST_TICK: u64 = 2;

/// Periodic tick interval between subsequent F-096 clean executable page
/// releases (`40 * 15s = 600s`, matching `rustkube_anchor::trim::EVERY`).
#[cfg(target_os = "linux")]
const EXE_TRIM_EVERY_TICKS: u64 = 40;

/// Minimum RSS growth above the settled baseline before adaptive trimming
/// considers calling [`trim_heap`] (4 MiB).
#[cfg(any(test, target_os = "linux"))]
const TRIM_RSS_DELTA_BYTES: u64 = 4 * 1024 * 1024;

/// RSS growth above the settled baseline that forces a trim even if RSS was
/// still rising on the previous tick (32 MiB).
#[cfg(any(test, target_os = "linux"))]
const TRIM_FORCE_DELTA_BYTES: u64 = 32 * 1024 * 1024;

/// Adaptive RSS-gated decision state for periodic heap trimming.
///
/// Skips trimming while the process is idle/steady or mid-burst, firing once
/// RSS stabilizes above the settled baseline (or exceeds the force cap).
#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct AdaptiveTrimState {
    settled_rss: u64,
    prev_rss: u64,
}

#[cfg(any(test, target_os = "linux"))]
impl AdaptiveTrimState {
    /// Records an observed RSS sample (in bytes) and returns `true` when
    /// [`trim_heap`] should run on this tick.
    fn should_trim(&mut self, rss_bytes: u64) -> bool {
        if rss_bytes == 0 {
            return false;
        }
        if self.settled_rss == 0 || rss_bytes < self.settled_rss {
            self.settled_rss = rss_bytes;
            self.prev_rss = rss_bytes;
            return false;
        }
        let growth = rss_bytes.saturating_sub(self.settled_rss);
        let prev = self.prev_rss;
        self.prev_rss = rss_bytes;
        if growth < TRIM_RSS_DELTA_BYTES {
            return false;
        }
        // Defer trimming while RSS is actively surging unless growth crossed
        // the high-water force threshold.
        let actively_growing = rss_bytes > prev.saturating_add(TRIM_RSS_DELTA_BYTES);
        !actively_growing || growth >= TRIM_FORCE_DELTA_BYTES
    }

    /// Updates the settled baseline immediately after [`trim_heap`].
    fn record_post_trim(&mut self, rss_bytes: u64) {
        if rss_bytes > 0 {
            self.settled_rss = rss_bytes;
            self.prev_rss = rss_bytes;
        }
    }
}

/// Reads current process resident set size (bytes) from `/proc/self/statm`.
#[cfg(target_os = "linux")]
fn read_process_rss_bytes() -> u64 {
    let Ok(raw) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(res_pages) = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 0;
    };
    let page_size = u64::try_from(rustix::param::page_size()).unwrap_or(4096);
    res_pages.saturating_mul(page_size)
}

/// Evaluates [`AdaptiveTrimState`] against `/proc/self/statm` and invokes
/// [`trim_heap`] only when warranted.
#[cfg(target_os = "linux")]
fn maybe_trim_heap_adaptive(state: &mut AdaptiveTrimState) {
    let rss = read_process_rss_bytes();
    if state.should_trim(rss) {
        trim_heap();
        state.record_post_trim(read_process_rss_bytes());
    }
}

/// Returns unused freed heap pages back to the OS immediately.
///
/// * Under `feature = "mimalloc"` (default), invokes `mi_collect(true)`.
/// * Under Linux/glibc without `mimalloc`, invokes `malloc_trim(0)`.
/// * No-op on other targets.
pub fn trim_heap() {
    #[cfg(feature = "mimalloc")]
    {
        // Ensure `mimalloc` (and its `libmimalloc-sys` archive) stays linked
        // even in library-only unit test targets.
        extern crate mimalloc as _;
        #[allow(unsafe_code)]
        unsafe extern "C" {
            fn mi_collect(force: bool);
        }
        // SAFETY: `mi_collect(true)` is a thread-safe mimalloc entry point that
        // collects and purges unused heap pages back to the OS without
        // invalidating any live allocation.
        #[allow(unsafe_code)]
        unsafe {
            mi_collect(true);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
    {
        #[allow(unsafe_code)]
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> core::ffi::c_int;
        }
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc allocator extension
        // that releases free trailing pages across arenas back to the OS via
        // `madvise(MADV_DONTNEED)` / `sbrk` without invalidating any live
        // allocation.
        #[allow(unsafe_code)]
        let _ = unsafe { malloc_trim(0) };
    }
}

/// Releases clean, read-only file-backed pages of the running executable
/// (`madvise(MADV_DONTNEED)` via F-096) so cold startup, CLI, migration, and
/// OpenAPI `.text`/`.rodata` pages drop out of `RssFile` on `rustkube server`
/// and `rustkube agent`. No-op on non-Linux targets.
pub fn trim_exe_pages() {
    #[cfg(target_os = "linux")]
    {
        let _ = rustkube_rt::sys::release_clean_exe_pages();
    }
}

/// Trims both allocator heap pages and clean executable pages (used after
/// cold burst paths like OpenAPI v2/v3 rendering).
pub fn trim_heap_and_exe() {
    trim_heap();
    trim_exe_pages();
}
/// Guard that aborts the background heap-trim task (when spawned) on drop.
#[derive(Debug)]
pub struct PeriodicTrimGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for PeriodicTrimGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Spawns an adaptive background task that checks RSS every
/// [`PERIODIC_TRIM_INTERVAL`] and calls [`trim_heap`] only once a burst has
/// raised RSS above the settled baseline and stabilized (or crossed the force
/// cap). Dropping the returned guard aborts the task.
#[must_use]
pub fn spawn_periodic_heap_trim() -> PeriodicTrimGuard {
    #[cfg(any(
        all(target_os = "linux", feature = "mimalloc"),
        all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc"))
    ))]
    {
        let handle = tokio::spawn(async move {
            let mut state = AdaptiveTrimState::default();
            let mut tick = tokio::time::interval(PERIODIC_TRIM_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // First tick fires immediately; skip it so startup isn't touched.
            tick.tick().await;
            let mut ticks: u64 = 0;
            loop {
                tick.tick().await;
                ticks = ticks.saturating_add(1);
                if ticks == EXE_TRIM_FIRST_TICK
                    || (ticks > EXE_TRIM_FIRST_TICK
                        && (ticks - EXE_TRIM_FIRST_TICK).is_multiple_of(EXE_TRIM_EVERY_TICKS))
                {
                    trim_exe_pages();
                }
                maybe_trim_heap_adaptive(&mut state);
            }
        });
        PeriodicTrimGuard {
            handle: Some(handle),
        }
    }
    #[cfg(not(any(
        all(target_os = "linux", feature = "mimalloc"),
        all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc"))
    )))]
    {
        PeriodicTrimGuard { handle: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_heap_is_safe_and_idempotent() {
        let big: Vec<u8> = vec![42u8; 4 * 1024 * 1024];
        drop(big);
        trim_heap();
        trim_heap();
    }

    #[test]
    fn adaptive_trim_skips_steady_and_mid_surge_then_trims_when_settled() {
        let mib = 1024 * 1024;
        let mut st = AdaptiveTrimState::default();

        // First observation establishes baseline without trimming.
        assert!(!st.should_trim(20 * mib));
        // Small noise below 4 MiB threshold does not trim.
        assert!(!st.should_trim(22 * mib));
        // Active surge (+10 MiB in one tick, < 32 MiB force cap) defers trimming.
        assert!(!st.should_trim(32 * mib));
        // Once the burst stabilizes (RSS holds steady or recedes slightly), trim fires.
        assert!(st.should_trim(30 * mib));
        st.record_post_trim(21 * mib);
        // Steady after trim does not re-trim.
        assert!(!st.should_trim(22 * mib));
        // Extreme jump (>= 32 MiB above baseline) forces trim immediately.
        assert!(st.should_trim(60 * mib));
    }
}
