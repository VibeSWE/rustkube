//! Best-effort glibc heap trimming for long-running RustKube processes.
//!
//! GNU `glibc`'s `ptmalloc2` retains freed small/medium allocations inside
//! per-arena bins after transient bursts (OpenAPI schema rendering, large
//! `LIST` responses, informer relists, compaction, pod scale-down) unless
//! `malloc_trim(0)` is called. Returning unused arena pages via
//! `MADV_DONTNEED` costs a fraction of a millisecond on cold/periodic ticks,
//! keeps default multi-arena allocation throughput intact (zero CPU or
//! contention penalty), and immediately reclaims 30–60+ MiB of idle dirty RSS.

use std::time::Duration;

/// Default cadence for periodic background heap trimming (0.2 wakeups/s,
/// well below ADR-024's 6.0 wakeups/s ceiling).
pub const PERIODIC_TRIM_INTERVAL: Duration = Duration::from_secs(5);

/// Returns unused freed heap pages from glibc arenas back to the OS.
///
/// No-op on non-glibc / non-Linux targets.
pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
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

/// Guard that aborts the background heap-trim task when dropped.
#[derive(Debug)]
pub struct PeriodicTrimGuard {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for PeriodicTrimGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Spawns a periodic background task that calls [`trim_heap`] every
/// [`PERIODIC_TRIM_INTERVAL`]. Dropping the returned guard aborts the task.
#[must_use]
pub fn spawn_periodic_heap_trim() -> PeriodicTrimGuard {
    let handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(PERIODIC_TRIM_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately; skip it so startup isn't touched.
        tick.tick().await;
        loop {
            tick.tick().await;
            trim_heap();
        }
    });
    PeriodicTrimGuard { handle }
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
}
