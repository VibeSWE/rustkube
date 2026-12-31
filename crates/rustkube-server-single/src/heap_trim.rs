//! Best-effort heap trimming for long-running RustKube processes.
//!
//! * **Default (`feature = "mimalloc"`):** `mimalloc` v3 uses per-thread
//!   lock-free heaps and purges freed pages via `madvise(MADV_DONTNEED)` once
//!   its purge delay (1 s) elapses on subsequent allocator activity or on
//!   [`trim_heap`] (`mi_collect(true)`). Because `mimalloc` does not spawn a
//!   background purge thread, [`spawn_periodic_heap_trim`] runs a lightweight
//!   adaptive check every [`PERIODIC_TRIM_INTERVAL`] (15 s) that invokes
//!   `mi_collect(true)` once when startup has settled and afterwards only when a
//!   transient burst has settled, reclaiming idle RSS without interrupting
//!   active request bursts.
//! * **System-allocator fallback (`--no-default-features` on Linux/glibc):**
//!   GNU `glibc`'s `ptmalloc2` retains freed small/medium allocations inside
//!   per-arena bins unless `malloc_trim(0)` is called. The same adaptive
//!   state machine replaces blind 5 s arena-lock sweeps so `malloc_trim(0)`
//!   runs only after startup and when memory grew materially above the settled
//!   baseline and stabilized (or crossed the high-water force threshold).
//!
//! The gate estimates anonymous footprint as RssAnon + VmSwap. This includes
//! non-heap mappings and excludes file and shared RSS. Only free heap pages
//! can be reclaimed. Live allocations, fragmentation and other threads'
//! mimalloc heaps may limit reclamation. Trimming cannot clear swap.
//! Executable pages refault right after
//! [`trim_exe_pages`]; counting them would read as heap growth that no heap trim
//! can reclaim.

use std::time::Duration;

/// Cadence for adaptive background heap-trim checks (0.067 wakeups/s,
/// well below ADR-024's 6.0 wakeups/s ceiling and 3x quieter than the
/// historical 5 s blind `malloc_trim(0)` loop).
pub const PERIODIC_TRIM_INTERVAL: Duration = Duration::from_secs(15);

/// Periodic tick index at which startup counts as settled: the one-time startup
/// heap trim and the first F-096 clean executable page release run here
/// (`2 * 15s = 30s`, matching `rustkube_anchor::trim::FIRST`).
#[cfg(any(test, target_os = "linux"))]
const STARTUP_SETTLED_TICK: u64 = 2;

/// Periodic tick interval between subsequent F-096 clean executable page
/// releases (`40 * 15s = 600s`, matching `rustkube_anchor::trim::EVERY`).
#[cfg(target_os = "linux")]
const EXE_TRIM_EVERY_TICKS: u64 = 40;

/// Zero on a scheduled release, otherwise the ticks left until the next one.
#[cfg(target_os = "linux")]
pub(crate) fn ticks_until_exe_trim(tick: u64) -> u64 {
    if tick < STARTUP_SETTLED_TICK {
        return STARTUP_SETTLED_TICK - tick;
    }
    let elapsed = (tick - STARTUP_SETTLED_TICK) % EXE_TRIM_EVERY_TICKS;
    (EXE_TRIM_EVERY_TICKS - elapsed) % EXE_TRIM_EVERY_TICKS
}

/// Minimum anonymous-memory growth above the settled baseline before adaptive
/// trimming considers calling [`trim_heap`] (4 MiB).
#[cfg(any(test, target_os = "linux"))]
const TRIM_ANON_DELTA_BYTES: u64 = 4 * 1024 * 1024;

/// Anonymous-memory growth above the settled baseline that forces a trim even if
/// it was still rising on the previous tick (32 MiB).
#[cfg(any(test, target_os = "linux"))]
const TRIM_FORCE_DELTA_BYTES: u64 = 32 * 1024 * 1024;

/// History for one comparable series of anonymous memory estimates.
#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TrimBaseline {
    settled_anon: u64,
    prev_anon: u64,
}

#[cfg(any(test, target_os = "linux"))]
impl TrimBaseline {
    /// Records a sample (in bytes) and returns `true` when it holds steady well
    /// above the settled baseline or crossed the force cap.
    fn grew_and_settled(&mut self, anon_bytes: u64) -> bool {
        if anon_bytes == 0 {
            return false;
        }
        if self.settled_anon == 0 || anon_bytes < self.settled_anon {
            self.settled_anon = anon_bytes;
            self.prev_anon = anon_bytes;
            return false;
        }
        let growth = anon_bytes.saturating_sub(self.settled_anon);
        let prev = self.prev_anon;
        self.prev_anon = anon_bytes;
        if growth < TRIM_ANON_DELTA_BYTES {
            return false;
        }
        // Defer trimming while memory is actively surging unless growth crossed
        // the high-water force threshold.
        let actively_growing = anon_bytes > prev.saturating_add(TRIM_ANON_DELTA_BYTES);
        !actively_growing || growth >= TRIM_FORCE_DELTA_BYTES
    }

    /// Updates the settled baseline immediately after [`trim_heap`].
    fn record_post_trim(&mut self, anon_bytes: u64) {
        if anon_bytes > 0 {
            self.settled_anon = anon_bytes;
            self.prev_anon = anon_bytes;
        }
    }
}

/// Anonymous resident pages in a `/proc/<pid>/statm` document: `resident` minus
/// `shared` (file-backed and shmem) pages.
#[cfg(any(test, target_os = "linux"))]
fn anon_pages(statm: &str) -> Option<u64> {
    let mut fields = statm.split_whitespace().skip(1);
    let resident: u64 = fields.next()?.parse().ok()?;
    let shared: u64 = fields.next()?.parse().ok()?;
    resident.checked_sub(shared)
}

/// Bytes from one status snapshot, or resident-only statm fallback.
#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AnonMemory {
    pub(crate) resident: u64,
    pub(crate) swap: Option<u64>,
}

#[cfg(any(test, target_os = "linux"))]
impl AnonMemory {
    fn from_status(status: &str) -> Option<Self> {
        fn bytes(value: &str) -> Option<u64> {
            let mut fields = value.split_ascii_whitespace();
            let n = fields.next()?;
            if !n.bytes().all(|b| b.is_ascii_digit())
                || fields.next()? != "kB"
                || fields.next().is_some()
            {
                return None;
            }
            n.parse::<u64>().ok()?.checked_mul(1024)
        }

        let mut resident = None;
        let mut swap = None;
        for line in status.strip_suffix('\n')?.lines() {
            let (field, value) = match line.split_once(':') {
                Some(("RssAnon", value)) => (&mut resident, value),
                Some(("VmSwap", value)) => (&mut swap, value),
                _ => continue,
            };
            if field.replace(bytes(value)?).is_some() {
                return None;
            }
        }
        let resident = resident?;
        resident.checked_add(swap?)?;
        Some(Self { resident, swap })
    }

    fn from_statm(statm: &str, page_size: u64) -> Option<Self> {
        Some(Self {
            resident: anon_pages(statm.strip_suffix('\n')?)?.checked_mul(page_size)?,
            swap: None,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read() -> Option<Self> {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|raw| Self::from_status(&raw))
            .or_else(|| {
                let raw = std::fs::read_to_string("/proc/self/statm").ok()?;
                Self::from_statm(&raw, u64::try_from(rustix::param::page_size()).ok()?)
            })
    }
}

/// Fires once at [`STARTUP_SETTLED_TICK`]: the first sample is taken while memory
/// freed by startup is still resident, so without that trim the baseline would
/// hide it for good. Afterwards skips trimming while the process is idle/steady
/// or mid-burst, firing once memory stabilizes above the settled baseline (or
/// exceeds the force cap).
#[cfg(any(test, target_os = "linux"))]
#[derive(Default)]
struct AdaptiveTrimState {
    footprint: TrimBaseline,
    fallback: TrimBaseline,
}

#[cfg(any(test, target_os = "linux"))]
impl AdaptiveTrimState {
    // Never compare resident-only samples with totals. Keep the last good
    // footprint through outages, and start each statm run independently.
    fn series(&mut self, sample: AnonMemory) -> (&mut TrimBaseline, u64) {
        if let Some(swap) = sample.swap {
            self.fallback = TrimBaseline::default();
            (&mut self.footprint, sample.resident.saturating_add(swap))
        } else {
            (&mut self.fallback, sample.resident)
        }
    }

    fn due(&mut self, tick: u64, sample: Option<AnonMemory>) -> bool {
        let startup = tick == STARTUP_SETTLED_TICK;
        let Some(sample) = sample else { return startup };
        let (history, bytes) = self.series(sample);
        if history.grew_and_settled(bytes) || startup {
            // A failed post-trim read must not retrigger the same burst.
            history.record_post_trim(bytes);
            return true;
        }
        false
    }

    fn record_post_trim(&mut self, sample: Option<AnonMemory>) {
        if let Some(sample) = sample {
            let (history, bytes) = self.series(sample);
            history.record_post_trim(bytes);
        }
    }
}

#[cfg(target_os = "linux")]
fn maybe_trim_heap_adaptive(state: &mut AdaptiveTrimState, tick: u64) {
    if state.due(tick, AnonMemory::read()) {
        trim_heap();
        state.record_post_trim(AnonMemory::read());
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

/// Keeps this process's heap on small pages. Call it once, before startup
/// allocates.
///
/// Where the kernel gives every process transparent huge pages
/// (`transparent_hugepage/enabled = always`), one small object keeps 2 MiB of a
/// sparse heap resident; the `no_thp` feature of `mimalloc` only stops it from
/// asking for them. This marks the arena `mimalloc` reserved (1 GiB of address
/// space), so a heap that outgrows it still gets huge pages.
///
/// `PR_SET_THP_DISABLE` (`MIMALLOC_ALLOW_THP=0`) is not used: children inherit
/// it across `exec`, so it would turn huge pages off inside pods as well. Best
/// effort; no-op on other targets and allocators.
pub fn keep_heap_on_small_pages() {
    #[cfg(all(target_os = "linux", feature = "mimalloc"))]
    {
        let probe = Box::new(0u8);
        let _ = advise_small_pages(core::ptr::from_ref(&*probe).addr());
    }
}

/// Applies `MADV_NOHUGEPAGE` to the mapping that contains `addr`; `false` when
/// it was not found or the kernel refused.
#[cfg(all(target_os = "linux", any(test, feature = "mimalloc")))]
fn advise_small_pages(addr: usize) -> bool {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return false;
    };
    let Some((start, len)) = mapping_containing(&maps, addr) else {
        return false;
    };
    let start = core::ptr::with_exposed_provenance_mut(start);
    // SAFETY: `MADV_NOHUGEPAGE` only sets a flag that picks the page size of
    // later faults. It never changes, moves or unmaps memory, so it is sound for
    // any range, even one another thread changes meanwhile.
    #[allow(unsafe_code)]
    unsafe { rustix::mm::madvise(start, len, rustix::mm::Advice::LinuxNoHugepage) }.is_ok()
}

/// `(start, len)` of the mapping that contains `addr` in a `/proc/<pid>/maps`
/// document.
#[cfg(all(target_os = "linux", any(test, feature = "mimalloc")))]
fn mapping_containing(maps: &str, addr: usize) -> Option<(usize, usize)> {
    maps.lines().find_map(|line| {
        let (start, end) = line.split_once(' ')?.0.split_once('-')?;
        let start = usize::from_str_radix(start, 16).ok()?;
        let end = usize::from_str_radix(end, 16).ok()?;
        (start..end).contains(&addr).then(|| (start, end - start))
    })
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

/// Spawns an adaptive background task that checks anonymous memory every
/// [`PERIODIC_TRIM_INTERVAL`] and calls [`trim_heap`] once after startup, then
/// only when a burst has raised it above the settled baseline and stabilized (or
/// crossed the force cap). Dropping the returned guard aborts the task.
#[must_use]
pub fn spawn_periodic_heap_trim() -> PeriodicTrimGuard {
    spawn_trim(false)
}

/// [`spawn_periodic_heap_trim`] for `rustkube server`: a single-node server that
/// runs its agent also releases the executable pages a rare burst left behind
/// once it is idle again (`crate::idle_code`). Control plane only and HA servers
/// keep the plain cadence.
#[must_use]
pub(crate) fn spawn_single_node_trim(cfg: &crate::ServerConfig) -> PeriodicTrimGuard {
    spawn_trim(trims_idle_code(cfg))
}

fn trims_idle_code(cfg: &crate::ServerConfig) -> bool {
    !cfg.disable_agent && cfg.ha.is_none()
}

fn spawn_trim(idle_code: bool) -> PeriodicTrimGuard {
    #[cfg(any(
        all(target_os = "linux", feature = "mimalloc"),
        all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc"))
    ))]
    {
        let handle = tokio::spawn(async move {
            let mut state = AdaptiveTrimState::default();
            let mut idle_code = idle_code.then(crate::idle_code::IdleCodeTrim::default);
            let mut tick = tokio::time::interval(PERIODIC_TRIM_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // First tick fires immediately; skip it so startup isn't touched.
            tick.tick().await;
            let mut ticks: u64 = 0;
            loop {
                tick.tick().await;
                ticks = ticks.saturating_add(1);
                let remaining = ticks_until_exe_trim(ticks);
                let extra = idle_code.as_mut().is_some_and(|idle| {
                    crate::idle_code::Sample::read().is_some_and(|now| idle.due(now, remaining))
                });
                if remaining == 0 || extra {
                    trim_exe_pages();
                }
                maybe_trim_heap_adaptive(&mut state, ticks);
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
        let _ = idle_code;
        PeriodicTrimGuard { handle: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_code_trim_is_only_for_a_single_node_with_its_agent() {
        let mut cfg = crate::ServerConfig::for_tests("/tmp/x");
        cfg.disable_agent = false;
        cfg.ha = None;
        assert!(trims_idle_code(&cfg));
        cfg.disable_agent = true;
        assert!(!trims_idle_code(&cfg));
        cfg.disable_agent = false;
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        assert!(!trims_idle_code(&cfg));
    }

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
        let mut st = TrimBaseline::default();

        // First observation establishes baseline without trimming.
        assert!(!st.grew_and_settled(20 * mib));
        // Small noise below 4 MiB threshold does not trim.
        assert!(!st.grew_and_settled(22 * mib));
        // Active surge (+10 MiB in one tick, < 32 MiB force cap) defers trimming.
        assert!(!st.grew_and_settled(32 * mib));
        // Once the burst stabilizes (memory holds steady or recedes slightly), trim fires.
        assert!(st.grew_and_settled(30 * mib));
        st.record_post_trim(21 * mib);
        // Steady after trim does not re-trim.
        assert!(!st.grew_and_settled(22 * mib));
        // Extreme jump (>= 32 MiB above baseline) forces trim immediately.
        assert!(st.grew_and_settled(60 * mib));
    }

    fn sample(resident: u64, swap: u64) -> Option<AnonMemory> {
        Some(AnonMemory {
            resident: resident << 20,
            swap: Some(swap << 20),
        })
    }

    #[test]
    fn status_reports_only_anonymous_and_swap_kibibytes() {
        assert_eq!(
            AnonMemory::from_status(
                "VmSwap:  12 kB\nRssFile: 999 kB\nRssShmem: 888 kB\nRssAnon:\t 7 kB\n"
            ),
            Some(AnonMemory {
                resident: 7168,
                swap: Some(12288)
            })
        );
        assert_eq!(
            AnonMemory::from_status("RssAnon: 1024 kB\nVmSwap: 0 kB\n"),
            sample(1, 0)
        );
        assert_eq!(AnonMemory::from_statm("200 100 1", 4096), None);
        for bad in [
            "",
            "RssAnon: 1 kB\n",
            "VmSwap: 0 kB\n",
            "RssAnon: 1 kB\nVmSwap: 0 kB",
            "RssAnon: 1 kB\nRssAnon: 2 kB\nVmSwap: 0 kB\n",
            "RssAnon: 1 kB\nVmSwap: 0 kB\nVmSwap: 1 kB\n",
            "RssAnon: 18014398509481983 kB\nVmSwap: 1 kB\n",
        ] {
            assert_eq!(AnonMemory::from_status(bad), None);
        }
        for value in [
            "1",
            "1 MB",
            "1 KB",
            "-1 kB",
            "+1 kB",
            "3 kB extra",
            "18446744073709551616 kB",
            "18014398509481984 kB",
        ] {
            assert_eq!(
                AnonMemory::from_status(&format!("RssAnon: 1 kB\nVmSwap: {value}\n")),
                None
            );
        }
        assert_eq!(
            AnonMemory::from_statm("1 18446744073709551615 0\n", 4096),
            None
        );
    }

    #[test]
    fn falling_rss_masks_growth_only_for_the_old_gate() {
        let mut old = TrimBaseline::default();
        let mut st = AdaptiveTrimState::default();
        for (tick, rss, swap, due) in [
            (3, 100, 0, false),
            (4, 80, 30, false),
            (5, 70, 40, true),
            (6, 65, 45, false),
            (7, 60, 82, true),
        ] {
            assert!(!old.grew_and_settled(rss << 20));
            assert_eq!(st.due(tick, sample(rss, swap)), due);
        }
        // Failed reclamation followed by migration at a flat total.
        st.record_post_trim(sample(60, 82));
        assert!(!st.due(8, sample(60, 82)));
        for tick in 9..1000 {
            let rss = if tick % 2 == 0 { 5 } else { 60 };
            assert!(!st.due(tick, sample(rss, 142 - rss)));
        }
    }

    #[test]
    fn outages_keep_comparable_baselines_and_startup() {
        let mut st = AdaptiveTrimState::default();
        let fallback = |rss: u64| AnonMemory::from_statm(&format!("200 {rss} 0\n"), 1 << 20);
        assert!(!st.due(1, None));
        assert!(st.due(2, None));
        assert!(!st.due(3, sample(50, 100)));
        assert!(!st.due(4, fallback(10)));
        assert!(!st.due(5, None));
        assert!(!st.due(6, sample(10, 140)));
        assert!(!st.due(7, fallback(80)));
        assert!(st.due(8, sample(10, 172)));
        st.record_post_trim(fallback(10));
        assert!(!st.due(9, sample(10, 172)));
        assert!(!st.due(10, fallback(10)));
        assert!(st.due(11, fallback(42)));
        st.record_post_trim(None);
        assert!(!st.due(12, fallback(42)));
    }

    #[test]
    fn startup_garbage_is_trimmed_once_and_not_kept_as_the_baseline() {
        let mut st = AdaptiveTrimState::default();
        // 15 s: freed startup memory is still resident and becomes the baseline.
        assert!(!st.due(1, sample(20, 0)));
        // 30 s: nothing grew, yet the startup trim runs.
        assert!(st.due(STARTUP_SETTLED_TICK, sample(20, 0)));
        st.record_post_trim(sample(14, 0));
        // A steady idle process is never trimmed again.
        for tick in STARTUP_SETTLED_TICK + 1..1000 {
            assert!(!st.due(tick, sample(15, 0)), "tick {tick}");
        }
        // Later growth is measured from the trimmed baseline, not the peak.
        assert!(st.due(1000, sample(19, 0)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn small_pages_apply_to_the_mapping_of_the_address_only() {
        let maps = "1000-3000 rw-p 00000000 00:00 0   [anon:mimalloc]\n\
                    3000-4000 r--p 00000000 00:00 0\n";
        assert_eq!(mapping_containing(maps, 0x2fff), Some((0x1000, 0x2000)));
        assert_eq!(mapping_containing(maps, 0x3000), Some((0x3000, 0x1000)));
        assert_eq!(mapping_containing(maps, 0x4000), None);

        let heap = vec![1u8; 8 * 1024 * 1024];
        let addr = heap.as_ptr().addr();
        assert!(advise_small_pages(addr));
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mapping = smaps
            .lines()
            .skip_while(|l| mapping_containing(l, addr).is_none())
            .find(|l| l.starts_with("VmFlags:"))
            .unwrap();
        assert!(mapping.split(' ').any(|f| f == "nh"), "{mapping}");
        assert!(heap.iter().all(|&b| b == 1), "contents are untouched");
    }

    #[test]
    fn refaulted_executable_pages_do_not_count_as_heap() {
        // size resident shared text lib data dt
        let trimmed = "90000 5000 1200 14000 0 30000 0\n";
        let refaulted = "90000 12500 8700 14000 0 30000 0\n";
        assert_eq!(anon_pages(trimmed), Some(3800));
        assert_eq!(anon_pages(refaulted), anon_pages(trimmed));
        assert_eq!(anon_pages(""), None);
        assert_eq!(anon_pages("90000 5000"), None);
    }
}
