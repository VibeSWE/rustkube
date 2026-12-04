//! cgroup v2 helpers: hierarchy preparation, per-container leaf limits, kernel event
//! file parsers (`memory.events.local`, `cgroup.events`) and teardown.
//!
//! Layout: `<cgroup_parent>/pod-<uid>/ctr-<container-id>` (see [`crate::ids`]). The parent
//! and every pod directory delegate `+memory +pids` (and `+cpu` when the host allows)
//! to their children; container leaves hold processes only.

use std::io;
use std::path::Path;

/// `memory.events.local` counters relevant to termination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryEvents {
    /// `oom` (allocations that hit `memory.max` and invoked the OOM path).
    pub oom: u64,
    /// `oom_kill` (processes killed by the OOM killer in this cgroup).
    pub oom_kill: u64,
    /// `oom_group_kill` (group kills, `memory.oom.group = 1`).
    pub oom_group_kill: u64,
    /// `max` (times usage hit `memory.max`).
    pub max: u64,
}

/// Parses `memory.events` / `memory.events.local` (`key value` lines; unknown keys and
/// malformed lines are ignored, so newer kernels with extra keys parse fine).
#[must_use]
pub fn parse_memory_events(s: &str) -> MemoryEvents {
    let mut m = MemoryEvents::default();
    for line in s.lines() {
        let mut it = line.split_ascii_whitespace();
        let (Some(k), Some(v), None) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let Ok(v) = v.parse::<u64>() else { continue };
        match k {
            "oom" => m.oom = v,
            "oom_kill" => m.oom_kill = v,
            "oom_group_kill" => m.oom_group_kill = v,
            "max" => m.max = v,
            _ => {}
        }
    }
    m
}

/// `cgroup.events` state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CgroupEvents {
    /// `populated`: any live process in this cgroup or its descendants.
    pub populated: bool,
    /// `frozen`.
    pub frozen: bool,
}

/// Parses `cgroup.events`; `None` if `populated` is missing or malformed.
#[must_use]
pub fn parse_cgroup_events(s: &str) -> Option<CgroupEvents> {
    let mut populated = None;
    let mut frozen = false;
    for line in s.lines() {
        let mut it = line.split_ascii_whitespace();
        match (it.next(), it.next(), it.next()) {
            (Some("populated"), Some(v @ ("0" | "1")), None) => populated = Some(v == "1"),
            (Some("frozen"), Some(v @ ("0" | "1")), None) => frozen = v == "1",
            _ => {}
        }
    }
    Some(CgroupEvents {
        populated: populated?,
        frozen,
    })
}

/// Reads `<leaf>/memory.events.local`.
///
/// # Errors
/// Read failure (leaf gone or no memory controller).
pub fn read_memory_events(leaf: &Path) -> io::Result<MemoryEvents> {
    std::fs::read_to_string(leaf.join("memory.events.local")).map(|s| parse_memory_events(&s))
}

/// Reads `<leaf>/cgroup.events`.
///
/// # Errors
/// Read failure or malformed content.
pub fn read_cgroup_events(leaf: &Path) -> io::Result<CgroupEvents> {
    let s = std::fs::read_to_string(leaf.join("cgroup.events"))?;
    parse_cgroup_events(&s).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// Creates `dir` (if missing) and enables `+memory +pids` (and best-effort `+cpu`) for
/// its children. Returns the controllers actually enabled.
///
/// # Errors
/// `mkdir` failure or `+memory +pids` could not be enabled.
pub fn prepare_delegating(dir: &Path) -> io::Result<String> {
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let ctl = dir.join("cgroup.subtree_control");
    std::fs::write(&ctl, "+memory +pids")?;
    let _ = std::fs::write(&ctl, "+cpu"); // best effort: host may not delegate cpu
    Ok(std::fs::read_to_string(&ctl)?.trim().to_owned())
}

/// Leaf limits written by `rustkube-launch` before it joins the leaf.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LeafLimits {
    /// `memory.max` (0 = unlimited).
    pub memory_max: u64,
    /// `pids.max` (0 = unlimited).
    pub pids_max: u32,
    /// `cpu.max` quota µs (0 = unlimited).
    pub cpu_quota_us: u32,
    /// `cpu.max` period µs (0 = 100000).
    pub cpu_period_us: u32,
}

/// Bits reported back in `Launched.aux`.
pub mod applied {
    /// Joined a cgroup leaf.
    pub const LEAF: u32 = 1 << 7;
    /// `memory.max` written (+ `memory.oom.group = 1`, `memory.swap.max = 0`).
    pub const MEMORY_MAX: u32 = 1 << 8;
    /// `pids.max` written.
    pub const PIDS_MAX: u32 = 1 << 9;
    /// `cpu.max` written.
    pub const CPU_MAX: u32 = 1 << 10;
}

/// Writes the limits into an existing leaf; returns [`applied`] bits.
///
/// `memory.oom.group = 1` makes an OOM kill take down the whole container (pid 1
/// included), so the exit is `SIGKILL` + `oom_kill > 0` → `OOMKilled`, matching
/// upstream kubelet semantics on cgroup v2. `memory.swap.max = 0` keeps the limit hard.
///
/// # Errors
/// A requested limit could not be written.
pub fn apply_limits(leaf: &Path, l: &LeafLimits) -> io::Result<u32> {
    let mut f = 0;
    if l.memory_max > 0 {
        std::fs::write(leaf.join("memory.max"), l.memory_max.to_string())?;
        let _ = std::fs::write(leaf.join("memory.swap.max"), "0");
        let _ = std::fs::write(leaf.join("memory.oom.group"), "1");
        f |= applied::MEMORY_MAX;
    }
    if l.pids_max > 0 {
        std::fs::write(leaf.join("pids.max"), l.pids_max.to_string())?;
        f |= applied::PIDS_MAX;
    }
    if l.cpu_quota_us > 0 {
        let period = if l.cpu_period_us == 0 {
            100_000
        } else {
            l.cpu_period_us
        };
        std::fs::write(leaf.join("cpu.max"), format!("{} {period}", l.cpu_quota_us)).map_err(
            |e| match e.kind() {
                io::ErrorKind::NotFound => no_cpu_controller(),
                _ => e,
            },
        )?;
        f |= applied::CPU_MAX;
    }
    Ok(f)
}

/// `cpu.max` requested but the host did not delegate the `cpu` controller.
#[cold]
#[inline(never)]
pub fn no_cpu_controller() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "cpu limit requested but the cpu controller is not delegated to this cgroup",
    )
}

/// Controllers enabled for `dir`'s children (`cgroup.subtree_control`).
///
/// # Errors
/// Read failure.
pub fn subtree_controllers(dir: &Path) -> io::Result<String> {
    Ok(std::fs::read_to_string(dir.join("cgroup.subtree_control"))?
        .trim()
        .to_owned())
}

/// `true` if `controllers` (a `cgroup.subtree_control` line) lists `name`.
#[must_use]
pub fn has_controller(controllers: &str, name: &str) -> bool {
    controllers.split_ascii_whitespace().any(|c| c == name)
}

/// Writes `1` to `<dir>/cgroup.kill` (SIGKILLs every process in the subtree).
///
/// # Errors
/// Write failure (e.g. kernel < 5.14 or dir gone).
pub fn kill_all(dir: &Path) -> io::Result<()> {
    std::fs::write(dir.join("cgroup.kill"), "1")
}

/// Outcome of [`try_remove`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Removal {
    /// Directory removed.
    Removed,
    /// Did not exist.
    Absent,
    /// Still populated: `cgroup.kill` was written; retry once `cgroup.events` reports
    /// `populated 0` (inotify-driven, never polled).
    Busy,
}

/// One non-blocking removal attempt: `rmdir`; on `EBUSY` writes `cgroup.kill`.
///
/// # Errors
/// Unexpected `rmdir` failure.
pub fn try_remove(dir: &Path) -> io::Result<Removal> {
    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(Removal::Removed),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Removal::Absent),
        Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
            let _ = kill_all(dir);
            Ok(Removal::Busy)
        }
        Err(e) => Err(e),
    }
}

/// This process's cgroup v2 path relative to the mount (`0::/path` line).
#[must_use]
pub fn self_cgroup() -> Option<String> {
    let s = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn memory_events_parse() {
        let s = "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\noom_group_kill 1\n";
        assert_eq!(
            parse_memory_events(s),
            MemoryEvents {
                oom: 1,
                oom_kill: 1,
                oom_group_kill: 1,
                max: 12
            }
        );
        assert_eq!(parse_memory_events(""), MemoryEvents::default());
        let odd = "oom_kill x\noom_kill 3 extra\nnew_key 9\noom_kill 2\n";
        assert_eq!(parse_memory_events(odd).oom_kill, 2);
    }

    #[test]
    fn cgroup_events_parse() {
        assert_eq!(
            parse_cgroup_events("populated 0\nfrozen 0\n"),
            Some(CgroupEvents {
                populated: false,
                frozen: false
            })
        );
        assert_eq!(
            parse_cgroup_events("populated 1\nfrozen 1\n"),
            Some(CgroupEvents {
                populated: true,
                frozen: true
            })
        );
        assert_eq!(parse_cgroup_events("frozen 0\n"), None);
        assert_eq!(parse_cgroup_events("populated 2\n"), None);
    }

    #[test]
    fn controller_lookup() {
        assert!(has_controller("cpuset cpu io memory pids", "cpu"));
        assert!(!has_controller("cpuset io memory pids", "cpu"));
        assert!(!has_controller("", "cpu"));
        assert_eq!(no_cpu_controller().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn removal_of_plain_dirs() {
        let d = std::env::temp_dir().join(format!("rk-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(try_remove(&d).unwrap(), Removal::Absent);
        std::fs::create_dir(&d).unwrap();
        assert_eq!(try_remove(&d).unwrap(), Removal::Removed);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The parsers never panic and agree with the counters they were given.
        #[test]
        fn parsers_total(junk in "\\PC{0,64}", oom_kill in any::<u64>(), pop in any::<bool>()) {
            let _ = parse_memory_events(&junk);
            let _ = parse_cgroup_events(&junk);
            let s = format!("{junk}\noom_kill {oom_kill}\n");
            prop_assert_eq!(parse_memory_events(&s).oom_kill, oom_kill);
            let e = format!("{junk}\npopulated {}\n", u8::from(pop));
            prop_assert_eq!(parse_cgroup_events(&e).map(|e| e.populated), Some(pop));
        }
    }
}
