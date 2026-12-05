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

/// A resize was refused because the container already uses more memory than the new
/// limit (the kernel would otherwise reclaim and OOM-kill it — i.e. restart it).
#[cold]
#[inline(never)]
fn below_usage(limit: u64, usage: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("attempting to set memory limit ({limit}) below current usage ({usage})"),
    )
}

fn write_at(dir: &std::fs::File, name: &str, value: &str) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write as _;
    // `O_TRUNC` like a shell redirect into cgroupfs (kernfs ignores it).
    let flags = OFlags::WRONLY | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
    std::fs::File::from(fd).write_all(value.as_bytes())
}

fn read_at(dir: &std::fs::File, name: &str) -> io::Result<String> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
    let mut s = String::new();
    std::fs::File::from(fd).read_to_string(&mut s)?;
    Ok(s)
}

/// In-place resize of one container leaf (`Request::UpdateContainerResources`):
/// rewrites `memory.max` and `cpu.max` of the **live** leaf `leaf`, `0` = unlimited
/// (`max`). `pids.max` is never touched.
///
/// Invariants:
///
/// * the leaf directory is opened once (`O_DIRECTORY | O_NOFOLLOW`) and both files are
///   written relative to that descriptor (`openat(.., O_NOFOLLOW)`), so nothing outside
///   the container's own cgroup can be written, whatever happens to the path meanwhile;
/// * a memory limit below the leaf's current usage is refused **before** anything is
///   written (upstream kubelet `validateMemoryResizeAction`): lowering `memory.max`
///   under the usage would make the kernel reclaim and then OOM-kill the container,
///   which is a restart, not a resize;
/// * memory is written before CPU and a failed write leaves the earlier one applied;
///   the call is idempotent, so the caller simply retries with the same values;
/// * no `cpu` controller in the leaf: an unlimited CPU request is a no-op, a quota is
///   [`no_cpu_controller`] (never silently ignored).
///
/// # Errors
/// The leaf is gone, the memory limit is below current usage, or a write failed.
pub fn update_limits(leaf: &Path, l: &LeafLimits) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).unwrap_or(0))
        .open(leaf)?;
    if l.memory_max > 0 {
        let usage = read_at(&dir, "memory.current")?
            .trim()
            .parse::<u64>()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        if usage > l.memory_max {
            return Err(below_usage(l.memory_max, usage));
        }
        write_at(&dir, "memory.max", &l.memory_max.to_string())?;
    } else {
        write_at(&dir, "memory.max", "max")?;
    }
    let period = if l.cpu_period_us == 0 {
        100_000
    } else {
        l.cpu_period_us
    };
    let cpu = if l.cpu_quota_us > 0 {
        format!("{} {period}", l.cpu_quota_us)
    } else {
        format!("max {period}")
    };
    match write_at(&dir, "cpu.max", &cpu) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if l.cpu_quota_us > 0 {
                Err(no_cpu_controller())
            } else {
                Ok(())
            }
        }
        r => r,
    }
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

    /// Exclusively created temporary directory; removes only what this
    /// invocation created on drop and never deletes pre-existing paths.
    struct ScratchDir(std::path::PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> io::Result<Self> {
            Self::create_in(&std::env::temp_dir(), tag)
        }

        fn create_in(base: &Path, tag: &str) -> io::Result<Self> {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            for attempt in 0..1024u64 {
                let n = SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("rk-cg-{tag}-{pid}-{nanos}-{n}-{attempt}"));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted unique scratch directory names",
            ))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `update_limits` against a directory standing in for a cgroup leaf: the
    /// interface files are plain files here, which is exactly what the function
    /// reads and writes (descriptor-relative).
    #[test]
    fn update_limits_rewrites_only_the_leaf_files() {
        let d = ScratchDir::new("rewrite").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        let read = |n: &str| std::fs::read_to_string(leaf.join(n)).unwrap();
        for (n, v) in [
            ("memory.current", "1000\n"),
            ("memory.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("pids.max", "64\n"),
        ] {
            std::fs::write(leaf.join(n), v).unwrap();
        }
        let l = |memory_max, cpu_quota_us| LeafLimits {
            memory_max,
            cpu_quota_us,
            ..LeafLimits::default()
        };
        update_limits(&leaf, &l(4096, 20_000)).unwrap();
        assert_eq!(read("memory.max"), "4096");
        assert_eq!(read("cpu.max"), "20000 100000");
        // Idempotent.
        update_limits(&leaf, &l(4096, 20_000)).unwrap();
        assert_eq!(read("memory.max"), "4096");
        // Below current usage: refused before anything is written.
        let e = update_limits(&leaf, &l(999, 50_000)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("below current usage (1000)"), "{e}");
        assert_eq!(read("memory.max"), "4096");
        assert_eq!(read("cpu.max"), "20000 100000");
        // 0 = unlimited; pids.max is never touched.
        update_limits(&leaf, &l(0, 0)).unwrap();
        assert_eq!(read("memory.max"), "max");
        assert_eq!(read("cpu.max"), "max 100000");
        assert_eq!(read("pids.max"), "64\n");
    }

    #[test]
    fn update_limits_fails_closed() {
        let d = ScratchDir::new("closed").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("memory.current"), "0\n").unwrap();
        std::fs::write(leaf.join("memory.max"), "max\n").unwrap();
        let quota = LeafLimits {
            cpu_quota_us: 1000,
            ..LeafLimits::default()
        };
        // No cpu controller: a quota is an error, "unlimited" is a no-op.
        assert_eq!(
            update_limits(&leaf, &quota).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        update_limits(&leaf, &LeafLimits::default()).unwrap();
        // A symlinked leaf, or a symlinked interface file, is never followed.
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("memory.max"), "untouched").unwrap();
        let link = d.path().join("ctr-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(update_limits(&link, &LeafLimits::default()).is_err());
        std::fs::remove_file(leaf.join("memory.max")).unwrap();
        std::os::unix::fs::symlink(outside.join("memory.max"), leaf.join("memory.max")).unwrap();
        assert!(update_limits(&leaf, &LeafLimits::default()).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("memory.max")).unwrap(),
            "untouched"
        );
        // A leaf that is gone.
        assert_eq!(
            update_limits(&d.path().join("nope"), &LeafLimits::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn removal_of_plain_dirs() {
        let root = ScratchDir::new("remove").unwrap();
        let d = root.path().join("leaf");
        assert_eq!(try_remove(&d).unwrap(), Removal::Absent);
        std::fs::create_dir(&d).unwrap();
        assert_eq!(try_remove(&d).unwrap(), Removal::Removed);
    }

    #[test]
    fn scratch_dir_creates_exclusively_and_only_cleans_its_own_dir() {
        let parent = ScratchDir::new("parent").unwrap();
        let sentinel = parent.path().join("preexisting");
        std::fs::create_dir(&sentinel).unwrap();
        std::fs::write(sentinel.join("keep"), b"keep").unwrap();
        let a = ScratchDir::create_in(parent.path(), "same").unwrap();
        let b = ScratchDir::create_in(parent.path(), "same").unwrap();
        assert_ne!(a.path(), b.path());
        let a_path = a.path().to_path_buf();
        drop(a);
        assert!(!a_path.exists());
        assert!(b.path().exists());
        assert_eq!(std::fs::read(sentinel.join("keep")).unwrap(), b"keep");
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
