//! cgroup v2 helpers: hierarchy preparation, per-container leaf limits, kernel event
//! file parsers (`memory.events.local`, `cgroup.events`) and teardown.
//!
//! Layout: `<cgroup_parent>/pod-<uid>/ctr-<container-id>` (see [`crate::ids`]). The parent
//! and every pod directory delegate `+memory +pids` (and `+cpu` when the host allows)
//! to their children; container leaves hold processes only.

use std::io;
use std::path::{Path, PathBuf};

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

/// Creates `dir` (if missing) and enables `+memory +pids` — and `+cpu` when
/// `dir`'s parent offers it ([`enable_cpu`], verified) — for its children,
/// and those of [`OPTIONAL_CONTROLLERS`] it offers.
/// Returns the controllers actually enabled.
///
/// `cpu` NOT offered is not an error here: CPU-limited pods then fail with
/// [`no_cpu_controller`], and the runtime reports the missing controller once
/// at startup (`RK rt cgroup_cpu_unavailable`), never per pod.
///
/// # Errors
/// `mkdir` failure, `+memory +pids` could not be enabled, or `cpu` is offered
/// but enabling it failed.
pub fn prepare_delegating(dir: &Path) -> io::Result<String> {
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let ctl = dir.join(SUBTREE_CONTROL);
    std::fs::write(&ctl, "+memory +pids")?;
    match enable_cpu(&CgroupFs, dir) {
        Ok(()) | Err(CpuBlocker::NotOffered { .. }) => {}
        Err(e) => return Err(e.into()),
    }
    enable_optional(&CgroupFs, dir);
    Ok(std::fs::read_to_string(&ctl)?.trim().to_owned())
}

/// `cgroup.controllers`: the controllers a cgroup's parent hands down to it.
pub const CONTROLLERS: &str = "cgroup.controllers";
/// `cgroup.subtree_control`: the controllers a cgroup hands down to its children.
pub const SUBTREE_CONTROL: &str = "cgroup.subtree_control";

/// Handed down when the kernel offers them, as runc and the kubelet do: a
/// container that manages cgroups itself (Docker in a privileged pod) can
/// then pin CPUs and limit block I/O. RustKube sets no limit with them, so a
/// host without one loses only that.
pub const OPTIONAL_CONTROLLERS: [&str; 2] = ["cpuset", "io"];

/// How often [`delegate_cpu`] re-runs when `cpu` vanished from the parent
/// between its two writes (systemd withdraws `cpu` from a cgroup it manages
/// once no unit needs it; it cannot any more once a child enabled `cpu` in
/// its own `cgroup.subtree_control` — the kernel answers `EBUSY`).
const CPU_ENABLE_ATTEMPTS: usize = 3;

/// The cgroup v2 interface-file operations `cpu` delegation needs — a trait
/// so the logic can be tested against a model of the kernel's top-down rule
/// without root.
pub trait ControlFiles {
    /// Reads `<dir>/<name>`.
    ///
    /// # Errors
    /// The file is missing or unreadable.
    fn read(&self, dir: &Path, name: &str) -> io::Result<String>;
    /// Writes `value` to `<dir>/<name>` (never creates it).
    ///
    /// # Errors
    /// The kernel refused the write.
    fn write(&self, dir: &Path, name: &str, value: &str) -> io::Result<()>;
    /// Whether this process may write `<dir>/<name>` (`access(W_OK)`).
    fn writable(&self, dir: &Path, name: &str) -> bool;
}

/// The real cgroup v2 filesystem: `O_NOFOLLOW` on the directory and the
/// file, never `O_CREAT`, a fresh open (offset 0) per write.
#[derive(Clone, Copy, Debug, Default)]
pub struct CgroupFs;

impl ControlFiles for CgroupFs {
    fn read(&self, dir: &Path, name: &str) -> io::Result<String> {
        read_at(&open_cgroup_dir(dir)?, name)
    }

    fn write(&self, dir: &Path, name: &str, value: &str) -> io::Result<()> {
        write_at(&open_cgroup_dir(dir)?, name, value)
    }

    fn writable(&self, dir: &Path, name: &str) -> bool {
        rustix::fs::access(dir.join(name), rustix::fs::Access::WRITE_OK).is_ok()
    }
}

/// Why the `cpu` controller cannot be handed down to a cgroup's children.
#[derive(Debug)]
pub enum CpuBlocker {
    /// `cpu` is not in `<dir>/cgroup.controllers`: `dir`'s parent does not
    /// hand it down (it is not in the parent's `cgroup.subtree_control`).
    NotOffered {
        /// The cgroup that is not offered `cpu`.
        dir: PathBuf,
        /// Its `cgroup.controllers`.
        controllers: String,
    },
    /// `cpu` is offered to `dir` but not enabled in its
    /// `cgroup.subtree_control`, and this process may not write that file.
    NotWritable {
        /// The cgroup whose `cgroup.subtree_control` is read-only to us.
        dir: PathBuf,
    },
    /// Reading or writing an interface file of `dir` failed.
    Io {
        /// The cgroup.
        dir: PathBuf,
        /// What was done (`read cgroup.controllers`, `write +cpu to cgroup.subtree_control`, …).
        op: &'static str,
        /// The error.
        error: io::Error,
    },
    /// `+cpu` was accepted, yet `cpu` is not in `<dir>/cgroup.subtree_control`.
    NotApplied {
        /// The cgroup.
        dir: PathBuf,
        /// Its `cgroup.subtree_control` after the write.
        subtree_control: String,
    },
}

impl std::fmt::Display for CpuBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotOffered { dir, controllers } => write!(
                f,
                "cpu is not in {}/{CONTROLLERS} (\"{controllers}\"): its parent does not hand \
                 the cpu controller down",
                dir.display()
            ),
            Self::NotWritable { dir } => write!(
                f,
                "cpu is not enabled in {}/{SUBTREE_CONTROL} and this user may not enable it",
                dir.display()
            ),
            Self::Io { dir, op, error } => {
                write!(f, "{op} in {}: {error}", dir.display())?;
                if error.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error()) {
                    f.write_str(
                        " (a kernel with CONFIG_RT_GROUP_SCHED refuses cpu while real-time \
                         tasks run outside the root cgroup)",
                    )?;
                }
                Ok(())
            }
            Self::NotApplied {
                dir,
                subtree_control,
            } => write!(
                f,
                "+cpu was accepted but {}/{SUBTREE_CONTROL} is still \"{subtree_control}\"",
                dir.display()
            ),
        }
    }
}

impl std::error::Error for CpuBlocker {}

impl From<CpuBlocker> for io::Error {
    fn from(b: CpuBlocker) -> Self {
        let kind = match &b {
            CpuBlocker::NotOffered { .. } => io::ErrorKind::Unsupported,
            CpuBlocker::NotWritable { .. } => io::ErrorKind::PermissionDenied,
            CpuBlocker::Io { error, .. } => error.kind(),
            CpuBlocker::NotApplied { .. } => io::ErrorKind::Other,
        };
        Self::new(kind, b.to_string())
    }
}

#[cold]
#[inline(never)]
fn cpu_io(dir: &Path, op: &'static str, error: io::Error) -> CpuBlocker {
    CpuBlocker::Io {
        dir: dir.to_path_buf(),
        op,
        error,
    }
}

/// Enables `cpu` for the children of `dir` (`+cpu` in its
/// `cgroup.subtree_control`) unless it already is, then re-reads the file to
/// prove the write took effect. Only `dir` itself is written.
///
/// # Errors
/// [`CpuBlocker::NotOffered`] when `dir`'s parent does not hand `cpu` down
/// (also when `dir` has no `cgroup.controllers`, i.e. is not a cgroup), else
/// the failed read / write, or [`CpuBlocker::NotApplied`].
pub fn enable_cpu(fs: &impl ControlFiles, dir: &Path) -> Result<(), CpuBlocker> {
    let enabled = fs
        .read(dir, SUBTREE_CONTROL)
        .map_err(|e| cpu_io(dir, "read cgroup.subtree_control", e))?;
    if has_controller(&enabled, "cpu") {
        return Ok(());
    }
    let offered = match fs.read(dir, CONTROLLERS) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(cpu_io(dir, "read cgroup.controllers", e)),
    };
    if !has_controller(&offered, "cpu") {
        return Err(CpuBlocker::NotOffered {
            dir: dir.to_path_buf(),
            controllers: offered.trim().to_owned(),
        });
    }
    fs.write(dir, SUBTREE_CONTROL, "+cpu")
        .map_err(|e| cpu_io(dir, "write +cpu to cgroup.subtree_control", e))?;
    let now = fs
        .read(dir, SUBTREE_CONTROL)
        .map_err(|e| cpu_io(dir, "re-read cgroup.subtree_control", e))?;
    if has_controller(&now, "cpu") {
        Ok(())
    } else {
        Err(CpuBlocker::NotApplied {
            dir: dir.to_path_buf(),
            subtree_control: now.trim().to_owned(),
        })
    }
}

/// Hands `cpu` down to the children of `dir` (the server's
/// `--rt-cgroup-parent`), first enabling it in `dir`'s **parent** when the
/// parent does not offer it yet, then verifying `cpu` is in
/// `<dir>/cgroup.subtree_control`.
///
/// Why the parent: a cgroup can only enable what its parent hands down. The
/// default parent is the cgroup root, where systemd lists `cpu` in
/// `cgroup.subtree_control` only while some unit needs it (e.g. a lingering
/// `user@.service`), so `+cpu` in `dir` alone fails with `ENOENT` on a host
/// where no such unit runs. The root always offers `cpu`; enabling it there
/// is what runc's cgroupfs driver does as well. Once `dir` has `cpu` in its
/// own `cgroup.subtree_control`, the kernel refuses (`EBUSY`) to withdraw it
/// from the parent, so it stays for the life of `dir`. Ancestors above the
/// parent are never written.
///
/// Returns `Ok(false)` when `dir` has no `cgroup.subtree_control` (not a
/// cgroup v2 directory — nothing to delegate), `Ok(true)` once `cpu` is
/// enabled.
///
/// # Errors
/// The [`CpuBlocker`] that kept `cpu` from `dir`'s children.
pub fn delegate_cpu(fs: &impl ControlFiles, dir: &Path) -> Result<bool, CpuBlocker> {
    let mut last = None;
    for _ in 0..CPU_ENABLE_ATTEMPTS {
        match fs.read(dir, SUBTREE_CONTROL) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(cpu_io(dir, "read cgroup.subtree_control", e)),
            Ok(s) if has_controller(&s, "cpu") => return Ok(true),
            Ok(_) => {}
        }
        let offered = fs
            .read(dir, CONTROLLERS)
            .map_err(|e| cpu_io(dir, "read cgroup.controllers", e))?;
        if !has_controller(&offered, "cpu") {
            // Only a cgroup parent (not the cgroup2 mount's own parent).
            if let Some(parent) = dir.parent() {
                if fs.read(parent, SUBTREE_CONTROL).is_ok() {
                    enable_cpu(fs, parent)?;
                }
            }
        }
        match enable_cpu(fs, dir) {
            Ok(()) => return Ok(true),
            // systemd withdrew `cpu` from the parent between the two writes:
            // seen as "not offered", or as the kernel's `ENOENT` for `+cpu`.
            Err(e) if cpu_withdrawn(&e) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| CpuBlocker::NotOffered {
        dir: dir.to_path_buf(),
        controllers: String::new(),
    }))
}

/// Enables each of [`OPTIONAL_CONTROLLERS`] that `dir` is offered for its
/// children. `true` when all of them are enabled afterwards; the others are
/// skipped, never an error. One refused controller does not keep the other
/// from being enabled.
fn enable_optional(fs: &impl ControlFiles, dir: &Path) -> bool {
    let missing = |name: &str| {
        fs.read(dir, SUBTREE_CONTROL)
            .is_ok_and(|enabled| !has_controller(&enabled, name))
    };
    for name in OPTIONAL_CONTROLLERS {
        if missing(name)
            && fs
                .read(dir, CONTROLLERS)
                .is_ok_and(|offered| has_controller(&offered, name))
        {
            // Refused (`EBUSY`, `ENOENT` when just withdrawn): stays off.
            fs.write(dir, SUBTREE_CONTROL, &format!("+{name}")).ok();
        }
    }
    !OPTIONAL_CONTROLLERS.into_iter().any(missing)
}

/// [`enable_optional`] for `dir` (the server's `--rt-cgroup-parent`, a
/// runtime's `--cgroup-parent`), first in its **parent**, for the reason
/// [`delegate_cpu`] gives: systemd lists a controller in the cgroup root only
/// while a unit needs it. Best effort.
pub fn delegate_optional(fs: &impl ControlFiles, dir: &Path) {
    for _ in 0..CPU_ENABLE_ATTEMPTS {
        if enable_optional(fs, dir) {
            return;
        }
        let Some(parent) = dir.parent() else { return };
        // `false`: the parent cannot hand all of them down, so neither can `dir`.
        let all = enable_optional(fs, parent);
        if enable_optional(fs, dir) || !all {
            return;
        }
    }
}

fn cpu_withdrawn(e: &CpuBlocker) -> bool {
    match e {
        CpuBlocker::NotOffered { .. } => true,
        CpuBlocker::Io { error, .. } => error.kind() == io::ErrorKind::NotFound,
        CpuBlocker::NotWritable { .. } | CpuBlocker::NotApplied { .. } => false,
    }
}

/// Read-only preflight of [`delegate_cpu`]: the blocker when it is certain
/// to fail for `dir` (which need not exist yet), `None` when `cpu` is
/// already delegated, can be, or nothing can be checked (no cgroup v2 files
/// at `dir`'s parent).
#[must_use]
pub fn delegate_cpu_blocker(fs: &impl ControlFiles, dir: &Path) -> Option<CpuBlocker> {
    if fs
        .read(dir, SUBTREE_CONTROL)
        .is_ok_and(|s| has_controller(&s, "cpu"))
    {
        return None;
    }
    let parent = dir.parent()?;
    let offered = fs.read(parent, CONTROLLERS).ok()?;
    if !has_controller(&offered, "cpu") {
        return Some(CpuBlocker::NotOffered {
            dir: parent.to_path_buf(),
            controllers: offered.trim().to_owned(),
        });
    }
    let enabled = fs.read(parent, SUBTREE_CONTROL).ok()?;
    if !has_controller(&enabled, "cpu") && !fs.writable(parent, SUBTREE_CONTROL) {
        return Some(CpuBlocker::NotWritable {
            dir: parent.to_path_buf(),
        });
    }
    None
}

/// Read-only check for a cgroup that only enables `cpu` in itself (an
/// external runtime's `--cgroup-parent`): [`CpuBlocker::NotOffered`] when
/// `dir` exists as a cgroup but is not offered `cpu`.
#[must_use]
pub fn cpu_offered_blocker(fs: &impl ControlFiles, dir: &Path) -> Option<CpuBlocker> {
    if fs
        .read(dir, SUBTREE_CONTROL)
        .is_ok_and(|s| has_controller(&s, "cpu"))
    {
        return None;
    }
    let offered = fs.read(dir, CONTROLLERS).ok()?;
    (!has_controller(&offered, "cpu")).then(|| CpuBlocker::NotOffered {
        dir: dir.to_path_buf(),
        controllers: offered.trim().to_owned(),
    })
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
    /// Cgroup v1-scale CPU shares (`2..=262144`, `0` = unset), converted to
    /// cgroup v2 `cpu.weight` (`1..=10000`) via [`cpu_shares_to_weight`].
    pub cpu_shares: u64,
}

/// Bits reported back in `Launched.aux`.
pub mod applied {
    /// Joined a cgroup leaf.
    pub const LEAF: u32 = 1 << 7;
    /// `memory.max` written (+ `memory.oom.group = 1`).
    pub const MEMORY_MAX: u32 = 1 << 8;
    /// `pids.max` written.
    pub const PIDS_MAX: u32 = 1 << 9;
    /// `cpu.max` written.
    pub const CPU_MAX: u32 = 1 << 10;
    /// `cpu.weight` written.
    pub const CPU_WEIGHT: u32 = 1 << 11;
    /// Default-deny device program attached (F-301, [`crate::devcg`]).
    pub const DEVICES: u32 = 1 << 19;
}

/// Minimum cgroup v2 `cpu.max` period / quota in microseconds (kernel `1ms`).
pub const MIN_CPU_US: u32 = 1_000;
/// Maximum cgroup v2 `cpu.max` period in microseconds (kernel `1s`).
pub const MAX_CPU_PERIOD_US: u32 = 1_000_000;
/// Default cgroup v2 `cpu.max` period in microseconds (`100ms`).
pub const DEFAULT_CPU_PERIOD_US: u32 = 100_000;
/// Floor of cgroup v1-scale CPU shares (upstream kubelet `cm.MinShares`); an
/// explicit tiny request (`1m`/`2m`) maps to it.
pub const MIN_CPU_SHARES: u64 = 2;

/// `cpu.weight` of a container leaf **without** any CPU request
/// (`cpu_shares == 0`): upstream `MinShares` converted, never the kernel
/// default `100` (see [`UnsetShares::BestEffortFloor`]).
pub const BEST_EFFORT_CPU_WEIGHT: u64 = 1;

/// What `cpu_shares == 0` ("no CPU request") means for the cgroup written.
///
/// An explicit `cpu_shares > 0` — **including** [`MIN_CPU_SHARES`] from a
/// `1m`/`2m` request — is always a requested bound: it is written, and fails
/// closed with [`no_cpu_controller`] when the `cpu` controller is absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsetShares {
    /// Leave `cpu.weight` untouched (pod-level parent cgroup).
    Keep,
    /// Container leaf: write [`BEST_EFFORT_CPU_WEIGHT`] where `cpu.weight`
    /// exists and skip it (never an error) where the controller is not
    /// delegated — without `+cpu` no sibling's weight is enforced either, so
    /// skipping cannot hand this container more CPU than anyone else.
    BestEffortFloor,
}

/// Converts Kubernetes / OCI cgroup v1 CPU shares (`2..=262144`, default `1024`)
/// to cgroup v2 `cpu.weight` (`1..=10000`, default `100`), matching upstream
/// `opencontainers/cgroups.ConvertCPUSharesToCgroupV2Value`.
///
/// `0` means unset and returns `0`.
#[must_use]
pub fn cpu_shares_to_weight(cpu_shares: u64) -> u64 {
    if cpu_shares == 0 {
        return 0;
    }
    if cpu_shares <= 2 {
        return 1;
    }
    if cpu_shares >= 262_144 {
        return 10_000;
    }
    // `2 < cpu_shares < 262144`, so the cast to `f64` is exact.
    #[allow(clippy::cast_precision_loss)]
    let l = (cpu_shares as f64).log2();
    let exponent = (l * l + 125.0 * l) / 612.0 - 7.0 / 34.0;
    let raw = 10.0_f64.powf(exponent).ceil();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let w = if raw.is_finite() && raw >= 1.0 {
        raw as u64
    } else {
        1
    };
    w.clamp(1, 10_000)
}

/// Validates `cpu.max` quota and period before any cgroup file is written,
/// returning the effective period in microseconds.
fn validate_cpu_params(quota_us: u32, period_us: u32) -> io::Result<u32> {
    let period = if period_us == 0 {
        DEFAULT_CPU_PERIOD_US
    } else {
        period_us
    };
    if !(MIN_CPU_US..=MAX_CPU_PERIOD_US).contains(&period) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cpu_period_us ({period}) must be in {MIN_CPU_US}..={MAX_CPU_PERIOD_US}"),
        ));
    }
    if quota_us > 0 && quota_us < MIN_CPU_US {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cpu_quota_us ({quota_us}) must be 0 or >= {MIN_CPU_US}"),
        ));
    }
    Ok(period)
}

/// Opens the cgroup directory `path` **once** (`O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`); every later interface-file access is
/// descriptor-relative ([`apply_limits_at`], [`join_procs`],
/// [`update_limits`]), so nothing outside that cgroup can be written whatever
/// happens to the path afterwards.
///
/// # Errors
/// The directory is missing, a symlink, or not a directory.
pub fn open_cgroup_dir(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).unwrap_or(0))
        .open(path)
}

/// Moves the calling process into the cgroup pinned by `dir` (`cgroup.procs`
/// ← `0`, descriptor-relative).
///
/// # Errors
/// Write failure.
pub fn join_procs(dir: &std::fs::File) -> io::Result<()> {
    write_at(dir, "cgroup.procs", "0")
}

/// Moves the calling process into the container leaf `leaf`, or, when the
/// container divided its own cgroup (a container engine in a privileged
/// container moves everything into sub-cgroups, and the kernel then refuses
/// processes in the leaf itself with `EBUSY`), into the sub-cgroup of its
/// first process `init` (as runc does for `exec`).
///
/// # Errors
/// The join failed, or `init` is not below `leaf`.
pub fn join_leaf_or_child(leaf: &Path, init: i32) -> io::Result<()> {
    let refused = match join_procs(&open_cgroup_dir(leaf)?) {
        Err(e) if e.kind() == io::ErrorKind::ResourceBusy => e,
        r => return r,
    };
    let of_init = std::fs::read_to_string(format!("/proc/{init}/cgroup"))?;
    match child_cgroup(leaf, Path::new(crate::rt::CGROUP_ROOT), &of_init) {
        Some(child) => join_procs(&open_cgroup_dir(&child)?),
        None => Err(refused),
    }
}

/// The directory of the cgroup `proc_cgroup` (`/proc/<pid>/cgroup`) names,
/// if it is strictly below `leaf`.
fn child_cgroup(leaf: &Path, root: &Path, proc_cgroup: &str) -> Option<PathBuf> {
    let rel = proc_cgroup.lines().find_map(|l| l.strip_prefix("0::/"))?;
    let below = Path::new(rel);
    let plain = |c| matches!(c, std::path::Component::Normal(_));
    let dir = root.join(below);
    (below.components().all(plain) && dir.starts_with(leaf) && dir != leaf).then_some(dir)
}

/// Moves process `pid` (a raw pid of the caller's PID namespace) into the
/// cgroup pinned by `dir` (`cgroup.procs` ← `pid`, descriptor-relative).
///
/// # Errors
/// `pid <= 0` or a write failure.
pub fn join_pid_at(dir: &std::fs::File, pid: i32) -> io::Result<()> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup.procs: invalid pid",
        ));
    }
    write_at(dir, "cgroup.procs", &pid.to_string())
}

/// The pids in `cgroup.procs` of the cgroup pinned by `dir` (raw pids of
/// the caller's PID namespace; unparsable lines are skipped).
///
/// # Errors
/// Read failure.
pub fn procs_at(dir: &std::fs::File) -> io::Result<Vec<i32>> {
    Ok(read_at(dir, "cgroup.procs")?
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect())
}

/// Writes `1` to `cgroup.kill` of the cgroup pinned by `dir`.
///
/// # Errors
/// Write failure (e.g. kernel < 5.14).
pub fn kill_all_at(dir: &std::fs::File) -> io::Result<()> {
    write_at(dir, "cgroup.kill", "1")
}

/// The `cpu.weight` to write for `l` under `unset`, decided **before** any
/// byte is written: `Some(w)` to write, `None` to leave it. An explicit
/// `cpu_shares > 0` without a `cpu.weight` file fails closed.
fn weight_plan(dir: &std::fs::File, l: &LeafLimits, unset: UnsetShares) -> io::Result<Option<u64>> {
    let (weight, required) = match (l.cpu_shares, unset) {
        (0, UnsetShares::Keep) => return Ok(None),
        (0, UnsetShares::BestEffortFloor) => (BEST_EFFORT_CPU_WEIGHT, false),
        (s, _) => (cpu_shares_to_weight(s), true),
    };
    match open_write_probe(dir, "cpu.weight") {
        Ok(f) => {
            drop(f);
            Ok(Some(weight))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && required => Err(no_cpu_controller()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Launch-time limits of a fresh container leaf pinned by `dir` (opened with
/// [`open_cgroup_dir`]); returns [`applied`] bits. Never touches anything but
/// that directory's own interface files (descriptor-relative, `O_NOFOLLOW`,
/// never `O_CREAT`).
///
/// `memory.oom.group = 1` makes an OOM kill take down the whole container (pid 1
/// included), so the exit is `SIGKILL` + `oom_kill > 0` → `OOMKilled`, matching
/// upstream kubelet semantics on cgroup v2. The default NoSwap policy also
/// applies to containers without a memory limit, including BestEffort pods.
/// `cpu_shares == 0` gets the best-effort floor ([`UnsetShares::BestEffortFloor`]).
///
/// Every CPU file (quota and weight) is probed **before** the first write, so
/// a missing `cpu` controller fails the launch without writing anything.
///
/// # Errors
/// A requested limit is invalid, its controller is absent, or a write failed.
pub fn apply_limits_at(dir: &std::fs::File, l: &LeafLimits) -> io::Result<u32> {
    let period = validate_cpu_params(l.cpu_quota_us, l.cpu_period_us)?;
    if l.cpu_quota_us > 0 {
        match open_write_probe(dir, "cpu.max") {
            Ok(f) => drop(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(no_cpu_controller()),
            Err(e) => return Err(e),
        }
    }
    let weight = weight_plan(dir, l, UnsetShares::BestEffortFloor)?;
    let mut f = 0;
    // Kernels without swap accounting omit the knob. If it exists, a failed
    // write must not silently launch the container with unlimited swap.
    match write_at(dir, "memory.swap.max", "0") {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if l.memory_max > 0 {
        write_at(dir, "memory.max", &l.memory_max.to_string())?;
        drop(write_at(dir, "memory.oom.group", "1"));
        f |= applied::MEMORY_MAX;
    }
    if l.pids_max > 0 {
        write_at(dir, "pids.max", &l.pids_max.to_string())?;
        f |= applied::PIDS_MAX;
    }
    if l.cpu_quota_us > 0 {
        write_at(dir, "cpu.max", &format!("{} {period}", l.cpu_quota_us))?;
        f |= applied::CPU_MAX;
    }
    if let Some(w) = weight {
        write_at(dir, "cpu.weight", &w.to_string())?;
        f |= applied::CPU_WEIGHT;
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

fn open_write_probe(dir: &std::fs::File, name: &str) -> io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    // Probe existence, symlink confinement and write permissions WITHOUT `O_TRUNC`
    // so a failing pre-check never alters or truncates any file.
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
    Ok(std::fs::File::from(fd))
}

fn write_at(dir: &std::fs::File, name: &str, value: &str) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write as _;
    // `O_TRUNC` like a shell redirect into cgroupfs (kernfs ignores it); never
    // `O_CREAT`, so an absent controller file is `ENOENT` (kernfs answers an
    // `O_CREAT` open of a missing file with `EACCES`).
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

/// In-place resize of one container leaf (`Request::UpdateContainerResources`,
/// `unset` = [`UnsetShares::BestEffortFloor`]) or pod cgroup
/// (`Request::UpdatePodResources`, `unset` = [`UnsetShares::Keep`]): rewrites
/// `memory.max`, `cpu.max` and `cpu.weight` of the **live** cgroup `leaf`,
/// `0` = unlimited (`max`) for memory/quota. `pids.max` is never touched.
///
/// Invariants:
///
/// * the cgroup directory is opened once ([`open_cgroup_dir`]) and all
///   files are opened and written relative to that descriptor (`openat(.., O_NOFOLLOW)`),
///   so nothing outside the cgroup can be written, whatever happens to the path;
/// * quota, period (`1000..=1_000_000` µs), `memory.current <= memory_max`, and
///   controller availability / write access for every target file (`memory.max`,
///   `cpu.max`, `cpu.weight`) are validated **before** a single byte is written;
/// * if a later CPU write still fails after `memory.max` was updated, the
///   previous `memory.max` value is rolled back on a best-effort basis and the
///   error is returned (the caller still invalidates its actuation record);
/// * no `cpu` controller in the cgroup: an unlimited CPU request with
///   `cpu_shares == 0` is a no-op for CPU; any quota or explicit
///   `cpu_shares > 0` (including [`MIN_CPU_SHARES`] from `1m`/`2m`) fails with
///   [`no_cpu_controller`] before `memory.max` is touched;
/// * removing a CPU limit (`cpu_quota_us == 0`) writes `max <period>`, removing a
///   memory limit (`memory_max == 0`) writes `max` — exactly what upstream
///   kubelet expects back in `cpu.max` / `memory.max`.
///
/// # Errors
/// The cgroup is gone, parameters are invalid, the memory limit is below
/// current usage, a required controller is absent, or a write failed.
pub fn update_limits(leaf: &Path, l: &LeafLimits, unset: UnsetShares) -> io::Result<()> {
    // 1. Validate CPU quota / period before opening or mutating anything.
    let period = validate_cpu_params(l.cpu_quota_us, l.cpu_period_us)?;
    let dir = open_cgroup_dir(leaf)?;

    // 2. Validate memory usage before writing anything.
    if l.memory_max > 0 {
        let usage = read_at(&dir, "memory.current")?
            .trim()
            .parse::<u64>()
            .map_err(|_err| io::Error::from(io::ErrorKind::InvalidData))?;
        if usage > l.memory_max {
            return Err(below_usage(l.memory_max, usage));
        }
    }

    // 3. Probe-open all target files (verifying controller availability,
    //    symlink confinement and permissions) BEFORE writing a single byte.
    let prev_mem = read_at(&dir, "memory.max").ok();
    drop(open_write_probe(&dir, "memory.max")?);

    let write_cpu_max = match open_write_probe(&dir, "cpu.max") {
        Ok(f) => {
            drop(f);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if l.cpu_quota_us > 0 {
                return Err(no_cpu_controller());
            }
            false
        }
        Err(e) => return Err(e),
    };
    let cpu_weight = weight_plan(&dir, l, unset)?;

    // 4. Perform the writes; if a subsequent CPU write fails, roll back `memory.max`
    //    best-effort before returning the error.
    let mem_val = if l.memory_max > 0 {
        l.memory_max.to_string()
    } else {
        "max".to_owned()
    };
    write_at(&dir, "memory.max", &mem_val)?;

    let cpu_res = (|| -> io::Result<()> {
        if write_cpu_max {
            let cpu = if l.cpu_quota_us > 0 {
                format!("{} {period}", l.cpu_quota_us)
            } else {
                format!("max {period}")
            };
            write_at(&dir, "cpu.max", &cpu)?;
        }
        if let Some(weight) = cpu_weight {
            write_at(&dir, "cpu.weight", &weight.to_string())?;
        }
        Ok(())
    })();

    if let Err(e) = cpu_res {
        if let Some(prev) = prev_mem.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            write_at(&dir, "memory.max", prev).ok();
        }
        return Err(e);
    }
    Ok(())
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

/// Writes `1` to `<dir>/cgroup.kill` (SIGKILLs every process in the subtree)
/// through [`open_cgroup_dir`] + [`kill_all_at`]: `O_NOFOLLOW`, never
/// `O_CREAT` (a missing `cgroup.kill` is `NotFound`, nothing is created).
///
/// # Errors
/// Write failure (e.g. kernel < 5.14 or dir gone).
pub fn kill_all(dir: &Path) -> io::Result<()> {
    kill_all_at(&open_cgroup_dir(dir)?)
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

/// Most cgroups [`remove_children`] visits in one pass; the next retry goes on.
const REMOVE_CHILDREN_MAX: usize = 4096;

/// Removes the empty cgroups below `dir`, which a privileged container may
/// have made: `cgroup.kill` ends their processes and leaves the directories.
/// A populated one refuses its `rmdir` and stays.
pub fn remove_children(dir: &Path) {
    let mut found = vec![dir.to_path_buf()];
    let mut next = 0;
    while let Some(d) = found.get(next) {
        next += 1;
        let Ok(entries) = std::fs::read_dir(d) else {
            continue;
        };
        for e in entries.flatten() {
            if found.len() <= REMOVE_CHILDREN_MAX && e.file_type().is_ok_and(|t| t.is_dir()) {
                found.push(e.path());
            }
        }
    }
    // Parents were found before their children.
    for d in found.iter().skip(1).rev() {
        drop(std::fs::remove_dir(d));
    }
}

/// One non-blocking removal attempt: `rmdir`; on `EBUSY` writes `cgroup.kill`,
/// removes what the container made below it ([`remove_children`]) and tries
/// once more.
///
/// # Errors
/// Unexpected `rmdir` failure.
pub fn try_remove(dir: &Path) -> io::Result<Removal> {
    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(Removal::Removed),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Removal::Absent),
        Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
            drop(kill_all(dir));
            remove_children(dir);
            Ok(match std::fs::remove_dir(dir) {
                Ok(()) => Removal::Removed,
                Err(_) => Removal::Busy,
            })
        }
        Err(e) => Err(e),
    }
}

/// `statfs(2)` `f_type` of cgroup v2.
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

/// [`try_remove`] for a cgroup directory pinned by `dir` ([`open_cgroup_dir`]),
/// fully fd-anchored: the **parent** of `path` is opened once (`O_DIRECTORY |
/// O_NOFOLLOW`) and must be a `cgroup2` directory (`fstatfs`); the entry
/// `file_name(path)` beneath it must be **that** pinned directory
/// (`fstatat(parent, name, AT_SYMLINK_NOFOLLOW)` vs `fstat(dir)` `(dev, ino)`);
/// removal is `unlinkat(parent, name, AT_REMOVEDIR)` — no full-path
/// re-resolution. On `EBUSY` the `cgroup.kill` write goes through the pin
/// ([`kill_all_at`]), never the path. A non-cgroup2 parent or an identity
/// mismatch is `InvalidData` and nothing is removed.
///
/// # Errors
/// Identity / filesystem mismatch, a `path` without a plain final component,
/// or an unexpected `open` / `stat` / `unlinkat` failure.
pub fn try_remove_pinned(path: &Path, dir: &std::fs::File) -> io::Result<Removal> {
    try_remove_pinned_in(path, dir, true)
}

fn try_remove_pinned_in(
    path: &Path,
    dir: &std::fs::File,
    require_cgroup2: bool,
) -> io::Result<Removal> {
    use rustix::fs::AtFlags;
    let mismatch = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(mismatch("cgroup path has no parent / final component"));
    };
    let parent = match open_cgroup_dir(parent) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Removal::Absent),
        Err(e) => return Err(e),
    };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let parent_fs = rustix::fs::fstatfs(&parent)?.f_type as i64;
    if require_cgroup2 && parent_fs != CGROUP2_SUPER_MAGIC {
        return Err(mismatch("cgroup parent is not a cgroup2 directory"));
    }
    let st = match rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(Removal::Absent),
        Err(e) => return Err(e.into()),
    };
    let pin = rustix::fs::fstat(dir)?;
    if (st.st_dev, st.st_ino) != (pin.st_dev, pin.st_ino) {
        return Err(mismatch("cgroup path no longer names the pinned directory"));
    }
    match rustix::fs::unlinkat(&parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => Ok(Removal::Removed),
        Err(rustix::io::Errno::NOENT) => Ok(Removal::Absent),
        Err(rustix::io::Errno::BUSY) => {
            drop(kill_all_at(dir));
            Ok(Removal::Busy)
        }
        Err(e) => Err(e.into()),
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
    fn an_exec_joins_only_a_cgroup_below_the_leaf() {
        let (root, leaf) = (
            Path::new("/sys/fs/cgroup"),
            Path::new("/sys/fs/cgroup/pod-1/ctr-a"),
        );
        let child = |s: &str| child_cgroup(leaf, root, s);
        let init = root.join("pod-1/ctr-a/init");
        assert_eq!(child("0::/pod-1/ctr-a/init\n"), Some(init));
        for other in [
            "",
            "0::/\n",
            "0::/pod-1/ctr-a\n",
            "0::/pod-1/ctr-ab/init\n",
            "0::/pod-1/ctr-a/../ctr-b\n",
            "0::/pod-1/ctr-b/init\n",
            "1:cpu:/pod-1/ctr-a/init\n",
        ] {
            assert_eq!(child(other), None, "{other:?}");
        }
    }

    #[test]
    fn nested_cgroups_are_removed_unless_in_use() {
        let tmp = ScratchDir::new("nested").unwrap();
        let leaf = tmp.path().join("ctr-a");
        std::fs::create_dir_all(leaf.join("docker/one/two")).unwrap();
        std::fs::create_dir_all(leaf.join("init")).unwrap();
        // Stands for a process: `rmdir` refuses it.
        std::fs::write(leaf.join("docker/busy"), "").unwrap();
        remove_children(&leaf);
        assert!(!leaf.join("init").exists() && !leaf.join("docker/one").exists());
        assert!(leaf.join("docker/busy").exists());
        std::fs::remove_file(leaf.join("docker/busy")).unwrap();
        remove_children(&leaf);
        assert_eq!(std::fs::read_dir(&leaf).unwrap().count(), 0);
        remove_children(&tmp.path().join("missing"));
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

    /// A cgroup v2 tree modelling the kernel's top-down rule: a cgroup is
    /// offered what its parent enables (the root is offered everything),
    /// `+X` of an unoffered controller is `ENOENT`, `-X` while a child
    /// enables `X` is `EBUSY`.
    #[derive(Default)]
    struct FakeTree {
        /// path → enabled controllers (`cgroup.subtree_control`).
        dirs: std::cell::RefCell<std::collections::BTreeMap<PathBuf, Vec<&'static str>>>,
        root: PathBuf,
        /// Directories whose `cgroup.subtree_control` is read-only to us.
        read_only: Vec<PathBuf>,
        /// Errno for every `+cpu` write into this directory.
        fail_cpu: Option<(PathBuf, rustix::io::Errno)>,
        /// `+cpu` into this directory "succeeds" without effect.
        ignore_cpu: Option<PathBuf>,
        /// Times "systemd" withdraws `cpu` from the root just before a
        /// child's write (the race [`delegate_cpu`] retries).
        withdraw_root_cpu: std::cell::Cell<u32>,
        writes: std::cell::RefCell<Vec<(PathBuf, String)>>,
    }

    const ALL: &[&str] = &["cpuset", "cpu", "io", "memory", "pids"];

    impl FakeTree {
        /// `/cg` (root, enabling `root_enabled`) with `/cg/rk` (enabling `rk_enabled`).
        fn new(root_enabled: &[&'static str], rk_enabled: &[&'static str]) -> Self {
            let t = Self {
                root: PathBuf::from("/cg"),
                ..Self::default()
            };
            t.dirs
                .borrow_mut()
                .insert(PathBuf::from("/cg"), root_enabled.to_vec());
            t.dirs
                .borrow_mut()
                .insert(PathBuf::from("/cg/rk"), rk_enabled.to_vec());
            t
        }

        fn offered(&self, dir: &Path) -> Option<Vec<&'static str>> {
            if dir == self.root {
                return Some(ALL.to_vec());
            }
            self.dirs.borrow().get(dir.parent()?).cloned()
        }

        fn enabled(&self, dir: &Path) -> Vec<&'static str> {
            self.dirs.borrow().get(dir).cloned().unwrap_or_default()
        }

        fn disable(&self, dir: &Path, c: &str) -> io::Result<()> {
            let busy = self
                .dirs
                .borrow()
                .iter()
                .any(|(p, en)| p.parent() == Some(dir) && en.contains(&c));
            if busy {
                return Err(rustix::io::Errno::BUSY.into());
            }
            if let Some(en) = self.dirs.borrow_mut().get_mut(dir) {
                en.retain(|x| *x != c);
            }
            Ok(())
        }
    }

    impl ControlFiles for FakeTree {
        fn read(&self, dir: &Path, name: &str) -> io::Result<String> {
            if !self.dirs.borrow().contains_key(dir) {
                return Err(io::ErrorKind::NotFound.into());
            }
            match name {
                CONTROLLERS => Ok(self.offered(dir).unwrap_or_default().join(" ")),
                SUBTREE_CONTROL => Ok(self.enabled(dir).join(" ")),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }

        fn write(&self, dir: &Path, name: &str, value: &str) -> io::Result<()> {
            assert_eq!(name, SUBTREE_CONTROL);
            self.writes
                .borrow_mut()
                .push((dir.to_path_buf(), value.to_owned()));
            if self.read_only.iter().any(|p| p == dir) {
                return Err(rustix::io::Errno::ACCESS.into());
            }
            if dir != self.root && self.withdraw_root_cpu.get() > 0 {
                self.withdraw_root_cpu.set(self.withdraw_root_cpu.get() - 1);
                let root = self.root.clone();
                self.disable(&root, "cpu")?;
            }
            for tok in value.split_ascii_whitespace() {
                let (on, c) = tok.split_at(1);
                let c = *ALL.iter().find(|x| **x == c).unwrap_or(&"?");
                if on == "-" {
                    self.disable(dir, c)?;
                    continue;
                }
                if !self.offered(dir).is_some_and(|o| o.contains(&c)) {
                    return Err(rustix::io::Errno::NOENT.into());
                }
                if c == "cpu" {
                    if let Some((_, e)) = self.fail_cpu.as_ref().filter(|(p, _)| p == dir) {
                        return Err((*e).into());
                    }
                    if self.ignore_cpu.as_deref() == Some(dir) {
                        continue;
                    }
                }
                if let Some(en) = self.dirs.borrow_mut().get_mut(dir) {
                    if !en.contains(&c) {
                        en.push(c);
                    }
                }
            }
            Ok(())
        }

        fn writable(&self, dir: &Path, _name: &str) -> bool {
            !self.read_only.iter().any(|p| p == dir)
        }
    }

    fn rk() -> &'static Path {
        Path::new("/cg/rk")
    }

    #[test]
    fn fake_tree_models_the_kernel_rule() {
        let t = FakeTree::new(&["memory", "pids"], &[]);
        // The root does not hand cpu down: +cpu in its child is ENOENT.
        let e = t.write(rk(), SUBTREE_CONTROL, "+cpu").err();
        assert_eq!(
            e.and_then(|e| e.raw_os_error()),
            Some(rustix::io::Errno::NOENT.raw_os_error())
        );
        t.write(Path::new("/cg"), SUBTREE_CONTROL, "+cpu")
            .unwrap_or_else(|e| panic!("{e}"));
        t.write(rk(), SUBTREE_CONTROL, "+cpu")
            .unwrap_or_else(|e| panic!("{e}"));
        // ...and cannot be withdrawn from the root while rk enables it.
        let e = t.write(Path::new("/cg"), SUBTREE_CONTROL, "-cpu").err();
        assert_eq!(
            e.and_then(|e| e.raw_os_error()),
            Some(rustix::io::Errno::BUSY.raw_os_error())
        );
    }

    #[test]
    fn cpu_already_delegated_writes_nothing() {
        let t = FakeTree::new(&["cpu", "memory", "pids"], &["cpu", "memory", "pids"]);
        assert_eq!(delegate_cpu(&t, rk()).ok(), Some(true));
        assert!(t.writes.borrow().is_empty());
        assert!(delegate_cpu_blocker(&t, rk()).is_none());
    }

    #[test]
    fn cpu_offered_by_parent_is_enabled_in_dir_only() {
        let t = FakeTree::new(&["cpu", "memory", "pids"], &["memory", "pids"]);
        assert!(delegate_cpu_blocker(&t, rk()).is_none());
        assert_eq!(delegate_cpu(&t, rk()).ok(), Some(true));
        assert_eq!(
            *t.writes.borrow(),
            [(PathBuf::from("/cg/rk"), "+cpu".to_owned())]
        );
    }

    #[test]
    fn cpu_absent_at_root_is_enabled_in_the_parent_then_pinned() {
        // The Fedora/systemd case: no unit needs cpu, so the root does not
        // hand it down and `+cpu` in rk alone would be ENOENT.
        let t = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        assert!(matches!(
            enable_cpu(&t, rk()),
            Err(CpuBlocker::NotOffered { .. })
        ));
        assert!(delegate_cpu_blocker(&t, rk()).is_none(), "root is writable");
        assert_eq!(delegate_cpu(&t, rk()).ok(), Some(true));
        assert!(t.enabled(rk()).contains(&"cpu"));
        // systemd can no longer withdraw it from the root.
        assert!(t.write(Path::new("/cg"), SUBTREE_CONTROL, "-cpu").is_err());
        assert!(t.enabled(Path::new("/cg")).contains(&"cpu"));
    }

    #[test]
    fn cpu_withdrawn_between_the_two_writes_is_retried() {
        let t = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        t.withdraw_root_cpu.set(1);
        assert_eq!(delegate_cpu(&t, rk()).ok(), Some(true));
        // A root that never keeps cpu: give up after the bounded retries.
        let t2 = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        t2.withdraw_root_cpu.set(u32::MAX);
        let e = delegate_cpu(&t2, rk());
        assert!(
            matches!(&e, Err(CpuBlocker::Io { op, error, .. }) if op.starts_with("write +cpu") && error.kind() == io::ErrorKind::NotFound),
            "{e:?}"
        );
        // Each attempt re-enabled cpu in the root first.
        let root_writes = t2
            .writes
            .borrow()
            .iter()
            .filter(|(p, _)| p == Path::new("/cg"))
            .count();
        assert_eq!(root_writes, CPU_ENABLE_ATTEMPTS);
    }

    #[test]
    fn cpu_not_offered_to_the_parent_fails_naming_the_parent() {
        // rk-parent is a non-root cgroup (/cg/rk) whose own parent (/cg)
        // does not offer cpu: never walk further up.
        let t = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        t.dirs
            .borrow_mut()
            .insert(PathBuf::from("/cg/rk/p"), vec!["memory", "pids"]);
        let p = Path::new("/cg/rk/p");
        let pre = delegate_cpu_blocker(&t, p);
        assert!(
            matches!(&pre, Some(CpuBlocker::NotOffered { dir, .. }) if dir == rk()),
            "{pre:?}"
        );
        let e = delegate_cpu(&t, p);
        assert!(
            matches!(&e, Err(CpuBlocker::NotOffered { dir, controllers }) if dir == rk() && controllers == "memory pids"),
            "{e:?}"
        );
        assert!(
            !t.enabled(Path::new("/cg")).contains(&"cpu"),
            "root untouched"
        );
        let msg = e.err().map_or_else(String::new, |e| e.to_string());
        assert!(msg.contains("/cg/rk/cgroup.controllers"), "{msg}");
    }

    #[test]
    fn cpu_enable_failing_is_reported_with_errno() {
        let mut t = FakeTree::new(&["cpu", "memory", "pids"], &["memory", "pids"]);
        t.fail_cpu = Some((rk().to_path_buf(), rustix::io::Errno::INVAL));
        let e = delegate_cpu(&t, rk());
        let msg = e
            .as_ref()
            .err()
            .map_or_else(String::new, ToString::to_string);
        assert!(matches!(e, Err(CpuBlocker::Io { .. })), "{msg}");
        assert!(
            msg.contains("write +cpu") && msg.contains("RT_GROUP_SCHED"),
            "{msg}"
        );
        let io: io::Error = delegate_cpu(&t, rk())
            .err()
            .map_or_else(|| io::Error::other("unexpected success"), Into::into);
        assert_eq!(io.raw_os_error(), None);
        assert_eq!(io.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn cpu_write_without_effect_is_not_applied() {
        let mut t = FakeTree::new(&["cpu", "memory", "pids"], &["memory", "pids"]);
        t.ignore_cpu = Some(rk().to_path_buf());
        let e = delegate_cpu(&t, rk());
        assert!(
            matches!(&e, Err(CpuBlocker::NotApplied { subtree_control, .. }) if subtree_control == "memory pids"),
            "{e:?}"
        );
    }

    #[test]
    fn cpu_not_enabled_in_a_read_only_parent_is_a_preflight_blocker() {
        let mut t = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        t.read_only = vec![PathBuf::from("/cg")];
        let pre = delegate_cpu_blocker(&t, rk());
        assert!(
            matches!(pre, Some(CpuBlocker::NotWritable { .. })),
            "{pre:?}"
        );
        let e = delegate_cpu(&t, rk());
        assert!(matches!(e, Err(CpuBlocker::Io { .. })), "{e:?}");
        assert_eq!(
            io::Error::from(CpuBlocker::NotWritable {
                dir: PathBuf::new()
            })
            .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn cpu_checks_skip_non_cgroup_dirs() {
        let t = FakeTree::new(&["cpu"], &[]);
        let nowhere = Path::new("/tmp/not-a-cgroup/rk");
        assert_eq!(delegate_cpu(&t, nowhere).ok(), Some(false));
        assert!(delegate_cpu_blocker(&t, nowhere).is_none());
        assert!(cpu_offered_blocker(&t, nowhere).is_none());
    }

    #[test]
    fn cpu_offered_blocker_checks_the_dir_itself() {
        let t = FakeTree::new(&["memory", "pids"], &["memory", "pids"]);
        let b = cpu_offered_blocker(&t, rk());
        assert!(
            matches!(&b, Some(CpuBlocker::NotOffered { dir, .. }) if dir == rk()),
            "{b:?}"
        );
        let ok = FakeTree::new(&["cpu", "memory", "pids"], &[]);
        assert!(cpu_offered_blocker(&ok, rk()).is_none());
        assert!(t.writes.borrow().is_empty() && ok.writes.borrow().is_empty());
    }

    #[test]
    fn optional_controllers_are_enabled_in_the_parent_then_in_dir() {
        let base = ["cpu", "memory", "pids"];
        let t = FakeTree::new(&base, &base);
        delegate_optional(&t, rk());
        for dir in [Path::new("/cg"), rk()] {
            let on = t.read(dir, SUBTREE_CONTROL).unwrap();
            for c in OPTIONAL_CONTROLLERS {
                assert!(has_controller(&on, c), "{c} in {}: {on}", dir.display());
            }
        }
        let writes = t.writes.borrow().len();
        delegate_optional(&t, rk());
        assert_eq!(t.writes.borrow().len(), writes, "nothing left to write");
    }

    #[test]
    fn a_controller_the_parent_may_not_hand_down_is_skipped() {
        // The parent is read-only and offers only `io`.
        let mut t = FakeTree::new(&["io", "memory", "pids"], &["memory", "pids"]);
        t.read_only = vec![PathBuf::from("/cg")];
        assert!(!enable_optional(&t, rk()));
        delegate_optional(&t, rk());
        assert_eq!(
            t.read(rk(), SUBTREE_CONTROL).unwrap(),
            "memory pids io",
            "io is on although cpuset is not offered"
        );
        // Not a cgroup: nothing is written.
        let none = FakeTree::default();
        delegate_optional(&none, Path::new("/nowhere/rk"));
        assert!(none.writes.borrow().is_empty());
    }

    #[test]
    fn prepare_delegating_outside_cgroupfs_still_succeeds() {
        // A plain directory has no cgroup.controllers: cpu is "not offered",
        // which prepare_delegating tolerates (reported once by rt startup).
        let dir = ScratchDir::new("prep-deleg").unwrap_or_else(|e| panic!("{e}"));
        let ctl = prepare_delegating(&dir.0.join("pod")).unwrap_or_else(|e| panic!("{e}"));
        assert!(!has_controller(&ctl, "cpu"), "{ctl}");
    }

    /// Launch-time limits through the pinned directory, as `LeafGuard::join` does.
    fn apply(leaf: &Path, l: &LeafLimits) -> io::Result<u32> {
        apply_limits_at(&open_cgroup_dir(leaf)?, l)
    }

    #[test]
    fn no_swap_is_independent_of_the_memory_limit() {
        let d = ScratchDir::new("noswap").unwrap();
        let leaf = d.path();
        let swap = leaf.join("memory.swap.max");
        let memory = leaf.join("memory.max");
        let limits = LeafLimits::default();
        // Kernels without swap accounting do not have this interface.
        assert_eq!(apply(leaf, &limits).unwrap(), 0);
        assert!(!swap.exists());
        std::fs::write(&memory, "max").unwrap();
        std::fs::write(&swap, "max").unwrap();
        assert_eq!(apply(leaf, &limits).unwrap(), 0);
        assert_eq!(std::fs::read_to_string(&swap).unwrap(), "0");
        assert_eq!(std::fs::read_to_string(&memory).unwrap(), "max");

        std::fs::write(&swap, "max").unwrap();
        let limited = LeafLimits {
            memory_max: 4096,
            ..limits
        };
        assert_eq!(apply(leaf, &limited).unwrap(), applied::MEMORY_MAX);
        assert_eq!(std::fs::read_to_string(&swap).unwrap(), "0");
        std::fs::remove_file(&swap).unwrap();
        std::os::unix::fs::symlink(&memory, &swap).unwrap();
        assert!(apply(leaf, &limits).is_err());
        assert_eq!(std::fs::read_to_string(&memory).unwrap(), "4096");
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
            drop(std::fs::remove_dir_all(&self.0));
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
        update_limits(&leaf, &l(4096, 20_000), UnsetShares::Keep).unwrap();
        assert_eq!(read("memory.max"), "4096");
        assert_eq!(read("cpu.max"), "20000 100000");
        // Idempotent.
        update_limits(&leaf, &l(4096, 20_000), UnsetShares::Keep).unwrap();
        assert_eq!(read("memory.max"), "4096");
        // Below current usage: refused before anything is written.
        let e = update_limits(&leaf, &l(999, 50_000), UnsetShares::Keep).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("below current usage (1000)"), "{e}");
        assert_eq!(read("memory.max"), "4096");
        assert_eq!(read("cpu.max"), "20000 100000");
        // 0 = unlimited; pids.max is never touched.
        update_limits(&leaf, &l(0, 0), UnsetShares::Keep).unwrap();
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
            update_limits(&leaf, &quota, UnsetShares::Keep)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        update_limits(&leaf, &LeafLimits::default(), UnsetShares::Keep).unwrap();
        // A symlinked leaf, or a symlinked interface file, is never followed.
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("memory.max"), "untouched").unwrap();
        let link = d.path().join("ctr-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(update_limits(&link, &LeafLimits::default(), UnsetShares::Keep).is_err());
        std::fs::remove_file(leaf.join("memory.max")).unwrap();
        std::os::unix::fs::symlink(outside.join("memory.max"), leaf.join("memory.max")).unwrap();
        assert!(update_limits(&leaf, &LeafLimits::default(), UnsetShares::Keep).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("memory.max")).unwrap(),
            "untouched"
        );
        // A leaf that is gone.
        assert_eq!(
            update_limits(
                &d.path().join("nope"),
                &LeafLimits::default(),
                UnsetShares::Keep
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn cpu_shares_to_weight_matches_upstream_and_updates_cpu_weight_only() {
        assert_eq!(cpu_shares_to_weight(0), 0);
        assert_eq!(cpu_shares_to_weight(1), 1);
        assert_eq!(cpu_shares_to_weight(2), 1);
        assert_eq!(cpu_shares_to_weight(1024), 100);
        assert_eq!(cpu_shares_to_weight(262_144), 10_000);
        assert_eq!(cpu_shares_to_weight(500_000), 10_000);
        // Monotonic across standard Kubernetes CPU requests (100m, 250m, 500m, 1000m, 2000m).
        let w100 = cpu_shares_to_weight(102);
        let w250 = cpu_shares_to_weight(256);
        let w500 = cpu_shares_to_weight(512);
        let w1000 = cpu_shares_to_weight(1024);
        let w2000 = cpu_shares_to_weight(2048);
        assert!(w100 > 1 && w100 < w250 && w250 < w500 && w500 < w1000 && w1000 < w2000);

        let d = ScratchDir::new("f29").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        for (f, v) in [
            ("memory.current", "0\n"),
            ("memory.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("cpu.weight", "100\n"),
        ] {
            std::fs::write(leaf.join(f), v).unwrap();
        }
        // Initial creation applies cpu.weight from cpu_shares.
        let init = LeafLimits {
            cpu_shares: 102,
            ..LeafLimits::default()
        };
        let bits = apply(&leaf, &init).unwrap();
        assert_ne!(bits & applied::CPU_WEIGHT, 0);
        assert_eq!(
            std::fs::read_to_string(leaf.join("cpu.weight")).unwrap(),
            w100.to_string()
        );
        // CPU-request-only resize (no quota / memory limit change) updates cpu.weight.
        let resized = LeafLimits {
            cpu_shares: 512,
            ..LeafLimits::default()
        };
        update_limits(&leaf, &resized, UnsetShares::Keep).unwrap();
        assert_eq!(
            std::fs::read_to_string(leaf.join("cpu.weight")).unwrap(),
            w500.to_string()
        );
        // Missing cpu.weight when cpu_shares > 0 fails closed BEFORE writing memory.max.
        std::fs::remove_file(leaf.join("cpu.weight")).unwrap();
        std::fs::write(leaf.join("memory.max"), "4096").unwrap();
        let err = update_limits(
            &leaf,
            &LeafLimits {
                memory_max: 8192,
                cpu_shares: 1024,
                ..LeafLimits::default()
            },
            UnsetShares::Keep,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max")).unwrap(),
            "4096"
        );
    }

    /// Astra R1 #1: "no CPU request" (`cpu_shares == 0`) and an explicit tiny
    /// request (`1m`/`2m` → `MIN_CPU_SHARES`) stay distinct. Without `+cpu`,
    /// the absent request is a best-effort no-op at launch AND on a container
    /// resize, while the explicit `2` fails closed (nothing written) at
    /// launch AND on resize. With `+cpu`, the absent request writes
    /// `cpu.weight = 1` on a container leaf but is left untouched on a pod
    /// cgroup (`UnsetShares::Keep`). Adding / removing CPU and memory limits
    /// writes exactly what upstream expects back.
    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn absent_vs_explicit_min_shares_and_limit_add_remove() {
        assert_eq!(cpu_shares_to_weight(MIN_CPU_SHARES), BEST_EFFORT_CPU_WEIGHT);
        let floor = UnsetShares::BestEffortFloor;

        // No cpu controller (no cpu.* files).
        let d = ScratchDir::new("floor").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("memory.current"), "0\n").unwrap();
        std::fs::write(leaf.join("memory.max"), "max\n").unwrap();
        let absent = LeafLimits {
            memory_max: 4096,
            ..LeafLimits::default()
        };
        let bits = apply(&leaf, &absent).unwrap();
        assert_eq!(bits & applied::CPU_WEIGHT, 0);
        assert_ne!(bits & applied::MEMORY_MAX, 0);
        update_limits(&leaf, &absent, floor).unwrap();
        assert!(!leaf.join("cpu.weight").exists(), "never O_CREAT");
        std::fs::write(leaf.join("memory.max"), "4096").unwrap();
        for explicit in [MIN_CPU_SHARES, 20] {
            let req = LeafLimits {
                memory_max: 8192,
                cpu_shares: explicit,
                ..LeafLimits::default()
            };
            assert_eq!(
                apply(&leaf, &req).unwrap_err().kind(),
                io::ErrorKind::Unsupported,
                "launch, explicit shares {explicit}"
            );
            assert_eq!(
                update_limits(&leaf, &req, floor).unwrap_err().kind(),
                io::ErrorKind::Unsupported,
                "resize, explicit shares {explicit}"
            );
            // Fail closed BEFORE any write.
            assert_eq!(
                read_at(&open_cgroup_dir(&leaf).unwrap(), "memory.max").unwrap(),
                "4096"
            );
        }
        // A quota without `cpu.max` fails the launch before memory is written.
        let quota = LeafLimits {
            memory_max: 8192,
            cpu_quota_us: 1000,
            ..LeafLimits::default()
        };
        assert_eq!(
            apply(&leaf, &quota).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max")).unwrap(),
            "4096"
        );

        // With the cpu controller.
        let d = ScratchDir::new("floorcpu").unwrap();
        let leaf = d.path().join("ctr-b");
        std::fs::create_dir(&leaf).unwrap();
        for (n, v) in [
            ("memory.current", "0\n"),
            ("memory.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("cpu.weight", "100\n"),
        ] {
            std::fs::write(leaf.join(n), v).unwrap();
        }
        let read = |n: &str| std::fs::read_to_string(leaf.join(n)).unwrap();
        // Absent request at launch: weight 1 (never the kernel default 100).
        let bits = apply(&leaf, &LeafLimits::default()).unwrap();
        assert_ne!(bits & applied::CPU_WEIGHT, 0);
        assert_eq!(read("cpu.weight"), "1");
        let l = |memory_max, cpu_quota_us, cpu_shares| LeafLimits {
            memory_max,
            cpu_quota_us,
            cpu_period_us: if cpu_quota_us == 0 {
                0
            } else {
                DEFAULT_CPU_PERIOD_US
            },
            cpu_shares,
            ..LeafLimits::default()
        };
        // + CPU request (20m -> 20 shares -> weight 6).
        update_limits(&leaf, &l(0, 0, 20), floor).unwrap();
        assert_eq!(read("cpu.weight"), "6");
        assert_eq!(read("cpu.max"), "max 100000");
        // + CPU limit (35m -> 3500 us), request 25m -> weight 6.
        update_limits(&leaf, &l(0, 3500, 25), floor).unwrap();
        assert_eq!(read("cpu.max"), "3500 100000");
        assert_eq!(read("cpu.weight"), "6");
        // Equivalents: 10m and 5m both floor to the 1000 us minimum quota;
        // explicit 1m/2m -> weight 1.
        update_limits(&leaf, &l(0, 1000, MIN_CPU_SHARES), floor).unwrap();
        assert_eq!(read("cpu.max"), "1000 100000");
        assert_eq!(read("cpu.weight"), "1");
        // Remove the CPU limit (and request): back to the floor.
        update_limits(&leaf, &l(0, 0, 20), floor).unwrap();
        update_limits(&leaf, &l(0, 0, 0), floor).unwrap();
        assert_eq!(read("cpu.max"), "max 100000");
        assert_eq!(read("cpu.weight"), "1");
        // Pod cgroup: an absent request leaves cpu.weight untouched.
        std::fs::write(leaf.join("cpu.weight"), "77").unwrap();
        update_limits(&leaf, &l(0, 0, 0), UnsetShares::Keep).unwrap();
        assert_eq!(read("cpu.weight"), "77");
        // + / - memory limit (50Mi).
        update_limits(&leaf, &l(50 << 20, 0, 20), floor).unwrap();
        assert_eq!(read("memory.max"), (50u64 << 20).to_string());
        update_limits(&leaf, &l(0, 0, 20), floor).unwrap();
        assert_eq!(read("memory.max"), "max");
        // The pinned directory never follows a symlinked leaf.
        let link = d.path().join("ctr-link");
        std::os::unix::fs::symlink(&leaf, &link).unwrap();
        assert!(open_cgroup_dir(&link).is_err());
        let dir = open_cgroup_dir(&leaf).unwrap();
        join_target_is_descriptor_relative(&dir, &leaf);
    }

    /// Astra R2 #4: path-based `kill_all` never creates `cgroup.kill`, and
    /// `try_remove_pinned` only removes the directory it pinned.
    #[test]
    fn kill_and_remove_never_create_and_respect_the_pin() {
        let d = ScratchDir::new("pinrm").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        assert_eq!(kill_all(&leaf).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!leaf.join("cgroup.kill").exists(), "never O_CREAT");
        let link = d.path().join("ctr-link");
        std::os::unix::fs::symlink(&leaf, &link).unwrap();
        assert!(kill_all(&link).is_err(), "never follows a symlinked dir");

        // The path was swapped for another directory: nothing is removed.
        let dir = open_cgroup_dir(&leaf).unwrap();
        let moved = d.path().join("ctr-a.moved");
        std::fs::rename(&leaf, &moved).unwrap();
        std::fs::create_dir(&leaf).unwrap();
        let e = try_remove_pinned_in(&leaf, &dir, false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(leaf.is_dir() && moved.is_dir());
        // A symlink at the path is never the pinned directory.
        std::fs::remove_dir(&leaf).unwrap();
        std::os::unix::fs::symlink(&moved, &leaf).unwrap();
        assert_eq!(
            try_remove_pinned_in(&leaf, &dir, false).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_file(&leaf).unwrap();
        // The real entry point refuses a parent that is not cgroup2 (this
        // scratch directory), removing nothing.
        assert_eq!(
            try_remove_pinned(&moved, &dir).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(moved.is_dir());
        // A symlinked parent is never followed.
        let plink = d.path().join("parent-link");
        std::os::unix::fs::symlink(d.path(), &plink).unwrap();
        assert!(try_remove_pinned_in(&plink.join("ctr-a.moved"), &dir, false).is_err());
        assert!(moved.is_dir());
        // The pinned directory itself (fd-anchored unlinkat): removed, then absent.
        assert_eq!(
            try_remove_pinned_in(&moved, &dir, false).unwrap(),
            Removal::Removed
        );
        assert!(!moved.exists());
        assert_eq!(
            try_remove_pinned_in(&moved, &dir, false).unwrap(),
            Removal::Absent
        );
        assert_eq!(CGROUP2_SUPER_MAGIC, crate::launch::CGROUP2_SUPER_MAGIC);
    }

    /// `join_procs` / `kill_all_at` write the pinned directory's own files.
    fn join_target_is_descriptor_relative(dir: &std::fs::File, leaf: &Path) {
        std::fs::write(leaf.join("cgroup.procs"), "").unwrap();
        std::fs::write(leaf.join("cgroup.kill"), "").unwrap();
        // Renaming the path away after pinning does not redirect the writes.
        let moved = leaf.with_extension("moved");
        std::fs::rename(leaf, &moved).unwrap();
        std::fs::create_dir(leaf).unwrap();
        join_procs(dir).unwrap();
        kill_all_at(dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(moved.join("cgroup.procs")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(moved.join("cgroup.kill")).unwrap(),
            "1"
        );
        assert!(!leaf.join("cgroup.procs").exists());
    }

    #[test]
    fn update_limits_validates_controllers_and_quota_before_writing_memory() {
        let d = ScratchDir::new("f30").unwrap();
        let leaf = d.path().join("ctr-a");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("memory.current"), "0\n").unwrap();
        std::fs::write(leaf.join("memory.max"), "4096").unwrap();
        // No cpu.max file (cpu controller not delegated): memory.max MUST remain untouched.
        let req = LeafLimits {
            memory_max: 8192,
            cpu_quota_us: 20_000,
            cpu_period_us: 100_000,
            ..LeafLimits::default()
        };
        assert_eq!(
            update_limits(&leaf, &req, UnsetShares::Keep)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max")).unwrap(),
            "4096",
            "memory.max must not be modified when cpu controller is unavailable"
        );
        // Invalid cpu period (< 1000) or quota (< 1000): rejected before writing memory.max.
        std::fs::write(leaf.join("cpu.max"), "max 100000\n").unwrap();
        let bad_period = LeafLimits {
            memory_max: 8192,
            cpu_quota_us: 20_000,
            cpu_period_us: 500,
            ..LeafLimits::default()
        };
        assert_eq!(
            update_limits(&leaf, &bad_period, UnsetShares::Keep)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max")).unwrap(),
            "4096",
            "memory.max must not be modified when cpu period is invalid"
        );
        let bad_quota = LeafLimits {
            memory_max: 8192,
            cpu_quota_us: 500,
            cpu_period_us: 100_000,
            ..LeafLimits::default()
        };
        assert_eq!(
            update_limits(&leaf, &bad_quota, UnsetShares::Keep)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max")).unwrap(),
            "4096",
            "memory.max must not be modified when cpu quota is invalid"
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
            let _ignored = parse_memory_events(&junk);
            let _ignored = parse_cgroup_events(&junk);
            let s = format!("{junk}\noom_kill {oom_kill}\n");
            prop_assert_eq!(parse_memory_events(&s).oom_kill, oom_kill);
            let e = format!("{junk}\npopulated {}\n", u8::from(pop));
            prop_assert_eq!(parse_cgroup_events(&e).map(|e| e.populated), Some(pop));
        }
    }
}
