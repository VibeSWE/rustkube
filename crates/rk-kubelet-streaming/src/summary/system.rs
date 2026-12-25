//! Upstream `node.systemContainers`: the raw cgroups of the kubelet, the
//! container runtime and all pods (`server/stats/summary_sys_containers.go`).
//!
//! | name | upstream cgroup | here |
//! |---|---|---|
//! | `kubelet` | `/proc/self/cgroup` of the kubelet (or `kubeletCgroups`) | the cgroup of [`HostPaths::kubelet_pid`] |
//! | `runtime` | `--runtime-cgroups` | the cgroup of the process listening on [`HostPaths::runtime_socket`] |
//! | `pods` | the pod cgroup root (`kubepods`) | [`HostPaths::pods_cgroup`] |
//! | `misc` | `systemCgroups` (unset: absent) | never: RustKube has no such setting |
//!
//! Every figure is a real cgroup's. An entry is a cgroup, not a process: it
//! covers everything that runs there. `rustkube server` / `rustkube agent`
//! hold the kubelet inside one process, so `kubelet` includes the rest of
//! that process (the server's API server, controllers and scheduler too).
//! The runtime a server spawns itself stays in the server's cgroup: then
//! `kubelet` and `runtime` name the same cgroup and carry the same figures,
//! and adding them up counts it twice. Upstream does exactly that when
//! `--runtime-cgroups` names the kubelet's cgroup (it never deduplicates),
//! and nothing here tries to split the cgroup's figures between the two. A
//! runtime in its own unit has figures of its own.
//!
//! An entry whose cgroup is unknown or unreadable is left out, as upstream.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::Mode;

use super::{
    CollectCtx, ContainerStats, CpuStats, HostPaths, IoStats, MAX_SMALL_FILE_BYTES, Raw,
    SummaryError, confined_dir_flags, proc_cgroup_v2_path, read_at,
};

/// Upstream `SystemContainerKubelet`.
pub const SYSTEM_CONTAINER_KUBELET: &str = "kubelet";
/// Upstream `SystemContainerRuntime`.
pub const SYSTEM_CONTAINER_RUNTIME: &str = "runtime";
/// Upstream `SystemContainerPods`.
pub const SYSTEM_CONTAINER_PODS: &str = "pods";

/// One system container's cgroup, before it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SystemCgroup {
    pub(super) name: &'static str,
    /// Relative to the cgroup root; empty = the root itself.
    pub(super) rel: PathBuf,
}

/// One system container's reading.
#[derive(Debug, Clone, Copy)]
pub(super) struct SystemRaw {
    pub(super) name: &'static str,
    pub(super) start_time: Option<i64>,
    pub(super) raw: Raw,
    /// Whether the node's capacity limits it when its cgroup sets no limit:
    /// the root cgroup, and `pods`, which upstream caps at the node's
    /// allocatable memory (its capacity while nothing is reserved).
    pub(super) node_limited: bool,
}

impl SystemRaw {
    pub(super) fn stats(
        &self,
        now: i64,
        capacity: Option<u64>,
        rate: Option<u64>,
    ) -> ContainerStats {
        let raw = &self.raw;
        let capacity = capacity.filter(|_| self.node_limited);
        ContainerStats {
            name: self.name.to_owned(),
            start_time: self.start_time,
            cpu: raw.cpu_ns.map(|ns| CpuStats {
                time: now,
                usage_nano_cores: rate,
                usage_core_nano_seconds: Some(ns),
                psi: raw.cpu_psi,
            }),
            memory: raw.mem.map(|m| m.stats(now, capacity, raw.mem_psi)),
            io: raw.io_psi.map(|psi| IoStats {
                time: now,
                psi: Some(psi),
            }),
            // Upstream: "System containers don't have a filesystem
            // associated with them".
            rootfs: None,
            logs: None,
        }
    }
}

/// The path of a `/proc/<pid>/cgroup` text relative to the cgroup root
/// (empty for `/`); `None` for anything but plain components, such as the
/// `/../x` of a process outside the reader's cgroup namespace.
fn cgroup_rel(text: &str) -> Option<PathBuf> {
    let path = proc_cgroup_v2_path(text)?.strip_prefix('/')?;
    // A removed cgroup reads `/x (deleted)`: no directory has that name, and
    // the entry is left out when it cannot be read.
    let rel = Path::new(path);
    rel.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then(|| rel.to_path_buf())
}

/// `/proc/<pid>` as a directory fd: it keeps meaning this process, and reads
/// through it fail once the process is gone, even if its pid is reused.
fn open_pid(proc: BorrowedFd<'_>, pid: u32) -> Option<OwnedFd> {
    rustix::fs::openat(
        proc,
        pid.to_string().as_str(),
        confined_dir_flags(),
        Mode::empty(),
    )
    .ok()
}

fn pid_cgroup(pid_dir: BorrowedFd<'_>) -> Option<PathBuf> {
    cgroup_rel(&read_at(pid_dir, "cgroup", MAX_SMALL_FILE_BYTES)?)
}

/// The process listening on the Unix socket at `path` (`SO_PEERCRED` of a
/// connection, which carries the credentials of the `listen` caller). The
/// connect never blocks. `None` for no listener, a listener outside this pid
/// namespace (pid 0) and pid 1: a socket-activated runtime's socket is the
/// service manager's, whose cgroup is not the runtime's.
#[cfg(target_os = "linux")]
fn socket_owner(path: &Path) -> Option<u32> {
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let addr = SocketAddrUnix::new(path).ok()?;
    // `rustkube-rt` listens on a SEQPACKET socket, CRI runtimes on a STREAM.
    for kind in [SocketType::SEQPACKET, SocketType::STREAM] {
        let fd = rustix::net::socket_with(
            AddressFamily::UNIX,
            kind,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .ok()?;
        match rustix::net::connect(&fd, &addr) {
            Ok(()) => {
                let cred = rustix::net::sockopt::socket_peercred(&fd).ok()?;
                let pid = u32::try_from(cred.pid.as_raw_nonzero().get()).ok()?;
                return (pid > 1).then_some(pid);
            }
            Err(Errno::PROTOTYPE) => {}
            Err(_) => return None,
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn socket_owner(_path: &Path) -> Option<u32> {
    None
}

/// Finds the system containers' cgroups. The runtime's process is looked up
/// through its socket once and kept as a pinned `/proc/<pid>`; it is looked
/// up again only after that process is gone, so a scrape does not connect to
/// the runtime.
#[derive(Debug, Default)]
pub(super) struct SystemCgroups {
    runtime: Mutex<Option<OwnedFd>>,
}

impl SystemCgroups {
    fn runtime_cgroup(&self, proc: BorrowedFd<'_>, socket: &Path) -> Option<PathBuf> {
        let mut pinned = self.runtime.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(rel) = pinned.as_ref().and_then(|d| pid_cgroup(d.as_fd())) {
            return Some(rel);
        }
        *pinned = None;
        let dir = open_pid(proc, socket_owner(socket)?)?;
        let rel = pid_cgroup(dir.as_fd())?;
        *pinned = Some(dir);
        Some(rel)
    }

    /// The cgroups of the system containers `paths` configures that can be
    /// found now, `kubelet`, `runtime`, `pods` in that order.
    ///
    /// # Errors
    /// [`SummaryError::DeadlineExceeded`].
    pub(super) fn find(
        &self,
        paths: &HostPaths,
        proc: Option<BorrowedFd<'_>>,
        ctx: &CollectCtx,
    ) -> Result<Vec<SystemCgroup>, SummaryError> {
        let mut out = Vec::new();
        let mut push = |name, rel: Option<PathBuf>| {
            if let Some(rel) = rel {
                out.push(SystemCgroup { name, rel });
            }
        };
        if let (Some(proc), Some(pid)) = (proc, paths.kubelet_pid) {
            ctx.check()?;
            let rel = open_pid(proc, pid).and_then(|d| pid_cgroup(d.as_fd()));
            push(SYSTEM_CONTAINER_KUBELET, rel);
        }
        if let (Some(proc), Some(socket)) = (proc, paths.runtime_socket.as_deref()) {
            ctx.check()?;
            push(SYSTEM_CONTAINER_RUNTIME, self.runtime_cgroup(proc, socket));
        }
        if let Some(pods) = &paths.pods_cgroup {
            ctx.check()?;
            push(SYSTEM_CONTAINER_PODS, Some(pods.clone()));
        }
        Ok(out)
    }
}

/// A cgroup's creation time as cAdvisor derives it: the older of the
/// directory's and its `cgroup.events` file's modification times, never
/// before the node's boot.
pub(super) fn cgroup_created(dir: &Path, boot: Option<i64>) -> Option<i64> {
    let mtime = |p: &Path| {
        let t = std::fs::symlink_metadata(p).ok()?.modified().ok()?;
        let since = t.duration_since(std::time::UNIX_EPOCH).ok()?;
        i64::try_from(since.as_secs()).ok()
    };
    let dir_time = mtime(dir)?;
    let created = mtime(&dir.join("cgroup.events")).map_or(dir_time, |t| t.min(dir_time));
    Some(boot.map_or(created, |b| created.max(b)))
}
