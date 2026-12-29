//! Tier-3 adapter joining the `rk-kubelet` policy core (Tier 2) with the
//! `rustkube-rt` container supervisor (Tier 3).
//!
//! [`RtPodRuntime`] implements [`PodRuntime`] over the `rustkube-rt` UDS protocol:
//!
//! * deferred `StopContainer` / `StopSandbox` replies share a nonblocking
//!   connection. Grace periods overlap without occupying blocking threads
//!   or a separate supervisor connection per container. Other requests use
//!   pooled blocking clients on `tokio::task::spawn_blocking`;
//! * a dedicated, bounded-stack OS thread follows the journaled event stream
//!   (`Snapshot` → `SubscribeEvents{head}`), maps container ids back to pod
//!   UIDs and forwards [`RuntimeEvent`]s through a bounded channel; a lost
//!   replay window or a reconnect is surfaced as
//!   [`RuntimeEventKind::ResyncAll`];
//! * image layers are mounted as an overlayfs rootfs under
//!   `<state_dir>/containers/<id>/{upper,work,merged}` and unmounted on
//!   removal; each directory carries a [`ROOTFS_POD_MARKER`] naming its pod
//!   UID, so `remove_sandbox` also finds (and retries) rootfs whose release
//!   failed earlier even when the runtime no longer lists the container; an
//!   image with **no** layers is rejected ([`ErrorKind::Invalid`])
//!   before the runtime is contacted — the kubelet never asks `rustkube-rt`
//!   for host-binary mode;
//! * `exec_sync` multiplexes stdout, stderr and the exec pidfd with `poll(2)`
//!   on the calling (blocking-pool) thread — no helper threads outlive the
//!   call — keeping at most 10 KiB per stream like upstream exec probes, and
//!   `SIGKILL`s the exec'd process through its pidfd on timeout.
//!
//! # Known gaps of the Phase-1 `rustkube-rt` wire protocol
//! * `hostNetwork` pods are forwarded as `SandboxSpec::host_network`:
//!   `rustkube-rt` creates no network namespace for them (no `net` pin; the
//!   containers stay in the host network namespace, ipc/uts stay private),
//!   and `rk-kubelet` skips CNI and reports the node IP as `podIP(s)`. An
//!   older `rustkube-rt` rejects the flag as a malformed request (fail
//!   closed), never silently creating a pod network namespace.
//! * `SandboxSpec` cannot request a user namespace: `hostUsers: false` pods
//!   (which Pod Security Admission admits with root UIDs on the premise of
//!   user-namespace isolation) are refused with [`ErrorKind::Config`] before
//!   any sandbox is launched — never silently run in the host user
//!   namespace.
//! * Bind mounts (`ContainerConfig::mounts`) are verified fd-only through
//!   [`rk_kubelet::runtime::Mount::open_source`]. Kubelet-materialised volumes
//!   beneath `--volume-root` ([`RtRuntimeConfig::volume_root`]) are forwarded
//!   as the [`MountSpec`] confinement contract (`source_root`, relative
//!   `sub_path` and pinned root identity, `source_fd: false`), which the
//!   launcher re-opens strictly descriptor-relative beneath its pinned
//!   `--volume-root` fd. Kubelet-authorized `hostPath` volumes (including
//!   `hostPath: /` and propagating `HostToContainer` / `Bidirectional` mounts)
//!   are NEVER staged on the host: [`prepare_mounts`] opens the pinned source
//!   fd (`O_PATH`) and passes it over `SCM_RIGHTS` with `CreateContainer`
//!   (`source_fd: true`, API v3), so `rustkube-rt` never opens arbitrary host
//!   paths and host `mountinfo` is untouched (zero kubelet-side hostPath
//!   teardown).
//! * `mountPropagation` rides each [`MountSpec`]: `HostToContainer` /
//!   `Bidirectional` (the latter re-checked as privileged-only and writable,
//!   [`check_mount_propagation`]) are re-authorized and proven by
//!   `rustkube-rt` itself.
//! * `shareProcessNamespace` is forwarded and rejected by `rustkube-rt` itself.
//! * On kernels without `PIDFD_INFO_EXIT` (`< 6.15`) an exec's exit status is
//!   not published and `exec_sync` reports `timed_out`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rk_kubelet::runtime::{
    APPARMOR_RESTART_HINT, AppArmorConfinement, ContainerConfig, ContainerExit, ContainerInfo,
    ContainerRunState, DEFAULT_RUN_DIR, DeviceMapping, ExecResult, LeakedRootfsInventory,
    LocalhostAppArmorSupport, Mount, PodMemoryUsage, PodRuntime, PrivateDir, ResourceLimits,
    RuntimeEvent, RuntimeEventKind, SandboxConfig, SandboxInfo, SandboxNetworkMode, TeardownHold,
    parse_attempt,
};
use rk_kubelet::{Error, ErrorKind, Result};
use rustkube_rt::api::{
    self, ContainerSpec, ContainerState, ContainerStatus, EventKind, ExitInfo, Frame, MountSpec,
    Request, Response, SandboxSpec, SandboxState, SandboxStatus, UserNsMapping as RtUserNsMapping,
};
pub use rustkube_rt::client::AttachStreams;
use rustkube_rt::client::{Client, VersionInfo, api_error};
use rustkube_rt::ids::{ContainerId, PodUid};
use rustkube_rt::transport::{self, NonblockingConnect};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

pub mod composefs;
mod home_env;
#[cfg(test)]
mod legacy_log_symlink_tests;
mod pod_memory;
#[cfg(test)]
mod rro_tests;
mod stops;
pub mod sysctl;
pub use composefs::RootfsBackend;

/// File inside `<state_dir>/containers/<id>/` recording the owning pod UID.
pub const ROOTFS_POD_MARKER: &str = "pod-uid";

/// Per-pod rootfs owner index: `<state_dir>/rootfs-owners/<pod_uid>/<container_id>`
/// (empty files), written BEFORE the in-directory [`ROOTFS_POD_MARKER`]. It
/// attributes a container rootfs to its pod independently of the marker, so
/// a marker that turns unreadable during teardown can never make
/// `remove_sandbox` report success while that pod's rootfs survives.
pub const ROOTFS_OWNER_INDEX: &str = "rootfs-owners";

/// Per-sandbox metadata marker present while a sandbox's pod sysctls are
/// not all written (such a sandbox is listed NotReady and never adopted).
pub const SYSCTLS_PENDING_MARKER: &str = "sysctls-pending";

/// Sandbox handler-provenance file under the sandbox metadata directory.
const SANDBOX_HANDLER_FILE: &str = "runtime-handler";

/// Whether the sysctls-pending marker at `marker` is present. An unreadable
/// marker counts as pending (the sandbox is never adopted on a guess).
fn sysctls_marker_pending(marker: &Path) -> bool {
    match std::fs::symlink_metadata(marker) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// One scan of `<state_dir>/containers/*/`[`ROOTFS_POD_MARKER`].
#[derive(Debug, Default)]
struct RootfsScan {
    /// `(container dir name, owner)` of every rootfs with a readable marker.
    markers: Vec<(String, String)>,
    /// The containers root (or one of its entries) could not be listed.
    listing_err: Option<Error>,
    /// Container dir names whose marker exists but could not be read (owner
    /// unknown unless the [`ROOTFS_OWNER_INDEX`] attributes them).
    unreadable: Vec<String>,
}

/// Bound on waiting for a killed pod cgroup to drain (offline teardown).
pub const OFFLINE_KILL_WAIT: Duration = Duration::from_secs(5);

/// Removes a (process-free) cgroup directory tree bottom-up; `NotFound` is
/// success.
fn remove_cgroup_tree(dir: &Path) -> io::Result<()> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in rd {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_cgroup_tree(&entry.path())?;
        }
    }
    match std::fs::remove_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// A directory fd pinned (opened and identity-verified) by its owner and
/// shared with the adapter — e.g. the server's owned cgroup subtree root,
/// handed over as an fd so offline teardown never re-resolves its
/// pathname. Equality is identity of the shared handle.
#[derive(Clone, Debug)]
pub struct PinnedDir(Arc<OwnedFd>);

impl PinnedDir {
    /// Wraps an already-verified directory fd.
    #[must_use]
    pub fn new(fd: OwnedFd) -> Self {
        Self(Arc::new(fd))
    }

    /// The pinned fd.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl PartialEq for PinnedDir {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for PinnedDir {}

/// Maximum nesting below a pod cgroup that offline removal descends into.
const POD_CGROUP_MAX_DEPTH: usize = 16;

fn pinned_dir_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// `pod-<uid>`: a single path component (never `/`, `.` or `..`).
fn pod_cgroup_name(uid: &PodUid) -> Result<String> {
    let name = format!("pod-{}", uid.as_str());
    if name.contains('/') || name.contains('\0') || name.contains("..") {
        return Err(err(
            ErrorKind::Invalid,
            "pod cgroup",
            &format!("{name:?} is not a single path component"),
        ));
    }
    Ok(name)
}

/// `openat(parent, name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`; `None`
/// when absent.
fn open_dir_at(parent: BorrowedFd<'_>, name: &str) -> io::Result<Option<OwnedFd>> {
    match rustix::fs::openat(parent, name, pinned_dir_flags(), rustix::fs::Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn read_at(dir: BorrowedFd<'_>, name: &str) -> Option<String> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty()).ok()?;
    let mut s = String::new();
    std::fs::File::from(fd).read_to_string(&mut s).ok()?;
    Some(s)
}

/// cAdvisor's working set of one cgroup: `memory.current` minus
/// `inactive_file` of `memory.stat` (never below zero).
fn working_set(dir: BorrowedFd<'_>) -> Option<u64> {
    let current: u64 = read_at(dir, "memory.current")?.trim().parse().ok()?;
    let inactive = read_at(dir, "memory.stat")
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("inactive_file "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    Some(current.saturating_sub(inactive))
}

/// Memory / process usage of pod `uid` for the kubelet's eviction manager,
/// read from the pod's own cgroup below the PINNED runtime cgroup root:
/// `pod-<uid>/memory.current`, `memory.stat`, `pids.current`, and for each
/// of `containers` (container names) the leaf of its latest attempt.
///
/// Every open is `openat(.., O_NOFOLLOW)` relative to the pinned root /
/// the pod directory fd — no pathname is resolved, nothing is written.
/// `None` when the pod has no cgroup (not started yet, already removed) or
/// the memory controller files are unreadable.
#[must_use]
pub fn pod_cgroup_usage(
    root: &PinnedDir,
    uid: &str,
    containers: &[&str],
) -> Option<rk_kubelet::eviction::PodUsage> {
    let name = pod_cgroup_name(&pod_uid(uid).ok()?).ok()?;
    let pod = open_dir_at(root.fd(), &name).ok()??;
    let memory_working_set = working_set(pod.as_fd())?;
    let processes = read_at(pod.as_fd(), "pids.current")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let leaves = subdir_names(&pod).unwrap_or_default();
    let mut per_container = Vec::new();
    for c in containers {
        // `ctr-k<hash>-<attempt>`: the newest attempt that still has a leaf.
        let id0 = rk_kubelet::runtime::container_id(uid, c, 0);
        let Some(prefix) = id0.strip_suffix('0').map(|p| format!("ctr-{p}")) else {
            continue;
        };
        let newest = leaves
            .iter()
            .filter_map(|l| Some((l.strip_prefix(&prefix)?.parse::<u32>().ok()?, l)))
            .max_by_key(|(attempt, _)| *attempt);
        let Some((_, leaf)) = newest else { continue };
        if let Some(used) = open_dir_at(pod.as_fd(), leaf)
            .ok()
            .flatten()
            .and_then(|fd| working_set(fd.as_fd()))
        {
            per_container.push(((*c).to_owned(), used));
        }
    }
    Some(rk_kubelet::eviction::PodUsage {
        memory_working_set,
        processes,
        containers: per_container,
        ..rk_kubelet::eviction::PodUsage::default()
    })
}

/// Max recursion depth for per-pod disk accounting.
const DISK_WALK_MAX_DEPTH: usize = 64;
/// Upper bound on directory entries visited during one pod's disk accounting
/// walk, preventing unbounded memory / CPU work on pathological trees.
const MAX_DU_ENTRIES: usize = 65_536;

/// Recursively sums `(disk_bytes, unique_inodes)` beneath pinned directory `dir`
/// on `expected_dev` using `openat(..., O_NOFOLLOW)` / `statat(..., SYMLINK_NOFOLLOW)`
/// (no symlink following, no path-swap TOCTOU), deduplicating hardlinks
/// (`st_nlink > 1`) by `st_ino` and bounding total visited entries by
/// [`MAX_DU_ENTRIES`].
#[allow(clippy::too_many_arguments)]
fn walk_fd_same_dev(
    dir: BorrowedFd<'_>,
    expected_dev: u64,
    seen: &mut std::collections::BTreeSet<u64>,
    entries: &mut usize,
    bytes: &mut u64,
    inodes: &mut u64,
    depth: usize,
) {
    use rustix::fs::{AtFlags, FileType};
    if depth > DISK_WALK_MAX_DEPTH || *entries >= MAX_DU_ENTRIES {
        return;
    }
    let Ok(dstat) = rustix::fs::fstat(dir) else {
        return;
    };
    if dstat.st_dev != expected_dev {
        return;
    }
    *entries = entries.saturating_add(1);
    #[allow(clippy::useless_conversion)]
    let dir_ino = u64::from(dstat.st_ino);
    #[allow(clippy::useless_conversion)]
    let dir_nlink = u64::from(dstat.st_nlink);
    if dir_nlink <= 1 || seen.insert(dir_ino) {
        *inodes = inodes.saturating_add(1);
        let allocated = u64::try_from(dstat.st_blocks)
            .unwrap_or(0)
            .saturating_mul(512);
        let size = u64::try_from(dstat.st_size).unwrap_or(0);
        *bytes = bytes.saturating_add(if allocated > 0 {
            allocated
        } else {
            size.min(4096)
        });
    }
    let Ok(iter) = rustix::fs::Dir::read_from(dir) else {
        return;
    };
    for ent in iter.flatten() {
        if *entries >= MAX_DU_ENTRIES {
            return;
        }
        let name = ent.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let Ok(st) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if st.st_dev != expected_dev {
            continue;
        }
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            if let Ok(sub) = rustix::fs::openat(
                dir,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            ) {
                walk_fd_same_dev(
                    sub.as_fd(),
                    expected_dev,
                    seen,
                    entries,
                    bytes,
                    inodes,
                    depth + 1,
                );
            }
        } else {
            *entries = entries.saturating_add(1);
            #[allow(clippy::useless_conversion)]
            let nlink = u64::from(st.st_nlink);
            #[allow(clippy::useless_conversion)]
            let is_new = nlink <= 1 || seen.insert(u64::from(st.st_ino));
            if is_new {
                *inodes = inodes.saturating_add(1);
                let allocated = u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512);
                let size = u64::try_from(st.st_size).unwrap_or(0);
                *bytes = bytes.saturating_add(if allocated > 0 {
                    allocated
                } else {
                    size.min(4096)
                });
            }
        }
    }
}

/// Reads the small `<container>/<ROOTFS_POD_MARKER>` file into a stack buffer
/// to check whether it matches `uid` without allocating a `String` per
/// container directory.
fn marker_matches_uid(
    containers_dir: BorrowedFd<'_>,
    ent_name: &std::ffi::CStr,
    uid: &str,
) -> bool {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let Ok(cdir) = rustix::fs::openat(containers_dir, ent_name, flags, Mode::empty()) else {
        return false;
    };
    let Ok(mfd) = rustix::fs::openat(
        cdir.as_fd(),
        ROOTFS_POD_MARKER,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) else {
        return false;
    };
    let mut buf = [0u8; 128];
    let mut f = std::fs::File::from(mfd);
    let mut len = 0usize;
    while len < buf.len() {
        let Some(dst) = buf.get_mut(len..) else {
            break;
        };
        match f.read(dst) {
            Ok(0) => {
                return std::str::from_utf8(buf.get(..len).unwrap_or_default())
                    .is_ok_and(|s| s.trim() == uid);
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    let mut rest = Vec::with_capacity(256);
    rest.extend_from_slice(&buf);
    if f.read_to_end(&mut rest).is_err() {
        return false;
    }
    std::str::from_utf8(&rest).is_ok_and(|s| s.trim() == uid)
}

fn open_dir_nofollow(path: &Path) -> Option<OwnedFd> {
    rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .ok()
}

/// Local ephemeral disk bytes and inodes used by pod `uid` across:
///
/// 1. container writable layers (`<rt_state_dir>/containers/<cid>/upper` for
///    every container whose `pod-uid` marker equals `uid`),
/// 2. disk-backed pod volumes (`<kubelet_root>/pods/<uid>/volumes`, staying on
///    `<kubelet_root>`'s filesystem device so tmpfs `emptyDir` / CSI mounts are
///    excluded), and
/// 3. container logs (`<log_root>/<pod_namespace>_<pod_name>_<uid>`).
///
/// Every directory open uses `O_DIRECTORY | O_NOFOLLOW` and `statat(...,
/// SYMLINK_NOFOLLOW)` (never follows symlinks) and deduplicates hardlinks by
/// `(st_dev, st_ino)`. Returns `None` when none of the pod's directories exist
/// on disk yet.
#[must_use]
pub fn pod_disk_usage(
    rt_state_dir: &Path,
    kubelet_root: &Path,
    log_root: &Path,
    pod_namespace: &str,
    pod_name: &str,
    uid: &str,
) -> Option<(u64, u64)> {
    let mut seen_by_dev: std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> =
        std::collections::BTreeMap::new();
    let mut entries = 0usize;
    let mut bytes = 0u64;
    let mut inodes = 0u64;
    let mut found_any = false;

    // 1. Container writable layers under `<rt_state_dir>/containers/<cid>/upper`.
    let containers_dir = rt_state_dir.join("containers");
    if let Some(croot) = open_dir_nofollow(&containers_dir) {
        if let Ok(iter) = rustix::fs::Dir::read_from(croot.as_fd()) {
            for ent in iter.flatten() {
                if entries >= MAX_DU_ENTRIES {
                    break;
                }
                let name = ent.file_name();
                if name.to_bytes() == b"." || name.to_bytes() == b".." {
                    continue;
                }
                if !marker_matches_uid(croot.as_fd(), name, uid) {
                    continue;
                }
                let flags = rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW;
                if let Ok(cdir) =
                    rustix::fs::openat(croot.as_fd(), name, flags, rustix::fs::Mode::empty())
                {
                    if let Ok(upper_fd) =
                        rustix::fs::openat(cdir.as_fd(), "upper", flags, rustix::fs::Mode::empty())
                    {
                        if let Ok(st) = rustix::fs::fstat(upper_fd.as_fd()) {
                            found_any = true;
                            #[allow(clippy::useless_conversion)]
                            let dev = u64::from(st.st_dev);
                            let seen = seen_by_dev.entry(dev).or_default();
                            walk_fd_same_dev(
                                upper_fd.as_fd(),
                                st.st_dev,
                                seen,
                                &mut entries,
                                &mut bytes,
                                &mut inodes,
                                0,
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. Pod disk-backed volumes (`<kubelet_root>/pods/<uid>/volumes`).
    let vol_dir = kubelet_root.join("pods").join(uid).join("volumes");
    if entries < MAX_DU_ENTRIES {
        if let (Some(root_fd), Some(vol_fd)) =
            (open_dir_nofollow(kubelet_root), open_dir_nofollow(&vol_dir))
        {
            if let (Ok(root_st), Ok(vol_st)) = (
                rustix::fs::fstat(root_fd.as_fd()),
                rustix::fs::fstat(vol_fd.as_fd()),
            ) {
                if vol_st.st_dev == root_st.st_dev {
                    found_any = true;
                    #[allow(clippy::useless_conversion)]
                    let dev = u64::from(root_st.st_dev);
                    let seen = seen_by_dev.entry(dev).or_default();
                    walk_fd_same_dev(
                        vol_fd.as_fd(),
                        root_st.st_dev,
                        seen,
                        &mut entries,
                        &mut bytes,
                        &mut inodes,
                        0,
                    );
                }
            }
        }
    }

    // 3. Pod logs (`<log_root>/<ns>_<name>_<uid>`).
    let pod_log_dir = log_root.join(format!("{pod_namespace}_{pod_name}_{uid}"));
    if entries < MAX_DU_ENTRIES {
        if let Some(log_fd) = open_dir_nofollow(&pod_log_dir) {
            if let Ok(log_st) = rustix::fs::fstat(log_fd.as_fd()) {
                found_any = true;
                #[allow(clippy::useless_conversion)]
                let dev = u64::from(log_st.st_dev);
                let seen = seen_by_dev.entry(dev).or_default();
                walk_fd_same_dev(
                    log_fd.as_fd(),
                    log_st.st_dev,
                    seen,
                    &mut entries,
                    &mut bytes,
                    &mut inodes,
                    0,
                );
            }
        }
    }

    found_any.then_some((bytes, inodes))
}

/// Combined real-runtime per-pod eviction stats: memory/PIDs from the pod's
/// cgroup (when `cgroup_root` is available) plus local disk bytes/inodes from
/// [`pod_disk_usage`]. When `cgroup_root` is absent (e.g. external `rt` or
/// joined agent), disk-only stats are still returned with `memory_missing` and
/// `processes_missing` set to `true` so memory/PID ranking never substitutes 0.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "explicit paths keep tests unprivileged"
)]
pub fn pod_eviction_usage(
    cgroup_root: Option<&PinnedDir>,
    rt_state_dir: &Path,
    kubelet_root: &Path,
    log_root: &Path,
    pod_namespace: &str,
    pod_name: &str,
    uid: &str,
    containers: &[&str],
) -> Option<rk_kubelet::eviction::PodUsage> {
    let disk = pod_disk_usage(
        rt_state_dir,
        kubelet_root,
        log_root,
        pod_namespace,
        pod_name,
        uid,
    );
    if let Some(root) = cgroup_root {
        if let Some(mut cg) = pod_cgroup_usage(root, uid, containers) {
            if let Some((b, i)) = disk {
                cg.disk_bytes = Some(b);
                cg.inodes = Some(i);
            }
            return Some(cg);
        }
    }
    let (disk_bytes, inodes) = disk?;
    Some(rk_kubelet::eviction::PodUsage {
        disk_bytes: Some(disk_bytes),
        inodes: Some(inodes),
        memory_missing: true,
        processes_missing: true,
        ..rk_kubelet::eviction::PodUsage::default()
    })
}

/// Names of the subdirectories of the pinned `dir` (`.` / `..` skipped).
fn subdir_names(dir: &OwnedFd) -> io::Result<Vec<String>> {
    use rustix::fs::{AtFlags, FileType};
    let mut subdirs = Vec::new();
    for ent in rustix::fs::Dir::read_from(dir)? {
        let ent = ent?;
        let n = ent.file_name();
        if n.to_bytes() == b"." || n.to_bytes() == b".." {
            continue;
        }
        let is_dir = match ent.file_type() {
            FileType::Directory => true,
            FileType::Unknown => rustix::fs::statat(dir, n, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory),
            _ => false,
        };
        if is_dir {
            if let Ok(n) = n.to_str() {
                subdirs.push(n.to_owned());
            }
        }
    }
    Ok(subdirs)
}

/// Removes the cgroup directory tree `name` of the pinned `parent`
/// bottom-up — every directory opened `O_DIRECTORY | O_NOFOLLOW` relative to
/// its pinned parent and removed with `unlinkat(parent, name, REMOVEDIR)`;
/// no pathname is ever resolved. `ENOENT` is success.
fn remove_cgroup_tree_at(parent: BorrowedFd<'_>, name: &str, depth: usize) -> io::Result<()> {
    use rustix::fs::AtFlags;
    if depth > POD_CGROUP_MAX_DEPTH {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let Some(dir) = open_dir_at(parent, name)? else {
        return Ok(());
    };
    let subdirs = subdir_names(&dir)?;
    for sub in &subdirs {
        remove_cgroup_tree_at(dir.as_fd(), sub, depth + 1)?;
    }
    match rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// `true` once the directory behind the pinned `fd` has been removed
/// (`rmdir`ed), wherever its name went: `st_nlink == 0` (tmpfs, ext4, ...)
/// or `getdents` refused with `ENOENT` — the VFS marks an `rmdir`ed inode
/// dead on every filesystem, including cgroupfs / kernfs, which keeps
/// reporting `st_nlink == 2` for a removed directory.
fn pinned_dir_is_removed(fd: BorrowedFd<'_>) -> io::Result<bool> {
    if rustix::fs::fstat(fd)?.st_nlink == 0 {
        return Ok(true);
    }
    getdents_says_removed(fd)
}

/// `true` when `getdents` on a FRESH descriptor of the pinned directory
/// is refused with `ENOENT` (the VFS dead-directory mark set by `rmdir`).
///
/// rustix's [`rustix::fs::Dir::read`] reports a `getdents` `ENOENT` as end
/// of stream (`None`), not `Some(Err(NOENT))`; `Dir::read_from` reopens
/// the directory at offset 0, and a live directory always lists `.` first,
/// so `None` on the first read means removed. Treating `None` as alive made
/// every cgroupfs pod release report "pinned directory is still alive after
/// unlinkat" although the directory was gone (RC16FC-07 terminal stop).
fn getdents_says_removed(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut dir = match rustix::fs::Dir::read_from(fd) {
        Ok(d) => d,
        Err(rustix::io::Errno::NOENT) => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    match dir.read() {
        None | Some(Err(rustix::io::Errno::NOENT)) => Ok(true),
        Some(Err(e)) => Err(e.into()),
        Some(Ok(_)) => Ok(false),
    }
}

/// A point inside [`release_pod_cgroup_at`] where tests swap the entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReleaseStage {
    /// Right after `pod-<uid>` was pinned (`openat`).
    Pinned,
    /// After the name re-check, right before `unlinkat`.
    BeforeUnlink,
}

/// Removes the pod cgroup `name` of the pinned `root` and PROVES that the
/// pinned pod directory itself is gone — never treating the removal of
/// whatever the name resolves to as completion:
///
/// 1. pin `pod-<uid>` with `openat(root, name, O_DIRECTORY | O_NOFOLLOW |
///    O_CLOEXEC)` (`ENOENT` = already released: `Ok`);
/// 2. remove its descendants relative to THAT fd;
/// 3. re-check that `name` still names the pinned `(st_dev, st_ino)` and
///    that the pinned inode is still live — a pod cgroup moved away or
///    replaced at its name is an error, and nothing is unlinked;
/// 4. `unlinkat(root, name, REMOVEDIR)` (`Ok` or `ENOENT`);
/// 5. require the PINNED inode to be removed (`st_nlink == 0` /
///    `getdents` `ENOENT`): if it is still alive, the name was swapped and
///    a replacement was removed instead — an error, never completion.
fn release_pod_cgroup_at(
    root: BorrowedFd<'_>,
    name: &str,
    on_stage: &mut dyn FnMut(ReleaseStage),
) -> io::Result<()> {
    use rustix::fs::AtFlags;
    let Some(pod) = open_dir_at(root, name)? else {
        return Ok(());
    };
    on_stage(ReleaseStage::Pinned);
    let st = rustix::fs::fstat(&pod)?;
    let refused = |what: &str| {
        io::Error::other(format!(
            "pod cgroup {name}: {what}; refusing to treat it as released"
        ))
    };
    let subdirs = subdir_names(&pod)?;
    for sub in &subdirs {
        remove_cgroup_tree_at(pod.as_fd(), sub, 1)?;
    }
    match rustix::fs::statat(root, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(now) if (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino) => {}
        Ok(_) => return Err(refused("replaced at its name while being released")),
        // Removed concurrently (the pinned inode itself is gone): released.
        Err(rustix::io::Errno::NOENT) if pinned_dir_is_removed(pod.as_fd())? => return Ok(()),
        Err(rustix::io::Errno::NOENT) => {
            return Err(refused("moved away (name gone, pinned directory alive)"));
        }
        Err(e) => return Err(e.into()),
    }
    if rustix::fs::fstat(&pod)?.st_nlink == 0 {
        return Err(refused("pinned directory unlinked under us"));
    }
    on_stage(ReleaseStage::BeforeUnlink);
    match rustix::fs::unlinkat(root, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    if pinned_dir_is_removed(pod.as_fd())? {
        Ok(())
    } else {
        Err(refused(
            "the pinned directory is still alive after unlinkat (its name was swapped)",
        ))
    }
}

/// Default receive timeout of a pooled request connection.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Receive timeout for launcher-backed calls (`StartContainer`, `Exec`):
/// exceeds `rustkube_rt::rt::LAUNCH_TIMEOUT` (30 s) + `LAUNCHER_EXIT_TIMEOUT`
/// (5 s) so a slow launch is never abandoned mid-flight by a shorter client
/// timeout.
pub const LAUNCH_REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
/// Extra receive slack on top of the grace period for deferred stop replies.
pub const STOP_SLACK: Duration = Duration::from_secs(30);
/// Maximum exec-probe output kept (upstream `maxReadLength`).
pub const EXEC_OUTPUT_CAP: u64 = 10 * 1024;
/// Idle connections kept in the request pool.
pub const POOL_MAX: usize = 8;
/// Keeps one warm LIFO connection and drops oversized (> 8 KiB) buffers on burst peers.
fn pool_return<T>(pool: &Mutex<Vec<T>>, mut item: T, release: fn(&mut T)) {
    let mut g = lock(pool);
    if g.is_empty() { g.push(item); } else if g.len() < POOL_MAX {
        release(&mut item);
        let top = g.len() - 1;
        g.push(item); g.swap(top, top + 1);
    }
}
/// Event-thread receive timeout (bounds shutdown latency).
const EVENT_POLL: Duration = Duration::from_secs(1);
/// Delay between event-stream reconnect attempts.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// How long exec output readers may lag behind the process exit.
const OUTPUT_GRACE: Duration = Duration::from_secs(1);
/// Explicit stack for the event thread (perf-lint).
const THREAD_STACK: usize = 256 * 1024;
/// Every capability up to `CAP_CHECKPOINT_RESTORE` (40) for privileged containers.
pub const CAP_ALL: u64 = (1 << 41) - 1;
// `CAP_ALL` matches `rustkube_rt::launch::PRIVILEGED_CAPS`; note that
// hardening keys strictly on `ContainerSpec::privileged`, never on `capabilities`.
const _: () = assert!(CAP_ALL == rustkube_rt::launch::PRIVILEGED_CAPS);

/// Adapter configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtRuntimeConfig {
    /// `rustkube-rt` API socket (`<run_dir>/rt.sock`).
    pub socket: PathBuf,
    /// `rustkube-rt` run directory (sandbox netns live at
    /// `<run_dir>/sandboxes/<uid>/net`).
    pub run_dir: PathBuf,
    /// Adapter state directory (overlay upper/work/merged per container).
    pub state_dir: PathBuf,
    /// Capacity of the runtime event channel.
    pub event_buffer: usize,
    /// `rustkube-rt`'s `--cgroup-parent` (pod cgroups are
    /// `<parent>/pod-<uid>`): lets the offline teardown
    /// ([`PodRuntime::kill_pod_offline`]) stop a pod's processes after the
    /// runtime itself died. `None` = unknown (offline kill unsupported).
    /// With [`Self::pod_cgroup_root`] set it is used for diagnostics only.
    pub pod_cgroup_parent: Option<PathBuf>,
    /// The PINNED fd of [`Self::pod_cgroup_parent`] (the server's verified
    /// owned subtree root). When set, offline teardown opens `pod-<uid>`
    /// with `openat(root_fd, "pod-<uid>", O_DIRECTORY | O_NOFOLLOW)` and its
    /// `cgroup.kill` / `cgroup.events` relative to THAT fd — never through
    /// the pathname, so a tree that replaced the root at its path is never
    /// killed or removed.
    pub pod_cgroup_root: Option<PinnedDir>,
    /// Reserved for future per-handler runtime dispatch. `rustkube-rt`
    /// currently implements only the native sandbox handlers (`""`, `"runc"`,
    /// `"test-handler"`), so every other runtime handler is unconditionally
    /// rejected regardless of entries in this set.
    pub supported_runtime_handlers: std::collections::BTreeSet<String>,
    /// `rustkube-rt` runs containers in cgroup leaves it can rewrite
    /// (`--isolation full`): in-place pod resize is offered to the kubelet
    /// ([`PodRuntime::supports_resource_update`]). `false` (the default)
    /// makes every resize `Infeasible` instead of pretending.
    pub resource_update: bool,
    /// `rustkube-rt`'s `--volume-root` (the kubelet pods directory,
    /// `<root_dir>/pods`): the only tree the runtime opens path-based mounts
    /// from. Kubelet-authorized `hostPath` volumes are never staged on the
    /// host; [`prepare_mounts`] passes their pinned `O_PATH` source fds to
    /// `rustkube-rt` over `SCM_RIGHTS` (`source_fd: true`). Non-`hostPath`
    /// mounts outside `volume_root` (and outside [`Self::csi_publish_root`])
    /// are refused fail-closed.
    pub volume_root: Option<PathBuf>,
    /// The kubelet's own CSI publish root (`<root_dir>/csi/pods`): external
    /// CSI `NodePublishVolume` targets
    /// (`<root_dir>/csi/pods/<uid>/volumes/kubernetes.io~csi/<pv>/mount`) live
    /// here, OUTSIDE `rustkube-rt`'s `--volume-root`. [`prepare_mounts_confined`]
    /// passes such a mount's pinned `O_PATH` source fd over `SCM_RIGHTS`
    /// (`source_fd: true`, `host_path: false`, `devices: false`) after proving
    /// the pinned handle is the inode reached strictly beneath this root
    /// (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`); `rustkube-rt` never opens it
    /// by pathname. `None` keeps such mounts refused.
    pub csi_publish_root: Option<PathBuf>,
}

impl Default for RtRuntimeConfig {
    fn default() -> Self {
        let run_dir = PathBuf::from(DEFAULT_RUN_DIR);
        Self {
            socket: run_dir.join("rt.sock"),
            run_dir,
            state_dir: PathBuf::from("/var/lib/rustkube/kubelet-rt"),
            event_buffer: 1024,
            resource_update: false,
            pod_cgroup_parent: None,
            pod_cgroup_root: None,
            supported_runtime_handlers: std::collections::BTreeSet::new(),
            volume_root: None,
            csi_publish_root: None,
        }
    }
}

/// [`PodRuntime`] backed by a `rustkube-rt` supervisor.
#[derive(Debug)]
pub struct RtPodRuntime {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    cfg: RtRuntimeConfig,
    rootfs_backend: RootfsBackend,
    pool: Mutex<Vec<Client>>,
    async_pool: Mutex<Vec<AsyncRtConn>>,
    stops: stops::Stops,
    stop: AtomicBool,
    events_taken: AtomicBool,
    /// Effective in-place resource-update capability (initialized from
    /// `cfg.resource_update` and updated by `Request::Version` negotiation).
    resource_update: AtomicBool,
    /// Whether `Request::Version` capability negotiation has completed at least once.
    capabilities_probed: AtomicBool,
    /// F-303: the DEFINITIVE `Localhost` `AppArmor` answer of the rt with
    /// this `(pid, generation)` (an undecided probe is never cached).
    apparmor_support: Mutex<Option<((i32, u32), bool)>>,
    /// F-300: the DEFINITIVE device-mapping answer of the rt with this
    /// `(pid, generation)` (an undecided probe is never cached).
    device_support: Mutex<Option<((i32, u32), bool)>>,
}

/// Non-blocking `AF_UNIX` `SOCK_SEQPACKET` client for hot read RPCs
/// (`Version`, `SandboxStatus`, `ListSandboxes`, `ListContainers`) driven
/// directly on the Tokio reactor without occupying `spawn_blocking` threads.
#[derive(Debug)]
struct AsyncRtConn {
    fd: AsyncFd<OwnedFd>,
    next_id: u32,
    proto: u8,
    negotiated: bool,
    sandbox_v2: Option<bool>,
    sandbox_status_supported: Option<bool>,
    buf: Vec<u8>,
    scratch: Vec<u8>,
}

fn is_async_fallback_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

fn is_peer_drop_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

fn register_async_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // `OwnedFd` exclusively owns the descriptor throughout registration;
    // Tokio's `AsyncFd::register` requires `unsafe` even for owned fds.
    #[allow(deprecated)]
    AsyncFd::new(fd)
}

impl AsyncRtConn {
    async fn connect(socket: &Path, timeout: Duration) -> io::Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        let fd = loop {
            match transport::try_connect_nonblocking(socket)? {
                NonblockingConnect::Connected(fd) => break register_async_fd(fd)?,
                NonblockingConnect::InProgress(fd) => {
                    let afd = register_async_fd(fd)?;
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("connect {} timed out", socket.display()),
                        ));
                    }
                    let _guard = tokio::time::timeout(left, afd.writable()).await.map_err(
                        |_elapsed| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("connect {} timed out", socket.display()),
                            )
                        },
                    )??;
                    let fd = transport::finish_nonblocking_connect(afd.into_inner())?;
                    break register_async_fd(fd)?;
                }
                NonblockingConnect::BacklogFull => {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("connect {} timed out (backlog full)", socket.display()),
                        ));
                    }
                    tokio::time::sleep(left.min(Duration::from_millis(10))).await;
                }
            }
        };
        Ok(Self {
            fd,
            next_id: 1,
            proto: api::API_VERSION_V1,
            negotiated: false,
            sandbox_v2: None,
            sandbox_status_supported: None,
            buf: Vec::new(),
            scratch: Vec::new(),
        })
    }

    async fn send(&mut self, req: Request) -> io::Result<u32> {
        let version = if matches!(req, Request::Version) {
            api::API_VERSION_V1
        } else {
            self.proto
        };
        let req_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        if !api::encode_frame_version(&mut self.scratch, version, &Frame::Request { req_id, req }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request exceeds MAX_FRAME",
            ));
        }
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| transport::send_frame(inner.get_ref(), &self.scratch, &[])) {
                Ok(res) => {
                    res?;
                    return Ok(req_id);
                }
                Err(_would_block) => {}
            }
        }
    }

    async fn recv(&mut self) -> io::Result<Frame> {
        let n = loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| transport::recv_frame(inner.get_ref(), &mut self.buf)) {
                Ok(Ok(Some((n, _fds)))) => break n,
                Ok(Ok(None)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "rt closed the connection",
                    ));
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        };
        let (_, frame) = api::decode_frame_version(self.buf.get(..n).unwrap_or_default())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(frame)
    }

    async fn response(&mut self, req_id: u32) -> io::Result<Response> {
        loop {
            if let Frame::Response { req_id: r, resp } = self.recv().await? {
                if r == req_id {
                    return match resp {
                        Response::Error { code, message } => Err(api_error(code, &message)),
                        other => Ok(other),
                    };
                }
            }
        }
    }

    async fn version(&mut self) -> io::Result<VersionInfo> {
        let id = self.send(Request::Version).await?;
        match self.response(id).await? {
            Response::Version {
                api,
                anchor_proto,
                generation,
                pid,
                exit_info,
                resource_update,
            } => {
                self.proto = api.clamp(api::API_VERSION_V1, api::API_VERSION);
                self.negotiated = true;
                Ok(VersionInfo {
                    api,
                    anchor_proto,
                    generation,
                    pid,
                    exit_info,
                    resource_update,
                })
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected version response {other:?}"),
            )),
        }
    }

    async fn ensure_negotiated(&mut self) -> io::Result<Option<VersionInfo>> {
        if self.negotiated {
            Ok(None)
        } else {
            self.version().await.map(Some)
        }
    }

    async fn list_containers(&mut self, pod: Option<PodUid>) -> io::Result<Vec<ContainerStatus>> {
        let _ = self.ensure_negotiated().await?;
        let id = self.send(Request::ListContainers(pod)).await?;
        let mut all = Vec::new();
        loop {
            match self.response(id).await? {
                Response::Containers { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected containers response {other:?}"),
                    ));
                }
            }
        }
    }

    async fn extended_inventory(&mut self, request: Request) -> io::Result<Vec<SandboxStatus>> {
        let id = self.send(request).await?;
        let mut all = Vec::new();
        loop {
            match self.response(id).await? {
                Response::SandboxesV2 { list, more } | Response::Sandboxes { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected sandboxes response {other:?}"),
                    ));
                }
            }
        }
    }

    async fn list_sandboxes_v1(&mut self) -> io::Result<Vec<SandboxStatus>> {
        let id = self.send(Request::ListSandboxes).await?;
        let mut all = Vec::new();
        loop {
            match self.response(id).await? {
                Response::Sandboxes { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected sandboxes v1 response {other:?}"),
                    ));
                }
            }
        }
    }

    async fn list_sandboxes(&mut self, socket: &Path) -> io::Result<Vec<SandboxStatus>> {
        if self.sandbox_v2 != Some(false) {
            match self.extended_inventory(Request::ListSandboxesV2).await {
                Ok(all) => {
                    self.sandbox_v2 = Some(true);
                    return Ok(all);
                }
                Err(e) if self.sandbox_v2.is_none() && is_async_fallback_err(&e) => {
                    if e.kind() != io::ErrorKind::Unsupported {
                        *self = Self::connect(socket, transport::CONNECT_TIMEOUT).await?;
                    }
                    self.sandbox_v2 = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        self.list_sandboxes_v1().await
    }

    async fn sandbox_status_inner(&mut self, uid: &PodUid) -> io::Result<Option<SandboxStatus>> {
        let id = self.send(Request::SandboxStatus(uid.clone())).await?;
        let mut found = None;
        loop {
            match self.response(id).await? {
                Response::SandboxesV2 { list, more } | Response::Sandboxes { list, more } => {
                    if found.is_none() {
                        found = list.into_iter().find(|s| &s.spec.pod_uid == uid);
                    }
                    if !more {
                        return Ok(found);
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected sandbox status response {other:?}"),
                    ));
                }
            }
        }
    }

    async fn sandbox_status(
        &mut self,
        socket: &Path,
        uid: &PodUid,
    ) -> io::Result<Option<SandboxStatus>> {
        if self.sandbox_status_supported != Some(false) {
            match self.sandbox_status_inner(uid).await {
                Ok(found) => {
                    self.sandbox_status_supported = Some(true);
                    return Ok(found);
                }
                Err(e) if self.sandbox_status_supported.is_none() && is_async_fallback_err(&e) => {
                    if e.kind() != io::ErrorKind::Unsupported {
                        *self = Self::connect(socket, transport::CONNECT_TIMEOUT).await?;
                    }
                    self.sandbox_status_supported = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        // Older supervisors lack the targeted query. Use a scoped
        // inventory when advertised so another pod cannot block this one.
        let list = if self.has_scoped_inventory(socket).await? {
            self.extended_inventory(Request::ListSandboxesV3).await?
        } else {
            self.list_sandboxes(socket).await?
        };
        Ok(list.into_iter().find(|s| &s.spec.pod_uid == uid))
    }

    async fn has_scoped_inventory(&mut self, socket: &Path) -> io::Result<bool> {
        let id = self.send(Request::Capabilities).await?;
        match self.response(id).await {
            Ok(Response::Capabilities { bits }) => Ok(bits & api::CAP_SANDBOX_UNKNOWN != 0),
            Ok(other) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected capabilities response {other:?}"),
            )),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(false),
            Err(e) if is_peer_drop_err(&e) => {
                *self = Self::connect(socket, transport::CONNECT_TIMEOUT).await?;
                self.sandbox_status_supported = Some(false);
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn rt_err(what: &str, e: &io::Error) -> Error {
    // F-301: a refused device bind (string-stable on the wire, never a new
    // `ErrorCode`) gets its own kind, so the kubelet reports it as such.
    if rustkube_rt::devcg::is_devcg_refusal(&e.to_string()) {
        return Error::new(
            ErrorKind::DeviceCgroupUnavailable,
            format!("rustkube-rt {what}: {e}"),
        );
    }
    let kind = match e.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::Unsupported => ErrorKind::Unsupported,
        io::ErrorKind::InvalidInput => ErrorKind::Invalid,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ErrorKind::Timeout,
        _ => ErrorKind::Runtime,
    };
    Error::new(kind, format!("rustkube-rt {what}: {e}"))
}

#[cold]
#[inline(never)]
fn err(kind: ErrorKind, what: &str, detail: &str) -> Error {
    Error::new(kind, format!("{what}: {detail}"))
}

/// `true` for failures that leave a connection unusable (stream desync).
fn is_transport(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::InvalidData
    )
}

/// `NotFound` (or `AlreadyExists` for creates) treated as success.
fn tolerate(r: io::Result<()>, ok: io::ErrorKind) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == ok => Ok(()),
        other => other,
    }
}

/// A process started by [`RtPodRuntime::exec_streaming`].
///
/// **Kill on drop**: dropping it `SIGKILL`s the process through its pidfd (a
/// no-op once it exited; a pidfd never names a recycled pid). Nothing started
/// for a stream outlives it — not even when the caller gave up while the
/// launch was still in flight, since the launching blocking job then drops it.
#[derive(Debug)]
pub struct StreamingExec {
    /// `[stdin_w, stdout_r, stderr_r]`, or `[pty_master]` with a TTY.
    pub stdio: Vec<OwnedFd>,
    session: rustkube_rt::client::ExecSession,
}

impl Drop for StreamingExec {
    fn drop(&mut self) {
        self.kill();
    }
}

impl StreamingExec {
    /// The process' pidfd: readable (`poll`/`epoll`) once it exited, so its exit
    /// can be awaited asynchronously without parking a thread.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.session.pidfd.as_fd()
    }

    /// Never blocks: the Kubernetes exit code once it is known — published by
    /// the kernel (`PIDFD_INFO_EXIT`, `>= 6.15`) or, on an rt without it,
    /// relayed by the session's launcher — else `None` (still running, not
    /// published yet, or unavailable).
    #[must_use]
    pub fn try_exit_code(&self) -> Option<i32> {
        self.session.try_exit_code()
    }

    /// Blocks until the process exits: its Kubernetes exit code (`128 +
    /// signal` for signals), or `None` when no exit status is available
    /// (`< 6.15` against an rt or launcher without the exit-status relay).
    #[must_use]
    pub fn wait(&self) -> Option<i32> {
        loop {
            if let Some(code) = self.session.wait(Duration::from_secs(1)) {
                return Some(code);
            }
            // `wait` also answers `None` for an exit without a published
            // status: the pidfd is then readable at once (asked once more, in
            // case the exit landed right after the timed-out wait).
            if rustkube_rt::util::wait_readable(&self.session.pidfd, Duration::ZERO) {
                return self.session.wait(Duration::ZERO);
            }
        }
    }

    /// `SIGKILL`s the process (best effort; it may have exited already).
    pub fn kill(&self) {
        rustix::process::pidfd_send_signal(&self.session.pidfd, rustix::process::Signal::KILL).ok();
    }
}

fn pod_uid(s: &str) -> Result<PodUid> {
    PodUid::new(s).ok_or_else(|| err(ErrorKind::Invalid, "invalid rustkube-rt pod UID", s))
}

fn cid(s: &str) -> Result<ContainerId> {
    ContainerId::new(s)
        .ok_or_else(|| err(ErrorKind::Invalid, "invalid rustkube-rt container id", s))
}

/// Milliseconds for the wire (saturating).
#[must_use]
pub fn grace_ms(grace: Duration) -> u32 {
    u32::try_from(grace.as_millis()).unwrap_or(u32::MAX)
}

/// `RuntimeClass` handlers served by `rustkube-rt` itself: the empty
/// default handler, `runc`, and `test-handler` (the handlers upstream
/// conformance `RuntimeClass` fixtures name). Any other handler is rejected by
/// [`sandbox_spec`] — the shipped kubelet never runs a pod that asked for
/// another runtime (e.g. `kata`) on the native one.
pub const NATIVE_RUNTIME_HANDLERS: [&str; 3] = ["", "runc", "test-handler"];

/// `true` if `handler` is one of [`NATIVE_RUNTIME_HANDLERS`].
#[must_use]
pub fn is_native_handler(handler: &str) -> bool {
    NATIVE_RUNTIME_HANDLERS.contains(&handler)
}

/// Maps a kubelet sandbox request onto `rustkube-rt`'s `SandboxSpec`,
/// forwarding `hostNetwork` (`SandboxSpec::host_network`, no pod network
/// namespace) and KEP-127 `user_ns` mappings after range validation.
///
/// For `hostNetwork: true` pods whose hostname was not explicitly overridden
/// (`cfg.hostname == cfg.name`), passes an empty hostname so the runtime
/// preserves the host's hostname.
///
/// # Errors
/// [`ErrorKind::Config`] for a `RuntimeClass` handler `rustkube-rt` does not
/// serve (upstream containerd wording, before the runtime is contacted), for
/// `hostUsers: false` without a valid contiguous mapping, or for combining
/// `hostNetwork` with `hostUsers: false` (KEP-127); [`ErrorKind::Invalid`]
/// for a UID `rustkube-rt` cannot use as a path component or an invalid user
/// namespace range.
pub fn sandbox_spec(cfg: &SandboxConfig) -> Result<SandboxSpec> {
    if !is_native_handler(&cfg.runtime_handler) {
        return Err(Error::new(
            ErrorKind::Config,
            format!(
                "failed to get sandbox runtime: no runtime for {:?} is configured",
                cfg.runtime_handler
            ),
        ));
    }
    let wants_user_ns =
        cfg.user_namespace_required || cfg.user_ns.is_some() || cfg.user_namespace.is_some();
    // KEP-127: a pod user namespace requires pod-owned net/ipc/pid
    // namespaces, so `hostNetwork` / `hostPID` / `hostIPC` + `hostUsers:
    // false` is invalid (upstream Pod validation forbids all three).
    for (on, field) in [
        (cfg.host_network, "hostNetwork"),
        (cfg.host_pid, "hostPID"),
        (cfg.host_ipc, "hostIPC"),
    ] {
        if on && wants_user_ns {
            return Err(Error::new(
                ErrorKind::Config,
                format!(
                    "pod {}: {field} cannot be combined with hostUsers: false",
                    cfg.pod_uid
                ),
            ));
        }
    }
    if cfg.host_pid && cfg.share_pid {
        // Upstream `validateHostNetwork`/`ValidatePodSpec`:
        // "ShareProcessNamespace and HostPID cannot both be enabled".
        return Err(Error::new(
            ErrorKind::Config,
            format!(
                "pod {}: shareProcessNamespace and hostPID cannot both be enabled",
                cfg.pod_uid
            ),
        ));
    }
    let user_ns = match (cfg.user_ns, cfg.user_namespace.as_ref()) {
        (Some(u), _) => {
            let mapped = RtUserNsMapping {
                host_start: u.host_start,
                length: u.length,
            };
            rustkube_rt::userns::validate_mapping(mapped)
                .map_err(|why| err(ErrorKind::Invalid, "hostUsers: false", why))?;
            Some(mapped)
        }
        (None, Some(m)) => {
            let Some(u) = m.to_user_ns() else {
                return Err(Error::new(
                    ErrorKind::Config,
                    format!(
                        "pod {}: hostUsers: false requires a single contiguous non-root UID/GID mapping",
                        cfg.pod_uid
                    ),
                ));
            };
            let mapped = RtUserNsMapping {
                host_start: u.host_start,
                length: u.length,
            };
            rustkube_rt::userns::validate_mapping(mapped)
                .map_err(|why| err(ErrorKind::Invalid, "hostUsers: false", why))?;
            Some(mapped)
        }
        (None, None) if cfg.user_namespace_required => {
            return Err(Error::new(
                ErrorKind::Config,
                format!(
                    "pod {}: hostUsers: false requires a pod user-namespace mapping; refusing to run it in the host user namespace",
                    cfg.pod_uid
                ),
            ));
        }
        (None, None) => None,
    };
    // Fail closed before the runtime is contacted: only namespaced,
    // well-formed sysctls this sandbox owns the namespace of.
    sysctl::plan(&cfg.sysctls, cfg.host_network, cfg.host_ipc)?;
    let hostname = if cfg.host_network && (cfg.hostname.is_empty() || cfg.hostname == cfg.name) {
        String::new()
    } else {
        cfg.hostname.clone()
    };
    Ok(SandboxSpec {
        pod_uid: pod_uid(&cfg.pod_uid)?,
        name: cfg.name.clone(),
        namespace: cfg.namespace.clone(),
        hostname,
        share_pid: cfg.share_pid,
        host_network: cfg.host_network,
        host_pid: cfg.host_pid,
        host_ipc: cfg.host_ipc,
        user_ns,
    })
}

/// Maps one kubelet bind mount onto `rustkube-rt`'s [`MountSpec`]
/// confinement contract — never a joined host pathname:
///
/// * the source is first verified fd-only through
///   [`rk_kubelet::runtime::Mount::open_source`] (fail fast: unpinned roots,
///   escaping or symlinked `subPath`s);
/// * the runtime receives `source_root` (the volume root path), the relative
///   `sub_path`, the symlink policy and the pinned root's `(st_dev, st_ino)`;
///   the launcher re-opens the root beneath its `--volume-root` fd with
///   `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, checks that identity, opens
///   `sub_path` beneath it under the same policy and binds from the pinned
///   fd (`open_tree` + `move_mount`). A sibling container racing a symlink
///   into a shared writable volume can therefore never redirect the bind
///   outside `source_root`, also for launches pending across an rt restart.
///
/// # Errors
/// [`ErrorKind::Volume`] / [`ErrorKind::Config`] for unpinned or escaping
/// mounts, [`ErrorKind::Invalid`] for non-UTF-8 paths.
/// Converts a kubelet [`Mount`] into its [`MountSpec`] confinement contract
/// plus, for kubelet-authorized `hostPath` volumes (`m.is_host_path == true`),
/// the pinned source fd to pass over `SCM_RIGHTS` (`source_fd: true`).
fn mount_spec_with_fd(m: &Mount) -> Result<(MountSpec, Option<OwnedFd>)> {
    mount_spec_with_fd_as(m, m.is_host_path)
}

/// [`mount_spec_with_fd`] with an explicit passed-fd decision: `pass_fd`
/// is `m.is_host_path` for every mount except a CSI publish target outside
/// `volume_root` ([`prepare_mounts_confined`]), which is passed by fd too
/// but keeps `host_path: false` (never `devices`).
fn mount_spec_with_fd_as(m: &Mount, pass_fd: bool) -> Result<(MountSpec, Option<OwnedFd>)> {
    if m.non_recursive_read_only && !m.read_only {
        return Err(err(
            ErrorKind::Config,
            "non-recursive read-only mount must be read-only",
            &m.container_path,
        ));
    }
    let verified = m.open_source()?;
    let source_root = m.host_path.to_str().ok_or_else(|| {
        err(
            ErrorKind::Invalid,
            "mount host path is not UTF-8",
            &m.host_path.to_string_lossy(),
        )
    })?;
    if pass_fd {
        let st = rustix::fs::fstat(&verified).map_err(|e| {
            err(
                ErrorKind::Volume,
                "fstat pinned hostPath source",
                &e.to_string(),
            )
        })?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink {
            return Err(err(
                ErrorKind::Volume,
                "hostPath source must not be a symlink",
                &m.container_path,
            ));
        }
        return Ok((
            MountSpec {
                source_root: source_root.to_owned(),
                // Already resolved strictly beneath `m.root` into `verified`.
                sub_path: String::new(),
                container_path: m.container_path.clone(),
                read_only: m.read_only,
                subpath_symlinks_beneath: false,
                root_identity: Some((st.st_dev, st.st_ino)),
                host_path: m.is_host_path,
                propagation: m.propagation,
                devices: false,
                source_fd: true,
                non_recursive_read_only: m.non_recursive_read_only,
            },
            Some(verified),
        ));
    }
    drop(verified);
    let root = m.root.as_ref().ok_or_else(|| {
        err(
            ErrorKind::Volume,
            "mount volume root is not pinned",
            &m.container_path,
        )
    })?;
    let st = rustix::fs::fstat(root).map_err(|e| {
        err(
            ErrorKind::Volume,
            "fstat pinned mount volume root",
            &e.to_string(),
        )
    })?;
    Ok((
        MountSpec {
            source_root: source_root.to_owned(),
            sub_path: m.sub_path.clone(),
            container_path: m.container_path.clone(),
            read_only: m.read_only,
            subpath_symlinks_beneath: m.atomic_writer,
            root_identity: Some((st.st_dev, st.st_ino)),
            host_path: false,
            propagation: m.propagation,
            devices: false,
            source_fd: false,
            non_recursive_read_only: m.non_recursive_read_only,
        },
        None,
    ))
}

/// Converts a kubelet [`Mount`] into its [`MountSpec`] confinement contract.
///
/// # Errors
/// [`ErrorKind::Volume`] / [`ErrorKind::Config`] / [`ErrorKind::Invalid`] when
/// the volume root is unpinned, a symlink, non-UTF-8, or `sub_path` escapes.
pub fn mount_spec(m: &Mount) -> Result<MountSpec> {
    mount_spec_with_fd(m).map(|(spec, _)| spec)
}

/// Defense-in-depth re-check of the kubelet's `mountPropagation` gate
/// ([`rk_kubelet::volumes::validate_mount_propagation`]) right where the
/// runtime request is built, with the same shared policy
/// ([`rk_mount::MountPropagation::authorize`]):
/// * `None` (`rprivate`) is always allowed;
/// * **any** propagating mode (`HostToContainer` or `Bidirectional`, across
///   every volume type: `hostPath`, passed-fd, CSI publish, `emptyDir` on a
///   shared source, `local`, etc.) requires a `privileged` container
///   (deliberate security divergence from upstream Kubernetes
///   `pkg/kubelet/kubelet_pods.go:468`: late host submounts arriving via
///   `MS_SLAVE` / `MS_SHARED` cannot be hardened with `nodev,nosuid` or
///   kernel-filesystem `ro,noexec`; operator effect: non-privileged
///   `HostToContainer` pods such as `node-exporter` fail before payload start
///   with `CreateContainerConfigError` / `CreateContainerError`), a writable
///   mount, and never in a pod with its own user namespace (`user_namespaced`:
///   `hostUsers: false`).
///
/// [`container_spec`] has no sandbox and passes `false`; the adapter's create
/// re-checks every mount against the sandbox `rustkube-rt` itself recorded
/// (`check_sandbox_mount_policy`), and rt applies the full policy again at
/// create, at start and in the launcher (the explicit
/// [`ContainerSpec::privileged`] flag + `PRIVILEGED_CAPS` carry the
/// authorization there).
///
/// # Errors
/// [`ErrorKind::Config`] for an unauthorized propagating mount.
pub fn check_mount_propagation(m: &Mount, privileged: bool, user_namespaced: bool) -> Result<()> {
    m.propagation
        .authorize(privileged, m.read_only, user_namespaced)
        .map_err(|why| {
            err(
                ErrorKind::Config,
                "mountPropagation",
                &format!(
                    "{} mount at {:?} {why}",
                    m.propagation.as_str(),
                    m.container_path
                ),
            )
        })
}

/// Prepares the bind mounts of a container for `rustkube-rt` without a CSI
/// publish root: [`prepare_mounts_confined`] with `csi_publish_root: None`.
///
/// # Errors
/// As [`prepare_mounts_confined`].
pub fn prepare_mounts(
    volume_root: Option<&Path>,
    mounts: &[Mount],
) -> Result<(Vec<MountSpec>, Vec<OwnedFd>)> {
    prepare_mounts_confined(volume_root, None, mounts)
}

/// `Some(rel)` when `path` lies strictly below `root` through plain
/// (`Normal`) components only: no `..`, no `.`, never `root` itself.
fn strictly_below<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    use std::path::Component;
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = rel.components();
    (parts
        .next()
        .is_some_and(|c| matches!(c, Component::Normal(_)))
        && parts.all(|c| matches!(c, Component::Normal(_))))
    .then_some(rel)
}

/// Proves that the pinned volume handle of CSI publish mount `m` is the
/// inode reached from `csi_root` by `rel` strictly beneath it
/// (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`): a symlink anywhere on the way,
/// or a handle pinned elsewhere, is refused.
fn verify_csi_publish_handle(m: &Mount, csi_root: &Path, rel: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    let refuse = |why: &str| {
        err(
            ErrorKind::Volume,
            "CSI publish mount escapes the CSI publish root",
            &format!(
                "mount at {:?} ({}): {why}",
                m.container_path,
                m.host_path.display()
            ),
        )
    };
    let root = m
        .root
        .as_ref()
        .ok_or_else(|| refuse("volume handle is not pinned"))?;
    let rel = rel.to_str().ok_or_else(|| refuse("path is not UTF-8"))?;
    let base = rustix::fs::open(
        csi_root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| refuse(&format!("open CSI publish root: {e}")))?;
    let reached = rk_mount::resolve_subpath_beneath_strict(&base, rel)
        .map_err(|e| refuse(&format!("resolve beneath CSI publish root: {e}")))?;
    let pinned = rustix::fs::fstat(root).map_err(|e| refuse(&format!("fstat handle: {e}")))?;
    let st = reached.stat();
    if (st.st_dev, st.st_ino) != (pinned.st_dev, pinned.st_ino) {
        return Err(refuse("pinned volume handle is not the publish target"));
    }
    Ok(())
}

/// Prepares the bind mounts of a container for `rustkube-rt` (upstream runc
/// fd-passing model; ZERO host mount-table mutations, ZERO kubelet-side
/// teardown):
///
/// * every kubelet-authorized `hostPath` volume (`m.is_host_path == true`,
///   regardless of whether it lies inside or outside `volume_root` and
///   regardless of `mountPropagation`) has its pinned source fd opened via
///   [`Mount::open_source`] and returned in the `Vec<OwnedFd>` to send over
///   `SCM_RIGHTS` with `CreateContainer` (`MountSpec::source_fd = true`);
/// * every non-`hostPath` volume strictly below `volume_root` is forwarded
///   with `source_fd: false` so `rustkube-rt` opens it strictly beneath its
///   pinned `--volume-root` fd;
/// * a non-`hostPath` volume strictly below `csi_publish_root` (an external
///   CSI `NodePublishVolume` target, [`RtRuntimeConfig::csi_publish_root`])
///   is passed by its pinned fd (`source_fd: true`, `host_path: false`,
///   `devices: false`) once the pinned handle is proven to be the inode
///   reached beneath that root without symlinks;
/// * every other non-`hostPath` volume (when `volume_root` is configured)
///   is refused.
///
/// # Errors
/// [`ErrorKind::Volume`] / [`ErrorKind::Config`] / [`ErrorKind::Invalid`] when
/// a non-`hostPath` mount escapes both roots, a volume root is unpinned or
/// a symlink, a `subPath` escapes, or the passed fd count exceeds
/// [`rustkube_rt::api::MAX_API_FDS`].
pub fn prepare_mounts_confined(
    volume_root: Option<&Path>,
    csi_publish_root: Option<&Path>,
    mounts: &[Mount],
) -> Result<(Vec<MountSpec>, Vec<OwnedFd>)> {
    // First pass: decide which mounts are handed over by fd and reject
    // statically invalid requests (volume-root confinement, CSI publish
    // handle, non-UTF-8 path, MAX_API_FDS) BEFORE opening anything. Opening
    // may create a missing writable `subPath`, so a container that is going
    // to be refused must not leave host directories behind.
    let mut pass_fd = Vec::with_capacity(mounts.len());
    let mut passed = 0usize;
    for m in mounts {
        let mut fd = m.is_host_path;
        if !m.is_host_path {
            if let Some(vroot) = volume_root {
                if strictly_below(&m.host_path, vroot).is_none() {
                    let csi_rel = csi_publish_root
                        .and_then(|c| strictly_below(&m.host_path, c).map(|rel| (c, rel)));
                    let Some((csi_root, rel)) = csi_rel else {
                        return Err(err(
                            ErrorKind::Volume,
                            "mount outside volume root",
                            &format!(
                                "non-hostPath mount at {:?} ({}) lies outside runtime volume root {}",
                                m.container_path,
                                m.host_path.display(),
                                vroot.display()
                            ),
                        ));
                    };
                    verify_csi_publish_handle(m, csi_root, rel)?;
                    fd = true;
                }
            }
        }
        if m.host_path.to_str().is_none() {
            return Err(err(
                ErrorKind::Invalid,
                "mount host path is not UTF-8",
                &m.host_path.to_string_lossy(),
            ));
        }
        if fd {
            passed += 1;
        }
        pass_fd.push(fd);
    }
    if passed > rustkube_rt::api::MAX_API_FDS {
        return Err(err(
            ErrorKind::Volume,
            "too many hostPath mounts",
            &format!(
                "container has {passed} hostPath mounts, exceeding RT MAX_API_FDS ({})",
                rustkube_rt::api::MAX_API_FDS
            ),
        ));
    }
    // Second pass: the only place a mount source is opened (and a missing
    // writable `subPath` may be created).
    let mut specs = Vec::with_capacity(mounts.len());
    let mut fds = Vec::with_capacity(passed);
    for (m, fd) in mounts.iter().zip(pass_fd) {
        let (spec, fd) = mount_spec_with_fd_as(m, fd)?;
        if let Some(fd) = fd {
            fds.push(fd);
        }
        specs.push(spec);
    }
    Ok((specs, fds))
}

/// `true` when bind `m` of a container may keep device nodes usable
/// ([`MountSpec::devices`]: the runtime binds it `nosuid` but **not**
/// `nodev`): only a `hostPath` volume ([`Mount::is_host_path`] of the
/// kubelet's own mount) of a `privileged: true` container (which `rustkube-rt`
/// runs with every capability, [`CAP_ALL`]) in a pod without its own user
/// namespace (`user_namespaced`: `hostUsers: false`). This is what upstream
/// gives a privileged container (every host device; e.g. the SeaweedFS CSI
/// node plugin's `hostPath: /dev` → `/dev` for `/dev/fuse`); every other bind —
/// `emptyDir`, projected, CSI, any mount of a user-namespaced container, any
/// mount of a non-privileged one except a device `hostPath`
/// ([`device_source_mounts`], F-298(a)) — stays `nodev,nosuid`. `rustkube-rt`
/// re-authorizes the request at create, at start and in the launcher
/// (`rustkube_rt::launch::check_mount_devices`).
#[must_use]
pub fn mount_host_devices(m: &Mount, privileged: bool, user_namespaced: bool) -> bool {
    privileged && !user_namespaced && m.is_host_path
}

/// Sets [`MountSpec::devices`] on every runtime mount `specs[i]` built from
/// the kubelet mount `mounts[i]` ([`prepare_mounts`] keeps one entry per mount,
/// in order) per [`mount_host_devices`], clearing it everywhere else.
///
/// # Errors
/// [`ErrorKind::Invalid`] when the two tables do not line up.
pub fn grant_host_devices(
    specs: &mut [MountSpec],
    mounts: &[Mount],
    privileged: bool,
    user_namespaced: bool,
) -> Result<()> {
    if specs.len() != mounts.len() {
        return Err(err(
            ErrorKind::Invalid,
            "mount devices",
            &format!(
                "{} runtime mounts for {} kubelet mounts",
                specs.len(),
                mounts.len()
            ),
        ));
    }
    for (spec, m) in specs.iter_mut().zip(mounts) {
        spec.devices = mount_host_devices(m, privileged, user_namespaced);
    }
    Ok(())
}

/// `st_dev` of the host's `/dev` when it is its own filesystem (devtmpfs, or
/// the tmpfs of a container-hosted node), else `None`: a `/dev` that is a
/// plain directory of `/` would make every `hostPath` on `/` look like a
/// device source ([`is_device_source`]).
#[must_use]
pub fn host_dev_fs() -> Option<u64> {
    let dev = rustix::fs::stat("/dev").ok()?.st_dev;
    let root = rustix::fs::stat("/").ok()?.st_dev;
    (dev != root).then_some(dev)
}

/// F-298(a): `true` when a pinned `hostPath` source (`st_mode`, `st_dev` of
/// the fd the kubelet resolved, [`rk_kubelet::runtime::Mount::open_source`])
/// carries device nodes: it is a character or block device, or it lies on
/// the host's `/dev` filesystem (`dev_fs`, [`host_dev_fs`]; e.g. the GPU
/// device plugin's `hostPath: /dev/dri`). Decided on the resolved inode,
/// never the path text: the kubelet pins a `hostPath` following its
/// symlinks, so `/host-dev -> /dev` is a device source and a link that
/// resolves to a regular directory is not.
#[must_use]
pub fn is_device_source(st_mode: u32, st_dev: u64, dev_fs: Option<u64>) -> bool {
    matches!(
        rustix::fs::FileType::from_raw_mode(st_mode),
        rustix::fs::FileType::CharacterDevice | rustix::fs::FileType::BlockDevice
    ) || dev_fs == Some(st_dev)
}

/// F-298(a): indices of the runtime mounts `specs` (built from the kubelet
/// mounts `mounts` in order, [`prepare_mounts_confined`], with the passed
/// fds `fds` in the order of their `source_fd` specs) that a
/// **non-privileged** container outside a user namespace may bind with
/// device nodes ([`MountSpec::devices`]): a `hostPath` whose pinned fd is a
/// device source ([`is_device_source`]). `rustkube-rt` then keeps `nodev`
/// off that bind only while the container's default-deny device program is
/// attached, so every open stays decided by that program (upstream parity),
/// and refuses the start otherwise
/// (`rustkube_rt::devcg::DEVCG_REFUSED`). Every other mount stays `nodev`.
///
/// # Errors
/// [`ErrorKind::Invalid`] when the tables do not line up, or `fstat` of a
/// passed fd fails.
pub fn device_source_mounts(
    specs: &[MountSpec],
    mounts: &[Mount],
    fds: &[OwnedFd],
    dev_fs: Option<u64>,
) -> Result<Vec<usize>> {
    let passed = specs.iter().filter(|s| s.source_fd).count();
    if specs.len() != mounts.len() || passed != fds.len() {
        return Err(err(
            ErrorKind::Invalid,
            "mount devices",
            &format!(
                "{} runtime mounts ({passed} passed by fd) for {} kubelet mounts and {} fds",
                specs.len(),
                mounts.len(),
                fds.len()
            ),
        ));
    }
    let mut out = Vec::new();
    let mut fd_iter = fds.iter();
    for (i, (spec, m)) in specs.iter().zip(mounts).enumerate() {
        let fd = if spec.source_fd { fd_iter.next() } else { None };
        let Some(fd) = fd.filter(|_| m.is_host_path) else {
            continue;
        };
        let st = rustix::fs::fstat(fd).map_err(|e| {
            err(
                ErrorKind::Invalid,
                "fstat hostPath source",
                &format!("{}: {e}", m.container_path),
            )
        })?;
        if is_device_source(st.st_mode, st.st_dev, dev_fs) {
            out.push(i);
        }
    }
    Ok(out)
}

/// Subdirectory under `<volume_root>/<pod_uid>/` used by pre-upgrade
/// `rustkube-kubelet-rt` releases to stage host-side `hostPath` bind mounts
/// (`<volume_root>/<pod_uid>/rustkube-rt-staging/<container_id>/<index>`).
/// New pods never create this directory; [`cleanup_legacy_staging_mounts`]
/// detaches and removes any leftover pre-upgrade mounts during container / pod
/// teardown so pod-directory deletion does not fail with `EBUSY`.
pub const LEGACY_STAGING_DIR: &str = "rustkube-rt-staging";

/// Upper bound on legacy staging container subdirectories processed per pod
/// teardown pass (bounded while enumerating; retries make forward progress).
const MAX_LEGACY_STAGING_CONTAINERS: usize = 256;

/// Upper bound on legacy staging mount slots processed per container directory
/// per pass (bounded while enumerating; retries make forward progress).
const MAX_LEGACY_STAGING_SLOTS: usize = 256;

/// Upper bound on bounded passes [`drain_legacy_staging_mounts`] runs for one
/// pod before reporting the tree as still incomplete. Every incomplete pass
/// removes at least one entry (a slot that cannot be removed is a permanent
/// error instead), so this only caps pathological trees.
const MAX_LEGACY_STAGING_DRAIN_PASSES: usize = 4096;

/// Outcome of one bounded [`LEGACY_STAGING_DIR`] cleanup pass.
enum LegacyStagingPass {
    /// Nothing left: the requested subtree (or the whole staging dir) is gone.
    Done,
    /// The pass hit its enumeration bound; entries remain. Carries the
    /// retryable diagnostic.
    More(String),
}

/// Legacy-only upgrade cleanup: detaches and removes pre-upgrade
/// `<volume_root>/<pod_uid>/`[`LEGACY_STAGING_DIR`]`/<id>/<index>` host bind
/// mounts created by earlier `rustkube-kubelet-rt` versions so deleting a
/// pre-upgrade pod does not hit `EBUSY` on pod-directory removal.
///
/// * New pods never create [`LEGACY_STAGING_DIR`]: a missing directory returns
///   `Ok(())` immediately without any private-walk overhead.
/// * Symlink-refusing, mount-boundary-checked, and non-recursive: pins
///   `volume_root` and rejects a symlink or mount-ID change
///   (`statx(STATX_MNT_ID)`) at **every** hop — `volume_root` → `<pod_uid>`,
///   `<pod_uid>` → [`LEGACY_STAGING_DIR`], and [`LEGACY_STAGING_DIR`] → `<id>`
///   — **before** enumerating
///   ([`PrivateDir::open_pod_staging_root_with_parent`],
///   [`PrivateDir::remove_staging_child_bounded`]), and detaches slots via
///   `MNT_DETACH | UMOUNT_NOFOLLOW` + non-recursive `unlinkat`, so foreign
///   mounted pod/staging/container trees and host source contents are never
///   touched.
/// * Bounded **while** enumerating: processes at most
///   [`MAX_LEGACY_STAGING_CONTAINERS`] containers (and
///   [`MAX_LEGACY_STAGING_SLOTS`] slots per container) per pass so every retry
///   makes monotonic forward progress without unbounded memory or per-pass
///   work.
/// * Removes the emptied [`LEGACY_STAGING_DIR`] relative to its verified
///   parent descriptor (`unlinkat(parent_fd, LEGACY_STAGING_DIR, AT_REMOVEDIR)`),
///   never by pathname.
/// * Idempotent: safe to call repeatedly during container and pod teardown.
///
/// # Errors
/// [`ErrorKind::Volume`] if [`LEGACY_STAGING_DIR`] or `<id>` is a symlink,
/// crosses a mount boundary, is not kubelet-private, an entry cannot be
/// detached / removed, or more entries remain after a bounded pass (retryable).
pub fn cleanup_legacy_staging_mounts(
    volume_root: &Path,
    pod: &PodUid,
    id: Option<&ContainerId>,
) -> Result<()> {
    cleanup_legacy_staging_mounts_bounded(
        volume_root,
        pod,
        id,
        MAX_LEGACY_STAGING_CONTAINERS,
        MAX_LEGACY_STAGING_SLOTS,
    )
}

fn cleanup_legacy_staging_mounts_bounded(
    volume_root: &Path,
    pod: &PodUid,
    id: Option<&ContainerId>,
    max_containers: usize,
    max_slots: usize,
) -> Result<()> {
    match legacy_staging_pass(volume_root, pod, id, max_containers, max_slots)? {
        LegacyStagingPass::Done => Ok(()),
        LegacyStagingPass::More(detail) => Err(err(
            ErrorKind::Volume,
            "legacy staging cleanup incomplete",
            &detail,
        )),
    }
}

/// Drains a pod's whole [`LEGACY_STAGING_DIR`] by repeating bounded passes
/// until it is gone, for callers (the shutdown sweep) that must finish before
/// proceeding rather than rely on a later retry. Permanent errors (symlinks,
/// mount boundaries, an entry that cannot be detached) still fail at once.
///
/// # Errors
/// As [`cleanup_legacy_staging_mounts`]; additionally [`ErrorKind::Volume`]
/// if entries remain after [`MAX_LEGACY_STAGING_DRAIN_PASSES`] passes.
pub fn drain_legacy_staging_mounts(volume_root: &Path, pod: &PodUid) -> Result<()> {
    drain_legacy_staging_mounts_bounded(
        volume_root,
        pod,
        MAX_LEGACY_STAGING_CONTAINERS,
        MAX_LEGACY_STAGING_SLOTS,
        MAX_LEGACY_STAGING_DRAIN_PASSES,
    )
}

fn drain_legacy_staging_mounts_bounded(
    volume_root: &Path,
    pod: &PodUid,
    max_containers: usize,
    max_slots: usize,
    max_passes: usize,
) -> Result<()> {
    let mut last = String::new();
    for _ in 0..max_passes {
        match legacy_staging_pass(volume_root, pod, None, max_containers, max_slots)? {
            LegacyStagingPass::Done => return Ok(()),
            LegacyStagingPass::More(detail) => last = detail,
        }
    }
    Err(err(
        ErrorKind::Volume,
        "legacy staging cleanup incomplete",
        &format!("{last} (after {max_passes} passes)"),
    ))
}

fn legacy_staging_pass(
    volume_root: &Path,
    pod: &PodUid,
    id: Option<&ContainerId>,
    max_containers: usize,
    max_slots: usize,
) -> Result<LegacyStagingPass> {
    let path = volume_root.join(pod.as_str()).join(LEGACY_STAGING_DIR);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LegacyStagingPass::Done),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                "stat legacy staging dir",
                &format!("{}: {e}", path.display()),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(err(
                ErrorKind::Volume,
                "legacy staging dir is a symlink",
                &path.display().to_string(),
            ));
        }
        Ok(_) => {}
    }
    let Some((parent_fd, leaf_name, dir)) = PrivateDir::open_pod_staging_root_with_parent(
        volume_root,
        pod.as_str(),
        LEGACY_STAGING_DIR,
    )?
    else {
        return Ok(LegacyStagingPass::Done);
    };
    if let Some(id) = id {
        let has_more = dir.remove_staging_child_bounded(id.as_str(), max_slots)?;
        if has_more {
            return Ok(LegacyStagingPass::More(format!(
                "{}/{}: processed {max_slots} slots; retry to finish remaining entries",
                path.display(),
                id.as_str()
            )));
        }
        return Ok(LegacyStagingPass::Done);
    }
    let (batch, more_containers) = dir.entries_bounded(max_containers)?;
    let mut any_child_more = false;
    for name in batch {
        let name = name.to_str().map_err(|e| {
            err(
                ErrorKind::Volume,
                "non-UTF-8 legacy staging entry",
                &format!("{}: {e}", path.display()),
            )
        })?;
        if dir.remove_staging_child_bounded(name, max_slots)? {
            any_child_more = true;
        }
    }
    if more_containers || any_child_more {
        return Ok(LegacyStagingPass::More(format!(
            "{}: processed up to {max_containers} containers ({max_slots} slots each); retry to finish remaining entries",
            path.display()
        )));
    }
    drop(dir);
    match rk_mount::rustix::fs::unlinkat(
        &parent_fd,
        &leaf_name,
        rk_mount::rustix::fs::AtFlags::REMOVEDIR,
    ) {
        Ok(()) | Err(rk_mount::rustix::io::Errno::NOENT) => Ok(LegacyStagingPass::Done),
        Err(e) => Err(err(
            ErrorKind::Volume,
            "remove emptied legacy staging dir",
            &format!("{}: {e}", path.display()),
        )),
    }
}

/// F-300: the rt device mappings of `cfg.devices`, in order, each with no
/// node named: rt resolves the kind and numbers from the `O_PATH` fd of its
/// `host_path` ([`open_device_nodes`]), passed after the mount source fds.
/// At most [`rustkube_rt::api::MAX_DEVICES`], each with a non-empty `rwm`
/// subset (rt checks the paths and duplicates again).
///
/// # Errors
/// [`ErrorKind::Invalid`] for too many devices, a relative container path or
/// bad permissions.
pub fn device_specs(cfg: &ContainerConfig) -> Result<Vec<rustkube_rt::api::DeviceSpec>> {
    if cfg.devices.len() > rustkube_rt::api::MAX_DEVICES {
        return Err(err(
            ErrorKind::Invalid,
            "devices",
            &format!(
                "{} device nodes, at most {}",
                cfg.devices.len(),
                rustkube_rt::api::MAX_DEVICES
            ),
        ));
    }
    cfg.devices
        .iter()
        .map(|d| {
            let access = rustkube_rt::api::device_access_of(&d.permissions).ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    "devices",
                    &format!("{}: permissions {:?}", d.container_path, d.permissions),
                )
            })?;
            if !d.container_path.starts_with('/') {
                return Err(err(
                    ErrorKind::Invalid,
                    "devices",
                    &format!("container path {:?} is not absolute", d.container_path),
                ));
            }
            Ok(rustkube_rt::api::DeviceSpec {
                container_path: d.container_path.clone(),
                access,
                ..rustkube_rt::api::DeviceSpec::default()
            })
        })
        .collect()
}

/// F-300: an `O_PATH` fd of each device's `host_path`, opened at create and
/// passed at once (nothing holds them afterwards; rt keeps its own until
/// start). rt refuses a fd that is not a device node.
///
/// # Errors
/// [`ErrorKind::Runtime`] when a node cannot be opened.
fn open_device_nodes(devices: &[DeviceMapping]) -> Result<Vec<OwnedFd>> {
    devices
        .iter()
        .map(|d| {
            rustix::fs::open(
                d.host_path.as_str(),
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| {
                err(
                    ErrorKind::Runtime,
                    "open device node",
                    &format!("{}: {e}", d.host_path),
                )
            })
        })
        .collect()
}

/// Maps a kubelet container request onto the Phase-1 `ContainerSpec`
/// (`rootfs` is filled in once the overlay is mounted).
///
/// Every bind mount becomes a [`MountSpec`] confinement contract through
/// [`mount_spec`].
///
/// # Errors
/// [`ErrorKind::Volume`] / [`ErrorKind::Config`] for unpinned or escaping mounts,
/// [`ErrorKind::Invalid`] for unusable ids or non-UTF-8 mount paths.
pub fn container_spec(cfg: &ContainerConfig) -> Result<ContainerSpec> {
    container_spec_inner(cfg, true)
}

/// [`container_spec`] with an explicit mount-opening choice.
///
/// `open_mounts: false` keeps every non-mount validation (ids, propagation
/// policy, seccomp / AppArmor) but leaves [`ContainerSpec::mounts`] empty:
/// `create_container` uses it so that no `open_source` (which may create a
/// missing `subPath`) runs before the rest of the container request is
/// validated, and [`prepare_mounts_confined`] does the single opening pass on
/// the blocking pool.
fn container_spec_inner(cfg: &ContainerConfig, open_mounts: bool) -> Result<ContainerSpec> {
    let id = cid(&cfg.id)?;
    let pid_target = match cfg.pid_target.as_deref() {
        Some(target) => {
            let tid = cid(target)?;
            if tid == id {
                return Err(err(
                    ErrorKind::Invalid,
                    "targetContainerName",
                    "pid_target cannot reference the container itself",
                ));
            }
            Some(tid)
        }
        None => None,
    };
    let mut mounts = Vec::with_capacity(cfg.mounts.len());
    for m in &cfg.mounts {
        check_mount_propagation(m, cfg.security.privileged, false)?;
        if open_mounts {
            mounts.push(mount_spec(m)?);
        }
    }
    let s = &cfg.security;
    let capabilities = if s.privileged {
        s.capabilities | CAP_ALL
    } else {
        s.capabilities
    };
    let seccomp_profile = match &s.seccomp_profile {
        rk_kubelet::runtime::SeccompProfile::Unconfined => {
            rustkube_rt::api::SeccompProfile::Unconfined
        }
        rk_kubelet::runtime::SeccompProfile::RuntimeDefault => {
            rustkube_rt::api::SeccompProfile::RuntimeDefault
        }
        rk_kubelet::runtime::SeccompProfile::Localhost(p) => {
            rustkube_rt::api::SeccompProfile::Localhost(p.clone())
        }
    };
    let apparmor_profile = rt_apparmor_profile(
        &s.apparmor_profile,
        s.privileged,
        rustkube_rt::apparmor::host_supports(),
    )
    .map_err(|m| err(ErrorKind::Unsupported, "appArmorProfile", &m))?;
    Ok(ContainerSpec {
        id: Some(id),
        pod_uid: Some(pod_uid(&cfg.pod_uid)?),
        name: cfg.name.clone(),
        argv: cfg.argv.clone(),
        env: cfg.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        working_dir: cfg.working_dir.clone(),
        rootfs: String::new(),
        readonly_rootfs: s.readonly_rootfs,
        uid: s.uid,
        gid: s.gid,
        groups: s.groups.clone(),
        no_new_privs: s.no_new_privs && !s.privileged,
        capabilities,
        memory_max: cfg.resources.memory_max,
        pids_max: cfg.resources.pids_max,
        cpu_quota_us: cfg.resources.cpu_quota_us,
        cpu_period_us: cfg.resources.cpu_period_us,
        log_path: cfg.log_path.clone(),
        mounts,
        stdin: cfg.stdin,
        stdin_once: cfg.stdin_once,
        // R3 P1-5: a `tty: true` container runs on a real pty (attach gets
        // the master for input + resize), never on pipes.
        tty: cfg.tty,
        cpu_shares: cfg.resources.cpu_shares,
        pid_target,
        seccomp_profile,
        // Explicit privilege authorization (`securityContext.privileged`),
        // never inferred from the capability mask: `rustkube-rt` requires
        // it for a `Bidirectional` mount and to disable `/proc` + volume
        // kernel-fs hardening.
        privileged: s.privileged,
        unmasked_proc_mount: s.unmasked_proc_mount,
        apparmor_profile,
        devices: device_specs(cfg)?,
        stop_signal: rustkube_rt::api::canonical_stop_signal(cfg.stop_signal).map(i32::from),
        oom_score_adj: rustkube_rt::api::canonical_oom_score_adj(cfg.oom_score_adj),
    })
}

/// The built-in runtime's `AppArmor` profile for a resolved kubelet profile,
/// containerd's `generateApparmorSpecOpts` with `supported` =
/// [`rustkube_rt::apparmor::host_supports`]:
///
/// * not supported: unset / `Unconfined` run unconfined; any other profile is
///   refused (`apparmor is not supported`, a `CreateContainerError`);
/// * `Unconfined` → none; `Localhost` → that profile (F-286);
/// * `RuntimeDefault` and unset (kubernetes#51746) → the runtime's default
///   profile [`rustkube_rt::apparmor::DEFAULT_PROFILE`] (F-289), except for a
///   privileged container, which runs unconfined.
///
/// The default travels as a plain profile name in the existing `apparmor`
/// wire / journal field, so an older runtime replays and applies it; the
/// runtime client loads it before sending it (`create_container`), because
/// an older runtime only applies a profile that is already loaded.
///
/// F-286 deviation kept: on a host where `AppArmor` is enabled but not
/// `supported` (no parser, or a `container` environment) a loaded `Localhost`
/// profile is still applied, where containerd refuses it.
///
/// # Errors
/// containerd's `failed to generate apparmor spec opts: apparmor is not
/// supported`.
pub fn rt_apparmor_profile(
    p: &rk_kubelet::runtime::AppArmorProfile,
    privileged: bool,
    supported: bool,
) -> std::result::Result<Option<String>, String> {
    use rk_kubelet::runtime::AppArmorProfile as P;
    match p {
        P::Localhost(name) => Ok(Some(name.clone())),
        P::Unset | P::RuntimeDefault if supported => {
            Ok((!privileged).then(|| rustkube_rt::apparmor::DEFAULT_PROFILE.to_owned()))
        }
        P::RuntimeDefault => {
            Err("failed to generate apparmor spec opts: apparmor is not supported".to_owned())
        }
        P::Unset | P::Unconfined => Ok(None),
    }
}

/// [`rt_apparmor_profile`] gated on the connected runtime's `AppArmor`
/// support (F-289 over an adopted older rt; F-303's probe, `probe`). The
/// probe runs only when the runtime default profile would be sent: an
/// `AppArmor` host (`supported`), a non-privileged container, unset or
/// `RuntimeDefault`. Otherwise nothing is probed or blocked: `Localhost` is
/// gated by the kubelet before the create (F-303).
///
/// * `Applies`: the default profile, as [`rt_apparmor_profile`];
/// * `Missing` (an adopted rt that predates `AppArmor`, e.g. rc11, would drop
///   the create): unset runs unconfined as it did there (`None`); an explicit
///   `RuntimeDefault` is refused with [`APPARMOR_RESTART_HINT`], like
///   `Localhost`;
/// * `Unknown` (the probe failed, e.g. the rt is restarting): a retryable
///   error, so no container starts unconfined by mistake.
///
/// # Errors
/// The error kind and message of the create error.
pub fn rt_apparmor_profile_gated(
    p: &rk_kubelet::runtime::AppArmorProfile,
    privileged: bool,
    supported: bool,
    probe: impl FnOnce() -> LocalhostAppArmorSupport,
) -> std::result::Result<Option<String>, (ErrorKind, String)> {
    use rk_kubelet::runtime::AppArmorProfile as P;
    let mapped =
        rt_apparmor_profile(p, privileged, supported).map_err(|m| (ErrorKind::Unsupported, m))?;
    if mapped.is_none() || matches!(p, P::Localhost(_)) {
        return Ok(mapped);
    }
    match probe() {
        LocalhostAppArmorSupport::Applies => Ok(mapped),
        LocalhostAppArmorSupport::Missing if *p == P::Unset => Ok(None),
        LocalhostAppArmorSupport::Missing => Err((
            ErrorKind::Unsupported,
            format!("AppArmor profile RuntimeDefault cannot be applied: {APPARMOR_RESTART_HINT}"),
        )),
        LocalhostAppArmorSupport::Unknown(why) => Err((
            ErrorKind::Runtime,
            format!(
                "whether the runtime applies AppArmor profiles is not known yet ({why}); \
                 the create is retried"
            ),
        )),
    }
}

/// Reason of a start that failed before or around the payload's exec,
/// as containerd reports it (CRI `StartError`, exit 128).
pub const REASON_START_ERROR: &str = "StartError";

/// Maps a runtime exit record. F340-R4-9 (coordinator ruling r5, upstream
/// parity): rt's synthesized start-failure exit (128, `Synthesized`) is a
/// consumed attempt, rendered as containerd's `StartError` / 128 — which
/// upstream does not restart under `Never` either.
#[must_use]
pub fn container_exit(e: &ExitInfo) -> ContainerExit {
    let start_error = e.code == rustkube_rt::supervise::START_FAILED_EXIT
        && e.signal == 0
        && e.via == rustkube_rt::api::ExitVia::Synthesized;
    ContainerExit {
        code: e.code,
        signal: e.signal,
        reason: if start_error {
            REASON_START_ERROR.to_owned()
        } else {
            e.reason.as_str().to_owned()
        },
        finished_ns: e.finished_ns,
    }
}

/// Maps a runtime container status (attempt recovered from the kubelet id).
#[must_use]
pub fn container_info(s: &ContainerStatus) -> ContainerInfo {
    ContainerInfo {
        id: s.id.as_str().to_owned(),
        pod_uid: s.pod_uid.as_str().to_owned(),
        name: s.name.clone(),
        attempt: parse_attempt(s.id.as_str()),
        state: run_state(s.state),
        created_ns: s.created_ns,
        started_ns: s.started_ns,
        exit: s.exit.as_ref().map(container_exit),
        logs_drained: s.logs_drained,
    }
}

/// [`container_info`] of a decoded status the caller no longer needs (the
/// relist path): the name is moved, not cloned.
fn container_info_owned(s: ContainerStatus) -> ContainerInfo {
    ContainerInfo {
        id: s.id.as_str().to_owned(),
        pod_uid: s.pod_uid.as_str().to_owned(),
        attempt: parse_attempt(s.id.as_str()),
        state: run_state(s.state),
        created_ns: s.created_ns,
        started_ns: s.started_ns,
        exit: s.exit.as_ref().map(container_exit),
        logs_drained: s.logs_drained,
        name: s.name,
    }
}

fn run_state(s: ContainerState) -> ContainerRunState {
    match s {
        ContainerState::Created => ContainerRunState::Created,
        ContainerState::Running => ContainerRunState::Running,
        ContainerState::Exited => ContainerRunState::Exited,
    }
}

/// `(hostNetwork, hostPID, hostIPC, shareProcessNamespace)` of a sandbox
/// spec — what an `AlreadyExists` sandbox must match to be reused.
fn namespace_modes(s: &SandboxSpec) -> (bool, bool, bool, bool) {
    (s.host_network, s.host_pid, s.host_ipc, s.share_pid)
}

/// Maps a runtime sandbox status (without adapter-persisted handler metadata;
/// `runtime_handler` is `None` / unknown provenance).
#[must_use]
pub fn sandbox_info(s: &SandboxStatus) -> SandboxInfo {
    sandbox_info_with_handler(s, None)
}

/// Maps a runtime sandbox status together with its observed handler provenance.
#[must_use]
pub fn sandbox_info_with_handler(
    s: &SandboxStatus,
    runtime_handler: Option<String>,
) -> SandboxInfo {
    let user_ns = s.spec.user_ns.map(|u| rk_kubelet::runtime::UserNsMapping {
        host_start: u.host_start,
        length: u.length,
    });
    SandboxInfo {
        pod_uid: s.spec.pod_uid.as_str().to_owned(),
        name: s.spec.name.clone(),
        namespace: s.spec.namespace.clone(),
        ready: s.state == SandboxState::Ready,
        created_ns: s.created_ns,
        runtime_handler,
        user_namespace: user_ns.map(rk_kubelet::runtime::UserNsMapping::to_user_namespace),
        user_ns,
        // The rt journal records the spec the namespaces were built from.
        host_pid: Some(s.spec.host_pid),
        host_ipc: Some(s.spec.host_ipc),
        share_pid: Some(s.spec.share_pid),
        host_network: Some(s.spec.host_network),
    }
}

/// [`sandbox_info_with_handler`] of a decoded status the caller no longer
/// needs (the relist path): name and namespace are moved, not cloned.
fn sandbox_info_owned(s: SandboxStatus, runtime_handler: Option<String>) -> SandboxInfo {
    let spec = s.spec;
    let user_ns = spec.user_ns.map(|u| rk_kubelet::runtime::UserNsMapping {
        host_start: u.host_start,
        length: u.length,
    });
    SandboxInfo {
        pod_uid: spec.pod_uid.as_str().to_owned(),
        name: spec.name,
        namespace: spec.namespace,
        ready: s.state == SandboxState::Ready,
        created_ns: s.created_ns,
        runtime_handler,
        user_namespace: user_ns.map(rk_kubelet::runtime::UserNsMapping::to_user_namespace),
        user_ns,
        // The rt journal records the spec the namespaces were built from.
        host_pid: Some(spec.host_pid),
        host_ipc: Some(spec.host_ipc),
        share_pid: Some(spec.share_pid),
        host_network: Some(spec.host_network),
    }
}

fn resync_all() -> RuntimeEvent {
    RuntimeEvent {
        pod_uid: String::new(),
        container_id: String::new(),
        kind: RuntimeEventKind::ResyncAll,
    }
}

/// Maps one journaled event, tracking container → pod ownership in
/// `owners`. Unknown owners degrade to [`RuntimeEventKind::ResyncAll`].
pub fn map_event(
    ev: &EventKind,
    owners: &mut HashMap<ContainerId, PodUid>,
) -> Option<RuntimeEvent> {
    let (id, kind) = match ev {
        EventKind::SandboxCreated(_) | EventKind::ContainerLogIncomplete(_) => return None,
        EventKind::ContainerCreated(spec) => {
            if let (Some(id), Some(uid)) = (spec.id, spec.pod_uid.as_ref()) {
                owners.insert(id, uid.clone());
            }
            return None;
        }
        EventKind::SandboxStopped(uid) | EventKind::SandboxRemoved(uid) => {
            if matches!(ev, EventKind::SandboxRemoved(_)) {
                owners.retain(|_, p| p != uid);
            }
            return Some(RuntimeEvent {
                pod_uid: uid.as_str().to_owned(),
                container_id: String::new(),
                kind: RuntimeEventKind::SandboxChanged,
            });
        }
        EventKind::ContainerStarted { id, .. } => (*id, RuntimeEventKind::ContainerStarted),
        EventKind::ContainerExited { id, .. } => (*id, RuntimeEventKind::ContainerExited),
        EventKind::ContainerRemoved(id) => (*id, RuntimeEventKind::ContainerRemoved),
    };
    // The owner's UID is copied straight into the event's `String`: no
    // intermediate `PodUid` clone per started / exited event.
    let pod_uid = if kind == RuntimeEventKind::ContainerRemoved {
        owners.remove(&id).map(|uid| uid.as_str().to_owned())
    } else {
        owners.get(&id).map(|uid| uid.as_str().to_owned())
    };
    Some(pod_uid.map_or_else(resync_all, |pod_uid| RuntimeEvent {
        pod_uid,
        container_id: id.as_str().to_owned(),
        kind,
    }))
}

impl Inner {
    /// F-303: whether the connected rt applies `Localhost` `AppArmor`, on a
    /// dedicated connection (an older rt drops the connection the probe
    /// uses), cached per rt identity once definitive.
    fn localhost_apparmor_support(&self) -> LocalhostAppArmorSupport {
        let unknown =
            |what: &str, e: &io::Error| LocalhostAppArmorSupport::Unknown(format!("{what}: {e}"));
        let mut c = match connect(&self.cfg.socket) {
            Ok(c) => c,
            Err(e) => return unknown("connect", &e),
        };
        let rt = match c.version() {
            Ok(v) => (v.pid, v.generation),
            Err(e) => return unknown("version", &e),
        };
        if let Some((known, applies)) = *lock(&self.apparmor_support) {
            if known == rt {
                return support(applies);
            }
        }
        match c.apparmor_localhost_support() {
            Ok(applies) => {
                *lock(&self.apparmor_support) = Some((rt, applies));
                support(applies)
            }
            Err(e) => unknown("capability probe", &e),
        }
    }

    /// F-301: whether the connected rt attaches device programs now
    /// ([`rustkube_rt::api::CAP_DEVICE_CGROUP`]), on a dedicated connection
    /// (an older rt drops the probe's connection); never cached, it can
    /// change while the rt runs. `None`: no answer this time.
    fn device_cgroup_support(&self) -> Option<bool> {
        let mut c = connect(&self.cfg.socket).ok()?;
        c.device_cgroup_support().ok()
    }

    /// F-300: whether the connected rt creates device-plugin devices
    /// ([`rustkube_rt::api::CAP_DEVICE_MAPPINGS`]), cached per rt identity
    /// once definitive; `None` while undecided (connect, version or probe
    /// failed, rt restarting).
    fn device_mappings_support(&self) -> Option<bool> {
        let mut c = connect(&self.cfg.socket).ok()?;
        let v = c.version().ok()?;
        let rt = (v.pid, v.generation);
        if let Some((known, creates)) = *lock(&self.device_support) {
            if known == rt {
                return Some(creates);
            }
        }
        let creates = c.device_mappings_support().ok()?;
        *lock(&self.device_support) = Some((rt, creates));
        Some(creates)
    }

    /// F-303: the `AppArmor` label of running container `id`'s init process,
    /// read between two status calls that name the same running pid (a pid
    /// reused by another process in between is never reported as its label).
    fn apparmor_confinement(&self, id: ContainerId) -> Result<AppArmorConfinement> {
        let status = |i: &Self| {
            i.call(REQUEST_TIMEOUT, |c| c.container_status(id))
                .map_err(|e| rt_err("container status", &e))
        };
        let before = status(self)?;
        if before.state != ContainerState::Running || before.pid <= 0 {
            return Err(err(ErrorKind::NotFound, "container", "not running"));
        }
        let label = read_apparmor_label(before.pid)
            .map_err(|e| err(ErrorKind::Runtime, "read AppArmor label", &e.to_string()))?;
        let after = status(self)?;
        if after.state != ContainerState::Running || after.pid != before.pid {
            return Err(err(
                ErrorKind::Runtime,
                "read AppArmor label",
                "the container restarted while it was read",
            ));
        }
        Ok(AppArmorConfinement::Label(label))
    }
}

const fn support(applies: bool) -> LocalhostAppArmorSupport {
    if applies {
        LocalhostAppArmorSupport::Applies
    } else {
        LocalhostAppArmorSupport::Missing
    }
}

/// `/proc/<pid>/attr/apparmor/current` (stacked LSMs), else the legacy
/// `/proc/<pid>/attr/current`.
fn read_apparmor_label(pid: i32) -> io::Result<String> {
    std::fs::read_to_string(format!("/proc/{pid}/attr/apparmor/current"))
        .or_else(|_| std::fs::read_to_string(format!("/proc/{pid}/attr/current")))
}

/// Connects, reporting failures as `NotConnected` so a missing supervisor is
/// never mistaken for an API-level `NotFound` (which removes treat as success).
fn connect(socket: &Path) -> io::Result<Client> {
    Client::connect(socket).map_err(|e| connect_err(socket, &e))
}

#[cold]
#[inline(never)]
fn connect_err(socket: &Path, e: &io::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        format!("connect {}: {e}", socket.display()),
    )
}

/// P0-2: per-mount flags of the writable container rootfs overlay. A
/// non-privileged container keeps containerd's default `CAP_MKNOD`
/// ([`rk_kubelet::lifecycle::DEFAULT_CAPS`]), so the image root must be
/// `nodev`: a node created on it can never be opened. (`nosuid` is not
/// forced: image set-id binaries are part of the OCI contract.) The
/// launcher independently re-applies and verifies `MS_NODEV` on the
/// container's own copy of this mount at every launch.
pub const ROOTFS_OVERLAY_FLAGS: rustkube_oci::MountFlags = rustkube_oci::MountFlags::NODEV;

/// `MS_REMOUNT | MS_BIND` flags that add `MS_NODEV` to a mount whose
/// current per-mount flags are `inherited` ([`rk_mount::inherited_mount_flags`]
/// of the pinned fd), never clearing an existing restriction (`ro`,
/// `nosuid`, `noexec`, `nosymfollow`, the atime policy).
#[must_use]
pub fn nodev_remount_flags(inherited: rustkube_oci::MountFlags) -> rustkube_oci::MountFlags {
    inherited | rustkube_oci::MountFlags::BIND | rustkube_oci::MountFlags::NODEV
}

/// Verifies the effective `fstatvfs` flags of a prepared container rootfs
/// overlay: requires `ST_NODEV` and rejects `ST_RDONLY` (catching Linux
/// `ovl_fill_super` silent `SB_RDONLY` downgrades when `ovl_make_workdir`
/// fails).
///
/// # Errors
/// [`ErrorKind::Runtime`] when `ST_NODEV` is absent or `ST_RDONLY` is set.
pub fn check_rootfs_overlay_flags(flags: rustix::fs::StatVfsMountFlags) -> Result<()> {
    use rustix::fs::StatVfsMountFlags;
    if !flags.contains(StatVfsMountFlags::NODEV) {
        return Err(err(
            ErrorKind::Runtime,
            "prepare rootfs",
            "container rootfs overlay is not ST_NODEV",
        ));
    }
    if flags.contains(StatVfsMountFlags::RDONLY) {
        return Err(err(
            ErrorKind::Runtime,
            "prepare rootfs",
            "container rootfs overlay mounted read-only unexpectedly (kernel overlayfs downgraded to SB_RDONLY)",
        ));
    }
    Ok(())
}

/// Makes the mounted rootfs at `merged` `nodev` (remounting it through a
/// pinned `O_PATH` fd when needed) and verifies `ST_NODEV` and writability
/// (not `ST_RDONLY`). R4 P1-2: the remount flags come from the pinned fd via
/// [`rk_mount::inherited_mount_flags`] so `MS_NOSYMFOLLOW` (and every other
/// restriction) is kept.
fn ensure_rootfs_nodev(merged: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    let io_err = |what: &str, e: rustix::io::Errno| rt_err(what, &io::Error::from(e));
    let fd = rustix::fs::open(
        merged,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err("open rootfs", e))?;
    let inherited = rk_mount::inherited_mount_flags(&fd)
        .map_err(|e| rt_err("fstatvfs rootfs", &io::Error::other(e)))?;
    if !inherited.contains(rustkube_oci::MountFlags::NODEV) {
        let target = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd));
        rustix::mount::mount_remount(target.as_str(), nodev_remount_flags(inherited), "")
            .map_err(|e| io_err("remount rootfs nodev", e))?;
    }
    let now = rustix::fs::fstatvfs(&fd)
        .map_err(|e| io_err("fstatvfs rootfs", e))?
        .f_flag;
    check_rootfs_overlay_flags(now)
}

fn is_mount_point(p: &Path) -> bool {
    composefs::is_mount_point(p)
}

/// Rejects an image without layers: an empty rootfs would make
/// `rustkube-rt` run the argv as a host binary.
///
/// # Errors
/// [`ErrorKind::Invalid`] when `layers` is empty.
pub fn require_layers(layers: &[PathBuf]) -> Result<()> {
    if layers.is_empty() {
        return Err(err(
            ErrorKind::Invalid,
            "prepare rootfs",
            "image has no layers (host-binary mode is never used for pods)",
        ));
    }
    Ok(())
}

fn timespec(d: Duration) -> rustix::event::Timespec {
    rustix::event::Timespec {
        tv_sec: d.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: d.subsec_nanos().into(),
    }
}

/// Appends one read of `fd` to `buf` (keeping at most [`EXEC_OUTPUT_CAP`]
/// bytes); `false` once the stream is finished.
fn pump(fd: &OwnedFd, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    match rustix::io::read(fd, &mut chunk) {
        Ok(0) => false,
        Ok(n) => {
            let cap = usize::try_from(EXEC_OUTPUT_CAP).unwrap_or(usize::MAX);
            let room = cap.saturating_sub(buf.len()).min(n);
            buf.extend_from_slice(chunk.get(..room).unwrap_or_default());
            true
        }
        Err(e) => e == rustix::io::Errno::INTR || e == rustix::io::Errno::AGAIN,
    }
}

/// Collected output of one exec.
struct ExecOutput {
    exited: bool,
    streams: [Vec<u8>; 2],
}

/// Multiplexes the exec's stdout / stderr and its pidfd with `poll(2)` on
/// the calling thread until the process exits (then drains the pipes for at
/// most [`OUTPUT_GRACE`]) or `timeout` elapses. Nothing outlives the call.
fn collect_exec(pidfd: &OwnedFd, mut pipes: [Option<OwnedFd>; 2], timeout: Duration) -> ExecOutput {
    use rustix::event::{PollFd, PollFlags};
    let mut deadline = Instant::now() + timeout;
    let mut out = ExecOutput {
        exited: false,
        streams: [Vec::new(), Vec::new()],
    };
    loop {
        let now = Instant::now();
        if now >= deadline || (out.exited && pipes.iter().all(Option::is_none)) {
            return out;
        }
        let mut slots = [usize::MAX; 3];
        let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(3);
        for (i, p) in pipes.iter().enumerate() {
            if let Some(fd) = p {
                if let Some(slot) = slots.get_mut(fds.len()) {
                    *slot = i;
                }
                fds.push(PollFd::new(fd, PollFlags::IN));
            }
        }
        let pid_slot = fds.len();
        if !out.exited {
            fds.push(PollFd::new(pidfd, PollFlags::IN));
        }
        let wait = timespec(deadline.saturating_duration_since(now));
        match rustix::event::poll(&mut fds, Some(&wait)) {
            Ok(_) => {}
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(_) => return out,
        }
        let ready: Vec<(usize, bool)> = fds
            .iter()
            .enumerate()
            .map(|(k, f)| (k, !f.revents().is_empty()))
            .collect();
        drop(fds);
        for (k, hit) in ready {
            if !hit {
                continue;
            }
            if k == pid_slot && !out.exited {
                out.exited = true;
                deadline = Instant::now() + OUTPUT_GRACE;
                continue;
            }
            let Some(&i) = slots.get(k) else { continue };
            let (Some(pipe), Some(buf)) = (pipes.get_mut(i), out.streams.get_mut(i)) else {
                continue;
            };
            if let Some(fd) = pipe.as_ref() {
                if !pump(fd, buf) {
                    *pipe = None;
                }
            }
        }
    }
}

impl Inner {
    /// Runs a read-only RPC asynchronously over a pooled non-blocking
    /// `SOCK_SEQPACKET` connection (`AsyncFd`), avoiding `spawn_blocking`
    /// thread-pool saturation on hot read paths. Retries once on a fresh
    /// connection if an idle pooled connection was dropped by a runtime restart.
    async fn call_async<T, F>(&self, timeout: Duration, mut f: F) -> io::Result<T>
    where
        F: FnMut(
            &mut AsyncRtConn,
        ) -> std::pin::Pin<
            Box<dyn core::future::Future<Output = io::Result<T>> + Send + '_>,
        >,
    {
        let pooled = lock(&self.async_pool).pop();
        let was_pooled = pooled.is_some();
        let mut conn = match pooled {
            Some(c) => c,
            None => AsyncRtConn::connect(&self.cfg.socket, transport::CONNECT_TIMEOUT).await?,
        };
        let mut res = match tokio::time::timeout(timeout, f(&mut conn)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rustkube-rt async request timed out",
            )),
        };
        if was_pooled && matches!(&res, Err(e) if is_peer_drop_err(e)) {
            conn = AsyncRtConn::connect(&self.cfg.socket, transport::CONNECT_TIMEOUT).await?;
            res = match tokio::time::timeout(timeout, f(&mut conn)).await {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "rustkube-rt async request timed out",
                )),
            };
        }
        if !matches!(&res, Err(e) if is_transport(e)) {
            pool_return(&self.async_pool, conn, |c| {
                rustkube_rt::client::release_idle_buf_pair(&mut c.buf, &mut c.scratch);
            });
        }
        res
    }

    fn sandbox_info_with_meta(&self, s: SandboxStatus) -> SandboxInfo {
        let ready = s.state == SandboxState::Ready;
        let (h, pending) = self.sandbox_relist_meta(&s.spec.pod_uid, ready);
        let mut info = sandbox_info_owned(s, h);
        // A sandbox whose pod sysctls are not (yet) all written is never Ready (never adopted).
        if pending {
            info.ready = false;
        }
        info
    }

    /// Runs `f` on a pooled connection with receive timeout `timeout`.
    fn call<T>(
        &self,
        timeout: Duration,
        f: impl FnOnce(&mut Client) -> io::Result<T>,
    ) -> io::Result<T> {
        let pooled = lock(&self.pool).pop();
        let mut client = match pooled {
            Some(c) => c,
            None => connect(&self.cfg.socket)?,
        };
        if timeout != REQUEST_TIMEOUT {
            client.set_timeout(Some(timeout))?;
        }
        let r = f(&mut client);
        let reusable = !matches!(&r, Err(e) if is_transport(e));
        let reset = timeout == REQUEST_TIMEOUT || client.set_timeout(Some(REQUEST_TIMEOUT)).is_ok();
        if reusable && reset {
            pool_return(&self.pool, client, Client::release_idle_buffers);
        }
        r
    }

    fn container_dir(&self, id: &ContainerId) -> PathBuf {
        self.cfg.state_dir.join("containers").join(id.as_str())
    }

    fn containers_root(&self) -> PathBuf {
        self.cfg.state_dir.join("containers")
    }

    fn sandbox_meta_dir(&self, uid: &PodUid) -> PathBuf {
        self.cfg.state_dir.join("sandboxes").join(uid.as_str())
    }

    fn sandbox_handler_path(&self, uid: &PodUid) -> PathBuf {
        self.sandbox_meta_dir(uid).join(SANDBOX_HANDLER_FILE)
    }

    /// Persists the runtime handler provenance for a newly created sandbox so
    /// kubelet restarts can verify handler identity before adopting it.
    fn write_sandbox_handler(&self, uid: &PodUid, handler: &str) -> Result<()> {
        let dir = self.sandbox_meta_dir(uid);
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create sandbox metadata dir", &e))?;
        std::fs::write(self.sandbox_handler_path(uid), handler)
            .map_err(|e| rt_err("write sandbox runtime handler", &e))
    }

    /// Reads persisted handler provenance for `uid`, returning `None` for
    /// legacy sandboxes created without a recorded handler marker.
    #[cfg(test)]
    fn read_sandbox_handler(&self, uid: &PodUid) -> Option<String> {
        std::fs::read_to_string(self.sandbox_handler_path(uid)).ok()
    }

    /// Relist metadata of `uid`'s sandbox from ONE metadata-dir path:
    /// `(handler provenance, sysctls pending)` exactly as the per-uid
    /// `read_sandbox_handler` then (only for a `ready` sandbox)
    /// `sandbox_sysctls_pending` report them, same syscalls in the same
    /// order (both now test-only).
    fn sandbox_relist_meta(&self, uid: &PodUid, ready: bool) -> (Option<String>, bool) {
        let mut path = self.sandbox_meta_dir(uid);
        path.push(SANDBOX_HANDLER_FILE);
        let handler = std::fs::read_to_string(&path).ok();
        let pending = ready && {
            path.set_file_name(SYSCTLS_PENDING_MARKER);
            sysctls_marker_pending(&path)
        };
        (handler, pending)
    }

    fn sandbox_host_network_path(&self, uid: &PodUid) -> PathBuf {
        self.sandbox_meta_dir(uid).join("host-network")
    }

    fn sandbox_pod_network_path(&self, uid: &PodUid) -> PathBuf {
        self.sandbox_meta_dir(uid).join("pod-network")
    }

    fn sandbox_netns_path(&self, uid: &PodUid) -> PathBuf {
        self.cfg
            .run_dir
            .join("sandboxes")
            .join(uid.as_str())
            .join("net")
    }

    /// Astra R1 BLOCKER #2: durably records that `uid`'s sandbox runs in the
    /// host network namespace, **before** the sandbox is requested (a crash
    /// in between never leaves a hostNetwork sandbox unrecorded). Lives with
    /// the handler provenance and is removed with it.
    fn write_sandbox_host_network(&self, uid: &PodUid) -> Result<()> {
        let dir = self.sandbox_meta_dir(uid);
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create sandbox metadata dir", &e))?;
        std::fs::write(self.sandbox_host_network_path(uid), b"1\n")
            .map_err(|e| rt_err("write sandbox host-network marker", &e))
    }

    /// Durably records that `uid`'s sandbox uses a pod network (`hostNetwork:
    /// false`), **before** the sandbox is requested. Separating explicit pod
    /// network markers from absent metadata guarantees that a missing marker
    /// (for example on a retry sweep after sandbox removal) is read as
    /// [`SandboxNetworkMode::Unknown`], never as `Pod`.
    fn write_sandbox_pod_network(&self, uid: &PodUid) -> Result<()> {
        match std::fs::symlink_metadata(self.sandbox_host_network_path(uid)) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(rt_err("read sandbox host-network marker", &e)),
        }
        let dir = self.sandbox_meta_dir(uid);
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create sandbox metadata dir", &e))?;
        std::fs::write(self.sandbox_pod_network_path(uid), b"1\n")
            .map_err(|e| rt_err("write sandbox pod-network marker", &e))
    }

    /// On-host network mode of `uid` (answers with the runtime down):
    /// 1. `host-network` marker present → [`SandboxNetworkMode::Host`].
    /// 2. `pod-network` marker present → [`SandboxNetworkMode::Pod`].
    /// 3. Legacy pod-network sandbox without a marker: pinned netns
    ///    `<run_dir>/sandboxes/<uid>/net` present (a `hostNetwork` sandbox
    ///    never pins a netns) → [`SandboxNetworkMode::Pod`].
    /// 4. Otherwise → [`SandboxNetworkMode::Unknown`] (fail-safe: a missing
    ///    marker is NEVER read as `Pod`).
    ///
    /// Any unreadable path (non-`NotFound`) is an error, never a guess.
    fn read_sandbox_network_mode(&self, uid: &PodUid) -> Result<SandboxNetworkMode> {
        match std::fs::symlink_metadata(self.sandbox_host_network_path(uid)) {
            Ok(_) => return Ok(SandboxNetworkMode::Host),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(rt_err("read sandbox host-network marker", &e)),
        }
        match std::fs::symlink_metadata(self.sandbox_pod_network_path(uid)) {
            Ok(_) => return Ok(SandboxNetworkMode::Pod),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(rt_err("read sandbox pod-network marker", &e)),
        }
        match std::fs::symlink_metadata(self.sandbox_netns_path(uid)) {
            Ok(_) => Ok(SandboxNetworkMode::Pod),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(SandboxNetworkMode::Unknown),
            Err(e) => Err(rt_err("read sandbox netns pin", &e)),
        }
    }

    fn sandbox_sysctls_pending_path(&self, uid: &PodUid) -> PathBuf {
        self.sandbox_meta_dir(uid).join(SYSCTLS_PENDING_MARKER)
    }

    /// Durably records (file and directory `fsync`ed) that `uid`'s sandbox
    /// still owes its pod sysctls, **before** the sandbox is requested: until
    /// [`Self::clear_sandbox_sysctls_pending`] runs after every sysctl was
    /// written, [`PodRuntime::list_sandboxes`] reports the sandbox NotReady,
    /// so neither this kubelet nor a restarted one ever adopts it (it is torn
    /// down and recreated instead) — including after a crash between the
    /// sandbox's creation and its sysctl writes. Removed with the handler
    /// provenance.
    fn write_sandbox_sysctls_pending(&self, uid: &PodUid) -> Result<()> {
        let dir = self.sandbox_meta_dir(uid);
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create sandbox metadata dir", &e))?;
        let path = self.sandbox_sysctls_pending_path(uid);
        std::fs::write(&path, b"1\n")
            .and_then(|()| std::fs::File::open(&path)?.sync_all())
            .and_then(|()| std::fs::File::open(&dir)?.sync_all())
            .map_err(|e| rt_err("write sandbox sysctls-pending marker", &e))
    }

    /// Clears the marker of [`Self::write_sandbox_sysctls_pending`] (durably)
    /// once every pod sysctl is written.
    fn clear_sandbox_sysctls_pending(&self, uid: &PodUid) -> Result<()> {
        match std::fs::remove_file(self.sandbox_sysctls_pending_path(uid)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(rt_err("clear sandbox sysctls-pending marker", &e)),
        }
        std::fs::File::open(self.sandbox_meta_dir(uid))
            .and_then(|d| d.sync_all())
            .map_err(|e| rt_err("sync sandbox metadata dir", &e))
    }

    /// Whether `uid`'s sandbox still owes its pod sysctls. An unreadable
    /// marker counts as pending (the sandbox is never adopted on a guess).
    #[cfg(test)]
    fn sandbox_sysctls_pending(&self, uid: &PodUid) -> bool {
        sysctls_marker_pending(&self.sandbox_sysctls_pending_path(uid))
    }

    /// Removes persisted handler metadata for `uid` (best-effort idempotent).
    fn remove_sandbox_handler(&self, uid: &PodUid) {
        drop(std::fs::remove_dir_all(self.sandbox_meta_dir(uid)));
    }

    /// Records the owning pod of a container's rootfs directory (written
    /// before anything is mounted, removed last on release).
    fn track_rootfs(&self, id: &ContainerId, pod: &PodUid) -> Result<()> {
        let idx = self.owner_index_dir(pod);
        std::fs::create_dir_all(&idx).map_err(|e| rt_err("create rootfs owner index", &e))?;
        std::fs::write(idx.join(id.as_str()), b"")
            .map_err(|e| rt_err("write rootfs owner index", &e))?;
        let dir = self.container_dir(id);
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create rootfs dir", &e))?;
        std::fs::write(dir.join(ROOTFS_POD_MARKER), pod.as_str())
            .map_err(|e| rt_err("write rootfs owner", &e))
    }

    /// Scans every on-disk container rootfs ([`RootfsScan`]).
    ///
    /// A missing containers root or a directory without a marker (still
    /// being created / already half-released) is skipped. An unreadable
    /// containers root (or entry) is a [`RootfsScan::listing_err`]; an
    /// **unreadable marker** is counted in [`RootfsScan::unreadable`] (its
    /// owner is unknown) and the scan continues past it, so every readable
    /// rootfs is still found and the leftover is never silently forgotten.
    fn rootfs_markers(&self) -> RootfsScan {
        let mut scan = RootfsScan::default();
        let rd = match std::fs::read_dir(self.containers_root()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return scan,
            Err(e) => {
                scan.listing_err = Some(rt_err("list container rootfs", &e));
                return scan;
            }
        };
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    scan.listing_err
                        .get_or_insert_with(|| rt_err("list container rootfs", &e));
                    continue;
                }
            };
            let marker = entry.path().join(ROOTFS_POD_MARKER);
            match std::fs::read_to_string(&marker) {
                Ok(owner) => {
                    if let Ok(name) = entry.file_name().into_string() {
                        scan.markers.push((name, owner.trim().to_owned()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => scan
                    .unreadable
                    .push(entry.file_name().to_string_lossy().into_owned()),
            }
        }
        scan
    }

    /// Container ids whose on-disk rootfs belongs to `pod` (whether or not
    /// the runtime still lists them), plus a listing error of the
    /// containers root. An unreadable marker has an unknown owner: it is
    /// **not** an error here (it would wedge every unrelated pod's
    /// `remove_sandbox`) — it stays in the orphan inventory
    /// ([`Self::rootfs_owner_uids`]) for the background sweep.
    fn pod_rootfs_dirs(&self, pod: &PodUid) -> (Vec<ContainerId>, Option<Error>) {
        let scan = self.rootfs_markers();
        let ids = scan
            .markers
            .into_iter()
            .filter(|(_, owner)| owner == pod.as_str())
            .filter_map(|(name, _)| ContainerId::new(&name))
            .collect();
        (ids, scan.listing_err)
    }

    /// Distinct owners (pod UIDs) of every on-disk container rootfs still
    /// carrying a readable [`ROOTFS_POD_MARKER`] — including rootfs whose
    /// runtime sandbox and volumes are already gone (crash between release
    /// steps) — plus the number of unreadable markers.
    ///
    /// # Errors
    /// Unreadable containers root: surfaced to the orphan sweep (which keeps
    /// retrying). Unreadable markers are counted, never an `Err`, so the
    /// readable orphans are still released.
    fn rootfs_owner_uids(&self) -> Result<LeakedRootfsInventory> {
        let scan = self.rootfs_markers();
        if let Some(e) = scan.listing_err {
            return Err(e);
        }
        let mut out: Vec<String> = scan
            .markers
            .into_iter()
            .map(|(_, owner)| owner)
            .filter(|owner| PodUid::new(owner).is_some())
            .collect();
        // An unreadable marker whose rootfs the owner index attributes is a
        // known owner (reported, so the sweep releases it); only a truly
        // unattributed one stays an unknown-owner leftover.
        let mut unreadable = 0usize;
        if !scan.unreadable.is_empty() {
            let owners = self.indexed_owners()?;
            for name in &scan.unreadable {
                match owners.get(name) {
                    Some(owner) => out.push(owner.clone()),
                    None => unreadable += 1,
                }
            }
        }
        out.sort();
        out.dedup();
        Ok(LeakedRootfsInventory {
            pod_uids: out,
            unreadable_markers: unreadable,
        })
    }

    /// `<state_dir>/rootfs-owners/<pod>` ([`ROOTFS_OWNER_INDEX`]).
    fn owner_index_dir(&self, pod: &PodUid) -> PathBuf {
        self.cfg
            .state_dir
            .join(ROOTFS_OWNER_INDEX)
            .join(pod.as_str())
    }

    /// Container ids the owner index attributes to `pod`.
    ///
    /// # Errors
    /// The pod's index directory exists but cannot be listed.
    fn indexed_rootfs(&self, pod: &PodUid) -> Result<Vec<ContainerId>> {
        let rd = match std::fs::read_dir(self.owner_index_dir(pod)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(rt_err("list rootfs owner index", &e)),
        };
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| rt_err("list rootfs owner index", &e))?;
            if let Some(id) = entry.file_name().to_str().and_then(ContainerId::new) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Every `container dir name -> owner pod` the owner index records.
    ///
    /// # Errors
    /// The index (or one pod's entry) cannot be listed.
    fn indexed_owners(&self) -> Result<HashMap<String, String>> {
        let root = self.cfg.state_dir.join(ROOTFS_OWNER_INDEX);
        let rd = match std::fs::read_dir(&root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(rt_err("list rootfs owner index", &e)),
        };
        let mut out = HashMap::new();
        for entry in rd {
            let entry = entry.map_err(|e| rt_err("list rootfs owner index", &e))?;
            let Some(pod) = entry.file_name().to_str().and_then(PodUid::new) else {
                continue;
            };
            for id in self.indexed_rootfs(&pod)? {
                out.insert(id.as_str().to_owned(), pod.as_str().to_owned());
            }
        }
        Ok(out)
    }

    /// Releases the rootfs of every `listed` container plus every on-disk
    /// rootfs tracked for `pod` (by readable marker **or** owner index); all
    /// are attempted, the first error wins.
    ///
    /// Fails closed — never reports a successful teardown — when removal of
    /// any of the pod's rootfs cannot be confirmed (directory still present)
    /// or when an unreadable owner marker exists that the owner index does
    /// not attribute to **another** pod (its owner may be `pod`). Another
    /// pod's indexed unreadable marker is not this pod's error.
    fn release_pod_rootfs(&self, pod: &PodUid, listed: &[ContainerId]) -> Result<()> {
        let mut ids: Vec<ContainerId> = listed.to_vec();
        let (found, mut first) = self.pod_rootfs_dirs(pod);
        let indexed = self.indexed_rootfs(pod).unwrap_or_else(|e| {
            first.get_or_insert(e);
            Vec::new()
        });
        for id in found.into_iter().chain(indexed) {
            if !ids.iter().any(|x| x.as_str() == id.as_str()) {
                ids.push(id);
            }
        }
        let idx = self.owner_index_dir(pod);
        for id in &ids {
            match self.release_rootfs(id) {
                Ok(()) => match std::fs::remove_file(idx.join(id.as_str())) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        first.get_or_insert(rt_err("remove rootfs owner index entry", &e));
                    }
                },
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
            // Confirm: the rootfs directory itself must be gone.
            match std::fs::symlink_metadata(self.container_dir(id)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    first.get_or_insert(err(
                        ErrorKind::Runtime,
                        "rootfs removal not confirmed",
                        id.as_str(),
                    ));
                }
                Err(e) => {
                    first.get_or_insert(rt_err("confirm rootfs removal", &e));
                }
            }
        }
        // Unknown-owner leftovers: rescan; an unreadable marker not
        // attributed to another pod by the owner index may be this pod's.
        let scan = self.rootfs_markers();
        if let Some(e) = scan.listing_err {
            first.get_or_insert(e);
        }
        if !scan.unreadable.is_empty() {
            match self.indexed_owners() {
                Ok(owners) => {
                    let unknown = scan
                        .unreadable
                        .iter()
                        .filter(|n| owners.get(*n).is_none_or(|o| o == pod.as_str()))
                        .count();
                    if unknown > 0 {
                        first.get_or_insert(err(
                            ErrorKind::Runtime,
                            "cannot confirm rootfs teardown",
                            &format!(
                                "{unknown} container rootfs with an unreadable owner marker may belong to pod {}",
                                pod.as_str()
                            ),
                        ));
                    }
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        if first.is_none() {
            // Best effort: an empty index dir is just clutter.
            let _empty = std::fs::remove_dir(&idx).is_err();
        }
        // B2 (upgrade compatibility): detach any pre-upgrade legacy host-side
        // staging mounts (`<volume_root>/<pod>/rustkube-rt-staging/<cid>/<n>`)
        // whose rootfs marker may already be gone, and remove the emptied
        // staging dir so pod-dir deletion never fails with `EBUSY`.
        if let Some(vroot) = self.cfg.volume_root.as_deref() {
            if let Err(e) = cleanup_legacy_staging_mounts(vroot, pod, None) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// The `hostUsers: false` half of both sandbox-dependent mount policies,
    /// from **one** lookup of `pod`'s sandbox in rustkube-rt (its own record,
    /// never the request), made only when either policy needs it:
    /// * with any propagating mount, every mount is re-authorized with the
    ///   real user-namespace state ([`check_mount_propagation`]);
    /// * a `privileged` container with a `hostPath` mount needs it for
    ///   [`mount_host_devices`] / [`grant_host_devices`].
    ///
    /// Returns the sandbox's user-namespace state (`false` when neither
    /// policy applies: then no mount can be granted devices anyway). A
    /// missing or unreadable sandbox fails closed.
    fn check_sandbox_mount_policy(
        &self,
        pod: &PodUid,
        privileged: bool,
        mounts: &[Mount],
    ) -> Result<bool> {
        let propagating = mounts
            .iter()
            .any(|m| m.propagation != rk_mount::MountPropagation::None);
        let devices = privileged && mounts.iter().any(|m| m.is_host_path);
        if !propagating && !devices {
            return Ok(false);
        }
        let (what, purpose) = if propagating {
            ("mountPropagation", "a propagating mount")
        } else {
            ("hostPath devices", "device access")
        };
        let user_namespaced = self.sandbox_user_namespaced(pod, what, purpose)?;
        if propagating {
            mounts
                .iter()
                .try_for_each(|m| check_mount_propagation(m, privileged, user_namespaced))?;
        }
        Ok(user_namespaced)
    }

    /// F-298(a): marks [`MountSpec::devices`] on a non-privileged
    /// container's device `hostPath` binds ([`device_source_mounts`]), unless
    /// its sandbox has a user namespace (asked only when such a bind exists;
    /// a missing sandbox fails closed).
    fn grant_device_sources(
        &self,
        pod: &PodUid,
        specs: &mut [MountSpec],
        mounts: &[Mount],
        fds: &[OwnedFd],
    ) -> Result<()> {
        let idx = device_source_mounts(specs, mounts, fds, host_dev_fs())?;
        if idx.is_empty()
            || self.sandbox_user_namespaced(pod, "hostPath devices", "device access")?
        {
            return Ok(());
        }
        for i in idx {
            if let Some(s) = specs.get_mut(i) {
                s.devices = true;
            }
        }
        Ok(())
    }

    /// F340-R3-10: `pod`'s own sandbox from a lookup scoped to it
    /// ([`Client::sandbox_status`]): a sandbox of another pod whose
    /// state could not be established never fails it; `pod`'s own such
    /// sandbox is an error (retried), never used. `None`: no sandbox.
    fn own_sandbox(&self, pod: &PodUid, what: &str) -> Result<Option<SandboxStatus>> {
        let Some(s) = self
            .call(REQUEST_TIMEOUT, |c| c.sandbox_status(pod))
            .map_err(|e| rt_err(what, &e))?
        else {
            return Ok(None);
        };
        if s.state == SandboxState::Unknown {
            return Err(err(
                ErrorKind::Runtime,
                what,
                &format!(
                    "pod {}: the sandbox state could not be verified; retry",
                    pod.as_str()
                ),
            ));
        }
        Ok(Some(s))
    }

    /// `true` when `pod`'s sandbox has a user namespace (`hostUsers:
    /// false`), from rustkube-rt's own sandbox record (never the request),
    /// looked up for `pod` alone ([`Self::own_sandbox`]). A missing,
    /// unreadable or unverifiable sandbox fails closed (`what` / `purpose`
    /// name the decision in the error).
    fn sandbox_user_namespaced(&self, pod: &PodUid, what: &str, purpose: &str) -> Result<bool> {
        let Some(sb) = self.own_sandbox(pod, what)? else {
            return Err(err(
                ErrorKind::Config,
                what,
                &format!(
                    "pod {} has no sandbox to authorize {purpose} against",
                    pod.as_str()
                ),
            ));
        };
        Ok(sb.spec.user_ns.is_some())
    }

    /// Returns `<run_dir>/sandboxes/<pod>/user` when the pod's sandbox has a
    /// pinned user namespace (`hostUsers: false`).
    fn sandbox_userns_pin(&self, pod: Option<&PodUid>) -> Option<PathBuf> {
        let pod = pod?;
        let pin = self
            .cfg
            .run_dir
            .join("sandboxes")
            .join(pod.as_str())
            .join(rustkube_rt::userns::USERNS_PIN_NAME);
        pin.exists().then_some(pin)
    }

    /// Mounts (idempotently) the container rootfs via ComposeFS/EROFS or
    /// standard overlayfs according to [`Self::rootfs_backend`].
    fn prepare_rootfs(
        &self,
        id: &ContainerId,
        pod: Option<&PodUid>,
        layers: &[PathBuf],
    ) -> Result<String> {
        require_layers(layers)?;
        if let Some(pod) = pod {
            self.track_rootfs(id, pod)?;
        }
        let dir = self.container_dir(id);
        let merged = dir.join("merged");
        std::fs::create_dir_all(&merged).map_err(|e| rt_err("create rootfs dir", &e))?;
        let userns_pin = self.sandbox_userns_pin(pod);
        if is_mount_point(&merged) {
            // P0-2: a reused overlay (e.g. mounted by an older kubelet with
            // empty flags) is tightened in place before every create.
            ensure_rootfs_nodev(&merged)?;
        } else {
            let mut use_overlay = self.rootfs_backend == RootfsBackend::Overlay;
            if !use_overlay {
                match composefs::mount_rootfs(
                    &self.cfg.state_dir,
                    &dir,
                    layers,
                    userns_pin.as_deref(),
                ) {
                    Ok(composefs::ComposeFsOutcome::Mounted { .. }) => {
                        if let Err(e) = ensure_rootfs_nodev(&merged) {
                            self.release_rootfs(id).ok();
                            return Err(e);
                        }
                    }
                    Ok(composefs::ComposeFsOutcome::Unavailable(reason)) => {
                        if self.rootfs_backend == RootfsBackend::ComposeFs {
                            return Err(err(
                                ErrorKind::Unsupported,
                                "mount composefs rootfs",
                                &reason,
                            ));
                        }
                        use_overlay = true;
                    }
                    Err(e) => {
                        return Err(rt_err("mount composefs rootfs", &e));
                    }
                }
            }
            if use_overlay {
                composefs::mount_overlay_rootfs(
                    &dir,
                    layers,
                    userns_pin.as_deref(),
                    ROOTFS_OVERLAY_FLAGS,
                )
                .map_err(|e| err(ErrorKind::Runtime, "mount overlay rootfs", &e.to_string()))?;
                if let Err(e) = ensure_rootfs_nodev(&merged) {
                    self.release_rootfs(id).ok();
                    return Err(e);
                }
            }
        }
        merged.into_os_string().into_string().map_err(|p| {
            err(
                ErrorKind::Invalid,
                "rootfs path is not UTF-8",
                &p.to_string_lossy(),
            )
        })
    }

    /// Unmounts and deletes a container's rootfs directories (idempotent):
    /// first detaches any legacy pre-upgrade staging mounts recorded for this
    /// container (reading `pod-uid` before removal), then unmounts `merged`
    /// before any ComposeFS `erofs` mount, and removes subdirectories and the
    /// `pod-uid` marker last so a partially failed release is still discovered
    /// by [`Self::pod_rootfs_dirs`] and retried.
    fn release_rootfs(&self, id: &ContainerId) -> Result<()> {
        self.cleanup_legacy_container_staging(id)?;
        let dir = self.container_dir(id);
        composefs::release_rootfs_with(&dir, &mut composefs::RealMountTable)
            .map_err(|e| rt_err("release rootfs", &e))?;
        composefs::gc_unused_artifacts(&self.cfg.state_dir).ok();
        Ok(())
    }

    /// Runs [`cleanup_legacy_staging_mounts`] for container `id`, reading its
    /// owning pod from [`ROOTFS_POD_MARKER`] before [`Self::release_rootfs`]
    /// deletes the directory. No marker or no `--volume-root`: nothing to clean.
    fn cleanup_legacy_container_staging(&self, id: &ContainerId) -> Result<()> {
        let Some(vroot) = self.cfg.volume_root.as_deref() else {
            return Ok(());
        };
        let marker = match std::fs::read_to_string(self.container_dir(id).join(ROOTFS_POD_MARKER)) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(rt_err("read rootfs owner", &e)),
        };
        let Ok(pod) = pod_uid(marker.trim()) else {
            return Ok(());
        };
        cleanup_legacy_staging_mounts(vroot, &pod, Some(id))
    }

    /// Pure filesystem scan of `self.cfg.volume_root`: detaches every pod's
    /// `rustkube-rt-staging` tree without contacting the runtime socket.
    fn unstage_all_host_stagings(&self) -> Result<()> {
        let Some(vroot) = self.cfg.volume_root.as_deref() else {
            return Ok(());
        };
        let rd = match std::fs::read_dir(vroot) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(rt_err("list volume root for staging cleanup", &e)),
        };
        let mut first_err: Option<Error> = None;
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    first_err.get_or_insert_with(|| rt_err("read volume root entry", &e));
                    continue;
                }
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Ok(uid) = pod_uid(&name) else {
                continue;
            };
            if let Err(e) = drain_legacy_staging_mounts(vroot, &uid) {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn create_container(
        &self,
        mut spec: ContainerSpec,
        mounts: &[Mount],
        devices: &[DeviceMapping],
        layers: &[PathBuf],
    ) -> Result<()> {
        let Some(id) = spec.id else {
            return Err(err(ErrorKind::Invalid, "create container", "missing id"));
        };
        let pod = spec.pod_uid.clone();
        let privileged = spec.privileged;
        // Device nodes ([`mount_host_devices`]) for a `hostPath` of a
        // privileged container outside a user namespace, and (F-298(a),
        // [`device_source_mounts`]) for a device `hostPath` of a
        // non-privileged one: the sandbox is asked only when a propagating
        // mount or such a candidate exists (fail closed).
        let user_namespaced = match &pod {
            Some(pod) => self.check_sandbox_mount_policy(pod, privileged, mounts)?,
            None => false,
        };
        let (mut mount_specs, mount_fds) = prepare_mounts_confined(
            self.cfg.volume_root.as_deref(),
            self.cfg.csi_publish_root.as_deref(),
            mounts,
        )?;
        if let Some(pod) = &pod {
            grant_host_devices(&mut mount_specs, mounts, privileged, user_namespaced)?;
            if !privileged {
                self.grant_device_sources(pod, &mut mount_specs, mounts, &mount_fds)?;
            }
        }
        spec.mounts = mount_specs;
        // F-300: one node fd per device, after the mount source fds.
        let device_fds = open_device_nodes(devices)?;
        spec.rootfs = self.prepare_rootfs(&id, pod.as_ref(), layers)?;
        home_env::apply_default_home(&mut spec);
        let borrowed: Vec<BorrowedFd<'_>> = mount_fds
            .iter()
            .chain(&device_fds)
            .map(AsFd::as_fd)
            .collect();
        let r = self.call(REQUEST_TIMEOUT, |c| {
            c.create_container_with_fds(spec, &borrowed)
        });
        drop(mount_fds);
        drop(device_fds);
        match tolerate(r, io::ErrorKind::AlreadyExists) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.release_rootfs(&id).ok();
                Err(rt_err("create container", &e))
            }
        }
    }

    fn remove_container(&self, id: ContainerId) -> Result<()> {
        let r = self.call(REQUEST_TIMEOUT, |c| c.remove_container(id));
        tolerate(r, io::ErrorKind::NotFound).map_err(|e| rt_err("remove container", &e))?;
        // Resolve the owner BEFORE releasing (the marker goes with the dir).
        // An unlistable owner index is an error, never a silent success: the
        // entry could still be on disk, so kubelet cleanup must retry.
        let owner = self.rootfs_owner(&id)?;
        self.release_rootfs(&id)?;
        self.untrack_rootfs(&id, owner.as_ref())
    }

    /// Owning pod of a container's rootfs: its readable
    /// [`ROOTFS_POD_MARKER`], else the [`ROOTFS_OWNER_INDEX`] entry (the
    /// marker is gone once an earlier release removed the directory).
    ///
    /// # Errors
    /// The marker is unreadable or gone and the owner index cannot be listed.
    fn rootfs_owner(&self, id: &ContainerId) -> Result<Option<PodUid>> {
        let marker = self.container_dir(id).join(ROOTFS_POD_MARKER);
        if let Some(pod) = std::fs::read_to_string(marker)
            .ok()
            .and_then(|s| PodUid::new(s.trim()))
        {
            return Ok(Some(pod));
        }
        let owners = self.indexed_owners()?;
        Ok(owners
            .get(id.as_str())
            .and_then(|p| PodUid::new(p.as_str())))
    }

    /// Unlinks a released container's [`ROOTFS_OWNER_INDEX`] entry so a
    /// crash-looping pod does not accumulate one index inode per attempt
    /// until sandbox teardown. Only once the rootfs directory is confirmed
    /// gone (the index is the fail-closed attribution of a surviving
    /// rootfs); an already-missing entry is fine (idempotent).
    ///
    /// # Errors
    /// The index entry exists but cannot be removed.
    fn untrack_rootfs(&self, id: &ContainerId, owner: Option<&PodUid>) -> Result<()> {
        let Some(pod) = owner else {
            return Ok(());
        };
        let gone = matches!(
            std::fs::symlink_metadata(self.container_dir(id)),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        );
        if !gone {
            // Rootfs still present (or unknowable): keep its attribution.
            return Ok(());
        }
        let r = std::fs::remove_file(self.owner_index_dir(pod).join(id.as_str()));
        tolerate(r, io::ErrorKind::NotFound)
            .map_err(|e| rt_err("remove rootfs owner index entry", &e))
    }

    fn remove_sandbox(&self, uid: &PodUid) -> Result<()> {
        let pod = uid.clone();
        let ids: Vec<ContainerId> = self
            .call(REQUEST_TIMEOUT, |c| c.list_containers(Some(pod)))
            .map_err(|e| rt_err("list containers", &e))?
            .into_iter()
            .map(|s| s.id)
            .collect();
        let r = self.call(REQUEST_TIMEOUT, |c| c.remove_sandbox(uid));
        tolerate(r, io::ErrorKind::NotFound).map_err(|e| rt_err("remove sandbox", &e))?;
        // Listed containers *and* every rootfs still tracked on disk for the
        // pod: a release that failed on an earlier attempt (when the runtime
        // record was already gone) is retried until it succeeds.
        self.release_pod_rootfs(uid, &ids)?;
        // Last: a retried teardown still finds the host-network marker
        // (Astra R1 BLOCKER #2: never a CNI `DEL` on the retry).
        self.remove_sandbox_handler(uid);
        Ok(())
    }

    /// Releases (unmounts + deletes) the writable overlay rootfs — upper
    /// layer, work dir and merged mount — of every **exited** container of
    /// `pod` while the runtime keeps the stopped sandbox, the exited
    /// container records and their log files (`kubectl logs`, including
    /// `previous=true`, and `PodStatus` stay served until pod deletion).
    /// Idempotent; [`Self::remove_sandbox`] later releases whatever is left.
    fn release_exited_rootfs(&self, pod: &PodUid) -> Result<()> {
        let listed = pod.clone();
        let statuses = self
            .call(REQUEST_TIMEOUT, |c| c.list_containers(Some(listed)))
            .map_err(|e| rt_err("list containers", &e))?;
        self.release_exited_rootfs_of(pod, &statuses)
    }

    /// [`Self::release_exited_rootfs`] over an already-taken listing: only
    /// containers of `pod` the runtime reports [`ContainerState::Exited`] are
    /// released (a created or running container keeps its rootfs); every
    /// release is attempted, the first error wins.
    fn release_exited_rootfs_of(&self, pod: &PodUid, statuses: &[ContainerStatus]) -> Result<()> {
        let mut first = None;
        for s in statuses
            .iter()
            .filter(|s| s.pod_uid.as_str() == pod.as_str() && s.state == ContainerState::Exited)
        {
            if let Err(e) = self.release_rootfs(&s.id) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Pod UIDs with a sandbox directory (pinned namespaces) under
    /// `<run_dir>/sandboxes`, read WITHOUT the runtime.
    fn offline_sandbox_uids(&self) -> Result<Vec<String>> {
        let dir = self.cfg.run_dir.join("sandboxes");
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(rt_err("list sandbox dirs", &e)),
        };
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| rt_err("list sandbox dirs", &e))?;
            if let Ok(name) = entry.file_name().into_string() {
                if PodUid::new(&name).is_some() {
                    out.push(name);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// `<pod_cgroup_parent>/pod-<uid>`, if the parent is configured.
    fn offline_pod_cgroup(&self, uid: &PodUid) -> Result<PathBuf> {
        let Some(parent) = &self.cfg.pod_cgroup_parent else {
            return Err(err(
                ErrorKind::Unsupported,
                "offline pod kill",
                "the runtime's cgroup parent is unknown",
            ));
        };
        rustkube_rt::ids::pod_cgroup(parent, uid)
            .map_err(|e| err(ErrorKind::Invalid, "pod cgroup", e))
    }

    /// `cgroup.kill` of the pod cgroup, then waits (bounded by
    /// [`OFFLINE_KILL_WAIT`]) for `cgroup.events: populated 0`.
    fn kill_pod_offline(&self, uid: &PodUid) -> Result<()> {
        if let Some(root) = &self.cfg.pod_cgroup_root {
            return self.kill_pod_offline_pinned(root, uid);
        }
        let cg = self.offline_pod_cgroup(uid)?;
        match std::fs::symlink_metadata(&cg) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(rt_err("stat pod cgroup", &e)),
            Ok(m) if !m.is_dir() => {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!("{} is not a directory", cg.display()),
                ));
            }
            Ok(_) => {}
        }
        if cg.join("cgroup.kill").exists() {
            match rustkube_rt::cgroup::kill_all(&cg) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err("cgroup.kill pod cgroup", &e)),
            }
        }
        let deadline = Instant::now() + OFFLINE_KILL_WAIT;
        loop {
            match rustkube_rt::cgroup::read_cgroup_events(&cg) {
                Ok(ev) if !ev.populated => return Ok(()),
                Ok(_) => {}
                // Gone, or not a cgroupfs directory (no interface files).
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err("read pod cgroup.events", &e)),
            }
            if Instant::now() >= deadline {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!(
                        "{} still populated after {}ms",
                        cg.display(),
                        OFFLINE_KILL_WAIT.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// [`Self::kill_pod_offline`] through the pinned cgroup root:
    /// `pod-<uid>` is opened with `openat(root_fd, O_DIRECTORY | O_NOFOLLOW |
    /// O_CLOEXEC)`, its `cgroup.kill` with `openat(pod_fd, O_WRONLY |
    /// O_NOFOLLOW | O_CLOEXEC)` and `cgroup.events` relative to the same
    /// `pod_fd` — no pathname is ever resolved.
    fn kill_pod_offline_pinned(&self, root: &PinnedDir, uid: &PodUid) -> Result<()> {
        use rustix::fs::{Mode, OFlags};
        let name = pod_cgroup_name(uid)?;
        let shown = self.cfg.pod_cgroup_parent.as_ref().map_or_else(
            || format!("<pinned cgroup root>/{name}"),
            |p| p.join(&name).display().to_string(),
        );
        let pod = match open_dir_at(root.fd(), &name) {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(()),
            Err(e) => return Err(rt_err(&format!("open pod cgroup {shown}"), &e)),
        };
        match rustix::fs::openat(
            &pod,
            "cgroup.kill",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(kill) => match std::fs::File::from(kill).write_all(b"1") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err(&format!("cgroup.kill {shown}"), &e)),
            },
            // Not a cgroupfs directory (or already removed).
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => {
                return Err(rt_err(&format!("open {shown}/cgroup.kill"), &e.into()));
            }
        }
        let deadline = Instant::now() + OFFLINE_KILL_WAIT;
        loop {
            let events = match rustix::fs::openat(
                &pod,
                "cgroup.events",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(f) => f,
                // Gone, or not a cgroupfs directory (no interface files).
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                Err(e) => {
                    return Err(rt_err(&format!("open {shown}/cgroup.events"), &e.into()));
                }
            };
            let mut raw = String::new();
            match std::fs::File::from(events)
                .take(4096)
                .read_to_string(&mut raw)
            {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err(&format!("read {shown}/cgroup.events"), &e)),
            }
            match rustkube_rt::cgroup::parse_cgroup_events(&raw) {
                Some(ev) if !ev.populated => return Ok(()),
                Some(_) => {}
                None => {
                    return Err(err(
                        ErrorKind::Runtime,
                        "offline pod kill",
                        &format!("{shown}/cgroup.events is malformed"),
                    ));
                }
            }
            if Instant::now() >= deadline {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!(
                        "{shown} still populated after {}ms",
                        OFFLINE_KILL_WAIT.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Unpins the sandbox namespaces, releases every rootfs of the pod and
    /// removes its (killed, empty) pod cgroup — all without the runtime.
    /// Every step is attempted; the first error wins.
    fn release_pod_offline(&self, uid: &PodUid) -> Result<()> {
        let mut first: Option<Error> = None;
        match rustkube_rt::ids::sandbox_dir(&self.cfg.run_dir, uid) {
            Ok(dir) => {
                rustkube_rt::launch::unpin_sandbox(&dir);
                match std::fs::remove_dir(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        first.get_or_insert(rt_err("remove sandbox dir (netns pin)", &e));
                    }
                }
            }
            Err(e) => {
                first.get_or_insert(err(ErrorKind::Invalid, "sandbox dir", e));
            }
        }
        if let Err(e) = self.release_pod_rootfs(uid, &[]) {
            first.get_or_insert(e);
        }
        if let Some(root) = &self.cfg.pod_cgroup_root {
            // Relative to the PINNED root fd only: never the pathname.
            match pod_cgroup_name(uid) {
                Ok(name) => {
                    if let Err(e) = release_pod_cgroup_at(root.fd(), &name, &mut |_| {}) {
                        first.get_or_insert(rt_err("remove pod cgroup", &e));
                    }
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        } else if self.cfg.pod_cgroup_parent.is_some() {
            match self.offline_pod_cgroup(uid) {
                Ok(cg) => {
                    if let Err(e) = remove_cgroup_tree(&cg) {
                        first.get_or_insert(rt_err("remove pod cgroup", &e));
                    }
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        if let Some(e) = first {
            return Err(e);
        }
        // Last, and only once everything else is released: a retried offline
        // teardown still finds the host-network marker (Astra R1 BLOCKER #2:
        // never a CNI `DEL` on the retry).
        self.remove_sandbox_handler(uid);
        Ok(())
    }

    fn exec(&self, id: ContainerId, cmd: Vec<String>, timeout: Duration) -> Result<ExecResult> {
        let mut session = self
            .call(LAUNCH_REQUEST_TIMEOUT, |c| c.exec(id, cmd, false))
            .map_err(|e| rt_err("exec", &e))?;
        let mut stdio = std::mem::take(&mut session.stdio).into_iter();
        drop(stdio.next()); // stdin: EOF for the exec'd process
        let pipes = [stdio.next(), stdio.next()];
        let collected = collect_exec(&session.pidfd, pipes, timeout);
        let code = if collected.exited {
            session.wait(Duration::ZERO)
        } else {
            None
        };
        if code.is_none() {
            rustix::process::pidfd_send_signal(&session.pidfd, rustix::process::Signal::KILL).ok();
        }
        let [mut out, errs] = collected.streams;
        out.extend_from_slice(&errs);
        out.truncate(usize::try_from(EXEC_OUTPUT_CAP).unwrap_or(usize::MAX));
        Ok(ExecResult {
            exit_code: code.unwrap_or(-1),
            output: out,
            timed_out: code.is_none(),
        })
    }

    /// Follows the event stream on one connection until it breaks.
    /// `Ok(())` = shut down (stop flag or receiver dropped).
    fn follow(
        &self,
        tx: &mpsc::Sender<RuntimeEvent>,
        owners: &mut HashMap<ContainerId, PodUid>,
        reconnect: bool,
    ) -> io::Result<()> {
        let mut c = connect(&self.cfg.socket)?;
        if let Ok(v) = c.version() {
            self.record_version_capabilities(&v);
        }
        let (_, containers, head) = c.snapshot()?;
        owners.clear();
        owners.extend(containers.into_iter().map(|s| (s.id, s.pod_uid)));
        c.subscribe(head)?;
        c.set_timeout(Some(EVENT_POLL))?;
        if reconnect && tx.blocking_send(resync_all()).is_err() {
            return Ok(());
        }
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let ev = c.next_event()?;
            if c.resync.take().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "event window lost",
                ));
            }
            let Some(ev) = ev else { c.release_idle_buffers(); continue; };
            if let Some(out) = map_event(&ev.kind, owners) {
                if tx.blocking_send(out).is_err() {
                    return Ok(());
                }
            }
        }
    }

    fn event_loop(&self, tx: &mpsc::Sender<RuntimeEvent>) {
        let mut owners = HashMap::new();
        let mut reconnect = false;
        while !self.stop.load(Ordering::Acquire) && !tx.is_closed() {
            if self.follow(tx, &mut owners, reconnect).is_ok() {
                return;
            }
            // Anything after the first connection attempt may have missed events.
            reconnect = true;
            std::thread::sleep(RECONNECT_DELAY);
        }
    }
}

impl Inner {
    fn record_version_capabilities(&self, v: &rustkube_rt::client::VersionInfo) {
        self.resource_update
            .store(v.resource_update, Ordering::Release);
        self.capabilities_probed.store(true, Ordering::Release);
    }

    fn probe_capabilities_now(&self) -> bool {
        if let Ok(mut c) = Client::connect_timeout(&self.cfg.socket, Duration::from_secs(2)) {
            if let Ok(v) = c.version() {
                self.record_version_capabilities(&v);
            }
        }
        self.resource_update.load(Ordering::Acquire)
    }
}

impl RtPodRuntime {
    /// Creates the adapter (connections are opened lazily), reading
    /// [`composefs::ROOTFS_BACKEND_ENV`] for the container rootfs backend.
    #[must_use]
    pub fn new(cfg: RtRuntimeConfig) -> Self {
        Self::new_with_rootfs_backend(cfg, RootfsBackend::from_env())
    }

    /// Creates the adapter with an explicit [`RootfsBackend`] policy.
    #[must_use]
    pub fn new_with_rootfs_backend(cfg: RtRuntimeConfig, rootfs_backend: RootfsBackend) -> Self {
        let initial = cfg.resource_update;
        Self {
            inner: Arc::new(Inner {
                cfg,
                rootfs_backend,
                pool: Mutex::new(Vec::new()),
                async_pool: Mutex::new(Vec::new()),
                stops: stops::Stops::default(),
                stop: AtomicBool::new(false),
                events_taken: AtomicBool::new(false),
                resource_update: AtomicBool::new(initial),
                capabilities_probed: AtomicBool::new(initial),
                apparmor_support: Mutex::new(None),
                device_support: Mutex::new(None),
            }),
        }
    }

    /// Probes the runtime's `Version` endpoint once to negotiate in-place
    /// resource-update capability (non-fatal if the runtime is not up yet;
    /// the event loop and client calls also negotiate once connected).
    pub fn probe_capabilities(&self) -> bool {
        self.inner.probe_capabilities_now()
    }

    /// Active rootfs backend selection policy.
    #[must_use]
    pub fn rootfs_backend(&self) -> RootfsBackend {
        self.inner.rootfs_backend
    }

    /// Prepares a container rootfs on disk using the adapter's configured
    /// [`RootfsBackend`] (for real-host integration tests).
    ///
    /// # Errors
    /// Returns an error if `layers` is empty, `id` is invalid, or mounting
    /// fails.
    pub fn prepare_container_rootfs(
        &self,
        id: &str,
        pod_uid_str: Option<&str>,
        layers: &[PathBuf],
    ) -> Result<String> {
        let id = cid(id)?;
        let pod = pod_uid_str.map(pod_uid).transpose()?;
        self.inner.prepare_rootfs(&id, pod.as_ref(), layers)
    }

    /// Releases a container rootfs prepared by [`Self::prepare_container_rootfs`]
    /// (idempotent; for real-host integration tests).
    ///
    /// # Errors
    /// Returns an error if `id` is invalid or unmounting/removing fails.
    pub fn release_container_rootfs(&self, id: &str) -> Result<()> {
        let id = cid(id)?;
        self.inner.release_rootfs(&id)
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &RtRuntimeConfig {
        &self.inner.cfg
    }

    /// Starts `argv` inside running container `id` for an interactive
    /// streaming session (kubelet `/exec`): unlike
    /// [`PodRuntime::exec_sync`] nothing is collected, the caller owns the
    /// process' stdio ([`StreamingExec::stdio`]) and waits for its exit.
    ///
    /// # Errors
    /// An invalid id, or the runtime refusing the exec (container not
    /// running, unreachable runtime).
    pub async fn exec_streaming(
        &self,
        id: &str,
        argv: Vec<String>,
        tty: bool,
    ) -> Result<StreamingExec> {
        self.exec_streaming_sized(id, argv, tty, None).await
    }

    /// [`Self::exec_streaming`] whose pty (`tty` only) starts at `tty_size`
    /// `(rows, cols)` — the client's first terminal size, set by rt on the
    /// master BEFORE the process is forked, so it never runs on a `0x0`
    /// terminal (upstream applies the first resize before the exec'd process
    /// starts).
    ///
    /// # Errors
    /// As [`Self::exec_streaming`].
    pub async fn exec_streaming_sized(
        &self,
        id: &str,
        argv: Vec<String>,
        tty: bool,
        tty_size: Option<(u16, u16)>,
    ) -> Result<StreamingExec> {
        let id = cid(id)?;
        self.blocking(move |i| {
            let mut session = i
                .call(LAUNCH_REQUEST_TIMEOUT, |c| {
                    c.exec_sized(id, argv, tty, tty_size)
                })
                .map_err(|e| rt_err("exec", &e))?;
            let stdio = core::mem::take(&mut session.stdio);
            Ok(StreamingExec { stdio, session })
        })
        .await
    }

    /// Attaches to running container `id`'s output (kubelet `/attach`): pipe
    /// read ends carrying its raw stdout and stderr bytes, each on its own
    /// pipe, from now on.
    ///
    /// # Errors
    /// An invalid id, or the runtime refusing the attach.
    pub async fn attach_output(&self, id: &str) -> Result<AttachStreams> {
        self.attach_streams(id, false).await
    }

    /// Attaches to running container `id` (kubelet `/attach`), optionally
    /// requesting the container's stdin pipe write end (`stdin: true`).
    ///
    /// # Errors
    /// An invalid id, or the runtime refusing the attach.
    pub async fn attach_streams(&self, id: &str, stdin: bool) -> Result<AttachStreams> {
        let id = cid(id)?;
        self.blocking(move |i| {
            i.call(REQUEST_TIMEOUT, |c| c.attach_streams(id, stdin))
                .map_err(|e| rt_err("attach", &e))
        })
        .await
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Inner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || f(&inner))
            .await
            .unwrap_or_else(|e| Err(err(ErrorKind::Runtime, "rustkube-rt call", &e.to_string())))
    }

    /// [`Self::blocking`] for a destructive call: `hold` is moved INTO the
    /// blocking job and dropped only after `f` returned, so dropping this
    /// future while the job is queued or running never releases it early
    /// ([`TeardownHold`]).
    async fn blocking_held<T: Send + 'static>(
        &self,
        hold: TeardownHold,
        f: impl FnOnce(&Inner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.blocking(move |i| {
            let r = f(i);
            drop(hold);
            r
        })
        .await
    }
}

impl Drop for RtPodRuntime {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
    }
}

impl PodRuntime for RtPodRuntime {
    async fn create_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        // Reject EVERY non-empty runtime handler unconditionally (even if
        // listed in `supported_runtime_handlers`) until per-handler runtime
        // dispatch is actually implemented in `rustkube-rt`.
        let spec = sandbox_spec(cfg)?;
        let handler = cfg.runtime_handler.clone();
        let sysctls = sysctl::plan(&cfg.sysctls, cfg.host_network, cfg.host_ipc)?;
        let user_namespace = spec.user_ns.is_some();
        let modes = namespace_modes(&spec);
        self.blocking(move |i| {
            let uid = spec.pod_uid.clone();
            if spec.host_network {
                i.write_sandbox_host_network(&uid)?;
            } else {
                i.write_sandbox_pod_network(&uid)?;
            }
            if !sysctls.is_empty() {
                i.write_sandbox_sysctls_pending(&uid)?;
            }
            match i.call(REQUEST_TIMEOUT, |c| c.create_sandbox(spec)) {
                Ok(()) => i.write_sandbox_handler(&uid, &handler)?,
                // Do NOT overwrite provenance for an already-existing sandbox
                // (e.g. a legacy sandbox created without handler metadata).
                // Astra R2 P1-1: but never reuse one whose recorded
                // namespace modes differ from this request.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let list = i.own_sandbox(&uid, "create sandbox")?;
                    // Astra R3 P2-3: a conflicting sandbox that vanished
                    // before it could be verified is never assumed to be
                    // ours: retryable error, never `Ok(())`. F340-R3-10:
                    // looked up for this pod alone (another pod's unknown
                    // sandbox never blocks it; its own is retried).
                    let Some(found) = list else {
                        return Err(err(
                            ErrorKind::Runtime,
                            "create sandbox",
                            "the runtime reported an existing sandbox that is gone before \
                             its namespace modes could be verified; retry",
                        ));
                    };
                    let have = namespace_modes(&found.spec);
                    if have != modes {
                        return Err(err(
                            ErrorKind::Runtime,
                            "create sandbox",
                            &format!(
                                "existing sandbox namespace modes \
                                 (hostNetwork, hostPID, hostIPC, shareProcessNamespace) \
                                 {have:?} differ from the request {modes:?}"
                            ),
                        ));
                    }
                }
                Err(e) => return Err(rt_err("create sandbox", &e)),
            }
            if sysctls.is_empty() {
                return Ok(());
            }
            // Pod sysctls, inside the sandbox's own pinned namespaces, before
            // any container can start (re-applied — idempotently — when a
            // retry finds the sandbox already there). On failure the marker
            // stays: the sandbox is listed NotReady, so the kubelet's
            // post-create observation tears it down (ordered
            // `StopPodSandbox`) instead of adopting it, now or after a
            // restart.
            sysctl::apply(&i.cfg.run_dir, uid.as_str(), user_namespace, sysctls)?;
            i.clear_sandbox_sysctls_pending(&uid)
        })
        .await
    }

    /// Pre-adoption isolation check: rejects unsupported runtime handlers,
    /// `hostNetwork` + `hostUsers: false` (KEP-127), invalid pod UIDs, or any
    /// invalid pre-populated user namespace mapping. A `hostUsers: false` pod
    /// whose mapping has not yet been allocated by the kubelet is accepted
    /// here because `rustkube-rt` supports user namespaces and
    /// [`Self::create_sandbox`] still requires a valid mapping before launch.
    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        let mut check_cfg = cfg.clone();
        if !check_cfg.host_network
            && !check_cfg.host_pid
            && !check_cfg.host_ipc
            && check_cfg.user_namespace_required
            && check_cfg.user_ns.is_none()
            && check_cfg.user_namespace.is_none()
        {
            check_cfg.user_namespace_required = false;
        }
        sandbox_spec(&check_cfg).map(drop)
    }

    async fn stop_sandbox(&self, pod: &str, grace: Duration) -> Result<()> {
        self.inner.stop_sandbox(pod, grace, None).await
    }

    async fn remove_sandbox(&self, pod: &str) -> Result<()> {
        let uid = pod_uid(pod)?;
        self.blocking(move |i| i.remove_sandbox(&uid)).await
    }

    async fn stop_sandbox_held(
        &self,
        pod: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> Result<()> {
        self.inner.stop_sandbox(pod, grace, Some(hold)).await
    }

    /// Unmounts and deletes the overlay rootfs (upper layer included) of
    /// every exited container of a completed pod; the stopped sandbox, the
    /// exited container records and their logs are kept until
    /// [`PodRuntime::remove_sandbox`].
    async fn release_container_filesystems(&self, pod: &str) -> Result<()> {
        let uid = pod_uid(pod)?;
        self.blocking(move |i| i.release_exited_rootfs(&uid)).await
    }

    async fn unstage_all_staging_mounts(&self) -> Result<()> {
        self.blocking(Inner::unstage_all_host_stagings).await
    }

    async fn remove_sandbox_held(&self, pod: &str, hold: TeardownHold) -> Result<()> {
        let uid = pod_uid(pod)?;
        self.blocking_held(hold, move |i| i.remove_sandbox(&uid))
            .await
    }

    async fn stop_container_held(
        &self,
        id: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> Result<()> {
        self.inner.stop_container(id, grace, Some(hold)).await
    }

    /// Liveness is independent of individual sandbox state. Query the
    /// runtime version without requiring a complete inventory.
    async fn runtime_ready(&self) -> bool {
        let inner = &self.inner;
        match inner
            .call_async(REQUEST_TIMEOUT, |c| Box::pin(c.version()))
            .await
        {
            Ok(v) => {
                inner.record_version_capabilities(&v);
                true
            }
            Err(_) => false,
        }
    }

    async fn pod_sandbox(&self, pod: &str, _runtime_handler: &str) -> Result<Option<SandboxInfo>> {
        let uid = pod_uid(pod)?;
        let inner = &self.inner;
        let need_probe = !inner.capabilities_probed.load(Ordering::Acquire);
        let socket = inner.cfg.socket.clone();
        let (maybe_ver, status) = inner
            .call_async(REQUEST_TIMEOUT, move |c| {
                let uid = uid.clone();
                let socket = socket.clone();
                Box::pin(async move {
                    let ver = if need_probe {
                        c.version().await.ok()
                    } else {
                        None
                    };
                    let s = c.sandbox_status(&socket, &uid).await?;
                    Ok((ver, s))
                })
            })
            .await
            .map_err(|e| rt_err("pod sandbox", &e))?;
        if let Some(v) = maybe_ver {
            inner.record_version_capabilities(&v);
        }
        let Some(s) = status else {
            return Ok(None);
        };
        if s.state == SandboxState::Unknown {
            return Err(err(
                ErrorKind::Runtime,
                "rustkube-rt sandbox",
                &format!("pod {pod}: the sandbox state could not be verified; retry"),
            ));
        }
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.sandbox_info_with_meta(s))
            .await
            .map(Some)
            .map_err(|e| rt_err("pod sandbox meta", &io::Error::other(e)))
    }

    async fn list_sandboxes(&self) -> Result<Vec<SandboxInfo>> {
        let inner = &self.inner;
        let need_probe = !inner.capabilities_probed.load(Ordering::Acquire);
        let socket = inner.cfg.socket.clone();
        let (maybe_ver, list) = inner
            .call_async(REQUEST_TIMEOUT, move |c| {
                let socket = socket.clone();
                Box::pin(async move {
                    let ver = if need_probe {
                        c.version().await.ok()
                    } else {
                        None
                    };
                    let list = c.list_sandboxes(&socket).await?;
                    Ok((ver, list))
                })
            })
            .await
            .map_err(|e| rt_err("list sandboxes", &e))?;
        if let Some(v) = maybe_ver {
            inner.record_version_capabilities(&v);
        }
        if list.is_empty() {
            return Ok(Vec::new());
        }
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            list.into_iter()
                .map(|s| inner.sandbox_info_with_meta(s))
                .collect()
        })
        .await
        .map_err(|e| rt_err("list sandboxes meta", &io::Error::other(e)))
    }

    async fn create_container(&self, cfg: &ContainerConfig) -> Result<()> {
        // Mounts are opened once, in the blocking closure below, after every
        // other check: opening may create a missing writable `subPath`.
        let mut spec = container_spec_inner(cfg, false)?;
        require_layers(&cfg.image.layers)?;
        let layers = cfg.image.layers.clone();
        let mounts = cfg.mounts.clone();
        let devices = cfg.devices.clone();
        let profile = cfg.security.apparmor_profile.clone();
        let privileged = cfg.security.privileged;
        let cname = cfg.name.clone();
        self.blocking(move |i| {
            // F-289: the default profile only for an rt that applies it
            // (an adopted rc11 rt drops the create): [`rt_apparmor_profile_gated`].
            spec.apparmor_profile = rt_apparmor_profile_gated(
                &profile,
                privileged,
                rustkube_rt::apparmor::host_supports(),
                || i.localhost_apparmor_support(),
            )
            .map_err(|(kind, m)| {
                err(
                    kind,
                    "appArmorProfile",
                    &format!("container {cname:?}: {m}"),
                )
            })?;
            // F-289: the default profile is loaded before its name is sent:
            // an adopted older rt (a server upgrade never restarts it) only
            // applies an already loaded profile (F-286) and would refuse
            // every container otherwise. A no-op for any other profile, and
            // skipped when no profile is sent.
            if let Some(name) = spec.apparmor_profile.as_deref() {
                rustkube_rt::apparmor::ensure_default_loaded(name)
                    .map_err(|m| err(ErrorKind::Unsupported, "appArmorProfile", &m))?;
            }
            i.create_container(spec, &mounts, &devices, &layers)
        })
        .await
    }

    async fn start_container(&self, id: &str) -> Result<()> {
        let id = cid(id)?;
        self.blocking(move |i| {
            i.call(LAUNCH_REQUEST_TIMEOUT, |c| c.start_container(id))
                .map_err(|e| rt_err("start container", &e))
        })
        .await
    }

    async fn stop_container(&self, id: &str, grace: Duration) -> Result<()> {
        self.inner.stop_container(id, grace, None).await
    }

    async fn remove_container(&self, id: &str) -> Result<()> {
        let id = cid(id)?;
        self.blocking(move |i| i.remove_container(id)).await
    }

    fn supports_resource_update(&self) -> bool {
        self.inner.resource_update.load(Ordering::Acquire)
    }

    fn supports_user_namespaces(&self) -> bool {
        true
    }

    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        is_native_handler(runtime_handler)
    }

    fn supports_user_namespaces_for_handler(&self, runtime_handler: &str) -> bool {
        is_native_handler(runtime_handler)
    }

    /// F-287: `rustkube-rt` supports recursive read-only mounts (`Enabled`,
    /// `IfPossible`, forced-RO, and the fail-closed default): the recursive
    /// clone's root and every submount it carries are remounted `ro` and
    /// verified from the trusted mountinfo (`launch::harden_volume_tree`).
    /// Ordinary `readOnly: true` / `Disabled` binds opt into
    /// `non_recursive_read_only` while keeping full tree-wide `nosuid`/`nodev`
    /// and kernel pseudo-fs hardening.
    fn supports_recursive_read_only_for_handler(&self, runtime_handler: &str) -> bool {
        is_native_handler(runtime_handler)
    }

    fn supports_pid_target(&self) -> bool {
        true
    }

    /// F-286 / F-289: `Localhost` is applied (refused at create when not
    /// loaded); `RuntimeDefault` and unset get the runtime's default profile
    /// ([`rt_apparmor_profile`]).
    fn supports_apparmor_profile(&self, _profile: &rk_kubelet::runtime::AppArmorProfile) -> bool {
        true
    }

    async fn device_cgroup_support(&self) -> Option<bool> {
        self.blocking(|i| Ok(i.device_cgroup_support()))
            .await
            .ok()
            .flatten()
    }

    async fn supplemental_groups_policy_support(&self) -> Option<bool> {
        Some(true)
    }

    async fn device_mappings_support(&self) -> Option<bool> {
        self.blocking(|i| Ok(i.device_mappings_support()))
            .await
            .ok()
            .flatten()
    }

    async fn localhost_apparmor_support(&self) -> LocalhostAppArmorSupport {
        self.blocking(|i| Ok(i.localhost_apparmor_support()))
            .await
            .unwrap_or_else(|e| LocalhostAppArmorSupport::Unknown(e.to_string()))
    }

    async fn apparmor_confinement(&self, id: &str) -> Result<AppArmorConfinement> {
        let id = cid(id)?;
        self.blocking(move |i| i.apparmor_confinement(id)).await
    }

    fn supports_seccomp_profile(&self, _profile: &rk_kubelet::runtime::SeccompProfile) -> bool {
        true
    }

    async fn reclaim_rootfs_cache(&self) -> Result<usize> {
        self.blocking(|i| {
            composefs::gc_unused_artifacts(&i.cfg.state_dir)
                .map_err(|e| rt_err("reclaim composefs rootfs cache", &e))
        })
        .await
    }

    /// In-place resize: `memory.max` / `cpu.max` / `cpu.weight` of the
    /// container's own cgroup leaf, rewritten by `rustkube-rt` (the adapter
    /// never touches a cgroup path itself). `pids.max` is not part of a resize.
    async fn update_container_resources(&self, id: &str, limits: &ResourceLimits) -> Result<()> {
        let id = cid(id)?;
        let l = *limits;
        self.blocking(move |i| {
            i.call(REQUEST_TIMEOUT, |c| {
                c.update_container_resources(
                    id,
                    l.memory_max,
                    l.cpu_quota_us,
                    l.cpu_period_us,
                    l.cpu_shares,
                )
            })
            .map_err(|e| rt_err("update container resources", &e))
        })
        .await
    }

    /// In-place resize (or initial setup) of a pod sandbox's parent cgroup
    /// (`pod-<uid>`) for pod-level `spec.resources`.
    async fn update_pod_resources(&self, pod: &str, limits: &ResourceLimits) -> Result<()> {
        let uid = pod_uid(pod)?;
        let l = *limits;
        self.blocking(move |i| {
            i.call(REQUEST_TIMEOUT, |c| {
                c.update_pod_resources(
                    &uid,
                    l.memory_max,
                    l.cpu_quota_us,
                    l.cpu_period_us,
                    l.cpu_shares,
                )
            })
            .map_err(|e| rt_err("update pod resources", &e))
        })
        .await
    }

    async fn pod_memory_usage(&self, pod: &str, ids: &[String]) -> Option<PodMemoryUsage> {
        let (uid, ids) = (pod_uid(pod).ok()?, ids.to_vec());
        let usage = self.blocking(move |i| Ok(i.pod_memory_usage(&uid, &ids)));
        usage.await.ok()?
    }

    async fn list_containers(&self, pod: Option<&str>) -> Result<Vec<ContainerInfo>> {
        let pod = pod.map(pod_uid).transpose()?;
        self.inner
            .call_async(REQUEST_TIMEOUT, move |c| {
                let pod = pod.clone();
                Box::pin(c.list_containers(pod))
            })
            .await
            .map(|v| v.into_iter().map(container_info_owned).collect())
            .map_err(|e| rt_err("list containers", &e))
    }

    async fn exec_sync(&self, id: &str, cmd: &[String], timeout: Duration) -> Result<ExecResult> {
        let id = cid(id)?;
        let cmd = cmd.to_vec();
        self.blocking(move |i| i.exec(id, cmd, timeout)).await
    }

    /// Owners of leaked overlay rootfs (the `pod-uid` marker survives until
    /// the rootfs is fully released): discovered by the startup orphan sweep
    /// even when the runtime sandbox and the volumes are already gone, and
    /// released by [`PodRuntime::remove_sandbox`].
    async fn list_leaked_pod_uids(&self) -> Result<LeakedRootfsInventory> {
        self.blocking(Inner::rootfs_owner_uids).await
    }

    /// Pinned sandbox directories under `<run_dir>/sandboxes` (on-host
    /// inventory of a dead runtime).
    async fn list_offline_pod_uids(&self) -> Result<Vec<String>> {
        self.blocking(Inner::offline_sandbox_uids).await
    }

    /// `cgroup.kill` of `<pod_cgroup_parent>/pod-<uid>` + bounded drain wait.
    async fn kill_pod_offline(&self, pod: &str, hold: TeardownHold) -> Result<()> {
        let uid = pod_uid(pod)?;
        self.blocking_held(hold, move |i| i.kill_pod_offline(&uid))
            .await
    }

    /// The adapter's on-host network-mode marker (written before the
    /// sandbox was requested): never contacts `rustkube-rt`. A missing marker
    /// (with no pinned netns) returns [`SandboxNetworkMode::Unknown`], never
    /// [`SandboxNetworkMode::Pod`].
    async fn sandbox_network_mode(&self, pod: &str) -> Result<SandboxNetworkMode> {
        let uid = pod_uid(pod)?;
        self.blocking(move |i| i.read_sandbox_network_mode(&uid))
            .await
    }

    /// Netns unpin + rootfs overlay release + pod cgroup removal.
    async fn release_pod_offline(&self, pod: &str, hold: TeardownHold) -> Result<()> {
        let uid = pod_uid(pod)?;
        self.blocking_held(hold, move |i| i.release_pod_offline(&uid))
            .await
    }

    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        if self.inner.events_taken.swap(true, Ordering::AcqRel) {
            return None;
        }
        let (tx, rx) = mpsc::channel(self.inner.cfg.event_buffer.max(1));
        let inner = Arc::clone(&self.inner);
        std::thread::Builder::new()
            .name("rk-kubelet-rt-events".to_owned())
            .stack_size(THREAD_STACK)
            .spawn(move || inner.event_loop(&tx))
            .ok()
            .map(|_| rx)
    }

    /// Every native handler ([`NATIVE_RUNTIME_HANDLERS`]) is this runtime.
    fn runtime_handler_matches(&self, recorded: &str, requested: &str) -> bool {
        is_native_handler(recorded) && is_native_handler(requested)
    }

    fn sandbox_netns(&self, pod: &str) -> PathBuf {
        self.inner
            .cfg
            .run_dir
            .join("sandboxes")
            .join(pod)
            .join("net")
    }
}

#[cfg(test)]
mod tests {
    use rk_kubelet::runtime::{ImageRef, container_id};
    use rustkube_rt::api::{ExitReason, ExitVia};

    use super::*;

    /// F340-R3-10: a scripted rt on a unix socket holding two sandboxes:
    /// `rb-a` whose state could not be established (`Unknown` in the scoped
    /// list, and every unscoped list fails, as rustkube-rt answers it) and
    /// a `Ready` `rb-b`.
    fn f340_scripted_rt(dir: &Path) -> PathBuf {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        use rustkube_rt::api::{self as rapi, ErrorCode, Frame, Request, Response};
        let sock = dir.join("rt.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socket");
        rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).expect("addr")).expect("bind");
        rustix::net::listen(&listener, 8).expect("listen");
        let sandbox = |pod: &str, state| SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new(pod).expect("uid"),
                name: pod.into(),
                namespace: "ns".into(),
                hostname: pod.into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            state,
            created_ns: 1,
        };
        let list = vec![
            sandbox("rb-a", SandboxState::Unknown),
            sandbox("rb-b", SandboxState::Ready),
        ];
        std::thread::spawn(move || {
            while let Ok(conn) = rustix::net::accept(&listener) {
                let list = list.clone();
                std::thread::spawn(move || {
                    let (mut rbuf, mut wbuf) = (Vec::new(), Vec::new());
                    while let Ok(Some((n, _))) =
                        rustkube_rt::transport::recv_frame(&conn, &mut rbuf)
                    {
                        let Ok((ver, Frame::Request { req_id, req })) =
                            rapi::decode_frame_version(rbuf.get(..n).unwrap_or(&[]))
                        else {
                            return;
                        };
                        let (ver, resp) = match req {
                            Request::Version => (
                                rapi::API_VERSION_V1,
                                Response::Version {
                                    api: rapi::API_VERSION_V3,
                                    anchor_proto: 1,
                                    generation: 1,
                                    pid: 1,
                                    exit_info: String::new(),
                                    resource_update: false,
                                },
                            ),
                            Request::Capabilities => (
                                ver,
                                Response::Capabilities {
                                    bits: rapi::CAP_SANDBOX_UNKNOWN,
                                },
                            ),
                            Request::ListSandboxesV3 => (
                                ver,
                                Response::SandboxesV2 {
                                    list: list.clone(),
                                    more: false,
                                },
                            ),
                            Request::ListSandboxes | Request::ListSandboxesV2 => (
                                ver,
                                Response::Error {
                                    code: ErrorCode::Unavailable,
                                    message: "sandbox rb-a state could not be verified: \
                                              EACCES; retry"
                                        .into(),
                                },
                            ),
                            _ => (
                                ver,
                                Response::Error {
                                    code: ErrorCode::Unsupported,
                                    message: "scripted".into(),
                                },
                            ),
                        };
                        assert!(rapi::encode_frame_version(
                            &mut wbuf,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        if rustkube_rt::transport::send_frame(&conn, &wbuf, &[]).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        sock
    }

    /// F340-R3-10: one sandbox whose state cannot be established (`rb-a`)
    /// never reports the runtime down and never blocks another pod's mount
    /// decision: the healthy `rb-b` gets its propagating mount authorized
    /// from a lookup scoped to it; `rb-a`'s own decision is a retryable
    /// error, never made from a guess.
    #[tokio::test]
    async fn f340_r3_10_one_unknown_sandbox_never_blocks_the_others() {
        use rk_mount::MountPropagation as P;
        let dir = std::env::temp_dir().join(format!(
            "rk-kubelet-rt-f340-r310-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: f340_scripted_rt(&dir),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        assert!(
            rt.runtime_ready().await,
            "one unknown sandbox: runtime down"
        );
        let mounts = vec![Mount {
            host_path: dir.clone(),
            root: Some(pin_dir(&dir)),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: true,
            propagation: P::HostToContainer,
        }];
        let inner = Arc::clone(&rt.inner);
        let (b, a) = tokio::task::spawn_blocking(move || {
            let b =
                inner.check_sandbox_mount_policy(&PodUid::new("rb-b").expect("uid"), true, &mounts);
            let a = inner.sandbox_user_namespaced(
                &PodUid::new("rb-a").expect("uid"),
                "mountPropagation",
                "a propagating mount",
            );
            (b, a)
        })
        .await
        .expect("join");
        assert!(!b.expect("rb-b's mount decision"), "no user namespace");
        let e = a.expect_err("rb-a's own unknown sandbox is never used");
        assert!(
            e.detail().contains("could not be verified; retry"),
            "{}",
            e.detail()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// F-301: the rt's device-bind refusal (an API error whose text carries
    /// `DEVCG_REFUSED`) becomes `DeviceCgroupUnavailable`; any other start
    /// error keeps its kind.
    #[test]
    fn devcg_refusal_maps_to_its_own_kind() {
        let refused = io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "rt error FailedPrecondition: mount /dev/dri: {}; refusing",
                rustkube_rt::devcg::DEVCG_REFUSED
            ),
        );
        let e = rt_err("start container", &refused);
        assert_eq!(e.kind(), ErrorKind::DeviceCgroupUnavailable);
        assert!(e.detail().contains("start container"), "{}", e.detail());
        let other = io::Error::new(io::ErrorKind::PermissionDenied, "mount /dev/dri: EPERM");
        assert_eq!(rt_err("start container", &other).kind(), ErrorKind::Runtime);
    }

    /// P0-2: the writable rootfs overlay is mounted `nodev`, and a reused
    /// overlay is remounted adding `MS_NODEV` while every existing
    /// restriction (and the atime policy) is kept.
    #[test]
    fn rootfs_overlay_is_nodev_and_remount_never_widens() {
        use rustix::fs::StatVfsMountFlags as S;
        use rustkube_oci::MountFlags as M;
        assert!(ROOTFS_OVERLAY_FLAGS.contains(M::NODEV));
        let nodev = |have: S| nodev_remount_flags(rk_mount::mount_flags_from_statvfs(have));
        let f = nodev(S::empty());
        assert_eq!(f, M::BIND | M::NODEV | M::STRICTATIME);
        let f = nodev(S::RDONLY | S::NOSUID | S::NOEXEC | S::RELATIME);
        assert_eq!(
            f,
            M::BIND | M::NODEV | M::RDONLY | M::NOSUID | M::NOEXEC | M::RELATIME
        );
        assert!(nodev(S::NOATIME).contains(M::NOATIME | M::NODEV));
        assert!(!nodev(S::NOATIME).contains(M::STRICTATIME));
    }

    /// R4 P1-2: the reused-overlay `nodev` remount keeps `MS_NOSYMFOLLOW`
    /// (`ST_NOSYMFOLLOW` on the pinned fd) instead of clearing it.
    #[test]
    fn rootfs_nodev_remount_preserves_nosymfollow() {
        use rustix::fs::StatVfsMountFlags as S;
        use rustkube_oci::MountFlags as M;
        let have = rk_mount::ST_NOSYMFOLLOW | S::NOSUID | S::RELATIME;
        let f = nodev_remount_flags(rk_mount::mount_flags_from_statvfs(have));
        assert!(
            f.contains(M::NOSYMFOLLOW | M::NOSUID | M::NODEV | M::BIND),
            "{f:?}"
        );
        assert!(!f.contains(M::RDONLY));
    }

    #[test]
    fn rootfs_overlay_flags_reject_silent_rdonly_downgrade() {
        use rustix::fs::StatVfsMountFlags as S;
        check_rootfs_overlay_flags(S::NODEV).expect("rw nodev overlay passes");
        let e = check_rootfs_overlay_flags(S::NODEV | S::RDONLY).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Runtime);
        assert!(e.to_string().contains("SB_RDONLY"), "{e}");
        let e = check_rootfs_overlay_flags(S::empty()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Runtime);
        assert!(e.to_string().contains("ST_NODEV"), "{e}");
    }

    fn container_cfg() -> ContainerConfig {
        let uid = "0b7c3a1e-6f2d-4c55-9a43-2d8f1e0c9b11";
        ContainerConfig {
            pod_uid: uid.to_owned(),
            name: "app".to_owned(),
            attempt: 3,
            id: container_id(uid, "app", 3),
            argv: vec!["/bin/app".to_owned(), "--serve".to_owned()],
            env: vec![
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "x=y".to_owned()),
            ],
            working_dir: "/srv".to_owned(),
            image: ImageRef::default(),
            log_path: "/var/log/pods/app/3.log".to_owned(),
            ..ContainerConfig::default()
        }
    }

    /// User namespaces (`hostUsers: false`) and ephemeral container PID
    /// targets (`targetContainerName`) are validated and forwarded onto
    /// `rustkube-rt`, while invalid ranges / self-targets fail closed.
    #[test]
    fn user_namespaces_and_pid_targets_forward_and_validate() {
        let mut sb = SandboxConfig {
            pod_uid: "0a1b2c3d-0000-4000-8000-000000000001".to_owned(),
            name: "p".to_owned(),
            namespace: "default".to_owned(),
            ..SandboxConfig::default()
        };
        assert_eq!(sandbox_spec(&sb).expect("plain sandbox").user_ns, None);

        let mapping = rk_kubelet::runtime::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        sb.user_ns = Some(mapping);
        let mapped = sandbox_spec(&sb).expect("valid userns");
        assert_eq!(
            mapped.user_ns,
            Some(RtUserNsMapping {
                host_start: 65_536,
                length: 65_536,
            })
        );

        let info = sandbox_info(&SandboxStatus {
            spec: mapped,
            state: SandboxState::Ready,
            created_ns: 99,
        });
        assert_eq!(info.user_ns, Some(mapping));
        // Astra R1 P1-5: the journaled namespace modes are the observed ones.
        assert_eq!(
            (info.host_pid, info.host_ipc, info.share_pid),
            (Some(false), Some(false), Some(false))
        );
        for (hp, hi, sp) in [(true, true, false), (false, false, true)] {
            let info = sandbox_info(&SandboxStatus {
                spec: rustkube_rt::api::SandboxSpec {
                    pod_uid: rustkube_rt::ids::PodUid::new("modes").expect("uid"),
                    name: "m".to_owned(),
                    namespace: "ns".to_owned(),
                    hostname: "m".to_owned(),
                    share_pid: sp,
                    host_network: hp,
                    host_pid: hp,
                    host_ipc: hi,
                    user_ns: None,
                },
                state: SandboxState::Ready,
                created_ns: 1,
            });
            assert_eq!(
                (info.host_pid, info.host_ipc, info.share_pid),
                (Some(hp), Some(hi), Some(sp))
            );
        }
        // Astra R2 P1-1: an `AlreadyExists` sandbox is reused only when its
        // recorded modes equal the request's (searched in non-test source).
        let src = include_str!("lib.rs");
        // Cut at the test module, not the first `#[cfg(test)]`: test-only helper
        // items inside the product impls also carry that attribute.
        let src = src
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or_default();
        let exists = src
            .split("Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {\n                    let list")
            .nth(1)
            .unwrap_or_default();
        assert!(
            exists.contains("if have != modes {"),
            "modes compared on AlreadyExists"
        );
        // Astra R3 P2-3: a vanished conflicting sandbox is an error.
        let missing = exists.find("let Some(found) = list").unwrap_or(usize::MAX);
        let retry = exists
            .find("its namespace modes could be verified; retry")
            .unwrap_or(0);
        assert!(
            missing < retry,
            "vanished sandbox returns a retryable error"
        );

        sb.user_ns = Some(rk_kubelet::runtime::UserNsMapping {
            host_start: 0,
            length: 65_536,
        });
        assert_eq!(
            sandbox_spec(&sb).expect_err("host_start=0").kind(),
            ErrorKind::Invalid
        );

        let mut cfg = container_cfg();
        cfg.pid_target = Some("k1-0".to_owned());
        let spec = container_spec(&cfg).expect("valid pid target");
        assert_eq!(
            spec.pid_target.map(|i| i.as_str().to_owned()),
            Some("k1-0".to_owned())
        );

        cfg.pid_target = Some(cfg.id.clone());
        assert_eq!(
            container_spec(&cfg).expect_err("self pid target").kind(),
            ErrorKind::Invalid
        );

        let rt = RtPodRuntime::new(RtRuntimeConfig::default());
        assert!(rt.supports_user_namespaces() && rt.supports_pid_target());
        assert!(
            !rt.supports_resource_update(),
            "off unless the host said so"
        );
    }

    /// Exclusively created temporary directory; removes only what this
    /// invocation created on drop and never deletes pre-existing paths.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            for attempt in 0..1024u64 {
                let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("rk-kubelet-rt-{tag}-{pid}-{nanos}-{n}-{attempt}"));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create scratch dir {}: {e}", path.display()),
                }
            }
            panic!("exhausted unique scratch directory names for {tag}");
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

    /// `pod_cgroup_usage` over a directory tree standing in for cgroupfs.
    #[test]
    fn pod_cgroup_usage_reads_only_below_the_pinned_root() {
        use rk_kubelet::runtime::container_id;
        let scratch = ScratchDir::new("cg");
        let dir = scratch.path();
        let uid = "0a1b2c3d-0000-4000-8000-000000000001";
        let pod = dir.join(format!("pod-{uid}"));
        let write = |d: &Path, cur: &str, inactive: &str| {
            std::fs::create_dir_all(d).expect("mkdir");
            std::fs::write(d.join("memory.current"), cur).expect("w");
            std::fs::write(
                d.join("memory.stat"),
                format!("anon 1\ninactive_file {inactive}\n"),
            )
            .expect("w");
        };
        write(&pod, "5000\n", "1000");
        std::fs::write(pod.join("pids.current"), "7\n").expect("w");
        // Two attempts of `app`: the newest leaf is the one reported.
        write(
            &pod.join(format!("ctr-{}", container_id(uid, "app", 0))),
            "100\n",
            "0",
        );
        write(
            &pod.join(format!("ctr-{}", container_id(uid, "app", 11))),
            "3000\n",
            "500",
        );
        write(
            &pod.join(format!("ctr-{}", container_id(uid, "side", 2))),
            "900\n",
            "0",
        );
        let root = PinnedDir::new(
            rustix::fs::open(dir, pinned_dir_flags(), rustix::fs::Mode::empty())
                .expect("open root"),
        );
        let u = pod_cgroup_usage(&root, uid, &["app", "side", "never-started"]).expect("usage");
        assert_eq!((u.memory_working_set, u.processes), (4000, 7));
        assert_eq!(
            u.containers,
            [("app".to_owned(), 2500), ("side".to_owned(), 900)]
        );
        // No cgroup, or a UID that is not a single safe component: nothing.
        assert!(pod_cgroup_usage(&root, "0a1b2c3d-0000-4000-8000-00000000000f", &[]).is_none());
        assert!(pod_cgroup_usage(&root, "../etc", &[]).is_none());
        // A symlinked pod directory is never followed.
        let other = "0a1b2c3d-0000-4000-8000-000000000002";
        std::os::unix::fs::symlink(&pod, dir.join(format!("pod-{other}"))).expect("ln");
        assert!(pod_cgroup_usage(&root, other, &[]).is_none());
    }

    /// F-289: containerd's `generateApparmorSpecOpts` matrix (failing before:
    /// unset and `RuntimeDefault` mapped to no profile).
    #[test]
    fn apparmor_default_profile_matrix() {
        use rk_kubelet::runtime::AppArmorProfile as P;
        const D: Option<&str> = Some(rustkube_rt::apparmor::DEFAULT_PROFILE);
        const NS: &str = "failed to generate apparmor spec opts: apparmor is not supported";
        let lh = || P::Localhost("deny-write".into());
        for (p, privileged, supported, want) in [
            (P::Unset, false, true, Ok(D)),
            (P::RuntimeDefault, false, true, Ok(D)),
            (P::Unset, true, true, Ok(None)),
            (P::RuntimeDefault, true, true, Ok(None)),
            (P::Unconfined, false, true, Ok(None)),
            (lh(), false, true, Ok(Some("deny-write"))),
            (lh(), true, true, Ok(Some("deny-write"))),
            (P::Unset, false, false, Ok(None)),
            (P::Unconfined, false, false, Ok(None)),
            (P::RuntimeDefault, false, false, Err(NS)),
            (P::RuntimeDefault, true, false, Err(NS)),
            (lh(), false, false, Ok(Some("deny-write"))),
        ] {
            let got = rt_apparmor_profile(&p, privileged, supported);
            let got = got.as_ref().map(Option::as_deref).map_err(String::as_str);
            assert_eq!(
                got, want,
                "{p:?} privileged={privileged} supported={supported}"
            );
        }
    }

    /// F-289 r7 (failing before: an adopted rc11 rt, `Missing`, got the
    /// default profile for every unset container and dropped the create):
    /// every (probe state x profile) cell, and no probe outside the scope.
    #[test]
    fn apparmor_default_profile_follows_rt_support() {
        use LocalhostAppArmorSupport as S;
        use rk_kubelet::runtime::AppArmorProfile as P;
        const D: Option<&str> = Some(rustkube_rt::apparmor::DEFAULT_PROFILE);
        let lh = || P::Localhost("deny-write".into());
        let unknown = || S::Unknown("connect: refused".into());
        for state in [S::Applies, S::Missing, unknown()] {
            for (p, privileged) in [
                (P::Unset, false),
                (P::RuntimeDefault, false),
                (lh(), false),
                (P::Unconfined, false),
                (P::Unset, true),
                (P::RuntimeDefault, true),
                (lh(), true),
            ] {
                for supported in [true, false] {
                    let probed = std::cell::Cell::new(false);
                    let got = rt_apparmor_profile_gated(&p, privileged, supported, || {
                        probed.set(true);
                        state.clone()
                    });
                    let in_scope =
                        supported && !privileged && matches!(p, P::Unset | P::RuntimeDefault);
                    let ctx =
                        format!("{state:?} {p:?} privileged={privileged} supported={supported}");
                    assert_eq!(probed.get(), in_scope, "probe only in scope: {ctx}");
                    let got = got.as_ref().map(Option::as_deref);
                    if !in_scope {
                        let plain = rt_apparmor_profile(&p, privileged, supported);
                        let plain = plain.as_ref().map(Option::as_deref);
                        assert_eq!(
                            got.map_err(|e| e.1.as_str()),
                            plain.map_err(String::as_str),
                            "{ctx}"
                        );
                        continue;
                    }
                    match (&state, &p) {
                        (S::Applies, _) => assert_eq!(got, Ok(D), "{ctx}"),
                        (S::Missing, P::Unset) => assert_eq!(got, Ok(None), "{ctx}"),
                        (S::Missing, _) => {
                            let e = got.expect_err(&ctx);
                            assert_eq!(e.0, ErrorKind::Unsupported, "{ctx}");
                            assert!(e.1.contains(APPARMOR_RESTART_HINT), "{ctx}: {}", e.1);
                        }
                        (S::Unknown(_), _) => {
                            let e = got.expect_err(&ctx);
                            assert_eq!(e.0, ErrorKind::Runtime, "{ctx}");
                            assert!(e.1.contains("not known yet"), "{ctx}: {}", e.1);
                        }
                    }
                }
            }
        }
    }

    /// F-300: plugin devices become rt mappings in order, with access bits
    /// and no node named (rt resolves it from the passed fd); too many, bad
    /// permissions or a relative path are refused before any fd is opened.
    #[test]
    fn device_specs_map_plugin_devices() {
        use rustkube_rt::api::{
            DEVICE_ACCESS_MKNOD, DEVICE_ACCESS_READ, DEVICE_ACCESS_WRITE, DeviceKind, MAX_DEVICES,
        };
        let dev = |c: &str, p: &str| DeviceMapping {
            host_path: "/dev/null".to_owned(),
            container_path: c.to_owned(),
            permissions: p.to_owned(),
        };
        let mut cfg = container_cfg();
        assert!(container_spec(&cfg).expect("spec").devices.is_empty());
        cfg.devices = vec![dev("/dev/gpu0", "rw"), dev("/dev/gpu1", "rwm")];
        let spec = container_spec(&cfg).expect("spec");
        let got: Vec<_> = spec
            .devices
            .iter()
            .map(|d| {
                (
                    d.container_path.as_str(),
                    d.access,
                    d.kind,
                    d.major,
                    d.minor,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "/dev/gpu0",
                    DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE,
                    DeviceKind::Unresolved,
                    0,
                    0
                ),
                (
                    "/dev/gpu1",
                    DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE | DEVICE_ACCESS_MKNOD,
                    DeviceKind::Unresolved,
                    0,
                    0
                ),
            ]
        );
        for bad in [
            vec![dev("/dev/gpu0", "")],
            vec![dev("/dev/gpu0", "x")],
            vec![dev("dev/gpu0", "rw")],
            (0..=MAX_DEVICES)
                .map(|i| dev(&format!("/dev/d{i}"), "r"))
                .collect(),
        ] {
            cfg.devices = bad;
            assert_eq!(
                container_spec(&cfg).expect_err("refused").kind(),
                ErrorKind::Invalid
            );
        }
        // One fd per node, opened O_PATH at create; a missing node fails.
        let fds = open_device_nodes(&[dev("/dev/a", "r"), dev("/dev/b", "r")]).expect("open");
        assert_eq!(fds.len(), 2);
        let mut missing = dev("/dev/a", "r");
        missing.host_path = "/nonexistent/rk-device".to_owned();
        assert_eq!(
            open_device_nodes(&[missing]).expect_err("missing").kind(),
            ErrorKind::Runtime
        );
    }

    #[test]
    fn container_spec_maps_env_ids_and_privilege() {
        let mut cfg = container_cfg();
        cfg.security.capabilities = 1 << 12;
        cfg.security.no_new_privs = true;
        cfg.stdin = true;
        cfg.stdin_once = true;
        cfg.tty = true;
        let spec = container_spec(&cfg).expect("spec");
        assert_eq!(spec.env, vec!["A=1".to_owned(), "B=x=y".to_owned()]);
        assert_eq!(spec.id.map(|i| i.as_str().to_owned()), Some(cfg.id.clone()));
        assert_eq!(
            spec.pod_uid.as_ref().map(PodUid::as_str),
            Some(cfg.pod_uid.as_str())
        );
        assert_eq!(spec.capabilities, 1 << 12);
        assert!(spec.no_new_privs);
        assert!(spec.stdin);
        assert!(spec.stdin_once);
        assert!(spec.tty, "tty reaches the runtime's ContainerSpec");
        assert!(
            spec.rootfs.is_empty(),
            "rootfs is filled after the overlay mount"
        );

        cfg.security.privileged = true;
        let spec = container_spec(&cfg).expect("spec");
        assert_eq!(spec.capabilities, CAP_ALL);
        assert!(spec.privileged, "privileged flag reaches ContainerSpec");
        assert!(!spec.unmasked_proc_mount);
        // F-289: a privileged container never gets the default profile.
        assert_eq!(spec.apparmor_profile, None);
        let mut c = cfg;
        c.security.apparmor_profile =
            rk_kubelet::runtime::AppArmorProfile::Localhost("deny-write".into());
        let spec = container_spec(&c).expect("spec");
        assert_eq!(spec.apparmor_profile.as_deref(), Some("deny-write"));
        assert!(
            !spec.no_new_privs,
            "privileged containers may gain privileges"
        );

        // `capabilities: CAP_ALL` without `privileged: true` never sets
        // `privileged`, while `unmasked_proc_mount` forwards independently.
        let mut all_caps = container_cfg();
        all_caps.security.capabilities = CAP_ALL;
        all_caps.security.privileged = false;
        all_caps.security.unmasked_proc_mount = true;
        let spec = container_spec(&all_caps).expect("all-caps non-privileged spec");
        assert_eq!(spec.capabilities, CAP_ALL);
        assert!(!spec.privileged);
        assert!(spec.unmasked_proc_mount);
    }

    /// Upstream parity: mapping a writable `hostPath` mount whose `subPath`
    /// is missing has it created strictly beneath the pinned root
    /// (`Mount::open_source`) before the runtime is contacted; `mount_spec`
    /// then hands the resolved inode over by fd (`source_fd`, `host_path`, an
    /// empty `sub_path` and a matching `root_identity`). A hand-built mount
    /// that does not allow creation still fails and creates nothing.
    #[test]
    fn host_path_mount_spec_creates_a_missing_sub_path_by_fd() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-hp-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("host dir");
        let fd = rustix::fs::open(
            dir.as_path(),
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("pin");
        let m = Mount {
            host_path: dir.clone(),
            root: Some(rk_kubelet::runtime::VolumeHandle::new(fd)),
            sub_path: "made/by/kubelet".to_owned(),
            container_path: "/host".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: true,
            is_host_path: true,
            propagation: Default::default(),
        };
        let (spec, fd) = mount_spec_with_fd(&m).expect("hostPath subPath is created");
        assert!(spec.source_fd && spec.host_path);
        assert!(spec.sub_path.is_empty());
        let made = dir.join("made/by/kubelet");
        let on_disk = std::fs::metadata(&made).expect("created");
        assert!(on_disk.is_dir());
        let fd = fd.expect("hostPath source fd is passed");
        let pinned = std::fs::File::from(fd).metadata().expect("fstat passed fd");
        assert_eq!(
            (pinned.dev(), pinned.ino()),
            (on_disk.dev(), on_disk.ino()),
            "the passed fd is the created directory"
        );
        assert_eq!(spec.root_identity, Some((on_disk.dev(), on_disk.ino())));
        // A read-only mount of the same hostPath never creates a missing
        // subPath (the exact shape `container_mounts` emits for a read-only
        // hostPath claim: flag set, read_only true).
        let ro = Mount {
            sub_path: "ro/missing".to_owned(),
            read_only: true,
            ..m.clone()
        };
        let e = mount_spec_with_fd(&ro).expect_err("read-only hostPath subPath");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(!dir.join("ro").exists());
        let mut hand = m;
        hand.sub_path = "other".to_owned();
        hand.create_missing_sub_path = false;
        let e = mount_spec(&hand).expect_err("missing hostPath subPath");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(!dir.join("other").exists(), "nothing created on the host");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A refused container mount table opens no mount source: confinement is
    /// checked for every mount before the first `open_source`, so a preceding
    /// writable `hostPath` with a missing `subPath` is never created.
    #[test]
    fn refused_mount_table_creates_no_host_path_sub_path() {
        let base = std::env::temp_dir().join(format!("rk-kubelet-rt-order-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let host = base.join("host");
        let volume_root = base.join("volume-root");
        std::fs::create_dir_all(&host).expect("host");
        std::fs::create_dir_all(&volume_root).expect("volume root");
        let m = Mount {
            host_path: host.clone(),
            root: Some(pin_dir(&host)),
            sub_path: "would-be-created".to_owned(),
            container_path: "/host".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: true,
            is_host_path: true,
            propagation: Default::default(),
        };
        let outside = Mount {
            host_path: base.join("outside"),
            root: Some(pin_dir(&host)),
            sub_path: String::new(),
            container_path: "/outside".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: Default::default(),
        };
        std::fs::create_dir_all(&outside.host_path).expect("outside");
        let e = prepare_mounts_confined(Some(&volume_root), None, &[m, outside])
            .expect_err("outside volume root");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(
            !host.join("would-be-created").exists(),
            "nothing opened before the refusal"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// The mount-free spec builder keeps the rest of the validation but does
    /// not open (or create) any mount source; the public one still does.
    #[test]
    fn mount_free_spec_builder_opens_nothing() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-bare-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("dir");
        let mut cfg = container_cfg();
        cfg.mounts = vec![Mount {
            host_path: dir.clone(),
            root: Some(pin_dir(&dir)),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: true,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: Default::default(),
        }];
        assert_eq!(container_spec(&cfg).expect("full spec").mounts.len(), 1);
        assert!(
            container_spec_inner(&cfg, false)
                .expect("mount-free spec")
                .mounts
                .is_empty()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `mountPropagation` reaches `rustkube-rt`'s `MountSpec` unchanged, and
    /// `container_spec` re-checks the kubelet's propagation gate
    /// (defense-in-depth): non-privileged or read-only `HostToContainer` /
    /// `Bidirectional` mounts never leave the adapter (for any volume type),
    /// while `None` (`rprivate`) is forwarded for any container.
    #[test]
    fn mount_propagation_is_forwarded_and_bidirectional_is_privileged_only() {
        use rk_mount::MountPropagation as P;
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-prop-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("volume dir");
        let mount = |propagation: P, read_only: bool| Mount {
            host_path: dir.clone(),
            root: Some(pin_dir(&dir)),
            sub_path: String::new(),
            container_path: "/plugins".to_owned(),
            read_only,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: true,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation,
        };
        for p in [P::None, P::HostToContainer, P::Bidirectional] {
            assert_eq!(
                mount_spec(&mount(p, false))
                    .expect("mount spec")
                    .propagation,
                p
            );
        }
        let mut cfg = container_cfg();
        for privileged in [false, true] {
            cfg.security.privileged = privileged;
            for ro in [false, true] {
                cfg.mounts = vec![mount(P::None, ro)];
                let spec = container_spec(&cfg).expect("spec");
                assert_eq!(spec.mounts.first().map(|m| m.propagation), Some(P::None));
                assert_eq!(spec.privileged, privileged);
            }
        }
        // Upstream parity: `Bidirectional` is privileged-only and writable;
        // `HostToContainer` is permitted for both privileged and non-privileged
        // containers (including read-only mounts) outside `hostUsers: false`.
        for is_host_path in [false, true] {
            let mut m = mount(P::Bidirectional, false);
            m.is_host_path = is_host_path;
            cfg.mounts = vec![m];
            cfg.security.privileged = false;
            cfg.security.capabilities = 0;
            let e = container_spec(&cfg).expect_err("non-privileged Bidirectional");
            assert_eq!(e.kind(), ErrorKind::Config);
            assert!(e.detail().contains("privileged"), "{}", e.detail());
            // Every capability without `privileged: true` is still refused for Bidirectional.
            cfg.security.capabilities = CAP_ALL;
            let e = container_spec(&cfg).expect_err("caps are not privileged");
            assert_eq!(e.kind(), ErrorKind::Config);
            assert!(e.detail().contains("privileged"), "{}", e.detail());

            cfg.security.privileged = true;
            let mut m_ro = mount(P::Bidirectional, true);
            m_ro.is_host_path = is_host_path;
            cfg.mounts = vec![m_ro];
            let e = container_spec(&cfg).expect_err("read-only Bidirectional");
            assert_eq!(e.kind(), ErrorKind::Config);
            assert!(e.detail().contains("read-only"), "{}", e.detail());

            let mut m_rw = mount(P::Bidirectional, false);
            m_rw.is_host_path = is_host_path;
            cfg.mounts = vec![m_rw];
            let spec = container_spec(&cfg).expect("privileged Bidirectional");
            assert_eq!(
                spec.mounts.first().map(|m| m.propagation),
                Some(P::Bidirectional)
            );
            assert_eq!(spec.capabilities, CAP_ALL);
            assert!(
                spec.privileged,
                "explicit privilege authorization reaches rt"
            );

            // `HostToContainer` succeeds for unprivileged and read-only mounts.
            for (priv_, ro) in [(false, false), (false, true), (true, false), (true, true)] {
                cfg.security.privileged = priv_;
                cfg.security.capabilities = if priv_ { CAP_ALL } else { 0 };
                let mut m_h2c = mount(P::HostToContainer, ro);
                m_h2c.is_host_path = is_host_path;
                cfg.mounts = vec![m_h2c];
                let spec = container_spec(&cfg).expect("HostToContainer allowed");
                assert_eq!(
                    spec.mounts.first().map(|m| m.propagation),
                    Some(P::HostToContainer)
                );
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Upstream parity: a non-privileged container with `Bidirectional` on a
    /// CSI-style mount is rejected at create before any rootfs is prepared or
    /// runtime RPC is sent, while `HostToContainer` and `None` pass spec
    /// validation.
    #[tokio::test]
    async fn non_privileged_csi_shared_publish_with_bidirectional_is_rejected_before_payload() {
        use rk_mount::MountPropagation as P;
        let dir = std::env::temp_dir().join(format!(
            "rk-kubelet-rt-csi-bidi-unpriv-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let csi_pub = dir.join("pods/p-csi-pvc/volumes/kubernetes.io~csi/pvc-shared/mount");
        std::fs::create_dir_all(&csi_pub).expect("csi publish dir");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            volume_root: Some(dir.join("pods")),
            ..RtRuntimeConfig::default()
        });
        let mut cfg = container_cfg();
        cfg.pod_uid = "p-csi-pvc".to_owned();
        cfg.image.layers = vec![dir.join("layer")];
        cfg.security.privileged = false;
        cfg.security.capabilities = CAP_ALL;
        cfg.mounts = vec![Mount {
            host_path: csi_pub.clone(),
            root: Some(pin_dir(&csi_pub)),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: true,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: P::Bidirectional,
        }];
        let e = rt
            .create_container(&cfg)
            .await
            .expect_err("non-privileged CSI Bidirectional must fail at create");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.detail().contains("privileged"), "{}", e.detail());
        let id = cid(&cfg.id).expect("id");
        assert!(
            !dir.join("containers").join(id.as_str()).exists(),
            "no rootfs prepared and no payload started"
        );
        // Switching the same CSI mount to `HostToContainer` or `None` passes spec validation.
        for prop in [P::HostToContainer, P::None] {
            if let Some(m) = cfg.mounts.first_mut() {
                m.propagation = prop;
            }
            let spec = container_spec(&cfg).expect("non-privileged CSI mount allowed");
            assert_eq!(spec.mounts.first().map(|m| m.propagation), Some(prop));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    fn pin_dir(p: &Path) -> rk_kubelet::runtime::VolumeHandle {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            p,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("pin");
        rk_kubelet::runtime::VolumeHandle::new(fd)
    }

    /// KEP-4639 image volumes live in the kubelet's private image-volume
    /// root INSIDE the pods directory
    /// (`<volume root>/.image-volumes-root/<uid>/<name>`): strictly below
    /// the runtime's `--volume-root`, so [`prepare_mounts`] passes them
    /// straight through as path-confined mounts (`source_fd: false`, zero
    /// passed fds, no `rustkube-rt-staging` clone).
    #[test]
    fn image_volume_root_inside_pods_is_never_staged() {
        use std::os::unix::fs::MetadataExt as _;
        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-imgvol-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("kubelet").join("pods");
        let cfg = container_cfg();
        let pod = pod_uid(&cfg.pod_uid).expect("pod uid");
        let vol = vroot
            .join(".image-volumes-root")
            .join(pod.as_str())
            .join("data");
        std::fs::create_dir_all(&vol).expect("image volume dir");
        let meta = std::fs::metadata(&vol).expect("stat");
        let m = Mount {
            host_path: vol.clone(),
            root: Some(pin_dir(&vol)),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: true,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: Default::default(),
        };
        let (specs, fds) =
            prepare_mounts(Some(vroot.as_path()), std::slice::from_ref(&m)).expect("passed");
        assert!(fds.is_empty(), "in-root image volume passes no fd");
        let [spec] = specs.as_slice() else {
            panic!("one mount: {specs:?}");
        };
        assert_eq!(Path::new(&spec.source_root), vol);
        assert!(spec.read_only && !spec.host_path && !spec.source_fd && !spec.devices);
        assert_eq!(spec.root_identity, Some((meta.dev(), meta.ino())));
        assert!(
            !vroot.join(pod.as_str()).join(LEGACY_STAGING_DIR).exists(),
            "nothing staged"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// Every `hostPath` (including propagating `HostToContainer` / `Bidirectional`
    /// volumes such as the SeaweedFS CSI node plugin's kubelet pods directory)
    /// is passed via a pinned `O_PATH` fd (`source_fd: true`) with ZERO host
    /// staging and ZERO host mount-table mutations. A non-`hostPath` mount
    /// outside `--volume-root` fails closed.
    #[test]
    fn propagating_host_path_is_passed_by_fd_without_host_staging() {
        use rk_mount::MountPropagation as P;
        use std::os::unix::fs::MetadataExt as _;
        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-prop-hp-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("kubelet").join("pods");
        let host = base.join("host-root");
        std::fs::create_dir_all(&vroot).expect("vroot");
        std::fs::create_dir_all(&host).expect("host");
        let meta = std::fs::metadata(&vroot).expect("stat vroot");
        let mount = |p: &Path, propagation: P, is_host_path: bool| Mount {
            host_path: p.to_path_buf(),
            root: Some(pin_dir(p)),
            sub_path: String::new(),
            container_path: "/var/lib/kubelet/pods".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path,
            propagation,
        };
        let mountinfo_before = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        for p in [P::None, P::HostToContainer, P::Bidirectional] {
            let m = mount(&vroot, p, true);
            let (specs, fds) =
                prepare_mounts(Some(vroot.as_path()), std::slice::from_ref(&m)).expect("prepared");
            let [spec] = specs.as_slice() else {
                panic!("one mount: {specs:?}");
            };
            assert_eq!(fds.len(), 1);
            assert_eq!(Path::new(&spec.source_root), vroot);
            assert!(spec.host_path && spec.source_fd, "fd-pinned hostPath grant");
            assert_eq!(spec.propagation, p);
            assert_eq!(spec.root_identity, Some((meta.dev(), meta.ino())));
            rustkube_rt::launch::validate_passed_mount_fd(fds[0].as_fd(), spec.root_identity)
                .expect("rt validates passed fd");
            // Not a hostPath outside --volume-root: refused fail closed.
            let e = prepare_mounts(Some(vroot.as_path()), &[mount(&host, p, false)])
                .expect_err("non-hostPath outside the volume root");
            assert_eq!(e.kind(), ErrorKind::Volume);
        }
        assert_eq!(
            std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo"),
            mountinfo_before,
            "prepare_mounts must never mutate host mountinfo"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// Regression (P0 #7 fix-forward, `test-seaweedfs-csi`): an external CSI
    /// `NodePublishVolume` target under the kubelet's CSI publish root
    /// (`<root>/csi/pods/<uid>/volumes/kubernetes.io~csi/<pv>/mount`, OUTSIDE
    /// `--volume-root`) is passed by its pinned fd (`source_fd: true`,
    /// `host_path: false`, never `devices`), while a lexical (`..`) escape
    /// from either root, a symlink on the way, or a handle pinned elsewhere
    /// is refused.
    #[test]
    fn csi_publish_target_outside_volume_root_is_passed_by_fd() {
        use std::os::unix::fs::MetadataExt as _;
        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-csi-pub-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("kubelet").join("pods");
        let csi = base.join("kubelet").join("csi").join("pods");
        let pv_dir = csi
            .join("0a1b2c3d-0000-4000-8000-000000000042")
            .join("volumes")
            .join("kubernetes.io~csi")
            .join("pv-swfs");
        let target = pv_dir.join("mount");
        let host = base.join("host-root");
        for d in [&vroot, &target, &host] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let meta = std::fs::metadata(&target).expect("stat target");
        let mount = |p: &Path, pinned: &Path| Mount {
            host_path: p.to_path_buf(),
            root: Some(pin_dir(pinned)),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: Default::default(),
        };
        let roots = (Some(vroot.as_path()), Some(csi.as_path()));

        // Accepted: passed by fd, never path-based, never `devices`.
        let m = mount(&target, &target);
        let (mut specs, fds) =
            prepare_mounts_confined(roots.0, roots.1, std::slice::from_ref(&m)).expect("csi");
        assert_eq!(fds.len(), 1, "CSI publish target passes its pinned fd");
        grant_host_devices(&mut specs, std::slice::from_ref(&m), true, false).expect("devices");
        let [spec] = specs.as_slice() else {
            panic!("one mount: {specs:?}");
        };
        assert_eq!(Path::new(&spec.source_root), target);
        assert!(
            spec.source_fd && !spec.host_path && !spec.devices,
            "{spec:?}"
        );
        assert!(spec.sub_path.is_empty());
        assert_eq!(spec.root_identity, Some((meta.dev(), meta.ino())));
        rustkube_rt::launch::validate_passed_mount_fd(fds[0].as_fd(), spec.root_identity)
            .expect("rt validates passed fd");
        // Without the CSI publish root it stays refused (pre-fix behavior).
        let e = prepare_mounts(roots.0, std::slice::from_ref(&m)).expect_err("no CSI root");
        assert_eq!(e.kind(), ErrorKind::Volume);

        // Refused: lexical escapes from either root, and the CSI root itself.
        for escape in [
            vroot.join("..").join("..").join("host-root"),
            csi.join("..").join("..").join("..").join("host-root"),
            pv_dir
                .join("..")
                .join("..")
                .join("..")
                .join("..")
                .join("..")
                .join("host-root"),
            csi.clone(),
        ] {
            let e = prepare_mounts_confined(roots.0, roots.1, &[mount(&escape, &host)])
                .expect_err("escape");
            assert_eq!(e.kind(), ErrorKind::Volume, "{escape:?}");
        }
        // Refused: a symlink under the CSI root pointing at the host.
        let link = pv_dir.join("evil");
        std::os::unix::fs::symlink(&host, &link).expect("symlink");
        let e = prepare_mounts_confined(roots.0, roots.1, &[mount(&link, &host)])
            .expect_err("symlink escape");
        assert_eq!(e.kind(), ErrorKind::Volume);
        // Refused: the pinned handle is not the publish target.
        let e = prepare_mounts_confined(roots.0, roots.1, &[mount(&target, &host)])
            .expect_err("handle pinned elsewhere");
        assert_eq!(e.kind(), ErrorKind::Volume);
        std::fs::remove_dir_all(&base).ok();
    }

    /// Device access ([`MountSpec::devices`]: no `nodev` in the runtime) is
    /// granted only to a `hostPath` mount of a `privileged: true` container
    /// outside a user namespace — e.g. the SeaweedFS CSI `hostPath: /dev`
    /// at `/dev` — decided on the kubelet's own mount; every other mount, and
    /// every mount of a non-privileged or `hostUsers: false` container, stays
    /// `nodev`.
    #[test]
    fn host_path_devices_only_for_privileged_non_userns() {
        // Exclusively created (`mkdir` fails on an existing path; nothing is
        // ever pre-deleted), removed with `remove_dir` once empty.
        let base = (0_u32..)
            .map(|n| {
                std::env::temp_dir().join(format!(
                    "rk-kubelet-rt-hp-dev-{}-{}-{n}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos())
                ))
            })
            .find(|p| match std::fs::create_dir(p) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => panic!("create temp dir {}: {e}", p.display()),
            })
            .expect("exclusive temp dir");
        let mount = |dst: &str, is_host_path: bool| Mount {
            host_path: base.clone(),
            root: Some(pin_dir(&base)),
            sub_path: String::new(),
            container_path: dst.to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: !is_host_path,
            create_missing_sub_path: false,
            is_host_path,
            propagation: Default::default(),
        };
        let dev = mount("/dev", true);
        let cache = mount("/var/cache/seaweedfs", false);
        assert!(mount_host_devices(&dev, true, false));
        for (privileged, userns) in [(false, false), (true, true), (false, true)] {
            assert!(!mount_host_devices(&dev, privileged, userns));
        }
        for (privileged, userns) in [(false, false), (true, false), (true, true)] {
            assert!(!mount_host_devices(&cache, privileged, userns));
        }
        let non_hp = Mount {
            is_host_path: false,
            ..mount("/dev", true)
        };
        assert!(!mount_host_devices(&non_hp, true, false));

        let mounts = [dev, cache];
        let mut specs: Vec<MountSpec> = mounts
            .iter()
            .map(|m| mount_spec(m).expect("spec"))
            .collect();
        assert!(specs.iter().all(|s| !s.devices), "mount_spec never grants");
        grant_host_devices(&mut specs, &mounts, true, false).expect("grant");
        assert_eq!(
            specs.iter().map(|s| s.devices).collect::<Vec<_>>(),
            [true, false]
        );
        // Re-granting clears a stale bit.
        grant_host_devices(&mut specs, &mounts, false, false).expect("grant");
        assert!(specs.iter().all(|s| !s.devices));
        grant_host_devices(&mut specs, &mounts, true, true).expect("grant");
        assert!(specs.iter().all(|s| !s.devices));
        let one = specs.get_mut(..1).expect("one spec");
        let e = grant_host_devices(one, &mounts, true, false).expect_err("length");
        assert_eq!(e.kind(), ErrorKind::Invalid);
        drop(mounts);
        std::fs::remove_dir(&base).expect("remove temp dir");
    }

    /// F-298(a): a non-privileged container's `hostPath` is a device source
    /// ([`device_source_mounts`]) only when its pinned, symlink-resolved
    /// inode is a device node or lies on the host's `/dev` filesystem: `/dev`
    /// itself, a symlink to it and `/dev/null` qualify; a regular directory
    /// (also reached through a symlink) and a non-`hostPath` mount never do.
    #[test]
    fn device_sources_follow_the_pinned_inode() {
        use rustix::fs::FileType as T;
        let raw = |t: T| t.as_raw_mode() | 0o600;
        assert!(is_device_source(raw(T::CharacterDevice), 1, None));
        assert!(is_device_source(raw(T::BlockDevice), 1, Some(9)));
        assert!(is_device_source(raw(T::Directory), 9, Some(9)));
        assert!(!is_device_source(raw(T::Directory), 8, Some(9)));
        assert!(!is_device_source(raw(T::RegularFile), 9, None));
        let base = (0_u32..)
            .map(|n| {
                std::env::temp_dir()
                    .join(format!("rk-kubelet-rt-devsrc-{}-{n}", std::process::id()))
            })
            .find(|p| std::fs::create_dir(p).is_ok())
            .expect("exclusive temp dir");
        let regular = base.join("regular");
        std::fs::create_dir(&regular).expect("mkdir");
        std::os::unix::fs::symlink("/dev", base.join("host-dev")).expect("symlink");
        std::os::unix::fs::symlink(&regular, base.join("to-regular")).expect("symlink");
        let mount = |src: &Path, dst: &str, is_host_path: bool| Mount {
            host_path: src.to_path_buf(),
            root: Some(pin_dir(src)),
            sub_path: String::new(),
            container_path: dst.to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: !is_host_path,
            create_missing_sub_path: false,
            is_host_path,
            propagation: Default::default(),
        };
        let mounts = [
            mount(Path::new("/dev"), "/dev", true),
            mount(&base.join("host-dev"), "/host-dev", true),
            mount(&regular, "/regular", true),
            mount(&base.join("to-regular"), "/to-regular", true),
            mount(&regular, "/cache", false),
        ];
        let (specs, fds) = prepare_mounts_confined(None, None, &mounts).expect("prepare");
        let dev_fs = host_dev_fs();
        let idx = device_source_mounts(&specs, &mounts, &fds, dev_fs).expect("classify");
        if dev_fs.is_some() {
            assert_eq!(idx, [0, 1], "{specs:?}");
        } else {
            assert!(
                idx.is_empty(),
                "/dev is not its own filesystem here: {idx:?}"
            );
        }
        // Never with the tables out of line.
        let e = device_source_mounts(&specs, &mounts, fds.get(1..).unwrap_or_default(), dev_fs)
            .expect_err("fd count");
        assert_eq!(e.kind(), ErrorKind::Invalid);
        assert!(
            device_source_mounts(specs.get(1..).unwrap_or_default(), &mounts, &fds, dev_fs)
                .is_err()
        );
        // `/dev/null` as a `CharDevice` hostPath is a device source anywhere.
        let null = Mount {
            root: Some(rk_kubelet::runtime::VolumeHandle::new(
                rustix::fs::open(
                    "/dev/null",
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .expect("pin /dev/null"),
            )),
            ..mount(&regular, "/null", true)
        };
        let one = std::slice::from_ref(&null);
        let (specs, fds) = prepare_mounts_confined(None, None, one).expect("prepare");
        assert_eq!(
            device_source_mounts(&specs, one, &fds, None).expect("null"),
            [0]
        );
        drop((mounts, null));
        std::fs::remove_file(base.join("host-dev")).ok();
        std::fs::remove_file(base.join("to-regular")).ok();
        std::fs::remove_dir(&regular).ok();
        std::fs::remove_dir(&base).ok();
    }

    /// Upstream runc model (`hostPath` outside `--volume-root`, e.g. Sonobuoy
    /// `systemd-logs`'s `hostPath: /` alongside an in-root `emptyDir`, plus a
    /// `hostPath` traversed through a symlink):
    /// * `prepare_mounts` passes a pinned `O_PATH` fd for every `hostPath`
    ///   (`source_fd: true`) and leaves in-root kubelet volumes path-confined
    ///   (`source_fd: false`);
    /// * ZERO staging directories and ZERO host mount-table mutations;
    /// * `rustkube-rt`'s `validate_mount_roots` accepts the spec ONLY with the
    ///   matching passed fd count and rejects any path-based `hostPath` or
    ///   fd-less request.
    #[test]
    fn host_path_outside_volume_root_and_via_symlink_uses_passed_fd_only() {
        use std::os::unix::fs::MetadataExt as _;
        let base = std::env::temp_dir().join(format!("rk-kubelet-rt-b3-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("kubelet").join("pods");
        let mut cfg = container_cfg();
        let pod = pod_uid(&cfg.pod_uid).expect("pod uid");
        let results = vroot
            .join(pod.as_str())
            .join("volumes/kubernetes.io~empty-dir/results");
        let host = base.join("host-root");
        let real_target = base.join("real-target");
        let sym_host = base.join("sym-host");
        std::fs::create_dir_all(&results).expect("results dir");
        std::fs::create_dir_all(host.join("var/log/journal")).expect("host dir");
        std::fs::create_dir_all(&real_target).expect("real target");
        std::os::unix::fs::symlink(&real_target, &sym_host).expect("symlink");

        // Open symlinked hostPath with upstream semantics (`RESOLVE_NO_MAGICLINKS`,
        // following the symlink to the target directory inode).
        let sym_resolved = rustix::fs::openat2(
            rustix::fs::CWD,
            &sym_host,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )
        .expect("openat2 symlink hostPath");

        cfg.security.privileged = true;
        cfg.mounts = vec![
            Mount {
                host_path: host.clone(),
                root: Some(pin_dir(&host)),
                sub_path: String::new(),
                container_path: "/node".to_owned(),
                read_only: false,
                non_recursive_read_only: false,
                atomic_writer: false,
                kubelet_managed: false,
                create_missing_sub_path: false,
                is_host_path: true,
                propagation: Default::default(),
            },
            Mount {
                host_path: results.clone(),
                root: Some(pin_dir(&results)),
                sub_path: String::new(),
                container_path: "/tmp/sonobuoy/results".to_owned(),
                read_only: false,
                non_recursive_read_only: false,
                atomic_writer: false,
                kubelet_managed: true,
                create_missing_sub_path: true,
                is_host_path: false,
                propagation: Default::default(),
            },
            Mount {
                host_path: sym_host,
                root: Some(rk_kubelet::runtime::VolumeHandle::new(sym_resolved)),
                sub_path: String::new(),
                container_path: "/via-sym".to_owned(),
                read_only: true,
                non_recursive_read_only: false,
                atomic_writer: false,
                kubelet_managed: false,
                create_missing_sub_path: false,
                is_host_path: true,
                propagation: Default::default(),
            },
        ];

        let mountinfo_before = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let mut spec = container_spec(&cfg).expect("privileged spec");
        let (specs, fds) =
            prepare_mounts(Some(vroot.as_path()), &cfg.mounts).expect("prepare_mounts");
        assert_eq!(fds.len(), 2, "two hostPath mounts -> two passed fds");
        assert_eq!(specs, spec.mounts);
        let [node, res, sym] = specs.as_slice() else {
            panic!("three mounts: {specs:?}");
        };
        let host_meta = std::fs::metadata(&host).expect("stat host");
        let real_meta = std::fs::metadata(&real_target).expect("stat real_target");
        assert!(node.host_path && node.source_fd);
        assert_eq!(node.root_identity, Some((host_meta.dev(), host_meta.ino())));
        assert!(!res.host_path && !res.source_fd);
        assert_eq!(Path::new(&res.source_root), results);
        assert!(sym.host_path && sym.source_fd);
        assert_eq!(sym.root_identity, Some((real_meta.dev(), real_meta.ino())));
        rustkube_rt::launch::validate_passed_mount_fd(fds[0].as_fd(), node.root_identity)
            .expect("host fd valid");
        rustkube_rt::launch::validate_passed_mount_fd(fds[1].as_fd(), sym.root_identity)
            .expect("symlink target fd valid");

        // `prepare_mounts` leaves `devices: false`; `grant_host_devices`
        // grants device access only on the kubelet's `hostPath` mounts.
        let mut granted = specs.clone();
        assert!(granted.iter().all(|m| !m.devices));
        grant_host_devices(&mut granted, &cfg.mounts, true, false).expect("grant");
        assert_eq!(
            granted.iter().map(|m| m.devices).collect::<Vec<_>>(),
            [true, false, true]
        );

        // Zero staging dirs created and host mountinfo untouched.
        assert!(!vroot.join(pod.as_str()).join(LEGACY_STAGING_DIR).exists());
        assert_eq!(
            std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo"),
            mountinfo_before
        );

        // RT confinement accepts ONLY with the matching passed fd count.
        spec.mounts = specs;
        rustkube_rt::handlers::validate_mount_roots(&spec, Some(&vroot), fds.len())
            .expect("accepted with passed fds");
        assert!(
            rustkube_rt::handlers::validate_mount_roots(&spec, Some(&vroot), 0).is_err(),
            "RT must reject fd-less request for source_fd mounts"
        );
        // Clearing source_fd on a hostPath is rejected (no host_path exemption).
        let mut path_only = spec;
        path_only.mounts[0].source_fd = false;
        assert!(
            rustkube_rt::handlers::validate_mount_roots(&path_only, Some(&vroot), 1).is_err(),
            "RT must reject path-based hostPath mount"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// B2 (Astra R2 P0, unprivileged unit test): `cleanup_legacy_staging_mounts`
    /// is a fast-path no-op when `rustkube-rt-staging` is absent, refuses
    /// symlinks at `rustkube-rt-staging` or `<cid>` without touching targets,
    /// bounds both container and slot enumeration while reading with strict
    /// forward progress on every retry, removes emptied legacy staging
    /// directories relative to their verified parent fd, and is idempotent.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cleanup_legacy_staging_mounts_is_idempotent_bounded_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-b2-unit-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("pods");
        let pod = PodUid::new("pod-b2-unit").expect("pod uid");
        let cid = ContainerId::new("ctr-b2-0").expect("cid");
        let pod_dir = vroot.join(pod.as_str());
        let victim = base.join("victim");
        std::fs::create_dir_all(&pod_dir).expect("pod dir");
        for d in [&base, &vroot, &pod_dir] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        std::fs::create_dir_all(&victim).expect("victim dir");
        std::fs::write(victim.join("keep.txt"), b"keep\n").expect("victim file");

        // 1. Fast path: missing `rustkube-rt-staging` is Ok(()).
        cleanup_legacy_staging_mounts(&vroot, &pod, Some(&cid)).expect("missing container");
        cleanup_legacy_staging_mounts(&vroot, &pod, None).expect("missing pod");

        // 2. Symlink at `rustkube-rt-staging`: refused, victim untouched.
        let staging_path = pod_dir.join(LEGACY_STAGING_DIR);
        std::os::unix::fs::symlink(&victim, &staging_path).expect("symlink staging");
        let e = cleanup_legacy_staging_mounts(&vroot, &pod, None).expect_err("symlink staging");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(victim.join("keep.txt").is_file(), "victim untouched");
        std::fs::remove_file(&staging_path).expect("unlink staging symlink");

        // 3. Symlink at `<cid>` inside private `rustkube-rt-staging`: refused, victim untouched.
        let stage = PrivateDir::open_root(&staging_path, true)
            .expect("open_root")
            .expect("created");
        std::os::unix::fs::symlink(&victim, staging_path.join(cid.as_str())).expect("symlink cid");
        let e = cleanup_legacy_staging_mounts(&vroot, &pod, Some(&cid)).expect_err("symlink cid");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(victim.join("keep.txt").is_file(), "victim untouched");
        std::fs::remove_file(staging_path.join(cid.as_str())).expect("unlink cid symlink");

        // 4. Genuine empty legacy staging container dir is cleaned up and
        //    `rustkube-rt-staging` itself is removed on pod sweep (idempotent).
        let cdir = stage
            .child(cid.as_str(), true)
            .expect("child")
            .expect("created");
        std::fs::create_dir(cdir.path().join("0")).expect("slot dir");
        std::fs::set_permissions(
            cdir.path().join("0"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod slot");
        drop((cdir, stage));
        cleanup_legacy_staging_mounts(&vroot, &pod, Some(&cid)).expect("container sweep");
        assert!(!staging_path.join(cid.as_str()).exists(), "cid dir removed");
        cleanup_legacy_staging_mounts(&vroot, &pod, None).expect("pod sweep");
        assert!(!staging_path.exists(), "emptied legacy staging dir removed");
        cleanup_legacy_staging_mounts(&vroot, &pod, None).expect("idempotent repeat");

        // 5. Bounded incremental progress on BOTH container lists and slot
        //    lists: each pass drains up to N entries while enumerating and
        //    returns retryable `ErrorKind::Volume` until finished, making
        //    strict forward progress on every retry.
        let stage = PrivateDir::open_root(&staging_path, true)
            .expect("open_root")
            .expect("created");
        for i in 0..5 {
            let c = stage
                .child(&format!("c-{i}"), true)
                .expect("child")
                .expect("created");
            for s in 0..3 {
                std::fs::create_dir(c.path().join(s.to_string())).expect("slot");
            }
        }
        drop(stage);
        let count_slots = || -> usize {
            std::fs::read_dir(&staging_path)
                .expect("read_dir")
                .map(|e| {
                    std::fs::read_dir(e.expect("entry").path())
                        .expect("read_dir ctr")
                        .count()
                })
                .sum()
        };
        assert_eq!(count_slots(), 15);
        // Pass 1: max 2 containers, max 2 slots each -> drains 4 slots (strict
        // forward progress without enumerating all entries).
        let e = cleanup_legacy_staging_mounts_bounded(&vroot, &pod, None, 2, 2)
            .expect_err("first bounded pass incomplete");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(e.detail().contains("retry"), "{}", e.detail());
        assert_eq!(
            count_slots(),
            11,
            "first bounded pass must make exact forward progress (2 containers * 2 slots)"
        );
        // Retry until complete (bounded retries; must make strict progress and
        // finish cleanly without ever hanging).
        let mut passes = 1_usize;
        while staging_path.exists() {
            assert!(passes < 10, "bounded retries must converge");
            match cleanup_legacy_staging_mounts_bounded(&vroot, &pod, None, 2, 2) {
                Ok(()) => break,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::Volume);
                    assert!(e.detail().contains("retry"), "{}", e.detail());
                }
            }
            passes += 1;
        }
        assert!(!staging_path.exists(), "converged and removed staging dir");

        std::fs::remove_dir_all(&base).ok();
    }

    /// Astra P07-REBASE2 P1: the shutdown sweep
    /// ([`PodRuntime::unstage_all_staging_mounts`]) must drain every legacy
    /// staging tree in ONE call, not just the first bounded batch per pod.
    /// Staging-only orphans (no sandbox, no rootfs marker) are in neither
    /// shutdown inventory, so nothing would retry them. Pod A has one
    /// container with `MAX_LEGACY_STAGING_SLOTS + 1` slots; pod B has
    /// `MAX_LEGACY_STAGING_CONTAINERS + 1` containers. A host source outside
    /// the volume root keeps its sentinel.
    #[tokio::test]
    async fn shutdown_sweep_drains_legacy_staging_beyond_one_bounded_batch() {
        use std::os::unix::fs::PermissionsExt as _;

        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-drain-unit-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("pods");
        let source = base.join("host-source");
        std::fs::create_dir_all(&vroot).expect("vroot");
        std::fs::create_dir_all(&source).expect("source");
        std::fs::write(source.join("keep.txt"), b"keep\n").expect("sentinel");
        let private = |p: &Path| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        };
        private(&base);
        private(&vroot);
        let seed = |pod: &str, containers: usize, slots: usize| -> PathBuf {
            let pod_dir = vroot.join(pod);
            std::fs::create_dir_all(&pod_dir).expect("pod dir");
            private(&pod_dir);
            let staging = pod_dir.join(LEGACY_STAGING_DIR);
            let stage = PrivateDir::open_root(&staging, true)
                .expect("open_root")
                .expect("created");
            for c in 0..containers {
                let cdir = stage
                    .child(&format!("c-{c}"), true)
                    .expect("child")
                    .expect("created");
                for slot in 0..slots {
                    let sp = cdir.path().join(slot.to_string());
                    std::fs::create_dir(&sp).expect("slot");
                    private(&sp);
                }
            }
            staging
        };
        let staging_a = seed("pod-drain-a", 1, MAX_LEGACY_STAGING_SLOTS + 1);
        let staging_b = seed("pod-drain-b", MAX_LEGACY_STAGING_CONTAINERS + 1, 1);
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: base.join("absent.sock"),
            state_dir: base.clone(),
            volume_root: Some(vroot.clone()),
            ..RtRuntimeConfig::default()
        });
        rt.unstage_all_staging_mounts()
            .await
            .expect("one shutdown sweep drains every legacy staging tree");
        assert!(
            !staging_a.exists(),
            "pod A staging (257 slots) fully drained"
        );
        assert!(
            !staging_b.exists(),
            "pod B staging (257 containers) fully drained"
        );
        assert!(
            vroot.join("pod-drain-a").is_dir(),
            "pod dir itself is left alone"
        );
        assert_eq!(
            std::fs::read(source.join("keep.txt")).expect("sentinel"),
            b"keep\n",
            "host source untouched"
        );
        rt.unstage_all_staging_mounts()
            .await
            .expect("idempotent repeat");
        std::fs::remove_dir_all(&base).ok();
    }

    /// The drain's pass cap reports a still-incomplete tree as a retryable
    /// `ErrorKind::Volume` (never loops forever) and a later drain finishes it.
    #[test]
    fn drain_legacy_staging_pass_cap_is_retryable_and_converges() {
        use std::os::unix::fs::PermissionsExt as _;

        let base =
            std::env::temp_dir().join(format!("rk-kubelet-rt-drain-cap-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let vroot = base.join("pods");
        let pod = PodUid::new("pod-drain-cap").expect("uid");
        let pod_dir = vroot.join(pod.as_str());
        std::fs::create_dir_all(&pod_dir).expect("pod dir");
        for d in [&base, &vroot, &pod_dir] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let staging = pod_dir.join(LEGACY_STAGING_DIR);
        let stage = PrivateDir::open_root(&staging, true)
            .expect("open_root")
            .expect("created");
        for c in 0..3 {
            let cdir = stage
                .child(&format!("c-{c}"), true)
                .expect("child")
                .expect("created");
            for slot in 0..3 {
                std::fs::create_dir(cdir.path().join(slot.to_string())).expect("slot");
            }
        }
        drop(stage);
        // 9 slots, 1 container x 1 slot per pass: 2 passes cannot finish.
        let e = drain_legacy_staging_mounts_bounded(&vroot, &pod, 1, 1, 2)
            .expect_err("capped drain incomplete");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(e.detail().contains("after 2 passes"), "{}", e.detail());
        assert!(staging.exists());
        drain_legacy_staging_mounts_bounded(&vroot, &pod, 1, 1, 64).expect("converges");
        assert!(!staging.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    /// B2 (Astra R3 P0, privileged kernel test; FAILS rather than skips under
    /// `RK_REQUIRE_PRIVILEGED=1`):
    /// 0. Foreign pod tree (containing its own `rustkube-rt-staging/<cid>`
    ///    with both a mounted legacy slot `0` and a plain slot `1` plus a
    ///    sentinel) bind-mounted at `<volume_root>/<pod_uid>` is refused by
    ///    the `volume_root -> <pod_uid>` mount-ID boundary check BEFORE
    ///    enumerating; the foreign pod tree's sentinel, mounted slot, and
    ///    plain slot all survive untouched.
    /// 1. Foreign bind mount at `rustkube-rt-staging` (matching owner/0700) is
    ///    refused by mount-ID boundary check BEFORE enumerating; both the
    ///    foreign mount and its sentinel file survive untouched.
    /// 2. Foreign bind mount at `rustkube-rt-staging/<cid>` (matching owner/0700)
    ///    is refused by mount-ID boundary check BEFORE enumerating; both the
    ///    foreign mount and its sentinel file survive untouched.
    /// 3. Genuine attached legacy slot seeded directly in the private test ns
    ///    at `<volume_root>/<pod>/rustkube-rt-staging/<cid>/0` fails `rmdir`
    ///    with `EBUSY` before cleanup, is detached and removed by the upgraded
    ///    `Inner::release_pod_rootfs` (and idempotent on repeat), removes
    ///    `rustkube-rt-staging` via verified parent fd so `remove_dir_all(&pod_dir)`
    ///    succeeds, and leaves the host source sentinel untouched.
    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn legacy_pre_upgrade_staging_mount_is_detached_on_pod_delete_without_touching_source() {
        use std::process::{Command, Stdio};

        const INNER: &str = "RK_KUBELET_RT_TEST_B2_LEGACY_STAGE_INNER";
        const NAME: &str = "tests::legacy_pre_upgrade_staging_mount_is_detached_on_pod_delete_without_touching_source";

        if std::env::var_os(INNER).is_some() {
            use std::os::unix::fs::PermissionsExt as _;

            use rk_mount::rustix::mount::{
                MountPropagationFlags, UnmountFlags, mount_bind, mount_bind_recursive,
                mount_change, unmount,
            };

            mount_change(
                "/",
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("privatize mount namespace");

            let base = std::env::temp_dir()
                .join(format!("rk-kubelet-rt-b2-kernel-{}", std::process::id()));
            std::fs::remove_dir_all(&base).ok();
            let vroot = base.join("pods");
            let state = base.join("state");
            let host_src = base.join("host-src");
            let foreign_pod = base.join("foreign-pod");
            let foreign_slot_src = base.join("foreign-slot-src");
            let foreign_root = base.join("foreign-root");
            let foreign_ctr = base.join("foreign-ctr");
            let pod = PodUid::new("pod-pre-upgrade").expect("pod uid");
            let cid = ContainerId::new("ctr-pre-0").expect("cid");
            let pod_dir = vroot.join(pod.as_str());
            let foreign_pod_staging = foreign_pod.join(LEGACY_STAGING_DIR);
            let foreign_pod_ctr = foreign_pod_staging.join(cid.as_str());
            let foreign_pod_slot0 = foreign_pod_ctr.join("0");
            let foreign_pod_slot1 = foreign_pod_ctr.join("1");
            for d in [
                &pod_dir,
                &state,
                &host_src,
                &foreign_slot_src,
                &foreign_pod_slot0,
                &foreign_pod_slot1,
                &foreign_root,
                &foreign_ctr,
            ] {
                std::fs::create_dir_all(d).expect("mkdir");
            }
            for d in [
                &base,
                &vroot,
                &pod_dir,
                &foreign_pod,
                &foreign_pod_staging,
                &foreign_pod_ctr,
                &foreign_root,
                &foreign_ctr,
            ] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            }
            let sentinel = host_src.join("sentinel.txt");
            let foreign_pod_sentinel = foreign_pod.join("foreign-pod-sentinel.txt");
            let foreign_slot_sentinel = foreign_slot_src.join("slot-sentinel.txt");
            let foreign_root_sentinel = foreign_root.join("foreign-root-sentinel.txt");
            let foreign_ctr_sentinel = foreign_ctr.join("foreign-ctr-sentinel.txt");
            std::fs::write(&sentinel, b"must-survive\n").expect("write sentinel");
            std::fs::write(&foreign_pod_sentinel, b"foreign-pod-intact\n")
                .expect("write foreign pod sentinel");
            std::fs::write(&foreign_slot_sentinel, b"foreign-slot-intact\n")
                .expect("write foreign slot sentinel");
            std::fs::write(&foreign_root_sentinel, b"foreign-root-intact\n")
                .expect("write foreign root sentinel");
            std::fs::write(&foreign_ctr_sentinel, b"foreign-ctr-intact\n")
                .expect("write foreign ctr sentinel");

            let rt = RtPodRuntime::new(RtRuntimeConfig {
                socket: state.join("unused.sock"),
                state_dir: state.clone(),
                volume_root: Some(vroot.clone()),
                ..RtRuntimeConfig::default()
            });
            let staging_root = pod_dir.join(LEGACY_STAGING_DIR);

            // 0. Foreign pod tree (holding its own `rustkube-rt-staging/<cid>/{0,1}`)
            //    recursively bind-mounted AT `<volume_root>/<pod_uid>`: inside
            //    `foreign_pod`, `<pod_uid>`, `rustkube-rt-staging`, and `<cid>` all
            //    share the same mount ID, so only the `volume_root -> <pod_uid>`
            //    mount-ID check blocks cleanup from unlinking the other pod's slots.
            mount_bind(&foreign_slot_src, &foreign_pod_slot0)
                .expect("bind foreign pod legacy slot 0");
            mount_change(
                &foreign_pod_slot0,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("private foreign pod slot 0");
            mount_bind_recursive(&foreign_pod, &pod_dir)
                .expect("recursively bind foreign pod tree at pod_uid");
            mount_change(
                &pod_dir,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("private foreign pod bind");
            for res in [
                cleanup_legacy_staging_mounts(&vroot, &pod, Some(&cid)),
                rt.inner.release_pod_rootfs(&pod, &[cid]),
            ] {
                let e = res.expect_err("foreign bind at pod_uid must be refused");
                assert_eq!(e.kind(), ErrorKind::Volume);
                assert!(
                    e.detail().contains("mount boundary"),
                    "expected mount-boundary refusal at pod_uid: {}",
                    e.detail()
                );
            }
            assert_eq!(
                std::fs::read_to_string(&foreign_pod_sentinel).expect("foreign pod sentinel"),
                "foreign-pod-intact\n"
            );
            assert!(
                foreign_pod_slot1.is_dir(),
                "foreign pod plain slot 1 must not be unlinked"
            );
            assert!(
                foreign_pod_slot0.join("slot-sentinel.txt").is_file(),
                "foreign pod attached slot 0 must stay mounted and intact"
            );
            assert_eq!(
                std::fs::read_to_string(&foreign_slot_sentinel).expect("foreign slot sentinel"),
                "foreign-slot-intact\n"
            );
            unmount(&pod_dir, UnmountFlags::DETACH).expect("detach foreign pod test bind");
            unmount(&foreign_pod_slot0, UnmountFlags::DETACH)
                .expect("detach foreign pod slot 0 test bind");

            // 1. Foreign 0700 directory bind-mounted AT `rustkube-rt-staging`:
            //    mount-ID change must be refused BEFORE enumerating or unlinking.
            std::fs::create_dir(&staging_root).expect("mkdir staging_root");
            std::fs::set_permissions(&staging_root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod staging_root");
            mount_bind(&foreign_root, &staging_root).expect("bind foreign at staging root");
            mount_change(
                &staging_root,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("private foreign root bind");
            let e = rt
                .inner
                .release_pod_rootfs(&pod, &[])
                .expect_err("foreign bind at staging root must be refused");
            assert_eq!(e.kind(), ErrorKind::Volume);
            assert!(
                e.detail().contains("mount boundary"),
                "expected mount-boundary refusal: {}",
                e.detail()
            );
            assert_eq!(
                std::fs::read_to_string(&foreign_root_sentinel).expect("foreign root sentinel"),
                "foreign-root-intact\n"
            );
            assert!(
                staging_root.join("foreign-root-sentinel.txt").is_file(),
                "foreign mount at staging root remained mounted and untouched"
            );
            unmount(&staging_root, UnmountFlags::DETACH).expect("detach foreign root test bind");

            // 2. Foreign 0700 directory bind-mounted AT `rustkube-rt-staging/<cid>`:
            //    mount-ID change must be refused BEFORE enumerating or unlinking.
            let ctr_dir = staging_root.join(cid.as_str());
            std::fs::create_dir(&ctr_dir).expect("mkdir ctr_dir");
            std::fs::set_permissions(&ctr_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod ctr_dir");
            mount_bind(&foreign_ctr, &ctr_dir).expect("bind foreign at container dir");
            mount_change(
                &ctr_dir,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("private foreign ctr bind");
            let e = cleanup_legacy_staging_mounts(&vroot, &pod, Some(&cid))
                .expect_err("foreign bind at container dir must be refused");
            assert_eq!(e.kind(), ErrorKind::Volume);
            assert!(
                e.detail().contains("mount boundary"),
                "expected mount-boundary refusal: {}",
                e.detail()
            );
            let e = rt
                .inner
                .release_pod_rootfs(&pod, &[cid])
                .expect_err("pod sweep must also refuse foreign bind at container dir");
            assert_eq!(e.kind(), ErrorKind::Volume);
            assert!(
                e.detail().contains("mount boundary"),
                "expected mount-boundary refusal: {}",
                e.detail()
            );
            assert_eq!(
                std::fs::read_to_string(&foreign_ctr_sentinel).expect("foreign ctr sentinel"),
                "foreign-ctr-intact\n"
            );
            assert!(
                ctr_dir.join("foreign-ctr-sentinel.txt").is_file(),
                "foreign mount at container dir remained mounted and untouched"
            );
            unmount(&ctr_dir, UnmountFlags::DETACH).expect("detach foreign ctr test bind");

            // 3. Seed a genuine attached legacy slot directly in the private
            //    test mount namespace (`<vroot>/<pod>/rustkube-rt-staging/<cid>/0`).
            let staged_path = ctr_dir.join("0");
            std::fs::create_dir(&staged_path).expect("mkdir slot 0");
            mount_bind(&host_src, &staged_path).expect("attach legacy hostPath slot bind");
            mount_change(
                &staged_path,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .expect("private legacy slot bind");

            let staged_str = staged_path.to_string_lossy().into_owned();
            let mi_before = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
            assert!(
                mi_before.contains(&staged_str),
                "legacy staged bind must be active before cleanup: {staged_str}"
            );
            assert!(
                staged_path.join("sentinel.txt").is_file(),
                "sentinel visible through staged bind"
            );
            // Attempting to remove the mounted slot directly fails with EBUSY
            // (the exact failure mode that previously hung pod deletion).
            let busy = std::fs::remove_dir(&staged_path).expect_err("mounted slot must fail EBUSY");
            assert_eq!(
                busy.raw_os_error(),
                Some(rk_mount::rustix::io::Errno::BUSY.raw_os_error()),
                "expected EBUSY on mounted slot: {busy}"
            );

            // Upgraded kubelet adapter tears down the pre-upgrade pod.
            rt.inner
                .release_pod_rootfs(&pod, &[cid])
                .expect("upgraded release_pod_rootfs must detach legacy staging mount");
            // Idempotent repeat.
            rt.inner
                .release_pod_rootfs(&pod, &[])
                .expect("repeat release_pod_rootfs must be idempotent");

            let mi_after = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
            assert!(
                !mi_after.contains(&staged_str),
                "legacy staged bind must be gone from mountinfo after cleanup: {staged_str}"
            );
            assert!(
                !staging_root.exists(),
                "emptied rustkube-rt-staging directory must be removed"
            );
            // Pod directory deletion now completes cleanly without EBUSY.
            std::fs::remove_dir_all(&pod_dir).expect("pod dir deletion must succeed");
            // Host source and its sentinel file survived completely untouched.
            assert_eq!(
                std::fs::read_to_string(&sentinel).expect("sentinel survived"),
                "must-survive\n"
            );
            std::fs::remove_dir_all(&base).ok();
            return;
        }

        if !rustix::process::geteuid().is_root() {
            assert!(
                std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
                "RK_REQUIRE_PRIVILEGED is set but test is not running as root"
            );
            return;
        }
        let out = Command::new("unshare")
            .args(["-m", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .expect("spawn unshare -m");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "unshare -m inner run failed ({}):\n{text}",
            out.status
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unsupported_shapes_are_rejected_explicitly() {
        let mut cfg = container_cfg();
        cfg.mounts.push(Mount {
            host_path: PathBuf::from("/var/lib/kubelet/pods/x/volumes/data"),
            root: None,
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: true,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: Default::default(),
        });
        let e = container_spec(&cfg).expect_err("unpinned mount");
        assert_eq!(e.kind(), ErrorKind::Volume, "unpinned mounts fail closed");

        cfg.mounts.clear();
        cfg.id = "../escape".to_owned();
        assert_eq!(
            container_spec(&cfg).expect_err("id").kind(),
            ErrorKind::Invalid
        );

        // B4: `hostNetwork` is forwarded (never `Unsupported`) …
        let mut sb = SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            hostname: "web-0".to_owned(),
            host_network: true,
            ..SandboxConfig::default()
        };
        let spec = sandbox_spec(&sb).expect("hostNetwork sandbox");
        assert!(spec.host_network && !spec.share_pid);
        assert_eq!(spec.hostname, "web-0");
        sb.host_network = false;
        assert!(!sandbox_spec(&sb).expect("pod-network sandbox").host_network);
        // … but never combined with `hostUsers: false` (KEP-127).
        sb.host_network = true;
        sb.user_namespace_required = true;
        assert_eq!(
            sandbox_spec(&sb)
                .expect_err("hostNetwork + hostUsers")
                .kind(),
            ErrorKind::Config
        );
        let sb_default_host = SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            name: "host-pod".to_owned(),
            hostname: "host-pod".to_owned(),
            host_network: true,
            ..SandboxConfig::default()
        };
        let mapped = sandbox_spec(&sb_default_host).expect("hostNetwork supported");
        assert!(mapped.host_network);
        assert!(
            mapped.hostname.is_empty(),
            "hostNetwork pod without explicit hostname preserves host hostname"
        );
        let sb_custom = SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            name: "host-pod".to_owned(),
            hostname: "custom-host".to_owned(),
            host_network: true,
            ..SandboxConfig::default()
        };
        let mapped_custom = sandbox_spec(&sb_custom).expect("hostNetwork with custom hostname");
        assert!(mapped_custom.host_network);
        assert_eq!(mapped_custom.hostname, "custom-host");
        // `kubectl debug node/…` / `--copy-to`: `hostPID`, `hostIPC` and
        // `shareProcessNamespace` are forwarded verbatim …
        for (host_pid, host_ipc, share_pid) in [
            (true, false, false),
            (false, true, false),
            (true, true, false),
            (false, false, true),
            (false, true, true),
        ] {
            let sb = SandboxConfig {
                pod_uid: "uid-hp".to_owned(),
                hostname: "dbg".to_owned(),
                host_pid,
                host_ipc,
                share_pid,
                ..SandboxConfig::default()
            };
            let spec = sandbox_spec(&sb).expect("host pid/ipc / shared pid sandbox");
            assert_eq!(
                (spec.host_pid, spec.host_ipc, spec.share_pid),
                (host_pid, host_ipc, share_pid)
            );
        }
        // … but `hostPID` + `shareProcessNamespace` and `hostPID` /
        // `hostIPC` + `hostUsers: false` fail closed before any launch.
        let both = SandboxConfig {
            pod_uid: "uid-hp".to_owned(),
            hostname: "dbg".to_owned(),
            host_pid: true,
            share_pid: true,
            ..SandboxConfig::default()
        };
        let e = sandbox_spec(&both).expect_err("hostPID + shareProcessNamespace");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.to_string().contains("hostPID"), "{e}");
        for (host_pid, host_ipc, field) in [(true, false, "hostPID"), (false, true, "hostIPC")] {
            let sb = SandboxConfig {
                pod_uid: "uid-hp".to_owned(),
                hostname: "dbg".to_owned(),
                host_pid,
                host_ipc,
                user_namespace_required: true,
                user_ns: Some(rk_kubelet::runtime::UserNsMapping {
                    host_start: 65_536,
                    length: 65_536,
                }),
                ..SandboxConfig::default()
            };
            let e = sandbox_spec(&sb).expect_err("host namespace + hostUsers: false");
            assert_eq!(e.kind(), ErrorKind::Config);
            assert!(e.to_string().contains(field), "{e}");
            // The pre-adoption check never relaxes it either.
            let unmapped = SandboxConfig {
                user_ns: None,
                ..sb
            };
            let rt = RtPodRuntime::new(RtRuntimeConfig::default());
            assert!(rt.check_sandbox(&unmapped).is_err(), "{field}");
        }
        // A `hostIPC` sandbox owns no IPC namespace: IPC sysctls are refused.
        let ipc_sysctl = SandboxConfig {
            pod_uid: "uid-hp".to_owned(),
            hostname: "dbg".to_owned(),
            host_ipc: true,
            sysctls: vec![("kernel.shm_rmid_forced".to_owned(), "1".to_owned())],
            ..SandboxConfig::default()
        };
        let e = sandbox_spec(&ipc_sysctl).expect_err("ipc sysctl with hostIPC");
        assert!(e.to_string().contains("host IPC"), "{e}");
        let sb = SandboxConfig {
            pod_uid: "bad/uid".to_owned(),
            ..SandboxConfig::default()
        };
        assert_eq!(
            sandbox_spec(&sb).expect_err("uid").kind(),
            ErrorKind::Invalid
        );
        // Astra R2 P1-1: `hostUsers: false` fails closed before any launch.
        let sb = SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            user_namespace_required: true,
            ..SandboxConfig::default()
        };
        let e = sandbox_spec(&sb).expect_err("hostUsers: false");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.to_string().contains("hostUsers"), "{e}");
        let sb = SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            ..SandboxConfig::default()
        };
        assert!(
            sandbox_spec(&sb).is_ok(),
            "host user namespace pods still run"
        );
    }

    /// Astra R3 P1-2 + KEP-127: `hostUsers: false` without an allocated mapping
    /// (or with an invalid / non-contiguous mapping) fails closed with `Config`
    /// before the supervisor is contacted, while a valid contiguous mapping
    /// forwards to `SandboxSpec::user_ns`.
    #[test]
    fn sandbox_spec_refuses_pod_user_namespaces() {
        let valid_mapping = rk_kubelet::runtime::UserNamespaceMapping {
            uids: vec![rk_kubelet::runtime::IdMapping {
                host_id: 131_072,
                container_id: 0,
                length: 65_536,
            }],
            gids: vec![rk_kubelet::runtime::IdMapping {
                host_id: 131_072,
                container_id: 0,
                length: 65_536,
            }],
        };
        let invalid_mapping = rk_kubelet::runtime::UserNamespaceMapping {
            uids: vec![rk_kubelet::runtime::IdMapping {
                host_id: 0,
                container_id: 0,
                length: 65_536,
            }],
            gids: vec![rk_kubelet::runtime::IdMapping {
                host_id: 131_072,
                container_id: 0,
                length: 65_536,
            }],
        };
        // Required with no mapping or invalid mapping must fail closed.
        for (required, m) in [
            (true, None),
            (true, Some(invalid_mapping.clone())),
            (false, Some(invalid_mapping)),
        ] {
            let sb = SandboxConfig {
                pod_uid: "uid-1".to_owned(),
                user_namespace_required: required,
                user_namespace: m,
                ..SandboxConfig::default()
            };
            let e = sandbox_spec(&sb).expect_err("invalid or missing userns mapping");
            assert_eq!(e.kind(), ErrorKind::Config, "{e}");
            assert!(e.detail().contains("hostUsers: false"), "{e}");
        }
        // Valid contiguous mapping forwards to `SandboxSpec::user_ns`.
        let ok = sandbox_spec(&SandboxConfig {
            pod_uid: "uid-1".to_owned(),
            user_namespace_required: true,
            user_namespace: Some(valid_mapping),
            ..SandboxConfig::default()
        })
        .expect("valid contiguous userns mapping");
        assert_eq!(
            ok.user_ns,
            Some(RtUserNsMapping {
                host_start: 131_072,
                length: 65_536,
            })
        );
        assert!(
            sandbox_spec(&SandboxConfig {
                pod_uid: "uid-1".to_owned(),
                ..SandboxConfig::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn sandbox_spec_serves_only_native_runtime_handlers() {
        for h in ["", "runc", "test-handler"] {
            let sb = SandboxConfig {
                pod_uid: "uid-1".to_owned(),
                runtime_handler: h.to_owned(),
                ..SandboxConfig::default()
            };
            assert!(sandbox_spec(&sb).is_ok(), "native handler {h:?}");
        }
        for h in ["kata", "cri:/run/containerd/containerd.sock", "RUNC", " "] {
            let sb = SandboxConfig {
                pod_uid: "uid-1".to_owned(),
                runtime_handler: h.to_owned(),
                ..SandboxConfig::default()
            };
            let e = sandbox_spec(&sb).expect_err("foreign handler");
            assert_eq!(e.kind(), ErrorKind::Config, "{h:?}");
            assert!(
                e.detail()
                    .contains(&format!("no runtime for {h:?} is configured")),
                "{}",
                e.detail()
            );
        }
    }

    #[tokio::test]
    async fn rt_pod_runtime_rejects_unknown_handlers_before_contacting_the_runtime() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-h-{}", std::process::id()));
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let kata = SandboxConfig {
            pod_uid: "uid-k".to_owned(),
            runtime_handler: "kata".to_owned(),
            ..SandboxConfig::default()
        };
        // Config (fail closed), not the Runtime error of the absent socket.
        let e = rt.create_sandbox(&kata).await.expect_err("kata");
        assert_eq!(e.kind(), ErrorKind::Config, "{}", e.detail());
        assert!(
            e.detail().contains("no runtime for \"kata\""),
            "{}",
            e.detail()
        );
        // Native handlers pass validation and reach the (absent) runtime.
        for h in ["", "runc", "test-handler"] {
            let native = SandboxConfig {
                runtime_handler: h.to_owned(),
                ..kata.clone()
            };
            let e = rt.create_sandbox(&native).await.expect_err("no supervisor");
            assert_ne!(e.kind(), ErrorKind::Config, "{h:?}: {}", e.detail());
        }
        // Astra R3 P1-2: `hostUsers: false` fails closed (Config) before
        // the (absent) supervisor is contacted.
        let userns = SandboxConfig {
            runtime_handler: String::new(),
            user_namespace_required: true,
            ..kata.clone()
        };
        let e = rt
            .create_sandbox(&userns)
            .await
            .expect_err("hostUsers: false");
        assert_eq!(e.kind(), ErrorKind::Config, "{}", e.detail());
        assert!(e.detail().contains("hostUsers: false"), "{}", e.detail());
        assert!(rt.runtime_handler_matches("", "runc"));
        assert!(rt.runtime_handler_matches("runc", ""));
        assert!(rt.runtime_handler_matches("test-handler", "runc"));
        assert!(!rt.runtime_handler_matches("", "kata"));
        drop(rt);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// F340-R4-9: rt's synthesized start failure renders as containerd's
    /// `StartError` / 128; a real exit 128 stays `Error`.
    #[test]
    fn f340_r4_9_a_synthesized_start_failure_is_start_error() {
        let exit = |via| ExitInfo {
            code: 128,
            signal: 0,
            reason: ExitReason::Error,
            via,
            oom_kills: 0,
            finished_ns: 3,
        };
        assert_eq!(
            container_exit(&exit(ExitVia::Synthesized)).reason,
            "StartError"
        );
        assert_eq!(
            container_exit(&exit(ExitVia::PidfdInfoExit)).reason,
            "Error"
        );
    }

    #[test]
    fn status_mapping_recovers_attempt_and_exit() {
        let cfg = container_cfg();
        let st = ContainerStatus {
            id: cid(&cfg.id).expect("id"),
            pod_uid: pod_uid(&cfg.pod_uid).expect("uid"),
            name: "app".to_owned(),
            state: ContainerState::Exited,
            pid: 0,
            created_ns: 1,
            started_ns: 2,
            exit: Some(ExitInfo {
                code: 137,
                signal: 9,
                reason: ExitReason::OomKilled,
                via: ExitVia::PidfdInfoExit,
                oom_kills: 1,
                finished_ns: 3,
            }),
            log_path: String::new(),
            log_incomplete: false,
            logs_drained: Some(true),
        };
        let info = container_info(&st);
        assert_eq!(info.logs_drained, Some(true));
        assert_eq!(info.attempt, 3);
        assert_eq!(info.state, ContainerRunState::Exited);
        let exit = info.exit.expect("exit");
        assert_eq!(
            (exit.code, exit.signal, exit.reason.as_str()),
            (137, 9, "OOMKilled")
        );
        assert_eq!(exit.finished_ns, 3);
    }

    #[test]
    fn events_map_container_ids_back_to_pods() {
        let mut owners = HashMap::new();
        let cfg = container_cfg();
        let spec = container_spec(&cfg).expect("spec");
        let id = spec.id.expect("id");
        assert!(map_event(&EventKind::ContainerCreated(Box::new(spec)), &mut owners).is_none());
        let ev = map_event(&EventKind::ContainerStarted { id, pid: 42 }, &mut owners).expect("ev");
        assert_eq!(ev.kind, RuntimeEventKind::ContainerStarted);
        assert_eq!(ev.pod_uid, cfg.pod_uid);
        assert_eq!(ev.container_id, cfg.id);
        let ev = map_event(&EventKind::ContainerRemoved(id), &mut owners).expect("ev");
        assert_eq!(ev.kind, RuntimeEventKind::ContainerRemoved);
        assert!(owners.is_empty());
        let ev = map_event(&EventKind::ContainerStarted { id, pid: 1 }, &mut owners).expect("ev");
        assert_eq!(
            ev.kind,
            RuntimeEventKind::ResyncAll,
            "unknown owner → resync"
        );
        let uid = pod_uid(&cfg.pod_uid).expect("uid");
        let ev = map_event(&EventKind::SandboxRemoved(uid), &mut owners).expect("ev");
        assert_eq!(
            (ev.kind, ev.pod_uid.as_str()),
            (RuntimeEventKind::SandboxChanged, cfg.pod_uid.as_str())
        );
    }

    #[test]
    fn grace_is_saturated_and_netns_follows_run_dir() {
        assert_eq!(grace_ms(Duration::from_secs(30)), 30_000);
        assert_eq!(grace_ms(Duration::from_secs(u64::MAX)), u32::MAX);
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            run_dir: PathBuf::from("/run/rk-test"),
            ..RtRuntimeConfig::default()
        });
        assert_eq!(
            rt.sandbox_netns("uid-1"),
            PathBuf::from("/run/rk-test/sandboxes/uid-1/net")
        );
        assert_eq!(rt.config().socket, PathBuf::from("/run/rustkube/rt.sock"));
    }

    /// Astra R2: before anything is prepared, the adapter re-authorizes a
    /// propagating mount against the sandbox rustkube-rt itself recorded
    /// (its real `hostUsers: false` state, never the request); a runtime
    /// that cannot be asked fails closed with no rootfs prepared.
    #[tokio::test]
    async fn propagating_mounts_are_authorized_against_the_rt_sandbox() {
        use rk_mount::MountPropagation as P;
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-sbprop-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let vol = dir.join("vol");
        std::fs::create_dir_all(&vol).expect("volume dir");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let mut cfg = container_cfg();
        cfg.security.privileged = true;
        cfg.image.layers = vec![dir.join("layer")];
        cfg.mounts = vec![Mount {
            host_path: vol.clone(),
            root: Some(pin_dir(&vol)),
            sub_path: String::new(),
            container_path: "/plugins".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: true,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: P::HostToContainer,
        }];
        let e = rt
            .create_container(&cfg)
            .await
            .expect_err("no sandbox record");
        assert!(
            e.detail()
                .starts_with("rustkube-rt mountPropagation: connect ")
                && e.detail()
                    .contains(&dir.join("absent.sock").display().to_string()),
            "{}",
            e.detail()
        );
        let id = cid(&cfg.id).expect("id");
        assert!(
            !dir.join("containers").join(id.as_str()).exists(),
            "nothing prepared"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn missing_socket_surfaces_a_runtime_error_and_events_are_taken_once() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-{}", std::process::id()));
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let e = rt.list_sandboxes().await.expect_err("no supervisor");
        assert!(
            e.detail().contains("rustkube-rt list sandboxes"),
            "{}",
            e.detail()
        );
        // Removing an unknown container still fails cleanly (no socket).
        assert!(rt.remove_container("k0-0").await.is_err());
        assert!(rt.take_events().is_some());
        assert!(rt.take_events().is_none());
        drop(rt);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn leaked_rootfs_is_found_by_pod_uid_and_released_without_runtime_records() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-leak-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let inner = &rt.inner;
        let (pod_a, pod_b) = (
            PodUid::new("pod-a").expect("uid"),
            PodUid::new("pod-b").expect("uid"),
        );
        let ids: Vec<ContainerId> = ["ka-0", "ka-1", "kb-0"]
            .iter()
            .map(|s| ContainerId::new(s).expect("id"))
            .collect();
        for (id, pod) in ids.iter().zip([&pod_a, &pod_a, &pod_b]) {
            inner.track_rootfs(id, pod).expect("track");
            for sub in ["upper/etc", "work", "merged"] {
                std::fs::create_dir_all(inner.container_dir(id).join(sub)).expect("mkdir");
            }
        }
        let mut found: Vec<String> = inner
            .pod_rootfs_dirs(&pod_a)
            .0
            .iter()
            .map(|i| i.as_str().to_owned())
            .collect();
        found.sort();
        assert_eq!(found, vec!["ka-0".to_owned(), "ka-1".to_owned()]);
        // The runtime lists nothing any more (sandbox already removed):
        // the on-disk scan still releases pod-a's rootfs, never pod-b's.
        inner.release_pod_rootfs(&pod_a, &[]).expect("release");
        assert!(inner.pod_rootfs_dirs(&pod_a).0.is_empty());
        let dir_of = |s: &str| inner.container_dir(&ContainerId::new(s).expect("id"));
        assert!(!dir_of("ka-0").exists() && !dir_of("ka-1").exists());
        assert!(dir_of("kb-0").exists(), "other pod untouched");
        // Idempotent.
        inner.release_pod_rootfs(&pod_a, &[]).expect("again");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Astra R1 P1 (rule 6): a completed pod's exited containers have their
    /// writable overlay rootfs (upper layer, work dir, merged mount point)
    /// released at completion, while the rootfs of a still-running / created
    /// container and of other pods is untouched; the runtime records (and
    /// the log files under `--log-root`) are never touched here.
    #[test]
    fn completed_pod_rootfs_is_released_while_records_and_logs_stay() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-done-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        let inner = &rt.inner;
        let (done, other) = (
            PodUid::new("pod-done").expect("uid"),
            PodUid::new("pod-other").expect("uid"),
        );
        let status = |id: &str, pod: &PodUid, state: ContainerState| ContainerStatus {
            id: ContainerId::new(id).expect("id"),
            pod_uid: pod.clone(),
            name: "app".to_owned(),
            state,
            pid: 0,
            created_ns: 1,
            started_ns: 2,
            exit: None,
            log_path: dir
                .join("logs")
                .join(format!("{id}.log"))
                .to_string_lossy()
                .into_owned(),
            log_incomplete: false,
            logs_drained: Some(true),
        };
        let statuses = vec![
            status("kd-0", &done, ContainerState::Exited),
            status("kd-1", &done, ContainerState::Exited),
            status("kd-2", &done, ContainerState::Created),
            status("ko-0", &other, ContainerState::Exited),
        ];
        std::fs::create_dir_all(dir.join("logs")).expect("logs");
        for s in &statuses {
            inner.track_rootfs(&s.id, &s.pod_uid).expect("track");
            for sub in ["upper/var/data", "work", "merged"] {
                std::fs::create_dir_all(inner.container_dir(&s.id).join(sub)).expect("mkdir");
            }
            std::fs::write(&s.log_path, b"log line\n").expect("log");
        }
        inner
            .release_exited_rootfs_of(&done, &statuses)
            .expect("release");
        let dir_of = |s: &str| inner.container_dir(&ContainerId::new(s).expect("id"));
        for id in ["kd-0", "kd-1"] {
            assert!(!dir_of(id).exists(), "{id}: upper/work/merged released");
        }
        assert!(
            dir_of("kd-2").join("upper").exists(),
            "non-exited container keeps its rootfs"
        );
        assert!(dir_of("ko-0").join("upper").exists(), "other pod untouched");
        for s in &statuses {
            assert!(
                Path::new(&s.log_path).exists(),
                "{}: logs stay readable",
                s.id.as_str()
            );
        }
        // Idempotent; the later sandbox removal still finds the leftovers.
        inner
            .release_exited_rootfs_of(&done, &statuses)
            .expect("again");
        let mut left: Vec<String> = inner
            .pod_rootfs_dirs(&done)
            .0
            .iter()
            .map(|i| i.as_str().to_owned())
            .collect();
        left.sort();
        assert_eq!(left, vec!["kd-2".to_owned()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R3 P1.5: a crash after the runtime sandbox *and* the volumes were
    /// already removed leaves only the overlay rootfs with its `pod-uid`
    /// marker: the startup orphan inventory still reports that UID, and
    /// `remove_sandbox` (runtime record already gone) releases it.
    #[tokio::test]
    async fn marker_only_leaked_rootfs_is_in_the_orphan_inventory() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-inv-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        assert!(
            rt.list_leaked_pod_uids()
                .await
                .expect("inv")
                .pod_uids
                .is_empty()
        );
        let pod = PodUid::new("pod-leaked").expect("uid");
        for id in ["kl-0", "kl-1"] {
            let id = ContainerId::new(id).expect("id");
            rt.inner.track_rootfs(&id, &pod).expect("track");
            std::fs::create_dir_all(rt.inner.container_dir(&id).join("upper")).expect("mkdir");
        }
        // A garbage marker never yields a bogus UID.
        let junk = rt.inner.containers_root().join("junk");
        std::fs::create_dir_all(&junk).expect("mkdir");
        std::fs::write(junk.join(ROOTFS_POD_MARKER), "../../etc").expect("junk");
        assert_eq!(
            rt.list_leaked_pod_uids().await.expect("inv").pod_uids,
            vec!["pod-leaked".to_owned()]
        );
        rt.inner.release_pod_rootfs(&pod, &[]).expect("release");
        assert!(
            rt.list_leaked_pod_uids()
                .await
                .expect("inv")
                .pod_uids
                .is_empty()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// P1-6 (first-pod R2): with `rustkube-rt` dead (no socket), a live
    /// pod's on-host state is found and released WITHOUT the runtime:
    /// sandbox dir (netns pins) listed + removed, rootfs released, pod
    /// cgroup tree removed; other pods are untouched; idempotent.
    #[tokio::test]
    async fn offline_teardown_releases_a_pod_without_the_runtime() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-off-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cg = dir.join("cg");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("run/rt.sock"),
            run_dir: dir.join("run"),
            state_dir: dir.join("state"),
            pod_cgroup_parent: Some(cg.clone()),
            ..RtRuntimeConfig::default()
        });
        assert!(rt.list_sandboxes().await.is_err(), "runtime is down");
        assert!(rt.list_offline_pod_uids().await.expect("inv").is_empty());
        for p in ["p1", "p2"] {
            std::fs::create_dir_all(dir.join("run/sandboxes").join(p)).expect("sandbox");
            std::fs::create_dir_all(cg.join(format!("pod-{p}/ctr-a"))).expect("cgroup");
            let id = ContainerId::new(&format!("{p}-c")).expect("id");
            rt.inner
                .track_rootfs(&id, &PodUid::new(p).expect("uid"))
                .expect("track");
        }
        assert_eq!(rt.list_offline_pod_uids().await.expect("inv"), ["p1", "p2"]);
        let hold = || -> TeardownHold { Arc::new(()) };
        rt.kill_pod_offline("p1", hold()).await.expect("kill");
        rt.release_pod_offline("p1", hold()).await.expect("release");
        assert!(!dir.join("run/sandboxes/p1").exists(), "netns pin dir gone");
        assert!(!cg.join("pod-p1").exists(), "pod cgroup removed");
        assert_eq!(
            rt.list_leaked_pod_uids().await.expect("inv").pod_uids,
            ["p2"],
            "p1 rootfs released, p2 untouched"
        );
        assert!(cg.join("pod-p2/ctr-a").is_dir(), "other pod untouched");
        assert_eq!(rt.list_offline_pod_uids().await.expect("inv"), ["p2"]);
        // Idempotent.
        rt.kill_pod_offline("p1", hold()).await.expect("kill again");
        rt.release_pod_offline("p1", hold())
            .await
            .expect("release again");
        // Without a known cgroup parent the offline kill is refused.
        let blind = RtPodRuntime::new(RtRuntimeConfig {
            run_dir: dir.join("run"),
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        assert!(blind.kill_pod_offline("p2", hold()).await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R4 P0-1 (first-pod R5): with the runtime dead and the cgroup root
    /// REPLACED at its path by a foreign tree that also holds
    /// `pod-<uid>/cgroup.kill`, offline teardown works ONLY through the
    /// pinned original root fd: the foreign `cgroup.kill` is never written
    /// and the foreign `pod-<uid>` is never removed, while the pinned pod
    /// cgroup is killed and removed.
    #[tokio::test]
    async fn offline_teardown_uses_the_pinned_cgroup_root_never_its_path() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-pin-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cg = dir.join("cg");
        std::fs::create_dir_all(cg.join("pod-p1/ctr-a")).expect("cgroup");
        std::fs::write(cg.join("pod-p1/cgroup.kill"), b"").expect("kill file");
        let root =
            rustix::fs::open(&cg, pinned_dir_flags(), rustix::fs::Mode::empty()).expect("pin root");
        // The root is replaced at its path by a foreign tree.
        let moved = dir.join("cg-original");
        std::fs::rename(&cg, &moved).expect("rename");
        std::fs::create_dir_all(cg.join("pod-p1/ctr-foreign")).expect("foreign");
        std::fs::write(cg.join("pod-p1/cgroup.kill"), b"").expect("foreign kill");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("run/rt.sock"),
            run_dir: dir.join("run"),
            state_dir: dir.join("state"),
            pod_cgroup_parent: Some(cg.clone()),
            pod_cgroup_root: Some(PinnedDir::new(root)),
            ..RtRuntimeConfig::default()
        });
        let hold = || -> TeardownHold { Arc::new(()) };
        rt.kill_pod_offline("p1", hold()).await.expect("kill");
        assert_eq!(
            std::fs::read(cg.join("pod-p1/cgroup.kill")).expect("read"),
            b"",
            "the foreign cgroup.kill is never written"
        );
        assert_eq!(
            std::fs::read(moved.join("pod-p1/cgroup.kill")).expect("read"),
            b"1",
            "the pinned pod cgroup is killed"
        );
        // On cgroupfs interface files vanish with the directory; emulate.
        std::fs::remove_file(moved.join("pod-p1/cgroup.kill")).expect("rm");
        rt.release_pod_offline("p1", hold()).await.expect("release");
        assert!(!moved.join("pod-p1").exists(), "pinned pod cgroup removed");
        assert!(
            cg.join("pod-p1/ctr-foreign").is_dir(),
            "the foreign pod cgroup is never removed"
        );
        assert_eq!(
            std::fs::read(cg.join("pod-p1/cgroup.kill")).expect("read"),
            b""
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R5 P1-3: offline pod-cgroup release pins `pod-<uid>` and proves the
    /// PINNED directory removed. When `pod-<uid>` is renamed aside and an
    /// empty replacement is put at its name — right before `unlinkat` (so
    /// the replacement is what gets removed) or right after pinning (caught
    /// by the name re-check) — the still-alive pinned directory makes the
    /// release fail instead of reporting completion.
    #[test]
    fn offline_pod_release_refuses_a_swapped_pod_cgroup_name() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-swap-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cg = dir.join("cg");
        let root = |cg: &Path| {
            rustix::fs::open(cg, pinned_dir_flags(), rustix::fs::Mode::empty()).unwrap()
        };
        for stage in [ReleaseStage::BeforeUnlink, ReleaseStage::Pinned] {
            std::fs::remove_dir_all(&cg).ok();
            std::fs::create_dir_all(cg.join("pod-p1/ctr-a")).expect("cgroup");
            let root_fd = root(&cg);
            let mut swapped = false;
            let e = release_pod_cgroup_at(root_fd.as_fd(), "pod-p1", &mut |s| {
                if s == stage {
                    swapped = true;
                    std::fs::rename(cg.join("pod-p1"), cg.join("pod-p1-aside")).expect("aside");
                    std::fs::create_dir(cg.join("pod-p1")).expect("replacement");
                }
            })
            .expect_err("a still-alive pinned pod cgroup is never reported released");
            assert!(swapped, "{stage:?} reached");
            assert!(e.to_string().contains("refusing"), "{stage:?}: {e}");
            assert!(
                cg.join("pod-p1-aside").is_dir(),
                "{stage:?}: the pinned pod cgroup still exists"
            );
            assert!(
                !cg.join("pod-p1-aside/ctr-a").exists(),
                "{stage:?}: its descendants were removed through the pinned fd"
            );
            if stage == ReleaseStage::Pinned {
                assert!(
                    cg.join("pod-p1").is_dir(),
                    "the replacement is never unlinked once the name check fails"
                );
            }
        }
        // Unswapped: removed and confirmed; already gone: Ok.
        std::fs::remove_dir_all(&cg).ok();
        std::fs::create_dir_all(cg.join("pod-p2/ctr-a")).expect("cgroup");
        let root_fd = root(&cg);
        release_pod_cgroup_at(root_fd.as_fd(), "pod-p2", &mut |_| {}).expect("release");
        assert!(!cg.join("pod-p2").exists());
        release_pod_cgroup_at(root_fd.as_fd(), "pod-p2", &mut |_| {}).expect("idempotent");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// RC16FC-07: the `getdents` liveness probe — the only one cgroupfs /
    /// kernfs offers, since they keep `st_nlink == 2` after `rmdir` — sees a
    /// removed pinned directory as removed (rustix reports the `ENOENT` as
    /// end of stream) and a live or renamed-aside one as alive.
    #[test]
    fn getdents_probe_sees_an_rmdired_pinned_directory_as_removed() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-dead-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(dir.join("pod-p1")).expect("dir");
        let pinned = rustix::fs::open(
            dir.join("pod-p1"),
            pinned_dir_flags(),
            rustix::fs::Mode::empty(),
        )
        .expect("pin");
        assert!(
            !getdents_says_removed(pinned.as_fd()).expect("probe"),
            "live"
        );
        std::fs::rename(dir.join("pod-p1"), dir.join("aside")).expect("rename");
        assert!(
            !getdents_says_removed(pinned.as_fd()).expect("probe"),
            "renamed, alive"
        );
        std::fs::remove_dir(dir.join("aside")).expect("rmdir");
        assert!(
            getdents_says_removed(pinned.as_fd()).expect("probe"),
            "rmdir'ed"
        );
        assert!(pinned_dir_is_removed(pinned.as_fd()).expect("probe"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R4 P2-3 / R5 P2-4: an unreadable `pod-uid` marker is surfaced to the
    /// orphan sweep (counted, so it keeps retrying) without hiding the
    /// readable orphans and without failing an unrelated pod's
    /// `remove_sandbox` (its owner is unknown); a marker-less directory is
    /// still skipped.
    #[tokio::test]
    async fn unreadable_rootfs_marker_never_wedges_unrelated_pods_or_hides_readable_orphans() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-bad-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        // A readable orphan and an unrelated (live) pod.
        let orphan = PodUid::new("pod-orphan").expect("uid");
        let orphan_id = ContainerId::new("ko-0").expect("id");
        rt.inner.track_rootfs(&orphan_id, &orphan).expect("track");
        let live = PodUid::new("pod-live").expect("uid");
        let live_id = ContainerId::new("kl-0").expect("id");
        rt.inner.track_rootfs(&live_id, &live).expect("track");
        // Marker-less (half-created) dir: skipped.
        std::fs::create_dir_all(rt.inner.containers_root().join("nomarker")).expect("mkdir");
        let inv = rt.list_leaked_pod_uids().await.expect("inv");
        assert_eq!(
            inv.pod_uids,
            vec!["pod-live".to_owned(), "pod-orphan".to_owned()]
        );
        assert_eq!(inv.unreadable_markers, 0);
        // Unreadable marker (EISDIR stands in for EIO / EACCES).
        let bad = rt.inner.containers_root().join("kbad-0");
        std::fs::create_dir_all(bad.join(ROOTFS_POD_MARKER)).expect("mkdir marker");
        let inv = rt
            .list_leaked_pod_uids()
            .await
            .expect("an unreadable marker never fails the whole inventory");
        assert_eq!(
            inv.pod_uids,
            vec!["pod-live".to_owned(), "pod-orphan".to_owned()],
            "every readable orphan is still reported"
        );
        assert_eq!(
            inv.unreadable_markers, 1,
            "the unreadable one is not forgotten"
        );
        // R3 P1-2a: an unreadable marker the owner index does not attribute
        // may belong to ANY pod, so no pod's teardown can be confirmed while
        // it exists: release fails closed (the pod's own rootfs is still
        // released — every step is attempted).
        let e = rt
            .inner
            .release_pod_rootfs(&live, &[])
            .expect_err("unattributed unreadable marker must fail closed");
        assert!(
            e.to_string().contains("cannot confirm rootfs teardown"),
            "{e}"
        );
        assert!(!rt.inner.container_dir(&live_id).exists());
        assert!(
            bad.exists(),
            "the unknown-owner rootfs is never guessed away"
        );
        // Once the owner index attributes it to another pod, the unrelated
        // pods' teardown is confirmed and never wedged by it.
        let other = PodUid::new("pod-other").expect("uid");
        let other_idx = rt.inner.owner_index_dir(&other);
        std::fs::create_dir_all(&other_idx).expect("index dir");
        std::fs::write(other_idx.join("kbad-0"), b"").expect("index entry");
        let inv = rt.list_leaked_pod_uids().await.expect("inv");
        assert_eq!(
            inv.pod_uids,
            vec!["pod-orphan".to_owned(), "pod-other".to_owned()],
            "an indexed unreadable marker reports its known owner"
        );
        assert_eq!(inv.unreadable_markers, 0);
        rt.inner
            .release_pod_rootfs(&live, &[])
            .expect("unrelated pod terminates cleanly");
        rt.inner
            .release_pod_rootfs(&orphan, &[])
            .expect("readable orphan released");
        assert!(!rt.inner.container_dir(&orphan_id).exists());
        assert!(bad.exists(), "another pod's rootfs is left alone");
        // The owner's release finds the rootfs through the index even though
        // its marker is unreadable, removes it and confirms the teardown.
        rt.inner
            .release_pod_rootfs(&other, &[])
            .expect("indexed rootfs with an unreadable marker is released");
        assert!(!bad.exists());
        assert!(!other_idx.exists(), "index entry removed with the rootfs");
        assert_eq!(
            rt.list_leaked_pod_uids().await.expect("inv"),
            LeakedRootfsInventory::default()
        );
        // A rootfs whose removal cannot be confirmed is never a success.
        let stuck = PodUid::new("pod-stuck").expect("uid");
        let stuck_id = ContainerId::new("ks-0").expect("id");
        rt.inner.track_rootfs(&stuck_id, &stuck).expect("track");
        let stuck_dir = rt.inner.container_dir(&stuck_id);
        std::fs::remove_file(stuck_dir.join(ROOTFS_POD_MARKER)).expect("rm marker");
        std::fs::create_dir_all(stuck_dir.join(ROOTFS_POD_MARKER)).expect("mkdir marker");
        let mut perms = std::fs::metadata(&stuck_dir).expect("meta").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o500);
        std::fs::set_permissions(&stuck_dir, perms.clone()).expect("chmod");
        // Root bypasses DAC: only assert the fail-closed path when the
        // directory really cannot be removed.
        if std::fs::create_dir(stuck_dir.join("probe")).is_err() {
            assert!(
                rt.inner.release_pod_rootfs(&stuck, &[]).is_err(),
                "unconfirmed rootfs removal must fail closed"
            );
            assert!(stuck_dir.exists());
        } else {
            std::fs::remove_dir(stuck_dir.join("probe")).ok();
        }
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o700);
        std::fs::set_permissions(&stuck_dir, perms).expect("chmod back");
        rt.inner
            .release_pod_rootfs(&stuck, &[])
            .expect("released once removable");
        assert!(!stuck_dir.exists());
        // An unreadable containers root is still an inventory error.
        std::fs::remove_dir_all(rt.inner.containers_root()).expect("rm");
        std::fs::write(rt.inner.containers_root(), b"").expect("file in place");
        assert!(rt.list_leaked_pod_uids().await.is_err());
        assert!(rt.inner.release_pod_rootfs(&live, &[]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn empty_layer_list_is_rejected_before_contacting_the_runtime() {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-rt-layers-{}", std::process::id()));
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let cfg = container_cfg();
        assert!(cfg.image.layers.is_empty());
        let e = rt.create_container(&cfg).await.expect_err("no layers");
        assert_eq!(e.kind(), ErrorKind::Invalid, "{}", e.detail());
        assert!(e.detail().contains("no layers"), "{}", e.detail());
        assert!(!dir.join("containers").exists(), "no rootfs prepared");
        assert_eq!(
            require_layers(&[]).map_err(|e| e.kind()),
            Err(ErrorKind::Invalid)
        );
        assert!(require_layers(&[PathBuf::from("/l/0")]).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R9 P1-2: dropping `remove_sandbox_held` / `stop_sandbox_held` while
    /// a runtime request is in flight never releases the caller's hold
    /// (the orphan sweep's reap claim) before the runtime call exits,
    /// whether a blocking job or the stop dispatcher owns it.
    #[tokio::test]
    async fn dropped_held_removal_keeps_the_hold_until_the_runtime_call_exits() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        for op in ["remove", "stop"] {
            let dir = std::env::temp_dir().join(format!("rk-rt-hold-{op}-{}", std::process::id()));
            std::fs::remove_dir_all(&dir).ok();
            std::fs::create_dir_all(&dir).expect("mkdir");
            let sock = dir.join("rt.sock");
            let listener = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socket");
            rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).expect("addr")).expect("bind");
            rustix::net::listen(&listener, 4).expect("listen");
            // A runtime that accepts the request, then stalls until released.
            let (accepted_tx, accepted_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let conn = rustix::net::accept(&listener).expect("accept");
                accepted_tx.send(()).ok();
                release_rx.recv().ok();
                drop(conn);
            });
            let rt = RtPodRuntime::new(RtRuntimeConfig {
                socket: sock.clone(),
                state_dir: dir.clone(),
                ..RtRuntimeConfig::default()
            });
            let hold: TeardownHold = Arc::new(());
            let probe = Arc::clone(&hold);
            let mut fut: core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + Send>> =
                if op == "remove" {
                    Box::pin(rt.remove_sandbox_held("pod-held", hold))
                } else {
                    Box::pin(rt.stop_sandbox_held("pod-held", Duration::ZERO, hold))
                };
            let accepted = tokio::task::spawn_blocking(move || accepted_rx.recv());
            tokio::select! {
                r = &mut fut => panic!("{op}: finished before the runtime answered: {r:?}"),
                a = accepted => assert!(a.expect("join").is_ok(), "{op}: request reached the runtime"),
            }
            drop(fut);
            for _ in 0..5 {
                assert_eq!(
                    Arc::strong_count(&probe),
                    2,
                    "{op}: the abandoned runtime call still owns the hold"
                );
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            release_tx.send(()).expect("release");
            let deadline = Instant::now() + Duration::from_secs(20);
            while Arc::strong_count(&probe) != 1 {
                assert!(Instant::now() < deadline, "{op}: hold never released");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            server.join().expect("server");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    fn spawn_sh(script: &str) -> (std::process::Child, OwnedFd, [Option<OwnedFd>; 2]) {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let pid =
            rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid")).expect("pid");
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
            .expect("pidfd_open");
        let out = child.stdout.take().map(OwnedFd::from);
        let errs = child.stderr.take().map(OwnedFd::from);
        (child, pidfd, [out, errs])
    }

    #[test]
    fn exec_output_is_collected_on_the_calling_thread_and_capped() {
        let (mut child, pidfd, pipes) =
            spawn_sh("printf hello; printf oops >&2; head -c 20000 /dev/zero; exit 3");
        let got = collect_exec(&pidfd, pipes, Duration::from_secs(10));
        assert!(got.exited);
        let [out, errs] = got.streams;
        assert!(out.starts_with(b"hello"));
        assert_eq!(out.len(), usize::try_from(EXEC_OUTPUT_CAP).expect("cap"));
        assert_eq!(errs, b"oops");
        assert_eq!(child.wait().expect("wait").code(), Some(3));
    }

    #[test]
    fn exec_timeout_returns_without_waiting_for_the_process() {
        let (mut child, pidfd, pipes) = spawn_sh("printf partial; exec sleep 30");
        let start = Instant::now();
        let got = collect_exec(&pidfd, pipes, Duration::from_millis(200));
        assert!(!got.exited);
        assert!(start.elapsed() < Duration::from_secs(5));
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).expect("kill");
        let [out, _] = got.streams;
        assert_eq!(out, b"partial");
        assert!(child.wait().is_ok());
    }

    /// R4 P1-3: `rustkube-kubelet-rt` rejects every non-native runtime
    /// handler (both in `sandbox_spec` and `RtPodRuntime::create_sandbox`,
    /// even when listed in `supported_runtime_handlers`) rather than silently
    /// dropping the handler and starting on the default sandbox.
    #[tokio::test]
    async fn non_default_runtime_handler_is_rejected_even_when_configured() {
        let cfg = SandboxConfig {
            pod_uid: "pod-handler-reject".to_owned(),
            name: "app".to_owned(),
            namespace: "default".to_owned(),
            runtime_handler: "runsc".to_owned(),
            ..SandboxConfig::default()
        };
        let spec_err = sandbox_spec(&cfg).expect_err("sandbox_spec must reject non-native handler");
        assert_eq!(spec_err.kind(), ErrorKind::Config);
        assert!(spec_err.detail().contains("runsc"), "{}", spec_err.detail());

        let dir = std::env::temp_dir().join(format!("rk-rt-handler-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let mut supported = std::collections::BTreeSet::new();
        supported.insert("runsc".to_owned());
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            supported_runtime_handlers: supported,
            ..RtRuntimeConfig::default()
        });
        let rt_err = rt
            .create_sandbox(&cfg)
            .await
            .expect_err("create_sandbox must reject non-native handler even if configured");
        assert_eq!(rt_err.kind(), ErrorKind::Config);
        assert!(rt_err.detail().contains("runsc"), "{}", rt_err.detail());

        // Empty (default) handler is accepted by `sandbox_spec`.
        let default_cfg = SandboxConfig {
            runtime_handler: String::new(),
            ..cfg
        };
        assert!(sandbox_spec(&default_cfg).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Astra R1 BLOCKER #2 + post-merge P0: `create_sandbox` durably records
    /// `Host` or `Pod` network mode BEFORE contacting `rustkube-rt` (here: an
    /// absent socket, the create fails); [`PodRuntime::sandbox_network_mode`]
    /// reads it with the runtime down, a missing marker (or post-release
    /// sandbox) reports [`SandboxNetworkMode::Unknown`] (NEVER `Pod`), and a
    /// legacy sandbox with only a pinned `net` namespace still reports `Pod`.
    #[tokio::test]
    async fn host_network_marker_survives_a_dead_runtime_and_is_released() {
        let dir = std::env::temp_dir().join(format!("rk-rt-hostnet-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            run_dir: dir.join("run"),
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        let cfg = |uid: &str, host_network: bool| SandboxConfig {
            pod_uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "default".to_owned(),
            host_network,
            ..SandboxConfig::default()
        };
        assert!(rt.create_sandbox(&cfg("pod-hn", true)).await.is_err());
        assert!(rt.create_sandbox(&cfg("pod-cni", false)).await.is_err());
        assert_eq!(
            rt.sandbox_network_mode("pod-hn").await.expect("read"),
            SandboxNetworkMode::Host
        );
        assert_eq!(
            rt.sandbox_network_mode("pod-cni").await.expect("read"),
            SandboxNetworkMode::Pod
        );
        assert_eq!(
            rt.sandbox_network_mode("pod-none").await.expect("read"),
            SandboxNetworkMode::Unknown
        );
        // Legacy pod-network sandbox without a marker still reports Pod via its pinned netns.
        let legacy_net = dir
            .join("run")
            .join("sandboxes")
            .join("pod-legacy")
            .join("net");
        std::fs::create_dir_all(legacy_net.parent().expect("parent")).expect("mkdir");
        std::fs::write(&legacy_net, b"").expect("pin");
        assert_eq!(
            rt.sandbox_network_mode("pod-legacy").await.expect("read"),
            SandboxNetworkMode::Pod
        );
        let hold: TeardownHold = Arc::new(());
        rt.release_pod_offline("pod-hn", hold)
            .await
            .expect("release");
        // Post-release: missing marker is Unknown, NEVER Pod (no CNI DEL on retry).
        assert_eq!(
            rt.sandbox_network_mode("pod-hn").await.expect("read"),
            SandboxNetworkMode::Unknown
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A sysctl-carrying sandbox is durably marked "sysctls pending" BEFORE
    /// `rustkube-rt` is contacted (here: an absent socket, the create fails),
    /// so a sandbox whose sysctls were never (all) written is listed NotReady
    /// and never adopted; only a completed apply clears the marker, and
    /// removal drops it. Invalid sysctls never reach the runtime.
    #[tokio::test]
    async fn sysctl_sandbox_is_marked_pending_until_applied() {
        let dir = std::env::temp_dir().join(format!("rk-rt-sysctl-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            run_dir: dir.join("run"),
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        let cfg = |uid: &str, sysctls: &[(&str, &str)]| SandboxConfig {
            pod_uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "default".to_owned(),
            sysctls: sysctls
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            ..SandboxConfig::default()
        };
        let uid = PodUid::new("pod-sys").expect("uid");
        assert!(
            rt.create_sandbox(&cfg("pod-sys", &[("kernel.shm_rmid_forced", "1")]))
                .await
                .is_err()
        );
        assert!(rt.inner.sandbox_sysctls_pending(&uid));
        rt.inner.clear_sandbox_sysctls_pending(&uid).expect("clear");
        assert!(!rt.inner.sandbox_sysctls_pending(&uid));
        rt.inner
            .clear_sandbox_sysctls_pending(&uid)
            .expect("idempotent");
        rt.inner.write_sandbox_sysctls_pending(&uid).expect("write");
        rt.inner.remove_sandbox_handler(&uid);
        assert!(!rt.inner.sandbox_sysctls_pending(&uid));
        // No sysctls: no marker. A forbidden one: refused before any marker.
        let plain = PodUid::new("pod-plain").expect("uid");
        assert!(rt.create_sandbox(&cfg("pod-plain", &[])).await.is_err());
        assert!(!rt.inner.sandbox_sysctls_pending(&plain));
        let bad = PodUid::new("pod-bad").expect("uid");
        let e = rt
            .create_sandbox(&cfg("pod-bad", &[("kernel.core_pattern", "|/x")]))
            .await
            .expect_err("node-global sysctl");
        assert!(e.detail().contains("not namespaced"), "{e}");
        assert!(!rt.inner.sandbox_sysctls_pending(&bad));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R4 P1-4: handler provenance persists per sandbox under `state_dir`,
    /// returns `None` for legacy sandboxes without a marker, and is cleaned up
    /// on removal.
    #[test]
    fn sandbox_handler_provenance_round_trips_and_defaults_to_none_for_legacy() {
        let dir = std::env::temp_dir().join(format!("rk-rt-prov-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let legacy_uid = PodUid::new("pod-legacy").expect("uid");
        assert_eq!(rt.inner.read_sandbox_handler(&legacy_uid), None);

        let uid = PodUid::new("pod-tracked").expect("uid");
        rt.inner.write_sandbox_handler(&uid, "").expect("write");
        assert_eq!(rt.inner.read_sandbox_handler(&uid), Some(String::new()));
        rt.inner.remove_sandbox_handler(&uid);
        assert_eq!(rt.inner.read_sandbox_handler(&uid), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The relist path's owned mappers stay field-for-field identical to the
    /// public by-reference ones, and `sandbox_relist_meta` reports exactly
    /// what the per-uid handler / sysctls-pending readers report.
    #[test]
    fn owned_relist_mapping_matches_by_reference_mapping() {
        let base = ContainerStatus {
            id: ContainerId::new("kc-7").expect("id"),
            pod_uid: PodUid::new("pod-owned").expect("uid"),
            name: "app".to_owned(),
            state: ContainerState::Exited,
            pid: 0,
            created_ns: 1,
            started_ns: 2,
            exit: Some(ExitInfo {
                code: 1,
                signal: 0,
                reason: ExitReason::Error,
                via: ExitVia::AnchorWaitid,
                oom_kills: 0,
                finished_ns: 3,
            }),
            log_path: "/var/log/x.log".to_owned(),
            log_incomplete: true,
            logs_drained: None,
        };
        for state in [
            ContainerState::Created,
            ContainerState::Running,
            ContainerState::Exited,
        ] {
            let s = ContainerStatus {
                state,
                logs_drained: Some(state == ContainerState::Exited),
                ..base.clone()
            };
            assert_eq!(container_info_owned(s.clone()), container_info(&s));
        }

        let dir = std::env::temp_dir().join(format!("rk-rt-relist-meta-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: dir.join("absent.sock"),
            state_dir: dir.clone(),
            ..RtRuntimeConfig::default()
        });
        let handled = PodUid::new("pod-handled").expect("uid");
        rt.inner
            .write_sandbox_handler(&handled, "runc")
            .expect("handler");
        let pending = PodUid::new("pod-pending").expect("uid");
        rt.inner
            .write_sandbox_sysctls_pending(&pending)
            .expect("pending");
        let plain = PodUid::new("pod-plain").expect("uid");
        for uid in [&handled, &pending, &plain] {
            for state in [SandboxState::Ready, SandboxState::NotReady] {
                let ready = state == SandboxState::Ready;
                let expect_pending = ready && rt.inner.sandbox_sysctls_pending(uid);
                assert_eq!(
                    rt.inner.sandbox_relist_meta(uid, ready),
                    (rt.inner.read_sandbox_handler(uid), expect_pending),
                    "{uid}"
                );
                let s = SandboxStatus {
                    spec: SandboxSpec {
                        pod_uid: uid.clone(),
                        name: "n".to_owned(),
                        namespace: "ns".to_owned(),
                        hostname: "h".to_owned(),
                        share_pid: true,
                        host_network: false,
                        host_pid: false,
                        host_ipc: true,
                        user_ns: Some(RtUserNsMapping {
                            host_start: 65_536,
                            length: 65_536,
                        }),
                    },
                    state,
                    created_ns: 9,
                };
                let h = rt.inner.read_sandbox_handler(uid);
                assert_eq!(
                    sandbox_info_owned(s.clone(), h.clone()),
                    sandbox_info_with_handler(&s, h)
                );
            }
        }
        assert_eq!(
            rt.inner.sandbox_relist_meta(&pending, true),
            (None, true),
            "pending marker read"
        );
        assert_eq!(
            rt.inner.sandbox_relist_meta(&handled, true),
            (Some("runc".to_owned()), false)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn probe_capabilities_negotiates_resource_update_from_version() {
        use rustix::net::{
            AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
        };
        for expected in [false, true] {
            let scratch = ScratchDir::new(if expected { "probe-t" } else { "probe-f" });
            let dir = scratch.path();
            let sock = dir.join("rt.sock");
            let listener = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socket");
            rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).expect("addr")).expect("bind");
            rustix::net::listen(&listener, 4).expect("listen");
            let server = std::thread::spawn(move || {
                let conn = rustix::net::accept(&listener).expect("accept");
                let mut buf = [0u8; 4096];
                let (n, _) = rustix::net::recv(&conn, &mut buf, RecvFlags::empty()).expect("recv");
                let rustkube_rt::api::Frame::Request {
                    req_id,
                    req: rustkube_rt::api::Request::Version,
                } = rustkube_rt::api::decode_frame(&buf[..n]).expect("decode")
                else {
                    panic!("expected Version request");
                };
                let resp = rustkube_rt::api::Frame::Response {
                    req_id,
                    resp: rustkube_rt::api::Response::Version {
                        api: 1,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 42,
                        exit_info: "v1".to_owned(),
                        resource_update: expected,
                    },
                };
                let mut out = Vec::new();
                assert!(rustkube_rt::api::encode_frame(&mut out, &resp));
                rustix::net::send(&conn, &out, SendFlags::empty()).expect("send");
            });

            let rt = RtPodRuntime::new(RtRuntimeConfig {
                socket: sock,
                run_dir: dir.join("run"),
                state_dir: dir.join("state"),
                event_buffer: 64,
                pod_cgroup_parent: None,
                pod_cgroup_root: None,
                supported_runtime_handlers: std::collections::BTreeSet::new(),
                resource_update: false,
                volume_root: None,
                csi_publish_root: None,
            });
            assert!(!rt.supports_resource_update());
            let negotiated = rt.probe_capabilities();
            assert_eq!(negotiated, expected);
            assert_eq!(rt.supports_resource_update(), expected);
            server.join().expect("server");
        }
    }

    #[test]
    fn pod_eviction_usage_accounts_disk_bytes_and_inodes_without_following_symlinks() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rk-rt-disk-usage-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let rt_state = root.join("kubelet-rt");
        let kubelet_root = root.join("kubelet");
        let log_root = root.join("logs");
        let cgroup_dir = root.join("cgroup");
        std::fs::create_dir_all(&cgroup_dir).unwrap();
        // Container writable upper layer owned by uid-1.
        let c1 = rt_state.join("containers/ctr-1");
        std::fs::create_dir_all(c1.join("upper")).unwrap();
        std::fs::write(c1.join(ROOTFS_POD_MARKER), "uid-1\n").unwrap();
        std::fs::write(c1.join("upper/data.bin"), vec![0xAB; 16 * 1024]).unwrap();
        // Hardlink to the same file must not be double-counted.
        std::fs::hard_link(c1.join("upper/data.bin"), c1.join("upper/data-link.bin")).unwrap();
        // Symlink to a large outside file must never be followed.
        let outside = root.join("outside.bin");
        std::fs::write(&outside, vec![0xCD; 512 * 1024]).unwrap();
        std::os::unix::fs::symlink(&outside, c1.join("upper/escape")).unwrap();
        // Another pod's container must be ignored.
        let c2 = rt_state.join("containers/ctr-other");
        std::fs::create_dir_all(c2.join("upper")).unwrap();
        std::fs::write(c2.join(ROOTFS_POD_MARKER), "uid-2\n").unwrap();
        std::fs::write(c2.join("upper/huge.bin"), vec![0xEF; 256 * 1024]).unwrap();
        // Pod volume + log files.
        let vol = kubelet_root.join("pods/uid-1/volumes/scratch");
        std::fs::create_dir_all(&vol).unwrap();
        std::fs::write(vol.join("v.txt"), vec![0x11; 8 * 1024]).unwrap();
        let logs = log_root.join("default_app_uid-1/c");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("0.log"), vec![0x22; 4 * 1024]).unwrap();

        // Disk-only (no cgroup root): returns disk bytes & inodes with memory/processes marked missing.
        let disk_only = pod_eviction_usage(
            None,
            &rt_state,
            &kubelet_root,
            &log_root,
            "default",
            "app",
            "uid-1",
            &["c"],
        )
        .expect("disk-only stats");
        assert!(disk_only.memory_missing);
        assert!(disk_only.processes_missing);
        let bytes = disk_only.disk_bytes.expect("disk_bytes");
        let inodes = disk_only.inodes.expect("inodes");
        assert!(
            (28 * 1024..200 * 1024).contains(&bytes),
            "expected ~28 KiB (excluding outside symlink & other pod), got {bytes}"
        );
        assert!(inodes >= 6, "expected dirs + unique files, got {inodes}");

        // With cgroup root: returns BOTH memory/pids AND disk bytes/inodes.
        let pod_cg = cgroup_dir.join("pod-uid-1");
        std::fs::create_dir_all(&pod_cg).unwrap();
        std::fs::write(pod_cg.join("memory.current"), "10485760\n").unwrap();
        std::fs::write(pod_cg.join("memory.stat"), "inactive_file 2097152\n").unwrap();
        std::fs::write(pod_cg.join("pids.current"), "7\n").unwrap();
        let cg_fd = rustix::fs::open(
            &cgroup_dir,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("open cgroup dir");
        let pinned = PinnedDir::new(cg_fd);
        let full = pod_eviction_usage(
            Some(&pinned),
            &rt_state,
            &kubelet_root,
            &log_root,
            "default",
            "app",
            "uid-1",
            &["c"],
        )
        .expect("full stats");
        assert!(!full.memory_missing);
        assert!(!full.processes_missing);
        assert_eq!(full.memory_working_set, 8 * 1024 * 1024);
        assert_eq!(full.processes, 7);
        assert_eq!(full.disk_bytes, Some(bytes));
        assert_eq!(full.inodes, Some(inodes));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sandbox_spec_rejects_unsupported_runtime_handler_and_container_spec_maps_seccomp() {
        let sb_bad = SandboxConfig {
            pod_uid: "pod-1".to_owned(),
            name: "p".to_owned(),
            namespace: "default".to_owned(),
            hostname: "p".to_owned(),
            runtime_handler: "kata".to_owned(),
            ..SandboxConfig::default()
        };
        let err = sandbox_spec(&sb_bad).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Config, "{err}");

        let mut ctr = ContainerConfig {
            id: "ctr-sec-0".to_owned(),
            pod_uid: "pod-1".to_owned(),
            name: "dbg".to_owned(),
            argv: vec!["/bin/sh".to_owned()],
            ..ContainerConfig::default()
        };
        ctr.security.seccomp_profile = rk_kubelet::runtime::SeccompProfile::RuntimeDefault;
        let mapped = container_spec(&ctr).expect("RuntimeDefault maps");
        assert_eq!(
            mapped.seccomp_profile,
            rustkube_rt::api::SeccompProfile::RuntimeDefault
        );

        ctr.security.seccomp_profile =
            rk_kubelet::runtime::SeccompProfile::Localhost("profiles/audit.json".to_owned());
        let mapped_local = container_spec(&ctr).expect("Localhost maps");
        assert_eq!(
            mapped_local.seccomp_profile,
            rustkube_rt::api::SeccompProfile::Localhost("profiles/audit.json".to_owned())
        );
    }

    /// Minimal rustkube-rt bound at `sock`: acknowledges every
    /// `RemoveContainer` on the pooled connection; anything else ends the
    /// session. Joins with the number of removals acknowledged.
    fn spawn_remove_ack_server(sock: &Path) -> std::thread::JoinHandle<usize> {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        use rustkube_rt::api::{Frame, Request, Response};

        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socket");
        rustix::net::bind(&listener, &SocketAddrUnix::new(sock).expect("addr")).expect("bind");
        rustix::net::listen(&listener, 8).expect("listen");
        std::thread::spawn(move || {
            let conn = rustix::net::accept(&listener).expect("accept");
            let (mut buf, mut out, mut removed) = (Vec::new(), Vec::new(), 0usize);
            while let Ok(Some((n, _fds))) = rustkube_rt::transport::recv_frame(&conn, &mut buf) {
                let frame = rustkube_rt::api::decode_frame(buf.get(..n).unwrap_or_default());
                let Ok(Frame::Request {
                    req_id,
                    req: Request::RemoveContainer(_),
                }) = frame
                else {
                    break;
                };
                removed += 1;
                let resp = Frame::Response {
                    req_id,
                    resp: Response::Ok,
                };
                assert!(rustkube_rt::api::encode_frame(&mut out, &resp));
                rustkube_rt::transport::send_frame(&conn, &out, &[]).expect("send");
            }
            removed
        })
    }

    /// R4 P1-2 regression: an ordinary `remove_container` (crash-loop
    /// restart; the sandbox stays alive) unlinks the container's
    /// [`ROOTFS_OWNER_INDEX`] entry together with its rootfs, so the index
    /// never accumulates one inode per attempt until sandbox teardown. A
    /// retry whose rootfs is already gone (marker lost) still finds and
    /// unlinks the stale entry through the index; the live sibling's entry
    /// is untouched.
    #[tokio::test]
    async fn remove_container_unlinks_owner_index_entry_while_sandbox_lives() {
        let dir =
            std::env::temp_dir().join(format!("rk-kubelet-rt-untrack-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock = dir.join("rt.sock");
        let server = spawn_remove_ack_server(&sock);
        let state = dir.join("state");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: sock,
            state_dir: state,
            ..RtRuntimeConfig::default()
        });
        let pod = PodUid::new("pod-crashloop").expect("uid");
        let idx = rt.inner.owner_index_dir(&pod);
        let live = ContainerId::new("kc-live").expect("id");
        rt.inner.track_rootfs(&live, &pod).expect("track live");
        for attempt in 0..3 {
            let id = ContainerId::new(&format!("kc-{attempt}")).expect("id");
            rt.inner.track_rootfs(&id, &pod).expect("track");
            std::fs::create_dir_all(rt.inner.container_dir(&id).join("upper/etc")).expect("mkdir");
            assert!(idx.join(id.as_str()).is_file());
            rt.remove_container(id.as_str()).await.expect("remove");
            assert!(!rt.inner.container_dir(&id).exists(), "rootfs released");
            assert!(
                !idx.join(id.as_str()).exists(),
                "attempt {attempt}: owner index entry must go with the container"
            );
        }
        // A previous release removed the rootfs (and its marker) but not the
        // index entry: the retry still unlinks it via the index.
        let stale = ContainerId::new("kc-stale").expect("id");
        std::fs::write(idx.join(stale.as_str()), b"").expect("stale index entry");
        rt.remove_container(stale.as_str())
            .await
            .expect("idempotent remove");
        assert!(!idx.join(stale.as_str()).exists());
        // Only the live sibling remains attributed; its rootfs is untouched.
        let left: Vec<String> = std::fs::read_dir(&idx)
            .expect("index dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, vec!["kc-live".to_owned()]);
        assert!(
            rt.inner
                .container_dir(&live)
                .join(ROOTFS_POD_MARKER)
                .is_file()
        );
        drop(rt);
        assert_eq!(server.join().expect("server"), 4);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// R5 P1-1 regression: once the rootfs marker is gone, an owner index
    /// that cannot be listed makes `remove_container` fail (so kubelet
    /// cleanup retries) instead of reporting success with the entry still on
    /// disk; the retry succeeds and unlinks the entry once it is listable.
    #[tokio::test]
    async fn remove_container_fails_while_owner_index_is_unlistable() {
        let dir =
            std::env::temp_dir().join(format!("rk-kubelet-rt-untrack-err-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock = dir.join("rt.sock");
        let server = spawn_remove_ack_server(&sock);
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: sock,
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        let pod = PodUid::new("pod-unlistable").expect("uid");
        let id = ContainerId::new("ku-0").expect("id");
        let idx = rt.inner.owner_index_dir(&pod);
        // The rootfs (and its marker) is already gone and the pod's index
        // cannot be listed: a non-directory in its place fails `read_dir`
        // even for root (which bypasses DAC permission bits).
        std::fs::create_dir_all(idx.parent().expect("index root")).expect("mkdir");
        std::fs::write(&idx, b"").expect("unlistable index");
        assert!(!rt.inner.container_dir(&id).exists());
        assert!(
            rt.remove_container(id.as_str()).await.is_err(),
            "an unlistable owner index must not report a successful removal"
        );
        // Listable again, still holding the entry: the retry unlinks it.
        std::fs::remove_file(&idx).expect("rm");
        std::fs::create_dir_all(&idx).expect("mkdir index");
        std::fs::write(idx.join(id.as_str()), b"").expect("index entry");
        rt.remove_container(id.as_str())
            .await
            .expect("retry succeeds once the index is listable");
        assert!(!idx.join(id.as_str()).exists(), "entry unlinked on retry");
        drop(rt);
        assert_eq!(server.join().expect("server"), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn runtime_ready_uses_version_and_pod_sandbox_uses_single_uid_lookup() {
        let dir =
            std::env::temp_dir().join(format!("rk-kubelet-rt-async-reads-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock = dir.join("rt.sock");
        let listener = rustkube_rt::transport::listen(&sock).expect("listen");
        let saw_list_sandboxes = Arc::new(AtomicBool::new(false));
        let saw_sandbox_status = Arc::new(AtomicBool::new(false));
        let saw_list_srv = Arc::clone(&saw_list_sandboxes);
        let saw_status_srv = Arc::clone(&saw_sandbox_status);

        let srv = std::thread::spawn(move || {
            let conn = loop {
                match rustix::net::accept(&listener) {
                    Ok(c) => break c,
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            };
            let mut buf = Vec::new();
            let mut out = Vec::new();
            while let Ok(Some((n, _))) = rustkube_rt::transport::recv_frame(&conn, &mut buf) {
                let Ok((_, Frame::Request { req_id, req })) =
                    api::decode_frame_version(buf.get(..n).unwrap_or_default())
                else {
                    break;
                };
                let resp = match req {
                    Request::Version => Response::Version {
                        api: api::API_VERSION,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 42,
                        exit_info: "pidfd".to_owned(),
                        resource_update: true,
                    },
                    Request::SandboxStatus(uid) => {
                        saw_status_srv.store(true, Ordering::SeqCst);
                        let list = if uid.as_str() == "pod-1" {
                            vec![SandboxStatus {
                                spec: SandboxSpec {
                                    pod_uid: uid,
                                    name: "p1".to_owned(),
                                    namespace: "default".to_owned(),
                                    hostname: "p1".to_owned(),
                                    share_pid: false,
                                    host_network: false,
                                    host_pid: false,
                                    host_ipc: false,
                                    user_ns: None,
                                },
                                state: SandboxState::Ready,
                                created_ns: 123,
                            }]
                        } else {
                            Vec::new()
                        };
                        Response::SandboxesV2 { list, more: false }
                    }
                    Request::ListSandboxes | Request::ListSandboxesV2 => {
                        saw_list_srv.store(true, Ordering::SeqCst);
                        Response::SandboxesV2 {
                            list: Vec::new(),
                            more: false,
                        }
                    }
                    _ => Response::Ok,
                };
                assert!(api::encode_frame_version(
                    &mut out,
                    api::API_VERSION,
                    &Frame::Response { req_id, resp },
                ));
                if rustkube_rt::transport::send_frame(&conn, &out, &[]).is_err() {
                    break;
                }
            }
        });

        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: sock,
            state_dir: dir.join("state"),
            ..RtRuntimeConfig::default()
        });
        assert!(rt.runtime_ready().await, "runtime_ready via Version");
        assert!(
            !saw_list_sandboxes.load(Ordering::SeqCst),
            "runtime_ready must not call ListSandboxes"
        );
        let found = rt
            .pod_sandbox("pod-1", "")
            .await
            .expect("pod_sandbox")
            .expect("found pod-1");
        assert_eq!(found.pod_uid, "pod-1");
        assert!(found.ready);
        assert!(
            saw_sandbox_status.load(Ordering::SeqCst),
            "pod_sandbox must use single-UID SandboxStatus"
        );
        assert!(
            !saw_list_sandboxes.load(Ordering::SeqCst),
            "pod_sandbox must not call ListSandboxes on modern rt"
        );
        assert!(
            rt.pod_sandbox("missing-pod", "")
                .await
                .expect("missing")
                .is_none()
        );
        drop(rt);
        srv.join().ok();
        std::fs::remove_dir_all(&dir).ok();
    }
}
