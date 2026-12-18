//! Pure-syscall, `#![forbid(unsafe_code)]` Linux `nsfs` network namespace
//! management (`unshare(CLONE_NEWNET)` + bind-mount via `rustix`, zero `iproute2`).

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;

use rustix::fd::AsFd;
use rustix::mount::{UnmountFlags, mount_bind, unmount};
use rustix::thread::{LinkNameSpaceType, UnshareFlags, move_into_link_name_space};

use crate::error::CniError;
use crate::netlink::{self, KernelLinkInfo, KernelRoute};

/// Default directory where `rk-cni` pins `nsfs` network namespaces.
pub const DEFAULT_NETNS_DIR: &str = "/run/netns";

/// Handle representing a pinned `nsfs` network namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetnsHandle {
    /// Absolute path to the bind-mounted `nsfs` file (passed as `CNI_NETNS`).
    pub path: PathBuf,
    /// Kernel `nsfs` inode number identifying the network namespace.
    pub inode: u64,
}

/// Manages creation, loopback initialization, execution inside, and teardown of
/// bind-mounted Linux `nsfs` network namespaces.
#[derive(Clone, Debug)]
pub struct NetnsManager {
    run_dir: PathBuf,
}

impl Default for NetnsManager {
    fn default() -> Self {
        Self::new(DEFAULT_NETNS_DIR)
    }
}

impl NetnsManager {
    /// Create a [`NetnsManager`] pinning namespaces under `run_dir`.
    pub fn new(run_dir: impl Into<PathBuf>) -> Self {
        Self {
            run_dir: run_dir.into(),
        }
    }

    /// Directory where namespaces are pinned.
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Create a new Linux network namespace, bring `lo` UP via `NETLINK_ROUTE`,
    /// and pin it via bind-mount at `<run_dir>/<name>`.
    ///
    /// Runs `unshare(CLONE_NEWNET)` on a dedicated short-lived OS thread so the
    /// calling thread's network namespace is never modified.
    pub fn create(&self, name: &str) -> Result<NetnsHandle, CniError> {
        validate_netns_name(name)?;
        fs::create_dir_all(&self.run_dir)
            .map_err(|e| CniError::io(format!("create netns dir {}", self.run_dir.display()), e))?;

        let target = self.run_dir.join(name);
        // Create the mountpoint file before entering the worker thread.
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&target)
            .map_err(|e| {
                CniError::io(format!("create netns mountpoint {}", target.display()), e)
            })?;

        let target_for_thread = target.clone();
        let handle = thread::Builder::new()
            .name("rk-netns-create".to_string())
            .spawn(move || -> Result<NetnsHandle, CniError> {
                // `rustix::thread::unshare` is safe for `CLONE_NEWNET` (only `CLONE_FILES`
                // motivated its deprecation in rustix 1.x; keeping `#![forbid(unsafe_code)]`).
                #[allow(deprecated)]
                rustix::thread::unshare(UnshareFlags::NEWNET)
                    .map_err(|e| CniError::netns("unshare(CLONE_NEWNET)", e.to_string()))?;

                // Bring loopback UP inside the fresh netns via pure-Rust netlink.
                netlink::set_loopback_up()?;

                // Pin the thread's new netns onto the mountpoint path.
                mount_bind("/proc/thread-self/ns/net", &target_for_thread).map_err(|e| {
                    CniError::netns(
                        format!(
                            "bind-mount /proc/thread-self/ns/net -> {}",
                            target_for_thread.display()
                        ),
                        e.to_string(),
                    )
                })?;

                let meta = fs::metadata(&target_for_thread).map_err(|e| {
                    CniError::io(
                        format!("stat pinned netns {}", target_for_thread.display()),
                        e,
                    )
                })?;

                Ok(NetnsHandle {
                    path: target_for_thread,
                    inode: meta.ino(),
                })
            })
            .map_err(|e| CniError::io("spawn netns creation thread", e))?;

        match handle.join() {
            Ok(Ok(ns)) => Ok(ns),
            Ok(Err(err)) => {
                // Best-effort cleanup of the unmounted placeholder file while returning `err`.
                drop(fs::remove_file(&target));
                Err(err)
            }
            Err(_) => {
                // Best-effort cleanup of the unmounted placeholder file after worker panic.
                drop(fs::remove_file(&target));
                Err(CniError::netns("create", "netns worker thread panicked"))
            }
        }
    }

    /// Unmount (`MNT_DETACH`) and remove a pinned network namespace by path.
    ///
    /// Idempotent: returns `Ok(())` if the mount or file has already been removed.
    pub fn delete(&self, path: &Path) -> Result<(), CniError> {
        delete_netns_path(path)
    }
}

/// Unmount (`MNT_DETACH`) and remove any pinned `nsfs` path idempotently.
pub fn delete_netns_path(path: &Path) -> Result<(), CniError> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if let Err(err) = unmount(path, UnmountFlags::DETACH) {
        // EINVAL means not a mountpoint; ENOENT means already deleted.
        let raw = err.raw_os_error();
        if raw != libc_like::EINVAL && raw != libc_like::ENOENT {
            return Err(CniError::netns(
                format!("umount2 {}", path.display()),
                err.to_string(),
            ));
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CniError::io(
            format!("remove netns file {}", path.display()),
            e,
        )),
    }
}

mod libc_like {
    // Standard Linux errno constants (identical on all Linux architectures).
    pub(super) const ENOENT: i32 = 2;
    pub(super) const EINVAL: i32 = 22;
}

/// `NSFS_MAGIC` (`linux/magic.h`): the filesystem of a bind-mounted
/// namespace pin (and of `open`ed `/proc/<pid>/ns/*` files).
pub const NSFS_MAGIC: u64 = 0x6e73_6673;

/// `PROC_SUPER_MAGIC` (`linux/magic.h`): a `/proc/<pid>/ns/net` path, which
/// `statfs` reports as `procfs`.
pub const PROC_SUPER_MAGIC: u64 = 0x9fa0;

/// How a `DEL` hands a netns path to plugins as `CNI_NETNS`, decided ONCE,
/// before the reverse chain runs ([`classify_del_netns`]): every plugin is
/// then invoked at most once per chain attempt with the same decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelNetns {
    /// `statfs` (which follows symlinks, so a live `/proc/<pid>/ns/net`
    /// reports `nsfs`) says [`NSFS_MAGIC`] or [`PROC_SUPER_MAGIC`]: a live
    /// namespace — passed.
    Namespace,
    /// `statfs` failed for any reason other than a missing path (e.g.
    /// `EACCES`, `ELOOP`): the state is unprovable, so the path is passed
    /// and the plugin reports the real problem — never masked as "gone".
    Unprovable,
    /// Empty path, or `statfs` answered `ENOENT` / `ENOTDIR`: the namespace
    /// is gone — omitted (CNI: `DEL` still releases IPAM / host state).
    Missing,
    /// `statfs` succeeded and PROVES the path names no namespace: a
    /// detached pin, the empty mountpoint file an `nsfs` bind mount leaves
    /// behind (e.g. on `tmpfs`, `0x01021994`). Every stock plugin
    /// (`ns.GetNS`: "unknown FS magic") would reject it on every retry —
    /// omitted, exactly like a missing path.
    Detached,
}

impl DelNetns {
    /// Whether `DEL` passes the path as `CNI_NETNS`.
    #[must_use]
    pub const fn passes(self) -> bool {
        matches!(self, Self::Namespace | Self::Unprovable)
    }
}

/// Classifies `path` for `DEL` ([`DelNetns`]). Read-only (`statfs`): never
/// opens, creates or modifies anything at `path`.
#[must_use]
pub fn classify_del_netns(path: &Path) -> DelNetns {
    if path.as_os_str().is_empty() {
        return DelNetns::Missing;
    }
    match rustix::fs::statfs(path) {
        Ok(st) => match u64::try_from(st.f_type) {
            Ok(NSFS_MAGIC | PROC_SUPER_MAGIC) => DelNetns::Namespace,
            _ => DelNetns::Detached,
        },
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => DelNetns::Missing,
        Err(_) => DelNetns::Unprovable,
    }
}

/// Execute closure `f` inside the pinned network namespace at `netns_path` on a
/// dedicated short-lived OS thread, keeping the caller thread's netns untouched.
pub fn run_in_netns<F, T>(netns_path: &Path, f: F) -> Result<T, CniError>
where
    F: FnOnce() -> Result<T, CniError> + Send + 'static,
    T: Send + 'static,
{
    let path = netns_path.to_path_buf();
    let handle = thread::Builder::new()
        .name("rk-netns-enter".to_string())
        .spawn(move || -> Result<T, CniError> {
            let file = File::open(&path)
                .map_err(|e| CniError::io(format!("open netns {}", path.display()), e))?;
            move_into_link_name_space(file.as_fd(), Some(LinkNameSpaceType::Network))
                .map_err(|e| CniError::netns(format!("setns {}", path.display()), e.to_string()))?;
            drop(file);
            f()
        })
        .map_err(|e| CniError::io("spawn netns helper thread", e))?;

    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(CniError::netns("run_in_netns", "helper thread panicked")),
    }
}

/// Inspect a network interface (index, flags, MTU) inside `netns_path` via `NETLINK_ROUTE`.
pub fn get_link_info_in_netns(
    netns_path: &Path,
    ifname: &str,
) -> Result<Option<KernelLinkInfo>, CniError> {
    let ifname = ifname.to_string();
    run_in_netns(netns_path, move || netlink::get_link_info(&ifname))
}

/// Inspect all kernel routes currently installed inside `netns_path`.
pub fn list_routes_in_netns(netns_path: &Path) -> Result<Vec<KernelRoute>, CniError> {
    run_in_netns(netns_path, netlink::list_routes)
}

/// Clamp `RTAX_MTU` to at most `min(max_mtu, oif_mtu)` on routed/default
/// main-table routes inside `netns_path` via pure-Rust `NETLINK_ROUTE`
/// (ADR-023), leaving routes untouched when their outgoing interface or
/// explicit `RTAX_MTU` is already at or below `max_mtu`.
pub fn clamp_routes_mtu_in_netns(netns_path: &Path, max_mtu: u32) -> Result<usize, CniError> {
    run_in_netns(netns_path, move || netlink::clamp_routed_mtu(max_mtu))
}

pub(crate) fn clamp_routes_mtu_in_netns_detailed(
    netns_path: &Path,
    max_mtu: u32,
) -> Result<Vec<netlink::ClampedRoute>, CniError> {
    run_in_netns(netns_path, move || {
        netlink::clamp_routed_mtu_detailed(max_mtu)
    })
}

fn validate_netns_name(name: &str) -> Result<(), CniError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(CniError::invalid_config(format!(
            "invalid netns name '{name}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// A fresh directory this test exclusively created (`create_dir`, never
    /// reusing an existing path), so nothing below follows a planted link.
    fn exclusive_dir() -> PathBuf {
        loop {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let p = std::env::temp_dir().join(format!(
                "rk-cni-netns-{}-{nanos}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Ok(()) => return p,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("create {}: {e}", p.display()),
            }
        }
    }

    /// Live namespaces pass, missing paths and detached pins are omitted,
    /// and an unprovable lookup (`EACCES`) is passed — never guessed gone.
    #[test]
    fn classify_del_netns_distinguishes_live_missing_detached_and_unprovable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = exclusive_dir();
        let pin = dir.join("net");
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pin)
                .expect("pin file"),
        );
        assert_eq!(classify_del_netns(&pin), DelNetns::Detached);
        assert_eq!(
            classify_del_netns(Path::new("/proc/self/ns/net")),
            DelNetns::Namespace
        );
        let link = dir.join("link");
        std::os::unix::fs::symlink("/proc/self/ns/net", &link).expect("symlink");
        assert_eq!(classify_del_netns(&link), DelNetns::Namespace);
        assert_eq!(classify_del_netns(&dir.join("missing")), DelNetns::Missing);
        assert_eq!(classify_del_netns(&pin.join("below")), DelNetns::Missing);
        assert_eq!(classify_del_netns(Path::new("")), DelNetns::Missing);
        assert!(DelNetns::Namespace.passes() && DelNetns::Unprovable.passes());
        assert!(!DelNetns::Missing.passes() && !DelNetns::Detached.passes());

        let locked = dir.join("locked");
        fs::create_dir(&locked).expect("mkdir locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
        // CAP_DAC_OVERRIDE (a root test run) can still search it: then
        // there is no permission error to observe.
        if fs::read_dir(&locked).is_err() {
            assert_eq!(
                classify_del_netns(&locked.join("net")),
                DelNetns::Unprovable,
                "EACCES is never mistaken for a missing path"
            );
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("chmod back");
        fs::remove_dir(&locked).expect("rmdir locked");
        fs::remove_file(&link).expect("rm link");
        fs::remove_file(&pin).expect("rm pin");
        fs::remove_dir(&dir).expect("rmdir");
    }
}
