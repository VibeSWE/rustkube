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

/// `true` only when `statfs(path)` succeeds AND proves `path` names no
/// namespace — neither [`NSFS_MAGIC`] nor [`PROC_SUPER_MAGIC`]: e.g. a dead
/// netns pin, the empty mountpoint file left on `tmpfs` (`0x01021994`) once
/// its `nsfs` bind mount was detached. This is exactly the check stock
/// plugins run (`ns.GetNS`: "unknown FS magic"), so such a path can never
/// succeed as `CNI_NETNS`.
///
/// `false` for a namespace, a missing path, or any `statfs` error (an
/// unprovable state is never guessed to be dead).
#[must_use]
pub fn netns_is_proven_dead(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    match rustix::fs::statfs(path) {
        Ok(st) => !matches!(u64::try_from(st.f_type), Ok(NSFS_MAGIC | PROC_SUPER_MAGIC)),
        Err(_) => false,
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

/// Clamp `RTAX_MTU` to `max_mtu` on all routed/default main-table routes inside
/// `netns_path` via pure-Rust `NETLINK_ROUTE` (ADR-023).
pub fn clamp_routes_mtu_in_netns(netns_path: &Path, max_mtu: u32) -> Result<usize, CniError> {
    run_in_netns(netns_path, move || netlink::clamp_routed_mtu(max_mtu))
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
    use super::*;

    /// Only a path `statfs` PROVES is no namespace is "dead": a plain file
    /// (a dead pin's empty mountpoint) is; a live `nsfs` / `procfs`
    /// namespace path, a missing path and the empty path never are.
    #[test]
    fn netns_is_proven_dead_only_for_a_proven_non_namespace() {
        let dir = std::env::temp_dir().join(format!("rk-cni-dead-pin-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let pin = dir.join("net");
        fs::write(&pin, b"").expect("pin file");
        assert!(netns_is_proven_dead(&pin), "unmounted pin file");
        assert!(
            !netns_is_proven_dead(Path::new("/proc/self/ns/net")),
            "a live namespace"
        );
        assert!(!netns_is_proven_dead(&dir.join("missing")), "missing path");
        assert!(!netns_is_proven_dead(Path::new("")), "empty path");
        let _gone = fs::remove_dir_all(&dir).is_err();
    }
}
