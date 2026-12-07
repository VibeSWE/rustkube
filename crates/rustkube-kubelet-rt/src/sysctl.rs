//! Pod sysctls ([`rk_kubelet::runtime::SandboxConfig::sysctls`]) written
//! inside a `rustkube-rt` sandbox's pinned namespaces.
//!
//! `rustkube-rt` sandboxes are zero-pause: the pod's `ipc` / `net`
//! namespaces live as nsfs pins at `<run_dir>/sandboxes/<uid>/{ipc,net}`.
//! [`apply`] writes each sysctl from a **dedicated, short-lived thread** that
//! `setns(2)`s into exactly those namespaces (the `CLONE_NEW*` type is passed
//! to `setns`, so a pin that is not a namespace of that type is refused) and
//! then opens `/proc/sys/<path>` — the kernel resolves IPC and network
//! sysctls against the *writing task's* namespaces, so the node's own values
//! are never touched. The thread exits right after; no pooled thread (tokio
//! blocking pool, kubelet worker) ever changes namespace.
//!
//! Confinement: names are re-validated here (namespaced only, strict
//! components via [`rk_kubelet::sysctl::proc_sys_path`]); `/proc/sys` must be
//! a procfs (`PROC_SUPER_MAGIC`) and every file is opened beneath it with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`;
//! a network sysctl of a `hostNetwork` sandbox (no `net` pin) fails closed.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use rk_kubelet::sysctl::{MAX_VALUE_LEN, Namespace, namespace_of, proc_sys_path};
use rk_kubelet::{Error, ErrorKind, Result};
use rustix::fs::{Mode, OFlags};
use rustix::thread::LinkNameSpaceType;

/// `statfs(2)` `f_type` of procfs.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// One validated write: namespace, path below `/proc/sys`, value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SysctlWrite {
    /// Namespace the sysctl lives in.
    pub ns: Namespace,
    /// Path relative to `/proc/sys`.
    pub path: String,
    /// Value written verbatim.
    pub value: String,
}

#[cold]
#[inline(never)]
fn invalid(msg: String) -> Error {
    Error::new(ErrorKind::Config, msg)
}

/// Validates `sysctls` (normalized names) for a sandbox with
/// (`host_network = false`) or without a network namespace of its own.
///
/// # Errors
/// [`ErrorKind::Config`] for a non-namespaced or malformed name, a bad
/// value, or a network sysctl of a `hostNetwork` sandbox.
pub fn plan(sysctls: &[(String, String)], host_network: bool) -> Result<Vec<SysctlWrite>> {
    sysctls
        .iter()
        .map(|(name, value)| {
            let Some(ns) = namespace_of(name) else {
                return Err(invalid(format!("sysctl {name:?} is not namespaced")));
            };
            let Some(path) = proc_sys_path(name) else {
                return Err(invalid(format!("sysctl {name:?} is not a valid name")));
            };
            if ns == Namespace::Net && host_network {
                return Err(invalid(format!(
                    "sysctl {name:?} not allowed with host net enabled"
                )));
            }
            if value.len() > MAX_VALUE_LEN || value.contains('\0') {
                return Err(invalid(format!("sysctl {name:?} has an invalid value")));
            }
            Ok(SysctlWrite {
                ns,
                path,
                value: value.clone(),
            })
        })
        .collect()
}

/// Opens the namespace pin `sandbox_dir/name` (never following a symlink).
fn open_pin(sandbox_dir: &Path, name: &str) -> Result<OwnedFd> {
    let path = sandbox_dir.join(name);
    rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        Error::new(
            ErrorKind::Runtime,
            format!("open sandbox namespace pin {}: {e}", path.display()),
        )
    })
}

/// Writes `writes` inside the sandbox whose namespace pins live in
/// `sandbox_dir` (see the module docs). Idempotent; a no-op when empty.
///
/// # Errors
/// [`ErrorKind::Runtime`] when a pin cannot be opened or joined, `/proc/sys`
/// is not a procfs, or a write fails (the sandbox must not run).
pub fn apply(sandbox_dir: &Path, writes: Vec<SysctlWrite>) -> Result<()> {
    if writes.is_empty() {
        return Ok(());
    }
    let ipc = if writes.iter().any(|w| w.ns == Namespace::Ipc) {
        Some(open_pin(sandbox_dir, "ipc")?)
    } else {
        None
    };
    let net = if writes.iter().any(|w| w.ns == Namespace::Net) {
        Some(open_pin(sandbox_dir, "net")?)
    } else {
        None
    };
    let worker = std::thread::Builder::new()
        .name("rk-sysctl".to_owned())
        .spawn(move || write_in_namespaces(ipc.as_ref(), net.as_ref(), &writes))
        .map_err(|e| Error::new(ErrorKind::Runtime, format!("spawn sysctl thread: {e}")))?;
    worker
        .join()
        .map_err(|e| Error::new(ErrorKind::Runtime, format!("sysctl thread panicked: {e:?}")))?
}

/// Runs on the dedicated thread: join, verify `/proc/sys`, write.
fn write_in_namespaces(
    ipc: Option<&OwnedFd>,
    net: Option<&OwnedFd>,
    writes: &[SysctlWrite],
) -> Result<()> {
    let rt_err = |what: &str, e: &dyn core::fmt::Display| {
        Error::new(ErrorKind::Runtime, format!("sysctl: {what}: {e}"))
    };
    if let Some(fd) = ipc {
        rustix::thread::move_into_link_name_space(
            fd.as_fd(),
            Some(LinkNameSpaceType::InterProcessCommunication),
        )
        .map_err(|e| rt_err("join sandbox ipc namespace", &e))?;
    }
    if let Some(fd) = net {
        rustix::thread::move_into_link_name_space(fd.as_fd(), Some(LinkNameSpaceType::Network))
            .map_err(|e| rt_err("join sandbox net namespace", &e))?;
    }
    // Opened after `setns`: procfs resolves `/proc/sys/{kernel,fs/mqueue,net}`
    // against the current task's namespaces.
    let proc_sys = rustix::fs::open(
        "/proc/sys",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| rt_err("open /proc/sys", &e))?;
    let fs = rustix::fs::fstatfs(&proc_sys).map_err(|e| rt_err("statfs /proc/sys", &e))?;
    // `f_type`'s width differs per architecture (as in `rk-mount`).
    #[allow(
        clippy::useless_conversion,
        clippy::unnecessary_cast,
        clippy::cast_possible_wrap,
        clippy::cast_lossless
    )]
    let f_type = fs.f_type as i64;
    if f_type != PROC_SUPER_MAGIC {
        return Err(Error::new(
            ErrorKind::Runtime,
            "sysctl: /proc/sys is not a procfs",
        ));
    }
    for w in writes {
        let fd = rk_mount::open_beneath_no_symlinks(
            &proc_sys,
            &w.path,
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        )
        .map_err(|e| rt_err(&format!("open /proc/sys/{}", w.path), &e))?;
        let n = rustix::io::write(&fd, w.value.as_bytes())
            .map_err(|e| rt_err(&format!("write /proc/sys/{}", w.path), &e))?;
        if n != w.value.len() {
            return Err(Error::new(
                ErrorKind::Runtime,
                format!("sysctl: short write to /proc/sys/{}", w.path),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(n: &str, v: &str) -> (String, String) {
        (n.to_owned(), v.to_owned())
    }

    #[test]
    fn plans_namespaced_sysctls_with_confined_paths() {
        let p = plan(
            &[
                kv("kernel.shm_rmid_forced", "1"),
                kv("net.ipv4.conf.eno2/100.rp_filter", "0"),
            ],
            false,
        )
        .unwrap();
        assert_eq!(
            p,
            vec![
                SysctlWrite {
                    ns: Namespace::Ipc,
                    path: "kernel/shm_rmid_forced".to_owned(),
                    value: "1".to_owned(),
                },
                SysctlWrite {
                    ns: Namespace::Net,
                    path: "net/ipv4/conf/eno2.100/rp_filter".to_owned(),
                    value: "0".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn refuses_node_global_traversal_and_host_net() {
        for bad in [
            kv("kernel.core_pattern", "|/evil"),
            kv("vm.overcommit_memory", "1"),
            kv("net.ipv4.conf.//.//.//.kernel.core_pattern", "x"),
            kv("net..x", "1"),
            kv("kernel.shm_rmid_forced", "1\0"),
        ] {
            assert!(plan(std::slice::from_ref(&bad), false).is_err(), "{bad:?}");
        }
        let e = plan(&[kv("net.ipv4.tcp_syncookies", "1")], true).unwrap_err();
        assert!(e.detail().contains("host net"), "{e}");
        // IPC sysctls stay allowed: a `hostNetwork` sandbox still has its own ipc ns.
        assert!(plan(&[kv("kernel.shm_rmid_forced", "1")], true).is_ok());
    }

    #[test]
    fn apply_without_pins_fails_closed() {
        let dir = std::env::temp_dir().join(format!("rk-sysctl-nopin-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let w = plan(&[kv("kernel.shm_rmid_forced", "1")], false).unwrap();
        assert!(apply(&dir, w).is_err(), "missing ipc pin");
        // A planted non-namespace file is refused by `setns(CLONE_NEWIPC)`
        // (EINVAL), before anything is written.
        std::fs::write(dir.join("ipc"), b"").unwrap();
        let w = plan(&[kv("kernel.shm_rmid_forced", "1")], false).unwrap();
        let e = apply(&dir, w).unwrap_err();
        assert!(e.detail().contains("join sandbox ipc namespace"), "{e}");
        // A symlinked pin is never followed.
        std::fs::remove_file(dir.join("ipc")).unwrap();
        std::os::unix::fs::symlink("/proc/self/ns/ipc", dir.join("ipc")).unwrap();
        let w = plan(&[kv("kernel.shm_rmid_forced", "1")], false).unwrap();
        let e = apply(&dir, w).unwrap_err();
        assert!(e.detail().contains("open sandbox namespace pin"), "{e}");
        assert!(apply(&dir, Vec::new()).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
