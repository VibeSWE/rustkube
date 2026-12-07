//! Pod sysctls ([`rk_kubelet::runtime::SandboxConfig::sysctls`]) written
//! inside a `rustkube-rt` sandbox's pinned namespaces.
//!
//! `rustkube-rt` sandboxes are zero-pause: the pod's `ipc` / `uts` / `net`
//! (and, for `hostUsers: false`, `user`) namespaces live as nsfs pins at
//! `<run_dir>/sandboxes/<uid>/<ns>`. [`apply`] writes each sysctl from a
//! **dedicated, short-lived thread** that `setns(2)`s into exactly those
//! namespaces (the `CLONE_NEW*` type is passed to `setns`, so a pin of
//! another type is refused) and then opens `/proc/sys/<path>` — the kernel
//! resolves IPC, UTS and network sysctls against the *writing task's*
//! namespaces. The thread exits right after; no pooled thread (tokio
//! blocking pool, kubelet worker) ever changes namespace.
//!
//! Before anything is joined or written, every pin must prove it is the
//! sandbox's own namespace:
//!
//! * it is opened **beneath** `<run_dir>` with `openat2(RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (no symlink anywhere on
//!   `sandboxes/<uid>/<ns>`) and must live on nsfs (`NSFS_MAGIC`);
//! * its `(st_dev, st_ino)` differs from the host's (this process's)
//!   namespace of the same type — a pin of the node's own namespace is never
//!   written through;
//! * its owning user namespace (`NS_GET_USERNS`) is the sandbox's own `user`
//!   pin for a `hostUsers: false` sandbox (itself nsfs and distinct from the
//!   host user namespace), and the host user namespace otherwise.
//!
//! Confinement of the writes: names are re-validated here (namespaced,
//! strict components via [`rk_kubelet::sysctl::proc_sys_path`], values via
//! [`rk_kubelet::sysctl::valid_value`]); `/proc/sys` must be a procfs
//! (`PROC_SUPER_MAGIC`) and every file is opened beneath it with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
//! A network sysctl of a `hostNetwork` sandbox (no `net` pin) and a
//! user-namespace sysctl (`setns(CLONE_NEWUSER)` is impossible from this
//! multi-threaded process) fail closed.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rk_kubelet::sysctl::{Namespace, namespace_of, proc_sys_path, valid_value};
use rk_kubelet::{Error, ErrorKind, Result};
use rustix::fs::{Mode, OFlags};
use rustix::thread::LinkNameSpaceType;

/// `statfs(2)` `f_type` of procfs.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
/// `statfs(2)` `f_type` of nsfs (namespace pins, `/proc/<pid>/ns/*`).
const NSFS_MAGIC: i64 = 0x6e73_6673;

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

#[cold]
#[inline(never)]
fn rt_err(what: &str, e: &dyn core::fmt::Display) -> Error {
    Error::new(ErrorKind::Runtime, format!("sysctl: {what}: {e}"))
}

/// Validates `sysctls` (normalized names) for a sandbox with
/// (`host_network = false`) or without a network namespace of its own, and
/// with (`host_ipc = false`) or without an IPC namespace of its own.
///
/// # Errors
/// [`ErrorKind::Config`] for a non-namespaced, user-namespace or malformed
/// name, a bad value, a network sysctl of a `hostNetwork` sandbox, or an IPC
/// sysctl of a `hostIPC` sandbox (it would rewrite the node's IPC namespace;
/// upstream kubelet: "not allowed with host ipc enabled").
pub fn plan(
    sysctls: &[(String, String)],
    host_network: bool,
    host_ipc: bool,
) -> Result<Vec<SysctlWrite>> {
    sysctls
        .iter()
        .map(|(name, value)| {
            let Some(ns) = namespace_of(name) else {
                return Err(invalid(format!("sysctl {name:?} is not namespaced")));
            };
            if ns == Namespace::User {
                return Err(invalid(format!(
                    "sysctl {name:?}: user-namespace sysctls are not supported by rustkube-rt"
                )));
            }
            let Some(path) = proc_sys_path(name) else {
                return Err(invalid(format!("sysctl {name:?} is not a valid name")));
            };
            if ns == Namespace::Net && host_network {
                return Err(invalid(format!(
                    "sysctl {name:?} not allowed with host Net enabled"
                )));
            }
            if ns == Namespace::Ipc && host_ipc {
                return Err(invalid(format!(
                    "sysctl {name:?} not allowed with host IPC enabled"
                )));
            }
            if !valid_value(value) {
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

/// `(st_dev, st_ino)` of an open file.
fn ident(fd: impl AsFd) -> rustix::io::Result<(u64, u64)> {
    let st = rustix::fs::fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

/// `true` when `fd` lives on a filesystem with magic `magic`.
fn on_fs(fd: impl AsFd, magic: i64) -> bool {
    let Ok(st) = rustix::fs::fstatfs(fd) else {
        return false;
    };
    // `f_type`'s width differs per architecture (as in `rk-mount`).
    #[allow(
        clippy::useless_conversion,
        clippy::unnecessary_cast,
        clippy::cast_possible_wrap,
        clippy::cast_lossless
    )]
    let f_type = st.f_type as i64;
    f_type == magic
}

/// Identity of this thread's own (the host's) namespace `name`.
fn host_ns(name: &str) -> Result<(u64, u64)> {
    let path = format!("/proc/thread-self/ns/{name}");
    let fd = rustix::fs::open(
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| rt_err(&format!("open {path}"), &e))?;
    if !on_fs(&fd, NSFS_MAGIC) {
        return Err(rt_err(&path, &"not an nsfs file"));
    }
    ident(&fd).map_err(|e| rt_err(&format!("fstat {path}"), &e))
}

/// The sandbox's namespace pins, each proven (see the module docs).
#[derive(Debug, Default)]
struct Pins {
    ipc: Option<OwnedFd>,
    uts: Option<OwnedFd>,
    net: Option<OwnedFd>,
}

/// Opens `sandbox/<name>` beneath the pinned sandbox directory and proves
/// it is an nsfs pin distinct from the host namespace of that type.
fn open_pin(sandbox: &OwnedFd, name: &str) -> Result<OwnedFd> {
    let fd = rk_mount::open_beneath_no_symlinks(sandbox, name, OFlags::RDONLY | OFlags::CLOEXEC)
        .map_err(|e| rt_err(&format!("open sandbox namespace pin {name:?}"), &e))?;
    if !on_fs(&fd, NSFS_MAGIC) {
        return Err(rt_err(
            &format!("sandbox namespace pin {name:?}"),
            &"not an nsfs namespace pin",
        ));
    }
    let pinned = ident(&fd).map_err(|e| rt_err(&format!("fstat pin {name:?}"), &e))?;
    if pinned == host_ns(name)? {
        return Err(rt_err(
            &format!("sandbox namespace pin {name:?}"),
            &"is the host's own namespace",
        ));
    }
    Ok(fd)
}

/// Requires the owning user namespace of `pin` to be `owner`.
fn check_owner(pin: &OwnedFd, name: &str, owner: (u64, u64)) -> Result<()> {
    let user = rustkube_rt::sys::ns_get_userns(pin)
        .map_err(|e| rt_err(&format!("owning user namespace of pin {name:?}"), &e))?;
    let got = ident(&user).map_err(|e| rt_err("fstat owning user namespace", &e))?;
    if got != owner {
        return Err(rt_err(
            &format!("sandbox namespace pin {name:?}"),
            &"is not owned by the sandbox's user namespace",
        ));
    }
    Ok(())
}

/// Writes `writes` inside the sandbox `uid` whose namespace pins live in
/// `<run_dir>/sandboxes/<uid>` (see the module docs). `user_namespace` is
/// whether the sandbox runs in its own user namespace (`hostUsers: false`).
/// Idempotent; a no-op when empty.
///
/// # Errors
/// [`ErrorKind::Runtime`] when a pin cannot be opened, is not the sandbox's
/// own namespace or cannot be joined, `/proc/sys` is not a procfs, or a
/// write fails (the sandbox must not run).
pub fn apply(
    run_dir: &Path,
    uid: &str,
    user_namespace: bool,
    writes: Vec<SysctlWrite>,
) -> Result<()> {
    if writes.is_empty() {
        return Ok(());
    }
    if !rk_kubelet::runtime::is_component(uid) {
        return Err(invalid(format!("invalid pod uid {uid:?}")));
    }
    let root = rustix::fs::open(
        run_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| rt_err(&format!("open run dir {}", run_dir.display()), &e))?;
    let sandbox = rk_mount::open_beneath_no_symlinks(
        &root,
        &format!("sandboxes/{uid}"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
    )
    .map_err(|e| rt_err("open sandbox directory", &e))?;
    let owner = if user_namespace {
        let user = open_pin(&sandbox, "user")?;
        ident(&user).map_err(|e| rt_err("fstat user pin", &e))?
    } else {
        host_ns("user")?
    };
    let wants = |ns: Namespace| writes.iter().any(|w| w.ns == ns);
    let mut pins = Pins::default();
    for (ns, name, slot) in [
        (Namespace::Ipc, "ipc", &mut pins.ipc),
        (Namespace::Uts, "uts", &mut pins.uts),
        (Namespace::Net, "net", &mut pins.net),
    ] {
        if wants(ns) {
            let pin = open_pin(&sandbox, name)?;
            check_owner(&pin, name, owner)?;
            *slot = Some(pin);
        }
    }
    let worker = std::thread::Builder::new()
        .name("rk-sysctl".to_owned())
        .spawn(move || write_in_namespaces(&pins, &writes))
        .map_err(|e| rt_err("spawn sysctl thread", &e))?;
    worker
        .join()
        .map_err(|e| rt_err("sysctl thread panicked", &format!("{e:?}")))?
}

/// Runs on the dedicated thread: join, verify `/proc/sys`, write.
fn write_in_namespaces(pins: &Pins, writes: &[SysctlWrite]) -> Result<()> {
    for (pin, ty, what) in [
        (
            &pins.ipc,
            LinkNameSpaceType::InterProcessCommunication,
            "join sandbox ipc namespace",
        ),
        (
            &pins.uts,
            LinkNameSpaceType::HostNameAndNISDomainName,
            "join sandbox uts namespace",
        ),
        (
            &pins.net,
            LinkNameSpaceType::Network,
            "join sandbox net namespace",
        ),
    ] {
        if let Some(fd) = pin {
            rustix::thread::move_into_link_name_space(fd.as_fd(), Some(ty))
                .map_err(|e| rt_err(what, &e))?;
        }
    }
    // Opened after `setns`: procfs resolves `/proc/sys/{kernel,fs/mqueue,net}`
    // against the current task's namespaces.
    let proc_sys = rustix::fs::open(
        "/proc/sys",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| rt_err("open /proc/sys", &e))?;
    if !on_fs(&proc_sys, PROC_SUPER_MAGIC) {
        return Err(rt_err("/proc/sys", &"not a procfs"));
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
            return Err(rt_err(
                &format!("write /proc/sys/{}", w.path),
                &"short write",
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

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rk-sysctl-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(dir.join("sandboxes").join("pod-1")).unwrap();
        dir
    }

    #[test]
    fn plans_namespaced_sysctls_with_confined_paths() {
        let p = plan(
            &[
                kv("kernel.shm_rmid_forced", "1"),
                kv("net.ipv4.conf.eno2/100.rp_filter", "0"),
                kv("kernel.domainname", "example"),
            ],
            false,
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
                SysctlWrite {
                    ns: Namespace::Uts,
                    path: "kernel/domainname".to_owned(),
                    value: "example".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn refuses_node_global_traversal_bad_values_and_host_net() {
        for bad in [
            kv("kernel.core_pattern", "|/evil"),
            kv("kernel.hostname", "x"),
            kv("vm.overcommit_memory", "1"),
            kv("user.max_user_namespaces", "0"),
            kv("net.ipv4.conf.//.//.//.kernel.core_pattern", "x"),
            kv("net..x", "1"),
            kv("kernel.shm_rmid_forced", "1\0"),
            kv("kernel.shm_rmid_forced", "1\n0"),
            kv("kernel.shm_rmid_forced", "1\r"),
        ] {
            assert!(
                plan(std::slice::from_ref(&bad), false, false).is_err(),
                "{bad:?}"
            );
        }
        let e = plan(&[kv("net.ipv4.tcp_syncookies", "1")], true, false).unwrap_err();
        assert!(e.detail().contains("host Net"), "{e}");
        // IPC sysctls stay allowed: a `hostNetwork` sandbox still has its own ipc ns.
        assert!(plan(&[kv("kernel.shm_rmid_forced", "1")], true, false).is_ok());
        // `hostIPC`: no IPC namespace of its own, so IPC sysctls (they would
        // rewrite the node's) are refused while net / uts ones stay allowed.
        for ipc in [
            "kernel.shm_rmid_forced",
            "kernel.msgmax",
            "fs.mqueue.msg_max",
        ] {
            let e = plan(&[kv(ipc, "1")], false, true).unwrap_err();
            assert!(e.detail().contains("host IPC"), "{ipc}: {e}");
        }
        assert!(plan(&[kv("net.ipv4.tcp_syncookies", "1")], false, true).is_ok());
        assert!(plan(&[kv("kernel.domainname", "x")], true, true).is_ok());
    }

    #[test]
    fn apply_refuses_missing_planted_and_symlinked_pins() {
        let dir = scratch("pins");
        let sb = dir.join("sandboxes").join("pod-1");
        let w = || plan(&[kv("kernel.shm_rmid_forced", "1")], false, false).unwrap();
        let e = apply(&dir, "pod-1", false, w()).unwrap_err();
        assert!(e.detail().contains("open sandbox namespace pin"), "{e}");
        // A planted regular file is not an nsfs pin.
        std::fs::write(sb.join("ipc"), b"").unwrap();
        let e = apply(&dir, "pod-1", false, w()).unwrap_err();
        assert!(e.detail().contains("not an nsfs namespace pin"), "{e}");
        // A symlinked pin (here: to the host's own namespace) is never followed.
        std::fs::remove_file(sb.join("ipc")).unwrap();
        std::os::unix::fs::symlink("/proc/self/ns/ipc", sb.join("ipc")).unwrap();
        let e = apply(&dir, "pod-1", false, w()).unwrap_err();
        assert!(e.detail().contains("open sandbox namespace pin"), "{e}");
        // Nor is a symlinked sandbox directory.
        std::fs::remove_dir_all(dir.join("sandboxes")).unwrap();
        std::fs::create_dir_all(dir.join("elsewhere").join("pod-1")).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("sandboxes")).unwrap();
        let e = apply(&dir, "pod-1", false, w()).unwrap_err();
        assert!(e.detail().contains("open sandbox directory"), "{e}");
        assert!(apply(&dir, "../x", false, w()).is_err());
        assert!(apply(&dir, "pod-1", false, Vec::new()).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn host_namespace_identity_is_readable() {
        // The comparison baseline every pin is checked against.
        let a = host_ns("ipc").unwrap();
        assert_eq!(a, host_ns("ipc").unwrap());
        assert_ne!(a, host_ns("net").unwrap());
    }
}
