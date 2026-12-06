//! The crate's only `unsafe` island: two syscalls rustix 1.1.6 exposes solely as
//! `unsafe fn`, plus the single-threaded `fork` + child hook of `rustkube-launch exec`.
//! Every other syscall (`setns`, `pivot_root`, `mount`, `capset`,
//! `prctl`, `inotify`, `pidfd_*`, `SCM_RIGHTS`) goes through rustix's safe API.
//!
//! * `ioctl(pidfd, PIDFD_GET_INFO, &mut pidfd_info)` (Linux 6.13+, `PIDFD_INFO_EXIT`
//!   since 6.15) — rustix has no typed wrapper, and `rustix::ioctl::ioctl` is `unsafe`
//!   because the caller vouches for the opcode/struct pairing.
//! * `unshare(2)` — `rustix::thread::unshare` is deprecated in favour of
//!   `unshare_unsafe`, because `CLONE_FILES` can strand fds created by other threads.
//! * [`spawn_forked`] — `CommandExt::pre_exec`: `rustkube-launch exec` `fork`s
//!   **itself** (no intermediate `execve` of a helper) and runs a setup hook in the
//!   child — `setns(mnt)`, `chdir`, identity — right before the user command's
//!   `execve`. The process stays non-dumpable from before `setns(pid)` through that
//!   `execve` (an `execve` would reset dumpability while still in the host mount
//!   namespace), and no container-supplied library is ever loaded into host code.
//!
//! Sanctioned exception to the workspace `unsafe_code = "forbid"` (this crate sets
//! `deny` and allows it only here). Removal path: upstream a safe `pidfd_get_info` and a
//! namespace-only `unshare` into rustix (`spawn_forked` stays: forking is inherently
//! unsafe, and its soundness rests on the launcher being single-threaded).

#![allow(unsafe_code)]

use std::io;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;

use rustix::ioctl::{Updater, ioctl, opcode};
use rustix::thread::UnshareFlags;

/// `struct pidfd_info` from `include/uapi/linux/pidfd.h` (`PIDFD_INFO_SIZE_VER0` = 64 B).
///
/// `exit_code` occupies the former `__spare0` slot, so the struct size is identical on
/// 6.13/6.14 (which simply never set `PIDFD_INFO_EXIT` in `mask`) and 6.15+.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PidfdInfoRaw {
    /// Request mask on input; kernel-filled "valid fields" mask on output.
    pub mask: u64,
    /// cgroup v2 id (`PIDFD_INFO_CGROUPID`).
    pub cgroupid: u64,
    /// pid in the caller's pid namespace.
    pub pid: u32,
    /// Thread-group id.
    pub tgid: u32,
    /// Parent pid.
    pub ppid: u32,
    /// Real uid.
    pub ruid: u32,
    /// Real gid.
    pub rgid: u32,
    /// Effective uid.
    pub euid: u32,
    /// Effective gid.
    pub egid: u32,
    /// Saved uid.
    pub suid: u32,
    /// Saved gid.
    pub sgid: u32,
    /// Filesystem uid.
    pub fsuid: u32,
    /// Filesystem gid.
    pub fsgid: u32,
    /// `wait(2)`-format status, valid iff `mask & PIDFD_INFO_EXIT`.
    pub exit_code: i32,
}

const _: () = assert!(std::mem::size_of::<PidfdInfoRaw>() == 64);

/// `PIDFS_IOCTL_MAGIC`.
const PIDFS_IOCTL_MAGIC: u8 = 0xFF;
/// `PIDFD_GET_INFO = _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info)`.
const PIDFD_GET_INFO: rustix::ioctl::Opcode =
    opcode::read_write::<PidfdInfoRaw>(PIDFS_IOCTL_MAGIC, 11);
/// The raw `PIDFD_GET_INFO` request number (pinned by a unit test and a `const`
/// assert: a wrong opcode would silently turn every query into `ENOTTY`).
#[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
pub const PIDFD_GET_INFO_OPCODE: u64 = PIDFD_GET_INFO as u64;
// `_IOC(_IOC_READ|_IOC_WRITE = 3, 0xFF, 11, 64)` on the asm-generic ioctl layout.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const _: () = assert!(PIDFD_GET_INFO_OPCODE == 0xC040_FF0B);

/// Issues `PIDFD_GET_INFO` with request `mask`; returns the kernel-filled struct.
///
/// # Errors
/// `ENOTTY`/`EINVAL` on kernels without the ioctl (< 6.13), `ESRCH` when the task is
/// reaped and the requested fields need a live task, or `EBADF` for non-pidfds.
pub fn pidfd_get_info<Fd: AsFd>(pidfd: Fd, mask: u64) -> io::Result<PidfdInfoRaw> {
    let mut info = PidfdInfoRaw {
        mask,
        ..PidfdInfoRaw::default()
    };
    loop {
        // SAFETY: `PIDFD_GET_INFO` is `_IOWR(0xFF, 11, struct pidfd_info)` and
        // `PidfdInfoRaw` is a `#[repr(C)]` mirror of the 64-byte VER0 layout (asserted
        // above); the kernel copies at most `size_of::<PidfdInfoRaw>()` bytes in and
        // out of the exclusively borrowed `info`, which outlives the call.
        let res = unsafe {
            let ctl = Updater::<PIDFD_GET_INFO, PidfdInfoRaw>::new(&mut info);
            ioctl(pidfd.as_fd(), ctl)
        };
        match res {
            Ok(()) => return Ok(info),
            // A signal interrupted the ioctl: retry with the original request mask.
            Err(rustix::io::Errno::INTR) => {
                info = PidfdInfoRaw {
                    mask,
                    ..PidfdInfoRaw::default()
                };
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Number of threads of the calling process (`Threads:` in `/proc/self/status`).
///
/// # Errors
/// `/proc/self/status` unreadable or without a parsable `Threads:` line.
pub fn thread_count() -> io::Result<u32> {
    let s = std::fs::read_to_string("/proc/self/status")?;
    s.lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no Threads: line"))
}

/// Spawns `cmd` by `fork`ing **this** process and running `hook` in the child between
/// `fork` and the `execve` of `cmd`'s program (std's `pre_exec`): no helper binary is
/// `execve`d in between, so the child inherits the parent's `PR_SET_DUMPABLE = 0` (and
/// its namespaces) continuously up to the user command's own `execve`. A hook error,
/// or a failed `execve`, is reported back through std's internal `CLOEXEC` error pipe
/// as this call's `Err` (the child exits without running anything else). The hook must
/// be async-signal-safe (no heap allocation): see the `SAFETY` note below.
///
/// Refuses (`EPERM`-like `Other` error) unless the caller is single-threaded.
///
/// # Errors
/// Multi-threaded caller, `fork`/`execve` failure, or the hook's error.
pub fn spawn_forked<F>(cmd: &mut std::process::Command, hook: F) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    if thread_count()? != 1 {
        return Err(io::Error::other(
            "spawn_forked requires a single-threaded process",
        ));
    }
    // SAFETY: `pre_exec` is `unsafe` because the hook runs in the forked child, where
    // in a *multi-threaded* parent another thread may have held a lock (malloc, stdio)
    // at `fork` time, so only async-signal-safe code is sound. Belt and braces:
    // `rustkube-launch` is strictly single-threaded (checked right above: `Threads:
    // 1`), **and** its hook (`launch::ExecChild`) is async-signal-safe on its own — every
    // `CString`, slice and value it uses is built before `fork`, it issues raw
    // syscalls only, never allocates or frees heap memory (pinned by
    // `tests/alloc.rs`), and reports failures as a fixed-size record plus a raw
    // `errno`. It only touches the child's own copies of fds/memory; nothing it does is
    // observable by the parent except through std's error pipe and its report pipe.
    unsafe {
        cmd.pre_exec(hook);
    }
    cmd.spawn()
}

/// `unshare(flags)` restricted to namespace flags (never `CLONE_FILES`/`CLONE_FS`).
///
/// # Errors
/// `EINVAL` if `flags` contains `FILES`/`FS`, otherwise the kernel's `unshare(2)` error.
pub fn unshare_namespaces(flags: UnshareFlags) -> io::Result<()> {
    if flags.intersects(UnshareFlags::FILES | UnshareFlags::FS) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: the only unsoundness of `unshare_unsafe` is `CLONE_FILES` letting one
    // thread observe fds from a table it no longer shares; `FILES` (and `FS`) are
    // rejected above, and namespace flags never affect fd-table sharing.
    unsafe { rustix::thread::unshare_unsafe(flags) }?;
    Ok(())
}

/// `MOUNT_ATTR_RDONLY` (`include/uapi/linux/mount.h`).
pub const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID` (`include/uapi/linux/mount.h`).
pub const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `MOUNT_ATTR_NODEV` (`include/uapi/linux/mount.h`).
pub const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
/// `MOUNT_ATTR_IDMAP` (`include/uapi/linux/mount.h`): attach an ID mapping from
/// `MountAttrRaw::userns_fd` to a detached mount.
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// `AT_EMPTY_PATH` (`include/uapi/linux/fcntl.h`).
const AT_EMPTY_PATH: i32 = 0x1000;
/// `AT_RECURSIVE` (`include/uapi/linux/fcntl.h`).
const AT_RECURSIVE: i32 = 0x8000;

/// Linux `SYS_mount_setattr` (442 on both `x86_64` and `aarch64` per
/// `include/uapi/asm-generic/unistd.h` and `arch/x86/entry/syscalls/syscall_64.tbl`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_MOUNT_SETATTR: core::ffi::c_long = 442;

/// `struct mount_attr` (`MOUNT_ATTR_SIZE_VER0 = 32` B, `include/uapi/linux/mount.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MountAttrRaw {
    /// Mount attributes to set (`MOUNT_ATTR_*`).
    pub attr_set: u64,
    /// Mount attributes to clear.
    pub attr_clr: u64,
    /// Mount propagation change (`0` = unchanged).
    pub propagation: u64,
    /// User namespace fd when `attr_set` includes [`MOUNT_ATTR_IDMAP`].
    pub userns_fd: u64,
}

const _: () = assert!(std::mem::size_of::<MountAttrRaw>() == 32);

unsafe extern "C" {
    fn syscall(number: core::ffi::c_long, ...) -> core::ffi::c_long;
    fn setfsuid(fsuid: u32) -> core::ffi::c_int;
    fn setfsgid(fsgid: u32) -> core::ffi::c_int;
}

/// Sets the calling thread's filesystem UID (`setfsuid(2)`), returning the
/// previous filesystem UID. Pass `u32::MAX` to query without changing.
#[must_use]
pub fn set_fsuid(uid: u32) -> u32 {
    // SAFETY: `setfsuid(2)` takes a plain integer UID and never dereferences
    // memory; returning the previous `fsuid` as a `c_int` preserves its 32-bit
    // bit pattern on Linux.
    let prev = unsafe { setfsuid(uid) };
    u32::from_ne_bytes(prev.to_ne_bytes())
}

/// Sets the calling thread's filesystem GID (`setfsgid(2)`), returning the
/// previous filesystem GID. Pass `u32::MAX` to query without changing.
#[must_use]
pub fn set_fsgid(gid: u32) -> u32 {
    // SAFETY: `setfsgid(2)` takes a plain integer GID and never dereferences
    // memory; returning the previous `fsgid` as a `c_int` preserves its 32-bit
    // bit pattern on Linux.
    let prev = unsafe { setfsgid(gid) };
    u32::from_ne_bytes(prev.to_ne_bytes())
}

/// Applies `mount_setattr(mount_fd, "", AT_EMPTY_PATH, &attr, 32)` with
/// `MOUNT_ATTR_IDMAP | extra_set` and `userns_fd` on a **detached** mount tree
/// (`open_tree(OPEN_TREE_CLONE)` or `fsmount`).
///
/// # Errors
/// Kernel errno (`EINVAL` if attached or already idmapped or filesystem lacks
/// `FS_ALLOW_IDMAP`, `EPERM` without `CAP_SYS_ADMIN`, `EBADF` for invalid fds,
/// `ENOSYS` on kernels < 5.12).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn mount_setattr_idmap<M: AsFd, U: AsFd>(
    mount_fd: M,
    userns_fd: U,
    extra_set: u64,
) -> io::Result<()> {
    mount_setattr_idmap_flags(mount_fd, userns_fd, extra_set, AT_EMPTY_PATH)
}

/// Like [`mount_setattr_idmap`], passing `AT_EMPTY_PATH | AT_RECURSIVE` so
/// every submount in a recursively cloned detached rootfs tree receives the
/// same ID mapping and attribute bits.
///
/// # Errors
/// As [`mount_setattr_idmap`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn mount_setattr_idmap_recursive<M: AsFd, U: AsFd>(
    mount_fd: M,
    userns_fd: U,
    extra_set: u64,
) -> io::Result<()> {
    mount_setattr_idmap_flags(mount_fd, userns_fd, extra_set, AT_EMPTY_PATH | AT_RECURSIVE)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn mount_setattr_idmap_flags<M: AsFd, U: AsFd>(
    mount_fd: M,
    userns_fd: U,
    extra_set: u64,
    at_flags: i32,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let mfd = mount_fd.as_fd().as_raw_fd();
    let ufd = u64::try_from(userns_fd.as_fd().as_raw_fd())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let attr = MountAttrRaw {
        attr_set: MOUNT_ATTR_IDMAP | extra_set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: ufd,
    };
    let empty = c"";
    loop {
        // SAFETY: `SYS_MOUNT_SETATTR` (442 on x86_64/aarch64) takes
        // `(int dfd, const char *path, unsigned int flags, struct mount_attr *uattr, size_t usize)`.
        // `empty` is a valid NUL-terminated static string, `attr` is a `#[repr(C)]`
        // 32-byte `MOUNT_ATTR_SIZE_VER0` struct that outlives the syscall, and
        // `mfd`/`ufd` are live borrowed fds for the duration of the call.
        let ret = unsafe {
            syscall(
                SYS_MOUNT_SETATTR,
                mfd,
                empty.as_ptr(),
                at_flags,
                std::ptr::from_ref(&attr),
                std::mem::size_of::<MountAttrRaw>(),
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_count_reads_proc() {
        // The libtest harness runs this on a worker thread: >= 1 always.
        assert!(thread_count().unwrap() >= 1);
    }

    #[test]
    fn spawn_forked_refuses_multithreaded_callers() {
        let keep = std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(2)));
        let mut cmd = std::process::Command::new("/bin/true");
        let e = spawn_forked(&mut cmd, || Ok(())).unwrap_err();
        assert!(e.to_string().contains("single-threaded"), "{e}");
        keep.join().unwrap();
    }

    #[test]
    fn mount_setattr_idmap_rejects_non_mount_fd_with_kernel_errno() {
        let f = std::fs::File::open("/dev/null").unwrap();
        let e = mount_setattr_idmap(&f, &f, 0).unwrap_err();
        assert!(e.raw_os_error().is_some(), "expected OS errno, got {e}");
    }

    #[test]
    fn set_fsuid_and_fsgid_query_current_ids_without_changing() {
        let uid = set_fsuid(u32::MAX);
        let gid = set_fsgid(u32::MAX);
        assert_eq!(uid, rustix::process::geteuid().as_raw());
        assert_eq!(gid, rustix::process::getegid().as_raw());
    }
}
