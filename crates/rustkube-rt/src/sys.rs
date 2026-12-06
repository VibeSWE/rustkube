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
    fn prctl(option: core::ffi::c_int, ...) -> core::ffi::c_int;
    fn close(fd: core::ffi::c_int) -> core::ffi::c_int;
}

/// Closes a raw file descriptor inside a freshly forked `pre_exec` child hook
/// (async-signal-safe, zero allocation).
///
/// The caller must ensure `fd` is an inherited descriptor that is no longer
/// referenced in the child process before `execve`.
pub fn close_raw_fd_in_child(fd: i32) {
    if fd >= 0 {
        // SAFETY: `close(2)` is async-signal-safe and takes an integer fd;
        // called exclusively inside a forked child `pre_exec` hook right
        // before `execve` to drop an inherited parent-only control descriptor
        // that the child never touches again.
        unsafe {
            let _ = close(fd);
        }
    }
}

/// Classic Linux BPF instruction (`struct sock_filter`, `include/uapi/linux/filter.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SockFilter {
    /// Opcode (`BPF_*`).
    pub code: u16,
    /// Jump true offset.
    pub jt: u8,
    /// Jump false offset.
    pub jf: u8,
    /// Immediate operand.
    pub k: u32,
}

const _: () = assert!(std::mem::size_of::<SockFilter>() == 8);

/// Classic Linux BPF program header (`struct sock_fprog`, `include/uapi/linux/filter.h`).
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const PR_SET_SECCOMP: core::ffi::c_int = 22;
const SECCOMP_MODE_FILTER: core::ffi::c_ulong = 2;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM(1)

#[cfg(target_arch = "x86_64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

/// Dangerous host/kernel syscalls denied (`EPERM`) by the built-in Kubernetes
/// `RuntimeDefault` seccomp profile (verified against Linux `unistd_64.h` /
/// `asm-generic/unistd.h`). Allows all container-lifecycle syscalls including
/// `execve`, `clone`/`fork`, `pidfd_open`, `sendmsg`/`recvmsg`, `setuid`,
/// `setgid`, `setgroups`, `capset`, `prctl`, and `ptrace` (subject to caps).
#[cfg(target_arch = "x86_64")]
const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 25] = [
    155, // pivot_root
    159, // adjtimex
    163, // acct
    164, // settimeofday
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    175, // init_module
    176, // delete_module
    227, // clock_settime
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    304, // open_by_handle_at
    305, // clock_adjtime
    308, // setns
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
];

#[cfg(target_arch = "aarch64")]
const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 25] = [
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    89,  // acct
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    112, // clock_settime
    142, // reboot
    170, // settimeofday
    171, // adjtimex
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    241, // perf_event_open
    265, // open_by_handle_at
    266, // clock_adjtime
    268, // setns
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
];

/// Builds the static classic-BPF program for Kubernetes `RuntimeDefault`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use]
pub const fn build_runtime_default_seccomp_bpf()
-> [SockFilter; 4 + RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 2] {
    const N: usize = RUNTIME_DEFAULT_DENIED_SYSCALLS.len();
    const LEN: usize = 4 + N + 2;
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; LEN];
    // [0]: load seccomp_data.arch (offset 4)
    prog[0] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    };
    // [1]: if arch == CURRENT_AUDIT_ARCH skip [2] (return EPERM)
    prog[1] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: CURRENT_AUDIT_ARCH,
    };
    // [2]: reject foreign-arch syscalls with EPERM
    prog[2] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    // [3]: load seccomp_data.nr (offset 0)
    prog[3] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let mut i = 0;
    while i < N {
        // If nr matches, jump to [4 + N + 1] (RET EPERM): offset = (4 + N + 1) - (4 + i + 1) = N - i.
        // `N == 25 <= u8::MAX`, so `N - i` always fits in `u8`.
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N - i) as u8;
        prog[4 + i] = SockFilter {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: RUNTIME_DEFAULT_DENIED_SYSCALLS[i],
        };
        i += 1;
    }
    // [4 + N]: default allow
    prog[4 + N] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    // [4 + N + 1]: denied -> EPERM
    prog[4 + N + 1] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
static RUNTIME_DEFAULT_BPF: [SockFilter; 4 + RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 2] =
    build_runtime_default_seccomp_bpf();

/// Installs the `RuntimeDefault` seccomp BPF filter on the calling thread via
/// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` (zero heap allocation,
/// async-signal-safe). Caller must hold `CAP_SYS_ADMIN` in its user namespace
/// or have `PR_SET_NO_NEW_PRIVS` enabled.
///
/// # Errors
/// Returns the kernel errno (`EACCES`, `EINVAL`, `ENOSYS`, …).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install_runtime_default_seccomp() -> rustix::io::Result<()> {
    let prog = SockFprog {
        #[allow(clippy::cast_possible_truncation)]
        len: RUNTIME_DEFAULT_BPF.len() as u16,
        filter: RUNTIME_DEFAULT_BPF.as_ptr(),
    };
    // SAFETY: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0)` reads
    // `prog.len` instructions from the `'static` `RUNTIME_DEFAULT_BPF` array;
    // `prog` lives for the duration of the syscall and `prctl` never retains
    // pointers to userspace memory after returning.
    let ret = unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            std::ptr::from_ref(&prog),
            0usize,
            0usize,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(rustix::io::Errno::from_raw_os_error(
            io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(rustix::io::Errno::INVAL.raw_os_error()),
        ))
    }
}

/// Unsupported target architectures fail closed with `ENOSYS` so seccomp is
/// never silently skipped.
///
/// # Errors
/// Always returns `ENOSYS`.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install_runtime_default_seccomp() -> rustix::io::Result<()> {
    Err(rustix::io::Errno::NOSYS)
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

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_bpf_jump_targets_are_exact() {
        let prog = build_runtime_default_seccomp_bpf();
        let n = RUNTIME_DEFAULT_DENIED_SYSCALLS.len();
        assert_eq!(prog.len(), 4 + n + 2);
        // Arch check jumps over the foreign-arch EPERM return on match.
        assert_eq!(prog[0].k, 4);
        assert_eq!(prog[1].jt, 1);
        assert_eq!(prog[2].k, SECCOMP_RET_ERRNO_EPERM);
        // Syscall nr load.
        assert_eq!(prog[3].k, 0);
        // Every denied syscall jump lands on the final RET EPERM slot (`4 + n + 1`).
        for (i, &nr) in RUNTIME_DEFAULT_DENIED_SYSCALLS.iter().enumerate() {
            let idx = 4 + i;
            assert_eq!(prog[idx].k, nr);
            assert_eq!(idx + 1 + usize::from(prog[idx].jt), 4 + n + 1);
            assert_eq!(prog[idx].jf, 0);
        }
        assert_eq!(prog[4 + n].k, SECCOMP_RET_ALLOW);
        assert_eq!(prog[4 + n + 1].k, SECCOMP_RET_ERRNO_EPERM);
    }
}
