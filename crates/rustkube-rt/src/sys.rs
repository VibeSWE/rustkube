//! The crate's only `unsafe` island: two syscalls rustix 1.1.6 exposes solely as
//! `unsafe fn`, plus the single-threaded `fork` + child hook of `rustkube-launch exec`.
//! Every other syscall (`setns`, `pivot_root`, `mount`, `capset`,
//! `prctl`, `inotify`, `pidfd_*`, `SCM_RIGHTS`) goes through rustix's safe API.
//!
//! * `ioctl(pidfd, PIDFD_GET_INFO, &mut pidfd_info)` (Linux 6.13+, `PIDFD_INFO_EXIT`
//!   since 6.15) — rustix has no typed wrapper, and `rustix::ioctl::ioctl` is `unsafe`
//!   because the caller vouches for the opcode/struct pairing.
//! * `ioctl(nsfd, NS_GET_USERNS)` — the owning user namespace of a namespace fd
//!   ([`ns_get_userns`]); same reason (no typed rustix wrapper, `ioctl` is `unsafe`).
//! * `unshare(2)` — `rustix::thread::unshare` is deprecated in favour of
//!   `unshare_unsafe`, because `CLONE_FILES` can strand fds created by other threads.
//! * `signal(SIGCHLD, SIG_IGN)` ([`ignore_sigchld`]) — rustix 1.1.6 exposes
//!   `sigaction` only through its unstable `runtime` module; the shared-PID
//!   pod reaper needs the kernel's auto-reap disposition and nothing else.
//! * [`spawn_forked`] — `CommandExt::pre_exec`: `rustkube-launch exec` `fork`s
//!   **itself** (no intermediate `execve` of a helper) and runs a setup hook in the
//!   child — `setns(mnt)`, `chdir`, identity — right before the user command's
//!   `execve`. The process stays non-dumpable from before `setns(pid)` through that
//!   `execve` (an `execve` would reset dumpability while still in the host mount
//!   namespace), and no container-supplied library is ever loaded into host code.
//! * `madvise(MADV_DONTNEED)` ([`release_clean_exe_pages`], F-096) — `rustix::mm::madvise`
//!   is `unsafe` because dropping pages can change memory; it is applied only to private,
//!   read-only executable mappings with no copy-on-write page, which refault identically.
//! * `bpf(2)` ([`bpf_load_cgroup_device`], [`bpf_attach_cgroup_device`],
//!   [`bpf_query_cgroup_device`], F-301) — rustix has no `bpf` wrapper; the
//!   per-container device cgroup is a `BPF_PROG_TYPE_CGROUP_DEVICE` program.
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
    parse_threads(&std::fs::read_to_string("/proc/self/status")?)
}

/// Like [`thread_count`], reading `status` relative to a trusted procfs task
/// handle (`crate::userns::open_trusted_proc_task`) instead of `/proc/self`,
/// which does not resolve for a host-PID-namespace process whose `/proc` is
/// a target container's procfs.
///
/// # Errors
/// `status` unreadable or without a parsable `Threads:` line.
pub fn thread_count_at(proc_task: std::os::fd::BorrowedFd<'_>) -> io::Result<u32> {
    parse_threads(&crate::userns::read_task_file(proc_task, "status")?)
}

fn parse_threads(s: &str) -> io::Result<u32> {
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
/// # Safety
/// `hook` runs in the forked child between `fork(2)` and `execve(2)` (via
/// `CommandExt::pre_exec`): the caller must ensure `hook` only performs
/// async-signal-safe operations (no heap allocation, no Rust/libc locks) and
/// does not violate memory or I/O safety invariants of the child process.
///
/// # Errors
/// Multi-threaded caller, `fork`/`execve` failure, or the hook's error.
pub unsafe fn spawn_forked<F>(
    cmd: &mut std::process::Command,
    hook: F,
) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    // SAFETY: Caller upholds the `pre_exec` async-signal-safety contract of `hook`.
    unsafe { spawn_forked_checked(cmd, hook, thread_count()?) }
}

/// [`spawn_forked`] whose single-thread check reads `status` through the
/// trusted procfs task handle `proc_task` (see [`thread_count_at`]).
///
/// # Safety
/// Same as [`spawn_forked`]: `hook` must be strictly async-signal-safe in the
/// forked child between `fork(2)` and `execve(2)`.
///
/// # Errors
/// As [`spawn_forked`].
pub unsafe fn spawn_forked_at<F>(
    cmd: &mut std::process::Command,
    proc_task: std::os::fd::BorrowedFd<'_>,
    hook: F,
) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    // SAFETY: Caller upholds the `pre_exec` async-signal-safety contract of `hook`.
    unsafe { spawn_forked_checked(cmd, hook, thread_count_at(proc_task)?) }
}

unsafe fn spawn_forked_checked<F>(
    cmd: &mut std::process::Command,
    hook: F,
    threads: u32,
) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    if threads != 1 {
        return Err(io::Error::other(
            "spawn_forked requires a single-threaded process",
        ));
    }
    // SAFETY: Caller vouches that `hook` is async-signal-safe and does not
    // violate child-process memory/fd invariants; in addition, we verify above
    // that the process is single-threaded (`Threads: 1`).
    unsafe {
        cmd.pre_exec(hook);
    }
    cmd.spawn()
}

/// Spawns a confined `--target` PID-namespace payload child from a
/// single-threaded launcher (verified through the trusted `proc_task` handle):
/// closes the inherited parent `close_fd`, optionally establishes a controlling
/// session/TTY, and verifies `PR_GET_DUMPABLE == 0` right before `execve`.
pub(crate) fn spawn_confined_payload(
    cmd: &mut std::process::Command,
    proc_task: std::os::fd::BorrowedFd<'_>,
    close_fd: std::os::fd::BorrowedFd<'_>,
    tty: bool,
) -> io::Result<std::process::Child> {
    let raw_close_fd = std::os::fd::AsRawFd::as_raw_fd(&close_fd);
    // SAFETY: `spawn_forked_at` verifies single-threadedness via `proc_task`;
    // the hook performs only async-signal-safe syscalls (`close`, `setsid`,
    // `ioctl(TIOCSCTTY)`, `prctl(PR_GET_DUMPABLE)`), and `raw_close_fd` is an
    // inherited parent status descriptor never accessed in the child.
    unsafe {
        spawn_forked_at(cmd, proc_task, move || {
            close_raw_fd_in_child(raw_close_fd);
            if tty {
                rustix::process::setsid()
                    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())
                    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            }
            match rustix::process::dumpable_behavior() {
                Ok(rustix::process::DumpableBehavior::NotDumpable) => Ok(()),
                Ok(_) => Err(io::Error::from_raw_os_error(
                    rustix::io::Errno::PERM.raw_os_error(),
                )),
                Err(e) => Err(io::Error::from_raw_os_error(e.raw_os_error())),
            }
        })
    }
}

/// Spawns an `exec` child using the audited, zero-allocation [`crate::launch::ExecChild`]
/// `pre_exec` plan.
pub(crate) fn spawn_exec_child(
    cmd: &mut std::process::Command,
    mut plan: crate::launch::ExecChild,
) -> io::Result<std::process::Child> {
    // SAFETY: `spawn_forked` verifies single-threadedness; `ExecChild::hook`
    // is a fixed, zero-alloc, async-signal-safe syscall sequence (verified by
    // `tests/alloc.rs`).
    unsafe { spawn_forked(cmd, move || plan.hook()) }
}

/// Spawns the `pidns-stage` helper inside `user` (as root with empty
/// supplementary groups) and unshares `CLONE_NEWNS | CLONE_NEWPID`.
pub(crate) fn spawn_in_userns_new_pid_mnt(
    cmd: &mut std::process::Command,
    user: std::os::fd::OwnedFd,
) -> io::Result<std::process::Child> {
    // SAFETY: `spawn_forked` verifies single-threadedness; the hook issues only
    // async-signal-safe syscalls (`setns`, `setgroups`, `setgid`, `setuid`,
    // `unshare`) with no heap allocation or locking.
    unsafe {
        spawn_forked(cmd, move || {
            let os = |e: rustix::io::Errno| io::Error::from_raw_os_error(e.raw_os_error());
            rustix::thread::move_into_link_name_space(
                std::os::fd::AsFd::as_fd(&user),
                Some(rustix::thread::LinkNameSpaceType::User),
            )
            .map_err(os)?;
            rustix::thread::set_thread_groups(&[]).map_err(os)?;
            rustix::thread::set_thread_gid(rustix::process::Gid::ROOT).map_err(os)?;
            rustix::thread::set_thread_uid(rustix::process::Uid::ROOT).map_err(os)?;
            unshare_namespaces(UnshareFlags::NEWNS | UnshareFlags::NEWPID)
        })
    }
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
/// `MOUNT_ATTR_NOEXEC` (`include/uapi/linux/mount.h`).
pub const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `MS_PRIVATE` propagation type for [`MountAttrRaw::propagation`].
pub const MS_PRIVATE: u64 = 1 << 18;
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
    fn signal(signum: core::ffi::c_int, handler: usize) -> usize;
    fn syscall(number: core::ffi::c_long, ...) -> core::ffi::c_long;
    fn setfsuid(fsuid: u32) -> core::ffi::c_int;
    fn setfsgid(fsgid: u32) -> core::ffi::c_int;
    fn prctl(option: core::ffi::c_int, ...) -> core::ffi::c_int;
    fn close(fd: core::ffi::c_int) -> core::ffi::c_int;
}

/// `SIGCHLD` (`asm-generic/signal.h`, all supported architectures).
const SIGCHLD: core::ffi::c_int = 17;
/// `SIG_IGN` (`(__sighandler_t)1`).
const SIG_IGN: usize = 1;
/// `SIG_ERR` (`(__sighandler_t)-1`).
const SIG_ERR: usize = usize::MAX;

/// Sets `SIGCHLD` to `SIG_IGN` for the calling process: children (and, for
/// a PID-namespace init, every orphan reparented to it) are reaped by the
/// kernel on exit (POSIX.1-2001 `SA_NOCLDWAIT` semantics) — the
/// shared-PID pod reaper's whole job, with no handler code at all.
///
/// # Errors
/// `signal(2)` failure.
pub fn ignore_sigchld() -> io::Result<()> {
    // SAFETY: installs the kernel-handled `SIG_IGN` disposition — no Rust (or
    // any user) code ever runs in signal context, so there is no
    // async-signal-safety or reentrancy obligation; `signal` only reads its
    // two integer arguments.
    let prev = unsafe { signal(SIGCHLD, SIG_IGN) };
    if prev == SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Closes a raw file descriptor inside a freshly forked `pre_exec` child hook
/// (async-signal-safe, zero allocation).
///
/// # Safety
/// Closing an arbitrary raw file descriptor violates Rust's I/O safety if any
/// `OwnedFd` or `BorrowedFd` still relies on it. The caller must invoke this
/// only inside a forked child right before `execve` on an inherited parent-only
/// descriptor that is never accessed again in the child process.
pub unsafe fn close_raw_fd_in_child(fd: i32) {
    if fd >= 0 {
        // SAFETY: Caller guarantees `fd` is an unreferenced inherited
        // descriptor in a forked child right before `execve`; `close(2)` is
        // async-signal-safe.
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
#[cfg(target_arch = "x86_64")]
const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K (unsigned >=)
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
pub(crate) const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 60] = [
    103, // syslog
    134, // uselib
    135, // personality
    139, // sysfs
    153, // vhangup
    154, // modify_ldt
    155, // pivot_root
    156, // _sysctl
    159, // adjtimex
    163, // acct
    164, // settimeofday
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    170, // sethostname
    171, // setdomainname
    172, // iopl
    173, // ioperm
    174, // create_module
    175, // init_module
    176, // delete_module
    177, // get_kernel_syms
    178, // query_module
    179, // quotactl
    180, // nfsservctl
    212, // lookup_dcookie
    227, // clock_settime
    237, // mbind
    238, // set_mempolicy
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    256, // migrate_pages
    272, // unshare
    279, // move_pages
    298, // perf_event_open
    304, // open_by_handle_at
    305, // clock_adjtime
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    467, // open_tree_attr
];

#[cfg(target_arch = "aarch64")]
pub(crate) const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 50] = [
    18,  // lookup_dcookie
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    58,  // vhangup
    60,  // quotactl
    89,  // acct
    92,  // personality
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    112, // clock_settime
    116, // syslog
    142, // reboot
    161, // sethostname
    162, // setdomainname
    170, // settimeofday
    171, // adjtimex
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    235, // mbind
    237, // set_mempolicy
    238, // migrate_pages
    239, // move_pages
    241, // perf_event_open
    265, // open_by_handle_at
    266, // clock_adjtime
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    272, // kcmp
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    467, // open_tree_attr
];

/// `__X32_SYSCALL_BIT` (`arch/x86/include/uapi/asm/unistd.h`): x32-ABI
/// syscalls arrive with `AUDIT_ARCH_X86_64` and `nr | 0x4000_0000`, so a filter
/// that only compares native numbers would let `__X32_SYSCALL_BIT | SYS_mount`
/// bypass every denial. `RuntimeDefault` rejects the whole x32 range up front.
#[cfg(target_arch = "x86_64")]
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Number of x32-guard instructions emitted between the `nr` load and the
/// native denylist (`1` on `x86_64`, `0` elsewhere).
#[cfg(target_arch = "x86_64")]
const X32_GUARD_LEN: usize = 1;
#[cfg(target_arch = "aarch64")]
const X32_GUARD_LEN: usize = 0;

/// Header length: arch load, arch check, foreign-arch reject, nr load, then the
/// optional x32 guard.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SECCOMP_HDR_LEN: usize = 4 + X32_GUARD_LEN;

/// Total instruction count of the `RuntimeDefault` classic-BPF program.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub const RUNTIME_DEFAULT_SECCOMP_PROG_LEN: usize =
    SECCOMP_HDR_LEN + RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 2;

// Every conditional jump offset must fit the 8-bit `jt` field.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const _: () = assert!(RUNTIME_DEFAULT_DENIED_SYSCALLS.len() < 255);

/// Builds the static classic-BPF program for Kubernetes `RuntimeDefault`.
///
/// Layout (`H = SECCOMP_HDR_LEN`, `N = denied syscalls`):
/// `[0]` load arch, `[1]` arch == native ? skip : fallthrough, `[2]` RET EPERM
/// (any foreign/compat audit arch), `[3]` load nr, `[4]` (`x86_64` only)
/// `nr >= __X32_SYSCALL_BIT` → RET EPERM, `[H..H+N]` native denylist,
/// `[H+N]` RET ALLOW, `[H+N+1]` RET EPERM.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use]
pub const fn build_runtime_default_seccomp_bpf() -> [SockFilter; RUNTIME_DEFAULT_SECCOMP_PROG_LEN] {
    const N: usize = RUNTIME_DEFAULT_DENIED_SYSCALLS.len();
    const H: usize = SECCOMP_HDR_LEN;
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; RUNTIME_DEFAULT_SECCOMP_PROG_LEN];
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
    // [2]: reject foreign-arch syscalls (i386 compat, etc.) with EPERM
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
    // [4] (x86_64): unsigned nr >= __X32_SYSCALL_BIT -> jump to final RET EPERM
    // at [H + N + 1]: offset = (H + N + 1) - (4 + 1) = N + 1 (H == 5).
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N + 1) as u8;
        prog[4] = SockFilter {
            code: BPF_JMP_JGE_K,
            jt,
            jf: 0,
            k: X32_SYSCALL_BIT,
        };
    }
    let mut i = 0;
    while i < N {
        // If nr matches, jump to [H + N + 1] (RET EPERM): offset = (H + N + 1) - (H + i + 1) = N - i.
        // `N + 1 <= u8::MAX` (const-asserted), so `N - i` always fits in `u8`.
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N - i) as u8;
        // BCE: `const` seccomp builder; `i < N` and `prog.len() == H + N + 2`, so OOB is a compile error.
        #[allow(clippy::indexing_slicing)]
        {
            prog[H + i] = SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: RUNTIME_DEFAULT_DENIED_SYSCALLS[i],
            };
        }
        i += 1;
    }
    // [H + N]: default allow
    prog[H + N] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    // [H + N + 1]: denied -> EPERM
    prog[H + N + 1] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
static RUNTIME_DEFAULT_BPF: [SockFilter; RUNTIME_DEFAULT_SECCOMP_PROG_LEN] =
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
    install_seccomp_bpf(&RUNTIME_DEFAULT_BPF)
}

/// Installs an arbitrary compiled classic-BPF seccomp filter `filters` on the
/// calling thread via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`
/// (zero heap allocation, async-signal-safe).
///
/// # Errors
/// Returns `EINVAL` if `filters` is empty or exceeds `u16::MAX`, or the kernel
/// errno from `prctl(2)`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install_seccomp_bpf(filters: &[SockFilter]) -> rustix::io::Result<()> {
    let Ok(len) = u16::try_from(filters.len()) else {
        return Err(rustix::io::Errno::INVAL);
    };
    if len == 0 {
        return Err(rustix::io::Errno::INVAL);
    }
    let prog = SockFprog {
        len,
        filter: filters.as_ptr(),
    };
    // SAFETY: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0)` reads
    // `prog.len` instructions from `filters` for the duration of the syscall
    // and never retains userspace pointers after returning.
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

/// Evaluates a classic-BPF seccomp filter against `(arch, nr)` (for testing).
#[cfg(test)]
pub(crate) fn eval_seccomp_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
    let mut a = 0u32;
    let mut pc = 0usize;
    while pc < prog.len() {
        let ins = prog[pc];
        match ins.code {
            BPF_LD_W_ABS => {
                a = match ins.k {
                    0 => nr,
                    4 => arch,
                    k => panic!("unexpected seccomp_data offset {k}"),
                };
                pc += 1;
            }
            BPF_JMP_JEQ_K => {
                pc += 1 + usize::from(if a == ins.k { ins.jt } else { ins.jf });
            }
            BPF_JMP_JGE_K => {
                pc += 1 + usize::from(if a >= ins.k { ins.jt } else { ins.jf });
            }
            BPF_RET_K => return ins.k,
            op => panic!("unexpected BPF opcode {op:#x} at pc {pc}"),
        }
    }
    panic!("seccomp BPF program ran off the end without RET");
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

/// Unsupported target architectures fail closed with `ENOSYS`.
///
/// # Errors
/// Always returns `ENOSYS`.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install_seccomp_bpf(_filters: &[SockFilter]) -> rustix::io::Result<()> {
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
    let ufd = u64::try_from(userns_fd.as_fd().as_raw_fd())
        .map_err(|_err| io::Error::from(io::ErrorKind::InvalidInput))?;
    let attr = MountAttrRaw {
        attr_set: MOUNT_ATTR_IDMAP | extra_set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: ufd,
    };
    mount_setattr_raw(mount_fd.as_fd(), &attr, at_flags)
}

/// Purely fd-based `mount_setattr(mount_fd, "", AT_EMPTY_PATH[ | AT_RECURSIVE], …)`
/// setting `attr_set` (`MOUNT_ATTR_NOSUID | …`) and, when non-zero, the
/// `propagation` type (e.g. [`MS_PRIVATE`]) on the mount `mount_fd` refers to
/// — typically a detached `open_tree(OPEN_TREE_CLONE)` tree.
///
/// Never resolves a `/proc/self/fd/N` path, so it works even when the
/// caller's `/proc` is a foreign PID namespace's procfs (e.g. the
/// `clone-proc` helper after `setns(target mnt)`, which stays in the host PID
/// namespace and therefore has no `/proc/self` there).
///
/// # Errors
/// Kernel errno (`EINVAL` for an unsupported flag or a mount outside the
/// caller's namespace that is not detached, `EPERM` without `CAP_SYS_ADMIN`,
/// `ENOSYS` on kernels < 5.12).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn mount_setattr_attrs<M: AsFd>(
    mount_fd: M,
    attr_set: u64,
    propagation: u64,
    recursive: bool,
) -> io::Result<()> {
    let attr = MountAttrRaw {
        attr_set,
        attr_clr: 0,
        propagation,
        userns_fd: 0,
    };
    let flags = if recursive {
        AT_EMPTY_PATH | AT_RECURSIVE
    } else {
        AT_EMPTY_PATH
    };
    mount_setattr_raw(mount_fd.as_fd(), &attr, flags)
}

/// Test-only helper: attempts `mount_setattr(mount_fd, "", AT_EMPTY_PATH, attr_clr=MOUNT_ATTR_RDONLY)`
/// to verify that a non-privileged container cannot clear read-only hardening via the new mount API.
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn mount_setattr_try_clear_rdonly<M: AsFd>(mount_fd: M) -> io::Result<()> {
    let attr = MountAttrRaw {
        attr_set: 0,
        attr_clr: MOUNT_ATTR_RDONLY,
        propagation: 0,
        userns_fd: 0,
    };
    mount_setattr_raw(mount_fd.as_fd(), &attr, AT_EMPTY_PATH)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn mount_setattr_raw(
    mount_fd: std::os::fd::BorrowedFd<'_>,
    attr: &MountAttrRaw,
    at_flags: i32,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let mfd = mount_fd.as_raw_fd();
    let empty = c"";
    loop {
        // SAFETY: `SYS_MOUNT_SETATTR` (442 on x86_64/aarch64) takes
        // `(int dfd, const char *path, unsigned int flags, struct mount_attr *uattr, size_t usize)`.
        // `empty` is a valid NUL-terminated static string, `attr` is a `#[repr(C)]`
        // 32-byte `MOUNT_ATTR_SIZE_VER0` struct that outlives the syscall, and
        // `mfd` (and `attr.userns_fd`, when used) are live borrowed fds for
        // the duration of the call.
        let ret = unsafe {
            syscall(
                SYS_MOUNT_SETATTR,
                mfd,
                empty.as_ptr(),
                at_flags,
                std::ptr::from_ref(attr),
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

/// `NSIO` (`include/uapi/linux/nsfs.h`).
const NSIO: u8 = 0xb7;
/// `NS_GET_USERNS = _IO(NSIO, 0x1)`.
const NS_GET_USERNS: rustix::ioctl::Opcode = opcode::none(NSIO, 0x1);
/// The raw `NS_GET_USERNS` request number (pinned by a `const` assert).
#[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
pub const NS_GET_USERNS_OPCODE: u64 = NS_GET_USERNS as u64;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const _: () = assert!(NS_GET_USERNS_OPCODE == 0xb701);

/// `ioctl(ns_fd, NS_GET_USERNS)`: no argument, a new fd as return value.
struct NsGetUserns;

// SAFETY: `NS_GET_USERNS` (`_IO(0xb7, 1)`) takes no argument (the null
// pointer is ignored) and touches no userspace memory; on success its return
// value is a fresh `O_CLOEXEC` descriptor of the owning user namespace that
// nothing else owns.
unsafe impl rustix::ioctl::Ioctl for NsGetUserns {
    type Output = std::os::fd::OwnedFd;
    const IS_MUTATING: bool = false;

    fn opcode(&self) -> rustix::ioctl::Opcode {
        NS_GET_USERNS
    }

    fn as_ptr(&mut self) -> *mut core::ffi::c_void {
        core::ptr::null_mut()
    }

    unsafe fn output_from_ptr(
        out: rustix::ioctl::IoctlOutput,
        _: *mut core::ffi::c_void,
    ) -> rustix::io::Result<Self::Output> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: `out` is the return value of a successful `NS_GET_USERNS`:
        // a newly allocated descriptor this call exclusively owns.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(out) })
    }
}

/// The user namespace owning the namespace `ns` (an nsfs fd such as an
/// `ipc` / `net` pin): `ioctl(ns, NS_GET_USERNS)`.
///
/// # Errors
/// `ENOTTY` / `EINVAL` for a descriptor that is not a namespace, `EPERM`
/// when the owner is outside the caller's user namespace.
pub fn ns_get_userns<Fd: AsFd>(ns: Fd) -> io::Result<std::os::fd::OwnedFd> {
    loop {
        // SAFETY: see `impl Ioctl for NsGetUserns`; `ns` is a live borrowed fd.
        match unsafe { ioctl(ns.as_fd(), NsGetUserns) } {
            Ok(fd) => return Ok(fd),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// `NS_GET_NSTYPE = _IO(NSIO, 0x3)` (Linux 4.11+).
const NS_GET_NSTYPE: rustix::ioctl::Opcode = opcode::none(NSIO, 0x3);
/// The raw `NS_GET_NSTYPE` request number (pinned by a `const` assert).
#[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
pub const NS_GET_NSTYPE_OPCODE: u64 = NS_GET_NSTYPE as u64;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const _: () = assert!(NS_GET_NSTYPE_OPCODE == 0xb703);

/// `ioctl(ns_fd, NS_GET_NSTYPE)`: no argument, the namespace's `CLONE_NEW*`
/// type as return value.
struct NsGetNstype;

// SAFETY: `NS_GET_NSTYPE` (`_IO(0xb7, 3)`) takes no argument (the null
// pointer is ignored) and touches no userspace memory; on success its return
// value is a plain integer (a `CLONE_NEW*` constant), never a descriptor.
unsafe impl rustix::ioctl::Ioctl for NsGetNstype {
    type Output = rustix::ioctl::IoctlOutput;
    const IS_MUTATING: bool = false;

    fn opcode(&self) -> rustix::ioctl::Opcode {
        NS_GET_NSTYPE
    }

    fn as_ptr(&mut self) -> *mut core::ffi::c_void {
        core::ptr::null_mut()
    }

    unsafe fn output_from_ptr(
        out: rustix::ioctl::IoctlOutput,
        _: *mut core::ffi::c_void,
    ) -> rustix::io::Result<Self::Output> {
        Ok(out)
    }
}

/// F-340: the `CLONE_NEW*` type of the namespace `ns` (an nsfs fd such as a
/// sandbox `net` / `ipc` / `uts` pin): `ioctl(ns, NS_GET_NSTYPE)`.
///
/// # Errors
/// `ENOTTY` / `EINVAL` for a descriptor that is not a namespace.
pub fn ns_get_nstype<Fd: AsFd>(ns: Fd) -> io::Result<u32> {
    loop {
        // SAFETY: see `impl Ioctl for NsGetNstype`; `ns` is a live borrowed fd.
        match unsafe { ioctl(ns.as_fd(), NsGetNstype) } {
            // A successful ioctl never returns a negative value.
            Ok(t) => return Ok(t.unsigned_abs()),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Releases this process's resident pages of its own executable that are clean
/// file pages (F-096, see `rustkube_anchor::trim`): `MADV_DONTNEED` on every
/// mapping [`crate::exetrim::clean_exe_ranges`] selects. Returns the bytes advised.
/// Best effort: any failure releases less, or nothing.
///
/// Durability: none affected. The mappings are private, read-only, and hold no
/// copy-on-write page. Their file is the running executable, which cannot be
/// written (`ETXTBSY`). Dropping them leaves the page cache untouched, and the
/// next access refaults the identical bytes. Writable mappings (`.data`, `.bss`,
/// heap, stacks) and the relocated `RELRO` pages are never selected. `smaps` and
/// `exe` are read through the procfs-verified [`crate::userns::open_trusted_proc_task`]
/// handle, so a foreign `/proc` cannot point this at other memory.
pub fn release_clean_exe_pages() -> usize {
    let Ok(task) = crate::userns::open_trusted_proc_task() else {
        return 0;
    };
    // The executable's name exactly as `smaps` prints its mappings.
    let Ok(exe) = rustix::fs::readlinkat(&task, "exe", Vec::new()) else {
        return 0;
    };
    let Ok(exe) = exe.into_string() else {
        return 0;
    };
    let Ok(smaps) = crate::userns::read_task_file(task.as_fd(), "smaps") else {
        return 0;
    };
    let mut released = 0usize;
    for (start, len) in crate::exetrim::clean_exe_ranges(&smaps, &exe) {
        let addr = std::ptr::with_exposed_provenance_mut::<std::ffi::c_void>(start);
        // SAFETY: `[start, start + len)` is exactly one mapping of this process,
        // as `smaps` described it: the private, read-only executable mapping with
        // no anonymous page. Nothing in this process can make it writable or
        // replace it in the meantime: no code here `mprotect`s, and `mmap`
        // without `MAP_FIXED` never replaces a mapping. `MADV_DONTNEED` then only
        // drops page-table entries for unmodified file pages. Every later read
        // (code fetch, `&'static` data) refaults the same bytes from the page
        // cache, so no Rust-visible memory changes.
        if unsafe { rustix::mm::madvise(addr, len, rustix::mm::Advice::LinuxDontNeed) }.is_ok() {
            released = released.saturating_add(len);
        }
    }
    released
}

/// `bpf(2)` command numbers and constants used by the device cgroup (F-301).
mod bpf_abi {
    pub(super) const BPF_PROG_LOAD: u32 = 5;
    pub(super) const BPF_PROG_ATTACH: u32 = 8;
    pub(super) const BPF_PROG_QUERY: u32 = 16;
    pub(super) const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
    pub(super) const BPF_CGROUP_DEVICE: u32 = 6;
    pub(super) const BPF_F_ALLOW_MULTI: u32 = 2;
    /// The `union bpf_attr` prefix every command used here fits in.
    pub(super) const ATTR_WORDS: usize = 16;
}

/// A zeroed, 8-byte aligned `union bpf_attr` image (128 B).
struct BpfAttr([u64; bpf_abi::ATTR_WORDS]);

impl BpfAttr {
    const fn new() -> Self {
        Self([0; bpf_abi::ATTR_WORDS])
    }

    fn put_u32(&mut self, off: usize, v: u32) {
        let w = off / 8;
        if let Some(word) = self.0.get_mut(w) {
            let mut b = word.to_ne_bytes();
            if let Some(dst) = b.get_mut(off % 8..off % 8 + 4) {
                dst.copy_from_slice(&v.to_ne_bytes());
            }
            *word = u64::from_ne_bytes(b);
        }
    }

    fn put_u64(&mut self, off: usize, v: u64) {
        if let Some(word) = self.0.get_mut(off / 8) {
            *word = v;
        }
    }

    fn get_u32(&self, off: usize) -> u32 {
        let b = self.0.get(off / 8).copied().unwrap_or(0).to_ne_bytes();
        let mut v = [0u8; 4];
        if let Some(src) = b.get(off % 8..off % 8 + 4) {
            v.copy_from_slice(src);
        }
        u32::from_ne_bytes(v)
    }
}

/// `bpf(cmd, attr, sizeof(attr))`.
fn sys_bpf(cmd: u32, attr: &mut BpfAttr) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live, exclusively borrowed 128-byte, 8-aligned
    // buffer the kernel reads (and for `BPF_PROG_QUERY` writes) only within
    // the size passed. Every pointer stored in it was derived by the calling
    // wrapper from a borrow that outlives this call, with its length stored
    // next to it.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(cmd),
            attr.0.as_mut_ptr(),
            core::mem::size_of::<BpfAttr>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Loads a `BPF_PROG_TYPE_CGROUP_DEVICE` program (`insns` are raw 8-byte
/// `struct bpf_insn` words) named `name` (≤ 15 bytes). `log`, when given, receives
/// the verifier log (`log_level = 1`).
///
/// # Errors
/// The kernel's `bpf(BPF_PROG_LOAD)` error (`EPERM` without `CAP_BPF` /
/// `CAP_SYS_ADMIN`, `EINVAL` / `EACCES` from the verifier, `E2BIG`).
pub fn bpf_load_cgroup_device(
    insns: &[u64],
    name: &str,
    log: Option<&mut [u8]>,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    const LICENSE: &[u8] = b"Apache-2.0\0";
    let n = u32::try_from(insns.len())
        .map_err(|_err| io::Error::new(io::ErrorKind::InvalidInput, "BPF program too long"))?;
    let mut a = BpfAttr::new();
    a.put_u32(0, bpf_abi::BPF_PROG_TYPE_CGROUP_DEVICE);
    a.put_u32(4, n);
    a.put_u64(8, insns.as_ptr() as usize as u64);
    a.put_u64(16, LICENSE.as_ptr() as usize as u64);
    if let Some(log) = log {
        let size = u32::try_from(log.len()).unwrap_or(u32::MAX >> 8);
        a.put_u32(24, 1);
        a.put_u32(28, size);
        a.put_u64(32, log.as_mut_ptr() as usize as u64);
    }
    // `prog_name` (16 bytes at offset 48): NUL-terminated, at most 15 bytes.
    let mut nm = [0u8; 16];
    for (d, s) in nm.iter_mut().zip(name.bytes().take(15)) {
        *d = s;
    }
    let (lo, hi) = nm.split_at(8);
    let word = |b: &[u8]| {
        let mut w = [0u8; 8];
        w.copy_from_slice(b);
        u64::from_ne_bytes(w)
    };
    a.put_u64(48, word(lo));
    a.put_u64(56, word(hi));
    let fd = sys_bpf(bpf_abi::BPF_PROG_LOAD, &mut a)?;
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: `fd` was just returned by a successful `BPF_PROG_LOAD`, which
    // allocates a new descriptor this call exclusively owns.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

// The bpf_attr stores only the number. Borrow here so the wrapper retains
// even an owned File or OwnedFd until sys_bpf has returned.
fn fd_u32(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<u32> {
    use std::os::fd::AsRawFd as _;
    u32::try_from(fd.as_raw_fd()).map_err(io::Error::other)
}

/// Attaches the device program `prog` to the cgroup directory `cgroup` with
/// `BPF_F_ALLOW_MULTI` (`bpf(BPF_PROG_ATTACH, BPF_CGROUP_DEVICE)`). The
/// attachment belongs to the cgroup, not to either descriptor: it stays in
/// force after both are closed and until the cgroup is removed. Descendant
/// cgroups inherit it, and with `ALLOW_MULTI` a program attached below can only
/// narrow access (every effective program must allow).
///
/// # Errors
/// The kernel's `bpf(BPF_PROG_ATTACH)` error (`E2BIG` past 64 programs).
pub fn bpf_attach_cgroup_device<C: AsFd, P: AsFd>(cgroup: C, prog: P) -> io::Result<()> {
    let mut a = BpfAttr::new();
    a.put_u32(0, fd_u32(cgroup.as_fd())?);
    a.put_u32(4, fd_u32(prog.as_fd())?);
    a.put_u32(8, bpf_abi::BPF_CGROUP_DEVICE);
    a.put_u32(12, bpf_abi::BPF_F_ALLOW_MULTI);
    sys_bpf(bpf_abi::BPF_PROG_ATTACH, &mut a).map(drop)
}

/// The number of device programs attached directly to the cgroup directory
/// `cgroup` (`bpf(BPF_PROG_QUERY, BPF_CGROUP_DEVICE)`, not the inherited ones).
///
/// # Errors
/// The kernel's `bpf(BPF_PROG_QUERY)` error.
pub fn bpf_query_cgroup_device<C: AsFd>(cgroup: C) -> io::Result<u32> {
    let mut a = BpfAttr::new();
    a.put_u32(0, fd_u32(cgroup.as_fd())?);
    a.put_u32(4, bpf_abi::BPF_CGROUP_DEVICE);
    sys_bpf(bpf_abi::BPF_PROG_QUERY, &mut a)?;
    // `prog_cnt` (u32 at offset 24) is written back by the kernel.
    Ok(a.get_u32(24))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`ignore_sigchld`] makes the kernel reap exited children (no zombie is
    /// ever left for `waitpid`). Runs in a re-executed copy of this test
    /// binary: the disposition is process-wide and would break every other
    /// test's `Command::wait` here.
    #[test]
    #[allow(clippy::zombie_processes)] // the point: the kernel reaps it
    fn ignore_sigchld_auto_reaps_children() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_IGNORE_SIGCHLD_INNER";
        const NAME: &str = "sys::tests::ignore_sigchld_auto_reaps_children";
        if std::env::var_os(INNER).is_some() {
            ignore_sigchld().unwrap();
            let child = Command::new("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let gone = (0..200).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                !std::path::Path::new(&format!("/proc/{pid}")).exists()
            });
            assert!(gone, "child {pid} stayed a zombie with SIGCHLD ignored");
            // Nothing left to wait for: the kernel already reaped it.
            assert_eq!(
                rustix::process::wait(rustix::process::WaitOptions::NOHANG)
                    .map(|r| r.map(|(p, _)| p.as_raw_nonzero().get())),
                Err(rustix::io::Errno::CHILD)
            );
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
    }

    #[test]
    fn ns_get_userns_returns_the_owner_of_our_namespaces() {
        let ident = |fd: std::os::fd::BorrowedFd<'_>| {
            let st = rustix::fs::fstat(fd).unwrap();
            (st.st_dev, st.st_ino)
        };
        let ipc = std::fs::File::open("/proc/thread-self/ns/ipc").unwrap();
        let user = std::fs::File::open("/proc/thread-self/ns/user").unwrap();
        let owner = ns_get_userns(&ipc).unwrap();
        assert_eq!(ident(owner.as_fd()), ident(user.as_fd()));
        // Not a namespace descriptor: refused, never misread.
        let plain = std::fs::File::open("/proc/self/status").unwrap();
        assert!(ns_get_userns(&plain).is_err());
    }

    #[test]
    fn releasing_clean_exe_pages_keeps_the_process_running() {
        static PROBE: &str = "rustkube-rt F-096 read-only probe";
        let before = (PROBE.len(), parse_threads("Threads:\t3\n").unwrap());
        // The test binary's own text and read-only data are clean exe pages.
        assert!(
            release_clean_exe_pages() > 0,
            "no clean executable mapping released"
        );
        // Code and `&'static` data refault from the page cache, unchanged.
        assert_eq!(PROBE, "rustkube-rt F-096 read-only probe");
        assert_eq!(
            (PROBE.len(), parse_threads("Threads:\t3\n").unwrap()),
            before
        );
    }

    #[test]
    fn thread_count_reads_proc() {
        // The libtest harness runs this on a worker thread: >= 1 always.
        assert!(thread_count().unwrap() >= 1);
        // The trusted-handle variant reads the same thread-group count.
        let task = crate::userns::open_trusted_proc_task().unwrap();
        assert!(thread_count_at(std::os::fd::AsFd::as_fd(&task)).unwrap() >= 1);
        assert!(parse_threads("Name:\tx\nThreads:\t1\n").unwrap() == 1);
        assert!(parse_threads("Name:\tx\n").is_err());
    }

    #[test]
    fn spawn_forked_refuses_multithreaded_callers() {
        let keep = std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(2)));
        let mut cmd = std::process::Command::new("/bin/true");
        // SAFETY: The trivial `Ok(())` hook is async-signal-safe; this test
        // also expects `spawn_forked` to fail before forking when multi-threaded.
        let e = unsafe { spawn_forked(&mut cmd, || Ok(())) }.unwrap_err();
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
        let h = SECCOMP_HDR_LEN;
        assert_eq!(prog.len(), h + n + 2);
        // Arch check jumps over the foreign-arch EPERM return on match.
        assert_eq!(prog[0].k, 4);
        assert_eq!(prog[1].jt, 1);
        assert_eq!(prog[2].k, SECCOMP_RET_ERRNO_EPERM);
        // Syscall nr load.
        assert_eq!(prog[3].k, 0);
        // Every denied syscall jump lands on the final RET EPERM slot (`h + n + 1`).
        for (i, &nr) in RUNTIME_DEFAULT_DENIED_SYSCALLS.iter().enumerate() {
            let idx = h + i;
            assert_eq!(prog[idx].k, nr);
            assert_eq!(idx + 1 + usize::from(prog[idx].jt), h + n + 1);
            assert_eq!(prog[idx].jf, 0);
        }
        assert_eq!(prog[h + n].k, SECCOMP_RET_ALLOW);
        assert_eq!(prog[h + n + 1].k, SECCOMP_RET_ERRNO_EPERM);
    }

    /// Minimal classic-BPF interpreter covering exactly the opcodes the
    /// seccomp builder may emit; any other opcode fails the test so a future
    /// builder change cannot silently escape verification.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn run_seccomp_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let mut acc = 0u32;
        let mut pc = 0usize;
        loop {
            let ins = prog[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    acc = match ins.k {
                        0 => nr,
                        4 => arch,
                        k => panic!("unexpected seccomp_data offset {k}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let off = if acc == ins.k { ins.jt } else { ins.jf };
                    pc += 1 + usize::from(off);
                }
                #[cfg(target_arch = "x86_64")]
                BPF_JMP_JGE_K => {
                    let off = if acc >= ins.k { ins.jt } else { ins.jf };
                    pc += 1 + usize::from(off);
                }
                BPF_RET_K => return ins.k,
                code => panic!("unexpected BPF opcode {code:#x} at {pc}"),
            }
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_bpf_semantics_deny_list_and_foreign_arch() {
        let prog = build_runtime_default_seccomp_bpf();
        for &nr in &RUNTIME_DEFAULT_DENIED_SYSCALLS {
            assert_eq!(
                run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, nr),
                SECCOMP_RET_ERRNO_EPERM,
                "native denied syscall {nr} must be EPERM"
            );
        }
        // Ordinary syscalls (read/write/getpid/execve numbers) are allowed.
        for nr in [0u32, 1, 39, 59, 63, 172, 221] {
            if RUNTIME_DEFAULT_DENIED_SYSCALLS.contains(&nr) {
                continue;
            }
            assert_eq!(
                run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, nr),
                SECCOMP_RET_ALLOW
            );
        }
        // Any non-native audit arch (i386 compat 0x4000_0003, arm 0x4000_0028,
        // the other 64-bit arch) is rejected regardless of nr.
        for arch in [
            0x4000_0003u32,
            0x4000_0028,
            0xC000_003E ^ 0xC000_00B7 ^ CURRENT_AUDIT_ARCH,
            0,
        ] {
            if arch == CURRENT_AUDIT_ARCH {
                continue;
            }
            for nr in [0u32, 1, 165, 40] {
                assert_eq!(run_seccomp_bpf(&prog, arch, nr), SECCOMP_RET_ERRNO_EPERM);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_default_seccomp_bpf_rejects_x32_abi_syscalls() {
        const SYS_MOUNT: u32 = 165;
        let prog = build_runtime_default_seccomp_bpf();
        // The x32 guard sits directly after the nr load, before the native table.
        assert_eq!(prog[4].code, BPF_JMP_JGE_K);
        assert_eq!(prog[4].k, X32_SYSCALL_BIT);
        assert_eq!(5 + usize::from(prog[4].jt), prog.len() - 1);
        assert_eq!(
            run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, X32_SYSCALL_BIT | SYS_MOUNT),
            SECCOMP_RET_ERRNO_EPERM,
            "__X32_SYSCALL_BIT | SYS_mount must not bypass RuntimeDefault"
        );
        // Every x32-tagged nr is denied, including x32 numbers of syscalls
        // that are allowed natively (read=0, x32 execve=520) and the top of range.
        for nr in [0u32, 1, 59, 165, 250, 321, 512, 520, 545, 0x3FFF_FFFF] {
            assert_eq!(
                run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, X32_SYSCALL_BIT | nr),
                SECCOMP_RET_ERRNO_EPERM,
                "x32 nr {nr:#x} must be denied"
            );
        }
        assert_eq!(
            run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, u32::MAX),
            SECCOMP_RET_ERRNO_EPERM
        );
        // Native read/write still allowed.
        assert_eq!(
            run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, 1),
            SECCOMP_RET_ALLOW
        );
    }
}
