//! The crate's only `unsafe` island: syscalls rustix 1.1.6 exposes solely as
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
//! * `madvise(MADV_DONTNEED)` ([`release_exe_file_pages`]) — `rustix::mm::madvise` is
//!   `unsafe` because dropping arbitrary memory is; the function only ever passes the
//!   executable's own clean, read-only, private file mappings (F-096).
//! * `signal(SIGCHLD, SIG_IGN)` ([`ignore_sigchld`]) — rustix 1.1.6 exposes
//!   `sigaction` only through its unstable `runtime` module; the shared-PID
//!   pod reaper needs the kernel's auto-reap disposition and nothing else.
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
/// # Errors
/// Multi-threaded caller, `fork`/`execve` failure, or the hook's error.
pub fn spawn_forked<F>(cmd: &mut std::process::Command, hook: F) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    spawn_forked_checked(cmd, hook, thread_count()?)
}

/// [`spawn_forked`] whose single-thread check reads `status` through the
/// trusted procfs task handle `proc_task` (see [`thread_count_at`]).
///
/// # Errors
/// As [`spawn_forked`].
pub fn spawn_forked_at<F>(
    cmd: &mut std::process::Command,
    proc_task: std::os::fd::BorrowedFd<'_>,
    hook: F,
) -> io::Result<std::process::Child>
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    spawn_forked_checked(cmd, hook, thread_count_at(proc_task)?)
}

fn spawn_forked_checked<F>(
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

/// One mapping of the running executable that [`release_exe_file_pages`] may
/// drop: read-only, private, and without a single anonymous (copy-on-write),
/// dirty or swapped page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CleanExeMapping {
    start: usize,
    len: usize,
    rss_kib: u64,
}

/// The [`CleanExeMapping`]s of `exe` in a `/proc/<pid>/smaps` text. A mapping
/// qualifies only when its header says `r` without `w`, private (`p`), and
/// every one of `Anonymous`, `Private_Dirty`, `Shared_Dirty` and `Swap` is
/// present and 0 kB: the loader's relocated RELRO segment is also `r--p`,
/// but it holds anonymous copy-on-write pages, so it never qualifies.
fn clean_exe_mappings(smaps: &str, exe: &str) -> Vec<CleanExeMapping> {
    struct Cur {
        start: usize,
        len: usize,
        candidate: bool,
        rss_kib: u64,
        zero_fields: u8,
        dirty: bool,
    }
    const ZERO_FIELDS: [&str; 4] = ["Anonymous:", "Private_Dirty:", "Shared_Dirty:", "Swap:"];
    fn finish(cur: Option<Cur>, out: &mut Vec<CleanExeMapping>) {
        let Some(c) = cur else { return };
        if c.candidate
            && !c.dirty
            && usize::from(c.zero_fields) == ZERO_FIELDS.len()
            && c.rss_kib > 0
        {
            out.push(CleanExeMapping {
                start: c.start,
                len: c.len,
                rss_kib: c.rss_kib,
            });
        }
    }
    let mut out = Vec::new();
    let mut cur: Option<Cur> = None;
    for line in smaps.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(first) = fields.next() else { continue };
        if let Some((Ok(lo), Ok(hi))) = first
            .split_once('-')
            .map(|(lo, hi)| (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16)))
        {
            finish(cur.take(), &mut out);
            let perms = fields.next().unwrap_or("");
            // offset, dev, inode; the rest of the line is the path (may hold spaces).
            let path = line
                .splitn(6, |c: char| c.is_ascii_whitespace())
                .nth(5)
                .map_or("", str::trim);
            let p = perms.as_bytes();
            let candidate = hi > lo
                && path == exe
                && p.first() == Some(&b'r')
                && p.get(1) == Some(&b'-')
                && p.get(3) == Some(&b'p');
            cur = Some(Cur {
                start: lo,
                len: hi - lo,
                candidate,
                rss_kib: 0,
                zero_fields: 0,
                dirty: false,
            });
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        let kib = fields.next().and_then(|v| v.parse::<u64>().ok());
        if first == "Rss:" {
            c.rss_kib = kib.unwrap_or(0);
        } else if ZERO_FIELDS.contains(&first) {
            match kib {
                Some(0) => c.zero_fields += 1,
                _ => c.dirty = true,
            }
        }
    }
    finish(cur, &mut out);
    out
}

/// Drops this process's resident pages of its own executable file that are
/// clean and read-only (F-096); returns the KiB of RSS released.
///
/// For the multicall `rustkube` (~50 MiB) running as a node's anchor or rt,
/// most of the executable's resident pages after startup are startup-only:
/// what the dynamic loader read and what kernel fault-around (64 KiB
/// windows) mapped next to the code that actually ran. They are clean page
/// cache, so dropping the mappings frees nothing the program can observe:
/// the next access refaults the identical file page. Long-lived roles call
/// this once their startup is over, so the resident set shrinks to the
/// steady-state working set. Writable mappings and the relocated RELRO
/// segment (anonymous copy-on-write pages) are never touched; see
/// [`clean_exe_mappings`].
///
/// # Errors
/// Reading `/proc/self/exe` or `/proc/self/smaps`, or `madvise(2)`.
pub fn release_exe_file_pages() -> io::Result<u64> {
    let exe = std::fs::read_link("/proc/self/exe")?;
    let smaps = std::fs::read_to_string("/proc/self/smaps")?;
    let Some(exe) = exe.to_str() else {
        return Ok(0);
    };
    let mut released = 0;
    for m in clean_exe_mappings(&smaps, exe) {
        // SAFETY: `m` is a private, read-only mapping of the executable file with no
        // anonymous (copy-on-write), dirty or swapped page, as the kernel reported a
        // moment ago. Without write permission no thread can add such a page in between
        // (nothing here `mprotect`s it), so `MADV_DONTNEED` only removes page-table
        // entries of clean page-cache pages: every later access refaults the same file
        // bytes. No Rust object's memory changes, and no allocation lives in it.
        unsafe {
            rustix::mm::madvise(
                std::ptr::without_provenance_mut(m.start),
                m.len,
                rustix::mm::Advice::LinuxDontNeed,
            )
        }?;
        released += m.rss_kib;
    }
    Ok(released)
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
const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 33] = [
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
const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 33] = [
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
        prog[H + i] = SockFilter {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: RUNTIME_DEFAULT_DENIED_SYSCALLS[i],
        };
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
    let ufd = u64::try_from(userns_fd.as_fd().as_raw_fd())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// One `/proc/self/smaps` entry: header plus the fields the filter reads.
    fn smaps_entry(
        range: &str,
        perms: &str,
        path: &str,
        rss: u64,
        anon: u64,
        pdirty: u64,
        swap: u64,
    ) -> String {
        format!(
            "{range} {perms} 00000000 103:02 4242                      {path}\n\
             Size:               1024 kB\nRss:                {rss} kB\nPss:                {rss} kB\n\
             Shared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:       {rss} kB\n\
             Private_Dirty:      {pdirty} kB\nAnonymous:          {anon} kB\nSwap:               {swap} kB\n\
             VmFlags: rd mr mw me sd\n"
        )
    }

    #[test]
    fn clean_exe_mappings_keeps_only_clean_read_only_exe_ranges() {
        let exe = "/usr/local/bin/rustkube";
        let smaps = [
            smaps_entry("1000-3000", "r--p", exe, 8, 0, 0, 0), // headers/.rodata/.rela.dyn: yes
            smaps_entry("3000-9000", "r-xp", exe, 24, 0, 0, 0), // .text: yes
            smaps_entry("9000-b000", "r--p", exe, 8, 8, 8, 0), // relocated RELRO: never
            smaps_entry("b000-c000", "rw-p", exe, 4, 0, 0, 0), // writable: never
            smaps_entry("c000-d000", "r--p", exe, 4, 0, 0, 4), // swapped COW page: never
            smaps_entry("d000-e000", "r--p", exe, 0, 0, 0, 0), // nothing resident: skip
            smaps_entry("e000-f000", "r-xp", "/usr/lib/libc.so.6", 4, 0, 0, 0), // not the exe
            smaps_entry("f000-10000", "r--s", exe, 4, 0, 0, 0), // shared mapping: never
            smaps_entry("7ff0-8000", "rw-p", "[stack]", 4, 4, 4, 0),
        ]
        .concat();
        assert_eq!(
            clean_exe_mappings(&smaps, exe),
            [
                CleanExeMapping {
                    start: 0x1000,
                    len: 0x2000,
                    rss_kib: 8
                },
                CleanExeMapping {
                    start: 0x3000,
                    len: 0x6000,
                    rss_kib: 24
                },
            ]
        );
        // A path with spaces and the kernel's " (deleted)" suffix must match exactly.
        let gone = "/opt/rk bin/rustkube (deleted)";
        let smaps = smaps_entry("1000-2000", "r-xp", gone, 4, 0, 0, 0);
        assert_eq!(clean_exe_mappings(&smaps, gone).len(), 1);
        assert!(clean_exe_mappings(&smaps, "/opt/rk bin/rustkube").is_empty());
        // A field the filter must see is missing (older kernel / truncated read): never.
        let truncated = smaps_entry("1000-2000", "r-xp", exe, 4, 0, 0, 0).replace("Swap:", "Swop:");
        assert!(clean_exe_mappings(&truncated, exe).is_empty());
    }

    /// Releasing the executable's clean pages leaves the program intact: code,
    /// constants, and the relocated RELRO pointers (vtables, `&'static str`
    /// tables) keep working afterwards.
    #[test]
    fn release_exe_file_pages_keeps_the_program_intact() {
        static NAMES: [&str; 3] = ["anchor", "rt", "launch"];
        let shapes: Vec<Box<dyn Fn(u64) -> u64>> = vec![Box::new(|x| x + 1), Box::new(|x| x * 3)];
        let before: Vec<u64> = shapes.iter().map(|f| f(7)).collect();
        let first = release_exe_file_pages().expect("release");
        let after: Vec<u64> = shapes.iter().map(|f| f(7)).collect();
        assert_eq!(before, after);
        assert_eq!(NAMES.concat(), "anchorrtlaunch");
        assert!(
            format!(
                "{:?}",
                CleanExeMapping {
                    start: 1,
                    len: 2,
                    rss_kib: 3
                }
            )
            .contains("rss_kib: 3")
        );
        // The test binary is the executable: something was resident and was dropped.
        assert!(first > 0, "released {first} KiB");
        release_exe_file_pages().expect("second release");
    }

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
