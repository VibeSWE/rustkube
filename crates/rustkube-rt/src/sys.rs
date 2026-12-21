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

use std::ffi::{CString, OsString, c_char};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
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

#[repr(transparent)]
#[derive(Clone, Copy)]
struct SendPtr(*const c_char);

// SAFETY: `SendPtr` points exclusively into immutable heap-allocated `CString`
// buffers owned alongside it inside [`OrderedExec`] (or is null) and is never
// mutated after construction.
unsafe impl Send for SendPtr {}
// SAFETY: Same as `Send`: immutable C-string pointers owned by `OrderedExec`.
unsafe impl Sync for SendPtr {}

/// Pre-built `execve` arguments that preserve `env` insertion order (matching
/// OCI / `runc`, unlike `std::process::Command`'s `BTreeMap`-sorted env) with
/// zero heap allocation after `fork`.
pub(crate) struct OrderedExec {
    prog: CString,
    _argv: Vec<CString>,
    argv_ptrs: Vec<SendPtr>,
    _envp: Vec<CString>,
    envp_ptrs: Vec<SendPtr>,
    path_value: Vec<u8>,
}

impl OrderedExec {
    /// Builds an [`OrderedExec`] from `argv` and `env` entries, appending
    /// `default_path` / `default_home` only if `PATH` / `HOME` are absent.
    pub(crate) fn from_parts(
        argv_in: &[OsString],
        env_in: &[OsString],
        default_path: &str,
        default_home: &str,
    ) -> io::Result<Self> {
        let bad = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg);
        let Some(first) = argv_in.first() else {
            return Err(bad("empty argv"));
        };
        let prog = CString::new(first.as_bytes()).map_err(|_e| bad("argv contains NUL"))?;
        let mut argv = Vec::with_capacity(argv_in.len());
        for a in argv_in {
            argv.push(CString::new(a.as_bytes()).map_err(|_e| bad("argv contains NUL"))?);
        }
        let mut pairs: Vec<(String, String)> = Vec::with_capacity(env_in.len() + 2);
        let mut index: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::with_capacity(env_in.len() + 2);
        let (mut has_path, mut has_home) = (false, false);
        for e in env_in {
            let b = e.as_encoded_bytes();
            let Some(eq) = b.iter().position(|&c| c == b'=') else {
                return Err(bad("env entry without '='"));
            };
            let (k, v) = e
                .to_str()
                .map_or((None, None), |s| (s.get(..eq), s.get(eq + 1..)));
            let (Some(k), Some(v)) = (k, v) else {
                return Err(bad("env entry not UTF-8"));
            };
            has_path |= k == "PATH";
            has_home |= k == "HOME";
            if let Some(&pos) = index.get(k) {
                if let Some(slot) = pairs.get_mut(pos) {
                    v.clone_into(&mut slot.1);
                }
            } else {
                let pos = pairs.len();
                pairs.push((k.to_owned(), v.to_owned()));
                index.insert(k, pos);
            }
        }
        if !has_path {
            index.insert("PATH", pairs.len());
            pairs.push(("PATH".to_owned(), default_path.to_owned()));
        }
        if !has_home {
            pairs.push(("HOME".to_owned(), default_home.to_owned()));
        }
        let path_value = index
            .get("PATH")
            .and_then(|&pos| pairs.get(pos))
            .map(|(_, v)| v.as_bytes().to_vec())
            .unwrap_or_default();
        let mut envp = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let mut s = String::with_capacity(k.len() + 1 + v.len());
            s.push_str(&k);
            s.push('=');
            s.push_str(&v);
            envp.push(CString::new(s).map_err(|_e| bad("env contains NUL"))?);
        }
        let mut argv_ptrs: Vec<SendPtr> = argv.iter().map(|c| SendPtr(c.as_ptr())).collect();
        argv_ptrs.push(SendPtr(core::ptr::null()));
        let mut envp_ptrs: Vec<SendPtr> = envp.iter().map(|c| SendPtr(c.as_ptr())).collect();
        envp_ptrs.push(SendPtr(core::ptr::null()));
        Ok(Self {
            prog,
            _argv: argv,
            argv_ptrs,
            _envp: envp,
            envp_ptrs,
            path_value,
        })
    }

    /// Replaces the current process image via `execve(2)` using the exact
    /// insertion-ordered `envp`. Async-signal-safe and allocation-free.
    pub(crate) fn exec_in_place(&self) -> io::Error {
        // Restore `SIGPIPE` to `SIG_DFL` before direct `execve(2)`: Rust's
        // startup sets `SIGPIPE` to `SIG_IGN`, whereas `std::process::Command`
        // resets it to `SIG_DFL` for child processes. Direct `init` and
        // `pre_exec` callers share this path, so resetting here keeps both
        // consistent with zero heap allocations.
        // SAFETY: installs the kernel-handled `SIG_DFL` disposition — no user
        // signal handler runs, async-signal-safe, allocation-free.
        unsafe {
            let _ = signal(SIGPIPE, SIG_DFL);
        }
        let argv = self.argv_ptrs.as_ptr().cast::<*const c_char>();
        let envp = self.envp_ptrs.as_ptr().cast::<*const c_char>();
        let prog_bytes = self.prog.as_bytes();
        if prog_bytes.contains(&b'/') {
            // SAFETY: `self.prog`, `argv`, and `envp` are valid, NUL-terminated
            // C-string pointers kept alive by `&self` across `execve(2)`.
            unsafe { libc::execve(self.prog.as_ptr(), argv, envp) };
            return io::Error::last_os_error();
        }
        if self.path_value.is_empty() {
            return io::Error::from_raw_os_error(libc::ENOENT);
        }
        let mut buf = [0u8; 4096];
        let mut seen_eacces = false;
        for dir in self.path_value.split(|&b| b == b':') {
            let dir = if dir.is_empty() { b"." as &[u8] } else { dir };
            let need = dir.len() + 1 + prog_bytes.len() + 1;
            let Some(dst) = buf.get_mut(..need) else {
                continue;
            };
            let Some((head, rest)) = dst.split_at_mut_checked(dir.len()) else {
                continue;
            };
            head.copy_from_slice(dir);
            let Some((slash, rest)) = rest.split_at_mut_checked(1) else {
                continue;
            };
            if let Some(s) = slash.first_mut() {
                *s = b'/';
            }
            let Some((prog_dst, nul)) = rest.split_at_mut_checked(prog_bytes.len()) else {
                continue;
            };
            prog_dst.copy_from_slice(prog_bytes);
            if let Some(z) = nul.first_mut() {
                *z = 0;
            }
            // SAFETY: `buf` holds a NUL-terminated path (`need <= 4096`), and
            // `argv`/`envp` are valid NUL-terminated C-string arrays.
            unsafe { libc::execve(buf.as_ptr().cast::<c_char>(), argv, envp) };
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR) => {}
                Some(libc::EACCES) => seen_eacces = true,
                _ => return err,
            }
        }
        io::Error::from_raw_os_error(if seen_eacces {
            libc::EACCES
        } else {
            libc::ENOENT
        })
    }
}

/// Spawns a confined `--target` PID-namespace payload child from a
/// single-threaded launcher (verified through the trusted `proc_task` handle):
/// closes the inherited parent `close_fd`, optionally establishes a controlling
/// session/TTY, and verifies `PR_GET_DUMPABLE == 0` right before `execve`.
pub(crate) fn spawn_confined_payload(
    cmd: &mut std::process::Command,
    exec: OrderedExec,
    proc_task: std::os::fd::BorrowedFd<'_>,
    close_fd: std::os::fd::BorrowedFd<'_>,
    tty: bool,
) -> io::Result<std::process::Child> {
    let raw_close_fd = std::os::fd::AsRawFd::as_raw_fd(&close_fd);
    // SAFETY: `spawn_forked_at` verifies single-threadedness via `proc_task`;
    // the hook performs only async-signal-safe syscalls (`close`, `setsid`,
    // `ioctl(TIOCSCTTY)`, `prctl(PR_GET_DUMPABLE)`, `execve`), and `raw_close_fd`
    // is an inherited parent status descriptor never accessed in the child.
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
                Ok(rustix::process::DumpableBehavior::NotDumpable) => {}
                Ok(_) => {
                    return Err(io::Error::from_raw_os_error(
                        rustix::io::Errno::PERM.raw_os_error(),
                    ));
                }
                Err(e) => return Err(io::Error::from_raw_os_error(e.raw_os_error())),
            }
            Err(exec.exec_in_place())
        })
    }
}

/// Spawns an `exec` child using the audited, zero-allocation [`crate::launch::ExecChild`]
/// `pre_exec` plan and insertion-ordered `envp`.
pub(crate) fn spawn_exec_child(
    cmd: &mut std::process::Command,
    exec: OrderedExec,
    mut plan: crate::launch::ExecChild,
) -> io::Result<std::process::Child> {
    // SAFETY: `spawn_forked` verifies single-threadedness; `ExecChild::hook`
    // and `OrderedExec::exec_in_place` are fixed, zero-alloc, async-signal-safe
    // syscall sequences (verified by `tests/alloc.rs`).
    unsafe {
        spawn_forked(cmd, move || {
            plan.hook()?;
            Err(exec.exec_in_place())
        })
    }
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

/// `SIGPIPE` (`asm-generic/signal.h`, all supported architectures).
const SIGPIPE: core::ffi::c_int = 13;
/// `SIGCHLD` (`asm-generic/signal.h`, all supported architectures).
const SIGCHLD: core::ffi::c_int = 17;
/// `SIG_DFL` (`(__sighandler_t)0`).
const SIG_DFL: usize = 0;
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

pub use crate::seccomp::CLONE_NS_FLAG_MASK;
#[cfg(target_arch = "x86_64")]
pub use crate::seccomp::X32_SYSCALL_BIT;
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) use crate::seccomp::{RUNTIME_DEFAULT_DENIED_SYSCALLS, eval_seccomp_bpf};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use crate::seccomp::{
    RUNTIME_DEFAULT_SECCOMP_CAP_SYS_ADMIN_PROG_LEN, RUNTIME_DEFAULT_SECCOMP_PROG_LEN,
    build_runtime_default_seccomp_bpf, build_runtime_default_seccomp_bpf_cap_sys_admin,
};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
static RUNTIME_DEFAULT_BPF: [SockFilter; RUNTIME_DEFAULT_SECCOMP_PROG_LEN] =
    build_runtime_default_seccomp_bpf();

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
static RUNTIME_DEFAULT_BPF_CAP_SYS_ADMIN: [SockFilter;
    RUNTIME_DEFAULT_SECCOMP_CAP_SYS_ADMIN_PROG_LEN] =
    build_runtime_default_seccomp_bpf_cap_sys_admin();

/// Installs the hardened (`!CAP_SYS_ADMIN`) `RuntimeDefault` seccomp BPF filter
/// on the calling thread via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`
/// (zero heap allocation, async-signal-safe). Caller must hold `CAP_SYS_ADMIN`
/// in its user namespace or have `PR_SET_NO_NEW_PRIVS` enabled.
///
/// # Errors
/// Returns the kernel errno (`EACCES`, `EINVAL`, `ENOSYS`, …).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install_runtime_default_seccomp() -> rustix::io::Result<()> {
    install_runtime_default_seccomp_for_caps(false)
}

/// Installs the configured seccomp filter (`Localhost` BPF if non-empty, else
/// `RuntimeDefault` parameterized by `CAP_SYS_ADMIN` bounding-set membership,
/// else no-op; zero heap allocation, async-signal-safe).
///
/// # Errors
/// Returns the kernel errno from `prctl(PR_SET_SECCOMP, ...)`.
pub fn install_configured_seccomp(
    localhost_bpf: &[SockFilter],
    runtime_default: bool,
    has_cap_sys_admin: bool,
) -> rustix::io::Result<()> {
    if !localhost_bpf.is_empty() {
        install_seccomp_bpf(localhost_bpf)
    } else if runtime_default {
        install_runtime_default_seccomp_for_caps(has_cap_sys_admin)
    } else {
        Ok(())
    }
}

/// Installs the `RuntimeDefault` seccomp BPF filter matching whether
/// `CAP_SYS_ADMIN` is present in the container's bounding capability set
/// (zero heap allocation, async-signal-safe).
///
/// # Errors
/// Returns the kernel errno (`EACCES`, `EINVAL`, `ENOSYS`, …).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install_runtime_default_seccomp_for_caps(has_cap_sys_admin: bool) -> rustix::io::Result<()> {
    if has_cap_sys_admin {
        install_seccomp_bpf(&RUNTIME_DEFAULT_BPF_CAP_SYS_ADMIN)
    } else {
        install_seccomp_bpf(&RUNTIME_DEFAULT_BPF)
    }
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
pub fn install_runtime_default_seccomp_for_caps(
    _has_cap_sys_admin: bool,
) -> rustix::io::Result<()> {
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

    /// Live-kernel test verifying real Linux seccomp enforcement for
    /// `RuntimeDefault` (`!CAP_SYS_ADMIN` and `CAP_SYS_ADMIN` variants):
    /// 1. Normal multi-threaded workloads (`std::thread::spawn`, exercising
    ///    glibc >= 2.34's `clone3 -> ENOSYS -> clone` fallback) and child
    ///    processes succeed under hardened `RuntimeDefault`.
    /// 2. Raw `clone3` returns `ENOSYS`, while `clone(CLONE_NEWUSER | ...)`
    ///    and every individual `CLONE_NEW*` bit return `EPERM` immediately.
    /// 3. If `bwrap` is installed, `bwrap --ro-bind / / --unshare-all /bin/true`
    ///    fails immediately at namespace creation (`EPERM`), not halfway
    ///    through mount setup.
    /// 4. Under the `CAP_SYS_ADMIN` variant, `clone3` is NOT blocked with
    ///    `ENOSYS` (reaches kernel arg validation -> `EINVAL`), while denied
    ///    syscalls like `unshare(0)` remain `EPERM`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_live_kernel_clone_and_clone3() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_SECCOMP_CLONE_INNER";
        const NAME: &str = "sys::tests::runtime_default_seccomp_live_kernel_clone_and_clone3";

        if let Ok(mode) = std::env::var(INNER) {
            rustix::thread::set_no_new_privs(true).unwrap();
            match mode.as_str() {
                "hardened" => {
                    install_runtime_default_seccomp_for_caps(false).unwrap();
                    // 1. Multi-threaded workload (exercises glibc clone3 -> ENOSYS -> clone fallback).
                    let handles = std::array::from_fn::<_, 4, _>(|i| {
                        let v = u32::try_from(i).unwrap();
                        std::thread::spawn(move || v * 7 + 1)
                    });
                    let sum: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
                    assert_eq!(sum, 1 + 8 + 15 + 22);

                    // 2. Normal child process creation (`clone`/`vfork` without namespace flags).
                    let st = Command::new("/bin/true")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .status()
                        .unwrap();
                    assert!(st.success(), "/bin/true failed under RuntimeDefault: {st}");

                    // 3. Raw `clone3` MUST return ENOSYS (never EPERM).
                    // SAFETY: Passing NULL/0 to `SYS_clone3` is intercepted by seccomp before
                    // any kernel dereference; even if allowed, the kernel rejects size 0 safely.
                    let rc =
                        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize) };
                    assert_eq!(rc, -1);
                    assert_eq!(
                        io::Error::last_os_error().raw_os_error(),
                        Some(libc::ENOSYS),
                        "clone3 must return ENOSYS without CAP_SYS_ADMIN"
                    );

                    // 4. Raw `clone` with each CLONE_NEW* flag (including CLONE_NEWUSER and
                    // CLONE_NEWUSER|CLONE_NEWNS) MUST fail immediately with EPERM.
                    for flag in [
                        0x0002_0000u64, // CLONE_NEWNS
                        0x0200_0000,    // CLONE_NEWCGROUP
                        0x0400_0000,    // CLONE_NEWUTS
                        0x0800_0000,    // CLONE_NEWIPC
                        0x1000_0000,    // CLONE_NEWUSER
                        0x2000_0000,    // CLONE_NEWPID
                        0x4000_0000,    // CLONE_NEWNET
                        0x1000_0000 | 0x0002_0000,
                    ] {
                        // SAFETY: Seccomp rejects every CLONE_NEW* flag before kernel_clone runs.
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_clone,
                                flag | 17u64, // | SIGCHLD
                                0usize,
                                0usize,
                                0usize,
                                0usize,
                            )
                        };
                        assert_eq!(rc, -1, "clone({flag:#x}) unexpectedly succeeded");
                        assert_eq!(
                            io::Error::last_os_error().raw_os_error(),
                            Some(libc::EPERM),
                            "clone({flag:#x}) must fail immediately with EPERM"
                        );
                    }

                    // 5. If `bwrap` is present on this host, verify `bwrap --unshare-all` fails
                    // immediately at namespace creation (EPERM), never halfway through mount setup.
                    if std::path::Path::new("/usr/bin/bwrap").exists() {
                        let out = Command::new("/usr/bin/bwrap")
                            .args(["--ro-bind", "/", "/", "--unshare-all", "/bin/true"])
                            .stdin(Stdio::null())
                            .output()
                            .unwrap();
                        assert!(
                            !out.status.success(),
                            "bwrap --unshare-all must fail under hardened RuntimeDefault"
                        );
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        assert!(
                            !stderr.contains("Failed to make / slave"),
                            "bwrap must fail at namespace creation, not mount setup: {stderr}"
                        );
                        assert!(
                            stderr.contains("No permissions to create a new namespace")
                                || stderr.contains("Operation not permitted")
                                || stderr.contains("Creating new namespace failed"),
                            "expected EPERM at namespace creation from bwrap, got: {stderr}"
                        );
                    }
                }
                "cap_sys_admin" => {
                    install_runtime_default_seccomp_for_caps(true).unwrap();
                    // 1. Multi-threaded workload succeeds.
                    let val = std::thread::spawn(|| 42u32).join().unwrap();
                    assert_eq!(val, 42);
                    // 2. `clone3` is allowed through seccomp (kernel returns EINVAL for size=0,
                    // NOT ENOSYS from seccomp).
                    // SAFETY: Passing NULL/0 to `SYS_clone3` is validated safely by the kernel
                    // (`size < CLONE_ARGS_SIZE_VER0` -> `EINVAL`).
                    let rc =
                        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize) };
                    assert_eq!(rc, -1);
                    let err = io::Error::last_os_error().raw_os_error();
                    assert_ne!(
                        err,
                        Some(libc::ENOSYS),
                        "CAP_SYS_ADMIN variant must allow clone3 through seccomp (got ENOSYS)"
                    );
                    assert_eq!(err, Some(libc::EINVAL));
                    // 3. Denied syscalls like `unshare(0)` still return EPERM.
                    // SAFETY: `unshare(0)` takes a plain integer flag word and is denied by seccomp.
                    let urc = unsafe { libc::syscall(libc::SYS_unshare, 0usize) };
                    assert_eq!(urc, -1);
                    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
                }
                other => panic!("unexpected mode {other:?}"),
            }
            return;
        }

        for mode in ["hardened", "cap_sys_admin"] {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(INNER, mode)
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
                "inner seccomp test ({mode}) failed ({}):\n{text}",
                out.status
            );
        }
    }

    #[test]
    fn ordered_exec_preserves_env_insertion_order() {
        let env = [
            "user_a=first",
            "KUBERNETES_SERVICE_HOST=10.0.0.1",
            "user_a=last",
            "PATH=/first",
            "EXTRA=1",
            "PATH=/bin",
        ]
        .map(OsString::from);
        let exec =
            OrderedExec::from_parts(&[OsString::from("env")], &env, "/usr/bin", "/").unwrap();
        let envs: Vec<&str> = exec._envp.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(
            envs,
            vec![
                "user_a=last",
                "KUBERNETES_SERVICE_HOST=10.0.0.1",
                "PATH=/bin",
                "EXTRA=1",
                "HOME=/"
            ]
        );
        assert_eq!(exec.path_value, b"/bin");
    }

    #[test]
    fn ordered_exec_path_and_error_semantics() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("rk-ordered-exec-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        let d_noexec = base.join("noexec");
        let d_badfmt = base.join("badfmt");
        let d_good = base.join("good");
        std::fs::create_dir_all(&d_noexec).unwrap();
        std::fs::create_dir_all(&d_badfmt).unwrap();
        std::fs::create_dir_all(&d_good).unwrap();

        let noexec_file = d_noexec.join("tool");
        std::fs::write(&noexec_file, b"#!/bin/sh\necho no\n").unwrap();
        std::fs::set_permissions(&noexec_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let badfmt_file = d_badfmt.join("badbin");
        std::fs::write(&badfmt_file, b"not-an-elf-or-shebang\n").unwrap();
        std::fs::set_permissions(&badfmt_file, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Save and restore test-runner SIGPIPE since `exec_in_place` resets it to SIG_DFL.
        // SAFETY: `signal(SIGPIPE, ...)` with saved kernel disposition.
        let saved_sigpipe = unsafe { signal(SIGPIPE, SIG_IGN) };

        // 1. Empty PATH= returns ENOENT without searching CWD or default_path.
        let empty_path = OrderedExec::from_parts(
            &[OsString::from("tool")],
            &[OsString::from("PATH=")],
            "/bin",
            "/",
        )
        .unwrap();
        assert_eq!(empty_path.path_value, b"");
        assert_eq!(
            empty_path.exec_in_place().raw_os_error(),
            Some(libc::ENOENT)
        );

        // 2. Missing executable across non-empty PATH returns ENOENT.
        let missing = OrderedExec::from_parts(
            &[OsString::from("definitely-missing-binary-xyz")],
            &[OsString::from(format!("PATH={}", d_good.display()))],
            "/bin",
            "/",
        )
        .unwrap();
        assert_eq!(missing.exec_in_place().raw_os_error(), Some(libc::ENOENT));

        // 3. Non-executable candidate in PATH returns EACCES when no later dir succeeds.
        let eacces = OrderedExec::from_parts(
            &[OsString::from("tool")],
            &[OsString::from(format!(
                "PATH={}:{}",
                d_noexec.display(),
                d_good.display()
            ))],
            "/bin",
            "/",
        )
        .unwrap();
        assert_eq!(eacces.exec_in_place().raw_os_error(), Some(libc::EACCES));

        // 4. Executable text file without recognized header returns ENOEXEC (no sh fallback).
        let enoexec = OrderedExec::from_parts(
            &[OsString::from("badbin")],
            &[OsString::from(format!("PATH={}", d_badfmt.display()))],
            "/bin",
            "/",
        )
        .unwrap();
        assert_eq!(enoexec.exec_in_place().raw_os_error(), Some(libc::ENOEXEC));

        // SAFETY: restore saved SIGPIPE disposition.
        unsafe {
            let _ = signal(SIGPIPE, saved_sigpipe);
        }
        drop(std::fs::remove_dir_all(&base));
    }

    #[test]
    fn ordered_exec_restores_sigpipe_default_for_direct_init_and_exec() {
        use std::process::{Command, Stdio};

        const INNER: &str = "RK_TEST_ORDERED_EXEC_SIGPIPE";
        const NAME: &str =
            "sys::tests::ordered_exec_restores_sigpipe_default_for_direct_init_and_exec";

        if let Ok(mode) = std::env::var(INNER) {
            // Explicitly set SIGPIPE=SIG_IGN (as Rust's runtime does on startup)
            // before invoking OrderedExec so the test proves restoration.
            // SAFETY: installs kernel-handled SIG_IGN disposition.
            unsafe {
                let _ = signal(SIGPIPE, SIG_IGN);
            }
            let argv = [
                OsString::from("/bin/sh"),
                OsString::from("-c"),
                OsString::from("printf '\\n'; grep ^SigIgn: /proc/self/status"),
            ];
            let env = [OsString::from("PATH=/usr/bin:/bin")];
            let exec = OrderedExec::from_parts(&argv, &env, "/usr/bin:/bin", "/").unwrap();
            match mode.as_str() {
                "direct_init" => {
                    let e = exec.exec_in_place();
                    panic!("direct exec_in_place failed: {e}");
                }
                "spawn_exec" => {
                    use std::os::unix::process::CommandExt;

                    let mut cmd = Command::new("/bin/sh");
                    cmd.stdin(Stdio::null()).stdout(Stdio::inherit());
                    // SAFETY: `pre_exec` performs only async-signal-safe `signal`
                    // + `OrderedExec::exec_in_place` with zero heap allocation.
                    unsafe {
                        cmd.pre_exec(move || {
                            // Explicitly re-ignore SIGPIPE after `Command::spawn`'s
                            // own reset so the test proves `exec_in_place` restores it.
                            let _ = signal(SIGPIPE, SIG_IGN);
                            Err(exec.exec_in_place())
                        });
                    }
                    let st = cmd.status().unwrap();
                    assert!(st.success(), "spawn_exec child failed: {st}");
                }
                other => panic!("unexpected mode {other:?}"),
            }
            return;
        }

        const SIGPIPE_MASK: u64 = 1u64 << (13 - 1);
        for mode in ["direct_init", "spawn_exec"] {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(INNER, mode)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mode={mode} failed ({}): stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            let hex = stdout
                .lines()
                .find_map(|l| l.strip_prefix("SigIgn:"))
                .map_or_else(
                    || panic!("no SigIgn line in mode={mode}: {stdout:?}"),
                    str::trim,
                );
            let sigign = u64::from_str_radix(hex, 16).unwrap();
            assert_eq!(
                sigign & SIGPIPE_MASK,
                0,
                "mode={mode}: SIGPIPE must be SIG_DFL (not ignored) in child, SigIgn={hex}"
            );
        }
    }
}
