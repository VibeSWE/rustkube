//! The crate's only `unsafe` island: two syscalls rustix 1.1 exposes solely as
//! `unsafe fn`.
//!
//! * `ioctl(pidfd, PIDFD_GET_INFO, &mut pidfd_info)` (Linux 6.13+, `PIDFD_INFO_EXIT`
//!   since 6.15) — rustix has no typed wrapper, and `rustix::ioctl::ioctl` is `unsafe`
//!   because the caller vouches for the opcode/struct pairing.
//! * `unshare(2)` — `rustix::thread::unshare` is deprecated in favour of
//!   `unshare_unsafe`, because `CLONE_FILES` can strand fds created by other threads.
//!
//! Handoff (`rustkube-rt`): either upstream a safe `pidfd_get_info` + `unshare`
//! (without `FILES`) into rustix, or keep exactly this ~40-line module as the
//! sanctioned exception to `#![forbid(unsafe_code)]`.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::AsFd;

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
    // SAFETY: `PIDFD_GET_INFO` is `_IOWR(0xFF, 11, struct pidfd_info)` and
    // `PidfdInfoRaw` is a `#[repr(C)]` mirror of the 64-byte VER0 layout (asserted
    // above); the kernel copies at most `size_of::<PidfdInfoRaw>()` bytes in and out
    // of the exclusively borrowed `info`, which outlives the call.
    unsafe {
        let ctl = Updater::<PIDFD_GET_INFO, PidfdInfoRaw>::new(&mut info);
        ioctl(pidfd, ctl)?;
    }
    Ok(info)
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
