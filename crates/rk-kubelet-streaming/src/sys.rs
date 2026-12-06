//! The crate's only `unsafe` island: Linux `fcntl(F_SETLEASE)` writer-completion probe.
//!
//! `rustix` 1.1.6 exposes `fcntl_lock` (`OFD`/POSIX locks) and `flock`, neither of which
//! can observe an uncoordinated writer (such as `containerd` or a standard `O_WRONLY` /
//! `O_APPEND` file handle). On Linux, taking a shared read lease (`F_SETLEASE`, `F_RDLCK`)
//! succeeds if and only if the kernel's `inode->i_writecount == 0` — i.e., **no** process
//! anywhere holds an open write descriptor to that inode — and immediately returns
//! `EAGAIN` otherwise.
//!
//! Before requesting the lease we set `F_SETSIG` to `SIGURG` (whose default disposition on
//! Linux is ignore, unlike `SIGIO` whose default is terminate), and on success we release
//! the lease immediately with `F_UNLCK`.
//!
//! Sanctioned exception to the workspace `unsafe_code = "forbid"` (this crate mirrors
//! `[workspace.lints]` with `unsafe_code = "deny"` and allows it only in this module).

#![allow(unsafe_code)]

use std::os::fd::BorrowedFd;

/// Kernel-reported writer state of a rotated log inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriterProbe {
    /// Proven via `F_SETLEASE(F_RDLCK)`: no process holds a write fd to this inode.
    Inactive,
    /// Proven via `F_SETLEASE(F_RDLCK)` -> `EAGAIN`: at least one writer still holds a
    /// write fd to this inode.
    Active,
    /// Kernel leases unavailable for this fd/filesystem (e.g. `F_SETSIG` failure or
    /// `EACCES`/`EPERM`/`EINVAL`).
    Unknown,
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_no_active_writer(fd: BorrowedFd<'_>) -> WriterProbe {
    use core::ffi::c_int;
    use std::io;
    use std::os::fd::AsRawFd;

    // `include/uapi/asm-generic/fcntl.h` and `include/uapi/asm-generic/signal.h`
    // (identical on x86_64 and aarch64 Linux).
    const F_SETSIG: c_int = 10;
    const F_SETLEASE: c_int = 1024;
    const F_RDLCK: c_int = 0;
    const F_UNLCK: c_int = 2;
    const SIGURG: c_int = 23;
    const EAGAIN: i32 = 11;

    // SAFETY: standard POSIX/Linux `fcntl(2)` symbol exported by libc.
    unsafe extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }

    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is a valid borrowed open file descriptor for the duration of this
    // call; `F_SETSIG` takes a single `c_int` signal number (`SIGURG`, default ignore).
    // Check its return value BEFORE requesting a lease so we never leave the lease
    // notification signal at default `SIGIO` (whose default disposition terminates the process).
    let sig_rc = unsafe { fcntl(raw, F_SETSIG, SIGURG) };
    if sig_rc != 0 {
        return WriterProbe::Unknown;
    }

    // SAFETY: `raw` is a valid borrowed open file descriptor; `F_SETLEASE` takes a single
    // `c_int` lease type (`F_RDLCK`). No pointers are passed.
    let rc = unsafe { fcntl(raw, F_SETLEASE, F_RDLCK) };
    if rc == 0 {
        // SAFETY: release the read lease we just acquired on the same valid descriptor.
        let _ = unsafe { fcntl(raw, F_SETLEASE, F_UNLCK) };
        return WriterProbe::Inactive;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(EAGAIN) => WriterProbe::Active,
        _ => WriterProbe::Unknown,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_no_active_writer(_fd: BorrowedFd<'_>) -> WriterProbe {
    WriterProbe::Unknown
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn lease_probe_distinguishes_open_writer_from_closed_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("0.log");
        let writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        let reader = File::open(&path).unwrap();
        assert_eq!(probe_no_active_writer(reader.as_fd()), WriterProbe::Active);

        // Even after unlinking the path, the open writer is still detected.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(probe_no_active_writer(reader.as_fd()), WriterProbe::Active);

        drop(writer);
        assert_eq!(
            probe_no_active_writer(reader.as_fd()),
            WriterProbe::Inactive
        );
    }
}
