//! The crate's single audited kernel adapter: umask-free `mkdirat(2)`.
//!
//! `mkdirat(parent, name, mode)` is the only primitive that applies
//! permission bits to an inode the kernel *guarantees* is brand new (it
//! fails with `EEXIST` otherwise), inside the very syscall that creates it.
//! The only thing that can make the result differ from `mode` is the umask,
//! which lives in the `fs_struct` every thread of the process shares.
//!
//! Neither generic "fix it up afterwards" option is safe (upstream
//! `doSafeMakeDir`'s unconditional `mkdirat` + `openat(O_NOFOLLOW)` +
//! `fchmod` included):
//! * changing the process umask races every other thread's file creation;
//! * `fchmod` after creation needs the new inode re-resolved by a name that
//!   any writer of `parent` (another container on a shared volume) can swap
//!   between `mkdirat` and `open` — with an empty private directory owned by
//!   the same UID nothing about the opened inode proves it is the one just
//!   created, so its mode would be widened.
//!
//! Instead [`mkdirat_exact`] runs the `mkdirat` on a one-shot scoped helper
//! thread that first detaches its own `fs_struct` with `unshare(CLONE_FS)`
//! (unprivileged since Linux 2.6.16; it copies root, cwd and umask, never
//! the fd table) and then clears *its private* umask. The kernel then
//! applies `mode & (S_IRWXUGO | S_ISVTX)` atomically at creation on every
//! filesystem (local, overlay, and NFS, whose client sends the same
//! umask-free mode / `MODE_UMASK` the VFS computed) — no staging directory,
//! no `fchmod`, no rename. `S_ISGID` is inherited from a `setgid` parent by
//! the kernel (`mkdir(2)` never takes it from `mode`). Ownership is whatever
//! the filesystem assigns (e.g. the anonymous UID of a root-squashed export).
//!
//! The two things the umask is *not* responsible for — `S_ISGID` below a
//! non-`setgid` parent, and bits masked by the parent's POSIX default ACL
//! (which replaces the umask at creation, `acl(5)`) — are restored only by
//! the add-only, proof-gated follow-up in `crate::resolve`
//! (`settle_created_mode`; below a restricting default ACL,
//! `create_under_default_acl`, which creates with owner-read-only `0400` so
//! the new inode is distinguishable from any directory swapped in), and only
//! for a `Mkdir::Created` result.
//!
//! It is the only `unsafe` in the crate (`unsafe_code = "deny"` at package
//! level, `#![forbid(unsafe_code)]` in every other module).

use rustix::fd::BorrowedFd;
use rustix::fs::{self, Mode};
use rustix::thread::UnshareFlags;

use crate::error::{Errno, Error, Result};

/// Stack of the one-shot helper thread: it only issues a handful of
/// syscalls (plus, on the fallback path, one small `/proc` read).
const HELPER_STACK_SIZE: usize = 128 * 1024;

/// The permission bits `mkdir(2)` can strip with the umask (`S_IRWXUGO`).
const PERM_BITS: u32 = 0o777;

/// Outcome of [`mkdirat_exact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mkdir {
    /// `name` was created by this call, with the requested permission and
    /// sticky bits as masked only by a default ACL of `parent` (if any).
    Created,
    /// `name` already existed (`EEXIST`); nothing was changed.
    Exists,
}

/// `unshare(CLONE_FS)` on the calling thread: gives it a private copy of
/// its root, cwd and umask (no other thread observes later changes).
///
/// # Errors
/// The kernel's errno (`EPERM` under a seccomp profile denying
/// `unshare(2)`, `ENOSYS`, ...). Nothing changed in that case.
#[allow(unsafe_code)]
pub(crate) fn unshare_fs() -> core::result::Result<(), Errno> {
    // SAFETY: `unshare_unsafe` is `unsafe` only because `CLONE_FILES` would
    // give this thread a private fd table, so fds other threads create or
    // hand over would not be valid here. Exactly `CLONE_FS` is passed: the
    // fd table (and every fd, including any `BorrowedFd` held by callers)
    // stays shared; only root/cwd/umask become thread-private.
    unsafe { rustix::thread::unshare_unsafe(UnshareFlags::FS) }
}

/// Creates `parent/name` with exactly `mode`'s permission (and sticky) bits,
/// immune to the process umask, without touching the process umask and
/// without ever applying a mode to an inode looked up by name.
///
/// `EEXIST` is reported as [`Mkdir::Exists`]: the existing entry (whatever
/// it is) is left completely untouched.
///
/// # Errors
/// [`Error::Sys`] for a failing `mkdirat` (`EACCES`, `EROFS`, ...) or
/// helper thread; [`Error::Unsupported`] if `unshare(CLONE_FS)` is denied
/// **and** the shared umask would strip requested permission bits (fail
/// closed rather than silently create a narrower directory). Nothing is
/// created on error.
pub(crate) fn mkdirat_exact(parent: BorrowedFd<'_>, name: &str, mode: Mode) -> Result<Mkdir> {
    std::thread::scope(|scope| {
        let helper = std::thread::Builder::new()
            .name("rk-mount-mkdirat".to_owned())
            .stack_size(HELPER_STACK_SIZE)
            .spawn_scoped(scope, move || {
                mkdirat_after_unshare(parent, name, mode, unshare_fs())
            })
            .map_err(|e| Error::Sys {
                op: "spawn mkdirat helper thread",
                errno: Errno::from_io_error(&e).unwrap_or(Errno::AGAIN),
            })?;
        helper.join().unwrap_or(Err(Error::Sys {
            op: "mkdirat helper thread panicked",
            errno: Errno::IO,
        }))
    })
}

/// Body of the helper thread, given the outcome of its `unshare(CLONE_FS)`.
/// Split out so tests can drive the denied-`unshare` fallback directly.
pub(crate) fn mkdirat_after_unshare(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: Mode,
    unshared: core::result::Result<(), Errno>,
) -> Result<Mkdir> {
    match unshared {
        // Private `fs_struct`: this umask dies with the helper thread and is
        // never seen by any other thread of the process.
        Ok(()) => {
            rustix::process::umask(Mode::empty());
        }
        // Shared `fs_struct` (e.g. a container seccomp profile that gates
        // `unshare(2)` behind `CAP_SYS_ADMIN`, like the mount syscalls a real
        // kubelet must be allowed anyway). The result is still exact iff the
        // umask strips none of the requested bits; it is only read here,
        // never changed (a concurrent change can only narrow the result).
        Err(errno) => {
            let unsupported = Error::Unsupported {
                what: "umask-free mkdirat: unshare(CLONE_FS) denied and the \
                       process umask would strip requested permission bits",
                errno,
            };
            match thread_umask() {
                Some(mask) if !umask_strips(mask, mode) => {}
                _ => return Err(unsupported),
            }
        }
    }
    match fs::mkdirat(parent, name, mode) {
        Ok(()) => Ok(Mkdir::Created),
        Err(Errno::EXIST) => Ok(Mkdir::Exists),
        Err(errno) => Err(Error::Sys {
            op: "mkdirat",
            errno,
        }),
    }
}

/// `true` if `umask` would strip any permission bit requested in `mode`.
pub(crate) fn umask_strips(umask: u32, mode: Mode) -> bool {
    umask & mode.as_raw_mode() & PERM_BITS != 0
}

/// The calling thread's current umask, read (never set) from
/// `/proc/thread-self/status` (Linux >= 4.7). `None` if unavailable.
pub(crate) fn thread_umask() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/thread-self/status").ok()?;
    parse_status_umask(&status)
}

/// Parses the octal `Umask:` line of a `/proc/<pid>/status` document.
pub(crate) fn parse_status_umask(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
}

#[cfg(test)]
mod tests {
    use super::{parse_status_umask, umask_strips};
    use rustix::fs::Mode;

    #[test]
    fn status_umask_parsing() {
        let status = "Name:\tx\nUmask:\t0022\nState:\tR (running)\n";
        assert_eq!(parse_status_umask(status), Some(0o022));
        assert_eq!(parse_status_umask("Umask:\t0077\n"), Some(0o077));
        assert_eq!(parse_status_umask("Name:\tx\n"), None);
        assert_eq!(parse_status_umask("Umask:\tzz\n"), None);
    }

    #[test]
    fn umask_strip_detection() {
        let m = Mode::from_raw_mode;
        assert!(!umask_strips(0o022, m(0o755)));
        assert!(!umask_strips(0o022, m(0o2750)));
        assert!(umask_strips(0o022, m(0o2770)));
        assert!(umask_strips(0o022, m(0o777)));
        assert!(umask_strips(0o077, m(0o750)));
        assert!(!umask_strips(0o077, m(0o700)));
        assert!(!umask_strips(0, m(0o777)));
    }
}
