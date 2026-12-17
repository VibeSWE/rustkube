//! Per-pod user-namespace (`hostUsers: false`, KEP-127) mapping validation,
//! `/proc/*/uid_map` formatting/parsing, and sandbox pin verification.
//!
//! Design reference: `docs/architecture/07-kubelet-and-container-runtime.md`
//! (idmapped mounts via `mount_setattr(MOUNT_ATTR_IDMAP)` for zero-copy
//! `hostUsers: false` user namespaces) and
//! `docs/architecture/tracks/07-kubelet-and-container-runtime/fable-5.2.md` §3.6
//! (pinned `user` nsfs bind mount alongside `net`/`ipc`/`uts`, zero pause process).
//!
//! Persistence order:
//! * `rustkube-launch sandbox` writes `<sandbox_dir>/userns.map` atomically and
//!   pins `<sandbox_dir>/user` BEFORE `CreateSandbox` returns and journals
//!   `SandboxCreated`.
//! * On `ListSandboxes` / adoption and before every container launch, the
//!   runtime verifies that `<sandbox_dir>/user` is a live nsfs pin distinct from
//!   the host's `/proc/self/ns/user` and that `<sandbox_dir>/userns.map` matches
//!   the requested mapping. A missing or host-ID pin fails closed.

use std::io::{self, Read as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::api::UserNsMapping;

/// Minimum allowed host UID/GID start (upstream KEP-127: host `0..65535` is
/// never mapped into a user-namespaced pod).
pub const USERNS_MIN_HOST_ID: u32 = 65_536;
/// Alignment and minimum unit length of a pod's ID range (upstream `userNsUnitLength`).
pub const USERNS_UNIT_LEN: u32 = 65_536;
/// Name of the pinned user-namespace nsfs bind mount inside `<sandbox_dir>`.
pub const USERNS_PIN_NAME: &str = "user";
/// Name of the persisted mapping file inside `<sandbox_dir>`.
pub const USERNS_MAP_FILE: &str = "userns.map";

/// Validates a pod user-namespace range against upstream KEP-127 invariants:
///
/// * `length` is a positive multiple of [`USERNS_UNIT_LEN`] (65536);
/// * `host_start >= USERNS_MIN_HOST_ID` (host `0..65535` is never mapped) and
///   is aligned to `length`;
/// * `host_start + length <= u32::MAX` (`2^32 - 1` is `INVALID_UID` in the
///   kernel and cannot be mapped).
///
/// # Errors
/// Description of the violated invariant.
pub fn validate_mapping(m: UserNsMapping) -> Result<(), &'static str> {
    if m.length == 0 || !m.length.is_multiple_of(USERNS_UNIT_LEN) {
        return Err("user_ns length must be a positive multiple of 65536");
    }
    if m.host_start < USERNS_MIN_HOST_ID {
        return Err("user_ns host_start must be >= 65536 (host 0..65535 cannot be mapped)");
    }
    if !m.host_start.is_multiple_of(m.length) {
        return Err("user_ns host_start must be a multiple of length");
    }
    if u64::from(m.host_start) + u64::from(m.length) > u64::from(u32::MAX) {
        return Err("user_ns range exceeds maximum mappable UID/GID (u32::MAX - 1)");
    }
    Ok(())
}

/// Validates that a container's requested UID, GID and supplementary groups
/// all lie within the pod's mapped `[0, m.length)` range.
///
/// # Errors
/// Description naming the out-of-range ID.
pub fn validate_container_ids(
    m: UserNsMapping,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> Result<(), String> {
    if uid >= m.length {
        return Err(format!(
            "container uid {uid} is outside the pod user namespace range 0..{}",
            m.length
        ));
    }
    if gid >= m.length {
        return Err(format!(
            "container gid {gid} is outside the pod user namespace range 0..{}",
            m.length
        ));
    }
    for &g in groups {
        if g >= m.length {
            return Err(format!(
                "container supplementary gid {g} is outside the pod user namespace range 0..{}",
                m.length
            ));
        }
    }
    Ok(())
}

/// Formats `m` as a `/proc/<pid>/uid_map` (and `gid_map`) line:
/// `0 <host_start> <length>\n`.
#[must_use]
pub fn format_id_map(m: UserNsMapping) -> String {
    format!("0 {} {}\n", m.host_start, m.length)
}

/// Parses a Linux `/proc/<pid>/uid_map` or `gid_map` (handling arbitrary kernel
/// whitespace alignment). Accepts only a single mapping line starting at
/// container ID `0` that satisfies [`validate_mapping`].
#[must_use]
pub fn parse_id_map(raw: &str) -> Option<UserNsMapping> {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let first = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let mut parts = first.split_whitespace();
    let container_start: u32 = parts.next()?.parse().ok()?;
    let host_start: u32 = parts.next()?.parse().ok()?;
    let length: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || container_start != 0 {
        return None;
    }
    let m = UserNsMapping { host_start, length };
    validate_mapping(m).ok()?;
    Some(m)
}

/// `PROC_SUPER_MAGIC` (`include/uapi/linux/magic.h`).
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// Opens the calling thread's procfs task directory (`/proc/thread-self`) as
/// a **trusted host-proc handle**.
///
/// Must be called BEFORE the caller joins or pivots into a mount namespace
/// whose `/proc` belongs to a different PID namespace (e.g. a `kubectl debug
/// --target` setup stage that stays in the host PID namespace but mounts the
/// target container's procfs): there the caller has no PID, so every
/// `/proc/self/...` lookup fails with `ENOENT`. Files opened later relative
/// to this handle (`uid_map`, `gid_map`, `setgroups`) always describe this
/// very thread, whatever namespaces it joined since.
///
/// # Errors
/// `/proc/thread-self` cannot be opened, or is not on procfs.
pub fn open_trusted_proc_task() -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        "/proc/thread-self",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open trusted /proc/thread-self: {e}"),
        )
    })?;
    if !fd_is_procfs(fd.as_fd())? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trusted /proc/thread-self is not on procfs",
        ));
    }
    Ok(fd)
}

/// `true` when `fd` lives on procfs (`fstatfs` `PROC_SUPER_MAGIC`).
/// Raw syscall only: heap-free and async-signal-safe.
///
/// # Errors
/// `fstatfs` errno.
pub fn fd_is_procfs(fd: rustix::fd::BorrowedFd<'_>) -> rustix::io::Result<bool> {
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(fd)?.f_type as i64;
    Ok(f_type == PROC_SUPER_MAGIC)
}

/// Reads `name` (e.g. `uid_map`) relative to a trusted procfs task handle
/// from [`open_trusted_proc_task`] — never through a `/proc/self` pathname.
///
/// # Errors
/// Open or read failure.
pub fn read_task_file(proc_task: BorrowedFd<'_>, name: &str) -> io::Result<String> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::openat(
        proc_task,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open trusted task {name}: {e}"),
        )
    })?;
    let mut s = String::new();
    std::fs::File::from(fd).read_to_string(&mut s)?;
    Ok(s)
}

/// Verifies that the current thread's `/proc/thread-self/uid_map` and
/// `gid_map` both match `expected` exactly.
///
/// Opens `/proc/thread-self` by pathname, so it is only correct while the
/// caller's `/proc` is its own PID namespace's procfs; setup code that may
/// run under a foreign procfs uses [`verify_task_maps`] with a handle opened
/// beforehand.
///
/// # Errors
/// Read failure or any mismatch.
pub fn verify_self_maps(expected: UserNsMapping) -> io::Result<()> {
    let task = open_trusted_proc_task()?;
    verify_task_maps(task.as_fd(), expected)
}

/// Verifies that the thread behind the trusted procfs task handle
/// `proc_task` ([`open_trusted_proc_task`], opened before any foreign mount
/// namespace was joined) has `uid_map` and `gid_map` both equal to
/// `expected`.
///
/// # Errors
/// Read failure or any mismatch (includes the observed map text so failures
/// are self-explanatory without a debugger).
pub fn verify_task_maps(proc_task: BorrowedFd<'_>, expected: UserNsMapping) -> io::Result<()> {
    for path in ["uid_map", "gid_map"] {
        let raw = read_task_file(proc_task, path).map_err(|e| {
            io::Error::new(e.kind(), format!("verify userns map: read {path}: {e}"))
        })?;
        let got = parse_id_map(&raw);
        if got != Some(expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "verify userns map: {path} has {:?}, expected 0 {} {}",
                    raw.trim(),
                    expected.host_start,
                    expected.length
                ),
            ));
        }
    }
    Ok(())
}

/// Persists `m` into `<dir>/userns.map` via a sibling temp file, `fsync`,
/// atomic rename, and parent directory `fsync`.
///
/// # Errors
/// I/O error creating, writing, syncing or renaming the metadata file.
pub fn write_sandbox_map_file(dir: &Path, m: UserNsMapping) -> io::Result<()> {
    let tmp = dir.join(".userns.map.tmp");
    let dst = dir.join(USERNS_MAP_FILE);
    let write_res = (|| -> io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, format_id_map(m).as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        drop(std::fs::remove_file(&tmp));
        return Err(io::Error::new(
            e.kind(),
            format!("write {}: {e}", tmp.display()),
        ));
    }
    std::fs::rename(&tmp, &dst).map_err(|e| {
        drop(std::fs::remove_file(&tmp));
        io::Error::new(
            e.kind(),
            format!("rename {} -> {}: {e}", tmp.display(), dst.display()),
        )
    })?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io::Error::new(e.kind(), format!("fsync {}: {e}", dir.display())))
}

/// Reads `<dir>/userns.map`, returning `None` if absent or malformed.
#[must_use]
pub fn read_sandbox_map_file(dir: &Path) -> Option<UserNsMapping> {
    let raw = std::fs::read_to_string(dir.join(USERNS_MAP_FILE)).ok()?;
    parse_id_map(&raw)
}

/// Returns `true` iff `fd_or_path` is a distinct user namespace from the
/// caller's current `/proc/self/ns/user` (comparing `(st_dev, st_ino)`).
#[must_use]
pub fn is_distinct_from_host_userns(pin_path: &Path) -> bool {
    let Ok(pin_meta) = std::fs::metadata(pin_path) else {
        return false;
    };
    let Ok(self_meta) = std::fs::metadata("/proc/self/ns/user") else {
        return false;
    };
    (pin_meta.dev(), pin_meta.ino()) != (self_meta.dev(), self_meta.ino())
}

/// Verifies that `<dir>/user` is a pinned nsfs mount (distinct from host
/// `/proc/self/ns/user`) AND that `<dir>/userns.map` records `expected`.
///
/// Used both on sandbox listing (`ListSandboxes` / adoption) and immediately
/// before launching a container into a user-namespaced sandbox. A check
/// that could not be made fails ([`check_sandbox_userns_pin`]).
#[must_use]
pub fn verify_sandbox_userns_pin(dir: &Path, expected: UserNsMapping) -> bool {
    matches!(check_sandbox_userns_pin(dir, expected), Ok(true))
}

/// F-340: [`verify_sandbox_userns_pin`] telling a proven mismatch
/// (`Ok(false)`: the map is absent, malformed or another mapping; the pin
/// is absent, not nsfs, or the host's user namespace) from a check that
/// could not be made (`Err`: `EMFILE`, `EACCES`, `EIO`, `ELOOP`, …).
///
/// # Errors
/// The failed read, open or stat.
pub fn check_sandbox_userns_pin(dir: &Path, expected: UserNsMapping) -> io::Result<bool> {
    let raw = match std::fs::read_to_string(dir.join(USERNS_MAP_FILE)) {
        Ok(raw) => raw,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    if parse_id_map(&raw) != Some(expected) {
        return Ok(false);
    }
    let pin = dir.join(USERNS_PIN_NAME);
    let fd = match rustix::fs::open(
        &pin,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    // nsfs magic is `0x6e736673` (`NSFS_MAGIC`). Require an actual nsfs pin
    // whose inode differs from the host's `/proc/self/ns/user`.
    const NSFS_MAGIC: i64 = 0x6e73_6673;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&fd)?.f_type as i64;
    if f_type != NSFS_MAGIC {
        return Ok(false);
    }
    let pin_st = rustix::fs::fstat(&fd)?;
    let host = std::fs::metadata("/proc/self/ns/user")?;
    Ok((pin_st.st_dev, pin_st.st_ino) != (host.dev(), host.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F340-R2-9 (user namespace): an absent, malformed or other mapping
    /// and an absent or non-nsfs pin are proven mismatches; a map that
    /// cannot be read is no verdict at all.
    #[test]
    fn f340_userns_check_tells_a_mismatch_from_a_failed_look() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("rk-rt-userns-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let m = UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        assert!(!check_sandbox_userns_pin(&dir, m).unwrap(), "no map");
        write_sandbox_map_file(&dir, m).unwrap();
        assert!(!check_sandbox_userns_pin(&dir, m).unwrap(), "no pin");
        std::fs::write(dir.join(USERNS_PIN_NAME), b"").unwrap();
        assert!(!check_sandbox_userns_pin(&dir, m).unwrap(), "not nsfs");
        let other = UserNsMapping {
            host_start: 131_072,
            length: 65_536,
        };
        assert!(!check_sandbox_userns_pin(&dir, other).unwrap(), "other map");
        let map = dir.join(USERNS_MAP_FILE);
        std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&map).is_err() {
            assert!(check_sandbox_userns_pin(&dir, m).is_err(), "unreadable map");
            assert!(!verify_sandbox_userns_pin(&dir, m), "launch stays closed");
        }
        std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mapping_validation_enforces_kep127_bounds() {
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            })
            .is_ok()
        );
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 131_072,
                length: 65_536,
            })
            .is_ok()
        );
        // Host 0..65535 is never allowed.
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 0,
                length: 65_536,
            })
            .is_err()
        );
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 1000,
                length: 65_536,
            })
            .is_err()
        );
        // Length must be a positive multiple of 65536.
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 65_536,
                length: 0,
            })
            .is_err()
        );
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 65_536,
                length: 1000,
            })
            .is_err()
        );
        // Unaligned host_start rejected.
        assert!(
            validate_mapping(UserNsMapping {
                host_start: 65_536 + 1,
                length: 65_536,
            })
            .is_err()
        );
        // Overflow past u32::MAX - 1 rejected.
        assert!(
            validate_mapping(UserNsMapping {
                host_start: u32::MAX - 65_535,
                length: 65_536,
            })
            .is_err()
        );
    }

    #[test]
    fn container_ids_must_fit_within_mapping_length() {
        let m = UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        assert!(validate_container_ids(m, 0, 0, &[]).is_ok());
        assert!(validate_container_ids(m, 65_535, 65_535, &[1000, 65_535]).is_ok());
        assert!(validate_container_ids(m, 65_536, 0, &[]).is_err());
        assert!(validate_container_ids(m, 0, 65_536, &[]).is_err());
        assert!(validate_container_ids(m, 0, 0, &[100, 70_000]).is_err());
    }

    #[test]
    fn id_map_format_and_kernel_whitespace_parsing() {
        let m = UserNsMapping {
            host_start: 131_072,
            length: 65_536,
        };
        assert_eq!(format_id_map(m), "0 131072 65536\n");
        assert_eq!(parse_id_map(&format_id_map(m)), Some(m));
        assert_eq!(parse_id_map("         0     131072      65536\n"), Some(m));
        // Identity host mapping (host_start == 0) is rejected as a pod userns map.
        assert_eq!(parse_id_map("         0          0 4294967295\n"), None);
        // Non-zero container start or multi-line map rejected.
        assert_eq!(parse_id_map("1 65536 65536\n"), None);
        assert_eq!(parse_id_map("0 65536 65536\n65536 131072 65536\n"), None);
        assert_eq!(parse_id_map(""), None);
    }

    #[test]
    fn sandbox_map_file_round_trip_and_non_nsfs_pin_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "rk-rt-userns-test-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let m = UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        assert_eq!(read_sandbox_map_file(&dir), None);
        write_sandbox_map_file(&dir, m).unwrap();
        assert_eq!(read_sandbox_map_file(&dir), Some(m));
        // Plain regular file at `<dir>/user` is NOT an nsfs bind mount: must fail closed.
        std::fs::write(dir.join(USERNS_PIN_NAME), b"").unwrap();
        assert!(!verify_sandbox_userns_pin(&dir, m));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R3 blocker 1 regression: userns setup-time identity checks read the
    /// maps strictly relative to a trusted task handle, never through a
    /// `/proc/self` pathname (which has no entry for a host-PID-namespace
    /// helper under a target container's procfs). A stand-in task directory
    /// with a pod mapping passes even though this process's real
    /// `/proc/self/uid_map` is the host identity map.
    #[test]
    fn userns_map_verification_reads_only_through_trusted_task_handle() {
        let dir = std::env::temp_dir().join(format!(
            "rk-rt-userns-task-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let m = UserNsMapping {
            host_start: 196_608,
            length: 65_536,
        };
        std::fs::write(dir.join("uid_map"), "         0     196608      65536\n").unwrap();
        std::fs::write(dir.join("gid_map"), "         0     196608      65536\n").unwrap();
        let task = rustix::fs::open(
            &dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        verify_task_maps(task.as_fd(), m).expect("maps read via the handle");
        // The pathname-based view of this (host) process differs, so the
        // pass above could only have come from the handle.
        if let Ok(own) = std::fs::read_to_string("/proc/self/uid_map") {
            assert_ne!(parse_id_map(&own), Some(m));
        }
        std::fs::write(dir.join("gid_map"), "0 262144 65536\n").unwrap();
        assert!(
            verify_task_maps(task.as_fd(), m).is_err(),
            "gid mismatch fails closed"
        );
        std::fs::remove_file(dir.join("uid_map")).unwrap();
        assert!(
            verify_task_maps(task.as_fd(), m).is_err(),
            "missing map fails closed"
        );

        // The real trusted handle is a procfs task dir of THIS thread.
        let real = open_trusted_proc_task().expect("open /proc/thread-self");
        let status = read_task_file(real.as_fd(), "status").unwrap();
        let tid = rustix::thread::gettid().as_raw_nonzero().get();
        let tid = tid.to_string();
        assert!(
            status
                .lines()
                .any(|l| l.strip_prefix("Pid:").is_some_and(|v| v.trim() == tid)),
            "trusted handle must describe the calling thread"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
