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

use std::io;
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
    if m.length == 0 || m.length % USERNS_UNIT_LEN != 0 {
        return Err("user_ns length must be a positive multiple of 65536");
    }
    if m.host_start < USERNS_MIN_HOST_ID {
        return Err("user_ns host_start must be >= 65536 (host 0..65535 cannot be mapped)");
    }
    if m.host_start % m.length != 0 {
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

/// Verifies that the current process's `/proc/self/uid_map` and
/// `/proc/self/gid_map` both match `expected` exactly.
///
/// # Errors
/// Read failure or any mismatch (includes the observed map text so failures
/// are self-explanatory without a debugger).
pub fn verify_self_maps(expected: UserNsMapping) -> io::Result<()> {
    for path in ["/proc/self/uid_map", "/proc/self/gid_map"] {
        let raw = std::fs::read_to_string(path).map_err(|e| {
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

/// Persists `m` into `<dir>/userns.map` via a sibling temp file + atomic rename.
///
/// # Errors
/// I/O error creating, writing or renaming the metadata file.
pub fn write_sandbox_map_file(dir: &Path, m: UserNsMapping) -> io::Result<()> {
    let tmp = dir.join(".userns.map.tmp");
    let dst = dir.join(USERNS_MAP_FILE);
    std::fs::write(&tmp, format_id_map(m))
        .map_err(|e| io::Error::new(e.kind(), format!("write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io::Error::new(
            e.kind(),
            format!("rename {} -> {}: {e}", tmp.display(), dst.display()),
        )
    })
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
/// before launching a container into a user-namespaced sandbox.
#[must_use]
pub fn verify_sandbox_userns_pin(dir: &Path, expected: UserNsMapping) -> bool {
    if read_sandbox_map_file(dir) != Some(expected) {
        return false;
    }
    let pin = dir.join(USERNS_PIN_NAME);
    let Ok(fd) = rustix::fs::open(
        &pin,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) else {
        return false;
    };
    // nsfs magic is `0x6e736673` (`NSFS_MAGIC`). Require an actual nsfs pin
    // whose inode differs from the host's `/proc/self/ns/user`.
    const NSFS_MAGIC: i64 = 0x6e73_6673;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let is_nsfs = rustix::fs::fstatfs(&fd).is_ok_and(|st| st.f_type as i64 == NSFS_MAGIC);
    is_nsfs && is_distinct_from_host_userns(&pin)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
