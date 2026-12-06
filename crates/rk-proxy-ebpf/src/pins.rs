//! bpffs pin layout of the reverse-translation state (R2 P1-4 / R3 P1-2 /
//! R3 P1-3).
//!
//! ```text
//! <pin root>/<encode_pin_component(node)>/cg-<cgroup id>/{rk_sk_revnat,rk_peername4,rk_peername6}
//! ```
//!
//! * **bpffs-safe node component (R3 P1-2):** Linux bpffs refuses any name
//!   containing `.` (`bpf_lookup` returns `EPERM`), so a valid node name such
//!   as `worker.example.org` cannot be used verbatim.
//!   [`encode_pin_component`] maps every name injectively onto
//!   `[A-Za-z0-9_-]` (no `.`, no `/`), so distinct node names never share a
//!   pin directory (`worker.example.org` -> `worker_dexample_dorg`,
//!   `worker-example-org` -> `worker-example-org`).
//! * **Retired cgroup release (R3 P1-3):** every attach cgroup owns one
//!   `cg-<id>` directory whose pinned links hold kernel references. A
//!   cgroup is never reused once removed, so the pins of a cgroup that the
//!   caller *confirmed* retired are released with
//!   [`cleanup_retired_cgroup_pins`] (or [`reap_stale_cgroup_pins`] for a
//!   directory scan); the pins of a live cgroup are never touched.

#![forbid(unsafe_code)]

use std::io;
use std::path::{Path, PathBuf};

/// Prefix of a per-cgroup pin directory (`cg-<cgroup id>`).
pub const CGROUP_PIN_PREFIX: &str = "cg-";

/// Every object the loader may pin in a `cg-<id>` directory: the
/// `rk_sk_revnat` socket storage and the reverse `getpeername{4,6}` links.
pub const PINNED_OBJECTS: [&str; 3] = ["rk_sk_revnat", "rk_peername4", "rk_peername6"];

/// Longest bpffs path component (`NAME_MAX`).
const NAME_MAX: usize = 255;

/// Injective, bpffs-safe encoding of `name` as ONE path component over
/// `[A-Za-z0-9_-]`:
///
/// * ASCII letters, digits and `-` are kept;
/// * `_` becomes `__`, `.` becomes `_d`;
/// * every other byte (UTF-8) becomes `_x<hh>` (lowercase hex).
///
/// `_` always starts a 2- or 4-character escape, so the encoding is
/// uniquely decodable: distinct names never collide. `None` for an empty
/// name or an encoding longer than `NAME_MAX` (255) bytes (the caller then
/// has no usable pin directory and must not enable forward rewrites).
#[must_use]
pub fn encode_pin_component(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len() + 8);
    for b in name.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' => out.push(char::from(b)),
            b'_' => out.push_str("__"),
            b'.' => out.push_str("_d"),
            _ => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("_x");
                for nibble in [b >> 4, b & 0x0f] {
                    if let Some(&h) = HEX.get(usize::from(nibble)) {
                        out.push(char::from(h));
                    }
                }
            }
        }
        if out.len() > NAME_MAX {
            return None;
        }
    }
    Some(out)
}

/// `<root>/<encode_pin_component(node_name)>`, or `None` when the node name
/// has no bpffs-safe encoding (see [`encode_pin_component`]).
#[must_use]
pub fn node_pin_dir_in(root: &Path, node_name: &str) -> Option<PathBuf> {
    encode_pin_component(node_name).map(|c| root.join(c))
}

/// Per-cgroup pin directory `<pin_dir>/cg-<cgroup_id>`.
#[must_use]
pub fn cgroup_pin_dir(pin_dir: &Path, cgroup_id: u64) -> PathBuf {
    pin_dir.join(format!("{CGROUP_PIN_PREFIX}{cgroup_id}"))
}

/// Parses a `cg-<id>` directory name.
fn parse_cgroup_pin_dir(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(CGROUP_PIN_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&id| id != 0)
}

/// Releases the bpffs pins (`rk_sk_revnat` and the reverse
/// `getpeername{4,6}` links) of a cgroup the caller **confirmed retired**
/// (removed; a cgroup id is never reused while bpffs pins exist), then
/// removes its `cg-<id>` directory. Dropping the last reference detaches the
/// links and frees the map.
///
/// Only regular pin entries are unlinked; a symlink or nested directory is
/// left in place (the directory removal then fails). Returns `Ok(false)`
/// when nothing was pinned for that cgroup.
///
/// # Errors
/// `InvalidInput` for cgroup id `0`; otherwise the I/O error of an unlink /
/// `rmdir` (the pins are then left for the next attempt).
pub fn cleanup_retired_cgroup_pins(pin_dir: &Path, retired_cgroup_id: u64) -> io::Result<bool> {
    if retired_cgroup_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup id 0 names no cgroup",
        ));
    }
    let dir = cgroup_pin_dir(pin_dir, retired_cgroup_id);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    match std::fs::remove_dir(&dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Scans `pin_dir` for `cg-<id>` directories and releases (via
/// [`cleanup_retired_cgroup_pins`]) every one whose id is not
/// `active_cgroup_id` **and** for which `is_retired(id)` confirms the cgroup
/// is gone. Returns the released ids (sorted). A missing `pin_dir` releases
/// nothing.
///
/// # Errors
/// The first I/O error (ids released before it stay released).
pub fn reap_stale_cgroup_pins(
    pin_dir: &Path,
    active_cgroup_id: Option<u64>,
    mut is_retired: impl FnMut(u64) -> bool,
) -> io::Result<Vec<u64>> {
    let entries = match std::fs::read_dir(pin_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(id) = entry.file_name().to_str().and_then(parse_cgroup_pin_dir) else {
            continue;
        };
        if Some(id) != active_cgroup_id && is_retired(id) {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    for &id in &ids {
        cleanup_retired_cgroup_pins(pin_dir, id)?;
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inverse of [`encode_pin_component`] (test oracle for injectivity).
    fn decode(enc: &str) -> Option<String> {
        let mut out = Vec::new();
        let mut it = enc.bytes();
        while let Some(b) = it.next() {
            if b != b'_' {
                out.push(b);
                continue;
            }
            match it.next()? {
                b'_' => out.push(b'_'),
                b'd' => out.push(b'.'),
                b'x' => {
                    let hex = [it.next()?, it.next()?];
                    let s = std::str::from_utf8(&hex).ok()?;
                    out.push(u8::from_str_radix(s, 16).ok()?);
                }
                _ => return None,
            }
        }
        String::from_utf8(out).ok()
    }

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "rk-proxy-ebpf-pins-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn r3_p1_2_dotted_node_names_encode_bpffs_safe_and_collision_free() {
        let names = [
            "worker.example.org",
            "worker-example-org",
            "worker_example_org",
            "worker_dexample_dorg",
            "worker",
            "Worker",
            "a.b",
            "a_db",
            "a__b",
            "a_b",
            "node-1.k8s.local",
            "x",
            "_",
            "__",
            ".",
            "..",
            "a/b",
            "a b",
            "ünïcode.node",
        ];
        let mut seen = std::collections::BTreeMap::new();
        for name in names {
            let enc = encode_pin_component(name).expect("encodable");
            assert!(
                enc.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{name:?} -> {enc:?} must be [A-Za-z0-9_-]"
            );
            assert!(!enc.contains('.') && !enc.contains('/'), "{enc}");
            assert_eq!(decode(&enc).as_deref(), Some(name), "round trip {name:?}");
            let prev = seen.insert(enc.clone(), name);
            assert!(prev.is_none(), "{prev:?} and {name:?} collide on {enc:?}");
        }
        assert_eq!(
            encode_pin_component("worker.example.org").as_deref(),
            Some("worker_dexample_dorg")
        );
        assert_eq!(
            encode_pin_component("worker-example-org").as_deref(),
            Some("worker-example-org")
        );
        assert_eq!(encode_pin_component(""), None);
        // 253-byte DNS names with many dots may exceed NAME_MAX: refused.
        let long = ["a"; 127].join(".");
        assert!(long.len() <= 253);
        assert_eq!(encode_pin_component(&long), None);
        let ok = "a".repeat(253);
        assert_eq!(encode_pin_component(&ok).map(|s| s.len()), Some(253));

        let root = Path::new("/sys/fs/bpf/rustkube-proxy");
        let dir = node_pin_dir_in(root, "worker.example.org").expect("dir");
        assert_eq!(dir, root.join("worker_dexample_dorg"));
        let tail = dir.strip_prefix(root).expect("under root");
        assert_eq!(tail.components().count(), 1, "one component");
        let cg = cgroup_pin_dir(&dir, 4242);
        for comp in cg.strip_prefix(root).expect("under root").components() {
            let s = comp.as_os_str().to_str().expect("utf8");
            assert!(!s.contains('.'), "bpffs rejects '.' in {s:?}");
        }
    }

    fn pin_objects(dir: &Path, id: u64) -> PathBuf {
        let cg = cgroup_pin_dir(dir, id);
        std::fs::create_dir_all(&cg).expect("mkdir");
        for name in PINNED_OBJECTS {
            std::fs::write(cg.join(name), b"pin").expect("pin");
        }
        cg
    }

    #[test]
    fn r3_p1_3_retired_cgroup_pins_are_released_live_ones_kept() {
        let base = scratch("retire");
        let retired = pin_objects(&base, 11);
        let live = pin_objects(&base, 12);
        assert!(cleanup_retired_cgroup_pins(&base, 11).expect("cleanup"));
        assert!(!retired.exists(), "retired cgroup pins released");
        for name in PINNED_OBJECTS {
            assert!(live.join(name).is_file(), "live cgroup pin {name} kept");
        }
        assert!(
            !cleanup_retired_cgroup_pins(&base, 11).expect("idempotent"),
            "nothing left to release"
        );
        assert!(cleanup_retired_cgroup_pins(&base, 0).is_err());
        assert!(
            !cleanup_retired_cgroup_pins(&base.join("missing"), 7).expect("no pin dir"),
            "missing pin dir"
        );

        // Directory scan: only confirmed-retired, non-active ids go.
        let a = pin_objects(&base, 21);
        let b = pin_objects(&base, 22);
        std::fs::create_dir_all(base.join("cg-junk")).expect("junk");
        std::fs::write(base.join("cg-30"), b"not a dir").expect("file");
        let released =
            reap_stale_cgroup_pins(&base, Some(12), |id| id == 21 || id == 12).expect("reap");
        assert_eq!(released, [21], "active 12 and unconfirmed 22 kept");
        assert!(!a.exists());
        assert!(b.is_dir() && live.is_dir());
        assert!(base.join("cg-junk").is_dir() && base.join("cg-30").is_file());
        assert_eq!(
            reap_stale_cgroup_pins(&base.join("missing"), None, |_| true).expect("missing"),
            Vec::<u64>::new()
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}
