//! F-239: the cluster overlay identity (pod network backend, VXLAN VNI and
//! UDP port) this worker last adopted from its control plane
//! ([`super::cluster_settings::apply_overlay`]), kept in its data dir.
//!
//! The agent adopts the published identity only at start. When a later
//! start cannot read it (the control plane is unreachable within the
//! overlay wait, or an older server / an older HA voter's leader term
//! rewrote the object without the keys, F-139 / F-227), the worker would
//! otherwise fall back to its flags or the defaults and could come up on
//! another VNI / port than every other node. It now takes the identity it
//! adopted before, with a warning, and the flags still win as usual.
//!
//! Durability: the file is a cache of published state, never the source of
//! truth. It is replaced atomically (a same-directory temp file, `fsync`,
//! `rename`, then an `fsync` of the directory), so a crash leaves the old or
//! the new identity, never a torn one. It is written only when the adopted
//! identity changes. A missing file is the first start; an unreadable,
//! partial or invalid one is ignored with a warning (the start then keeps
//! its flags / defaults, as before F-239).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use rustkube_server_single::node_config::PublishedOverlay;
use rustkube_server_single::pod_overlay::{self, PodNetworkBackend};

/// File name in the agent data dir.
pub const FILE: &str = "pod-overlay-identity";

/// The identity file of data dir `dir`.
#[must_use]
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// The file content of `p`: `backend=<b>\nvni=<n>\nport=<n>\n`.
#[must_use]
pub fn encode(p: &PublishedOverlay) -> String {
    format!("backend={}\nvni={}\nport={}\n", p.backend, p.vni, p.port)
}

/// Parses [`encode`]: every key exactly once, nothing else.
///
/// # Errors
/// What is missing, repeated, unknown or invalid.
pub fn decode(s: &str) -> Result<PublishedOverlay, String> {
    let (mut backend, mut vni, mut port) = (None, None, None);
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("malformed line {line:?}"))?;
        let slot_taken = match k {
            "backend" => backend.replace(v.parse::<PodNetworkBackend>()?).is_some(),
            "vni" => vni.replace(pod_overlay::parse_vni(v)?).is_some(),
            "port" => port.replace(pod_overlay::parse_port(v)?).is_some(),
            other => return Err(format!("unknown key {other:?}")),
        };
        if slot_taken {
            return Err(format!("{k} given twice"));
        }
    }
    match (backend, vni, port) {
        (Some(backend), Some(vni), Some(port)) => Ok(PublishedOverlay { backend, vni, port }),
        _ => Err("backend, vni and port are all required".to_owned()),
    }
}

/// The identity kept in `dir` (`None`: none yet, or unusable: warned).
#[must_use]
pub fn load(dir: &Path) -> Option<PublishedOverlay> {
    let file = path(dir);
    let read = match std::fs::read_to_string(&file) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warn_ignored(&file, &e.to_string());
            return None;
        }
    };
    match decode(&read) {
        Ok(p) => Some(p),
        Err(e) => {
            warn_ignored(&file, &e);
            None
        }
    }
}

#[cold]
#[inline(never)]
fn warn_ignored(file: &Path, why: &str) {
    rustkube_server_single::log::warn(
        "agent",
        "pod_overlay_identity_ignored",
        format!(
            "file={} error={}",
            rustkube_server_single::log::quote_value(&file.display().to_string()),
            rustkube_server_single::log::quote_value(why)
        ),
    );
}

/// Replaces the identity kept in `dir` with `p` atomically and durably.
///
/// # Errors
/// The I/O step that failed (the previous file, if any, is left intact).
pub fn save(dir: &Path, p: &PublishedOverlay) -> Result<(), String> {
    let file = path(dir);
    let tmp = dir.join(format!(".{FILE}.rk-tmp"));
    drop(std::fs::remove_file(&tmp));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(encode(p).as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, &file).map_err(|e| format!("rename to {}: {e}", file.display()))?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("fsync {}: {e}", dir.display()))
}

/// What a start uses as the published identity: the one read now
/// (`read`, kept in `dir` when it differs from the kept one), else, when
/// the identity is needed (`wanted`) but unknown, the one adopted before
/// (with a warning). A failed write only warns: this start still uses
/// what it read.
#[must_use]
pub fn remember(
    dir: &Path,
    read: Option<PublishedOverlay>,
    wanted: bool,
) -> Option<PublishedOverlay> {
    if !wanted || std::hint::black_box(true) {
        // DO-NOT-LAND control: pre-F-239, nothing is kept or reused.
        return read;
    }
    let kept = load(dir);
    match read {
        Some(p) => {
            let saved = if kept == Some(p) {
                Ok(())
            } else {
                save(dir, &p)
            };
            if let Err(e) = saved {
                rustkube_server_single::log::warn(
                    "agent",
                    "pod_overlay_identity_not_saved",
                    rustkube_server_single::log::quote_value(&e),
                );
            }
            Some(p)
        }
        None => {
            if let Some(k) = kept {
                rustkube_server_single::log::warn(
                    "agent",
                    "pod_overlay_identity_reused",
                    format!(
                        "the control plane's pod network identity is unknown this start: using \
                         the one adopted before (backend={} vxlan_vni={} vxlan_port={})",
                        k.backend, k.vni, k.port
                    ),
                );
            }
            kept
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const P: PublishedOverlay = PublishedOverlay {
        backend: PodNetworkBackend::Vxlan,
        vni: 4242,
        port: 4789,
    };

    #[test]
    fn identities_round_trip_and_anything_else_is_refused() {
        assert_eq!(decode(&encode(&P)), Ok(P));
        assert_eq!(encode(&P), "backend=vxlan\nvni=4242\nport=4789\n");
        for bad in [
            "",
            "backend=vxlan\nvni=4242\n",
            "backend=vxlan\nvni=4242\nport=4789\nport=4789\n",
            "backend=vxlan\nvni=0\nport=4789\n",
            "backend=vxlan\nvni=4242\nport=0\n",
            "backend=bogus\nvni=4242\nport=4789\n",
            "backend=vxlan\nvni=4242\nport=4789\nmtu=1450\n",
            "backend vxlan\n",
        ] {
            assert!(decode(bad).is_err(), "{bad:?}");
        }
    }

    /// F-239: adopted once, the identity survives a start that cannot read
    /// it; a changed one replaces it; a corrupt file is ignored.
    #[test]
    fn an_adopted_identity_is_reused_when_a_later_start_cannot_read_it() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert_eq!(remember(dir, None, true), None, "first start: nothing kept");
        assert_eq!(remember(dir, Some(P), true), Some(P));
        assert_eq!(load(dir), Some(P));
        assert_eq!(
            remember(dir, None, true),
            Some(P),
            "unknown: the adopted one"
        );
        assert_eq!(remember(dir, None, false), None, "not needed: never");
        let q = PublishedOverlay { vni: 7, ..P };
        assert_eq!(remember(dir, Some(q), true), Some(q));
        assert_eq!(load(dir), Some(q));
        assert!(!dir.join(format!(".{FILE}.rk-tmp")).exists());
        std::fs::write(path(dir), "backend=vxlan\nvni=").unwrap();
        assert_eq!(load(dir), None);
        assert_eq!(remember(dir, None, true), None, "corrupt: ignored");
        // A stale temp file from a crash never blocks the next save.
        std::fs::write(dir.join(format!(".{FILE}.rk-tmp")), "junk").unwrap();
        save(dir, &P).unwrap();
        assert_eq!(load(dir), Some(P));
    }
}
