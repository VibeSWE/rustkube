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
//! identity changes, and only once this start ACCEPTED it (F-261, rc9
//! Astra RC9-03: a fresh identity this node's flags refuse never replaces
//! the one adopted before, so a later start that cannot read the published
//! one never reuses fields of a rejected one). A missing file is the first
//! start; an unreadable,
//! partial or invalid one is ignored with a warning (the start then keeps
//! its flags / defaults, as before F-239).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use rustkube_server_single::node_config::PublishedOverlay;

use super::AgentConfig;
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

/// What [`remember`] hands this start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Remembered {
    /// The published identity to apply (`None`: none known).
    pub identity: Option<PublishedOverlay>,
    /// It is the one adopted before (the control plane's is unknown this
    /// start), never enforced against the flags ([`apply`]).
    pub cached: bool,
    /// F-261: [`Self::identity`] is a fresh one that differs from the one
    /// kept (here, `None`: none kept): [`apply`] saves it once accepted.
    pub replaces: Option<Option<PublishedOverlay>>,
}

/// What a start uses as the published identity: the one read now (`read`;
/// [`apply`] keeps it in the data dir once accepted when it differs from
/// the kept one), else, when the identity is needed (`wanted`) but
/// unknown (a failed read, or an object without usable keys), the one
/// adopted before (with a warning). Never writes (F-261).
#[must_use]
pub fn remember(dir: &Path, read: Option<PublishedOverlay>, wanted: bool) -> Remembered {
    let fresh = |identity| Remembered {
        identity,
        cached: false,
        replaces: None,
    };
    if !wanted {
        return fresh(read);
    }
    let kept = load(dir);
    let Some(p) = read else {
        if let Some(k) = kept {
            rustkube_server_single::log::warn(
                "agent",
                "pod_overlay_identity_reused",
                format!(
                    "the control plane's pod network identity is unknown this start: using the \
                     one adopted before (backend={} vxlan_vni={} vxlan_port={}), not enforced \
                     against this node's flags",
                    k.backend, k.vni, k.port
                ),
            );
        }
        return Remembered {
            identity: kept,
            cached: kept.is_some(),
            replaces: None,
        };
    };
    if kept == Some(p) {
        return fresh(read);
    }
    Remembered {
        replaces: Some(kept),
        ..fresh(read)
    }
}

/// F-261: keeps `p`, which this start accepted, in `dir` in place of
/// `kept` (with a warning when one was kept). A failed write only warns:
/// this start still uses it.
fn adopt(dir: &Path, p: PublishedOverlay, kept: Option<PublishedOverlay>) {
    if let Some(k) = kept {
        rustkube_server_single::log::warn(
            "agent",
            "pod_overlay_identity_changed",
            format!(
                "the control plane's pod network identity changed from backend={} vxlan_vni={} \
                 vxlan_port={} to backend={} vxlan_vni={} vxlan_port={}: nodes still on the old \
                 VNI / port lose the overlay to this one until they restart",
                k.backend, k.vni, k.port, p.backend, p.vni, p.port
            ),
        );
    }
    if let Err(e) = save(dir, &p) {
        rustkube_server_single::log::warn(
            "agent",
            "pod_overlay_identity_not_saved",
            rustkube_server_single::log::quote_value(&e),
        );
    }
}

/// [`super::cluster_settings::apply_overlay`] of `r`. A reused identity
/// ([`Remembered::cached`]) never refuses the start: a `--vxlan-vni` /
/// `--vxlan-port` that differs from it (the cluster was moved to new
/// values while this start could not read them) is kept with a warning.
/// F-261: a fresh identity ([`Remembered::replaces`]) is kept in the data
/// dir only once accepted; a refused one leaves the kept one in place.
///
/// # Errors
/// A freshly published overlay identity that this node's flags contradict.
pub fn apply(cfg: &mut AgentConfig, r: Remembered) -> Result<Option<String>, String> {
    let res = match super::cluster_settings::apply_overlay(cfg, r.identity) {
        Err(e) if r.cached => Ok(Some(format!(
            "{e} [this is the identity adopted before, the control plane's being unknown this \
             start: not enforced, flags kept]"
        ))),
        other => other,
    };
    if let (Ok(_), Some(kept), Some(p)) = (&res, r.replaces, r.identity) {
        adopt(&cfg.data_dir, p, kept);
    }
    res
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

    fn r(identity: Option<PublishedOverlay>, cached: bool) -> Remembered {
        Remembered {
            identity,
            cached,
            replaces: None,
        }
    }

    /// A fresh identity [`apply`] keeps in place of `kept` once accepted.
    fn fresh(p: PublishedOverlay, kept: Option<PublishedOverlay>) -> Remembered {
        Remembered {
            replaces: Some(kept),
            ..r(Some(p), false)
        }
    }

    /// F-239: adopted once, the identity survives a start that cannot read
    /// it; a changed one replaces it; a corrupt file is ignored.
    #[test]
    fn an_adopted_identity_is_reused_when_a_later_start_cannot_read_it() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let cfg = || agent_cfg(&[], dir);
        assert_eq!(remember(dir, None, true), r(None, false), "first start");
        let first = remember(dir, Some(P), true);
        assert_eq!(first, fresh(P, None));
        assert_eq!(load(dir), None, "kept before it was accepted");
        apply(&mut cfg(), first).unwrap();
        assert_eq!(load(dir), Some(P));
        assert_eq!(
            remember(dir, None, true),
            r(Some(P), true),
            "unknown: reused"
        );
        assert_eq!(remember(dir, None, false), r(None, false), "not needed");
        let q = PublishedOverlay { vni: 7, ..P };
        let changed = remember(dir, Some(q), true);
        assert_eq!(changed, fresh(q, Some(P)), "changed");
        apply(&mut cfg(), changed).unwrap();
        assert_eq!(load(dir), Some(q));
        assert_eq!(remember(dir, Some(q), true), r(Some(q), false), "same");
        assert!(!dir.join(format!(".{FILE}.rk-tmp")).exists());
        std::fs::write(path(dir), "backend=vxlan\nvni=").unwrap();
        assert_eq!(load(dir), None);
        assert_eq!(
            remember(dir, None, true),
            r(None, false),
            "corrupt: ignored"
        );
        // A stale temp file from a crash never blocks the next save.
        std::fs::write(dir.join(format!(".{FILE}.rk-tmp")), "junk").unwrap();
        save(dir, &P).unwrap();
        assert_eq!(load(dir), Some(P));
    }

    /// A worker's config with `flags`, its data dir `dir`.
    fn agent_cfg(flags: &[&str], dir: &Path) -> AgentConfig {
        use crate::agent::{AgentCommand, parse_args};
        let args: Vec<String> = [
            "--server",
            "https://10.0.0.1:6443",
            "--ca-cert",
            "/ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "w1",
            "--node-ip",
            "10.0.0.2",
        ]
        .iter()
        .chain(flags)
        .map(|s| (*s).to_owned())
        .collect();
        let mut cfg = match parse_args(&args) {
            Ok(AgentCommand::Run(cfg)) => *cfg,
            other => panic!("{other:?}"),
        };
        cfg.data_dir = dir.to_path_buf();
        cfg
    }

    /// F-261 (rc9 Astra RC9-03): a fresh identity this node's flags refuse
    /// never replaces the accepted one on disk, so the next start whose
    /// control plane publishes no identity reuses the accepted one (never
    /// the rejected one's port).
    #[test]
    fn a_refused_identity_never_replaces_the_accepted_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pinned = || agent_cfg(&["--vxlan-vni", "9"], dir);
        // A non-default port: only the accepted identity carries it.
        let accepted = PublishedOverlay {
            vni: 9,
            port: 4790,
            ..P
        };
        apply(&mut pinned(), remember(dir, Some(accepted), true)).unwrap();
        assert_eq!(load(dir), Some(accepted));

        let rejected = PublishedOverlay {
            vni: 4242,
            port: 5000,
            ..P
        };
        let e = apply(&mut pinned(), remember(dir, Some(rejected), true))
            .expect_err("a conflicting fresh identity refuses the start");
        assert!(e.contains("--vxlan-vni 9"), "{e}");
        assert_eq!(load(dir), Some(accepted), "the refused identity was kept");

        // Restart under a term that publishes no identity.
        let mut next = pinned();
        apply(&mut next, remember(dir, None, true)).unwrap();
        assert_eq!(
            (next.pod_overlay.vxlan.vni, next.pod_overlay.vxlan.port),
            (9, 4790),
            "not the accepted identity"
        );
    }

    /// audit2: a reused identity never refuses the start; a fresh one
    /// still does.
    #[test]
    fn a_reused_identity_never_refuses_explicit_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = || agent_cfg(&["--vxlan-vni", "9"], tmp.path());
        let mut fresh = cfg();
        let e = apply(&mut fresh, r(Some(P), false)).expect_err("fresh: refused");
        assert!(e.contains("--vxlan-vni 9"), "{e}");
        let mut reused = cfg();
        let w = apply(&mut reused, r(Some(P), true))
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("no warning"));
        assert!(w.contains("not enforced, flags kept"), "{w}");
        assert_eq!(reused.pod_overlay.vxlan.vni, 9);
        assert_eq!(reused.pod_overlay.backend, PodNetworkBackend::Vxlan);
    }

    /// F-324 r4 R3-5: a worker beside a voter names host-gw in its env
    /// file; that explicit backend is kept over a vxlan identity the
    /// control plane publishes, a fresh one or the one cached from an
    /// earlier start (a warning, never an overlay on the shared host).
    #[test]
    fn an_explicit_host_gw_wins_over_a_published_or_cached_overlay() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for (what, remembered) in [("published", fresh(P, None)), ("cached", r(Some(P), true))] {
            let mut cfg = agent_cfg(&["--pod-network-backend", "host-gw"], dir);
            let w = apply(&mut cfg, remembered)
                .unwrap_or_else(|e| panic!("{what}: {e}"))
                .unwrap_or_else(|| panic!("{what}: no warning"));
            assert!(w.contains("host-gw") && w.contains("vxlan"), "{what}: {w}");
            assert_eq!(cfg.pod_overlay.backend, PodNetworkBackend::HostGw, "{what}");
        }
        // Without the flag the published overlay is taken: why colocation
        // requires it.
        let mut cfg = agent_cfg(&[], dir);
        apply(&mut cfg, r(Some(P), true)).unwrap();
        assert_eq!(cfg.pod_overlay.backend, PodNetworkBackend::Vxlan);
    }
}
