//! Default pod network for a node on the native runtime ([`RuntimeMode::Rt`]).
//!
//! When the agent is on, `--cni-conf-dir` was not given (nor
//! `--no-default-cni`) and the default conf dir holds no
//! `*.conflist|*.conf|*.json`, the server writes [`FILE_NAME`] (ptp +
//! host-local IPAM over the Node's own `spec.podCIDR` block of `--pod-cidr`
//! ([`crate::node_ipam`]) + portmap with SNAT: the config the nightly
//! conformance runs use) into `<data-dir>/cni/net.d` and points the kubelet
//! there. It never writes to `/etc/cni/net.d`, and only when the
//! [`REQUIRED_PLUGINS`] exist in a plugin dir. A rewrite touches only a file
//! carrying [`MARKER_KEY`]: a user's file at that path is left alone.
//!
//! `rustkube agent` workers follow the same rules ([`plan_dirs`]) and write
//! the same config once the node controller assigned their podCIDR
//! ([`crate::node_network`], which also routes peer podCIDRs).
//!
//! The ptp plugin runs with `ipMasq: false`: one node-level rule
//! ([`crate::pod_masq`]) masquerades pod egress to outside the pod ranges
//! only, so pod -> pod traffic across nodes keeps its source IP.
//!
//! Host-local keeps its leases under `<data-dir>/cni/ipam/rustkube`
//! whatever the range: narrowing a pre-IPAM `/16` config to the Node's `/24`
//! leaves running pods' leases in place (released on teardown), and new
//! pods get addresses of the new range only.
//!
//! With an overlay backend (`--pod-network-backend vxlan|auto`) the ptp
//! plugin also gets `mtu` = the overlay device's MTU ([`PodMtu`]), and no
//! config is written before that device is up: until then the kubelet
//! reports `NetworkReady=false` and no pod starts with an MTU the overlay
//! cannot carry. Pods keep the MTU they were created with (a backend switch
//! applies to new pods).

use std::path::{Path, PathBuf};

use crate::config::{CniSettings, DEFAULT_CNI_BIN_DIR, RuntimeMode, ServerConfig};
use crate::diagnose::has_cni_config;
use crate::error::{ErrorCode, ServerError, err_io};
use crate::pod_overlay::PodNetworkBackend;

/// File name of the server-owned default config.
pub const FILE_NAME: &str = "10-rustkube.conflist";
/// Top-level JSON key marking [`FILE_NAME`] as server-owned (ignored by CNI).
pub const MARKER_KEY: &str = "rustkubeManagedBy";
const MARKER_VALUE: &str = "rustkube-server-single/default-cni";
/// Plugins the default config needs.
pub const REQUIRED_PLUGINS: [&str; 3] = ["ptp", "host-local", "portmap"];
/// Distro plugin dirs also searched when `--cni-bin-dir` was not given
/// (Fedora `/usr/libexec/cni`, Debian/Ubuntu/Arch `/usr/lib/cni`).
pub const DISTRO_BIN_DIRS: [&str; 2] = ["/usr/libexec/cni", "/usr/lib/cni"];
/// Packages that install [`REQUIRED_PLUGINS`], for diagnostics.
pub const PLUGIN_PACKAGES: &str =
    "Debian/Ubuntu/Fedora `containernetworking-plugins`, Arch `cni-plugins`";

/// The pod MTU the default config carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PodMtu {
    /// `host-gw`: no `mtu` key (the veth follows the plugin's default).
    Default,
    /// `vxlan` / `auto`: the overlay device's MTU (underlay - 50, after the
    /// `tailscale0` clamp; [`crate::pod_overlay::overlay_mtu`]).
    Overlay(u32),
    /// An overlay backend whose device is not up yet: no config is written.
    Pending,
}

impl PodMtu {
    /// The pod MTU for `backend`, given the overlay device's MTU once it is up.
    #[must_use]
    pub const fn for_backend(backend: PodNetworkBackend, device_mtu: Option<u32>) -> Self {
        match (backend.uses_overlay(), device_mtu) {
            (false, _) => Self::Default,
            (true, Some(m)) => Self::Overlay(m),
            (true, None) => Self::Pending,
        }
    }

    /// The ptp `mtu` value (`None`: no key).
    #[must_use]
    pub const fn key(self) -> Option<u32> {
        match self {
            Self::Overlay(m) => Some(m),
            Self::Default | Self::Pending => None,
        }
    }
}

/// What startup does about the pod network config.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Plan {
    /// Use `--cni-conf-dir` as is (not applicable, opted out, or it has a config).
    Keep,
    /// Write [`FILE_NAME`] and use these settings.
    Write(CniSettings),
    /// The default config applies, but these plugins are in no plugin dir.
    MissingPlugins(Vec<&'static str>),
}

/// Directory the default config is written to.
#[must_use]
pub fn conf_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("cni").join("net.d")
}

/// Decides [`Plan`] for `cfg` (reads only the conf and plugin dirs).
#[must_use]
pub fn plan(cfg: &ServerConfig) -> Plan {
    if cfg.disable_agent || !matches!(cfg.runtime, RuntimeMode::Rt { .. }) {
        return Plan::Keep;
    }
    plan_dirs(
        cfg.cni.default_config,
        &cfg.cni.conf_dir,
        &cfg.cni.bin_dirs,
        &cfg.data_dir,
    )
}

/// [`plan`] for any node with a real runtime (the server's own node or a
/// `rustkube agent` worker): `default_config` is cleared by an explicit
/// `--cni-conf-dir` or `--no-default-cni`; a config in `conf_dir` wins;
/// with only the default `bin_dirs`, the [`DISTRO_BIN_DIRS`] are searched
/// too.
#[must_use]
pub fn plan_dirs(
    default_config: bool,
    conf_dir: &Path,
    bin_dirs: &[PathBuf],
    data_dir: &Path,
) -> Plan {
    if !default_config || has_cni_config(conf_dir) {
        return Plan::Keep;
    }
    let mut bin_dirs = bin_dirs.to_vec();
    if bin_dirs == [PathBuf::from(DEFAULT_CNI_BIN_DIR)] {
        bin_dirs.extend(DISTRO_BIN_DIRS.iter().map(PathBuf::from));
    }
    let missing: Vec<&'static str> = REQUIRED_PLUGINS
        .into_iter()
        .filter(|p| !bin_dirs.iter().any(|d| d.join(p).is_file()))
        .collect();
    if !missing.is_empty() {
        return Plan::MissingPlugins(missing);
    }
    bin_dirs.retain(|d| d.is_dir());
    Plan::Write(CniSettings {
        conf_dir: self::conf_dir(data_dir),
        bin_dirs,
        default_config: true,
    })
}

/// The default conflist of the node whose state root is `data_dir`, with
/// host-local handing out `pod_cidr` (the Node's `spec.podCIDR`) and the
/// ptp veth at `mtu` ([`PodMtu::key`]; `None`: no key). Stable bytes, so an
/// unchanged file is never rewritten.
#[must_use]
pub fn render(data_dir: &Path, pod_cidr: &str, mtu: Option<u32>) -> String {
    let ipam_dir = data_dir.join("cni").join("ipam");
    let mut ptp = serde_json::json!({
        "type": "ptp",
        "ipMasq": false,
        "ipam": {
            "type": "host-local",
            "dataDir": ipam_dir.display().to_string(),
            "ranges": [[{ "subnet": pod_cidr }]],
            "routes": [{ "dst": "0.0.0.0/0" }],
        },
    });
    if let (Some(m), Some(o)) = (mtu, ptp.as_object_mut()) {
        o.insert("mtu".to_owned(), m.into());
    }
    let v = serde_json::json!({
        "cniVersion": "1.0.0",
        "name": "rustkube",
        MARKER_KEY: MARKER_VALUE,
        "plugins": [
            ptp,
            { "type": "portmap", "capabilities": { "portMappings": true }, "snat": true },
        ],
    });
    let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
    s.push('\n');
    s
}

/// What [`write_owned`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    /// Created or rewrote our file.
    Written,
    /// Our file already had these exact contents.
    Unchanged,
    /// A file without our marker is there; left untouched.
    Foreign,
    /// Not written: the overlay device is not up yet ([`PodMtu::Pending`]).
    Withheld,
}

/// Writes `contents` to `dir/`[`FILE_NAME`] unless an identical file or a
/// file without [`MARKER_KEY`] is already there (atomic temp + rename).
///
/// # Errors
/// [`ServerError`] on I/O failure.
pub fn write_owned(dir: &Path, contents: &str) -> Result<WriteOutcome, ServerError> {
    let path = dir.join(FILE_NAME);
    match std::fs::read_to_string(&path) {
        Ok(cur) if cur == contents => return Ok(WriteOutcome::Unchanged),
        Ok(cur) if !is_owned(&cur) => return Ok(WriteOutcome::Foreign),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            return Ok(WriteOutcome::Foreign);
        }
        Err(e) => return Err(write_err(&path, &e)),
    }
    std::fs::create_dir_all(dir).map_err(|e| write_err(dir, &e))?;
    let tmp = dir.join(format!(".{FILE_NAME}.tmp"));
    std::fs::write(&tmp, contents).map_err(|e| write_err(&tmp, &e))?;
    std::fs::rename(&tmp, &path).map_err(|e| write_err(&path, &e))?;
    Ok(WriteOutcome::Written)
}

/// F-141: removes our `dir/`[`FILE_NAME`] (never a file without
/// [`MARKER_KEY`]) so no new pod gets an address until a validated config
/// is written again; running pods keep theirs and are torn down from the
/// CNI journal's recorded config. `true` when a file was removed.
///
/// # Errors
/// [`ServerError`] on I/O failure.
pub fn remove_owned(dir: &Path) -> Result<bool, ServerError> {
    let path = dir.join(FILE_NAME);
    match std::fs::read_to_string(&path) {
        Ok(cur) if is_owned(&cur) => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Ok(false),
        Err(e) => return Err(write_err(&path, &e)),
    }
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(write_err(&path, &e)),
    }
}

/// F-210: removes our config ([`remove_owned`]) and verifies none of ours
/// is left (`true`: one was removed).
fn withhold(dir: &Path) -> Result<bool, ServerError> {
    let removed = remove_owned(dir)?;
    let path = dir.join(FILE_NAME);
    verify_absent(&path, std::fs::read_to_string(&path))?;
    Ok(removed)
}

/// The verdict on re-reading `path` after [`remove_owned`]: absent only on
/// `NotFound`; a file of ours still there, or any other read error (`EACCES`,
/// `EIO`, ...), fails startup instead of reading as removed. A file that is
/// not ours (no marker, or not UTF-8: [`remove_owned`]'s "foreign") stays.
fn verify_absent(path: &Path, read: std::io::Result<String>) -> Result<(), ServerError> {
    match read {
        Ok(cur) if is_owned(&cur) => Err(still_there_err(path)),
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(write_err(path, &e)),
    }
}

#[cold]
#[inline(never)]
fn still_there_err(path: &Path) -> ServerError {
    err_io(format!(
        "default CNI config {} is still there after removing it: the overlay device is not up, \
         so no pod may start over it",
        path.display()
    ))
    .with_code(ErrorCode::CniDefaultConfigUnwritable)
}

fn is_owned(raw: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(raw)
        .is_ok_and(|v| v.get(MARKER_KEY).and_then(serde_json::Value::as_str) == Some(MARKER_VALUE))
}

#[cold]
#[inline(never)]
fn write_err(path: &Path, e: &std::io::Error) -> ServerError {
    err_io(format!("write default CNI config {}: {e}", path.display()))
        .with_code(ErrorCode::CniDefaultConfigUnwritable)
}

/// The CNI settings the kubelet uses: `cfg.cni`, or the default config's
/// ([`plan`] = [`Plan::Write`]) after writing it over `pod_cidr`, the
/// local Node's claimed `spec.podCIDR` (`None`: an existing config there is
/// reused, none is written).
///
/// # Errors
/// [`ServerError`] (`env.cni-default-config-unwritable`) when it cannot be written.
pub fn effective(cfg: &ServerConfig, pod_cidr: Option<&str>) -> Result<CniSettings, ServerError> {
    let Plan::Write(settings) = plan(cfg) else {
        return Ok(cfg.cni.clone());
    };
    let mtu = PodMtu::for_backend(cfg.pod_overlay.backend, None);
    if mtu == PodMtu::Pending {
        // F-210: an overlay's pod MTU is known once its device is up, and
        // the node's pod network loop ([`crate::node_network`]) writes the
        // config then. Until that, no config of ours may be there when the
        // kubelet starts (it starts before that loop): a previous run's (a
        // restart, a host-gw -> vxlan switch) is removed and its absence
        // verified now, so no sandbox gets yesterday's MTU.
        let removed = withhold(&settings.conf_dir)?;
        crate::log::info(
            "cni",
            "default_config",
            format!(
                "dir={} outcome={:?} removed_previous={removed} pod_cidr={}",
                crate::log::quote_value(&settings.conf_dir.display().to_string()),
                WriteOutcome::Withheld,
                pod_cidr.unwrap_or("-")
            ),
        );
        return Ok(settings);
    }
    let Some(pod_cidr) = pod_cidr else {
        return Ok(settings);
    };
    let outcome = write_owned(
        &settings.conf_dir,
        &render(&cfg.data_dir, pod_cidr, mtu.key()),
    )?;
    crate::log::info(
        "cni",
        "default_config",
        format!(
            "dir={} outcome={outcome:?} pod_cidr={pod_cidr}",
            crate::log::quote_value(&settings.conf_dir.display().to_string()),
        ),
    );
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(tmp: &Path, plugins: &[&str]) -> ServerConfig {
        let bin = tmp.join("bin");
        std::fs::create_dir_all(&bin).unwrap_or_else(|e| panic!("mkdir: {e}"));
        for p in plugins {
            std::fs::write(bin.join(p), b"").unwrap_or_else(|e| panic!("write: {e}"));
        }
        let mut cfg = ServerConfig::new(tmp.join("data"));
        cfg.runtime = RuntimeMode::Rt {
            socket: tmp.join("rt.sock"),
        };
        cfg.cni.conf_dir = tmp.join("etc-net.d");
        cfg.cni.bin_dirs = vec![bin];
        cfg
    }

    #[test]
    fn remove_owned_removes_only_our_marked_config() {
        // F-141: quiescing never touches an operator's file.
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let dir = tmp.path().join("net.d");
        assert_eq!(remove_owned(&dir).ok(), Some(false), "absent");
        let ours = render(tmp.path(), "10.244.1.0/24", None);
        assert_eq!(write_owned(&dir, &ours).ok(), Some(WriteOutcome::Written));
        assert_eq!(remove_owned(&dir).ok(), Some(true));
        assert!(!dir.join(FILE_NAME).exists());
        std::fs::write(dir.join(FILE_NAME), "{\"name\":\"mine\"}")
            .unwrap_or_else(|e| panic!("write: {e}"));
        assert_eq!(remove_owned(&dir).ok(), Some(false), "foreign");
        assert!(dir.join(FILE_NAME).exists());
    }

    #[test]
    fn writes_ptp_host_local_portmap_into_data_dir_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        let s = effective(&cfg, Some("10.244.0.0/24")).unwrap_or_else(|e| panic!("effective: {e}"));
        assert_eq!(s.conf_dir, tmp.path().join("data/cni/net.d"));
        assert_eq!(s.bin_dirs, cfg.cni.bin_dirs);
        let raw = std::fs::read_to_string(s.conf_dir.join(FILE_NAME))
            .unwrap_or_else(|e| panic!("read: {e}"));
        let list = rk_cni::config::NetworkConfigList::from_json_str(&raw, true)
            .unwrap_or_else(|e| panic!("rk-cni rejects it: {e}"));
        assert_eq!(list.plugins.len(), 2);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
        assert_eq!(v["plugins"][0]["type"], "ptp");
        assert_eq!(v["plugins"][0]["ipMasq"], false);
        assert_eq!(v["plugins"][0]["ipam"]["type"], "host-local");
        assert_eq!(
            v["plugins"][0]["ipam"]["ranges"][0][0]["subnet"],
            "10.244.0.0/24"
        );
        assert_eq!(v["plugins"][1]["type"], "portmap");
        assert_eq!(v["plugins"][1]["snat"], true);
        assert_eq!(v["plugins"][1]["capabilities"]["portMappings"], true);
        assert!(!tmp.path().join("etc-net.d").exists());
        assert_eq!(
            write_owned(&s.conf_dir, &raw).ok(),
            Some(WriteOutcome::Unchanged)
        );
        // A changed podCIDR (e.g. a pre-IPAM /16) rewrites our own file.
        assert_eq!(
            write_owned(&s.conf_dir, &render(&cfg.data_dir, "10.244.0.0/16", None)).ok(),
            Some(WriteOutcome::Written)
        );
        // No claimed podCIDR: the existing config is reused, untouched.
        let again = effective(&cfg, None).unwrap_or_else(|e| panic!("effective: {e}"));
        assert_eq!(again.conf_dir, s.conf_dir);
        let kept = std::fs::read_to_string(s.conf_dir.join(FILE_NAME)).unwrap_or_default();
        assert!(kept.contains("10.244.0.0/16"), "{kept}");
    }

    #[test]
    fn an_overlay_backend_withholds_the_startup_config_until_its_device_is_up() {
        use crate::pod_overlay::PodNetworkBackend;
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        cfg.pod_overlay.backend = PodNetworkBackend::Vxlan;
        let s = effective(&cfg, Some("10.244.0.0/24")).unwrap_or_else(|e| panic!("effective: {e}"));
        // Same dirs for the kubelet, but no config: NetworkReady=false until
        // `node_network` writes it with the device's MTU.
        assert_eq!(s.conf_dir, tmp.path().join("data/cni/net.d"));
        assert!(!s.conf_dir.join(FILE_NAME).exists());
        assert!(rk_cni::config::discover_default_network(&s.conf_dir).is_err());
        assert_eq!(
            PodMtu::for_backend(PodNetworkBackend::Auto, None),
            PodMtu::Pending
        );
        assert_eq!(
            PodMtu::for_backend(PodNetworkBackend::HostGw, None).key(),
            None
        );
        let v: serde_json::Value =
            serde_json::from_str(&render(tmp.path(), "10.244.0.0/24", Some(1450)))
                .unwrap_or_default();
        assert_eq!(v["plugins"][0]["mtu"], 1450);
        cfg.pod_overlay.backend = PodNetworkBackend::HostGw;
        let s = effective(&cfg, Some("10.244.0.0/24")).unwrap_or_else(|e| panic!("effective: {e}"));
        let raw = std::fs::read_to_string(s.conf_dir.join(FILE_NAME)).unwrap_or_default();
        assert!(!raw.contains("\"mtu\""), "{raw}");
    }

    /// F-210: a restart (or a host-gw -> vxlan switch) never leaves the
    /// previous run's config for the kubelet to use before the device is up,
    /// with or without a startup claim; an operator's file is left alone.
    #[test]
    fn an_overlay_startup_removes_the_previous_config_before_the_kubelet_starts() {
        use crate::pod_overlay::PodNetworkBackend;
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        let dir = tmp.path().join("data/cni/net.d");
        for backend in [PodNetworkBackend::Vxlan, PodNetworkBackend::Auto] {
            for claim in [Some("10.244.0.0/24"), None] {
                // Yesterday's host-gw config (no MTU key).
                let old = render(&cfg.data_dir, "10.244.0.0/24", None);
                assert_eq!(write_owned(&dir, &old).ok(), Some(WriteOutcome::Written));
                cfg.pod_overlay.backend = backend;
                let s = effective(&cfg, claim).unwrap_or_else(|e| panic!("effective: {e}"));
                assert_eq!(s.conf_dir, dir);
                assert!(
                    !dir.join(FILE_NAME).exists(),
                    "{backend:?} claim={claim:?}: the previous config is still there"
                );
                assert!(rk_cni::config::discover_default_network(&dir).is_err());
            }
        }
        std::fs::write(dir.join(FILE_NAME), "{\"name\":\"mine\"}")
            .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(effective(&cfg, Some("10.244.0.0/24")).is_ok());
        assert!(dir.join(FILE_NAME).exists(), "an operator's file is kept");
    }

    /// F-210: only `NotFound` reads as removed; any other error on the
    /// re-read fails startup.
    #[test]
    fn the_removal_check_fails_closed_on_any_other_read_error() {
        use std::io::{Error, ErrorKind};
        let path = Path::new("/x/net.d").join(FILE_NAME);
        assert!(verify_absent(&path, Err(Error::from(ErrorKind::NotFound))).is_ok());
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
            ErrorKind::Interrupted,
        ] {
            assert!(
                verify_absent(&path, Err(Error::from(kind))).is_err(),
                "{kind:?} must not read as absent"
            );
        }
        let ours = render(Path::new("/x"), "10.244.0.0/24", None);
        assert!(verify_absent(&path, Ok(ours)).is_err(), "ours still there");
        assert!(verify_absent(&path, Ok("{\"name\":\"mine\"}".to_owned())).is_ok());
    }

    #[test]
    fn never_touches_a_users_file() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let dir = tmp.path().join("net.d");
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let mine = r#"{"cniVersion":"1.0.0","name":"mine","plugins":[{"type":"bridge"}]}"#;
        std::fs::write(dir.join(FILE_NAME), mine).unwrap_or_else(|e| panic!("write: {e}"));
        let cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        assert_eq!(
            write_owned(&dir, &render(&cfg.data_dir, "10.244.0.0/24", None)).ok(),
            Some(WriteOutcome::Foreign)
        );
        let after = std::fs::read_to_string(dir.join(FILE_NAME)).unwrap_or_default();
        assert_eq!(after, mine);
    }

    #[test]
    fn plan_respects_opt_outs_existing_configs_and_missing_plugins() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = cfg_with(tmp.path(), &["ptp", "portmap"]);
        assert_eq!(plan(&cfg), Plan::MissingPlugins(vec!["host-local"]));

        let cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        assert!(matches!(plan(&cfg), Plan::Write(_)));
        let mut off = cfg.clone();
        off.cni.default_config = false;
        assert_eq!(plan(&off), Plan::Keep);
        let mut agentless = cfg.clone();
        agentless.disable_agent = true;
        assert_eq!(plan(&agentless), Plan::Keep);
        let mut fake = cfg.clone();
        fake.runtime = RuntimeMode::Fake;
        assert_eq!(plan(&fake), Plan::Keep);

        std::fs::create_dir_all(&cfg.cni.conf_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(cfg.cni.conf_dir.join("87-podman.conflist"), "{}")
            .unwrap_or_else(|e| panic!("write: {e}"));
        assert_eq!(plan(&cfg), Plan::Keep);
        assert_eq!(
            effective(&cfg, Some("10.244.0.0/24")).ok(),
            Some(cfg.cni.clone())
        );
    }
}
