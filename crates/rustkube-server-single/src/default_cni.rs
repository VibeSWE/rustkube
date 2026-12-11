//! Default pod network for a node on the native runtime ([`RuntimeMode::Rt`]).
//!
//! When the agent is on, `--cni-conf-dir` was not given (nor
//! `--no-default-cni`) and the default conf dir holds no pod network
//! config ([`scan_conf_dir`]: a container engine's own config such as
//! podman's `87-podman-bridge.conflist`, or a loopback-only one, does not
//! count), the server writes [`FILE_NAME`] (ptp +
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

use std::path::{Path, PathBuf};

use crate::config::{CniSettings, DEFAULT_CNI_BIN_DIR, RuntimeMode, ServerConfig};
use crate::error::{ErrorCode, ServerError, err_io};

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

/// What a CNI config file in the conf dir is ([`classify`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigRole {
    /// A pod network (flannel, calico, a hand-written bridge, ...): kept.
    PodNetwork,
    /// A container engine's own network (podman's `podman` bridge on
    /// `cni-podman0`): not a Kubernetes pod network, ignored.
    ContainerEngine,
    /// Only the `loopback` plugin (CRI-O's `200-loopback.conf`): ignored.
    LoopbackOnly,
}

/// One `*.conflist|*.conf|*.json` file of a conf dir.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FoundConfig {
    /// File name (the kubelet uses the lexically first pod network).
    pub file: String,
    /// Its `name`, when it parses.
    pub network: Option<String>,
    /// Its plugin `type`s, in order.
    pub plugins: Vec<String>,
    /// [`classify`].
    pub role: ConfigRole,
}

/// Classifies one config file. Anything unreadable or unknown is a
/// [`ConfigRole::PodNetwork`] (never ignore what might be the user's network).
#[must_use]
pub fn classify(file: &str, raw: &str) -> FoundConfig {
    let v: Option<serde_json::Value> = serde_json::from_str(raw).ok();
    let network = v
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let plugin_objs: Vec<&serde_json::Value> = match v.as_ref() {
        Some(v) => match v.get("plugins").and_then(serde_json::Value::as_array) {
            Some(list) => list.iter().collect(),
            None if v.get("type").is_some() => vec![v],
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    let plugins: Vec<String> = plugin_objs
        .iter()
        .filter_map(|p| p.get("type").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect();
    let podman_bridge = plugin_objs.iter().any(|p| {
        p.get("bridge")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|b| b.starts_with("cni-podman"))
    });
    let role = if network.as_deref() == Some("podman")
        || podman_bridge
        || (file.contains("podman") && network.is_some())
    {
        ConfigRole::ContainerEngine
    } else if !plugins.is_empty() && plugins.iter().all(|t| t == "loopback") {
        ConfigRole::LoopbackOnly
    } else {
        ConfigRole::PodNetwork
    };
    FoundConfig {
        file: file.to_owned(),
        network,
        plugins,
        role,
    }
}

/// Every `*.conflist|*.conf|*.json` in `dir`, sorted by file name (the
/// kubelet's order), classified. Missing / unreadable dir: empty.
#[must_use]
pub fn scan_conf_dir(dir: &Path) -> Vec<FoundConfig> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<FoundConfig> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let ext = p.extension().and_then(|x| x.to_str());
            if !matches!(ext, Some("conflist" | "conf" | "json")) {
                return None;
            }
            let file = p.file_name()?.to_string_lossy().into_owned();
            let raw = std::fs::read_to_string(&p).unwrap_or_default();
            Some(classify(&file, &raw))
        })
        .collect();
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// `true` when `dir` holds a config that counts as a pod network.
#[must_use]
pub fn has_pod_network_config(dir: &Path) -> bool {
    scan_conf_dir(dir)
        .iter()
        .any(|c| c.role == ConfigRole::PodNetwork)
}

/// The startup log line about the conf dir for this [`Plan`]: which config
/// the kubelet will use and why, or which configs were ignored, with what to
/// do if that is wrong. `None` when there is nothing worth saying.
#[must_use]
pub fn conf_dir_decision(
    default_config: bool,
    conf_dir: &Path,
    plan: &Plan,
) -> Option<(&'static str, String)> {
    let found = scan_conf_dir(conf_dir);
    let dir = crate::log::quote_value(&conf_dir.display().to_string());
    let ignored: Vec<&str> = found
        .iter()
        .filter(|c| c.role != ConfigRole::PodNetwork)
        .map(|c| c.file.as_str())
        .collect();
    match plan {
        Plan::Keep if default_config => {
            let used = found.iter().find(|c| c.role == ConfigRole::PodNetwork)?;
            Some((
                "existing_config",
                format!(
                    "outcome=Kept dir={dir} file={} network={} plugins={} ignored={} hint={}",
                    crate::log::quote_value(&used.file),
                    crate::log::quote_value(used.network.as_deref().unwrap_or("?")),
                    used.plugins.join(","),
                    crate::log::quote_value(&ignored.join(",")),
                    crate::log::quote_value(&format!(
                        "the kubelet uses this existing config, so RustKube's default pod network \
                         (ptp, {FILE_NAME}) is not written; if pods stay NetworkNotReady, install \
                         its plugins ({}) in --cni-bin-dir, or move the file out of the directory \
                         to get the default network; pass --cni-conf-dir explicitly to use it on \
                         purpose",
                        used.plugins.join(", ")
                    )),
                ),
            ))
        }
        Plan::Write(_) | Plan::MissingPlugins(_) if !ignored.is_empty() => Some((
            "foreign_config_ignored",
            format!(
                "dir={dir} ignored={} hint={}",
                crate::log::quote_value(&ignored.join(",")),
                crate::log::quote_value(&format!(
                    "a container engine's own (podman) or loopback-only config is not a \
                     Kubernetes pod network, so RustKube uses its default ({FILE_NAME} under \
                     --data-dir); pass --cni-conf-dir {} to use those files instead",
                    conf_dir.display()
                )),
            ),
        )),
        _ => None,
    }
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
    if !default_config || has_pod_network_config(conf_dir) {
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
/// host-local handing out `pod_cidr` (the Node's `spec.podCIDR`; stable
/// bytes, so an unchanged file is never rewritten).
#[must_use]
pub fn render(data_dir: &Path, pod_cidr: &str) -> String {
    let ipam_dir = data_dir.join("cni").join("ipam");
    let v = serde_json::json!({
        "cniVersion": "1.0.0",
        "name": "rustkube",
        MARKER_KEY: MARKER_VALUE,
        "plugins": [
            {
                "type": "ptp",
                "ipMasq": false,
                "ipam": {
                    "type": "host-local",
                    "dataDir": ipam_dir.display().to_string(),
                    "ranges": [[{ "subnet": pod_cidr }]],
                    "routes": [{ "dst": "0.0.0.0/0" }],
                },
            },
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
    let plan = plan(cfg);
    if let Some((event, detail)) =
        conf_dir_decision(cfg.cni.default_config, &cfg.cni.conf_dir, &plan)
    {
        crate::log::info("cni", event, detail);
    }
    let Plan::Write(settings) = plan else {
        return Ok(cfg.cni.clone());
    };
    let Some(pod_cidr) = pod_cidr else {
        return Ok(settings);
    };
    let outcome = write_owned(&settings.conf_dir, &render(&cfg.data_dir, pod_cidr))?;
    if outcome == WriteOutcome::Foreign {
        crate::log::warn(
            "cni",
            "default_config_blocked",
            format!(
                "path={} hint={}",
                crate::log::quote_value(&settings.conf_dir.join(FILE_NAME).display().to_string()),
                crate::log::quote_value(&format!(
                    "a file without the {MARKER_KEY} marker sits where the server writes its \
                     default config, so it is used as is; delete it to let the server manage \
                     the default pod network, or keep it and pass --cni-conf-dir"
                )),
            ),
        );
    }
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
            write_owned(&s.conf_dir, &render(&cfg.data_dir, "10.244.0.0/16")).ok(),
            Some(WriteOutcome::Written)
        );
        // No claimed podCIDR: the existing config is reused, untouched.
        let again = effective(&cfg, None).unwrap_or_else(|e| panic!("effective: {e}"));
        assert_eq!(again.conf_dir, s.conf_dir);
        let kept = std::fs::read_to_string(s.conf_dir.join(FILE_NAME)).unwrap_or_default();
        assert!(kept.contains("10.244.0.0/16"), "{kept}");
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
            write_owned(&dir, &render(&cfg.data_dir, "10.244.0.0/24")).ok(),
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
        std::fs::write(cfg.cni.conf_dir.join("10-flannel.conflist"), "{}")
            .unwrap_or_else(|e| panic!("write: {e}"));
        assert_eq!(plan(&cfg), Plan::Keep);
        assert_eq!(
            effective(&cfg, Some("10.244.0.0/24")).ok(),
            Some(cfg.cni.clone())
        );
    }

    /// Ubuntu 24.04's podman package ships this in /etc/cni/net.d.
    const PODMAN: &str = r#"{"cniVersion":"0.4.0","name":"podman","plugins":[{"type":"bridge","bridge":"cni-podman0","isGateway":true,"ipMasq":true,"hairpinMode":true,"ipam":{"type":"host-local","routes":[{"dst":"0.0.0.0/0"}],"ranges":[[{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}]]}},{"type":"portmap","capabilities":{"portMappings":true}},{"type":"firewall"},{"type":"tuning"}]}"#;
    const FLANNEL: &str = r#"{"name":"cbr0","cniVersion":"0.3.1","plugins":[{"type":"flannel","delegate":{"hairpinMode":true,"isDefaultGateway":true}},{"type":"portmap","capabilities":{"portMappings":true}}]}"#;

    #[test]
    fn classify_ignores_podman_and_loopback_only_but_keeps_anything_else() {
        let podman = classify("87-podman-bridge.conflist", PODMAN);
        assert_eq!(podman.role, ConfigRole::ContainerEngine);
        assert_eq!(podman.network.as_deref(), Some("podman"));
        assert_eq!(podman.plugins, ["bridge", "portmap", "firewall", "tuning"]);
        // Renamed file, same podman bridge: still the container engine's.
        assert_eq!(
            classify("50-mine.conflist", &PODMAN.replace("\"podman\"", "\"lab\"")).role,
            ConfigRole::ContainerEngine
        );
        let lo = classify(
            "200-loopback.conf",
            r#"{"cniVersion":"0.3.1","name":"loopback","type":"loopback"}"#,
        );
        assert_eq!(
            (lo.role, lo.plugins.as_slice()),
            (ConfigRole::LoopbackOnly, &["loopback".to_owned()][..])
        );
        assert_eq!(
            classify("10-flannel.conflist", FLANNEL).role,
            ConfigRole::PodNetwork
        );
        // Unparsable, or a podman-named file that is not JSON: never ignored.
        assert_eq!(
            classify("87-podman.conflist", "{").role,
            ConfigRole::PodNetwork
        );
        assert_eq!(classify("x.conf", "").role, ConfigRole::PodNetwork);
    }

    #[test]
    fn a_podman_only_conf_dir_gets_the_default_network_and_says_why() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = cfg_with(tmp.path(), &REQUIRED_PLUGINS);
        let dir = &cfg.cni.conf_dir;
        std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(dir.join("87-podman-bridge.conflist"), PODMAN)
            .unwrap_or_else(|e| panic!("write: {e}"));
        let p = plan(&cfg);
        assert!(matches!(p, Plan::Write(_)), "{p:?}");
        let (event, detail) =
            conf_dir_decision(true, dir, &p).unwrap_or_else(|| panic!("no decision line"));
        assert_eq!(event, "foreign_config_ignored");
        assert!(detail.contains("87-podman-bridge.conflist"), "{detail}");
        assert!(detail.contains("--cni-conf-dir"), "{detail}");
        let s = effective(&cfg, Some("10.244.0.0/24")).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.conf_dir.join(FILE_NAME).is_file());

        // A real pod network next to it wins, and the line names it.
        std::fs::write(dir.join("10-flannel.conflist"), FLANNEL)
            .unwrap_or_else(|e| panic!("write: {e}"));
        let p = plan(&cfg);
        assert_eq!(p, Plan::Keep);
        let (event, detail) =
            conf_dir_decision(true, dir, &p).unwrap_or_else(|| panic!("no decision line"));
        assert_eq!(event, "existing_config");
        assert!(detail.contains("outcome=Kept"), "{detail}");
        assert!(
            detail.contains("10-flannel.conflist") && detail.contains("flannel,portmap"),
            "{detail}"
        );
        assert!(detail.contains("87-podman-bridge.conflist"), "{detail}");
        // An explicit --cni-conf-dir is the user's choice: no line.
        assert_eq!(conf_dir_decision(false, dir, &Plan::Keep), None);
    }
}
