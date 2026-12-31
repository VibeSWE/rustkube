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
//!
//! With an overlay backend (`--pod-network-backend vxlan|auto`) the ptp
//! plugin also gets `mtu` = the overlay device's MTU ([`PodMtu`]), and no
//! config is written before that device is up: until then the kubelet
//! reports `NetworkReady=false` and no pod starts with an MTU the overlay
//! cannot carry. Pods keep the MTU they were created with (a backend switch
//! applies to new pods).

use std::path::{Path, PathBuf};

use crate::config::{CniSettings, DEFAULT_CNI_BIN_DIR, RuntimeMode, ServerConfig};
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
    /// File name.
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
        Plan::Keep if default_config => Some(kept_decision(conf_dir, &dir, &found)),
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

/// The [`Plan::Keep`] line of [`conf_dir_decision`] (`dir` already quoted).
///
/// F-278: it names the file the kubelet's CNI ADD will use, found by the
/// kubelet's own selection, [`rk_cni::config::discover_default_network`]:
/// the first file, in filename byte order with hidden names skipped, that
/// parses with a supported CNI version (F-280: 0.1.0 – 1.1.0, as upstream
/// `libcni`, [`rk_cni::CniVersion::SUPPORTED`]). It is not the first file [`classify`]
/// calls a pod network. A valid podman or loopback-only file that sorts
/// earlier is what pods get, so the line says so, and it is not listed as
/// ignored. When no file is usable, the line says pods stay NetworkNotReady.
///
/// F-281: the pod network configs the selected file shadows (non-hidden,
/// sorting after it and usable by the kubelet, which never reaches them)
/// are listed as ignored too, in `shadowed=`, with the reason in the hint.
fn kept_decision(conf_dir: &Path, dir: &str, found: &[FoundConfig]) -> (&'static str, String) {
    use crate::log::quote_value;
    let selected = match rk_cni::config::discover_default_network(conf_dir) {
        Ok(list) => list,
        Err(e) => {
            return (
                "existing_config_unusable",
                format!(
                    "outcome=Kept dir={dir} file=none error={} hint={}",
                    quote_value(&e.to_string()),
                    quote_value(&format!(
                        "this directory holds a pod network config, so RustKube's default pod \
                         network (ptp, {FILE_NAME}) is not written, but the kubelet can use none \
                         of its files (each must parse with cniVersion {}), so pods stay \
                         NetworkNotReady; fix the config, or move the files out of the directory \
                         to get the default network",
                        rk_cni::CniVersion::SUPPORTED_TEXT
                    )),
                ),
            );
        }
    };
    let file = selected
        .source_path
        .as_deref()
        .and_then(Path::file_name)
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let role = found
        .iter()
        .find(|c| c.file == file)
        .map_or(ConfigRole::PodNetwork, |c| c.role);
    let plugins: Vec<&str> = selected
        .plugins
        .iter()
        .map(|p| p.plugin_type.as_str())
        .collect();
    let shadowed: Vec<&str> = found
        .iter()
        .filter(|c| {
            c.role == ConfigRole::PodNetwork
                && !c.file.starts_with('.')
                && c.file.as_bytes() > file.as_bytes()
                && rk_cni::config::NetworkConfigList::from_file(&conf_dir.join(&c.file)).is_ok()
        })
        .map(|c| c.file.as_str())
        .collect();
    let ignored: Vec<&str> = found
        .iter()
        .filter(|c| c.role != ConfigRole::PodNetwork && c.file != file)
        .map(|c| c.file.as_str())
        .chain(shadowed.iter().copied())
        .collect();
    let unused = if shadowed.is_empty() {
        String::new()
    } else {
        format!(
            "; the pod network config {} is not used: shadowed by the selected {file}, which \
             the kubelet takes first by file name",
            shadowed.join(", ")
        )
    };
    let (event, why) = match role {
        ConfigRole::PodNetwork => ("existing_config", "the kubelet uses this existing config"),
        ConfigRole::ContainerEngine => (
            "existing_config_not_pod_network",
            "the kubelet uses this file for pods because it is the first usable config by file \
             name, yet it is a container engine's own (podman) network, not a Kubernetes pod \
             network: move it out of the directory or rename it to sort after the pod network's \
             file",
        ),
        ConfigRole::LoopbackOnly => (
            "existing_config_not_pod_network",
            "the kubelet uses this file for pods because it is the first usable config by file \
             name, yet it only sets up loopback, not a pod network: move it out of the directory \
             or rename it to sort after the pod network's file",
        ),
    };
    let detail = format!(
        "outcome=Kept dir={dir} file={} network={} plugins={} ignored={} shadowed={} hint={}",
        quote_value(&file),
        quote_value(&selected.name),
        plugins.join(","),
        quote_value(&ignored.join(",")),
        quote_value(&shadowed.join(",")),
        quote_value(&format!(
            "{why}{unused}; RustKube's default pod network (ptp, {FILE_NAME}) is not written; if pods \
             stay NetworkNotReady, install its plugins ({}) in --cni-bin-dir, or move the file \
             out of the directory to get the default network; pass --cni-conf-dir explicitly to \
             use it on purpose",
            plugins.join(", ")
        )),
    );
    (event, detail)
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
    // External binaries in `bin_dirs` take precedence when installed; when absent,
    // `rk-cni`'s built-in pure-Rust `ptp` + `host-local` plugins satisfy the default
    // pod network with zero external Go binaries required.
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
    render_network(data_dir, pod_cidr, mtu, None)
}

fn render_network(
    data_dir: &Path,
    pod_cidr: &str,
    mtu: Option<u32>,
    secondary: Option<String>,
) -> String {
    let ipam_dir = data_dir.join("cni").join("ipam");
    let mut ranges = vec![serde_json::json!([{"subnet": pod_cidr}])];
    let mut routes = vec![serde_json::json!({"dst": "0.0.0.0/0"})];
    if let Some(subnet) = secondary {
        ranges.push(serde_json::json!([{"subnet": subnet}]));
        routes.push(serde_json::json!({"dst": "::/0"}));
    }
    let mut ptp = serde_json::json!({
        "type": "ptp",
        "ipMasq": false,
        "ipam": {
            "type": "host-local",
            "dataDir": ipam_dir.display().to_string(),
            "ranges": ranges,
            "routes": routes,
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

fn sync_dir(dir: &Path) -> Result<(), ServerError> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| write_err(dir, &e))
}

/// Writes `contents` to `dir/`[`FILE_NAME`] unless an identical file or a
/// file without [`MARKER_KEY`] is already there (atomic temp + `fsync` +
/// rename + parent dir `fsync`).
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
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, contents.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        drop(std::fs::remove_file(&tmp));
        return Err(write_err(&tmp, &e));
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        drop(std::fs::remove_file(&tmp));
        return Err(write_err(&path, &e));
    }
    sync_dir(dir)?;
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
        Ok(()) => {
            sync_dir(dir)?;
            Ok(true)
        }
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
    let plan = plan(cfg);
    if let Some((event, detail)) =
        conf_dir_decision(cfg.cni.default_config, &cfg.cni.conf_dir, &plan)
    {
        crate::log::info("cni", event, detail);
    }
    let Plan::Write(settings) = plan else {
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
        &render_network(
            &cfg.data_dir,
            pod_cidr,
            mtu.key(),
            cfg.ipv6_node_network.map(|n| n.pods.to_string()),
        ),
    )?;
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
    fn dual_stack_allocates_one_address_per_range_set() {
        let raw = render_network(
            Path::new("/tmp/rk"),
            "10.244.0.0/24",
            None,
            Some("fd77:2:1::/64".into()),
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            v.pointer("/plugins/0/ipam/ranges/1/0/subnet")
                .and_then(|s| s.as_str()),
            Some("fd77:2:1::/64")
        );
        assert_eq!(
            v.pointer("/plugins/0/ipam/routes/1/dst")
                .and_then(|s| s.as_str()),
            Some("::/0")
        );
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
    fn plan_respects_opt_outs_existing_configs_and_builtin_cni() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        // Zero external Go binaries on disk: built-in pure-Rust CNI still satisfies default config.
        let cfg = cfg_with(tmp.path(), &[]);
        assert!(matches!(plan(&cfg), Plan::Write(_)));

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

    /// `raw` offering CNI 1.0.0 (a 1.x file next to the stock 0.x ones).
    fn v1(raw: &str) -> String {
        raw.replace("\"0.4.0\"", "\"1.0.0\"")
            .replace("\"0.3.1\"", "\"1.0.0\"")
    }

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

        // A real pod network next to it wins, and the line names it (CNI
        // 1.x: the kubelet skips a 0.x-only config, F-278).
        std::fs::write(dir.join("10-flannel.conflist"), v1(FLANNEL))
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

    /// F-278 (rc10 Astra RC10-02): a kept directory's line names the file
    /// the kubelet's own discovery selects for CNI ADD, not the first one
    /// [`classify`] calls a pod network.
    #[test]
    fn f278_a_kept_dir_names_the_file_the_kubelet_selects() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let dir = tmp.path().join("net.d");
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let write = |name: &str, raw: &str| {
            std::fs::write(dir.join(name), raw).unwrap_or_else(|e| panic!("write {name}: {e}"));
        };
        let remove = |name: &str| {
            std::fs::remove_file(dir.join(name)).unwrap_or_else(|e| panic!("rm {name}: {e}"));
        };
        let decide = || {
            let (event, detail) = conf_dir_decision(true, &dir, &Plan::Keep)
                .unwrap_or_else(|| panic!("no decision line"));
            let kubelet = rk_cni::config::discover_default_network(&dir)
                .ok()
                .and_then(|c| c.source_path)
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()));
            println!("F-278 {event} {detail} (kubelet: {kubelet:?})");
            (event, detail)
        };

        // Earlier names the kubelet skips: hidden, unparsable, a cniVersion
        // libcni does not know. classify() calls each of them a pod network.
        write(".00-hidden.conflist", &v1(FLANNEL));
        write("01-broken.conflist", "{");
        write(
            "05-old.conflist",
            &FLANNEL.replace("\"0.3.1\"", "\"0.5.0\""),
        );
        write("10-flannel.conflist", &v1(FLANNEL));
        let (event, detail) = decide();
        assert_eq!(event, "existing_config", "{detail}");
        assert!(
            detail.contains(r#"file="10-flannel.conflist" network="cbr0" plugins=flannel,portmap"#),
            "F-278: the line must name the file the kubelet selects: {detail}"
        );

        // A valid podman config sorting before it is what pods get: the
        // line names it and says so, never calls it ignored.
        write("07-podman-bridge.conflist", &v1(PODMAN));
        let (event, detail) = decide();
        assert_eq!(event, "existing_config_not_pod_network", "{detail}");
        assert!(
            detail.contains(r#"file="07-podman-bridge.conflist" network="podman""#),
            "{detail}"
        );
        // (F-281: the flannel config it shadows is ignored.)
        assert!(
            detail.contains(r#"ignored="10-flannel.conflist""#),
            "{detail}"
        );
        assert!(detail.contains("container engine"), "{detail}");

        // So is a valid loopback-only one sorting before both.
        write(
            "00-loopback.conf",
            r#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#,
        );
        let (event, detail) = decide();
        assert_eq!(event, "existing_config_not_pod_network", "{detail}");
        assert!(
            detail.contains(r#"file="00-loopback.conf" network="lo" plugins=loopback"#),
            "{detail}"
        );
        assert!(
            detail.contains(r#"ignored="07-podman-bridge.conflist,10-flannel.conflist""#),
            "{detail}"
        );
        assert!(detail.contains("only sets up loopback"), "{detail}");

        // No file the kubelet can use: pods stay NetworkNotReady, and the
        // line says so instead of naming one.
        for f in [
            "00-loopback.conf",
            "07-podman-bridge.conflist",
            "10-flannel.conflist",
        ] {
            remove(f);
        }
        let (event, detail) = decide();
        assert_eq!(event, "existing_config_unusable", "{detail}");
        assert!(detail.contains("file=none"), "{detail}");
        assert!(detail.contains("NetworkNotReady"), "{detail}");
        assert!(detail.contains("0.1.0, 0.2.0"), "{detail}");

        // F-280: stock flannel's own 0.3.1 conflist is what the kubelet uses.
        write("10-flannel.conflist", FLANNEL);
        let (event, detail) = decide();
        assert_eq!(event, "existing_config", "{detail}");
        assert!(
            detail.contains(r#"file="10-flannel.conflist" network="cbr0" plugins=flannel,portmap"#),
            "F-280: a 0.3.1 conflist is usable: {detail}"
        );
    }

    /// F-281 (F-278 follow-up): the pod network configs a selected earlier
    /// file shadows are listed as ignored, in `shadowed=`, and the hint
    /// says they are not used and why. An unusable one (unparsable, an
    /// unknown cniVersion, hidden) is never called shadowed.
    #[test]
    fn f281_pod_network_configs_shadowed_by_the_selected_file_are_ignored() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let dir = tmp.path().join("net.d");
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let write = |name: &str, raw: &str| {
            std::fs::write(dir.join(name), raw).unwrap_or_else(|e| panic!("write {name}: {e}"));
        };
        let decide = || {
            let (event, detail) = conf_dir_decision(true, &dir, &Plan::Keep)
                .unwrap_or_else(|| panic!("no decision line"));
            println!("F-281 {event} {detail}");
            (event, detail)
        };
        write(
            "00-loopback.conf",
            r#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#,
        );
        write("07-podman-bridge.conflist", &v1(PODMAN));
        write("10-flannel.conflist", &v1(FLANNEL));
        write("20-mine.conflist", &v1(FLANNEL).replace("cbr0", "mine"));
        write("30-broken.conflist", "{");
        write(
            "40-old.conflist",
            &FLANNEL.replace("\"0.3.1\"", "\"0.5.0\""),
        );
        write(".50-hidden.conflist", &v1(FLANNEL));

        let (event, detail) = decide();
        assert_eq!(event, "existing_config_not_pod_network", "{detail}");
        assert!(detail.contains(r#"file="00-loopback.conf""#), "{detail}");
        assert!(
            detail.contains(
                r#"ignored="07-podman-bridge.conflist,10-flannel.conflist,20-mine.conflist""#
            ) && detail.contains(r#"shadowed="10-flannel.conflist,20-mine.conflist""#),
            "F-281: the shadowed pod network configs must be listed as ignored: {detail}"
        );
        assert!(
            detail.contains(
                "the pod network config 10-flannel.conflist, 20-mine.conflist is not used: \
                 shadowed by the selected 00-loopback.conf"
            ),
            "{detail}"
        );

        // A pod network selected first shadows the later one the same way.
        for f in ["00-loopback.conf", "07-podman-bridge.conflist"] {
            std::fs::remove_file(dir.join(f)).unwrap_or_else(|e| panic!("rm {f}: {e}"));
        }
        let (event, detail) = decide();
        assert_eq!(event, "existing_config", "{detail}");
        assert!(
            detail.contains(r#"file="10-flannel.conflist""#)
                && detail.contains(r#"ignored="20-mine.conflist" shadowed="20-mine.conflist""#)
                && detail.contains("shadowed by the selected 10-flannel.conflist"),
            "{detail}"
        );

        // Nothing usable after it: nothing shadowed, no such sentence.
        std::fs::remove_file(dir.join("20-mine.conflist")).unwrap_or_else(|e| panic!("rm: {e}"));
        let (_, detail) = decide();
        assert!(
            detail.contains(r#"ignored="" shadowed="""#) && !detail.contains("not used"),
            "{detail}"
        );
    }

    #[test]
    fn write_owned_and_remove_owned_durable_without_temp_leftovers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let conf_dir = dir.path().join("cni.d");
        let rendered = render(&data_dir, "10.42.0.0/24", None);

        assert_eq!(
            write_owned(&conf_dir, &rendered).expect("write owned"),
            WriteOutcome::Written
        );
        assert!(
            !conf_dir.join(format!(".{FILE_NAME}.tmp")).exists(),
            "temp file must not remain after durable rename"
        );
        let on_disk = std::fs::read_to_string(conf_dir.join(FILE_NAME)).expect("read conflist");
        assert_eq!(on_disk, rendered);
        assert!(
            is_owned(&on_disk),
            "written conflist must carry ownership marker"
        );
        assert_eq!(
            write_owned(&conf_dir, &rendered).expect("idempotent write"),
            WriteOutcome::Unchanged
        );

        assert!(remove_owned(&conf_dir).expect("remove owned"));
        assert!(!conf_dir.join(FILE_NAME).exists());
        assert!(!remove_owned(&conf_dir).expect("second remove is no-op"));

        // A 0-byte foreign file is never overwritten, underscoring why durable
        // fsync before rename is required to prevent 0-byte crash leftovers.
        std::fs::write(conf_dir.join(FILE_NAME), b"").expect("write empty foreign file");
        assert_eq!(
            write_owned(&conf_dir, &rendered).expect("foreign check"),
            WriteOutcome::Foreign
        );
    }
}
