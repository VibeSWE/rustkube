//! Underlay MTU detection, Tailscale `tailscale0` 1280 MTU clamping (ADR-023 &
//! Track 08 §2.3), and `flannel` `host-gw` L3 TUN incompatibility rejection.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::config::NetworkConfigList;
use crate::error::{CniError, CniErrorKind};
use crate::netlink::ClampedRoute;
use crate::netns;

/// Default Tailscale WireGuard/TUN interface name.
pub const TAILSCALE_IFACE: &str = "tailscale0";
/// Standard Tailscale / IPv6-minimum safe MTU (`1280` bytes, ADR-023).
pub const TAILSCALE_MTU: u32 = 1280;
/// Linux `ARPHRD_NONE` (`/sys/class/net/<iface>/type`) for L3 TUN devices such as `tailscale0`.
pub const ARPHRD_NONE: u16 = 65534;
/// Linux `ARPHRD_TUNNEL` (`768`) / `ARPHRD_TUNNEL6` (`769`).
pub const ARPHRD_TUNNEL: u16 = 768;
/// Linux `ARPHRD_TUNNEL6`.
pub const ARPHRD_TUNNEL6: u16 = 769;
/// Default Linux sysfs net directory.
pub const DEFAULT_SYSFS_NET_DIR: &str = "/sys/class/net";
/// Default stock Flannel network configuration path (`Backend.Type == "host-gw"`).
pub const DEFAULT_FLANNEL_NET_CONF_PATH: &str = "/etc/kube-flannel/net-conf.json";

/// Detected properties of the cluster's underlay network interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnderlayInfo {
    /// Interface name (e.g., `"tailscale0"`, `"eth0"`).
    pub interface: String,
    /// Interface MTU read from `/sys/class/net/<iface>/mtu`.
    pub mtu: u32,
    /// Linux ARP hardware type from `/sys/class/net/<iface>/type`, if readable.
    pub arphrd_type: Option<u16>,
    /// `true` when the interface is an L3-only TUN device (no Ethernet/L2 header, e.g. `tailscale0`).
    pub is_l3_tun: bool,
}

impl UnderlayInfo {
    /// Returns `true` if this underlay is `tailscale0` or an L3 TUN device with MTU <= 1280.
    pub fn is_tailscale_like(&self) -> bool {
        self.interface == TAILSCALE_IFACE || (self.is_l3_tun && self.mtu <= TAILSCALE_MTU)
    }

    /// Compute the effective clamped pod MTU for this underlay and encapsulation type.
    pub fn effective_pod_mtu(&self, encap: EncapOverhead) -> u32 {
        let base = if self.interface == TAILSCALE_IFACE {
            self.mtu.min(TAILSCALE_MTU)
        } else {
            self.mtu
        };
        let overhead = encap.overhead_bytes();
        base.saturating_sub(overhead).max(576)
    }
}

/// Encapsulation header overhead subtracted from underlay MTU when tunneling.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum EncapOverhead {
    /// Direct / Tailscale subnet routing (0 extra encapsulation bytes beyond `tailscale0`).
    #[default]
    None,
    /// VXLAN encapsulation (50 bytes for IPv4 outer header).
    Vxlan,
    /// WireGuard-in-underlay encapsulation (60 bytes IPv4 / 80 bytes IPv6; conservative 80).
    WireGuard,
    /// Custom byte overhead.
    Custom(u32),
}

impl EncapOverhead {
    /// Overhead in bytes.
    #[inline]
    pub const fn overhead_bytes(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Vxlan => 50,
            Self::WireGuard => 80,
            Self::Custom(n) => n,
        }
    }
}

/// How [`MtuPolicy`] applies the clamped MTU to newly attached pods.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum MtuClampMode {
    /// ADR-023 default: keep pod `veth` device MTU at 1500 (preserving intra-node
    /// GSO/GRO) and install per-route `RTAX_MTU` via `NETLINK_ROUTE` inside the
    /// pod netns.
    #[default]
    PerRouteRtaxMtu,
    /// Inject `"mtu": <clamped>` into compatible CNI plugin configs (`bridge`,
    /// `ptp`, `flannel` delegate, `ipvlan`, `macvlan`).
    PluginConfigMtu,
    /// Apply **both** plugin-config MTU injection and per-route `RTAX_MTU` clamping.
    Both,
}

/// Automatic or explicit pod MTU clamping policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MtuPolicy {
    /// Auto-detect `tailscale0` (or an explicit underlay interface) from sysfs
    /// and clamp pod routes/MTU when underlay MTU < 1500 (e.g., `tailscale0` -> `1280`).
    Auto {
        /// Optional explicit underlay interface name. When `None`, probes `tailscale0`.
        underlay_iface: Option<String>,
        /// Encapsulation overhead (default `None` for flat Tailscale subnet routing).
        encap: EncapOverhead,
        /// Clamping mechanism (default [`MtuClampMode::PerRouteRtaxMtu`] per ADR-023).
        mode: MtuClampMode,
    },
    /// Always clamp to a fixed MTU value using `mode`.
    Fixed {
        /// Target MTU in bytes (e.g., `1280`).
        mtu: u32,
        /// Clamping mechanism.
        mode: MtuClampMode,
    },
    /// Disable automatic MTU clamping (still validates underlay compatibility if an underlay is probed).
    Disabled,
}

impl Default for MtuPolicy {
    fn default() -> Self {
        Self::Auto {
            underlay_iface: None,
            encap: EncapOverhead::None,
            mode: MtuClampMode::PerRouteRtaxMtu,
        }
    }
}

/// Outcome of resolving [`MtuPolicy`] against the host's sysfs net devices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedMtuPlan {
    /// Detected underlay info, if an underlay interface was found.
    pub underlay: Option<UnderlayInfo>,
    /// Target clamped MTU to apply, or `None` if no clamping is needed.
    pub clamp_mtu: Option<u32>,
    /// Clamping mechanism to use when `clamp_mtu` is `Some`.
    pub mode: MtuClampMode,
}

/// Inspect `/sys/class/net/<iface>` (or a custom sysfs root for tests) for
/// interface MTU and L3 TUN detection.
pub fn probe_interface(
    sysfs_net_dir: &Path,
    iface: &str,
) -> Result<Option<UnderlayInfo>, CniError> {
    let dir = sysfs_net_dir.join(iface);
    if !dir.exists() {
        return Ok(None);
    }

    let mtu_path = dir.join("mtu");
    let mtu_raw = fs::read_to_string(&mtu_path)
        .map_err(|e| CniError::io(format!("read underlay MTU {}", mtu_path.display()), e))?;
    let mtu = mtu_raw.trim().parse::<u32>().map_err(|e| {
        CniError::invalid_config(format!(
            "invalid integer in {}: '{}': {e}",
            mtu_path.display(),
            mtu_raw.trim()
        ))
    })?;

    let arphrd_type = fs::read_to_string(dir.join("type"))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok());

    let has_tun_flags = dir.join("tun_flags").exists();
    let is_l3_tun = iface == TAILSCALE_IFACE
        || has_tun_flags
        || matches!(
            arphrd_type,
            Some(ARPHRD_NONE | ARPHRD_TUNNEL | ARPHRD_TUNNEL6)
        );

    Ok(Some(UnderlayInfo {
        interface: iface.to_string(),
        mtu,
        arphrd_type,
        is_l3_tun,
    }))
}

/// Resolve the active [`MtuPolicy`] against `sysfs_net_dir`.
pub fn resolve_mtu_plan(
    policy: &MtuPolicy,
    sysfs_net_dir: &Path,
) -> Result<ResolvedMtuPlan, CniError> {
    match policy {
        MtuPolicy::Disabled => {
            let underlay = probe_interface(sysfs_net_dir, TAILSCALE_IFACE)?;
            Ok(ResolvedMtuPlan {
                underlay,
                clamp_mtu: None,
                mode: MtuClampMode::PerRouteRtaxMtu,
            })
        }
        MtuPolicy::Fixed { mtu, mode } => {
            let underlay = probe_interface(sysfs_net_dir, TAILSCALE_IFACE)?;
            Ok(ResolvedMtuPlan {
                underlay,
                clamp_mtu: Some(*mtu),
                mode: *mode,
            })
        }
        MtuPolicy::Auto {
            underlay_iface,
            encap,
            mode,
        } => {
            let target_iface = underlay_iface.as_deref().unwrap_or(TAILSCALE_IFACE);
            let underlay = probe_interface(sysfs_net_dir, target_iface)?;
            let clamp_mtu = underlay.as_ref().and_then(|u| {
                let eff = u.effective_pod_mtu(*encap);
                if u.is_tailscale_like() || eff < 1500 {
                    Some(eff)
                } else {
                    None
                }
            });
            Ok(ResolvedMtuPlan {
                underlay,
                clamp_mtu,
                mode: *mode,
            })
        }
    }
}

/// Validate that `config` is compatible with the detected `underlay`.
///
/// Specifically rejects `flannel` configured with the `host-gw` backend over an
/// L3 TUN underlay such as `tailscale0` (Track 08 §2.3 & Fable §3.7), checking
/// inline plugin JSON, Flannel `subnetFile`, and `/etc/kube-flannel/net-conf.json`.
pub fn validate_network_for_underlay(
    config: &NetworkConfigList,
    underlay: Option<&UnderlayInfo>,
) -> Result<(), CniError> {
    validate_network_for_underlay_with_flannel_conf(
        config,
        underlay,
        Some(Path::new(DEFAULT_FLANNEL_NET_CONF_PATH)),
    )
}

/// Same as [`validate_network_for_underlay`], with an explicit Flannel
/// `net-conf.json` path (default [`DEFAULT_FLANNEL_NET_CONF_PATH`]).
pub fn validate_network_for_underlay_with_flannel_conf(
    config: &NetworkConfigList,
    underlay: Option<&UnderlayInfo>,
    flannel_net_conf_path: Option<&Path>,
) -> Result<(), CniError> {
    let Some(underlay) = underlay else {
        return Ok(());
    };
    if !underlay.is_l3_tun {
        return Ok(());
    }

    for plugin in &config.plugins {
        if plugin.plugin_type == "flannel"
            && is_flannel_host_gw(&plugin.raw, flannel_net_conf_path)?
        {
            return Err(CniError::new(CniErrorKind::IncompatibleUnderlay {
                plugin: "flannel (host-gw)".to_string(),
                underlay: underlay.interface.clone(),
                reason: "flannel host-gw requires L2 adjacency and cannot operate over an L3 TUN device; use Tailscale subnet routing, WireGuard, or flannel vxlan (MTU 1230)".to_string(),
            }));
        }
    }
    Ok(())
}

fn extract_inline_flannel_backend(raw: &serde_json::Map<String, Value>) -> Option<&str> {
    for key in ["backendType", "flannelBackend", "backend_type"] {
        if let Some(s) = raw.get(key).and_then(Value::as_str) {
            return Some(s);
        }
    }

    for key in ["backend", "Backend"] {
        if let Some(val) = raw.get(key) {
            if let Some(s) = val.as_str() {
                return Some(s);
            }
            if let Some(obj) = val.as_object() {
                for tk in ["type", "Type"] {
                    if let Some(s) = obj.get(tk).and_then(Value::as_str) {
                        return Some(s);
                    }
                }
            }
        }
    }

    None
}

fn check_flannel_net_conf_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&content) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    if let Some(backend) = extract_inline_flannel_backend(obj) {
        return backend.eq_ignore_ascii_case("host-gw");
    }
    false
}

fn is_flannel_host_gw(
    raw: &serde_json::Map<String, Value>,
    flannel_net_conf_path: Option<&Path>,
) -> Result<bool, CniError> {
    // 1. Check inline backend fields sometimes present in flannel configs / tests:
    //    "backend": { "type": "host-gw" } or "Backend": { "Type": "host-gw" }
    //    "backendType": "host-gw" or "flannelBackend": "host-gw"
    if let Some(backend) = extract_inline_flannel_backend(raw) {
        return Ok(backend.eq_ignore_ascii_case("host-gw"));
    }

    // 2. Check flannel's subnetFile (e.g. `/run/flannel/subnet.env`) if explicitly
    //    configured via `subnetFile` and readable on disk (`FLANNEL_BACKEND_TYPE=host-gw`).
    if let Some(subnet_file) = raw.get("subnetFile").and_then(Value::as_str) {
        let path = PathBuf::from(subnet_file);
        if path.is_file() {
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content.lines() {
                    let line = line.trim();
                    if let Some(val) = line.strip_prefix("FLANNEL_BACKEND_TYPE=") {
                        if val.trim_matches('"').eq_ignore_ascii_case("host-gw") {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }

    // 3. Check stock Flannel `net-conf.json` (inline `netConfFile` override if present,
    //    or the configured `flannel_net_conf_path` such as `/etc/kube-flannel/net-conf.json`)
    //    parsing `Backend.Type == "host-gw"`.
    if let Some(custom_net_conf) = raw.get("netConfFile").and_then(Value::as_str) {
        if check_flannel_net_conf_file(Path::new(custom_net_conf)) {
            return Ok(true);
        }
    }
    if let Some(net_conf_path) = flannel_net_conf_path {
        if check_flannel_net_conf_file(net_conf_path) {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Apply device-level MTU clamping to a copy of `config` when the resolved plan
/// enables [`MtuClampMode::PluginConfigMtu`] or [`MtuClampMode::Both`].
pub fn apply_plugin_config_mtu(
    config: &NetworkConfigList,
    plan: &ResolvedMtuPlan,
) -> NetworkConfigList {
    let Some(clamp_mtu) = plan.clamp_mtu else {
        return config.clone();
    };
    if !matches!(
        plan.mode,
        MtuClampMode::PluginConfigMtu | MtuClampMode::Both
    ) {
        return config.clone();
    }

    let mut cloned = config.clone();
    for plugin in &mut cloned.plugins {
        if matches!(
            plugin.plugin_type.as_str(),
            "bridge" | "ptp" | "macvlan" | "ipvlan" | "tuning"
        ) {
            let should_clamp = match plugin.raw.get("mtu").and_then(Value::as_u64) {
                Some(existing) => existing > u64::from(clamp_mtu),
                None => true,
            };
            if should_clamp {
                plugin.raw.insert("mtu".to_string(), Value::from(clamp_mtu));
            }
        } else if plugin.plugin_type == "flannel" {
            let delegate = plugin
                .raw
                .entry("delegate".to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(obj) = delegate.as_object_mut() {
                let should_clamp = match obj.get("mtu").and_then(Value::as_u64) {
                    Some(existing) => existing > u64::from(clamp_mtu),
                    None => true,
                };
                if should_clamp {
                    obj.insert("mtu".to_string(), Value::from(clamp_mtu));
                }
            }
        }
    }
    cloned
}

/// Apply per-route `RTAX_MTU` clamping inside `netns_path` when the resolved plan
/// enables [`MtuClampMode::PerRouteRtaxMtu`] or [`MtuClampMode::Both`].
///
/// Routes are never raised above their outgoing interface's `IFLA_MTU` or an
/// explicit lower `RTAX_MTU`. Returns the number of kernel routes updated.
pub fn apply_pod_route_mtu_clamp(
    netns_path: &Path,
    plan: &ResolvedMtuPlan,
) -> Result<usize, CniError> {
    apply_pod_route_mtu_clamp_detailed(netns_path, plan).map(|clamped| clamped.len())
}

pub(crate) fn apply_pod_route_mtu_clamp_detailed(
    netns_path: &Path,
    plan: &ResolvedMtuPlan,
) -> Result<Vec<ClampedRoute>, CniError> {
    let Some(clamp_mtu) = plan.clamp_mtu else {
        return Ok(Vec::new());
    };
    if !matches!(
        plan.mode,
        MtuClampMode::PerRouteRtaxMtu | MtuClampMode::Both
    ) {
        return Ok(Vec::new());
    }
    if netns_path.as_os_str().is_empty() {
        return Ok(Vec::new());
    }
    netns::clamp_routes_mtu_in_netns_detailed(netns_path, clamp_mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sysfs(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-sysfs-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_tailscale0_mtu_1280_and_rejects_flannel_host_gw() {
        let sysfs = temp_sysfs("ts");
        let ts_dir = sysfs.join("tailscale0");
        fs::create_dir_all(&ts_dir).unwrap();
        fs::write(ts_dir.join("mtu"), "1280\n").unwrap();
        fs::write(ts_dir.join("type"), "65534\n").unwrap();

        let plan = resolve_mtu_plan(&MtuPolicy::default(), &sysfs).unwrap();
        assert_eq!(plan.clamp_mtu, Some(1280));
        assert_eq!(plan.mode, MtuClampMode::PerRouteRtaxMtu);
        let underlay = plan.underlay.as_ref().unwrap();
        assert!(underlay.is_l3_tun);
        assert!(underlay.is_tailscale_like());

        // Reject flannel host-gw over tailscale0.
        let host_gw_cfg = NetworkConfigList::from_json_str(
            r#"{
                "cniVersion": "1.0.0",
                "name": "cbr0",
                "plugins": [
                    { "type": "flannel", "backend": { "type": "host-gw" } }
                ]
            }"#,
            true,
        )
        .unwrap();
        let err = validate_network_for_underlay(&host_gw_cfg, Some(underlay)).unwrap_err();
        assert!(matches!(
            err.kind(),
            CniErrorKind::IncompatibleUnderlay { .. }
        ));

        // Allow flannel vxlan over tailscale0 (and verify vxlan overhead calculation = 1230).
        let vxlan_cfg = NetworkConfigList::from_json_str(
            r#"{
                "cniVersion": "1.0.0",
                "name": "cbr0",
                "plugins": [
                    { "type": "flannel", "backend": { "type": "vxlan" } }
                ]
            }"#,
            true,
        )
        .unwrap();
        validate_network_for_underlay(&vxlan_cfg, Some(underlay)).unwrap();
        assert_eq!(underlay.effective_pod_mtu(EncapOverhead::Vxlan), 1230);

        drop(fs::remove_dir_all(&sysfs));
    }

    #[test]
    fn rejects_stock_flannel_net_conf_json_host_gw_over_tailscale() {
        let sysfs = temp_sysfs("flannel-netconf");
        let net_conf = sysfs.join("net-conf.json");
        fs::write(
            &net_conf,
            r#"{
                "Network": "10.244.0.0/16",
                "Backend": {
                    "Type": "host-gw"
                }
            }"#,
        )
        .unwrap();

        let underlay = UnderlayInfo {
            interface: TAILSCALE_IFACE.to_string(),
            mtu: TAILSCALE_MTU,
            arphrd_type: Some(ARPHRD_NONE),
            is_l3_tun: true,
        };

        // Stock Flannel CNI conflist has NO inline backend field.
        let stock_flannel = NetworkConfigList::from_json_str(
            r#"{
                "cniVersion": "1.0.0",
                "name": "cbr0",
                "plugins": [
                    {
                        "type": "flannel",
                        "delegate": {
                            "hairpinMode": true,
                            "isDefaultGateway": true
                        }
                    }
                ]
            }"#,
            true,
        )
        .unwrap();

        let err = validate_network_for_underlay_with_flannel_conf(
            &stock_flannel,
            Some(&underlay),
            Some(&net_conf),
        )
        .unwrap_err();
        assert!(matches!(
            err.kind(),
            CniErrorKind::IncompatibleUnderlay { .. }
        ));

        // Switching net-conf.json to vxlan must succeed.
        fs::write(
            &net_conf,
            r#"{"Network":"10.244.0.0/16","Backend":{"Type":"vxlan"}}"#,
        )
        .unwrap();
        validate_network_for_underlay_with_flannel_conf(
            &stock_flannel,
            Some(&underlay),
            Some(&net_conf),
        )
        .unwrap();

        drop(fs::remove_dir_all(&sysfs));
    }

    #[test]
    fn plugin_config_mtu_clamp_only_lowers_mtu() {
        let cfg = NetworkConfigList::from_json_str(
            r#"{
                "cniVersion": "1.0.0",
                "name": "podnet",
                "plugins": [
                    { "type": "bridge", "bridge": "cni0", "mtu": 1500 },
                    { "type": "ptp", "mtu": 1200 }
                ]
            }"#,
            true,
        )
        .unwrap();

        let plan = ResolvedMtuPlan {
            underlay: None,
            clamp_mtu: Some(1280),
            mode: MtuClampMode::PluginConfigMtu,
        };
        let clamped = apply_plugin_config_mtu(&cfg, &plan);
        assert_eq!(clamped.plugins[0].raw.get("mtu"), Some(&Value::from(1280)));
        assert_eq!(clamped.plugins[1].raw.get("mtu"), Some(&Value::from(1200)));
    }
}
