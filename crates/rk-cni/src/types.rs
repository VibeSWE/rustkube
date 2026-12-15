//! CNI protocol types (configs at every version upstream `libcni` accepts,
//! 0.1.0 – 1.1.0, [`CniVersion::SUPPORTED`]; results normalized to the CNI 1.0
//! shape, [`CniResult::from_plugin_stdout`]), capability-driven `runtimeConfig`, `CNI_ARGS`,
//! dual-stack `podIPs` extraction, and deterministic 64-hex `CNI_CONTAINERID` derivation.

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::CniError;
use crate::sha256;

/// Parsed semantic version for CNI specification negotiation (`major.minor.patch`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CniVersion {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
}

impl CniVersion {
    /// CNI specification v0.1.0 (results carry `ip4` / `ip6`).
    pub const V0_1_0: Self = Self::new(0, 1, 0);
    /// CNI specification v0.2.0 (results carry `ip4` / `ip6`; `VERSION`).
    pub const V0_2_0: Self = Self::new(0, 2, 0);
    /// CNI specification v0.3.0 (`.conflist` chains with `prevResult`;
    /// results carry `interfaces` and `ips[]` with a `version`).
    pub const V0_3_0: Self = Self::new(0, 3, 0);
    /// CNI specification v0.3.1 (stock flannel's conflist).
    pub const V0_3_1: Self = Self::new(0, 3, 1);
    /// CNI specification v0.4.0 (adds `CHECK`; `DEL` gets `prevResult`).
    pub const V0_4_0: Self = Self::new(0, 4, 0);
    /// F-280: every version upstream `libcni` accepts for a config
    /// (`version.All`), ascending. A result at any of them is decoded
    /// ([`CniResult::from_plugin_stdout`]); another version is refused.
    pub const SUPPORTED: [Self; 7] = [
        Self::V0_1_0,
        Self::V0_2_0,
        Self::V0_3_0,
        Self::V0_3_1,
        Self::V0_4_0,
        Self::V1_0_0,
        Self::V1_1_0,
    ];
    /// [`Self::SUPPORTED`] as text, for errors.
    pub const SUPPORTED_TEXT: &'static str = "0.1.0, 0.2.0, 0.3.0, 0.3.1, 0.4.0, 1.0.0 or 1.1.0";

    const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// CNI specification v1.0.0.
    pub const V1_0_0: Self = Self {
        major: 1,
        minor: 0,
        patch: 0,
    };
    /// CNI specification v1.1.0 (adds `STATUS` and `GC`).
    pub const V1_1_0: Self = Self {
        major: 1,
        minor: 1,
        patch: 0,
    };

    /// Returns `true` if this version supports `CHECK` (>= 0.4.0).
    #[inline]
    pub const fn supports_check(self) -> bool {
        self.major > 0 || self.minor >= 4
    }

    /// Returns `true` if this version supports CNI 1.1.0 `STATUS` (>= 1.1.0).
    #[inline]
    pub const fn supports_status(self) -> bool {
        self.major > 1 || (self.major == 1 && self.minor >= 1)
    }

    /// Returns `true` if this version supports CNI 1.1.0 `GC` (>= 1.1.0).
    #[inline]
    pub const fn supports_gc(self) -> bool {
        self.major > 1 || (self.major == 1 && self.minor >= 1)
    }

    /// Returns `true` if this version is one of [`Self::SUPPORTED`].
    #[inline]
    pub fn is_supported(self) -> bool {
        Self::SUPPORTED.contains(&self)
    }

    /// Returns `true` for the 0.1.0 / 0.2.0 result shape (`ip4` / `ip6`,
    /// upstream `types020`).
    #[inline]
    pub const fn has_v020_result(self) -> bool {
        self.major == 0 && self.minor < 3
    }

    /// Returns `true` if `DEL` is given the cached `prevResult` (>= 0.4.0,
    /// as upstream `libcni`'s `DelNetworkList`).
    #[inline]
    pub const fn del_gets_prev_result(self) -> bool {
        self.supports_check()
    }

    /// Returns `true` if this version belongs to the CNI 1.0 / 1.1 specification line.
    #[inline]
    pub const fn is_cni_1x(self) -> bool {
        self.major == 1 && (self.minor == 0 || self.minor == 1)
    }
}

impl fmt::Display for CniVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for CniVersion {
    type Err = CniError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.trim().split('.');
        let major = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or_else(|| CniError::invalid_config(format!("invalid CNI version '{s}'")))?;
        let minor = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or_else(|| CniError::invalid_config(format!("invalid CNI version '{s}'")))?;
        let patch = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or_else(|| CniError::invalid_config(format!("invalid CNI version '{s}'")))?;
        if parts.next().is_some() {
            return Err(CniError::invalid_config(format!(
                "invalid CNI version '{s}'"
            )));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

/// CNI 1.0 / 1.1 command verb passed in `CNI_COMMAND`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum CniCommand {
    /// Add container to network.
    Add,
    /// Remove container from network (strict reverse chain order).
    Del,
    /// Verify container networking is as expected.
    Check,
    /// Report supported CNI specification versions.
    Version,
    /// Report plugin readiness / health (CNI 1.1.0).
    Status,
    /// Garbage-collect stale resources not present in `cni.dev/valid-attachments` (CNI 1.1.0).
    Gc,
}

impl CniCommand {
    /// Canonical `CNI_COMMAND` environment variable value.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Del => "DEL",
            Self::Check => "CHECK",
            Self::Version => "VERSION",
            Self::Status => "STATUS",
            Self::Gc => "GC",
        }
    }
}

impl fmt::Display for CniCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of a CNI `VERSION` query.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VersionInfo {
    /// CNI version of the `VERSION` response object itself.
    #[serde(rename = "cniVersion")]
    pub cni_version: String,
    /// All CNI specification versions supported by the plugin binary.
    #[serde(rename = "supportedVersions", default)]
    pub supported_versions: Vec<String>,
}

impl VersionInfo {
    /// Returns `true` if `version` appears in [`Self::supported_versions`].
    pub fn supports(&self, version: &str) -> bool {
        self.supported_versions.iter().any(|v| v == version)
    }
}

/// A CNI `ADD` result in the CNI 1.0 shape (also passed back as `prevResult`),
/// whatever its `cniVersion` ([`Self::from_plugin_stdout`]).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CniResult {
    /// CNI specification version of this result (one of [`CniVersion::SUPPORTED`]).
    #[serde(rename = "cniVersion")]
    pub cni_version: String,
    /// Network interfaces created or configured by the plugin chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<Interface>,
    /// IP addresses assigned by IPAM plugins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<IpConfig>,
    /// Routes installed by the plugin chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
    /// DNS configuration returned by the plugin chain.
    #[serde(default, skip_serializing_if = "DnsConfig::is_empty")]
    pub dns: DnsConfig,
    /// Unknown/plugin-specific top-level fields preserved verbatim across chaining.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One `ip4` / `ip6` entry of a 0.1.0 / 0.2.0 result (upstream `types020.IPConfig`).
#[derive(Deserialize)]
struct V020IpConfig {
    ip: String,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    routes: Vec<Route>,
}

/// `Some(true)` for an IPv6 route destination, `None` when unparsable.
fn route_is_v6(r: &Route) -> Option<bool> {
    let ip: IpAddr = r.dst.split('/').next()?.parse().ok()?;
    Some(ip.is_ipv6())
}

impl CniResult {
    /// F-280: decodes a plugin's `ADD` result at any [`CniVersion::SUPPORTED`]
    /// version into the CNI 1.0 shape every reader uses (`ips`, `routes`,
    /// `interfaces`: pod IPs, the journal), keeping its `cniVersion`:
    /// - 0.3.0 – 1.1.0 already have it (0.3.x / 0.4.0 add `ips[].version`,
    ///   kept verbatim in [`IpConfig::extra`], so a chained `prevResult` is
    ///   the plugin's own result);
    /// - 0.1.0 / 0.2.0 carry one `ip4` and one `ip6` (`ip`, `gateway`,
    ///   `routes`): converted like upstream `types020` → `types040`, one
    ///   [`IpConfig`] each without an interface, their routes appended in
    ///   order. [`Self::to_prev_result`] converts back.
    ///
    /// # Errors
    /// Invalid JSON, or a result that does not decode at its version.
    pub fn from_plugin_stdout(stdout: &[u8]) -> Result<Self, serde_json::Error> {
        let mut v: Value = serde_json::from_slice(stdout)?;
        let legacy = v
            .get("cniVersion")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<CniVersion>().ok())
            .is_some_and(CniVersion::has_v020_result);
        let mut ips = Vec::new();
        let mut routes = Vec::new();
        if let (true, Some(obj)) = (legacy, v.as_object_mut()) {
            for key in ["ip4", "ip6"] {
                let Some(ipc) = obj.remove(key).filter(|c| !c.is_null()) else {
                    continue;
                };
                let c: V020IpConfig = serde_json::from_value(ipc)?;
                ips.push(IpConfig {
                    address: c.ip,
                    gateway: c.gateway,
                    interface: None,
                    extra: Map::new(),
                });
                routes.extend(c.routes);
            }
        }
        let mut r: Self = serde_json::from_value(v)?;
        if legacy {
            ips.append(&mut r.ips);
            routes.append(&mut r.routes);
            r.ips = ips;
            r.routes = routes;
        }
        Ok(r)
    }

    /// The `prevResult` handed to the next plugin, in this result's own
    /// version's shape: as serialized, except (F-280) a 0.1.0 / 0.2.0 one as
    /// `ip4` / `ip6`, like upstream `types040` → `types020`: the first IPv4
    /// and the first IPv6 [`IpConfig`], each with the routes of its family
    /// (interfaces have no 0.2.0 form and are dropped).
    ///
    /// # Errors
    /// A serialization failure, or a 0.1.0 / 0.2.0 result without an
    /// address (upstream: "cannot convert: no valid IP addresses").
    pub fn to_prev_result(&self) -> Result<Value, CniError> {
        let mut v =
            serde_json::to_value(self).map_err(|e| CniError::json("serialize prevResult", e))?;
        let legacy = self
            .cni_version
            .parse::<CniVersion>()
            .is_ok_and(CniVersion::has_v020_result);
        let Some(obj) = v.as_object_mut().filter(|_| legacy) else {
            return Ok(v);
        };
        for key in ["interfaces", "ips", "routes"] {
            obj.remove(key);
        }
        let mut found = false;
        for (key, v6) in [("ip4", false), ("ip6", true)] {
            let Some(ip) = self
                .ips
                .iter()
                .find(|c| c.ip_addr().is_some_and(|a| a.is_ipv6() == v6))
            else {
                continue;
            };
            let mut m = Map::new();
            m.insert("ip".to_owned(), Value::String(ip.address.clone()));
            if let Some(gw) = &ip.gateway {
                m.insert("gateway".to_owned(), Value::String(gw.clone()));
            }
            let routes: Vec<&Route> = self
                .routes
                .iter()
                .filter(|r| route_is_v6(r) == Some(v6))
                .collect();
            if !routes.is_empty() {
                let rv = serde_json::to_value(routes)
                    .map_err(|e| CniError::json("serialize prevResult routes", e))?;
                m.insert("routes".to_owned(), rv);
            }
            obj.insert(key.to_owned(), Value::Object(m));
            found = true;
        }
        if !found {
            return Err(CniError::invalid_config(format!(
                "cannot convert a CNI {} prevResult: no valid IP addresses",
                self.cni_version
            )));
        }
        Ok(v)
    }

    /// Extract all IP addresses assigned to sandbox interfaces matching `ifname`.
    ///
    /// If an [`IpConfig`] has `interface: Some(idx)`, it is included when the
    /// referenced interface lives in a sandbox (`!sandbox.is_empty()`) and
    /// either `ifname` is empty or `iface.name == ifname`. If `interface` is
    /// `None`, the IP is included as a fallback (e.g. direct IPAM responses).
    pub fn sandbox_ips(&self, ifname: &str) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for ip in &self.ips {
            let matches_sandbox = match ip.interface {
                Some(idx) => self.interfaces.get(idx).is_some_and(|iface| {
                    !iface.sandbox.is_empty() && (ifname.is_empty() || iface.name == ifname)
                }),
                None => true,
            };
            if matches_sandbox {
                if let Some(addr) = ip.ip_addr() {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
        }
        out
    }

    /// Extract dual-stack Kubernetes `status.podIPs` for `ifname`: at most one
    /// IPv4 address and one IPv6 address, ordered with the cluster's primary
    /// family first (`prefer_ipv6 = false` => IPv4 first; `true` => IPv6 first).
    pub fn pod_ips(&self, ifname: &str, prefer_ipv6: bool) -> Vec<IpAddr> {
        let all = self.sandbox_ips(ifname);
        let first_v4 = all.iter().copied().find(IpAddr::is_ipv4);
        let first_v6 = all.iter().copied().find(IpAddr::is_ipv6);
        let mut ordered = Vec::with_capacity(2);
        if prefer_ipv6 {
            if let Some(v6) = first_v6 {
                ordered.push(v6);
            }
            if let Some(v4) = first_v4 {
                ordered.push(v4);
            }
        } else {
            if let Some(v4) = first_v4 {
                ordered.push(v4);
            }
            if let Some(v6) = first_v6 {
                ordered.push(v6);
            }
        }
        ordered
    }
}

/// Network interface entry inside [`CniResult::interfaces`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Interface {
    /// Interface name (e.g., `eth0`, `cni0`, `vethXXXX`).
    pub name: String,
    /// Hardware MAC address, if applicable.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
    /// Interface MTU, if reported by the plugin (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Sandbox path (e.g., `/run/netns/<id>`) for container-side interfaces; empty for host-side.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sandbox: String,
    /// PCI device ID, if SR-IOV/VF.
    #[serde(rename = "pciID", default, skip_serializing_if = "String::is_empty")]
    pub pci_id: String,
    /// Unix socket path, if vhost-user/memif.
    #[serde(
        rename = "socketPath",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub socket_path: String,
    /// Additional unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// IP address assignment entry inside [`CniResult::ips`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IpConfig {
    /// IP address in CIDR notation (e.g., `"10.88.0.2/24"` or `"fd00::2/64"`).
    pub address: String,
    /// Default gateway for this subnet, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Index into [`CniResult::interfaces`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<usize>,
    /// Additional unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl IpConfig {
    /// Parse the host [`IpAddr`] portion of [`Self::address`], stripping any `/prefix`.
    pub fn ip_addr(&self) -> Option<IpAddr> {
        let raw = self.address.split('/').next()?;
        raw.parse::<IpAddr>().ok()
    }
}

/// Route entry inside [`CniResult::routes`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Route {
    /// Destination prefix in CIDR notation (e.g., `"0.0.0.0/0"`).
    pub dst: String,
    /// Next-hop gateway IP, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw: Option<String>,
    /// Route MTU (`RTAX_MTU`), if specified (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Advertised MSS (`RTAX_ADVMSS`), if specified (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advmss: Option<u32>,
    /// Route metric / priority, if specified (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    /// Routing table ID, if specified (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    /// Route scope, if specified (CNI 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<u32>,
    /// Additional unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// DNS configuration inside [`CniResult::dns`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Nameserver IP addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// Local search domain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// Priority-ordered search domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<String>,
    /// Resolver options (e.g., `"ndots:5"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl DnsConfig {
    /// Returns `true` when all DNS fields are empty.
    pub fn is_empty(&self) -> bool {
        self.nameservers.is_empty()
            && self.domain.is_empty()
            && self.search.is_empty()
            && self.options.is_empty()
    }
}

/// Host-to-container port mapping passed via `runtimeConfig.portMappings`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PortMapping {
    /// Host port to bind.
    #[serde(rename = "hostPort")]
    pub host_port: u16,
    /// Container port to forward to.
    #[serde(rename = "containerPort")]
    pub container_port: u16,
    /// Transport protocol (`"tcp"`, `"udp"`, or `"sctp"`).
    pub protocol: String,
    /// Optional host IP to bind.
    #[serde(rename = "hostIP", default, skip_serializing_if = "String::is_empty")]
    pub host_ip: String,
}

/// Traffic-shaping limits passed via `runtimeConfig.bandwidth`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BandwidthConfig {
    /// Ingress rate limit in bits per second.
    #[serde(rename = "ingressRate", default)]
    pub ingress_rate: u64,
    /// Ingress burst size in bits.
    #[serde(rename = "ingressBurst", default)]
    pub ingress_burst: u64,
    /// Egress rate limit in bits per second.
    #[serde(rename = "egressRate", default)]
    pub egress_rate: u64,
    /// Egress burst size in bits.
    #[serde(rename = "egressBurst", default)]
    pub egress_burst: u64,
}

/// DNS runtime capability payload passed via `runtimeConfig.dns` (CNI conventions).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeDnsConfig {
    /// DNS server IPs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
    /// DNS search domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub searches: Vec<String>,
    /// DNS resolver options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

/// IPAM range entry passed via `runtimeConfig.ipRanges`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IpRange {
    /// Subnet in CIDR notation.
    pub subnet: String,
    /// Optional first IP in range.
    #[serde(
        rename = "rangeStart",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub range_start: Option<String>,
    /// Optional last IP in range.
    #[serde(rename = "rangeEnd", default, skip_serializing_if = "Option::is_none")]
    pub range_end: Option<String>,
    /// Optional gateway IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

/// Caller-supplied runtime parameters mapped into each plugin's `runtimeConfig`
/// strictly according to the plugin's declared `capabilities`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeConfigInput {
    /// Port mappings (`capabilities.portMappings: true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<PortMapping>,
    /// Bandwidth shaping (`capabilities.bandwidth: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<BandwidthConfig>,
    /// DNS runtime config (`capabilities.dns: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<RuntimeDnsConfig>,
    /// Static IP requests (`capabilities.ips: true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    /// Dynamic IPAM ranges (`capabilities.ipRanges: true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_ranges: Vec<Vec<IpRange>>,
    /// Requested MAC address (`capabilities.mac: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Requested InfiniBand GUID (`capabilities.infinibandGUID: true`).
    #[serde(
        rename = "infinibandGUID",
        alias = "infiniband_guid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub infiniband_guid: Option<String>,
    /// Custom capability entries keyed by capability name.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

impl RuntimeConfigInput {
    /// Reconstruct an effective [`RuntimeConfigInput`] preferring fields from `self`
    /// (typically a journaled record) and falling back to `fallback` (caller-provided
    /// fields) only when absent in `self`.
    pub fn merge_with_fallback(&self, fallback: &Self) -> Self {
        let mut extra = fallback.extra.clone();
        for (k, v) in &self.extra {
            extra.insert(k.clone(), v.clone());
        }
        Self {
            port_mappings: if !self.port_mappings.is_empty() {
                self.port_mappings.clone()
            } else {
                fallback.port_mappings.clone()
            },
            bandwidth: self
                .bandwidth
                .clone()
                .or_else(|| fallback.bandwidth.clone()),
            dns: self.dns.clone().or_else(|| fallback.dns.clone()),
            ips: if !self.ips.is_empty() {
                self.ips.clone()
            } else {
                fallback.ips.clone()
            },
            ip_ranges: if !self.ip_ranges.is_empty() {
                self.ip_ranges.clone()
            } else {
                fallback.ip_ranges.clone()
            },
            mac: self
                .mac
                .as_ref()
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| fallback.mac.as_ref().filter(|s| !s.is_empty()).cloned()),
            infiniband_guid: self
                .infiniband_guid
                .as_ref()
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| {
                    fallback
                        .infiniband_guid
                        .as_ref()
                        .filter(|s| !s.is_empty())
                        .cloned()
                }),
            extra,
        }
    }

    /// Filter runtime configuration values to include **only** keys for which
    /// `capabilities` declares `true` (CNI Conventions §RuntimeConfig).
    pub fn filter_for_capabilities(
        &self,
        capabilities: &BTreeMap<String, bool>,
    ) -> Result<Map<String, Value>, CniError> {
        let mut out = Map::new();

        if capabilities.get("portMappings").copied().unwrap_or(false)
            && !self.port_mappings.is_empty()
        {
            out.insert(
                "portMappings".to_string(),
                serde_json::to_value(&self.port_mappings)
                    .map_err(|e| CniError::json("serialize runtimeConfig.portMappings", e))?,
            );
        }

        if capabilities.get("bandwidth").copied().unwrap_or(false) {
            if let Some(bw) = &self.bandwidth {
                out.insert(
                    "bandwidth".to_string(),
                    serde_json::to_value(bw)
                        .map_err(|e| CniError::json("serialize runtimeConfig.bandwidth", e))?,
                );
            }
        }

        if capabilities.get("dns").copied().unwrap_or(false) {
            if let Some(dns) = &self.dns {
                out.insert(
                    "dns".to_string(),
                    serde_json::to_value(dns)
                        .map_err(|e| CniError::json("serialize runtimeConfig.dns", e))?,
                );
            }
        }

        if capabilities.get("ips").copied().unwrap_or(false) && !self.ips.is_empty() {
            out.insert(
                "ips".to_string(),
                serde_json::to_value(&self.ips)
                    .map_err(|e| CniError::json("serialize runtimeConfig.ips", e))?,
            );
        }

        if capabilities.get("ipRanges").copied().unwrap_or(false) && !self.ip_ranges.is_empty() {
            out.insert(
                "ipRanges".to_string(),
                serde_json::to_value(&self.ip_ranges)
                    .map_err(|e| CniError::json("serialize runtimeConfig.ipRanges", e))?,
            );
        }

        if capabilities.get("mac").copied().unwrap_or(false) {
            if let Some(mac) = &self.mac {
                if !mac.is_empty() {
                    out.insert("mac".to_string(), Value::String(mac.clone()));
                }
            }
        }

        if capabilities.get("infinibandGUID").copied().unwrap_or(false) {
            if let Some(guid) = &self.infiniband_guid {
                if !guid.is_empty() {
                    out.insert("infinibandGUID".to_string(), Value::String(guid.clone()));
                }
            }
        }

        for (cap, val) in &self.extra {
            if capabilities.get(cap).copied().unwrap_or(false) && !out.contains_key(cap) {
                out.insert(cap.clone(), val.clone());
            }
        }

        Ok(out)
    }
}

/// Kubernetes pod metadata encoded into `CNI_ARGS`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PodArgs {
    /// `K8S_POD_NAMESPACE`
    #[serde(default)]
    pub pod_namespace: String,
    /// `K8S_POD_NAME`
    #[serde(default)]
    pub pod_name: String,
    /// `K8S_POD_INFRA_CONTAINER_ID`
    #[serde(default)]
    pub pod_infra_container_id: String,
    /// `K8S_POD_UID`
    #[serde(default)]
    pub pod_uid: String,
    /// Additional arbitrary `key=value` entries appended to `CNI_ARGS`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

impl PodArgs {
    /// Reconstruct effective [`PodArgs`] preferring fields from `self`
    /// (journaled values) and falling back to `fallback` only when absent.
    pub fn merge_with_fallback(&self, fallback: &Self) -> Self {
        let mut extra = fallback.extra.clone();
        for (k, v) in &self.extra {
            extra.insert(k.clone(), v.clone());
        }
        Self {
            pod_namespace: if !self.pod_namespace.is_empty() {
                self.pod_namespace.clone()
            } else {
                fallback.pod_namespace.clone()
            },
            pod_name: if !self.pod_name.is_empty() {
                self.pod_name.clone()
            } else {
                fallback.pod_name.clone()
            },
            pod_infra_container_id: if !self.pod_infra_container_id.is_empty() {
                self.pod_infra_container_id.clone()
            } else {
                fallback.pod_infra_container_id.clone()
            },
            pod_uid: if !self.pod_uid.is_empty() {
                self.pod_uid.clone()
            } else {
                fallback.pod_uid.clone()
            },
            extra,
        }
    }

    /// Format `CNI_ARGS` (`IgnoreUnknown=1;K8S_POD_NAMESPACE=...;...`).
    pub fn to_cni_args(&self) -> Result<String, CniError> {
        let mut parts = Vec::with_capacity(5 + self.extra.len());
        parts.push("IgnoreUnknown=1".to_string());

        let known = [
            ("K8S_POD_NAMESPACE", self.pod_namespace.as_str()),
            ("K8S_POD_NAME", self.pod_name.as_str()),
            (
                "K8S_POD_INFRA_CONTAINER_ID",
                self.pod_infra_container_id.as_str(),
            ),
            ("K8S_POD_UID", self.pod_uid.as_str()),
        ];

        for (k, v) in known {
            if !v.is_empty() {
                validate_cni_arg_token(k, v)?;
                parts.push(format!("{k}={v}"));
            }
        }

        for (k, v) in &self.extra {
            validate_cni_arg_token(k, v)?;
            parts.push(format!("{k}={v}"));
        }

        Ok(parts.join(";"))
    }
}

fn validate_cni_arg_token(key: &str, value: &str) -> Result<(), CniError> {
    if key.is_empty() || key.contains(';') || key.contains('=') || key.contains('\0') {
        return Err(CniError::invalid_config(format!(
            "invalid CNI_ARGS key '{key}'"
        )));
    }
    if value.contains(';') || value.contains('=') || value.contains('\0') {
        return Err(CniError::invalid_config(format!(
            "invalid CNI_ARGS value for '{key}': contains ';', '=', or NUL"
        )));
    }
    Ok(())
}

/// One live attachment reported to plugins during CNI 1.1.0 `GC` via
/// `"cni.dev/valid-attachments"`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ValidAttachment {
    /// `CNI_CONTAINERID` passed to `ADD`.
    #[serde(rename = "containerID")]
    pub container_id: String,
    /// `CNI_IFNAME` passed to `ADD`.
    pub ifname: String,
}

/// Parameters identifying a sandbox network attachment for `ADD`, `DEL`, and `CHECK`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    /// Deterministic 64-hex `CNI_CONTAINERID` (see [`derive_container_id`]).
    pub container_id: String,
    /// Path to the pinned `nsfs` network namespace (may be empty on `DEL`).
    pub netns: PathBuf,
    /// Interface name inside the sandbox (typically `"eth0"`).
    pub ifname: String,
    /// Kubernetes pod arguments encoded into `CNI_ARGS`.
    #[serde(default)]
    pub pod_args: PodArgs,
    /// Capability-driven `runtimeConfig` inputs.
    #[serde(default)]
    pub runtime_config: RuntimeConfigInput,
}

impl Attachment {
    /// Create a new attachment with default interface name `"eth0"`.
    pub fn new(container_id: impl Into<String>, netns: impl Into<PathBuf>) -> Self {
        Self {
            container_id: container_id.into(),
            netns: netns.into(),
            ifname: "eth0".to_string(),
            pod_args: PodArgs::default(),
            runtime_config: RuntimeConfigInput::default(),
        }
    }

    /// Override the interface name inside the sandbox.
    pub fn with_ifname(mut self, ifname: impl Into<String>) -> Self {
        self.ifname = ifname.into();
        self
    }

    /// Set Kubernetes `CNI_ARGS` pod metadata.
    pub fn with_pod_args(mut self, pod_args: PodArgs) -> Self {
        self.pod_args = pod_args;
        self
    }

    /// Set capability-driven `runtimeConfig` inputs.
    pub fn with_runtime_config(mut self, runtime_config: RuntimeConfigInput) -> Self {
        self.runtime_config = runtime_config;
        self
    }

    /// Convert into a CNI 1.1.0 [`ValidAttachment`] descriptor.
    pub fn to_valid_attachment(&self) -> ValidAttachment {
        ValidAttachment {
            container_id: self.container_id.clone(),
            ifname: self.ifname.clone(),
        }
    }
}

/// Derive a deterministic 64-character lowercase hexadecimal `CNI_CONTAINERID`
/// via SHA-256 of `seed`.
///
/// Plugins such as Cilium, Calico, and `portmap` derive host veth names and
/// chain prefixes from `CNI_CONTAINERID`, expecting a stable hex string.
pub fn derive_container_id(seed: &str) -> String {
    let hash = sha256::digest(seed.as_bytes());
    sha256::hex_lower(&hash)
}

/// Derive a deterministic 64-hex `CNI_CONTAINERID` for a pod sandbox incarnation.
pub fn derive_sandbox_container_id(pod_uid: &str, attempt: u32) -> String {
    derive_container_id(&format!("rustkube:sandbox:{pod_uid}:{attempt}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_id_is_deterministic_64_hex() {
        let a = derive_sandbox_container_id("11111111-2222-3333-4444-555555555555", 0);
        let b = derive_sandbox_container_id("11111111-2222-3333-4444-555555555555", 0);
        let c = derive_sandbox_container_id("11111111-2222-3333-4444-555555555555", 1);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|ch| matches!(ch, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn dual_stack_pod_ips_respect_primary_family() {
        let res = CniResult {
            cni_version: "1.0.0".to_string(),
            interfaces: vec![
                Interface {
                    name: "cni0".to_string(),
                    ..Default::default()
                },
                Interface {
                    name: "veth1234".to_string(),
                    ..Default::default()
                },
                Interface {
                    name: "eth0".to_string(),
                    sandbox: "/run/netns/sb1".to_string(),
                    ..Default::default()
                },
            ],
            ips: vec![
                IpConfig {
                    address: "10.88.0.5/24".to_string(),
                    gateway: Some("10.88.0.1".to_string()),
                    interface: Some(2),
                    ..Default::default()
                },
                IpConfig {
                    address: "fd00:10:88::5/64".to_string(),
                    gateway: Some("fd00:10:88::1".to_string()),
                    interface: Some(2),
                    ..Default::default()
                },
                // Host-side IP must be ignored.
                IpConfig {
                    address: "10.88.0.1/24".to_string(),
                    gateway: None,
                    interface: Some(0),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let v4_first = res.pod_ips("eth0", false);
        assert_eq!(
            v4_first,
            vec![
                "10.88.0.5".parse::<IpAddr>().unwrap(),
                "fd00:10:88::5".parse::<IpAddr>().unwrap()
            ]
        );

        let v6_first = res.pod_ips("eth0", true);
        assert_eq!(
            v6_first,
            vec![
                "fd00:10:88::5".parse::<IpAddr>().unwrap(),
                "10.88.0.5".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn runtime_config_filters_by_capabilities() {
        let rc = RuntimeConfigInput {
            port_mappings: vec![PortMapping {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".to_string(),
                host_ip: String::new(),
            }],
            bandwidth: Some(BandwidthConfig {
                ingress_rate: 1_000_000,
                ingress_burst: 65_536,
                egress_rate: 2_000_000,
                egress_burst: 65_536,
            }),
            dns: Some(RuntimeDnsConfig {
                servers: vec!["10.96.0.10".to_string()],
                searches: vec!["default.svc.cluster.local".to_string()],
                options: vec!["ndots:5".to_string()],
            }),
            ips: vec!["10.88.0.99".to_string()],
            infiniband_guid: Some("00:02:c9:03:00:31:78:f2".to_string()),
            ..Default::default()
        };

        let mut caps = BTreeMap::new();
        caps.insert("portMappings".to_string(), true);
        caps.insert("bandwidth".to_string(), false);
        caps.insert("ips".to_string(), true);
        caps.insert("infinibandGUID".to_string(), true);

        let filtered = rc.filter_for_capabilities(&caps).unwrap();
        assert!(filtered.contains_key("portMappings"));
        assert!(filtered.contains_key("ips"));
        assert_eq!(
            filtered.get("infinibandGUID"),
            Some(&Value::String("00:02:c9:03:00:31:78:f2".to_string()))
        );
        assert!(!filtered.contains_key("bandwidth"));
        assert!(!filtered.contains_key("dns"));
    }

    #[test]
    fn pod_args_formatting_and_validation() {
        let args = PodArgs {
            pod_namespace: "default".to_string(),
            pod_name: "web-0".to_string(),
            pod_infra_container_id: "abcdef".to_string(),
            pod_uid: "uid-1".to_string(),
            extra: BTreeMap::new(),
        };
        assert_eq!(
            args.to_cni_args().unwrap(),
            "IgnoreUnknown=1;K8S_POD_NAMESPACE=default;K8S_POD_NAME=web-0;K8S_POD_INFRA_CONTAINER_ID=abcdef;K8S_POD_UID=uid-1"
        );

        let bad = PodArgs {
            pod_name: "bad;inject=1".to_string(),
            ..Default::default()
        };
        assert!(bad.to_cni_args().is_err());

        let bad_nul = PodArgs {
            pod_name: "bad\0nul".to_string(),
            ..Default::default()
        };
        assert!(bad_nul.to_cni_args().is_err());
    }

    /// F-280: stock 0.3.0 / 0.3.1 / 0.4.0 results (bridge + host-local, as
    /// flannel delegates) decode with their pod IP, interface index and
    /// `ips[].version` kept, and round-trip as `prevResult` unchanged.
    #[test]
    fn f280_v03x_v040_results_decode_and_chain_verbatim() {
        for v in ["0.3.0", "0.3.1", "0.4.0"] {
            let raw = format!(
                r#"{{"cniVersion":"{v}","interfaces":[{{"name":"cni0","mac":"aa:bb:cc:dd:ee:01"}},{{"name":"veth1","mac":"aa:bb:cc:dd:ee:02"}},{{"name":"eth0","mac":"aa:bb:cc:dd:ee:03","sandbox":"/var/run/netns/p1"}}],"ips":[{{"version":"4","interface":2,"address":"10.244.1.5/24","gateway":"10.244.1.1"}}],"routes":[{{"dst":"10.244.0.0/16"}},{{"dst":"0.0.0.0/0","gw":"10.244.1.1"}}],"dns":{{}}}}"#
            );
            let r = CniResult::from_plugin_stdout(raw.as_bytes()).unwrap();
            assert_eq!(r.cni_version, v);
            assert_eq!(
                r.pod_ips("eth0", false),
                vec!["10.244.1.5".parse::<IpAddr>().unwrap()],
                "{v}"
            );
            assert_eq!(r.ips[0].interface, Some(2));
            assert_eq!(r.routes.len(), 2);
            let prev = r.to_prev_result().unwrap();
            let want: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(prev["ips"], want["ips"], "{v}: ips[].version is passed on");
            assert_eq!(prev["interfaces"], want["interfaces"]);
            assert_eq!(prev["routes"], want["routes"]);
        }
    }

    /// F-280: a 0.1.0 / 0.2.0 result (`ip4` / `ip6`) decodes into `ips` /
    /// `routes` (pod IPs, the journal) and goes back to the 0.2.0 shape as a
    /// `prevResult`; one without an address cannot be converted (upstream).
    #[test]
    fn f280_v020_results_convert_both_ways() {
        for v in ["0.1.0", "0.2.0"] {
            let raw = format!(
                r#"{{"cniVersion":"{v}","ip4":{{"ip":"10.22.0.5/16","gateway":"10.22.0.1","routes":[{{"dst":"0.0.0.0/0"}}]}},"ip6":{{"ip":"fd00::5/64","routes":[{{"dst":"::/0","gw":"fd00::1"}}]}},"dns":{{"nameservers":["10.96.0.10"]}}}}"#
            );
            let r = CniResult::from_plugin_stdout(raw.as_bytes()).unwrap();
            assert_eq!(r.cni_version, v);
            assert_eq!(
                r.pod_ips("eth0", false),
                vec![
                    "10.22.0.5".parse::<IpAddr>().unwrap(),
                    "fd00::5".parse::<IpAddr>().unwrap()
                ],
                "{v}: a v020 result has no interfaces, so its IPs are the pod's"
            );
            assert_eq!(r.ips[0].gateway.as_deref(), Some("10.22.0.1"));
            assert_eq!(
                r.routes.iter().map(|x| x.dst.as_str()).collect::<Vec<_>>(),
                vec!["0.0.0.0/0", "::/0"]
            );
            assert!(r.extra.get("ip4").is_none() && r.extra.get("ip6").is_none());
            assert_eq!(r.dns.nameservers, vec!["10.96.0.10"]);
            let prev = r.to_prev_result().unwrap();
            let want: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(prev, want, "{v}: the prevResult is the plugin's own shape");
            // The journal's serde form round-trips.
            let back: CniResult =
                serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
            assert_eq!(back, r);
        }
        let none = CniResult::from_plugin_stdout(br#"{"cniVersion":"0.2.0","dns":{}}"#).unwrap();
        assert!(none.ips.is_empty());
        assert!(none.to_prev_result().is_err());
        assert!(
            CniResult::from_plugin_stdout(
                br#"{"cniVersion":"0.2.0","ip4":{"gateway":"10.0.0.1"}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn f280_supported_versions() {
        for v in CniVersion::SUPPORTED {
            assert!(v.is_supported());
            assert_eq!(v.to_string().parse::<CniVersion>().unwrap(), v);
            assert_eq!(v.has_v020_result(), v < CniVersion::V0_3_0);
            assert_eq!(v.del_gets_prev_result(), v >= CniVersion::V0_4_0);
        }
        for v in ["0.0.1", "0.3.2", "0.5.0", "1.0.1", "1.2.0", "2.0.0"] {
            assert!(!v.parse::<CniVersion>().unwrap().is_supported(), "{v}");
        }
        assert!(CniVersion::SUPPORTED.windows(2).all(|w| w[0] < w[1]));
    }
}
