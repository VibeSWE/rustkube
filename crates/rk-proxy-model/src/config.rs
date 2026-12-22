//! Proxy configuration, port validation, CIDR matching, and Tailscale coexistence invariants.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ModelError, ModelErrorKind};
use crate::types::IpFamily;

/// Default Kubernetes NodePort range start (inclusive).
pub const DEFAULT_NODE_PORT_MIN: u16 = 30_000;
/// Default Kubernetes NodePort range end (inclusive).
pub const DEFAULT_NODE_PORT_MAX: u16 = 32_767;

/// Default Tailscale L3 TUN interface name.
pub const DEFAULT_TAILSCALE_IFACE: &str = "tailscale0";
/// Default IPv4 TCP MSS for a 1280-byte Tailscale TUN MTU (`1280 - 20 IPv4 - 20 TCP`).
pub const DEFAULT_TAILSCALE_MSS_V4: u16 = 1240;
/// Default IPv6 TCP MSS for a 1280-byte Tailscale TUN MTU (`1280 - 40 IPv6 - 20 TCP`).
pub const DEFAULT_TAILSCALE_MSS_V6: u16 = 1220;

/// RustKube masquerade fwmark bit (bit 14: `0x0000_4000`, ADR-008 / ADR-023).
pub const RUSTKUBE_MASQ_MARK: u32 = 0x0000_4000;
/// RustKube masquerade fwmark mask (`0x0000_4000`).
pub const RUSTKUBE_MASQ_MASK: u32 = 0x0000_4000;
/// Tailscale reserved fwmark mask (bits 16..=23: `0x00ff_0000`, upstream `linuxfw.go`).
pub const TAILSCALE_RESERVED_MASK: u32 = 0x00ff_0000;

const _: () = assert!(
    (RUSTKUBE_MASQ_MASK & TAILSCALE_RESERVED_MASK) == 0,
    "RustKube fwmark mask must be strictly bit-disjoint from Tailscale's 0x00ff_0000"
);

/// IPv4 CIDR network (`addr/prefix_len`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

const _: () = assert!(core::mem::size_of::<Ipv4Cidr>() <= 8);

impl Ipv4Cidr {
    /// Constructs a canonical (masked) IPv4 CIDR.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, ModelError> {
        if prefix_len > 32 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidCidr,
                format!("IPv4 prefix length {prefix_len} exceeds 32"),
            ));
        }
        let mask = ipv4_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Canonical Tailscale IPv4 CGNAT range (`100.64.0.0/10`, RFC 6598).
    #[must_use]
    pub const fn tailscale_cgnat() -> Self {
        Self {
            network: Ipv4Addr::new(100, 64, 0, 0),
            prefix_len: 10,
        }
    }

    /// Network address (host bits zeroed).
    #[inline]
    #[must_use]
    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Prefix length (`0..=32`).
    #[inline]
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Network bitmask in host byte order.
    #[inline]
    #[must_use]
    pub const fn mask(&self) -> u32 {
        ipv4_mask(self.prefix_len)
    }

    /// Returns `true` if `ip` lies within this CIDR.
    #[inline]
    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask()) == u32::from(self.network)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// IPv6 CIDR network (`addr/prefix_len`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_len: u8,
}

const _: () = assert!(core::mem::size_of::<Ipv6Cidr>() <= 20);

impl Ipv6Cidr {
    /// Constructs a canonical (masked) IPv6 CIDR.
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, ModelError> {
        if prefix_len > 128 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidCidr,
                format!("IPv6 prefix length {prefix_len} exceeds 128"),
            ));
        }
        let mask = ipv6_mask(prefix_len);
        let network = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Canonical Tailscale IPv6 ULA range (`fd7a:115c:a1e0::/48`).
    #[must_use]
    pub const fn tailscale_ula() -> Self {
        Self {
            network: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
            prefix_len: 48,
        }
    }

    /// Network address (host bits zeroed).
    #[inline]
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// Prefix length (`0..=128`).
    #[inline]
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Network bitmask in host byte order.
    #[inline]
    #[must_use]
    pub const fn mask(&self) -> u128 {
        ipv6_mask(self.prefix_len)
    }

    /// Returns `true` if `ip` lies within this CIDR.
    #[inline]
    #[must_use]
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from(ip) & self.mask()) == u128::from(self.network)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Dual-stack IP CIDR network.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IpCidr {
    /// IPv4 CIDR.
    V4(Ipv4Cidr),
    /// IPv6 CIDR.
    V6(Ipv6Cidr),
}

impl IpCidr {
    /// Parses a CIDR string such as `"100.64.0.0/10"` or `"fd7a:115c:a1e0::/48"`.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        let Some((ip_str, prefix_str)) = s.trim().split_once('/') else {
            return Err(ModelError::new(
                ModelErrorKind::InvalidCidr,
                format!("CIDR {s:?} missing '/' prefix separator"),
            ));
        };
        let prefix_len: u8 = prefix_str.parse().map_err(|err| {
            ModelError::new(
                ModelErrorKind::InvalidCidr,
                format!("CIDR {s:?} has invalid prefix length {prefix_str:?}: {err}"),
            )
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|err| {
            ModelError::new(
                ModelErrorKind::InvalidCidr,
                format!("CIDR {s:?} has invalid IP address {ip_str:?}: {err}"),
            )
        })?;
        match ip {
            IpAddr::V4(v4) => Ok(Self::V4(Ipv4Cidr::new(v4, prefix_len)?)),
            IpAddr::V6(v6) => Ok(Self::V6(Ipv6Cidr::new(v6, prefix_len)?)),
        }
    }

    /// Returns `true` if `ip` belongs to the same family and lies inside this CIDR.
    #[inline]
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(cidr), IpAddr::V4(v4)) => cidr.contains(v4),
            (Self::V6(cidr), IpAddr::V6(v6)) => cidr.contains(v6),
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(c) => fmt::Display::fmt(c, f),
            Self::V6(c) => fmt::Display::fmt(c, f),
        }
    }
}

#[inline]
const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Tailscale coexistence settings enforced across `rk-proxy-model` and `rk-proxy-nft`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TailscaleConfig {
    /// Tailscale L3 TUN interface name (default `"tailscale0"`).
    pub interface: String,
    /// Tailscale IPv4 CGNAT range excluded from NodePort interception (`100.64.0.0/10`).
    pub cgnat_v4: Ipv4Cidr,
    /// Tailscale IPv6 ULA range excluded from NodePort interception (`fd7a:115c:a1e0::/48`).
    pub cgnat_v6: Ipv6Cidr,
    /// RustKube masquerade fwmark bit (must be bit-disjoint from `0x00ff_0000`).
    pub fwmark_masq_bit: u32,
    /// IPv4 SYN MSS clamp on `tailscale0` (`1240`).
    pub mss_v4: u16,
    /// IPv6 SYN MSS clamp on `tailscale0` (`1220`).
    pub mss_v6: u16,
    /// When `true` (default), exclude Tailscale CGNAT/ULA addresses from NodePort
    /// matching and NodePort bind lists so Tailscale rules never clash with RustKube NAT.
    pub exclude_cgnat_from_nodeport: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            interface: DEFAULT_TAILSCALE_IFACE.to_owned(),
            cgnat_v4: Ipv4Cidr::tailscale_cgnat(),
            cgnat_v6: Ipv6Cidr::tailscale_ula(),
            fwmark_masq_bit: RUSTKUBE_MASQ_MARK,
            mss_v4: DEFAULT_TAILSCALE_MSS_V4,
            mss_v6: DEFAULT_TAILSCALE_MSS_V6,
            exclude_cgnat_from_nodeport: true,
        }
    }
}

impl TailscaleConfig {
    /// Returns `true` if `ip` falls inside Tailscale's CGNAT IPv4 (`100.64.0.0/10`)
    /// or ULA IPv6 (`fd7a:115c:a1e0::/48`) address space.
    #[inline]
    #[must_use]
    pub fn is_tailscale_cgnat(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.cgnat_v4.contains(v4),
            IpAddr::V6(v6) => self.cgnat_v6.contains(v6),
        }
    }

    /// Validates Tailscale isolation invariants:
    /// * Interface name fits Linux `IFNAMSIZ - 1` (`1..=15` bytes, no NUL or `'/'`).
    /// * RustKube fwmark bit is non-zero and strictly bit-disjoint from Tailscale's `0x00ff_0000`.
    /// * MSS values are sane (`>= 536` for IPv4, `>= 1220` for IPv6).
    pub fn validate(&self) -> Result<(), ModelError> {
        let bytes = self.interface.as_bytes();
        if bytes.is_empty() || bytes.len() > 15 || bytes.contains(&0) || bytes.contains(&b'/') {
            return Err(ModelError::new(
                ModelErrorKind::InvalidTailscaleConfig,
                format!("invalid Tailscale interface name {:?}", self.interface),
            ));
        }
        if self.fwmark_masq_bit == 0 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidTailscaleConfig,
                "RustKube masquerade fwmark bit must be non-zero",
            ));
        }
        if (self.fwmark_masq_bit & TAILSCALE_RESERVED_MASK) != 0 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidTailscaleConfig,
                format!(
                    "RustKube fwmark 0x{:08x} overlaps Tailscale reserved mask 0x{:08x}",
                    self.fwmark_masq_bit, TAILSCALE_RESERVED_MASK
                ),
            ));
        }
        if self.mss_v4 < 536 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidTailscaleConfig,
                format!("IPv4 MSS {} is below RFC minimum 536", self.mss_v4),
            ));
        }
        if self.mss_v6 < 1220 {
            return Err(ModelError::new(
                ModelErrorKind::InvalidTailscaleConfig,
                format!("IPv6 MSS {} is below RFC minimum 1220", self.mss_v6),
            ));
        }
        Ok(())
    }
}

/// Configuration driving [`crate::ProxyState`] compilation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyConfig {
    /// Local Kubernetes Node name used to identify node-local endpoints for
    /// `externalTrafficPolicy: Local` and `internalTrafficPolicy: Local`.
    pub node_name: String,
    /// Optional topology zone (`topology.kubernetes.io/zone`) of this node for
    /// KEP-2433 `EndpointHints.forZones` Topology Aware Routing.
    pub node_zone: Option<String>,
    /// Allowed NodePort range `(min_inclusive, max_inclusive)` (default `30000..=32767`).
    pub node_port_range: (u16, u16),
    /// Optional explicit NodePort bind addresses. When empty, NodePorts match any
    /// local host address (`fib daddr type local`) excluding Tailscale CGNAT when configured.
    pub node_port_addresses: Vec<IpAddr>,
    /// A userspace proxy on this node serves TCP NodePorts dialed on `127.0.0.1` / `::1`,
    /// so the ruleset must leave those connections alone (a loopback source cannot be
    /// DNATed off the host without `route_localnet`).
    pub localhost_node_ports: bool,
    /// Cluster Pod CIDRs (used to classify pod-originated vs external traffic when needed).
    pub cluster_cidrs: Vec<IpCidr>,
    /// Tailscale coexistence settings (`tailscale0`, `100.64.0.0/10`, fwmark `0x4000`).
    pub tailscale: TailscaleConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            node_name: String::new(),
            node_zone: None,
            node_port_range: (DEFAULT_NODE_PORT_MIN, DEFAULT_NODE_PORT_MAX),
            node_port_addresses: Vec::new(),
            localhost_node_ports: false,
            cluster_cidrs: Vec::new(),
            tailscale: TailscaleConfig::default(),
        }
    }
}

impl ProxyConfig {
    /// Creates a [`ProxyConfig`] for `node_name` with standard defaults.
    #[must_use]
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            ..Self::default()
        }
    }

    /// Sets the local topology zone.
    #[must_use]
    pub fn with_node_zone(mut self, zone: impl Into<String>) -> Self {
        self.node_zone = Some(zone.into());
        self
    }

    /// Sets the allowed NodePort range `(min, max)` inclusive.
    #[must_use]
    pub const fn with_node_port_range(mut self, min: u16, max: u16) -> Self {
        self.node_port_range = (min, max);
        self
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), ModelError> {
        let (min, max) = self.node_port_range;
        if min == 0 || min > max {
            return Err(ModelError::new(
                ModelErrorKind::InvalidConfig,
                format!("invalid node_port_range ({min}, {max})"),
            ));
        }
        self.tailscale.validate()?;
        Ok(())
    }

    /// Validates a `ServicePort.nodePort` value against `self.node_port_range`.
    pub fn validate_node_port(&self, port: i32) -> Result<u16, ModelError> {
        let p = validate_port(port)?;
        let (min, max) = self.node_port_range;
        if p < min || p > max {
            return Err(ModelError::new(
                ModelErrorKind::InvalidNodePort,
                format!("nodePort {p} is outside configured range {min}..={max}"),
            ));
        }
        Ok(p)
    }

    /// The loopback address the userspace NodePort proxy listens on for `family`: `None`
    /// when it is off, or when `node_port_addresses` does not include that address.
    #[must_use]
    pub fn localhost_node_port_addr(&self, family: IpFamily) -> Option<IpAddr> {
        let ip = match family {
            IpFamily::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpFamily::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let wanted = self.localhost_node_ports
            && (self.node_port_addresses.is_empty() || self.node_port_addresses.contains(&ip));
        wanted.then_some(ip)
    }

    /// Returns filtered NodePort bind addresses, automatically excluding Tailscale
    /// CGNAT/ULA addresses when `tailscale.exclude_cgnat_from_nodeport` is enabled.
    #[must_use]
    pub fn effective_node_port_addresses(&self) -> Vec<IpAddr> {
        self.node_port_addresses
            .iter()
            .copied()
            .filter(|ip| {
                !(self.tailscale.exclude_cgnat_from_nodeport
                    && self.tailscale.is_tailscale_cgnat(*ip))
            })
            .collect()
    }
}

/// Validates a Kubernetes TCP/UDP/SCTP port number (`1..=65535`).
pub fn validate_port(port: i32) -> Result<u16, ModelError> {
    if !(1..=65_535).contains(&port) {
        return Err(ModelError::new(
            ModelErrorKind::InvalidPort,
            format!("port {port} is outside valid range 1..=65535"),
        ));
    }
    u16::try_from(port).map_err(|err| {
        ModelError::new(
            ModelErrorKind::InvalidPort,
            format!("port {port} conversion failed: {err}"),
        )
    })
}

/// Validates a container/service `hostPort` (`1..=65535`), optionally checking
/// non-overlap with the configured NodePort range.
pub fn validate_host_port(
    host_port: i32,
    node_port_range: Option<(u16, u16)>,
) -> Result<u16, ModelError> {
    let p = validate_port(host_port)?;
    if let Some((min, max)) = node_port_range {
        if p >= min && p <= max {
            return Err(ModelError::new(
                ModelErrorKind::InvalidNodePort,
                format!("hostPort {p} collides with NodePort range {min}..={max}"),
            ));
        }
    }
    Ok(p)
}
