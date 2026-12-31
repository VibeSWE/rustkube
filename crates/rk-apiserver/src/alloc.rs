//! Service ClusterIP / NodePort allocation (upstream service REST
//! `beginCreate` / `beginUpdate`, `strategy.go:dropTypeDependentFields`,
//! `storage/alloc.go:initIPFamilyFields`, `ipallocator`, and `portallocator`).
//!
//! Dynamic ClusterIP and NodePort allocations follow upstream's KEP-3070
//! static/dynamic band split (`ipallocator/bitmap.go:352-380`,
//! `portallocator/allocator.go:263-285`): dynamic allocation starts at a
//! random offset inside the upper band and only falls back to the reserved
//! lower static band (`10.96.0.1..=10.96.1.0` for `/12`; `30000..=30085` for
//! `30000-32767`) once the upper band is exhausted. The in-use sets are
//! rebuilt from the live services and the shared-storage reservations.
//! Allocation runs after the object's identity (`uid`, final `generateName`
//! name) is assigned and **before** validation (upstream `BeginCreate`).
//!
//! # One atomic commit
//!
//! Every allocated (or explicitly requested) ClusterIP — every
//! `spec.clusterIPs` entry, IPv4 **and** IPv6 (canonical text) —, NodePort
//! and `healthCheckNodePort` is reserved in shared storage under
//! [`SERVICE_IP_RESERVATIONS`] / [`NODE_PORT_RESERVATIONS`] with the owner
//! token `<namespace>/<uid>` ([`owner_token`]). The reservation changes of a
//! Service write ([`SvcPlan`]) are committed in the **same**
//! [`KvStore::batch_txn`] as the Service itself, each op carrying its own
//! [`ExpectRev`] precondition:
//!
//! * the Service key: `Absent` on create, `Exact(mod_rev)` on update/delete;
//! * every newly held value: `put(owner)` with `Absent` — or, on update,
//!   `Exact(mod_rev)` as observed for a value not held by the stored
//!   Service but already reserved under its own owner (a legacy orphan), so
//!   a concurrent reclaim of that reservation fails the batch;
//! * every released value still owned by the Service (by uid, or the legacy
//!   R3 `<namespace>/<name>` / R5 `v2:` formats): `delete` with
//!   `Exact(mod_rev)` as observed.
//!
//! So a Service and its reservations are always committed (or not) together:
//! a cancelled request, a queued Raft write applied late, `UncertainWrite`,
//! a crash or a concurrent pipeline can never leave a Service without its
//! reservations, a reservation without its Service, or one value reserved
//! twice. A conflicting batch is diagnosed by re-reading: a changed Service
//! is the usual `409` / `AlreadyExists` (or a retry for unconditional
//! writes), a lost **explicitly requested** value is a `422` at its field
//! path, and a lost **auto-allocated** value (or a moved old reservation)
//! re-allocates.
//!
//! On update the previously allocated `clusterIP(s)` / `nodePort`s /
//! `healthCheckNodePort` are carried over when omitted
//! (`patchAllocatedValues`), so the clusterIP immutability rules of
//! `ValidateServiceUpdate` apply to explicit changes only.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::ops::RangeInclusive;
use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use rk_api_core::Service;
use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldPath};
use rk_store_api::{BatchOp, ExpectRev, KvEntry, KvStore, Revision, StoreError, WriteOp};

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::{ApiPipeline, decode_stored};

/// Cluster-configured Service IP families (`--service-cluster-ip-range`).
///
/// Upstream `pkg/registry/core/service/storage/alloc.go:40-44`
/// (`Allocators.serviceIPAllocatorsByFamily` / `defaultServiceIPFamily`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClusterIpFamilies {
    /// Single-stack IPv4 cluster (default, matching [`DEFAULT_SERVICE_CIDR`]).
    #[default]
    SingleV4,
    /// Single-stack IPv6 cluster.
    SingleV6,
    /// Dual-stack cluster with IPv4 primary and IPv6 secondary.
    DualV4V6,
    /// Dual-stack cluster with IPv6 primary and IPv4 secondary.
    DualV6V4,
}

impl ClusterIpFamilies {
    /// Primary / default IP family of this cluster (`--service-cluster-ip-range[0]`).
    #[must_use]
    pub const fn default_family(self) -> &'static str {
        match self {
            Self::SingleV4 | Self::DualV4V6 => "IPv4",
            Self::SingleV6 | Self::DualV6V4 => "IPv6",
        }
    }

    /// Whether the cluster is configured for dual-stack Services.
    #[must_use]
    pub const fn is_dual_stack(self) -> bool {
        matches!(self, Self::DualV4V6 | Self::DualV6V4)
    }

    /// Whether `family` (`"IPv4"` / `"IPv6"`) is configured on this cluster.
    #[must_use]
    pub fn contains(self, family: &str) -> bool {
        match self {
            Self::SingleV4 => family == "IPv4",
            Self::SingleV6 => family == "IPv6",
            Self::DualV4V6 | Self::DualV6V4 => matches!(family, "IPv4" | "IPv6"),
        }
    }
}

/// Default `--service-cluster-ip-range` (`10.96.0.0/12`).
pub const DEFAULT_SERVICE_CIDR: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 96, 0, 0), 12);
/// Default IPv6 Service CIDR (`fd00::/112`) used when constructing a dual-stack
/// or IPv6-only [`ServiceAllocConfig`] from [`ClusterIpFamilies`] alone.
pub const DEFAULT_IPV6_SERVICE_CIDR: (Ipv6Addr, u8) =
    (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 112);
/// Default `--service-node-port-range`.
pub const NODE_PORT_RANGE: RangeInclusive<i32> = 30000..=32767;
/// Shared-storage ClusterIP reservations (`<prefix><canonical ip>` → owner
/// token; IPv4 and IPv6).
pub const SERVICE_IP_RESERVATIONS: &str = "/registry/ranges/serviceips/";
/// Shared-storage NodePort reservations (`<prefix><port>` → owner token).
pub const NODE_PORT_RESERVATIONS: &str = "/registry/ranges/servicenodeports/";
/// Re-allocation rounds after losing an auto-allocated value to a
/// concurrent reservation.
pub(crate) const ALLOC_ATTEMPTS: usize = 8;

/// An IPv4 or IPv6 Service ClusterIP CIDR block.
///
/// Upstream `pkg/registry/core/service/ipallocator/ipallocator.go:79-121,566-615`,
/// `pkg/controlplane/apiserver/options/options.go:364-384` (`ServiceIPRange`),
/// and `cmd/kube-apiserver/app/options/validation.go:36-84`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    /// IPv4 network (`addr` has host bits zero, `prefix` in `0..=32`).
    V4 {
        /// Masked network address.
        addr: Ipv4Addr,
        /// Prefix length (`0..=32`).
        prefix: u8,
    },
    /// IPv6 network (`addr` has host bits zero, `prefix` in `0..=128`).
    V6 {
        /// Masked network address.
        addr: Ipv6Addr,
        /// Prefix length (`0..=128`).
        prefix: u8,
    },
}

const _: () = assert!(core::mem::size_of::<IpCidr>() <= 24);

impl IpCidr {
    /// Constructs an IPv4 CIDR, rejecting prefix lengths `> 32` or non-zero host bits.
    ///
    /// # Errors
    /// Returns a human-readable validation message on invalid prefix or host bits.
    pub fn v4(addr: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!(
                "invalid IPv4 CIDR {addr}/{prefix}: prefix must be 0..=32"
            ));
        }
        let mask = if prefix == 0 {
            0_u32
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };
        let raw = u32::from(addr);
        if raw & !mask != 0 {
            return Err(format!(
                "invalid CIDR \"{addr}/{prefix}\": host bits set (did you mean {}/{prefix}?)",
                Ipv4Addr::from(raw & mask)
            ));
        }
        Ok(Self::V4 { addr, prefix })
    }

    /// Constructs an IPv6 CIDR, rejecting prefix lengths `> 128` or non-zero host bits.
    ///
    /// # Errors
    /// Returns a human-readable validation message on invalid prefix or host bits.
    pub fn v6(addr: Ipv6Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 128 {
            return Err(format!(
                "invalid IPv6 CIDR {addr}/{prefix}: prefix must be 0..=128"
            ));
        }
        let mask = if prefix == 0 {
            0_u128
        } else {
            u128::MAX << (128 - u32::from(prefix))
        };
        let raw = u128::from(addr);
        if raw & !mask != 0 {
            return Err(format!(
                "invalid CIDR \"{addr}/{prefix}\": host bits set (did you mean {}/{prefix}?)",
                Ipv6Addr::from(raw & mask)
            ));
        }
        Ok(Self::V6 { addr, prefix })
    }

    /// Default IPv4 Service CIDR (`10.96.0.0/12`).
    #[must_use]
    pub const fn default_v4() -> Self {
        Self::V4 {
            addr: DEFAULT_SERVICE_CIDR.0,
            prefix: DEFAULT_SERVICE_CIDR.1,
        }
    }

    /// Default IPv6 Service CIDR (`fd00::/112`).
    #[must_use]
    pub const fn default_v6() -> Self {
        Self::V6 {
            addr: DEFAULT_IPV6_SERVICE_CIDR.0,
            prefix: DEFAULT_IPV6_SERVICE_CIDR.1,
        }
    }

    /// `"IPv4"` or `"IPv6"`.
    #[must_use]
    pub const fn family(self) -> &'static str {
        match self {
            Self::V4 { .. } => "IPv4",
            Self::V6 { .. } => "IPv6",
        }
    }

    /// Whether this is an IPv4 CIDR.
    #[must_use]
    pub const fn is_ipv4(self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    /// Whether this is an IPv6 CIDR.
    #[must_use]
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    /// Number of host bits in this CIDR.
    #[must_use]
    pub const fn host_bits(self) -> u32 {
        match self {
            Self::V4 { prefix, .. } => 32 - prefix as u32,
            Self::V6 { prefix, .. } => 128 - prefix as u32,
        }
    }

    /// Total addresses in the CIDR (`2^host_bits`), capped at `u64::MAX`
    /// (upstream `netutil.RangeSize`).
    #[must_use]
    pub const fn range_size_capped(self) -> u64 {
        let hb = self.host_bits();
        if hb >= 64 { u64::MAX } else { 1_u64 << hb }
    }

    /// The network (`.0` / `::0`) address of this CIDR (returned by upstream
    /// dry-run `AllocateNext`, `ipallocator/ipallocator.go:241-245`).
    #[must_use]
    pub const fn network_ip(self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(addr),
            Self::V6 { addr, .. } => IpAddr::V6(addr),
        }
    }

    /// First usable host address (`network + 1`, skipping `.0` / `::0`,
    /// upstream `ipallocator/ipallocator.go:104-105`).
    #[must_use]
    pub fn first_host(self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(Ipv4Addr::from(u32::from(addr).wrapping_add(1))),
            Self::V6 { addr, .. } => IpAddr::V6(Ipv6Addr::from(u128::from(addr).wrapping_add(1))),
        }
    }

    /// Inclusive `(first_usable, usable_count)` as `u128` / `u64` (upstream
    /// `ipallocator/ipallocator.go:104-114,566-586`):
    /// - IPv4 skips network `.0` and broadcast `.255` (`2^hb - 2`);
    /// - IPv6 skips network `::0` and allows the all-ones address (`2^hb - 1`).
    #[must_use]
    pub fn usable_bounds(self) -> Option<(u128, u64)> {
        match self {
            Self::V4 { addr, prefix } => {
                if prefix >= 31 {
                    return None;
                }
                let count = (1_u64 << (32 - u32::from(prefix))) - 2;
                let lo = u128::from(u32::from(addr)) + 1;
                Some((lo, count))
            }
            Self::V6 { addr, prefix } => {
                if prefix >= 128 {
                    return None;
                }
                let hb = 128 - u32::from(prefix);
                let count = if hb >= 64 {
                    u64::MAX
                } else {
                    (1_u64 << hb) - 1
                };
                let lo = u128::from(addr) + 1;
                Some((lo, count))
            }
        }
    }

    /// Whether `ip` is a usable address inside this CIDR (matches family,
    /// excludes network address, and for IPv4 excludes broadcast).
    #[must_use]
    pub fn contains_usable(self, ip: IpAddr) -> bool {
        let Some((lo, count)) = self.usable_bounds() else {
            return false;
        };
        let hi = lo + u128::from(count - 1);
        match (self, ip) {
            (Self::V4 { .. }, IpAddr::V4(v4)) => {
                let v = u128::from(u32::from(v4));
                (lo..=hi).contains(&v)
            }
            (Self::V6 { .. }, IpAddr::V6(v6)) => {
                let v = u128::from(v6);
                (lo..=hi).contains(&v)
            }
            _ => false,
        }
    }

    /// Upstream KEP-3070 static-band offset for this CIDR
    /// (`pkg/registry/core/service/ipallocator/bitmap.go:356-380`).
    #[must_use]
    pub const fn range_offset(self) -> u32 {
        calculate_ip_range_offset_bits(self.host_bits())
    }

    /// Upstream validation for a primary Service CIDR
    /// (`pkg/controlplane/apiserver/options/options.go:364-384` `ServiceIPRange`
    /// and `pkg/registry/core/service/ipallocator/ipallocator.go:89-91`).
    ///
    /// # Errors
    /// Returns an error if an IPv6 prefix is `< 64` or if the CIDR holds fewer
    /// than 8 addresses (`prefix > 29` for IPv4, `prefix > 125` for IPv6).
    pub fn validate_primary(self) -> Result<(), String> {
        if let Self::V6 { prefix, .. } = self {
            if prefix < 64 {
                return Err(format!(
                    "shortest allowed prefix length for service CIDR is 64, got {prefix}"
                ));
            }
        }
        if self.range_size_capped() < 8 {
            return Err("the service cluster IP range must be at least 8 IP addresses".to_owned());
        }
        Ok(())
    }

    /// Upstream validation for a secondary Service CIDR
    /// (`pkg/registry/core/service/ipallocator/ipallocator.go:89-95`).
    ///
    /// # Errors
    /// Returns an error if an IPv6 prefix is `< 64` or the CIDR has no usable hosts.
    pub fn validate_secondary(self) -> Result<(), String> {
        if let Self::V6 { prefix, .. } = self {
            if prefix < 64 {
                return Err(format!(
                    "shortest allowed prefix length for service CIDR is 64, got {prefix}"
                ));
            }
        }
        if self.usable_bounds().is_none() {
            return Err(format!(
                "secondary service CIDR {self} must contain at least one usable IP address"
            ));
        }
        Ok(())
    }
}

/// IPv4 Service ClusterIP CIDR shorthand for single-stack IPv4 callers
/// (converted to [`IpCidr::V4`] by [`ApiPipeline::with_service_cidr`]).
///
/// Always network-aligned with at least two host addresses, so the
/// allocatable bounds never wrap.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ServiceCidr {
    base: u32,
    bits: u8,
}

const _: () = assert!(core::mem::size_of::<ServiceCidr>() <= 8);

impl ServiceCidr {
    /// [`DEFAULT_SERVICE_CIDR`].
    pub const DEFAULT: Self = match Self::new(DEFAULT_SERVICE_CIDR.0, DEFAULT_SERVICE_CIDR.1) {
        Some(cidr) => cidr,
        None => panic!("DEFAULT_SERVICE_CIDR is a valid service range"),
    };

    /// `addr/prefix`, or `None` unless `prefix <= 30` (two hosts besides the
    /// network and broadcast addresses) and `addr` is the network address.
    #[must_use]
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 30 {
            return None;
        }
        let base = addr.to_bits();
        let host_mask = if prefix == 0 {
            u32::MAX
        } else {
            (1_u32 << (32 - prefix as u32)) - 1
        };
        if base & host_mask != 0 {
            return None;
        }
        Some(Self { base, bits: prefix })
    }

    /// Converts this IPv4 CIDR into [`IpCidr::V4`].
    #[must_use]
    pub const fn to_ip_cidr(self) -> IpCidr {
        IpCidr::V4 {
            addr: Ipv4Addr::from_bits(self.base),
            prefix: self.bits,
        }
    }

    /// First and last allocatable address (network and broadcast skipped).
    #[cfg(test)]
    fn bounds(self) -> (u32, u32) {
        let host_mask = if self.bits == 0 {
            u32::MAX
        } else {
            (1_u32 << (32 - u32::from(self.bits))) - 1
        };
        (self.base + 1, (self.base | host_mask) - 1)
    }

    /// `ip` as an allocatable address of this range.
    #[cfg(test)]
    fn member(self, ip: &str) -> Option<u32> {
        let v = u32::from(ip.parse::<Ipv4Addr>().ok()?);
        let (lo, hi) = self.bounds();
        (lo..=hi).contains(&v).then_some(v)
    }
}

impl Default for ServiceCidr {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl core::fmt::Display for ServiceCidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.bits)
    }
}

impl core::fmt::Display for IpCidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::V6 { addr, prefix } => write!(f, "{addr}/{prefix}"),
        }
    }
}

impl core::str::FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (ip_str, bits_str) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR {s:?}: missing '/<prefix>'"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid CIDR {s:?}: {e}"))?;
        let prefix: u8 = bits_str
            .parse()
            .map_err(|e| format!("invalid CIDR {s:?}: invalid prefix length: {e}"))?;
        match ip {
            IpAddr::V4(addr) => Self::v4(addr, prefix),
            IpAddr::V6(addr) => Self::v6(addr, prefix),
        }
    }
}

/// Inclusive `--service-node-port-range` (upstream
/// `staging/src/k8s.io/apimachinery/pkg/util/net/port_range.go:27-149`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodePortRange {
    start: u16,
    end: u16,
}

const _: () = assert!(core::mem::size_of::<NodePortRange>() <= 4);

impl Default for NodePortRange {
    fn default() -> Self {
        Self {
            start: 30000,
            end: 32767,
        }
    }
}

impl NodePortRange {
    /// Constructs a validated inclusive NodePort range (`1 <= start <= end <= 65535`).
    ///
    /// # Errors
    /// Returns an error if `start == 0` or `end < start`.
    pub fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 {
            return Err("start port must be >= 1".to_owned());
        }
        if end < start {
            return Err(format!(
                "end port cannot be less than start port: {start}-{end}"
            ));
        }
        Ok(Self { start, end })
    }

    /// Lower bound (inclusive).
    #[must_use]
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Upper bound (inclusive).
    #[must_use]
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Number of ports in the range.
    #[must_use]
    pub const fn len(self) -> u32 {
        (self.end as u32) - (self.start as u32) + 1
    }

    /// Whether the range contains no ports (always `false` for valid ranges).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.end < self.start
    }

    /// Whether `port` lies inside `[start, end]`.
    #[must_use]
    pub fn contains(self, port: i32) -> bool {
        (i32::from(self.start)..=i32::from(self.end)).contains(&port)
    }

    /// Inclusive `i32` range for `rk_api_core::validation::ServiceValidationOptions`.
    #[must_use]
    pub const fn as_range_inclusive(self) -> RangeInclusive<i32> {
        (self.start as i32)..=(self.end as i32)
    }
}

impl core::fmt::Display for NodePortRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

/// Parses `"N"`, `"MIN-MAX"`, or `"MIN+OFFSET"` (inclusive at both ends),
/// matching upstream `staging/src/k8s.io/apimachinery/pkg/util/net/port_range.go:49-124`.
impl core::str::FromStr for NodePortRange {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("service node port range must not be empty".to_owned());
        }
        let has_hyphen = value.contains('-');
        let has_plus = value.contains('+');
        if has_hyphen && has_plus {
            return Err(format!("unable to parse port range: {value}"));
        }
        let (low, high): (i64, i64) = if let Some((a, b)) = value.split_once('-') {
            let low: i64 = a
                .parse()
                .map_err(|_err| format!("unable to parse port range: {value}"))?;
            let high: i64 = b
                .parse()
                .map_err(|_err| format!("unable to parse port range: {value}"))?;
            (low, high)
        } else if let Some((a, b)) = value.split_once('+') {
            let low: i64 = a
                .parse()
                .map_err(|_err| format!("unable to parse port range: {value}"))?;
            let offset: i64 = b
                .parse()
                .map_err(|_err| format!("unable to parse port range: {value}"))?;
            if offset < 0 {
                return Err(format!("unable to parse port range: {value}"));
            }
            (low, low.saturating_add(offset))
        } else {
            let port: i64 = value
                .parse()
                .map_err(|_err| format!("unable to parse port range: {value}"))?;
            (port, port)
        };
        if low < 1 || high < 1 {
            return Err(format!("the port range must be >= 1: {value}"));
        }
        if low > 65535 || high > 65535 {
            return Err(format!(
                "the port range cannot be greater than 65535: {value}"
            ));
        }
        if high < low {
            return Err(format!("end port cannot be less than start port: {value}"));
        }
        let start =
            u16::try_from(low).map_err(|_err| format!("unable to parse port range: {value}"))?;
        let end =
            u16::try_from(high).map_err(|_err| format!("unable to parse port range: {value}"))?;
        Self::new(start, end)
    }
}

/// Complete Service ClusterIP and NodePort allocator configuration
/// (`--service-cluster-ip-range` and `--service-node-port-range`).
///
/// Upstream `cmd/kube-apiserver/app/options/options.go:50-59`,
/// `completion.go:94-134`, and `validation.go:36-84`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAllocConfig {
    /// Primary Service ClusterIP CIDR (`--service-cluster-ip-range[0]`).
    pub primary_cidr: IpCidr,
    /// Optional secondary Service ClusterIP CIDR (`--service-cluster-ip-range[1]`),
    /// of the opposite IP family from `primary_cidr`.
    pub secondary_cidr: Option<IpCidr>,
    /// Inclusive NodePort range (`--service-node-port-range`).
    pub node_port_range: NodePortRange,
}

impl Default for ServiceAllocConfig {
    fn default() -> Self {
        Self {
            primary_cidr: IpCidr::default_v4(),
            secondary_cidr: None,
            node_port_range: NodePortRange::default(),
        }
    }
}

impl ServiceAllocConfig {
    /// Constructs a [`ServiceAllocConfig`] with default CIDRs for `families`.
    #[must_use]
    pub const fn from_families(families: ClusterIpFamilies) -> Self {
        let (primary_cidr, secondary_cidr) = match families {
            ClusterIpFamilies::SingleV4 => (IpCidr::default_v4(), None),
            ClusterIpFamilies::SingleV6 => (IpCidr::default_v6(), None),
            ClusterIpFamilies::DualV4V6 => (IpCidr::default_v4(), Some(IpCidr::default_v6())),
            ClusterIpFamilies::DualV6V4 => (IpCidr::default_v6(), Some(IpCidr::default_v4())),
        };
        Self {
            primary_cidr,
            secondary_cidr,
            node_port_range: NodePortRange {
                start: 30000,
                end: 32767,
            },
        }
    }

    /// Parses 1 or 2 comma-separated Service CIDRs following upstream
    /// `cmd/kube-apiserver/app/options/completion.go:94-134` and
    /// `validation.go:36-84`.
    ///
    /// # Errors
    /// Returns an error if empty, > 2 entries, invalid CIDR syntax, invalid
    /// CIDR size, or same-family pair.
    pub fn parse_service_cidrs(raw: &str) -> Result<(IpCidr, Option<IpCidr>), String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(
                "--service-cluster-ip-range must contain at least one valid cidr".to_owned(),
            );
        }
        let parts: Vec<&str> = raw.split(',').collect();
        if parts.len() > 2 {
            return Err(
                "--service-cluster-ip-range must not contain more than two entries".to_owned(),
            );
        }
        let Some(first_raw) = parts.first() else {
            return Err(
                "--service-cluster-ip-range must contain at least one valid cidr".to_owned(),
            );
        };
        let primary: IpCidr = first_raw
            .parse()
            .map_err(|e| format!("service-cluster-ip-range[0]: {e}"))?;
        primary.validate_primary()?;
        let secondary = if let Some(sec_raw) = parts.get(1) {
            let sec: IpCidr = sec_raw
                .parse()
                .map_err(|e| format!("service-cluster-ip-range[1]: {e}"))?;
            if primary.is_ipv4() == sec.is_ipv4() {
                return Err(
                    "--service-cluster-ip-range[0] and --service-cluster-ip-range[1] must be of different IP family"
                        .to_owned(),
                );
            }
            sec.validate_secondary()?;
            Some(sec)
        } else {
            None
        };
        Ok((primary, secondary))
    }

    /// Validates primary/secondary CIDRs and NodePort range.
    ///
    /// # Errors
    /// Returns a human-readable validation message if any field is invalid.
    pub fn validate(&self) -> Result<(), String> {
        self.primary_cidr.validate_primary()?;
        if let Some(sec) = self.secondary_cidr {
            if self.primary_cidr.is_ipv4() == sec.is_ipv4() {
                return Err(
                    "--service-cluster-ip-range[0] and --service-cluster-ip-range[1] must be of different IP family"
                        .to_owned(),
                );
            }
            sec.validate_secondary()?;
        }
        NodePortRange::new(self.node_port_range.start(), self.node_port_range.end())?;
        Ok(())
    }

    /// Derived [`ClusterIpFamilies`] for this configuration.
    #[must_use]
    pub const fn ip_families(&self) -> ClusterIpFamilies {
        match (self.primary_cidr, self.secondary_cidr) {
            (IpCidr::V4 { .. }, None | Some(IpCidr::V4 { .. })) => ClusterIpFamilies::SingleV4,
            (IpCidr::V6 { .. }, None | Some(IpCidr::V6 { .. })) => ClusterIpFamilies::SingleV6,
            (IpCidr::V4 { .. }, Some(IpCidr::V6 { .. })) => ClusterIpFamilies::DualV4V6,
            (IpCidr::V6 { .. }, Some(IpCidr::V4 { .. })) => ClusterIpFamilies::DualV6V4,
        }
    }

    /// Returns the configured CIDR for `family` (`"IPv4"` / `"IPv6"`), if any.
    #[must_use]
    pub fn cidr_for_family(&self, family: &str) -> Option<IpCidr> {
        if self.primary_cidr.family() == family {
            return Some(self.primary_cidr);
        }
        self.secondary_cidr.filter(|c| c.family() == family)
    }
}

/// Upstream `pkg/registry/core/service/ipallocator/bitmap.go:352-380`
/// (`calculateRangeOffset`): static-band offset for a CIDR with `host_bits`
/// host bits (`min(max(16, cidrSize / 16), 256)`, or `0` when `cidrSize <= 16`).
#[must_use]
pub const fn calculate_ip_range_offset_bits(host_bits: u32) -> u32 {
    const MIN: u32 = 16;
    const MAX: u32 = 256;
    const STEP: u32 = 16;
    // 2^12 / 16 = 256 == MAX.
    if host_bits >= 12 {
        return MAX;
    }
    let cidr_size: u32 = 1_u32 << host_bits;
    if cidr_size <= MIN {
        return 0;
    }
    let div = cidr_size / STEP;
    if div < MIN { MIN } else { div }
}

/// Upstream `pkg/registry/core/service/ipallocator/bitmap.go:352-380`
/// (`calculateRangeOffset`): static-band offset for an IPv4 Service CIDR of
/// `prefix_len` bits (`min(max(16, cidrSize / 16), 256)`, or `0` when
/// `cidrSize <= 16`). For `/12`, returns `256` (`10.96.0.1..=10.96.1.0`
/// reserved for static requests; dynamic allocations prefer `10.96.1.1+`).
#[must_use]
pub fn calculate_ip_range_offset(prefix_len: u8) -> u32 {
    if prefix_len >= 32 {
        return 0;
    }
    calculate_ip_range_offset_bits(32 - u32::from(prefix_len))
}

/// Upstream `pkg/registry/core/service/portallocator/allocator.go:263-285`
/// (`calculateRangeOffset`): static-band offset for a NodePort range of
/// `range_size` ports (`min(max(16, rangeSize / 32), 128)`, or `0` when
/// `rangeSize <= 16`). For `30000-32767` (size 2768), returns `86`
/// (`30000..=30085` reserved for static requests; dynamic allocations prefer
/// `30086..=32767`).
#[must_use]
pub fn calculate_port_range_offset(range_size: u32) -> u32 {
    const MIN: u32 = 16;
    const MAX: u32 = 128;
    const STEP: u32 = 32;
    if range_size <= MIN {
        return 0;
    }
    (range_size / STEP).clamp(MIN, MAX)
}

/// Upstream `pkg/registry/core/service/strategy.go:320-325` and
/// `pkg/registry/core/service/storage/storage.go:616-621` (`needsClusterIP`):
/// any non-`ExternalName` Service uses the `clusterIP`/`clusterIPs` fields
/// (including headless `"None"`).
fn svc_uses_cluster_ip_field(s: &Service) -> bool {
    s.spec.type_ != "ExternalName"
}

/// Whether `s` needs an actual IP address allocated (non-`ExternalName` and
/// not headless `"None"`).
fn needs_cluster_ip_alloc(s: &Service) -> bool {
    s.spec.type_ != "ExternalName" && s.spec.cluster_ip != "None"
}

/// Upstream `pkg/registry/core/service/strategy.go:348-353` (`needsNodePort`
/// for `dropTypeDependentFields`): `NodePort` or `LoadBalancer` (even when
/// `allocateLoadBalancerNodePorts` is `false`, existing NodePorts are allowed).
fn svc_allows_node_ports(s: &Service) -> bool {
    matches!(s.spec.type_.as_str(), "NodePort" | "LoadBalancer")
}

/// Upstream `pkg/registry/core/service/storage/storage.go:623-632`
/// (`needsNodePort` for `patchAllocatedValues` / automatic allocation).
fn needs_node_ports(s: &Service) -> bool {
    match s.spec.type_.as_str() {
        "NodePort" => true,
        "LoadBalancer" => s.spec.allocate_load_balancer_node_ports != Some(false),
        _ => false,
    }
}

fn needs_hc_port(s: &Service) -> bool {
    s.spec.type_ == "LoadBalancer" && s.spec.external_traffic_policy == "Local"
}

/// SplitMix64 PRNG seeded from [`SystemRandom`] for randomized band scans
/// (upstream `ipallocator/ipallocator.go:257-286` and
/// `allocator/bitmap.go:238-262`).
struct AllocRng(u64);

impl AllocRng {
    fn from_system() -> Self {
        let mut b = [0_u8; 8];
        let s = if SystemRandom::new().fill(&mut b).is_ok() {
            u64::from_le_bytes(b)
        } else {
            0
        };
        Self(if s == 0 { 0x9e37_79b9_7f4a_7c15 } else { s })
    }

    #[cfg(test)]
    const fn from_seed(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bounded_u64(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        self.next_u64() % bound
    }
}

/// Randomized two-band search over `[lo, lo + count - 1]` (overflow-safe up to
/// `count == u64::MAX`, covering IPv6 `/64` CIDRs as well as IPv4 CIDRs and
/// NodePort ranges): scans the upper dynamic band `[lo + offset, lo + count - 1]`
/// from a random starting point first, wrapping around, and falls back to the
/// lower static-reserved band `[lo, lo + offset - 1]` only if the upper band is
/// completely full.
///
/// Matches upstream `pkg/registry/core/service/ipallocator/ipallocator.go:253-289`
/// and `pkg/registry/core/service/allocator/bitmap.go:238-262`.
fn find_free_u128_with_offset(
    lo: u128,
    count: u64,
    offset: u32,
    rng: &mut AllocRng,
    is_used: impl Fn(u128) -> bool,
) -> Option<u128> {
    if count == 0 {
        return None;
    }
    let offset = if u64::from(offset) < count {
        u64::from(offset)
    } else {
        0
    };
    let upper_len = count - offset;
    if upper_len > 0 {
        let start = rng.next_bounded_u64(upper_len);
        let base = lo + u128::from(offset);
        let tail = upper_len - start;
        for i in 0..upper_len {
            let rel = if i < tail { start + i } else { i - tail };
            let candidate = base + u128::from(rel);
            if !is_used(candidate) {
                return Some(candidate);
            }
        }
    }
    if offset > 0 {
        let start = rng.next_bounded_u64(offset);
        let tail = offset - start;
        for i in 0..offset {
            let rel = if i < tail { start + i } else { i - tail };
            let candidate = lo + u128::from(rel);
            if !is_used(candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Randomized two-band search over inclusive `u32` range `[lo, hi]`.
fn find_free_with_offset(
    lo: u32,
    hi: u32,
    offset: u32,
    rng: &mut AllocRng,
    is_used: impl Fn(u32) -> bool,
) -> Option<u32> {
    if lo > hi {
        return None;
    }
    let count = u64::from(hi) - u64::from(lo) + 1;
    let found = find_free_u128_with_offset(u128::from(lo), count, offset, rng, |c| {
        u32::try_from(c).is_ok_and(&is_used)
    })?;
    u32::try_from(found).ok()
}

/// Compact bitset over a contiguous `u32` range `[lo, lo + count)` (e.g., an
/// IPv4 `/16` = 65,536 bits = 8 KiB, or the default NodePort range
/// `30000..=32767` = 2,768 bits = 352 B).
#[derive(Clone, Debug, Default)]
struct BitRange {
    lo: u32,
    count: u32,
    words: Vec<u64>,
}

impl BitRange {
    fn new(lo: u32, count: u32) -> Self {
        let n_words = (count as usize).div_ceil(64);
        Self {
            lo,
            count,
            words: vec![0u64; n_words],
        }
    }

    #[inline]
    fn idx(&self, v: u32) -> Option<(usize, u64)> {
        let off = v.checked_sub(self.lo)?;
        if off >= self.count {
            return None;
        }
        let i = (off as usize) >> 6;
        let bit = 1u64 << (off & 63);
        Some((i, bit))
    }

    #[inline]
    fn contains(&self, v: u32) -> Option<bool> {
        let (i, bit) = self.idx(v)?;
        Some(self.words.get(i).is_some_and(|w| (*w & bit) != 0))
    }

    #[inline]
    fn set(&mut self, v: u32) -> Option<bool> {
        let (i, bit) = self.idx(v)?;
        let w = self.words.get_mut(i)?;
        let was = (*w & bit) != 0;
        *w |= bit;
        Some(!was)
    }

    #[inline]
    fn clear(&mut self, v: u32) -> Option<bool> {
        let (i, bit) = self.idx(v)?;
        let w = self.words.get_mut(i)?;
        let was = (*w & bit) != 0;
        *w &= !bit;
        Some(was)
    }
}

/// Maximum usable IPv4 addresses backed by an inline dense bitmap (`/16` =
/// 8 KiB). Larger CIDRs (e.g. default `/12`) use `v4_overflow` (`BTreeSet<u32>`)
/// which stays O(live services) in RAM rather than allocating 128 KiB.
const MAX_V4_BITMAP_COUNT: u32 = 65_536;

/// Incremental in-memory index of allocated Service ClusterIPs and NodePorts.
///
/// Seeded lazily on the first Service allocation, updated in O(1) on every
/// committed Service create/update/delete, and re-synchronized automatically
/// on range-full or CAS race so multi-apiserver setups stay 100% consistent
/// without scanning every Service on every write.
#[derive(Debug)]
pub(crate) struct ServiceAllocIndex {
    seeded: bool,
    synced_rev: Revision,
    v4_bitmap: Option<BitRange>,
    v4_overflow: BTreeSet<u32>,
    v6: BTreeSet<Ipv6Addr>,
    port_bitmap: Option<BitRange>,
    port_overflow: BTreeSet<i32>,
    /// Keys held at seed time by pre-reservation legacy Services that had no
    /// corresponding reservation entry in storage.
    legacy_unreserved: BTreeSet<String>,
}

impl Default for ServiceAllocIndex {
    fn default() -> Self {
        Self {
            seeded: false,
            synced_rev: Revision(0),
            v4_bitmap: None,
            v4_overflow: BTreeSet::new(),
            v6: BTreeSet::new(),
            port_bitmap: None,
            port_overflow: BTreeSet::new(),
            legacy_unreserved: BTreeSet::new(),
        }
    }
}

impl ServiceAllocIndex {
    fn reset_for_config(&mut self, cfg: &ServiceAllocConfig) {
        self.v4_bitmap = [Some(cfg.primary_cidr), cfg.secondary_cidr]
            .into_iter()
            .flatten()
            .find_map(|c| match c {
                IpCidr::V4 { .. } => c.usable_bounds().and_then(|(lo, count)| {
                    if count <= u64::from(MAX_V4_BITMAP_COUNT) {
                        Some(BitRange::new(
                            u32::try_from(lo).ok()?,
                            u32::try_from(count).ok()?,
                        ))
                    } else {
                        None
                    }
                }),
                IpCidr::V6 { .. } => None,
            });
        self.v4_overflow.clear();
        self.v6.clear();
        let port_lo = u32::from(cfg.node_port_range.start());
        let port_count = cfg.node_port_range.len();
        self.port_bitmap = (port_count > 0).then(|| BitRange::new(port_lo, port_count));
        self.port_overflow.clear();
        self.legacy_unreserved.clear();
        self.seeded = false;
        self.synced_rev = Revision(0);
    }

    fn contains_v4(&self, ip: u32) -> bool {
        if let Some(bm) = &self.v4_bitmap {
            if let Some(hit) = bm.contains(ip) {
                return hit;
            }
        }
        self.v4_overflow.contains(&ip)
    }

    fn insert_v4(&mut self, ip: u32) {
        if let Some(bm) = &mut self.v4_bitmap {
            if bm.set(ip).is_some() {
                return;
            }
        }
        self.v4_overflow.insert(ip);
    }

    fn remove_v4(&mut self, ip: u32) {
        if let Some(bm) = &mut self.v4_bitmap {
            if bm.clear(ip).is_some() {
                return;
            }
        }
        self.v4_overflow.remove(&ip);
    }

    fn contains_v6(&self, ip: &Ipv6Addr) -> bool {
        self.v6.contains(ip)
    }

    fn insert_v6(&mut self, ip: Ipv6Addr) {
        self.v6.insert(ip);
    }

    fn remove_v6(&mut self, ip: &Ipv6Addr) {
        self.v6.remove(ip);
    }

    fn contains_port(&self, p: i32) -> bool {
        if let (Some(bm), Ok(pu)) = (&self.port_bitmap, u32::try_from(p)) {
            if let Some(hit) = bm.contains(pu) {
                return hit;
            }
        }
        self.port_overflow.contains(&p)
    }

    fn insert_port(&mut self, p: i32) {
        if let (Some(bm), Ok(pu)) = (&mut self.port_bitmap, u32::try_from(p)) {
            if bm.set(pu).is_some() {
                return;
            }
        }
        self.port_overflow.insert(p);
    }

    fn remove_port(&mut self, p: i32) {
        if let (Some(bm), Ok(pu)) = (&mut self.port_bitmap, u32::try_from(p)) {
            if bm.clear(pu).is_some() {
                return;
            }
        }
        self.port_overflow.remove(&p);
    }

    fn add_key(&mut self, key: &str) {
        if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
            match ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => self.insert_v4(u32::from(a)),
                Ok(IpAddr::V6(a)) => self.insert_v6(a),
                Err(_) => {}
            }
        } else if let Some(p) = key.strip_prefix(NODE_PORT_RESERVATIONS) {
            if let Ok(p) = p.parse::<i32>() {
                self.insert_port(p);
            }
        }
    }

    fn remove_key(&mut self, key: &str) {
        if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
            match ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => self.remove_v4(u32::from(a)),
                Ok(IpAddr::V6(a)) => self.remove_v6(&a),
                Err(_) => {}
            }
        } else if let Some(p) = key.strip_prefix(NODE_PORT_RESERVATIONS) {
            if let Ok(p) = p.parse::<i32>() {
                self.remove_port(p);
            }
        }
    }

    fn add_service(&mut self, s: &Service) {
        if needs_cluster_ip_alloc(s) {
            for ip in s.spec.cluster_ips.iter().chain([&s.spec.cluster_ip]) {
                match ip.parse::<IpAddr>() {
                    Ok(IpAddr::V4(a)) => self.insert_v4(u32::from(a)),
                    Ok(IpAddr::V6(a)) => self.insert_v6(a),
                    Err(_) => {}
                }
            }
        }
        if svc_allows_node_ports(s) {
            for p in &s.spec.ports {
                if p.node_port > 0 {
                    self.insert_port(p.node_port);
                }
            }
        }
        if needs_hc_port(s) && s.spec.health_check_node_port > 0 {
            self.insert_port(s.spec.health_check_node_port);
        }
    }
}

/// Addresses and ports held by live services, optionally borrowing a shared
/// [`ServiceAllocIndex`] with a tiny per-call overlay (zero 8 KiB bitmap
/// clones per allocation).
#[derive(Debug, Default)]
struct InUse<'a> {
    base: Option<&'a ServiceAllocIndex>,
    ips: BTreeSet<u32>,
    removed_ips: BTreeSet<u32>,
    ips6: BTreeSet<Ipv6Addr>,
    removed_ips6: BTreeSet<Ipv6Addr>,
    ports: BTreeSet<i32>,
    removed_ports: BTreeSet<i32>,
}

impl<'a> InUse<'a> {
    fn with_base(base: &'a ServiceAllocIndex) -> Self {
        Self {
            base: Some(base),
            ..Self::default()
        }
    }

    #[inline]
    fn contains_v4(&self, ip: u32) -> bool {
        if self.ips.contains(&ip) {
            return true;
        }
        if self.removed_ips.contains(&ip) {
            return false;
        }
        self.base.is_some_and(|b| b.contains_v4(ip))
    }

    #[inline]
    fn contains_v6(&self, ip: &Ipv6Addr) -> bool {
        if self.ips6.contains(ip) {
            return true;
        }
        if self.removed_ips6.contains(ip) {
            return false;
        }
        self.base.is_some_and(|b| b.contains_v6(ip))
    }

    #[inline]
    fn contains_port(&self, p: i32) -> bool {
        if self.ports.contains(&p) {
            return true;
        }
        if self.removed_ports.contains(&p) {
            return false;
        }
        self.base.is_some_and(|b| b.contains_port(p))
    }

    /// Marks `port` used; `false` when it already was.
    fn insert_port(&mut self, port: i32) -> bool {
        if self.contains_port(port) {
            return false;
        }
        self.removed_ports.remove(&port);
        self.ports.insert(port);
        true
    }

    /// Marks `ip` used; `false` when it already was.
    fn take_ip(&mut self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => {
                let v = u32::from(a);
                if self.contains_v4(v) {
                    return false;
                }
                self.removed_ips.remove(&v);
                self.ips.insert(v);
                true
            }
            IpAddr::V6(a) => {
                if self.contains_v6(&a) {
                    return false;
                }
                self.removed_ips6.remove(&a);
                self.ips6.insert(a);
                true
            }
        }
    }

    /// Removes `ip` from the in-use set (used for rollback on partial dual-stack
    /// allocation failure, upstream `pkg/registry/core/service/storage/alloc.go:313-325`).
    fn release_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => {
                let v = u32::from(a);
                self.ips.remove(&v);
                if self.base.is_some_and(|b| b.contains_v4(v)) {
                    self.removed_ips.insert(v);
                }
            }
            IpAddr::V6(a) => {
                self.ips6.remove(&a);
                if self.base.is_some_and(|b| b.contains_v6(&a)) {
                    self.removed_ips6.insert(a);
                }
            }
        }
    }

    #[cfg(test)]
    fn add(&mut self, s: &Service) {
        if needs_cluster_ip_alloc(s) {
            for ip in s.spec.cluster_ips.iter().chain([&s.spec.cluster_ip]) {
                if let Ok(a) = ip.parse::<IpAddr>() {
                    self.take_ip(a);
                }
            }
        }
        if svc_allows_node_ports(s) {
            for p in &s.spec.ports {
                if p.node_port > 0 {
                    self.insert_port(p.node_port);
                }
            }
        }
        if needs_hc_port(s) && s.spec.health_check_node_port > 0 {
            self.insert_port(s.spec.health_check_node_port);
        }
    }

    fn release_key(&mut self, key: &str) {
        if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
            if let Ok(a) = ip.parse::<IpAddr>() {
                self.release_ip(a);
            }
        } else if let Some(p) = key.strip_prefix(NODE_PORT_RESERVATIONS) {
            if let Ok(p) = p.parse::<i32>() {
                self.ports.remove(&p);
                if self.base.is_some_and(|b| b.contains_port(p)) {
                    self.removed_ports.insert(p);
                }
            }
        }
    }

    fn next_ip_for_cidr(&mut self, cidr: IpCidr, rng: &mut AllocRng) -> Option<IpAddr> {
        let (lo, count) = cidr.usable_bounds()?;
        let offset = cidr.range_offset();
        match cidr {
            IpCidr::V4 { .. } => {
                let v = find_free_u128_with_offset(lo, count, offset, rng, |cand| {
                    u32::try_from(cand).is_ok_and(|ip| self.contains_v4(ip))
                })?;
                let v4 = u32::try_from(v).ok()?;
                self.removed_ips.remove(&v4);
                self.ips.insert(v4);
                Some(IpAddr::V4(Ipv4Addr::from(v4)))
            }
            IpCidr::V6 { .. } => {
                let v = find_free_u128_with_offset(lo, count, offset, rng, |cand| {
                    self.contains_v6(&Ipv6Addr::from(cand))
                })?;
                let v6 = Ipv6Addr::from(v);
                self.removed_ips6.remove(&v6);
                self.ips6.insert(v6);
                Some(IpAddr::V6(v6))
            }
        }
    }

    fn next_port(&mut self, range: NodePortRange, rng: &mut AllocRng) -> Option<i32> {
        let (lo, hi) = (u32::from(range.start()), u32::from(range.end()));
        let offset = calculate_port_range_offset(range.len());
        let v = find_free_with_offset(lo, hi, offset, rng, |cand| {
            i32::try_from(cand).is_ok_and(|p| self.contains_port(p))
        })?;
        let p = i32::try_from(v).ok()?;
        self.removed_ports.remove(&p);
        self.ports.insert(p);
        Some(p)
    }
}

fn spec() -> FieldPath {
    FieldPath::new("spec")
}

/// IP family of a stored `clusterIP`, which may predate the strict IP rules:
/// leading zeros are tolerated and an IPv4-mapped IPv6 address is IPv4, as in
/// upstream's `netutils.ParseIPSloppy` / `IsIPv6`.
fn service_ip_family(ip: &str) -> Option<&'static str> {
    match rk_api_meta::validation::parse_ip_sloppy(ip)?.to_canonical() {
        IpAddr::V4(_) => Some("IPv4"),
        IpAddr::V6(_) => Some("IPv6"),
    }
}

/// Upstream `pkg/registry/core/service/storage/storage.go:227-326`
/// (`defaultOnRead` / `defaultOnReadService`): decorates a stored Service on
/// read (`GET`, `LIST`, `WATCH`, `DELETE`) and before update (`beginUpdate`,
/// `storage.go:378`) so `clusterIPs`, `ipFamilies`, and `ipFamilyPolicy` are
/// always populated consistently with the cluster's configured IP families.
pub(crate) fn default_on_read_service(svc: &mut Service, families: ClusterIpFamilies) {
    normalize_cluster_ips(svc, None);
    if svc_uses_cluster_ip_field(svc) && svc.spec.ip_families.is_empty() {
        let primary = families.default_family();
        let other = if primary == "IPv4" { "IPv6" } else { "IPv4" };
        if svc.spec.cluster_ip == "None" {
            let selectorless = svc.spec.selector.as_ref().is_none_or(BTreeMap::is_empty);
            if selectorless {
                svc.spec.ip_family_policy = Some("RequireDualStack".to_owned());
                svc.spec.ip_families = vec![primary.to_owned(), other.to_owned()];
            } else {
                svc.spec.ip_family_policy = Some("SingleStack".to_owned());
                svc.spec.ip_families = vec![primary.to_owned()];
            }
        } else if !svc.spec.cluster_ips.is_empty() {
            svc.spec.ip_families = svc
                .spec
                .cluster_ips
                .iter()
                .map(|ip| {
                    if service_ip_family(ip) == Some("IPv6") {
                        "IPv6".to_owned()
                    } else {
                        "IPv4".to_owned()
                    }
                })
                .collect();
            if svc.spec.ip_families.len() == 1 {
                svc.spec.ip_family_policy = Some("SingleStack".to_owned());
            } else if svc.spec.ip_families.len() == 2 {
                svc.spec.ip_family_policy = Some("RequireDualStack".to_owned());
            }
        }
    }
    if svc.spec.type_ == "ExternalName" {
        svc.spec.internal_traffic_policy = None;
    }
}

/// Upstream `pkg/registry/core/service/storage/storage.go:493-554`
/// (`normalizeClusterIPs`): keeps singular `clusterIP` and plural
/// `clusterIPs` in sync before allocation and validation.
pub fn normalize_cluster_ips(new: &mut Service, old: Option<&Service>) {
    let Some(old) = old else {
        if !new.spec.cluster_ip.is_empty() && new.spec.cluster_ips.is_empty() {
            new.spec.cluster_ips = vec![new.spec.cluster_ip.clone()];
        }
        return;
    };
    if !old.spec.cluster_ips.is_empty()
        && new.spec.cluster_ips.is_empty()
        && old.spec.cluster_ip == new.spec.cluster_ip
    {
        new.spec.cluster_ips.clone_from(&old.spec.cluster_ips);
    }
    if old.spec.cluster_ip != new.spec.cluster_ip {
        if !old.spec.cluster_ip.is_empty() && new.spec.cluster_ip.is_empty() {
            if old.spec.cluster_ips == new.spec.cluster_ips {
                new.spec.cluster_ips.clear();
            }
        } else if old.spec.cluster_ips == new.spec.cluster_ips {
            new.spec.cluster_ips = vec![new.spec.cluster_ip.clone()];
        }
    }
}

/// Upstream `pkg/registry/core/service/storage/storage.go:560-614`
/// (`patchAllocatedValues`): carries allocated values of `old` into `new`
/// when the client omitted them (including headless `clusterIP: "None"`).
pub fn patch_allocated_values(new: &mut Service, old: &Service) {
    if svc_uses_cluster_ip_field(old) && svc_uses_cluster_ip_field(new) {
        if new.spec.cluster_ip.is_empty() {
            new.spec.cluster_ip.clone_from(&old.spec.cluster_ip);
        }
        if new.spec.cluster_ips.is_empty() && !old.spec.cluster_ips.is_empty() {
            new.spec.cluster_ips.clone_from(&old.spec.cluster_ips);
        }
    }
    if needs_node_ports(old) && needs_node_ports(new) {
        let old_nps: BTreeSet<i32> = old
            .spec
            .ports
            .iter()
            .map(|p| p.node_port)
            .filter(|&n| n != 0)
            .collect();
        let new_nps: BTreeSet<i32> = new
            .spec
            .ports
            .iter()
            .map(|p| p.node_port)
            .filter(|&n| n != 0)
            .collect();
        let used: BTreeSet<i32> = old_nps.intersection(&new_nps).copied().collect();
        let mut by_name: BTreeMap<&str, i32> = BTreeMap::new();
        for p in &old.spec.ports {
            by_name.insert(p.name.as_str(), p.node_port);
        }
        for p in &mut new.spec.ports {
            if p.node_port == 0 {
                if let Some(&old_val) = by_name.get(p.name.as_str()) {
                    if old_val != 0 && !used.contains(&old_val) {
                        p.node_port = old_val;
                    }
                }
            }
        }
    }
    if needs_hc_port(old) && needs_hc_port(new) && new.spec.health_check_node_port == 0 {
        new.spec.health_check_node_port = old.spec.health_check_node_port;
    }
}

/// Upstream `pkg/registry/core/service/strategy.go:355-373` (`sameNodePorts`):
/// `true` when `new` introduces no net-new non-zero `nodePort` relative to `old`.
fn same_node_ports(old: &Service, new: &Service) -> bool {
    let old_ports: BTreeSet<i32> = old
        .spec
        .ports
        .iter()
        .map(|p| p.node_port)
        .filter(|&n| n != 0)
        .collect();
    new.spec
        .ports
        .iter()
        .map(|p| p.node_port)
        .filter(|&n| n != 0)
        .all(|n| old_ports.contains(&n))
}

/// Upstream `pkg/registry/core/service/strategy.go:245-322`
/// (`dropTypeDependentFields`): clears type-dependent fields on update when
/// the new type no longer uses them **and** the user did not modify those
/// fields relative to `old`. Any modified field is left intact so validation
/// rejects it with `422`.
pub fn drop_type_dependent_fields(new: &mut Service, old: &Service) {
    // ClusterIP / ClusterIPs / IPFamilies / IPFamilyPolicy (strategy.go:260-272).
    if svc_uses_cluster_ip_field(old) && !svc_uses_cluster_ip_field(new) {
        if old.spec.cluster_ip == new.spec.cluster_ip
            && old.spec.cluster_ips == new.spec.cluster_ips
        {
            new.spec.cluster_ip.clear();
            new.spec.cluster_ips.clear();
        }
        if old.spec.ip_families == new.spec.ip_families {
            new.spec.ip_families.clear();
        }
        if old.spec.ip_family_policy.as_deref().unwrap_or("")
            == new.spec.ip_family_policy.as_deref().unwrap_or("")
        {
            new.spec.ip_family_policy = None;
        }
    }

    // NodePorts (strategy.go:277-281).
    if svc_allows_node_ports(old) && !svc_allows_node_ports(new) && same_node_ports(old, new) {
        for p in &mut new.spec.ports {
            p.node_port = 0;
        }
    }

    // HealthCheckNodePort (strategy.go:286-288).
    if needs_hc_port(old)
        && !needs_hc_port(new)
        && old.spec.health_check_node_port == new.spec.health_check_node_port
    {
        new.spec.health_check_node_port = 0;
    }

    // AllocateLoadBalancerNodePorts (strategy.go:292-298).
    if old.spec.type_ == "LoadBalancer" && new.spec.type_ != "LoadBalancer" {
        if let (Some(o), Some(n)) = (
            old.spec.allocate_load_balancer_node_ports,
            new.spec.allocate_load_balancer_node_ports,
        ) {
            if o == n {
                new.spec.allocate_load_balancer_node_ports = None;
            }
        }
    }

    // LoadBalancerClass (strategy.go:302-304).
    if old.spec.type_ == "LoadBalancer"
        && new.spec.type_ != "LoadBalancer"
        && old.spec.load_balancer_class == new.spec.load_balancer_class
    {
        new.spec.load_balancer_class = None;
    }

    // ExternalTrafficPolicy (strategy.go:308-310).
    if rk_api_core::defaults::service_externally_accessible(old)
        && !rk_api_core::defaults::service_externally_accessible(new)
        && old.spec.external_traffic_policy == new.spec.external_traffic_policy
    {
        new.spec.external_traffic_policy.clear();
    }

    // LoadBalancer status (strategy.go:319-321).
    if new.spec.type_ != "LoadBalancer" {
        new.status.load_balancer = Default::default();
    }
}

/// Upstream `pkg/registry/core/service/storage/alloc.go:996-1041`
/// (`isMatchingPreferDualStackClusterIPFields`).
fn is_matching_prefer_dual_stack(new: &Service, old: Option<&Service>) -> bool {
    let Some(old) = old else {
        return false;
    };
    if new.spec.ip_family_policy.is_none() || old.spec.type_ != new.spec.type_ {
        return false;
    }
    if !matches!(
        new.spec.type_.as_str(),
        "ClusterIP" | "NodePort" | "LoadBalancer"
    ) {
        return false;
    }
    if new.spec.ip_family_policy.as_deref() != Some("PreferDualStack")
        || old.spec.ip_family_policy.as_deref() != Some("PreferDualStack")
    {
        return false;
    }
    old.spec.cluster_ips == new.spec.cluster_ips && old.spec.ip_families == new.spec.ip_families
}

/// Update-only IP family prep and policy/count consistency checks
/// (upstream `storage/alloc.go:163-199`).
fn check_ip_family_policy_counts(
    svc: &mut Service,
    old: Option<&Service>,
    policy: &str,
    el: &mut ErrorList,
) {
    if let Some(old) = old {
        if policy == "SingleStack" {
            if old.spec.cluster_ips == svc.spec.cluster_ips && svc.spec.cluster_ips.len() > 1 {
                svc.spec.cluster_ips.truncate(1);
            }
            if old.spec.ip_families == svc.spec.ip_families && svc.spec.ip_families.len() > 1 {
                svc.spec.ip_families.truncate(1);
            }
        } else {
            if !svc.spec.cluster_ips.is_empty()
                && svc.spec.cluster_ips.len() < old.spec.cluster_ips.len()
            {
                el.push(FieldError::invalid(
                    &spec().child("ipFamilyPolicy"),
                    policy,
                    "must be 'SingleStack' to release the secondary cluster IP",
                ));
            }
            if !svc.spec.ip_families.is_empty()
                && svc.spec.ip_families.len() < old.spec.ip_families.len()
            {
                el.push(FieldError::invalid(
                    &spec().child("ipFamilyPolicy"),
                    policy,
                    "must be 'SingleStack' to release the secondary IP family",
                ));
            }
        }
    }
    if policy == "SingleStack" {
        if svc.spec.cluster_ips.len() == 2 {
            el.push(FieldError::invalid(
                &spec().child("ipFamilyPolicy"),
                policy,
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple cluster IPs are specified",
            ));
        }
        if svc.spec.ip_families.len() == 2 {
            el.push(FieldError::invalid(
                &spec().child("ipFamilyPolicy"),
                policy,
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple IP families are specified",
            ));
        }
    }
}

/// Upstream `pkg/registry/core/service/storage/alloc.go:104-303`
/// (`initIPFamilyFields`): initializes `spec.ipFamilyPolicy` and
/// `spec.ipFamilies` according to the cluster's configured IP families,
/// handles headless+selectorless special-casing, and rejects unconfigured
/// families or `RequireDualStack` on single-stack clusters with `422`.
pub fn init_ip_family_fields(
    svc: &mut Service,
    old: Option<&Service>,
    cluster_families: ClusterIpFamilies,
) -> ApiResult<()> {
    if svc.spec.type_ == "ExternalName" {
        return Ok(());
    }
    if is_matching_prefer_dual_stack(svc, old) {
        return Ok(());
    }

    // Default `ipFamilyPolicy` (alloc.go:136-150).
    rk_api_core::defaults::apply_service_ip_family_policy_default(svc, old);

    // Loose pre-validation of clusterIP / clusterIPs / ipFamilies / ipFamilyPolicy
    // (alloc.go:155-157).
    let pre_errs = rk_api_core::validation::validate_service_cluster_ips_with_old(svc, old);
    if !pre_errs.is_empty() {
        return Err(ApiError::invalid(
            "",
            "Service",
            &svc.metadata.name,
            &pre_errs,
        ));
    }

    let mut el = ErrorList::new();
    let policy = svc.spec.ip_family_policy.clone().unwrap_or_default();
    check_ip_family_policy_counts(svc, old, &policy, &mut el);

    // Infer IPFamilies[] from ClusterIPs[] (alloc.go:203-225).
    for (i, ip) in svc.spec.cluster_ips.iter().enumerate() {
        if ip == "None" {
            break;
        }
        let fam = service_ip_family(ip).unwrap_or("unknown");
        if i >= svc.spec.ip_families.len() {
            if !cluster_families.contains(fam) {
                el.push(FieldError::invalid(
                    &spec().child("clusterIPs").index(i),
                    BadValue::string_list(Some(&svc.spec.cluster_ips)),
                    format!("{fam} is not configured on this cluster"),
                ));
            } else {
                svc.spec.ip_families.push(fam.to_owned());
            }
        }
    }

    if !el.is_empty() {
        return Err(ApiError::invalid("", "Service", &svc.metadata.name, &el));
    }

    // Special-case: headless + selectorless (alloc.go:235-258).
    // Allowed to have dual-stack families even on a single-stack cluster.
    let is_headless_selectorless =
        svc.spec.cluster_ip == "None" && svc.spec.selector.as_ref().is_none_or(BTreeMap::is_empty);
    if is_headless_selectorless {
        if svc.spec.ip_families.is_empty() {
            svc.spec
                .ip_families
                .push(cluster_families.default_family().to_owned());
        }
        if svc.spec.ip_families.len() < 2 && policy != "SingleStack" {
            let alt = if svc.spec.ip_families.first().map(String::as_str) == Some("IPv4") {
                "IPv6"
            } else {
                "IPv4"
            };
            svc.spec.ip_families.push(alt.to_owned());
        }
        return Ok(());
    }

    // Demanding dual-stack on a single-stack cluster (alloc.go:265-270).
    if policy == "RequireDualStack" && !cluster_families.is_dual_stack() {
        el.push(FieldError::invalid(
            &spec().child("ipFamilyPolicy"),
            policy.as_str(),
            "this cluster is not configured for dual-stack services",
        ));
    }

    // Every requested IP family must be configured on the cluster (alloc.go:273-277).
    for (i, fam) in svc.spec.ip_families.iter().enumerate() {
        if !cluster_families.contains(fam) {
            el.push(FieldError::invalid(
                &spec().child("ipFamilies").index(i),
                fam.as_str(),
                "not configured on this cluster",
            ));
        }
    }

    if !el.is_empty() {
        return Err(ApiError::invalid("", "Service", &svc.metadata.name, &el));
    }

    // Default empty ipFamilies to cluster primary family (alloc.go:285-287).
    if svc.spec.ip_families.is_empty() {
        svc.spec
            .ip_families
            .push(cluster_families.default_family().to_owned());
    }

    // Append secondary family when dual-stack is requested on a dual-stack
    // cluster (alloc.go:291-300).
    if policy != "SingleStack"
        && svc.spec.ip_families.len() == 1
        && cluster_families.is_dual_stack()
    {
        if svc.spec.ip_families.first().map(String::as_str) == Some("IPv4") {
            svc.spec.ip_families.push("IPv6".to_owned());
        } else if svc.spec.ip_families.first().map(String::as_str) == Some("IPv6") {
            svc.spec.ip_families.push("IPv4".to_owned());
        }
    }

    Ok(())
}

/// Reservation key of a ClusterIP (canonical IPv4 / IPv6 text; `None` for
/// headless / unparsable values).
fn ip_key(ip: &str) -> Option<String> {
    ip.parse::<IpAddr>()
        .ok()
        .map(|a| format!("{SERVICE_IP_RESERVATIONS}{a}"))
}

/// Reservation key of a NodePort / `healthCheckNodePort`.
fn port_key(p: i32) -> String {
    format!("{NODE_PORT_RESERVATIONS}{p}")
}

/// Every shared-storage reservation key actually held by `s` for its
/// `spec.type` (upstream `pkg/registry/core/service/storage/alloc.go:773-786`):
/// - ClusterIPs only when `needs_cluster_ip_alloc(s)` (non-`ExternalName`, non-headless);
/// - NodePorts only when `svc_allows_node_ports(s)` (`NodePort` or `LoadBalancer`);
/// - `healthCheckNodePort` only when `needs_hc_port(s)` (`LoadBalancer` + `Local`).
#[must_use]
pub fn reservation_keys(s: &Service) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if needs_cluster_ip_alloc(s) {
        for ip in s.spec.cluster_ips.iter().chain([&s.spec.cluster_ip]) {
            if let Some(k) = ip_key(ip) {
                out.insert(k);
            }
        }
    }
    if svc_allows_node_ports(s) {
        for p in &s.spec.ports {
            if p.node_port > 0 {
                out.insert(port_key(p.node_port));
            }
        }
    }
    if needs_hc_port(s) && s.spec.health_check_node_port > 0 {
        out.insert(port_key(s.spec.health_check_node_port));
    }
    out
}

/// Reservation owner token of a Service: `<namespace>/<uid>` (stable
/// across a `generateName` retry, unique per Service incarnation), or
/// `<namespace>/<name>` for an object without a `uid`.
#[must_use]
pub fn owner_token(s: &Service) -> String {
    SvcId::of(s, s).token()
}

/// Version tag of the claim-carrying reservation values written by R5.
const V2: &str = "v2:";

/// One parsed shared-storage reservation value. Three formats are
/// understood:
///
/// * `<namespace>/<uid>` (R4, and what is written now),
/// * `v2:<namespace>/<uid>|<claim id, 16 hex>|<unix seconds>` (R5) and
/// * `<namespace>/<name>` (R3).
///
/// Only the R5 format carries a claim id and a timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation<'a> {
    /// Owner token (`<namespace>/<uid>`, or `<namespace>/<name>` for R3).
    pub owner: &'a str,
    /// Claim id of the R5 request that wrote the value (v2 only).
    pub claim: Option<u64>,
    /// Unix seconds at which the claim was written (v2 only).
    pub reserved_at: Option<i64>,
}

impl<'a> Reservation<'a> {
    /// Parses a stored value; anything that is not a well-formed v2 value
    /// is a legacy owner token (non-UTF-8 values own nothing).
    #[must_use]
    pub fn parse(value: &'a [u8]) -> Self {
        let s = core::str::from_utf8(value).unwrap_or_default();
        let legacy = Self {
            owner: s,
            claim: None,
            reserved_at: None,
        };
        let Some(rest) = s.strip_prefix(V2) else {
            return legacy;
        };
        let mut it = rest.rsplitn(3, '|');
        let (Some(at), Some(claim), Some(owner)) = (it.next(), it.next(), it.next()) else {
            return legacy;
        };
        match (at.parse::<i64>(), u64::from_str_radix(claim, 16)) {
            (Ok(at), Ok(claim)) => Self {
                owner,
                claim: Some(claim),
                reserved_at: Some(at),
            },
            _ => legacy,
        }
    }
}

/// Identity of the Service incarnation that owns a reservation set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SvcId {
    ns: String,
    name: String,
    uid: String,
    /// A Service being **created**: it owns no pre-existing reservation
    /// at all (neither `<namespace>/<uid>` nor a legacy R3
    /// `<namespace>/<name>` left by an earlier Service of the same name),
    /// so every value it holds is put with an `Absent` precondition.
    fresh: bool,
}

impl SvcId {
    /// `named` gives the namespace / name, `owner` the uid.
    fn of(named: &Service, owner: &Service) -> Self {
        Self {
            ns: named.metadata.namespace.clone(),
            name: named.metadata.name.clone(),
            uid: owner.metadata.uid.clone(),
            fresh: false,
        }
    }

    fn token(&self) -> String {
        let id = if self.uid.is_empty() {
            &self.name
        } else {
            &self.uid
        };
        format!("{}/{id}", self.ns)
    }

    /// Whether `r` is owned by this incarnation: by uid (v2 / R4, any
    /// claim) or by the legacy R3 `<namespace>/<name>` token. A Service
    /// being created ([`Self::fresh`]) owns nothing.
    fn owns(&self, r: &Reservation<'_>) -> bool {
        if self.fresh {
            return false;
        }
        if r.owner == self.token() {
            return true;
        }
        r.claim.is_none()
            && r.owner
                .strip_prefix(self.ns.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                == Some(self.name.as_str())
    }
}

/// How a Service write treats its shared-storage reservations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reserve {
    /// Verify only (dry run): nothing is written.
    No,
    /// The write stores the Service: reserve every newly held value and
    /// release every dropped one.
    Hold,
    /// The write removes the Service (last finalizer gone): release
    /// everything it owns.
    Release,
}

/// The reservation ops of one Service write, committed in the **same**
/// `batch_txn` as the Service (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct SvcPlan {
    id: SvcId,
    /// `put(owner)` + `Absent` / `delete` + `Exact(observed)` ops.
    pub(crate) ops: Vec<BatchOp>,
    /// Newly reserved keys the client requested explicitly, with the
    /// exact client-supplied field path that requested each (`422` there
    /// when a concurrent writer reserved one first).
    explicit: Vec<(String, FieldPath)>,
}

impl SvcPlan {
    /// `held`: the values the written Service holds (empty on removal);
    /// `old`: the values of the stored object it replaces; `seen`: the
    /// observed reservation entries.
    fn build(
        id: SvcId,
        held: &BTreeSet<String>,
        old: &BTreeSet<String>,
        explicit: &BTreeMap<String, FieldPath>,
        seen: &BTreeMap<String, KvEntry>,
    ) -> Self {
        let token = Bytes::from(id.token().into_bytes());
        let mut ops = Vec::new();
        let mut lost_paths = Vec::new();
        for key in held {
            // A create owns nothing, so EVERY value it holds is put with
            // `Absent` (a reservation seen while planning then fails the
            // batch as a whole). On update a value the stored Service
            // already held and that is still reserved is either ours (kept
            // as is) or one another owner holds that this Service merely
            // retains: neither is ever overwritten. EVERY value the update
            // newly holds carries a precondition: `Absent`, or — for a
            // same-owner (e.g. legacy orphan) reservation — `Exact` at the
            // observed revision, so a concurrent reclaim + re-claim of that
            // value fails the batch instead of committing a duplicate.
            // (`old` is empty and `owns` is false for a create.)
            let expect = match seen.get(key) {
                Some(_) if old.contains(key) => continue,
                Some(e) if id.owns(&Reservation::parse(&e.value)) => ExpectRev::Exact(e.mod_rev),
                _ => ExpectRev::Absent,
            };
            if let Some(path) = explicit.get(key) {
                lost_paths.push((key.clone(), path.clone()));
            }
            ops.push(
                BatchOp::put(Bytes::from(key.clone().into_bytes()), token.clone())
                    .with_expect(expect),
            );
        }
        for key in old.difference(held) {
            if let Some(e) = seen.get(key) {
                if id.owns(&Reservation::parse(&e.value)) {
                    ops.push(
                        BatchOp::delete(e.key.clone()).with_expect(ExpectRev::Exact(e.mod_rev)),
                    );
                }
            }
        }
        Self {
            id,
            ops,
            explicit: lost_paths,
        }
    }
}

impl InUse<'_> {
    /// Marks the value of one reservation key as used.
    fn add_key(&mut self, key: &str) {
        if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
            if let Ok(a) = ip.parse::<IpAddr>() {
                self.take_ip(a);
            }
        } else if let Some(p) = key.strip_prefix(NODE_PORT_RESERVATIONS) {
            if let Ok(p) = p.parse::<i32>() {
                self.insert_port(p);
            }
        }
    }
}

/// The field path of the primary ClusterIP as the client supplied it:
/// `spec.clusterIPs[0]` when `spec.clusterIPs` is set, else the scalar
/// `spec.clusterIP` (an old client; normalized into `clusterIPs` later).
fn cluster_ip_path(svc: &Service) -> FieldPath {
    if svc.spec.cluster_ips.is_empty() {
        spec().child("clusterIP")
    } else {
        spec().child("clusterIPs").index(0)
    }
}

/// The client-supplied (explicit) reservation keys of `svc`, each with the
/// field path that requested it: `spec.clusterIPs[i]` when the client
/// supplied `spec.clusterIPs`, else `spec.clusterIP` for a scalar-only
/// request, the first `spec.ports[i].nodePort` naming a port, then
/// `spec.healthCheckNodePort`. Computed **before** automatic allocation, so
/// an auto-filled port sharing an explicit NodePort never claims its path.
fn explicit_paths(svc: &Service) -> BTreeMap<String, FieldPath> {
    let mut out = BTreeMap::new();
    if needs_cluster_ip_alloc(svc) {
        for (i, ip) in svc.spec.cluster_ips.iter().enumerate() {
            if let Some(k) = ip_key(ip) {
                out.entry(k)
                    .or_insert_with(|| spec().child("clusterIPs").index(i));
            }
        }
        if let Some(k) = ip_key(&svc.spec.cluster_ip) {
            out.entry(k).or_insert_with(|| cluster_ip_path(svc));
        }
    }
    if svc_allows_node_ports(svc) {
        for (i, p) in svc.spec.ports.iter().enumerate() {
            if p.node_port > 0 {
                out.entry(port_key(p.node_port))
                    .or_insert_with(|| spec().child("ports").index(i).child("nodePort"));
            }
        }
    }
    if needs_hc_port(svc) && svc.spec.health_check_node_port > 0 {
        out.entry(port_key(svc.spec.health_check_node_port))
            .or_insert_with(|| spec().child("healthCheckNodePort"));
    }
    out
}

/// `422` at the client-supplied field `path` for an explicitly requested
/// value (`key`) that a concurrent writer reserved first.
#[cold]
#[inline(never)]
fn lost_explicit(svc: &Service, key: &str, path: &FieldPath) -> ApiError {
    let mut errs = ErrorList::new();
    if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
        errs.push(FieldError::invalid(
            path,
            ip,
            format!("failed to allocate IP {ip}: provided IP is already allocated"),
        ));
    } else {
        let port = key
            .strip_prefix(NODE_PORT_RESERVATIONS)
            .and_then(|p| p.parse::<i32>().ok())
            .unwrap_or_default();
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            "provided port is already allocated",
        ));
    }
    ApiError::invalid("", "Service", &svc.metadata.name, &errs)
}

#[cold]
#[inline(never)]
fn range_full(what: &str) -> ApiError {
    ApiError::internal(format!("failed to allocate a {what}: range is full"))
}

/// Picks (or verifies) every value of `svc` against `used` (no storage I/O).
///
/// Mirrors upstream `pkg/registry/core/service/storage/alloc.go:340-449`
/// (`allocClusterIPs`/`allocIPs`), `:677-752` (`updateClusterIPs`),
/// `:754-850` (`txnUpdateNodePorts`), `ipallocator/ipallocator.go:189-245`
/// (dry-run IP allocation), and `portallocator/operation.go:110-158`
/// (dry-run port allocation).
#[allow(clippy::too_many_arguments)]
fn choose(
    svc: &mut Service,
    old: Option<&Service>,
    primary_ip_path: &FieldPath,
    cfg: &ServiceAllocConfig,
    extra_cidrs: &[IpCidr],
    dry_run: bool,
    used: &mut InUse<'_>,
    rng: &mut AllocRng,
) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    choose_cluster_ips(
        svc,
        old,
        primary_ip_path,
        cfg,
        extra_cidrs,
        dry_run,
        used,
        rng,
        &mut errs,
    )?;
    choose_ports(svc, old, cfg, dry_run, used, rng, &mut errs)?;
    if errs.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid("", "Service", &svc.metadata.name, &errs))
    }
}

fn already_allocated_ip(path: &FieldPath, ip: &str) -> FieldError {
    FieldError::invalid(
        path,
        ip,
        format!("failed to allocate IP {ip}: provided IP is already allocated"),
    )
}

fn out_of_range_ip(path: &FieldPath, ip: &str, cidr: IpCidr) -> FieldError {
    FieldError::invalid(
        path,
        ip,
        format!(
            "failed to allocate IP {ip}: provided IP is not in the valid range. The range of valid IPs is {cidr}"
        ),
    )
}

/// Per-family ClusterIP allocation with rollback on partial failure.
///
/// Upstream `pkg/registry/core/service/storage/alloc.go:340-449`
/// (`allocClusterIPs`/`allocIPs`) and `:677-752` (`updateClusterIPs`).
#[allow(clippy::too_many_arguments)]
fn choose_cluster_ips(
    svc: &mut Service,
    old: Option<&Service>,
    primary_ip_path: &FieldPath,
    cfg: &ServiceAllocConfig,
    extra_cidrs: &[IpCidr],
    dry_run: bool,
    used: &mut InUse<'_>,
    rng: &mut AllocRng,
    errs: &mut ErrorList,
) -> ApiResult<()> {
    if !needs_cluster_ip_alloc(svc)
        || svc.spec.cluster_ips.first().map(String::as_str) == Some("None")
    {
        return Ok(());
    }
    if is_matching_prefer_dual_stack(svc, old) {
        return Ok(());
    }

    // Determine which `(index, family)` slots require allocation on this write
    // (upstream `alloc.go:362-368` on create / Case A, `alloc.go:706-751` on update).
    let indices: Vec<usize> = match old {
        None => (0..svc.spec.ip_families.len()).collect(),
        Some(o) if o.spec.type_ == "ExternalName" => {
            // Case A: ExternalName -> non-ExternalName allocates every family.
            (0..svc.spec.ip_families.len()).collect()
        }
        Some(o)
            if o.spec.cluster_ip == "None"
                || o.spec.cluster_ips.first().map(String::as_str) == Some("None") =>
        {
            // Headless services never allocate ClusterIPs (immutability errors
            // are reported by `ValidateServiceUpdate`).
            return Ok(());
        }
        Some(o) if o.spec.ip_families.len() == 1 && svc.spec.ip_families.len() == 2 => {
            // Case C: single-stack -> dual-stack upgrade allocates only the
            // newly added secondary family (`alloc.go:724-741`).
            vec![1]
        }
        Some(_) => {
            // Case D (downgrade) or unchanged families: no new IP allocation;
            // primary/secondary immutability is enforced by `ValidateServiceUpdate`.
            return Ok(());
        }
    };

    if indices.is_empty() {
        return Ok(());
    }

    let mut assigned: Vec<(usize, String)> = Vec::with_capacity(indices.len());
    let mut newly_allocated: Vec<IpAddr> = Vec::with_capacity(indices.len());
    let mut fatal: Option<ApiError> = None;

    for idx in indices {
        let Some(family) = svc.spec.ip_families.get(idx).map(String::as_str) else {
            continue;
        };
        let Some(cidr) = cfg.cidr_for_family(family) else {
            continue;
        };
        let raw = svc.spec.cluster_ips.get(idx).map_or("", String::as_str);
        if raw.is_empty() {
            if dry_run {
                // Upstream `ipallocator/ipallocator.go:241-245`: dry-run skips
                // occupancy search and returns the CIDR's base IP.
                assigned.push((idx, cidr.network_ip().to_string()));
            } else if let Some(ip) = used.next_ip_for_cidr(cidr, rng) {
                newly_allocated.push(ip);
                assigned.push((idx, ip.to_string()));
            } else {
                fatal = Some(range_full("serviceIP"));
                break;
            }
        } else {
            let path = if idx == 0 {
                primary_ip_path.clone()
            } else {
                spec().child("clusterIPs").index(idx)
            };
            let Ok(ip) = raw.parse::<IpAddr>() else {
                errs.push(out_of_range_ip(&path, raw, cidr));
                continue;
            };
            let in_configured = cidr.contains_usable(ip);
            let in_dynamic = extra_cidrs
                .iter()
                .any(|extra| extra.family() == family && extra.contains_usable(ip));
            if !in_configured && !in_dynamic {
                errs.push(out_of_range_ip(&path, raw, cidr));
            } else if dry_run {
                // Upstream `ipallocator/ipallocator.go:198-209`: dry-run accepts
                // any in-range address without checking occupancy.
                assigned.push((idx, raw.to_owned()));
            } else if !used.take_ip(ip) {
                errs.push(already_allocated_ip(&path, raw));
            } else {
                newly_allocated.push(ip);
                assigned.push((idx, raw.to_owned()));
            }
        }
    }

    // Roll back any already-reserved IPs on partial failure (upstream
    // `alloc.go:313-325,374-390`: never persist partial addresses across families).
    if fatal.is_some() || !errs.is_empty() {
        for ip in newly_allocated {
            used.release_ip(ip);
        }
        return match fatal {
            Some(e) => Err(e),
            None => Ok(()),
        };
    }

    if svc.spec.cluster_ips.len() < svc.spec.ip_families.len() {
        svc.spec
            .cluster_ips
            .resize(svc.spec.ip_families.len(), String::new());
    }
    for (idx, ip) in assigned {
        if let Some(slot) = svc.spec.cluster_ips.get_mut(idx) {
            *slot = ip;
        }
    }
    if let Some(primary) = svc.spec.cluster_ips.first() {
        svc.spec.cluster_ip.clone_from(primary);
    }
    Ok(())
}

/// Picks a dummy in-range NodePort for `dryRun=All` without failing when the
/// pool is full (upstream `portallocator/operation.go:132-158`).
fn dry_run_next_port(
    range: NodePortRange,
    used: &InUse<'_>,
    taken: &BTreeSet<i32>,
    rng: &mut AllocRng,
) -> i32 {
    let (lo, hi) = (u32::from(range.start()), u32::from(range.end()));
    let offset = calculate_port_range_offset(range.len());
    if let Some(v) = find_free_with_offset(lo, hi, offset, rng, |cand| {
        i32::try_from(cand).is_ok_and(|p| used.contains_port(p) || taken.contains(&p))
    }) {
        if let Ok(p) = i32::try_from(v) {
            return p;
        }
    }
    // Pool is full: pick a port inside `range` not already used on this Service
    // if possible, else `range.start()` (never fail dry-run with `ErrFull`).
    for p in i32::from(range.start())..=i32::from(range.end()) {
        if !taken.contains(&p) {
            return p;
        }
    }
    i32::from(range.start())
}

/// NodePorts and `healthCheckNodePort`. Every port the Service keeps from
/// `old` and every explicitly requested port is marked used **before** any
/// automatic allocation, so an automatic traffic `nodePort` never takes the
/// requested `healthCheckNodePort` (and vice versa) and switching to
/// `externalTrafficPolicy: Local` never hands out a retained traffic port.
/// Explicit / retained traffic ports of a `LoadBalancer` with
/// `allocateLoadBalancerNodePorts: false` are allocated too; only the
/// automatic traffic ports are skipped for it.
fn choose_ports(
    svc: &mut Service,
    old: Option<&Service>,
    cfg: &ServiceAllocConfig,
    dry_run: bool,
    used: &mut InUse<'_>,
    rng: &mut AllocRng,
    errs: &mut ErrorList,
) -> ApiResult<()> {
    let range = cfg.node_port_range;
    // Only count ports `old` actually held for its `spec.type` (upstream
    // `alloc.go:773-786`: an ExternalName or ClusterIP Service holds no NodePorts).
    let old_ports: BTreeSet<i32> = old
        .filter(|o| svc_allows_node_ports(o))
        .map(|o| {
            o.spec
                .ports
                .iter()
                .map(|p| p.node_port)
                .filter(|p| *p > 0)
                .collect()
        })
        .unwrap_or_default();
    let old_hc = old
        .filter(|o| needs_hc_port(o))
        .map(|o| o.spec.health_check_node_port)
        .filter(|p| *p > 0);
    let typed = svc_allows_node_ports(svc);
    let (np, hcn) = (needs_node_ports(svc), needs_hc_port(svc));
    let hc = svc.spec.health_check_node_port;
    let mut dry_taken = BTreeSet::new();
    // 1. Retained values.
    if typed {
        for p in &svc.spec.ports {
            if old_ports.contains(&p.node_port) {
                used.insert_port(p.node_port);
                dry_taken.insert(p.node_port);
            }
        }
    }
    let hc_retained = hcn && hc != 0 && old_hc == Some(hc);
    if hc_retained {
        used.insert_port(hc);
        dry_taken.insert(hc);
    }
    // 2. New explicit values (range + uniqueness). Within one Service a
    // traffic `nodePort` is unique per `(protocol, nodePort)` (like
    // validation): `dns-tcp` + `dns-udp` may share one NodePort, which is
    // then checked (and reserved) once.
    if typed {
        let mut own: BTreeMap<i32, BTreeSet<&str>> = BTreeMap::new();
        for (i, p) in svc.spec.ports.iter().enumerate() {
            if p.node_port != 0 && !old_ports.contains(&p.node_port) {
                let protocols = own.entry(p.node_port).or_default();
                let shared = !protocols.is_empty() && !protocols.contains(p.protocol.as_str());
                protocols.insert(p.protocol.as_str());
                if !shared {
                    let path = spec().child("ports").index(i).child("nodePort");
                    check_explicit_port(errs, used, range, &path, p.node_port);
                    dry_taken.insert(p.node_port);
                }
            }
        }
    }
    if hcn && hc != 0 && !hc_retained {
        // An explicitly requested `healthCheckNodePort` is allocated from
        // the same NodePort pool (upstream `allocHealthCheckNodePort`).
        check_explicit_port(errs, used, range, &spec().child("healthCheckNodePort"), hc);
        dry_taken.insert(hc);
    }
    // 3. Automatic values. Ports sharing a service `port` number (e.g. TCP
    // and UDP 53) share one NodePort (upstream `svcPortToNodePort`) unless
    // `(protocol, nodePort)` is already assigned on this Service (e.g.
    // `UDP/54 -> 30053` blocks `UDP/53` from sharing `TCP/53 -> 30053`):
    // then a fresh NodePort is allocated instead of a duplicate.
    if np {
        let mut by_port: BTreeMap<i32, i32> = BTreeMap::new();
        let mut assigned: BTreeSet<(String, i32)> = BTreeSet::new();
        for p in &svc.spec.ports {
            if p.node_port > 0 {
                by_port.entry(p.port).or_insert(p.node_port);
                assigned.insert((p.protocol.clone(), p.node_port));
            }
        }
        for p in &mut svc.spec.ports {
            if p.node_port == 0 {
                let shared = by_port
                    .get(&p.port)
                    .copied()
                    .filter(|&n| !assigned.contains(&(p.protocol.clone(), n)));
                p.node_port = match shared {
                    Some(n) => n,
                    None if dry_run => {
                        let picked = dry_run_next_port(range, used, &dry_taken, rng);
                        dry_taken.insert(picked);
                        picked
                    }
                    None => used
                        .next_port(range, rng)
                        .ok_or_else(|| range_full("nodePort"))?,
                };
                by_port.entry(p.port).or_insert(p.node_port);
                assigned.insert((p.protocol.clone(), p.node_port));
            }
        }
    }
    if hcn && hc == 0 {
        svc.spec.health_check_node_port = if dry_run {
            let picked = dry_run_next_port(range, used, &dry_taken, rng);
            dry_taken.insert(picked);
            picked
        } else {
            used.next_port(range, rng)
                .ok_or_else(|| range_full("nodePort"))?
        };
    }
    Ok(())
}

/// Range + uniqueness check of an explicitly requested NodePort.
fn check_explicit_port(
    errs: &mut ErrorList,
    used: &mut InUse<'_>,
    range: NodePortRange,
    path: &FieldPath,
    port: i32,
) {
    if !range.contains(port) {
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            format!(
                "provided port is not in the valid range. The range of valid ports is {range}",
            ),
        ));
    } else if !used.insert_port(port) {
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            "provided port is already allocated",
        ));
    }
}

#[cold]
#[inline(never)]
pub(crate) fn alloc_exhausted() -> ApiError {
    ApiError::internal("failed to allocate a serviceIP / nodePort: too many concurrent allocations")
}

/// Returns `true` when an update of `svc` over normalized `old` touches zero
/// ClusterIP, IP-family, type, NodePort, or `healthCheckNodePort` allocations,
/// so `allocate_service` can short-circuit with 0 storage reads and 0 scans.
fn service_alloc_unchanged(svc: &Service, old: &Service, old_keys: &BTreeSet<String>) -> bool {
    if svc.spec.type_ != old.spec.type_
        || svc.spec.cluster_ip != old.spec.cluster_ip
        || svc.spec.cluster_ips != old.spec.cluster_ips
        || svc.spec.ip_families != old.spec.ip_families
        || svc.spec.ip_family_policy != old.spec.ip_family_policy
        || svc.spec.external_traffic_policy != old.spec.external_traffic_policy
        || svc.spec.allocate_load_balancer_node_ports != old.spec.allocate_load_balancer_node_ports
        || svc.spec.health_check_node_port != old.spec.health_check_node_port
    {
        return false;
    }
    if needs_hc_port(svc) && svc.spec.health_check_node_port == 0 {
        return false;
    }
    if needs_node_ports(svc) && svc.spec.ports.iter().any(|p| p.node_port == 0) {
        return false;
    }
    reservation_keys(svc) == *old_keys
}

impl<S: KvStore> ApiPipeline<S> {
    /// Updates the incremental in-memory Service IP/NodePort bitmap after a
    /// Service create/update/delete `batch_txn` commits.
    pub(crate) fn record_service_plan_committed(&self, plan: &SvcPlan, rev: Revision) {
        let mut idx = self
            .service_alloc_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !idx.seeded {
            return;
        }
        for op in &plan.ops {
            let Ok(key) = core::str::from_utf8(&op.key) else {
                continue;
            };
            if !key.starts_with(SERVICE_IP_RESERVATIONS) && !key.starts_with(NODE_PORT_RESERVATIONS)
            {
                continue;
            }
            match &op.op {
                WriteOp::Put { .. } => {
                    idx.add_key(key);
                    idx.legacy_unreserved.remove(key);
                }
                WriteOp::Delete => {
                    idx.remove_key(key);
                    idx.legacy_unreserved.remove(key);
                }
                WriteOp::Check => {}
            }
        }
        if rev > idx.synced_rev {
            idx.synced_rev = rev;
        }
    }

    /// Invalidates the incremental Service IP/NodePort bitmap on a reservation
    /// CAS race so the retry immediately re-syncs from storage.
    pub(crate) fn on_service_alloc_race(&self) {
        let mut idx = self
            .service_alloc_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.seeded = false;
    }

    /// `service-cidr-controller` dynamic ranges: every stored ServiceCIDR
    /// that is not terminating and reports `Ready=True` contributes its
    /// usable CIDRs to explicit ClusterIP validation (KEP-3070 dynamic
    /// ServiceCIDRs).
    async fn dynamic_service_cidrs(&self) -> ApiResult<Vec<IpCidr>> {
        let entries = self
            .list_entries("/registry/servicecidrs/", None)
            .await
            .map_err(|e| ApiError::store(gr("", "services"), "", &e))?
            .0;
        let mut out = Vec::new();
        for entry in &entries {
            let Ok(svc_cidr) = decode_stored::<rk_api_networking::ServiceCIDR>(entry) else {
                continue;
            };
            if svc_cidr.metadata.deletion_timestamp.is_some()
                || !svc_cidr
                    .status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "True")
            {
                continue;
            }
            for raw in &svc_cidr.spec.cidrs {
                if let Ok(cidr) = raw.parse::<IpCidr>() {
                    if !out.contains(&cidr) {
                        out.push(cidr);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Seeds (or re-seeds) the in-memory IP/NodePort index from live Services
    /// and shared-storage reservations.
    async fn seed_service_alloc_index(&self, svc_name: &str) -> ApiResult<()> {
        let rev = self.store.current_revision();
        let services = self.list_all::<Service>("").await?;
        let mut reserved_keys = BTreeSet::new();
        for prefix in [SERVICE_IP_RESERVATIONS, NODE_PORT_RESERVATIONS] {
            let (entries, _) = self
                .list_entries(prefix, None)
                .await
                .map_err(|e| ApiError::store(gr("", "services"), svc_name, &e))?;
            for e in entries {
                reserved_keys.insert(String::from_utf8_lossy(&e.key).into_owned());
            }
        }
        let mut idx = self
            .service_alloc_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.reset_for_config(&self.service_alloc);
        for s in &services {
            idx.add_service(s);
            for key in reservation_keys(s) {
                if !reserved_keys.contains(&key) {
                    idx.legacy_unreserved.insert(key);
                }
            }
        }
        for key in &reserved_keys {
            idx.add_key(key);
        }
        idx.seeded = true;
        idx.synced_rev = rev;
        Ok(())
    }

    /// Point-`get`s `key` if not already present in `seen`.
    async fn fetch_reservation_key(
        &self,
        svc_name: &str,
        key: &str,
        seen: &mut BTreeMap<String, KvEntry>,
    ) -> ApiResult<()> {
        if seen.contains_key(key) {
            return Ok(());
        }
        let (e, _) = self
            .store
            .get(key.as_bytes(), None)
            .await
            .map_err(|e| ApiError::store(gr("", "services"), svc_name, &e))?;
        if let Some(e) = e {
            seen.insert(key.to_owned(), e);
        }
        Ok(())
    }

    /// Runs [`choose`] against the shared in-memory bitmap (reconciled with
    /// fresh point-`get`s in `seen`).
    #[allow(clippy::too_many_arguments)]
    fn choose_against_index(
        &self,
        svc: &mut Service,
        old_ref: Option<&Service>,
        id: &SvcId,
        primary_ip_path: &FieldPath,
        extra_cidrs: &[IpCidr],
        dry_run: bool,
        explicit: &BTreeMap<String, FieldPath>,
        old_keys: &BTreeSet<String>,
        seen: &BTreeMap<String, KvEntry>,
        rng: &mut AllocRng,
    ) -> ApiResult<()> {
        let mut idx = self
            .service_alloc_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in explicit.keys() {
            if let Some(e) = seen.get(key) {
                if !id.owns(&Reservation::parse(&e.value)) {
                    idx.add_key(key);
                }
            } else if !idx.legacy_unreserved.contains(key) {
                idx.remove_key(key);
            }
        }
        let mut used = InUse::with_base(&idx);
        for (key, e) in seen {
            if id.owns(&Reservation::parse(&e.value)) {
                used.release_key(key);
            } else {
                used.add_key(key);
            }
        }
        for key in old_keys {
            if !seen.contains_key(key) {
                used.release_key(key);
            }
        }
        choose(
            svc,
            old_ref,
            primary_ip_path,
            &self.service_alloc,
            extra_cidrs,
            dry_run,
            &mut used,
            rng,
        )
    }

    /// Marks any auto-allocated key in `new_keys` that was concurrently taken
    /// by another owner in `seen` and returns `true` when a collision occurred.
    fn record_auto_collisions(
        &self,
        id: &SvcId,
        new_keys: &BTreeSet<String>,
        explicit: &BTreeMap<String, FieldPath>,
        old_keys: &BTreeSet<String>,
        seen: &BTreeMap<String, KvEntry>,
    ) -> bool {
        let mut collision = false;
        for key in new_keys {
            if explicit.contains_key(key) || old_keys.contains(key) {
                continue;
            }
            if let Some(e) = seen.get(key) {
                if !id.owns(&Reservation::parse(&e.value)) {
                    collision = true;
                    let mut idx = self
                        .service_alloc_index
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    idx.add_key(key);
                }
            }
        }
        collision
    }

    /// Allocates (or verifies) the ClusterIPs, NodePorts and
    /// `healthCheckNodePort` of `svc` against the incremental in-memory
    /// IP/NodePort bitmap and point-`get`s ONLY the 1–3 touched reservation
    /// keys to plan the atomic `batch_txn` CAS ops (see [`Reserve`]). `old` is
    /// the stored object on update (its allocations are kept and it owns the
    /// reservations).
    pub(crate) async fn allocate_service(
        &self,
        svc: &mut Service,
        old: Option<&Service>,
        reserve: Reserve,
    ) -> ApiResult<SvcPlan> {
        let families = self.service_alloc.ip_families();
        let old_norm = old.map(|o| {
            let mut c = o.clone();
            default_on_read_service(&mut c, families);
            c
        });
        let old_ref = old_norm.as_ref();
        if let Some(o) = old_ref {
            patch_allocated_values(svc, o);
        }
        let mut id = SvcId::of(svc, old.unwrap_or(svc));
        id.fresh = old.is_none();
        let explicit = explicit_paths(svc);
        let primary_ip_path = cluster_ip_path(svc);
        normalize_cluster_ips(svc, old_ref);
        init_ip_family_fields(svc, old_ref, families)?;
        let old_keys = old_ref.map(reservation_keys).unwrap_or_default();
        if reserve != Reserve::Release
            && old_ref.is_some_and(|o| service_alloc_unchanged(svc, o, &old_keys))
        {
            return Ok(SvcPlan::default());
        }
        let dry_run = reserve == Reserve::No;
        let needs_seed = !self
            .service_alloc_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .seeded;
        if needs_seed {
            self.seed_service_alloc_index(&svc.metadata.name).await?;
        }
        let mut seen: BTreeMap<String, KvEntry> = BTreeMap::new();
        for key in explicit.keys() {
            self.fetch_reservation_key(&svc.metadata.name, key, &mut seen)
                .await?;
        }
        for key in &old_keys {
            self.fetch_reservation_key(&svc.metadata.name, key, &mut seen)
                .await?;
        }
        let pre_choose = svc.clone();
        let mut rng = AllocRng::from_system();
        let mut reseeded = false;
        let extra_cidrs = self.dynamic_service_cidrs().await?;
        for attempt in 0..ALLOC_ATTEMPTS {
            if attempt > 0 {
                *svc = pre_choose.clone();
            }
            if let Err(err) = self.choose_against_index(
                svc,
                old_ref,
                &id,
                &primary_ip_path,
                &extra_cidrs,
                dry_run,
                &explicit,
                &old_keys,
                &seen,
                &mut rng,
            ) {
                let stale = self
                    .service_alloc_index
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .synced_rev
                    < self.store.current_revision();
                if err.code() == 500 && !reseeded && stale {
                    reseeded = true;
                    self.seed_service_alloc_index(&svc.metadata.name).await?;
                    continue;
                }
                return Err(err);
            }
            if let Some(o) = old_ref {
                drop_type_dependent_fields(svc, o);
            }
            if reserve == Reserve::No {
                return Ok(SvcPlan::default());
            }
            let new_keys = reservation_keys(svc);
            for key in &new_keys {
                self.fetch_reservation_key(&svc.metadata.name, key, &mut seen)
                    .await?;
            }
            if self.record_auto_collisions(&id, &new_keys, &explicit, &old_keys, &seen)
                && attempt + 1 < ALLOC_ATTEMPTS
            {
                if !reseeded {
                    reseeded = true;
                    self.seed_service_alloc_index(&svc.metadata.name).await?;
                }
                continue;
            }
            return Ok(match reserve {
                Reserve::No => SvcPlan::default(),
                Reserve::Hold => SvcPlan::build(id, &new_keys, &old_keys, &explicit, &seen),
                Reserve::Release => {
                    SvcPlan::build(id, &BTreeSet::new(), &old_keys, &explicit, &seen)
                }
            });
        }
        Err(alloc_exhausted())
    }

    /// The release plan of an immediate delete of the stored Service `svc`:
    /// every value it holds that it still owns is deleted at its observed
    /// revision.
    pub(crate) async fn release_plan(&self, svc: &Service) -> ApiResult<SvcPlan> {
        let keys = reservation_keys(svc);
        let mut seen = BTreeMap::new();
        for key in &keys {
            let (e, _) = self
                .store
                .get(key.as_bytes(), None)
                .await
                .map_err(|e| ApiError::store(gr("", "services"), &svc.metadata.name, &e))?;
            if let Some(e) = e {
                seen.insert(key.clone(), e);
            }
        }
        let id = SvcId::of(svc, svc);
        Ok(SvcPlan::build(
            id,
            &BTreeSet::new(),
            &keys,
            &BTreeMap::new(),
            &seen,
        ))
    }

    /// Diagnoses a conflicting batch whose Service precondition still
    /// holds **at revision `at`** (the revision the Service was re-read
    /// at, so the Service and its reservations are judged at one pinned
    /// snapshot: a delete + re-create of the Service onto an explicitly
    /// requested value after that read is never mistaken for a lost value):
    /// `422` at the field path when an explicitly requested value is
    /// reserved by another owner; `Ok(())` when an auto-allocated value (or
    /// an old reservation) raced, so the caller re-allocates.
    pub(crate) async fn check_lost_explicit(
        &self,
        svc: &Service,
        plan: &SvcPlan,
        at: Revision,
    ) -> ApiResult<()> {
        for (key, path) in &plan.explicit {
            let e = match self.store.get(key.as_bytes(), Some(at)).await {
                Ok((e, _)) => e,
                // The pinned snapshot is gone: re-allocate (and re-diagnose
                // a renewed conflict) against fresh reads.
                Err(StoreError::Compacted { .. }) => return Ok(()),
                Err(e) => {
                    return Err(ApiError::store(gr("", "services"), &svc.metadata.name, &e));
                }
            };
            if e.is_some_and(|e| !plan.id.owns(&Reservation::parse(&e.value))) {
                return Err(lost_explicit(svc, key, path));
            }
        }
        Ok(())
    }

    /// **One-time startup recovery** after upgrading from pre-atomic
    /// (R5 / legacy) storage: deletes every ClusterIP / NodePort /
    /// `healthCheckNodePort` reservation that no live Service holds (e.g.
    /// one left by a pre-R6 process that crashed after reserving and
    /// before writing its Service). Returns how many were deleted.
    ///
    /// Race-free without any grace clock, and safe to run concurrently with
    /// R6 pipelines (which commit a Service and its reservations in ONE
    /// `batch_txn`):
    ///
    /// 1. every reservation is listed at one pinned revision `r1`;
    /// 2. every live Service is then listed at `r2 >= r1`;
    /// 3. a reservation of `r1` whose value no Service of `r2` holds is
    ///    deleted with `Exact(mod_rev as of r1)`.
    ///
    /// An R6 batch committed at `R <= r1` put its Service in `r2` too (or a
    /// later batch removed the Service **and** released its reservations,
    /// so the `Exact` delete conflicts); a batch committed at `R > r1` is
    /// not in `r1` at all. A conflicting delete (a concurrent R6 write
    /// legitimately removed or re-reserved the value) is skipped.
    ///
    /// Not a periodic sweeper: R6 never creates orphans.
    pub async fn reclaim_legacy_orphan_service_reservations(&self) -> ApiResult<usize> {
        let store_err = |e: &StoreError| ApiError::store(gr("", "services"), "", e);
        let mut attempts = 0;
        let (reservations, services) = loop {
            attempts += 1;
            match self.reclaim_snapshot().await {
                Ok(snap) => break snap,
                Err(StoreError::Compacted { .. }) if attempts < ALLOC_ATTEMPTS => {}
                Err(e) => return Err(store_err(&e)),
            }
        };
        let services = services?;
        let held: BTreeSet<String> = services.iter().flat_map(reservation_keys).collect();
        let mut reclaimed = 0;
        for e in reservations {
            let key = String::from_utf8_lossy(&e.key).into_owned();
            if held.contains(&key) {
                continue;
            }
            if self
                .write::<Service>("", &key, ExpectRev::Exact(e.mod_rev), WriteOp::Delete)
                .await?
                .is_some()
            {
                reclaimed += 1;
            }
        }
        if reclaimed > 0 {
            self.on_service_alloc_race();
        }
        Ok(reclaimed)
    }

    /// Every reservation at one pinned revision `r1`, then every live
    /// Service at `r2 >= r1` (see
    /// [`Self::reclaim_legacy_orphan_service_reservations`]).
    async fn reclaim_snapshot(
        &self,
    ) -> Result<(Vec<KvEntry>, ApiResult<Vec<Service>>), StoreError> {
        let (mut reservations, r1) = self.list_entries(SERVICE_IP_RESERVATIONS, None).await?;
        let (ports, _) = self.list_entries(NODE_PORT_RESERVATIONS, Some(r1)).await?;
        reservations.extend(ports);
        let (services, r2) = self.list_all_at::<Service>("", None).await?;
        debug_assert!(r2 >= r1, "the Service list is never older than r1");
        Ok((reservations, services))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored `clusterIP` written before strict IP validation keeps its
    /// IPv4 family on read and survives an update that omits `ipFamilies`.
    #[test]
    fn service_legacy_cluster_ip_formats_stay_ipv4() {
        for ip in ["010.96.0.10", "::ffff:10.96.0.10"] {
            let mut old = Service::default();
            old.spec.type_ = "ClusterIP".into();
            old.spec.cluster_ip = ip.into();
            default_on_read_service(&mut old, ClusterIpFamilies::SingleV4);
            assert_eq!(old.spec.ip_families, ["IPv4"], "{ip}");

            let mut new = old.clone();
            new.spec.ip_families.clear();
            init_ip_family_fields(&mut new, Some(&old), ClusterIpFamilies::SingleV4).unwrap();
            assert_eq!(new.spec.ip_families, ["IPv4"], "{ip}");
            assert!(init_ip_family_fields(&mut new, None, ClusterIpFamilies::SingleV4).is_err());
        }
    }

    #[test]
    fn cidr_bounds_and_membership() {
        let v4 = IpCidr::default_v4();
        let (lo, count) = v4.usable_bounds().unwrap();
        let hi = lo + u128::from(count - 1);
        assert_eq!(
            Ipv4Addr::from(u32::try_from(lo).unwrap()),
            Ipv4Addr::new(10, 96, 0, 1)
        );
        assert_eq!(
            Ipv4Addr::from(u32::try_from(hi).unwrap()),
            Ipv4Addr::new(10, 111, 255, 254)
        );
        assert!(v4.contains_usable("10.100.0.7".parse().unwrap()));
        assert!(!v4.contains_usable("10.112.0.1".parse().unwrap()));
        assert!(!v4.contains_usable("10.96.0.0".parse().unwrap()));
        assert!(!v4.contains_usable("10.111.255.255".parse().unwrap()));
        // Upstream KEP-3070 offsets: 256 for /12, 86 for 30000-32767.
        assert_eq!(calculate_ip_range_offset(12), 256);
        assert_eq!(calculate_ip_range_offset(24), 16);
        assert_eq!(calculate_ip_range_offset(28), 0);
        assert_eq!(calculate_port_range_offset(2768), 86);
        assert_eq!(calculate_port_range_offset(100), 16);
        assert_eq!(calculate_port_range_offset(16), 0);
        assert_eq!(calculate_port_range_offset(10000), 128);
        let mut u = InUse::default();
        let mut rng = AllocRng::from_seed(42);
        let IpAddr::V4(ip1) = u.next_ip_for_cidr(v4, &mut rng).unwrap() else {
            panic!("expected v4");
        };
        let IpAddr::V4(ip2) = u.next_ip_for_cidr(v4, &mut rng).unwrap() else {
            panic!("expected v4");
        };
        assert_ne!(ip1, ip2);
        // Dynamic IPs prefer the upper band (>= 10.96.1.1).
        assert!(u128::from(u32::from(ip1)) >= lo + 256);
        assert!(u128::from(u32::from(ip2)) >= lo + 256);
        let npr = NodePortRange::default();
        let p1 = u.next_port(npr, &mut rng).unwrap();
        let p2 = u.next_port(npr, &mut rng).unwrap();
        assert_ne!(p1, p2);
        // Dynamic NodePorts prefer the upper band (>= 30086).
        assert!((30086..=32767).contains(&p1));
        assert!((30086..=32767).contains(&p2));
    }

    #[test]
    fn ipv6_cidr_bounds_and_allocation() {
        // IPv6 CIDR skips ::0 and includes the all-ones broadcast address.
        let v6: IpCidr = "fd00:10:100::/124".parse().unwrap();
        assert!(!v6.contains_usable("fd00:10:100::".parse().unwrap()));
        assert!(v6.contains_usable("fd00:10:100::1".parse().unwrap()));
        assert!(v6.contains_usable("fd00:10:100::f".parse().unwrap()));
        assert!(!v6.contains_usable("fd00:10:100::10".parse().unwrap()));
        // IPv6 dynamic allocation uses the IPv6 CIDR (upper band for /112).
        let mut u = InUse::default();
        let mut rng = AllocRng::from_seed(42);
        let v6_big = IpCidr::default_v6();
        let IpAddr::V6(v6_1) = u.next_ip_for_cidr(v6_big, &mut rng).unwrap() else {
            panic!("expected v6");
        };
        assert!(v6_big.contains_usable(IpAddr::V6(v6_1)));
        assert!(u128::from(v6_1) >= u128::from(DEFAULT_IPV6_SERVICE_CIDR.0) + 1 + 256);
    }

    #[test]
    fn dynamic_band_falls_back_to_static_band_when_upper_exhausted() {
        let mut rng = AllocRng::from_seed(7);
        let mut used = BTreeSet::new();
        // Range [100, 109] (size 10), offset 3 => static [100..=102], dynamic [103..=109].
        for _ in 0..7 {
            let v = find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)).unwrap();
            assert!(
                (103..=109).contains(&v),
                "must exhaust upper band first: {v}"
            );
            assert!(used.insert(v));
        }
        // Upper band is now full; next 3 allocations must come from lower static band.
        for _ in 0..3 {
            let v = find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)).unwrap();
            assert!(
                (100..=102).contains(&v),
                "must fall back to lower band: {v}"
            );
            assert!(used.insert(v));
        }
        // Range completely full.
        assert_eq!(
            find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)),
            None
        );
    }

    #[test]
    fn configured_service_cidr_bounds_membership_and_allocation() {
        let k3s = ServiceCidr::new(Ipv4Addr::new(10, 43, 0, 0), 16).unwrap();
        assert_eq!(k3s.to_string(), "10.43.0.0/16");
        let (lo, hi) = k3s.bounds();
        assert_eq!(Ipv4Addr::from(lo), Ipv4Addr::new(10, 43, 0, 1));
        assert_eq!(Ipv4Addr::from(hi), Ipv4Addr::new(10, 43, 255, 254));
        assert!(k3s.member("10.43.0.10").is_some());
        // Network / broadcast addresses and the default range are outside.
        assert!(k3s.member("10.43.0.0").is_none());
        assert!(k3s.member("10.43.255.255").is_none());
        assert!(k3s.member("10.96.0.10").is_none());
        let mut u = InUse::default();
        let mut rng = AllocRng::from_seed(42);
        let ip = u.next_ip_for_cidr(k3s.to_ip_cidr(), &mut rng).unwrap();
        assert!(k3s.to_ip_cidr().contains_usable(ip));
        // Not network-aligned, or fewer than two hosts.
        assert!(ServiceCidr::new(Ipv4Addr::new(10, 43, 0, 1), 16).is_none());
        assert!(ServiceCidr::new(Ipv4Addr::new(10, 43, 0, 0), 31).is_none());
        let tiny = ServiceCidr::new(Ipv4Addr::new(10, 43, 0, 0), 30).unwrap();
        assert_eq!(tiny.bounds().1 - tiny.bounds().0, 1);
        let all = ServiceCidr::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();
        assert_eq!(all.bounds(), (1, u32::MAX - 1));
        assert_eq!(ServiceCidr::default(), ServiceCidr::DEFAULT);
    }

    #[test]
    fn ipv6_reservation_keys_are_canonical() {
        assert_eq!(
            ip_key("FD00:0:0::10"),
            Some(format!("{SERVICE_IP_RESERVATIONS}fd00::10"))
        );
        assert_eq!(ip_key("None"), None);
        let mut s = Service::default();
        s.spec.cluster_ip = "10.96.0.5".into();
        s.spec.cluster_ips = vec!["10.96.0.5".into(), "fd00::5".into()];
        let keys = reservation_keys(&s);
        assert!(keys.contains(&format!("{SERVICE_IP_RESERVATIONS}fd00::5")));
        assert_eq!(keys.len(), 2);
        let mut u = InUse::default();
        u.add(&s);
        assert!(!u.take_ip("fd00:0::5".parse().unwrap()));
        assert!(u.take_ip("fd00::6".parse().unwrap()));
    }
}
