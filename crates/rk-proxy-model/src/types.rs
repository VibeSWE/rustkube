//! Core desired-state data model for `rk-proxy-model`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::config::{IpCidr, ProxyConfig};

/// Default `ClientIP` session affinity timeout in seconds (`10800s` = 3 hours).
pub const DEFAULT_CLIENT_IP_TIMEOUT_SECONDS: u32 = 10_800;
/// Maximum `ClientIP` session affinity timeout per Kubernetes API validation (`86400s` = 24 hours).
pub const MAX_CLIENT_IP_TIMEOUT_SECONDS: u32 = 86_400;

/// IP address family for dual-stack service programming.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum IpFamily {
    /// IPv4 (`AF_INET` / `NFPROTO_IPV4`).
    V4 = 4,
    /// IPv6 (`AF_INET6` / `NFPROTO_IPV6`).
    V6 = 6,
}

const _: () = assert!(core::mem::size_of::<IpFamily>() == 1);

impl IpFamily {
    /// Derives the family of an [`IpAddr`].
    #[inline]
    #[must_use]
    pub const fn of_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// Parses Kubernetes `EndpointSlice.addressType` (`"IPv4"` / `"IPv6"`).
    #[must_use]
    pub fn from_address_type(address_type: &str) -> Option<Self> {
        match address_type {
            "IPv4" => Some(Self::V4),
            "IPv6" => Some(Self::V6),
            _ => None,
        }
    }

    /// Short lowercase suffix (`"v4"` or `"v6"`).
    #[inline]
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

/// Transport-layer protocol supported by Kubernetes Services.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Protocol {
    /// TCP (`IPPROTO_TCP = 6`).
    #[default]
    Tcp = 6,
    /// UDP (`IPPROTO_UDP = 17`).
    Udp = 17,
    /// SCTP (`IPPROTO_SCTP = 132`).
    Sctp = 132,
}

const _: () = assert!(core::mem::size_of::<Protocol>() == 1);

impl Protocol {
    /// Parses a Kubernetes protocol string (`""` defaults to `Tcp`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "" | "TCP" | "tcp" => Some(Self::Tcp),
            "UDP" | "udp" => Some(Self::Udp),
            "SCTP" | "sctp" => Some(Self::Sctp),
            _ => None,
        }
    }

    /// IANA L4 protocol number (`6`, `17`, `132`).
    #[inline]
    #[must_use]
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Canonical Kubernetes protocol name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Sctp => "SCTP",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Service traffic policy (`externalTrafficPolicy` / `internalTrafficPolicy`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum TrafficPolicy {
    /// Route to all cluster-wide ready endpoints (masquerades external traffic).
    #[default]
    Cluster = 0,
    /// Route strictly to node-local endpoints; drop/reject cleanly when 0 local endpoints
    /// (preserves client source IP for external traffic).
    Local = 1,
}

const _: () = assert!(core::mem::size_of::<TrafficPolicy>() == 1);

impl TrafficPolicy {
    /// Parses a Kubernetes traffic policy string (`"Local"` vs `"Cluster"` / empty).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw.eq_ignore_ascii_case("Local") {
            Self::Local
        } else {
            Self::Cluster
        }
    }
}

/// Kubernetes Service `sessionAffinity` mode.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SessionAffinity {
    /// Stateless load balancing (`sessionAffinity: None`).
    #[default]
    None,
    /// Sticky client IP affinity (`sessionAffinity: ClientIP`) with bounded timeout in seconds.
    ClientIp {
        /// Timeout in seconds (`1..=86400`, default `10800`).
        timeout_seconds: u32,
    },
}

const _: () = assert!(core::mem::size_of::<SessionAffinity>() <= 8);

impl SessionAffinity {
    /// Returns the sticky timeout in seconds when `ClientIp` affinity is active.
    #[inline]
    #[must_use]
    pub const fn client_ip_timeout(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::ClientIp { timeout_seconds } => Some(timeout_seconds),
        }
    }
}

/// Unique deterministic identifier for one `(Service, Port, IpFamily)` rule.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ServicePortId {
    /// Service namespace.
    pub namespace: Arc<str>,
    /// Service name.
    pub name: Arc<str>,
    /// `ServicePort.name` (may be empty for single-port services).
    pub port_name: Arc<str>,
    /// L4 protocol.
    pub protocol: Protocol,
    /// Service port number (`1..=65535`).
    pub port: u16,
    /// IP family (`V4` or `V6`).
    pub family: IpFamily,
}

impl ServicePortId {
    /// Deterministic short ASCII identifier suitable for nftables chain/set names
    /// (FNV-1a 64-bit hash + family suffix, guaranteed `<= 20` chars and valid nft identifier).
    #[must_use]
    pub fn short_id(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let feed = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            *h ^= 0xff;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        feed(&mut h, self.namespace.as_bytes());
        feed(&mut h, self.name.as_bytes());
        feed(&mut h, self.port_name.as_bytes());
        feed(&mut h, &[self.protocol.number()]);
        feed(&mut h, &self.port.to_be_bytes());
        feed(&mut h, &[self.family as u8]);
        format!("{}_{:016x}", self.family.suffix(), h)
    }
}

impl fmt::Display for ServicePortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}:{}:{}/{}",
            self.namespace,
            self.name,
            self.port_name,
            self.port,
            self.family.suffix()
        )
    }
}

/// Concrete backend pod endpoint `(ip, port)`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BackendEndpoint {
    /// Backend pod IP address (IPv4 or IPv6).
    pub ip: IpAddr,
    /// Resolved target port (`1..=65535`).
    pub port: u16,
}

const _: () = assert!(core::mem::size_of::<BackendEndpoint>() <= 24);

impl BackendEndpoint {
    /// Creates a new backend endpoint.
    #[inline]
    #[must_use]
    pub const fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }

    /// Returns the IP family of this backend.
    #[inline]
    #[must_use]
    pub const fn family(&self) -> IpFamily {
        IpFamily::of_ip(self.ip)
    }
}

/// Traffic path distinguishing internal ClusterIP vs external NodePort/LoadBalancer/ExternalIP.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum TrafficClass {
    /// Cluster-internal ClusterIP traffic (subject to `internalTrafficPolicy`).
    Internal = 0,
    /// External ingress traffic via NodePort, LoadBalancer, or ExternalIP
    /// (subject to `externalTrafficPolicy`; preserves source IP when `Local`).
    External = 1,
}

const _: () = assert!(core::mem::size_of::<TrafficClass>() == 1);

/// Dataplane dispatch lookup key (maps packets to a [`DispatchTarget`]).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DispatchKey {
    /// Virtual IP match (`ClusterIP`, `ExternalIP`, or `LoadBalancer` ingress IP).
    Vip {
        /// Destination IPv4 or IPv6 VIP.
        ip: IpAddr,
        /// Transport protocol.
        protocol: Protocol,
        /// Destination port.
        port: u16,
    },
    /// NodePort match (`fib daddr type local` excluding Tailscale CGNAT).
    NodePort {
        /// Address family.
        family: IpFamily,
        /// Transport protocol.
        protocol: Protocol,
        /// NodePort (`node_port_range`).
        port: u16,
    },
}

const _: () = assert!(core::mem::size_of::<DispatchKey>() <= 24);

impl DispatchKey {
    /// Returns the IP family of this dispatch key.
    #[inline]
    #[must_use]
    pub const fn family(&self) -> IpFamily {
        match *self {
            Self::Vip { ip, .. } => IpFamily::of_ip(ip),
            Self::NodePort { family, .. } => family,
        }
    }

    /// Returns the L4 protocol of this dispatch key.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        match *self {
            Self::Vip { protocol, .. } | Self::NodePort { protocol, .. } => protocol,
        }
    }

    /// Returns the L4 destination port of this dispatch key.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        match *self {
            Self::Vip { port, .. } | Self::NodePort { port, .. } => port,
        }
    }
}

/// Dataplane target resolved by looking up a [`DispatchKey`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DispatchTarget {
    /// Owning service port rule.
    pub service: ServicePortId,
    /// Internal vs external traffic class.
    pub traffic_class: TrafficClass,
    /// Whether matched packets should be marked for SNAT/masquerade (`fwmark |= 0x4000`).
    ///
    /// `false` for `externalTrafficPolicy: Local` so client source IPs are preserved!
    pub masquerade: bool,
    /// Optional `loadBalancerSourceRanges` allowlist applied to LoadBalancer VIPs.
    pub source_ranges: Vec<IpCidr>,
    /// `true` whenever `Service.spec.loadBalancerSourceRanges` is non-empty on
    /// the Service, even if zero CIDRs match this rule's IP family (dual-stack
    /// fail-closed: an IPv4-only allowlist MUST deny IPv6 instead of failing open).
    pub has_source_ranges: bool,
}

/// Compiled desired-state rule for one `(Service, Port, IpFamily)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServicePortRule {
    /// Unique deterministic identifier.
    pub id: ServicePortId,
    /// Service ClusterIP for `id.family`.
    pub cluster_ip: IpAddr,
    /// Optional validated NodePort (`NodePort` or `LoadBalancer` services).
    pub node_port: Option<u16>,
    /// Optional `appProtocol` metadata from `ServicePort` or `EndpointPort`.
    pub app_protocol: Option<String>,
    /// ExternalIPs matching `id.family`.
    pub external_ips: BTreeSet<IpAddr>,
    /// LoadBalancer ingress VIPs matching `id.family`.
    pub load_balancer_ips: BTreeSet<IpAddr>,
    /// Parsed `loadBalancerSourceRanges` matching `id.family`.
    pub load_balancer_source_ranges: Vec<IpCidr>,
    /// `true` whenever `Service.spec.loadBalancerSourceRanges` is non-empty on
    /// the Service (so dual-stack families with 0 matching CIDRs fail closed).
    pub has_load_balancer_source_ranges: bool,
    /// `internalTrafficPolicy` (`Cluster` or `Local`).
    pub internal_traffic_policy: TrafficPolicy,
    /// `externalTrafficPolicy` (`Cluster` or `Local`).
    pub external_traffic_policy: TrafficPolicy,
    /// `sessionAffinity` (`None` or `ClientIp { timeout_seconds }`).
    pub session_affinity: SessionAffinity,
    /// Optional `healthCheckNodePort` (`LoadBalancer` + `externalTrafficPolicy: Local`).
    pub health_check_node_port: Option<u16>,
    /// Sorted, deduplicated endpoints serving internal (`ClusterIP`) traffic.
    pub internal_endpoints: Arc<[BackendEndpoint]>,
    /// Sorted, deduplicated endpoints serving external (`NodePort`/`LoadBalancer`/`ExternalIP`) traffic.
    pub external_endpoints: Arc<[BackendEndpoint]>,
    /// Sorted, deduplicated cluster-wide endpoints (ignoring `internalTrafficPolicy: Local` and
    /// `externalTrafficPolicy: Local`), used for in-cluster pod and host-local traffic hitting an
    /// `externalTrafficPolicy: Local` VIP or NodePort.
    pub cluster_endpoints: Arc<[BackendEndpoint]>,
    /// Sorted, deduplicated endpoints whose EndpointSlice condition `serving` holds
    /// (omitted = `true`), whatever their readiness, termination, node, zone hints or
    /// the traffic policies: the backends an established UDP flow may stay translated
    /// to (upstream `pkg/proxy/conntrack/cleanup.go` `CleanStaleEntries` keeps every
    /// `IsServing()` endpoint so a Service change never breaks existing flows). An
    /// address listed by several entries counts once, a non-terminating entry winning
    /// over a terminating one (upstream `endpointslicecache.go` `addEndpoints`).
    /// Never a new-connection target by itself. Only UDP rules carry it (only
    /// UDP flows are reconciled, as upstream); empty for TCP and SCTP.
    pub serving_endpoints: Vec<BackendEndpoint>,
    /// Distinct local Ready endpoint IPs of this ServicePort (`IsReady() && IsLocal()`,
    /// upstream `endpointschangetracker.go:270-298`; a Ready terminating endpoint counts).
    ///
    /// Populated only when `health_check_node_port.is_some()` (empty otherwise).
    pub local_ready_ips: BTreeSet<IpAddr>,
    /// Service-wide count of distinct local Ready endpoint IPs for this Service and IP
    /// family, as upstream `LocalReadyEndpoints` (used for `healthCheckNodePort` and
    /// diagnostics).
    pub local_endpoint_count: usize,
}

impl ServicePortRule {
    /// Returns the endpoint list for `traffic_class`.
    #[inline]
    #[must_use]
    pub fn endpoints_for(&self, traffic_class: TrafficClass) -> &[BackendEndpoint] {
        match traffic_class {
            TrafficClass::Internal => &self.internal_endpoints,
            TrafficClass::External => &self.external_endpoints,
        }
    }

    /// Returns whether packets routed under `traffic_class` require unconditional
    /// external masquerade (`fwmark |= 0x4000`).
    ///
    /// * External traffic with `externalTrafficPolicy: Local` does NOT masquerade
    ///   (preserving client source IP!).
    /// * External traffic with `externalTrafficPolicy: Cluster` DOES masquerade
    ///   for non-pod sources (so return traffic from remote nodes routes back through this node).
    /// * Internal ClusterIP traffic is NOT unconditionally masqueraded: pod-to-pod
    ///   traffic inside `cluster_cidrs` preserves the real client pod source IP, while
    ///   non-pod origins are source-classified in the dataplane and pod-to-self
    ///   hairpin is handled separately by `@hairpin_v{4,6}`.
    #[inline]
    #[must_use]
    pub const fn should_masquerade(&self, traffic_class: TrafficClass) -> bool {
        match traffic_class {
            TrafficClass::Internal => false,
            TrafficClass::External => {
                matches!(self.external_traffic_policy, TrafficPolicy::Cluster)
            }
        }
    }

    /// Collects all unique IPv4 backend IPs referenced by this service rule.
    pub fn collect_hairpin_v4(&self, out: &mut BTreeSet<Ipv4Addr>) {
        let mut insert_all = |eps: &[BackendEndpoint]| {
            for ep in eps {
                if let IpAddr::V4(v4) = ep.ip {
                    out.insert(v4);
                }
            }
        };
        insert_all(&self.cluster_endpoints);
        if !Arc::ptr_eq(&self.internal_endpoints, &self.cluster_endpoints) {
            insert_all(&self.internal_endpoints);
        }
        if !Arc::ptr_eq(&self.external_endpoints, &self.cluster_endpoints)
            && !Arc::ptr_eq(&self.external_endpoints, &self.internal_endpoints)
        {
            insert_all(&self.external_endpoints);
        }
    }

    /// Collects all unique IPv6 backend IPs referenced by this service rule.
    pub fn collect_hairpin_v6(&self, out: &mut BTreeSet<Ipv6Addr>) {
        let mut insert_all = |eps: &[BackendEndpoint]| {
            for ep in eps {
                if let IpAddr::V6(v6) = ep.ip {
                    out.insert(v6);
                }
            }
        };
        insert_all(&self.cluster_endpoints);
        if !Arc::ptr_eq(&self.internal_endpoints, &self.cluster_endpoints) {
            insert_all(&self.internal_endpoints);
        }
        if !Arc::ptr_eq(&self.external_endpoints, &self.cluster_endpoints)
            && !Arc::ptr_eq(&self.external_endpoints, &self.internal_endpoints)
        {
            insert_all(&self.external_endpoints);
        }
    }
}

/// Complete, canonical, deterministic desired proxy state for a node.
#[derive(Clone, Debug, Default)]
pub struct ProxyState {
    /// Configuration snapshot used to compile this state.
    pub config: ProxyConfig,
    /// All active proxyable `(Service, Port, IpFamily)` rules.
    pub services: BTreeMap<ServicePortId, ServicePortRule>,
    /// Canonical IPv4 dataplane dispatch map (`ClusterIP`, `ExternalIP`, `LoadBalancer`, `NodePort`).
    pub dispatch_v4: BTreeMap<DispatchKey, DispatchTarget>,
    /// Canonical IPv6 dataplane dispatch map (`ClusterIP`, `ExternalIP`, `LoadBalancer`, `NodePort`).
    pub dispatch_v6: BTreeMap<DispatchKey, DispatchTarget>,
    /// Deduplicated set of all IPv4 backend pod IPs requiring hairpin SNAT.
    pub hairpin_v4: BTreeSet<Ipv4Addr>,
    /// Deduplicated set of all IPv6 backend pod IPs requiring hairpin SNAT.
    pub hairpin_v6: BTreeSet<Ipv6Addr>,
    /// RC16FC-07-R9: the UDP EndpointSlice fingerprints that decide WHETHER a
    /// UDP conntrack cleanup is due (never what it deletes). Not a dataplane
    /// input: [`crate::diff()`] ignores it.
    pub udp_slices: UdpSliceDigest,
    /// Per-`(namespace, service_name, IpFamily)` contributions to [`Self::udp_slices`]
    /// for `O(Δ)` incremental updates in [`Self::apply_dirty_services`].
    pub(crate) udp_slice_sums: BTreeMap<(Arc<str>, Arc<str>, IpFamily), u64>,
}

impl PartialEq for ProxyState {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.services == other.services
            && self.dispatch_v4 == other.dispatch_v4
            && self.dispatch_v6 == other.dispatch_v6
            && self.hairpin_v4 == other.hairpin_v4
            && self.hairpin_v6 == other.hairpin_v6
            && self.udp_slices == other.udp_slices
    }
}

impl Eq for ProxyState {}

/// RC16FC-07-R9: per IP family, one fingerprint over the EndpointSlices of
/// every Service (keyed `(namespace, kubernetes.io/service-name)`, whether or
/// not that Service exists) whose slices carry a UDP port with at least one
/// endpoint.
///
/// It mirrors upstream kube-proxy v1.37.3's UDP conntrack cleanup trigger.
/// Each family's proxier sees only slices of its address type
/// (`pkg/proxy/endpointschangetracker.go:80-83`), keyed by the namespace and
/// service-name label (`endpointslicecache.go:311-320`); any change of such a
/// slice object is a change for that Service (`endpointslicecache.go:261-283`,
/// `reflect.DeepEqual`). The sync cleans up when a changed Service had or has
/// a UDP `ServicePortName` with endpoints (`endpointschangetracker.go:211-229`,
/// `endpointslicecache.go:291-306` keeps only ports with endpoints;
/// `nftables/proxier.go:1916-1919`). Two digests differ for a family exactly
/// when such a change happened between them: a Service enters or leaves the
/// map, or one of its slices changes. A Service-only change never does.
///
/// The fingerprint is the wrapping sum of a 64-bit hash of the `Debug` form
/// of each such slice (all fields: namespace, name, labels and the
/// `resourceVersion` included, so any update the API server stores changes
/// it), so it is independent of input order and costs no allocation; `0`
/// means no such slice. An equal sum for different slice sets would miss one
/// trigger; the next change of that family runs the cleanup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpSliceDigest {
    /// IPv4 slices.
    pub v4: u64,
    /// IPv6 slices.
    pub v6: u64,
}

impl UdpSliceDigest {
    /// The fingerprint of `family`.
    #[must_use]
    pub fn family(&self, family: IpFamily) -> u64 {
        match family {
            IpFamily::V4 => self.v4,
            IpFamily::V6 => self.v6,
        }
    }

    /// Mutable [`Self::family`].
    pub fn family_mut(&mut self, family: IpFamily) -> &mut u64 {
        match family {
            IpFamily::V4 => &mut self.v4,
            IpFamily::V6 => &mut self.v6,
        }
    }
}

impl ProxyState {
    /// Creates an empty [`ProxyState`] for `config`.
    #[must_use]
    pub fn empty(config: ProxyConfig) -> Self {
        Self {
            config,
            services: BTreeMap::new(),
            dispatch_v4: BTreeMap::new(),
            dispatch_v6: BTreeMap::new(),
            hairpin_v4: BTreeSet::new(),
            hairpin_v6: BTreeSet::new(),
            udp_slices: UdpSliceDigest::default(),
            udp_slice_sums: BTreeMap::new(),
        }
    }

    /// Total number of compiled `(Service, Port, IpFamily)` rules.
    #[inline]
    #[must_use]
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// Total number of dispatch entries across IPv4 and IPv6.
    #[inline]
    #[must_use]
    pub fn dispatch_count(&self) -> usize {
        self.dispatch_v4.len() + self.dispatch_v6.len()
    }
}
