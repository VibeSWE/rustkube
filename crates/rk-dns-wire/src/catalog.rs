//! Immutable lock-free Kubernetes DNS 1.1.0 cluster catalog.
//!
//! Built once per snapshot update into flat contiguous arena-backed slices with
//! open-addressed FNV-1a lookup tables. Every steady-state lookup, `ndots:5`
//! fast-`NXDOMAIN`, `NOERROR/NODATA`, `SRV`, `CNAME`, `PTR`, `Pod`, and `TXT`
//! resolution performs **zero heap allocations**.

#![forbid(unsafe_code)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use crate::error::{DnsError, DnsErrorKind};
use crate::wire::{
    AppendOutcome, ParseOutcome, ParsedQuery, Rcode, RecordType, ResponseBuilder, SoaParams,
    Transport, WireName, encode_error_response, parse_query,
};

/// Default Kubernetes cluster DNS domain.
pub const DEFAULT_CLUSTER_DOMAIN: &str = "cluster.local";

/// Kubernetes DNS Specification version advertised via `dns-version.<domain>` TXT.
pub const K8S_DNS_SPEC_VERSION: &[u8] = b"1.1.0";

/// Default positive answer TTL in seconds (matches CoreDNS Kubernetes default).
pub const DEFAULT_TTL_SECONDS: u32 = 30;

/// Default negative caching (`NXDOMAIN` / `NODATA`) SOA minimum TTL in seconds.
pub const DEFAULT_NEGATIVE_TTL_SECONDS: u32 = 30;

const SOA_REFRESH: u32 = 7_200;
const SOA_RETRY: u32 = 1_800;
const SOA_EXPIRE: u32 = 86_400;
const EMPTY_SLOT: u32 = u32::MAX;
const MAX_CNAME_HOPS: usize = 4;
const IN_ADDR_ARPA_WIRE: &[u8] = b"\x07in-addr\x04arpa\x00";
const IP6_ARPA_WIRE: &[u8] = b"\x03ip6\x04arpa\x00";

// FNV-1a 64-bit constants (fast, deterministic, non-SipHash for internal lookup).
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Transport protocol for Kubernetes Service named ports (`SRV` queries).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum PortProtocol {
    /// TCP (`_tcp`).
    #[default]
    Tcp = 0,
    /// UDP (`_udp`).
    Udp = 1,
    /// SCTP (`_sctp`).
    Sctp = 2,
}

const _: () = assert!(core::mem::size_of::<PortProtocol>() == 1);

impl PortProtocol {
    /// Parses a protocol label (case-insensitive `"tcp"`, `"udp"`, `"sctp"`).
    #[inline]
    #[must_use]
    pub fn from_label(label: &[u8]) -> Option<Self> {
        if label.eq_ignore_ascii_case(b"tcp") {
            Some(Self::Tcp)
        } else if label.eq_ignore_ascii_case(b"udp") {
            Some(Self::Udp)
        } else if label.eq_ignore_ascii_case(b"sctp") {
            Some(Self::Sctp)
        } else {
            None
        }
    }

    /// Returns the lowercase wire protocol label (`"tcp"`, `"udp"`, `"sctp"`).
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }
}

/// Pod IP resolution mode for `<ip>.<ns>.pod.<cluster-domain>` queries.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum PodLookupMode {
    /// Resolve any syntactically valid `<a-b-c-d>.<ns>.pod.<domain>` or
    /// `<dashed-ipv6>.<ns>.pod.<domain>` directly without requiring a
    /// [`PodRecord`] entry (matches CoreDNS `pods insecure`).
    #[default]
    Insecure = 0,
    /// Only resolve pod IP queries matching a registered `(namespace, ip)` in
    /// the catalog (matches CoreDNS `pods verified`).
    Verified = 1,
}

const _: () = assert!(core::mem::size_of::<PodLookupMode>() == 1);

/// Named Service or Endpoint port used for Kubernetes DNS `SRV` queries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServicePort {
    /// Lowercase or mixed-case port name (e.g. `"http"`, `"metrics"`).
    pub name: String,
    /// Transport protocol (`Tcp`, `Udp`, `Sctp`).
    pub protocol: PortProtocol,
    /// Port number (`1..=65535`).
    pub port: u16,
}

const _: () = assert!(core::mem::size_of::<ServicePort>() <= 32);

impl ServicePort {
    /// Creates a new named port descriptor.
    #[must_use]
    pub fn new(name: impl Into<String>, protocol: PortProtocol, port: u16) -> Self {
        Self {
            name: name.into(),
            protocol,
            port,
        }
    }
}

/// Single EndpointSlice endpoint backing a Headless Service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointRecord {
    /// Endpoint IPv4 or IPv6 address.
    pub ip: IpAddr,
    /// Optional pod/StatefulSet hostname (`endpoint.hostname`); when `None` or
    /// empty, a dashed-IP hostname (`10-244-0-5`) is synthesized per K8s DNS 1.1.0.
    pub hostname: Option<String>,
    /// Endpoint port overrides (falls back to parent Service ports when empty).
    pub ports: Vec<ServicePort>,
    /// `true` when the endpoint is ready to serve traffic.
    pub ready: bool,
}

const _: () = assert!(core::mem::size_of::<EndpointRecord>() <= 80);

impl EndpointRecord {
    /// Creates a ready endpoint with no explicit hostname or port overrides.
    #[must_use]
    pub fn ready(ip: IpAddr) -> Self {
        Self {
            ip,
            hostname: None,
            ports: Vec::new(),
            ready: true,
        }
    }

    /// Creates a ready endpoint with an explicit StatefulSet/pod hostname.
    #[must_use]
    pub fn with_hostname(ip: IpAddr, hostname: impl Into<String>) -> Self {
        Self {
            ip,
            hostname: Some(hostname.into()),
            ports: Vec::new(),
            ready: true,
        }
    }
}

/// Kubernetes Service kind represented in [`ServiceRecord`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceKind {
    /// Standard ClusterIP / NodePort / LoadBalancer service with one or more
    /// ClusterIPs (single-stack IPv4, IPv6, or dual-stack).
    ClusterIp {
        /// ClusterIP addresses assigned to this Service.
        cluster_ips: Vec<IpAddr>,
    },
    /// Headless Service (`clusterIP: None`) backed directly by EndpointSlices.
    Headless {
        /// Backing endpoints.
        endpoints: Vec<EndpointRecord>,
        /// Mirror of `spec.publishNotReadyAddresses`.
        publish_not_ready_addresses: bool,
    },
    /// ExternalName Service returning a `CNAME` to `external_name`.
    ExternalName {
        /// External DNS target (e.g. `"api.example.com"`).
        external_name: String,
    },
}

/// Input Kubernetes Service snapshot entry for [`CatalogBuilder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceRecord {
    /// Kubernetes Service namespace.
    pub namespace: String,
    /// Kubernetes Service name.
    pub name: String,
    /// Service kind and addresses/endpoints/CNAME target.
    pub kind: ServiceKind,
    /// Service named ports (used for `_<port>._<proto>.<svc>.<ns>.svc.<domain>` SRV).
    pub ports: Vec<ServicePort>,
}

const _: () = assert!(core::mem::size_of::<ServiceRecord>() <= 128);

impl ServiceRecord {
    /// Convenience constructor for a ClusterIP Service.
    #[must_use]
    pub fn cluster_ip(
        namespace: impl Into<String>,
        name: impl Into<String>,
        cluster_ips: Vec<IpAddr>,
        ports: Vec<ServicePort>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            kind: ServiceKind::ClusterIp { cluster_ips },
            ports,
        }
    }

    /// Convenience constructor for a Headless Service (`clusterIP: None`).
    #[must_use]
    pub fn headless(
        namespace: impl Into<String>,
        name: impl Into<String>,
        endpoints: Vec<EndpointRecord>,
        ports: Vec<ServicePort>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            kind: ServiceKind::Headless {
                endpoints,
                publish_not_ready_addresses: false,
            },
            ports,
        }
    }

    /// Convenience constructor for an ExternalName Service.
    #[must_use]
    pub fn external_name(
        namespace: impl Into<String>,
        name: impl Into<String>,
        external_name: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            kind: ServiceKind::ExternalName {
                external_name: external_name.into(),
            },
            ports: Vec::new(),
        }
    }
}

/// Input Pod IP record for verified pod lookups and reverse `PTR` records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodRecord {
    /// Pod namespace.
    pub namespace: String,
    /// Pod IPv4 or IPv6 address.
    pub ip: IpAddr,
    /// Optional `pod.spec.hostname` (when combined with `subdomain`).
    pub hostname: Option<String>,
    /// Optional `pod.spec.subdomain` (Service name for reverse PTR target).
    pub subdomain: Option<String>,
}

const _: () = assert!(core::mem::size_of::<PodRecord>() <= 96);

impl PodRecord {
    /// Creates a basic pod IP record without hostname/subdomain.
    #[must_use]
    pub fn new(namespace: impl Into<String>, ip: IpAddr) -> Self {
        Self {
            namespace: namespace.into(),
            ip,
            hostname: None,
            subdomain: None,
        }
    }
}

/// Configuration for building an immutable [`DnsCatalog`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogConfig {
    /// Cluster DNS domain (default `"cluster.local"`).
    pub cluster_domain: String,
    /// Positive answer TTL in seconds (default `30`).
    pub default_ttl: u32,
    /// SOA negative-cache TTL in seconds (default `30`).
    pub negative_ttl: u32,
    /// SOA zone serial number (default `1`).
    pub soa_serial: u32,
    /// Pod `<ip>.<ns>.pod.<domain>` lookup mode (default [`PodLookupMode::Insecure`]).
    pub pod_lookup_mode: PodLookupMode,
}

const _: () = assert!(core::mem::size_of::<CatalogConfig>() <= 48);

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_owned(),
            default_ttl: DEFAULT_TTL_SECONDS,
            negative_ttl: DEFAULT_NEGATIVE_TTL_SECONDS,
            soa_serial: 1,
            pod_lookup_mode: PodLookupMode::Insecure,
        }
    }
}

/// Outcome flags packed into a single byte for [`ResolveOutcome::Responded`].
pub const OUTCOME_FLAG_TRUNCATED: u8 = 0x01;
/// Set when the response is a `NOERROR` NODATA (empty Answer + Authority SOA).
pub const OUTCOME_FLAG_NODATA: u8 = 0x02;
/// Set when the catalog answered authoritatively (`AA = 1`).
pub const OUTCOME_FLAG_AUTHORITATIVE: u8 = 0x04;
/// Set when an `ExternalName` Service resolved to an out-of-zone target for a
/// non-`CNAME` query, signalling the recursive server to chase the terminal
/// CNAME target via upstream resolvers and stitch the answer RRs.
pub const OUTCOME_FLAG_CHASE_CNAME: u8 = 0x08;

/// Result of resolving a DNS query packet against a [`DnsCatalog`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ResolveOutcome {
    /// Response encoded directly into the caller's output buffer (`len` bytes).
    Responded {
        /// Serialized response byte length in the output buffer.
        len: usize,
        /// Final response code (`NOERROR`, `NXDOMAIN`, `FORMERR`, `BADVERS`, etc.).
        rcode: Rcode,
        /// Bitmask of `OUTCOME_FLAG_*`.
        flags: u8,
    },
    /// Valid query for an external domain (outside `<cluster-domain>` and not
    /// matching any cluster reverse PTR); forward to upstream or refuse.
    Upstream,
    /// Packet too short (< 12 B) or already a response (`QR = 1`); drop silently.
    Drop,
}

impl ResolveOutcome {
    /// Returns `true` if `OUTCOME_FLAG_TRUNCATED` is set on a [`Self::Responded`].
    #[inline]
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        match self {
            Self::Responded { flags, .. } => (flags & OUTCOME_FLAG_TRUNCATED) != 0,
            Self::Upstream | Self::Drop => false,
        }
    }

    /// Returns `true` if `OUTCOME_FLAG_NODATA` is set on a [`Self::Responded`].
    #[inline]
    #[must_use]
    pub const fn is_nodata(self) -> bool {
        match self {
            Self::Responded { flags, .. } => (flags & OUTCOME_FLAG_NODATA) != 0,
            Self::Upstream | Self::Drop => false,
        }
    }
}

// ============================================================================
// Internal flat arena-backed catalog representation
// ============================================================================

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct Span {
    start: u32,
    len: u16,
}

const _: () = assert!(core::mem::size_of::<Span>() == 8);

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct RangeSpan {
    start: u32,
    len: u32,
}

const _: () = assert!(core::mem::size_of::<RangeSpan>() == 8);

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
enum CompiledServiceKind {
    ClusterIp = 0,
    Headless = 1,
    ExternalName = 2,
}

#[derive(Copy, Clone, Debug)]
struct ServiceEntry {
    ns: Span,
    name: Span,
    external_wire: Span,
    v4_range: RangeSpan,
    v6_range: RangeSpan,
    ep_range: RangeSpan,
    srv_range: RangeSpan,
    port_range: RangeSpan,
    kind: CompiledServiceKind,
}

const _: () = assert!(core::mem::size_of::<ServiceEntry>() <= 80);

#[derive(Copy, Clone, Debug)]
struct CompiledPort {
    name: Span,
    port: u16,
    protocol: PortProtocol,
}

const _: () = assert!(core::mem::size_of::<CompiledPort>() <= 16);

#[derive(Copy, Clone, Debug)]
struct CompiledEndpoint {
    hostname: Span,
    ip: IpAddr,
}

const _: () = assert!(core::mem::size_of::<CompiledEndpoint>() <= 40);

#[derive(Copy, Clone, Debug)]
struct CompiledSrv {
    port_name: Span,
    target_wire: Span,
    port: u16,
    protocol: PortProtocol,
}

const _: () = assert!(core::mem::size_of::<CompiledSrv>() <= 24);

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct IpKey {
    family: u8, // 4 or 6
    bytes: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<IpKey>() <= 20);

impl IpKey {
    #[inline]
    const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, d] = v4.octets();
                Self {
                    family: 4,
                    bytes: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                }
            }
            IpAddr::V6(v6) => Self {
                family: 6,
                bytes: v6.octets(),
            },
        }
    }

    #[inline]
    fn hash_fnv1a(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h ^= u64::from(self.family);
        h = h.wrapping_mul(FNV_PRIME);
        let len = if self.family == 4 { 4 } else { 16 };
        if let Some(slice) = self.bytes.get(..len) {
            for &b in slice {
                h ^= u64::from(b);
                h = h.wrapping_mul(FNV_PRIME);
            }
        }
        h
    }
}

#[derive(Copy, Clone, Debug)]
struct PtrEntry {
    key: IpKey,
    target_wire: Span,
}

const _: () = assert!(core::mem::size_of::<PtrEntry>() <= 28);

#[derive(Copy, Clone, Debug)]
struct VerifiedPodEntry {
    ns: Span,
    key: IpKey,
}

const _: () = assert!(core::mem::size_of::<VerifiedPodEntry>() <= 28);

/// Immutable, arena-packed Kubernetes DNS 1.1.0 snapshot catalog.
///
/// Designed to be wrapped in `Arc<DnsCatalog>` and atomically swapped on
/// Service/EndpointSlice/Pod updates while all worker threads read lock-free
/// with zero heap allocations.
#[derive(Debug)]
pub struct DnsCatalog {
    arena: Box<[u8]>,
    domain_wire: Span,
    domain_labels: Box<[Span]>,
    soa_mname_wire: Span,
    soa_rname_wire: Span,
    default_ttl: u32,
    negative_ttl: u32,
    soa_serial: u32,
    pod_lookup_mode: PodLookupMode,
    services: Box<[ServiceEntry]>,
    service_index: Box<[u32]>,
    namespaces: Box<[Span]>,
    ns_index: Box<[u32]>,
    v4_ips: Box<[Ipv4Addr]>,
    v6_ips: Box<[Ipv6Addr]>,
    ports: Box<[CompiledPort]>,
    endpoints: Box<[CompiledEndpoint]>,
    srvs: Box<[CompiledSrv]>,
    ptrs: Box<[PtrEntry]>,
    ptr_index: Box<[u32]>,
    verified_pods: Box<[VerifiedPodEntry]>,
    pod_index: Box<[u32]>,
}

const _: () = assert!(core::mem::size_of::<DnsCatalog>() <= 320);

/// Builder that compiles Kubernetes Service and Pod records into an immutable
/// [`DnsCatalog`] snapshot.
#[derive(Debug)]
pub struct CatalogBuilder {
    config: CatalogConfig,
    services: Vec<ServiceRecord>,
    pods: Vec<PodRecord>,
}

const _: () = assert!(core::mem::size_of::<CatalogBuilder>() <= 96);

impl CatalogBuilder {
    /// Creates a new catalog builder with default `cluster.local` configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(CatalogConfig::default())
    }

    /// Creates a new catalog builder with custom [`CatalogConfig`].
    #[must_use]
    pub fn with_config(config: CatalogConfig) -> Self {
        Self {
            config,
            services: Vec::new(),
            pods: Vec::new(),
        }
    }

    /// Adds a Kubernetes Service record (ClusterIP, Headless, or ExternalName).
    pub fn add_service(&mut self, svc: ServiceRecord) -> &mut Self {
        self.services.push(svc);
        self
    }

    /// Adds a Kubernetes Pod IP record (used for reverse PTR and verified mode).
    pub fn add_pod(&mut self, pod: PodRecord) -> &mut Self {
        self.pods.push(pod);
        self
    }

    /// Compiles all registered records into a flat, immutable [`DnsCatalog`].
    pub fn build(self) -> Result<DnsCatalog, DnsError> {
        let domain_name = WireName::from_dotted(&self.config.cluster_domain)?;
        if domain_name.label_count() == 0 {
            return Err(DnsError::new(
                DnsErrorKind::InvalidCatalogInput,
                "cluster_domain must contain at least one label",
            ));
        }

        let caps = BuildCaps::from_records(&self.services, &self.pods, self.config.pod_lookup_mode);
        let mut st = BuildArena::new(&domain_name, &caps)?;
        for svc in &self.services {
            st.compile_service(&domain_name, svc)?;
        }
        for pod in &self.pods {
            st.compile_pod(&domain_name, pod, self.config.pod_lookup_mode)?;
        }
        Ok(st.finish(&self.config))
    }
}

/// Pre-computed element counts for the flat tables [`BuildArena`] fills, so
/// `CatalogBuilder::build` reserves each table once instead of growing it by
/// doubling from empty (and then shrinking again in `into_boxed_slice`).
///
/// `services`, `ports`, `endpoints`, `ptrs` (before `dedup_ptrs`) and
/// `verified_pods` are exact; `v4_ips` / `v6_ips` / `srvs` are upper bounds
/// because headless compilation drops per-service duplicate IPs and SRVs.
/// Capacity never affects table contents or ordering.
#[derive(Copy, Clone, Debug, Default)]
struct BuildCaps {
    services: usize,
    pods: usize,
    v4_ips: usize,
    v6_ips: usize,
    ports: usize,
    endpoints: usize,
    srvs: usize,
    ptrs: usize,
}

const _: () = assert!(core::mem::size_of::<BuildCaps>() <= 64);

impl BuildCaps {
    /// Mirrors the push sites of `BuildArena::compile_service`,
    /// `compile_headless_service`, and `BuildArena::compile_pod`.
    fn from_records(
        services: &[ServiceRecord],
        pods: &[PodRecord],
        pod_lookup_mode: PodLookupMode,
    ) -> Self {
        let verified_pods = if pod_lookup_mode == PodLookupMode::Verified {
            pods.len()
        } else {
            0
        };
        let mut caps = Self {
            services: services.len(),
            pods: verified_pods,
            ptrs: pods.len(),
            ..Self::default()
        };
        for svc in services {
            let named_ports = named_port_count(&svc.ports);
            caps.ports = caps.ports.saturating_add(named_ports);
            match &svc.kind {
                ServiceKind::ClusterIp { cluster_ips } => {
                    let v4 = cluster_ips.iter().filter(|ip| ip.is_ipv4()).count();
                    caps.v4_ips = caps.v4_ips.saturating_add(v4);
                    caps.v6_ips = caps
                        .v6_ips
                        .saturating_add(cluster_ips.len().saturating_sub(v4));
                    caps.ptrs = caps.ptrs.saturating_add(cluster_ips.len());
                    caps.srvs = caps.srvs.saturating_add(named_ports);
                }
                ServiceKind::Headless {
                    endpoints,
                    publish_not_ready_addresses,
                } => {
                    for ep in endpoints {
                        if !ep.ready && !*publish_not_ready_addresses {
                            continue;
                        }
                        if ep.ip.is_ipv4() {
                            caps.v4_ips = caps.v4_ips.saturating_add(1);
                        } else {
                            caps.v6_ips = caps.v6_ips.saturating_add(1);
                        }
                        caps.endpoints = caps.endpoints.saturating_add(1);
                        caps.ptrs = caps.ptrs.saturating_add(1);
                        let active_ports: &[ServicePort] = if ep.ports.is_empty() {
                            &svc.ports
                        } else {
                            &ep.ports
                        };
                        caps.srvs = caps.srvs.saturating_add(named_port_count(active_ports));
                    }
                }
                ServiceKind::ExternalName { .. } => {}
            }
        }
        caps
    }
}

#[inline]
fn named_port_count(ports: &[ServicePort]) -> usize {
    ports.iter().filter(|p| !p.name.is_empty()).count()
}

struct BuildArena {
    arena: Vec<u8>,
    domain_wire: Span,
    domain_labels: Vec<Span>,
    soa_mname_wire: Span,
    soa_rname_wire: Span,
    services: Vec<ServiceEntry>,
    v4_ips: Vec<Ipv4Addr>,
    v6_ips: Vec<Ipv6Addr>,
    ports: Vec<CompiledPort>,
    endpoints: Vec<CompiledEndpoint>,
    srvs: Vec<CompiledSrv>,
    ptrs: Vec<PtrEntry>,
    namespaces: Vec<Span>,
    port_names: Vec<Span>,
    verified_pods: Vec<VerifiedPodEntry>,
}

impl BuildArena {
    fn new(domain_name: &WireName, caps: &BuildCaps) -> Result<Self, DnsError> {
        let mut arena: Vec<u8> = Vec::with_capacity(4096);
        let domain_wire = push_wire_lower(&mut arena, domain_name.wire_bytes())?;
        let mut domain_labels = Vec::with_capacity(domain_name.label_count());
        for idx in 0..domain_name.label_count() {
            if let Some(lab) = domain_name.label(idx) {
                domain_labels.push(push_ascii_lower(&mut arena, lab)?);
            }
        }
        let soa_mname_wire = push_prefixed_wire(&mut arena, &[b"ns", b"dns"], domain_name)?;
        let soa_rname_wire = push_prefixed_wire(&mut arena, &[b"hostmaster"], domain_name)?;
        Ok(Self {
            arena,
            domain_wire,
            domain_labels,
            soa_mname_wire,
            soa_rname_wire,
            services: Vec::with_capacity(caps.services),
            v4_ips: Vec::with_capacity(caps.v4_ips),
            v6_ips: Vec::with_capacity(caps.v6_ips),
            ports: Vec::with_capacity(caps.ports),
            endpoints: Vec::with_capacity(caps.endpoints),
            srvs: Vec::with_capacity(caps.srvs),
            ptrs: Vec::with_capacity(caps.ptrs),
            namespaces: Vec::new(),
            port_names: Vec::new(),
            verified_pods: Vec::with_capacity(caps.pods),
        })
    }

    fn compile_service(
        &mut self,
        domain_name: &WireName,
        svc: &ServiceRecord,
    ) -> Result<(), DnsError> {
        let Self {
            arena,
            services,
            v4_ips,
            v6_ips,
            ports,
            endpoints,
            srvs,
            ptrs,
            namespaces,
            port_names,
            ..
        } = self;

        validate_label(&svc.namespace)?;
        validate_label(&svc.name)?;
        let ns_span = intern_ascii_lower(arena, namespaces, svc.namespace.as_bytes())?;
        let name_span = push_ascii_lower(arena, svc.name.as_bytes())?;

        let fqdn_wire = push_prefixed_wire(
            arena,
            &[svc.name.as_bytes(), svc.namespace.as_bytes(), b"svc"],
            domain_name,
        )?;

        let port_start = u32_len(ports.len())?;
        for p in &svc.ports {
            if !p.name.is_empty() {
                let pname = intern_ascii_lower(arena, port_names, p.name.as_bytes())?;
                ports.push(CompiledPort {
                    name: pname,
                    port: p.port,
                    protocol: p.protocol,
                });
            }
        }
        let port_len = u32_len(ports.len())? - port_start;

        let v4_start = u32_len(v4_ips.len())?;
        let v6_start = u32_len(v6_ips.len())?;
        let ep_start = u32_len(endpoints.len())?;
        let srv_start = u32_len(srvs.len())?;
        let mut external_wire = Span::default();

        let compiled_kind = match &svc.kind {
            ServiceKind::ClusterIp { cluster_ips } => {
                for &ip in cluster_ips {
                    match ip {
                        IpAddr::V4(v4) => v4_ips.push(v4),
                        IpAddr::V6(v6) => v6_ips.push(v6),
                    }
                    ptrs.push(PtrEntry {
                        key: IpKey::from_ip(ip),
                        target_wire: fqdn_wire,
                    });
                }
                for p in ports
                    .get(port_start as usize..(port_start + port_len) as usize)
                    .unwrap_or(&[])
                {
                    srvs.push(CompiledSrv {
                        port_name: p.name,
                        target_wire: fqdn_wire,
                        port: p.port,
                        protocol: p.protocol,
                    });
                }
                CompiledServiceKind::ClusterIp
            }
            ServiceKind::Headless {
                endpoints: svc_eps,
                publish_not_ready_addresses,
            } => {
                compile_headless_service(
                    arena,
                    port_names,
                    domain_name,
                    svc,
                    svc_eps,
                    *publish_not_ready_addresses,
                    v4_ips,
                    v6_ips,
                    endpoints,
                    srvs,
                    ptrs,
                )?;
                CompiledServiceKind::Headless
            }
            ServiceKind::ExternalName { external_name } => {
                let ext = WireName::from_dotted(external_name)?;
                external_wire = push_wire_lower(arena, ext.wire_bytes())?;
                CompiledServiceKind::ExternalName
            }
        };

        let v4_len = u32_len(v4_ips.len())? - v4_start;
        let v6_len = u32_len(v6_ips.len())? - v6_start;
        let ep_len = u32_len(endpoints.len())? - ep_start;
        let srv_len = u32_len(srvs.len())? - srv_start;

        services.push(ServiceEntry {
            ns: ns_span,
            name: name_span,
            external_wire,
            v4_range: RangeSpan {
                start: v4_start,
                len: v4_len,
            },
            v6_range: RangeSpan {
                start: v6_start,
                len: v6_len,
            },
            ep_range: RangeSpan {
                start: ep_start,
                len: ep_len,
            },
            srv_range: RangeSpan {
                start: srv_start,
                len: srv_len,
            },
            port_range: RangeSpan {
                start: port_start,
                len: port_len,
            },
            kind: compiled_kind,
        });
        Ok(())
    }

    fn compile_pod(
        &mut self,
        domain_name: &WireName,
        pod: &PodRecord,
        pod_lookup_mode: PodLookupMode,
    ) -> Result<(), DnsError> {
        validate_label(&pod.namespace)?;
        let key = IpKey::from_ip(pod.ip);
        if pod_lookup_mode == PodLookupMode::Verified {
            let ns_span = intern_ascii_lower(
                &mut self.arena,
                &mut self.namespaces,
                pod.namespace.as_bytes(),
            )?;
            self.verified_pods
                .push(VerifiedPodEntry { ns: ns_span, key });
        }

        let ptr_target = match (&pod.hostname, &pod.subdomain) {
            (Some(h), Some(sub)) if !h.is_empty() && !sub.is_empty() => {
                validate_label(h)?;
                validate_label(sub)?;
                push_prefixed_wire(
                    &mut self.arena,
                    &[
                        h.as_bytes(),
                        sub.as_bytes(),
                        pod.namespace.as_bytes(),
                        b"svc",
                    ],
                    domain_name,
                )?
            }
            _ => {
                let mut ip_buf = [0u8; 64];
                let ip_label = format_dashed_ip(pod.ip, &mut ip_buf);
                push_prefixed_wire(
                    &mut self.arena,
                    &[ip_label, pod.namespace.as_bytes(), b"pod"],
                    domain_name,
                )?
            }
        };
        self.ptrs.push(PtrEntry {
            key,
            target_wire: ptr_target,
        });
        Ok(())
    }

    fn finish(mut self, config: &CatalogConfig) -> DnsCatalog {
        dedup_ptrs(&self.arena, &mut self.ptrs);
        let service_index = build_service_index(&self.arena, &self.services);
        let ns_index = build_ns_index(&self.arena, &self.namespaces);
        let ptr_index = build_ptr_index(&self.ptrs);
        let pod_index = if config.pod_lookup_mode == PodLookupMode::Verified {
            build_pod_index(&self.arena, &self.verified_pods)
        } else {
            Vec::new()
        };

        DnsCatalog {
            arena: self.arena.into_boxed_slice(),
            domain_wire: self.domain_wire,
            domain_labels: self.domain_labels.into_boxed_slice(),
            soa_mname_wire: self.soa_mname_wire,
            soa_rname_wire: self.soa_rname_wire,
            default_ttl: config.default_ttl,
            negative_ttl: config.negative_ttl,
            soa_serial: config.soa_serial,
            pod_lookup_mode: config.pod_lookup_mode,
            services: self.services.into_boxed_slice(),
            service_index: service_index.into_boxed_slice(),
            namespaces: self.namespaces.into_boxed_slice(),
            ns_index: ns_index.into_boxed_slice(),
            v4_ips: self.v4_ips.into_boxed_slice(),
            v6_ips: self.v6_ips.into_boxed_slice(),
            ports: self.ports.into_boxed_slice(),
            endpoints: self.endpoints.into_boxed_slice(),
            srvs: self.srvs.into_boxed_slice(),
            ptrs: self.ptrs.into_boxed_slice(),
            ptr_index: ptr_index.into_boxed_slice(),
            verified_pods: self.verified_pods.into_boxed_slice(),
            pod_index: pod_index.into_boxed_slice(),
        }
    }
}

impl Default for CatalogBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_headless_service(
    arena: &mut Vec<u8>,
    port_names: &mut Vec<Span>,
    domain_name: &WireName,
    svc: &ServiceRecord,
    svc_eps: &[EndpointRecord],
    publish_not_ready: bool,
    v4_ips: &mut Vec<Ipv4Addr>,
    v6_ips: &mut Vec<Ipv6Addr>,
    endpoints: &mut Vec<CompiledEndpoint>,
    srvs: &mut Vec<CompiledSrv>,
    ptrs: &mut Vec<PtrEntry>,
) -> Result<(), DnsError> {
    let v4_base = v4_ips.len();
    let v6_base = v6_ips.len();
    let srv_base = srvs.len();
    for ep in svc_eps {
        if !ep.ready && !publish_not_ready {
            continue;
        }
        match ep.ip {
            IpAddr::V4(v4) => {
                if !v4_ips
                    .get(v4_base..)
                    .is_some_and(|existing| existing.contains(&v4))
                {
                    v4_ips.push(v4);
                }
            }
            IpAddr::V6(v6) => {
                if !v6_ips
                    .get(v6_base..)
                    .is_some_and(|existing| existing.contains(&v6))
                {
                    v6_ips.push(v6);
                }
            }
        }
        let mut dashed_buf = [0u8; 64];
        let host_bytes: &[u8] = match ep.hostname.as_deref() {
            Some(h) if !h.is_empty() => {
                validate_label(h)?;
                h.as_bytes()
            }
            _ => format_dashed_ip(ep.ip, &mut dashed_buf),
        };
        let host_span = push_ascii_lower(arena, host_bytes)?;
        let ep_fqdn = push_prefixed_wire(
            arena,
            &[
                host_bytes,
                svc.name.as_bytes(),
                svc.namespace.as_bytes(),
                b"svc",
            ],
            domain_name,
        )?;
        endpoints.push(CompiledEndpoint {
            hostname: host_span,
            ip: ep.ip,
        });
        ptrs.push(PtrEntry {
            key: IpKey::from_ip(ep.ip),
            target_wire: ep_fqdn,
        });

        let active_ports: &[ServicePort] = if ep.ports.is_empty() {
            &svc.ports
        } else {
            &ep.ports
        };
        for p in active_ports {
            if p.name.is_empty() {
                continue;
            }
            let dup = srvs.get(srv_base..).is_some_and(|existing| {
                existing.iter().any(|s| {
                    s.protocol == p.protocol
                        && s.port == p.port
                        && span_bytes(arena, s.port_name).eq_ignore_ascii_case(p.name.as_bytes())
                        && span_bytes(arena, s.target_wire) == span_bytes(arena, ep_fqdn)
                })
            });
            if !dup {
                let pname = intern_ascii_lower(arena, port_names, p.name.as_bytes())?;
                srvs.push(CompiledSrv {
                    port_name: pname,
                    target_wire: ep_fqdn,
                    port: p.port,
                    protocol: p.protocol,
                });
            }
        }
    }
    Ok(())
}

impl DnsCatalog {
    /// Creates an empty catalog with default `cluster.local` configuration.
    #[must_use]
    pub fn empty() -> Self {
        // Default `cluster.local` config is statically valid; build never fails.
        CatalogBuilder::new().build().unwrap_or_else(|_| Self {
            arena: Box::new([]),
            domain_wire: Span::default(),
            domain_labels: Box::new([]),
            soa_mname_wire: Span::default(),
            soa_rname_wire: Span::default(),
            default_ttl: DEFAULT_TTL_SECONDS,
            negative_ttl: DEFAULT_NEGATIVE_TTL_SECONDS,
            soa_serial: 1,
            pod_lookup_mode: PodLookupMode::Insecure,
            services: Box::new([]),
            service_index: Box::new([]),
            namespaces: Box::new([]),
            ns_index: Box::new([]),
            v4_ips: Box::new([]),
            v6_ips: Box::new([]),
            ports: Box::new([]),
            endpoints: Box::new([]),
            srvs: Box::new([]),
            ptrs: Box::new([]),
            ptr_index: Box::new([]),
            verified_pods: Box::new([]),
            pod_index: Box::new([]),
        })
    }

    /// Returns the number of Services indexed in this catalog snapshot.
    #[inline]
    #[must_use]
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// Returns the number of reverse PTR entries indexed in this catalog snapshot.
    #[inline]
    #[must_use]
    pub fn ptr_count(&self) -> usize {
        self.ptrs.len()
    }

    /// Returns the cluster SOA record parameters for this catalog.
    #[inline]
    #[must_use]
    pub fn soa_params(&self) -> SoaParams<'_> {
        SoaParams {
            owner_wire: self.span(self.domain_wire),
            mname_wire: self.span(self.soa_mname_wire),
            rname_wire: self.span(self.soa_rname_wire),
            serial: self.soa_serial,
            refresh: SOA_REFRESH,
            retry: SOA_RETRY,
            expire: SOA_EXPIRE,
            minimum: self.negative_ttl,
            ttl: self.negative_ttl,
        }
    }

    /// Returns the enclosing reverse-zone SOA parameters (`in-addr.arpa.` or
    /// `ip6.arpa.`) for negative responses on known reverse owners.
    #[inline]
    fn reverse_soa_params(&self, ip: IpAddr) -> SoaParams<'_> {
        let owner_wire = match ip {
            IpAddr::V4(_) => IN_ADDR_ARPA_WIRE,
            IpAddr::V6(_) => IP6_ARPA_WIRE,
        };
        SoaParams {
            owner_wire,
            mname_wire: self.span(self.soa_mname_wire),
            rname_wire: self.span(self.soa_rname_wire),
            serial: self.soa_serial,
            refresh: SOA_REFRESH,
            retry: SOA_RETRY,
            expire: SOA_EXPIRE,
            minimum: self.negative_ttl,
            ttl: self.negative_ttl,
        }
    }

    /// Parses an incoming raw DNS packet and resolves it directly into `out`
    /// with **zero heap allocations**.
    #[must_use]
    pub fn resolve_packet(
        &self,
        packet: &[u8],
        transport: Transport,
        server_edns_cap: u16,
        recursion_available: bool,
        out: &mut [u8],
    ) -> ResolveOutcome {
        self.resolve_parsed(
            &parse_query(packet),
            transport,
            server_edns_cap,
            recursion_available,
            out,
        )
    }

    pub(crate) fn resolve_parsed(
        &self,
        parsed: &ParseOutcome,
        transport: Transport,
        server_edns_cap: u16,
        recursion_available: bool,
        out: &mut [u8],
    ) -> ResolveOutcome {
        match *parsed {
            ParseOutcome::Drop => ResolveOutcome::Drop,
            ParseOutcome::QueryError { query, rcode } => {
                if let Some(mut rb) = ResponseBuilder::new(
                    out,
                    &query,
                    transport,
                    server_edns_cap,
                    false,
                    recursion_available,
                ) {
                    rb.set_rcode(rcode);
                    let len = rb.finish();
                    return ResolveOutcome::Responded {
                        len,
                        rcode,
                        flags: 0,
                    };
                }
                let len = encode_error_response(
                    query.header.id,
                    query.header.flags,
                    rcode,
                    query.has_edns() || rcode == Rcode::BADVERS,
                    server_edns_cap,
                    out,
                );
                if len == 0 {
                    return ResolveOutcome::Drop;
                }
                ResolveOutcome::Responded {
                    len,
                    rcode,
                    flags: 0,
                }
            }
            ParseOutcome::ErrorResponse {
                id,
                flags,
                rcode,
                include_edns,
            } => {
                let len = encode_error_response(
                    id,
                    flags,
                    rcode,
                    include_edns != 0,
                    server_edns_cap,
                    out,
                );
                if len == 0 {
                    return ResolveOutcome::Drop;
                }
                ResolveOutcome::Responded {
                    len,
                    rcode,
                    flags: 0,
                }
            }
            ParseOutcome::Query(query) => {
                self.resolve_query(&query, transport, server_edns_cap, recursion_available, out)
            }
        }
    }

    /// Resolves a pre-parsed [`ParsedQuery`] directly into `out` with **zero
    /// heap allocations**.
    #[must_use]
    pub fn resolve_query(
        &self,
        query: &ParsedQuery,
        transport: Transport,
        server_edns_cap: u16,
        recursion_available: bool,
        out: &mut [u8],
    ) -> ResolveOutcome {
        // 1. Check reverse DNS (`in-addr.arpa` / `ip6.arpa`) first.
        if let Some(rev_ip) = parse_reverse_arpa(&query.qname) {
            return self.resolve_reverse_ptr(
                query,
                rev_ip,
                transport,
                server_edns_cap,
                recursion_available,
                out,
            );
        }

        // 2. Check whether QNAME falls under `<cluster-domain>` (O(1) label suffix check).
        let Some(prefix_labels) = self.strip_cluster_domain(&query.qname) else {
            return ResolveOutcome::Upstream;
        };

        let Some(rb) = ResponseBuilder::new(
            out,
            query,
            transport,
            server_edns_cap,
            true,
            recursion_available,
        ) else {
            return ResolveOutcome::Drop;
        };

        self.resolve_cluster_name(query, prefix_labels, rb)
    }

    fn resolve_reverse_ptr(
        &self,
        query: &ParsedQuery,
        ip: IpAddr,
        transport: Transport,
        server_edns_cap: u16,
        recursion_available: bool,
        out: &mut [u8],
    ) -> ResolveOutcome {
        let key = IpKey::from_ip(ip);
        if !self.has_ptr(&key) {
            return ResolveOutcome::Upstream;
        }
        let Some(mut rb) = ResponseBuilder::new(
            out,
            query,
            transport,
            server_edns_cap,
            true,
            recursion_available,
        ) else {
            return ResolveOutcome::Drop;
        };

        if query.qtype == RecordType::ANY {
            let truncated =
                rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, truncated, false);
        }
        if query.qtype != RecordType::PTR {
            let soa = self.reverse_soa_params(ip);
            return finish_nodata_with_soa(rb, &soa);
        }

        let mut truncated = false;
        let ttl = self.default_ttl;
        for entry in self.iter_ptrs(&key) {
            if rb.add_answer_ptr(ttl, self.span(entry.target_wire)) == AppendOutcome::Truncated {
                truncated = true;
                break;
            }
        }
        finish_outcome(rb, Rcode::NOERROR, truncated, false)
    }

    fn resolve_cluster_name(
        &self,
        query: &ParsedQuery,
        prefix_labels: usize,
        rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let qname = &query.qname;
        match prefix_labels {
            0 => self.resolve_zone_apex(query, rb),
            1 => self.resolve_depth_1(query, qname, rb),
            2 => self.resolve_depth_2(qname, rb),
            3 => self.resolve_depth_3(query, qname, rb),
            4 => self.resolve_depth_4(query, qname, rb),
            5 => self.resolve_depth_5_with_owner(query.qtype, qname, None, rb),
            // Deep ndots:5 search probes (`a.b.c.d.default.svc.cluster.local`):
            // O(1) immediate NXDOMAIN + static SOA without touching any hash table!
            _ => self.finish_nxdomain(rb),
        }
    }

    fn resolve_zone_apex(
        &self,
        query: &ParsedQuery,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let soa = self.soa_params();
        if query.qtype == RecordType::SOA {
            let truncated = rb.add_answer_soa(&soa) == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, truncated, false);
        }
        if query.qtype == RecordType::ANY {
            let truncated =
                rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, truncated, false);
        }
        self.finish_nodata(rb)
    }

    fn resolve_depth_1(
        &self,
        query: &ParsedQuery,
        qname: &WireName,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let Some(l0) = qname.label(0) else {
            return self.finish_nxdomain(rb);
        };
        if l0.eq_ignore_ascii_case(b"dns-version") {
            if query.qtype == RecordType::TXT {
                let truncated = rb.add_answer_txt(self.default_ttl, K8S_DNS_SPEC_VERSION)
                    == AppendOutcome::Truncated;
                return finish_outcome(rb, Rcode::NOERROR, truncated, false);
            }
            if query.qtype == RecordType::ANY {
                let truncated =
                    rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
                return finish_outcome(rb, Rcode::NOERROR, truncated, false);
            }
            return self.finish_nodata(rb);
        }
        // Empty non-terminals under `<cluster-domain>`.
        if l0.eq_ignore_ascii_case(b"svc")
            || l0.eq_ignore_ascii_case(b"pod")
            || l0.eq_ignore_ascii_case(b"dns")
        {
            return self.finish_nodata(rb);
        }
        self.finish_nxdomain(rb)
    }

    fn resolve_depth_2(&self, qname: &WireName, rb: ResponseBuilder<'_>) -> ResolveOutcome {
        let (Some(l0), Some(l1)) = (qname.label(0), qname.label(1)) else {
            return self.finish_nxdomain(rb);
        };
        if l1.eq_ignore_ascii_case(b"dns") && l0.eq_ignore_ascii_case(b"ns") {
            return self.finish_nodata(rb);
        }
        if (l1.eq_ignore_ascii_case(b"svc") || l1.eq_ignore_ascii_case(b"pod"))
            && (self.has_namespace(l0)
                || (l1.eq_ignore_ascii_case(b"pod")
                    && self.pod_lookup_mode == PodLookupMode::Insecure))
        {
            return self.finish_nodata(rb);
        }
        self.finish_nxdomain(rb)
    }

    fn resolve_depth_3(
        &self,
        query: &ParsedQuery,
        qname: &WireName,
        rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let (Some(l0), Some(l1), Some(l2)) = (qname.label(0), qname.label(1), qname.label(2))
        else {
            return self.finish_nxdomain(rb);
        };

        if l2.eq_ignore_ascii_case(b"svc") {
            let Some((svc_idx, svc)) = self.lookup_service_with_idx(l1, l0) else {
                return self.finish_nxdomain(rb);
            };
            return self.answer_service(svc_idx, svc, query.qtype, rb);
        }

        if l2.eq_ignore_ascii_case(b"pod") {
            return self.answer_pod_ip(l0, l1, query.qtype, rb);
        }

        self.finish_nxdomain(rb)
    }

    fn resolve_depth_4(
        &self,
        query: &ParsedQuery,
        qname: &WireName,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let (Some(l0), Some(l1), Some(l2), Some(l3)) = (
            qname.label(0),
            qname.label(1),
            qname.label(2),
            qname.label(3),
        ) else {
            return self.finish_nxdomain(rb);
        };

        if !l3.eq_ignore_ascii_case(b"svc") {
            return self.finish_nxdomain(rb);
        }
        let Some(svc) = self.lookup_service(l2, l1) else {
            return self.finish_nxdomain(rb);
        };

        // Empty non-terminal `_<proto>.<svc>.<ns>.svc.<domain>`?
        if let Some(proto_bytes) = l0.strip_prefix(b"_") {
            if let Some(proto) = PortProtocol::from_label(proto_bytes) {
                if self.service_has_proto(svc, proto) {
                    return self.finish_nodata(rb);
                }
            }
            return self.finish_nxdomain(rb);
        }

        // Headless Service per-pod hostname `<hostname>.<svc>.<ns>.svc.<domain>`.
        if svc.kind != CompiledServiceKind::Headless {
            return self.finish_nxdomain(rb);
        }
        let eps = self.service_endpoints(svc);
        let mut matched_any = false;
        let mut truncated = false;

        if query.qtype == RecordType::ANY {
            for ep in eps {
                if self.span(ep.hostname).eq_ignore_ascii_case(l0) {
                    let trunc =
                        rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
                    return finish_outcome(rb, Rcode::NOERROR, trunc, false);
                }
            }
            return self.finish_nxdomain(rb);
        }

        for ep in eps {
            if !self.span(ep.hostname).eq_ignore_ascii_case(l0) {
                continue;
            }
            matched_any = true;
            match (query.qtype, ep.ip) {
                (RecordType::A, IpAddr::V4(v4))
                    if rb.add_answer_a(self.default_ttl, v4) == AppendOutcome::Truncated =>
                {
                    truncated = true;
                    break;
                }
                (RecordType::AAAA, IpAddr::V6(v6))
                    if rb.add_answer_aaaa(self.default_ttl, v6) == AppendOutcome::Truncated =>
                {
                    truncated = true;
                    break;
                }
                _ => {}
            }
        }

        if !matched_any {
            return self.finish_nxdomain(rb);
        }
        if rb.answer_count() == 0 && !truncated {
            return self.finish_nodata(rb);
        }
        finish_outcome(rb, Rcode::NOERROR, truncated, false)
    }

    /// Shared 5-label named-port lookup (`_<port>._<proto>.<svc>.<ns>.svc.<domain>`)
    /// used identically for both direct queries (`owner_wire = None`) and CNAME
    /// terminal resolution (`owner_wire = Some(target_wire)`).
    fn resolve_depth_5_with_owner(
        &self,
        qtype: RecordType,
        name: &WireName,
        owner_wire: Option<&[u8]>,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let (Some(l0), Some(l1), Some(l2), Some(l3), Some(l4)) = (
            name.label(0),
            name.label(1),
            name.label(2),
            name.label(3),
            name.label(4),
        ) else {
            return self.finish_nxdomain(rb);
        };

        // Fast-reject non-SRV 5-label probes (e.g. `api.github.com.default.svc.cluster.local`)
        // before touching any hash table!
        if !l4.eq_ignore_ascii_case(b"svc") {
            return self.finish_nxdomain(rb);
        }
        let (Some(port_name), Some(proto_name)) = (l0.strip_prefix(b"_"), l1.strip_prefix(b"_"))
        else {
            return self.finish_nxdomain(rb);
        };
        let Some(proto) = PortProtocol::from_label(proto_name) else {
            return self.finish_nxdomain(rb);
        };
        let Some(svc) = self.lookup_service(l3, l2) else {
            return self.finish_nxdomain(rb);
        };

        // Check whether the port exists either in SRV targets or declared service ports.
        let mut srv_matches: u16 = 0;
        let svc_srvs = self.service_srvs(svc);
        for s in svc_srvs {
            if s.protocol == proto && self.span(s.port_name).eq_ignore_ascii_case(port_name) {
                srv_matches = srv_matches.saturating_add(1);
            }
        }
        let declared_port = self
            .service_ports(svc)
            .iter()
            .any(|p| p.protocol == proto && self.span(p.name).eq_ignore_ascii_case(port_name));

        if srv_matches == 0 && !declared_port {
            return self.finish_nxdomain(rb);
        }
        if qtype == RecordType::ANY {
            let trunc = match owner_wire {
                None => rb.add_answer_rfc8482_hinfo(self.default_ttl),
                Some(owner) => rb.add_answer_rfc8482_hinfo_owned(owner, self.default_ttl),
            } == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, trunc, false);
        }
        if qtype != RecordType::SRV || srv_matches == 0 {
            return self.finish_nodata(rb);
        }

        let weight = (100u16 / srv_matches).max(1);
        let mut truncated = false;
        for s in svc_srvs {
            if s.protocol == proto && self.span(s.port_name).eq_ignore_ascii_case(port_name) {
                let outcome = match owner_wire {
                    None => rb.add_answer_srv(
                        self.default_ttl,
                        0,
                        weight,
                        s.port,
                        self.span(s.target_wire),
                    ),
                    Some(owner) => rb.add_answer_srv_owned(
                        owner,
                        self.default_ttl,
                        0,
                        weight,
                        s.port,
                        self.span(s.target_wire),
                    ),
                };
                if outcome == AppendOutcome::Truncated {
                    truncated = true;
                    break;
                }
            }
        }
        finish_outcome(rb, Rcode::NOERROR, truncated, false)
    }

    fn answer_service(
        &self,
        svc_idx: usize,
        svc: &ServiceEntry,
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        if svc.kind == CompiledServiceKind::ExternalName {
            return self.answer_external_name(svc_idx, svc, qtype, rb);
        }

        // Kubernetes DNS 1.1.0 §2.4.1: a headless Service with zero publishable
        // endpoints does not exist in DNS and returns NXDOMAIN + SOA.
        if svc.kind == CompiledServiceKind::Headless && self.service_endpoints(svc).is_empty() {
            return self.finish_nxdomain(rb);
        }

        if qtype == RecordType::ANY {
            let trunc = rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, trunc, false);
        }

        let mut truncated = false;
        match qtype {
            RecordType::A => {
                for &v4 in self.service_v4(svc) {
                    if rb.add_answer_a(self.default_ttl, v4) == AppendOutcome::Truncated {
                        truncated = true;
                        break;
                    }
                }
            }
            RecordType::AAAA => {
                for &v6 in self.service_v6(svc) {
                    if rb.add_answer_aaaa(self.default_ttl, v6) == AppendOutcome::Truncated {
                        truncated = true;
                        break;
                    }
                }
            }
            _ => {}
        }

        if rb.answer_count() == 0 && !truncated {
            return self.finish_nodata(rb);
        }
        finish_outcome(rb, Rcode::NOERROR, truncated, false)
    }

    /// Validates that chasing an ExternalName CNAME chain starting at
    /// `initial_idx` contains no cycle and terminates within `MAX_CNAME_HOPS`.
    fn cname_chain_is_valid(&self, initial_idx: usize) -> bool {
        let mut visited = [usize::MAX; MAX_CNAME_HOPS + 1];
        if let Some(slot) = visited.first_mut() {
            *slot = initial_idx;
        }
        let mut visited_len: usize = 1;
        let mut cur_idx = initial_idx;

        for hop in 0..MAX_CNAME_HOPS {
            let Some(cur_svc) = self.services.get(cur_idx) else {
                return false;
            };
            let target_wire = self.span(cur_svc.external_wire);
            let Some((next_idx, next_svc)) = self.lookup_service_by_wire(target_wire) else {
                return true;
            };
            if next_svc.kind != CompiledServiceKind::ExternalName {
                return true;
            }
            if visited
                .get(..visited_len)
                .is_some_and(|seen| seen.contains(&next_idx))
            {
                return false;
            }
            if hop + 1 >= MAX_CNAME_HOPS {
                return false;
            }
            if let Some(slot) = visited.get_mut(visited_len) {
                *slot = next_idx;
                visited_len += 1;
            }
            cur_idx = next_idx;
        }
        false
    }

    fn answer_external_name(
        &self,
        initial_idx: usize,
        initial: &ServiceEntry,
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        if qtype == RecordType::CNAME {
            let target_wire = self.span(initial.external_wire);
            let truncated = rb.add_answer_cname(None, self.default_ttl, target_wire)
                == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, truncated, false);
        }

        // Detect CNAME cycles and chains exceeding MAX_CNAME_HOPS before
        // emitting any alias records so responses never contain duplicate loops.
        if !self.cname_chain_is_valid(initial_idx) {
            rb.set_rcode(Rcode::SERVFAIL);
            return finish_outcome(rb, Rcode::SERVFAIL, false, false);
        }

        let mut current = initial;
        let mut owner_override: Option<&[u8]> = None;
        let mut terminal_target: &[u8] = self.span(initial.external_wire);

        for _ in 0..MAX_CNAME_HOPS {
            let target_wire = self.span(current.external_wire);
            terminal_target = target_wire;
            if rb.add_answer_cname(owner_override, self.default_ttl, target_wire)
                == AppendOutcome::Truncated
            {
                return finish_outcome(rb, Rcode::NOERROR, true, false);
            }
            if let Some((_, next_svc)) = self.lookup_service_by_wire(target_wire) {
                if next_svc.kind == CompiledServiceKind::ExternalName {
                    owner_override = Some(target_wire);
                    current = next_svc;
                    continue;
                }
            }
            break;
        }

        let Ok((target_wn, _)) = WireName::decode_from_packet(terminal_target, 0) else {
            return finish_outcome(rb, Rcode::NOERROR, false, false);
        };
        let Some(prefix) = self.strip_cluster_domain(&target_wn) else {
            // Out-of-zone CNAME target: return NOERROR + CNAME chain without SOA.
            // For non-CNAME queries (A/AAAA/SRV/TXT/etc.), flag for recursive
            // upstream chasing by the server worker.
            let mut outcome = finish_outcome(rb, Rcode::NOERROR, false, false);
            if qtype != RecordType::CNAME {
                if let ResolveOutcome::Responded { flags, .. } = &mut outcome {
                    *flags |= OUTCOME_FLAG_CHASE_CNAME;
                }
            }
            return outcome;
        };

        self.resolve_in_zone_cname_target(&target_wn, terminal_target, prefix, qtype, rb)
    }

    fn resolve_in_zone_cname_target(
        &self,
        target_wn: &WireName,
        target_wire: &[u8],
        prefix: usize,
        qtype: RecordType,
        rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        match prefix {
            0..=2 => self.resolve_cname_target_shallow(target_wn, target_wire, prefix, qtype, rb),
            3 => self.resolve_cname_target_depth_3(target_wn, target_wire, qtype, rb),
            4 => self.resolve_cname_target_depth_4(target_wn, target_wire, qtype, rb),
            5 => self.resolve_depth_5_with_owner(qtype, target_wn, Some(target_wire), rb),
            _ => self.finish_nxdomain(rb),
        }
    }

    fn resolve_cname_target_shallow(
        &self,
        target_wn: &WireName,
        target_wire: &[u8],
        prefix: usize,
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        match prefix {
            0 => {
                if qtype == RecordType::SOA {
                    let soa = self.soa_params();
                    let truncated = rb.add_answer_soa(&soa) == AppendOutcome::Truncated;
                    return finish_outcome(rb, Rcode::NOERROR, truncated, false);
                }
                if qtype == RecordType::ANY {
                    let truncated = rb
                        .add_answer_rfc8482_hinfo_owned(target_wire, self.default_ttl)
                        == AppendOutcome::Truncated;
                    return finish_outcome(rb, Rcode::NOERROR, truncated, false);
                }
                self.finish_nodata(rb)
            }
            1 => {
                let Some(l0) = target_wn.label(0) else {
                    return self.finish_nxdomain(rb);
                };
                if l0.eq_ignore_ascii_case(b"dns-version") {
                    if qtype == RecordType::TXT {
                        let truncated = rb.add_answer_txt_owned(
                            target_wire,
                            self.default_ttl,
                            K8S_DNS_SPEC_VERSION,
                        ) == AppendOutcome::Truncated;
                        return finish_outcome(rb, Rcode::NOERROR, truncated, false);
                    }
                    if qtype == RecordType::ANY {
                        let truncated = rb
                            .add_answer_rfc8482_hinfo_owned(target_wire, self.default_ttl)
                            == AppendOutcome::Truncated;
                        return finish_outcome(rb, Rcode::NOERROR, truncated, false);
                    }
                    return self.finish_nodata(rb);
                }
                if l0.eq_ignore_ascii_case(b"svc")
                    || l0.eq_ignore_ascii_case(b"pod")
                    || l0.eq_ignore_ascii_case(b"dns")
                {
                    return self.finish_nodata(rb);
                }
                self.finish_nxdomain(rb)
            }
            2 => {
                let (Some(l0), Some(l1)) = (target_wn.label(0), target_wn.label(1)) else {
                    return self.finish_nxdomain(rb);
                };
                if (l1.eq_ignore_ascii_case(b"dns") && l0.eq_ignore_ascii_case(b"ns"))
                    || ((l1.eq_ignore_ascii_case(b"svc") || l1.eq_ignore_ascii_case(b"pod"))
                        && (self.has_namespace(l0)
                            || (l1.eq_ignore_ascii_case(b"pod")
                                && self.pod_lookup_mode == PodLookupMode::Insecure)))
                {
                    return self.finish_nodata(rb);
                }
                self.finish_nxdomain(rb)
            }
            _ => self.finish_nxdomain(rb),
        }
    }

    fn resolve_cname_target_depth_3(
        &self,
        target_wn: &WireName,
        target_wire: &[u8],
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let (Some(l0), Some(l1), Some(l2)) =
            (target_wn.label(0), target_wn.label(1), target_wn.label(2))
        else {
            return self.finish_nxdomain(rb);
        };
        if l2.eq_ignore_ascii_case(b"svc") {
            let Some(next_svc) = self.lookup_service(l1, l0) else {
                return self.finish_nxdomain(rb);
            };
            if next_svc.kind == CompiledServiceKind::Headless
                && self.service_endpoints(next_svc).is_empty()
            {
                return self.finish_nxdomain(rb);
            }
            if qtype == RecordType::ANY {
                let truncated = rb.add_answer_rfc8482_hinfo_owned(target_wire, self.default_ttl)
                    == AppendOutcome::Truncated;
                return finish_outcome(rb, Rcode::NOERROR, truncated, false);
            }
            let before = rb.answer_count();
            let mut truncated = false;
            match qtype {
                RecordType::A => {
                    for &v4 in self.service_v4(next_svc) {
                        if rb.add_answer_a_owned(target_wire, self.default_ttl, v4)
                            == AppendOutcome::Truncated
                        {
                            truncated = true;
                            break;
                        }
                    }
                }
                RecordType::AAAA => {
                    for &v6 in self.service_v6(next_svc) {
                        if rb.add_answer_aaaa_owned(target_wire, self.default_ttl, v6)
                            == AppendOutcome::Truncated
                        {
                            truncated = true;
                            break;
                        }
                    }
                }
                _ => {}
            }
            if rb.answer_count() == before && !truncated {
                return self.finish_nodata(rb);
            }
            return finish_outcome(rb, Rcode::NOERROR, truncated, false);
        }
        if l2.eq_ignore_ascii_case(b"pod") {
            let Some(ip) = parse_dashed_pod_ip(l0) else {
                return self.finish_nxdomain(rb);
            };
            if self.pod_lookup_mode == PodLookupMode::Verified && !self.has_verified_pod(l1, ip) {
                return self.finish_nxdomain(rb);
            }
            if qtype == RecordType::ANY {
                let truncated = rb.add_answer_rfc8482_hinfo_owned(target_wire, self.default_ttl)
                    == AppendOutcome::Truncated;
                return finish_outcome(rb, Rcode::NOERROR, truncated, false);
            }
            return match (qtype, ip) {
                (RecordType::A, IpAddr::V4(v4)) => {
                    let trunc = rb.add_answer_a_owned(target_wire, self.default_ttl, v4)
                        == AppendOutcome::Truncated;
                    finish_outcome(rb, Rcode::NOERROR, trunc, false)
                }
                (RecordType::AAAA, IpAddr::V6(v6)) => {
                    let trunc = rb.add_answer_aaaa_owned(target_wire, self.default_ttl, v6)
                        == AppendOutcome::Truncated;
                    finish_outcome(rb, Rcode::NOERROR, trunc, false)
                }
                _ => self.finish_nodata(rb),
            };
        }
        self.finish_nxdomain(rb)
    }

    fn resolve_cname_target_depth_4(
        &self,
        target_wn: &WireName,
        target_wire: &[u8],
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let (Some(l0), Some(l1), Some(l2), Some(l3)) = (
            target_wn.label(0),
            target_wn.label(1),
            target_wn.label(2),
            target_wn.label(3),
        ) else {
            return self.finish_nxdomain(rb);
        };
        if !l3.eq_ignore_ascii_case(b"svc") {
            return self.finish_nxdomain(rb);
        }
        let Some(svc) = self.lookup_service(l2, l1) else {
            return self.finish_nxdomain(rb);
        };
        if let Some(proto_bytes) = l0.strip_prefix(b"_") {
            if let Some(proto) = PortProtocol::from_label(proto_bytes) {
                if self.service_has_proto(svc, proto) {
                    return self.finish_nodata(rb);
                }
            }
            return self.finish_nxdomain(rb);
        }
        if svc.kind != CompiledServiceKind::Headless {
            return self.finish_nxdomain(rb);
        }
        let eps = self.service_endpoints(svc);
        if qtype == RecordType::ANY {
            for ep in eps {
                if self.span(ep.hostname).eq_ignore_ascii_case(l0) {
                    let trunc = rb.add_answer_rfc8482_hinfo_owned(target_wire, self.default_ttl)
                        == AppendOutcome::Truncated;
                    return finish_outcome(rb, Rcode::NOERROR, trunc, false);
                }
            }
            return self.finish_nxdomain(rb);
        }
        let before = rb.answer_count();
        let mut matched_any = false;
        let mut truncated = false;
        for ep in eps {
            if !self.span(ep.hostname).eq_ignore_ascii_case(l0) {
                continue;
            }
            matched_any = true;
            match (qtype, ep.ip) {
                (RecordType::A, IpAddr::V4(v4))
                    if rb.add_answer_a_owned(target_wire, self.default_ttl, v4)
                        == AppendOutcome::Truncated =>
                {
                    truncated = true;
                    break;
                }
                (RecordType::AAAA, IpAddr::V6(v6))
                    if rb.add_answer_aaaa_owned(target_wire, self.default_ttl, v6)
                        == AppendOutcome::Truncated =>
                {
                    truncated = true;
                    break;
                }
                _ => {}
            }
        }
        if !matched_any {
            return self.finish_nxdomain(rb);
        }
        if rb.answer_count() == before && !truncated {
            return self.finish_nodata(rb);
        }
        finish_outcome(rb, Rcode::NOERROR, truncated, false)
    }

    fn answer_pod_ip(
        &self,
        ip_label: &[u8],
        ns_label: &[u8],
        qtype: RecordType,
        mut rb: ResponseBuilder<'_>,
    ) -> ResolveOutcome {
        let Some(ip) = parse_dashed_pod_ip(ip_label) else {
            return self.finish_nxdomain(rb);
        };
        if self.pod_lookup_mode == PodLookupMode::Verified && !self.has_verified_pod(ns_label, ip) {
            return self.finish_nxdomain(rb);
        }

        if qtype == RecordType::ANY {
            let trunc = rb.add_answer_rfc8482_hinfo(self.default_ttl) == AppendOutcome::Truncated;
            return finish_outcome(rb, Rcode::NOERROR, trunc, false);
        }

        match (qtype, ip) {
            (RecordType::A, IpAddr::V4(v4)) => {
                let trunc = rb.add_answer_a(self.default_ttl, v4) == AppendOutcome::Truncated;
                finish_outcome(rb, Rcode::NOERROR, trunc, false)
            }
            (RecordType::AAAA, IpAddr::V6(v6)) => {
                let trunc = rb.add_answer_aaaa(self.default_ttl, v6) == AppendOutcome::Truncated;
                finish_outcome(rb, Rcode::NOERROR, trunc, false)
            }
            // Name exists as a pod IP of the opposite family or another RR type -> NOERROR NODATA.
            _ => self.finish_nodata(rb),
        }
    }

    fn finish_nodata(&self, rb: ResponseBuilder<'_>) -> ResolveOutcome {
        let soa = self.soa_params();
        finish_nodata_with_soa(rb, &soa)
    }

    fn finish_nxdomain(&self, mut rb: ResponseBuilder<'_>) -> ResolveOutcome {
        rb.set_rcode(Rcode::NXDOMAIN);
        let soa = self.soa_params();
        let truncated = rb.add_authority_soa(&soa) == AppendOutcome::Truncated;
        finish_outcome(rb, Rcode::NXDOMAIN, truncated, false)
    }

    /// Checks whether `qname` ends with `<cluster-domain>` and returns the
    /// number of prefix labels before the cluster domain.
    fn strip_cluster_domain(&self, qname: &WireName) -> Option<usize> {
        let domain_cnt = self.domain_labels.len();
        let total = qname.label_count();
        if total < domain_cnt {
            return None;
        }
        let prefix = total - domain_cnt;
        for (i, &dom_span) in self.domain_labels.iter().enumerate() {
            let actual = qname.label(prefix + i)?;
            if !actual.eq_ignore_ascii_case(self.span(dom_span)) {
                return None;
            }
        }
        Some(prefix)
    }

    fn lookup_service(&self, ns: &[u8], name: &[u8]) -> Option<&ServiceEntry> {
        self.lookup_service_with_idx(ns, name).map(|(_, svc)| svc)
    }

    fn lookup_service_with_idx(&self, ns: &[u8], name: &[u8]) -> Option<(usize, &ServiceEntry)> {
        let mask = self.service_index.len().checked_sub(1)?;
        let hash = hash_ns_name_ci(ns, name);
        let mut slot = hash_slot(hash, mask);
        for _ in 0..self.service_index.len() {
            let entry_idx = *self.service_index.get(slot)?;
            if entry_idx == EMPTY_SLOT {
                return None;
            }
            let idx = entry_idx as usize;
            let svc = self.services.get(idx)?;
            if self.span(svc.ns).eq_ignore_ascii_case(ns)
                && self.span(svc.name).eq_ignore_ascii_case(name)
            {
                return Some((idx, svc));
            }
            slot = (slot + 1) & mask;
        }
        None
    }

    fn lookup_service_by_wire(&self, wire: &[u8]) -> Option<(usize, &ServiceEntry)> {
        let (parsed, _) = WireName::decode_from_packet(wire, 0).ok()?;
        let prefix = self.strip_cluster_domain(&parsed)?;
        if prefix != 3 {
            return None;
        }
        let l0 = parsed.label(0)?;
        let l1 = parsed.label(1)?;
        let l2 = parsed.label(2)?;
        if !l2.eq_ignore_ascii_case(b"svc") {
            return None;
        }
        self.lookup_service_with_idx(l1, l0)
    }

    fn has_namespace(&self, ns: &[u8]) -> bool {
        let Some(mask) = self.ns_index.len().checked_sub(1) else {
            return false;
        };
        let hash = hash_bytes_ci(FNV_OFFSET_BASIS, ns);
        let mut slot = hash_slot(hash, mask);
        for _ in 0..self.ns_index.len() {
            let Some(&idx) = self.ns_index.get(slot) else {
                return false;
            };
            if idx == EMPTY_SLOT {
                return false;
            }
            if let Some(&span) = self.namespaces.get(idx as usize) {
                if self.span(span).eq_ignore_ascii_case(ns) {
                    return true;
                }
            }
            slot = (slot + 1) & mask;
        }
        false
    }

    fn has_ptr(&self, key: &IpKey) -> bool {
        let Some(mask) = self.ptr_index.len().checked_sub(1) else {
            return false;
        };
        let mut slot = hash_slot(key.hash_fnv1a(), mask);
        for _ in 0..self.ptr_index.len() {
            let Some(&idx) = self.ptr_index.get(slot) else {
                return false;
            };
            if idx == EMPTY_SLOT {
                return false;
            }
            if let Some(entry) = self.ptrs.get(idx as usize) {
                if entry.key == *key {
                    return true;
                }
            }
            slot = (slot + 1) & mask;
        }
        false
    }

    fn iter_ptrs<'a>(&'a self, key: &'a IpKey) -> PtrIter<'a> {
        let mask = self.ptr_index.len().saturating_sub(1);
        let slot = if self.ptr_index.is_empty() {
            0
        } else {
            hash_slot(key.hash_fnv1a(), mask)
        };
        PtrIter {
            catalog: self,
            key: *key,
            slot,
            remaining: self.ptr_index.len(),
        }
    }

    fn has_verified_pod(&self, ns: &[u8], ip: IpAddr) -> bool {
        let Some(mask) = self.pod_index.len().checked_sub(1) else {
            return false;
        };
        let key = IpKey::from_ip(ip);
        let hash = hash_pod_key(ns, &key);
        let mut slot = hash_slot(hash, mask);
        for _ in 0..self.pod_index.len() {
            let Some(&idx) = self.pod_index.get(slot) else {
                return false;
            };
            if idx == EMPTY_SLOT {
                return false;
            }
            if let Some(entry) = self.verified_pods.get(idx as usize) {
                if entry.key == key && self.span(entry.ns).eq_ignore_ascii_case(ns) {
                    return true;
                }
            }
            slot = (slot + 1) & mask;
        }
        false
    }

    fn service_has_proto(&self, svc: &ServiceEntry, proto: PortProtocol) -> bool {
        self.service_ports(svc).iter().any(|p| p.protocol == proto)
            || self.service_srvs(svc).iter().any(|s| s.protocol == proto)
    }

    #[inline]
    fn service_v4(&self, svc: &ServiceEntry) -> &[Ipv4Addr] {
        slice_range(&self.v4_ips, svc.v4_range)
    }

    #[inline]
    fn service_v6(&self, svc: &ServiceEntry) -> &[Ipv6Addr] {
        slice_range(&self.v6_ips, svc.v6_range)
    }

    #[inline]
    fn service_ports(&self, svc: &ServiceEntry) -> &[CompiledPort] {
        slice_range(&self.ports, svc.port_range)
    }

    #[inline]
    fn service_endpoints(&self, svc: &ServiceEntry) -> &[CompiledEndpoint] {
        slice_range(&self.endpoints, svc.ep_range)
    }

    #[inline]
    fn service_srvs(&self, svc: &ServiceEntry) -> &[CompiledSrv] {
        slice_range(&self.srvs, svc.srv_range)
    }

    #[inline]
    fn span(&self, span: Span) -> &[u8] {
        span_bytes(&self.arena, span)
    }
}

struct PtrIter<'a> {
    catalog: &'a DnsCatalog,
    key: IpKey,
    slot: usize,
    remaining: usize,
}

impl<'a> Iterator for PtrIter<'a> {
    type Item = &'a PtrEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let Self {
            catalog,
            key,
            slot,
            remaining,
        } = self;
        let ptr_index = &catalog.ptr_index;
        let ptrs = &catalog.ptrs;
        let len = ptr_index.len();
        if len == 0 {
            return None;
        }
        let mask = len - 1;
        while *remaining > 0 {
            *remaining -= 1;
            let idx = *ptr_index.get(*slot)?;
            *slot = (*slot + 1) & mask;
            if idx == EMPTY_SLOT {
                *remaining = 0;
                return None;
            }
            let entry = ptrs.get(idx as usize)?;
            if entry.key == *key {
                return Some(entry);
            }
        }
        None
    }
}

fn finish_nodata_with_soa(mut rb: ResponseBuilder<'_>, soa: &SoaParams<'_>) -> ResolveOutcome {
    let truncated = rb.add_authority_soa(soa) == AppendOutcome::Truncated;
    finish_outcome(rb, Rcode::NOERROR, truncated, true)
}

fn finish_outcome(
    rb: ResponseBuilder<'_>,
    rcode: Rcode,
    truncated: bool,
    nodata: bool,
) -> ResolveOutcome {
    let len = rb.finish();
    let mut flags = OUTCOME_FLAG_AUTHORITATIVE;
    if truncated {
        flags |= OUTCOME_FLAG_TRUNCATED;
    }
    if nodata {
        flags |= OUTCOME_FLAG_NODATA;
    }
    ResolveOutcome::Responded { len, rcode, flags }
}

// ============================================================================
// Pure zero-alloc IP / reverse-ARPA parsers & flat hash builders
// ============================================================================

/// Parses a Kubernetes dashed pod IP label (`10-244-1-15` or `2001-db8--1`)
/// with zero heap allocations.
#[must_use]
pub fn parse_dashed_pod_ip(label: &[u8]) -> Option<IpAddr> {
    if let Some(v4) = parse_dashed_ipv4(label) {
        return Some(IpAddr::V4(v4));
    }
    parse_dashed_ipv6(label).map(IpAddr::V6)
}

fn parse_dashed_ipv4(label: &[u8]) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut idx: usize = 0;
    let mut cur_val: u16 = 0;
    let mut digits: usize = 0;
    let mut first_digit: u8 = 0;

    for &b in label {
        if b == b'-' {
            if digits == 0 || (digits > 1 && first_digit == b'0') || idx >= 3 {
                return None;
            }
            if let Some(slot) = octets.get_mut(idx) {
                *slot = u8::try_from(cur_val).ok()?;
            }
            idx += 1;
            cur_val = 0;
            digits = 0;
            first_digit = 0;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        if digits == 0 {
            first_digit = b;
        }
        digits += 1;
        if digits > 3 {
            return None;
        }
        cur_val = cur_val * 10 + u16::from(b - b'0');
        if cur_val > 255 {
            return None;
        }
    }
    if idx != 3 || digits == 0 || (digits > 1 && first_digit == b'0') {
        return None;
    }
    if let Some(slot) = octets.get_mut(3) {
        *slot = u8::try_from(cur_val).ok()?;
    }
    let [a, b, c, d] = octets;
    Some(Ipv4Addr::new(a, b, c, d))
}

fn parse_dashed_ipv6(label: &[u8]) -> Option<Ipv6Addr> {
    if label.len() < 2 || label.len() > 45 {
        return None;
    }
    let mut buf = [0u8; 45];
    let mut has_dash = false;
    let dst = buf.get_mut(..label.len())?;
    for (out_b, &in_b) in dst.iter_mut().zip(label.iter()) {
        if in_b == b':' {
            return None;
        }
        if in_b == b'-' {
            *out_b = b':';
            has_dash = true;
        } else if in_b.is_ascii_hexdigit() {
            *out_b = in_b;
        } else {
            return None;
        }
    }
    if !has_dash {
        return None;
    }
    let s = core::str::from_utf8(dst).ok()?;
    Ipv6Addr::from_str(s).ok()
}

/// Parses an RFC 1035 `in-addr.arpa` or RFC 3596 `ip6.arpa` reverse query name
/// into an [`IpAddr`] with zero heap allocations.
#[must_use]
pub fn parse_reverse_arpa(qname: &WireName) -> Option<IpAddr> {
    let count = qname.label_count();
    if count == 6
        && qname.label(4)?.eq_ignore_ascii_case(b"in-addr")
        && qname.label(5)?.eq_ignore_ascii_case(b"arpa")
    {
        let d = parse_strict_octet(qname.label(0)?)?;
        let c = parse_strict_octet(qname.label(1)?)?;
        let b = parse_strict_octet(qname.label(2)?)?;
        let a = parse_strict_octet(qname.label(3)?)?;
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    if count == 34
        && qname.label(32)?.eq_ignore_ascii_case(b"ip6")
        && qname.label(33)?.eq_ignore_ascii_case(b"arpa")
    {
        let mut octets = [0u8; 16];
        for (i, octet) in octets.iter_mut().enumerate() {
            let base = 2 * (15 - i);
            let lo = parse_hex_nibble(qname.label(base)?)?;
            let hi = parse_hex_nibble(qname.label(base + 1)?)?;
            *octet = (hi << 4) | lo;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    None
}

fn parse_strict_octet(label: &[u8]) -> Option<u8> {
    if label.is_empty() || label.len() > 3 {
        return None;
    }
    if label.len() > 1 && label.first() == Some(&b'0') {
        return None;
    }
    let mut val: u16 = 0;
    for &b in label {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u16::from(b - b'0');
    }
    u8::try_from(val).ok()
}

fn parse_hex_nibble(label: &[u8]) -> Option<u8> {
    let [b] = *label else {
        return None;
    };
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

/// Formats an IP address into Kubernetes dashed hostname format (`10-244-0-5`
/// or `2001-db8--1`) directly into `buf`, returning the written slice.
fn format_dashed_ip(ip: IpAddr, buf: &mut [u8; 64]) -> &[u8] {
    let mut pos: usize = 0;
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            for (idx, &oct) in octets.iter().enumerate() {
                if idx > 0 {
                    if let Some(slot) = buf.get_mut(pos) {
                        *slot = b'-';
                        pos += 1;
                    }
                }
                pos += write_u8_dec(oct, buf.get_mut(pos..).unwrap_or(&mut []));
            }
        }
        IpAddr::V6(v6) => {
            // Format canonical compressed IPv6 via `core::fmt::Write` onto stack buf,
            // then replace `:` with `-`.
            let mut w = StackWriter { buf, pos: 0 };
            if core::fmt::Write::write_fmt(&mut w, format_args!("{v6}")).is_ok() {
                pos = w.pos;
            }
            if let Some(written) = buf.get_mut(..pos) {
                for b in written.iter_mut() {
                    if *b == b':' {
                        *b = b'-';
                    }
                }
            }
        }
    }
    buf.get(..pos).unwrap_or(&[])
}

struct StackWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl core::fmt::Write for StackWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let next = self.pos.saturating_add(bytes.len());
        let Some(dst) = self.buf.get_mut(self.pos..next) else {
            return Err(core::fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.pos = next;
        Ok(())
    }
}

fn write_u8_dec(v: u8, dst: &mut [u8]) -> usize {
    if v >= 100 {
        let d0 = b'0' + (v / 100);
        let d1 = b'0' + ((v / 10) % 10);
        let d2 = b'0' + (v % 10);
        if let Some(out) = dst.get_mut(..3) {
            out.copy_from_slice(&[d0, d1, d2]);
            return 3;
        }
    } else if v >= 10 {
        let d0 = b'0' + (v / 10);
        let d1 = b'0' + (v % 10);
        if let Some(out) = dst.get_mut(..2) {
            out.copy_from_slice(&[d0, d1]);
            return 2;
        }
    } else if let Some(slot) = dst.first_mut() {
        *slot = b'0' + v;
        return 1;
    }
    0
}

#[inline]
fn span_bytes(arena: &[u8], span: Span) -> &[u8] {
    let start = span.start as usize;
    let end = start.saturating_add(usize::from(span.len));
    arena.get(start..end).unwrap_or(&[])
}

#[inline]
fn slice_range<T>(slice: &[T], range: RangeSpan) -> &[T] {
    let start = range.start as usize;
    let end = start.saturating_add(range.len as usize);
    slice.get(start..end).unwrap_or(&[])
}

fn validate_label(label: &str) -> Result<(), DnsError> {
    if label.is_empty() || label.len() > 63 || label.contains('.') {
        return Err(DnsError::new(
            DnsErrorKind::InvalidCatalogInput,
            "invalid DNS label in catalog record",
        ));
    }
    Ok(())
}

fn u32_len(len: usize) -> Result<u32, DnsError> {
    u32::try_from(len).map_err(|_err| {
        DnsError::new(
            DnsErrorKind::InvalidCatalogInput,
            "catalog arena capacity exceeded u32",
        )
    })
}

fn push_ascii_lower(arena: &mut Vec<u8>, bytes: &[u8]) -> Result<Span, DnsError> {
    let start = u32_len(arena.len())?;
    let len = u16::try_from(bytes.len()).map_err(|_err| {
        DnsError::new(
            DnsErrorKind::InvalidCatalogInput,
            "catalog string exceeded u16 length",
        )
    })?;
    arena.reserve(bytes.len());
    for &b in bytes {
        arena.push(b.to_ascii_lowercase());
    }
    Ok(Span { start, len })
}

fn push_wire_lower(arena: &mut Vec<u8>, wire: &[u8]) -> Result<Span, DnsError> {
    let start = u32_len(arena.len())?;
    let len = u16::try_from(wire.len()).map_err(|_err| {
        DnsError::new(
            DnsErrorKind::InvalidCatalogInput,
            "wire name exceeded u16 length",
        )
    })?;
    let mut pos: usize = 0;
    arena.reserve(wire.len());
    while pos < wire.len() {
        let Some(&tag) = wire.get(pos) else {
            break;
        };
        arena.push(tag);
        pos += 1;
        if tag == 0 {
            break;
        }
        let lab_len = usize::from(tag);
        if let Some(lab) = wire.get(pos..pos + lab_len) {
            for &b in lab {
                arena.push(b.to_ascii_lowercase());
            }
        }
        pos += lab_len;
    }
    Ok(Span { start, len })
}

fn push_prefixed_wire(
    arena: &mut Vec<u8>,
    prefix_labels: &[&[u8]],
    domain: &WireName,
) -> Result<Span, DnsError> {
    let start = u32_len(arena.len())?;
    let mut total: usize = 0;
    for &lab in prefix_labels {
        let lab_len = u8::try_from(lab.len()).map_err(|_err| {
            DnsError::new(
                DnsErrorKind::InvalidCatalogInput,
                "DNS label exceeds 63 bytes",
            )
        })?;
        if lab_len == 0 || lab_len > 63 {
            return Err(DnsError::new(
                DnsErrorKind::InvalidCatalogInput,
                "DNS label empty or > 63 bytes",
            ));
        }
        arena.push(lab_len);
        for &b in lab {
            arena.push(b.to_ascii_lowercase());
        }
        total += 1 + usize::from(lab_len);
    }
    let dom_wire = domain.wire_bytes();
    let _ = push_wire_lower(arena, dom_wire)?;
    total += dom_wire.len();
    if total > 255 {
        return Err(DnsError::new(
            DnsErrorKind::NameTooLong,
            "constructed FQDN exceeds 255 wire bytes",
        ));
    }
    let len = u16::try_from(total).map_err(|_err| {
        DnsError::new(
            DnsErrorKind::NameTooLong,
            "constructed FQDN exceeded u16 length",
        )
    })?;
    Ok(Span { start, len })
}

fn intern_ascii_lower(
    arena: &mut Vec<u8>,
    interned: &mut Vec<Span>,
    bytes: &[u8],
) -> Result<Span, DnsError> {
    for &existing in &*interned {
        if span_bytes(arena, existing).eq_ignore_ascii_case(bytes) {
            return Ok(existing);
        }
    }
    let span = push_ascii_lower(arena, bytes)?;
    interned.push(span);
    Ok(span)
}

fn dedup_ptrs(arena: &[u8], ptrs: &mut Vec<PtrEntry>) {
    ptrs.sort_unstable_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| span_bytes(arena, a.target_wire).cmp(span_bytes(arena, b.target_wire)))
    });
    ptrs.dedup_by(|a, b| {
        a.key == b.key && span_bytes(arena, a.target_wire) == span_bytes(arena, b.target_wire)
    });
}

#[inline]
fn hash_bytes_ci(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[inline]
fn hash_ns_name_ci(ns: &[u8], name: &[u8]) -> u64 {
    let h = hash_bytes_ci(FNV_OFFSET_BASIS, ns);
    let h = (h ^ 0xFF).wrapping_mul(FNV_PRIME);
    hash_bytes_ci(h, name)
}

#[inline]
fn hash_pod_key(ns: &[u8], key: &IpKey) -> u64 {
    let h = hash_bytes_ci(FNV_OFFSET_BASIS, ns);
    let h = (h ^ 0xFE).wrapping_mul(FNV_PRIME);
    (h ^ key.hash_fnv1a()).wrapping_mul(FNV_PRIME)
}

#[inline]
fn hash_slot(hash: u64, mask: usize) -> usize {
    let mixed = hash ^ (hash >> 32);
    // Low bits of mixed u64 masked to table capacity (power of two <= 2^31).
    let low = u32::from_ne_bytes({
        let b = mixed.to_ne_bytes();
        let [b0, b1, b2, b3, ..] = b;
        [b0, b1, b2, b3]
    });
    (low as usize) & mask
}

fn table_capacity(count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    (count.saturating_mul(2)).next_power_of_two().max(8)
}

fn build_service_index(arena: &[u8], services: &[ServiceEntry]) -> Vec<u32> {
    let cap = table_capacity(services.len());
    if cap == 0 {
        return Vec::new();
    }
    let mask = cap - 1;
    let mut table = vec![EMPTY_SLOT; cap];
    for (idx, svc) in services.iter().enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        let h = hash_ns_name_ci(span_bytes(arena, svc.ns), span_bytes(arena, svc.name));
        let mut slot = hash_slot(h, mask);
        for _ in 0..cap {
            if let Some(entry) = table.get_mut(slot) {
                if *entry == EMPTY_SLOT {
                    *entry = idx_u32;
                    break;
                }
            }
            slot = (slot + 1) & mask;
        }
    }
    table
}

fn build_ns_index(arena: &[u8], namespaces: &[Span]) -> Vec<u32> {
    let cap = table_capacity(namespaces.len());
    if cap == 0 {
        return Vec::new();
    }
    let mask = cap - 1;
    let mut table = vec![EMPTY_SLOT; cap];
    for (idx, &ns) in namespaces.iter().enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        let h = hash_bytes_ci(FNV_OFFSET_BASIS, span_bytes(arena, ns));
        let mut slot = hash_slot(h, mask);
        for _ in 0..cap {
            if let Some(entry) = table.get_mut(slot) {
                if *entry == EMPTY_SLOT {
                    *entry = idx_u32;
                    break;
                }
            }
            slot = (slot + 1) & mask;
        }
    }
    table
}

fn build_ptr_index(ptrs: &[PtrEntry]) -> Vec<u32> {
    let cap = table_capacity(ptrs.len());
    if cap == 0 {
        return Vec::new();
    }
    let mask = cap - 1;
    let mut table = vec![EMPTY_SLOT; cap];
    for (idx, ptr) in ptrs.iter().enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        let mut slot = hash_slot(ptr.key.hash_fnv1a(), mask);
        for _ in 0..cap {
            if let Some(entry) = table.get_mut(slot) {
                if *entry == EMPTY_SLOT {
                    *entry = idx_u32;
                    break;
                }
            }
            slot = (slot + 1) & mask;
        }
    }
    table
}

fn build_pod_index(arena: &[u8], pods: &[VerifiedPodEntry]) -> Vec<u32> {
    let cap = table_capacity(pods.len());
    if cap == 0 {
        return Vec::new();
    }
    let mask = cap - 1;
    let mut table = vec![EMPTY_SLOT; cap];
    for (idx, pod) in pods.iter().enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        let h = hash_pod_key(span_bytes(arena, pod.ns), &pod.key);
        let mut slot = hash_slot(h, mask);
        for _ in 0..cap {
            if let Some(entry) = table.get_mut(slot) {
                if *entry == EMPTY_SLOT {
                    *entry = idx_u32;
                    break;
                }
            }
            slot = (slot + 1) & mask;
        }
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{DnsClass, MAX_EDNS_UDP_PAYLOAD, MAX_EDNS_UDP_PAYLOAD_U16, encode_query};

    fn resolve_rcode(catalog: &DnsCatalog, fqdn: &str, qtype: RecordType) -> Rcode {
        let qname = WireName::from_dotted(fqdn).expect("valid test qname");
        let mut qbuf = [0u8; 256];
        let qlen = encode_query(
            0x2222,
            &qname,
            qtype,
            DnsClass::IN,
            Some(MAX_EDNS_UDP_PAYLOAD_U16),
            &mut qbuf,
        )
        .expect("encode query");
        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
        match catalog.resolve_packet(
            qbuf.get(..qlen).expect("query slice"),
            Transport::Udp,
            MAX_EDNS_UDP_PAYLOAD_U16,
            false,
            &mut out,
        ) {
            ResolveOutcome::Responded { rcode, .. } => rcode,
            other => {
                assert_eq!(other, ResolveOutcome::Drop, "unexpected outcome for {fqdn}");
                Rcode::SERVFAIL
            }
        }
    }

    #[test]
    fn insecure_mode_skips_verified_pods_and_pod_index() {
        let build_with_mode = |mode: PodLookupMode| {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                pod_lookup_mode: mode,
                ..CatalogConfig::default()
            });
            for i in 0u8..32 {
                let ns = format!("pod-namespace-{:02}", i % 4);
                b.add_pod(PodRecord::new(
                    ns,
                    IpAddr::V4(Ipv4Addr::new(10, 244, 0, i + 1)),
                ));
            }
            b.build().expect("pod catalog builds")
        };

        let insecure_cat = build_with_mode(PodLookupMode::Insecure);
        let verified_cat = build_with_mode(PodLookupMode::Verified);

        // Insecure mode skips verified_pods, pod_index, and standalone pod namespace appends.
        assert!(insecure_cat.verified_pods.is_empty());
        assert!(insecure_cat.pod_index.is_empty());
        assert!(insecure_cat.namespaces.is_empty());
        assert_eq!(insecure_cat.ptr_count(), 32);

        // Verified mode populates verified_pods & pod_index with deduplicated namespace spans.
        assert_eq!(verified_cat.verified_pods.len(), 32);
        assert!(!verified_cat.pod_index.is_empty());
        assert_eq!(verified_cat.namespaces.len(), 4);
        assert_eq!(verified_cat.ptr_count(), 32);
        for pod in &verified_cat.verified_pods {
            assert!(
                verified_cat.namespaces.contains(&pod.ns),
                "verified pod namespace span must reuse interned namespaces table entry"
            );
        }

        // Exact arena savings: 4 unique 16-byte namespaces were not appended in Insecure mode.
        assert_eq!(verified_cat.arena.len() - insecure_cat.arena.len(), 4 * 16);

        // Resolution semantics remain intact in both modes.
        assert_eq!(
            resolve_rcode(
                &insecure_cat,
                "10-244-0-1.pod-namespace-00.pod.cluster.local",
                RecordType::A
            ),
            Rcode::NOERROR
        );
        assert_eq!(
            resolve_rcode(
                &insecure_cat,
                "10-244-9-9.pod-namespace-00.pod.cluster.local",
                RecordType::A
            ),
            Rcode::NOERROR
        );
        assert_eq!(
            resolve_rcode(&insecure_cat, "1.0.244.10.in-addr.arpa", RecordType::PTR),
            Rcode::NOERROR
        );
        assert_eq!(
            resolve_rcode(
                &verified_cat,
                "10-244-0-1.pod-namespace-00.pod.cluster.local",
                RecordType::A
            ),
            Rcode::NOERROR
        );
        assert_eq!(
            resolve_rcode(
                &verified_cat,
                "10-244-9-9.pod-namespace-00.pod.cluster.local",
                RecordType::A
            ),
            Rcode::NXDOMAIN
        );
    }

    #[test]
    fn reuses_deduplicated_namespace_and_port_name_spans() {
        let mut shared_ns_builder = CatalogBuilder::new();
        let mut unique_ns_builder = CatalogBuilder::new();
        for i in 0u8..20 {
            let shared_ns = if i % 2 == 0 {
                "shared-namespace-000".to_owned()
            } else {
                "SHARED-NAMESPACE-000".to_owned()
            };
            let unique_ns = format!("unique-namespace-{i:03}");
            let svc_name = format!("svc-{i:02}");
            let port_name = if i % 2 == 0 {
                "http-port-00"
            } else {
                "HTTP-PORT-00"
            };
            let ip = IpAddr::V4(Ipv4Addr::new(10, 96, 0, i + 1));

            shared_ns_builder.add_service(ServiceRecord::cluster_ip(
                shared_ns,
                svc_name.clone(),
                vec![ip],
                vec![ServicePort::new(port_name, PortProtocol::Tcp, 80)],
            ));
            unique_ns_builder.add_service(ServiceRecord::cluster_ip(
                unique_ns,
                svc_name,
                vec![ip],
                vec![ServicePort::new(port_name, PortProtocol::Tcp, 80)],
            ));
        }
        let shared_cat = shared_ns_builder.build().expect("shared ns catalog");
        let unique_cat = unique_ns_builder.build().expect("unique ns catalog");

        assert_eq!(shared_cat.namespaces.len(), 1);
        assert_eq!(unique_cat.namespaces.len(), 20);
        let interned_ns = *shared_cat.namespaces.first().expect("one namespace");
        for svc in &shared_cat.services {
            assert_eq!(svc.ns, interned_ns);
        }
        let interned_port = shared_cat.ports.first().expect("one port").name;
        for port in &shared_cat.ports {
            assert_eq!(port.name, interned_port);
        }
        for srv in &shared_cat.srvs {
            assert_eq!(srv.port_name, interned_port);
        }
        // All 20 services share identical 20-byte namespace length, so deduplicating
        // saves exactly 19 * 20 bytes in the arena.
        assert_eq!(unique_cat.arena.len() - shared_cat.arena.len(), 19 * 20);

        // Verify headless endpoint port-name interning (both inherited and overridden).
        let build_headless = |distinct_ep_ports: bool| {
            let mut b = CatalogBuilder::new();
            let mut eps = Vec::with_capacity(10);
            for i in 0u8..10 {
                let mut ep = EndpointRecord::with_hostname(
                    IpAddr::V4(Ipv4Addr::new(10, 244, 1, i + 1)),
                    format!("node-{i:02}"),
                );
                if distinct_ep_ports {
                    ep.ports = vec![ServicePort::new(
                        format!("ep-port-{i:04}"),
                        PortProtocol::Tcp,
                        9090,
                    )];
                } else if i % 2 == 1 {
                    ep.ports = vec![ServicePort::new("METRICS-PORT", PortProtocol::Tcp, 9090)];
                }
                eps.push(ep);
            }
            b.add_service(ServiceRecord::headless(
                "default",
                "hl",
                eps,
                vec![ServicePort::new("metrics-port", PortProtocol::Tcp, 9090)],
            ));
            b.build().expect("headless catalog")
        };

        let hl_shared = build_headless(false);
        let hl_distinct = build_headless(true);
        assert_eq!(hl_shared.srvs.len(), 10);
        let expected_port_span = hl_shared.ports.first().expect("svc port").name;
        for srv in &hl_shared.srvs {
            assert_eq!(srv.port_name, expected_port_span);
        }
        assert_eq!(hl_distinct.arena.len() - hl_shared.arena.len(), 10 * 12);
        assert_eq!(
            resolve_rcode(
                &hl_shared,
                "_metrics-port._tcp.hl.default.svc.cluster.local",
                RecordType::SRV
            ),
            Rcode::NOERROR
        );
    }
}
