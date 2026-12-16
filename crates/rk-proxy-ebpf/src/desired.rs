//! Pure `ProxyState -> socket-LB frontends` compiler.
//!
//! Socket LB is a **TCP-only** east-west fast path for sockets created inside a
//! node-scoped workload cgroup (and matching the node's [`NetnsScope`]). Every
//! admitted frontend has **exact** semantic parity with `rk-proxy-nft`:
//!
//! * **TCP only (P1-6..P1-9):** UDP stays on nftables conntrack so unconnected
//!   UDP flows are not re-randomized per datagram, connected UDP is evicted on
//!   endpoint swap via `ConntrackCleaner`, two VIPs sharing a UDP backend
//!   never alias reply reverse NAT, and no global LRU revnat map can evict
//!   live replies under load. SCTP also stays on nftables.
//! * **No masqueraded frontends (P1-4):** any dispatch target with
//!   `target.masquerade == true` (e.g. NodePort / ExternalIP / LoadBalancer
//!   with `externalTrafficPolicy: Cluster`, where nftables sets the masquerade
//!   mark unconditionally) stays on nftables so socket-level DNAT never skips
//!   masquerade or leaks the raw source IP.
//! * **`externalTrafficPolicy: Local` parity (P1-3):** external frontends with
//!   `externalTrafficPolicy: Local` are admitted **only** when `cluster_cidrs`
//!   is configured for that IP family AND all endpoints are local and non-empty
//!   (`!external_endpoints.is_empty() && external_endpoints == cluster_endpoints`).
//!   Whenever nftables would split or drop external vs in-cluster sources, the
//!   frontend stays on nftables so both paths make the exact same decision.
//! * **VIP tuple reservation (P1-2):** every VIP's `(ip, port, proto)` tuple is
//!   reserved **before** skipping restricted/policy-excluded VIPs (such as
//!   `loadBalancerSourceRanges`), so a NodePort sharing the same tuple can
//!   never publish into BPF and shadow the VIP firewall.
//! * **Node-scoped attachment (P1-5):** [`EbpfConfig`] never defaults to root
//!   `/sys/fs/cgroup`; callers must supply a non-root node workload cgroup
//!   subtree, combined with [`NetnsScope`] netns-cookie scoping.
//! * **No cross-Service re-DNAT (R2 P1-2):** a Service port stays on nftables
//!   when any of its selected backend `(ip, port, TCP)` tuples equals a
//!   packet-path frontend (any ClusterIP / ExternalIP / LoadBalancer VIP
//!   tuple, or a TCP NodePort on a node address): the rewritten socket's
//!   first packet would otherwise enter nftables with that other Service's
//!   frontend as destination and be DNATed a second time.
//! * **One ClientIP affinity decision per Service port (R2 P1-3):** Service
//!   ports with `sessionAffinity: ClientIP` stay **entirely** on nftables, so
//!   ClusterIP, ExternalIP and NodePort all share nftables' single source-IP
//!   affinity table instead of BPF (netns cookie) and nftables (source IP)
//!   each remembering their own backend.
//! * **Source-dependent ClusterIP masquerade (R2 P1-5):** with pod CIDRs
//!   configured for a family, nftables masquerades ClusterIP traffic from
//!   non-pod sources. Such ClusterIP frontends are admitted only when the
//!   [`NetnsScope`] provably excludes host-network sources
//!   ([`NetnsScope::PodNetns`] with resolved host cookies); otherwise they
//!   stay on nftables.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;

use rk_proxy_model::{
    DispatchKey, DispatchTarget, IpCidr, IpFamily, Protocol, ProxyConfig, ProxyState,
    ServicePortId, SessionAffinity, TrafficClass, TrafficPolicy,
};

use crate::abi::{BackendVal, SVC_FLAG_EXTERNAL, SVC_FLAG_NODEPORT};
use crate::error::{EINVAL, EbpfError, EbpfErrorKind};

/// Recommended node-scoped workload cgroup v2 subtree (never root `/sys/fs/cgroup`).
pub const DEFAULT_CGROUP_PATH: &str = "/sys/fs/cgroup/rustkube";

/// System root cgroup v2 mount — explicitly refused to avoid hijacking
/// unrelated host processes or isolated test network namespaces.
pub const CGROUP_ROOT_PATH: &str = "/sys/fs/cgroup";

/// Default bpffs root under which per-node reverse-translation state
/// (`rk_sk_revnat` + the `getpeername{4,6}` links) is pinned (R2 P1-4).
pub const DEFAULT_PIN_ROOT: &str = "/sys/fs/bpf/rustkube-proxy";

/// Which network namespaces inside the attached cgroup socket LB may rewrite.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum NetnsScope {
    /// Resolve the proxy process's own `SO_NETNS_COOKIE` at open time and
    /// rewrite **only** sockets in that network namespace. Safe default: two
    /// isolated nodes sharing a cgroup hierarchy with identical ClusterIPs
    /// never rewrite each other's sockets.
    #[default]
    CurrentNetns,
    /// Rewrite **only** sockets whose `bpf_get_netns_cookie(ctx)` appears in
    /// this explicit allowlist (fail-closed: an empty list rewrites nothing).
    Allowed(Vec<u64>),
    /// Rewrite sockets from any network namespace inside the attached
    /// dedicated per-node workload cgroup subtree (writes the wildcard `0`
    /// sentinel to `rk_netns`). May include host-network sockets, so
    /// ClusterIP frontends subject to pod-CIDR source masquerade stay on
    /// nftables (R2 P1-5).
    AllInCgroup,
    /// Rewrite sockets from any **pod** network namespace inside the attached
    /// per-node workload cgroup, never sockets in the listed host (non-pod)
    /// network namespaces (R2 P1-5): `rk_netns` holds an explicit deny entry
    /// (`allowed = 0`) per host cookie plus the wildcard allow `0`, so a
    /// host-network workload in the cgroup always stays on nftables (and its
    /// pod-CIDR source masquerade).
    ///
    /// An empty list is resolved to the proxy's own network namespace by
    /// [`crate::open_hybrid`]; if it is still empty at sync time nothing is
    /// programmed (fail-closed).
    PodNetns {
        /// Host network-namespace cookies excluded from rewriting.
        host_netns_cookies: Vec<u64>,
    },
}

impl NetnsScope {
    /// `true` for scopes that rewrite by cgroup membership rather than an
    /// explicit cookie allowlist ([`Self::AllInCgroup`], [`Self::PodNetns`]).
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        matches!(self, Self::AllInCgroup | Self::PodNetns { .. })
    }

    /// `true` only when every socket this scope may rewrite lives in a pod
    /// network namespace, i.e. its source address is a pod IP and nftables
    /// would never masquerade it as a non-pod-CIDR ClusterIP source.
    #[must_use]
    pub fn excludes_host_netns(&self) -> bool {
        matches!(self, Self::PodNetns { host_netns_cookies } if !host_netns_cookies.is_empty())
    }
}

/// Identity-verified cgroup v2 directory fd (R2 P1-6).
///
/// Shared (`Arc`) so the configuration stays cheaply cloneable; equality is
/// identity of the shared fd. The loader passes exactly this fd to
/// `BPF_LINK_CREATE` and never re-resolves [`EbpfConfig::cgroup_path`].
#[cfg(unix)]
#[derive(Clone)]
pub struct CgroupDirFd(Arc<std::os::fd::OwnedFd>);

#[cfg(unix)]
impl CgroupDirFd {
    /// Wraps an already identity-verified cgroup directory fd.
    #[must_use]
    pub fn new(fd: std::os::fd::OwnedFd) -> Self {
        Self(Arc::new(fd))
    }

    /// The verified fd.
    #[must_use]
    pub fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&*self.0)
    }
}

#[cfg(unix)]
impl core::fmt::Debug for CgroupDirFd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use std::os::fd::AsRawFd;
        write!(f, "CgroupDirFd({})", self.0.as_raw_fd())
    }
}

#[cfg(unix)]
impl PartialEq for CgroupDirFd {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(unix)]
impl Eq for CgroupDirFd {}

/// Socket-LB configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EbpfConfig {
    /// Non-root cgroup v2 workload directory the programs attach to.
    ///
    /// Defaults to `None`: callers must explicitly provide a node-scoped
    /// cgroup subtree (e.g. the node's managed pod cgroup). Leaving this
    /// `None` — or passing root `/sys/fs/cgroup` — is rejected with
    /// [`EbpfErrorKind::InvalidConfig`] so `hybrid` mode degrades cleanly to
    /// nftables-only instead of attaching globally across unrelated namespaces.
    pub cgroup_path: Option<PathBuf>,
    /// Network-namespace cookie isolation policy enforced by `rk_netns`.
    pub netns_scope: NetnsScope,
    /// Node addresses NodePort frontends are programmed on (when
    /// `ProxyConfig::node_port_addresses` is empty). Without any, NodePorts
    /// stay nftables-only.
    pub node_addresses: Vec<IpAddr>,
    /// Load and program the IPv6 hooks (`connect6` / `getpeername6`).
    pub enable_ipv6: bool,
    /// Identity-verified directory fd of [`Self::cgroup_path`] (R2 P1-6).
    ///
    /// When set, the loader attaches with `BPF_LINK_CREATE` to exactly this
    /// fd and never re-opens `cgroup_path` (which is then diagnostics only),
    /// so a path swap after verification cannot redirect attachment.
    /// Wildcard scopes ([`NetnsScope::is_wildcard`]) require it.
    #[cfg(unix)]
    pub cgroup_fd: Option<CgroupDirFd>,
    /// bpffs directory under which `rk_sk_revnat` and the `getpeername{4,6}`
    /// links are pinned (R2 P1-4), so already-rewritten TCP sockets keep
    /// their Service `peer_addr()` across fast-path fallback **and** proxy
    /// restart (the next instance reuses the pinned map and swaps the pinned
    /// links to its own programs). `None` keeps reverse translation alive
    /// only for this process's lifetime.
    ///
    /// R3 P1-2: when set, the pins are **required**: if the per-cgroup pin
    /// directory, the `rk_sk_revnat` pin or any reverse-link pin cannot be
    /// established, the loader fails before any forward `connect{4,6}` hook
    /// is attached (`hybrid` then runs nftables-only), so no socket is ever
    /// rewritten whose reverse translation would die with this process.
    pub pin_dir: Option<PathBuf>,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            cgroup_path: None,
            netns_scope: NetnsScope::CurrentNetns,
            node_addresses: Vec::new(),
            enable_ipv6: true,
            #[cfg(unix)]
            cgroup_fd: None,
            pin_dir: None,
        }
    }
}

impl EbpfConfig {
    /// Per-node pin directory `<DEFAULT_PIN_ROOT>/<encoded node_name>`
    /// ([`Self::node_pin_dir_in`]).
    #[must_use]
    pub fn node_pin_dir(node_name: &str) -> Option<PathBuf> {
        Self::node_pin_dir_in(Path::new(DEFAULT_PIN_ROOT), node_name)
    }

    /// Per-node pin directory `<root>/<encoded node_name>` (R3 P1-2): the
    /// node name is encoded with [`crate::pins::encode_pin_component`]
    /// (injective over `[A-Za-z0-9_-]`, since bpffs refuses `.`), so a valid
    /// node name such as `worker.example.org` gets a usable pin directory
    /// and never collides with `worker-example-org`. `None` when the name has
    /// no encoding within `NAME_MAX`.
    #[must_use]
    pub fn node_pin_dir_in(root: &Path, node_name: &str) -> Option<PathBuf> {
        crate::pins::node_pin_dir_in(root, node_name)
    }

    /// Validates `self.cgroup_path` and returns it if it names an explicit,
    /// non-root absolute cgroup v2 subtree.
    ///
    /// # Errors
    /// [`EbpfErrorKind::InvalidConfig`] when `cgroup_path` is `None`, relative,
    /// contains `..`, or points to root `/sys/fs/cgroup` (or `/`).
    pub fn validated_cgroup_path(&self) -> Result<&Path, EbpfError> {
        let Some(path) = self.cgroup_path.as_deref() else {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                "socket LB requires an explicit node-scoped cgroup_path (refusing to attach blindly to /sys/fs/cgroup)",
            ));
        };
        if !path.is_absolute() {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                format!("cgroup_path {} must be absolute", path.display()),
            ));
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                format!(
                    "cgroup_path {} must not contain parent-dir components",
                    path.display()
                ),
            ));
        }
        let normalized: PathBuf = path
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        let root = Path::new(CGROUP_ROOT_PATH);
        if normalized == Path::new("/") || normalized == root {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                format!(
                    "refusing to attach socket LB to root cgroup {} (use a node-scoped workload subtree)",
                    path.display()
                ),
            ));
        }
        if std::fs::canonicalize(path).is_ok_and(|canon| canon == Path::new("/") || canon == root) {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                format!(
                    "refusing to attach socket LB to root cgroup {} (canonicalizes to root cgroup)",
                    path.display(),
                ),
            ));
        }
        Ok(path)
    }
}

/// Stable identity of one socket-LB frontend.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FrontendKey {
    /// Frontend address (ClusterIP / ExternalIP / LB VIP / node address).
    pub ip: IpAddr,
    /// Frontend port (service port or NodePort).
    pub port: u16,
    /// `IPPROTO_TCP` (6).
    pub proto: u8,
}

/// Frontend kind (also the budget admission priority).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FrontendKind {
    /// `ClusterIP`.
    ClusterIp,
    /// ExternalIP or LoadBalancer ingress VIP.
    ExternalVip,
    /// NodePort on a node address.
    NodePort,
}

/// One compiled socket-LB frontend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrontendSpec {
    /// Identity.
    pub key: FrontendKey,
    /// Kind.
    pub kind: FrontendKind,
    /// Owning service port.
    pub service: ServicePortId,
    /// `SVC_FLAG_*`.
    pub flags: u16,
    /// ClientIP affinity timeout (`0` = none).
    pub affinity_timeout_s: u32,
    /// Sorted, deduplicated backends (empty = fall through to nftables reject/drop).
    pub backends: Vec<BackendVal>,
}

/// Why frontends were left to nftables.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SkipCounts {
    /// UDP frontends (handled by nftables conntrack in hybrid mode).
    pub udp: usize,
    /// SCTP frontends.
    pub sctp: usize,
    /// Frontends with a `loadBalancerSourceRanges` allowlist.
    pub source_ranges: usize,
    /// Frontends whose nftables dispatch requires masquerade (`externalTrafficPolicy: Cluster` external paths).
    pub masquerade: usize,
    /// External `externalTrafficPolicy: Local` frontends where nftables splits or drops by source IP.
    pub external_local_policy: usize,
    /// NodePorts without any node address of their family.
    pub nodeport_no_address: usize,
    /// NodePort `(node address, port, proto)` shadowed by a VIP frontend (admitted or skipped).
    pub conflicts: usize,
    /// Service-port frontends with `sessionAffinity: ClientIP` (R2 P1-3:
    /// kept entirely on nftables so every frontend shares one affinity table).
    pub client_ip_affinity: usize,
    /// ClusterIP frontends whose nftables dispatch masquerades non-pod-CIDR
    /// sources while the netns scope may contain host-network sockets (R2 P1-5).
    pub source_masquerade: usize,
    /// Frontends with a selected backend tuple equal to a packet-path
    /// frontend (VIP or NodePort) that nftables would DNAT again (R2 P1-2).
    pub backend_frontend_collision: usize,
}

/// Endpoint set nftables uses for in-cluster / host-local sources.
#[must_use]
pub fn local_origin_endpoints<'a>(
    rule: &'a rk_proxy_model::ServicePortRule,
    target: &DispatchTarget,
) -> &'a [rk_proxy_model::BackendEndpoint] {
    match target.traffic_class {
        TrafficClass::Internal => &rule.internal_endpoints,
        TrafficClass::External => match rule.external_traffic_policy {
            TrafficPolicy::Local => &rule.cluster_endpoints,
            TrafficPolicy::Cluster => &rule.external_endpoints,
        },
    }
}

fn has_family_cluster_cidrs(config: &ProxyConfig, family: IpFamily) -> bool {
    config.cluster_cidrs.iter().any(|cidr| {
        matches!(
            (family, cidr),
            (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
        )
    })
}

/// Compiles every socket-LB frontend of `state`, sorted by
/// `(kind, key)` (the budget admission order).
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // two-pass VIP-then-NodePort compiler reads best together.
pub fn compile_frontends(state: &ProxyState, cfg: &EbpfConfig) -> (Vec<FrontendSpec>, SkipCounts) {
    let mut skips = SkipCounts::default();
    let mut out: BTreeMap<FrontendKey, FrontendSpec> = BTreeMap::new();
    // P1-2: Reserve every VIP tuple BEFORE skipping restricted/excluded VIPs so
    // a NodePort on the same `(ip, port, proto)` can never shadow a VIP firewall.
    let mut reserved_vips: BTreeSet<FrontendKey> = BTreeSet::new();
    let dispatch = || state.dispatch_v4.iter().chain(state.dispatch_v6.iter());
    let packet_path = PacketPathFrontends::collect(state);

    // Pass 1: VIPs; pass 2: NodePorts (a VIP always wins a key collision).
    for nodeports in [false, true] {
        for (dkey, target) in dispatch() {
            if matches!(dkey, DispatchKey::NodePort { .. }) != nodeports {
                continue;
            }
            if dkey.family() == IpFamily::V6 && !cfg.enable_ipv6 {
                continue;
            }
            let proto = match dkey.protocol() {
                Protocol::Tcp => 6u8,
                Protocol::Udp => {
                    if let DispatchKey::Vip { ip, port, .. } = *dkey {
                        reserved_vips.insert(FrontendKey {
                            ip,
                            port,
                            proto: 17,
                        });
                    }
                    skips.udp += 1;
                    continue;
                }
                Protocol::Sctp => {
                    skips.sctp += 1;
                    continue;
                }
            };
            if let DispatchKey::Vip { ip, port, .. } = *dkey {
                reserved_vips.insert(FrontendKey { ip, port, proto });
            }
            let Some(rule) = state.services.get(&target.service) else {
                continue;
            };
            if target.has_source_ranges || !target.source_ranges.is_empty() {
                skips.source_ranges += 1;
                continue;
            }
            // R2 P1-3: ClientIP affinity stays entirely on nftables so the
            // ClusterIP, ExternalIP and NodePort frontends of one Service port
            // share nftables' single source-IP affinity table (BPF would key a
            // second, independent decision on the netns cookie).
            if !matches!(rule.session_affinity, SessionAffinity::None) {
                skips.client_ip_affinity += 1;
                continue;
            }
            // R2 P1-5: With pod CIDRs configured for this family, nftables
            // masquerades ClusterIP traffic from non-pod sources. Only admit
            // when the netns scope provably excludes host-network sockets.
            if target.traffic_class == TrafficClass::Internal
                && has_family_cluster_cidrs(&state.config, dkey.family())
                && !cfg.netns_scope.excludes_host_netns()
            {
                skips.source_masquerade += 1;
                continue;
            }
            // P1-4: Never admit frontends whose nftables dispatch requires
            // masquerade (`externalTrafficPolicy: Cluster` external paths):
            // socket-level rewrite would skip masquerade and alter NAT semantics.
            if target.masquerade {
                skips.masquerade += 1;
                continue;
            }
            // P1-3: For external frontends with `externalTrafficPolicy: Local`,
            // nftables splits by source IP (`cluster_cidrs` / local -> cluster
            // endpoints vs external -> local endpoints or NF_DROP). Only admit
            // when `cluster_cidrs` is configured for this family AND both paths
            // share the exact same non-empty local backend set.
            if target.traffic_class == TrafficClass::External
                && rule.external_traffic_policy == TrafficPolicy::Local
                && (!has_family_cluster_cidrs(&state.config, dkey.family())
                    || rule.external_endpoints.is_empty()
                    || rule.external_endpoints != rule.cluster_endpoints)
            {
                skips.external_local_policy += 1;
                continue;
            }
            let mut backends: Vec<BackendVal> = local_origin_endpoints(rule, target)
                .iter()
                .filter(|ep| ep.family() == dkey.family())
                .map(|ep| BackendVal::new(ep.ip, ep.port, proto))
                .collect();
            backends.sort_unstable();
            backends.dedup();
            // R2 P1-2: A backend tuple that is itself a packet-path frontend
            // would be DNATed again by nftables (possibly to another Service).
            if backends
                .iter()
                .any(|b| packet_path.collides(&state.config, b.ip(), b.port_host(), proto))
            {
                skips.backend_frontend_collision += 1;
                continue;
            }
            // ClientIP affinity never reaches here (R2 P1-3).
            let mut flags = 0u16;
            let affinity_timeout_s = 0u32;
            let (addresses, kind) = match *dkey {
                DispatchKey::Vip { ip, .. } => {
                    let kind = if target.traffic_class == TrafficClass::Internal {
                        FrontendKind::ClusterIp
                    } else {
                        flags |= SVC_FLAG_EXTERNAL;
                        FrontendKind::ExternalVip
                    };
                    (vec![ip], kind)
                }
                DispatchKey::NodePort { family, .. } => {
                    flags |= SVC_FLAG_NODEPORT;
                    let addrs = nodeport_addresses(state, cfg, family);
                    if addrs.is_empty() {
                        skips.nodeport_no_address += 1;
                        continue;
                    }
                    (addrs, FrontendKind::NodePort)
                }
            };
            for ip in addresses {
                let key = FrontendKey {
                    ip,
                    port: dkey.port(),
                    proto,
                };
                if out.contains_key(&key) || (nodeports && reserved_vips.contains(&key)) {
                    skips.conflicts += 1;
                    continue;
                }
                out.insert(
                    key,
                    FrontendSpec {
                        key,
                        kind,
                        service: target.service.clone(),
                        flags,
                        affinity_timeout_s,
                        backends: backends.clone(),
                    },
                );
            }
        }
    }
    let mut specs: Vec<FrontendSpec> = out.into_values().collect();
    specs.sort_by_key(|f| (f.kind, f.key));
    (specs, skips)
}

/// Every TCP `(ip, port)` VIP tuple and TCP NodePort nftables dispatches on
/// the packet path, regardless of whether socket LB admits it.
struct PacketPathFrontends {
    tcp_vips: BTreeSet<(IpAddr, u16)>,
    tcp_nodeports: BTreeSet<(IpFamily, u16)>,
}

impl PacketPathFrontends {
    fn collect(state: &ProxyState) -> Self {
        let mut tcp_vips = BTreeSet::new();
        let mut tcp_nodeports = BTreeSet::new();
        for dkey in state.dispatch_v4.keys().chain(state.dispatch_v6.keys()) {
            if dkey.protocol() != Protocol::Tcp {
                continue;
            }
            match *dkey {
                DispatchKey::Vip { ip, port, .. } => {
                    tcp_vips.insert((ip, port));
                }
                DispatchKey::NodePort { family, port, .. } => {
                    tcp_nodeports.insert((family, port));
                }
            }
        }
        Self {
            tcp_vips,
            tcp_nodeports,
        }
    }

    /// `true` when a TCP connection to `(ip, port)` would match an nftables
    /// frontend. NodePorts match on every local address when
    /// `node_port_addresses` is empty (`fib daddr type local`), so any
    /// backend on a NodePort number counts (conservative: an address set
    /// we cannot enumerate).
    fn collides(&self, config: &ProxyConfig, ip: IpAddr, port: u16, proto: u8) -> bool {
        if proto != 6 {
            return false;
        }
        if self.tcp_vips.contains(&(ip, port)) {
            return true;
        }
        self.tcp_nodeports.contains(&(IpFamily::of_ip(ip), port))
            && (config.node_port_addresses.is_empty() || config.node_port_addresses.contains(&ip))
    }
}

fn nodeport_addresses(state: &ProxyState, cfg: &EbpfConfig, family: IpFamily) -> Vec<IpAddr> {
    let source = if state.config.node_port_addresses.is_empty() {
        &cfg.node_addresses
    } else {
        &state.config.node_port_addresses
    };
    let ts = &state.config.tailscale;
    let mut addrs: Vec<IpAddr> = source
        .iter()
        .copied()
        .filter(|ip| IpFamily::of_ip(*ip) == family && !ip.is_unspecified() && !ip.is_loopback())
        .filter(|ip| !(ts.exclude_cgnat_from_nodeport && ts.is_tailscale_cgnat(*ip)))
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}
