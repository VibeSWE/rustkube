//! Incremental transactional `nf_tables` applier (`ProxyNftApplier`).
//!
//! Compiles [`ProxyState`] (full bootstrap / desync recovery) and [`ProxyDiff`]
//! (minimal per-service/element incremental updates) into atomic [`NftTransaction`]
//! batches targeting `inet rustkube_proxy` with Tailscale-disjoint priorities
//! (`-150`, `-110`, `0`, `110`), bitwise RMW `fwmark 0x4000`, pod-aware
//! source-classified masquerade, hairpin masquerade, dual-stack IPv4/IPv6,
//! NodePort (`node_port_addresses` + `iifname != tailscale0` + CGNAT exclusion),
//! LoadBalancer multi-CIDR `loadBalancerSourceRanges` allowlist chains,
//! `externalTrafficPolicy: Local` in-cluster vs external traffic split with
//! empty-Local `DROP`, stable refreshing `sessionAffinity: ClientIP` timeout maps,
//! and UDP conntrack eviction on stale backend transitions.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rk_proxy_model::{
    BackendEndpoint, DispatchChange, DispatchKey, DispatchTarget, IpCidr, IpFamily, Ipv4Cidr,
    Ipv6Cidr, Protocol, ProxyConfig, ProxyDiff, ProxyState, ServicePortId, ServicePortRule,
    SessionAffinity, TailscaleConfig, TrafficClass, TrafficPolicy,
};

use crate::backend::{
    CommitStats, DEFAULT_MAX_GENID_RETRIES, NetlinkNftBackend, NftBackend, RouteSocketOpener,
    TableInventory,
};
use crate::conntrack::{
    ConntrackCleaner, LocalRouteTable, UdpAllowedSourceRanges, UdpConntrackEviction,
    UdpConntrackTuple, UdpDstPrefixMatcher, UdpExposureOrigins, UdpExposurePolicy, UdpRevalidation,
    UdpSourceClassifier, UdpStaleFilter, discover_local_node_port_addrs,
    discover_local_node_port_addrs_via, discover_local_route_table, discover_local_route_table_via,
};
pub use crate::error::{ApplyKind, ApplyReport};
use crate::error::{ERRNO_ENOENT, NftError, NftErrorKind};
use crate::fwmark::{nft_bitwise_and_params, nft_bitwise_or_params};
use crate::transaction::{
    CutoverGroup, NftOp, NftTransaction, PRIO_DSTNAT, PRIO_FILTER, PRIO_MANGLE_FORWARD,
    PRIO_SRCNAT, RUSTKUBE_TABLE, encode_dispatch_key, encode_endpoint, encode_hairpin_v4,
    encode_hairpin_v6, pack_op_groups_into_batches, pack_ops_into_batches,
};
use crate::wire::{
    BaseChainHook, IPS_DST_NAT, NF_ACCEPT, NF_DROP, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
    NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6,
    NFT_BYTEORDER_HTON, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_CT_STATUS, NFT_DATA_VERDICT,
    NFT_DYNSET_OP_UPDATE, NFT_FIB_RESULT_ADDRTYPE, NFT_GOTO, NFT_JUMP, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_NAT_DNAT,
    NFT_NG_INCREMENTAL, NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1,
    NFT_REG_2, NFT_REG_VERDICT, NFT_REG32_01, NFT_REG32_02, NFT_REG32_04, NFT_REG32_05,
    NFT_REJECT_ICMPX_PORT_UNREACH, NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_TCP_RST, NFT_RETURN,
    NFT_RT_TCPMSS, NFT_SET_EVAL, NFT_SET_MAP, NFT_SET_TIMEOUT, NFTA_FIB_F_DADDR, NFTA_FIB_F_SADDR,
    NftExpr, RTN_LOCAL, SetElem, SetElemData, SetSpec, TCPOPT_MAXSEG, TableOwnerProbe,
    encode_ifname16, validate_ifname, validate_nft_name,
};

// Informational nftables datatype IDs (`include/datatype.h`).
const TYPE_INTEGER: u32 = 1;
const TYPE_IPADDR: u32 = 7;
const TYPE_IP6ADDR: u32 = 8;
const TYPE_INET_PROTO: u32 = 12;
const TYPE_INET_SERVICE: u32 = 13;

const KEY_TYPE_SVC_V4: u32 = (TYPE_IPADDR << 12) | (TYPE_INET_PROTO << 6) | TYPE_INET_SERVICE;
const KEY_TYPE_SVC_V6: u32 = (TYPE_IP6ADDR << 12) | (TYPE_INET_PROTO << 6) | TYPE_INET_SERVICE;
const KEY_TYPE_NODEPORT: u32 = (TYPE_INET_PROTO << 6) | TYPE_INET_SERVICE;
const DATA_TYPE_ENDPOINT_V4: u32 = (TYPE_IPADDR << 6) | TYPE_INET_SERVICE;
const DATA_TYPE_ENDPOINT_V6: u32 = (TYPE_IP6ADDR << 6) | TYPE_INET_SERVICE;
const KEY_TYPE_HAIRPIN_V4: u32 = (TYPE_IPADDR << 6) | TYPE_IPADDR;
const KEY_TYPE_HAIRPIN_V6: u32 = (TYPE_IP6ADDR << 6) | TYPE_IP6ADDR;

/// IPv4 single-backend fast-path DNAT map name.
pub const SET_SVC_DNAT_SINGLE_V4: &str = "svc_dnat_single_v4";
/// IPv6 single-backend fast-path DNAT map name.
pub const SET_SVC_DNAT_SINGLE_V6: &str = "svc_dnat_single_v6";
/// IPv4 VIP verdict dispatch map name.
pub const SET_SVC_VMAP_V4: &str = "svc_vmap_v4";
/// IPv6 VIP verdict dispatch map name.
pub const SET_SVC_VMAP_V6: &str = "svc_vmap_v6";
/// IPv4 0-endpoint VIP reject set name (internal / `externalTrafficPolicy: Cluster`).
pub const SET_SVC_REJECT_V4: &str = "svc_reject_v4";
/// IPv6 0-endpoint VIP reject set name (internal / `externalTrafficPolicy: Cluster`).
pub const SET_SVC_REJECT_V6: &str = "svc_reject_v6";
/// IPv4 0-endpoint external `externalTrafficPolicy: Local` VIP drop set name.
pub const SET_SVC_DROP_V4: &str = "svc_drop_v4";
/// IPv6 0-endpoint external `externalTrafficPolicy: Local` VIP drop set name.
pub const SET_SVC_DROP_V6: &str = "svc_drop_v6";
/// IPv4 NodePort verdict dispatch map name.
pub const SET_NODEPORT_VMAP_V4: &str = "nodeport_vmap_v4";
/// IPv6 NodePort verdict dispatch map name.
pub const SET_NODEPORT_VMAP_V6: &str = "nodeport_vmap_v6";
/// IPv4 0-endpoint NodePort reject set name (`externalTrafficPolicy: Cluster`).
pub const SET_NODEPORT_REJECT_V4: &str = "nodeport_reject_v4";
/// IPv6 0-endpoint NodePort reject set name (`externalTrafficPolicy: Cluster`).
pub const SET_NODEPORT_REJECT_V6: &str = "nodeport_reject_v6";
/// IPv4 0-endpoint external `externalTrafficPolicy: Local` NodePort drop set name.
pub const SET_NODEPORT_DROP_V4: &str = "nodeport_drop_v4";
/// IPv6 0-endpoint external `externalTrafficPolicy: Local` NodePort drop set name.
pub const SET_NODEPORT_DROP_V6: &str = "nodeport_drop_v6";
/// IPv4 explicit `node_port_addresses` destination match set name.
pub const SET_NODEPORT_ADDRS_V4: &str = "nodeport_addrs_v4";
/// IPv6 explicit `node_port_addresses` destination match set name.
pub const SET_NODEPORT_ADDRS_V6: &str = "nodeport_addrs_v6";
/// IPv4 hairpin masquerade set name.
pub const SET_HAIRPIN_V4: &str = "hairpin_v4";
/// IPv6 hairpin masquerade set name.
pub const SET_HAIRPIN_V6: &str = "hairpin_v6";

/// Helper chain marking `0x4000` only for non-pod IPv4 sources (skips `cluster_cidrs`).
pub const CHAIN_MARK_MASQ_V4: &str = "mark_masq_v4";
/// Helper chain marking `0x4000` only for non-pod IPv6 sources (skips `cluster_cidrs`).
pub const CHAIN_MARK_MASQ_V6: &str = "mark_masq_v6";
/// Helper chain performing pod-aware single-backend IPv4 ClusterIP DNAT.
pub const CHAIN_DNAT_SINGLE_V4: &str = "dnat_single_v4";
/// Helper chain performing pod-aware single-backend IPv6 ClusterIP DNAT.
pub const CHAIN_DNAT_SINGLE_V6: &str = "dnat_single_v6";

/// Formats a generation-scoped set or helper-chain name (`base` for generation `0`,
/// `{base}_g{sync_gen}` for generation `>= 1`).
#[must_use]
pub fn generation_object_name(base: &str, sync_gen: u64) -> String {
    if sync_gen == 0 {
        base.to_owned()
    } else {
        format!("{base}_g{sync_gen}")
    }
}

/// RC16FC-07-R4-5: the UDP frontends `inet <table>` translates, as a
/// [`UdpStaleFilter`] that finds every UDP conntrack entry the table created
/// stale once nothing serves them (`rustkube uninstall`, before an older
/// release starts): each UDP `ip:port` of the Service dispatch sets (single
/// DNAT, verdict map, reject, drop; every generation present) with an empty
/// serving set, and each UDP NodePort of the NodePort dispatch sets
/// [retired](UdpStaleFilter::retire_node_port) (translated flows to
/// `local_destinations` only, R5-3: the host's local prefixes, where a NodePort
/// accepts traffic). An absent table yields an empty filter.
///
/// Read it **before** deleting the table and apply it **after** (so no new
/// entry is translated in between).
pub fn kept_table_udp_frontends<B: NftBackend + ?Sized>(
    backend: &B,
    table: &str,
    local_destinations: &[IpCidr],
) -> Result<UdpStaleFilter, NftError> {
    const SVC: [&str; 8] = [
        SET_SVC_DNAT_SINGLE_V4,
        SET_SVC_VMAP_V4,
        SET_SVC_REJECT_V4,
        SET_SVC_DROP_V4,
        SET_SVC_DNAT_SINGLE_V6,
        SET_SVC_VMAP_V6,
        SET_SVC_REJECT_V6,
        SET_SVC_DROP_V6,
    ];
    const NODE_PORT: [(&str, bool); 6] = [
        (SET_NODEPORT_VMAP_V4, false),
        (SET_NODEPORT_REJECT_V4, false),
        (SET_NODEPORT_DROP_V4, false),
        (SET_NODEPORT_VMAP_V6, true),
        (SET_NODEPORT_REJECT_V6, true),
        (SET_NODEPORT_DROP_V6, true),
    ];
    let udp = Protocol::Udp.number();
    let mut filter = UdpStaleFilter::default();
    filter.set_node_port_destinations(local_destinations.to_vec());
    for set in backend.list_table_objects(table)?.sets {
        let base = generation_base_name(&set);
        let node_port = NODE_PORT.iter().find(|(name, _)| *name == base);
        if !SVC.contains(&base) && node_port.is_none() {
            continue;
        }
        for key in backend.list_set_keys(table, &set)? {
            match (node_port, key.as_slice()) {
                (Some(&(_, v6)), &[proto, 0, 0, 0, p0, p1, 0, 0]) if proto == udp => {
                    filter.retire_node_port(v6, u16::from_be_bytes([p0, p1]));
                }
                (None, &[a, b, c, d, proto, 0, 0, 0, p0, p1, 0, 0]) if proto == udp => {
                    let ip = IpAddr::from([a, b, c, d]);
                    filter.add_ip_frontend(ip, u16::from_be_bytes([p0, p1]), []);
                }
                (None, key) if key.len() == 24 => {
                    let (Some(ip), Some(&[proto, 0, 0, 0, p0, p1, 0, 0])) =
                        (key.first_chunk::<16>(), key.last_chunk::<8>())
                    else {
                        continue;
                    };
                    if proto == udp {
                        let ip = IpAddr::from(*ip);
                        filter.add_ip_frontend(ip, u16::from_be_bytes([p0, p1]), []);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(filter)
}

/// `base` of a [`generation_object_name`] (`{base}_g{N}` or `base`).
fn generation_base_name(name: &str) -> &str {
    match name.rsplit_once("_g") {
        Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => name,
    }
}

/// Complete generation-scoped set & dispatch chain inventory for zero-downtime
/// blue/green atomic `sync_full` cutover.
#[derive(Clone, Debug, Eq, PartialEq)]
struct GenerationNames {
    sync_gen: u64,
    svc_dnat_single_v4: String,
    svc_dnat_single_v6: String,
    svc_vmap_v4: String,
    svc_vmap_v6: String,
    svc_reject_v4: String,
    svc_reject_v6: String,
    svc_drop_v4: String,
    svc_drop_v6: String,
    nodeport_vmap_v4: String,
    nodeport_vmap_v6: String,
    nodeport_reject_v4: String,
    nodeport_reject_v6: String,
    nodeport_drop_v4: String,
    nodeport_drop_v6: String,
    nodeport_addrs_v4: String,
    nodeport_addrs_v6: String,
    hairpin_v4: String,
    hairpin_v6: String,
    mark_masq_v4: String,
    mark_masq_v6: String,
    dnat_single_v4: String,
    dnat_single_v6: String,
    disp_nat: String,
    disp_post: String,
    disp_filter: String,
    disp_mangle: String,
}

impl GenerationNames {
    fn for_gen(sync_gen: u64) -> Self {
        Self {
            sync_gen,
            svc_dnat_single_v4: generation_object_name(SET_SVC_DNAT_SINGLE_V4, sync_gen),
            svc_dnat_single_v6: generation_object_name(SET_SVC_DNAT_SINGLE_V6, sync_gen),
            svc_vmap_v4: generation_object_name(SET_SVC_VMAP_V4, sync_gen),
            svc_vmap_v6: generation_object_name(SET_SVC_VMAP_V6, sync_gen),
            svc_reject_v4: generation_object_name(SET_SVC_REJECT_V4, sync_gen),
            svc_reject_v6: generation_object_name(SET_SVC_REJECT_V6, sync_gen),
            svc_drop_v4: generation_object_name(SET_SVC_DROP_V4, sync_gen),
            svc_drop_v6: generation_object_name(SET_SVC_DROP_V6, sync_gen),
            nodeport_vmap_v4: generation_object_name(SET_NODEPORT_VMAP_V4, sync_gen),
            nodeport_vmap_v6: generation_object_name(SET_NODEPORT_VMAP_V6, sync_gen),
            nodeport_reject_v4: generation_object_name(SET_NODEPORT_REJECT_V4, sync_gen),
            nodeport_reject_v6: generation_object_name(SET_NODEPORT_REJECT_V6, sync_gen),
            nodeport_drop_v4: generation_object_name(SET_NODEPORT_DROP_V4, sync_gen),
            nodeport_drop_v6: generation_object_name(SET_NODEPORT_DROP_V6, sync_gen),
            nodeport_addrs_v4: generation_object_name(SET_NODEPORT_ADDRS_V4, sync_gen),
            nodeport_addrs_v6: generation_object_name(SET_NODEPORT_ADDRS_V6, sync_gen),
            hairpin_v4: generation_object_name(SET_HAIRPIN_V4, sync_gen),
            hairpin_v6: generation_object_name(SET_HAIRPIN_V6, sync_gen),
            mark_masq_v4: generation_object_name(CHAIN_MARK_MASQ_V4, sync_gen),
            mark_masq_v6: generation_object_name(CHAIN_MARK_MASQ_V6, sync_gen),
            dnat_single_v4: generation_object_name(CHAIN_DNAT_SINGLE_V4, sync_gen),
            dnat_single_v6: generation_object_name(CHAIN_DNAT_SINGLE_V6, sync_gen),
            disp_nat: format!("disp_nat_g{sync_gen}"),
            disp_post: format!("disp_post_g{sync_gen}"),
            disp_filter: format!("disp_filter_g{sync_gen}"),
            disp_mangle: format!("disp_mangle_g{sync_gen}"),
        }
    }

    fn vmap_set_for(&self, key: DispatchKey) -> &str {
        match key {
            DispatchKey::Vip {
                ip: IpAddr::V4(_), ..
            } => &self.svc_vmap_v4,
            DispatchKey::Vip {
                ip: IpAddr::V6(_), ..
            } => &self.svc_vmap_v6,
            DispatchKey::NodePort {
                family: IpFamily::V4,
                ..
            } => &self.nodeport_vmap_v4,
            DispatchKey::NodePort {
                family: IpFamily::V6,
                ..
            } => &self.nodeport_vmap_v6,
        }
    }

    fn reject_set_for(&self, key: DispatchKey) -> &str {
        match key {
            DispatchKey::Vip {
                ip: IpAddr::V4(_), ..
            } => &self.svc_reject_v4,
            DispatchKey::Vip {
                ip: IpAddr::V6(_), ..
            } => &self.svc_reject_v6,
            DispatchKey::NodePort {
                family: IpFamily::V4,
                ..
            } => &self.nodeport_reject_v4,
            DispatchKey::NodePort {
                family: IpFamily::V6,
                ..
            } => &self.nodeport_reject_v6,
        }
    }

    fn drop_set_for(&self, key: DispatchKey) -> &str {
        match key {
            DispatchKey::Vip {
                ip: IpAddr::V4(_), ..
            } => &self.svc_drop_v4,
            DispatchKey::Vip {
                ip: IpAddr::V6(_), ..
            } => &self.svc_drop_v6,
            DispatchKey::NodePort {
                family: IpFamily::V4,
                ..
            } => &self.nodeport_drop_v4,
            DispatchKey::NodePort {
                family: IpFamily::V6,
                ..
            } => &self.nodeport_drop_v6,
        }
    }

    fn single_dnat_set_for(&self, family: IpFamily) -> &str {
        match family {
            IpFamily::V4 => &self.svc_dnat_single_v4,
            IpFamily::V6 => &self.svc_dnat_single_v6,
        }
    }

    fn mark_masq_chain_for(&self, family: IpFamily) -> &str {
        match family {
            IpFamily::V4 => &self.mark_masq_v4,
            IpFamily::V6 => &self.mark_masq_v6,
        }
    }

    fn all_base_set_names(&self) -> [&str; 18] {
        [
            &self.svc_dnat_single_v4,
            &self.svc_dnat_single_v6,
            &self.svc_vmap_v4,
            &self.svc_vmap_v6,
            &self.svc_reject_v4,
            &self.svc_reject_v6,
            &self.svc_drop_v4,
            &self.svc_drop_v6,
            &self.nodeport_vmap_v4,
            &self.nodeport_vmap_v6,
            &self.nodeport_reject_v4,
            &self.nodeport_reject_v6,
            &self.nodeport_drop_v4,
            &self.nodeport_drop_v6,
            &self.nodeport_addrs_v4,
            &self.nodeport_addrs_v6,
            &self.hairpin_v4,
            &self.hairpin_v6,
        ]
    }

    fn all_dispatch_and_helper_chains(&self) -> [&str; 8] {
        [
            &self.disp_nat,
            &self.disp_post,
            &self.disp_filter,
            &self.disp_mangle,
            &self.dnat_single_v4,
            &self.dnat_single_v6,
            &self.mark_masq_v4,
            &self.mark_masq_v6,
        ]
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MasqMode<'a> {
    Never,
    NonPodViaChain(&'a str),
    Always(u32),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum InstalledDispatch {
    Reject,
    Drop,
    SingleDnat(BackendEndpoint),
    Vmap {
        chain: String,
        extra_chains: Vec<String>,
        sets: Vec<String>,
        also_in_reject_set: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InstalledAffinityMap {
    set_name: String,
    timeout_seconds: u32,
}

/// Concrete UDP dataplane frontend identity without address-scope metadata, used to match
/// retained/previous routes against the currently committed active dispatch table.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum UdpFrontendKey {
    /// Concrete IPv4 or IPv6 VIP (`ClusterIP`, `ExternalIP`, or `LoadBalancer` ingress IP) + port.
    IpPort { vip: IpAddr, port: u16 },
    /// NodePort on `(family, port)`.
    NodePort { family: IpFamily, port: u16 },
}

/// Snapshotted NodePort address serving policy captured when a UDP route is exposed or retired,
/// so delayed conntrack eviction retries still evict across every address that was serving
/// the NodePort even if a subsequent `sync_full` narrows `node_port_addresses`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum NodePortAddrScope {
    /// Served on all local host addresses (`node_port_addresses` was empty), with the
    /// Tailscale CGNAT exclusion policy snapshotted at exposure/retirement time.
    AllLocal {
        exclude_cgnat: bool,
        cgnat_v4: Ipv4Cidr,
        cgnat_v6: Ipv6Cidr,
    },
    /// Served on an explicit filtered list of concrete local host addresses.
    Explicit(Vec<IpAddr>),
}

/// Concrete UDP dataplane frontend exposed by a committed or ambiguously committed
/// nftables dispatch map entry.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum ExposedUdpFrontend {
    IpPort {
        vip: IpAddr,
        port: u16,
    },
    /// NodePort traffic temporarily unshadowed at a concrete `(vip, port)` because a shadowing
    /// UDP NAT VIP was deleted in a committed or ambiguous incremental cutover datagram.
    UnshadowedNodePortIp {
        vip: IpAddr,
        port: u16,
        require_dst_local: bool,
    },
    NodePort {
        family: IpFamily,
        port: u16,
        scope: NodePortAddrScope,
    },
}

impl ExposedUdpFrontend {
    #[inline]
    const fn key(&self) -> UdpFrontendKey {
        match *self {
            Self::IpPort { vip, port } | Self::UnshadowedNodePortIp { vip, port, .. } => {
                UdpFrontendKey::IpPort { vip, port }
            }
            Self::NodePort { family, port, .. } => UdpFrontendKey::NodePort { family, port },
        }
    }
}

/// Set of source IPs allowed to reach one traffic-origin half (`in_cluster` or `external`)
/// of an exposed UDP route, matching nftables `loadBalancerSourceRanges` (`fw_*` chain).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum AllowedSourceRanges {
    /// Unrestricted (`loadBalancerSourceRanges` is empty).
    #[default]
    All,
    /// Sorted, deduplicated non-empty allowlist of source CIDRs.
    Cidrs(Vec<IpCidr>),
}

impl AllowedSourceRanges {
    fn from_source_ranges(ranges: &[IpCidr]) -> Self {
        if ranges.is_empty() {
            Self::All
        } else {
            let mut cidrs = ranges.to_vec();
            cidrs.sort_unstable();
            cidrs.dedup();
            Self::Cidrs(cidrs)
        }
    }

    fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::All, _) | (_, Self::All) => Self::All,
            (Self::Cidrs(a), Self::Cidrs(b)) => {
                let mut merged = Vec::with_capacity(a.len() + b.len());
                merged.extend_from_slice(a);
                merged.extend_from_slice(b);
                merged.sort_unstable();
                merged.dedup();
                Self::Cidrs(merged)
            }
        }
    }

    fn covers_all_for_family(&self, family: IpFamily) -> bool {
        match self {
            Self::All => true,
            Self::Cidrs(cidrs) => cidrs.iter().any(|c| match (family, c) {
                (IpFamily::V4, IpCidr::V4(v4)) => v4.prefix_len() == 0,
                (IpFamily::V6, IpCidr::V6(v6)) => v6.prefix_len() == 0,
                _ => false,
            }),
        }
    }

    fn is_superset_of(&self, old: &Self, family: IpFamily) -> bool {
        match (self, old) {
            (Self::All, _) => true,
            (Self::Cidrs(_), Self::All) => self.covers_all_for_family(family),
            (Self::Cidrs(new_cidrs), Self::Cidrs(old_cidrs)) => old_cidrs
                .iter()
                .all(|oc| new_cidrs.iter().any(|nc| cidr_covers(*nc, *oc))),
        }
    }

    fn to_conntrack_ranges(&self) -> UdpAllowedSourceRanges {
        match self {
            Self::All => UdpAllowedSourceRanges::All,
            Self::Cidrs(cidrs) => UdpAllowedSourceRanges::Cidrs(cidrs.clone()),
        }
    }
}

fn cidr_matches_family(cidr: IpCidr, family: IpFamily) -> bool {
    matches!(
        (family, cidr),
        (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
    )
}

fn cluster_cidrs_equal_for_family(a: &[IpCidr], b: &[IpCidr], family: IpFamily) -> bool {
    let mut ia = a
        .iter()
        .copied()
        .filter(|c| cidr_matches_family(*c, family));
    let mut ib = b
        .iter()
        .copied()
        .filter(|c| cidr_matches_family(*c, family));
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => {}
            _ => return false,
        }
    }
}

fn cluster_cidrs_cover_all_for_family(sup: &[IpCidr], sub: &[IpCidr], family: IpFamily) -> bool {
    sub.iter()
        .copied()
        .filter(|c| cidr_matches_family(*c, family))
        .all(|sc| sup.iter().any(|pc| cidr_covers(*pc, sc)))
}

fn active_half_covers(
    active_half: Option<&AllowedSourceRanges>,
    old: &AllowedSourceRanges,
    family: IpFamily,
) -> bool {
    active_half.is_some_and(|act| act.is_superset_of(old, family))
}

#[inline]
fn cidr_prefix_len(cidr: IpCidr) -> u8 {
    match cidr {
        IpCidr::V4(v4) => v4.prefix_len(),
        IpCidr::V6(v6) => v6.prefix_len(),
    }
}

fn cidr_covers(sup: IpCidr, sub: IpCidr) -> bool {
    match (sup, sub) {
        (IpCidr::V4(a), IpCidr::V4(b)) => {
            a.prefix_len() <= b.prefix_len() && a.contains(b.network())
        }
        (IpCidr::V6(a), IpCidr::V6(b)) => {
            a.prefix_len() <= b.prefix_len() && a.contains(b.network())
        }
        _ => false,
    }
}

fn cidr_strictly_covers(sup: IpCidr, sub: IpCidr) -> bool {
    match (sup, sub) {
        (IpCidr::V4(a), IpCidr::V4(b)) => {
            a.prefix_len() < b.prefix_len() && a.contains(b.network())
        }
        (IpCidr::V6(a), IpCidr::V6(b)) => {
            a.prefix_len() < b.prefix_len() && a.contains(b.network())
        }
        _ => false,
    }
}

fn cidrs_overlap(a: IpCidr, b: IpCidr) -> bool {
    cidr_covers(a, b) || cidr_covers(b, a)
}

#[inline]
fn cidr_network_ip(cidr: IpCidr) -> IpAddr {
    match cidr {
        IpCidr::V4(v4) => IpAddr::V4(v4.network()),
        IpCidr::V6(v6) => IpAddr::V6(v6.network()),
    }
}

fn union_allowed_opt(
    a: Option<&AllowedSourceRanges>,
    b: Option<&AllowedSourceRanges>,
) -> Option<AllowedSourceRanges> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.union(y)),
        (Some(x), None) => Some(x.clone()),
        (None, Some(y)) => Some(y.clone()),
        (None, None) => None,
    }
}

fn retired_half_preserved_ranges(
    old_half: Option<&AllowedSourceRanges>,
    active_half: Option<&AllowedSourceRanges>,
    family: IpFamily,
) -> Option<Vec<IpCidr>> {
    let old_sr = old_half?;
    match active_half {
        None => Some(Vec::new()),
        Some(active_sr) => {
            if active_sr.is_superset_of(old_sr, family) {
                None
            } else {
                match active_sr {
                    AllowedSourceRanges::All => None,
                    AllowedSourceRanges::Cidrs(cidrs) => Some(cidrs.clone()),
                }
            }
        }
    }
}

/// Independent in-cluster/host-local and external exposure policy (including optional
/// `loadBalancerSourceRanges` allowlist) for one UDP `(frontend, backend)` route.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct UdpRouteExposure {
    in_cluster: Option<AllowedSourceRanges>,
    external: Option<AllowedSourceRanges>,
}

impl UdpRouteExposure {
    fn both(ranges: AllowedSourceRanges) -> Self {
        Self {
            in_cluster: Some(ranges.clone()),
            external: Some(ranges),
        }
    }

    fn in_cluster_only(ranges: AllowedSourceRanges) -> Self {
        Self {
            in_cluster: Some(ranges),
            external: None,
        }
    }

    fn external_only(ranges: AllowedSourceRanges) -> Self {
        Self {
            in_cluster: None,
            external: Some(ranges),
        }
    }

    fn union_in_place(&mut self, other: &Self) {
        self.in_cluster = union_allowed_opt(self.in_cluster.as_ref(), other.in_cluster.as_ref());
        self.external = union_allowed_opt(self.external.as_ref(), other.external.as_ref());
    }

    fn is_origin_sensitive(&self) -> bool {
        self.in_cluster != self.external
    }

    fn has_bounded_source_ranges(&self, family: IpFamily) -> bool {
        self.in_cluster
            .as_ref()
            .is_some_and(|r| !r.covers_all_for_family(family))
            || self
                .external
                .as_ref()
                .is_some_and(|r| !r.covers_all_for_family(family))
    }

    fn to_eviction_policy(
        &self,
        cluster_cidrs: Option<Vec<IpCidr>>,
        local_routes: Option<LocalRouteTable>,
        local_addrs: Option<Arc<[IpAddr]>>,
    ) -> UdpExposurePolicy {
        UdpExposurePolicy {
            in_cluster: self
                .in_cluster
                .as_ref()
                .map(AllowedSourceRanges::to_conntrack_ranges),
            external: self
                .external
                .as_ref()
                .map(AllowedSourceRanges::to_conntrack_ranges),
            cluster_cidrs,
            local_routes,
            local_addrs,
        }
    }

    fn has_retired_relative_to(&self, active: Option<&Self>, family: IpFamily) -> bool {
        retired_half_preserved_ranges(
            self.in_cluster.as_ref(),
            active.and_then(|a| a.in_cluster.as_ref()),
            family,
        )
        .is_some()
            || retired_half_preserved_ranges(
                self.external.as_ref(),
                active.and_then(|a| a.external.as_ref()),
                family,
            )
            .is_some()
    }

    fn may_have_retired_relative_to(
        &self,
        active: Option<&Self>,
        family: IpFamily,
        old_cluster_cidrs: &[IpCidr],
        next_cluster_cidrs: &[IpCidr],
        local_identity_changed: bool,
    ) -> bool {
        let cluster_cidrs_same =
            cluster_cidrs_equal_for_family(old_cluster_cidrs, next_cluster_cidrs, family);
        if (cluster_cidrs_same && !local_identity_changed)
            || (!self.is_origin_sensitive() && active.is_none_or(|a| !a.is_origin_sensitive()))
        {
            return self.has_retired_relative_to(active, family);
        }
        let can_leave_in_cluster = local_identity_changed
            || !cluster_cidrs_cover_all_for_family(next_cluster_cidrs, old_cluster_cidrs, family);
        let can_enter_in_cluster = local_identity_changed
            || !cluster_cidrs_cover_all_for_family(old_cluster_cidrs, next_cluster_cidrs, family);
        let act_in = active.and_then(|a| a.in_cluster.as_ref());
        let act_ext = active.and_then(|a| a.external.as_ref());
        let in_retired = self.in_cluster.as_ref().is_some_and(|old_in| {
            !active_half_covers(act_in, old_in, family)
                || (can_leave_in_cluster && !active_half_covers(act_ext, old_in, family))
        });
        let ext_retired = self.external.as_ref().is_some_and(|old_ext| {
            !active_half_covers(act_ext, old_ext, family)
                || (can_enter_in_cluster && !active_half_covers(act_in, old_ext, family))
        });
        in_retired || ext_retired
    }

    #[allow(clippy::too_many_arguments)]
    fn retired_evictions_relative_to(
        &self,
        active: Option<&Self>,
        tuple: UdpConntrackTuple,
        old_cluster_cidrs: &[IpCidr],
        current_cluster_cidrs: &[IpCidr],
        old_local_snapshot: &RetiredLocalSourceSnapshot,
        current_local_routes: Option<&LocalRouteTable>,
        current_local_addrs: Option<&[IpAddr]>,
    ) -> Vec<UdpConntrackEviction> {
        let family = IpFamily::of_ip(tuple.service_ip);
        let cluster_cidrs_changed =
            !cluster_cidrs_equal_for_family(old_cluster_cidrs, current_cluster_cidrs, family);
        let local_routes_changed = self.is_origin_sensitive()
            && old_local_snapshot
                .local_routes
                .as_ref()
                .is_some_and(|old_r| current_local_routes != Some(old_r));
        let local_addrs_changed = self.is_origin_sensitive()
            && old_local_snapshot
                .local_addrs
                .as_deref()
                .is_some_and(|old_a| current_local_addrs != Some(old_a));
        let local_identity_changed = local_routes_changed || local_addrs_changed;
        let origin_sensitive =
            self.is_origin_sensitive() || active.is_some_and(Self::is_origin_sensitive);
        if ((cluster_cidrs_changed || local_identity_changed) && origin_sensitive)
            || self.has_bounded_source_ranges(family)
        {
            if !self.may_have_retired_relative_to(
                active,
                family,
                old_cluster_cidrs,
                current_cluster_cidrs,
                local_identity_changed,
            ) {
                return Vec::new();
            }
            let retired_cidrs = if cluster_cidrs_changed && self.is_origin_sensitive() {
                Some(old_cluster_cidrs.to_vec())
            } else {
                None
            };
            let retired_routes = if local_routes_changed {
                old_local_snapshot.local_routes.clone()
            } else {
                None
            };
            let retired_addrs = if local_addrs_changed {
                old_local_snapshot.local_addrs.clone()
            } else {
                None
            };
            let retired = self.to_eviction_policy(retired_cidrs, retired_routes, retired_addrs);
            let surviving = active.map(|a| a.to_eviction_policy(None, None, None));
            return vec![UdpConntrackEviction::policy_diff(tuple, retired, surviving)];
        }
        let in_retired = retired_half_preserved_ranges(
            self.in_cluster.as_ref(),
            active.and_then(|a| a.in_cluster.as_ref()),
            family,
        );
        let ext_retired = retired_half_preserved_ranges(
            self.external.as_ref(),
            active.and_then(|a| a.external.as_ref()),
            family,
        );
        match (in_retired, ext_retired) {
            (None, None) => Vec::new(),
            (Some(in_pres), None) => vec![UdpConntrackEviction::outside_source_ranges(
                tuple,
                UdpExposureOrigins::InClusterOnly,
                in_pres,
            )],
            (None, Some(ext_pres)) => vec![UdpConntrackEviction::outside_source_ranges(
                tuple,
                UdpExposureOrigins::ExternalOnly,
                ext_pres,
            )],
            (Some(in_pres), Some(ext_pres)) if in_pres == ext_pres => {
                vec![UdpConntrackEviction::outside_source_ranges(
                    tuple,
                    UdpExposureOrigins::Both,
                    in_pres,
                )]
            }
            (Some(in_pres), Some(ext_pres)) => vec![
                UdpConntrackEviction::outside_source_ranges(
                    tuple,
                    UdpExposureOrigins::InClusterOnly,
                    in_pres,
                ),
                UdpConntrackEviction::outside_source_ranges(
                    tuple,
                    UdpExposureOrigins::ExternalOnly,
                    ext_pres,
                ),
            ],
        }
    }
}

/// Deduplicated `(frontend, backend)` UDP route key mapped to its independent
/// [`UdpRouteExposure`] (`in_cluster` / `external` + `loadBalancerSourceRanges`).
///
/// Retained in a [`BTreeMap`] across failed partial/ambiguous cutovers so repeated ambiguous
/// cutovers with identical desired state deduplicate in `O(unique routes)` memory, untouched
/// frontends of the same Service are never marked exposed, and removed/temporary frontends
/// (such as a temporary NodePort added then reverted) are accurately evicted on recovery.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct ExposedUdpRouteKey {
    frontend: ExposedUdpFrontend,
    backend: BackendEndpoint,
}

/// Deduplicated key for UDP routes retained across failed partial/ambiguous cutovers,
/// preserving both the snapshotted `cluster_cidrs` and (for `NodePort` frontends) the
/// sorted, deduplicated UDP NAT VIPs that atomically shadowed the NodePort in the same
/// full-sync or single-datagram cutover snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct RetainedExposedUdpRouteKey {
    route: ExposedUdpRouteKey,
    cluster_cidrs: Vec<IpCidr>,
    excluded_vips: Vec<IpAddr>,
}

type ExposedUdpRouteMap = BTreeMap<ExposedUdpRouteKey, UdpRouteExposure>;
type RetainedExposedUdpRouteMap = BTreeMap<RetainedExposedUdpRouteKey, UdpRouteExposure>;
type ReadyUdpEvictionEntry = (
    PendingConcreteUdpEvictionKey,
    UdpRouteExposure,
    Vec<UdpConntrackEviction>,
);

/// Kernel host-locality verification state for a pending concrete [`PendingUdpDst::Exact`]
/// UDP conntrack eviction target.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum ExactDstLocalCheck {
    /// Destination locality is already confirmed (or not required, e.g. VIP / Explicit NodePort).
    Confirmed,
    /// Destination was discovered via `RTM_GETADDR` while `RTM_GETROUTE` was transiently
    /// unavailable; requires `RTM_GETROUTE` to confirm no non-local route in `RT_TABLE_LOCAL`
    /// overrides it, then transitions permanently to [`Self::Confirmed`].
    VerifyNotOverriddenByLocalRoute,
    /// `RTM_GETADDR` was already checked at retirement time and did NOT contain `service_ip`
    /// (or `service_ip` is unspecified/multicast), while `RTM_GETROUTE` was transiently
    /// unavailable; requires an affirmative `RTN_LOCAL` route match (`routes.lookup(dst_ip) ==
    /// Some(true)`) in `RT_TABLE_LOCAL` to confirm locality, dropping the candidate on `None`
    /// or `Some(false)` without re-consulting a newer `RTM_GETADDR` dump.
    VerifyLocalRouteOnly,
    /// `RT_TABLE_LOCAL` was already checked at retirement time and had no matching entry for
    /// `service_ip` (no non-local route overrode it), while `RTM_GETADDR` was transiently
    /// unavailable; requires only `RTM_GETADDR` to confirm `service_ip` was assigned on a host
    /// interface, then transitions permanently to [`Self::Confirmed`] without letting a
    /// post-retirement non-local route cancel the eviction.
    VerifyAssignedLocalAddr,
    /// Destination is a shadowing/unshadowed `AllLocal` NodePort VIP candidate; requires kernel
    /// local-destination verification (`RT_TABLE_LOCAL` taking precedence over `RTM_GETADDR`),
    /// then transitions permanently to [`Self::Confirmed`] so subsequent cleaner retries retain
    /// confirmed historical locality even if the local route is withdrawn before retry.
    RequireLocal,
}

/// Outcome of evaluating [`ExactDstLocalCheck`] for a pending concrete UDP eviction target.
enum ExactLocalCheckOutcome {
    /// Destination is confirmed local (and `local_check` has transitioned to `Confirmed`).
    Proceed,
    /// Destination is confirmed non-local; drop the eviction target.
    Drop,
    /// Netlink discovery failed transiently; defer the target for retry.
    Defer,
}

/// Destination selector for a pending UDP conntrack eviction: either an exact concrete
/// destination IP or a non-host `RT_TABLE_LOCAL` `RTN_LOCAL` route prefix expanded from an
/// `AllLocal` NodePort eviction intent.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum PendingUdpDst {
    /// Concrete destination IP (`tuple.service_ip`), optionally guarded by a kernel local-dst
    /// check (`local_check`) for `AllLocal` NodePort VIP-shadowing or partial-discovery checks.
    Exact {
        service_ip: IpAddr,
        local_check: ExactDstLocalCheck,
    },
    /// Non-host `RT_TABLE_LOCAL` `RTN_LOCAL` route prefix (e.g. `127.0.0.0/8`), carrying any
    /// excluded CIDRs (Tailscale CGNAT and overriding non-`RTN_LOCAL` routes such as
    /// `broadcast 127.255.255.255/32` or `unicast 192.0.2.50/32`) and any continuously
    /// shadowed local NAT VIPs excluded at retirement time.
    LocalPrefix {
        prefix: IpCidr,
        excluded_cidrs: Vec<IpCidr>,
        excluded_vips: Vec<IpAddr>,
    },
}

/// Optional retirement-time snapshots of kernel host-local identity (`RT_TABLE_LOCAL` routes
/// and canonicalized `RTM_GETADDR` interface addresses with `exclude_cgnat = false`) captured
/// for origin-scoped (`externalTrafficPolicy: Local`) evictions so retries after route
/// withdrawals or interface-IP removals preserve historical host-origin source classification.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct RetiredLocalSourceSnapshot {
    local_routes: Option<LocalRouteTable>,
    local_addrs: Option<Arc<[IpAddr]>>,
}

/// Pending UDP conntrack eviction key carrying its destination selector (`Exact` or
/// `LocalPrefix`), service/backend ports, snapshotted `cluster_cidrs`, and optional
/// retirement-time host-local source snapshot so retrying after `cluster_cidrs` changes,
/// route withdrawals, or interface-IP removals still evaluates exact
/// `matches(retired) && !matches(surviving)` source classification.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct PendingConcreteUdpEvictionKey {
    dst: PendingUdpDst,
    service_port: u16,
    backend_ip: IpAddr,
    backend_port: u16,
    cluster_cidrs: Vec<IpCidr>,
    local_snapshot: RetiredLocalSourceSnapshot,
}

impl PendingConcreteUdpEvictionKey {
    fn exact(
        tuple: UdpConntrackTuple,
        cluster_cidrs: Vec<IpCidr>,
        local_check: ExactDstLocalCheck,
        local_snapshot: RetiredLocalSourceSnapshot,
    ) -> Self {
        Self {
            dst: PendingUdpDst::Exact {
                service_ip: tuple.service_ip,
                local_check,
            },
            service_port: tuple.service_port,
            backend_ip: tuple.backend_ip,
            backend_port: tuple.backend_port,
            cluster_cidrs,
            local_snapshot,
        }
    }
}

/// Deferred UDP NodePort conntrack eviction intent key carrying its snapshotted
/// [`NodePortAddrScope`], `cluster_cidrs`, continuously shadowed pre-sync local NAT VIPs,
/// independent `RTM_GETADDR` / `RTM_GETROUTE` expansion progress, and any already-discovered
/// retirement-time `LocalRouteTable` / `RTM_GETADDR` snapshots so a transient failure of one
/// netlink dump never discards targets or historical locality discovered by the other.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct PendingNodePortUdpEvictionKey {
    family: IpFamily,
    node_port: u16,
    backend_ip: IpAddr,
    backend_port: u16,
    scope: NodePortAddrScope,
    cluster_cidrs: Vec<IpCidr>,
    /// Sorted, deduplicated local NAT VIPs `(vip, node_port)` that continuously shadowed this
    /// NodePort in the pre-sync state (empty for `retained_exposed` recovery routes).
    excluded_vips: Vec<IpAddr>,
    /// Whether the `RTM_GETADDR` interface-IP half has already been expanded for this intent.
    addrs_expanded: bool,
    /// Whether the `RTM_GETROUTE` `RT_TABLE_LOCAL` half has already been expanded for this intent.
    routes_expanded: bool,
    /// Snapshotted `RT_TABLE_LOCAL` table captured when `routes_expanded` succeeded while
    /// `addrs_expanded` was pending, so delayed `RTM_GETADDR` recovery filters discovered
    /// interface addresses (and origin-scoped retired policies) against the retirement-time
    /// route table rather than a newer table.
    routes_snapshot: Option<LocalRouteTable>,
    /// Snapshotted canonicalized `RTM_GETADDR` interface addresses (`exclude_cgnat = false`)
    /// captured for origin-sensitive intents whenever the unfiltered source-classification dump
    /// succeeds (independently of whether the CGNAT-filtered `RTM_GETADDR` or `RTM_GETROUTE`
    /// dump is still pending), shared via `Arc` across expanded eviction targets.
    addrs_snapshot: Option<Arc<[IpAddr]>>,
}

type DiscoveredLocalAddrsCache = BTreeMap<(bool, Ipv4Cidr, Ipv6Cidr), Result<Arc<[IpAddr]>, ()>>;

struct ScopedLocalAddrs {
    addrs: Arc<[IpAddr]>,
    unfiltered: Option<Arc<[IpAddr]>>,
}
type NodePortAddrDiscoverer =
    Box<dyn FnMut(&TailscaleConfig) -> Result<Vec<IpAddr>, NftError> + Send>;
type LocalRouteDiscoverer = Box<dyn FnMut() -> Result<LocalRouteTable, NftError> + Send>;

/// R6 P1-2: the default `RTM_GETADDR` discoverer — on sockets from the
/// backend's `opener` (its pinned namespace; a namespace mismatch fails the
/// discovery before any request) when it has one, else the calling thread's.
fn default_node_port_addr_discoverer(opener: Option<RouteSocketOpener>) -> NodePortAddrDiscoverer {
    match opener {
        None => Box::new(discover_local_node_port_addrs),
        Some(open) => Box::new(move |tailscale: &TailscaleConfig| {
            discover_local_node_port_addrs_via(tailscale, open.as_ref())
        }),
    }
}

enum LocalRouteSource {
    /// Live `NETLINK_ROUTE` `RTM_GETROUTE` (`RT_TABLE_LOCAL`) dump, on a socket
    /// from the backend's [`NftBackend::route_socket_opener`] when it has one
    /// (R6 P1-2: the backend's pinned namespace), else the calling thread's.
    KernelDefault(Option<RouteSocketOpener>),
    /// Isolated empty route table when a test replaces `node_port_addr_discoverer` without
    /// configuring a custom route discoverer.
    Empty,
    /// Custom `RT_TABLE_LOCAL` route-table discoverer injected via
    /// `with_local_route_table_discoverer` or `with_local_route_discoverer`.
    Custom(LocalRouteDiscoverer),
}

/// Post-cutover retired chains and sets awaiting deletion, retained across transient
/// cleanup failures so the live new generation is adopted immediately after cutover
/// and cleanup retries cleanly on the next reconcile (even on an empty diff).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct PendingCleanup {
    chains: BTreeSet<String>,
    flush_sets: BTreeSet<String>,
    sets: BTreeSet<String>,
    /// Set whenever a cleanup op ignores `ENOENT`; requires a successful post-`ENOENT`
    /// kernel inventory check confirming the active generation is still intact before clearing.
    verify_active_gen: bool,
}

impl PendingCleanup {
    #[inline]
    fn has_objects(&self) -> bool {
        !self.chains.is_empty() || !self.flush_sets.is_empty() || !self.sets.is_empty()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        !self.has_objects() && !self.verify_active_gen
    }

    fn clear(&mut self) {
        self.chains.clear();
        self.flush_sets.clear();
        self.sets.clear();
        self.verify_active_gen = false;
    }

    fn enqueue_chain(&mut self, chain: String) {
        self.chains.insert(chain);
    }

    fn enqueue_flush_set(&mut self, set: String) {
        self.flush_sets.insert(set);
    }

    fn enqueue_set(&mut self, name: String) {
        self.sets.insert(name);
    }

    #[inline]
    fn contains_set(&self, name: &str) -> bool {
        self.sets.contains(name) || self.flush_sets.contains(name)
    }

    fn extend_from(&mut self, other: &Self) {
        self.chains.extend(other.chains.iter().cloned());
        self.flush_sets.extend(other.flush_sets.iter().cloned());
        self.sets.extend(other.sets.iter().cloned());
        self.verify_active_gen |= other.verify_active_gen;
    }

    /// Emits strictly ordered cleanup ops:
    /// (1) ALL `FlushChain`, (2) ALL `FlushSet`, (3) ALL `DeleteChain`, (4) ALL `DeleteSet`
    /// so Linux `nf_tables_delchain` / `nf_tables_delset` NEVER hit `EBUSY`.
    fn build_ordered_ops(&self, table: &str) -> Vec<NftOp> {
        let mut ops = Vec::with_capacity(
            self.chains.len().saturating_mul(2) + self.flush_sets.len() + self.sets.len(),
        );
        for chain in &self.chains {
            ops.push(NftOp::FlushChain {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: chain.clone(),
            });
        }
        for set in &self.flush_sets {
            ops.push(NftOp::FlushSet {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: set.clone(),
            });
        }
        for chain in &self.chains {
            ops.push(NftOp::DeleteChain {
                family: NFPROTO_INET,
                table: table.to_owned(),
                name: chain.clone(),
            });
        }
        for set in &self.sets {
            ops.push(NftOp::DeleteSet {
                family: NFPROTO_INET,
                table: table.to_owned(),
                name: set.clone(),
            });
        }
        ops
    }

    fn mark_ops_completed(&mut self, ops: &[NftOp]) {
        for op in ops {
            match op {
                NftOp::DeleteChain { name, .. } => {
                    self.chains.remove(name);
                }
                NftOp::FlushSet { set, .. } => {
                    self.flush_sets.remove(set);
                }
                NftOp::DeleteSet { name, .. } => {
                    self.sets.remove(name);
                }
                _ => {}
            }
        }
    }
}

/// Three-stage atomic cutover plan:
/// 1. `prepare`: create/populate new sets, chains, and rules (completely unreferenced until cutover).
/// 2. `cutover_groups`: indivisible atomic cutover units (`CutoverGroup`) that are NEVER split
///    across two datagrams (1 tiny base-hook swap group for `sync_full`, or paired
///    `DeleteSetElems(old) + AddSetElems(new)` per Service VIP for `apply_diff`).
/// 3. `cleanup`: strictly ordered (a) ALL `FlushChain`, (b) ALL `FlushSet` (clearing retired
///    verdict-map references to retired chains), (c) ALL `DeleteChain`, (d) ALL `DeleteSet`
///    so Linux `nf_tables_delchain` / `nf_tables_delset` NEVER hit `EBUSY`!
#[derive(Default)]
struct StagedPlan {
    prepare: Vec<NftOp>,
    cutover_groups: Vec<CutoverGroup>,
    cleanup: PendingCleanup,
}

struct CompiledStages {
    merged_single: Option<NftTransaction>,
    prepare: Vec<NftTransaction>,
    cutover: Vec<NftTransaction>,
    cleanup_targets: PendingCleanup,
}

impl StagedPlan {
    fn is_empty(&self) -> bool {
        self.prepare.is_empty() && self.cutover_groups.is_empty() && self.cleanup.is_empty()
    }

    fn push_cleanup_chain(&mut self, _table: &str, chain: String) {
        self.cleanup.enqueue_chain(chain);
    }

    fn push_cleanup_flush_set(&mut self, _table: &str, set: String) {
        self.cleanup.enqueue_flush_set(set);
    }

    fn push_cleanup_set(&mut self, _table: &str, name: String) {
        self.cleanup.enqueue_set(name);
    }

    fn compile(
        self,
        table: &str,
        max_datagram_bytes: usize,
        allow_merge_single: bool,
    ) -> Result<CompiledStages, NftError> {
        // Validate indivisible cutover groups FIRST so any CutoverGroup exceeding
        // `max_datagram_bytes` fails immediately with `InvalidInput` before any send!
        let cutover = pack_op_groups_into_batches(self.cutover_groups.clone(), max_datagram_bytes)?;
        let prepare = pack_ops_into_batches(self.prepare.clone(), max_datagram_bytes)?;
        let cleanup_ops_ordered = self.cleanup.build_ordered_ops(table);
        // Validate cleanup ops also fit within `max_datagram_bytes` individually.
        let _ = pack_ops_into_batches(cleanup_ops_ordered.clone(), max_datagram_bytes)?;

        let mut merged_single = None;
        if allow_merge_single {
            let cutover_op_count: usize = self.cutover_groups.iter().map(|g| g.ops.len()).sum();
            let mut combined = Vec::with_capacity(
                self.prepare.len() + cutover_op_count + cleanup_ops_ordered.len(),
            );
            combined.extend(self.prepare);
            for g in self.cutover_groups {
                combined.extend(g.ops);
            }
            combined.extend(cleanup_ops_ordered);
            if !combined.is_empty() {
                let single_candidate = pack_ops_into_batches(combined, max_datagram_bytes)?;
                if single_candidate.len() <= 1 {
                    merged_single = single_candidate.into_iter().next();
                }
            }
        }

        Ok(CompiledStages {
            merged_single,
            prepare,
            cutover,
            cleanup_targets: self.cleanup,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct InstalledTracker {
    bootstrapped: bool,
    needs_full_resync: bool,
    next_sync_gen: u64,
    active_gen: Option<GenerationNames>,
    gen_counter: u64,
    dispatch: BTreeMap<DispatchKey, InstalledDispatch>,
    affinity_maps: BTreeMap<ServicePortId, InstalledAffinityMap>,
    active_udp_routes: ExposedUdpRouteMap,
    /// RC16FC-07-R5-2: every UDP `(frontend, serving endpoint)` pair of the
    /// committed state ([`collect_state_serving_udp_routes`]); a scoped
    /// eviction never retires one of them.
    serving_udp_routes: ExposedUdpRouteMap,
    hairpin_v4: BTreeSet<Ipv4Addr>,
    hairpin_v6: BTreeSet<Ipv6Addr>,
}

/// Stateful incremental `nf_tables` applier over any [`NftBackend`].
///
/// Mutates local tracking state ONLY AFTER `backend.apply_transaction(...)`
/// succeeds, preserving exact local/kernel consistency on transient failures,
/// and flags `needs_full_resync` on ambiguous post-`send` receive failures.
pub struct ProxyNftApplier<B> {
    backend: B,
    table: String,
    tailscale: TailscaleConfig,
    cluster_cidrs: Vec<IpCidr>,
    node_port_addresses: Vec<IpAddr>,
    conntrack_cleaner: Option<Box<dyn ConntrackCleaner>>,
    node_port_addr_discoverer: NodePortAddrDiscoverer,
    local_route_source: LocalRouteSource,
    pending_udp_evictions: BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
    pending_nodeport_udp_evictions: BTreeMap<PendingNodePortUdpEvictionKey, UdpRouteExposure>,
    /// RC16FC-07: the [`UdpReconcileTarget`] of the last committed state,
    /// `None` before this applier's first commit. R5-1: an apply that fails
    /// keeps it (a definite failure leaves the old generation live; an
    /// uncertain or partial one sets `needs_full_resync`, and no reconcile
    /// runs until a full sync commits and replaces it).
    udp_committed: Option<UdpReconcileTarget>,
    /// RC16FC-07-R5-3, R6-2: per family ([`family_index`]), the UDP serving
    /// endpoints the live conntrack table was last reconciled for; `None`
    /// until the first reconcile of that family.
    udp_swept_endpoints: [Option<UdpServingEndpoints>; 2],
    /// RC16FC-07-R5-3, R6-2: per family, a reconcile is owed, as upstream runs
    /// it (v1.37.3 nftables/proxier.go:1916-1919 after a sync whose UDP
    /// endpoints of that family changed, endpointschangetracker.go:202-229):
    /// set when an apply begins towards serving endpoints other than
    /// [`Self::udp_swept_endpoints`] (so on every applier's first apply,
    /// whatever a predecessor left), cleared only by a successful reconcile
    /// of [`Self::udp_committed`].
    udp_reconcile_due: [bool; 2],
    /// RC16FC-07-R6-1: the frontends owed a state-based revalidation
    /// ([`UdpRevalidation`]), with, for a NodePort, the backends a
    /// possibly-live model served through it. Added when an apply begins (the
    /// frontends whose rules differ between the committed model and the
    /// target; every exact frontend when no model is committed), so an
    /// uncertain or failed attempt leaves its obligation; cleared only by a
    /// successful revalidation against the committed model.
    udp_revalidate: BTreeMap<UdpFrontend, BTreeSet<(IpAddr, u16)>>,
    exposed_udp_routes: RetainedExposedUdpRouteMap,
    pending_cleanup: PendingCleanup,
    tracker: InstalledTracker,
    /// R5 P1-3: whether this applier itself created `inet <table>` (see
    /// [`TableOwnershipState`]). Never [`TableOwnershipState::Owned`] for a
    /// table that already existed (a foreign same-named table, or one left
    /// by another instance): such a table is refused, never programmed.
    table_ownership: TableOwnershipState,
    /// R4 P1-3: unique per-instance `NFTA_TABLE_USERDATA` owner marker.
    owner_marker: Vec<u8>,
}

/// Prefix of every applier's owner marker ([`ProxyNftApplier::owner_marker`]).
pub const OWNER_MARKER_PREFIX: &str = "rustkube-proxy/owner/v1/";

/// R5 P1-3: what a [`ProxyNftApplier`] knows about its ownership of
/// `inet <table>`.
///
/// (Named `…State` because [`crate::TableOwnership`] is already the
/// per-`(netns, table)` lock token that [`ProxyNftApplier::teardown_owned`]
/// requires.)
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableOwnershipState {
    /// This applier never created the live table (or it is gone / was
    /// replaced): [`ProxyNftApplier::teardown_owned`] deletes nothing.
    NotOwned,
    /// This applier's exclusive, owner-marked create returned an ambiguous
    /// result (lost ACK) AND the follow-up `NFT_MSG_GETTABLE` probe failed,
    /// or it adopted a persisted marker ([`ProxyNftApplier::with_owner_marker`])
    /// whose crashed predecessor may have left its table behind:
    /// the table may be ours and serving rules. Teardown must re-probe and
    /// reports `Err` (never a silent `Ok`) while ownership stays unknown.
    PendingVerification,
    /// This applier's exclusive create committed, or a live probe found
    /// exactly [`ProxyNftApplier::owner_marker`] on the table.
    Owned,
}

/// R6 P1-3: what [`ProxyNftApplier::teardown_owned_outcome`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedTeardown {
    /// The generation-pinned `DeleteTable` committed.
    Deleted(CommitStats),
    /// Nothing issued: never owned, or the live probe found the table gone
    /// or replaced by one without our owner marker.
    NotOwned,
    /// Ownership was verified, then the pinned `DeleteTable` itself
    /// reported `ENOENT`.
    AlreadyAbsent,
}

impl OwnedTeardown {
    /// The commit stats of a [`Self::Deleted`] teardown.
    #[must_use]
    pub const fn into_stats(self) -> Option<CommitStats> {
        match self {
            Self::Deleted(stats) => Some(stats),
            Self::NotOwned | Self::AlreadyAbsent => None,
        }
    }
}

/// R5 P1-1: upper bound on ownership re-probes after the generation-pinned
/// `DeleteTable` of [`ProxyNftApplier::teardown_owned`] lost a race
/// (`ERESTART`) before the conflict is returned.
const TEARDOWN_MAX_GENID_CONFLICTS: usize = 16;

/// A fresh, process- and instance-unique owner marker:
/// [`OWNER_MARKER_PREFIX`] + pid, wall-clock nanos, an in-process counter and
/// 8 bytes of `/dev/urandom` (when readable), all hex.
fn new_owner_marker() -> Vec<u8> {
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let ctr = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut rnd = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rnd))
        .is_err()
    {
        rnd = [0; 8]; // pid + nanos + counter still make it unique
    }
    format!(
        "{OWNER_MARKER_PREFIX}{:x}-{nanos:x}-{ctr:x}-{:016x}",
        std::process::id(),
        u64::from_le_bytes(rnd)
    )
    .into_bytes()
}

impl ProxyNftApplier<NetlinkNftBackend> {
    /// Opens a live Linux `NETLINK_NETFILTER` backend and wires
    /// [`crate::conntrack::NetlinkConntrackCleaner`] by default targeting
    /// `inet rustkube_proxy`.
    pub fn open_netlink() -> Result<Self, NftError> {
        Self::open_netlink_with_config(RUSTKUBE_TABLE, &ProxyConfig::default())
    }

    /// Opens a live Linux `NETLINK_NETFILTER` backend from a full [`ProxyConfig`] and
    /// wires [`crate::conntrack::NetlinkConntrackCleaner`] by default.
    ///
    /// R5 P1-1: the cleaner is the backend's
    /// [`NftBackend::default_conntrack_cleaner`] (wired by the constructor), whose
    /// socket is verified to live in the backend's pinned network namespace.
    pub fn open_netlink_with_config(
        table: impl Into<String>,
        config: &ProxyConfig,
    ) -> Result<Self, NftError> {
        Self::with_proxy_config(NetlinkNftBackend::open()?, table, config)
    }
}

impl<B: NftBackend> ProxyNftApplier<B> {
    /// Creates a new applier targeting `inet rustkube_proxy` with default Tailscale settings.
    ///
    /// Automatically wires the backend's default [`ConntrackCleaner`] (for [`NetlinkNftBackend`],
    /// this opens [`crate::conntrack::NetlinkConntrackCleaner`]; for
    /// [`crate::FakeNftBackend`], tests may inject
    /// [`crate::FakeConntrackCleaner`] via [`Self::with_conntrack_cleaner`]).
    pub fn new(backend: B) -> Result<Self, NftError> {
        Self::with_config(backend, RUSTKUBE_TABLE, TailscaleConfig::default())
    }

    /// Creates a new applier with custom table name and [`TailscaleConfig`].
    pub fn with_config(
        backend: B,
        table: impl Into<String>,
        tailscale: TailscaleConfig,
    ) -> Result<Self, NftError> {
        let table = table.into();
        validate_nft_name("table", &table)?;
        validate_ifname(&tailscale.interface)?;
        let conntrack_cleaner = backend.default_conntrack_cleaner()?;
        // R6 P1-2: default route/address discovery follows the backend's
        // (pinned) network namespace, never the calling thread's.
        let route_opener = backend.route_socket_opener();
        Ok(Self {
            backend,
            table,
            tailscale,
            cluster_cidrs: Vec::new(),
            node_port_addresses: Vec::new(),
            conntrack_cleaner,
            node_port_addr_discoverer: default_node_port_addr_discoverer(route_opener.clone()),
            local_route_source: LocalRouteSource::KernelDefault(route_opener),
            pending_udp_evictions: BTreeMap::new(),
            pending_nodeport_udp_evictions: BTreeMap::new(),
            udp_committed: None,
            udp_swept_endpoints: [None, None],
            udp_reconcile_due: [false, false],
            udp_revalidate: BTreeMap::new(),
            exposed_udp_routes: BTreeMap::new(),
            pending_cleanup: PendingCleanup::default(),
            tracker: InstalledTracker::default(),
            table_ownership: TableOwnershipState::NotOwned,
            owner_marker: new_owner_marker(),
        })
    }

    /// Creates a new applier from a full [`ProxyConfig`] (honoring `cluster_cidrs`,
    /// `node_port_addresses`, and `tailscale` settings).
    pub fn with_proxy_config(
        backend: B,
        table: impl Into<String>,
        config: &ProxyConfig,
    ) -> Result<Self, NftError> {
        let mut applier = Self::with_config(backend, table, config.tailscale.clone())?;
        applier.cluster_cidrs.clone_from(&config.cluster_cidrs);
        applier
            .node_port_addresses
            .clone_from(&config.node_port_addresses);
        Ok(applier)
    }

    /// R5 P1-2: adopts `marker` as this applier's owner marker in place of
    /// its fresh per-instance one, so it may resume (program and later
    /// delete) the table a predecessor carrying exactly that marker created
    /// — e.g. a restart that persisted its marker, or a same-owner restore.
    /// Any other pre-existing table stays refused. Two **live** appliers
    /// must never share one marker. Only before the first sync (and only
    /// once). Ownership becomes [`TableOwnershipState::PendingVerification`]
    /// until a sync or [`Self::teardown_owned`] probes the live table.
    ///
    /// # Errors
    /// [`NftErrorKind::InvalidInput`] unless `marker` starts with
    /// [`OWNER_MARKER_PREFIX`] and fits `NFTA_TABLE_USERDATA`
    /// (`<= NFT_USERDATA_MAXLEN` bytes), or when this applier already
    /// synced or holds ownership.
    pub fn with_owner_marker(mut self, marker: Vec<u8>) -> Result<Self, NftError> {
        if !marker.starts_with(OWNER_MARKER_PREFIX.as_bytes())
            || marker.len() > crate::wire::NFT_USERDATA_MAXLEN
            || self.tracker.bootstrapped
            || self.table_ownership != TableOwnershipState::NotOwned
        {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "with_owner_marker",
                "owner marker must carry OWNER_MARKER_PREFIX, fit NFT_USERDATA_MAXLEN, \
                 and be adopted before the first sync",
            ));
        }
        self.owner_marker = marker;
        // R7 P1-2: a predecessor carrying this marker may have crashed and
        // left its table behind, so ownership is unknown until probed —
        // NOT `NotOwned`. A run stopped before its first sync (e.g. while
        // waiting for informer cache sync) then still makes
        // `teardown_owned` probe under the lock and delete a surviving
        // table carrying exactly this marker (a foreign one stays).
        self.table_ownership = TableOwnershipState::PendingVerification;
        Ok(self)
    }
}

impl<B> ProxyNftApplier<B> {
    /// Attaches a [`ConntrackCleaner`] invoked whenever UDP backends are removed,
    /// change IP/port, or transition `externalTrafficPolicy: Cluster -> Local`.
    #[must_use]
    pub fn with_conntrack_cleaner(mut self, cleaner: impl ConntrackCleaner + 'static) -> Self {
        self.conntrack_cleaner = Some(Box::new(cleaner));
        self
    }

    /// Installs or replaces the [`ConntrackCleaner`] on an existing applier.
    pub fn set_conntrack_cleaner(&mut self, cleaner: impl ConntrackCleaner + 'static) {
        self.conntrack_cleaner = Some(Box::new(cleaner));
    }

    /// Returns `true` when a [`ConntrackCleaner`] is attached to this applier.
    #[inline]
    #[must_use]
    pub fn has_conntrack_cleaner(&self) -> bool {
        self.conntrack_cleaner.is_some()
    }

    /// Overrides the local NodePort IP address discoverer (default:
    /// [`discover_local_node_port_addrs`] via `NETLINK_ROUTE` `RTM_GETADDR`).
    ///
    /// When no custom local-route discoverer has been configured via
    /// [`Self::with_local_route_discoverer`] or [`Self::set_local_route_discoverer`],
    /// this also isolates the applier from live host `RTM_GETROUTE` dumps.
    #[must_use]
    pub fn with_node_port_addr_discoverer(
        mut self,
        discoverer: impl FnMut(&TailscaleConfig) -> Result<Vec<IpAddr>, NftError> + Send + 'static,
    ) -> Self {
        self.set_node_port_addr_discoverer(discoverer);
        self
    }

    /// Replaces the local NodePort IP address discoverer on an existing applier.
    pub fn set_node_port_addr_discoverer(
        &mut self,
        discoverer: impl FnMut(&TailscaleConfig) -> Result<Vec<IpAddr>, NftError> + Send + 'static,
    ) {
        self.node_port_addr_discoverer = Box::new(discoverer);
        if matches!(self.local_route_source, LocalRouteSource::KernelDefault(_)) {
            self.local_route_source = LocalRouteSource::Empty;
        }
    }

    /// Overrides the kernel `RT_TABLE_LOCAL` route-table discoverer (default:
    /// [`discover_local_route_table`] via `NETLINK_ROUTE` `RTM_GETROUTE`), preserving both
    /// `RTN_LOCAL` prefixes and non-`RTN_LOCAL` overrides (e.g. `broadcast 127.255.255.255/32`).
    #[must_use]
    pub fn with_local_route_table_discoverer(
        mut self,
        discoverer: impl FnMut() -> Result<LocalRouteTable, NftError> + Send + 'static,
    ) -> Self {
        self.set_local_route_table_discoverer(discoverer);
        self
    }

    /// Replaces the kernel `RT_TABLE_LOCAL` route-table discoverer on an existing applier.
    pub fn set_local_route_table_discoverer(
        &mut self,
        discoverer: impl FnMut() -> Result<LocalRouteTable, NftError> + Send + 'static,
    ) {
        self.local_route_source = LocalRouteSource::Custom(Box::new(discoverer));
    }

    /// Overrides the kernel `RTN_LOCAL` route-prefix discoverer (convenience wrapper over
    /// [`Self::with_local_route_table_discoverer`] with no non-local overrides).
    #[must_use]
    pub fn with_local_route_discoverer(
        mut self,
        discoverer: impl FnMut() -> Result<Vec<IpCidr>, NftError> + Send + 'static,
    ) -> Self {
        self.set_local_route_discoverer(discoverer);
        self
    }

    /// Replaces the kernel `RTN_LOCAL` route-prefix discoverer on an existing applier.
    pub fn set_local_route_discoverer(
        &mut self,
        mut discoverer: impl FnMut() -> Result<Vec<IpCidr>, NftError> + Send + 'static,
    ) {
        self.set_local_route_table_discoverer(move || {
            discoverer().map(LocalRouteTable::from_local_prefixes)
        });
    }

    /// Returns `true` when retired nftables chains or sets from a prior committed cutover
    /// remain queued for post-cutover cleanup retry.
    #[inline]
    #[must_use]
    pub fn has_pending_cleanup(&self) -> bool {
        !self.pending_cleanup.is_empty()
    }

    /// Returns `true` when stale UDP conntrack tuples or deferred NodePort eviction
    /// intents remain queued for retry after a prior eviction or address-discovery failure.
    #[inline]
    #[must_use]
    pub fn has_pending_udp_evictions(&self) -> bool {
        !self.pending_udp_evictions.is_empty()
            || !self.pending_nodeport_udp_evictions.is_empty()
            || !self.udp_revalidate.is_empty()
            || self.udp_reconcile_owed()
    }

    /// Whether a UDP conntrack reconcile of the committed state is owed.
    fn udp_reconcile_owed(&self) -> bool {
        self.udp_reconcile_due.contains(&true) && self.udp_committed.is_some()
    }

    /// Number of scoped UDP conntrack obligations queued for retry: the
    /// frontends owed a revalidation (RC16FC-07-R6-1) and any stale tuples or
    /// deferred NodePort eviction intents; never the global reconcile.
    #[inline]
    #[must_use]
    pub fn pending_udp_eviction_count(&self) -> usize {
        self.pending_udp_evictions
            .len()
            .saturating_add(self.pending_nodeport_udp_evictions.len())
            .saturating_add(self.udp_revalidate.len())
    }

    /// Number of deduplicated UDP `(frontend, backend)` routes retained from earlier
    /// partially committed or ambiguous cutovers awaiting recovery reconciliation.
    #[inline]
    #[must_use]
    pub fn retained_exposed_udp_route_count(&self) -> usize {
        self.exposed_udp_routes.len()
    }

    /// Active full-sync generation index (`0, 1, 2, ...`), or `None` before bootstrap.
    #[inline]
    #[must_use]
    pub fn active_generation(&self) -> Option<u64> {
        self.tracker.active_gen.as_ref().map(|g| g.sync_gen)
    }

    /// Resolves a base set or helper-chain constant (e.g. [`SET_SVC_VMAP_V4`]) to its
    /// currently-active generation-scoped name in `inet <table_name>`.
    #[must_use]
    pub fn active_set_name(&self, base: &str) -> String {
        let gen_id = self.tracker.active_gen.as_ref().map_or(0, |g| g.sync_gen);
        generation_object_name(base, gen_id)
    }

    /// Borrows the underlying backend.
    #[inline]
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Table name owned by this applier.
    #[inline]
    #[must_use]
    pub fn table_name(&self) -> &str {
        &self.table
    }

    /// Returns `true` after `bootstrap` or `sync_full` has succeeded.
    #[inline]
    #[must_use]
    pub fn is_bootstrapped(&self) -> bool {
        self.tracker.bootstrapped
    }

    /// R4 P1-3: `true` while this applier verifiably **created** the table
    /// ([`TableOwnershipState::Owned`]) — its exclusive, owner-marked create
    /// committed, or a live probe found exactly its marker — until
    /// [`Self::teardown`]; set from that first batch on, even if cutover
    /// never happened. [`TableOwnershipState::PendingVerification`] is not
    /// (yet) ownership: see [`Self::table_ownership`].
    #[inline]
    #[must_use]
    pub fn owns_programmed_table(&self) -> bool {
        self.table_ownership == TableOwnershipState::Owned
    }

    /// R5 P1-3: the three-state ownership of `inet <table>`.
    #[inline]
    #[must_use]
    pub fn table_ownership(&self) -> TableOwnershipState {
        self.table_ownership
    }

    /// R4 P1-3: this instance's `NFTA_TABLE_USERDATA` owner marker.
    #[inline]
    #[must_use]
    pub fn owner_marker(&self) -> &[u8] {
        &self.owner_marker
    }

    /// Returns `true` when a prior ambiguous post-`send` failure marked local
    /// shadow state as potentially desynchronized from the kernel.
    #[inline]
    #[must_use]
    pub fn needs_full_resync(&self) -> bool {
        self.tracker.needs_full_resync
    }

    /// Number of dispatch keys currently tracked as installed.
    #[inline]
    #[must_use]
    pub fn installed_dispatch_count(&self) -> usize {
        self.tracker.dispatch.len()
    }

    fn current_config(&self) -> ProxyConfig {
        ProxyConfig {
            tailscale: self.tailscale.clone(),
            cluster_cidrs: self.cluster_cidrs.clone(),
            node_port_addresses: self.node_port_addresses.clone(),
            ..ProxyConfig::default()
        }
    }

    fn adopt_state_config(&mut self, config: &ProxyConfig) {
        self.tailscale = config.tailscale.clone();
        self.cluster_cidrs.clone_from(&config.cluster_cidrs);
        self.node_port_addresses
            .clone_from(&config.node_port_addresses);
    }

    fn config_differs_from(&self, config: &ProxyConfig) -> bool {
        self.cluster_cidrs != config.cluster_cidrs
            || self.node_port_addresses != config.node_port_addresses
            || self.tailscale != config.tailscale
    }
}

impl<B: NftBackend> ProxyNftApplier<B> {
    /// `true` when `userdata` is exactly this applier's owner marker.
    fn is_our_marker(&self, userdata: Option<&[u8]>) -> bool {
        userdata == Some(self.owner_marker.as_slice())
    }

    /// R4 P1-3 / R5 P1-2: probes the live table before EVERY full sync and
    /// decides how it may be programmed:
    ///
    /// * absent -> created **exclusively** (`NLM_F_CREATE | NLM_F_EXCL` +
    ///   our `NFTA_TABLE_USERDATA` marker) — the only way this applier ever
    ///   creates a table;
    /// * present with exactly our marker -> owned; programmed in place with
    ///   no table op at all (so a table deleted out of band in between can
    ///   only fail the batch with `ENOENT`, never be re-created unmarked);
    /// * present with a foreign or missing marker -> **refused**: an error,
    ///   and nothing is queued (no base-chain flush, no stale chain/set
    ///   cleanup, nothing written into a table this instance did not
    ///   create);
    /// * probe failure -> the error is propagated and nothing is queued;
    ///   ownership is left unchanged (a
    ///   [`TableOwnershipState::PendingVerification`] stays pending).
    fn plan_table_creation(&mut self) -> Result<TableCreate, NftError> {
        match self.backend.probe_table_owner(&self.table)? {
            TableOwnerProbe::Absent => {
                self.table_ownership = TableOwnershipState::NotOwned;
                Ok(TableCreate::Exclusive(self.owner_marker.clone()))
            }
            TableOwnerProbe::Present { userdata } if self.is_our_marker(userdata.as_deref()) => {
                self.table_ownership = TableOwnershipState::Owned;
                Ok(TableCreate::Existing)
            }
            TableOwnerProbe::Present { userdata } => {
                self.table_ownership = TableOwnershipState::NotOwned;
                Err(err_foreign_table(&self.table, userdata.as_deref()))
            }
        }
    }

    /// R4 P1-3 / R5 P1-3: ownership follows ONLY the batch carrying our
    /// exclusive create: committed -> owned; any non-ambiguous failure ->
    /// nothing committed; ambiguous -> decided by an immediate
    /// `NFT_MSG_GETTABLE` probe (our exact marker -> owned; absent or a
    /// foreign table that won the race -> not owned) and, when that probe
    /// fails too, [`TableOwnershipState::PendingVerification`] — the
    /// table may be ours, so it is neither claimed nor forgotten.
    fn note_table_batch(&mut self, txn: &NftTransaction, res: &Result<CommitStats, NftError>) {
        if !txn
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::CreateTableExclusive { .. }))
        {
            return;
        }
        self.table_ownership = match res {
            Ok(_) => TableOwnershipState::Owned,
            Err(e) if e.is_ambiguous_commit() => {
                match self.backend.probe_table_owner(&self.table) {
                    Ok(TableOwnerProbe::Present { userdata })
                        if self.is_our_marker(userdata.as_deref()) =>
                    {
                        TableOwnershipState::Owned
                    }
                    Ok(_) => TableOwnershipState::NotOwned,
                    Err(_) => TableOwnershipState::PendingVerification,
                }
            }
            Err(_) => TableOwnershipState::NotOwned,
        };
    }

    /// R6 P1-1: the ONLY way a batch reaches the kernel during a sync —
    /// prepare, cutover, cleanup and incremental batches alike.
    ///
    /// A batch carrying our exclusive `NLM_F_CREATE | NLM_F_EXCL` create
    /// guards itself (any same-named table makes the kernel reject the
    /// whole batch with `EEXIST`), so it is committed as is. Every other
    /// batch mutates an EXISTING table and is gated per attempt:
    ///
    /// 1. read the live ruleset generation (`!= 0`, else the batch could
    ///    not be pinned and nothing is sent);
    /// 2. probe the live owner marker: a probe error is propagated; a
    ///    foreign or unmarked table is refused with
    ///    [`NftErrorKind::ForeignTable`] (ownership cleared, full resync
    ///    required, nothing sent); an absent table yields a kernel
    ///    `ENOENT` desync (nothing sent, never re-created here — only a
    ///    full sync creates it, exclusively);
    /// 3. commit pinned to that pre-probe generation
    ///    ([`NftBackend::apply_transaction_at_genid`]): a table replaced
    ///    between the probe and the commit bumps the generation, so the
    ///    kernel rejects the batch with `ERESTART` instead of writing into
    ///    the replacement;
    /// 4. on such a conflict, repeat 1–3 (at most
    ///    [`DEFAULT_MAX_GENID_RETRIES`] times, then the conflict is
    ///    returned).
    fn apply_owned_batch(&mut self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        if txn.is_empty() {
            return Ok(CommitStats::default());
        }
        if txn
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::CreateTableExclusive { .. }))
        {
            return self.backend.apply_transaction(txn);
        }
        let mut conflicts = 0usize;
        loop {
            // Generation FIRST: any replacement racing the probe below bumps
            // it, so the pinned commit cannot land in a foreign table.
            let genid = self.backend.get_genid()?;
            if genid == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "pin batch to ruleset generation",
                    "ruleset generation 0 cannot pin a batch",
                ));
            }
            match self.backend.probe_table_owner(&self.table)? {
                TableOwnerProbe::Present { userdata }
                    if self.is_our_marker(userdata.as_deref()) => {}
                TableOwnerProbe::Present { userdata } => {
                    self.table_ownership = TableOwnershipState::NotOwned;
                    self.tracker.needs_full_resync = true;
                    return Err(err_foreign_table(&self.table, userdata.as_deref()));
                }
                TableOwnerProbe::Absent => {
                    self.table_ownership = TableOwnershipState::NotOwned;
                    return Err(NftError::kernel(
                        ERRNO_ENOENT,
                        "probe owned table before batch",
                        format!("inet {} no longer exists; full resync required", self.table),
                    ));
                }
            }
            match self.backend.apply_transaction_at_genid(txn, genid) {
                Ok(mut stats) => {
                    stats.retries = stats.retries.saturating_add(conflicts);
                    return Ok(stats);
                }
                Err(err) if err.is_genid_conflict() && conflicts < DEFAULT_MAX_GENID_RETRIES => {
                    conflicts += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Bootstraps `inet <table_name>` with all base chains, generation-scoped dispatch
    /// maps/sets, pod-aware masquerade helper chains, hairpin masquerade, scoped fwmark
    /// `0x4000` masquerade, 0-endpoint REJECT/DROP rules, and Tailscale 1280-MTU SYN MSS
    /// clamping using zero-downtime atomic generation cutover.
    pub fn bootstrap(&mut self) -> Result<ApplyReport, NftError> {
        let empty = ProxyState::empty(self.current_config());
        self.sync_full(&empty)
    }

    /// Performs a zero-downtime full programming of `state` using blue/green
    /// generation-suffixed dispatch chains and sets:
    ///
    /// 1. `prepare` (1+ `< max_datagram_bytes` complete `BATCH_BEGIN..END` datagrams):
    ///    builds the new generation's sets, chains, affinity maps, and dispatch rules
    ///    WITHOUT deleting the live table or touching the live serving base hooks.
    /// 2. `cutover` (ALWAYS **exactly 1** tiny ~1 KiB `BATCH_BEGIN..END` datagram):
    ///    atomically swaps the 6 base hook chains' jump rules from the old generation to
    ///    the new generation.
    /// 3. `cleanup` (strictly AFTER cutover): flushes all retired chains, deletes all
    ///    retired chains, and only then deletes all retired sets.
    ///
    /// Commits `self`'s adopted config (`tailscale`, `cluster_cidrs`, `node_port_addresses`)
    /// and shadow tracker ONLY AFTER cutover succeeds; if post-commit UDP conntrack eviction
    /// or `RTM_GETADDR` NodePort address discovery fails, returns `Err` carrying
    /// `err.committed_report() == Some(...)` (`err.nft_committed() == true`) so callers
    /// advance their committed nftables baseline while retrying cleanup with backoff.
    #[allow(clippy::too_many_lines)]
    pub fn sync_full(&mut self, state: &ProxyState) -> Result<ApplyReport, NftError> {
        validate_ifname(&state.config.tailscale.interface)?;
        let udp_target = udp_reconcile_target(state);
        self.begin_udp_apply(&udp_target);

        // Probe kernel `nf_tables` availability via the fixed `NFT_MSG_GETGEN` request on
        // startup so missing nftables (`EINVAL` -> `Unsupported`) aborts immediately!
        if !self.tracker.bootstrapped {
            let _ = self.backend.get_genid()?;
        }

        // R5 P1-2: probe table ownership BEFORE anything else reads or
        // writes the table. A probe error is propagated and a foreign (or
        // unmarked) same-named table is refused — neither ever falls into
        // the programming path below (which flushes base chains and deletes
        // discovered chains/sets).
        let create = self.plan_table_creation()?;

        // Inspect existing kernel table objects on first startup, full-resync recovery, or
        // when a prior cleanup ENOENT left active-generation verification pending so we allocate
        // a strictly disjoint generation & counter and schedule all stale chains/sets left by a
        // prior process instance or external restore into post-cutover cleanup!
        let discovered_inventory = if !self.tracker.bootstrapped
            || self.tracker.needs_full_resync
            || self.pending_cleanup.verify_active_gen
        {
            self.backend.list_table_objects(&self.table)?
        } else {
            TableInventory::default()
        };

        let (target_sync_gen, base_gen_counter) = allocate_disjoint_generation(
            self.tracker.next_sync_gen,
            self.tracker.gen_counter,
            &discovered_inventory,
        );
        let next_gen = GenerationNames::for_gen(target_sync_gen);
        let mut staged = StagedPlan::default();

        // Stage 1 (Prepare): idempotently ensure table & hooked base chains exist, then
        // build the entire new generation's sets, helper chains, per-service chains, and
        // dispatch chains WITHOUT touching the currently-serving generation!
        // R4 P1-3 / R5 P1-2: an absent table is created EXCLUSIVELY with
        // our owner marker; our own existing table gets no table op.
        queue_generation_prepare_base(
            &mut staged.prepare,
            &self.table,
            &state.config,
            &next_gen,
            create,
        )?;

        let next_np_scope = snapshot_nodeport_addr_scope(&state.config);
        let mut next_tracker = InstalledTracker {
            bootstrapped: true,
            needs_full_resync: false,
            next_sync_gen: target_sync_gen.wrapping_add(1),
            active_gen: Some(next_gen.clone()),
            gen_counter: base_gen_counter,
            dispatch: BTreeMap::new(),
            affinity_maps: BTreeMap::new(),
            active_udp_routes: collect_state_udp_routes(state, &next_np_scope),
            serving_udp_routes: collect_state_serving_udp_routes(state, &next_np_scope),
            hairpin_v4: state.hairpin_v4.clone(),
            hairpin_v6: state.hairpin_v6.clone(),
        };

        // Create generation-scoped per-Service-port affinity maps in `prepare` (zero name
        // collision with any live affinity map from the previous generation OR any name
        // still awaiting post-cutover cleanup!).
        for (id, rule) in &state.services {
            if let SessionAffinity::ClientIp { timeout_seconds } = rule.session_affinity {
                let preferred = generation_affinity_map_name(id, target_sync_gen);
                let aff_name = allocate_disjoint_affinity_map_name(
                    preferred,
                    None,
                    &self.pending_cleanup,
                    &staged.cleanup,
                    &mut next_tracker.gen_counter,
                );
                queue_add_affinity_map(
                    &mut staged.prepare,
                    &self.table,
                    &aff_name,
                    id.family,
                    timeout_seconds,
                );
                next_tracker.affinity_maps.insert(
                    id.clone(),
                    InstalledAffinityMap {
                        set_name: aff_name,
                        timeout_seconds,
                    },
                );
            }
        }

        let mut dispatch_inserts = Vec::new();
        for (key, target) in state.dispatch_v4.iter().chain(state.dispatch_v6.iter()) {
            if let Some(rule) = state.services.get(&target.service) {
                let aff_name = next_tracker
                    .affinity_maps
                    .get(&rule.id)
                    .map(|m| m.set_name.as_str());
                // All dispatch set inserts target `next_gen`'s unreferenced sets in `prepare`!
                let installed = queue_install_dispatch_for_config(
                    &mut staged.prepare,
                    &mut dispatch_inserts,
                    &self.table,
                    &state.config,
                    &next_gen,
                    *key,
                    target,
                    rule,
                    aff_name,
                    &mut next_tracker.gen_counter,
                )?;
                next_tracker.dispatch.insert(*key, installed);
            }
        }
        staged.prepare.extend(dispatch_inserts);

        queue_hairpin_adds(
            &mut staged.prepare,
            &self.table,
            &next_gen,
            &state.hairpin_v4,
            &state.hairpin_v6,
        );
        queue_generation_dispatch_chains(
            &mut staged.prepare,
            &self.table,
            &state.config,
            &next_gen,
        )?;

        // Stage 2 (Cutover): ALWAYS 1 tiny single-datagram batch (~1.2 KiB, 12 ops) swapping
        // the 6 base hook chains' jump rules atomically to `next_gen`'s dispatch chains!
        staged
            .cutover_groups
            .push(build_generation_cutover_group(&self.table, &next_gen));

        // Stage 3 (Cleanup): retire the old generation's chains (flushed first, then deleted)
        // and sets, plus any orphaned chains/sets from previously-aborted prepares AND any
        // pre-existing objects discovered in the kernel table across a process restart.
        queue_old_generation_cleanup(&mut staged, &self.table, &self.tracker);
        queue_discovered_inventory_cleanup(&mut staged, &self.table, &discovered_inventory);

        // Execute dedicated `prepare -> single-datagram cutover -> cleanup` whenever updating
        // an existing generation or cleaning up prior/discovered objects. Merge into 1 single
        // atomic datagram ONLY on a brand-new empty table bootstrap that fits in 1 datagram.
        let allow_merge_single = !self.tracker.needs_full_resync
            && self.tracker.active_gen.is_none()
            && discovered_inventory.is_empty()
            && self.pending_cleanup.is_empty();
        let compiled = staged.compile(
            &self.table,
            self.backend.max_datagram_bytes(),
            allow_merge_single,
        )?;
        let next_cluster_cidrs = canonical_cluster_cidrs(&state.config.cluster_cidrs);
        let next_active_nat_vips = active_nat_udp_vips(&next_tracker.dispatch);
        let (mut total, used_merged_single) = self.commit_full_sync_cutover(
            &compiled,
            target_sync_gen,
            next_tracker.gen_counter,
            &next_tracker.active_udp_routes,
            &next_cluster_cidrs,
            &next_active_nat_vips,
        )?;

        // Compute stale UDP evictions against each retired/exposed route's snapshotted
        // `NodePortAddrScope`, `loadBalancerSourceRanges`, and pre-sync `cluster_cidrs` BEFORE
        // adopting `state.config`, so narrowing `node_port_addresses` or `cluster_cidrs` during
        // or after retirement never shrinks the eviction scope or misclassifies retired pod CIDRs,
        // and any route exposed by earlier partially committed or ambiguous cutovers (including
        // removed/temporary frontends) that is absent from the newly committed dispatch state is
        // accurately evicted!
        let prev_cluster_cidrs = canonical_cluster_cidrs(&self.cluster_cidrs);
        let retained_exposed = core::mem::take(&mut self.exposed_udp_routes);
        let mut concrete_udp = BTreeMap::new();
        let mut np_intents = BTreeMap::new();
        collect_stale_udp_route_evictions(
            &self.tracker.active_udp_routes,
            &prev_cluster_cidrs,
            &retained_exposed,
            &self.tracker.dispatch,
            &next_tracker.dispatch,
            &next_tracker.active_udp_routes,
            &next_tracker.serving_udp_routes,
            &next_cluster_cidrs,
            &mut concrete_udp,
            &mut np_intents,
        );

        // IMMEDIATELY adopt the committed new generation/tracker/config right after cutover!
        self.adopt_state_config(&state.config);
        self.tracker = next_tracker;
        self.udp_committed = Some(udp_target);
        self.pending_cleanup.verify_active_gen = false;
        if !used_merged_single {
            self.pending_cleanup.extend_from(&compiled.cleanup_targets);
        }
        self.enqueue_udp_evictions(&concrete_udp, &np_intents);

        // Stage 3 (Post-cutover cleanup): any failure retains remaining cleanup objects in
        // `self.pending_cleanup` and returns `Err(err.with_committed_report(report))` so the
        // live new generation remains active and subsequent incremental diffs target it!
        if let Err(cleanup_err) = self.flush_pending_cleanup(&mut total) {
            let _ = self.flush_pending_udp_evictions().ok();
            let report = ApplyReport {
                kind: ApplyKind::FullSync,
                commit: total,
            };
            return Err(cleanup_err.with_committed_report(report));
        }

        let report = ApplyReport {
            kind: ApplyKind::FullSync,
            commit: total,
        };
        if let Err(err) = self.flush_pending_udp_evictions() {
            return Err(err.with_committed_report(report));
        }

        Ok(report)
    }

    /// Applies an incremental [`ProxyDiff`] touching ONLY changed dispatch keys,
    /// per-service chains/maps, and hairpin IPs.
    ///
    /// Pairs each affected Service VIP's `DeleteSetElems(old)` and `AddSetElems(new)`
    /// inside one indivisible [`CutoverGroup`] so large multi-datagram incremental updates
    /// NEVER leave a live VIP temporarily absent between committed datagrams.
    ///
    /// If the backend has not yet been bootstrapped, performs a full sync.
    /// If a prior attempt experienced an ambiguous post-`send` failure
    /// (`needs_full_resync`) or the kernel returns a desync error (`ENOENT` or
    /// `EEXIST`), automatically recovers via [`Self::sync_full`] and reports
    /// [`ApplyKind::FullResyncFallback`].
    #[allow(clippy::too_many_lines)]
    pub fn apply_diff(
        &mut self,
        diff: &ProxyDiff,
        target_state: &ProxyState,
    ) -> Result<ApplyReport, NftError> {
        if !self.tracker.bootstrapped {
            return self.sync_full(target_state);
        }
        if self.tracker.needs_full_resync {
            return self.sync_full_as_fallback(target_state);
        }
        if self.config_differs_from(&target_state.config) {
            return self.sync_full(target_state);
        }
        if diff.is_empty() {
            let mut commit = CommitStats::default();
            if let Err(cleanup_err) = self.flush_pending_cleanup(&mut commit) {
                if self.tracker.needs_full_resync {
                    return self.sync_full_as_fallback(target_state);
                }
                let _ = self.flush_pending_udp_evictions().ok();
                return Err(cleanup_err);
            }
            self.flush_pending_udp_evictions()?;
            return Ok(ApplyReport {
                kind: ApplyKind::NoOp,
                commit,
            });
        }

        let Some(active_gen) = self.tracker.active_gen.clone() else {
            return self.sync_full(target_state);
        };
        let udp_target = udp_reconcile_target(target_state);
        self.begin_udp_apply(&udp_target);

        let mut staged = StagedPlan::default();
        let mut next_tracker = self.tracker.clone();

        // Collect every DispatchKey impacted either directly by `dispatch_changes`
        // OR indirectly because its backing `ServicePortRule` was updated/deleted!
        let affected_keys = collect_affected_dispatch_keys(diff, target_state);

        // Reconcile stable per-Service-port affinity maps:
        // * New / timeout-rebuilt maps are created in `staged.prepare`, reserving every name
        //   currently in `self.pending_cleanup` so a re-enabled affinity map NEVER collides
        //   with a retired map awaiting deletion!
        // * Endpoint removals on an active ClientIP Service collect `FlushSet` ops for cutover.
        // * Endpoint additions and unrelated updates leave `aff_<short_id>` completely intact!
        // * Removed / replaced affinity maps are pushed into `staged.cleanup`
        //   so they are ALWAYS emitted strictly AFTER `FlushChain` and `DeleteChain` of every
        //   referring chain!
        let aff_flushes = reconcile_affinity_maps(
            &mut staged,
            &self.table,
            diff,
            &self.pending_cleanup,
            &mut next_tracker,
        );

        let active_config = self.current_config();
        let active_np_scope = snapshot_nodeport_addr_scope(&active_config);

        // Pair each affected DispatchKey's `DeleteSetElems(old)` + `AddSetElems(new)` inside
        // ONE indivisible `CutoverGroup` so `pack_op_groups_into_batches` NEVER splits a live
        // VIP's delete and replacement insert across two datagrams!
        let mut udp_cutover_routes: BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap> =
            BTreeMap::new();
        let mut udp_cutover_added_nat_vips: BTreeMap<(String, Vec<u8>), (IpAddr, u16)> =
            BTreeMap::new();
        let mut udp_cutover_deleted_nat_vips: BTreeMap<(String, Vec<u8>), (IpAddr, u16)> =
            BTreeMap::new();
        for &key in &affected_keys {
            let mut key_cutover_ops: Vec<NftOp> = Vec::new();
            let prev_installed = next_tracker.dispatch.remove(&key);
            if let Some(prev) = &prev_installed {
                queue_remove_dispatch_staged(
                    &mut key_cutover_ops,
                    &mut staged,
                    &self.table,
                    &active_gen,
                    key,
                    prev,
                );
            }

            let new_target = match key.family() {
                IpFamily::V4 => target_state.dispatch_v4.get(&key),
                IpFamily::V6 => target_state.dispatch_v6.get(&key),
            };
            let new_rule = new_target.and_then(|t| target_state.services.get(&t.service));

            let mut new_is_nat = false;
            if let (Some(target), Some(rule)) = (new_target, new_rule) {
                let aff_name = next_tracker
                    .affinity_maps
                    .get(&rule.id)
                    .map(|m| m.set_name.as_str());
                let insert_start = key_cutover_ops.len();
                let installed = queue_install_dispatch_for_config(
                    &mut staged.prepare,
                    &mut key_cutover_ops,
                    &self.table,
                    &target_state.config,
                    &active_gen,
                    key,
                    target,
                    rule,
                    aff_name,
                    &mut next_tracker.gen_counter,
                )?;
                new_is_nat = matches!(
                    installed,
                    InstalledDispatch::SingleDnat(_) | InstalledDispatch::Vmap { .. }
                );
                if key.protocol() == Protocol::Udp {
                    record_udp_cutover_insert_routes(
                        key,
                        target,
                        rule,
                        &active_np_scope,
                        new_is_nat,
                        key_cutover_ops.get(insert_start..).unwrap_or(&[]),
                        &mut udp_cutover_routes,
                        &mut udp_cutover_added_nat_vips,
                    );
                }
                next_tracker.dispatch.insert(key, installed);
            }

            // If this cutover removes a UDP NAT VIP without atomically replacing it with another
            // NAT VIP in the same `CutoverGroup`, record the deleted `(nat_set, encoded_vip_key)`
            // so `extract_exposed_udp_routes_from_cutover_batches` can check whether a NodePort
            // on the same `(family, port)` is ACTUALLY still live AFTER that atomic datagram!
            if !new_is_nat {
                if let (
                    DispatchKey::Vip {
                        ip,
                        protocol: Protocol::Udp,
                        port,
                    },
                    Some(prev),
                ) = (key, &prev_installed)
                {
                    let deleted_nat_set = match prev {
                        InstalledDispatch::SingleDnat(_) => {
                            Some(active_gen.single_dnat_set_for(key.family()))
                        }
                        InstalledDispatch::Vmap { .. } => Some(active_gen.vmap_set_for(key)),
                        InstalledDispatch::Reject | InstalledDispatch::Drop => None,
                    };
                    if let Some(nat_set) = deleted_nat_set {
                        udp_cutover_deleted_nat_vips
                            .insert((nat_set.to_owned(), encode_dispatch_key(key)), (ip, port));
                    }
                }
            }

            if !key_cutover_ops.is_empty() {
                staged
                    .cutover_groups
                    .push(CutoverGroup::new(key_cutover_ops));
            }
        }

        for flush_op in aff_flushes {
            staged
                .cutover_groups
                .push(CutoverGroup::new(vec![flush_op]));
        }

        let mut hairpin_ops = Vec::new();
        queue_hairpin_diff(
            &mut hairpin_ops,
            &self.table,
            &active_gen,
            diff,
            &mut next_tracker,
        );
        for op in hairpin_ops {
            staged.cutover_groups.push(CutoverGroup::new(vec![op]));
        }

        // Compute the new active UDP `(frontend, backend)` route set under the active config policy.
        next_tracker.active_udp_routes = collect_state_udp_routes(target_state, &active_np_scope);
        next_tracker.serving_udp_routes =
            collect_state_serving_udp_routes(target_state, &active_np_scope);
        let prev_cluster_cidrs = canonical_cluster_cidrs(&self.cluster_cidrs);

        if staged.is_empty() {
            let retained_exposed = core::mem::take(&mut self.exposed_udp_routes);
            let mut concrete_udp = BTreeMap::new();
            let mut np_intents = BTreeMap::new();
            collect_stale_udp_route_evictions(
                &self.tracker.active_udp_routes,
                &prev_cluster_cidrs,
                &retained_exposed,
                &self.tracker.dispatch,
                &next_tracker.dispatch,
                &next_tracker.active_udp_routes,
                &next_tracker.serving_udp_routes,
                &prev_cluster_cidrs,
                &mut concrete_udp,
                &mut np_intents,
            );
            self.tracker.active_udp_routes = next_tracker.active_udp_routes;
            self.tracker.serving_udp_routes = next_tracker.serving_udp_routes;
            self.udp_committed = Some(udp_target);
            let mut commit = CommitStats::default();
            self.enqueue_udp_evictions(&concrete_udp, &np_intents);
            if let Err(cleanup_err) = self.flush_pending_cleanup(&mut commit) {
                if self.tracker.needs_full_resync {
                    return self.sync_full_as_fallback(target_state);
                }
                let _ = self.flush_pending_udp_evictions().ok();
                let report = ApplyReport {
                    kind: ApplyKind::NoOp,
                    commit,
                };
                return Err(cleanup_err.with_committed_report(report));
            }
            let report = ApplyReport {
                kind: ApplyKind::NoOp,
                commit,
            };
            if let Err(err) = self.flush_pending_udp_evictions() {
                return Err(err.with_committed_report(report));
            }
            return Ok(report);
        }

        let compiled = staged.compile(&self.table, self.backend.max_datagram_bytes(), true)?;
        let (mut total, used_merged_single) = match self.commit_incremental_cutover(
            &compiled,
            &active_gen,
            next_tracker.gen_counter,
            &udp_cutover_routes,
            &udp_cutover_added_nat_vips,
            &udp_cutover_deleted_nat_vips,
            &prev_cluster_cidrs,
        ) {
            Ok(res) => res,
            Err(err) if err.is_desync() => return self.sync_full_as_fallback(target_state),
            Err(err) => return Err(err),
        };

        let mut retained_exposed = core::mem::take(&mut self.exposed_udp_routes);
        if !used_merged_single && compiled.cutover.len() > 1 {
            // If a multi-datagram incremental cutover split a VIP delete into an earlier
            // datagram before deleting the same-port NodePort in a later datagram, record ONLY
            // the briefly unshadowed `UnshadowedNodePortIp` exposure so it is still evicted.
            let intermediate_cutovers = compiled
                .cutover
                .get(..compiled.cutover.len().saturating_sub(1))
                .unwrap_or(&[]);
            let initial_live_np = collect_live_nodeport_routes_by_set_key(
                &self.tracker.active_udp_routes,
                &active_gen,
            );
            let initial_live_nat_vips = active_nat_udp_vips(&self.tracker.dispatch);
            let mut intermediate_exposed = BTreeMap::new();
            extract_exposed_udp_routes_from_cutover_batches(
                intermediate_cutovers,
                &udp_cutover_routes,
                &udp_cutover_added_nat_vips,
                &udp_cutover_deleted_nat_vips,
                &initial_live_nat_vips,
                &initial_live_np,
                &active_gen.nodeport_vmap_v4,
                &active_gen.nodeport_vmap_v6,
                &prev_cluster_cidrs,
                &mut intermediate_exposed,
            );
            for (rk, exp) in intermediate_exposed {
                if matches!(
                    rk.route.frontend,
                    ExposedUdpFrontend::UnshadowedNodePortIp { .. }
                ) {
                    retained_exposed
                        .entry(rk)
                        .and_modify(|cur| cur.union_in_place(&exp))
                        .or_insert(exp);
                }
            }
        }
        let mut concrete_udp = BTreeMap::new();
        let mut np_intents = BTreeMap::new();
        collect_stale_udp_route_evictions(
            &self.tracker.active_udp_routes,
            &prev_cluster_cidrs,
            &retained_exposed,
            &self.tracker.dispatch,
            &next_tracker.dispatch,
            &next_tracker.active_udp_routes,
            &next_tracker.serving_udp_routes,
            &prev_cluster_cidrs,
            &mut concrete_udp,
            &mut np_intents,
        );

        // IMMEDIATELY adopt the committed new tracker right after cutover!
        self.tracker = next_tracker;
        self.udp_committed = Some(udp_target);
        if !used_merged_single {
            self.pending_cleanup.extend_from(&compiled.cleanup_targets);
        }
        self.enqueue_udp_evictions(&concrete_udp, &np_intents);

        if let Err(cleanup_err) = self.flush_pending_cleanup(&mut total) {
            let _ = self.flush_pending_udp_evictions().ok();
            let report = ApplyReport {
                kind: ApplyKind::Incremental,
                commit: total,
            };
            return Err(cleanup_err.with_committed_report(report));
        }

        let report = ApplyReport {
            kind: ApplyKind::Incremental,
            commit: total,
        };
        if let Err(err) = self.flush_pending_udp_evictions() {
            return Err(err.with_committed_report(report));
        }
        Ok(report)
    }

    fn sync_full_as_fallback(
        &mut self,
        target_state: &ProxyState,
    ) -> Result<ApplyReport, NftError> {
        // Always force `list_table_objects` inventory discovery on desync/fallback recovery so
        // an external ruleset restore (e.g. replacing tracked Gen 0 with Gen 1) can never trick
        // fallback into preparing into the live generation or reusing stale named sets!
        self.tracker.needs_full_resync = true;
        match self.sync_full(target_state) {
            Ok(mut report) => {
                report.kind = ApplyKind::FullResyncFallback;
                Ok(report)
            }
            Err(err) => {
                if let Some(mut rep) = err.committed_report() {
                    rep.kind = ApplyKind::FullResyncFallback;
                    return Err(err.with_committed_report(rep));
                }
                Err(err)
            }
        }
    }

    fn commit_full_sync_cutover(
        &mut self,
        compiled: &CompiledStages,
        target_sync_gen: u64,
        next_gen_counter: u64,
        next_udp_routes: &ExposedUdpRouteMap,
        next_cluster_cidrs: &[IpCidr],
        next_active_nat_vips: &BTreeSet<(IpAddr, u16)>,
    ) -> Result<(CommitStats, bool), NftError> {
        if let Some(single) = &compiled.merged_single {
            let res = self.apply_owned_batch(single);
            self.note_table_batch(single, &res);
            match res {
                Ok(stats) => return Ok((stats, true)),
                Err(err) => {
                    if err.is_desync() {
                        self.tracker.needs_full_resync = true;
                    }
                    if err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                        self.tracker.next_sync_gen = target_sync_gen.wrapping_add(1);
                        self.tracker.gen_counter = next_gen_counter;
                        extend_retained_udp_routes(
                            &mut self.exposed_udp_routes,
                            next_udp_routes,
                            next_cluster_cidrs,
                            next_active_nat_vips,
                        );
                    }
                    return Err(err);
                }
            }
        }

        let mut total = CommitStats::default();

        // Stage 1: Prepare batches (old generation remains 100% live and serving!).
        for (idx, txn) in compiled.prepare.iter().enumerate() {
            let res = self.apply_owned_batch(txn);
            self.note_table_batch(txn, &res);
            match res {
                Ok(stats) => accumulate_commit_stats(&mut total, stats),
                Err(err) => {
                    // Old generation is STILL live & uninterrupted! Fold any chains/sets
                    // created by already-committed prepare batches directly into
                    // `self.pending_cleanup` so they are cleaned up promptly on retry, and
                    // advance generation counters so retry never collides with partial names.
                    if idx > 0 || err.is_ambiguous_commit() {
                        let committed_slice = if err.is_ambiguous_commit() {
                            compiled.prepare.get(..=idx).unwrap_or(&compiled.prepare)
                        } else {
                            compiled.prepare.get(..idx).unwrap_or(&[])
                        };
                        enqueue_orphaned_prepare_objects(
                            committed_slice,
                            &mut self.pending_cleanup,
                        );
                        self.tracker.next_sync_gen = target_sync_gen.wrapping_add(1);
                        self.tracker.gen_counter = next_gen_counter;
                    }
                    if err.is_desync() || err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                    }
                    return Err(err);
                }
            }
        }

        // Stage 2: Atomic 1-datagram cutover swapping base hook jump rules.
        for (idx, txn) in compiled.cutover.iter().enumerate() {
            let res = self.apply_owned_batch(txn);
            self.note_table_batch(txn, &res);
            match res {
                Ok(stats) => accumulate_commit_stats(&mut total, stats),
                Err(err) => {
                    enqueue_orphaned_prepare_objects(&compiled.prepare, &mut self.pending_cleanup);
                    self.tracker.next_sync_gen = target_sync_gen.wrapping_add(1);
                    self.tracker.gen_counter = next_gen_counter;
                    if err.is_desync() || idx > 0 || err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                    }
                    if idx > 0 || err.is_ambiguous_commit() {
                        extend_retained_udp_routes(
                            &mut self.exposed_udp_routes,
                            next_udp_routes,
                            next_cluster_cidrs,
                            next_active_nat_vips,
                        );
                    }
                    return Err(err);
                }
            }
        }

        Ok((total, false))
    }

    fn active_generation_is_intact(&self, inv: &TableInventory) -> bool {
        let Some(active_gen) = &self.tracker.active_gen else {
            return false;
        };
        if inv.is_empty() {
            return false;
        }
        const BASE_CHAINS: [&str; 6] = [
            "prerouting",
            "output",
            "postrouting",
            "filter_prerouting",
            "filter_output",
            "mangle_forward",
        ];
        for base in BASE_CHAINS {
            if !inv.base_chains.iter().any(|c| c == base) {
                return false;
            }
        }
        for ch in active_gen.all_dispatch_and_helper_chains() {
            if !inv.regular_chains.iter().any(|c| c == ch) {
                return false;
            }
        }
        for set in active_gen.all_base_set_names() {
            if !inv.sets.iter().any(|s| s == set) {
                return false;
            }
        }
        for installed in self.tracker.dispatch.values() {
            if let InstalledDispatch::Vmap {
                chain,
                extra_chains,
                sets,
                ..
            } = installed
            {
                if !inv.regular_chains.iter().any(|c| c == chain) {
                    return false;
                }
                for extra in extra_chains {
                    if !inv.regular_chains.iter().any(|c| c == extra) {
                        return false;
                    }
                }
                for set_name in sets {
                    if !inv.sets.iter().any(|s| s == set_name) {
                        return false;
                    }
                }
            }
        }
        for aff in self.tracker.affinity_maps.values() {
            if !inv.sets.iter().any(|s| s == &aff.set_name) {
                return false;
            }
        }
        true
    }

    fn verify_active_generation_on_cleanup_enoent(&mut self) -> Result<(), NftError> {
        let inv = self.backend.list_table_objects(&self.table)?;
        if !self.active_generation_is_intact(&inv) {
            self.tracker.needs_full_resync = true;
            self.pending_cleanup.clear();
            return Err(NftError::kernel(
                ERRNO_ENOENT,
                "flush pending cleanup",
                "active table or generation missing during cleanup ENOENT; full resync required",
            ));
        }
        Ok(())
    }

    fn flush_pending_cleanup(&mut self, total: &mut CommitStats) -> Result<(), NftError> {
        if self.pending_cleanup.is_empty() {
            return Ok(());
        }
        if self.pending_cleanup.has_objects() {
            let ops = self.pending_cleanup.build_ordered_ops(&self.table);
            let batches = pack_ops_into_batches(ops, self.backend.max_datagram_bytes())?;
            let mut hit_enoent = false;

            for txn in &batches {
                match self.apply_owned_batch(txn) {
                    Ok(stats) => {
                        accumulate_commit_stats(total, stats);
                        self.pending_cleanup.mark_ops_completed(&txn.ops);
                    }
                    Err(err)
                        if err.kind()
                            == NftErrorKind::Kernel {
                                errno: ERRNO_ENOENT,
                            } =>
                    {
                        self.pending_cleanup.verify_active_gen = true;
                        hit_enoent = true;
                        break;
                    }
                    Err(err) => {
                        // Retain all still-pending chains/sets in `self.pending_cleanup` for retry
                        // on the next reconcile WITHOUT discarding the committed active generation!
                        return Err(err);
                    }
                }
            }

            if hit_enoent && self.pending_cleanup.has_objects() {
                // Fail fast before single-op retries if the active table or generation is
                // already missing in the kernel!
                self.verify_active_generation_on_cleanup_enoent()?;

                let remaining_ops = self.pending_cleanup.build_ordered_ops(&self.table);
                for op in &remaining_ops {
                    let single = NftTransaction {
                        ops: vec![op.clone()],
                    };
                    match self.apply_owned_batch(&single) {
                        Ok(stats) => {
                            accumulate_commit_stats(total, stats);
                            self.pending_cleanup.mark_ops_completed(&single.ops);
                        }
                        Err(err)
                            if err.kind()
                                == NftErrorKind::Kernel {
                                    errno: ERRNO_ENOENT,
                                } =>
                        {
                            self.pending_cleanup.verify_active_gen = true;
                            self.pending_cleanup.mark_ops_completed(&single.ops);
                        }
                        Err(err) => {
                            return Err(err);
                        }
                    }
                }
            }
        }

        // Always verify the active generation AFTER the last ignored `ENOENT` (even when no
        // single-op retry succeeded) and keep `verify_active_gen == true` across transient
        // inventory errors so `has_pending_cleanup()` remains true until verification succeeds!
        if self.pending_cleanup.verify_active_gen {
            self.verify_active_generation_on_cleanup_enoent()?;
            self.pending_cleanup.verify_active_gen = false;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_incremental_cutover(
        &mut self,
        compiled: &CompiledStages,
        active_gen: &GenerationNames,
        next_gen_counter: u64,
        udp_cutover_routes: &BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
        udp_cutover_added_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
        udp_cutover_deleted_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
        cluster_cidrs: &[IpCidr],
    ) -> Result<(CommitStats, bool), NftError> {
        if let Some(single) = &compiled.merged_single {
            return match self.apply_owned_batch(single) {
                Ok(stats) => Ok((stats, true)),
                Err(err) => {
                    if err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                        self.tracker.gen_counter = next_gen_counter;
                        let initial_live_np = collect_live_nodeport_routes_by_set_key(
                            &self.tracker.active_udp_routes,
                            active_gen,
                        );
                        let initial_live_nat_vips = active_nat_udp_vips(&self.tracker.dispatch);
                        extract_exposed_udp_routes_from_cutover_batches(
                            core::slice::from_ref(single),
                            udp_cutover_routes,
                            udp_cutover_added_nat_vips,
                            udp_cutover_deleted_nat_vips,
                            &initial_live_nat_vips,
                            &initial_live_np,
                            &active_gen.nodeport_vmap_v4,
                            &active_gen.nodeport_vmap_v6,
                            cluster_cidrs,
                            &mut self.exposed_udp_routes,
                        );
                    }
                    Err(err)
                }
            };
        }

        let mut total = CommitStats::default();

        for (idx, txn) in compiled.prepare.iter().enumerate() {
            match self.apply_owned_batch(txn) {
                Ok(stats) => accumulate_commit_stats(&mut total, stats),
                Err(err) => {
                    if idx > 0 || err.is_ambiguous_commit() {
                        let committed_slice = if err.is_ambiguous_commit() {
                            compiled.prepare.get(..=idx).unwrap_or(&compiled.prepare)
                        } else {
                            compiled.prepare.get(..idx).unwrap_or(&[])
                        };
                        enqueue_orphaned_prepare_objects(
                            committed_slice,
                            &mut self.pending_cleanup,
                        );
                        self.tracker.gen_counter = next_gen_counter;
                    }
                    if err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                    }
                    return Err(err);
                }
            }
        }

        for (idx, txn) in compiled.cutover.iter().enumerate() {
            match self.apply_owned_batch(txn) {
                Ok(stats) => accumulate_commit_stats(&mut total, stats),
                Err(err) => {
                    enqueue_orphaned_prepare_objects(&compiled.prepare, &mut self.pending_cleanup);
                    self.tracker.gen_counter = next_gen_counter;
                    if idx > 0 || err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
                        let exposed_batches = if err.is_ambiguous_commit() {
                            compiled.cutover.get(..=idx).unwrap_or(&compiled.cutover)
                        } else {
                            compiled.cutover.get(..idx).unwrap_or(&[])
                        };
                        let initial_live_np = collect_live_nodeport_routes_by_set_key(
                            &self.tracker.active_udp_routes,
                            active_gen,
                        );
                        let initial_live_nat_vips = active_nat_udp_vips(&self.tracker.dispatch);
                        extract_exposed_udp_routes_from_cutover_batches(
                            exposed_batches,
                            udp_cutover_routes,
                            udp_cutover_added_nat_vips,
                            udp_cutover_deleted_nat_vips,
                            &initial_live_nat_vips,
                            &initial_live_np,
                            &active_gen.nodeport_vmap_v4,
                            &active_gen.nodeport_vmap_v6,
                            cluster_cidrs,
                            &mut self.exposed_udp_routes,
                        );
                    }
                    return Err(err);
                }
            }
        }

        Ok((total, false))
    }

    fn enqueue_udp_evictions(
        &mut self,
        removed_udp: &BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
        nodeport_intents: &BTreeMap<PendingNodePortUdpEvictionKey, UdpRouteExposure>,
    ) {
        if self.conntrack_cleaner.is_some() {
            for (key, exposure) in removed_udp {
                insert_concrete_udp_eviction(
                    &mut self.pending_udp_evictions,
                    key.clone(),
                    exposure.clone(),
                );
            }
            for (intent, exposure) in nodeport_intents {
                insert_nodeport_udp_eviction(
                    &mut self.pending_nodeport_udp_evictions,
                    intent.clone(),
                    exposure.clone(),
                );
            }
        }
    }

    fn discover_local_addrs_cached<'a>(
        discoverer: &mut NodePortAddrDiscoverer,
        tailscale_template: &TailscaleConfig,
        cache: &'a mut DiscoveredLocalAddrsCache,
        discovery_err: &mut Option<NftError>,
        exclude_cgnat: bool,
        cgnat_v4: Ipv4Cidr,
        cgnat_v6: Ipv6Cidr,
    ) -> Option<&'a Arc<[IpAddr]>> {
        let key = if exclude_cgnat {
            (true, cgnat_v4, cgnat_v6)
        } else {
            (
                false,
                tailscale_template.cgnat_v4,
                tailscale_template.cgnat_v6,
            )
        };
        if let Entry::Vacant(entry) = cache.entry(key) {
            let ts_snap = TailscaleConfig {
                exclude_cgnat_from_nodeport: exclude_cgnat,
                cgnat_v4,
                cgnat_v6,
                ..tailscale_template.clone()
            };
            match discoverer(&ts_snap) {
                Ok(addrs) => {
                    entry.insert(Ok(canonical_local_addrs(&addrs)));
                }
                Err(err) => {
                    if discovery_err.is_none() {
                        *discovery_err = Some(err);
                    }
                    entry.insert(Err(()));
                }
            }
        }
        match cache.get(&key) {
            Some(Ok(addrs)) => Some(addrs),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn discover_local_addrs_for_nodeport_scope(
        discoverer: &mut NodePortAddrDiscoverer,
        tailscale_template: &TailscaleConfig,
        cache: &mut DiscoveredLocalAddrsCache,
        discovery_err: &mut Option<NftError>,
        deferred_filtered_err: &mut Option<NftError>,
        exclude_cgnat: bool,
        cgnat_v4: Ipv4Cidr,
        cgnat_v6: Ipv6Cidr,
        allow_unfiltered_query: bool,
    ) -> Option<ScopedLocalAddrs> {
        let mut filtered_err: Option<NftError> = None;
        if let Some(addrs) = Self::discover_local_addrs_cached(
            discoverer,
            tailscale_template,
            cache,
            &mut filtered_err,
            exclude_cgnat,
            cgnat_v4,
            cgnat_v6,
        ) {
            let addrs = Arc::clone(addrs);
            let unfiltered = (!exclude_cgnat).then(|| Arc::clone(&addrs));
            return Some(ScopedLocalAddrs { addrs, unfiltered });
        }
        if exclude_cgnat {
            // If a separate CGNAT-filtered `RTM_GETADDR` query failed, reuse an already-cached
            // unfiltered dump (or query unfiltered when any intent in the flush needs it) and
            // apply the exact CGNAT exclusion predicate in-memory so retirement-time assigned IPs
            // are never lost.
            let unfiltered_opt = cache
                .get(&(
                    false,
                    tailscale_template.cgnat_v4,
                    tailscale_template.cgnat_v6,
                ))
                .and_then(|res| res.as_ref().ok())
                .cloned()
                .or_else(|| {
                    if allow_unfiltered_query {
                        Self::discover_local_addrs_cached(
                            discoverer,
                            tailscale_template,
                            cache,
                            discovery_err,
                            false,
                            tailscale_template.cgnat_v4,
                            tailscale_template.cgnat_v6,
                        )
                        .cloned()
                    } else {
                        None
                    }
                });
            if let Some(unfiltered) = unfiltered_opt {
                let addrs =
                    filter_local_addrs_for_nodeport(&unfiltered, exclude_cgnat, cgnat_v4, cgnat_v6);
                return Some(ScopedLocalAddrs {
                    addrs,
                    unfiltered: Some(unfiltered),
                });
            }
            if !allow_unfiltered_query {
                if deferred_filtered_err.is_none() {
                    *deferred_filtered_err = filtered_err;
                }
                return None;
            }
        }
        if discovery_err.is_none() {
            *discovery_err = filtered_err;
        }
        None
    }

    fn discover_local_routes_cached<'a>(
        source: &mut LocalRouteSource,
        cache: &'a mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
    ) -> Option<&'a LocalRouteTable> {
        if cache.is_none() {
            let res = match source {
                LocalRouteSource::KernelDefault(None) => discover_local_route_table(),
                LocalRouteSource::KernelDefault(Some(open)) => {
                    discover_local_route_table_via(open.as_ref())
                }
                LocalRouteSource::Empty => Ok(LocalRouteTable::default()),
                LocalRouteSource::Custom(discoverer) => discoverer(),
            };
            match res {
                Ok(table) => {
                    *cache = Some(Ok(table));
                }
                Err(err) => {
                    if discovery_err.is_none() {
                        *discovery_err = Some(err);
                    }
                    *cache = Some(Err(()));
                }
            }
        }
        match cache.as_ref() {
            Some(Ok(table)) => Some(table),
            _ => None,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_pending_nodeport_udp_evictions(
        &mut self,
        discovered_cache: &mut DiscoveredLocalAddrsCache,
        discovered_routes_cache: &mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
        deferred_filtered_err: &mut Option<NftError>,
    ) {
        if self.pending_nodeport_udp_evictions.is_empty() {
            return;
        }
        let pending = core::mem::take(&mut self.pending_nodeport_udp_evictions);
        // Make unfiltered `RTM_GETADDR` fallback order-independent across all pending NodePort
        // intents in this flush: if ANY pending `AllLocal` intent needs an unfiltered dump,
        // earlier intents (e.g. `externalTrafficPolicy: Cluster` on a lower port) share it too.
        let allow_unfiltered_fallback = pending.iter().any(|(intent, exposure)| {
            matches!(intent.scope, NodePortAddrScope::AllLocal { .. })
                && intent.addrs_snapshot.is_none()
                && (exposure.is_origin_sensitive()
                    || (!intent.addrs_expanded
                        && matches!(
                            intent.scope,
                            NodePortAddrScope::AllLocal {
                                exclude_cgnat: false,
                                ..
                            }
                        )))
        });
        let mut retained = BTreeMap::new();

        for (mut intent, exposure) in pending {
            match &intent.scope {
                NodePortAddrScope::Explicit(addrs) => {
                    expand_nodeport_intent(
                        &intent,
                        &exposure,
                        addrs,
                        ExactDstLocalCheck::Confirmed,
                        &RetiredLocalSourceSnapshot::default(),
                        &mut self.pending_udp_evictions,
                    );
                }
                NodePortAddrScope::AllLocal {
                    exclude_cgnat,
                    cgnat_v4,
                    cgnat_v6,
                } => {
                    let exclude_cgnat = *exclude_cgnat;
                    let cgnat_v4 = *cgnat_v4;
                    let cgnat_v6 = *cgnat_v6;
                    if !intent.routes_expanded {
                        let routes_opt = Self::discover_local_routes_cached(
                            &mut self.local_route_source,
                            discovered_routes_cache,
                            discovery_err,
                        )
                        .cloned();
                        if let Some(routes) = routes_opt {
                            let local_snapshot = if exposure.is_origin_sensitive() {
                                RetiredLocalSourceSnapshot {
                                    local_routes: Some(routes.clone()),
                                    local_addrs: intent.addrs_snapshot.clone(),
                                }
                            } else {
                                RetiredLocalSourceSnapshot::default()
                            };
                            expand_all_local_routes_for_intent(
                                &intent,
                                &exposure,
                                &routes,
                                exclude_cgnat,
                                cgnat_v4,
                                cgnat_v6,
                                &local_snapshot,
                                &mut self.pending_udp_evictions,
                            );
                            intent.routes_expanded = true;
                            intent.routes_snapshot = Some(routes);
                        }
                    }
                    if !intent.addrs_expanded {
                        let scoped_opt =
                            if let Some(saved_unfiltered) = intent.addrs_snapshot.as_ref() {
                                Some(ScopedLocalAddrs {
                                    addrs: filter_local_addrs_for_nodeport(
                                        saved_unfiltered,
                                        exclude_cgnat,
                                        cgnat_v4,
                                        cgnat_v6,
                                    ),
                                    unfiltered: None,
                                })
                            } else {
                                Self::discover_local_addrs_for_nodeport_scope(
                                    &mut self.node_port_addr_discoverer,
                                    &self.tailscale,
                                    discovered_cache,
                                    discovery_err,
                                    deferred_filtered_err,
                                    exclude_cgnat,
                                    cgnat_v4,
                                    cgnat_v6,
                                    allow_unfiltered_fallback || exposure.is_origin_sensitive(),
                                )
                            };
                        if let Some(ScopedLocalAddrs {
                            addrs,
                            unfiltered: fallback_unfiltered,
                        }) = scoped_opt
                        {
                            if exposure.is_origin_sensitive() && intent.addrs_snapshot.is_none() {
                                if let Some(unfiltered) = fallback_unfiltered {
                                    intent.addrs_snapshot = Some(unfiltered);
                                } else if !intent.routes_expanded {
                                    intent.addrs_snapshot = Self::discover_local_addrs_cached(
                                        &mut self.node_port_addr_discoverer,
                                        &self.tailscale,
                                        discovered_cache,
                                        discovery_err,
                                        false,
                                        self.tailscale.cgnat_v4,
                                        self.tailscale.cgnat_v6,
                                    )
                                    .cloned();
                                }
                            }
                            let local_snapshot = if exposure.is_origin_sensitive() {
                                RetiredLocalSourceSnapshot {
                                    local_routes: intent.routes_snapshot.clone(),
                                    local_addrs: intent.addrs_snapshot.clone(),
                                }
                            } else {
                                RetiredLocalSourceSnapshot::default()
                            };
                            if let Some(routes) = intent.routes_snapshot.as_ref() {
                                // Explicit non-local `RT_TABLE_LOCAL` routes from the
                                // retirement-time route snapshot override `RTM_GETADDR`.
                                let non_overridden: Vec<IpAddr> = addrs
                                    .iter()
                                    .copied()
                                    .filter(|&ip| routes.lookup(ip) != Some(false))
                                    .collect();
                                expand_nodeport_intent(
                                    &intent,
                                    &exposure,
                                    &non_overridden,
                                    ExactDstLocalCheck::Confirmed,
                                    &local_snapshot,
                                    &mut self.pending_udp_evictions,
                                );
                            } else {
                                expand_nodeport_intent(
                                    &intent,
                                    &exposure,
                                    &addrs,
                                    ExactDstLocalCheck::VerifyNotOverriddenByLocalRoute,
                                    &local_snapshot,
                                    &mut self.pending_udp_evictions,
                                );
                            }
                            intent.addrs_expanded = true;
                        }
                    }
                    if !(intent.routes_expanded && intent.addrs_expanded) {
                        // Preserve any successful unfiltered source-classification `RTM_GETADDR`
                        // dump on the deferred intent independently of whether the CGNAT-filtered
                        // dump succeeded, so delayed target expansion still retains the
                        // retirement-time host-origin address snapshot even if an interface IP is
                        // removed before recovery.
                        if exposure.is_origin_sensitive() && intent.addrs_snapshot.is_none() {
                            intent.addrs_snapshot = Self::discover_local_addrs_cached(
                                &mut self.node_port_addr_discoverer,
                                &self.tailscale,
                                discovered_cache,
                                discovery_err,
                                false,
                                self.tailscale.cgnat_v4,
                                self.tailscale.cgnat_v6,
                            )
                            .cloned();
                        }
                        insert_nodeport_udp_eviction(&mut retained, intent, exposure);
                    }
                }
            }
        }
        self.pending_nodeport_udp_evictions = retained;
    }

    fn resolve_exact_dst_local_check(
        &mut self,
        dst_ip: IpAddr,
        local_check: &mut ExactDstLocalCheck,
        discovered_cache: &mut DiscoveredLocalAddrsCache,
        discovered_routes_cache: &mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
    ) -> ExactLocalCheckOutcome {
        match *local_check {
            ExactDstLocalCheck::Confirmed => ExactLocalCheckOutcome::Proceed,
            ExactDstLocalCheck::VerifyNotOverriddenByLocalRoute => {
                let Some(routes) = Self::discover_local_routes_cached(
                    &mut self.local_route_source,
                    discovered_routes_cache,
                    discovery_err,
                ) else {
                    return ExactLocalCheckOutcome::Defer;
                };
                if routes.lookup(dst_ip) == Some(false) {
                    return ExactLocalCheckOutcome::Drop;
                }
                *local_check = ExactDstLocalCheck::Confirmed;
                ExactLocalCheckOutcome::Proceed
            }
            ExactDstLocalCheck::VerifyLocalRouteOnly => {
                let Some(routes) = Self::discover_local_routes_cached(
                    &mut self.local_route_source,
                    discovered_routes_cache,
                    discovery_err,
                ) else {
                    return ExactLocalCheckOutcome::Defer;
                };
                if routes.lookup(dst_ip) != Some(true) {
                    return ExactLocalCheckOutcome::Drop;
                }
                *local_check = ExactDstLocalCheck::Confirmed;
                ExactLocalCheckOutcome::Proceed
            }
            ExactDstLocalCheck::VerifyAssignedLocalAddr => {
                let Some(addrs) = Self::discover_local_addrs_cached(
                    &mut self.node_port_addr_discoverer,
                    &self.tailscale,
                    discovered_cache,
                    discovery_err,
                    false,
                    self.tailscale.cgnat_v4,
                    self.tailscale.cgnat_v6,
                ) else {
                    return ExactLocalCheckOutcome::Defer;
                };
                if dst_ip.is_unspecified() || dst_ip.is_multicast() || !addrs.contains(&dst_ip) {
                    return ExactLocalCheckOutcome::Drop;
                }
                *local_check = ExactDstLocalCheck::Confirmed;
                ExactLocalCheckOutcome::Proceed
            }
            ExactDstLocalCheck::RequireLocal => {
                let routes_opt = Self::discover_local_routes_cached(
                    &mut self.local_route_source,
                    discovered_routes_cache,
                    discovery_err,
                );
                if let Some(routes) = routes_opt {
                    match routes.lookup(dst_ip) {
                        Some(true) => {
                            *local_check = ExactDstLocalCheck::Confirmed;
                            return ExactLocalCheckOutcome::Proceed;
                        }
                        Some(false) => return ExactLocalCheckOutcome::Drop,
                        None => {}
                    }
                    let Some(addrs) = Self::discover_local_addrs_cached(
                        &mut self.node_port_addr_discoverer,
                        &self.tailscale,
                        discovered_cache,
                        discovery_err,
                        false,
                        self.tailscale.cgnat_v4,
                        self.tailscale.cgnat_v6,
                    ) else {
                        *local_check = ExactDstLocalCheck::VerifyAssignedLocalAddr;
                        return ExactLocalCheckOutcome::Defer;
                    };
                    if dst_ip.is_unspecified() || dst_ip.is_multicast() || !addrs.contains(&dst_ip)
                    {
                        return ExactLocalCheckOutcome::Drop;
                    }
                    *local_check = ExactDstLocalCheck::Confirmed;
                    ExactLocalCheckOutcome::Proceed
                } else {
                    if let Some(addrs) = Self::discover_local_addrs_cached(
                        &mut self.node_port_addr_discoverer,
                        &self.tailscale,
                        discovered_cache,
                        discovery_err,
                        false,
                        self.tailscale.cgnat_v4,
                        self.tailscale.cgnat_v6,
                    ) {
                        if !dst_ip.is_unspecified()
                            && !dst_ip.is_multicast()
                            && addrs.contains(&dst_ip)
                        {
                            *local_check = ExactDstLocalCheck::VerifyNotOverriddenByLocalRoute;
                        } else {
                            *local_check = ExactDstLocalCheck::VerifyLocalRouteOnly;
                        }
                    }
                    ExactLocalCheckOutcome::Defer
                }
            }
        }
    }

    fn ensure_current_local_snapshot_for_revalidation(
        &mut self,
        exposure: &UdpRouteExposure,
        local_snapshot: &RetiredLocalSourceSnapshot,
        discovered_cache: &mut DiscoveredLocalAddrsCache,
        discovered_routes_cache: &mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
    ) {
        if !exposure.is_origin_sensitive() {
            return;
        }
        if local_snapshot.local_routes.is_some() {
            let _ = Self::discover_local_routes_cached(
                &mut self.local_route_source,
                discovered_routes_cache,
                discovery_err,
            );
        }
        if local_snapshot.local_addrs.is_some() {
            let _ = Self::discover_local_addrs_cached(
                &mut self.node_port_addr_discoverer,
                &self.tailscale,
                discovered_cache,
                discovery_err,
                false,
                self.tailscale.cgnat_v4,
                self.tailscale.cgnat_v6,
            );
        }
    }

    /// Runs the UDP conntrack reconcile ([`Self::flush_udp_reconcile`]) and
    /// the scoped evictions ([`Self::flush_scoped_udp_evictions`]); both stay
    /// queued for retry on failure.
    fn flush_pending_udp_evictions(&mut self) -> Result<(), NftError> {
        let reconciled = self.flush_udp_reconcile();
        let revalidated = self.flush_udp_revalidation();
        let evicted = self.flush_scoped_udp_evictions();
        reconciled.and(revalidated).and(evicted)
    }

    /// RC16FC-07-R5-3, R6-2: an apply towards `target` begins. For each
    /// family whose UDP serving endpoints differ from those last reconciled
    /// (an upstream trigger, or this applier's first apply), a reconcile of
    /// that family is owed; it stays owed, whatever the apply's outcome,
    /// until it succeeds. A Service-only change (a new Service without
    /// endpoints, a new port number or frontend address) is no trigger.
    ///
    /// RC16FC-07-R6-1: every frontend whose rules differ between the
    /// committed model and `target` is owed a revalidation (for a NodePort,
    /// with the backends either model serves through it: either may be live
    /// after this attempt). With no committed model (this applier's first
    /// apply, or after the table was forgotten) every exact frontend of
    /// `target` is owed one (its predecessor's rules are unknown: R6-3).
    fn begin_udp_apply(&mut self, target: &UdpReconcileTarget) {
        for (i, endpoints) in target.endpoints.iter().enumerate() {
            let swept = self.udp_swept_endpoints.get(i).and_then(Option::as_ref);
            if swept != Some(endpoints) {
                if let Some(due) = self.udp_reconcile_due.get_mut(i) {
                    *due = true;
                }
            }
        }
        let Some(committed) = self.udp_committed.as_ref() else {
            for frontend in target.exposure.keys() {
                if matches!(frontend, UdpFrontend::Ip(..)) {
                    self.udp_revalidate.entry(*frontend).or_default();
                }
            }
            return;
        };
        let prev = &committed.exposure;
        let next = &target.exposure;
        for frontend in prev.keys().chain(next.keys()) {
            let (old, new) = (prev.get(frontend), next.get(frontend));
            if old == new {
                continue;
            }
            let owed = self.udp_revalidate.entry(*frontend).or_default();
            if matches!(frontend, UdpFrontend::NodePort(..)) {
                for rules in old.into_iter().chain(new) {
                    owed.extend(rules.serving.iter().copied());
                }
            }
        }
    }

    /// RC16FC-07-R6-1: the state-based revalidation of every owed frontend
    /// against the committed model ([`udp_revalidation`]). A failure keeps the
    /// obligation for the next apply; without a conntrack cleaner nothing is
    /// owed. R5-1: never after an uncertain or partial commit, whose live
    /// rules match no known model, until a full sync commits one.
    fn flush_udp_revalidation(&mut self) -> Result<(), NftError> {
        if self.udp_revalidate.is_empty() || self.tracker.needs_full_resync {
            return Ok(());
        }
        let Some(committed) = self.udp_committed.as_ref() else {
            return Ok(());
        };
        if let Some(cleaner) = self.conntrack_cleaner.as_mut() {
            let scope = udp_revalidation(&self.udp_revalidate, &committed.exposure);
            if !scope.is_empty() {
                cleaner.revalidate_udp(&scope)?;
            }
        }
        self.udp_revalidate.clear();
        Ok(())
    }

    /// RC16FC-07: upstream `CleanStaleEntries` (v1.37.3 nftables/proxier.go
    /// 1916-1919 runs it after every sync whose UDP endpoints changed): when
    /// the committed state's [`UdpStaleFilter`] differs from the one last
    /// reconciled, deletes every live UDP entry it finds stale. The first
    /// commit of an applier always reconciles, whatever a predecessor (a kept
    /// or a retired table) left. A failure stays owed and is retried; without
    /// a conntrack cleaner nothing is owed.
    fn flush_udp_reconcile(&mut self) -> Result<(), NftError> {
        // R5-1: after an uncertain or partial commit the live rules match no
        // known state; the full sync that follows commits one first.
        if !self.udp_reconcile_owed() || self.tracker.needs_full_resync {
            return Ok(());
        }
        let Some(committed) = self.udp_committed.as_ref() else {
            return Ok(());
        };
        for is_ipv6 in [false, true] {
            let i = family_index(is_ipv6);
            if self.udp_reconcile_due.get(i) != Some(&true) {
                continue;
            }
            // R6-2: only the triggered family is swept.
            let filter = committed.filter.for_family(is_ipv6);
            if let Some(cleaner) = self.conntrack_cleaner.as_mut() {
                if !filter.is_empty() {
                    cleaner.reconcile_udp(&filter)?;
                }
            }
            if let (Some(swept), Some(endpoints), Some(due)) = (
                self.udp_swept_endpoints.get_mut(i),
                committed.endpoints.get(i),
                self.udp_reconcile_due.get_mut(i),
            ) {
                *swept = Some(endpoints.clone());
                *due = false;
            }
        }
        Ok(())
    }

    fn flush_scoped_udp_evictions(&mut self) -> Result<(), NftError> {
        if self.pending_udp_evictions.is_empty() && self.pending_nodeport_udp_evictions.is_empty() {
            return Ok(());
        }
        if self.conntrack_cleaner.is_none() {
            self.pending_udp_evictions.clear();
            self.pending_nodeport_udp_evictions.clear();
            return Ok(());
        }

        // Step 1: Resolve deferred NodePort eviction intents using EACH intent's snapshotted
        // `NodePortAddrScope` and `cluster_cidrs` (so narrowing `node_port_addresses` or
        // `cluster_cidrs` later NEVER drops old NodePort addresses or pod CIDRs!). On discovery
        // error/timeout, retain unresolved `AllLocal` intents for retry!
        let mut discovery_err: Option<NftError> = None;
        let mut deferred_filtered_err: Option<NftError> = None;
        let mut discovered_cache: DiscoveredLocalAddrsCache = BTreeMap::new();
        let mut discovered_routes_cache: Option<Result<LocalRouteTable, ()>> = None;
        let unfiltered_key = (false, self.tailscale.cgnat_v4, self.tailscale.cgnat_v6);

        loop {
            let had_unfiltered_before =
                matches!(discovered_cache.get(&unfiltered_key), Some(Ok(_)));
            self.resolve_pending_nodeport_udp_evictions(
                &mut discovered_cache,
                &mut discovered_routes_cache,
                &mut discovery_err,
                &mut deferred_filtered_err,
            );

            // Step 2: Revalidate EVERY pending concrete UDP eviction entry against ALL currently
            // committed surviving frontends (ClusterIP, ExternalIP, LoadBalancerIP with its latest
            // `loadBalancerSourceRanges`, AND active NodePort concrete addresses resolved from the
            // same local address & `RTN_LOCAL` route cache!) right before sending to conntrack.
            if let Err(err) = self.flush_pending_concrete_udp_evictions(
                &mut discovered_cache,
                &mut discovered_routes_cache,
                &mut discovery_err,
                &mut deferred_filtered_err,
            ) {
                if !had_unfiltered_before
                    && matches!(discovered_cache.get(&unfiltered_key), Some(Ok(_)))
                    && deferred_filtered_err.is_some()
                    && !self.pending_nodeport_udp_evictions.is_empty()
                {
                    let mut retry_filtered_err = None;
                    self.resolve_pending_nodeport_udp_evictions(
                        &mut discovered_cache,
                        &mut discovered_routes_cache,
                        &mut discovery_err,
                        &mut retry_filtered_err,
                    );
                }
                self.backfill_cached_snapshots_into_pending(
                    &discovered_cache,
                    &discovered_routes_cache,
                );
                return Err(err);
            }

            let has_unfiltered_after = matches!(discovered_cache.get(&unfiltered_key), Some(Ok(_)));
            if !had_unfiltered_before
                && has_unfiltered_after
                && deferred_filtered_err.is_some()
                && (!self.pending_nodeport_udp_evictions.is_empty()
                    || !self.pending_udp_evictions.is_empty())
            {
                deferred_filtered_err = None;
                continue;
            }
            break;
        }

        self.backfill_cached_snapshots_into_pending(&discovered_cache, &discovered_routes_cache);

        if discovery_err.is_none() {
            discovery_err = deferred_filtered_err;
        }
        if let Some(err) = discovery_err {
            return Err(err);
        }
        Ok(())
    }

    fn backfill_cached_snapshots_into_pending(
        &mut self,
        discovered_cache: &DiscoveredLocalAddrsCache,
        discovered_routes_cache: &Option<Result<LocalRouteTable, ()>>,
    ) {
        let cached_routes = match discovered_routes_cache.as_ref() {
            Some(Ok(routes)) => Some(routes),
            _ => None,
        };
        let cached_addrs = discovered_cache
            .get(&(false, self.tailscale.cgnat_v4, self.tailscale.cgnat_v6))
            .and_then(|res| res.as_ref().ok());
        if cached_routes.is_none() && cached_addrs.is_none() {
            return;
        }

        if !self.pending_udp_evictions.is_empty() {
            let cgnat_v4 = self.tailscale.cgnat_v4;
            let cgnat_v6 = self.tailscale.cgnat_v6;
            let pending = core::mem::take(&mut self.pending_udp_evictions);
            let mut updated = BTreeMap::new();
            for (mut key, exposure) in pending {
                populate_local_snapshot_from_caches(
                    &mut key,
                    &exposure,
                    discovered_cache,
                    discovered_routes_cache,
                    cgnat_v4,
                    cgnat_v6,
                );
                insert_concrete_udp_eviction(&mut updated, key, exposure);
            }
            self.pending_udp_evictions = updated;
        }

        if !self.pending_nodeport_udp_evictions.is_empty() {
            let pending_np = core::mem::take(&mut self.pending_nodeport_udp_evictions);
            let mut updated_np = BTreeMap::new();
            for (mut intent, exposure) in pending_np {
                if matches!(intent.scope, NodePortAddrScope::AllLocal { .. }) {
                    if intent.routes_snapshot.is_none() {
                        if let Some(routes) = cached_routes {
                            intent.routes_snapshot = Some(routes.clone());
                        }
                    }
                    if intent.addrs_snapshot.is_none()
                        && (exposure.is_origin_sensitive() || !intent.addrs_expanded)
                    {
                        if let Some(addrs) = cached_addrs {
                            intent.addrs_snapshot = Some(Arc::clone(addrs));
                        }
                    }
                }
                insert_nodeport_udp_eviction(&mut updated_np, intent, exposure);
            }
            self.pending_nodeport_udp_evictions = updated_np;
        }
    }

    #[allow(clippy::too_many_lines)]
    fn flush_pending_concrete_udp_evictions(
        &mut self,
        discovered_cache: &mut DiscoveredLocalAddrsCache,
        discovered_routes_cache: &mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
        deferred_filtered_err: &mut Option<NftError>,
    ) -> Result<(), NftError> {
        if self.pending_udp_evictions.is_empty() {
            return Ok(());
        }
        // Honor exact `disp_nat` VIP-before-NodePort dispatch precedence: any `(ip, port)`
        // actively dispatched by a VIP (`SingleDnat` / `Vmap`) intercepts traffic ahead of
        // `nodeport_vmap`, so a shadowed NodePort MUST NOT mark `(ip, port) -> backend` as
        // surviving!
        let active_nat_vips = active_nat_udp_vips(&self.tracker.dispatch);

        let mut needed_np_ips: BTreeMap<(IpFamily, u16, BackendEndpoint), BTreeSet<IpAddr>> =
            BTreeMap::new();
        let mut needed_np_prefixes: BTreeSet<(IpFamily, u16, BackendEndpoint)> = BTreeSet::new();
        for k in self.pending_udp_evictions.keys() {
            let backend = BackendEndpoint::new(k.backend_ip, k.backend_port);
            match &k.dst {
                PendingUdpDst::Exact { service_ip, .. } => {
                    if !active_nat_vips.contains(&(*service_ip, k.service_port)) {
                        needed_np_ips
                            .entry((IpFamily::of_ip(*service_ip), k.service_port, backend))
                            .or_default()
                            .insert(*service_ip);
                    }
                }
                PendingUdpDst::LocalPrefix { prefix, .. } => {
                    let family = match prefix {
                        IpCidr::V4(_) => IpFamily::V4,
                        IpCidr::V6(_) => IpFamily::V6,
                    };
                    needed_np_prefixes.insert((family, k.service_port, backend));
                }
            }
        }

        let mut surviving_concrete: BTreeMap<UdpConntrackTuple, UdpRouteExposure> = BTreeMap::new();
        let mut surviving_all_local_np: BTreeMap<
            (IpFamily, u16, BackendEndpoint),
            (NodePortAddrScope, UdpRouteExposure),
        > = BTreeMap::new();
        let mut unresolved_active_np: BTreeSet<(IpFamily, u16, BackendEndpoint)> = BTreeSet::new();

        // RC16FC-07-R5-2: still-serving pairs survive too (see
        // `collect_state_serving_udp_routes`), so a deferred retry never
        // deletes a flow to an endpoint that started serving again.
        let tracker = &self.tracker;
        for (route_key, active_exposure) in tracker
            .active_udp_routes
            .iter()
            .chain(&tracker.serving_udp_routes)
        {
            match &route_key.frontend {
                ExposedUdpFrontend::IpPort { vip, port }
                | ExposedUdpFrontend::UnshadowedNodePortIp { vip, port, .. } => {
                    insert_surviving_concrete_exposure(
                        &mut surviving_concrete,
                        UdpConntrackTuple {
                            service_ip: *vip,
                            service_port: *port,
                            backend_ip: route_key.backend.ip,
                            backend_port: route_key.backend.port,
                        },
                        active_exposure,
                    );
                }
                ExposedUdpFrontend::NodePort {
                    family,
                    port,
                    scope,
                } => {
                    let np_match_key = (*family, *port, route_key.backend);
                    let candidate_ips = needed_np_ips.get(&np_match_key);
                    let has_prefix_pending = needed_np_prefixes.contains(&np_match_key);
                    if candidate_ips.is_none() && !has_prefix_pending {
                        continue;
                    }
                    match scope {
                        NodePortAddrScope::Explicit(addrs) => {
                            expand_active_nodeport_concrete(
                                *family,
                                *port,
                                route_key.backend,
                                active_exposure,
                                addrs,
                                &active_nat_vips,
                                &mut surviving_concrete,
                            );
                        }
                        NodePortAddrScope::AllLocal {
                            exclude_cgnat,
                            cgnat_v4,
                            cgnat_v6,
                        } => {
                            if has_prefix_pending {
                                surviving_all_local_np
                                    .entry(np_match_key)
                                    .and_modify(|(_, exp)| {
                                        exp.union_in_place(active_exposure);
                                    })
                                    .or_insert_with(|| (scope.clone(), active_exposure.clone()));
                            }
                            if candidate_ips.is_some() || has_prefix_pending {
                                let scoped_opt = Self::discover_local_addrs_for_nodeport_scope(
                                    &mut self.node_port_addr_discoverer,
                                    &self.tailscale,
                                    discovered_cache,
                                    discovery_err,
                                    deferred_filtered_err,
                                    *exclude_cgnat,
                                    *cgnat_v4,
                                    *cgnat_v6,
                                    false,
                                );
                                let routes_opt = Self::discover_local_routes_cached(
                                    &mut self.local_route_source,
                                    discovered_routes_cache,
                                    discovery_err,
                                );
                                if let (Some(scoped), Some(routes)) = (scoped_opt, routes_opt) {
                                    expand_active_all_local_nodeport_concrete(
                                        *family,
                                        *port,
                                        route_key.backend,
                                        scope,
                                        active_exposure,
                                        &scoped.addrs,
                                        routes,
                                        has_prefix_pending,
                                        candidate_ips,
                                        &active_nat_vips,
                                        &mut surviving_concrete,
                                    );
                                } else {
                                    unresolved_active_np.insert(np_match_key);
                                }
                            }
                        }
                    }
                }
            }
        }

        let current_cluster_cidrs = canonical_cluster_cidrs(&self.cluster_cidrs);
        let pending_concrete = core::mem::take(&mut self.pending_udp_evictions);
        let mut ready_entries: Vec<(
            PendingConcreteUdpEvictionKey,
            UdpRouteExposure,
            Vec<UdpConntrackEviction>,
        )> = Vec::new();
        let mut deferred: BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure> =
            BTreeMap::new();

        for (mut pending_key, old_exposure) in pending_concrete {
            let cgnat_v4 = self.tailscale.cgnat_v4;
            let cgnat_v6 = self.tailscale.cgnat_v6;
            match &mut pending_key.dst {
                PendingUdpDst::Exact {
                    service_ip,
                    local_check,
                } => {
                    let dst_ip = *service_ip;
                    match self.resolve_exact_dst_local_check(
                        dst_ip,
                        local_check,
                        discovered_cache,
                        discovered_routes_cache,
                        discovery_err,
                    ) {
                        ExactLocalCheckOutcome::Proceed => {}
                        ExactLocalCheckOutcome::Drop => continue,
                        ExactLocalCheckOutcome::Defer => {
                            populate_local_snapshot_from_caches(
                                &mut pending_key,
                                &old_exposure,
                                discovered_cache,
                                discovered_routes_cache,
                                cgnat_v4,
                                cgnat_v6,
                            );
                            insert_concrete_udp_eviction(&mut deferred, pending_key, old_exposure);
                            continue;
                        }
                    }
                    self.ensure_current_local_snapshot_for_revalidation(
                        &old_exposure,
                        &pending_key.local_snapshot,
                        discovered_cache,
                        discovered_routes_cache,
                        discovery_err,
                    );
                    let current_routes = match discovered_routes_cache.as_ref() {
                        Some(Ok(table)) => Some(table),
                        _ => None,
                    };
                    let current_addrs = discovered_cache
                        .get(&(false, cgnat_v4, cgnat_v6))
                        .and_then(|res| res.as_ref().ok())
                        .map(Arc::as_ref);
                    let tuple = UdpConntrackTuple {
                        service_ip: dst_ip,
                        service_port: pending_key.service_port,
                        backend_ip: pending_key.backend_ip,
                        backend_port: pending_key.backend_port,
                    };
                    let evictions = old_exposure.retired_evictions_relative_to(
                        surviving_concrete.get(&tuple),
                        tuple,
                        &pending_key.cluster_cidrs,
                        &current_cluster_cidrs,
                        &pending_key.local_snapshot,
                        current_routes,
                        current_addrs,
                    );
                    if evictions.is_empty() {
                        continue;
                    }
                    let np_match_key = (
                        IpFamily::of_ip(dst_ip),
                        pending_key.service_port,
                        BackendEndpoint::new(pending_key.backend_ip, pending_key.backend_port),
                    );
                    if !active_nat_vips.contains(&(dst_ip, pending_key.service_port))
                        && unresolved_active_np.contains(&np_match_key)
                    {
                        populate_local_snapshot_from_caches(
                            &mut pending_key,
                            &old_exposure,
                            discovered_cache,
                            discovered_routes_cache,
                            cgnat_v4,
                            cgnat_v6,
                        );
                        insert_concrete_udp_eviction(&mut deferred, pending_key, old_exposure);
                    } else {
                        ready_entries.push((pending_key, old_exposure, evictions));
                    }
                }
                PendingUdpDst::LocalPrefix {
                    prefix,
                    excluded_cidrs,
                    excluded_vips,
                } => {
                    let family = match prefix {
                        IpCidr::V4(_) => IpFamily::V4,
                        IpCidr::V6(_) => IpFamily::V6,
                    };
                    let backend =
                        BackendEndpoint::new(pending_key.backend_ip, pending_key.backend_port);
                    let np_match_key = (family, pending_key.service_port, backend);
                    if unresolved_active_np.contains(&np_match_key) {
                        populate_local_snapshot_from_caches(
                            &mut pending_key,
                            &old_exposure,
                            discovered_cache,
                            discovered_routes_cache,
                            cgnat_v4,
                            cgnat_v6,
                        );
                        insert_concrete_udp_eviction(&mut deferred, pending_key, old_exposure);
                        continue;
                    }
                    self.ensure_current_local_snapshot_for_revalidation(
                        &old_exposure,
                        &pending_key.local_snapshot,
                        discovered_cache,
                        discovered_routes_cache,
                        discovery_err,
                    );
                    let current_routes = match discovered_routes_cache.as_ref() {
                        Some(Ok(table)) => Some(table),
                        _ => None,
                    };
                    let current_addrs = discovered_cache
                        .get(&(false, cgnat_v4, cgnat_v6))
                        .and_then(|res| res.as_ref().ok())
                        .map(Arc::as_ref);
                    let evictions = revalidate_local_prefix_eviction(
                        *prefix,
                        excluded_cidrs,
                        excluded_vips,
                        pending_key.service_port,
                        backend,
                        &old_exposure,
                        &pending_key.cluster_cidrs,
                        &current_cluster_cidrs,
                        &pending_key.local_snapshot,
                        &active_nat_vips,
                        &surviving_concrete,
                        surviving_all_local_np.get(&np_match_key),
                        current_routes,
                        current_addrs,
                    );
                    if !evictions.is_empty() {
                        ready_entries.push((pending_key, old_exposure, evictions));
                    }
                }
            }
        }

        if !ready_entries.is_empty() {
            if let Err(err) = self.send_ready_udp_evictions(
                ready_entries,
                &current_cluster_cidrs,
                discovered_cache,
                discovered_routes_cache,
                discovery_err,
                &mut deferred,
            ) {
                self.pending_udp_evictions = deferred;
                return Err(err);
            }
        }
        self.pending_udp_evictions = deferred;
        Ok(())
    }

    fn send_ready_udp_evictions(
        &mut self,
        ready_entries: Vec<ReadyUdpEvictionEntry>,
        current_cluster_cidrs: &[IpCidr],
        discovered_cache: &mut DiscoveredLocalAddrsCache,
        discovered_routes_cache: &mut Option<Result<LocalRouteTable, ()>>,
        discovery_err: &mut Option<NftError>,
        deferred: &mut BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
    ) -> Result<(), NftError> {
        let needs_origin_classification = ready_entries.iter().any(|(_, _, evs)| {
            evs.iter()
                .any(UdpConntrackEviction::requires_origin_classification)
        });
        // Build `UdpSourceClassifier` local host identity STRICTLY from kernel-discovered
        // `RTM_GETADDR` interface addresses + `RTM_GETROUTE` `RT_TABLE_LOCAL` routes
        // (matching nftables `fib saddr type == RTN_LOCAL`), NEVER merging configured
        // `node_port_addresses`!
        let (addrs_opt, routes_opt): (Option<Arc<[IpAddr]>>, Option<LocalRouteTable>) =
            if needs_origin_classification {
                let addrs_opt = Self::discover_local_addrs_cached(
                    &mut self.node_port_addr_discoverer,
                    &self.tailscale,
                    discovered_cache,
                    discovery_err,
                    false,
                    self.tailscale.cgnat_v4,
                    self.tailscale.cgnat_v6,
                )
                .cloned();
                let routes_opt = Self::discover_local_routes_cached(
                    &mut self.local_route_source,
                    discovered_routes_cache,
                    discovery_err,
                )
                .cloned();
                (addrs_opt, routes_opt)
            } else {
                (Some(Arc::from([])), Some(LocalRouteTable::default()))
            };
        let has_discovered_local = addrs_opt.is_some() && routes_opt.is_some();

        let mut to_send: Vec<ReadyUdpEvictionEntry> = Vec::with_capacity(ready_entries.len());
        for mut entry in ready_entries {
            let is_origin_scoped = entry
                .2
                .iter()
                .any(UdpConntrackEviction::requires_origin_classification);
            if is_origin_scoped && !has_discovered_local {
                if entry.1.is_origin_sensitive() {
                    if entry.0.local_snapshot.local_routes.is_none() {
                        entry.0.local_snapshot.local_routes = routes_opt.clone();
                    }
                    if entry.0.local_snapshot.local_addrs.is_none() {
                        entry.0.local_snapshot.local_addrs = addrs_opt.clone();
                    }
                }
                insert_concrete_udp_eviction(deferred, entry.0, entry.1);
            } else {
                to_send.push(entry);
            }
        }
        if to_send.is_empty() {
            return Ok(());
        }

        let (local_node_ips, local_routes) = match (addrs_opt, routes_opt) {
            (Some(addrs), Some(routes)) => (addrs, routes),
            _ => (Arc::from([]), LocalRouteTable::default()),
        };
        let classifier = UdpSourceClassifier {
            cluster_cidrs: current_cluster_cidrs.to_vec(),
            local_node_ips: local_node_ips.to_vec(),
            local_routes: local_routes.clone(),
        };
        let mut seen = BTreeSet::new();
        let mut batch = Vec::new();
        for (_, _, evs) in &to_send {
            for ev in evs {
                if seen.insert(ev.clone()) {
                    batch.push(ev.clone());
                }
            }
        }
        if let Some(cleaner) = self.conntrack_cleaner.as_mut() {
            if let Err(err) = cleaner.evict_udp_endpoints(&batch, &classifier) {
                for (mut k, exp, evs) in to_send {
                    if exp.is_origin_sensitive()
                        && evs
                            .iter()
                            .any(UdpConntrackEviction::requires_origin_classification)
                    {
                        if k.local_snapshot.local_routes.is_none() {
                            k.local_snapshot.local_routes = Some(local_routes.clone());
                        }
                        if k.local_snapshot.local_addrs.is_none() {
                            k.local_snapshot.local_addrs = Some(Arc::clone(&local_node_ips));
                        }
                    }
                    insert_concrete_udp_eviction(deferred, k, exp);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Ownership-gated, generation-pinned delete of `inet <table>` (R5
    /// P1-1). Only with `ownership` — the held lock for exactly this
    /// applier's table — and only while [`Self::table_ownership`] is
    /// [`TableOwnershipState::Owned`] or
    /// [`TableOwnershipState::PendingVerification`]; `NotOwned` touches
    /// nothing and returns `Ok(None)`.
    ///
    /// Each attempt reads the ruleset generation **before** probing the
    /// live owner marker, then:
    ///
    /// * probe error -> `Err` (nothing deleted, ownership unchanged: never
    ///   a name-based delete of a table whose owner is unknown, never a
    ///   silent `Ok` while our rules may still be live);
    /// * absent -> ownership cleared, `Ok(None)`, no delete issued;
    /// * foreign or missing marker (replaced out of band) -> ownership
    ///   cleared, `Ok(None)`, no delete issued;
    /// * our exact marker -> `DeleteTable` pinned to that pre-probe
    ///   generation ([`NftBackend::apply_transaction_at_genid`]). A
    ///   concurrent ruleset change after the generation read — e.g. our
    ///   table replaced by a same-named foreign one during/after the probe
    ///   — makes the kernel reject it with `ERESTART`, and the whole
    ///   read-generation + probe step repeats (at most
    ///   `TEARDOWN_MAX_GENID_CONFLICTS` times, then the conflict is
    ///   returned).
    ///
    /// # Errors
    /// [`NftErrorKind::InvalidInput`] for an ownership token of another
    /// table; the generation read, probe or delete error otherwise.
    pub fn teardown_owned(
        &mut self,
        ownership: &crate::ownership::TableOwnership,
    ) -> Result<Option<CommitStats>, NftError> {
        self.teardown_owned_outcome(ownership)
            .map(OwnedTeardown::into_stats)
    }

    /// [`Self::teardown_owned`] reporting exactly what happened
    /// ([`OwnedTeardown`]).
    ///
    /// R6 P1-3: `ENOENT` counts as [`OwnedTeardown::AlreadyAbsent`] ONLY
    /// when the generation-pinned `DeleteTable` itself reports it — i.e.
    /// after the live probe verified our marker. An `ENOENT` (or any other
    /// error) from the generation read or the owner probe is a real
    /// teardown error and is returned as `Err`, ownership unchanged.
    ///
    /// # Errors
    /// As [`Self::teardown_owned`].
    pub fn teardown_owned_outcome(
        &mut self,
        ownership: &crate::ownership::TableOwnership,
    ) -> Result<OwnedTeardown, NftError> {
        if ownership.table() != self.table {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "teardown_owned",
                format!(
                    "ownership of inet {} does not cover inet {}",
                    ownership.table(),
                    self.table
                ),
            ));
        }
        if self.table_ownership == TableOwnershipState::NotOwned {
            return Ok(OwnedTeardown::NotOwned);
        }
        let mut conflicts = 0usize;
        loop {
            // Generation FIRST: any replacement racing the probe below
            // bumps it, so the pinned delete cannot hit a foreign table.
            let genid = self.backend.get_genid()?;
            let ours = match self.backend.probe_table_owner(&self.table)? {
                TableOwnerProbe::Present { userdata } => self.is_our_marker(userdata.as_deref()),
                TableOwnerProbe::Absent => false,
            };
            if !ours {
                // Gone, or replaced out of band by a table that is not ours:
                // nothing of ours left to delete.
                self.forget_table();
                return Ok(OwnedTeardown::NotOwned);
            }
            match self.delete_table_at_genid(genid) {
                Ok(stats) => return Ok(OwnedTeardown::Deleted(stats)),
                Err(err) if err.is_genid_conflict() && conflicts < TEARDOWN_MAX_GENID_CONFLICTS => {
                    conflicts += 1;
                }
                // Ownership was verified at `genid` and the delete is pinned
                // to it: an `ENOENT` here means our table is already gone.
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_ENOENT,
                        } =>
                {
                    self.forget_table();
                    return Ok(OwnedTeardown::AlreadyAbsent);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Commits `DeleteTable` pinned to `genid`; on success resets all
    /// table state.
    fn delete_table_at_genid(&mut self, genid: u32) -> Result<CommitStats, NftError> {
        let mut txn = NftTransaction::new();
        txn.push(NftOp::DeleteTable {
            family: NFPROTO_INET,
            name: self.table.clone(),
        });
        match self.backend.apply_transaction_at_genid(&txn, genid) {
            Ok(stats) => {
                self.forget_table();
                Ok(stats)
            }
            Err(err) => {
                if err.is_ambiguous_commit() {
                    self.tracker.needs_full_resync = true;
                }
                Err(err)
            }
        }
    }

    /// Atomically deletes our owned `inet <table_name>` table, leaving foreign
    /// tables (e.g. Tailscale) completely untouched.
    ///
    /// This is the **unconditional**, name-based delete (no ownership or
    /// marker check); production shutdown uses [`Self::teardown_owned`].
    pub fn teardown(&mut self) -> Result<CommitStats, NftError> {
        let mut txn = NftTransaction::new();
        txn.push(NftOp::DeleteTable {
            family: NFPROTO_INET,
            name: self.table.clone(),
        });
        let stats = match self.backend.apply_transaction(&txn) {
            Ok(stats) => stats,
            Err(err) => {
                if err.is_ambiguous_commit() {
                    self.tracker.needs_full_resync = true;
                }
                return Err(err);
            }
        };
        self.forget_table();
        Ok(stats)
    }

    /// Resets ownership and every piece of shadow state describing the
    /// table (deleted by us, gone, or replaced by a foreign one): the next
    /// full sync rediscovers from scratch.
    fn forget_table(&mut self) {
        self.tracker.bootstrapped = false;
        self.table_ownership = TableOwnershipState::NotOwned;
        self.tracker.needs_full_resync = false;
        self.tracker.next_sync_gen = 0;
        self.tracker.active_gen = None;
        self.tracker.dispatch.clear();
        self.tracker.affinity_maps.clear();
        self.tracker.active_udp_routes.clear();
        self.tracker.serving_udp_routes.clear();
        self.tracker.hairpin_v4.clear();
        self.tracker.hairpin_v6.clear();
        self.exposed_udp_routes.clear();
        self.pending_cleanup.clear();
        self.udp_committed = None;
        self.udp_swept_endpoints = [None, None];
        self.udp_reconcile_due = [true, true];
    }
}

/// R5 P1-2: a same-named table this applier did not create.
#[cold]
#[inline(never)]
fn err_foreign_table(table: &str, userdata: Option<&[u8]>) -> NftError {
    let owner = match userdata {
        None => "no owner marker".to_owned(),
        Some(u) => format!("owner marker {:?}", String::from_utf8_lossy(u)),
    };
    NftError::new(
        NftErrorKind::ForeignTable,
        "refuse foreign nftables table",
        format!(
            "inet {table} already exists with {owner} (not created by this rk-proxy instance); \
             refusing to program it — remove it (`nft delete table inet {table}`) if it is stale"
        ),
    )
}

fn canonical_cluster_cidrs(cidrs: &[IpCidr]) -> Vec<IpCidr> {
    let mut out = cidrs.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

fn canonical_local_addrs(addrs: &[IpAddr]) -> Arc<[IpAddr]> {
    let mut out = addrs.to_vec();
    out.sort_unstable();
    out.dedup();
    Arc::from(out)
}

fn filter_local_addrs_for_nodeport(
    addrs: &[IpAddr],
    exclude_cgnat: bool,
    cgnat_v4: Ipv4Cidr,
    cgnat_v6: Ipv6Cidr,
) -> Arc<[IpAddr]> {
    let filtered: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|&ip| {
            let excluded = ip.is_unspecified()
                || ip.is_multicast()
                || (exclude_cgnat
                    && match ip {
                        IpAddr::V4(v4) => cgnat_v4.contains(v4),
                        IpAddr::V6(v6) => cgnat_v6.contains(v6),
                    });
            !excluded
        })
        .collect();
    Arc::from(filtered)
}

fn populate_local_snapshot_from_caches(
    key: &mut PendingConcreteUdpEvictionKey,
    exposure: &UdpRouteExposure,
    discovered_cache: &DiscoveredLocalAddrsCache,
    discovered_routes_cache: &Option<Result<LocalRouteTable, ()>>,
    cgnat_v4: Ipv4Cidr,
    cgnat_v6: Ipv6Cidr,
) {
    if !exposure.is_origin_sensitive() {
        return;
    }
    if key.local_snapshot.local_routes.is_none() {
        if let Some(Ok(routes)) = discovered_routes_cache.as_ref() {
            key.local_snapshot.local_routes = Some(routes.clone());
        }
    }
    if key.local_snapshot.local_addrs.is_none() {
        if let Some(Ok(addrs)) = discovered_cache.get(&(false, cgnat_v4, cgnat_v6)) {
            key.local_snapshot.local_addrs = Some(Arc::clone(addrs));
        }
    }
}

fn active_nat_udp_vips(
    dispatch: &BTreeMap<DispatchKey, InstalledDispatch>,
) -> BTreeSet<(IpAddr, u16)> {
    dispatch
        .iter()
        .filter_map(|(key, installed)| match (key, installed) {
            (
                DispatchKey::Vip {
                    ip,
                    protocol: Protocol::Udp,
                    port,
                },
                InstalledDispatch::SingleDnat(_) | InstalledDispatch::Vmap { .. },
            ) => Some((*ip, *port)),
            _ => None,
        })
        .collect()
}

fn insert_udp_route(
    out: &mut ExposedUdpRouteMap,
    frontend: ExposedUdpFrontend,
    backend: BackendEndpoint,
    exposure: UdpRouteExposure,
) {
    out.entry(ExposedUdpRouteKey { frontend, backend })
        .and_modify(|cur| cur.union_in_place(&exposure))
        .or_insert(exposure);
}

fn extend_udp_routes(dst: &mut ExposedUdpRouteMap, src: &ExposedUdpRouteMap) {
    for (k, exposure) in src {
        dst.entry(k.clone())
            .and_modify(|cur| cur.union_in_place(exposure))
            .or_insert_with(|| exposure.clone());
    }
}

fn extend_retained_udp_routes(
    dst: &mut RetainedExposedUdpRouteMap,
    src: &ExposedUdpRouteMap,
    cluster_cidrs: &[IpCidr],
    active_nat_vips: &BTreeSet<(IpAddr, u16)>,
) {
    let snap_cidrs = canonical_cluster_cidrs(cluster_cidrs);
    for (k, exposure) in src {
        let excluded_vips: Vec<IpAddr> = match &k.frontend {
            ExposedUdpFrontend::NodePort { family, port, .. } => active_nat_vips
                .iter()
                .filter_map(|&(vip_ip, vip_port)| {
                    (vip_port == *port && IpFamily::of_ip(vip_ip) == *family).then_some(vip_ip)
                })
                .collect(),
            ExposedUdpFrontend::IpPort { .. } | ExposedUdpFrontend::UnshadowedNodePortIp { .. } => {
                Vec::new()
            }
        };
        dst.entry(RetainedExposedUdpRouteKey {
            route: k.clone(),
            cluster_cidrs: snap_cidrs.clone(),
            excluded_vips,
        })
        .and_modify(|cur| cur.union_in_place(exposure))
        .or_insert_with(|| exposure.clone());
    }
}

fn insert_concrete_udp_eviction(
    out: &mut BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
    key: PendingConcreteUdpEvictionKey,
    exposure: UdpRouteExposure,
) {
    out.entry(key)
        .and_modify(|cur| cur.union_in_place(&exposure))
        .or_insert(exposure);
}

fn insert_surviving_concrete_exposure(
    out: &mut BTreeMap<UdpConntrackTuple, UdpRouteExposure>,
    tuple: UdpConntrackTuple,
    exposure: &UdpRouteExposure,
) {
    out.entry(tuple)
        .and_modify(|cur| cur.union_in_place(exposure))
        .or_insert_with(|| exposure.clone());
}

fn insert_nodeport_udp_eviction(
    out: &mut BTreeMap<PendingNodePortUdpEvictionKey, UdpRouteExposure>,
    key: PendingNodePortUdpEvictionKey,
    exposure: UdpRouteExposure,
) {
    out.entry(key)
        .and_modify(|cur| cur.union_in_place(&exposure))
        .or_insert(exposure);
}

fn expand_nodeport_intent(
    intent: &PendingNodePortUdpEvictionKey,
    exposure: &UdpRouteExposure,
    addrs: &[IpAddr],
    local_check: ExactDstLocalCheck,
    local_snapshot: &RetiredLocalSourceSnapshot,
    out: &mut BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
) {
    for &ip in addrs {
        let family_matches = matches!(
            (intent.family, ip),
            (IpFamily::V4, IpAddr::V4(_)) | (IpFamily::V6, IpAddr::V6(_))
        );
        if family_matches && intent.excluded_vips.binary_search(&ip).is_err() {
            insert_concrete_udp_eviction(
                out,
                PendingConcreteUdpEvictionKey::exact(
                    UdpConntrackTuple {
                        service_ip: ip,
                        service_port: intent.node_port,
                        backend_ip: intent.backend_ip,
                        backend_port: intent.backend_port,
                    },
                    intent.cluster_cidrs.clone(),
                    local_check,
                    local_snapshot.clone(),
                ),
                exposure.clone(),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_all_local_routes_for_intent(
    intent: &PendingNodePortUdpEvictionKey,
    exposure: &UdpRouteExposure,
    routes: &LocalRouteTable,
    exclude_cgnat: bool,
    cgnat_v4: Ipv4Cidr,
    cgnat_v6: Ipv6Cidr,
    local_snapshot: &RetiredLocalSourceSnapshot,
    out: &mut BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
) {
    for entry in routes.entries.iter() {
        if !entry.is_local {
            continue;
        }
        let cidr = entry.prefix;
        if let Some(host_ip) = single_host_cidr_ip(cidr) {
            if nodeport_scope_could_include_ip(&intent.scope, intent.family, host_ip)
                && intent.excluded_vips.binary_search(&host_ip).is_err()
                && routes.is_local(host_ip)
            {
                expand_nodeport_intent(
                    intent,
                    exposure,
                    core::slice::from_ref(&host_ip),
                    ExactDstLocalCheck::Confirmed,
                    local_snapshot,
                    out,
                );
            }
        } else if cidr_matches_family(cidr, intent.family) {
            let mut excluded_cidrs = routes.non_local_overrides_for(cidr, entry.metric);
            if excluded_cidrs.iter().any(|&c| cidr_covers(c, cidr)) {
                continue;
            }
            if exclude_cgnat {
                let cgnat = match intent.family {
                    IpFamily::V4 => IpCidr::V4(cgnat_v4),
                    IpFamily::V6 => IpCidr::V6(cgnat_v6),
                };
                if cidr_covers(cgnat, cidr) {
                    continue;
                }
                if cidrs_overlap(cidr, cgnat) {
                    excluded_cidrs.push(cgnat);
                }
            }
            excluded_cidrs.sort_unstable();
            excluded_cidrs.dedup();
            let excluded_vips: Vec<IpAddr> = intent
                .excluded_vips
                .iter()
                .copied()
                .filter(|&ip| {
                    cidr.contains(ip) && !excluded_cidrs.iter().any(|excl| excl.contains(ip))
                })
                .collect();
            insert_concrete_udp_eviction(
                out,
                PendingConcreteUdpEvictionKey {
                    dst: PendingUdpDst::LocalPrefix {
                        prefix: cidr,
                        excluded_cidrs,
                        excluded_vips,
                    },
                    service_port: intent.node_port,
                    backend_ip: intent.backend_ip,
                    backend_port: intent.backend_port,
                    cluster_cidrs: intent.cluster_cidrs.clone(),
                    local_snapshot: local_snapshot.clone(),
                },
                exposure.clone(),
            );
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn revalidate_local_prefix_eviction(
    prefix: IpCidr,
    retired_excluded_cidrs: &[IpCidr],
    excluded_vips: &[IpAddr],
    service_port: u16,
    backend: BackendEndpoint,
    old_exposure: &UdpRouteExposure,
    old_cluster_cidrs: &[IpCidr],
    current_cluster_cidrs: &[IpCidr],
    old_local_snapshot: &RetiredLocalSourceSnapshot,
    active_nat_vips: &BTreeSet<(IpAddr, u16)>,
    surviving_concrete: &BTreeMap<UdpConntrackTuple, UdpRouteExposure>,
    surviving_all_local: Option<&(NodePortAddrScope, UdpRouteExposure)>,
    current_routes: Option<&LocalRouteTable>,
    current_addrs: Option<&[IpAddr]>,
) -> Vec<UdpConntrackEviction> {
    let mut evictions = Vec::new();
    let mut special_ips: BTreeSet<IpAddr> = BTreeSet::new();
    let in_retired_prefix = |ip: IpAddr| -> bool {
        !ip.is_unspecified()
            && !ip.is_multicast()
            && prefix.contains(ip)
            && !retired_excluded_cidrs.iter().any(|c| c.contains(ip))
            && excluded_vips.binary_search(&ip).is_err()
    };
    for &(vip_ip, vip_port) in active_nat_vips {
        if vip_port == service_port && in_retired_prefix(vip_ip) {
            special_ips.insert(vip_ip);
        }
    }
    for tuple in surviving_concrete.keys() {
        if tuple.service_port == service_port
            && tuple.backend_ip == backend.ip
            && tuple.backend_port == backend.port
            && in_retired_prefix(tuple.service_ip)
        {
            special_ips.insert(tuple.service_ip);
        }
    }

    for &ip in &special_ips {
        let tuple = UdpConntrackTuple {
            service_ip: ip,
            service_port,
            backend_ip: backend.ip,
            backend_port: backend.port,
        };
        evictions.extend(old_exposure.retired_evictions_relative_to(
            surviving_concrete.get(&tuple),
            tuple,
            old_cluster_cidrs,
            current_cluster_cidrs,
            old_local_snapshot,
            current_routes,
            current_addrs,
        ));
    }

    let mut all_excluded_ips: Vec<IpAddr> =
        Vec::with_capacity(excluded_vips.len().saturating_add(special_ips.len()));
    all_excluded_ips.extend_from_slice(excluded_vips);
    all_excluded_ips.extend(special_ips.iter().copied());
    all_excluded_ips.sort_unstable();
    all_excluded_ips.dedup();

    let family = match prefix {
        IpCidr::V4(_) => IpFamily::V4,
        IpCidr::V6(_) => IpFamily::V6,
    };
    let push_prefix_evictions =
        |out: &mut Vec<UdpConntrackEviction>,
         sub_prefix: IpCidr,
         extra_excl_cidrs: &[IpCidr],
         surviving: Option<&UdpRouteExposure>| {
            let mut excl_cidrs = Vec::new();
            for &c in retired_excluded_cidrs.iter().chain(extra_excl_cidrs.iter()) {
                if cidr_covers(c, sub_prefix) {
                    return;
                }
                if cidrs_overlap(sub_prefix, c) {
                    excl_cidrs.push(c);
                }
            }
            if let Some(host_ip) = single_host_cidr_ip(sub_prefix) {
                if host_ip.is_unspecified()
                    || host_ip.is_multicast()
                    || all_excluded_ips.binary_search(&host_ip).is_ok()
                {
                    return;
                }
                let tuple = UdpConntrackTuple {
                    service_ip: host_ip,
                    service_port,
                    backend_ip: backend.ip,
                    backend_port: backend.port,
                };
                out.extend(old_exposure.retired_evictions_relative_to(
                    surviving,
                    tuple,
                    old_cluster_cidrs,
                    current_cluster_cidrs,
                    old_local_snapshot,
                    current_routes,
                    current_addrs,
                ));
                return;
            }
            let sub_excl_ips: Vec<IpAddr> = all_excluded_ips
                .iter()
                .copied()
                .filter(|&ip| sub_prefix.contains(ip) && !excl_cidrs.iter().any(|c| c.contains(ip)))
                .collect();
            let base_tuple = UdpConntrackTuple {
                service_ip: cidr_network_ip(sub_prefix),
                service_port,
                backend_ip: backend.ip,
                backend_port: backend.port,
            };
            let matcher = UdpDstPrefixMatcher::new(sub_prefix, excl_cidrs, sub_excl_ips);
            for ev in old_exposure.retired_evictions_relative_to(
                surviving,
                base_tuple,
                old_cluster_cidrs,
                current_cluster_cidrs,
                old_local_snapshot,
                current_routes,
                current_addrs,
            ) {
                out.push(ev.with_dst_prefix(matcher.clone()));
            }
        };

    match surviving_all_local {
        Some((
            NodePortAddrScope::AllLocal {
                exclude_cgnat: surv_excl,
                cgnat_v4: surv_v4,
                cgnat_v6: surv_v6,
            },
            surv_exposure,
        )) => {
            let empty_routes = LocalRouteTable::default();
            let routes = current_routes.unwrap_or(&empty_routes);
            let surv_cgnat = if *surv_excl {
                Some(match family {
                    IpFamily::V4 => IpCidr::V4(*surv_v4),
                    IpFamily::V6 => IpCidr::V6(*surv_v6),
                })
            } else {
                None
            };

            // Only non-host currently-local `RTN_LOCAL` prefixes overlapping `prefix` that are
            // not completely overridden by an equal-length lower-metric or earlier-in-FIB-order
            // non-local route remain covered by `surviving_all_local` (any currently-local
            // `RTM_GETADDR` interface IP or `/32`/`/128` host route is already revalidated
            // individually in `special_ips`!).
            let curr_local_non_host: Vec<(IpCidr, u32, usize)> = routes
                .entries
                .iter()
                .enumerate()
                .filter(|&(_, e)| {
                    e.is_local
                        && single_host_cidr_ip(e.prefix).is_none()
                        && cidrs_overlap(prefix, e.prefix)
                        && !routes
                            .non_local_overrides_for(e.prefix, e.metric)
                            .iter()
                            .any(|&nl| cidr_covers(nl, e.prefix))
                })
                .map(|(idx, e)| (e.prefix, e.metric, idx))
                .collect();

            // 1. Revalidate currently-local parts against `Some(surv_exposure)`, excluding any
            //    `surv_cgnat` range and any current non-local overrides.
            for &(c, metric, _) in &curr_local_non_host {
                let sub = if cidr_covers(prefix, c) { c } else { prefix };
                let mut extra_excl = routes.non_local_overrides_for(c, metric);
                if let Some(sc) = surv_cgnat {
                    extra_excl.push(sc);
                }
                push_prefix_evictions(&mut evictions, sub, &extra_excl, Some(surv_exposure));
            }

            // 2. Evict any newly excluded `surv_cgnat` intersection with `surviving = None`.
            let uncovered_cgnat = surv_cgnat.filter(|&sc| {
                cidrs_overlap(prefix, sc)
                    && !retired_excluded_cidrs
                        .iter()
                        .any(|&old_c| cidr_covers(old_c, sc))
            });
            if let Some(sc) = uncovered_cgnat {
                let intersection = if cidr_covers(prefix, sc) { sc } else { prefix };
                push_prefix_evictions(&mut evictions, intersection, &[], None);
            }

            // 3. Evict any portion of `prefix` no longer covered by a current `RTN_LOCAL` route
            //    (e.g. `192.0.2.0/24` was withdrawn, narrowed to `192.0.2.0/25`, or overridden
            //    by a lower-metric / earlier-in-FIB-order equal-length non-local route) with
            //    `surviving = None`!
            let fully_covered_by_curr_local = curr_local_non_host
                .iter()
                .any(|&(c, _, _)| cidr_covers(c, prefix));
            if !fully_covered_by_curr_local {
                let mut extra_excl: Vec<IpCidr> =
                    curr_local_non_host.iter().map(|&(c, _, _)| c).collect();
                if let Some(sc) = uncovered_cgnat {
                    extra_excl.push(sc);
                }
                push_prefix_evictions(&mut evictions, prefix, &extra_excl, None);
            }

            // 4. Evict any holes newly carved out of `curr_local_non_host` by current
            //    non-`RTN_LOCAL` overrides (e.g. a newly added `unicast` route inside `prefix`),
            //    excluding any more-specific, lower-metric, or earlier-in-FIB-order surviving
            //    `RTN_LOCAL` sub-prefixes inside the hole.
            for (nl_idx, nl_entry) in routes.entries.iter().enumerate() {
                if nl_entry.is_local {
                    continue;
                }
                let nl = nl_entry.prefix;
                let nl_metric = nl_entry.metric;
                if !cidrs_overlap(prefix, nl) {
                    continue;
                }
                if !curr_local_non_host
                    .iter()
                    .any(|&(c, _, _)| cidr_strictly_covers(c, nl))
                {
                    continue;
                }
                let nl_sub = if cidr_covers(prefix, nl) { nl } else { prefix };
                if curr_local_non_host.iter().any(|&(c, c_metric, c_idx)| {
                    cidr_covers(c, nl_sub)
                        && (cidr_prefix_len(c) > cidr_prefix_len(nl)
                            || (cidr_prefix_len(c) == cidr_prefix_len(nl)
                                && (c_metric < nl_metric
                                    || (c_metric == nl_metric && c_idx < nl_idx))))
                }) {
                    continue;
                }
                let mut extra_excl: Vec<IpCidr> = curr_local_non_host
                    .iter()
                    .copied()
                    .filter(|&(c, _, _)| cidr_strictly_covers(nl_sub, c))
                    .map(|(c, _, _)| c)
                    .collect();
                if let Some(sc) = uncovered_cgnat {
                    extra_excl.push(sc);
                }
                push_prefix_evictions(&mut evictions, nl_sub, &extra_excl, None);
            }
        }
        None | Some((NodePortAddrScope::Explicit(_), _)) => {
            push_prefix_evictions(&mut evictions, prefix, &[], None);
        }
    }

    evictions
}

#[allow(clippy::too_many_arguments)]
fn expand_active_all_local_nodeport_concrete(
    family: IpFamily,
    node_port: u16,
    backend: BackendEndpoint,
    scope: &NodePortAddrScope,
    exposure: &UdpRouteExposure,
    addrs: &[IpAddr],
    routes: &LocalRouteTable,
    has_prefix_pending: bool,
    candidate_ips: Option<&BTreeSet<IpAddr>>,
    active_nat_vips: &BTreeSet<(IpAddr, u16)>,
    out: &mut BTreeMap<UdpConntrackTuple, UdpRouteExposure>,
) {
    // Explicit non-local `RT_TABLE_LOCAL` routes override `RTM_GETADDR` interface addresses.
    let effective_addrs: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|&ip| routes.lookup(ip) != Some(false))
        .collect();
    expand_active_nodeport_concrete(
        family,
        node_port,
        backend,
        exposure,
        &effective_addrs,
        active_nat_vips,
        out,
    );
    if has_prefix_pending {
        for entry in routes.entries.iter() {
            if !entry.is_local {
                continue;
            }
            if let Some(host_ip) = single_host_cidr_ip(entry.prefix) {
                if !active_nat_vips.contains(&(host_ip, node_port))
                    && nodeport_scope_could_include_ip(scope, family, host_ip)
                    && routes.is_local(host_ip)
                {
                    insert_surviving_concrete_exposure(
                        out,
                        UdpConntrackTuple {
                            service_ip: host_ip,
                            service_port: node_port,
                            backend_ip: backend.ip,
                            backend_port: backend.port,
                        },
                        exposure,
                    );
                }
            }
        }
    }
    if let Some(candidate_ips) = candidate_ips {
        for &ip in candidate_ips {
            if !active_nat_vips.contains(&(ip, node_port))
                && nodeport_scope_could_include_ip(scope, family, ip)
                && routes.is_local(ip)
            {
                insert_surviving_concrete_exposure(
                    out,
                    UdpConntrackTuple {
                        service_ip: ip,
                        service_port: node_port,
                        backend_ip: backend.ip,
                        backend_port: backend.port,
                    },
                    exposure,
                );
            }
        }
    }
}

fn expand_active_nodeport_concrete(
    family: IpFamily,
    node_port: u16,
    backend: BackendEndpoint,
    exposure: &UdpRouteExposure,
    addrs: &[IpAddr],
    active_nat_vips: &BTreeSet<(IpAddr, u16)>,
    out: &mut BTreeMap<UdpConntrackTuple, UdpRouteExposure>,
) {
    for &ip in addrs {
        let family_matches = matches!(
            (family, ip),
            (IpFamily::V4, IpAddr::V4(_)) | (IpFamily::V6, IpAddr::V6(_))
        );
        if family_matches && !active_nat_vips.contains(&(ip, node_port)) {
            insert_surviving_concrete_exposure(
                out,
                UdpConntrackTuple {
                    service_ip: ip,
                    service_port: node_port,
                    backend_ip: backend.ip,
                    backend_port: backend.port,
                },
                exposure,
            );
        }
    }
}

fn parse_sync_gen_from_name(name: &str) -> Option<u64> {
    let (_, suffix) = name.rsplit_once("_g")?;
    if suffix.is_empty() {
        return None;
    }
    suffix.parse::<u64>().ok()
}

fn parse_hex_counter_from_name(name: &str) -> Option<u64> {
    if parse_sync_gen_from_name(name).is_some() {
        return None;
    }
    if name.matches('_').count() < 2 {
        return None;
    }
    let (_, tail) = name.rsplit_once('_')?;
    if tail.is_empty() {
        return None;
    }
    u64::from_str_radix(tail, 16).ok()
}

fn allocate_disjoint_generation(
    local_next_sync_gen: u64,
    local_gen_counter: u64,
    inventory: &TableInventory,
) -> (u64, u64) {
    if inventory.is_empty() {
        return (local_next_sync_gen, local_gen_counter);
    }
    let mut max_existing_gen: Option<u64> = None;
    let mut max_existing_counter: u64 = 0;

    for name in inventory.regular_chains.iter().chain(inventory.sets.iter()) {
        if let Some(g) = parse_sync_gen_from_name(name) {
            max_existing_gen = Some(max_existing_gen.map_or(g, |cur| cur.max(g)));
        }
        if let Some(c) = parse_hex_counter_from_name(name) {
            max_existing_counter = max_existing_counter.max(c);
        }
    }

    let min_next_gen = if let Some(g) = max_existing_gen {
        g.wrapping_add(1)
    } else if !inventory.regular_chains.is_empty() || !inventory.sets.is_empty() {
        // Legacy generation-0 objects exist without `_g<N>` suffixes.
        1
    } else {
        0
    };

    (
        local_next_sync_gen.max(min_next_gen),
        local_gen_counter.max(max_existing_counter),
    )
}

fn queue_discovered_inventory_cleanup(
    staged: &mut StagedPlan,
    table: &str,
    inventory: &TableInventory,
) {
    for chain in &inventory.regular_chains {
        staged.push_cleanup_chain(table, chain.clone());
    }
    for set in &inventory.sets {
        // Flush every discovered set before deleting discovered chains so no verdict-map
        // reference can ever trigger `EBUSY` on `DELCHAIN`!
        staged.push_cleanup_flush_set(table, set.clone());
        staged.push_cleanup_set(table, set.clone());
    }
}

fn accumulate_commit_stats(total: &mut CommitStats, stats: CommitStats) {
    total.ops = total.ops.saturating_add(stats.ops);
    total.elements_added = total.elements_added.saturating_add(stats.elements_added);
    total.elements_removed = total
        .elements_removed
        .saturating_add(stats.elements_removed);
    total.wire_bytes = total.wire_bytes.saturating_add(stats.wire_bytes);
    total.retries = total.retries.saturating_add(stats.retries);
}

fn enqueue_orphaned_prepare_objects(
    committed_prepare_batches: &[NftTransaction],
    pending_cleanup: &mut PendingCleanup,
) {
    for txn in committed_prepare_batches {
        for op in &txn.ops {
            match op {
                NftOp::AddRegularChain { name, .. } => {
                    pending_cleanup.enqueue_chain(name.clone());
                }
                NftOp::AddSet { spec, .. } => {
                    if spec.data_type == Some(NFT_DATA_VERDICT) || spec.name.contains("_vmap_") {
                        pending_cleanup.enqueue_flush_set(spec.name.clone());
                    }
                    pending_cleanup.enqueue_set(spec.name.clone());
                }
                _ => {}
            }
        }
    }
}

fn collect_dispatch_key_udp_routes(
    key: DispatchKey,
    target: &DispatchTarget,
    rule: &ServicePortRule,
    np_scope: &NodePortAddrScope,
    out: &mut ExposedUdpRouteMap,
) {
    if key.protocol() != Protocol::Udp {
        return;
    }
    let frontend = udp_route_frontend(key, np_scope);
    let source_ranges = AllowedSourceRanges::from_source_ranges(&target.source_ranges);
    match target.traffic_class {
        TrafficClass::Internal => {
            for &ep in &rule.internal_endpoints {
                insert_udp_route(
                    out,
                    frontend.clone(),
                    ep,
                    UdpRouteExposure::both(source_ranges.clone()),
                );
            }
        }
        TrafficClass::External => {
            if rule.external_traffic_policy == TrafficPolicy::Local {
                // Track external and in-cluster/host UDP membership independently along with
                // `loadBalancerSourceRanges`: `external_endpoints` serves external
                // NodePort/ExternalIP/LB traffic while `cluster_endpoints` serves in-cluster pod
                // & host-local traffic. When a sole local backend enters terminating fallback
                // while a remote ready backend stays in `cluster_endpoints`, it transitions
                // `Both -> ExternalOnly`, retiring its `InClusterOnly` exposure and evicting
                // in-cluster/host UDP flows. Narrowing `loadBalancerSourceRanges` also retires
                // flows from newly excluded source CIDRs.
                for &ep in &rule.external_endpoints {
                    insert_udp_route(
                        out,
                        frontend.clone(),
                        ep,
                        UdpRouteExposure::external_only(source_ranges.clone()),
                    );
                }
                for &ep in &rule.cluster_endpoints {
                    insert_udp_route(
                        out,
                        frontend.clone(),
                        ep,
                        UdpRouteExposure::in_cluster_only(source_ranges.clone()),
                    );
                }
            } else {
                for &ep in &rule.external_endpoints {
                    insert_udp_route(
                        out,
                        frontend.clone(),
                        ep,
                        UdpRouteExposure::both(source_ranges.clone()),
                    );
                }
            }
        }
    }
}

/// RC16FC-07-R5-2: every UDP `(frontend, serving endpoint)` pair of `state`,
/// exposed to every origin under the frontend's current
/// `loadBalancerSourceRanges`. Upstream `CleanStaleEntries` keeps every flow
/// to a serving endpoint (`IsServing()`; v1.37.3 cleanup.go:74-86 ignores
/// traffic policy, topology and termination), so a scoped eviction never
/// retires a pair on endpoint selection alone (a ready endpoint starting to
/// drain, a local endpoint falling back, a traffic policy change); it still
/// does for a removed frontend or address, a narrowed source range, and an
/// endpoint that stopped serving.
fn collect_state_serving_udp_routes(
    state: &ProxyState,
    np_scope: &NodePortAddrScope,
) -> ExposedUdpRouteMap {
    let mut routes = BTreeMap::new();
    for (&key, target) in state.dispatch_v4.iter().chain(state.dispatch_v6.iter()) {
        if key.protocol() != Protocol::Udp {
            continue;
        }
        let Some(rule) = state.services.get(&target.service) else {
            continue;
        };
        let frontend = udp_route_frontend(key, np_scope);
        let ranges = AllowedSourceRanges::from_source_ranges(&target.source_ranges);
        for &ep in &rule.serving_endpoints {
            insert_udp_route(
                &mut routes,
                frontend.clone(),
                ep,
                UdpRouteExposure::both(ranges.clone()),
            );
        }
    }
    routes
}

fn udp_route_frontend(key: DispatchKey, np_scope: &NodePortAddrScope) -> ExposedUdpFrontend {
    match key {
        DispatchKey::Vip { ip, port, .. } => ExposedUdpFrontend::IpPort { vip: ip, port },
        DispatchKey::NodePort { family, port, .. } => ExposedUdpFrontend::NodePort {
            family,
            port,
            scope: np_scope.clone(),
        },
    }
}

fn collect_state_udp_routes(
    state: &ProxyState,
    np_scope: &NodePortAddrScope,
) -> ExposedUdpRouteMap {
    let mut routes = BTreeMap::new();
    for (&key, target) in state.dispatch_v4.iter().chain(state.dispatch_v6.iter()) {
        if key.protocol() != Protocol::Udp {
            continue;
        }
        if let Some(rule) = state.services.get(&target.service) {
            collect_dispatch_key_udp_routes(key, target, rule, np_scope, &mut routes);
        }
    }
    routes
}

fn single_host_cidr_ip(cidr: IpCidr) -> Option<IpAddr> {
    match cidr {
        IpCidr::V4(v4) if v4.prefix_len() == 32 => Some(IpAddr::V4(v4.network())),
        IpCidr::V6(v6) if v6.prefix_len() == 128 => Some(IpAddr::V6(v6.network())),
        _ => None,
    }
}

fn collect_live_nodeport_routes_by_set_key(
    active_udp_routes: &ExposedUdpRouteMap,
    active_gen: &GenerationNames,
) -> BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap> {
    let mut live: BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap> = BTreeMap::new();
    for (rk, exposure) in active_udp_routes {
        if let ExposedUdpFrontend::NodePort { family, port, .. } = &rk.frontend {
            let np_key = DispatchKey::NodePort {
                family: *family,
                protocol: Protocol::Udp,
                port: *port,
            };
            let set_key = (
                active_gen.vmap_set_for(np_key).to_owned(),
                encode_dispatch_key(np_key),
            );
            let entry = live.entry(set_key).or_default();
            entry
                .entry(rk.clone())
                .and_modify(|cur| cur.union_in_place(exposure))
                .or_insert_with(|| exposure.clone());
        }
    }
    live
}

#[allow(clippy::too_many_arguments)]
fn record_udp_cutover_insert_routes(
    key: DispatchKey,
    target: &DispatchTarget,
    rule: &ServicePortRule,
    active_np_scope: &NodePortAddrScope,
    new_is_nat: bool,
    inserted_ops: &[NftOp],
    udp_cutover_routes: &mut BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    udp_cutover_added_nat_vips: &mut BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
) {
    let mut key_routes = BTreeMap::new();
    collect_dispatch_key_udp_routes(key, target, rule, active_np_scope, &mut key_routes);
    if !key_routes.is_empty() {
        for op in inserted_ops {
            if let NftOp::AddSetElems { set, elems, .. } = op {
                for elem in elems {
                    let entry = udp_cutover_routes
                        .entry((set.clone(), elem.key.clone()))
                        .or_default();
                    extend_udp_routes(entry, &key_routes);
                }
            }
        }
    }
    if new_is_nat {
        if let DispatchKey::Vip { ip, port, .. } = key {
            for op in inserted_ops {
                if let NftOp::AddSetElems { set, elems, .. } = op {
                    for elem in elems {
                        udp_cutover_added_nat_vips
                            .insert((set.clone(), elem.key.clone()), (ip, port));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_cutover_batch_state_updates(
    txn: &NftTransaction,
    udp_cutover_routes: &BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    udp_cutover_added_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
    udp_cutover_deleted_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
    nodeport_vmap_v4: &str,
    nodeport_vmap_v6: &str,
    cluster_cidrs: &[IpCidr],
    live_nat_vips: &mut BTreeSet<(IpAddr, u16)>,
    live_nodeport_routes: &mut BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    out: &mut RetainedExposedUdpRouteMap,
) {
    for op in &txn.ops {
        match op {
            NftOp::DeleteSetElems { set, keys, .. } => {
                let is_np_set = set == nodeport_vmap_v4 || set == nodeport_vmap_v6;
                for key in keys {
                    let set_key = (set.clone(), key.clone());
                    if is_np_set {
                        live_nodeport_routes.remove(&set_key);
                    }
                    if let Some(vp) = udp_cutover_deleted_nat_vips.get(&set_key) {
                        live_nat_vips.remove(vp);
                    }
                }
            }
            NftOp::FlushSet { set, .. } if set == nodeport_vmap_v4 || set == nodeport_vmap_v6 => {
                live_nodeport_routes.retain(|(s, _), _| s != set);
            }
            _ => {}
        }
    }
    for op in &txn.ops {
        if let NftOp::AddSetElems { set, elems, .. } = op {
            let is_np_set = set == nodeport_vmap_v4 || set == nodeport_vmap_v6;
            for elem in elems {
                let set_key = (set.clone(), elem.key.clone());
                if let Some(&vp) = udp_cutover_added_nat_vips.get(&set_key) {
                    live_nat_vips.insert(vp);
                }
                if is_np_set {
                    if let Some(routes) = udp_cutover_routes.get(&set_key) {
                        let entry = live_nodeport_routes.entry(set_key).or_default();
                        extend_udp_routes(entry, routes);
                    }
                }
            }
        }
    }
    for op in &txn.ops {
        if let NftOp::AddSetElems { set, elems, .. } = op {
            for elem in elems {
                if let Some(routes) = udp_cutover_routes.get(&(set.clone(), elem.key.clone())) {
                    extend_retained_udp_routes(out, routes, cluster_cidrs, live_nat_vips);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_unshadowed_nodeport_ips_for_batch(
    txn: &NftTransaction,
    udp_cutover_deleted_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
    live_nat_vips: &BTreeSet<(IpAddr, u16)>,
    live_nodeport_routes: &BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    nodeport_vmap_v4: &str,
    nodeport_vmap_v6: &str,
    cluster_cidrs: &[IpCidr],
    out: &mut RetainedExposedUdpRouteMap,
) {
    if udp_cutover_deleted_nat_vips.is_empty() || live_nodeport_routes.is_empty() {
        return;
    }
    let empty_nat_vips = BTreeSet::new();
    for op in &txn.ops {
        let NftOp::DeleteSetElems { set, keys, .. } = op else {
            continue;
        };
        for key in keys {
            let Some(&(vip, port)) = udp_cutover_deleted_nat_vips.get(&(set.clone(), key.clone()))
            else {
                continue;
            };
            if live_nat_vips.contains(&(vip, port)) {
                continue;
            }
            let family = IpFamily::of_ip(vip);
            let np_set = match family {
                IpFamily::V4 => nodeport_vmap_v4,
                IpFamily::V6 => nodeport_vmap_v6,
            };
            let np_key_bytes = encode_dispatch_key(DispatchKey::NodePort {
                family,
                protocol: Protocol::Udp,
                port,
            });
            let Some(np_routes) = live_nodeport_routes.get(&(np_set.to_owned(), np_key_bytes))
            else {
                continue;
            };
            let mut unshadowed = BTreeMap::new();
            for (rk, exposure) in np_routes {
                if let ExposedUdpFrontend::NodePort {
                    family: np_family,
                    port: np_port,
                    scope: np_scope,
                } = &rk.frontend
                {
                    if *np_family == family
                        && *np_port == port
                        && nodeport_scope_could_include_ip(np_scope, family, vip)
                    {
                        insert_udp_route(
                            &mut unshadowed,
                            ExposedUdpFrontend::UnshadowedNodePortIp {
                                vip,
                                port,
                                require_dst_local: matches!(
                                    np_scope,
                                    NodePortAddrScope::AllLocal { .. }
                                ),
                            },
                            rk.backend,
                            exposure.clone(),
                        );
                    }
                }
            }
            if !unshadowed.is_empty() {
                extend_retained_udp_routes(out, &unshadowed, cluster_cidrs, &empty_nat_vips);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_exposed_udp_routes_from_cutover_batches(
    batches: &[NftTransaction],
    udp_cutover_routes: &BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    udp_cutover_added_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
    udp_cutover_deleted_nat_vips: &BTreeMap<(String, Vec<u8>), (IpAddr, u16)>,
    initial_live_nat_vips: &BTreeSet<(IpAddr, u16)>,
    initial_live_nodeport_routes: &BTreeMap<(String, Vec<u8>), ExposedUdpRouteMap>,
    nodeport_vmap_v4: &str,
    nodeport_vmap_v6: &str,
    cluster_cidrs: &[IpCidr],
    out: &mut RetainedExposedUdpRouteMap,
) {
    if udp_cutover_routes.is_empty() && udp_cutover_deleted_nat_vips.is_empty() {
        return;
    }
    let mut live_nat_vips = initial_live_nat_vips.clone();
    let mut live_nodeport_routes = initial_live_nodeport_routes.clone();
    for txn in batches {
        apply_cutover_batch_state_updates(
            txn,
            udp_cutover_routes,
            udp_cutover_added_nat_vips,
            udp_cutover_deleted_nat_vips,
            nodeport_vmap_v4,
            nodeport_vmap_v6,
            cluster_cidrs,
            &mut live_nat_vips,
            &mut live_nodeport_routes,
            out,
        );
        collect_unshadowed_nodeport_ips_for_batch(
            txn,
            udp_cutover_deleted_nat_vips,
            &live_nat_vips,
            &live_nodeport_routes,
            nodeport_vmap_v4,
            nodeport_vmap_v6,
            cluster_cidrs,
            out,
        );
    }
}

fn queue_old_generation_cleanup(staged: &mut StagedPlan, table: &str, prev: &InstalledTracker) {
    if let Some(old_gen) = &prev.active_gen {
        for chain in old_gen.all_dispatch_and_helper_chains() {
            staged.push_cleanup_chain(table, chain.to_owned());
        }
        // Flush retired verdict maps BEFORE deleting retired service chains so no vmap
        // `goto <chain>` references remain to cause `EBUSY` on `DELCHAIN`!
        for vmap in [
            &old_gen.svc_vmap_v4,
            &old_gen.svc_vmap_v6,
            &old_gen.nodeport_vmap_v4,
            &old_gen.nodeport_vmap_v6,
        ] {
            staged.push_cleanup_flush_set(table, vmap.clone());
        }
        for set in old_gen.all_base_set_names() {
            staged.push_cleanup_set(table, set.to_owned());
        }
    }
    for installed in prev.dispatch.values() {
        if let InstalledDispatch::Vmap {
            chain,
            extra_chains,
            sets,
            ..
        } = installed
        {
            staged.push_cleanup_chain(table, chain.clone());
            for extra in extra_chains {
                staged.push_cleanup_chain(table, extra.clone());
            }
            for set_name in sets {
                staged.push_cleanup_set(table, set_name.clone());
            }
        }
    }
    for aff in prev.affinity_maps.values() {
        staged.push_cleanup_set(table, aff.set_name.clone());
    }
}

fn cluster_cidrs_for(config: &ProxyConfig, family: IpFamily) -> Vec<IpCidr> {
    config
        .cluster_cidrs
        .iter()
        .copied()
        .filter(|c| {
            matches!(
                (family, c),
                (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
            )
        })
        .collect()
}

fn effective_node_port_addrs(config: &ProxyConfig) -> (BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for &ip in &config.node_port_addresses {
        if config.tailscale.exclude_cgnat_from_nodeport && config.tailscale.is_tailscale_cgnat(ip) {
            continue;
        }
        match ip {
            IpAddr::V4(a) => {
                v4.insert(a);
            }
            IpAddr::V6(a) => {
                v6.insert(a);
            }
        }
    }
    (v4, v6)
}

/// RC16FC-07-R6-2: the serving endpoints of every UDP Service port that has
/// any, of one IP family, keyed by the EndpointSlice identity upstream tracks
/// (`ServicePortName`: namespace, Service name, port name; the protocol is
/// UDP), never by the Service port number or a frontend: a change of it is
/// upstream's reconcile trigger for that family (endpointschangetracker.go
/// 62-83,202-229 tracks each family; nftables/proxier.go:1916-1919 and
/// iptables/proxier.go:1423-1425 clean up after it), never a Service-only
/// change such as a new port number.
type UdpServingEndpoints = BTreeMap<(String, String, String), BTreeSet<(IpAddr, u16)>>;

/// RC16FC-07-R6-1: one UDP frontend of a committed model.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum UdpFrontend {
    /// An exact `ip:port` frontend (`ClusterIP`, external or LoadBalancer IP).
    Ip(IpAddr, u16),
    /// A NodePort, `(is_ipv6, port)`.
    NodePort(bool, u16),
}

/// RC16FC-07-R6-1: what the dataplane enforces for one UDP frontend: the
/// serving endpoints flows may stay translated to (upstream `IsServing()`,
/// R5-2), and the `loadBalancerSourceRanges` it admits (empty: any source).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct UdpFrontendRules {
    serving: BTreeSet<(IpAddr, u16)>,
    source_ranges: Vec<IpCidr>,
    cluster_ip: bool,
}

/// RC16FC-07-R6-1: every UDP frontend of a model, as the dataplane dispatches
/// it (the owner of a contested `ip:port` or NodePort).
type UdpExposure = BTreeMap<UdpFrontend, UdpFrontendRules>;

/// RC16FC-07: what a UDP conntrack reconcile of one state needs.
#[derive(Clone, Debug, Default)]
struct UdpReconcileTarget {
    filter: UdpStaleFilter,
    /// Indexed by [`family_index`].
    endpoints: [UdpServingEndpoints; 2],
    exposure: UdpExposure,
}

/// `0` for IPv4, `1` for IPv6.
const fn family_index(is_ipv6: bool) -> usize {
    if is_ipv6 { 1 } else { 0 }
}

fn udp_reconcile_target(state: &ProxyState) -> UdpReconcileTarget {
    let mut endpoints: [UdpServingEndpoints; 2] = Default::default();
    for (id, rule) in &state.services {
        if id.protocol != Protocol::Udp || rule.serving_endpoints.is_empty() {
            continue;
        }
        let key = (id.namespace.clone(), id.name.clone(), id.port_name.clone());
        if let Some(by_family) = endpoints.get_mut(family_index(id.family == IpFamily::V6)) {
            by_family
                .entry(key)
                .or_default()
                .extend(rule.serving_endpoints.iter().map(|e| (e.ip, e.port)));
        }
    }
    UdpReconcileTarget {
        filter: udp_stale_filter(state),
        endpoints,
        exposure: udp_exposure(state),
    }
}

/// RC16FC-07-R6-1: the [`UdpExposure`] of `state`.
fn udp_exposure(state: &ProxyState) -> UdpExposure {
    let mut exposure = UdpExposure::new();
    for (key, target) in state.dispatch_v4.iter().chain(&state.dispatch_v6) {
        let rule = state.services.get(&target.service);
        let serving = || {
            rule.into_iter()
                .flat_map(|r| r.serving_endpoints.iter().map(|e| (e.ip, e.port)))
                .collect()
        };
        match *key {
            DispatchKey::Vip {
                ip,
                protocol: Protocol::Udp,
                port,
            } => {
                exposure.insert(
                    UdpFrontend::Ip(ip, port),
                    UdpFrontendRules {
                        serving: serving(),
                        source_ranges: target.source_ranges.clone(),
                        cluster_ip: rule.is_some_and(|r| r.cluster_ip == ip),
                    },
                );
            }
            DispatchKey::NodePort {
                family,
                protocol: Protocol::Udp,
                port,
            } => {
                exposure.insert(
                    UdpFrontend::NodePort(family == IpFamily::V6, port),
                    UdpFrontendRules {
                        serving: serving(),
                        ..UdpFrontendRules::default()
                    },
                );
            }
            _ => {}
        }
    }
    exposure
}

/// RC16FC-07-R6-1: the [`UdpRevalidation`] of the `pending` frontends against
/// the `current` model: an exact frontend by its current rules, a NodePort for
/// its candidate backends; the current exact frontends on a judged NodePort's
/// number are protected from it ([`UdpRevalidation::protect_exact_frontend`]:
/// the dataplane dispatches them first). An exact frontend that no longer exists is judged by
/// the current NodePort of its family and port, which the dataplane
/// dispatches `ip:port` to once no exact rule shadows it (as upstream's
/// fall-through, cleanup.go:149-155), and by nothing else: with no such
/// NodePort every entry to it is stale.
fn udp_revalidation(
    pending: &BTreeMap<UdpFrontend, BTreeSet<(IpAddr, u16)>>,
    current: &UdpExposure,
) -> UdpRevalidation {
    let mut scope = UdpRevalidation::default();
    let none = UdpFrontendRules::default();
    for (frontend, candidates) in pending {
        let rules = current.get(frontend).unwrap_or_else(|| match *frontend {
            UdpFrontend::Ip(ip, port) => current
                .get(&UdpFrontend::NodePort(ip.is_ipv6(), port))
                .unwrap_or(&none),
            UdpFrontend::NodePort(..) => &none,
        });
        match *frontend {
            UdpFrontend::Ip(ip, port) => scope.revalidate_ip_frontend(
                ip,
                port,
                rules.serving.iter().copied(),
                &rules.source_ranges,
            ),
            UdpFrontend::NodePort(is_ipv6, port) => {
                if candidates.iter().any(|c| !rules.serving.contains(c)) {
                    scope.revalidate_node_port(
                        is_ipv6,
                        port,
                        rules.serving.iter().copied(),
                        candidates.iter().copied(),
                    );
                }
            }
        }
    }
    for (frontend, rules) in current {
        if let UdpFrontend::Ip(ip, port) = *frontend {
            if scope.judges_node_port(ip.is_ipv6(), port) {
                let serving = rules.serving.iter().copied();
                scope.protect_exact_frontend(ip, port, rules.cluster_ip, serving);
            }
        }
    }
    scope
}

/// RC16FC-07-A2-2: the upstream `CleanStaleEntries` filter of `state`: each UDP
/// Service port's `ClusterIP`, external and LoadBalancer IPs at the Service port
/// and its NodePort, with its serving endpoints (R3-2: every `serving` endpoint,
/// not just the new-connection targets).
fn udp_stale_filter(state: &ProxyState) -> UdpStaleFilter {
    let mut filter = UdpStaleFilter::default();
    let serving = |id: &ServicePortId| {
        state
            .services
            .get(id)
            .into_iter()
            .flat_map(|rule| rule.serving_endpoints.iter().map(|e| (e.ip, e.port)))
    };
    for (key, target) in state.dispatch_v4.iter().chain(&state.dispatch_v6) {
        match *key {
            DispatchKey::Vip {
                ip,
                protocol: Protocol::Udp,
                port,
            } => {
                let is_cluster_ip = state
                    .services
                    .get(&target.service)
                    .is_some_and(|rule| rule.cluster_ip == ip);
                if is_cluster_ip {
                    filter.add_cluster_ip_frontend(ip, port, serving(&target.service));
                } else {
                    filter.add_ip_frontend(ip, port, serving(&target.service));
                }
            }
            DispatchKey::NodePort {
                family,
                protocol: Protocol::Udp,
                port,
            } => filter.add_node_port(family == IpFamily::V6, port, serving(&target.service)),
            _ => {}
        }
    }
    filter
}

/// How a full sync's first batch treats `inet <table>` (R4 P1-3, R5 P1-2).
enum TableCreate {
    /// The table exists and carries our owner marker: no table op (never an
    /// `NLM_F_CREATE`-only `NEWTABLE`, which would re-create a table deleted
    /// in between WITHOUT a marker).
    Existing,
    /// `NLM_F_CREATE | NLM_F_EXCL` with this owner marker.
    Exclusive(Vec<u8>),
}

#[allow(clippy::too_many_lines)]
fn queue_generation_prepare_base(
    ops: &mut Vec<NftOp>,
    table: &str,
    config: &ProxyConfig,
    gen_names: &GenerationNames,
    create: TableCreate,
) -> Result<(), NftError> {
    // Create the table exclusively + owner-marked when it was absent (our
    // own existing table needs no table op) and ensure the 6 hooked base
    // chains exist WITHOUT deleting the table or flushing existing live
    // hook rules during `prepare`!
    if let TableCreate::Exclusive(owner) = create {
        ops.push(NftOp::CreateTableExclusive {
            family: NFPROTO_INET,
            name: table.to_owned(),
            owner,
        });
    }

    // Tailscale-disjoint base chains (`-150`, `-110`, `0`, `110`).
    let base_chains = [
        ("prerouting", "nat", NF_INET_PRE_ROUTING, PRIO_DSTNAT),
        ("output", "nat", NF_INET_LOCAL_OUT, PRIO_DSTNAT),
        ("postrouting", "nat", NF_INET_POST_ROUTING, PRIO_SRCNAT),
        (
            "filter_prerouting",
            "filter",
            NF_INET_PRE_ROUTING,
            PRIO_FILTER,
        ),
        ("filter_output", "filter", NF_INET_LOCAL_OUT, PRIO_FILTER),
        (
            "mangle_forward",
            "filter",
            NF_INET_FORWARD,
            PRIO_MANGLE_FORWARD,
        ),
    ];
    for (name, chain_type, hooknum, priority) in base_chains {
        ops.push(NftOp::AddBaseChain {
            family: NFPROTO_INET,
            table: table.to_owned(),
            name: name.to_owned(),
            hook: BaseChainHook {
                chain_type: chain_type.to_owned(),
                hooknum,
                priority,
                policy: NF_ACCEPT,
            },
        });
    }

    // Generation-scoped base dispatch sets & maps (IPv4 + IPv6).
    for spec in base_set_specs(gen_names) {
        ops.push(NftOp::AddSet {
            family: NFPROTO_INET,
            table: table.to_owned(),
            spec,
        });
    }

    // Populate explicit `node_port_addresses` sets when configured.
    if !config.node_port_addresses.is_empty() {
        let (np_v4, np_v6) = effective_node_port_addrs(config);
        if !np_v4.is_empty() {
            let elems = np_v4
                .iter()
                .map(|ip| SetElem {
                    key: ip.octets().to_vec(),
                    data: SetElemData::None,
                })
                .collect();
            ops.push(NftOp::AddSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.nodeport_addrs_v4.clone(),
                elems,
            });
        }
        if !np_v6.is_empty() {
            let elems = np_v6
                .iter()
                .map(|ip| SetElem {
                    key: ip.octets().to_vec(),
                    data: SetElemData::None,
                })
                .collect();
            ops.push(NftOp::AddSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.nodeport_addrs_v6.clone(),
                elems,
            });
        }
    }

    // Pod-aware masquerade helper chains (`mark_masq_v4` / `mark_masq_v6`) and
    // single-backend fast-path helper chains (`dnat_single_v4` / `dnat_single_v6`).
    let mark = config.tailscale.fwmark_masq_bit;
    let cidrs_v4 = cluster_cidrs_for(config, IpFamily::V4);
    let cidrs_v6 = cluster_cidrs_for(config, IpFamily::V6);
    queue_mark_masq_helper_chain(
        ops,
        table,
        &gen_names.mark_masq_v4,
        IpFamily::V4,
        &cidrs_v4,
        mark,
    );
    queue_mark_masq_helper_chain(
        ops,
        table,
        &gen_names.mark_masq_v6,
        IpFamily::V6,
        &cidrs_v6,
        mark,
    );
    queue_single_dnat_helper_chain(ops, table, gen_names, IpFamily::V4, !cidrs_v4.is_empty());
    queue_single_dnat_helper_chain(ops, table, gen_names, IpFamily::V6, !cidrs_v6.is_empty());
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn queue_generation_dispatch_chains(
    ops: &mut Vec<NftOp>,
    table: &str,
    config: &ProxyConfig,
    gen_names: &GenerationNames,
) -> Result<(), NftError> {
    let has_explicit_np_addrs = !config.node_port_addresses.is_empty();
    let mark = config.tailscale.fwmark_masq_bit;
    let cidrs_v4 = cluster_cidrs_for(config, IpFamily::V4);
    let cidrs_v6 = cluster_cidrs_for(config, IpFamily::V6);

    for disp_chain in [
        &gen_names.disp_nat,
        &gen_names.disp_post,
        &gen_names.disp_filter,
        &gen_names.disp_mangle,
    ] {
        ops.push(NftOp::AddRegularChain {
            family: NFPROTO_INET,
            table: table.to_owned(),
            name: disp_chain.clone(),
        });
    }

    // NAT dispatch chain (`disp_nat_g<N>`, jumped to by `prerouting` and `output`).
    let nat_rules = [
        build_vip_vmap_rule(IpFamily::V4, gen_names),
        build_vip_single_dnat_dispatch_rule(IpFamily::V4, gen_names, !cidrs_v4.is_empty()),
        build_vip_vmap_rule(IpFamily::V6, gen_names),
        build_vip_single_dnat_dispatch_rule(IpFamily::V6, gen_names, !cidrs_v6.is_empty()),
        build_nodeport_vmap_rule(
            IpFamily::V4,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
        )?,
        build_nodeport_vmap_rule(
            IpFamily::V6,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
        )?,
    ];
    for rule in nat_rules {
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: gen_names.disp_nat.clone(),
            exprs: rule,
        });
    }

    // Postrouting dispatch chain (`disp_post_g<N>`): hairpin + scoped fwmark `0x4000` masquerade.
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_post.clone(),
        exprs: build_hairpin_masq_rule(IpFamily::V4, gen_names),
    });
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_post.clone(),
        exprs: build_hairpin_masq_rule(IpFamily::V6, gen_names),
    });
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_post.clone(),
        exprs: build_fwmark_masq_rule(mark),
    });

    // Filter dispatch chain (`disp_filter_g<N>`, jumped to by `filter_prerouting` / `filter_output`).
    let filter_rules = [
        build_vip_drop_rule(IpFamily::V4, gen_names),
        build_vip_drop_rule(IpFamily::V6, gen_names),
        build_nodeport_drop_rule(
            IpFamily::V4,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
        )?,
        build_nodeport_drop_rule(
            IpFamily::V6,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
        )?,
        build_vip_reject_rule(IpFamily::V4, gen_names, true),
        build_vip_reject_rule(IpFamily::V4, gen_names, false),
        build_vip_reject_rule(IpFamily::V6, gen_names, true),
        build_vip_reject_rule(IpFamily::V6, gen_names, false),
        build_nodeport_reject_rule(
            IpFamily::V4,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
            true,
        )?,
        build_nodeport_reject_rule(
            IpFamily::V4,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
            false,
        )?,
        build_nodeport_reject_rule(
            IpFamily::V6,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
            true,
        )?,
        build_nodeport_reject_rule(
            IpFamily::V6,
            gen_names,
            &config.tailscale,
            has_explicit_np_addrs,
            false,
        )?,
    ];
    for rule in filter_rules {
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: gen_names.disp_filter.clone(),
            exprs: rule,
        });
    }

    // Mangle forward dispatch chain (`disp_mangle_g<N>`): Tailscale 1280-MTU SYN MSS clamping.
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_mangle.clone(),
        exprs: build_mss_clamp_oif_rt_mtu_rule(&config.tailscale.interface)?,
    });
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_mangle.clone(),
        exprs: build_mss_clamp_iif_fixed_rule(
            &config.tailscale.interface,
            IpFamily::V4,
            config.tailscale.mss_v4,
        )?,
    });
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: gen_names.disp_mangle.clone(),
        exprs: build_mss_clamp_iif_fixed_rule(
            &config.tailscale.interface,
            IpFamily::V6,
            config.tailscale.mss_v6,
        )?,
    });

    Ok(())
}

/// Builds the single tiny atomic `CutoverGroup` (12 ops, ~1.2 KiB) that swaps all 6
/// base hook chains from the old generation to `next_gen`'s dispatch chains.
fn build_generation_cutover_group(table: &str, next_gen: &GenerationNames) -> CutoverGroup {
    let swaps = [
        ("prerouting", &next_gen.disp_nat),
        ("output", &next_gen.disp_nat),
        ("postrouting", &next_gen.disp_post),
        ("filter_prerouting", &next_gen.disp_filter),
        ("filter_output", &next_gen.disp_filter),
        ("mangle_forward", &next_gen.disp_mangle),
    ];
    let mut ops = Vec::with_capacity(swaps.len() * 2);
    for (base_chain, target_disp) in swaps {
        ops.push(NftOp::FlushChain {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: base_chain.to_owned(),
        });
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: base_chain.to_owned(),
            exprs: vec![NftExpr::ImmediateVerdict {
                code: NFT_JUMP,
                chain: Some(target_disp.clone()),
            }],
        });
    }
    CutoverGroup::new(ops)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn queue_install_dispatch_for_config(
    prepare: &mut Vec<NftOp>,
    dispatch_inserts: &mut Vec<NftOp>,
    table: &str,
    config: &ProxyConfig,
    gen_names: &GenerationNames,
    key: DispatchKey,
    target: &DispatchTarget,
    rule: &ServicePortRule,
    affinity_map: Option<&str>,
    gen_counter: &mut u64,
) -> Result<InstalledDispatch, NftError> {
    let family = key.family();
    let key_bytes = encode_dispatch_key(key);
    let family_cluster_cidrs = cluster_cidrs_for(config, family);
    let has_cluster_cidrs = !family_cluster_cidrs.is_empty();
    let is_external_local = target.traffic_class == TrafficClass::External
        && rule.external_traffic_policy == TrafficPolicy::Local;

    // Branch 1: External traffic with `externalTrafficPolicy: Local`.
    // * If `loadBalancerSourceRanges` is non-empty, enforce `fw_<suffix>` allowlist FIRST
    //   for ALL sources (including cluster pods!), matching upstream `proxier.go:1381`.
    // * In-cluster pod sources (`cluster_cidrs`) AND host-originated (`fib saddr type local`)
    //   traffic route to `rule.cluster_endpoints` (ignoring `internalTrafficPolicy: Local`!).
    // * External non-cluster non-local traffic routes to local-only `rule.external_endpoints`
    //   without masquerade, or explicit `NF_DROP` if 0 local endpoints exist.
    if is_external_local {
        return queue_install_external_local_dispatch(
            prepare,
            dispatch_inserts,
            table,
            config,
            gen_names,
            key,
            key_bytes,
            target,
            rule,
            affinity_map,
            &family_cluster_cidrs,
            gen_counter,
        );
    }

    // Branch 2: ClusterIP (`Internal`) or `externalTrafficPolicy: Cluster` (`External`).
    let endpoints = rule.endpoints_for(target.traffic_class);
    if endpoints.is_empty() {
        let reject_set = gen_names.reject_set_for(key);
        dispatch_inserts.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: reject_set.to_owned(),
            elems: vec![SetElem {
                key: key_bytes,
                data: SetElemData::None,
            }],
        });
        return Ok(InstalledDispatch::Reject);
    }

    // Fast-path: single-backend ClusterIP VIP with no affinity and no source ranges ->
    // O(1) entry in `@svc_dnat_single_v{4,6}` (pod-aware masquerade handled by `dnat_single_v{4,6}`).
    if matches!(key, DispatchKey::Vip { .. })
        && target.traffic_class == TrafficClass::Internal
        && endpoints.len() == 1
        && rule.session_affinity == SessionAffinity::None
        && target.source_ranges.is_empty()
    {
        if let Some(&only) = endpoints.first() {
            let single_set = gen_names.single_dnat_set_for(family);
            dispatch_inserts.push(NftOp::AddSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: single_set.to_owned(),
                elems: vec![SetElem {
                    key: key_bytes,
                    data: SetElemData::Value(encode_endpoint(only)),
                }],
            });
            return Ok(InstalledDispatch::SingleDnat(only));
        }
    }

    // General path: generation-versioned per-dispatch chain + endpoint map
    // (+ optional allowlist firewall chain `fw_<suffix>` for `loadBalancerSourceRanges`).
    *gen_counter = gen_counter.wrapping_add(1);
    let generation = *gen_counter;
    let class_tag = match target.traffic_class {
        TrafficClass::Internal => "i",
        TrafficClass::External => "e",
    };
    let suffix = format!("{}_{class_tag}_{generation:x}", rule.id.short_id());
    let mark_chain = gen_names.mark_masq_chain_for(family);
    // Exact Kubernetes masquerade semantics:
    // * Internal ClusterIP skips masquerade for pod-CIDR sources (`NonPodViaChain`).
    // * External `Cluster` (NodePort / ExternalIP / LB VIP) ALWAYS marks masquerade for ALL
    //   sources including pod-CIDR sources so return traffic from remote nodes routes back
    //   through the DNAT node!
    let masq_mode = match target.traffic_class {
        TrafficClass::Internal => {
            if has_cluster_cidrs {
                MasqMode::NonPodViaChain(mark_chain)
            } else {
                MasqMode::Never
            }
        }
        TrafficClass::External => {
            if target.masquerade {
                MasqMode::Always(config.tailscale.fwmark_masq_bit)
            } else {
                MasqMode::Never
            }
        }
    };

    let mut extra_chains = Vec::new();
    let mut sets = Vec::new();
    let entry_chain;

    if target.source_ranges.is_empty() {
        entry_chain = format!("svc_{suffix}");
        queue_dnat_chain_with_sets(
            prepare,
            table,
            &entry_chain,
            &suffix,
            family,
            endpoints,
            rule.session_affinity,
            affinity_map,
            masq_mode,
            &mut sets,
        );
    } else {
        // Allowlist firewall chain (`fw_<suffix>`) -> DNAT chain (`dnat_<suffix>`):
        // packets matching ANY CIDR in `loadBalancerSourceRanges` goto `dnat_<suffix>`;
        // packets matching NONE are explicitly DROPPED (`NF_DROP`), never falling through!
        entry_chain = format!("fw_{suffix}");
        let dnat_chain = format!("dnat_{suffix}");
        queue_dnat_chain_with_sets(
            prepare,
            table,
            &dnat_chain,
            &suffix,
            family,
            endpoints,
            rule.session_affinity,
            affinity_map,
            masq_mode,
            &mut sets,
        );
        extra_chains.push(dnat_chain.clone());

        prepare.push(NftOp::AddRegularChain {
            family: NFPROTO_INET,
            table: table.to_owned(),
            name: entry_chain.clone(),
        });
        queue_source_range_allowlist_rules(
            prepare,
            table,
            &entry_chain,
            &dnat_chain,
            family,
            &target.source_ranges,
        );
    }

    let vmap_set = gen_names.vmap_set_for(key);
    dispatch_inserts.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: table.to_owned(),
        set: vmap_set.to_owned(),
        elems: vec![SetElem {
            key: key_bytes,
            data: SetElemData::Verdict {
                code: NFT_GOTO,
                chain: Some(entry_chain.clone()),
            },
        }],
    });

    Ok(InstalledDispatch::Vmap {
        chain: entry_chain,
        extra_chains,
        sets,
        also_in_reject_set: false,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn queue_install_external_local_dispatch(
    prepare: &mut Vec<NftOp>,
    dispatch_inserts: &mut Vec<NftOp>,
    table: &str,
    config: &ProxyConfig,
    gen_names: &GenerationNames,
    key: DispatchKey,
    key_bytes: Vec<u8>,
    target: &DispatchTarget,
    rule: &ServicePortRule,
    affinity_map: Option<&str>,
    family_cluster_cidrs: &[IpCidr],
    gen_counter: &mut u64,
) -> Result<InstalledDispatch, NftError> {
    let family = key.family();
    let has_cluster_cidrs = !family_cluster_cidrs.is_empty();
    let has_cluster_eps = !rule.cluster_endpoints.is_empty();
    let has_local_eps = !rule.external_endpoints.is_empty();

    // Fast path when 0 endpoints exist anywhere in the cluster and no cluster CIDRs need
    // reject-vs-drop differentiation: put directly in `drop_set_for(key)` (`NF_DROP`).
    if !has_cluster_eps && !has_local_eps && !has_cluster_cidrs {
        dispatch_inserts.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.drop_set_for(key).to_owned(),
            elems: vec![SetElem {
                key: key_bytes,
                data: SetElemData::None,
            }],
        });
        return Ok(InstalledDispatch::Drop);
    }

    *gen_counter = gen_counter.wrapping_add(1);
    let suffix = format!("{}_l_{:x}", rule.id.short_id(), *gen_counter);
    let split_chain = format!("svc_{suffix}");
    let mark_chain = gen_names.mark_masq_chain_for(family);
    let mut extra_chains = Vec::new();
    let mut sets = Vec::new();
    let mut also_in_reject_set = false;

    // Cluster-wide endpoints chain (`cls_<suffix>`) used by in-cluster pod sources
    // (`saddr` in `cluster_cidrs`) AND host-originated (`fib saddr type local`) traffic,
    // regardless of `internalTrafficPolicy: Local`!
    let cls_chain = if has_cluster_eps {
        let name = format!("cls_{suffix}");
        let cls_suffix = format!("c_{suffix}");
        let cls_masq = if has_cluster_cidrs {
            MasqMode::NonPodViaChain(mark_chain)
        } else {
            MasqMode::Always(config.tailscale.fwmark_masq_bit)
        };
        queue_dnat_chain_with_sets(
            prepare,
            table,
            &name,
            &cls_suffix,
            family,
            &rule.cluster_endpoints,
            rule.session_affinity,
            affinity_map,
            cls_masq,
            &mut sets,
        );
        Some(name)
    } else {
        also_in_reject_set = true;
        None
    };

    // Node-local endpoints chain (`ext_<suffix>`) used by external non-cluster non-local
    // traffic (no masquerade so client source IP is preserved!).
    let ext_chain = if has_local_eps {
        let name = format!("ext_{suffix}");
        let ext_suffix = format!("e_{suffix}");
        queue_dnat_chain_with_sets(
            prepare,
            table,
            &name,
            &ext_suffix,
            family,
            &rule.external_endpoints,
            rule.session_affinity,
            affinity_map,
            MasqMode::Never,
            &mut sets,
        );
        Some(name)
    } else {
        None
    };

    // Split chain (`svc_<suffix>`):
    // 1. In-cluster pod sources (`saddr` in `cluster_cidrs`) -> `cls_<suffix>` (or `NFT_RETURN` to reject set).
    // 2. Host-originated sources (`fib saddr type == RTN_LOCAL`) -> `cls_<suffix>` (or `NFT_RETURN` to reject set).
    // 3. External non-cluster non-local sources -> `ext_<suffix>` (or `NF_DROP` if 0 local endpoints).
    prepare.push(NftOp::AddRegularChain {
        family: NFPROTO_INET,
        table: table.to_owned(),
        name: split_chain.clone(),
    });

    let cluster_verdict = match &cls_chain {
        Some(target_chain) => NftExpr::ImmediateVerdict {
            code: NFT_GOTO,
            chain: Some(target_chain.clone()),
        },
        None => NftExpr::ImmediateVerdict {
            code: NFT_RETURN,
            chain: None,
        },
    };

    for &cidr in family_cluster_cidrs {
        if let Some(mut exprs) = build_saddr_cidr_match_exprs(family, cidr, NFT_CMP_EQ) {
            exprs.push(cluster_verdict.clone());
            prepare.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: split_chain.clone(),
                exprs,
            });
        }
    }

    // Host-originated traffic (`fib saddr type == RTN_LOCAL`) -> cluster endpoints.
    prepare.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: split_chain.clone(),
        exprs: vec![
            NftExpr::Fib {
                dreg: NFT_REG_1,
                result: NFT_FIB_RESULT_ADDRTYPE,
                flags: NFTA_FIB_F_SADDR,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: NFT_CMP_EQ,
                data: u32::from(RTN_LOCAL).to_ne_bytes().to_vec(),
            },
            cluster_verdict,
        ],
    });

    match &ext_chain {
        Some(target_ext) => {
            prepare.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: split_chain.clone(),
                exprs: vec![NftExpr::ImmediateVerdict {
                    code: NFT_GOTO,
                    chain: Some(target_ext.clone()),
                }],
            });
        }
        None => {
            prepare.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: split_chain.clone(),
                exprs: vec![
                    NftExpr::Counter,
                    NftExpr::ImmediateVerdict {
                        code: NF_DROP,
                        chain: None,
                    },
                ],
            });
        }
    }

    // Enforce `loadBalancerSourceRanges` VIP firewall chain (`fw_<suffix>`) FIRST for ALL
    // sources (including cluster pods!), matching upstream `pkg/proxy/nftables/proxier.go:1381`.
    // Only packets passing the allowlist goto `split_chain` (`svc_<suffix>`).
    let entry_chain = if target.source_ranges.is_empty() {
        if let Some(c) = cls_chain {
            extra_chains.push(c);
        }
        if let Some(e) = ext_chain {
            extra_chains.push(e);
        }
        split_chain
    } else {
        let fw_chain = format!("fw_{suffix}");
        prepare.push(NftOp::AddRegularChain {
            family: NFPROTO_INET,
            table: table.to_owned(),
            name: fw_chain.clone(),
        });
        queue_source_range_allowlist_rules(
            prepare,
            table,
            &fw_chain,
            &split_chain,
            family,
            &target.source_ranges,
        );
        // Deletion order: `fw_*` (entry_chain) -> `svc_*` (split_chain) -> `cls_*` / `ext_*`.
        extra_chains.push(split_chain);
        if let Some(c) = cls_chain {
            extra_chains.push(c);
        }
        if let Some(e) = ext_chain {
            extra_chains.push(e);
        }
        fw_chain
    };

    if also_in_reject_set {
        dispatch_inserts.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.reject_set_for(key).to_owned(),
            elems: vec![SetElem {
                key: key_bytes.clone(),
                data: SetElemData::None,
            }],
        });
    }

    dispatch_inserts.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: table.to_owned(),
        set: gen_names.vmap_set_for(key).to_owned(),
        elems: vec![SetElem {
            key: key_bytes,
            data: SetElemData::Verdict {
                code: NFT_GOTO,
                chain: Some(entry_chain.clone()),
            },
        }],
    });

    Ok(InstalledDispatch::Vmap {
        chain: entry_chain,
        extra_chains,
        sets,
        also_in_reject_set,
    })
}

fn collect_affected_dispatch_keys(
    diff: &ProxyDiff,
    target_state: &ProxyState,
) -> BTreeSet<DispatchKey> {
    let touched_services: BTreeSet<&ServicePortId> = diff
        .updated_services
        .iter()
        .map(|u| &u.id)
        .chain(diff.deleted_services.iter())
        .chain(diff.added_services.iter().map(|s| &s.id))
        .collect();

    let mut affected_keys: BTreeSet<DispatchKey> = BTreeSet::new();
    for ch in &diff.dispatch_changes {
        match ch {
            DispatchChange::Upsert { key, .. } | DispatchChange::Remove { key } => {
                affected_keys.insert(*key);
            }
        }
    }
    for (key, target) in target_state
        .dispatch_v4
        .iter()
        .chain(target_state.dispatch_v6.iter())
    {
        if touched_services.contains(&target.service) {
            affected_keys.insert(*key);
        }
    }
    affected_keys
}

fn allocate_disjoint_affinity_map_name(
    preferred: String,
    old_name: Option<&str>,
    pending_cleanup: &PendingCleanup,
    staged_cleanup: &PendingCleanup,
    gen_counter: &mut u64,
) -> String {
    let is_reserved = |candidate: &str| {
        old_name == Some(candidate)
            || pending_cleanup.contains_set(candidate)
            || staged_cleanup.contains_set(candidate)
    };
    if !is_reserved(&preferred) {
        return preferred;
    }
    loop {
        *gen_counter = gen_counter.wrapping_add(1);
        let candidate = format!("{preferred}_{:x}", *gen_counter);
        if !is_reserved(&candidate) {
            return candidate;
        }
    }
}

fn reconcile_affinity_maps(
    staged: &mut StagedPlan,
    table: &str,
    diff: &ProxyDiff,
    pending_cleanup: &PendingCleanup,
    next_tracker: &mut InstalledTracker,
) -> Vec<NftOp> {
    let mut flushes = Vec::new();
    for id in &diff.deleted_services {
        if let Some(old_aff) = next_tracker.affinity_maps.remove(id) {
            // P2.1: push into `cleanup` so `DeleteSet(aff_*)` is ALWAYS emitted
            // strictly AFTER `FlushChain` and `DeleteChain` of all chains referencing it!
            staged.push_cleanup_set(table, old_aff.set_name);
        }
    }
    for upd in &diff.updated_services {
        if upd.affinity_changed {
            let old_aff = next_tracker.affinity_maps.remove(&upd.id);
            let old_name = old_aff.as_ref().map(|a| a.set_name.clone());
            if let Some(old) = old_aff {
                staged.push_cleanup_set(table, old.set_name);
            }
            if let SessionAffinity::ClientIp { timeout_seconds } = upd.new.session_affinity {
                // Allocate a non-colliding set name disjoint from BOTH any live replaced map
                // AND any retired affinity map still queued in `pending_cleanup` (e.g. after
                // a lost cleanup ACK), so pending cleanup NEVER deletes the newly active map!
                let base_name = stable_affinity_map_name(&upd.id);
                let aff_name = allocate_disjoint_affinity_map_name(
                    base_name,
                    old_name.as_deref(),
                    pending_cleanup,
                    &staged.cleanup,
                    &mut next_tracker.gen_counter,
                );
                queue_add_affinity_map(
                    &mut staged.prepare,
                    table,
                    &aff_name,
                    upd.id.family,
                    timeout_seconds,
                );
                next_tracker.affinity_maps.insert(
                    upd.id.clone(),
                    InstalledAffinityMap {
                        set_name: aff_name,
                        timeout_seconds,
                    },
                );
            }
            continue;
        }

        // Affinity config unchanged: preserve `aff_<short_id>` across endpoint additions and
        // unrelated updates, BUT flush stale entries when any backend endpoint is retired!
        // Linux `NFT_DYNSET_OP_UPDATE` refreshes expiry without replacing an existing hash-set
        // element's map value (`nft_set_hash.c:139`, `nft_dynset.c:94`), so flushing clears
        // retired backends immediately and lets clients re-bind to a surviving backend.
        if matches!(upd.new.session_affinity, SessionAffinity::ClientIp { .. }) {
            let endpoint_removed = !upd.removed_internal_endpoints.is_empty()
                || !upd.removed_external_endpoints.is_empty()
                || upd
                    .old
                    .cluster_endpoints
                    .iter()
                    .any(|ep| !upd.new.cluster_endpoints.contains(ep));
            if endpoint_removed {
                if let Some(existing) = next_tracker.affinity_maps.get(&upd.id) {
                    flushes.push(NftOp::FlushSet {
                        family: NFPROTO_INET,
                        table: table.to_owned(),
                        set: existing.set_name.clone(),
                    });
                }
            }
        }
    }
    for svc in &diff.added_services {
        if let SessionAffinity::ClientIp { timeout_seconds } = svc.session_affinity {
            if !next_tracker.affinity_maps.contains_key(&svc.id) {
                let sync_gen = next_tracker.active_gen.as_ref().map_or(0, |g| g.sync_gen);
                let preferred = generation_affinity_map_name(&svc.id, sync_gen);
                let aff_name = allocate_disjoint_affinity_map_name(
                    preferred,
                    None,
                    pending_cleanup,
                    &staged.cleanup,
                    &mut next_tracker.gen_counter,
                );
                queue_add_affinity_map(
                    &mut staged.prepare,
                    table,
                    &aff_name,
                    svc.id.family,
                    timeout_seconds,
                );
                next_tracker.affinity_maps.insert(
                    svc.id.clone(),
                    InstalledAffinityMap {
                        set_name: aff_name,
                        timeout_seconds,
                    },
                );
            }
        }
    }
    flushes
}

fn stable_affinity_map_name(id: &ServicePortId) -> String {
    format!("aff_{}", id.short_id())
}

fn generation_affinity_map_name(id: &ServicePortId, sync_gen: u64) -> String {
    let base = stable_affinity_map_name(id);
    generation_object_name(&base, sync_gen)
}

fn queue_add_affinity_map(
    ops: &mut Vec<NftOp>,
    table: &str,
    name: &str,
    family: IpFamily,
    timeout_seconds: u32,
) {
    let (addr_type, addr_len, data_type, data_len) = match family {
        IpFamily::V4 => (TYPE_IPADDR, 4, DATA_TYPE_ENDPOINT_V4, 8),
        IpFamily::V6 => (TYPE_IP6ADDR, 16, DATA_TYPE_ENDPOINT_V6, 20),
    };
    let timeout_ms = u64::from(timeout_seconds).saturating_mul(1_000);
    ops.push(NftOp::AddSet {
        family: NFPROTO_INET,
        table: table.to_owned(),
        spec: SetSpec {
            name: name.to_owned(),
            flags: NFT_SET_MAP | NFT_SET_TIMEOUT | NFT_SET_EVAL,
            key_type: addr_type,
            key_len: addr_len,
            data_type: Some(data_type),
            data_len: Some(data_len),
            timeout_ms: Some(timeout_ms),
            gc_interval_ms: Some(60_000),
        },
    });
}

#[allow(clippy::too_many_arguments)]
fn queue_dnat_chain_with_sets(
    ops: &mut Vec<NftOp>,
    table: &str,
    chain_name: &str,
    set_suffix: &str,
    family: IpFamily,
    endpoints: &[BackendEndpoint],
    session_affinity: SessionAffinity,
    affinity_map: Option<&str>,
    masq_mode: MasqMode<'_>,
    created_sets: &mut Vec<String>,
) {
    let ep_map_name = format!("ep_{set_suffix}");
    let (data_type, data_len) = match family {
        IpFamily::V4 => (DATA_TYPE_ENDPOINT_V4, 8),
        IpFamily::V6 => (DATA_TYPE_ENDPOINT_V6, 20),
    };

    ops.push(NftOp::AddSet {
        family: NFPROTO_INET,
        table: table.to_owned(),
        spec: SetSpec {
            name: ep_map_name.clone(),
            flags: NFT_SET_MAP,
            key_type: TYPE_INTEGER,
            key_len: 4,
            data_type: Some(data_type),
            data_len: Some(data_len),
            timeout_ms: None,
            gc_interval_ms: None,
        },
    });
    created_sets.push(ep_map_name.clone());

    let mut elems = Vec::with_capacity(endpoints.len());
    for (idx, &ep) in endpoints.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        elems.push(SetElem {
            key: idx_u32.to_ne_bytes().to_vec(),
            data: SetElemData::Value(encode_endpoint(ep)),
        });
    }
    ops.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: table.to_owned(),
        set: ep_map_name.clone(),
        elems,
    });

    let active_ep_set = if let (SessionAffinity::ClientIp { timeout_seconds }, Some(aff_name)) =
        (session_affinity, affinity_map)
    {
        let valid_name = queue_active_ep_valid_set(
            ops,
            table,
            set_suffix,
            data_type,
            data_len,
            endpoints,
            created_sets,
        );
        Some((
            aff_name,
            valid_name,
            u64::from(timeout_seconds).saturating_mul(1_000),
        ))
    } else {
        None
    };

    ops.push(NftOp::AddRegularChain {
        family: NFPROTO_INET,
        table: table.to_owned(),
        name: chain_name.to_owned(),
    });

    let inline_mark = match masq_mode {
        MasqMode::Never => None,
        MasqMode::Always(bits) => Some(bits),
        MasqMode::NonPodViaChain(mark_chain) => {
            ops.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: chain_name.to_owned(),
                exprs: vec![NftExpr::ImmediateVerdict {
                    code: NFT_JUMP,
                    chain: Some(mark_chain.to_owned()),
                }],
            });
            None
        }
    };

    let modulus = u32::try_from(endpoints.len()).unwrap_or(1);
    if let Some((aff_name, valid_set, timeout_ms)) = active_ep_set {
        // Rule 1: sticky ClientIP hit on a still-active backend -> refresh timeout via
        // `dynset update`, then DNAT! Stale backends miss `valid_set` and fall through.
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: chain_name.to_owned(),
            exprs: build_affinity_lookup_dnat_rule(
                family,
                aff_name,
                &valid_set,
                timeout_ms,
                inline_mark,
            ),
        });
        // Rule 2: sticky miss -> select via numgen, record in dynamic timeout map, DNAT!
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: chain_name.to_owned(),
            exprs: build_multi_dnat_rule(
                family,
                &ep_map_name,
                modulus,
                inline_mark,
                Some((aff_name, timeout_ms)),
            ),
        });
    } else {
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: chain_name.to_owned(),
            exprs: build_multi_dnat_rule(family, &ep_map_name, modulus, inline_mark, None),
        });
    }
}

fn queue_active_ep_valid_set(
    ops: &mut Vec<NftOp>,
    table: &str,
    set_suffix: &str,
    data_type: u32,
    data_len: u32,
    endpoints: &[BackendEndpoint],
    created_sets: &mut Vec<String>,
) -> String {
    let valid_name = format!("epv_{set_suffix}");
    ops.push(NftOp::AddSet {
        family: NFPROTO_INET,
        table: table.to_owned(),
        spec: SetSpec {
            name: valid_name.clone(),
            flags: 0,
            key_type: data_type,
            key_len: data_len,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
    });
    created_sets.push(valid_name.clone());
    let valid_elems = endpoints
        .iter()
        .map(|&ep| SetElem {
            key: encode_endpoint(ep),
            data: SetElemData::None,
        })
        .collect();
    ops.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: table.to_owned(),
        set: valid_name.clone(),
        elems: valid_elems,
    });
    valid_name
}

fn queue_remove_dispatch_staged(
    cutover_deletes: &mut Vec<NftOp>,
    staged: &mut StagedPlan,
    table: &str,
    gen_names: &GenerationNames,
    key: DispatchKey,
    prev: &InstalledDispatch,
) {
    let key_bytes = encode_dispatch_key(key);
    match prev {
        InstalledDispatch::Reject => {
            cutover_deletes.push(NftOp::DeleteSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.reject_set_for(key).to_owned(),
                keys: vec![key_bytes],
            });
        }
        InstalledDispatch::Drop => {
            cutover_deletes.push(NftOp::DeleteSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.drop_set_for(key).to_owned(),
                keys: vec![key_bytes],
            });
        }
        InstalledDispatch::SingleDnat(_) => {
            cutover_deletes.push(NftOp::DeleteSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.single_dnat_set_for(key.family()).to_owned(),
                keys: vec![key_bytes],
            });
        }
        InstalledDispatch::Vmap {
            chain,
            extra_chains,
            sets,
            also_in_reject_set,
        } => {
            cutover_deletes.push(NftOp::DeleteSetElems {
                family: NFPROTO_INET,
                table: table.to_owned(),
                set: gen_names.vmap_set_for(key).to_owned(),
                keys: vec![key_bytes.clone()],
            });
            if *also_in_reject_set {
                cutover_deletes.push(NftOp::DeleteSetElems {
                    family: NFPROTO_INET,
                    table: table.to_owned(),
                    set: gen_names.reject_set_for(key).to_owned(),
                    keys: vec![key_bytes],
                });
            }
            // P2.1: flush ALL retired chains first, then delete ALL retired chains,
            // and ONLY THEN delete ALL retired sets (including `aff_*`, `ep_*`, `epv_*`)!
            staged.push_cleanup_chain(table, chain.clone());
            for extra in extra_chains {
                staged.push_cleanup_chain(table, extra.clone());
            }
            for set_name in sets {
                staged.push_cleanup_set(table, set_name.clone());
            }
        }
    }
}

fn nodeport_scope_is_guaranteed_superset(
    old: &NodePortAddrScope,
    new: &NodePortAddrScope,
    family: IpFamily,
) -> bool {
    match (old, new) {
        (
            NodePortAddrScope::AllLocal {
                exclude_cgnat: old_excl,
                cgnat_v4: old_v4,
                cgnat_v6: old_v6,
            },
            NodePortAddrScope::AllLocal {
                exclude_cgnat: new_excl,
                cgnat_v4: new_v4,
                cgnat_v6: new_v6,
            },
        ) => {
            if !*new_excl {
                true
            } else if !*old_excl {
                false
            } else {
                match family {
                    IpFamily::V4 => old_v4 == new_v4,
                    IpFamily::V6 => old_v6 == new_v6,
                }
            }
        }
        (NodePortAddrScope::Explicit(old_addrs), NodePortAddrScope::Explicit(new_addrs)) => {
            old_addrs.iter().all(|ip| {
                let family_matches = matches!(
                    (family, ip),
                    (IpFamily::V4, IpAddr::V4(_)) | (IpFamily::V6, IpAddr::V6(_))
                );
                !family_matches || new_addrs.contains(ip)
            })
        }
        (NodePortAddrScope::AllLocal { .. }, NodePortAddrScope::Explicit(_))
        | (NodePortAddrScope::Explicit(_), NodePortAddrScope::AllLocal { .. }) => false,
    }
}

fn nodeport_scope_could_include_ip(
    scope: &NodePortAddrScope,
    family: IpFamily,
    ip: IpAddr,
) -> bool {
    if IpFamily::of_ip(ip) != family {
        return false;
    }
    match scope {
        NodePortAddrScope::Explicit(addrs) => addrs.contains(&ip),
        NodePortAddrScope::AllLocal {
            exclude_cgnat,
            cgnat_v4,
            cgnat_v6,
        } => {
            if ip.is_unspecified() || ip.is_multicast() {
                return false;
            }
            if *exclude_cgnat {
                match ip {
                    IpAddr::V4(v4) if cgnat_v4.contains(v4) => return false,
                    IpAddr::V6(v6) if cgnat_v6.contains(v6) => return false,
                    _ => {}
                }
            }
            true
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn collect_stale_udp_route_evictions(
    active_prev_routes: &ExposedUdpRouteMap,
    prev_cluster_cidrs: &[IpCidr],
    retained_exposed: &RetainedExposedUdpRouteMap,
    prev_dispatch: &BTreeMap<DispatchKey, InstalledDispatch>,
    next_dispatch: &BTreeMap<DispatchKey, InstalledDispatch>,
    active_routes: &ExposedUdpRouteMap,
    serving_routes: &ExposedUdpRouteMap,
    next_cluster_cidrs: &[IpCidr],
    out: &mut BTreeMap<PendingConcreteUdpEvictionKey, UdpRouteExposure>,
    np_intents: &mut BTreeMap<PendingNodePortUdpEvictionKey, UdpRouteExposure>,
) {
    let mut active_by_key: BTreeMap<(UdpFrontendKey, BackendEndpoint), UdpRouteExposure> =
        BTreeMap::new();
    let mut active_np_scopes: BTreeMap<(UdpFrontendKey, BackendEndpoint), &NodePortAddrScope> =
        BTreeMap::new();
    // RC16FC-07-R5-2: a still-serving pair survives whatever the selection.
    for (route_key, exposure) in active_routes.iter().chain(serving_routes) {
        let pair = (route_key.frontend.key(), route_key.backend);
        active_by_key
            .entry(pair)
            .and_modify(|cur| cur.union_in_place(exposure))
            .or_insert_with(|| exposure.clone());
        if let ExposedUdpFrontend::NodePort { scope, .. } = &route_key.frontend {
            active_np_scopes.insert(pair, scope);
        }
    }

    let prev_active_nat_vips = active_nat_udp_vips(prev_dispatch);
    let next_active_nat_vips = active_nat_udp_vips(next_dispatch);
    let newly_shadowing_vips: Vec<(IpAddr, u16)> = next_active_nat_vips
        .iter()
        .copied()
        .filter(|vp| !prev_active_nat_vips.contains(vp))
        .collect();
    let all_next_nat_vips: Vec<(IpAddr, u16)> = next_active_nat_vips.into_iter().collect();

    let prev_cidrs_vec = prev_cluster_cidrs.to_vec();
    let empty_excluded_vips: &[IpAddr] = &[];
    let candidates = active_prev_routes
        .iter()
        .map(|(rk, exp)| (rk, exp, prev_cidrs_vec.as_slice(), None))
        .chain(retained_exposed.iter().map(|(rk, exp)| {
            (
                &rk.route,
                exp,
                rk.cluster_cidrs.as_slice(),
                Some(rk.excluded_vips.as_slice()),
            )
        }));

    for (route_key, old_exposure, snap_cidrs, retained_excluded_vips) in candidates {
        let pair = (route_key.frontend.key(), route_key.backend);
        let active_exposure = active_by_key.get(&pair);

        match &route_key.frontend {
            ExposedUdpFrontend::IpPort { vip, port } => {
                let family = IpFamily::of_ip(*vip);
                if old_exposure.may_have_retired_relative_to(
                    active_exposure,
                    family,
                    snap_cidrs,
                    next_cluster_cidrs,
                    false,
                ) {
                    insert_concrete_udp_eviction(
                        out,
                        PendingConcreteUdpEvictionKey::exact(
                            UdpConntrackTuple {
                                service_ip: *vip,
                                service_port: *port,
                                backend_ip: route_key.backend.ip,
                                backend_port: route_key.backend.port,
                            },
                            snap_cidrs.to_vec(),
                            ExactDstLocalCheck::Confirmed,
                            RetiredLocalSourceSnapshot::default(),
                        ),
                        old_exposure.clone(),
                    );
                }
            }
            ExposedUdpFrontend::UnshadowedNodePortIp {
                vip,
                port,
                require_dst_local,
            } => {
                let family = IpFamily::of_ip(*vip);
                if old_exposure.may_have_retired_relative_to(
                    active_exposure,
                    family,
                    snap_cidrs,
                    next_cluster_cidrs,
                    false,
                ) {
                    insert_concrete_udp_eviction(
                        out,
                        PendingConcreteUdpEvictionKey::exact(
                            UdpConntrackTuple {
                                service_ip: *vip,
                                service_port: *port,
                                backend_ip: route_key.backend.ip,
                                backend_port: route_key.backend.port,
                            },
                            snap_cidrs.to_vec(),
                            if *require_dst_local {
                                ExactDstLocalCheck::RequireLocal
                            } else {
                                ExactDstLocalCheck::Confirmed
                            },
                            RetiredLocalSourceSnapshot::default(),
                        ),
                        old_exposure.clone(),
                    );
                }
            }
            ExposedUdpFrontend::NodePort {
                family,
                port,
                scope: old_scope,
            } => {
                let scope_narrowed = active_np_scopes.get(&pair).is_none_or(|new_scope| {
                    !nodeport_scope_is_guaranteed_superset(old_scope, new_scope, *family)
                });
                if scope_narrowed
                    || old_exposure.may_have_retired_relative_to(
                        active_exposure,
                        *family,
                        snap_cidrs,
                        next_cluster_cidrs,
                        false,
                    )
                {
                    let excluded_vips: Vec<IpAddr> =
                        if let Some(retained_excl) = retained_excluded_vips {
                            retained_excl.to_vec()
                        } else {
                            prev_active_nat_vips
                                .iter()
                                .filter_map(|&(vip_ip, vip_port)| {
                                    (vip_port == *port && IpFamily::of_ip(vip_ip) == *family)
                                        .then_some(vip_ip)
                                })
                                .collect()
                        };
                    insert_nodeport_udp_eviction(
                        np_intents,
                        PendingNodePortUdpEvictionKey {
                            family: *family,
                            node_port: *port,
                            backend_ip: route_key.backend.ip,
                            backend_port: route_key.backend.port,
                            scope: old_scope.clone(),
                            cluster_cidrs: snap_cidrs.to_vec(),
                            excluded_vips,
                            addrs_expanded: false,
                            routes_expanded: false,
                            routes_snapshot: None,
                            addrs_snapshot: None,
                        },
                        old_exposure.clone(),
                    );
                }

                // Whenever a UDP VIP `(vip_ip, vip_port)` is newly installed (or was exposed
                // during recovery without already shadowing this retained NodePort) and shadows
                // this NodePort at `(vip_ip, vip_port)`, enqueue a concrete eviction for
                // `(vip_ip, vip_port) -> old_np_backend` with the old NodePort's exposure
                // (guarded by `RequireLocal` for `AllLocal` scopes so nonlocal VIPs never
                // trigger spurious evictions!); pre-send revalidation automatically skips any
                // backend/origin that the new VIP itself also serves!
                let (shadowing_vips, already_shadowed) =
                    if let Some(retained_excl) = retained_excluded_vips {
                        (all_next_nat_vips.as_slice(), retained_excl)
                    } else {
                        (newly_shadowing_vips.as_slice(), empty_excluded_vips)
                    };
                for &(vip_ip, vip_port) in shadowing_vips {
                    if vip_port == *port
                        && already_shadowed.binary_search(&vip_ip).is_err()
                        && nodeport_scope_could_include_ip(old_scope, *family, vip_ip)
                    {
                        insert_concrete_udp_eviction(
                            out,
                            PendingConcreteUdpEvictionKey::exact(
                                UdpConntrackTuple {
                                    service_ip: vip_ip,
                                    service_port: vip_port,
                                    backend_ip: route_key.backend.ip,
                                    backend_port: route_key.backend.port,
                                },
                                snap_cidrs.to_vec(),
                                if matches!(old_scope, NodePortAddrScope::AllLocal { .. }) {
                                    ExactDstLocalCheck::RequireLocal
                                } else {
                                    ExactDstLocalCheck::Confirmed
                                },
                                RetiredLocalSourceSnapshot::default(),
                            ),
                            old_exposure.clone(),
                        );
                    }
                }
            }
        }
    }
}

fn snapshot_nodeport_addr_scope(config: &ProxyConfig) -> NodePortAddrScope {
    if config.node_port_addresses.is_empty() {
        NodePortAddrScope::AllLocal {
            exclude_cgnat: config.tailscale.exclude_cgnat_from_nodeport,
            cgnat_v4: config.tailscale.cgnat_v4,
            cgnat_v6: config.tailscale.cgnat_v6,
        }
    } else {
        let (v4, v6) = effective_node_port_addrs(config);
        let addrs: Vec<IpAddr> = v4
            .into_iter()
            .map(IpAddr::V4)
            .chain(v6.into_iter().map(IpAddr::V6))
            .collect();
        NodePortAddrScope::Explicit(addrs)
    }
}

fn queue_hairpin_diff(
    ops: &mut Vec<NftOp>,
    table: &str,
    gen_names: &GenerationNames,
    diff: &ProxyDiff,
    next_tracker: &mut InstalledTracker,
) {
    if !diff.hairpin_v4_added.is_empty() {
        let elems: Vec<SetElem> = diff
            .hairpin_v4_added
            .iter()
            .map(|&ip| {
                next_tracker.hairpin_v4.insert(ip);
                SetElem {
                    key: encode_hairpin_v4(ip).to_vec(),
                    data: SetElemData::None,
                }
            })
            .collect();
        ops.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v4.clone(),
            elems,
        });
    }
    if !diff.hairpin_v4_removed.is_empty() {
        let keys: Vec<Vec<u8>> = diff
            .hairpin_v4_removed
            .iter()
            .map(|&ip| {
                next_tracker.hairpin_v4.remove(&ip);
                encode_hairpin_v4(ip).to_vec()
            })
            .collect();
        ops.push(NftOp::DeleteSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v4.clone(),
            keys,
        });
    }
    if !diff.hairpin_v6_added.is_empty() {
        let elems: Vec<SetElem> = diff
            .hairpin_v6_added
            .iter()
            .map(|&ip| {
                next_tracker.hairpin_v6.insert(ip);
                SetElem {
                    key: encode_hairpin_v6(ip).to_vec(),
                    data: SetElemData::None,
                }
            })
            .collect();
        ops.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v6.clone(),
            elems,
        });
    }
    if !diff.hairpin_v6_removed.is_empty() {
        let keys: Vec<Vec<u8>> = diff
            .hairpin_v6_removed
            .iter()
            .map(|&ip| {
                next_tracker.hairpin_v6.remove(&ip);
                encode_hairpin_v6(ip).to_vec()
            })
            .collect();
        ops.push(NftOp::DeleteSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v6.clone(),
            keys,
        });
    }
}

fn queue_hairpin_adds(
    ops: &mut Vec<NftOp>,
    table: &str,
    gen_names: &GenerationNames,
    v4: &BTreeSet<Ipv4Addr>,
    v6: &BTreeSet<Ipv6Addr>,
) {
    if !v4.is_empty() {
        let elems = v4
            .iter()
            .map(|&ip| SetElem {
                key: encode_hairpin_v4(ip).to_vec(),
                data: SetElemData::None,
            })
            .collect();
        ops.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v4.clone(),
            elems,
        });
    }
    if !v6.is_empty() {
        let elems = v6
            .iter()
            .map(|&ip| SetElem {
                key: encode_hairpin_v6(ip).to_vec(),
                data: SetElemData::None,
            })
            .collect();
        ops.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: table.to_owned(),
            set: gen_names.hairpin_v6.clone(),
            elems,
        });
    }
}

#[allow(clippy::too_many_lines)]
fn base_set_specs(gen_names: &GenerationNames) -> [SetSpec; 18] {
    [
        SetSpec {
            name: gen_names.svc_dnat_single_v4.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_SVC_V4,
            key_len: 12,
            data_type: Some(DATA_TYPE_ENDPOINT_V4),
            data_len: Some(8),
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_dnat_single_v6.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_SVC_V6,
            key_len: 24,
            data_type: Some(DATA_TYPE_ENDPOINT_V6),
            data_len: Some(20),
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_vmap_v4.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_SVC_V4,
            key_len: 12,
            data_type: Some(NFT_DATA_VERDICT),
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_vmap_v6.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_SVC_V6,
            key_len: 24,
            data_type: Some(NFT_DATA_VERDICT),
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_reject_v4.clone(),
            flags: 0,
            key_type: KEY_TYPE_SVC_V4,
            key_len: 12,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_reject_v6.clone(),
            flags: 0,
            key_type: KEY_TYPE_SVC_V6,
            key_len: 24,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_drop_v4.clone(),
            flags: 0,
            key_type: KEY_TYPE_SVC_V4,
            key_len: 12,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.svc_drop_v6.clone(),
            flags: 0,
            key_type: KEY_TYPE_SVC_V6,
            key_len: 24,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_vmap_v4.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: Some(NFT_DATA_VERDICT),
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_vmap_v6.clone(),
            flags: NFT_SET_MAP,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: Some(NFT_DATA_VERDICT),
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_reject_v4.clone(),
            flags: 0,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_reject_v6.clone(),
            flags: 0,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_drop_v4.clone(),
            flags: 0,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_drop_v6.clone(),
            flags: 0,
            key_type: KEY_TYPE_NODEPORT,
            key_len: 8,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_addrs_v4.clone(),
            flags: 0,
            key_type: TYPE_IPADDR,
            key_len: 4,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.nodeport_addrs_v6.clone(),
            flags: 0,
            key_type: TYPE_IP6ADDR,
            key_len: 16,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.hairpin_v4.clone(),
            flags: 0,
            key_type: KEY_TYPE_HAIRPIN_V4,
            key_len: 8,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
        SetSpec {
            name: gen_names.hairpin_v6.clone(),
            flags: 0,
            key_type: KEY_TYPE_HAIRPIN_V6,
            key_len: 32,
            data_type: None,
            data_len: None,
            timeout_ms: None,
            gc_interval_ms: None,
        },
    ]
}

fn queue_mark_masq_helper_chain(
    ops: &mut Vec<NftOp>,
    table: &str,
    chain: &str,
    family: IpFamily,
    cluster_cidrs: &[IpCidr],
    mark: u32,
) {
    ops.push(NftOp::AddRegularChain {
        family: NFPROTO_INET,
        table: table.to_owned(),
        name: chain.to_owned(),
    });
    // Skip setting `0x4000` when source IP is inside configured `cluster_cidrs` (`pod_cidrs`)
    // so ordinary pod-to-pod ClusterIP traffic preserves the client pod's real source IP!
    for &cidr in cluster_cidrs {
        if let Some(mut exprs) = build_saddr_cidr_match_exprs(family, cidr, NFT_CMP_EQ) {
            exprs.push(NftExpr::ImmediateVerdict {
                code: NFT_RETURN,
                chain: None,
            });
            ops.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: chain.to_owned(),
                exprs,
            });
        }
    }
    let mut mark_exprs = Vec::with_capacity(4);
    push_bitwise_or_mark(&mut mark_exprs, NFT_REG_1, mark);
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: chain.to_owned(),
        exprs: mark_exprs,
    });
}

fn queue_single_dnat_helper_chain(
    ops: &mut Vec<NftOp>,
    table: &str,
    gen_names: &GenerationNames,
    family: IpFamily,
    has_cluster_cidrs: bool,
) {
    let chain = match family {
        IpFamily::V4 => &gen_names.dnat_single_v4,
        IpFamily::V6 => &gen_names.dnat_single_v6,
    };
    ops.push(NftOp::AddRegularChain {
        family: NFPROTO_INET,
        table: table.to_owned(),
        name: chain.clone(),
    });
    if has_cluster_cidrs {
        let mark_chain = gen_names.mark_masq_chain_for(family);
        ops.push(NftOp::AddRule {
            family: NFPROTO_INET,
            table: table.to_owned(),
            chain: chain.clone(),
            exprs: vec![NftExpr::ImmediateVerdict {
                code: NFT_JUMP,
                chain: Some(mark_chain.to_owned()),
            }],
        });
    }
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: chain.clone(),
        exprs: build_vip_single_dnat_rule(family, gen_names, None),
    });
}

fn push_nfproto_match(exprs: &mut Vec<NftExpr>, family: IpFamily) {
    let nfproto = match family {
        IpFamily::V4 => NFPROTO_IPV4,
        IpFamily::V6 => NFPROTO_IPV6,
    };
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_NFPROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![nfproto],
    });
}

fn push_vip_key_load(exprs: &mut Vec<NftExpr>, family: IpFamily) {
    push_nfproto_match(exprs, family);
    match family {
        IpFamily::V4 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_L4PROTO,
                dreg: NFT_REG32_01,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 2,
                len: 2,
                dreg: NFT_REG32_02,
            });
        }
        IpFamily::V6 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 24,
                len: 16,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_L4PROTO,
                dreg: NFT_REG32_04,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 2,
                len: 2,
                dreg: NFT_REG32_05,
            });
        }
    }
}

fn push_nodeport_match_prefix(
    exprs: &mut Vec<NftExpr>,
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
) -> Result<(), NftError> {
    push_nfproto_match(exprs, family);
    // Exclude Tailscale incoming interface (`iifname != tailscale0`) AND CGNAT/ULA
    // destination addresses from NodePort interception!
    if tailscale.exclude_cgnat_from_nodeport {
        exprs.push(NftExpr::MetaLoad {
            key: NFT_META_IIFNAME,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: encode_ifname16(&tailscale.interface)?,
        });
        match family {
            IpFamily::V4 => {
                exprs.push(NftExpr::PayloadLoad {
                    base: NFT_PAYLOAD_NETWORK_HEADER,
                    offset: 16,
                    len: 4,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 4,
                    mask: tailscale.cgnat_v4.mask().to_be_bytes().to_vec(),
                    xor: vec![0; 4],
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: NFT_CMP_NEQ,
                    data: tailscale.cgnat_v4.network().octets().to_vec(),
                });
            }
            IpFamily::V6 => {
                exprs.push(NftExpr::PayloadLoad {
                    base: NFT_PAYLOAD_NETWORK_HEADER,
                    offset: 24,
                    len: 16,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 16,
                    mask: tailscale.cgnat_v6.mask().to_be_bytes().to_vec(),
                    xor: vec![0; 16],
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: NFT_CMP_NEQ,
                    data: tailscale.cgnat_v6.network().octets().to_vec(),
                });
            }
        }
    }

    if has_explicit_np_addrs {
        // Match destination IP strictly against configured `@nodeport_addrs_v{4,6}`!
        let (offset, len, addr_set) = match family {
            IpFamily::V4 => (16, 4, gen_names.nodeport_addrs_v4.as_str()),
            IpFamily::V6 => (24, 16, gen_names.nodeport_addrs_v6.as_str()),
        };
        exprs.push(NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Lookup {
            set: addr_set.to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        });
    } else {
        // `fib daddr type == RTN_LOCAL` (endian-safe 4-byte host-order `u32` compare).
        exprs.push(NftExpr::Fib {
            dreg: NFT_REG_1,
            result: NFT_FIB_RESULT_ADDRTYPE,
            flags: NFTA_FIB_F_DADDR,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: u32::from(RTN_LOCAL).to_ne_bytes().to_vec(),
        });
    }

    // NodePort lookup key: `meta l4proto . th dport` (8 B in REG_1..REG32_01).
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_TRANSPORT_HEADER,
        offset: 2,
        len: 2,
        dreg: NFT_REG32_01,
    });
    Ok(())
}

fn push_bitwise_or_mark(exprs: &mut Vec<NftExpr>, reg: u32, bits: u32) {
    let (mask, xor) = nft_bitwise_or_params(bits);
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_MARK,
        dreg: reg,
    });
    exprs.push(NftExpr::BitwiseMaskXor {
        sreg: reg,
        dreg: reg,
        len: 4,
        mask: mask.to_ne_bytes().to_vec(),
        xor: xor.to_ne_bytes().to_vec(),
    });
    exprs.push(NftExpr::MetaSet {
        key: NFT_META_MARK,
        sreg: reg,
    });
}

fn push_masked_mark_eq(exprs: &mut Vec<NftExpr>, reg: u32, mask: u32, expected: u32) {
    let (m, x) = nft_bitwise_and_params(mask);
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_MARK,
        dreg: reg,
    });
    exprs.push(NftExpr::BitwiseMaskXor {
        sreg: reg,
        dreg: reg,
        len: 4,
        mask: m.to_ne_bytes().to_vec(),
        xor: x.to_ne_bytes().to_vec(),
    });
    exprs.push(NftExpr::Cmp {
        sreg: reg,
        op: NFT_CMP_EQ,
        data: expected.to_ne_bytes().to_vec(),
    });
}

fn push_dnat_from_reg1(exprs: &mut Vec<NftExpr>, family: IpFamily, mark: Option<u32>) {
    let (nfproto, proto_reg, mark_reg) = match family {
        IpFamily::V4 => (u32::from(NFPROTO_IPV4), NFT_REG32_01, NFT_REG32_02),
        IpFamily::V6 => (u32::from(NFPROTO_IPV6), NFT_REG32_04, NFT_REG32_05),
    };
    if let Some(bits) = mark {
        push_bitwise_or_mark(exprs, mark_reg, bits);
    }
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Nat {
        nat_type: NFT_NAT_DNAT,
        family: nfproto,
        addr_min_reg: NFT_REG_1,
        proto_min_reg: Some(proto_reg),
        flags: None,
    });
}

fn build_vip_vmap_rule(family: IpFamily, gen_names: &GenerationNames) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_vmap_v4.as_str(),
        IpFamily::V6 => gen_names.svc_vmap_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(8);
    push_vip_key_load(&mut exprs, family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_VERDICT),
        flags: None,
    });
    exprs
}

fn build_vip_single_dnat_dispatch_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    has_cluster_cidrs: bool,
) -> Vec<NftExpr> {
    if !has_cluster_cidrs {
        return build_vip_single_dnat_rule(family, gen_names, None);
    }
    let (set, target_chain) = match family {
        IpFamily::V4 => (
            gen_names.svc_dnat_single_v4.as_str(),
            gen_names.dnat_single_v4.as_str(),
        ),
        IpFamily::V6 => (
            gen_names.svc_dnat_single_v6.as_str(),
            gen_names.dnat_single_v6.as_str(),
        ),
    };
    let mut exprs = Vec::with_capacity(8);
    push_vip_key_load(&mut exprs, family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::ImmediateVerdict {
        code: NFT_GOTO,
        chain: Some(target_chain.to_owned()),
    });
    exprs
}

fn build_vip_single_dnat_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    mark: Option<u32>,
) -> Vec<NftExpr> {
    let set = gen_names.single_dnat_set_for(family);
    let mut exprs = Vec::with_capacity(12);
    push_vip_key_load(&mut exprs, family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

fn build_nodeport_vmap_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_vmap_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_vmap_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    push_nodeport_match_prefix(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_VERDICT),
        flags: None,
    });
    Ok(exprs)
}

fn build_affinity_lookup_dnat_rule(
    family: IpFamily,
    aff_map: &str,
    valid_ep_set: &str,
    timeout_ms: u64,
    mark: Option<u32>,
) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    let (offset, len, key_reg) = match family {
        IpFamily::V4 => (12, 4, NFT_REG_2),
        IpFamily::V6 => (8, 16, NFT_REG32_05),
    };
    // 1. Load client source IP into `key_reg` (non-overlapping with backend in `REG_1`).
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_NETWORK_HEADER,
        offset,
        len,
        dreg: key_reg,
    });
    // 2. Look up sticky backend `(ip . port)` in stable `@aff_<short_id>` -> `REG_1`.
    exprs.push(NftExpr::Lookup {
        set: aff_map.to_owned(),
        sreg: key_reg,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    // 3. Verify sticky backend is still an active endpoint in `@epv_<suffix>` (stale
    //    entries fail here and fall through to Rule 2 to pick & record a healthy backend!).
    exprs.push(NftExpr::Lookup {
        set: valid_ep_set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    // 4. Refresh sticky entry timeout on hit before DNAT!
    exprs.push(NftExpr::Dynset {
        set: aff_map.to_owned(),
        op: NFT_DYNSET_OP_UPDATE,
        sreg_key: key_reg,
        sreg_data: Some(NFT_REG_1),
        timeout_ms: Some(timeout_ms),
    });
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

fn build_multi_dnat_rule(
    family: IpFamily,
    ep_map: &str,
    modulus: u32,
    mark: Option<u32>,
    affinity_update: Option<(&str, u64)>,
) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    if modulus <= 1 {
        exprs.push(NftExpr::ImmediateValue {
            dreg: NFT_REG_1,
            data: 0u32.to_ne_bytes().to_vec(),
        });
    } else {
        exprs.push(NftExpr::Numgen {
            dreg: NFT_REG_1,
            modulus,
            ng_type: NFT_NG_INCREMENTAL,
            offset: 0,
        });
    }
    exprs.push(NftExpr::Lookup {
        set: ep_map.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    if let Some((aff_map, timeout_ms)) = affinity_update {
        let (offset, len, key_reg) = match family {
            IpFamily::V4 => (12, 4, NFT_REG_2),
            IpFamily::V6 => (8, 16, NFT_REG32_05),
        };
        exprs.push(NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len,
            dreg: key_reg,
        });
        exprs.push(NftExpr::Dynset {
            set: aff_map.to_owned(),
            op: NFT_DYNSET_OP_UPDATE,
            sreg_key: key_reg,
            sreg_data: Some(NFT_REG_1),
            timeout_ms: Some(timeout_ms),
        });
    }
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

fn build_saddr_cidr_match_exprs(family: IpFamily, cidr: IpCidr, op: u32) -> Option<Vec<NftExpr>> {
    match (family, cidr) {
        (IpFamily::V4, IpCidr::V4(c)) => Some(vec![
            NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: c.mask().to_be_bytes().to_vec(),
                xor: vec![0; 4],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op,
                data: c.network().octets().to_vec(),
            },
        ]),
        (IpFamily::V6, IpCidr::V6(c)) => Some(vec![
            NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 8,
                len: 16,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 16,
                mask: c.mask().to_be_bytes().to_vec(),
                xor: vec![0; 16],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op,
                data: c.network().octets().to_vec(),
            },
        ]),
        _ => None,
    }
}

/// Emits union-semantics `loadBalancerSourceRanges` allowlist rules inside `fw_chain`:
/// * Any packet matching ANY allowed CIDR executes `NFT_GOTO target_dnat_chain`.
/// * Any packet matching NONE falls to the final rule and is explicitly DROPPED (`NF_DROP`).
fn queue_source_range_allowlist_rules(
    ops: &mut Vec<NftOp>,
    table: &str,
    fw_chain: &str,
    target_dnat_chain: &str,
    family: IpFamily,
    source_ranges: &[IpCidr],
) {
    for &cidr in source_ranges {
        if let Some(mut exprs) = build_saddr_cidr_match_exprs(family, cidr, NFT_CMP_EQ) {
            exprs.push(NftExpr::ImmediateVerdict {
                code: NFT_GOTO,
                chain: Some(target_dnat_chain.to_owned()),
            });
            ops.push(NftOp::AddRule {
                family: NFPROTO_INET,
                table: table.to_owned(),
                chain: fw_chain.to_owned(),
                exprs,
            });
        }
    }
    ops.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_owned(),
        chain: fw_chain.to_owned(),
        exprs: vec![
            NftExpr::Counter,
            NftExpr::ImmediateVerdict {
                code: NF_DROP,
                chain: None,
            },
        ],
    });
}

fn build_fwmark_masq_rule(mark: u32) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(6);
    push_masked_mark_eq(&mut exprs, NFT_REG_1, mark, mark);
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Masq { flags: None });
    exprs
}

fn build_hairpin_masq_rule(family: IpFamily, gen_names: &GenerationNames) -> Vec<NftExpr> {
    let (ct_mask, ct_xor) = nft_bitwise_and_params(IPS_DST_NAT);
    let mut exprs = vec![
        NftExpr::CtLoad {
            key: NFT_CT_STATUS,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: ct_mask.to_ne_bytes().to_vec(),
            xor: ct_xor.to_ne_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: 0u32.to_ne_bytes().to_vec(),
        },
    ];
    push_nfproto_match(&mut exprs, family);
    match family {
        IpFamily::V4 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
                dreg: NFT_REG32_01,
            });
            exprs.push(NftExpr::Lookup {
                set: gen_names.hairpin_v4.clone(),
                sreg: NFT_REG_1,
                dreg: None,
                flags: None,
            });
        }
        IpFamily::V6 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 8,
                len: 16,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 24,
                len: 16,
                dreg: NFT_REG_2,
            });
            exprs.push(NftExpr::Lookup {
                set: gen_names.hairpin_v6.clone(),
                sreg: NFT_REG_1,
                dreg: None,
                flags: None,
            });
        }
    }
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Masq { flags: None });
    exprs
}

fn build_vip_drop_rule(family: IpFamily, gen_names: &GenerationNames) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_drop_v4.as_str(),
        IpFamily::V6 => gen_names.svc_drop_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(10);
    push_vip_key_load(&mut exprs, family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::ImmediateVerdict {
        code: NF_DROP,
        chain: None,
    });
    exprs
}

fn build_nodeport_drop_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_drop_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_drop_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    push_nodeport_match_prefix(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::ImmediateVerdict {
        code: NF_DROP,
        chain: None,
    });
    Ok(exprs)
}

fn build_vip_reject_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tcp_only: bool,
) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_reject_v4.as_str(),
        IpFamily::V6 => gen_names.svc_reject_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(10);
    push_vip_key_load(&mut exprs, family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    push_reject_tail(&mut exprs, tcp_only);
    exprs
}

fn build_nodeport_reject_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
    tcp_only: bool,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_reject_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_reject_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    push_nodeport_match_prefix(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    push_reject_tail(&mut exprs, tcp_only);
    Ok(exprs)
}

fn push_reject_tail(exprs: &mut Vec<NftExpr>, tcp_only: bool) {
    if tcp_only {
        exprs.push(NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp.number()],
        });
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::Reject {
            reject_type: NFT_REJECT_TCP_RST,
            icmp_code: None,
        });
    } else {
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::Reject {
            reject_type: NFT_REJECT_ICMPX_UNREACH,
            icmp_code: Some(NFT_REJECT_ICMPX_PORT_UNREACH),
        });
    }
}

fn build_mss_clamp_oif_rt_mtu_rule(ifname: &str) -> Result<Vec<NftExpr>, NftError> {
    Ok(vec![
        NftExpr::MetaLoad {
            key: NFT_META_OIFNAME,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: encode_ifname16(ifname)?,
        },
        NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp.number()],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset: 13,
            len: 1,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 1,
            mask: vec![0x06],
            xor: vec![0x00],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![0x02],
        },
        NftExpr::Counter,
        NftExpr::RtLoad {
            key: NFT_RT_TCPMSS,
            dreg: NFT_REG_1,
        },
        NftExpr::Byteorder {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            op: NFT_BYTEORDER_HTON,
            len: 2,
            size: 2,
        },
        NftExpr::ExthdrTcpOptSet {
            opt_type: TCPOPT_MAXSEG,
            offset: 2,
            len: 2,
            sreg: NFT_REG_1,
        },
    ])
}

fn build_mss_clamp_iif_fixed_rule(
    ifname: &str,
    family: IpFamily,
    max_mss: u16,
) -> Result<Vec<NftExpr>, NftError> {
    let mut exprs = Vec::with_capacity(12);
    push_nfproto_match(&mut exprs, family);
    exprs.extend([
        NftExpr::MetaLoad {
            key: NFT_META_IIFNAME,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: encode_ifname16(ifname)?,
        },
        NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp.number()],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset: 13,
            len: 1,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 1,
            mask: vec![0x06],
            xor: vec![0x00],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![0x02],
        },
        NftExpr::Counter,
        NftExpr::ImmediateValue {
            dreg: NFT_REG_1,
            data: max_mss.to_be_bytes().to_vec(),
        },
        NftExpr::ExthdrTcpOptSet {
            opt_type: TCPOPT_MAXSEG,
            offset: 2,
            len: 2,
            sreg: NFT_REG_1,
        },
    ]);
    Ok(exprs)
}
