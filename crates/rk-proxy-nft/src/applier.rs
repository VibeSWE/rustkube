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

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rk_proxy_model::{
    BackendEndpoint, DispatchChange, DispatchKey, DispatchTarget, IpCidr, IpFamily, Protocol,
    ProxyConfig, ProxyDiff, ProxyState, ServicePortId, ServicePortRule, SessionAffinity,
    TailscaleConfig, TrafficClass, TrafficPolicy,
};

use crate::backend::{
    CommitStats, DEFAULT_MAX_GENID_RETRIES, NetlinkNftBackend, NftBackend, TableInventory,
};
use crate::conntrack::{ConntrackCleaner, LocalRouteTable, UdpStaleFilter};
use crate::dispatch::{NodePortGuard, UdpScope, udp_entry_is_stale};

/// RC16FC-07-R8: the most distinct local route tables an applier keeps between
/// successful UDP reconciles (`ProxyNftApplier::udp_route_history`); one more
/// widens the NodePort scope instead of dropping any.
pub const UDP_ROUTE_HISTORY_CAP: usize = 32;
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

/// RC16FC-07-R8: the [`UdpScope`](crate::UdpScope) of the UDP frontends a
/// kept `inet <table>` translates (every generation present), for the first
/// reconcile after adoption: each UDP `ip:port` of the single-DNAT map (with
/// its one backend) and of the Service verdict map, and each UDP NodePort of
/// the NodePort verdict map at ANY destination, limited to that frontend's
/// backends (R4-3: the kept table's guard and the node addresses it answered
/// on are not recorded, and a flow through an address withdrawn while the
/// proxy was down still reaches its old backend). The verdict stays the
/// dispatch oracle under the committed model, so this widens what is judged,
/// not what is deleted; the cost, a documented limit, is that at adoption
/// another system's same-port translation to one of these backends at a
/// destination the kept table never served is judged too. A NodePort whose
/// backends are unknown (below) is instead admitted by `guard` (the CURRENT
/// configuration's), so an unknown-backend scope never reaches past it. A
/// verdict-map
/// frontend's backends are the values of the endpoint maps of the chain it
/// jumps to (`ep_<suffix>`, `ep_c_<suffix>`, `ep_e_<suffix>` for chain
/// `svc_<suffix>` or `fw_<suffix>`); a chain with none of them (a table some
/// other release wrote) scopes any backend. Reject and drop sets never
/// translate, so they add nothing. An absent table yields an empty scope.
///
/// Improves on upstream's cold start (R5-7): the frontends a stopped proxy left
/// translating are judged even when the current model no longer has them.
pub fn kept_table_udp_scope<B: NftBackend + ?Sized>(
    backend: &B,
    table: &str,
    guard: &crate::NodePortGuard,
) -> Result<crate::UdpScope, NftError> {
    let udp = Protocol::Udp.number();
    let sets = backend.list_table_objects(table)?.sets;
    let mut scope = crate::UdpScope::default();
    let mut chain_backends: BTreeMap<String, Option<Vec<(IpAddr, u16)>>> = BTreeMap::new();
    for set in &sets {
        let base = generation_base_name(set);
        let kind = match base {
            SET_SVC_DNAT_SINGLE_V4 | SET_SVC_DNAT_SINGLE_V6 => 0,
            SET_SVC_VMAP_V4 | SET_SVC_VMAP_V6 => 1,
            SET_NODEPORT_VMAP_V4 => 2,
            SET_NODEPORT_VMAP_V6 => 3,
            _ => continue,
        };
        for (key, data) in backend.list_set_elems(table, set)? {
            let backends = match &data {
                SetElemData::Value(value) => decode_kept_endpoint(value).map(|b| vec![b]),
                SetElemData::Verdict {
                    chain: Some(chain), ..
                } => {
                    if !chain_backends.contains_key(chain) {
                        let found = kept_chain_backends(backend, table, &sets, chain)?;
                        chain_backends.insert(chain.clone(), found);
                    }
                    chain_backends.get(chain).cloned().flatten()
                }
                _ => continue,
            };
            match (kind, key.as_slice()) {
                (2 | 3, &[proto, 0, 0, 0, p0, p1, 0, 0]) if proto == udp => {
                    let family = if kind == 3 {
                        IpFamily::V6
                    } else {
                        IpFamily::V4
                    };
                    let port = u16::from_be_bytes([p0, p1]);
                    match backends {
                        Some(list) => scope.add_node_port_any_destination(family, port, list),
                        None => scope.add_node_port(family, port, guard.clone(), None::<Vec<_>>),
                    }
                }
                (0 | 1, &[a, b, c, d, proto, 0, 0, 0, p0, p1, 0, 0]) if proto == udp => {
                    let ip = IpAddr::from([a, b, c, d]);
                    scope.add_exact(ip, u16::from_be_bytes([p0, p1]), backends);
                }
                (0 | 1, key) if key.len() == 24 => {
                    let (Some(ip), Some(&[proto, 0, 0, 0, p0, p1, 0, 0])) =
                        (key.first_chunk::<16>(), key.last_chunk::<8>())
                    else {
                        continue;
                    };
                    if proto == udp {
                        let ip = IpAddr::from(*ip);
                        scope.add_exact(ip, u16::from_be_bytes([p0, p1]), backends);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(scope)
}

/// Backends of a kept verdict-map entry chain (`svc_<suffix>` / `fw_<suffix>`):
/// the values of its endpoint maps, or `None` when it has none.
fn kept_chain_backends<B: NftBackend + ?Sized>(
    backend: &B,
    table: &str,
    sets: &[String],
    chain: &str,
) -> Result<Option<Vec<(IpAddr, u16)>>, NftError> {
    let Some(suffix) = chain
        .strip_prefix("svc_")
        .or_else(|| chain.strip_prefix("fw_"))
    else {
        return Ok(None);
    };
    let mut found = None;
    for map in [
        format!("ep_{suffix}"),
        format!("ep_c_{suffix}"),
        format!("ep_e_{suffix}"),
    ] {
        if !sets.contains(&map) {
            continue;
        }
        let list: &mut Vec<(IpAddr, u16)> = found.get_or_insert_with(Vec::new);
        for (_, data) in backend.list_set_elems(table, &map)? {
            if let SetElemData::Value(value) = data {
                list.extend(decode_kept_endpoint(&value));
            }
        }
    }
    Ok(found)
}

/// Decodes an endpoint map value ([`encode_endpoint`] layout).
fn decode_kept_endpoint(value: &[u8]) -> Option<(IpAddr, u16)> {
    match value {
        &[a, b, c, d, p0, p1, 0, 0] => {
            Some((IpAddr::from([a, b, c, d]), u16::from_be_bytes([p0, p1])))
        }
        _ if value.len() == 20 => {
            let ip = value.first_chunk::<16>()?;
            let port = value.get(16..18)?;
            Some((
                IpAddr::from(*ip),
                u16::from_be_bytes([*port.first()?, *port.get(1)?]),
            ))
        }
        _ => None,
    }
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
    /// RC16FC-07-R8: the UDP projection ([`udp_projection`]) of the last
    /// committed model, `None` before this applier's first commit (or after
    /// its table was forgotten). R5-1: an apply that fails keeps it (a
    /// definite failure leaves the old generation live; an uncertain one sets
    /// `needs_full_resync`, and no reconcile runs until a full sync commits).
    udp_committed: Option<ProxyState>,
    /// RC16FC-07-R8: a UDP conntrack reconcile is owed. Set when a change of
    /// the UDP projection commits or may have committed (an uncertain
    /// cutover), on this applier's first commit (adoption) and when the table
    /// is forgotten; cleared only by a complete successful dump and judgement
    /// of every family in [`Self::udp_scope`] against the committed model.
    udp_owed: bool,
    /// RC16FC-07-R8: the union of the [`UdpScope`] of every model that was or
    /// may have been live since the last successful reconcile (the committed
    /// one before each change, each committed or possibly committed target,
    /// and at adoption the kept table's frontends: [`kept_table_udp_scope`]).
    /// A target whose apply failed before any cutover could expose it adds
    /// nothing (R7-5).
    udp_scope: UdpScope,
    /// RC16FC-07-R8 (R4-3): every distinct local route table read since the
    /// last successful reconcile, starting with the one that reconcile used
    /// (reset to just the current read on each success). An entry's NodePort
    /// destination is in scope when it was local in any of them, so a flow
    /// through a node address withdrawn before the model change is still
    /// judged. At most [`UDP_ROUTE_HISTORY_CAP`] tables; see
    /// [`Self::udp_route_history_overflow`].
    udp_route_history: Vec<LocalRouteTable>,
    /// RC16FC-07-R8: a route table did not fit in
    /// [`Self::udp_route_history`]. Nothing is dropped from the history:
    /// instead every destination counts as having been local (the NodePort
    /// scope widens to the port at any address, still limited to its
    /// backends) until a reconcile succeeds and resets the history.
    udp_route_history_overflow: bool,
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
        Ok(Self {
            backend,
            table,
            tailscale,
            cluster_cidrs: Vec::new(),
            node_port_addresses: Vec::new(),
            conntrack_cleaner,
            udp_committed: None,
            udp_owed: false,
            udp_scope: UdpScope::default(),
            udp_route_history: Vec::new(),
            udp_route_history_overflow: false,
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

    /// Returns `true` when retired nftables chains or sets from a prior committed cutover
    /// remain queued for post-cutover cleanup retry.
    #[inline]
    #[must_use]
    pub fn has_pending_cleanup(&self) -> bool {
        !self.pending_cleanup.is_empty()
    }

    /// Returns `true` when a UDP conntrack reconcile of the committed model is
    /// owed (RC16FC-07-R8), so the caller retries even with no new change.
    #[inline]
    #[must_use]
    pub fn has_pending_udp_evictions(&self) -> bool {
        self.udp_owed && self.udp_committed.is_some()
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
        let udp_target = udp_projection(state);
        let mut udp_stage = self.udp_stage(&udp_target);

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

        // RC16FC-07-R8: on this applier's first commit (adoption), the kept
        // table's live UDP frontends join the reconcile scope. A failed read
        // fails this attempt before anything is written: the kept table stays
        // live, and the retry reads it again. R4-4: when the owner probe above
        // CONCLUSIVELY found no table (a probe error already failed this
        // attempt), nothing records which backends earlier rules translated
        // to (a fresh host, or a table retired or deleted while its flows
        // lived on), so the first target's frontends are judged with any
        // backend (NodePorts still behind the current guard).
        if self.udp_committed.is_none() && self.conntrack_cleaner.is_some() {
            if matches!(create, TableCreate::Exclusive(_)) {
                if let Some(stage) = udp_stage.as_mut() {
                    stage.extend(UdpScope::of_state_any_backend(&udp_target));
                }
            } else {
                let guard = NodePortGuard::of(&state.config);
                let kept = kept_table_udp_scope(&self.backend, &self.table, &guard)?;
                self.udp_merge(Some(kept));
            }
        }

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

        let mut next_tracker = InstalledTracker {
            bootstrapped: true,
            needs_full_resync: false,
            next_sync_gen: target_sync_gen.wrapping_add(1),
            active_gen: Some(next_gen.clone()),
            gen_counter: base_gen_counter,
            dispatch: BTreeMap::new(),
            affinity_maps: BTreeMap::new(),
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
        let (mut total, used_merged_single) = self.commit_full_sync_cutover(
            &compiled,
            target_sync_gen,
            next_tracker.gen_counter,
            &mut udp_stage,
        )?;

        // IMMEDIATELY adopt the committed new generation/tracker/config right after cutover!
        self.adopt_state_config(&state.config);
        self.tracker = next_tracker;
        self.udp_committed = Some(udp_target);
        self.udp_merge(udp_stage);
        self.pending_cleanup.verify_active_gen = false;
        if !used_merged_single {
            self.pending_cleanup.extend_from(&compiled.cleanup_targets);
        }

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
        let udp_target = udp_projection(target_state);
        let mut udp_stage = self.udp_stage(&udp_target);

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

        // Pair each affected DispatchKey's `DeleteSetElems(old)` + `AddSetElems(new)` inside
        // ONE indivisible `CutoverGroup` so `pack_op_groups_into_batches` NEVER splits a live
        // VIP's delete and replacement insert across two datagrams!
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

            if let (Some(target), Some(rule)) = (new_target, new_rule) {
                let aff_name = next_tracker
                    .affinity_maps
                    .get(&rule.id)
                    .map(|m| m.set_name.as_str());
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
                next_tracker.dispatch.insert(key, installed);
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

        if staged.is_empty() {
            self.udp_committed = Some(udp_target);
            self.udp_merge(udp_stage);
            let mut commit = CommitStats::default();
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
            next_tracker.gen_counter,
            &mut udp_stage,
        ) {
            Ok(res) => res,
            Err(err) if err.is_desync() => return self.sync_full_as_fallback(target_state),
            Err(err) => return Err(err),
        };

        // IMMEDIATELY adopt the committed new tracker right after cutover!
        self.tracker = next_tracker;
        self.udp_committed = Some(udp_target);
        self.udp_merge(udp_stage);
        if !used_merged_single {
            self.pending_cleanup.extend_from(&compiled.cleanup_targets);
        }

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

    /// `udp_stage` ([`Self::udp_stage`]) is merged here when a failed cutover
    /// may have exposed the target (an uncertain merged or cutover batch);
    /// the caller merges it after a success, and drops it after a definite
    /// failure.
    fn commit_full_sync_cutover(
        &mut self,
        compiled: &CompiledStages,
        target_sync_gen: u64,
        next_gen_counter: u64,
        udp_stage: &mut Option<UdpScope>,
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
                        self.udp_merge(udp_stage.take());
                        self.tracker.needs_full_resync = true;
                        self.tracker.next_sync_gen = target_sync_gen.wrapping_add(1);
                        self.tracker.gen_counter = next_gen_counter;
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
                    if idx > 0 || err.is_ambiguous_commit() {
                        self.udp_merge(udp_stage.take());
                    }
                    if err.is_desync() || idx > 0 || err.is_ambiguous_commit() {
                        self.tracker.needs_full_resync = true;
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
    /// `udp_stage` as for [`Self::commit_full_sync_cutover`].
    fn commit_incremental_cutover(
        &mut self,
        compiled: &CompiledStages,
        next_gen_counter: u64,
        udp_stage: &mut Option<UdpScope>,
    ) -> Result<(CommitStats, bool), NftError> {
        if let Some(single) = &compiled.merged_single {
            return match self.apply_owned_batch(single) {
                Ok(stats) => Ok((stats, true)),
                Err(err) => {
                    if err.is_ambiguous_commit() {
                        self.udp_merge(udp_stage.take());
                        self.tracker.needs_full_resync = true;
                        self.tracker.gen_counter = next_gen_counter;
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
                        self.udp_merge(udp_stage.take());
                        self.tracker.needs_full_resync = true;
                    }
                    return Err(err);
                }
            }
        }

        Ok((total, false))
    }

    /// RC16FC-07-R8: the UDP scope a commit of `target` (a [`udp_projection`])
    /// adds to the reconcile obligation, staged until the commit is known:
    /// on this applier's first commit `target`'s scope (adoption); after a
    /// change of the projection the scopes of the committed model and of
    /// `target` (flows either one translated may be live), for each family
    /// whose part changed (R6-2: a change in one family owes no dump of the
    /// other); `None` when nothing changed or no conntrack cleaner is wired.
    fn udp_stage(&self, target: &ProxyState) -> Option<UdpScope> {
        self.conntrack_cleaner.as_ref()?;
        let Some(committed) = &self.udp_committed else {
            return Some(UdpScope::of_state(target));
        };
        let changed = |ipv6: bool| udp_family_changed(committed, target, ipv6);
        if !changed(false) && !changed(true) {
            return None;
        }
        let mut scope = UdpScope::of_state(committed);
        scope.extend(UdpScope::of_state(target));
        scope.retain_families(changed);
        Some(scope)
    }

    /// RC16FC-07-R8: `staged` was or may have been exposed: a reconcile over
    /// its scope is owed.
    fn udp_merge(&mut self, staged: Option<UdpScope>) {
        if let Some(scope) = staged {
            self.udp_owed = true;
            self.udp_scope.extend(scope);
        }
    }

    /// RC16FC-07-R8: the owed UDP conntrack reconcile: one dump per family
    /// [`Self::udp_scope`] covers, deleting each entry
    /// [`udp_entry_is_stale`] finds stale (in scope, judged with every route
    /// table in [`Self::udp_route_history`] plus the current one, and no
    /// longer served by the committed model, judged with the current local
    /// routes as the live rules are). Clears
    /// the obligation only when every dump succeeded; a failed route read or
    /// dump keeps it (and the scope) for the next apply. R5-1: never after an
    /// uncertain or partial commit, whose live rules match no known model,
    /// until a full sync commits one. Without a conntrack cleaner nothing is
    /// owed.
    fn flush_pending_udp_evictions(&mut self) -> Result<(), NftError> {
        if !self.udp_owed || self.tracker.needs_full_resync {
            return Ok(());
        }
        let Some(committed) = self.udp_committed.as_ref() else {
            return Ok(());
        };
        if let Some(cleaner) = self.conntrack_cleaner.as_mut() {
            if !self.udp_scope.is_empty() {
                let routes = cleaner.local_routes()?;
                if !self.udp_route_history.contains(&routes) {
                    if self.udp_route_history.len() < UDP_ROUTE_HISTORY_CAP {
                        self.udp_route_history.push(routes.clone());
                    } else {
                        self.udp_route_history_overflow = true;
                    }
                }
                let (history, overflow) =
                    (&self.udp_route_history, self.udp_route_history_overflow);
                let seen_local = |ip: IpAddr| {
                    overflow || routes.is_local(ip) || history.iter().any(|t| t.is_local(ip))
                };
                let scope = &self.udp_scope;
                for ipv6 in [false, true] {
                    if scope.has_family(ipv6) {
                        cleaner.evict_udp(ipv6, &|e| {
                            udp_entry_is_stale(scope, &seen_local, committed, &routes, e)
                        })?;
                    }
                }
                self.udp_route_history = vec![routes];
                self.udp_route_history_overflow = false;
            }
        }
        self.udp_owed = false;
        self.udp_scope = UdpScope::default();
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
        self.tracker.hairpin_v4.clear();
        self.tracker.hairpin_v6.clear();
        self.pending_cleanup.clear();
        // RC16FC-07-R8: flows the forgotten table translated stay owed a
        // judgement against the next committed model.
        if let Some(committed) = self.udp_committed.take() {
            self.udp_merge(Some(UdpScope::of_state(&committed)));
        }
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
/// RC16FC-07-R8: whether the `ipv6` family's UDP dispatch differs between
/// the projections `a` and `b` (its dispatch keys, its service ports, or the
/// configuration).
fn udp_family_changed(a: &ProxyState, b: &ProxyState, ipv6: bool) -> bool {
    fn services(s: &ProxyState, family: IpFamily) -> Vec<(&ServicePortId, &ServicePortRule)> {
        s.services
            .iter()
            .filter(|(id, _)| id.family == family)
            .collect()
    }
    fn dispatch(s: &ProxyState, ipv6: bool) -> &BTreeMap<DispatchKey, DispatchTarget> {
        if ipv6 { &s.dispatch_v6 } else { &s.dispatch_v4 }
    }
    let family = if ipv6 { IpFamily::V6 } else { IpFamily::V4 };
    a.config != b.config
        || dispatch(a, ipv6) != dispatch(b, ipv6)
        || services(a, family) != services(b, family)
}

/// RC16FC-07-R8: the part of `state` that decides UDP dispatch (its UDP
/// service ports and dispatch keys, and the configuration), which the UDP
/// reconcile judges against: [`crate::dispatch`] of a UDP packet only reads it.
fn udp_projection(state: &ProxyState) -> ProxyState {
    let udp = |key: &&DispatchKey| key.protocol() == Protocol::Udp;
    let pick = |map: &BTreeMap<DispatchKey, DispatchTarget>| {
        map.iter()
            .filter(|(key, _)| udp(key))
            .map(|(key, target)| (*key, target.clone()))
            .collect()
    };
    ProxyState {
        config: state.config.clone(),
        services: state
            .services
            .iter()
            .filter(|(id, _)| id.protocol == Protocol::Udp)
            .map(|(id, rule)| (id.clone(), rule.clone()))
            .collect(),
        dispatch_v4: pick(&state.dispatch_v4),
        dispatch_v6: pick(&state.dispatch_v6),
        hairpin_v4: BTreeSet::new(),
        hairpin_v6: BTreeSet::new(),
    }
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
