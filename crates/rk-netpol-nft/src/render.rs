//! [`Ruleset`] -> `nf_tables` operations for the private `inet rustkube_netpol`
//! table (see the crate docs for the chain layout).

use std::net::IpAddr;
use std::sync::Arc;

use rk_netpol::{AddrMatch, ChainPlan, Cidr, PortRange, RulePlan, Ruleset};
use rk_proxy_nft::wire::{
    NFT_CMP_EQ, NFT_CMP_GTE, NFT_CMP_LTE, NFT_CMP_NEQ, NFT_DATA_VERDICT, NFT_JUMP,
    NFT_META_L4PROTO, NFT_META_NFPROTO, NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER,
    NFT_REG_1, NFT_REG_VERDICT, NFT_RETURN, NFT_SET_MAP,
};
use rk_proxy_nft::{
    BaseChainHook, MAX_SET_ELEMS_PER_MSG, NF_ACCEPT, NF_DROP, NF_INET_FORWARD, NF_INET_LOCAL_IN,
    NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NftExpr, NftOp, PRIO_FILTER, SetElem, SetElemData,
    SetSpec, SmallKey,
};

/// The table this crate owns.
pub const NETPOL_TABLE: &str = "rustkube_netpol";
/// The forward-hook base chain.
pub const CHAIN_FORWARD: &str = "forward";
/// The input-hook base chain (enforces pod egress policies on pod-to-own-node traffic).
pub const CHAIN_INPUT: &str = "input";
/// Programmed local pod IPs (fail-closed gate), per family.
pub const SET_KNOWN: [&str; 2] = ["known4", "known6"];
/// Pod IP -> ingress chain verdict maps, per family.
pub const MAP_INGRESS: [&str; 2] = ["ing4", "ing6"];
/// Pod IP -> egress chain verdict maps, per family.
pub const MAP_EGRESS: [&str; 2] = ["eg4", "eg6"];

/// `NFT_CT_STATE`.
pub const NFT_CT_STATE: u32 = 0;
/// `NFT_LOOKUP_F_INV`.
pub const NFT_LOOKUP_F_INV: u32 = 1;
/// `NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED)`.
pub const CT_STATE_ESTABLISHED_RELATED: u32 = 0x2 | 0x4;
/// nftables `ipv4_addr` / `ipv6_addr` key types.
const TYPE_IPADDR: [u32; 2] = [7, 8];

fn fam(v6: bool) -> usize {
    usize::from(v6)
}

/// The IPv4 or IPv6 member of a per-family pair.
fn pick<T: Copy>([v4, v6_val]: [T; 2], v6: bool) -> T {
    if v6 { v6_val } else { v4 }
}

fn addr_len(v6: bool) -> u32 {
    if v6 { 16 } else { 4 }
}

fn nfproto(v6: bool) -> u8 {
    if v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }
}

/// Network-header offset of the source (`dst = false`) or destination address.
fn addr_offset(v6: bool, dst: bool) -> u32 {
    match (v6, dst) {
        (false, false) => 12,
        (false, true) => 16,
        (true, false) => 8,
        (true, true) => 24,
    }
}

/// Raw key bytes for `ip`.
#[must_use]
pub fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn prefix_mask(v6: bool, len: u8) -> Vec<u8> {
    let bits = u32::from(len);
    if v6 {
        u128::MAX
            .checked_shl(128 - bits)
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec()
    } else {
        u32::MAX
            .checked_shl(32 - bits)
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec()
    }
}

fn match_family(v6: bool) -> [NftExpr; 2] {
    [
        NftExpr::MetaLoad {
            key: NFT_META_NFPROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![nfproto(v6)],
        },
    ]
}

fn load_addr(v6: bool, dst: bool) -> NftExpr {
    NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_NETWORK_HEADER,
        offset: addr_offset(v6, dst),
        len: addr_len(v6),
        dreg: NFT_REG_1,
    }
}

fn mask_reg(v6: bool, len: u8) -> Option<NftExpr> {
    let full = if v6 { 128 } else { 32 };
    (len < full).then(|| NftExpr::BitwiseMaskXor {
        sreg: NFT_REG_1,
        dreg: NFT_REG_1,
        len: addr_len(v6),
        mask: prefix_mask(v6, len),
        xor: vec![0; if v6 { 16 } else { 4 }],
    })
}

fn verdict(code: u32, chain: Option<String>) -> NftExpr {
    NftExpr::ImmediateVerdict { code, chain }
}

fn port_exprs(p: PortRange, out: &mut Vec<NftExpr>) {
    out.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG_1,
    });
    out.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![p.protocol.number()],
    });
    if p.first == 0 && p.last == u16::MAX {
        return;
    }
    out.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_TRANSPORT_HEADER,
        offset: 2,
        len: 2,
        dreg: NFT_REG_1,
    });
    if p.first == p.last {
        out.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: p.first.to_be_bytes().to_vec(),
        });
    } else {
        for (op, v) in [(NFT_CMP_GTE, p.first), (NFT_CMP_LTE, p.last)] {
            out.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op,
                data: v.to_be_bytes().to_vec(),
            });
        }
    }
}

fn set_spec(name: String, v6: bool, verdict_map: bool) -> SetSpec {
    SetSpec {
        name,
        flags: if verdict_map { NFT_SET_MAP } else { 0 },
        key_type: pick(TYPE_IPADDR, v6),
        key_len: addr_len(v6),
        data_type: verdict_map.then_some(NFT_DATA_VERDICT),
        data_len: None,
        timeout_ms: None,
        gc_interval_ms: None,
    }
}

fn table() -> String {
    NETPOL_TABLE.to_owned()
}

fn table_arc() -> Arc<str> {
    Arc::from(NETPOL_TABLE)
}

fn ip_small_key(ip: IpAddr) -> SmallKey {
    match ip {
        IpAddr::V4(a) => SmallKey::from_slice(&a.octets()),
        IpAddr::V6(a) => SmallKey::from_slice(&a.octets()),
    }
}

/// Objects that persist across generations in `inet` (`NFPROTO_INET`), in creation order.
#[must_use]
pub fn stable_objects() -> Vec<NftOp> {
    stable_objects_for(NFPROTO_INET)
}

/// Objects that persist across generations for table family `family`
/// (`NFPROTO_INET` dual-stack or `NFPROTO_IPV4` IPv4-only), in creation order.
#[must_use]
pub fn stable_objects_for(family: u8) -> Vec<NftOp> {
    let ipv6 = family == NFPROTO_INET;
    let mut ops = vec![
        NftOp::AddBaseChain {
            family,
            table: table(),
            name: CHAIN_FORWARD.to_owned(),
            hook: BaseChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_FORWARD,
                priority: PRIO_FILTER,
                policy: NF_ACCEPT,
            },
        },
        NftOp::AddBaseChain {
            family,
            table: table(),
            name: CHAIN_INPUT.to_owned(),
            hook: BaseChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_IN,
                priority: PRIO_FILTER,
                policy: NF_ACCEPT,
            },
        },
    ];
    for v6 in [false, true] {
        if v6 && !ipv6 {
            continue;
        }
        let specs = [
            set_spec(pick(SET_KNOWN, v6).to_owned(), v6, false),
            set_spec(pick(MAP_INGRESS, v6).to_owned(), v6, true),
            set_spec(pick(MAP_EGRESS, v6).to_owned(), v6, true),
        ];
        ops.extend(specs.into_iter().map(|spec| NftOp::AddSet {
            family,
            table: table_arc(),
            spec,
        }));
    }
    ops
}

/// Name of generation `generation`'s chain for pod `k` (`dir` `'i'`/`'e'`).
#[must_use]
pub fn pod_chain(dir: char, generation: u64, k: usize) -> String {
    format!("{dir}{generation}-{k}")
}

/// Parses the generation out of a per-generation chain or set name.
#[must_use]
pub fn generation_of(name: &str) -> Option<u64> {
    let rest = name.strip_prefix('i').or_else(|| name.strip_prefix('e'))?;
    rest.split_once('-')?.0.parse().ok()
}

/// A rendered generation: `prepare` (unreferenced new objects, may span
/// several batches) and `cutover` (one atomic batch that switches traffic).
#[derive(Clone, Debug, Default)]
pub struct Rendered {
    /// New per-pod chains, sets, elements and rules.
    pub prepare: Vec<NftOp>,
    /// Forward-chain rules, known sets and verdict maps, swapped atomically.
    pub cutover: Vec<NftOp>,
    /// Names of the per-generation chains created (for cleanup bookkeeping).
    pub chains: Vec<String>,
    /// Names of the per-generation sets created.
    pub sets: Vec<String>,
}

fn push_family_match(e: &mut Vec<NftExpr>, v6: bool, table_family: u8) {
    if table_family == NFPROTO_INET {
        e.extend(match_family(v6));
    }
}

fn rule_exprs(r: &RulePlan, set: Option<&str>, far_is_dst: bool, table_family: u8) -> Vec<NftExpr> {
    let mut e = Vec::with_capacity(10);
    if let (AddrMatch::Prefixes { v6, len, .. }, Some(set)) = (&r.addr, set) {
        push_family_match(&mut e, *v6, table_family);
        e.push(load_addr(*v6, far_is_dst));
        e.extend(mask_reg(*v6, *len));
        e.push(NftExpr::Lookup {
            set: set.to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        });
    }
    if let Some(p) = r.ports {
        port_exprs(p, &mut e);
    }
    e.push(verdict(NFT_RETURN, None));
    e
}

fn render_chain(
    chain: &str,
    plan: &ChainPlan,
    far_is_dst: bool,
    table_family: u8,
    out: &mut Rendered,
) {
    let ipv6 = table_family == NFPROTO_INET;
    let tbl = table_arc();
    out.prepare.push(NftOp::AddRegularChain {
        family: table_family,
        table: Arc::clone(&tbl),
        name: chain.to_owned(),
    });
    for (r, rule) in plan.rules.iter().enumerate() {
        let set = match &rule.addr {
            AddrMatch::Any => None,
            AddrMatch::Prefixes { v6, .. } if *v6 && !ipv6 => {
                // Skip IPv6-only peer rules in an IPv4-only table (never widen to Any).
                continue;
            }
            AddrMatch::Prefixes { v6, nets, .. } => {
                let name = format!("{chain}-{r}");
                out.prepare.push(NftOp::AddSet {
                    family: table_family,
                    table: Arc::clone(&tbl),
                    spec: set_spec(name.clone(), *v6, false),
                });
                out.prepare.push(NftOp::AddSetElems {
                    family: table_family,
                    table: Arc::clone(&tbl),
                    set: name.clone(),
                    elems: nets
                        .iter()
                        .map(|ip| SetElem {
                            key: ip_small_key(*ip),
                            data: SetElemData::None,
                        })
                        .collect(),
                });
                out.sets.push(name.clone());
                Some(name)
            }
        };
        out.prepare.push(NftOp::AddRule {
            family: table_family,
            table: table(),
            chain: chain.to_owned(),
            exprs: rule_exprs(rule, set.as_deref(), far_is_dst, table_family),
        });
    }
    out.prepare.push(NftOp::AddRule {
        family: table_family,
        table: table(),
        chain: chain.to_owned(),
        exprs: vec![NftExpr::Counter, verdict(NF_DROP, None)],
    });
    out.chains.push(chain.to_owned());
}

fn forward_rules(cidrs: &[Cidr], table_family: u8) -> Vec<Vec<NftExpr>> {
    let ipv6 = table_family == NFPROTO_INET;
    let mut rules = vec![vec![
        NftExpr::CtLoad {
            key: NFT_CT_STATE,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: CT_STATE_ESTABLISHED_RELATED.to_ne_bytes().to_vec(),
            xor: vec![0; 4],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: vec![0; 4],
        },
        verdict(NF_ACCEPT, None),
    ]];
    // Fail-closed gate: unprogrammed addresses inside a local pod CIDR drop.
    for c in cidrs {
        let v6 = c.addr().is_ipv6();
        if v6 && !ipv6 {
            continue;
        }
        for dst in [false, true] {
            let mut e = Vec::with_capacity(if ipv6 { 10 } else { 8 });
            push_family_match(&mut e, v6, table_family);
            e.push(load_addr(v6, dst));
            e.extend(mask_reg(v6, c.prefix()));
            e.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: NFT_CMP_EQ,
                data: ip_key(c.addr()),
            });
            e.push(load_addr(v6, dst));
            e.push(NftExpr::Lookup {
                set: pick(SET_KNOWN, v6).to_owned(),
                sreg: NFT_REG_1,
                dreg: None,
                flags: Some(NFT_LOOKUP_F_INV),
            });
            e.extend([NftExpr::Counter, verdict(NF_DROP, None)]);
            rules.push(e);
        }
    }
    // Egress of the source pod, then ingress of the destination pod.
    for (maps, dst) in [(MAP_EGRESS, false), (MAP_INGRESS, true)] {
        for v6 in [false, true] {
            if v6 && !ipv6 {
                continue;
            }
            let mut e = Vec::with_capacity(if ipv6 { 4 } else { 2 });
            push_family_match(&mut e, v6, table_family);
            e.push(load_addr(v6, dst));
            e.push(NftExpr::Lookup {
                set: pick(maps, v6).to_owned(),
                sreg: NFT_REG_1,
                dreg: Some(NFT_REG_VERDICT),
                flags: None,
            });
            rules.push(e);
        }
    }
    rules
}

/// Rules for [`CHAIN_INPUT`] (`NF_INET_LOCAL_IN`): enforces pod egress policy
/// (and the source-IP fail-closed gate) on pod-to-own-node traffic (host node
/// IP, kubelet, `hostNetwork` pods, or DNAT'd local apiserver) while allowing
/// established return traffic and non-pod traffic.
fn input_rules(cidrs: &[Cidr], table_family: u8) -> Vec<Vec<NftExpr>> {
    let ipv6 = table_family == NFPROTO_INET;
    let mut rules = vec![vec![
        NftExpr::CtLoad {
            key: NFT_CT_STATE,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: CT_STATE_ESTABLISHED_RELATED.to_ne_bytes().to_vec(),
            xor: vec![0; 4],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: vec![0; 4],
        },
        verdict(NF_ACCEPT, None),
    ]];
    // Fail-closed gate for unprogrammed source pod IPs hitting the host node.
    for c in cidrs {
        let v6 = c.addr().is_ipv6();
        if v6 && !ipv6 {
            continue;
        }
        let mut e = Vec::with_capacity(if ipv6 { 10 } else { 8 });
        push_family_match(&mut e, v6, table_family);
        e.push(load_addr(v6, false));
        e.extend(mask_reg(v6, c.prefix()));
        e.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: ip_key(c.addr()),
        });
        e.push(load_addr(v6, false));
        e.push(NftExpr::Lookup {
            set: pick(SET_KNOWN, v6).to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: Some(NFT_LOOKUP_F_INV),
        });
        e.extend([NftExpr::Counter, verdict(NF_DROP, None)]);
        rules.push(e);
    }
    // Egress of the source pod destined to the local node.
    for v6 in [false, true] {
        if v6 && !ipv6 {
            continue;
        }
        let mut e = Vec::with_capacity(if ipv6 { 4 } else { 2 });
        push_family_match(&mut e, v6, table_family);
        e.push(load_addr(v6, false));
        e.push(NftExpr::Lookup {
            set: pick(MAP_EGRESS, v6).to_owned(),
            sreg: NFT_REG_1,
            dreg: Some(NFT_REG_VERDICT),
            flags: None,
        });
        rules.push(e);
    }
    rules
}

/// Renders `rs` as generation `generation` for `inet` (`NFPROTO_INET`).
#[must_use]
pub fn render(rs: &Ruleset, generation: u64) -> Rendered {
    render_for(rs, generation, NFPROTO_INET)
}

/// Renders `rs` as generation `generation` for table family `table_family`
/// (`NFPROTO_INET` dual-stack or `NFPROTO_IPV4` IPv4-only).
#[must_use]
pub fn render_for(rs: &Ruleset, generation: u64, table_family: u8) -> Rendered {
    let ipv6 = table_family == NFPROTO_INET;
    let mut out = Rendered::default();
    let mut known: [Vec<SetElem>; 2] = [Vec::new(), Vec::new()];
    let mut ing: [Vec<SetElem>; 2] = [Vec::new(), Vec::new()];
    let mut eg: [Vec<SetElem>; 2] = [Vec::new(), Vec::new()];
    for (k, pod) in rs.pods.iter().enumerate() {
        if !ipv6 && !pod.ips.iter().any(IpAddr::is_ipv4) {
            continue;
        }
        let chains = [
            // Ingress chains match the far side = source; egress = destination.
            (pod.ingress.as_ref(), 'i', false, &mut ing),
            (pod.egress.as_ref(), 'e', true, &mut eg),
        ];
        for (plan, dir, far_is_dst, map) in chains {
            let Some(plan) = plan else { continue };
            let name = pod_chain(dir, generation, k);
            render_chain(&name, plan, far_is_dst, table_family, &mut out);
            for ip in &pod.ips {
                if ip.is_ipv6() && !ipv6 {
                    continue;
                }
                if let Some(m) = map.get_mut(fam(ip.is_ipv6())) {
                    m.push(SetElem {
                        key: ip_small_key(*ip),
                        data: SetElemData::Verdict {
                            code: NFT_JUMP,
                            chain: Some(name.clone()),
                        },
                    });
                }
            }
        }
    }
    for ip in &rs.known_ips {
        if ip.is_ipv6() && !ipv6 {
            continue;
        }
        if let Some(m) = known.get_mut(fam(ip.is_ipv6())) {
            m.push(SetElem {
                key: ip_small_key(*ip),
                data: SetElemData::None,
            });
        }
    }
    let tbl = table_arc();
    out.cutover.push(NftOp::FlushChain {
        family: table_family,
        table: Arc::clone(&tbl),
        chain: CHAIN_FORWARD.to_owned(),
    });
    out.cutover.push(NftOp::FlushChain {
        family: table_family,
        table: Arc::clone(&tbl),
        chain: CHAIN_INPUT.to_owned(),
    });
    let sets = [(SET_KNOWN, known), (MAP_INGRESS, ing), (MAP_EGRESS, eg)];
    for (names, elems) in sets {
        for (idx, (name, mut elems)) in names.into_iter().zip(elems).enumerate() {
            if idx == 1 && !ipv6 {
                continue;
            }
            elems.sort_by(|a, b| a.key.cmp(&b.key));
            elems.dedup_by(|a, b| a.key == b.key);
            out.cutover.push(NftOp::FlushSet {
                family: table_family,
                table: Arc::clone(&tbl),
                set: name.to_owned(),
            });
            for chunk in elems.chunks(MAX_SET_ELEMS_PER_MSG / 2) {
                out.cutover.push(NftOp::AddSetElems {
                    family: table_family,
                    table: Arc::clone(&tbl),
                    set: name.to_owned(),
                    elems: chunk.to_vec(),
                });
            }
        }
    }
    out.cutover.extend(
        forward_rules(&rs.gate_cidrs, table_family)
            .into_iter()
            .map(|exprs| NftOp::AddRule {
                family: table_family,
                table: table(),
                chain: CHAIN_FORWARD.to_owned(),
                exprs,
            }),
    );
    out.cutover.extend(
        input_rules(&rs.gate_cidrs, table_family)
            .into_iter()
            .map(|exprs| NftOp::AddRule {
                family: table_family,
                table: table(),
                chain: CHAIN_INPUT.to_owned(),
                exprs,
            }),
    );
    out
}
