//! Node-level pod egress masquerade of the default pod network
//! ([`crate::default_cni`], whose ptp plugin runs with `ipMasq: false`).
//!
//! One nftables table `ip rustkube_podnet` (owner-marked, replaced
//! atomically) with one `nat` POSTROUTING chain (Flannel-style):
//!
//! ```text
//! ip daddr <pod range> accept         # pod -> pod (any node): source kept
//! ip daddr 224.0.0.0/4 accept         # multicast
//! oifname <overlay device> accept     # vxlan / auto only: pod -> overlay peer
//! ip saddr <pod range> masquerade     # pod -> outside: node address
//! ```
//!
//! so cross-node pod traffic keeps the client pod's source IP (what
//! NetworkPolicy peer selectors and servers see) while pod egress to
//! everything outside the pod ranges still leaves with the node address.
//!
//! The overlay device carries only traffic to overlay peers: other nodes'
//! pod ranges and the API servers without a Node that advertise a matching
//! VXLAN record (F-209, `crate::node_network`), whose replies to the pod
//! range return over that same device. Masquerading such a packet would
//! give it the address of another interface (the device has no IPv4
//! address), so a peer with a strict `rp_filter` drops it: pod -> API
//! through the overlay would fail. The `oifname` accept keeps the pod
//! source there; once a peer's entries are withdrawn its traffic leaves on
//! the underlay and is masqueraded again. NetworkPolicy is unaffected: it
//! filters in the `forward` hook, before this `nat` POSTROUTING chain.
//! The server knows the cluster pod CIDR (`--pod-cidr`); a `rustkube agent`
//! worker uses every Node's `spec.podCIDR` ([`crate::node_network`]).

use std::net::Ipv4Addr;

use rk_proxy::rk_proxy_nft::wire::{
    NFT_CMP_EQ, NFT_META_OIFNAME, NFT_PAYLOAD_NETWORK_HEADER, NFT_REG_1, encode_ifname16,
};
use rk_proxy::rk_proxy_nft::{
    BaseChainHook, NF_ACCEPT, NF_INET_POST_ROUTING, NFPROTO_IPV4, NetlinkNftBackend, NftBackend,
    NftError, NftExpr, NftOp, NftTransaction, PRIO_SRCNAT, TableOwnerProbe,
};

use crate::config::Ipv4Cidr;

/// Table name (family `ip`).
pub const TABLE: &str = "rustkube_podnet";
/// Its only chain.
pub const CHAIN: &str = "postrouting";
/// `NFTA_TABLE_USERDATA` owner marker of [`TABLE`].
pub const OWNER: &[u8] = b"rustkube-podnet";
const MULTICAST: (Ipv4Addr, u8) = (Ipv4Addr::new(224, 0, 0, 0), 4);
/// IPv4 header offsets of the source / destination address.
const SADDR: u32 = 12;
const DADDR: u32 = 16;

fn mask(prefix: u8) -> [u8; 4] {
    let m = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    m.to_be_bytes()
}

/// `ip <saddr|daddr> <net>/<prefix>` match expressions.
fn match_net(offset: u32, net: Ipv4Addr, prefix: u8) -> [NftExpr; 3] {
    let m = mask(prefix);
    let masked = u32::from(net) & u32::from_be_bytes(m);
    [
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len: 4,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: m.to_vec(),
            xor: vec![0; 4],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: masked.to_be_bytes().to_vec(),
        },
    ]
}

/// Sorted, deduplicated pod ranges with any range inside another dropped.
#[must_use]
pub fn normalize(ranges: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let mut v: Vec<Ipv4Cidr> = ranges.to_vec();
    v.sort_by_key(|c| (c.prefix, u32::from(c.addr)));
    let mut out: Vec<Ipv4Cidr> = Vec::new();
    for c in v {
        if !out.iter().any(|o| o.contains_cidr(c)) {
            out.push(c);
        }
    }
    out.sort_by_key(|c| (u32::from(c.addr), c.prefix));
    out
}

/// The transaction that atomically (re)creates [`TABLE`] for `ranges`
/// (already [`normalize`]d; empty: the table only, no rules) and, with
/// pod ranges, the `oifname` accept of `overlay_device` (its 16-byte
/// `IFNAMSIZ` match buffer; `None` without an overlay), given what
/// [`TableOwnerProbe`] found:
///
/// - absent: an exclusive create (fails if the table appeared meanwhile);
/// - present with our [`OWNER`] marker: delete + exclusive create, one
///   atomic replace of what an earlier run left;
/// - anything else (another tool's table, or one without a marker): `None`,
///   never touched. F-132: a same-named table is not proof of ownership.
#[must_use]
pub fn masquerade_transaction(
    probe: &TableOwnerProbe,
    ranges: &[Ipv4Cidr],
    overlay_device: Option<&[u8]>,
) -> Option<NftTransaction> {
    let mut t = NftTransaction::new();
    let family = NFPROTO_IPV4;
    let table = TABLE.to_owned();
    match probe {
        TableOwnerProbe::Absent => {}
        TableOwnerProbe::Present {
            userdata: Some(owner),
        } if owner.as_slice() == OWNER => {
            t.push(NftOp::DeleteTable {
                family,
                name: table.clone(),
            });
        }
        TableOwnerProbe::Present { .. } => return None,
    }
    t.push(NftOp::CreateTableExclusive {
        family,
        name: table.clone(),
        owner: OWNER.to_vec(),
    });
    t.push(NftOp::AddBaseChain {
        family,
        table: table.clone(),
        name: CHAIN.to_owned(),
        hook: BaseChainHook {
            chain_type: "nat".to_owned(),
            hooknum: NF_INET_POST_ROUTING,
            priority: PRIO_SRCNAT,
            policy: NF_ACCEPT,
        },
    });
    let mut rule = |exprs: Vec<NftExpr>| {
        t.push(NftOp::AddRule {
            family,
            table: table.clone(),
            chain: CHAIN.to_owned(),
            exprs,
        });
    };
    let accept = || NftExpr::ImmediateVerdict {
        code: NF_ACCEPT,
        chain: None,
    };
    for r in ranges {
        let mut e = match_net(DADDR, r.addr, r.prefix).to_vec();
        e.push(accept());
        rule(e);
    }
    if !ranges.is_empty() {
        let mut e = match_net(DADDR, MULTICAST.0, MULTICAST.1).to_vec();
        e.push(accept());
        rule(e);
        if let Some(dev) = overlay_device {
            rule(vec![
                NftExpr::MetaLoad {
                    key: NFT_META_OIFNAME,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: NFT_CMP_EQ,
                    data: dev.to_vec(),
                },
                accept(),
            ]);
        }
    }
    for r in ranges {
        let mut e = match_net(SADDR, r.addr, r.prefix).to_vec();
        e.push(NftExpr::Counter);
        e.push(NftExpr::Masq { flags: None });
        rule(e);
    }
    Some(t)
}

/// Ruleset generation conflicts (another writer committed between our
/// probe and our batch) retried before giving up.
const GENID_ATTEMPTS: usize = 5;

/// Why [`ensure`] refuses to touch [`TABLE`].
fn foreign_table(probe: &TableOwnerProbe) -> String {
    let marker = match probe {
        TableOwnerProbe::Present { userdata: Some(u) } => {
            format!("owner marker {:?}", String::from_utf8_lossy(u))
        }
        _ => "no owner marker".to_owned(),
    };
    format!(
        "nftables table ip {TABLE} exists with {marker}, not rustkube's; refusing to replace \
         another tool's table. Rename that tool's table, or remove it if it is stale \
         (`nft delete table ip {TABLE}`), then restart"
    )
}

/// Programs [`masquerade_transaction`] into the host's nftables (blocking
/// netlink; needs `CAP_NET_ADMIN`).
///
/// F-132: reads the ruleset generation, probes [`TABLE`]'s owner marker,
/// and commits pinned to that generation, so the table is replaced only
/// when it is ours at the moment of the commit; a foreign table is refused.
///
/// # Errors
/// The nftables error, an invalid `overlay_device` name, or the refusal of
/// a foreign table, as text.
pub fn ensure(ranges: &[Ipv4Cidr], overlay_device: Option<&str>) -> Result<(), String> {
    let ranges = normalize(ranges);
    let nft = |e: NftError| format!("nftables ip {TABLE}: {e}");
    let overlay_device = overlay_device
        .map(encode_ifname16)
        .transpose()
        .map_err(nft)?;
    let b = NetlinkNftBackend::open().map_err(nft)?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let genid = b.get_genid().map_err(nft)?;
        let probe = b.probe_table_owner_in(NFPROTO_IPV4, TABLE).map_err(nft)?;
        let txn = masquerade_transaction(&probe, &ranges, overlay_device.as_deref())
            .ok_or_else(|| foreign_table(&probe))?;
        match b.apply_transaction_at_genid(&txn, genid) {
            Ok(_stats) => return Ok(()),
            Err(e) if e.is_genid_conflict() && attempt < GENID_ATTEMPTS => {}
            Err(e) => return Err(nft(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Ipv4Cidr {
        let (a, p) = s.split_once('/').unwrap_or((s, "32"));
        Ipv4Cidr {
            addr: a.parse().unwrap_or_else(|e| panic!("{s}: {e}")),
            prefix: p.parse().unwrap_or(32),
        }
    }

    /// The transaction for a host without the table.
    fn fresh(ranges: &[Ipv4Cidr]) -> NftTransaction {
        masquerade_transaction(&TableOwnerProbe::Absent, ranges, None).expect("absent table")
    }

    /// The same with the overlay device `rk.vxlan`.
    fn fresh_overlay(ranges: &[Ipv4Cidr]) -> NftTransaction {
        let dev = encode_ifname16("rk.vxlan").expect("valid name");
        masquerade_transaction(&TableOwnerProbe::Absent, ranges, Some(&dev)).expect("absent table")
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Verdict {
        Accept,
        Masquerade,
        /// No rule matched: chain policy (accept, source kept).
        Policy,
    }

    /// Evaluates the chain's rules on an IPv4 packet `src -> dst` leaving
    /// on `eth0` (the expression subset [`masquerade_transaction`] emits).
    fn eval(t: &NftTransaction, src: &str, dst: &str) -> Verdict {
        eval_on(t, src, dst, "eth0")
    }

    /// [`eval`] for a packet leaving on `oif`.
    fn eval_on(t: &NftTransaction, src: &str, dst: &str, oif: &str) -> Verdict {
        let oifname = encode_ifname16(oif).expect("valid name");
        let mut hdr = [0u8; 20];
        hdr[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
        hdr[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        'rules: for op in &t.ops {
            let NftOp::AddRule { exprs, chain, .. } = op else {
                continue;
            };
            assert_eq!(chain, CHAIN);
            let mut reg: Vec<u8> = Vec::new();
            for e in exprs {
                match e {
                    NftExpr::PayloadLoad {
                        base, offset, len, ..
                    } => {
                        assert_eq!((*base, *len), (NFT_PAYLOAD_NETWORK_HEADER, 4));
                        let o = usize::try_from(*offset).unwrap();
                        reg = hdr[o..o + 4].to_vec();
                    }
                    NftExpr::MetaLoad { key, .. } => {
                        assert_eq!(*key, NFT_META_OIFNAME);
                        reg.clone_from(&oifname);
                    }
                    NftExpr::BitwiseMaskXor { mask, xor, .. } => {
                        for ((r, m), x) in reg.iter_mut().zip(mask).zip(xor) {
                            *r = (*r & m) ^ x;
                        }
                    }
                    NftExpr::Cmp { op, data, .. } => {
                        assert_eq!(*op, NFT_CMP_EQ);
                        if reg[..] != data[..] {
                            continue 'rules;
                        }
                    }
                    NftExpr::Counter => {}
                    NftExpr::ImmediateVerdict { code, .. } => {
                        assert_eq!(*code, NF_ACCEPT);
                        return Verdict::Accept;
                    }
                    NftExpr::Masq { .. } => return Verdict::Masquerade,
                    other => panic!("unexpected expression {other:?}"),
                }
            }
        }
        Verdict::Policy
    }

    #[test]
    fn table_is_replaced_atomically_with_one_nat_postrouting_chain() {
        let ours = TableOwnerProbe::Present {
            userdata: Some(OWNER.to_vec()),
        };
        let t = masquerade_transaction(&ours, &[cidr("10.244.0.0/16")], None).expect("our table");
        assert!(
            matches!(&t.ops[0], NftOp::DeleteTable { family, name } if *family == NFPROTO_IPV4 && name == TABLE)
        );
        assert!(
            matches!(&t.ops[1], NftOp::CreateTableExclusive { family, name, owner } if *family == NFPROTO_IPV4 && name == TABLE && owner == OWNER)
        );
        // Without the table: the exclusive create alone (no blind add+delete).
        let created = fresh(&[cidr("10.244.0.0/16")]);
        assert!(
            matches!(&created.ops[0], NftOp::CreateTableExclusive { name, .. } if name == TABLE)
        );
        assert_eq!(created.ops[1..], t.ops[2..]);
        let t = created;
        let NftOp::AddBaseChain { name, hook, .. } = &t.ops[1] else {
            panic!("{:?}", t.ops[1]);
        };
        assert_eq!(name, CHAIN);
        assert_eq!(hook.chain_type, "nat");
        assert_eq!(hook.hooknum, NF_INET_POST_ROUTING);
        assert_eq!((hook.priority, hook.policy), (PRIO_SRCNAT, NF_ACCEPT));
        // 1 daddr accept + multicast accept + 1 saddr masquerade.
        assert_eq!(t.ops.len(), 2 + 3);
        let NftOp::AddRule { exprs, .. } = &t.ops[2] else {
            panic!();
        };
        assert_eq!(
            exprs[1],
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: vec![255, 255, 0, 0],
                xor: vec![0; 4],
            }
        );
        assert!(matches!(&exprs[2], NftExpr::Cmp { data, .. } if data == &[10, 244, 0, 0]));
    }

    #[test]
    fn cluster_cidr_keeps_pod_to_pod_sources_and_masquerades_egress() {
        let t = fresh(&normalize(&[cidr("10.244.0.0/16")]));
        // Pod -> pod on another node (host-gw route): source preserved.
        assert_eq!(eval(&t, "10.244.1.5", "10.244.2.7"), Verdict::Accept);
        // Pod -> pod on the same node.
        assert_eq!(eval(&t, "10.244.1.5", "10.244.1.9"), Verdict::Accept);
        // Pod egress (internet, node IPs, other LANs): masqueraded.
        assert_eq!(eval(&t, "10.244.1.5", "203.0.113.9"), Verdict::Masquerade);
        assert_eq!(eval(&t, "10.244.0.5", "192.0.2.10"), Verdict::Masquerade);
        // Multicast is left alone.
        assert_eq!(eval(&t, "10.244.1.5", "224.0.0.251"), Verdict::Accept);
        // Host traffic is never touched (also to pods).
        assert_eq!(eval(&t, "192.0.2.10", "203.0.113.9"), Verdict::Policy);
        assert_eq!(eval(&t, "192.0.2.10", "10.244.1.5"), Verdict::Accept);
    }

    /// F-209: a pod's packet routed into the overlay device (to an API
    /// server peer without a Node, by the reply-path rule) keeps its pod
    /// source, so a strict-`rp_filter` peer accepts it on its device; the
    /// same destination over the underlay is still masqueraded.
    #[test]
    fn pod_traffic_into_the_overlay_device_keeps_its_source() {
        let ranges = normalize(&[cidr("10.244.0.0/24"), cidr("10.244.1.0/24")]);
        let t = fresh_overlay(&ranges);
        assert_eq!(
            eval_on(&t, "10.244.0.3", "192.0.2.11", "rk.vxlan"),
            Verdict::Accept
        );
        assert_eq!(
            eval_on(&t, "10.244.0.3", "192.0.2.11", "eth0"),
            Verdict::Masquerade
        );
        assert_eq!(
            eval_on(&t, "10.244.0.3", "10.244.1.7", "rk.vxlan"),
            Verdict::Accept
        );
        // Host traffic is never masqueraded, on either device.
        assert_eq!(
            eval_on(&t, "192.0.2.12", "192.0.2.11", "rk.vxlan"),
            Verdict::Accept
        );
        // The accept sits after the pod-range and multicast accepts, before
        // the masquerade rules.
        let rules: Vec<_> = t
            .ops
            .iter()
            .filter_map(|op| match op {
                NftOp::AddRule { exprs, .. } => Some(exprs),
                _ => None,
            })
            .collect();
        assert_eq!(rules.len(), 2 + 1 + 1 + 2);
        assert!(matches!(rules[3][0], NftExpr::MetaLoad { key, .. } if key == NFT_META_OIFNAME));
        assert!(matches!(rules[4].last(), Some(NftExpr::Masq { .. })));
        // Without an overlay (host-gw) the same packet is masqueraded, and
        // without pod ranges there are no rules at all.
        assert_eq!(
            eval_on(&fresh(&ranges), "10.244.0.3", "192.0.2.11", "rk.vxlan"),
            Verdict::Masquerade
        );
        assert_eq!(fresh_overlay(&[]).ops.len(), 2);
    }

    #[test]
    fn node_pod_cidrs_cover_every_node() {
        let ranges = normalize(&[
            cidr("10.244.2.0/24"),
            cidr("10.244.0.0/24"),
            cidr("10.244.1.0/24"),
            cidr("10.244.1.0/24"),
        ]);
        assert_eq!(ranges.len(), 3);
        let t = fresh(&ranges);
        for (src, dst) in [("10.244.0.5", "10.244.2.7"), ("10.244.2.7", "10.244.1.3")] {
            assert_eq!(eval(&t, src, dst), Verdict::Accept, "{src} -> {dst}");
        }
        assert_eq!(eval(&t, "10.244.2.7", "198.51.100.1"), Verdict::Masquerade);
        // Not a pod range (yet): not a pod source either.
        assert_eq!(eval(&t, "10.244.3.4", "198.51.100.1"), Verdict::Policy);
    }

    #[test]
    fn normalize_drops_nested_ranges_and_empty_renders_no_rules() {
        assert_eq!(
            normalize(&[cidr("10.244.1.0/24"), cidr("10.244.0.0/16")]),
            vec![cidr("10.244.0.0/16")]
        );
        assert_eq!(fresh(&[]).ops.len(), 2);
    }

    #[test]
    fn a_foreign_or_unmarked_same_named_table_is_never_replaced() {
        for userdata in [None, Some(b"someone-else".to_vec()), Some(Vec::new())] {
            let probe = TableOwnerProbe::Present { userdata };
            assert_eq!(
                masquerade_transaction(&probe, &[cidr("10.244.0.0/16")], None),
                None,
                "{probe:?}"
            );
            let why = foreign_table(&probe);
            assert!(why.contains("refusing"), "{why}");
            assert!(
                why.contains(&format!("nft delete table ip {TABLE}")),
                "{why}"
            );
        }
        assert!(
            foreign_table(&TableOwnerProbe::Present { userdata: None }).contains("no owner marker")
        );
    }
}
