//! Test-only `nf_tables` interpreter over a [`FakeTableState`]: runs a packet
//! through the installed base chains the way the kernel evaluates them, to pin
//! [`rk_proxy_nft::dispatch`] to the rules the applier actually generates.
//!
//! Supports exactly the expressions the dispatch ruleset uses and panics on
//! anything else, so a generator change that the interpreter cannot follow
//! fails loudly instead of agreeing by accident. `numgen` forks evaluation
//! over every value. The ClientIP affinity map starts empty, so an affinity
//! lookup misses and the numgen rule after it runs; an affinity hit can only
//! pick a backend in the active-endpoint set, which numgen already covers.

#![allow(clippy::panic, clippy::unwrap_used)]
#![expect(
    dead_code,
    reason = "RC16FC-07-R8: the dispatch oracle agreement test (next slice) drives it"
)]

use std::collections::BTreeSet;
use std::net::IpAddr;

use rk_proxy_nft::wire::{
    NF_ACCEPT, NF_DROP, NFPROTO_IPV4, NFPROTO_IPV6, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_GOTO, NFT_JUMP,
    NFT_META_IIFNAME, NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_NAT_DNAT,
    NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_RETURN, NFTA_FIB_F_DADDR,
    NFTA_FIB_F_SADDR, RTN_LOCAL,
};
use rk_proxy_nft::{FakeTableState, NftExpr, SetElemData};

const REG_BYTES: usize = 4 * 20;

/// A packet entering the dispatch hooks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EvalPacket {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    pub(crate) l4proto: u8,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) iifname: &'static str,
}

/// Final fate of a packet after the NAT and filter hooks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum EvalOutcome {
    Dnat(IpAddr, u16),
    Drop,
    Reject,
    Accept,
}

#[derive(Clone, Copy, Debug)]
enum HookEnd {
    Accept(Option<(IpAddr, u16)>),
    Drop,
    Reject,
}

#[derive(Clone)]
struct Exec {
    regs: [u8; REG_BYTES],
    mark: u32,
    stack: Vec<(String, usize)>,
    chain: String,
    rule: usize,
    expr: usize,
}

/// Register number to byte offset in the 4-byte-word register file
/// (`nft_parse_register`: `NFT_REG_1..4` are 16-byte, `NFT_REG32_*` 4-byte).
fn reg_off(reg: u32) -> usize {
    let unit = if reg <= 4 { reg * 4 } else { reg - 8 + 4 };
    usize::try_from(unit).unwrap() * 4
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn bytes_ip(b: &[u8]) -> IpAddr {
    match b.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(b).unwrap()),
        16 => IpAddr::from(<[u8; 16]>::try_from(b).unwrap()),
        n => panic!("bad address length {n}"),
    }
}

struct Ctx<'a> {
    table: &'a FakeTableState,
    pkt: EvalPacket,
    local: &'a dyn Fn(IpAddr) -> bool,
    net: Vec<u8>,
    transport: [u8; 8],
}

impl Ctx<'_> {
    fn new<'a>(
        table: &'a FakeTableState,
        pkt: EvalPacket,
        local: &'a dyn Fn(IpAddr) -> bool,
    ) -> Ctx<'a> {
        let mut net = match pkt.dst {
            IpAddr::V4(_) => vec![0; 20],
            IpAddr::V6(_) => vec![0; 40],
        };
        let (s, d) = match pkt.dst {
            IpAddr::V4(_) => (12, 16),
            IpAddr::V6(_) => (8, 24),
        };
        let (sb, db) = (ip_bytes(pkt.src), ip_bytes(pkt.dst));
        net[s..s + sb.len()].copy_from_slice(&sb);
        net[d..d + db.len()].copy_from_slice(&db);
        let mut transport = [0; 8];
        transport[0..2].copy_from_slice(&pkt.sport.to_be_bytes());
        transport[2..4].copy_from_slice(&pkt.dport.to_be_bytes());
        Ctx {
            table,
            pkt,
            local,
            net,
            transport,
        }
    }

    fn store(regs: &mut [u8; REG_BYTES], reg: u32, data: &[u8]) {
        let off = reg_off(reg);
        let padded = data.len().div_ceil(4) * 4;
        regs[off..off + padded].fill(0);
        regs[off..off + data.len()].copy_from_slice(data);
    }

    fn rules(&self, chain: &str) -> &[Vec<NftExpr>] {
        &self
            .table
            .chains
            .get(chain)
            .unwrap_or_else(|| panic!("missing chain {chain}"))
            .rules
    }

    /// Runs the hook starting at base chain `base`.
    fn run_hook(&self, base: &str) -> Vec<HookEnd> {
        let exec = Exec {
            regs: [0; REG_BYTES],
            mark: 0,
            stack: Vec::new(),
            chain: base.to_owned(),
            rule: 0,
            expr: 0,
        };
        let mut out = Vec::new();
        self.run(exec, &mut out);
        out
    }

    fn run(&self, mut ex: Exec, out: &mut Vec<HookEnd>) {
        loop {
            let rules = self.rules(&ex.chain);
            let Some(rule) = rules.get(ex.rule) else {
                // End of chain: implicit return, or the base chain's accept policy.
                match ex.stack.pop() {
                    Some((chain, rule)) => {
                        ex.chain = chain;
                        ex.rule = rule;
                        ex.expr = 0;
                        continue;
                    }
                    None => {
                        out.push(HookEnd::Accept(None));
                        return;
                    }
                }
            };
            let mut verdict: Option<(u32, Option<String>)> = None;
            let mut broke = false;
            while let Some(expr) = rule.get(ex.expr) {
                ex.expr += 1;
                match expr {
                    NftExpr::Counter | NftExpr::Dynset { .. } => {}
                    NftExpr::MetaLoad { key, dreg } => {
                        let data = match *key {
                            NFT_META_NFPROTO => vec![match self.pkt.dst {
                                IpAddr::V4(_) => NFPROTO_IPV4,
                                IpAddr::V6(_) => NFPROTO_IPV6,
                            }],
                            NFT_META_L4PROTO => vec![self.pkt.l4proto],
                            NFT_META_IIFNAME => {
                                let mut name = [0u8; 16];
                                let b = self.pkt.iifname.as_bytes();
                                name[..b.len()].copy_from_slice(b);
                                name.to_vec()
                            }
                            NFT_META_MARK => ex.mark.to_ne_bytes().to_vec(),
                            other => panic!("unsupported meta key {other}"),
                        };
                        Self::store(&mut ex.regs, *dreg, &data);
                    }
                    NftExpr::MetaSet { key, sreg } => {
                        assert_eq!(*key, NFT_META_MARK, "unsupported meta set");
                        let off = reg_off(*sreg);
                        ex.mark = u32::from_ne_bytes(ex.regs[off..off + 4].try_into().unwrap());
                    }
                    NftExpr::PayloadLoad {
                        base,
                        offset,
                        len,
                        dreg,
                    } => {
                        let (o, l) = (*offset as usize, *len as usize);
                        let src: &[u8] = match *base {
                            NFT_PAYLOAD_NETWORK_HEADER => &self.net,
                            NFT_PAYLOAD_TRANSPORT_HEADER => &self.transport,
                            other => panic!("unsupported payload base {other}"),
                        };
                        let data = src[o..o + l].to_vec();
                        Self::store(&mut ex.regs, *dreg, &data);
                    }
                    NftExpr::BitwiseMaskXor {
                        sreg,
                        dreg,
                        len,
                        mask,
                        xor,
                    } => {
                        let l = *len as usize;
                        let s = reg_off(*sreg);
                        let data: Vec<u8> = (0..l)
                            .map(|i| (ex.regs[s + i] & mask[i]) ^ xor[i])
                            .collect();
                        Self::store(&mut ex.regs, *dreg, &data);
                    }
                    NftExpr::Cmp { sreg, op, data } => {
                        let s = reg_off(*sreg);
                        let eq = ex.regs[s..s + data.len()] == data[..];
                        let hit = match *op {
                            NFT_CMP_EQ => eq,
                            NFT_CMP_NEQ => !eq,
                            other => panic!("unsupported cmp op {other}"),
                        };
                        if !hit {
                            broke = true;
                            break;
                        }
                    }
                    NftExpr::Lookup {
                        set,
                        sreg,
                        dreg,
                        flags,
                    } => {
                        assert!(flags.is_none(), "unsupported lookup flags");
                        let st = self
                            .table
                            .sets
                            .get(set)
                            .unwrap_or_else(|| panic!("missing set {set}"));
                        let s = reg_off(*sreg);
                        let key = &ex.regs[s..s + st.spec.key_len as usize];
                        let Some(data) = st.elements.get(key) else {
                            broke = true;
                            break;
                        };
                        match (dreg, data) {
                            (None, _) => {}
                            (Some(0), SetElemData::Verdict { code, chain }) => {
                                verdict = Some((*code, chain.clone()));
                            }
                            (Some(r), SetElemData::Value(v)) if *r != 0 => {
                                let v = v.clone();
                                Self::store(&mut ex.regs, *r, &v);
                            }
                            other => panic!("unsupported lookup result {other:?}"),
                        }
                    }
                    NftExpr::Fib {
                        dreg,
                        result,
                        flags,
                    } => {
                        assert_eq!(*result, 3, "only addrtype fib is supported");
                        let ip = match *flags {
                            NFTA_FIB_F_DADDR => self.pkt.dst,
                            NFTA_FIB_F_SADDR => self.pkt.src,
                            other => panic!("unsupported fib flags {other}"),
                        };
                        let rtn: u32 = if (self.local)(ip) {
                            u32::from(RTN_LOCAL)
                        } else {
                            1
                        };
                        Self::store(&mut ex.regs, *dreg, &rtn.to_ne_bytes());
                    }
                    NftExpr::ImmediateValue { dreg, data } => {
                        let d = data.clone();
                        Self::store(&mut ex.regs, *dreg, &d);
                    }
                    NftExpr::ImmediateVerdict { code, chain } => {
                        verdict = Some((*code, chain.clone()));
                    }
                    NftExpr::Numgen {
                        dreg,
                        modulus,
                        offset,
                        ..
                    } => {
                        for n in 1..*modulus {
                            let mut fork = ex.clone();
                            Self::store(&mut fork.regs, *dreg, &(n + offset).to_ne_bytes());
                            self.run(fork, out);
                        }
                        Self::store(&mut ex.regs, *dreg, &offset.to_ne_bytes());
                    }
                    NftExpr::Nat {
                        nat_type,
                        addr_min_reg,
                        proto_min_reg,
                        flags,
                        ..
                    } => {
                        assert_eq!(*nat_type, NFT_NAT_DNAT, "only DNAT is supported");
                        assert!(flags.is_none(), "unsupported nat flags");
                        let a = reg_off(*addr_min_reg);
                        let alen = match self.pkt.dst {
                            IpAddr::V4(_) => 4,
                            IpAddr::V6(_) => 16,
                        };
                        let addr = bytes_ip(&ex.regs[a..a + alen]);
                        let p = reg_off(proto_min_reg.expect("DNAT without a port"));
                        let port = u16::from_be_bytes([ex.regs[p], ex.regs[p + 1]]);
                        out.push(HookEnd::Accept(Some((addr, port))));
                        return;
                    }
                    NftExpr::Reject { .. } => {
                        out.push(HookEnd::Reject);
                        return;
                    }
                    other => panic!("unsupported expression {other:?}"),
                }
            }
            if broke {
                ex.rule += 1;
                ex.expr = 0;
                continue;
            }
            match verdict {
                None => {
                    ex.rule += 1;
                    ex.expr = 0;
                }
                Some((NF_ACCEPT, _)) => {
                    out.push(HookEnd::Accept(None));
                    return;
                }
                Some((NF_DROP, _)) => {
                    out.push(HookEnd::Drop);
                    return;
                }
                Some((NFT_JUMP, Some(target))) => {
                    ex.stack.push((ex.chain.clone(), ex.rule + 1));
                    ex.chain = target;
                    ex.rule = 0;
                    ex.expr = 0;
                }
                Some((NFT_GOTO, Some(target))) => {
                    ex.chain = target;
                    ex.rule = 0;
                    ex.expr = 0;
                }
                Some((NFT_RETURN, _)) => match ex.stack.pop() {
                    Some((chain, rule)) => {
                        ex.chain = chain;
                        ex.rule = rule;
                        ex.expr = 0;
                    }
                    None => {
                        out.push(HookEnd::Accept(None));
                        return;
                    }
                },
                Some(other) => panic!("unsupported verdict {other:?}"),
            }
        }
    }
}

/// Every outcome of `pkt` through `table`'s `prerouting` (NAT) then
/// `filter_prerouting` (filter, on the translated packet) base chains.
pub(crate) fn eval(
    table: &FakeTableState,
    pkt: EvalPacket,
    local: &dyn Fn(IpAddr) -> bool,
) -> BTreeSet<EvalOutcome> {
    let mut outcomes = BTreeSet::new();
    for nat in Ctx::new(table, pkt, local).run_hook("prerouting") {
        let translated = match nat {
            HookEnd::Drop => {
                outcomes.insert(EvalOutcome::Drop);
                continue;
            }
            HookEnd::Reject => {
                outcomes.insert(EvalOutcome::Reject);
                continue;
            }
            HookEnd::Accept(dnat) => dnat,
        };
        let filter_pkt = match translated {
            Some((ip, port)) => EvalPacket {
                dst: ip,
                dport: port,
                ..pkt
            },
            None => pkt,
        };
        for end in Ctx::new(table, filter_pkt, local).run_hook("filter_prerouting") {
            outcomes.insert(match (end, translated) {
                (HookEnd::Drop, _) => EvalOutcome::Drop,
                (HookEnd::Reject, _) => EvalOutcome::Reject,
                (HookEnd::Accept(Some(_)), _) => panic!("DNAT in the filter hook"),
                (HookEnd::Accept(None), Some((ip, port))) => EvalOutcome::Dnat(ip, port),
                (HookEnd::Accept(None), None) => EvalOutcome::Accept,
            });
        }
    }
    outcomes
}
