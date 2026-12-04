//! Zero-`unsafe`, pure-Rust `NETLINK_NETFILTER` (`nf_tables` subsystem) codec
//! and atomic batch executor built directly on `rustix::net` (NO `libnftnl`,
//! NO `nft` subprocesses — per ADR-020 / ADR-023).
//!
//! Wire conventions (verified against Linux UAPI `netfilter/nfnetlink.h` and
//! `netfilter/nf_tables.h`):
//! * `nlmsghdr` and `nlattr` headers use host byte order (`to_ne_bytes`).
//! * `nfgenmsg.res_id` and all `NFTA_*` integer attributes use big-endian
//!   (`to_be_bytes`).
//! * Inside `NFTA_DATA_VALUE`, packet-header fields (`ip daddr`, `th dport`,
//!   NAT address/port) are big-endian, whereas host-native metadata (`meta mark`,
//!   `ct status`, `numgen`) are host-endian (`to_ne_bytes`).
//! * Every batch is framed by `NFNL_MSG_BATCH_BEGIN` .. `NFNL_MSG_BATCH_END`
//!   with `NLM_F_ACK` on `BATCH_END` (ADR-023 `BATCH_END`-only ACK).

#![deny(clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::error::SpikeError;

/// Default `SO_RCVTIMEO` bound applied to every `NETLINK_NETFILTER` socket so
/// kernel/socket stalls fail promptly instead of hanging indefinitely.
pub const NFNETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum length of an `nf_tables` table, chain, or set name (`NFT_*_MAXNAMELEN - 1`).
const MAX_NFT_NAME_LEN: usize = 255;

/// Upper bound on non-blocking drain reads after a rejected batch aborts early.
const MAX_ABORT_DRAIN_READS: usize = 512;

// Netlink framing constants (uapi/linux/netlink.h).
const NLMSG_HDRLEN: usize = 16;
/// Minimum payload length of `struct nlmsgerr` (`i32 error` + 16-byte embedded `nlmsghdr`).
const NLMSG_ERROR_MIN_PAYLOAD: usize = 4 + NLMSG_HDRLEN;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_MIN_TYPE: u16 = 0x10;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// nfnetlink framing (uapi/linux/netfilter/nfnetlink.h).
const NFNETLINK_V0: u8 = 0;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = NLMSG_MIN_TYPE;
const NFNL_MSG_BATCH_END: u16 = NLMSG_MIN_TYPE + 1;
const AF_UNSPEC: u8 = 0;

/// Netfilter protocol families (`enum nfproto` in `uapi/linux/netfilter.h`).
pub const NFPROTO_INET: u8 = 1;
/// IPv4 netfilter protocol family.
pub const NFPROTO_IPV4: u8 = 2;

/// Netfilter hook numbers (`enum nf_inet_hooks` in `uapi/linux/netfilter.h`).
pub const NF_INET_PRE_ROUTING: u32 = 0;
/// Forward hook.
pub const NF_INET_FORWARD: u32 = 2;
/// Local output hook.
pub const NF_INET_LOCAL_OUT: u32 = 3;
/// Post-routing hook.
pub const NF_INET_POST_ROUTING: u32 = 4;

/// Netfilter verdict `NF_ACCEPT`.
pub const NF_ACCEPT: u32 = 1;
/// `nf_tables` verdict `NFT_JUMP` (`-3i32 as u32`).
pub const NFT_JUMP: u32 = (-3i32) as u32;
/// `nf_tables` verdict `NFT_GOTO` (`-4i32 as u32`).
pub const NFT_GOTO: u32 = (-4i32) as u32;

// nf_tables message types (enum nf_tables_msg_types).
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_DELCHAIN: u16 = 5;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_GETRULE: u16 = 7;
const NFT_MSG_DELRULE: u16 = 8;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_DELSET: u16 = 11;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;

// List & data attributes.
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;

// Table attributes.
const NFTA_TABLE_NAME: u16 = 1;

// Chain & hook attributes.
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

// Rule & expr attributes.
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

// Set & set-element attributes.
const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_DATA_TYPE: u16 = 6;
const NFTA_SET_DATA_LEN: u16 = 7;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_DATA: u16 = 2;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

/// Set flag: dictionary map (`NFT_SET_MAP`).
pub const NFT_SET_MAP: u32 = 0x8;
/// Set data type: generic value (`NFT_DATA_VALUE`).
pub const NFT_DATA_VALUE: u32 = 0;
/// Set data type: verdict (`NFT_DATA_VERDICT`).
pub const NFT_DATA_VERDICT: u32 = 0xffff_ff00;

/// Register IDs (`enum nft_registers`).
pub const NFT_REG_VERDICT: u32 = 0;
/// 16-byte register 1 (`NFT_REG_1`).
pub const NFT_REG_1: u32 = 1;
/// 16-byte register 2 (`NFT_REG_2`).
pub const NFT_REG_2: u32 = 2;
/// 4-byte register 0 (`NFT_REG32_00`).
pub const NFT_REG32_00: u32 = 8;
/// 4-byte register 1 (`NFT_REG32_01`).
pub const NFT_REG32_01: u32 = 9;
/// 4-byte register 2 (`NFT_REG32_02`).
pub const NFT_REG32_02: u32 = 10;
/// 4-byte register 3 (`NFT_REG32_03`).
pub const NFT_REG32_03: u32 = 11;
/// 4-byte register 4 (`NFT_REG32_04`).
pub const NFT_REG32_04: u32 = 12;

/// Meta expression keys (`enum nft_meta_keys`).
pub const NFT_META_MARK: u32 = 3;
/// Input interface name (`NFT_META_IIFNAME`).
pub const NFT_META_IIFNAME: u32 = 6;
/// Output interface name (`NFT_META_OIFNAME`).
pub const NFT_META_OIFNAME: u32 = 7;
/// Netfilter protocol (`NFT_META_NFPROTO`).
pub const NFT_META_NFPROTO: u32 = 15;
/// Layer-4 protocol (`NFT_META_L4PROTO`).
pub const NFT_META_L4PROTO: u32 = 16;

/// Payload bases (`enum nft_payload_bases`).
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
/// Transport header base (`NFT_PAYLOAD_TRANSPORT_HEADER`).
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;

/// Comparison operators (`enum nft_cmp_ops`).
pub const NFT_CMP_EQ: u32 = 0;
/// Not equal (`NFT_CMP_NEQ`).
pub const NFT_CMP_NEQ: u32 = 1;
/// Greater than (`NFT_CMP_GT`).
pub const NFT_CMP_GT: u32 = 4;

/// NAT types (`enum nft_nat_types`).
pub const NFT_NAT_DNAT: u32 = 1;

/// Conntrack keys (`enum nft_ct_keys`).
pub const NFT_CT_STATUS: u32 = 2;
/// `IPS_DST_NAT` conntrack status bit (`1 << 5 = 0x20`).
pub const IPS_DST_NAT: u32 = 1 << 5;

/// Number generator types (`enum nft_ng_types`).
pub const NFT_NG_INCREMENTAL: u32 = 0;
/// Random number generator (`NFT_NG_RANDOM`).
pub const NFT_NG_RANDOM: u32 = 1;

/// Reject types (`enum nft_reject_types`).
pub const NFT_REJECT_TCP_RST: u32 = 1;
/// Abstracted ICMP unreachable (`NFT_REJECT_ICMPX_UNREACH`).
pub const NFT_REJECT_ICMPX_UNREACH: u32 = 2;
/// Port unreachable code (`NFT_REJECT_ICMPX_PORT_UNREACH`).
pub const NFT_REJECT_ICMPX_PORT_UNREACH: u8 = 1;

/// Routing expression key `NFT_RT_TCPMSS`.
pub const NFT_RT_TCPMSS: u32 = 3;
/// Byteorder op `NFT_BYTEORDER_HTON`.
pub const NFT_BYTEORDER_HTON: u32 = 1;
/// Extension header op `NFT_EXTHDR_OP_TCPOPT`.
pub const NFT_EXTHDR_OP_TCPOPT: u32 = 1;
/// TCP option kind for MSS (`TCPOPT_MAXSEG = 2`).
pub const TCPOPT_MAXSEG: u8 = 2;

// Expression-specific attribute IDs.
const NFTA_BYTEORDER_SREG: u16 = 1;
const NFTA_BYTEORDER_DREG: u16 = 2;
const NFTA_BYTEORDER_OP: u16 = 3;
const NFTA_BYTEORDER_LEN: u16 = 4;
const NFTA_BYTEORDER_SIZE: u16 = 5;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;

const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;

const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;

const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;

const NFTA_LOOKUP_SET: u16 = 1;
const NFTA_LOOKUP_SREG: u16 = 2;
const NFTA_LOOKUP_DREG: u16 = 3;
const NFTA_LOOKUP_FLAGS: u16 = 5;

const NFTA_NAT_TYPE: u16 = 1;
const NFTA_NAT_FAMILY: u16 = 2;
const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
const NFTA_NAT_REG_PROTO_MIN: u16 = 5;
const NFTA_NAT_FLAGS: u16 = 7;

const NFTA_MASQ_FLAGS: u16 = 1;

const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;

const NFTA_NG_DREG: u16 = 1;
const NFTA_NG_MODULUS: u16 = 2;
const NFTA_NG_TYPE: u16 = 3;
const NFTA_NG_OFFSET: u16 = 4;

const NFTA_REJECT_TYPE: u16 = 1;
const NFTA_REJECT_ICMP_CODE: u16 = 2;

const NFTA_EXTHDR_TYPE: u16 = 2;
const NFTA_EXTHDR_OFFSET: u16 = 3;
const NFTA_EXTHDR_LEN: u16 = 4;
const NFTA_EXTHDR_OP: u16 = 6;
const NFTA_EXTHDR_SREG: u16 = 7;

const NFTA_RT_DREG: u16 = 1;
const NFTA_RT_KEY: u16 = 2;

const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

const NFTA_COUNTER_BYTES: u16 = 1;
const NFTA_COUNTER_PACKETS: u16 = 2;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);
static NEXT_SET_ID: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn next_set_id() -> u32 {
    NEXT_SET_ID.fetch_add(1, Ordering::Relaxed)
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

const fn nft_msg_type(op: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | op
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    start
}

fn finalize_nlmsg_at(buf: &mut [u8], start: usize) -> Result<(), SpikeError> {
    let msg_len = buf.len().saturating_sub(start);
    let len_u32 = u32::try_from(msg_len).map_err(|e| {
        SpikeError::new(
            "finalize_nlmsg",
            format!("message length {msg_len} exceeds u32::MAX: {e}"),
        )
    })?;
    let Some(dst) = buf.get_mut(start..start + 4) else {
        return Err(SpikeError::new(
            "finalize_nlmsg",
            "header slice out of range",
        ));
    };
    dst.copy_from_slice(&len_u32.to_ne_bytes());
    Ok(())
}

fn push_nfgenmsg(buf: &mut Vec<u8>, family: u8, res_id: u16) {
    buf.push(family);
    buf.push(NFNETLINK_V0);
    buf.extend_from_slice(&res_id.to_be_bytes());
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) -> Result<(), SpikeError> {
    let total = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| SpikeError::new("push_nla", "attribute length overflow"))?;
    let nla_len = u16::try_from(total).map_err(|e| {
        SpikeError::new(
            "push_nla",
            format!("attribute length {total} exceeds u16::MAX: {e}"),
        )
    })?;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
    Ok(())
}

fn push_nla_be32(buf: &mut Vec<u8>, nla_type: u16, val: u32) -> Result<(), SpikeError> {
    push_nla(buf, nla_type, &val.to_be_bytes())
}

fn push_nla_u8(buf: &mut Vec<u8>, nla_type: u16, val: u8) -> Result<(), SpikeError> {
    push_nla(buf, nla_type, &[val])
}

/// Validate an `nf_tables` table, chain, or set identifier (`1..=255` bytes, no interior NUL).
pub fn validate_nft_name(kind: &str, name: &str) -> Result<(), SpikeError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(SpikeError::new(
            format!("validate {kind} name"),
            format!("{kind} name is empty"),
        ));
    }
    if bytes.len() > MAX_NFT_NAME_LEN {
        return Err(SpikeError::new(
            format!("validate {kind} name"),
            format!(
                "{kind} name length {} exceeds maximum {MAX_NFT_NAME_LEN}",
                bytes.len()
            ),
        ));
    }
    if bytes.contains(&0) {
        return Err(SpikeError::new(
            format!("validate {kind} name"),
            format!("{kind} name contains interior NUL byte"),
        ));
    }
    Ok(())
}

fn push_nla_str(buf: &mut Vec<u8>, nla_type: u16, s: &str) -> Result<(), SpikeError> {
    if s.as_bytes().contains(&0) {
        return Err(SpikeError::new(
            "push_nla_str",
            "netlink string attribute contains interior NUL byte",
        ));
    }
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    push_nla(buf, nla_type, &bytes)
}

fn encode_data_value(bytes: &[u8]) -> Result<Vec<u8>, SpikeError> {
    let mut out = Vec::with_capacity(bytes.len() + 8);
    push_nla(&mut out, NFTA_DATA_VALUE, bytes)?;
    Ok(out)
}

fn encode_data_verdict(code: u32, chain: Option<&str>) -> Result<Vec<u8>, SpikeError> {
    let mut verdict = Vec::with_capacity(32);
    push_nla_be32(&mut verdict, NFTA_VERDICT_CODE, code)?;
    if let Some(c) = chain {
        push_nla_str(&mut verdict, NFTA_VERDICT_CHAIN, c)?;
    }
    let mut out = Vec::with_capacity(verdict.len() + 8);
    push_nla(&mut out, NFTA_DATA_VERDICT | NLA_F_NESTED, &verdict)?;
    Ok(out)
}

/// Specification for an `nf_tables` set or concatenated map (`NFT_MSG_NEWSET`).
#[derive(Clone, Debug)]
pub struct SetSpec {
    /// Set/map name inside the table.
    pub name: String,
    /// Bitmask of `NFT_SET_*` flags (`NFT_SET_MAP`, etc.).
    pub flags: u32,
    /// Informational nftables key type code (for `nft list ruleset` readability).
    pub key_type: u32,
    /// Total key length in bytes (padded to 4B per concatenated field).
    pub key_len: u32,
    /// Optional mapping data type (`NFT_DATA_VALUE`, `NFT_DATA_VERDICT`, or composite).
    pub data_type: Option<u32>,
    /// Mapping data length in bytes (when `data_type` is not verdict).
    pub data_len: Option<u32>,
}

/// Element value in a set or map (`NFT_MSG_NEWSETELEM`).
#[derive(Clone, Debug)]
pub enum SetElemData {
    /// Set membership only (no mapped value).
    None,
    /// Raw mapped bytes (e.g. concatenated `backend_ip . backend_port`).
    Value(Vec<u8>),
    /// Verdict target (e.g. `NFT_GOTO` to a per-service chain).
    Verdict {
        /// Verdict code (`NFT_JUMP`, `NFT_GOTO`, `NF_ACCEPT`, etc.).
        code: u32,
        /// Optional target chain name.
        chain: Option<String>,
    },
}

/// One element in an `NFT_MSG_NEWSETELEM` / `NFT_MSG_DELSETELEM` batch.
#[derive(Clone, Debug)]
pub struct SetElem {
    /// Encoded lookup key bytes.
    pub key: Vec<u8>,
    /// Optional mapped value or verdict.
    pub data: SetElemData,
}

/// High-level representation of an `nf_tables` rule expression (`NFTA_RULE_EXPRESSIONS`).
#[derive(Clone, Debug)]
pub enum NftExpr {
    /// Load packet metadata (`meta key -> dreg`).
    MetaLoad {
        /// `NFT_META_*` key.
        key: u32,
        /// Destination register.
        dreg: u32,
    },
    /// Store packet metadata (`sreg -> meta key`).
    MetaSet {
        /// `NFT_META_*` key.
        key: u32,
        /// Source register.
        sreg: u32,
    },
    /// Load packet header bytes (`payload base[offset..offset+len] -> dreg`).
    PayloadLoad {
        /// `NFT_PAYLOAD_*` base.
        base: u32,
        /// Byte offset from base.
        offset: u32,
        /// Byte length.
        len: u32,
        /// Destination register.
        dreg: u32,
    },
    /// Mask-and-XOR bitwise expression: `dreg = (sreg & mask) ^ xor`.
    BitwiseMaskXor {
        /// Source register.
        sreg: u32,
        /// Destination register.
        dreg: u32,
        /// Operand length in bytes (e.g. 4 for 32-bit `fwmark`).
        len: u32,
        /// Raw mask bytes (host order for `meta mark` / `ct status`).
        mask: Vec<u8>,
        /// Raw xor bytes.
        xor: Vec<u8>,
    },
    /// Compare register against constant bytes (`cmp sreg op data`).
    Cmp {
        /// Source register.
        sreg: u32,
        /// `NFT_CMP_*` operator.
        op: u32,
        /// Raw comparison bytes.
        data: Vec<u8>,
    },
    /// Look up `sreg` in named set/map `set`, optionally writing result into `dreg`.
    Lookup {
        /// Set/map name in the same table.
        set: String,
        /// Key source register.
        sreg: u32,
        /// Optional destination register (`NFT_REG_VERDICT` for vmap, `NFT_REG_1`/`2` for map).
        dreg: Option<u32>,
        /// Optional `NFT_LOOKUP_F_*` flags.
        flags: Option<u32>,
    },
    /// Perform NAT (`dnat`/`snat`) from address and optional port registers.
    Nat {
        /// `NFT_NAT_DNAT` or `NFT_NAT_SNAT`.
        nat_type: u32,
        /// `NFPROTO_IPV4` or `NFPROTO_IPV6`.
        family: u32,
        /// Source register holding target IP address.
        addr_min_reg: u32,
        /// Optional source register holding target L4 port.
        proto_min_reg: Option<u32>,
        /// Optional `NF_NAT_RANGE_*` flags.
        flags: Option<u32>,
    },
    /// Masquerade outgoing packet (`masq`).
    Masq {
        /// Optional `NF_NAT_RANGE_*` flags.
        flags: Option<u32>,
    },
    /// Load conntrack attribute (`ct key -> dreg`).
    CtLoad {
        /// `NFT_CT_*` key.
        key: u32,
        /// Destination register.
        dreg: u32,
    },
    /// Generate sequential or random number modulo `modulus` (`numgen`).
    Numgen {
        /// Destination register.
        dreg: u32,
        /// Modulus (`N` backends).
        modulus: u32,
        /// `NFT_NG_INCREMENTAL` or `NFT_NG_RANDOM`.
        ng_type: u32,
        /// Offset added to result.
        offset: u32,
    },
    /// Deterministically reject packet (`reject`).
    Reject {
        /// `NFT_REJECT_*` type.
        reject_type: u32,
        /// Optional ICMP/ICMPX code.
        icmp_code: Option<u8>,
    },
    /// Load routing property (`rt key -> dreg`, e.g. `NFT_RT_TCPMSS`).
    RtLoad {
        /// `NFT_RT_*` key.
        key: u32,
        /// Destination register.
        dreg: u32,
    },
    /// Convert register byte order (`byteorder sreg -> dreg`, e.g. `hton(2, 2)`).
    Byteorder {
        /// Source register.
        sreg: u32,
        /// Destination register.
        dreg: u32,
        /// `NFT_BYTEORDER_NTOH` (0) or `NFT_BYTEORDER_HTON` (1).
        op: u32,
        /// Total length in bytes.
        len: u32,
        /// Element size in bytes (`2` or `4`).
        size: u32,
    },
    /// Rewrite a TCP option header field (`exthdr` with `NFT_EXTHDR_OP_TCPOPT`).
    ExthdrTcpOptSet {
        /// TCP option kind (`TCPOPT_MAXSEG = 2`).
        opt_type: u8,
        /// Byte offset inside the option (`2` for MSS value).
        offset: u32,
        /// Byte length (`2` for MSS).
        len: u32,
        /// Source register holding the replacement value (big-endian).
        sreg: u32,
    },
    /// Load an immediate byte value into `dreg`.
    ImmediateValue {
        /// Destination register.
        dreg: u32,
        /// Immediate bytes.
        data: Vec<u8>,
    },
    /// Issue an immediate verdict (`NFT_JUMP`, `NFT_GOTO`, `NF_ACCEPT`).
    ImmediateVerdict {
        /// Verdict code.
        code: u32,
        /// Optional chain name.
        chain: Option<String>,
    },
    /// Stateful packet/byte counter expression.
    Counter,
}

impl NftExpr {
    fn encode(&self) -> Result<Vec<u8>, SpikeError> {
        let (name, data) = self.encode_body()?;
        let mut expr = Vec::with_capacity(data.len() + 24);
        push_nla_str(&mut expr, NFTA_EXPR_NAME, name)?;
        push_nla(&mut expr, NFTA_EXPR_DATA | NLA_F_NESTED, &data)?;
        Ok(expr)
    }

    fn encode_body(&self) -> Result<(&'static str, Vec<u8>), SpikeError> {
        match self {
            Self::MetaLoad { key, dreg } => {
                let mut d = Vec::with_capacity(16);
                push_nla_be32(&mut d, NFTA_META_KEY, *key)?;
                push_nla_be32(&mut d, NFTA_META_DREG, *dreg)?;
                Ok(("meta", d))
            }
            Self::MetaSet { key, sreg } => {
                let mut d = Vec::with_capacity(16);
                push_nla_be32(&mut d, NFTA_META_KEY, *key)?;
                push_nla_be32(&mut d, NFTA_META_SREG, *sreg)?;
                Ok(("meta", d))
            }
            Self::PayloadLoad {
                base,
                offset,
                len,
                dreg,
            } => {
                let mut d = Vec::with_capacity(32);
                push_nla_be32(&mut d, NFTA_PAYLOAD_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_PAYLOAD_BASE, *base)?;
                push_nla_be32(&mut d, NFTA_PAYLOAD_OFFSET, *offset)?;
                push_nla_be32(&mut d, NFTA_PAYLOAD_LEN, *len)?;
                Ok(("payload", d))
            }
            Self::BitwiseMaskXor {
                sreg,
                dreg,
                len,
                mask,
                xor,
            } => {
                let mut d = Vec::with_capacity(48);
                push_nla_be32(&mut d, NFTA_BITWISE_SREG, *sreg)?;
                push_nla_be32(&mut d, NFTA_BITWISE_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_BITWISE_LEN, *len)?;
                let mask_val = encode_data_value(mask)?;
                push_nla(&mut d, NFTA_BITWISE_MASK | NLA_F_NESTED, &mask_val)?;
                let xor_val = encode_data_value(xor)?;
                push_nla(&mut d, NFTA_BITWISE_XOR | NLA_F_NESTED, &xor_val)?;
                Ok(("bitwise", d))
            }
            Self::Cmp { sreg, op, data } => {
                let mut d = Vec::with_capacity(32);
                push_nla_be32(&mut d, NFTA_CMP_SREG, *sreg)?;
                push_nla_be32(&mut d, NFTA_CMP_OP, *op)?;
                let val = encode_data_value(data)?;
                push_nla(&mut d, NFTA_CMP_DATA | NLA_F_NESTED, &val)?;
                Ok(("cmp", d))
            }
            Self::Lookup {
                set,
                sreg,
                dreg,
                flags,
            } => {
                validate_nft_name("lookup set", set)?;
                let mut d = Vec::with_capacity(48);
                push_nla_str(&mut d, NFTA_LOOKUP_SET, set)?;
                push_nla_be32(&mut d, NFTA_LOOKUP_SREG, *sreg)?;
                if let Some(dr) = dreg {
                    push_nla_be32(&mut d, NFTA_LOOKUP_DREG, *dr)?;
                }
                if let Some(fl) = flags {
                    push_nla_be32(&mut d, NFTA_LOOKUP_FLAGS, *fl)?;
                }
                Ok(("lookup", d))
            }
            _ => self.encode_aux_body(),
        }
    }

    fn encode_aux_body(&self) -> Result<(&'static str, Vec<u8>), SpikeError> {
        match self {
            Self::Nat {
                nat_type,
                family,
                addr_min_reg,
                proto_min_reg,
                flags,
            } => {
                let mut d = Vec::with_capacity(40);
                push_nla_be32(&mut d, NFTA_NAT_TYPE, *nat_type)?;
                push_nla_be32(&mut d, NFTA_NAT_FAMILY, *family)?;
                push_nla_be32(&mut d, NFTA_NAT_REG_ADDR_MIN, *addr_min_reg)?;
                if let Some(pr) = proto_min_reg {
                    push_nla_be32(&mut d, NFTA_NAT_REG_PROTO_MIN, *pr)?;
                }
                if let Some(fl) = flags {
                    push_nla_be32(&mut d, NFTA_NAT_FLAGS, *fl)?;
                }
                Ok(("nat", d))
            }
            Self::Masq { flags } => {
                let mut d = Vec::with_capacity(8);
                if let Some(fl) = flags {
                    push_nla_be32(&mut d, NFTA_MASQ_FLAGS, *fl)?;
                }
                Ok(("masq", d))
            }
            Self::CtLoad { key, dreg } => {
                let mut d = Vec::with_capacity(16);
                push_nla_be32(&mut d, NFTA_CT_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_CT_KEY, *key)?;
                Ok(("ct", d))
            }
            Self::Numgen {
                dreg,
                modulus,
                ng_type,
                offset,
            } => {
                let mut d = Vec::with_capacity(32);
                push_nla_be32(&mut d, NFTA_NG_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_NG_MODULUS, *modulus)?;
                push_nla_be32(&mut d, NFTA_NG_TYPE, *ng_type)?;
                push_nla_be32(&mut d, NFTA_NG_OFFSET, *offset)?;
                Ok(("numgen", d))
            }
            Self::Reject {
                reject_type,
                icmp_code,
            } => {
                let mut d = Vec::with_capacity(16);
                push_nla_be32(&mut d, NFTA_REJECT_TYPE, *reject_type)?;
                if let Some(code) = icmp_code {
                    push_nla_u8(&mut d, NFTA_REJECT_ICMP_CODE, *code)?;
                }
                Ok(("reject", d))
            }
            Self::RtLoad { key, dreg } => {
                let mut d = Vec::with_capacity(16);
                push_nla_be32(&mut d, NFTA_RT_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_RT_KEY, *key)?;
                Ok(("rt", d))
            }
            Self::Byteorder {
                sreg,
                dreg,
                op,
                len,
                size,
            } => {
                let mut d = Vec::with_capacity(40);
                push_nla_be32(&mut d, NFTA_BYTEORDER_SREG, *sreg)?;
                push_nla_be32(&mut d, NFTA_BYTEORDER_DREG, *dreg)?;
                push_nla_be32(&mut d, NFTA_BYTEORDER_OP, *op)?;
                push_nla_be32(&mut d, NFTA_BYTEORDER_LEN, *len)?;
                push_nla_be32(&mut d, NFTA_BYTEORDER_SIZE, *size)?;
                Ok(("byteorder", d))
            }
            Self::ExthdrTcpOptSet {
                opt_type,
                offset,
                len,
                sreg,
            } => {
                let mut d = Vec::with_capacity(40);
                push_nla_be32(&mut d, NFTA_EXTHDR_SREG, *sreg)?;
                push_nla_u8(&mut d, NFTA_EXTHDR_TYPE, *opt_type)?;
                push_nla_be32(&mut d, NFTA_EXTHDR_OFFSET, *offset)?;
                push_nla_be32(&mut d, NFTA_EXTHDR_LEN, *len)?;
                push_nla_be32(&mut d, NFTA_EXTHDR_OP, NFT_EXTHDR_OP_TCPOPT)?;
                Ok(("exthdr", d))
            }
            Self::ImmediateValue { dreg, data } => {
                let mut d = Vec::with_capacity(24);
                push_nla_be32(&mut d, NFTA_IMMEDIATE_DREG, *dreg)?;
                let val = encode_data_value(data)?;
                push_nla(&mut d, NFTA_IMMEDIATE_DATA | NLA_F_NESTED, &val)?;
                Ok(("immediate", d))
            }
            Self::ImmediateVerdict { code, chain } => {
                let mut d = Vec::with_capacity(40);
                push_nla_be32(&mut d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)?;
                let val = encode_data_verdict(*code, chain.as_deref())?;
                push_nla(&mut d, NFTA_IMMEDIATE_DATA | NLA_F_NESTED, &val)?;
                Ok(("immediate", d))
            }
            Self::Counter => Ok(("counter", Vec::new())),
            _ => Err(SpikeError::new("NftExpr::encode_aux_body", "unreachable")),
        }
    }
}

/// Base-chain hook specification for `NFT_MSG_NEWCHAIN`.
#[derive(Clone, Copy, Debug)]
pub struct BaseChainHook<'a> {
    /// Chain type string (`"nat"` or `"filter"`).
    pub chain_type: &'a str,
    /// Hook number (`NF_INET_PRE_ROUTING`, `NF_INET_FORWARD`, etc.).
    pub hooknum: u32,
    /// Hook priority (`-150` mangle, `-100` dstnat, `0` filter, `100` srcnat).
    pub priority: i32,
    /// Default policy (`NF_ACCEPT`).
    pub policy: u32,
}

/// Atomic `nf_tables` batch transaction builder (`NFNL_MSG_BATCH_BEGIN`..`END`).
#[derive(Clone, Debug)]
pub struct NftBatch {
    buf: Vec<u8>,
    begin_seq: u32,
    msg_count: usize,
    /// Records `(seq, label)` for precise kernel error diagnostics.
    msg_labels: Vec<(u32, String)>,
}

impl Default for NftBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl NftBatch {
    /// Start a new `nf_tables` atomic batch.
    #[must_use]
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(1024);
        let begin_seq = next_seq();
        let start = push_nlmsghdr(&mut buf, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, begin_seq);
        push_nfgenmsg(&mut buf, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
        // Header is always 20 bytes here, well within u32::MAX.
        drop(finalize_nlmsg_at(&mut buf, start));
        Self {
            buf,
            begin_seq,
            msg_count: 0,
            msg_labels: Vec::new(),
        }
    }

    /// Number of inner `nf_tables` operations queued in this batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.msg_count
    }

    /// Returns `true` if no inner operations have been added yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.msg_count == 0
    }

    fn begin_msg(&mut self, op: u16, flags: u16, family: u8, label: String) -> usize {
        let seq = next_seq();
        let start = push_nlmsghdr(&mut self.buf, nft_msg_type(op), flags, seq);
        push_nfgenmsg(&mut self.buf, family, 0);
        self.msg_count += 1;
        self.msg_labels.push((seq, label));
        start
    }

    /// Queue `NFT_MSG_NEWTABLE`.
    pub fn add_table(&mut self, family: u8, name: &str) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format!("NEWTABLE {name}"),
        );
        push_nla_str(&mut self.buf, NFTA_TABLE_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_DELTABLE`.
    pub fn delete_table(&mut self, family: u8, name: &str) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELTABLE,
            NLM_F_REQUEST,
            family,
            format!("DELTABLE {name}"),
        );
        push_nla_str(&mut self.buf, NFTA_TABLE_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_NEWCHAIN` for a hooked base chain.
    pub fn add_base_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
        hook: BaseChainHook<'_>,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        validate_nft_name("chain_type", hook.chain_type)?;
        let start = self.begin_msg(
            NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format!("NEWCHAIN {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_CHAIN_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_NAME, name)?;
        let mut hook_attrs = Vec::with_capacity(16);
        push_nla_be32(&mut hook_attrs, NFTA_HOOK_HOOKNUM, hook.hooknum)?;
        push_nla(
            &mut hook_attrs,
            NFTA_HOOK_PRIORITY,
            &hook.priority.to_be_bytes(),
        )?;
        push_nla(&mut self.buf, NFTA_CHAIN_HOOK | NLA_F_NESTED, &hook_attrs)?;
        push_nla_be32(&mut self.buf, NFTA_CHAIN_POLICY, hook.policy)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_TYPE, hook.chain_type)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_NEWCHAIN` for a non-base (regular jump/goto target) chain.
    pub fn add_regular_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format!("NEWCHAIN {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_CHAIN_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_DELCHAIN`.
    pub fn delete_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELCHAIN,
            NLM_F_REQUEST,
            family,
            format!("DELCHAIN {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_CHAIN_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_DELRULE` without handle, flushing all rules in `chain`.
    pub fn flush_chain(
        &mut self,
        family: u8,
        table: &str,
        chain: &str,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", chain)?;
        let start = self.begin_msg(
            NFT_MSG_DELRULE,
            NLM_F_REQUEST,
            family,
            format!("FLUSHRULE {table}.{chain}"),
        );
        push_nla_str(&mut self.buf, NFTA_RULE_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_RULE_CHAIN, chain)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_NEWSET` (plain set, map, or concatenated DNAT/verdict map).
    pub fn add_set(
        &mut self,
        family: u8,
        table: &str,
        spec: &SetSpec,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("set", &spec.name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWSET,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format!("NEWSET {table}.{}", spec.name),
        );
        push_nla_str(&mut self.buf, NFTA_SET_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_NAME, &spec.name)?;
        push_nla_be32(&mut self.buf, NFTA_SET_ID, next_set_id())?;
        if spec.flags != 0 {
            push_nla_be32(&mut self.buf, NFTA_SET_FLAGS, spec.flags)?;
        }
        push_nla_be32(&mut self.buf, NFTA_SET_KEY_TYPE, spec.key_type)?;
        push_nla_be32(&mut self.buf, NFTA_SET_KEY_LEN, spec.key_len)?;
        if let Some(dt) = spec.data_type {
            push_nla_be32(&mut self.buf, NFTA_SET_DATA_TYPE, dt)?;
        }
        if let Some(dl) = spec.data_len {
            push_nla_be32(&mut self.buf, NFTA_SET_DATA_LEN, dl)?;
        }
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_DELSET`.
    pub fn delete_set(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("set", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELSET,
            NLM_F_REQUEST,
            family,
            format!("DELSET {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_SET_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_NEWSETELEM` inserting/updating elements incrementally.
    pub fn add_set_elems(
        &mut self,
        family: u8,
        table: &str,
        set: &str,
        elems: &[SetElem],
    ) -> Result<&mut Self, SpikeError> {
        if elems.is_empty() {
            return Ok(self);
        }
        validate_nft_name("table", table)?;
        validate_nft_name("set", set)?;
        let start = self.begin_msg(
            NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
            family,
            format!("NEWSETELEM {table}.{set} ({} elems)", elems.len()),
        );
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_SET, set)?;
        let mut list = Vec::with_capacity(elems.len() * 32);
        for elem in elems {
            let mut item = Vec::with_capacity(32);
            let key_data = encode_data_value(&elem.key)?;
            push_nla(&mut item, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key_data)?;
            match &elem.data {
                SetElemData::None => {}
                SetElemData::Value(val) => {
                    let v = encode_data_value(val)?;
                    push_nla(&mut item, NFTA_SET_ELEM_DATA | NLA_F_NESTED, &v)?;
                }
                SetElemData::Verdict { code, chain } => {
                    let v = encode_data_verdict(*code, chain.as_deref())?;
                    push_nla(&mut item, NFTA_SET_ELEM_DATA | NLA_F_NESTED, &v)?;
                }
            }
            push_nla(&mut list, NFTA_LIST_ELEM | NLA_F_NESTED, &item)?;
        }
        push_nla(
            &mut self.buf,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &list,
        )?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_DELSETELEM` removing elements incrementally by key.
    pub fn delete_set_elems(
        &mut self,
        family: u8,
        table: &str,
        set: &str,
        keys: &[Vec<u8>],
    ) -> Result<&mut Self, SpikeError> {
        if keys.is_empty() {
            return Ok(self);
        }
        validate_nft_name("table", table)?;
        validate_nft_name("set", set)?;
        let start = self.begin_msg(
            NFT_MSG_DELSETELEM,
            NLM_F_REQUEST,
            family,
            format!("DELSETELEM {table}.{set} ({} keys)", keys.len()),
        );
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_SET, set)?;
        let mut list = Vec::with_capacity(keys.len() * 24);
        for key in keys {
            let mut item = Vec::with_capacity(24);
            let key_data = encode_data_value(key)?;
            push_nla(&mut item, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key_data)?;
            push_nla(&mut list, NFTA_LIST_ELEM | NLA_F_NESTED, &item)?;
        }
        push_nla(
            &mut self.buf,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &list,
        )?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queue `NFT_MSG_NEWRULE` appending a rule with `exprs` to `chain`.
    pub fn add_rule(
        &mut self,
        family: u8,
        table: &str,
        chain: &str,
        exprs: &[NftExpr],
    ) -> Result<&mut Self, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", chain)?;
        let start = self.begin_msg(
            NFT_MSG_NEWRULE,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND,
            family,
            format!("NEWRULE {table}.{chain}"),
        );
        push_nla_str(&mut self.buf, NFTA_RULE_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_RULE_CHAIN, chain)?;
        let mut expr_list = Vec::with_capacity(exprs.len() * 32);
        for expr in exprs {
            let encoded = expr.encode()?;
            push_nla(&mut expr_list, NFTA_LIST_ELEM | NLA_F_NESTED, &encoded)?;
        }
        push_nla(
            &mut self.buf,
            NFTA_RULE_EXPRESSIONS | NLA_F_NESTED,
            &expr_list,
        )?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Finalize the batch by appending `NFNL_MSG_BATCH_END` with `NLM_F_ACK`
    /// (ADR-023 `BATCH_END`-only ACK).
    pub fn finalize(mut self) -> Result<FinalizedBatch, SpikeError> {
        let end_seq = next_seq();
        let start = push_nlmsghdr(
            &mut self.buf,
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST | NLM_F_ACK,
            end_seq,
        );
        push_nfgenmsg(&mut self.buf, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(FinalizedBatch {
            wire: self.buf,
            begin_seq: self.begin_seq,
            end_seq,
            msg_labels: self.msg_labels,
        })
    }
}

/// Wire-encoded `nf_tables` batch ready for transmission over `NETLINK_NETFILTER`.
#[derive(Clone, Debug)]
pub struct FinalizedBatch {
    /// Complete wire bytes (`BATCH_BEGIN` .. ops .. `BATCH_END`).
    pub wire: Vec<u8>,
    /// Sequence number of the leading `NFNL_MSG_BATCH_BEGIN` message.
    pub begin_seq: u32,
    /// Sequence number of the trailing `NFNL_MSG_BATCH_END` message.
    pub end_seq: u32,
    /// `(seq, op_label)` map for kernel error diagnostics.
    pub msg_labels: Vec<(u32, String)>,
}

/// Rule counter snapshot decoded from `NFT_MSG_GETRULE`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleCounter {
    /// Table name.
    pub table: String,
    /// Chain name.
    pub chain: String,
    /// Rule index within the chain dump.
    pub rule_index: usize,
    /// Matched packet count.
    pub packets: u64,
    /// Matched byte count.
    pub bytes: u64,
}

/// Outcome of scanning one netlink reply datagram during [`NftClient::commit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchAckOutcome {
    /// Neither `end_seq` nor an inner error has been seen yet; keep receiving.
    Pending,
    /// A non-zero `NLMSG_ERROR` aborted the batch without a trailing `BATCH_END` ACK
    /// (standard Linux `nfnetlink_rcv_batch` abort behavior).
    Aborted,
    /// The trailing `BATCH_END` ACK (`end_seq`) was observed.
    Complete,
}

/// Pure-Rust `NETLINK_NETFILTER` client bound to the caller's current netns.
pub struct NftClient {
    sock: OwnedFd,
}

fn send_exact(sock: &OwnedFd, msg: &[u8], ctx: &str) -> Result<(), SpikeError> {
    let sent = rustix::net::send(sock, msg, SendFlags::empty())
        .map_err(|e| SpikeError::new(ctx, e.to_string()))?;
    if sent != msg.len() {
        return Err(SpikeError::new(
            ctx,
            format!("short netlink send: sent {sent} of {} bytes", msg.len()),
        ));
    }
    Ok(())
}

impl NftClient {
    /// Open and bind a `NETLINK_NETFILTER` raw socket in the current network namespace
    /// with a bounded `SO_RCVTIMEO` timeout.
    pub fn open() -> Result<Self, SpikeError> {
        let sock = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(rustix::net::netlink::NETFILTER),
        )
        .map_err(|e| SpikeError::new("open NETLINK_NETFILTER", e.to_string()))?;

        sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(NFNETLINK_RECV_TIMEOUT))
            .map_err(|e| SpikeError::new("set NETLINK_NETFILTER SO_RCVTIMEO", e.to_string()))?;

        let addr = SocketAddrNetlink::new(0, 0);
        rustix::net::bind(&sock, &addr)
            .map_err(|e| SpikeError::new("bind NETLINK_NETFILTER", e.to_string()))?;
        Ok(Self { sock })
    }

    /// Commit an `NftBatch` atomically and verify the kernel reply.
    ///
    /// On Linux (`net/netfilter/nfnetlink.c`), a rejected batch aborts and can emit
    /// ONLY the failing inner `NLMSG_ERROR` with no `BATCH_END` ACK. Once a non-zero
    /// inner `NLMSG_ERROR` is observed, this drains any immediately queued replies
    /// non-blockingly (`MSG_DONTWAIT`) and returns `Err` promptly without hanging.
    pub fn commit(&self, batch: NftBatch) -> Result<(), SpikeError> {
        let finalized = batch.finalize()?;
        send_exact(&self.sock, &finalized.wire, "nft batch send")?;

        let mut recv_buf = vec![0u8; 32768];
        let mut first_err: Option<SpikeError> = None;

        loop {
            let (n, _) = rustix::net::recv(&self.sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| SpikeError::new("nft batch recv", e.to_string()))?;
            if n == 0 {
                return Err(SpikeError::new("nft batch recv", "unexpected EOF"));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            match parse_batch_ack(
                slice,
                finalized.begin_seq,
                finalized.end_seq,
                &finalized.msg_labels,
                &mut first_err,
            )? {
                BatchAckOutcome::Complete => {
                    return match first_err {
                        Some(err) => Err(err),
                        None => Ok(()),
                    };
                }
                BatchAckOutcome::Aborted => {
                    self.drain_aborted_batch(
                        finalized.begin_seq,
                        finalized.end_seq,
                        &finalized.msg_labels,
                        &mut first_err,
                        &mut recv_buf,
                    );
                    return Err(first_err.unwrap_or_else(|| {
                        SpikeError::new("nft batch commit", "batch aborted by kernel")
                    }));
                }
                BatchAckOutcome::Pending => {}
            }
        }
    }

    fn drain_aborted_batch(
        &self,
        begin_seq: u32,
        end_seq: u32,
        labels: &[(u32, String)],
        first_err: &mut Option<SpikeError>,
        recv_buf: &mut [u8],
    ) {
        for _ in 0..MAX_ABORT_DRAIN_READS {
            match rustix::net::recv(&self.sock, &mut *recv_buf, RecvFlags::DONTWAIT) {
                Ok((n, _)) if n > 0 => {
                    let slice = recv_buf.get(..n).unwrap_or(recv_buf);
                    if matches!(
                        parse_batch_ack(slice, begin_seq, end_seq, labels, first_err),
                        Ok(BatchAckOutcome::Complete) | Err(_)
                    ) {
                        break;
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Ok(_) | Err(_) => break,
            }
        }
    }

    /// List existing table names for `family` via `NFT_MSG_GETTABLE`.
    pub fn list_tables(&self, family: u8) -> Result<Vec<String>, SpikeError> {
        let seq = next_seq();
        let mut req = Vec::with_capacity(32);
        let start = push_nlmsghdr(
            &mut req,
            nft_msg_type(NFT_MSG_GETTABLE),
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
        );
        push_nfgenmsg(&mut req, family, 0);
        finalize_nlmsg_at(&mut req, start)?;

        send_exact(&self.sock, &req, "NFT_MSG_GETTABLE send")?;

        let mut tables = Vec::new();
        let mut recv_buf = vec![0u8; 32768];
        loop {
            let (n, _) = rustix::net::recv(&self.sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| SpikeError::new("NFT_MSG_GETTABLE recv", e.to_string()))?;
            if n == 0 {
                return Err(SpikeError::new("NFT_MSG_GETTABLE recv", "EOF"));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            if parse_table_dump(slice, seq, &mut tables)? {
                return Ok(tables);
            }
        }
    }

    /// Dump rule counters for `(table, chain)` via `NFT_MSG_GETRULE`.
    pub fn dump_rule_counters(
        &self,
        family: u8,
        table: &str,
        chain: &str,
    ) -> Result<Vec<RuleCounter>, SpikeError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", chain)?;
        let seq = next_seq();
        let mut req = Vec::with_capacity(64);
        let start = push_nlmsghdr(
            &mut req,
            nft_msg_type(NFT_MSG_GETRULE),
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
        );
        push_nfgenmsg(&mut req, family, 0);
        push_nla_str(&mut req, NFTA_RULE_TABLE, table)?;
        push_nla_str(&mut req, NFTA_RULE_CHAIN, chain)?;
        finalize_nlmsg_at(&mut req, start)?;

        send_exact(&self.sock, &req, "NFT_MSG_GETRULE send")?;

        let mut counters = Vec::new();
        let mut rule_idx = 0usize;
        let mut recv_buf = vec![0u8; 32768];
        loop {
            let (n, _) = rustix::net::recv(&self.sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| SpikeError::new("NFT_MSG_GETRULE recv", e.to_string()))?;
            if n == 0 {
                return Err(SpikeError::new("NFT_MSG_GETRULE recv", "EOF"));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            if parse_rule_counter_dump(slice, seq, table, chain, &mut rule_idx, &mut counters)? {
                return Ok(counters);
            }
        }
    }
}

fn nla_iter(mut buf: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), SpikeError>> {
    core::iter::from_fn(move || {
        if buf.is_empty() {
            return None;
        }
        let Some(&[l0, l1, k0, k1]) = buf.first_chunk::<4>() else {
            buf = &[];
            return Some(Err(SpikeError::new(
                "nla_iter",
                "truncated netlink attribute header",
            )));
        };
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let kind = u16::from_ne_bytes([k0, k1]);
        if len < 4 || len > buf.len() {
            buf = &[];
            return Some(Err(SpikeError::new(
                "nla_iter",
                "malformed netlink attribute length",
            )));
        }
        let Some(payload) = buf.get(4..len) else {
            buf = &[];
            return Some(Err(SpikeError::new(
                "nla_iter",
                "netlink attribute payload out of bounds",
            )));
        };
        let aligned = align4(len);
        if aligned > buf.len() {
            buf = &[];
            return Some(Err(SpikeError::new(
                "nla_iter",
                "truncated netlink attribute padding",
            )));
        }
        buf = buf.get(aligned..).unwrap_or(&[]);
        Some(Ok((kind, payload)))
    })
}

fn parse_nla_cstr(payload: &[u8]) -> String {
    let trimmed = match payload.iter().position(|&b| b == 0) {
        Some(pos) => payload.get(..pos).unwrap_or(payload),
        None => payload,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

#[inline]
const fn seq_in_range(seq: u32, begin_seq: u32, end_seq: u32) -> bool {
    seq.wrapping_sub(begin_seq) <= end_seq.wrapping_sub(begin_seq)
}

fn parse_nlmsg_error_code(payload: &[u8], ctx: &str) -> Result<i32, SpikeError> {
    let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<NLMSG_ERROR_MIN_PAYLOAD>() else {
        return Err(SpikeError::new(
            ctx,
            format!(
                "truncated NLMSG_ERROR payload ({} < {NLMSG_ERROR_MIN_PAYLOAD} bytes)",
                payload.len()
            ),
        ));
    };
    Ok(i32::from_ne_bytes([e0, e1, e2, e3]))
}

/// Parse one datagram of `NLMSG_ERROR` replies for a committed `NftBatch`.
///
/// Correlates replies strictly against `[begin_seq..=end_seq]` (wrapping-safe),
/// ignoring stale `NLMSG_ERROR` frames from earlier aborted batches while failing
/// closed on any truncated `NLMSG_ERROR` (`payload.len() < 20`, i.e., `nlmsg_len < 36`).
///
/// Returns [`BatchAckOutcome::Complete`] once `end_seq` is seen,
/// [`BatchAckOutcome::Aborted`] if a non-zero inner `NLMSG_ERROR` in `[begin_seq..=end_seq]`
/// was observed without a trailing `end_seq`, or [`BatchAckOutcome::Pending`] otherwise.
pub fn parse_batch_ack(
    buf: &[u8],
    begin_seq: u32,
    end_seq: u32,
    labels: &[(u32, String)],
    first_err: &mut Option<SpikeError>,
) -> Result<BatchAckOutcome, SpikeError> {
    let mut offset = 0usize;
    let mut saw_end = false;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(SpikeError::new("nft batch ack", "truncated nlmsg header"));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(SpikeError::new("nft batch ack", "malformed nlmsg length"));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_type == NLMSG_ERROR {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            let errno = parse_nlmsg_error_code(payload, "nft batch ack")?;
            if seq_in_range(msg_seq, begin_seq, end_seq) {
                if errno != 0 && first_err.is_none() {
                    let io_err = std::io::Error::from_raw_os_error(errno.saturating_neg());
                    let label = if msg_seq == begin_seq {
                        "BATCH_BEGIN"
                    } else if msg_seq == end_seq {
                        "BATCH_END"
                    } else {
                        labels
                            .iter()
                            .find(|(s, _)| *s == msg_seq)
                            .map_or("unknown", |(_, l)| l.as_str())
                    };
                    *first_err = Some(SpikeError::new(
                        format!("nft batch op `{label}` (seq={msg_seq})"),
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
                if msg_seq == end_seq {
                    saw_end = true;
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    if saw_end {
        Ok(BatchAckOutcome::Complete)
    } else if first_err.is_some() {
        Ok(BatchAckOutcome::Aborted)
    } else {
        Ok(BatchAckOutcome::Pending)
    }
}

/// Parse one datagram from an `NFT_MSG_GETTABLE` dump.
pub fn parse_table_dump(
    buf: &[u8],
    seq: u32,
    tables: &mut Vec<String>,
) -> Result<bool, SpikeError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(SpikeError::new("GETTABLE dump", "truncated nlmsg header"));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(SpikeError::new("GETTABLE dump", "malformed nlmsg length"));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, "GETTABLE dump")?;
                if errno != 0 {
                    let io_err = std::io::Error::from_raw_os_error(errno.saturating_neg());
                    return Err(SpikeError::new(
                        "GETTABLE dump",
                        format!("{errno}: {io_err}"),
                    ));
                }
                return Ok(true);
            }
            if msg_type == nft_msg_type(NFT_MSG_NEWTABLE) {
                let Some(attrs) = payload.get(4..) else {
                    return Err(SpikeError::new("GETTABLE dump", "truncated nfgenmsg"));
                };
                for item in nla_iter(attrs) {
                    let (kind, val) = item?;
                    if kind & NLA_TYPE_MASK == NFTA_TABLE_NAME {
                        tables.push(parse_nla_cstr(val));
                    }
                }
                if flags & NLM_F_MULTI == 0 {
                    return Ok(true);
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

/// Parse one datagram from an `NFT_MSG_GETRULE` dump, extracting rule counters.
pub fn parse_rule_counter_dump(
    buf: &[u8],
    seq: u32,
    want_table: &str,
    want_chain: &str,
    rule_idx: &mut usize,
    counters: &mut Vec<RuleCounter>,
) -> Result<bool, SpikeError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(SpikeError::new("GETRULE dump", "truncated nlmsg header"));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(SpikeError::new("GETRULE dump", "malformed nlmsg length"));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, "GETRULE dump")?;
                if errno != 0 {
                    let io_err = std::io::Error::from_raw_os_error(errno.saturating_neg());
                    return Err(SpikeError::new(
                        "GETRULE dump",
                        format!("{errno}: {io_err}"),
                    ));
                }
                return Ok(true);
            }
            if msg_type == nft_msg_type(NFT_MSG_NEWRULE) {
                let Some(attrs) = payload.get(4..) else {
                    return Err(SpikeError::new("GETRULE dump", "truncated nfgenmsg"));
                };
                extract_rule_counter(attrs, want_table, want_chain, rule_idx, counters)?;
                if flags & NLM_F_MULTI == 0 {
                    return Ok(true);
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

fn extract_rule_counter(
    attrs: &[u8],
    want_table: &str,
    want_chain: &str,
    rule_idx: &mut usize,
    counters: &mut Vec<RuleCounter>,
) -> Result<(), SpikeError> {
    let mut table = String::new();
    let mut chain = String::new();
    let mut exprs_bytes: &[u8] = &[];
    for item in nla_iter(attrs) {
        let (kind, val) = item?;
        match kind & NLA_TYPE_MASK {
            NFTA_RULE_TABLE => table = parse_nla_cstr(val),
            NFTA_RULE_CHAIN => chain = parse_nla_cstr(val),
            NFTA_RULE_EXPRESSIONS => exprs_bytes = val,
            _ => {}
        }
    }
    if table != want_table || chain != want_chain {
        return Ok(());
    }
    let idx = *rule_idx;
    *rule_idx += 1;
    for list_item in nla_iter(exprs_bytes) {
        let (list_kind, elem) = list_item?;
        if list_kind & NLA_TYPE_MASK != NFTA_LIST_ELEM {
            continue;
        }
        let mut expr_name = String::new();
        let mut expr_data: &[u8] = &[];
        for expr_attr in nla_iter(elem) {
            let (ek, ev) = expr_attr?;
            match ek & NLA_TYPE_MASK {
                NFTA_EXPR_NAME => expr_name = parse_nla_cstr(ev),
                NFTA_EXPR_DATA => expr_data = ev,
                _ => {}
            }
        }
        if expr_name == "counter" {
            let mut bytes = 0u64;
            let mut packets = 0u64;
            for counter_attr in nla_iter(expr_data) {
                let (ck, cv) = counter_attr?;
                match ck & NLA_TYPE_MASK {
                    NFTA_COUNTER_BYTES => {
                        let b8 = <[u8; 8]>::try_from(cv).map_err(|e| {
                            SpikeError::new(
                                "GETRULE counter",
                                format!("NFTA_COUNTER_BYTES not 8 bytes: {e}"),
                            )
                        })?;
                        bytes = u64::from_be_bytes(b8);
                    }
                    NFTA_COUNTER_PACKETS => {
                        let b8 = <[u8; 8]>::try_from(cv).map_err(|e| {
                            SpikeError::new(
                                "GETRULE counter",
                                format!("NFTA_COUNTER_PACKETS not 8 bytes: {e}"),
                            )
                        })?;
                        packets = u64::from_be_bytes(b8);
                    }
                    _ => {}
                }
            }
            counters.push(RuleCounter {
                table: table.clone(),
                chain: chain.clone(),
                rule_index: idx,
                packets,
                bytes,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn batch_frames_begin_inner_and_end_with_batch_end_ack_only() {
        let mut batch = NftBatch::new();
        batch.add_table(NFPROTO_INET, "rustkube_proxy").unwrap();
        assert_eq!(batch.len(), 1);
        let finalized = batch.finalize().unwrap();
        let (wire, end_seq, labels) = (finalized.wire, finalized.end_seq, finalized.msg_labels);
        assert_eq!(labels.len(), 1);

        let mut msgs = Vec::new();
        let mut off = 0usize;
        while off < wire.len() {
            let len = u32::from_ne_bytes(wire[off..off + 4].try_into().unwrap()) as usize;
            let mtype = u16::from_ne_bytes(wire[off + 4..off + 6].try_into().unwrap());
            let flags = u16::from_ne_bytes(wire[off + 6..off + 8].try_into().unwrap());
            let seq = u32::from_ne_bytes(wire[off + 8..off + 12].try_into().unwrap());
            msgs.push((mtype, flags, seq, len));
            off += align4(len);
        }
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].0, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(msgs[0].1 & NLM_F_ACK, 0);
        assert_eq!(msgs[1].0, nft_msg_type(NFT_MSG_NEWTABLE));
        assert_eq!(msgs[1].1 & NLM_F_ACK, 0);
        assert_eq!(msgs[2].0, NFNL_MSG_BATCH_END);
        assert_eq!(msgs[2].1 & NLM_F_ACK, NLM_F_ACK);
        assert_eq!(msgs[2].2, end_seq);
    }

    #[test]
    fn parse_batch_ack_reports_inner_error_with_operation_label() {
        let labels = vec![(10, "NEWSET rustkube_proxy.svc_dnat_v4".to_owned())];
        let mut resp = Vec::new();
        // Inner error for seq=10, errno=-22 (EINVAL).
        let s1 = push_nlmsghdr(&mut resp, NLMSG_ERROR, 0, 10);
        resp.extend_from_slice(&(-22i32).to_ne_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut resp, s1).unwrap();
        // Final BATCH_END ack for seq=11, errno=0.
        let s2 = push_nlmsghdr(&mut resp, NLMSG_ERROR, 0, 11);
        resp.extend_from_slice(&0i32.to_ne_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut resp, s2).unwrap();

        let mut first_err = None;
        let outcome = parse_batch_ack(&resp, 9, 11, &labels, &mut first_err).unwrap();
        assert_eq!(outcome, BatchAckOutcome::Complete);
        let err = first_err.unwrap();
        assert!(err.context().contains("NEWSET rustkube_proxy.svc_dnat_v4"));
        assert!(err.detail().contains("-22"));
    }

    #[test]
    fn parse_batch_ack_aborts_promptly_on_inner_error_without_batch_end_ack() {
        let labels = vec![(42, "DELTABLE nonexistent_table".to_owned())];
        let mut resp = Vec::new();
        // Linux 7.0 nfnetlink_rcv_batch aborts and emits ONLY the inner NLMSG_ERROR (-2 ENOENT)
        // with no trailing BATCH_END ACK (seq=43).
        let s1 = push_nlmsghdr(&mut resp, NLMSG_ERROR, 0, 42);
        resp.extend_from_slice(&(-2i32).to_ne_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut resp, s1).unwrap();

        let mut first_err = None;
        let outcome = parse_batch_ack(&resp, 41, 43, &labels, &mut first_err).unwrap();
        assert_eq!(outcome, BatchAckOutcome::Aborted);
        let err = first_err.unwrap();
        assert!(err.context().contains("DELTABLE nonexistent_table"));
        assert!(err.detail().contains("-2"));
    }

    #[test]
    fn parse_batch_ack_ignores_stale_error_seq_outside_current_batch_range() {
        let labels = vec![(101, "NEWTABLE fresh_table".to_owned())];
        let mut resp = Vec::new();
        // Stale error from a previous aborted batch (seq=50 < begin_seq=100).
        let s_stale = push_nlmsghdr(&mut resp, NLMSG_ERROR, 0, 50);
        resp.extend_from_slice(&(-2i32).to_ne_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut resp, s_stale).unwrap();

        // Stale datagram alone must stay Pending with first_err untouched.
        let mut pending_err = None;
        let pending_outcome = parse_batch_ack(&resp, 100, 102, &labels, &mut pending_err).unwrap();
        assert_eq!(pending_outcome, BatchAckOutcome::Pending);
        assert!(pending_err.is_none());

        // Appending the current batch's valid BATCH_END ACK (seq=102, errno=0) -> Complete!
        let s_end = push_nlmsghdr(&mut resp, NLMSG_ERROR, 0, 102);
        resp.extend_from_slice(&0i32.to_ne_bytes());
        resp.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut resp, s_end).unwrap();

        let mut first_err = None;
        let outcome = parse_batch_ack(&resp, 100, 102, &labels, &mut first_err).unwrap();
        assert_eq!(outcome, BatchAckOutcome::Complete);
        assert!(first_err.is_none());
    }

    #[test]
    fn nlmsg_error_rejects_4_byte_errno_zero_truncated_payload() {
        // 4-byte payload (`errno=0`, missing 16-byte embedded `nlmsghdr`; total nlmsg_len=20 < 36)
        // MUST fail closed in all nfnetlink parsers!
        let mut short_ok = Vec::new();
        let s = push_nlmsghdr(&mut short_ok, NLMSG_ERROR, 0, 11);
        short_ok.extend_from_slice(&0i32.to_ne_bytes());
        finalize_nlmsg_at(&mut short_ok, s).unwrap();
        assert_eq!(short_ok.len(), 20);

        let mut first_err = None;
        assert!(parse_batch_ack(&short_ok, 9, 11, &[], &mut first_err).is_err());

        let mut tables = Vec::new();
        assert!(parse_table_dump(&short_ok, 11, &mut tables).is_err());

        let mut idx = 0usize;
        let mut counters = Vec::new();
        assert!(parse_rule_counter_dump(&short_ok, 11, "t", "c", &mut idx, &mut counters).is_err());
    }

    #[test]
    fn lookup_expr_rejects_empty_and_invalid_set_name() {
        let empty = NftExpr::Lookup {
            set: String::new(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        };
        assert!(empty.encode().is_err());

        let with_nul = NftExpr::Lookup {
            set: "bad\0set".to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        };
        assert!(with_nul.encode().is_err());

        let overlong = NftExpr::Lookup {
            set: "s".repeat(256),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        };
        assert!(overlong.encode().is_err());

        let valid = NftExpr::Lookup {
            set: "svc_dnat_single_v4".to_owned(),
            sreg: NFT_REG_1,
            dreg: Some(NFT_REG_1),
            flags: None,
        };
        assert!(valid.encode().is_ok());
    }

    #[test]
    fn dump_parsers_fail_closed_on_truncated_error_and_malformed_nla() {
        // Truncated NLMSG_ERROR (0-byte payload instead of >=4B errno).
        let mut trunc_err = Vec::new();
        let s = push_nlmsghdr(&mut trunc_err, NLMSG_ERROR, 0, 7);
        finalize_nlmsg_at(&mut trunc_err, s).unwrap();

        let mut tables = Vec::new();
        assert!(parse_table_dump(&trunc_err, 7, &mut tables).is_err());

        let mut idx = 0usize;
        let mut counters = Vec::new();
        assert!(
            parse_rule_counter_dump(
                &trunc_err,
                7,
                "rustkube_proxy",
                "postrouting",
                &mut idx,
                &mut counters
            )
            .is_err()
        );

        // Malformed NLA (length 2 < 4 header) must return Err, not silently stop.
        let bad_nla = [2u8, 0, 1, 0];
        let parsed: Result<Vec<_>, _> = nla_iter(&bad_nla).collect();
        assert!(parsed.is_err());

        // Truncated NLA header (only 2 trailing bytes).
        let trunc_nla = [4u8, 0];
        let parsed2: Result<Vec<_>, _> = nla_iter(&trunc_nla).collect();
        assert!(parsed2.is_err());

        // Truncated NLA padding (len=5, aligned=8, buffer only 5 bytes).
        let unaligned_nla = [5u8, 0, 1, 0, b'a'];
        let parsed3: Result<Vec<_>, _> = nla_iter(&unaligned_nla).collect();
        assert!(parsed3.is_err());
    }

    #[test]
    fn validate_nft_name_rejects_empty_overlong_and_interior_nul() {
        let mut batch = NftBatch::new();
        assert!(batch.add_table(NFPROTO_INET, "").is_err());
        assert!(batch.add_table(NFPROTO_INET, "bad\0table").is_err());
        assert!(batch.add_table(NFPROTO_INET, &"a".repeat(256)).is_err());
        assert_eq!(batch.len(), 0);
    }

    proptest! {
        #[test]
        fn nfnetlink_parsers_never_panic_on_arbitrary_bytes(
            data in proptest::collection::vec(any::<u8>(), 0..512),
            seq in any::<u32>(),
        ) {
            let labels = vec![(seq.wrapping_sub(1), "OP".to_owned())];
            let mut first_err = None;
            drop(parse_batch_ack(&data, seq.wrapping_sub(2), seq, &labels, &mut first_err));

            let mut tables = Vec::new();
            drop(parse_table_dump(&data, seq, &mut tables));

            let mut rule_idx = 0usize;
            let mut counters = Vec::new();
            drop(parse_rule_counter_dump(&data, seq, "t", "c", &mut rule_idx, &mut counters));

            for _item in nla_iter(&data) {}
        }
    }
}
