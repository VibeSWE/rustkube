//! Pure-Rust Linux `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) wire codec
//! and batch builder (zero `unsafe`, zero `libnftnl`, zero `nft` subprocesses).
//!
//! Wire conventions match Linux UAPI `netfilter/nfnetlink.h` and
//! `netfilter/nf_tables.h` and were cross-checked against Linux 7.0
//! `nft --debug=netlink` in `rk-proxy-spike`:
//! * `nlmsghdr` and `nlattr` headers use host byte order (`to_ne_bytes`).
//! * `nfgenmsg.res_id` and `NFTA_*` scalar attributes use big-endian (`to_be_bytes`).
//! * Every batch is framed by `NFNL_MSG_BATCH_BEGIN` .. `NFNL_MSG_BATCH_END`
//!   (without `NLM_F_ACK` on `BATCH_END`, matching `libnftnl`) and confirmed by
//!   a trailing `NFT_MSG_GETGEN` fence datagram so commit confirmation works
//!   identically on Linux `< 6.10` and `>= 6.10`.

use std::sync::atomic::{AtomicU32, Ordering};

use crate::error::{ERRNO_EAGAIN, ERRNO_EINVAL, NftError, NftErrorKind};

/// Maximum length of an `nf_tables` table, chain, or set name (`NFT_*_MAXNAMELEN - 1`).
pub const MAX_NFT_NAME_LEN: usize = 255;

/// Maximum Linux interface name length excluding trailing NUL (`IFNAMSIZ - 1`).
pub const MAX_IFNAME_LEN: usize = 15;

/// Maximum number of set elements packed into a single `NFT_MSG_NEWSETELEM` /
/// `NFT_MSG_DELSETELEM` message so `NFTA_SET_ELEM_LIST_ELEMENTS` stays well below `u16::MAX`.
pub const MAX_SET_ELEMS_PER_MSG: usize = 256;

/// Maximum encoded byte payload of `NFTA_SET_ELEM_LIST_ELEMENTS` per netlink message
/// (`32 KiB`, safely below `u16::MAX = 65535`).
pub const MAX_SET_ELEM_LIST_BYTES: usize = 32 * 1024;

/// Default maximum bytes per self-contained `NFNL_MSG_BATCH_BEGIN..END` datagram
/// transmitted in a single `send()` call over `NETLINK_NETFILTER`.
pub const DEFAULT_MAX_NETLINK_DATAGRAM_BYTES: usize = 256 * 1024;

/// Encoded byte length of `NFNL_MSG_BATCH_END` (`16 B` `nlmsghdr` + `4 B` `nfgenmsg`).
pub const NFNL_BATCH_END_LEN: usize = NLMSG_HDRLEN + 4;

// Netlink framing constants (`uapi/linux/netlink.h`).
/// Netlink header length in bytes (`sizeof(struct nlmsghdr)`).
pub const NLMSG_HDRLEN: usize = 16;
/// Minimum payload length of `struct nlmsgerr` (`i32 error` + 16-byte embedded `nlmsghdr`).
pub const NLMSG_ERROR_MIN_PAYLOAD: usize = 4 + NLMSG_HDRLEN;
/// Netlink error / ACK message type (`NLMSG_ERROR`).
pub const NLMSG_ERROR: u16 = 2;
/// Netlink multipart dump terminator (`NLMSG_DONE`).
pub const NLMSG_DONE: u16 = 3;
/// Minimum subsystem message type (`NLMSG_MIN_TYPE`).
pub const NLMSG_MIN_TYPE: u16 = 0x10;
/// Request flag (`NLM_F_REQUEST`).
pub const NLM_F_REQUEST: u16 = 0x0001;
/// Multipart flag (`NLM_F_MULTI`).
pub const NLM_F_MULTI: u16 = 0x0002;
/// Explicit ACK request flag (`NLM_F_ACK`).
pub const NLM_F_ACK: u16 = 0x0004;
/// Kernel dump was interrupted by concurrent modification (`NLM_F_DUMP_INTR`).
pub const NLM_F_DUMP_INTR: u16 = 0x0010;
/// Replace existing element/object (`NLM_F_REPLACE`).
pub const NLM_F_REPLACE: u16 = 0x0100;
/// Fail if the object already exists (`NLM_F_EXCL`, on `NEW*` requests).
pub const NLM_F_EXCL: u16 = 0x0200;
/// Create if missing (`NLM_F_CREATE`).
pub const NLM_F_CREATE: u16 = 0x0400;
/// Append rule to chain (`NLM_F_APPEND`).
pub const NLM_F_APPEND: u16 = 0x0800;
/// Dump table/entries (`NLM_F_ROOT | NLM_F_MATCH = 0x0300`).
pub const NLM_F_DUMP: u16 = 0x0300;
/// Nested netlink attribute flag (`NLA_F_NESTED`).
pub const NLA_F_NESTED: u16 = 1 << 15;
/// Attribute type mask stripping `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER`.
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// `nfnetlink` framing (`uapi/linux/netfilter/nfnetlink.h`).
/// `NFNETLINK_V0`.
pub const NFNETLINK_V0: u8 = 0;
/// `NFNL_SUBSYS_NFTABLES` (`10`).
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;
/// `NFNL_MSG_BATCH_BEGIN` (`0x10`).
pub const NFNL_MSG_BATCH_BEGIN: u16 = NLMSG_MIN_TYPE;
/// `NFNL_MSG_BATCH_END` (`0x11`).
pub const NFNL_MSG_BATCH_END: u16 = NLMSG_MIN_TYPE + 1;
/// `NFNL_BATCH_GENID` attribute inside `BATCH_BEGIN` for optimistic genid locking.
pub const NFNL_BATCH_GENID: u16 = 1;
/// `AF_UNSPEC`.
pub const AF_UNSPEC: u8 = 0;

/// Netfilter `inet` dual-stack table family (`NFPROTO_INET = 1`).
pub const NFPROTO_INET: u8 = 1;
/// Netfilter IPv4 family (`NFPROTO_IPV4 = 2`).
pub const NFPROTO_IPV4: u8 = 2;
/// Netfilter IPv6 family (`NFPROTO_IPV6 = 10`).
pub const NFPROTO_IPV6: u8 = 10;

/// Hook `NF_INET_PRE_ROUTING` (`0`).
pub const NF_INET_PRE_ROUTING: u32 = 0;
/// Hook `NF_INET_LOCAL_IN` (`1`).
pub const NF_INET_LOCAL_IN: u32 = 1;
/// Hook `NF_INET_FORWARD` (`2`).
pub const NF_INET_FORWARD: u32 = 2;
/// Hook `NF_INET_LOCAL_OUT` (`3`).
pub const NF_INET_LOCAL_OUT: u32 = 3;
/// Hook `NF_INET_POST_ROUTING` (`4`).
pub const NF_INET_POST_ROUTING: u32 = 4;

/// Netfilter verdict `NF_DROP` (`0`).
pub const NF_DROP: u32 = 0;
/// Netfilter verdict `NF_ACCEPT` (`1`).
pub const NF_ACCEPT: u32 = 1;
/// `nf_tables` verdict `NFT_RETURN` (`-5i32` in two's complement).
pub const NFT_RETURN: u32 = 0xffff_fffb;
/// `nf_tables` verdict `NFT_JUMP` (`-3i32` in two's complement).
pub const NFT_JUMP: u32 = 0xffff_fffd;
/// `nf_tables` verdict `NFT_GOTO` (`-4i32` in two's complement).
pub const NFT_GOTO: u32 = 0xffff_fffc;

/// `nf_tables` message types (`enum nf_tables_msg_types`).
pub const NFT_MSG_NEWTABLE: u16 = 0;
/// `NFT_MSG_GETTABLE`.
pub const NFT_MSG_GETTABLE: u16 = 1;
/// `NFT_MSG_DELTABLE`.
pub const NFT_MSG_DELTABLE: u16 = 2;
/// `NFT_MSG_NEWCHAIN`.
pub const NFT_MSG_NEWCHAIN: u16 = 3;
/// `NFT_MSG_GETCHAIN`.
pub const NFT_MSG_GETCHAIN: u16 = 4;
/// `NFT_MSG_DELCHAIN`.
pub const NFT_MSG_DELCHAIN: u16 = 5;
/// `NFT_MSG_NEWRULE`.
pub const NFT_MSG_NEWRULE: u16 = 6;
/// `NFT_MSG_DELRULE`.
pub const NFT_MSG_DELRULE: u16 = 8;
/// `NFT_MSG_NEWSET`.
pub const NFT_MSG_NEWSET: u16 = 9;
/// `NFT_MSG_GETSET`.
pub const NFT_MSG_GETSET: u16 = 10;
/// `NFT_MSG_DELSET`.
pub const NFT_MSG_DELSET: u16 = 11;
/// `NFT_MSG_NEWSETELEM`.
pub const NFT_MSG_NEWSETELEM: u16 = 12;
/// `NFT_MSG_GETSETELEM`.
pub const NFT_MSG_GETSETELEM: u16 = 13;
/// `NFT_MSG_DELSETELEM`.
pub const NFT_MSG_DELSETELEM: u16 = 14;
/// `NFT_MSG_NEWGEN`.
pub const NFT_MSG_NEWGEN: u16 = 15;
/// `NFT_MSG_GETGEN`.
pub const NFT_MSG_GETGEN: u16 = 16;

// List, data, and generation attributes.
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;
const NFTA_GEN_ID: u16 = 1;

// Table attributes.
const NFTA_TABLE_NAME: u16 = 1;
/// `NFTA_TABLE_USERDATA` (`enum nft_table_attributes`: `UNSPEC, NAME, FLAGS,
/// USE, HANDLE, PAD, USERDATA, OWNER`): opaque bytes stored with the table at
/// creation and returned verbatim by `NFT_MSG_GETTABLE`.
pub const NFTA_TABLE_USERDATA: u16 = 6;
/// Kernel cap on `NFTA_TABLE_USERDATA` (`NFT_USERDATA_MAXLEN`).
pub const NFT_USERDATA_MAXLEN: usize = 256;

// Chain & hook attributes.
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

// Rule & expression attributes.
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
const NFTA_SET_TIMEOUT: u16 = 11;
const NFTA_SET_GC_INTERVAL: u16 = 12;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_DATA: u16 = 2;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

/// Set flag: anonymous set owned by a single rule (`NFT_SET_ANONYMOUS`).
pub const NFT_SET_ANONYMOUS: u32 = 0x1;
/// Set flag: dictionary map (`NFT_SET_MAP`).
pub const NFT_SET_MAP: u32 = 0x8;
/// Set flag: elements carry per-entry expiration timeouts (`NFT_SET_TIMEOUT`).
pub const NFT_SET_TIMEOUT: u32 = 0x10;
/// Set flag: dynamically updated from packet path (`NFT_SET_EVAL`).
pub const NFT_SET_EVAL: u32 = 0x20;
/// Set data type: raw value (`NFT_DATA_VALUE`).
pub const NFT_DATA_VALUE: u32 = 0;
/// Set data type: verdict (`NFT_DATA_VERDICT`).
pub const NFT_DATA_VERDICT: u32 = 0xffff_ff00;

/// Register IDs (`enum nft_registers`).
pub const NFT_REG_VERDICT: u32 = 0;
/// 16-byte register 1 (`NFT_REG_1`, aliases `NFT_REG32_00..=03`).
pub const NFT_REG_1: u32 = 1;
/// 16-byte register 2 (`NFT_REG_2`, aliases `NFT_REG32_04..=07`).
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
/// 4-byte register 5 (`NFT_REG32_05`).
pub const NFT_REG32_05: u32 = 13;
/// 4-byte register 6 (`NFT_REG32_06`).
pub const NFT_REG32_06: u32 = 14;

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
/// Less than (`NFT_CMP_LT`).
pub const NFT_CMP_LT: u32 = 2;
/// Less than or equal (`NFT_CMP_LTE`).
pub const NFT_CMP_LTE: u32 = 3;
/// Greater than (`NFT_CMP_GT`).
pub const NFT_CMP_GT: u32 = 4;
/// Greater than or equal (`NFT_CMP_GTE`).
pub const NFT_CMP_GTE: u32 = 5;

/// NAT types (`enum nft_nat_types`).
pub const NFT_NAT_DNAT: u32 = 1;

/// Conntrack keys (`enum nft_ct_keys`).
pub const NFT_CT_STATUS: u32 = 2;
/// `IPS_DST_NAT` conntrack status bit (`1 << 5 = 0x20`).
pub const IPS_DST_NAT: u32 = 1 << 5;

/// Number generator types (`enum nft_ng_types`).
pub const NFT_NG_INCREMENTAL: u32 = 0;

/// Reject types (`enum nft_reject_types`).
/// ICMP unreachable (`NFT_REJECT_ICMP_UNREACH`, valid in `ip` / `ip6` tables).
pub const NFT_REJECT_ICMP_UNREACH: u32 = 0;
/// TCP RST (`NFT_REJECT_TCP_RST`).
pub const NFT_REJECT_TCP_RST: u32 = 1;
/// Abstracted ICMP unreachable (`NFT_REJECT_ICMPX_UNREACH`, `inet` tables only).
pub const NFT_REJECT_ICMPX_UNREACH: u32 = 2;
/// Port unreachable code (`NFT_REJECT_ICMPX_PORT_UNREACH`).
pub const NFT_REJECT_ICMPX_PORT_UNREACH: u8 = 1;
/// IPv4 ICMP port unreachable code (`ICMP_PORT_UNREACH = 3`).
pub const ICMP_PORT_UNREACH: u8 = 3;

/// Routing expression key `NFT_RT_TCPMSS`.
pub const NFT_RT_TCPMSS: u32 = 3;
/// Byteorder op `NFT_BYTEORDER_HTON`.
pub const NFT_BYTEORDER_HTON: u32 = 1;
/// Extension header op `NFT_EXTHDR_OP_TCPOPT`.
pub const NFT_EXTHDR_OP_TCPOPT: u32 = 1;
/// TCP option kind for MSS (`TCPOPT_MAXSEG = 2`).
pub const TCPOPT_MAXSEG: u8 = 2;

/// FIB expression result: address type (`NFT_FIB_RESULT_ADDRTYPE = 3`).
pub const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
/// FIB flag: match source address (`NFTA_FIB_F_SADDR = 1 << 0`).
pub const NFTA_FIB_F_SADDR: u32 = 1 << 0;
/// FIB flag: match destination address (`NFTA_FIB_F_DADDR = 1 << 1`).
pub const NFTA_FIB_F_DADDR: u32 = 1 << 1;
/// Linux `RTN_LOCAL` (`2`) returned by `fib saddr/daddr type`.
pub const RTN_LOCAL: u8 = 2;

/// `dynset` operation: update/refresh entry (`NFT_DYNSET_OP_UPDATE = 1`).
pub const NFT_DYNSET_OP_UPDATE: u32 = 1;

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

const NFTA_DYNSET_SET_NAME: u16 = 1;
const NFTA_DYNSET_OP: u16 = 3;
const NFTA_DYNSET_SREG_KEY: u16 = 4;
const NFTA_DYNSET_SREG_DATA: u16 = 5;
const NFTA_DYNSET_TIMEOUT: u16 = 6;

const NFTA_FIB_DREG: u16 = 1;
const NFTA_FIB_RESULT: u16 = 2;
const NFTA_FIB_FLAGS: u16 = 3;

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

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);
static NEXT_SET_ID: AtomicU32 = AtomicU32::new(1);

pub(crate) fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn next_set_id() -> u32 {
    NEXT_SET_ID.fetch_add(1, Ordering::Relaxed)
}

/// Rounds `len` up to the 4-byte netlink alignment boundary (`NLMSG_ALIGN` / `NLA_ALIGN`).
#[inline]
#[must_use]
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Composes an `nf_tables` netlink message type (`(NFNL_SUBSYS_NFTABLES << 8) | op`).
#[inline]
#[must_use]
pub const fn nft_msg_type(op: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | op
}

/// Validates an `nf_tables` table, chain, or set identifier (`1..=255` bytes, no interior NUL).
pub fn validate_nft_name(kind: &str, name: &str) -> Result<(), NftError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(NftError::new(
            NftErrorKind::InvalidInput,
            format!("validate {kind} name"),
            format!("{kind} name is empty"),
        ));
    }
    if bytes.len() > MAX_NFT_NAME_LEN {
        return Err(NftError::new(
            NftErrorKind::InvalidInput,
            format!("validate {kind} name"),
            format!(
                "{kind} name length {} exceeds maximum {MAX_NFT_NAME_LEN}",
                bytes.len()
            ),
        ));
    }
    if bytes.contains(&0) {
        return Err(NftError::new(
            NftErrorKind::InvalidInput,
            format!("validate {kind} name"),
            format!("{kind} name contains interior NUL byte"),
        ));
    }
    Ok(())
}

/// Validates a Linux network interface name (`1..=15` bytes, no interior NUL or `'/'`).
pub fn validate_ifname(name: &str) -> Result<(), NftError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IFNAME_LEN
        || bytes.contains(&0)
        || bytes.contains(&b'/')
    {
        return Err(NftError::new(
            NftErrorKind::InvalidInput,
            "validate ifname",
            format!("invalid Linux interface name {name:?}"),
        ));
    }
    Ok(())
}

/// Encodes a validated interface name into a 16-byte NUL-padded `IFNAMSIZ` match buffer.
pub fn encode_ifname16(name: &str) -> Result<Vec<u8>, NftError> {
    validate_ifname(name)?;
    let mut out = vec![0u8; 16];
    let bytes = name.as_bytes();
    if let Some(dst) = out.get_mut(..bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    Ok(out)
}

pub(crate) fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    start
}

pub(crate) fn finalize_nlmsg_at(buf: &mut [u8], start: usize) -> Result<(), NftError> {
    let msg_len = buf.len().saturating_sub(start);
    let len_u32 = u32::try_from(msg_len).map_err(|e| {
        NftError::new(
            NftErrorKind::InvalidInput,
            "finalize_nlmsg",
            format!("message length {msg_len} exceeds u32::MAX: {e}"),
        )
    })?;
    let Some(dst) = buf.get_mut(start..start + 4) else {
        return Err(NftError::new(
            NftErrorKind::Protocol,
            "finalize_nlmsg",
            "header slice out of range",
        ));
    };
    dst.copy_from_slice(&len_u32.to_ne_bytes());
    Ok(())
}

pub(crate) fn push_nfgenmsg(buf: &mut Vec<u8>, family: u8, res_id: u16) {
    buf.push(family);
    buf.push(NFNETLINK_V0);
    buf.extend_from_slice(&res_id.to_be_bytes());
}

fn checked_nla_len(payload_len: usize) -> Result<u16, NftError> {
    let total = payload_len
        .checked_add(4)
        .ok_or_else(|| NftError::new(NftErrorKind::InvalidInput, "push_nla", "length overflow"))?;
    u16::try_from(total).map_err(|e| {
        NftError::new(
            NftErrorKind::InvalidInput,
            "push_nla",
            format!("attribute length {total} exceeds u16::MAX: {e}"),
        )
    })
}

/// Reserves an attribute header (`nla_len` left as a placeholder) and returns its
/// start offset; call [`finalize_nla_at`] once the payload has been appended.
///
/// This lets nested attributes be encoded straight into their destination buffer
/// instead of building a temporary `Vec` and copying it.
pub(crate) fn push_nla_header(buf: &mut Vec<u8>, nla_type: u16) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    start
}

/// Backfills the `nla_len` of an attribute opened with [`push_nla_header`].
pub(crate) fn finalize_nla_at(buf: &mut [u8], start: usize) -> Result<(), NftError> {
    let total = buf.len().saturating_sub(start);
    let nla_len = u16::try_from(total).map_err(|e| {
        NftError::new(
            NftErrorKind::InvalidInput,
            "push_nla",
            format!("attribute length {total} exceeds u16::MAX: {e}"),
        )
    })?;
    let Some(dst) = buf.get_mut(start..start.saturating_add(2)) else {
        return Err(NftError::new(
            NftErrorKind::Protocol,
            "push_nla",
            "attribute header slice out of range",
        ));
    };
    dst.copy_from_slice(&nla_len.to_ne_bytes());
    Ok(())
}

pub(crate) fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) -> Result<(), NftError> {
    let nla_len = checked_nla_len(payload.len())?;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
    Ok(())
}

pub(crate) fn push_nla_be32(buf: &mut Vec<u8>, nla_type: u16, val: u32) -> Result<(), NftError> {
    push_nla(buf, nla_type, &val.to_be_bytes())
}

pub(crate) fn push_nla_be64(buf: &mut Vec<u8>, nla_type: u16, val: u64) -> Result<(), NftError> {
    push_nla(buf, nla_type, &val.to_be_bytes())
}

pub(crate) fn push_nla_u8(buf: &mut Vec<u8>, nla_type: u16, val: u8) -> Result<(), NftError> {
    push_nla(buf, nla_type, &[val])
}

pub(crate) fn push_nla_str(buf: &mut Vec<u8>, nla_type: u16, s: &str) -> Result<(), NftError> {
    if s.as_bytes().contains(&0) {
        return Err(NftError::new(
            NftErrorKind::InvalidInput,
            "push_nla_str",
            "netlink string attribute contains interior NUL byte",
        ));
    }
    let payload_len = s.len().saturating_add(1);
    let nla_len = checked_nla_len(payload_len)?;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    let pad = align4(payload_len) - payload_len;
    buf.resize(buf.len() + pad, 0);
    Ok(())
}

fn push_data_value(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NftError> {
    push_nla(buf, NFTA_DATA_VALUE, bytes)
}

fn push_data_verdict(buf: &mut Vec<u8>, code: u32, chain: Option<&str>) -> Result<(), NftError> {
    let start = push_nla_header(buf, NFTA_DATA_VERDICT | NLA_F_NESTED);
    push_nla_be32(buf, NFTA_VERDICT_CODE, code)?;
    if let Some(c) = chain {
        validate_nft_name("verdict chain", c)?;
        push_nla_str(buf, NFTA_VERDICT_CHAIN, c)?;
    }
    finalize_nla_at(buf, start)
}

/// Base-chain hook specification for `NFT_MSG_NEWCHAIN`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaseChainHook {
    /// Chain type string (`"nat"` or `"filter"`).
    pub chain_type: String,
    /// Hook number (`NF_INET_PRE_ROUTING`, `NF_INET_FORWARD`, etc.).
    pub hooknum: u32,
    /// Hook priority (`-150` mangle, `-110` dstnat, `0` filter, `110` srcnat).
    pub priority: i32,
    /// Default policy (`NF_ACCEPT`).
    pub policy: u32,
}

/// Specification for an `nf_tables` set, concatenated map, or sticky timeout map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetSpec {
    /// Set/map name inside the table.
    pub name: String,
    /// Bitmask of `NFT_SET_*` flags (`NFT_SET_MAP`, `NFT_SET_TIMEOUT`, `NFT_SET_EVAL`).
    pub flags: u32,
    /// Informational nftables key type code.
    pub key_type: u32,
    /// Key length in bytes.
    pub key_len: u32,
    /// Optional mapped data type (`NFT_DATA_VALUE`, `NFT_DATA_VERDICT`, or composite).
    pub data_type: Option<u32>,
    /// Optional mapped data length in bytes.
    pub data_len: Option<u32>,
    /// Optional default element timeout in milliseconds (for `sessionAffinity: ClientIP`).
    pub timeout_ms: Option<u64>,
    /// Optional GC interval in milliseconds.
    pub gc_interval_ms: Option<u32>,
}

/// Element value stored inside an `nf_tables` set or map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetElemData {
    /// Set membership only (no mapped value).
    None,
    /// Raw mapped bytes (e.g. concatenated `backend_ip . backend_port`).
    Value(Vec<u8>),
    /// Verdict target (e.g. `NFT_GOTO` to a per-service chain).
    Verdict {
        /// Verdict code (`NFT_JUMP`, `NFT_GOTO`, `NF_ACCEPT`, `NF_DROP`).
        code: u32,
        /// Optional target chain name.
        chain: Option<String>,
    },
}

/// Inline storage for `nf_tables` set element keys (4–32 B covering all IPv4/IPv6
/// VIP, NodePort, endpoint, hairpin, and index keys without heap allocation), with
/// a boxed-slice fallback for arbitrary keys longer than 32 bytes.
#[derive(Clone, Debug)]
pub enum SmallKey {
    /// Inline key bytes (`len <= 32`, zero heap allocation).
    Inline {
        /// Valid byte length (`0..=32`).
        len: u8,
        /// Inline key storage (`bytes[..len as usize]`).
        bytes: [u8; 32],
    },
    /// Heap fallback for keys longer than 32 bytes.
    Heap(Box<[u8]>),
}

const _: () = assert!(core::mem::size_of::<SmallKey>() <= 40);

impl SmallKey {
    /// Maximum key byte length stored inline without heap allocation.
    pub const MAX_INLINE_LEN: usize = 32;

    /// Builds a [`SmallKey`] from a byte slice (inline when `src.len() <= 32`).
    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        if src.len() <= Self::MAX_INLINE_LEN {
            let mut bytes = [0u8; Self::MAX_INLINE_LEN];
            if let Some(dst) = bytes.get_mut(..src.len()) {
                dst.copy_from_slice(src);
            }
            let len = u8::try_from(src.len()).unwrap_or(0);
            Self::Inline { len, bytes }
        } else {
            Self::Heap(Box::from(src))
        }
    }

    /// Borrows the key bytes.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => bytes.get(..usize::from(*len)).unwrap_or(&[]),
            Self::Heap(boxed) => boxed,
        }
    }

    /// Byte length of the key.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns `true` when the key is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl core::ops::Deref for SmallKey {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SmallKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::borrow::Borrow<[u8]> for SmallKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for SmallKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SmallKey {}

impl PartialOrd for SmallKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SmallKey {
    #[inline]
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl core::hash::Hash for SmallKey {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl PartialEq<[u8]> for SmallKey {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for SmallKey {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for SmallKey {
    #[inline]
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<&[u8]> for SmallKey {
    #[inline]
    fn from(src: &[u8]) -> Self {
        Self::from_slice(src)
    }
}

impl From<Vec<u8>> for SmallKey {
    #[inline]
    fn from(src: Vec<u8>) -> Self {
        if src.len() <= Self::MAX_INLINE_LEN {
            Self::from_slice(&src)
        } else {
            Self::Heap(src.into_boxed_slice())
        }
    }
}

impl<const N: usize> From<[u8; N]> for SmallKey {
    #[inline]
    fn from(src: [u8; N]) -> Self {
        Self::from_slice(&src)
    }
}

/// One element in an `NFT_MSG_NEWSETELEM` / `NFT_MSG_DELSETELEM` batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetElem {
    /// Encoded lookup key bytes (inline for `<= 32` B keys).
    pub key: SmallKey,
    /// Mapped value or verdict.
    pub data: SetElemData,
}

/// High-level representation of an `nf_tables` rule expression (`NFTA_RULE_EXPRESSIONS`).
#[derive(Clone, Debug, Eq, PartialEq)]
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
        /// Operand length in bytes.
        len: u32,
        /// Raw mask bytes.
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
        /// Optional destination register.
        dreg: Option<u32>,
        /// Optional `NFT_LOOKUP_F_*` flags.
        flags: Option<u32>,
    },
    /// Dynamically insert/update an element in a stateful timeout map (`sessionAffinity: ClientIP`).
    Dynset {
        /// Dynamic map/set name.
        set: String,
        /// Operation (`NFT_DYNSET_OP_UPDATE`).
        op: u32,
        /// Key source register (client source IP).
        sreg_key: u32,
        /// Optional data source register (selected backend IP + port).
        sreg_data: Option<u32>,
        /// Optional per-entry timeout override in milliseconds.
        timeout_ms: Option<u64>,
    },
    /// Routing FIB lookup (`fib daddr type` for NodePort local-address detection).
    Fib {
        /// Destination register.
        dreg: u32,
        /// `NFT_FIB_RESULT_*`.
        result: u32,
        /// `NFTA_FIB_F_*` flags.
        flags: u32,
    },
    /// Perform NAT (`dnat`/`snat`) from address and optional port registers.
    Nat {
        /// `NFT_NAT_DNAT`.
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
    /// Generate sequential number modulo `modulus` (`numgen`).
    Numgen {
        /// Destination register.
        dreg: u32,
        /// Modulus (`N` backends).
        modulus: u32,
        /// `NFT_NG_INCREMENTAL`.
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
    /// Convert register byte order (`byteorder sreg -> dreg`).
    Byteorder {
        /// Source register.
        sreg: u32,
        /// Destination register.
        dreg: u32,
        /// `NFT_BYTEORDER_HTON`.
        op: u32,
        /// Total length in bytes.
        len: u32,
        /// Element size in bytes.
        size: u32,
    },
    /// Rewrite a TCP option header field (`exthdr` with `NFT_EXTHDR_OP_TCPOPT`).
    ExthdrTcpOptSet {
        /// TCP option kind (`TCPOPT_MAXSEG = 2`).
        opt_type: u8,
        /// Byte offset inside the option (`2` for MSS).
        offset: u32,
        /// Byte length (`2` for MSS).
        len: u32,
        /// Source register holding replacement value (big-endian).
        sreg: u32,
    },
    /// Load an immediate byte value into `dreg`.
    ImmediateValue {
        /// Destination register.
        dreg: u32,
        /// Immediate bytes.
        data: Vec<u8>,
    },
    /// Issue an immediate verdict (`NFT_JUMP`, `NFT_GOTO`, `NF_ACCEPT`, `NF_DROP`).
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
    /// Encodes this expression as an `NFTA_EXPR_NAME` + `NFTA_EXPR_DATA` payload.
    pub fn encode(&self) -> Result<Vec<u8>, NftError> {
        let mut expr = Vec::with_capacity(64);
        self.encode_into(&mut expr)?;
        Ok(expr)
    }

    /// Appends this expression (`NFTA_EXPR_NAME` + nested `NFTA_EXPR_DATA`) to `out`,
    /// encoding nested attributes in place instead of via temporary buffers.
    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), NftError> {
        push_nla_str(out, NFTA_EXPR_NAME, self.name())?;
        let data_start = push_nla_header(out, NFTA_EXPR_DATA | NLA_F_NESTED);
        self.encode_body_into(out)?;
        finalize_nla_at(out, data_start)
    }

    fn name(&self) -> &'static str {
        match self {
            Self::MetaLoad { .. } | Self::MetaSet { .. } => "meta",
            Self::PayloadLoad { .. } => "payload",
            Self::BitwiseMaskXor { .. } => "bitwise",
            Self::Cmp { .. } => "cmp",
            Self::Lookup { .. } => "lookup",
            Self::Dynset { .. } => "dynset",
            Self::Fib { .. } => "fib",
            Self::Nat { .. } => "nat",
            Self::Masq { .. } => "masq",
            Self::CtLoad { .. } => "ct",
            Self::Numgen { .. } => "numgen",
            Self::Reject { .. } => "reject",
            Self::RtLoad { .. } => "rt",
            Self::Byteorder { .. } => "byteorder",
            Self::ExthdrTcpOptSet { .. } => "exthdr",
            Self::ImmediateValue { .. } | Self::ImmediateVerdict { .. } => "immediate",
            Self::Counter => "counter",
        }
    }

    fn encode_body_into(&self, d: &mut Vec<u8>) -> Result<(), NftError> {
        match self {
            Self::MetaLoad { key, dreg } => {
                push_nla_be32(d, NFTA_META_KEY, *key)?;
                push_nla_be32(d, NFTA_META_DREG, *dreg)?;
                Ok(())
            }
            Self::MetaSet { key, sreg } => {
                push_nla_be32(d, NFTA_META_KEY, *key)?;
                push_nla_be32(d, NFTA_META_SREG, *sreg)?;
                Ok(())
            }
            Self::PayloadLoad {
                base,
                offset,
                len,
                dreg,
            } => {
                push_nla_be32(d, NFTA_PAYLOAD_DREG, *dreg)?;
                push_nla_be32(d, NFTA_PAYLOAD_BASE, *base)?;
                push_nla_be32(d, NFTA_PAYLOAD_OFFSET, *offset)?;
                push_nla_be32(d, NFTA_PAYLOAD_LEN, *len)?;
                Ok(())
            }
            Self::BitwiseMaskXor {
                sreg,
                dreg,
                len,
                mask,
                xor,
            } => {
                push_nla_be32(d, NFTA_BITWISE_SREG, *sreg)?;
                push_nla_be32(d, NFTA_BITWISE_DREG, *dreg)?;
                push_nla_be32(d, NFTA_BITWISE_LEN, *len)?;
                let start = push_nla_header(d, NFTA_BITWISE_MASK | NLA_F_NESTED);
                push_data_value(d, mask)?;
                finalize_nla_at(d, start)?;
                let start = push_nla_header(d, NFTA_BITWISE_XOR | NLA_F_NESTED);
                push_data_value(d, xor)?;
                finalize_nla_at(d, start)
            }
            Self::Cmp { sreg, op, data } => {
                push_nla_be32(d, NFTA_CMP_SREG, *sreg)?;
                push_nla_be32(d, NFTA_CMP_OP, *op)?;
                let start = push_nla_header(d, NFTA_CMP_DATA | NLA_F_NESTED);
                push_data_value(d, data)?;
                finalize_nla_at(d, start)
            }
            Self::Lookup {
                set,
                sreg,
                dreg,
                flags,
            } => {
                validate_nft_name("lookup set", set)?;
                push_nla_str(d, NFTA_LOOKUP_SET, set)?;
                push_nla_be32(d, NFTA_LOOKUP_SREG, *sreg)?;
                if let Some(dr) = dreg {
                    push_nla_be32(d, NFTA_LOOKUP_DREG, *dr)?;
                }
                if let Some(fl) = flags {
                    push_nla_be32(d, NFTA_LOOKUP_FLAGS, *fl)?;
                }
                Ok(())
            }
            Self::Dynset {
                set,
                op,
                sreg_key,
                sreg_data,
                timeout_ms,
            } => {
                validate_nft_name("dynset set", set)?;
                push_nla_str(d, NFTA_DYNSET_SET_NAME, set)?;
                push_nla_be32(d, NFTA_DYNSET_OP, *op)?;
                push_nla_be32(d, NFTA_DYNSET_SREG_KEY, *sreg_key)?;
                if let Some(sd) = sreg_data {
                    push_nla_be32(d, NFTA_DYNSET_SREG_DATA, *sd)?;
                }
                if let Some(t) = timeout_ms {
                    push_nla_be64(d, NFTA_DYNSET_TIMEOUT, *t)?;
                }
                Ok(())
            }
            Self::Fib {
                dreg,
                result,
                flags,
            } => {
                push_nla_be32(d, NFTA_FIB_DREG, *dreg)?;
                push_nla_be32(d, NFTA_FIB_RESULT, *result)?;
                push_nla_be32(d, NFTA_FIB_FLAGS, *flags)?;
                Ok(())
            }
            _ => self.encode_aux_body_into(d),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn encode_aux_body_into(&self, d: &mut Vec<u8>) -> Result<(), NftError> {
        match self {
            Self::Nat {
                nat_type,
                family,
                addr_min_reg,
                proto_min_reg,
                flags,
            } => {
                push_nla_be32(d, NFTA_NAT_TYPE, *nat_type)?;
                push_nla_be32(d, NFTA_NAT_FAMILY, *family)?;
                push_nla_be32(d, NFTA_NAT_REG_ADDR_MIN, *addr_min_reg)?;
                if let Some(pr) = proto_min_reg {
                    push_nla_be32(d, NFTA_NAT_REG_PROTO_MIN, *pr)?;
                }
                if let Some(fl) = flags {
                    push_nla_be32(d, NFTA_NAT_FLAGS, *fl)?;
                }
                Ok(())
            }
            Self::Masq { flags } => {
                if let Some(fl) = flags {
                    push_nla_be32(d, NFTA_MASQ_FLAGS, *fl)?;
                }
                Ok(())
            }
            Self::CtLoad { key, dreg } => {
                push_nla_be32(d, NFTA_CT_DREG, *dreg)?;
                push_nla_be32(d, NFTA_CT_KEY, *key)?;
                Ok(())
            }
            Self::Numgen {
                dreg,
                modulus,
                ng_type,
                offset,
            } => {
                push_nla_be32(d, NFTA_NG_DREG, *dreg)?;
                push_nla_be32(d, NFTA_NG_MODULUS, *modulus)?;
                push_nla_be32(d, NFTA_NG_TYPE, *ng_type)?;
                push_nla_be32(d, NFTA_NG_OFFSET, *offset)?;
                Ok(())
            }
            Self::Reject {
                reject_type,
                icmp_code,
            } => {
                push_nla_be32(d, NFTA_REJECT_TYPE, *reject_type)?;
                if let Some(code) = icmp_code {
                    push_nla_u8(d, NFTA_REJECT_ICMP_CODE, *code)?;
                }
                Ok(())
            }
            Self::RtLoad { key, dreg } => {
                push_nla_be32(d, NFTA_RT_DREG, *dreg)?;
                push_nla_be32(d, NFTA_RT_KEY, *key)?;
                Ok(())
            }
            Self::Byteorder {
                sreg,
                dreg,
                op,
                len,
                size,
            } => {
                push_nla_be32(d, NFTA_BYTEORDER_SREG, *sreg)?;
                push_nla_be32(d, NFTA_BYTEORDER_DREG, *dreg)?;
                push_nla_be32(d, NFTA_BYTEORDER_OP, *op)?;
                push_nla_be32(d, NFTA_BYTEORDER_LEN, *len)?;
                push_nla_be32(d, NFTA_BYTEORDER_SIZE, *size)?;
                Ok(())
            }
            Self::ExthdrTcpOptSet {
                opt_type,
                offset,
                len,
                sreg,
            } => {
                push_nla_be32(d, NFTA_EXTHDR_SREG, *sreg)?;
                push_nla_u8(d, NFTA_EXTHDR_TYPE, *opt_type)?;
                push_nla_be32(d, NFTA_EXTHDR_OFFSET, *offset)?;
                push_nla_be32(d, NFTA_EXTHDR_LEN, *len)?;
                push_nla_be32(d, NFTA_EXTHDR_OP, NFT_EXTHDR_OP_TCPOPT)?;
                Ok(())
            }
            Self::ImmediateValue { dreg, data } => {
                push_nla_be32(d, NFTA_IMMEDIATE_DREG, *dreg)?;
                let start = push_nla_header(d, NFTA_IMMEDIATE_DATA | NLA_F_NESTED);
                push_data_value(d, data)?;
                finalize_nla_at(d, start)
            }
            Self::ImmediateVerdict { code, chain } => {
                push_nla_be32(d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)?;
                let start = push_nla_header(d, NFTA_IMMEDIATE_DATA | NLA_F_NESTED);
                push_data_verdict(d, *code, chain.as_deref())?;
                finalize_nla_at(d, start)
            }
            Self::Counter => Ok(()),
            _ => Err(NftError::new(
                NftErrorKind::Protocol,
                "NftExpr::encode_aux_body",
                "unhandled expression variant",
            )),
        }
    }
}

/// Atomic `nf_tables` batch transaction builder (`NFNL_MSG_BATCH_BEGIN`..`END`).
#[derive(Clone, Debug)]
pub struct NftBatch {
    buf: Vec<u8>,
    begin_seq: u32,
    begin_len: usize,
    msg_count: usize,
    msg_labels: Vec<(u32, String)>,
    /// `false` only for crate-internal size probes ([`Self::unlabelled_probe`]).
    record_labels: bool,
}

impl Default for NftBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl NftBatch {
    /// Starts a new `nf_tables` atomic batch without a generation-ID guard.
    #[must_use]
    pub fn new() -> Self {
        Self::with_expected_genid(None)
    }

    /// Starts a new `nf_tables` atomic batch, optionally attaching `NFNL_BATCH_GENID`
    /// to detect concurrent kernel ruleset modifications.
    #[must_use]
    pub fn with_expected_genid(expected_genid: Option<u32>) -> Self {
        Self::build(expected_genid, true)
    }

    /// Size-estimation probe: byte-identical wire encoding to
    /// [`Self::with_expected_genid`], but it never renders per-message labels
    /// (labels are only read from a [`FinalizedBatch`], and probes are never
    /// finalized).
    #[must_use]
    pub(crate) fn unlabelled_probe(expected_genid: Option<u32>) -> Self {
        Self::build(expected_genid, false)
    }

    fn build(expected_genid: Option<u32>, record_labels: bool) -> Self {
        let mut buf = Vec::with_capacity(1024);
        let begin_seq = next_seq();
        let start = push_nlmsghdr(&mut buf, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, begin_seq);
        push_nfgenmsg(&mut buf, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
        if let Some(genid) = expected_genid {
            drop(push_nla_be32(&mut buf, NFNL_BATCH_GENID, genid));
        }
        drop(finalize_nlmsg_at(&mut buf, start));
        let begin_len = buf.len();
        Self {
            buf,
            begin_seq,
            begin_len,
            msg_count: 0,
            msg_labels: Vec::new(),
            record_labels,
        }
    }

    /// Discards every queued operation, keeping the allocated wire/label buffers
    /// warm for the next probe encode (used by batch-size estimation).
    pub(crate) fn reset_for_reuse(&mut self) {
        self.buf.truncate(self.begin_len);
        self.msg_labels.clear();
        self.msg_count = 0;
    }

    /// Number of inner `nf_tables` operations queued in this batch.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.msg_count
    }

    /// Returns `true` if no inner operations have been queued.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.msg_count == 0
    }

    /// Current encoded wire length in bytes (excluding the trailing `NFNL_MSG_BATCH_END`).
    #[inline]
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.buf.len()
    }

    /// Starts one inner message. `label` is only rendered (into the same string the
    /// former eager `format!` produced) when this batch records labels; size-probe
    /// batches never reach `finalize`, so they skip the per-message `String`.
    fn begin_msg(
        &mut self,
        op: u16,
        flags: u16,
        family: u8,
        label: core::fmt::Arguments<'_>,
    ) -> usize {
        let seq = next_seq();
        let start = push_nlmsghdr(&mut self.buf, nft_msg_type(op), flags, seq);
        push_nfgenmsg(&mut self.buf, family, 0);
        self.msg_count += 1;
        if self.record_labels {
            self.msg_labels.push((seq, std::fmt::format(label)));
        }
        start
    }

    /// Queues `NFT_MSG_NEWTABLE`.
    pub fn add_table(&mut self, family: u8, name: &str) -> Result<&mut Self, NftError> {
        validate_nft_name("table", name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format_args!("NEWTABLE {name}"),
        );
        push_nla_str(&mut self.buf, NFTA_TABLE_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// R4 P1-3: queues an **exclusive** `NFT_MSG_NEWTABLE`
    /// (`NLM_F_CREATE | NLM_F_EXCL`: the whole batch aborts with `EEXIST`
    /// if any same-named table already exists) carrying `owner` as
    /// `NFTA_TABLE_USERDATA`, the marker [`parse_table_dump_datagram`] later
    /// verifies.
    pub fn create_table_exclusive(
        &mut self,
        family: u8,
        name: &str,
        owner: &[u8],
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", name)?;
        if owner.is_empty() || owner.len() > NFT_USERDATA_MAXLEN {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "NftBatch::create_table_exclusive",
                format!("owner marker must be 1..={NFT_USERDATA_MAXLEN} bytes"),
            ));
        }
        let start = self.begin_msg(
            NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL,
            family,
            format_args!("NEWTABLE(excl) {name}"),
        );
        push_nla_str(&mut self.buf, NFTA_TABLE_NAME, name)?;
        push_nla(&mut self.buf, NFTA_TABLE_USERDATA, owner)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_DELTABLE`.
    pub fn delete_table(&mut self, family: u8, name: &str) -> Result<&mut Self, NftError> {
        validate_nft_name("table", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELTABLE,
            NLM_F_REQUEST,
            family,
            format_args!("DELTABLE {name}"),
        );
        push_nla_str(&mut self.buf, NFTA_TABLE_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_NEWCHAIN` for a hooked base chain.
    pub fn add_base_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
        hook: &BaseChainHook,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        validate_nft_name("chain_type", &hook.chain_type)?;
        let start = self.begin_msg(
            NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format_args!("NEWCHAIN {table}.{name}"),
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
        push_nla_str(&mut self.buf, NFTA_CHAIN_TYPE, &hook.chain_type)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_NEWCHAIN` for a regular (non-hooked) jump/goto chain.
    pub fn add_regular_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format_args!("NEWCHAIN {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_CHAIN_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_DELCHAIN`.
    pub fn delete_chain(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELCHAIN,
            NLM_F_REQUEST,
            family,
            format_args!("DELCHAIN {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_CHAIN_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_CHAIN_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_DELRULE` without handle, flushing all rules in `chain`.
    pub fn flush_chain(
        &mut self,
        family: u8,
        table: &str,
        chain: &str,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", chain)?;
        let start = self.begin_msg(
            NFT_MSG_DELRULE,
            NLM_F_REQUEST,
            family,
            format_args!("FLUSHRULE {table}.{chain}"),
        );
        push_nla_str(&mut self.buf, NFTA_RULE_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_RULE_CHAIN, chain)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_NEWSET`.
    pub fn add_set(
        &mut self,
        family: u8,
        table: &str,
        spec: &SetSpec,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("set", &spec.name)?;
        let start = self.begin_msg(
            NFT_MSG_NEWSET,
            NLM_F_REQUEST | NLM_F_CREATE,
            family,
            format_args!("NEWSET {table}.{}", spec.name),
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
        if let Some(timeout_ms) = spec.timeout_ms {
            push_nla_be64(&mut self.buf, NFTA_SET_TIMEOUT, timeout_ms)?;
        }
        if let Some(gc_ms) = spec.gc_interval_ms {
            push_nla_be32(&mut self.buf, NFTA_SET_GC_INTERVAL, gc_ms)?;
        }
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_DELSET`.
    pub fn delete_set(
        &mut self,
        family: u8,
        table: &str,
        name: &str,
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("set", name)?;
        let start = self.begin_msg(
            NFT_MSG_DELSET,
            NLM_F_REQUEST,
            family,
            format_args!("DELSET {table}.{name}"),
        );
        push_nla_str(&mut self.buf, NFTA_SET_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_NAME, name)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues one or more chunked `NFT_MSG_NEWSETELEM` messages inserting/updating elements
    /// incrementally while keeping every `NFTA_SET_ELEM_LIST_ELEMENTS` attribute strictly
    /// bounded (`<= MAX_SET_ELEMS_PER_MSG` elements and `<= MAX_SET_ELEM_LIST_BYTES` bytes).
    pub fn add_set_elems(
        &mut self,
        family: u8,
        table: &str,
        set: &str,
        elems: &[SetElem],
    ) -> Result<&mut Self, NftError> {
        if elems.is_empty() {
            return Ok(self);
        }
        validate_nft_name("table", table)?;
        validate_nft_name("set", set)?;

        let mut list = Vec::with_capacity(elems.len().min(MAX_SET_ELEMS_PER_MSG) * 40);
        let mut chunk_count = 0usize;
        let mut item = Vec::with_capacity(64);

        for elem in elems {
            item.clear();
            let key_start = push_nla_header(&mut item, NFTA_SET_ELEM_KEY | NLA_F_NESTED);
            push_data_value(&mut item, &elem.key)?;
            finalize_nla_at(&mut item, key_start)?;
            match &elem.data {
                SetElemData::None => {}
                SetElemData::Value(val) => {
                    let data_start = push_nla_header(&mut item, NFTA_SET_ELEM_DATA | NLA_F_NESTED);
                    push_data_value(&mut item, val)?;
                    finalize_nla_at(&mut item, data_start)?;
                }
                SetElemData::Verdict { code, chain } => {
                    let data_start = push_nla_header(&mut item, NFTA_SET_ELEM_DATA | NLA_F_NESTED);
                    push_data_verdict(&mut item, *code, chain.as_deref())?;
                    finalize_nla_at(&mut item, data_start)?;
                }
            }
            let item_nla_len = align4(item.len().saturating_add(4));
            if chunk_count > 0
                && (chunk_count >= MAX_SET_ELEMS_PER_MSG
                    || list.len().saturating_add(item_nla_len) > MAX_SET_ELEM_LIST_BYTES)
            {
                self.emit_set_elem_chunk(
                    NFT_MSG_NEWSETELEM,
                    NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
                    family,
                    table,
                    set,
                    chunk_count,
                    &list,
                )?;
                list.clear();
                chunk_count = 0;
            }
            push_nla(&mut list, NFTA_LIST_ELEM | NLA_F_NESTED, &item)?;
            chunk_count += 1;
        }

        if chunk_count > 0 {
            self.emit_set_elem_chunk(
                NFT_MSG_NEWSETELEM,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
                family,
                table,
                set,
                chunk_count,
                &list,
            )?;
        }
        Ok(self)
    }

    /// Queues one or more chunked `NFT_MSG_DELSETELEM` messages removing elements by key
    /// while keeping every `NFTA_SET_ELEM_LIST_ELEMENTS` attribute strictly bounded.
    pub fn delete_set_elems<K: AsRef<[u8]>>(
        &mut self,
        family: u8,
        table: &str,
        set: &str,
        keys: &[K],
    ) -> Result<&mut Self, NftError> {
        if keys.is_empty() {
            return Ok(self);
        }
        validate_nft_name("table", table)?;
        validate_nft_name("set", set)?;

        let mut list = Vec::with_capacity(keys.len().min(MAX_SET_ELEMS_PER_MSG) * 28);
        let mut chunk_count = 0usize;
        let mut item = Vec::with_capacity(48);

        for key in keys {
            item.clear();
            let key_start = push_nla_header(&mut item, NFTA_SET_ELEM_KEY | NLA_F_NESTED);
            push_data_value(&mut item, key.as_ref())?;
            finalize_nla_at(&mut item, key_start)?;
            let item_nla_len = align4(item.len().saturating_add(4));
            if chunk_count > 0
                && (chunk_count >= MAX_SET_ELEMS_PER_MSG
                    || list.len().saturating_add(item_nla_len) > MAX_SET_ELEM_LIST_BYTES)
            {
                self.emit_set_elem_chunk(
                    NFT_MSG_DELSETELEM,
                    NLM_F_REQUEST,
                    family,
                    table,
                    set,
                    chunk_count,
                    &list,
                )?;
                list.clear();
                chunk_count = 0;
            }
            push_nla(&mut list, NFTA_LIST_ELEM | NLA_F_NESTED, &item)?;
            chunk_count += 1;
        }

        if chunk_count > 0 {
            self.emit_set_elem_chunk(
                NFT_MSG_DELSETELEM,
                NLM_F_REQUEST,
                family,
                table,
                set,
                chunk_count,
                &list,
            )?;
        }
        Ok(self)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_set_elem_chunk(
        &mut self,
        op: u16,
        flags: u16,
        family: u8,
        table: &str,
        set: &str,
        count: usize,
        encoded_list: &[u8],
    ) -> Result<(), NftError> {
        let tag = if op == NFT_MSG_NEWSETELEM {
            "NEWSETELEM"
        } else {
            "DELSETELEM"
        };
        let start = self.begin_msg(
            op,
            flags,
            family,
            format_args!("{tag} {table}.{set} ({count})"),
        );
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_SET, set)?;
        push_nla(
            &mut self.buf,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            encoded_list,
        )?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(())
    }

    /// Queues `NFT_MSG_DELSETELEM` without `NFTA_SET_ELEM_LIST_ELEMENTS`, flushing
    /// all elements from `set` in place while preserving the set and chain references
    /// (Linux `nf_tables_delsetelem` -> `nft_set_flush`).
    pub fn flush_set(&mut self, family: u8, table: &str, set: &str) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("set", set)?;
        let start = self.begin_msg(
            NFT_MSG_DELSETELEM,
            NLM_F_REQUEST,
            family,
            format_args!("FLUSHSET {table}.{set}"),
        );
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_SET_ELEM_LIST_SET, set)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Queues `NFT_MSG_NEWRULE` appending a rule with `exprs` to `chain`.
    pub fn add_rule(
        &mut self,
        family: u8,
        table: &str,
        chain: &str,
        exprs: &[NftExpr],
    ) -> Result<&mut Self, NftError> {
        validate_nft_name("table", table)?;
        validate_nft_name("chain", chain)?;
        let start = self.begin_msg(
            NFT_MSG_NEWRULE,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND,
            family,
            format_args!("NEWRULE {table}.{chain}"),
        );
        push_nla_str(&mut self.buf, NFTA_RULE_TABLE, table)?;
        push_nla_str(&mut self.buf, NFTA_RULE_CHAIN, chain)?;
        let list_start = push_nla_header(&mut self.buf, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED);
        for expr in exprs {
            let expr_start = push_nla_header(&mut self.buf, NFTA_LIST_ELEM | NLA_F_NESTED);
            expr.encode_into(&mut self.buf)?;
            finalize_nla_at(&mut self.buf, expr_start)?;
        }
        finalize_nla_at(&mut self.buf, list_start)?;
        finalize_nlmsg_at(&mut self.buf, start)?;
        Ok(self)
    }

    /// Finalizes the batch by appending `NFNL_MSG_BATCH_END` (`NLM_F_REQUEST`).
    ///
    /// `NLM_F_ACK` is intentionally omitted on `NFNL_MSG_BATCH_END` (matching
    /// `libnftnl`'s `nftnl_batch_end`): Linux kernels `< 6.10` ignore `NLM_F_ACK`
    /// on `BATCH_END` and never emit a zero-errno ACK on success, whereas kernels
    /// `>= 6.10` emit one when requested. Omitting it makes kernel behavior uniform
    /// across all kernel versions; callers confirm completion via a trailing
    /// `NFT_MSG_GETGEN` fence datagram (and [`parse_batch_commit_reply`] still
    /// drains any `NLMSG_ERROR(0)` ACK cleanly if one arrives).
    pub fn finalize(mut self) -> Result<FinalizedBatch, NftError> {
        let end_seq = next_seq();
        let start = push_nlmsghdr(&mut self.buf, NFNL_MSG_BATCH_END, NLM_F_REQUEST, end_seq);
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
    /// Complete wire bytes (`NFNL_MSG_BATCH_BEGIN` .. ops .. `NFNL_MSG_BATCH_END`).
    pub wire: Vec<u8>,
    /// Sequence number of `NFNL_MSG_BATCH_BEGIN`.
    pub begin_seq: u32,
    /// Sequence number of `NFNL_MSG_BATCH_END`.
    pub end_seq: u32,
    /// `(seq, op_label)` map for precise kernel error diagnostics.
    pub msg_labels: Vec<(u32, String)>,
}

/// Summary of one decoded `nlmsghdr` frame inside a wire batch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DecodedFrameHeader {
    /// Total message length (`nlmsg_len`).
    pub len: u32,
    /// Netlink message type (`nlmsg_type`).
    pub msg_type: u16,
    /// Netlink flags (`nlmsg_flags`).
    pub flags: u16,
    /// Netlink sequence number (`nlmsg_seq`).
    pub seq: u32,
}

/// Decodes all framed `nlmsghdr` headers from a wire batch for validation & testing.
pub fn decode_batch_headers(wire: &[u8]) -> Result<Vec<DecodedFrameHeader>, NftError> {
    let mut headers = Vec::new();
    let mut offset = 0usize;
    while offset < wire.len() {
        let Some(rest) = wire.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "decode_batch_headers",
                "truncated nlmsghdr",
            ));
        };
        let len = u32::from_ne_bytes([l0, l1, l2, l3]);
        let len_usize = len as usize;
        if len_usize < NLMSG_HDRLEN || len_usize > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "decode_batch_headers",
                format!("malformed nlmsg_len {len}"),
            ));
        }
        headers.push(DecodedFrameHeader {
            len,
            msg_type: u16::from_ne_bytes([t0, t1]),
            flags: u16::from_ne_bytes([f0, f1]),
            seq: u32::from_ne_bytes([s0, s1, s2, s3]),
        });
        offset = offset.saturating_add(align4(len_usize));
    }
    Ok(headers)
}

/// Builds a wire-encoded `NFT_MSG_GETGEN` request returning `(bytes, seq)`.
pub fn encode_getgen_request() -> Result<(Vec<u8>, u32), NftError> {
    let seq = next_seq();
    let mut buf = Vec::with_capacity(24);
    let start = push_nlmsghdr(&mut buf, nft_msg_type(NFT_MSG_GETGEN), NLM_F_REQUEST, seq);
    push_nfgenmsg(&mut buf, AF_UNSPEC, 0);
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// Encodes an `NFT_MSG_GETCHAIN` (`NLM_F_REQUEST | NLM_F_DUMP`) request listing all
/// chains in `(family, table)`.
pub fn encode_getchain_dump_request(family: u8, table: &str) -> Result<(Vec<u8>, u32), NftError> {
    validate_nft_name("table", table)?;
    let seq = next_seq();
    let mut buf = Vec::with_capacity(64);
    let start = push_nlmsghdr(
        &mut buf,
        nft_msg_type(NFT_MSG_GETCHAIN),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    push_nla_str(&mut buf, NFTA_CHAIN_TABLE, table)?;
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// Encodes an `NFT_MSG_GETCHAIN` (`NLM_F_REQUEST | NLM_F_DUMP`) request listing every
/// chain of every table of `family` (`NFPROTO_UNSPEC` = all families).
pub fn encode_getchain_dump_all_request(family: u8) -> Result<(Vec<u8>, u32), NftError> {
    let seq = next_seq();
    let mut buf = Vec::with_capacity(32);
    let start = push_nlmsghdr(
        &mut buf,
        nft_msg_type(NFT_MSG_GETCHAIN),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// R4 P1-3: encodes an `NFT_MSG_GETTABLE` (`NLM_F_REQUEST | NLM_F_DUMP`)
/// request listing every table of `family` (with its `NFTA_TABLE_USERDATA`).
pub fn encode_gettable_dump_request(family: u8) -> Result<(Vec<u8>, u32), NftError> {
    let seq = next_seq();
    let mut buf = Vec::with_capacity(32);
    let start = push_nlmsghdr(
        &mut buf,
        nft_msg_type(NFT_MSG_GETTABLE),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// What a `NFT_MSG_GETTABLE` dump says about one table.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum TableOwnerProbe {
    /// No such table.
    #[default]
    Absent,
    /// The table exists; `userdata` is its `NFTA_TABLE_USERDATA` (`None`
    /// when it carries none — e.g. created by `nft` or another tool).
    Present {
        /// Raw `NFTA_TABLE_USERDATA` bytes.
        userdata: Option<Vec<u8>>,
    },
}

/// R4 P1-3: parses one `NFT_MSG_GETTABLE` dump datagram, recording
/// `expected_table`'s presence and `NFTA_TABLE_USERDATA` into `out`; returns
/// `Ok(true)` on `NLMSG_DONE`. Enforces `NLM_F_DUMP_INTR` (`EAGAIN`) and a
/// negative `NLMSG_DONE` status like the chain / set dumps.
///
/// R5 P1-4: only frames carrying BOTH `seq` and (when `Some`) the socket's
/// own port ID `expected_pid` are interpreted; a matching-sequence frame
/// from another port (including its `NLMSG_DONE`) is skipped.
pub fn parse_table_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    expected_table: &str,
    out: &mut TableOwnerProbe,
) -> Result<bool, NftError> {
    const CTX: &str = "NFT_MSG_GETTABLE reply";
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, p @ ..]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes(p);
        // R5 P1-4: a frame is this dump's only when BOTH `nlmsg_seq` and
        // `nlmsg_pid` match; anything else can neither update `out`, fail
        // the dump, nor complete it (`NLMSG_DONE`).
        if msg_seq == seq && expected_pid.is_none_or(|pid| pid == msg_pid) {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    CTX,
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                check_dump_done_status(payload, CTX)?;
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, CTX)?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        CTX,
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == nft_msg_type(NFT_MSG_NEWTABLE) {
                let Some(attrs) = payload.get(4..) else {
                    return Err(NftError::new(
                        NftErrorKind::Protocol,
                        CTX,
                        "truncated nfgenmsg",
                    ));
                };
                let mut name: Option<&[u8]> = None;
                let mut userdata: Option<&[u8]> = None;
                for item in nla_iter(attrs) {
                    let (kind, val) = item?;
                    match kind & NLA_TYPE_MASK {
                        NFTA_TABLE_NAME => name = Some(val.strip_suffix(&[0]).unwrap_or(val)),
                        NFTA_TABLE_USERDATA => userdata = Some(val),
                        _ => {}
                    }
                }
                if name == Some(expected_table.as_bytes()) {
                    *out = TableOwnerProbe::Present {
                        userdata: userdata.map(<[u8]>::to_vec),
                    };
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

/// Encodes an `NFT_MSG_GETSET` (`NLM_F_REQUEST | NLM_F_DUMP`) request listing all
/// sets/maps in `(family, table)`.
pub fn encode_getset_dump_request(family: u8, table: &str) -> Result<(Vec<u8>, u32), NftError> {
    validate_nft_name("table", table)?;
    let seq = next_seq();
    let mut buf = Vec::with_capacity(64);
    let start = push_nlmsghdr(
        &mut buf,
        nft_msg_type(NFT_MSG_GETSET),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    push_nla_str(&mut buf, NFTA_SET_TABLE, table)?;
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

fn decode_nla_nul_str<'a>(val: &'a [u8], ctx: &str) -> Result<&'a str, NftError> {
    let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
    core::str::from_utf8(trimmed).map_err(|err| {
        NftError::new(
            NftErrorKind::Protocol,
            ctx,
            format!("invalid UTF-8 in netlink string attribute: {err}"),
        )
    })
}

fn check_dump_done_status(payload: &[u8], ctx: &str) -> Result<(), NftError> {
    if let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<4>() {
        let status = i32::from_ne_bytes([e0, e1, e2, e3]);
        if status < 0 {
            let pos = status.saturating_abs();
            let io_err = std::io::Error::from_raw_os_error(pos);
            return Err(NftError::kernel(
                pos,
                ctx,
                format!("NLMSG_DONE kernel error {status}: {io_err}"),
            ));
        }
    }
    Ok(())
}

/// One chain of an `NFT_MSG_GETCHAIN` dump ([`parse_chain_info_dump_datagram`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainInfo {
    /// `nfgenmsg.nfgen_family` (`NFPROTO_IPV4` = `ip`, `NFPROTO_INET`, ...).
    pub family: u8,
    /// Owning table.
    pub table: String,
    /// Chain name.
    pub name: String,
    /// Base chains only: `NFTA_HOOK_HOOKNUM` (e.g. [`NF_INET_FORWARD`]).
    pub hooknum: Option<u32>,
    /// Base chains only: `NFTA_HOOK_PRIORITY` (signed).
    pub priority: Option<i32>,
    /// Base chains only: `NFTA_CHAIN_POLICY` ([`NF_ACCEPT`] / [`NF_DROP`]).
    pub policy: Option<u32>,
    /// Base chains only: `NFTA_CHAIN_TYPE` (`filter`, `nat`, `route`).
    pub chain_type: Option<String>,
}

impl ChainInfo {
    /// `true` for a base chain (one with `NFTA_CHAIN_HOOK`).
    #[must_use]
    pub const fn is_base(&self) -> bool {
        self.hooknum.is_some()
    }

    /// `true` for a base chain on `hooknum` whose policy is [`NF_DROP`] (e.g.
    /// Docker's `ip filter FORWARD` under iptables-nft).
    #[must_use]
    pub fn drops_by_policy_on(&self, hooknum: u32) -> bool {
        self.hooknum == Some(hooknum) && self.policy == Some(NF_DROP)
    }
}

/// Walks one `NFT_MSG_GETCHAIN` dump datagram, calling `on_chain(family, attrs)`
/// for every `NFT_MSG_NEWCHAIN` frame of this dump; `Ok(true)` on `NLMSG_DONE`.
///
/// Enforces `NLM_F_DUMP_INTR`, negative `NLMSG_DONE` status, and ignores zero-error
/// `NLMSG_ERROR` ACKs until `NLMSG_DONE` arrives. R5 P1-4: frames whose
/// `nlmsg_pid` differs from `expected_pid` (when `Some`) are skipped.
fn walk_chain_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    mut on_chain: impl FnMut(u8, &[u8]) -> Result<(), NftError>,
) -> Result<bool, NftError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, p @ ..]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "NFT_MSG_GETCHAIN reply",
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "NFT_MSG_GETCHAIN reply",
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes(p);
        // R5 P1-4: a frame is this dump's only when BOTH `nlmsg_seq` and
        // `nlmsg_pid` match; anything else can neither update `out`, fail
        // the dump, nor complete it (`NLMSG_DONE`).
        if msg_seq == seq && expected_pid.is_none_or(|pid| pid == msg_pid) {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "NFT_MSG_GETCHAIN reply",
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                check_dump_done_status(payload, "NFT_MSG_GETCHAIN reply")?;
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, "NFT_MSG_GETCHAIN reply")?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        "NFT_MSG_GETCHAIN reply",
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == nft_msg_type(NFT_MSG_NEWCHAIN) {
                let (Some(&family), Some(attrs)) = (payload.first(), payload.get(4..)) else {
                    return Err(NftError::new(
                        NftErrorKind::Protocol,
                        "NFT_MSG_GETCHAIN reply",
                        "truncated nfgenmsg",
                    ));
                };
                on_chain(family, attrs)?;
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

/// Parses one `NFT_MSG_GETCHAIN` dump datagram, appending `(chain_name, is_base_chain)`
/// entries belonging to `expected_table` into `out` and returning `Ok(true)` on `NLMSG_DONE`.
///
/// Enforces `NLM_F_DUMP_INTR`, negative `NLMSG_DONE` status, and ignores zero-error
/// `NLMSG_ERROR` ACKs until `NLMSG_DONE` arrives. R5 P1-4: frames whose
/// `nlmsg_pid` differs from `expected_pid` (when `Some`) are skipped.
pub fn parse_chain_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    expected_table: &str,
    out: &mut Vec<(String, bool)>,
) -> Result<bool, NftError> {
    walk_chain_dump_datagram(buf, seq, expected_pid, |_family, attrs| {
        let mut table_bytes: Option<&[u8]> = None;
        let mut chain_bytes: Option<&[u8]> = None;
        let mut is_base = false;
        for item in nla_iter(attrs) {
            let (kind, val) = item?;
            match kind & NLA_TYPE_MASK {
                NFTA_CHAIN_TABLE => {
                    table_bytes = Some(val.strip_suffix(&[0]).unwrap_or(val));
                }
                NFTA_CHAIN_NAME => {
                    chain_bytes = Some(val);
                }
                NFTA_CHAIN_HOOK => {
                    is_base = true;
                }
                _ => {}
            }
        }
        if table_bytes == Some(expected_table.as_bytes()) {
            if let Some(raw_name) = chain_bytes {
                let name = decode_nla_nul_str(raw_name, "NFTA_CHAIN_NAME")?;
                out.push((name.to_owned(), is_base));
            }
        }
        Ok(())
    })
}

/// Parses one `NFT_MSG_GETCHAIN` dump datagram of ANY tables (e.g. an
/// [`encode_getchain_dump_all_request`] reply), appending every chain with its
/// family, table, hook, priority, type and policy into `out`; `Ok(true)` on
/// `NLMSG_DONE`. Chains of other tools whose table or chain name is not UTF-8
/// are skipped (never an error). Same framing rules as
/// [`parse_chain_dump_datagram`].
pub fn parse_chain_info_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    out: &mut Vec<ChainInfo>,
) -> Result<bool, NftError> {
    walk_chain_dump_datagram(buf, seq, expected_pid, |family, attrs| {
        let mut table: Option<&[u8]> = None;
        let mut name: Option<&[u8]> = None;
        let mut hooknum = None;
        let mut priority = None;
        let mut policy = None;
        let mut chain_type: Option<&[u8]> = None;
        let be32 = |val: &[u8]| val.first_chunk::<4>().map(|b| u32::from_be_bytes(*b));
        for item in nla_iter(attrs) {
            let (kind, val) = item?;
            match kind & NLA_TYPE_MASK {
                NFTA_CHAIN_TABLE => table = Some(val.strip_suffix(&[0]).unwrap_or(val)),
                NFTA_CHAIN_NAME => name = Some(val.strip_suffix(&[0]).unwrap_or(val)),
                NFTA_CHAIN_TYPE => chain_type = Some(val.strip_suffix(&[0]).unwrap_or(val)),
                NFTA_CHAIN_POLICY => policy = be32(val),
                NFTA_CHAIN_HOOK => {
                    // A hook without HOOKNUM is still a base chain; u32::MAX marks "unknown".
                    hooknum = Some(u32::MAX);
                    for hook_item in nla_iter(val) {
                        let (hk, hv) = hook_item?;
                        match hk & NLA_TYPE_MASK {
                            NFTA_HOOK_HOOKNUM => hooknum = be32(hv).or(hooknum),
                            NFTA_HOOK_PRIORITY => {
                                priority = be32(hv).map(|p| i32::from_be_bytes(p.to_be_bytes()));
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        fn utf8(b: Option<&[u8]>) -> Option<&str> {
            b.and_then(|b| core::str::from_utf8(b).ok())
        }
        if let (Some(table), Some(name)) = (utf8(table), utf8(name)) {
            out.push(ChainInfo {
                family,
                table: table.to_owned(),
                name: name.to_owned(),
                hooknum,
                priority,
                policy,
                chain_type: utf8(chain_type).map(str::to_owned),
            });
        }
        Ok(())
    })
}

/// Parses one `NFT_MSG_GETSET` dump datagram, appending named (non-anonymous) set names
/// belonging to `expected_table` into `out` and returning `Ok(true)` on `NLMSG_DONE`.
///
/// Enforces `NLM_F_DUMP_INTR`, negative `NLMSG_DONE` status, and ignores zero-error
/// `NLMSG_ERROR` ACKs until `NLMSG_DONE` arrives. R5 P1-4: frames whose
/// `nlmsg_pid` differs from `expected_pid` (when `Some`) are skipped.
pub fn parse_set_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    expected_table: &str,
    out: &mut Vec<String>,
) -> Result<bool, NftError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, p @ ..]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "NFT_MSG_GETSET reply",
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "NFT_MSG_GETSET reply",
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes(p);
        // R5 P1-4: a frame is this dump's only when BOTH `nlmsg_seq` and
        // `nlmsg_pid` match; anything else can neither update `out`, fail
        // the dump, nor complete it (`NLMSG_DONE`).
        if msg_seq == seq && expected_pid.is_none_or(|pid| pid == msg_pid) {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "NFT_MSG_GETSET reply",
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                check_dump_done_status(payload, "NFT_MSG_GETSET reply")?;
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, "NFT_MSG_GETSET reply")?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        "NFT_MSG_GETSET reply",
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == nft_msg_type(NFT_MSG_NEWSET) {
                let Some(attrs) = payload.get(4..) else {
                    return Err(NftError::new(
                        NftErrorKind::Protocol,
                        "NFT_MSG_GETSET reply",
                        "truncated nfgenmsg",
                    ));
                };
                let mut table_bytes: Option<&[u8]> = None;
                let mut set_bytes: Option<&[u8]> = None;
                let mut flags = 0u32;
                for item in nla_iter(attrs) {
                    let (kind, val) = item?;
                    match kind & NLA_TYPE_MASK {
                        NFTA_SET_TABLE => {
                            table_bytes = Some(val.strip_suffix(&[0]).unwrap_or(val));
                        }
                        NFTA_SET_NAME => {
                            set_bytes = Some(val);
                        }
                        NFTA_SET_FLAGS => {
                            if let Ok(b4) = <[u8; 4]>::try_from(val) {
                                flags = u32::from_be_bytes(b4);
                            }
                        }
                        _ => {}
                    }
                }
                if table_bytes == Some(expected_table.as_bytes())
                    && (flags & NFT_SET_ANONYMOUS) == 0
                {
                    if let Some(raw_name) = set_bytes {
                        let name = decode_nla_nul_str(raw_name, "NFTA_SET_NAME")?;
                        out.push(name.to_owned());
                    }
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

/// Encodes an `NFT_MSG_GETSETELEM` (`NLM_F_REQUEST | NLM_F_DUMP`) request listing
/// the elements of set/map `set` in `(family, table)`.
pub fn encode_getsetelem_dump_request(
    family: u8,
    table: &str,
    set: &str,
) -> Result<(Vec<u8>, u32), NftError> {
    validate_nft_name("table", table)?;
    validate_nft_name("set", set)?;
    let seq = next_seq();
    let mut buf = Vec::with_capacity(96);
    let start = push_nlmsghdr(
        &mut buf,
        nft_msg_type(NFT_MSG_GETSETELEM),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    push_nla_str(&mut buf, NFTA_SET_ELEM_LIST_TABLE, table)?;
    push_nla_str(&mut buf, NFTA_SET_ELEM_LIST_SET, set)?;
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// Parses one `NFT_MSG_GETSETELEM` dump datagram, appending the raw key bytes
/// (`NFTA_SET_ELEM_KEY` / `NFTA_DATA_VALUE`) of every element of `expected_set`
/// in `expected_table` to `out`; `Ok(true)` on `NLMSG_DONE`.
///
/// Frame correlation and errors as [`parse_set_dump_datagram`]
/// (`NLM_F_DUMP_INTR` is `EAGAIN`; foreign `seq`/`pid` frames are skipped).
pub fn parse_setelem_dump_datagram(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
    expected_table: &str,
    expected_set: &str,
    out: &mut Vec<Vec<u8>>,
) -> Result<bool, NftError> {
    const CTX: &str = "NFT_MSG_GETSETELEM reply";
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, p @ ..]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        if u32::from_ne_bytes([s0, s1, s2, s3]) == seq
            && expected_pid.is_none_or(|pid| pid == u32::from_ne_bytes(p))
        {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    CTX,
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                check_dump_done_status(payload, CTX)?;
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, CTX)?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        CTX,
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == nft_msg_type(NFT_MSG_NEWSETELEM) {
                let attrs = payload.get(4..).ok_or_else(|| {
                    NftError::new(NftErrorKind::Protocol, CTX, "truncated nfgenmsg")
                })?;
                parse_setelem_attrs(attrs, expected_table, expected_set, out)?;
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

fn parse_setelem_attrs(
    attrs: &[u8],
    expected_table: &str,
    expected_set: &str,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), NftError> {
    let (mut table, mut set, mut elems) = (None, None, None);
    for item in nla_iter(attrs) {
        let (kind, val) = item?;
        match kind & NLA_TYPE_MASK {
            NFTA_SET_ELEM_LIST_TABLE => table = Some(val.strip_suffix(&[0]).unwrap_or(val)),
            NFTA_SET_ELEM_LIST_SET => set = Some(val.strip_suffix(&[0]).unwrap_or(val)),
            NFTA_SET_ELEM_LIST_ELEMENTS => elems = Some(val),
            _ => {}
        }
    }
    if table != Some(expected_table.as_bytes()) || set != Some(expected_set.as_bytes()) {
        return Ok(());
    }
    for elem in nla_iter(elems.unwrap_or(&[])) {
        let (kind, elem) = elem?;
        if kind & NLA_TYPE_MASK != NFTA_LIST_ELEM {
            continue;
        }
        for attr in nla_iter(elem) {
            let (kind, key) = attr?;
            if kind & NLA_TYPE_MASK != NFTA_SET_ELEM_KEY {
                continue;
            }
            for data in nla_iter(key) {
                let (kind, value) = data?;
                if kind & NLA_TYPE_MASK == NFTA_DATA_VALUE {
                    out.push(value.to_vec());
                }
            }
        }
    }
    Ok(())
}

/// Sequence and port-ID correlation bounds for a committed batch confirmed by a
/// trailing `NFT_MSG_GETGEN` fence datagram.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BatchReplyFilter {
    /// Sequence number of `NFNL_MSG_BATCH_BEGIN`.
    pub begin_seq: u32,
    /// Sequence number of `NFNL_MSG_BATCH_END`.
    pub end_seq: u32,
    /// Sequence number of the trailing `NFT_MSG_GETGEN` fence request.
    pub gen_seq: u32,
    /// Optional expected netlink port ID (`nlmsg_pid`). When `Some(pid)`, frames
    /// carrying a different `nlmsg_pid` are ignored.
    pub expected_pid: Option<u32>,
}

/// Outcome of scanning one netlink reply datagram during batch commit.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BatchAckOutcome {
    /// Neither `end_seq` nor an inner error has been observed yet.
    Pending,
    /// A non-zero `NLMSG_ERROR` aborted the batch without a trailing `BATCH_END` ACK.
    Aborted,
    /// The trailing `BATCH_END` ACK (`end_seq`) was observed.
    Complete,
}

#[inline]
const fn seq_in_range(seq: u32, begin_seq: u32, end_seq: u32) -> bool {
    seq.wrapping_sub(begin_seq) <= end_seq.wrapping_sub(begin_seq)
}

fn parse_nlmsg_error_code(payload: &[u8], ctx: &str) -> Result<i32, NftError> {
    let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<NLMSG_ERROR_MIN_PAYLOAD>() else {
        return Err(NftError::new(
            NftErrorKind::Protocol,
            ctx,
            format!(
                "truncated NLMSG_ERROR payload ({} < {NLMSG_ERROR_MIN_PAYLOAD} bytes)",
                payload.len()
            ),
        ));
    };
    Ok(i32::from_ne_bytes([e0, e1, e2, e3]))
}

fn parse_newgen_genid(payload: &[u8], ctx: &str) -> Result<u32, NftError> {
    let Some(attrs) = payload.get(4..) else {
        return Err(NftError::new(
            NftErrorKind::Protocol,
            ctx,
            "truncated nfgenmsg",
        ));
    };
    let mut genid: Option<u32> = None;
    for item in nla_iter(attrs) {
        let (kind, val) = item?;
        if kind & NLA_TYPE_MASK == NFTA_GEN_ID {
            let b4 = <[u8; 4]>::try_from(val).map_err(|err| {
                NftError::new(
                    NftErrorKind::Protocol,
                    ctx,
                    format!("NFTA_GEN_ID attribute is not 4 bytes: {err}"),
                )
            })?;
            genid = Some(u32::from_be_bytes(b4));
        }
    }
    genid.ok_or_else(|| {
        NftError::new(
            NftErrorKind::Protocol,
            ctx,
            "NFT_MSG_NEWGEN missing NFTA_GEN_ID attribute",
        )
    })
}

#[cold]
#[inline(never)]
fn build_batch_op_error(
    msg_seq: u32,
    errno: i32,
    begin_seq: u32,
    end_seq: u32,
    labels: &[(u32, String)],
) -> NftError {
    let pos_errno = errno.saturating_abs();
    let io_err = std::io::Error::from_raw_os_error(pos_errno);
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
    NftError::kernel(
        pos_errno,
        format!("nft batch op `{label}` (seq={msg_seq})"),
        format!("kernel error {errno}: {io_err}"),
    )
}

#[cold]
#[inline(never)]
fn build_getgen_fence_error(msg_seq: u32, errno: i32) -> NftError {
    let pos_errno = errno.saturating_abs();
    let io_err = std::io::Error::from_raw_os_error(pos_errno);
    NftError::new(
        NftErrorKind::AmbiguousCommit,
        format!("nft batch fence GETGEN (seq={msg_seq})"),
        format!("kernel error {errno}: {io_err}"),
    )
}

/// Parses one netlink reply datagram for an `NFNL_MSG_BATCH_BEGIN..END` batch
/// confirmed by a trailing `NFT_MSG_GETGEN` fence (`filter.gen_seq`).
///
/// * Filters frames by `filter.expected_pid` (when `Some`) and correlates batch
///   `NLMSG_ERROR` messages against `[filter.begin_seq..=filter.end_seq]`
///   (wrapping-safe) and the fence reply against `filter.gen_seq`.
/// * Captures the first non-zero batch `NLMSG_ERROR` into `first_err` with its
///   operation label (`BATCH_BEGIN`, inner op label, or `BATCH_END`).
/// * Absorbs zero-errno `NLMSG_ERROR` ACKs (such as Linux `>= 6.10` `BATCH_END`
///   ACKs or inner ACKs) without terminating early so the trailing `NFT_MSG_NEWGEN`
///   is always drained and never desynchronizes the socket.
/// * Returns `Ok(true)` once the fence reply for `filter.gen_seq` (`NFT_MSG_NEWGEN`
///   or a NON-ZERO `NLMSG_ERROR`) has been observed, and `Ok(false)` while still
///   awaiting it; a zero-errno `NLMSG_ERROR` for `filter.gen_seq` never completes it.
pub fn parse_batch_commit_reply(
    buf: &[u8],
    filter: BatchReplyFilter,
    labels: &[(u32, String)],
    first_err: &mut Option<NftError>,
) -> Result<bool, NftError> {
    const CTX: &str = "nft batch reply";
    let mut offset = 0usize;
    let mut saw_fence = false;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, p0, p1, p2, p3]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "truncated nlmsg header",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes([p0, p1, p2, p3]);
        if filter.expected_pid.is_none_or(|pid| msg_pid == pid) {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_seq == filter.gen_seq {
                if msg_type == nft_msg_type(NFT_MSG_NEWGEN) {
                    let _genid = parse_newgen_genid(payload, CTX)?;
                    saw_fence = true;
                } else if msg_type == NLMSG_ERROR {
                    // R2: the fence `NFT_MSG_GETGEN` carries no `NLM_F_ACK`, so ONLY
                    // `NFT_MSG_NEWGEN` or a FAILING `NLMSG_ERROR` answers it. A zero-errno
                    // `NLMSG_ERROR` for `gen_seq` is absorbed and never completes the
                    // commit ahead of a batch error or the real `NFT_MSG_NEWGEN`.
                    let errno = parse_nlmsg_error_code(payload, CTX)?;
                    if errno != 0 {
                        saw_fence = true;
                        if first_err.is_none() {
                            *first_err = Some(build_getgen_fence_error(msg_seq, errno));
                        }
                    }
                }
            } else if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, CTX)?;
                if seq_in_range(msg_seq, filter.begin_seq, filter.end_seq)
                    && errno != 0
                    && first_err.is_none()
                {
                    *first_err = Some(build_batch_op_error(
                        msg_seq,
                        errno,
                        filter.begin_seq,
                        filter.end_seq,
                        labels,
                    ));
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(saw_fence)
}

/// Parses one reply datagram of a non-destructive capability-probe batch,
/// recording the first positive errno for each watched sequence number in
/// `errs` and returning `Ok(true)` once the trailing
/// `NFT_MSG_NEWGEN(filter.gen_seq)` fence arrives.
#[cold]
#[inline(never)]
pub(crate) fn parse_batch_probe_reply(
    buf: &[u8],
    filter: BatchReplyFilter,
    errs: &mut [(u32, Option<i32>)],
) -> Result<bool, NftError> {
    const CTX: &str = "nft capability probe reply";
    let mut offset = 0usize;
    let mut saw_fence = false;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, p0, p1, p2, p3]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "truncated nlmsg header",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes([p0, p1, p2, p3]);
        if filter.expected_pid.is_none_or(|pid| pid == msg_pid) {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_seq == filter.gen_seq {
                if msg_type == nft_msg_type(NFT_MSG_NEWGEN) {
                    let _genid = parse_newgen_genid(payload, CTX)?;
                    saw_fence = true;
                } else if msg_type == NLMSG_ERROR {
                    let errno = parse_nlmsg_error_code(payload, CTX)?;
                    if errno != 0 {
                        saw_fence = true;
                    }
                }
            } else if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, CTX)?;
                if seq_in_range(msg_seq, filter.begin_seq, filter.end_seq) && errno != 0 {
                    for (seq, slot) in errs.iter_mut() {
                        if *seq == msg_seq {
                            if slot.is_none() {
                                *slot = Some(errno.saturating_abs());
                            }
                            break;
                        }
                    }
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(saw_fence)
}

/// Parses one datagram of `NLMSG_ERROR` replies for a committed [`NftBatch`].
///
/// Correlates strictly against `[begin_seq..=end_seq]` (wrapping-safe), ignores
/// stale frames outside that window, and fails closed on truncated headers/errors.
pub fn parse_batch_ack(
    buf: &[u8],
    begin_seq: u32,
    end_seq: u32,
    labels: &[(u32, String)],
    first_err: &mut Option<NftError>,
) -> Result<BatchAckOutcome, NftError> {
    let mut offset = 0usize;
    let mut saw_end = false;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "nft batch ack",
                "truncated nlmsg header",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "nft batch ack",
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_type == NLMSG_ERROR {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            let errno = parse_nlmsg_error_code(payload, "nft batch ack")?;
            if seq_in_range(msg_seq, begin_seq, end_seq) {
                if errno != 0 && first_err.is_none() {
                    *first_err = Some(build_batch_op_error(
                        msg_seq, errno, begin_seq, end_seq, labels,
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

/// Parses an `NFT_MSG_NEWGEN` reply datagram for `seq`, extracting `NFTA_GEN_ID`.
pub fn parse_genid_reply(buf: &[u8], seq: u32) -> Result<Option<u32>, NftError> {
    parse_genid_reply_for_pid(buf, seq, None)
}

/// Parses an `NFT_MSG_NEWGEN` reply datagram for `(seq, expected_pid)`,
/// extracting `NFTA_GEN_ID`.
///
/// When `expected_pid` is `Some(pid)`, frames carrying a different `nlmsg_pid`
/// are skipped.
pub fn parse_genid_reply_for_pid(
    buf: &[u8],
    seq: u32,
    expected_pid: Option<u32>,
) -> Result<Option<u32>, NftError> {
    const CTX: &str = "GETGEN reply";
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, p0, p1, p2, p3]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "truncated nlmsg header",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                CTX,
                "malformed nlmsg length",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes([p0, p1, p2, p3]);
        if expected_pid.is_none_or(|pid| msg_pid == pid) && msg_seq == seq {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_ERROR {
                let errno = parse_nlmsg_error_code(payload, CTX)?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    if pos == ERRNO_EINVAL {
                        return Err(NftError::new(
                            NftErrorKind::Unsupported,
                            CTX,
                            format!("{errno}: {io_err} (nf_tables netlink subsystem unavailable)"),
                        ));
                    }
                    return Err(NftError::kernel(pos, CTX, format!("{errno}: {io_err}")));
                }
            } else if msg_type == nft_msg_type(NFT_MSG_NEWGEN) {
                return Ok(Some(parse_newgen_genid(payload, CTX)?));
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(None)
}

/// Fail-closed netlink attribute iterator.
pub fn nla_iter(mut buf: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), NftError>> {
    core::iter::from_fn(move || {
        if buf.is_empty() {
            return None;
        }
        let Some(&[l0, l1, k0, k1]) = buf.first_chunk::<4>() else {
            buf = &[];
            return Some(Err(NftError::new(
                NftErrorKind::Protocol,
                "nla_iter",
                "truncated netlink attribute header",
            )));
        };
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let kind = u16::from_ne_bytes([k0, k1]);
        if len < 4 || len > buf.len() {
            buf = &[];
            return Some(Err(NftError::new(
                NftErrorKind::Protocol,
                "nla_iter",
                "malformed netlink attribute length",
            )));
        }
        let Some(payload) = buf.get(4..len) else {
            buf = &[];
            return Some(Err(NftError::new(
                NftErrorKind::Protocol,
                "nla_iter",
                "netlink attribute payload out of bounds",
            )));
        };
        let aligned = align4(len);
        if aligned > buf.len() {
            buf = &[];
            return Some(Err(NftError::new(
                NftErrorKind::Protocol,
                "nla_iter",
                "truncated netlink attribute padding",
            )));
        }
        buf = buf.get(aligned..).unwrap_or(&[]);
        Some(Ok((kind, payload)))
    })
}
