//! Device offload features over ethtool generic netlink (`ETHTOOL_MSG_FEATURES_*`,
//! kernel >= 5.6), zero `unsafe`, no `ethtool` subprocess or `SIOCETHTOOL` ioctl.
//!
//! The VXLAN overlay turns [`TX_CHECKSUM_IP_GENERIC`] off on its device, as Flannel
//! and Calico do: with it on, the kernel can send VXLAN packets with a wrong inner
//! checksum once something rewrites them after the checksum was computed (the
//! "63 s ClusterIP over vxlan" stall, kubernetes#87852). The family id is resolved
//! by name through the generic netlink controller; a kernel without the ethtool
//! family answers [`FamilyLookup::Missing`] and callers fall back.

#![deny(clippy::indexing_slicing)]

use rustix::fd::OwnedFd;
use rustix::net::{RecvFlags, SendFlags};

use crate::error::CniError;
use crate::netlink::{
    ENOENT, NLA_F_NESTED, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, finalize_nlmsg,
    kernel_error, next_seq, nl_messages, nla_iter, nlmsg_errno, open_netlink_socket, push_nla,
    push_nlmsghdr, send_and_expect_ack,
};

/// The offload feature the VXLAN device must have off.
pub const TX_CHECKSUM_IP_GENERIC: &str = "tx-checksum-ip-generic";
/// `ETHTOOL_GENL_NAME`.
pub const ETHTOOL_GENL_NAME: &str = "ethtool";

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const GENL_HDRLEN: usize = 4;

const ETHTOOL_GENL_VERSION: u8 = 1;
const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
const ETHTOOL_MSG_FEATURES_SET: u8 = 12;
const ETHTOOL_A_FEATURES_HEADER: u16 = 1;
const ETHTOOL_A_FEATURES_WANTED: u16 = 3;
const ETHTOOL_A_FEATURES_ACTIVE: u16 = 4;
const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
const ETHTOOL_A_BITSET_NOMASK: u16 = 1;
const ETHTOOL_A_BITSET_BITS: u16 = 3;
const ETHTOOL_A_BITSET_BITS_BIT: u16 = 1;
const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

/// Outcome of scanning one `CTRL_CMD_GETFAMILY` reply datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyLookup {
    /// No reply for the request in this datagram; keep reading.
    Incomplete,
    /// The family exists with this id.
    Found(u16),
    /// The kernel has no such family (`ENOENT`).
    Missing,
}

/// Outcome of scanning one `ETHTOOL_MSG_FEATURES_GET` reply datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeatureLookup {
    /// No reply for the request in this datagram; keep reading.
    Incomplete,
    /// The feature's active state.
    Active(bool),
    /// The reply does not tell (unknown feature name, or a compact bitset).
    Unknown,
}

/// `struct genlmsghdr`.
fn push_genlmsghdr(msg: &mut Vec<u8>, cmd: u8, version: u8) {
    msg.push(cmd);
    msg.push(version);
    msg.extend_from_slice(&0u16.to_ne_bytes());
}

/// Encode `CTRL_CMD_GETFAMILY` for the generic netlink family `name`.
///
/// # Errors
/// [`CniError`] only on an internal framing error.
pub fn encode_get_family(name: &str, seq: u32) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(32);
    push_nlmsghdr(&mut msg, GENL_ID_CTRL, NLM_F_REQUEST, seq);
    push_genlmsghdr(&mut msg, CTRL_CMD_GETFAMILY, 1);
    let mut name_nul = Vec::with_capacity(name.len() + 1);
    name_nul.extend_from_slice(name.as_bytes());
    name_nul.push(0);
    push_nla(&mut msg, CTRL_ATTR_FAMILY_NAME, &name_nul)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Scan one datagram for the reply to `CTRL_CMD_GETFAMILY` request `seq`.
///
/// # Errors
/// [`CniError`] for a malformed datagram or a kernel error other than `ENOENT`.
pub fn parse_get_family_reply(buf: &[u8], seq: u32) -> Result<FamilyLookup, CniError> {
    const CTX: &str = "CTRL_CMD_GETFAMILY";
    for msg in nl_messages(buf) {
        let Ok(msg) = msg else {
            return Err(CniError::netlink(CTX, "malformed netlink message length"));
        };
        if msg.seq != seq {
            continue;
        }
        if msg.msg_type == NLMSG_ERROR {
            return match nlmsg_errno(msg.payload) {
                None => Err(CniError::netlink(CTX, "truncated NLMSG_ERROR")),
                Some(0) => Ok(FamilyLookup::Incomplete),
                Some(e) if e == -ENOENT => Ok(FamilyLookup::Missing),
                Some(e) => Err(CniError::netlink(
                    CTX,
                    format!("kernel error: {}", kernel_error(e)),
                )),
            };
        }
        if msg.msg_type == GENL_ID_CTRL {
            let id = nla_iter(msg.payload.get(GENL_HDRLEN..).unwrap_or(&[]))
                .find(|(kind, p)| kind & NLA_TYPE_MASK == CTRL_ATTR_FAMILY_ID && p.len() >= 2)
                .and_then(|(_, p)| p.first_chunk::<2>().map(|b| u16::from_ne_bytes(*b)));
            return Ok(id.map_or(FamilyLookup::Missing, FamilyLookup::Found));
        }
    }
    Ok(FamilyLookup::Incomplete)
}

fn push_header(msg: &mut Vec<u8>, ifindex: u32) -> Result<(), CniError> {
    let mut header = Vec::with_capacity(8);
    push_nla(
        &mut header,
        ETHTOOL_A_HEADER_DEV_INDEX,
        &ifindex.to_ne_bytes(),
    )?;
    push_nla(msg, ETHTOOL_A_FEATURES_HEADER | NLA_F_NESTED, &header)
}

/// Encode `ETHTOOL_MSG_FEATURES_SET` for device `ifindex` of the ethtool family
/// `family`: each `(name, on)` is listed in a verbose bitset without `NOMASK`, so
/// only the listed features change (`ethtool -K <dev> <name> on|off`).
///
/// # Errors
/// [`CniError`] when the encoded attributes overflow.
pub fn encode_features_set(
    family: u16,
    ifindex: u32,
    features: &[(&str, bool)],
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let mut bits = Vec::with_capacity(32 * features.len());
    for &(name, on) in features {
        let mut bit = Vec::with_capacity(name.len() + 12);
        let mut name_nul = Vec::with_capacity(name.len() + 1);
        name_nul.extend_from_slice(name.as_bytes());
        name_nul.push(0);
        push_nla(&mut bit, ETHTOOL_A_BITSET_BIT_NAME, &name_nul)?;
        if on {
            push_nla(&mut bit, ETHTOOL_A_BITSET_BIT_VALUE, &[])?;
        }
        push_nla(&mut bits, ETHTOOL_A_BITSET_BITS_BIT | NLA_F_NESTED, &bit)?;
    }
    let mut bitset = Vec::with_capacity(bits.len() + 4);
    push_nla(&mut bitset, ETHTOOL_A_BITSET_BITS | NLA_F_NESTED, &bits)?;

    let mut msg = Vec::with_capacity(bitset.len() + 40);
    push_nlmsghdr(&mut msg, family, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_genlmsghdr(&mut msg, ETHTOOL_MSG_FEATURES_SET, ETHTOOL_GENL_VERSION);
    push_header(&mut msg, ifindex)?;
    push_nla(&mut msg, ETHTOOL_A_FEATURES_WANTED | NLA_F_NESTED, &bitset)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ETHTOOL_MSG_FEATURES_GET` for device `ifindex`.
///
/// # Errors
/// [`CniError`] only on an internal framing error.
pub fn encode_features_get(family: u16, ifindex: u32, seq: u32) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(32);
    push_nlmsghdr(&mut msg, family, NLM_F_REQUEST, seq);
    push_genlmsghdr(&mut msg, ETHTOOL_MSG_FEATURES_GET, ETHTOOL_GENL_VERSION);
    push_header(&mut msg, ifindex)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

fn without_nul(b: &[u8]) -> &[u8] {
    b.strip_suffix(&[0]).unwrap_or(b)
}

/// The state of `name` in a verbose bitset: a `NOMASK` list names exactly the set
/// bits; otherwise each listed bit carries `BIT_VALUE` when set. `None` for a
/// compact bitset or a masked list that omits `name`.
fn bitset_value(bitset: &[u8], name: &str) -> Option<bool> {
    let mut nomask = false;
    let mut verbose = false;
    let mut listed = None;
    for (kind, payload) in nla_iter(bitset) {
        match kind & NLA_TYPE_MASK {
            ETHTOOL_A_BITSET_NOMASK => nomask = true,
            ETHTOOL_A_BITSET_BITS => {
                verbose = true;
                for (bit_kind, bit) in nla_iter(payload) {
                    if bit_kind & NLA_TYPE_MASK != ETHTOOL_A_BITSET_BITS_BIT {
                        continue;
                    }
                    let mut bit_name = None;
                    let mut value = false;
                    for (attr, data) in nla_iter(bit) {
                        match attr & NLA_TYPE_MASK {
                            ETHTOOL_A_BITSET_BIT_NAME => bit_name = Some(without_nul(data)),
                            ETHTOOL_A_BITSET_BIT_VALUE => value = true,
                            _ => {}
                        }
                    }
                    if bit_name == Some(name.as_bytes()) {
                        listed = Some(value);
                    }
                }
            }
            _ => {}
        }
    }
    match listed {
        Some(value) => Some(nomask || value),
        None => (verbose && nomask).then_some(false),
    }
}

/// Scan one datagram for the `ETHTOOL_MSG_FEATURES_GET` reply `seq` (message type
/// `family`) and read the active state of `name`.
///
/// # Errors
/// [`CniError`] for a malformed datagram or a kernel error.
pub fn parse_features_get_reply(
    buf: &[u8],
    seq: u32,
    family: u16,
    name: &str,
) -> Result<FeatureLookup, CniError> {
    const CTX: &str = "ETHTOOL_MSG_FEATURES_GET";
    for msg in nl_messages(buf) {
        let Ok(msg) = msg else {
            return Err(CniError::netlink(CTX, "malformed netlink message length"));
        };
        if msg.seq != seq {
            continue;
        }
        if msg.msg_type == NLMSG_ERROR {
            return match nlmsg_errno(msg.payload) {
                None => Err(CniError::netlink(CTX, "truncated NLMSG_ERROR")),
                Some(0) => Ok(FeatureLookup::Unknown),
                Some(e) => Err(CniError::netlink(
                    CTX,
                    format!("kernel error: {}", kernel_error(e)),
                )),
            };
        }
        if msg.msg_type == family {
            let active = nla_iter(msg.payload.get(GENL_HDRLEN..).unwrap_or(&[]))
                .find(|(kind, _)| kind & NLA_TYPE_MASK == ETHTOOL_A_FEATURES_ACTIVE)
                .and_then(|(_, bitset)| bitset_value(bitset, name));
            return Ok(active.map_or(FeatureLookup::Unknown, FeatureLookup::Active));
        }
    }
    Ok(FeatureLookup::Incomplete)
}

fn open_genl_socket() -> Result<OwnedFd, CniError> {
    open_netlink_socket(Some(rustix::net::netlink::GENERIC), "NETLINK_GENERIC")
}

/// Send `msg` and feed every reply datagram to `scan` until it decides.
fn exchange<T>(
    sock: &OwnedFd,
    msg: &[u8],
    ctx: &str,
    mut scan: impl FnMut(&[u8]) -> Result<Option<T>, CniError>,
) -> Result<T, CniError> {
    rustix::net::send(sock, msg, SendFlags::empty())
        .map_err(|e| CniError::netlink(ctx, format!("send failed: {e}")))?;
    let mut recv_buf = vec![0u8; 16384];
    loop {
        let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
            .map_err(|e| CniError::netlink(ctx, format!("recv failed: {e}")))?;
        if n == 0 {
            return Err(CniError::netlink(ctx, "unexpected EOF on netlink socket"));
        }
        if let Some(done) = scan(recv_buf.get(..n).unwrap_or(&recv_buf))? {
            return Ok(done);
        }
    }
}

fn family_on(sock: &OwnedFd) -> Result<Option<u16>, CniError> {
    let seq = next_seq();
    let msg = encode_get_family(ETHTOOL_GENL_NAME, seq)?;
    exchange(sock, &msg, "CTRL_CMD_GETFAMILY", |buf| {
        Ok(match parse_get_family_reply(buf, seq)? {
            FamilyLookup::Incomplete => None,
            FamilyLookup::Found(id) => Some(Some(id)),
            FamilyLookup::Missing => Some(None),
        })
    })
}

/// The ethtool generic netlink family id, or `None` on a kernel without it
/// (before 5.6, or built without `CONFIG_ETHTOOL_NETLINK`).
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn ethtool_family_id() -> Result<Option<u16>, CniError> {
    family_on(&open_genl_socket()?)
}

/// Set each `(feature, on)` on device `ifindex`. `Ok(false)` when the kernel has no
/// ethtool netlink family (nothing was changed; callers fall back and warn).
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection (an unknown feature name
/// or an unknown device).
pub fn set_features(ifindex: u32, features: &[(&str, bool)]) -> Result<bool, CniError> {
    let sock = open_genl_socket()?;
    let Some(family) = family_on(&sock)? else {
        return Ok(false);
    };
    let seq = next_seq();
    let msg = encode_features_set(family, ifindex, features, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "ETHTOOL_MSG_FEATURES_SET")?;
    Ok(true)
}

/// The active state of feature `name` on device `ifindex`: `None` when the kernel
/// has no ethtool netlink family or does not report the feature.
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn feature_active(ifindex: u32, name: &str) -> Result<Option<bool>, CniError> {
    let sock = open_genl_socket()?;
    let Some(family) = family_on(&sock)? else {
        return Ok(None);
    };
    let seq = next_seq();
    let msg = encode_features_get(family, ifindex, seq)?;
    exchange(&sock, &msg, "ETHTOOL_MSG_FEATURES_GET", |buf| {
        Ok(match parse_features_get_reply(buf, seq, family, name)? {
            FeatureLookup::Incomplete => None,
            FeatureLookup::Active(on) => Some(Some(on)),
            FeatureLookup::Unknown => Some(None),
        })
    })
}

#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;
    use crate::overlay::golden::{datagrams, hex, one, reply_seq, seq_of};

    const FAMILY: u16 = 23;
    const VXLAN_INDEX: u32 = 3;

    #[test]
    fn requests_match_the_kernel_accepted_bytes() {
        let get = one("req_getfamily");
        assert_eq!(
            hex(&encode_get_family(ETHTOOL_GENL_NAME, seq_of(&get)).unwrap()),
            hex(&get)
        );
        let set = one("req_features_set");
        assert_eq!(
            hex(&encode_features_set(
                FAMILY,
                VXLAN_INDEX,
                &[(TX_CHECKSUM_IP_GENERIC, false)],
                seq_of(&set)
            )
            .unwrap()),
            hex(&set)
        );
        // Turning a feature on adds the empty BIT_VALUE flag (4 bytes) to its bit.
        let on =
            encode_features_set(FAMILY, VXLAN_INDEX, &[(TX_CHECKSUM_IP_GENERIC, true)], 1).unwrap();
        assert_eq!(on.len(), set.len() + 4);
    }

    #[test]
    fn the_controller_reply_names_the_ethtool_family() {
        let seq = reply_seq("rep_getfamily");
        let lookups: Vec<FamilyLookup> = datagrams("rep_getfamily")
            .iter()
            .map(|d| parse_get_family_reply(d, seq).unwrap())
            .collect();
        assert_eq!(lookups, [FamilyLookup::Found(FAMILY)]);
        assert_eq!(
            parse_get_family_reply(&datagrams("rep_getfamily")[0], seq + 1).unwrap(),
            FamilyLookup::Incomplete
        );
    }

    #[test]
    fn a_kernel_without_the_family_is_missing_not_an_error() {
        let mut nack = Vec::new();
        push_nlmsghdr(&mut nack, NLMSG_ERROR, 0, 9);
        nack.extend_from_slice(&(-ENOENT).to_ne_bytes());
        nack.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg(&mut nack).unwrap();
        assert_eq!(
            parse_get_family_reply(&nack, 9).unwrap(),
            FamilyLookup::Missing
        );
        let mut eperm = Vec::new();
        push_nlmsghdr(&mut eperm, NLMSG_ERROR, 0, 9);
        eperm.extend_from_slice(&(-1i32).to_ne_bytes());
        finalize_nlmsg(&mut eperm).unwrap();
        assert!(parse_get_family_reply(&eperm, 9).is_err());
    }

    #[test]
    fn features_get_replies_show_the_checksum_offload_turned_off() {
        let before = one("rep_features_get_before");
        assert_eq!(
            parse_features_get_reply(&before, seq_of(&before), FAMILY, TX_CHECKSUM_IP_GENERIC)
                .unwrap(),
            FeatureLookup::Active(true)
        );
        let after = one("rep_features_get_after");
        assert_eq!(
            parse_features_get_reply(&after, seq_of(&after), FAMILY, TX_CHECKSUM_IP_GENERIC)
                .unwrap(),
            FeatureLookup::Active(false)
        );
        // Still on after the set: the receive checksum is a different feature.
        assert_eq!(
            parse_features_get_reply(&after, seq_of(&after), FAMILY, "rx-checksum").unwrap(),
            FeatureLookup::Active(true)
        );
    }

    #[test]
    fn masked_and_compact_bitsets_are_read_or_left_unknown() {
        let mut bit = Vec::new();
        push_nla(&mut bit, ETHTOOL_A_BITSET_BIT_NAME, b"x\0").unwrap();
        let mut on_bit = bit.clone();
        push_nla(&mut on_bit, ETHTOOL_A_BITSET_BIT_VALUE, &[]).unwrap();
        let set = |b: &[u8], nomask: bool| {
            let mut bits = Vec::new();
            push_nla(&mut bits, ETHTOOL_A_BITSET_BITS_BIT | NLA_F_NESTED, b).unwrap();
            let mut out = Vec::new();
            if nomask {
                push_nla(&mut out, ETHTOOL_A_BITSET_NOMASK, &[]).unwrap();
            }
            push_nla(&mut out, ETHTOOL_A_BITSET_BITS | NLA_F_NESTED, &bits).unwrap();
            out
        };
        assert_eq!(bitset_value(&set(&on_bit, false), "x"), Some(true));
        assert_eq!(bitset_value(&set(&bit, false), "x"), Some(false));
        assert_eq!(
            bitset_value(&set(&bit, false), "y"),
            None,
            "masked list omits y"
        );
        assert_eq!(
            bitset_value(&set(&bit, true), "y"),
            Some(false),
            "nomask lists set bits only"
        );
        assert_eq!(bitset_value(&[], "x"), None, "compact or absent");
    }
}
