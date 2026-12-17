//! Deterministic property tests for `rk-cni`'s untrusted-input parsers
//! (`panic = "abort"`: a panic in the CNI runner kills the node agent mid-`ADD`).
//!
//! * **Netlink** (`netlink_wire`, the exact parsers behind every kernel reply):
//!   arbitrary datagrams (unaligned, truncated `nlmsghdr`, `nlmsg_len < 16`, huge
//!   `nlmsg_len`, hostile errnos incl. `i32::MIN`) never panic and terminate; structured
//!   `NLMSG_ERROR` / `NLMSG_DONE` / `RTM_NEWLINK` / `RTM_NEWROUTE` streams match an
//!   independent framing oracle; `rtmsg` / `ifinfomsg` / nested `RTA_METRICS` decoding
//!   matches a last-wins attribute oracle (zero-length / undersized / nested-flag
//!   attributes); `RTAX_MTU` rebuild → decode and route re-encode → re-parse round-trip.
//! * **Config** (`NetworkConfigList`): arbitrary JSON never panics; generated CNI
//!   0.x/1.0/1.1 documents (`cniVersion` × `cniVersions`, names, plugin types,
//!   capabilities, unknown fields) are accepted exactly when a spec oracle accepts them,
//!   negotiate the highest 1.x version independent of `cniVersions` order, preserve
//!   unknown plugin fields through `build_plugin_stdin`, filter `runtimeConfig` by
//!   capability, and serde round-trip (the journal persists them).
//! * **Journal / types**: journal file names for arbitrary `(network, containerID,
//!   ifname)` (`.tmp.`, `.rkcni.`, unicode, control chars, separators) are single safe
//!   path components that never alias; records round-trip through the on-disk
//!   pending → committed → deleting protocol; `CNI_ARGS`, container-ID derivation,
//!   merges and `CniVersion` parsing hold their contracts.
//!
//! Every test name contains `proptest` (`cargo test -p rk-cni proptest`). Runs are
//! deterministic (fixed seed unless `PROPTEST_RNG_SEED` is set, no regression files);
//! `PROPTEST_CASES` scales every suite.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::RngSeed;
use rk_cni::netlink_wire::{
    LinkLookup, MalformedNlmsg, NlMsg, RouteDumpProgress, decode_rtax_mtu, encode_route_replace,
    nl_messages, nlmsg_errno, parse_ack, parse_getlink_reply, parse_ifinfomsg, parse_route_dump,
    parse_rtmsg, rebuild_metrics_with_mtu,
};
use rk_cni::{
    Attachment, CniResult, CniVersion, Interface, IpConfig, JournalEntry, JournalState,
    KernelLinkInfo, KernelRoute, MtuClampMode, NetworkConfigList, PodArgs, ResolvedMtuPlan,
    ResultJournal, RuntimeConfigInput, ValidAttachment, apply_plugin_config_mtu,
    derive_container_id, derive_sandbox_container_id,
};
use serde_json::{Map, Value, json};

/// Seed used when `PROPTEST_RNG_SEED` is not set.
const SEED: u64 = 0x5eed_0002_2026_1203;

/// Deterministic config; `div` scales `PROPTEST_CASES` down for heavier properties.
fn cfg(div: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: (base.cases / div).max(1),
        failure_persistence: None,
        rng_seed: match base.rng_seed {
            RngSeed::Random => RngSeed::Fixed(SEED),
            fixed => fixed,
        },
        ..base
    }
}

fn bytes_vec(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..max)
}

// =========================================================================== netlink

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));
const ENODEV: i32 = 19;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_TABLE: u16 = 15;
const RTAX_MTU: u16 = 2;
const IFLA_MTU: u16 = 4;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One NLA as generated: raw type, payload, and how its length field is written.
#[derive(Clone, Debug)]
struct Nla {
    kind: u16,
    payload: Vec<u8>,
    /// `None`: honest `4 + payload.len()`; `Some(n)`: a lying length field.
    len_override: Option<u16>,
}

fn encode_nlas(attrs: &[Nla]) -> Vec<u8> {
    let mut out = Vec::new();
    for a in attrs {
        let len = a.len_override.unwrap_or((4 + a.payload.len()) as u16);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&a.kind.to_ne_bytes());
        out.extend_from_slice(&a.payload);
        out.resize(align4(out.len()), 0);
    }
    out
}

/// Reference NLA walk (independent of the crate): the well-formed prefix.
fn walk_nlas(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while buf.len().saturating_sub(pos) >= 4 {
        let len = usize::from(u16::from_ne_bytes([buf[pos], buf[pos + 1]]));
        let kind = u16::from_ne_bytes([buf[pos + 2], buf[pos + 3]]);
        if len < 4 || len > buf.len() - pos {
            break;
        }
        out.push((kind, buf[pos + 4..pos + len].to_vec()));
        pos += align4(len);
    }
    out
}

fn nla(kinds: Vec<u16>) -> impl Strategy<Value = Nla> {
    (
        prop_oneof![4 => prop::sample::select(kinds), 1 => any::<u16>()],
        any::<bool>(),
        prop_oneof![
            prop::sample::select(vec![0usize, 1, 3, 4, 5, 8, 16])
                .prop_flat_map(|n| prop::collection::vec(any::<u8>(), n..=n)),
            bytes_vec(24),
        ],
        prop_oneof![
            12 => Just(None),
            1 => Just(Some(0u16)),
            1 => Just(Some(3u16)),
            1 => any::<u16>().prop_map(Some),
        ],
    )
        .prop_map(|(kind, nested, payload, len_override)| Nla {
            kind: if nested { kind | NLA_F_NESTED } else { kind },
            payload,
            len_override,
        })
}

fn metrics_nlas() -> impl Strategy<Value = Vec<Nla>> {
    prop::collection::vec(nla(vec![RTAX_MTU, 1, 3, 8, 0]), 0..6)
}

/// An `RTA_METRICS` attribute whose payload is itself a generated metrics NLA list.
fn metrics_attr() -> impl Strategy<Value = Nla> {
    (metrics_nlas(), any::<bool>()).prop_map(|(inner, nested)| Nla {
        kind: if nested {
            RTA_METRICS | NLA_F_NESTED
        } else {
            RTA_METRICS
        },
        payload: encode_nlas(&inner),
        len_override: None,
    })
}

fn route_attrs() -> impl Strategy<Value = Vec<Nla>> {
    let addr_or_word = |kind: u16| {
        (
            prop::sample::select(vec![4usize, 16, 4, 16, 0, 5]),
            any::<[u8; 16]>(),
            any::<bool>(),
        )
            .prop_map(move |(n, b, nested)| Nla {
                kind: if nested { kind | NLA_F_NESTED } else { kind },
                payload: b[..n].to_vec(),
                len_override: None,
            })
    };
    prop::collection::vec(
        prop_oneof![
            3 => nla(vec![RTA_DST, RTA_OIF, RTA_GATEWAY, RTA_PRIORITY, RTA_PREFSRC, RTA_TABLE, 12, 23, 9]),
            2 => prop::sample::select(vec![RTA_DST, RTA_GATEWAY, RTA_PREFSRC, RTA_OIF, RTA_PRIORITY, RTA_TABLE])
                .prop_flat_map(addr_or_word),
            2 => metrics_attr(),
        ],
        0..8,
    )
}

fn rtmsg_header() -> impl Strategy<Value = [u8; 12]> {
    (
        prop_oneof![4 => prop::sample::select(vec![AF_INET, AF_INET6]), 1 => any::<u8>()],
        any::<[u8; 7]>(),
        any::<u32>(),
    )
        .prop_map(|(family, mid, flags)| {
            let mut h = [0u8; 12];
            h[0] = family;
            h[1..8].copy_from_slice(&mid);
            h[8..12].copy_from_slice(&flags.to_ne_bytes());
            h
        })
}

fn ip_of(family: u8, b: &[u8]) -> Option<IpAddr> {
    match (family, b.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        (AF_INET6, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(b);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

fn word(b: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(b).ok().map(u32::from_ne_bytes)
}

/// Oracle for the public fields of a decoded route (last attribute wins).
#[derive(Debug, PartialEq, Eq)]
struct RouteView {
    family: u8,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u32,
    protocol: u8,
    scope: u8,
    route_type: u8,
    flags: u32,
    dst: Option<IpAddr>,
    gateway: Option<IpAddr>,
    oif: Option<u32>,
    prefsrc: Option<IpAddr>,
    priority: Option<u32>,
    mtu: Option<u32>,
}

fn view(r: &KernelRoute) -> RouteView {
    RouteView {
        family: r.family,
        dst_len: r.dst_len,
        src_len: r.src_len,
        tos: r.tos,
        table: r.table,
        protocol: r.protocol,
        scope: r.scope,
        route_type: r.route_type,
        flags: r.flags,
        dst: r.dst,
        gateway: r.gateway,
        oif: r.oif,
        prefsrc: r.prefsrc,
        priority: r.priority,
        mtu: r.mtu,
    }
}

fn mtu_oracle(metrics: &[u8]) -> Option<u32> {
    walk_nlas(metrics)
        .into_iter()
        .find(|(k, p)| k & NLA_TYPE_MASK == RTAX_MTU && p.len() >= 4)
        .map(|(_, p)| u32::from_ne_bytes([p[0], p[1], p[2], p[3]]))
}

fn route_oracle(body: &[u8]) -> Option<RouteView> {
    if body.len() < 12 || (body[0] != AF_INET && body[0] != AF_INET6) {
        return None;
    }
    let family = body[0];
    let mut v = RouteView {
        family,
        dst_len: body[1],
        src_len: body[2],
        tos: body[3],
        table: u32::from(body[4]),
        protocol: body[5],
        scope: body[6],
        route_type: body[7],
        flags: u32::from_ne_bytes([body[8], body[9], body[10], body[11]]),
        dst: None,
        gateway: None,
        oif: None,
        prefsrc: None,
        priority: None,
        mtu: None,
    };
    for (kind, p) in walk_nlas(&body[12..]) {
        match kind & NLA_TYPE_MASK {
            RTA_DST => v.dst = ip_of(family, &p),
            RTA_GATEWAY => v.gateway = ip_of(family, &p),
            RTA_PREFSRC => v.prefsrc = ip_of(family, &p),
            RTA_OIF => v.oif = word(&p).or(v.oif),
            RTA_PRIORITY => v.priority = word(&p).or(v.priority),
            RTA_TABLE => v.table = word(&p).unwrap_or(v.table),
            RTA_METRICS => v.mtu = mtu_oracle(&p),
            _ => {}
        }
    }
    Some(v)
}

/// One generated netlink message (possibly with a corrupted length).
#[derive(Clone, Debug)]
struct GenMsg {
    msg_type: u16,
    flags: u16,
    seq_hit: bool,
    payload: Vec<u8>,
    /// Write `nlmsg_len` as this instead of the honest length.
    len_override: Option<u32>,
}

const SEQ: u32 = 0x00C0_FFEE;

fn errno_payload() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![
            Just(0i32),
            Just(-ENODEV),
            Just(-1i32),
            Just(i32::MIN),
            Just(i32::MAX),
            any::<i32>(),
        ],
        bytes_vec(20),
        any::<bool>(),
    )
        .prop_map(|(errno, rest, truncate)| {
            let mut p = errno.to_ne_bytes().to_vec();
            p.extend(rest);
            if truncate {
                p.truncate(3);
            }
            p
        })
}

fn gen_msg() -> impl Strategy<Value = GenMsg> {
    let payload = |ty: u16| -> BoxedStrategy<Vec<u8>> {
        match ty {
            NLMSG_ERROR | NLMSG_DONE => errno_payload().boxed(),
            RTM_NEWROUTE => (rtmsg_header(), route_attrs())
                .prop_map(|(h, a)| {
                    let mut b = h.to_vec();
                    b.extend(encode_nlas(&a));
                    b
                })
                .boxed(),
            RTM_NEWLINK => (
                any::<[u8; 16]>(),
                prop::collection::vec(nla(vec![IFLA_MTU, 3]), 0..4),
            )
                .prop_map(|(h, a)| {
                    let mut b = h.to_vec();
                    b.extend(encode_nlas(&a));
                    b
                })
                .boxed(),
            _ => bytes_vec(24).boxed(),
        }
    };
    prop_oneof![
        prop::sample::select(vec![NLMSG_ERROR, NLMSG_DONE, RTM_NEWLINK, RTM_NEWROUTE, 1]),
        any::<u16>(),
    ]
    .prop_flat_map(move |ty| {
        (
            Just(ty),
            prop_oneof![
                Just(0u16),
                Just(NLM_F_MULTI),
                Just(NLM_F_MULTI | NLM_F_DUMP_INTR),
                any::<u16>()
            ],
            prop_oneof![4 => Just(true), 1 => Just(false)],
            payload(ty),
            prop_oneof![
                12 => Just(None),
                1 => (0u32..16).prop_map(Some),
                1 => Just(Some(u32::MAX)),
                1 => any::<u32>().prop_map(Some),
            ],
        )
    })
    .prop_map(|(msg_type, flags, seq_hit, payload, len_override)| GenMsg {
        msg_type,
        flags,
        seq_hit,
        payload,
        len_override,
    })
}

fn encode_datagram(msgs: &[GenMsg]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in msgs {
        let len = m
            .len_override
            .unwrap_or((NLMSG_HDRLEN + m.payload.len()) as u32);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&m.msg_type.to_ne_bytes());
        out.extend_from_slice(&m.flags.to_ne_bytes());
        out.extend_from_slice(&(if m.seq_hit { SEQ } else { SEQ ^ 1 }).to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&m.payload);
        out.resize(align4(out.len()), 0);
    }
    out
}

/// One framed message as the oracle sees it: `(type, flags, seq, payload)`.
type Frame = (u16, u16, u32, Vec<u8>);

/// Reference framing: the messages a correct reader sees (stopping at a bad length).
fn frame_oracle(buf: &[u8]) -> Frames {
    let mut out = Vec::new();
    let mut off = 0usize;
    while buf.len().saturating_sub(off) >= NLMSG_HDRLEN {
        let h = &buf[off..];
        let len = u32::from_ne_bytes([h[0], h[1], h[2], h[3]]) as usize;
        if len < NLMSG_HDRLEN || len > h.len() {
            out.push(Err(()));
            break;
        }
        out.push(Ok((
            u16::from_ne_bytes([h[4], h[5]]),
            u16::from_ne_bytes([h[6], h[7]]),
            u32::from_ne_bytes([h[8], h[9], h[10], h[11]]),
            h[NLMSG_HDRLEN..len].to_vec(),
        )));
        off += align4(len);
    }
    out
}

type Frames = Vec<Result<Frame, ()>>;

/// `parse_route_dump` oracle over reference frames.
fn dump_oracle(frames: &Frames) -> Result<(RouteDumpProgress, Vec<RouteView>), ()> {
    let mut p = RouteDumpProgress::default();
    let mut routes = Vec::new();
    for f in frames {
        let Ok((ty, flags, seq, payload)) = f.as_ref() else {
            return Err(());
        };
        if *seq != SEQ {
            continue;
        }
        p.interrupted |= flags & NLM_F_DUMP_INTR != 0;
        let errno = (payload.len() >= 4)
            .then(|| i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]));
        match *ty {
            NLMSG_DONE => {
                if errno.is_some_and(|e| e < 0) {
                    return Err(());
                }
                p.done = true;
                break;
            }
            NLMSG_ERROR => {
                if errno != Some(0) {
                    return Err(());
                }
                p.done = true;
                break;
            }
            RTM_NEWROUTE => {
                routes.extend(route_oracle(payload));
                if flags & NLM_F_MULTI == 0 {
                    p.done = true;
                }
            }
            _ => {}
        }
    }
    Ok((p, routes))
}

fn ack_oracle(frames: &Frames) -> Result<bool, ()> {
    for f in frames {
        let Ok((ty, _, seq, payload)) = f.as_ref() else {
            return Err(());
        };
        if *seq == SEQ && *ty == NLMSG_ERROR {
            return match payload.get(..4) {
                Some(e) if i32::from_ne_bytes([e[0], e[1], e[2], e[3]]) == 0 => Ok(true),
                _ => Err(()),
            };
        }
    }
    Ok(false)
}

fn link_oracle(body: &[u8]) -> Option<KernelLinkInfo> {
    if body.len() < 16 {
        return None;
    }
    let index = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
    let mtu = walk_nlas(&body[16..])
        .into_iter()
        .filter(|(k, p)| k & NLA_TYPE_MASK == IFLA_MTU && p.len() >= 4)
        .map(|(_, p)| u32::from_ne_bytes([p[0], p[1], p[2], p[3]]))
        .next_back();
    u32::try_from(index)
        .ok()
        .filter(|&idx| idx > 0)
        .map(|index| KernelLinkInfo { index, flags, mtu })
}

fn getlink_oracle(frames: &Frames) -> Result<LinkLookup, ()> {
    for f in frames {
        let Ok((ty, _, seq, payload)) = f.as_ref() else {
            return Err(());
        };
        if *seq != SEQ {
            continue;
        }
        if *ty == RTM_NEWLINK && payload.len() >= 16 {
            return Ok(link_oracle(payload).map_or(LinkLookup::Missing, LinkLookup::Found));
        }
        if *ty == NLMSG_ERROR {
            return match payload.get(..4) {
                Some(e) => match i32::from_ne_bytes([e[0], e[1], e[2], e[3]]) {
                    0 => Ok(LinkLookup::Missing),
                    e if e == -ENODEV => Ok(LinkLookup::Missing),
                    _ => Err(()),
                },
                None => Err(()),
            };
        }
    }
    Ok(LinkLookup::Incomplete)
}

mod proptest_netlink {
    use super::*;

    proptest! {
        #![proptest_config(cfg(1))]

        #[test]
        fn proptest_arbitrary_datagrams_never_panic_and_terminate(
            bytes in bytes_vec(512),
            seq in prop_oneof![any::<u32>(), Just(0u32)],
        ) {
            let frames: Vec<Result<NlMsg<'_>, MalformedNlmsg>> = nl_messages(&bytes).collect();
            prop_assert!(frames.len() <= bytes.len() / NLMSG_HDRLEN + 1);
            let want = frame_oracle(&bytes);
            prop_assert_eq!(frames.len(), want.len());
            for (got, want) in frames.iter().zip(&want) {
                match (got, want) {
                    (Ok(m), Ok((ty, fl, sq, p))) => {
                        prop_assert_eq!((m.msg_type, m.flags, m.seq, m.payload), (*ty, *fl, *sq, &p[..]));
                    }
                    (Err(MalformedNlmsg), Err(())) => {}
                    _ => prop_assert!(false, "framing mismatch: {:?} vs {:?}", got, want),
                }
            }
            drop(parse_ack(&bytes, seq, "ack"));
            drop(parse_getlink_reply(&bytes, seq, "eth0"));
            let mut routes = Vec::new();
            drop(parse_route_dump(&bytes, seq, &mut routes));
            prop_assert!(routes.len() <= bytes.len() / (NLMSG_HDRLEN + 12));
            let _ = parse_ifinfomsg(&bytes);
            let _ = parse_rtmsg(&bytes);
            let _ = decode_rtax_mtu(&bytes);
            let _ = nlmsg_errno(&bytes);
            // The VXLAN overlay and ethtool decoders (`overlay`, `ethtool`).
            let mut links = Vec::new();
            drop(rk_cni::overlay::parse_link_dump(&bytes, seq, &mut links));
            prop_assert!(links.len() <= bytes.len() / (NLMSG_HDRLEN + 16));
            let mut neighs = Vec::new();
            drop(rk_cni::overlay::parse_neigh_dump(&bytes, seq, &mut neighs));
            prop_assert!(neighs.len() <= bytes.len() / (NLMSG_HDRLEN + 12));
            prop_assert!(rk_cni::overlay::parse_ndmsg(&bytes).is_some() == (bytes.len() >= 12));
            prop_assert!(rk_cni::overlay::parse_link_details(&bytes).is_none() || bytes.len() >= 16);
            let mut rules = Vec::new();
            drop(rk_cni::overlay::parse_rule_dump(&bytes, seq, &mut rules));
            prop_assert!(rules.len() <= bytes.len() / (NLMSG_HDRLEN + 12));
            prop_assert!(rk_cni::overlay::parse_fib_rule(&bytes).is_some() == (bytes.len() >= 12));
            drop(rk_cni::ethtool::parse_get_family_reply(&bytes, seq));
            drop(rk_cni::ethtool::parse_features_get_reply(
                &bytes,
                seq,
                23,
                rk_cni::ethtool::TX_CHECKSUM_IP_GENERIC,
            ));
        }

        #[test]
        fn proptest_structured_replies_match_oracles(
            msgs in prop::collection::vec(gen_msg(), 0..6),
            tail in prop_oneof![4 => Just(Vec::new()), 1 => bytes_vec(20)],
            cut in prop_oneof![4 => Just(None), 1 => any::<Index>().prop_map(Some)],
        ) {
            let mut buf = encode_datagram(&msgs);
            buf.extend(tail);
            if let Some(cut) = cut {
                buf.truncate(cut.index(buf.len() + 1));
            }
            let frames = frame_oracle(&buf);

            let mut routes = Vec::new();
            match (parse_route_dump(&buf, SEQ, &mut routes), dump_oracle(&frames)) {
                (Ok(p), Ok((want_p, want_routes))) => {
                    prop_assert_eq!(p, want_p);
                    prop_assert_eq!(routes.iter().map(view).collect::<Vec<_>>(), want_routes);
                }
                (Err(_), Err(())) => {}
                (got, want) => prop_assert!(false, "route dump {:?} vs oracle {:?}", got.map(|_| ()), want.map(|_| ())),
            }
            prop_assert_eq!(parse_ack(&buf, SEQ, "ack").ok(), ack_oracle(&frames).ok());
            prop_assert_eq!(parse_getlink_reply(&buf, SEQ, "eth0").ok(), getlink_oracle(&frames).ok());
        }

        #[test]
        fn proptest_rtmsg_matches_attribute_oracle_and_reencodes(
            header in rtmsg_header(),
            attrs in route_attrs(),
            tail in prop_oneof![4 => Just(Vec::new()), 1 => bytes_vec(7)],
            mtu in prop_oneof![Just(1280u32), any::<u32>()],
            seq in any::<u32>(),
        ) {
            let mut body = header.to_vec();
            body.extend(encode_nlas(&attrs));
            body.extend(tail);
            let parsed = parse_rtmsg(&body);
            prop_assert_eq!(parsed.as_ref().map(view), route_oracle(&body));
            let Some(route) = parsed else {
                return Ok(());
            };
            // ADR-023 replace: the same route with RTAX_MTU = mtu, re-parsed identically.
            let msg = encode_route_replace(&route, mtu, seq).expect("small routes always encode");
            let frames: Vec<_> = nl_messages(&msg).collect();
            prop_assert_eq!(frames.len(), 1);
            let m = frames[0].expect("well-formed request");
            prop_assert_eq!((m.msg_type, m.flags, m.seq), (RTM_NEWROUTE, 0x0505, seq));
            prop_assert_eq!(msg.len() % 4, 0);
            let again = parse_rtmsg(m.payload).expect("family preserved");
            let mut want = view(&route);
            want.mtu = Some(mtu);
            prop_assert_eq!(view(&again), want);
        }

        #[test]
        fn proptest_rtax_mtu_metrics_rebuild_round_trips(
            metrics in prop_oneof![metrics_nlas().prop_map(|a| encode_nlas(&a)), bytes_vec(40)],
            absent in any::<bool>(),
            mtu in any::<u32>(),
        ) {
            prop_assert_eq!(decode_rtax_mtu(&metrics), mtu_oracle(&metrics));
            let existing = (!absent).then_some(&metrics[..]);
            let rebuilt = rebuild_metrics_with_mtu(existing, mtu).expect("small metrics encode");
            prop_assert_eq!(decode_rtax_mtu(&rebuilt), Some(mtu));
            prop_assert_eq!(rebuilt.len() % 4, 0);
            // Every other well-formed metric survives, in order; nothing else appears.
            let keep = |v: Vec<(u16, Vec<u8>)>| -> Vec<(u16, Vec<u8>)> {
                v.into_iter().filter(|(k, _)| k & NLA_TYPE_MASK != RTAX_MTU).collect()
            };
            let before = if absent { Vec::new() } else { keep(walk_nlas(&metrics)) };
            let after = walk_nlas(&rebuilt);
            prop_assert_eq!(keep(after.clone()), before);
            let mtus: Vec<_> = after.iter().filter(|(k, _)| k & NLA_TYPE_MASK == RTAX_MTU).collect();
            prop_assert!(!mtus.is_empty());
            prop_assert!(mtus.iter().all(|(k, p)| *k == RTAX_MTU && p[..] == mtu.to_ne_bytes()));
            if absent {
                prop_assert_eq!(rebuilt.len(), 8);
            }
        }

        #[test]
        fn proptest_ifinfomsg_matches_oracle(
            header in any::<[u8; 16]>(),
            index in prop_oneof![any::<i32>(), 1i32..64, Just(0), Just(i32::MIN)],
            attrs in prop::collection::vec(nla(vec![IFLA_MTU, 3, 13]), 0..5),
            short in prop_oneof![6 => Just(None), 1 => (0usize..16).prop_map(Some)],
        ) {
            let mut body = header.to_vec();
            body[4..8].copy_from_slice(&index.to_ne_bytes());
            body.extend(encode_nlas(&attrs));
            if let Some(n) = short {
                body.truncate(n);
            }
            prop_assert_eq!(parse_ifinfomsg(&body), link_oracle(&body));
        }
    }
}

// ============================================================================ config

const VERSIONS: &[&str] = &[
    "0.1.0",
    "0.2.0",
    "0.3.0",
    "0.3.1",
    "0.3.2",
    "0.4.0",
    "0.5.0",
    "1.0.0",
    "1.1.0",
    "01.0.0",
    " 1.1.0 ",
    "1.0.0\t",
    "2.0.0",
    "1.2.0",
    "1.0",
    "1.0.0.0",
    "x.y.z",
    "",
    "  ",
    "1.1.0-rc1",
    "4294967295.0.0",
    "4294967296.0.0",
    "1..0",
];

fn parse_version(s: &str) -> Option<CniVersion> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    // `u32::from_str` semantics: optional leading `+`, then ASCII digits.
    let digits = |p: &str| {
        let d = p.strip_prefix('+').unwrap_or(p);
        !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
    };
    if parts.len() != 3 || !parts.iter().all(|p| digits(p)) {
        return None;
    }
    Some(CniVersion {
        major: parts[0].parse().ok()?,
        minor: parts[1].parse().ok()?,
        patch: parts[2].parse().ok()?,
    })
}

fn json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        "\\PC{0,8}".prop_map(Value::from),
    ]
}

/// JSON without floats (serde_json's default float parsing does not promise exact
/// round trips, which is a library property, not ours).
fn json_value() -> impl Strategy<Value = Value> {
    json_leaf().prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("[a-zA-Z./-]{0,8}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn version_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        8 => prop::sample::select(VERSIONS).prop_map(Value::from),
        1 => json_leaf(),
    ]
}

const PLUGIN_TYPES: &[&str] = &[
    "bridge",
    "ptp",
    "portmap",
    "host-local",
    "tuning",
    "flannel",
    "macvlan",
    " bandwidth ",
    "",
    ".",
    "..",
    "a/b",
    "a\\b",
    "x\u{0}y",
    "  ",
];

const STRIPPED: &[&str] = &[
    "capabilities",
    "cniVersions",
    "prevResult",
    "runtimeConfig",
    "cni.dev/valid-attachments",
    "cni.dev/attachments",
];

fn unknown_key() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[a-zA-Z][a-zA-Z0-9]{0,8}".prop_filter("reserved", |k| !matches!(
            k.as_str(),
            "type" | "capabilities" | "plugins" | "name" | "cniVersion" | "cniVersions"
                | "disableCheck" | "disableGC" | "loadOnlyInMemory"
        )),
        1 => prop::sample::select(vec![
            "mtu", "ipam", "delegate", "prevResult", "runtimeConfig", "cni.dev/attachments",
            "cni.dev/valid-attachments", "ipMasq",
        ]).prop_map(str::to_owned),
    ]
}

fn capabilities() -> impl Strategy<Value = Option<Value>> {
    prop::option::weighted(
        0.6,
        prop_oneof![
            6 => prop::collection::btree_map(
                prop::sample::select(vec!["portMappings", "bandwidth", "dns", "ips", "ipRanges", "mac", "infinibandGUID", "custom"]),
                any::<bool>(),
                0..5,
            ).prop_map(|m| json!(m)),
            1 => Just(json!({"portMappings": "yes"})),
            1 => json_leaf(),
        ],
    )
}

/// The plugin-object fields shared by `.conflist` entries and single `.conf` files.
fn plugin_fields() -> impl Strategy<Value = Map<String, Value>> {
    (
        prop_oneof![8 => prop::sample::select(PLUGIN_TYPES).prop_map(Value::from), 1 => json_leaf()],
        any::<bool>(),
        capabilities(),
        prop::collection::btree_map(unknown_key(), json_value(), 0..4),
    )
        .prop_map(|(ty, has_type, caps, unknown)| {
            let mut m: Map<String, Value> = unknown.into_iter().collect();
            if has_type || m.is_empty() {
                m.insert("type".into(), ty);
            }
            if let Some(c) = caps {
                m.insert("capabilities".into(), c);
            }
            m
        })
}

fn network_name() -> impl Strategy<Value = Value> {
    prop_oneof![
        6 => prop::sample::select(vec![
            "k8s-pod-network", "cbr0", "review.tmp.net", "x.rkcni.pending", " padded ", "名前",
            "", "  ", "a/b", "a\\b", "nul\u{0}name", ".hidden", "..",
        ]).prop_map(Value::from),
        2 => "[a-z][a-z0-9.-]{0,12}".prop_map(Value::from),
        1 => json_leaf(),
    ]
}

/// A generated CNI document plus the `is_conflist` argument it is parsed with.
fn cni_document() -> impl Strategy<Value = (Value, bool)> {
    (
        prop::option::weighted(0.85, version_value()),
        prop::option::weighted(
            0.5,
            prop_oneof![
                6 => prop::collection::vec(version_value(), 0..4).prop_map(Value::Array),
                1 => json_leaf(),
            ],
        ),
        prop::option::weighted(0.95, network_name()),
        prop_oneof![
            // .conflist form
            3 => prop_oneof![
                6 => prop::collection::vec(plugin_fields().prop_map(Value::Object), 0..4).prop_map(Value::Array),
                1 => json_leaf(),
            ].prop_map(Some),
            // single-plugin .conf form
            2 => Just(None),
        ],
        plugin_fields(),
        prop::collection::vec(
            (prop::sample::select(vec!["disableCheck", "disableGC", "loadOnlyInMemory"]), prop_oneof![any::<bool>().prop_map(Value::from), json_leaf()]),
            0..3,
        ),
        prop::collection::btree_map(unknown_key(), json_value(), 0..3),
        any::<bool>(),
    )
        .prop_map(|(ver, vers, name, plugins, single, flags, unknown, is_conflist)| {
            let mut m: Map<String, Value> = unknown.into_iter().collect();
            match plugins {
                Some(p) => {
                    m.insert("plugins".into(), p);
                }
                None => m.extend(single),
            }
            if let Some(v) = ver {
                m.insert("cniVersion".into(), v);
            }
            if let Some(v) = vers {
                m.insert("cniVersions".into(), v);
            }
            if let Some(n) = name {
                m.insert("name".into(), n);
            }
            for (k, v) in flags {
                m.insert(k.into(), v);
            }
            (Value::Object(m), is_conflist)
        })
}

#[derive(Debug)]
struct Accepted {
    best: CniVersion,
    /// The offered versions upstream `libcni` accepts (F-280: 0.1.0 – 1.1.0).
    one_x: BTreeSet<CniVersion>,
    name: String,
    plugins: Vec<Map<String, Value>>,
}

fn plugin_ok(obj: &Map<String, Value>) -> bool {
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let ty_ok = !ty.is_empty() && ty != "." && ty != ".." && !ty.contains(['/', '\\', '\0']);
    let caps_ok = match obj.get("capabilities") {
        None => true,
        Some(Value::Object(c)) => c.values().all(Value::is_boolean),
        Some(_) => false,
    };
    ty_ok && caps_ok
}

/// Independent spec oracle for `NetworkConfigList::from_json_str`.
fn config_oracle(doc: &Value, is_conflist: bool) -> Option<Accepted> {
    let obj = doc.as_object()?;
    let mut offered: Vec<&str> = Vec::new();
    if let Some(v) = obj.get("cniVersion").and_then(Value::as_str).map(str::trim) {
        if !v.is_empty() {
            parse_version(v)?;
            offered.push(v);
        }
    }
    if let Some(vs) = obj.get("cniVersions") {
        for item in vs.as_array()? {
            let s = item.as_str().map(str::trim).filter(|s| !s.is_empty())?;
            parse_version(s)?;
            offered.push(s);
        }
    }
    let one_x: BTreeSet<CniVersion> = offered
        .iter()
        .filter_map(|v| parse_version(v))
        .filter(|v| {
            matches!(
                (v.major, v.minor, v.patch),
                (0, 1..=2 | 4, 0) | (0, 3, 0..=1) | (1, 0..=1, 0)
            )
        })
        .collect();
    let best = *one_x.iter().next_back()?;
    let name = obj.get("name").and_then(Value::as_str).map(str::trim)?;
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return None;
    }
    let plugins = if is_conflist || obj.contains_key("plugins") {
        let arr = obj.get("plugins")?.as_array()?;
        if arr.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for p in arr {
            let p = p.as_object()?;
            if !plugin_ok(p) {
                return None;
            }
            out.push(p.clone());
        }
        out
    } else {
        let mut p = obj.clone();
        for k in [
            "disableCheck",
            "disableGC",
            "loadOnlyInMemory",
            "cniVersions",
        ] {
            p.remove(k);
        }
        if !plugin_ok(&p) {
            return None;
        }
        vec![p]
    };
    Some(Accepted {
        best,
        one_x,
        name: name.to_owned(),
        plugins,
    })
}

fn runtime_config() -> impl Strategy<Value = RuntimeConfigInput> {
    (
        prop::collection::vec((any::<u16>(), any::<u16>(), "tcp|udp|sctp"), 0..3),
        any::<bool>(),
        prop::collection::vec("10\\.[0-9]{1,3}\\.0\\.[0-9]{1,3}", 0..3),
        prop::option::of("[0-9a-f]{2}(:[0-9a-f]{2}){5}|"),
        prop::collection::btree_map("[a-zA-Z]{1,8}", json_value(), 0..3),
    )
        .prop_map(|(ports, bw, ips, mac, extra)| RuntimeConfigInput {
            port_mappings: ports
                .into_iter()
                .map(|(h, c, p)| rk_cni::PortMapping {
                    host_port: h,
                    container_port: c,
                    protocol: p,
                    host_ip: String::new(),
                })
                .collect(),
            bandwidth: bw.then(rk_cni::BandwidthConfig::default),
            ips,
            mac,
            extra: extra.into_iter().collect(),
            ..RuntimeConfigInput::default()
        })
}

fn cni_result() -> impl Strategy<Value = CniResult> {
    (
        prop::sample::select(vec!["1.0.0", "1.1.0", "0.4.0", ""]),
        prop::collection::vec(
            (
                "[a-z0-9]{0,6}",
                prop_oneof!["", "/var/run/netns/[a-z]{1,4}"],
            ),
            0..3,
        ),
        prop::collection::vec(
            (
                prop_oneof![
                    "10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}/[0-9]{1,2}",
                    "fd00::[0-9a-f]{1,4}/64",
                    "\\PC{0,10}",
                ],
                prop::option::of(0usize..5),
            ),
            0..4,
        ),
    )
        .prop_map(|(v, ifaces, ips)| CniResult {
            cni_version: v.to_owned(),
            interfaces: ifaces
                .into_iter()
                .map(|(name, sandbox)| Interface {
                    name,
                    sandbox,
                    ..Interface::default()
                })
                .collect(),
            ips: ips
                .into_iter()
                .map(|(address, interface)| IpConfig {
                    address,
                    interface,
                    ..IpConfig::default()
                })
                .collect(),
            ..CniResult::default()
        })
}

mod proptest_config {
    use super::*;

    proptest! {
        #![proptest_config(cfg(1))]

        #[test]
        fn proptest_arbitrary_json_text_never_panics(
            raw in prop_oneof![
                "\\PC{0,64}",
                bytes_vec(64).prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
                json_value().prop_map(|v| v.to_string()),
                (any::<f64>(), "[a-z]{0,4}").prop_map(|(f, k)| format!("{{\"cniVersion\":{f:?},\"{k}\":1e309}}")),
            ],
            is_conflist in any::<bool>(),
        ) {
            if let Ok(c) = NetworkConfigList::from_json_str(&raw, is_conflist) {
                drop(c.candidate_versions());
            }
        }

        #[test]
        fn proptest_generated_configs_match_spec_oracle((doc, is_conflist) in cni_document()) {
            let raw = doc.to_string();
            let got = NetworkConfigList::from_json_str(&raw, is_conflist);
            let want = config_oracle(&doc, is_conflist);
            match (got, want) {
                (Err(_), None) => {}
                (Ok(c), Some(w)) => {
                    prop_assert_eq!(c.parsed_version().ok(), Some(w.best));
                    prop_assert_eq!(c.candidate_versions().ok(), Some(w.one_x.iter().rev().copied().collect::<Vec<_>>()));
                    prop_assert_eq!(&c.name, &w.name);
                    prop_assert_eq!(c.plugins.iter().map(|p| p.raw.clone()).collect::<Vec<_>>(), w.plugins);
                    let flag = |k: &str| doc.get(k).and_then(Value::as_bool).unwrap_or(false);
                    prop_assert_eq!((c.disable_check, c.disable_gc, c.load_only_in_memory),
                        (flag("disableCheck"), flag("disableGC"), flag("loadOnlyInMemory")));
                    for p in &c.plugins {
                        prop_assert_eq!(Some(p.plugin_type.as_str()), p.raw.get("type").and_then(Value::as_str).map(str::trim));
                    }
                    // Deterministic: parsing again is identical, and serde (the journal's
                    // persistence format) round-trips exactly.
                    prop_assert_eq!(NetworkConfigList::from_json_str(&raw, is_conflist).ok(), Some(c.clone()));
                    let ser = serde_json::to_string(&c).unwrap();
                    prop_assert_eq!(serde_json::from_str::<NetworkConfigList>(&ser).ok(), Some(c));
                }
                (got, want) => prop_assert!(false, "parse {:?} vs oracle {:?}", got.map(|c| c.cni_version), want),
            }
        }

        #[test]
        fn proptest_version_negotiation_is_order_independent(
            (doc, is_conflist) in cni_document(),
            seed in any::<u64>(),
        ) {
            let Some(arr) = doc.get("cniVersions").and_then(Value::as_array).cloned() else {
                return Ok(());
            };
            let mut shuffled = arr;
            // Deterministic permutation driven by `seed`.
            let n = shuffled.len();
            for i in (1..n).rev() {
                shuffled.swap(i, (seed.rotate_left(i as u32) % (i as u64 + 1)) as usize);
            }
            let mut doc2 = doc.clone();
            doc2["cniVersions"] = Value::Array(shuffled);
            let a = NetworkConfigList::from_json_str(&doc.to_string(), is_conflist);
            let b = NetworkConfigList::from_json_str(&doc2.to_string(), is_conflist);
            prop_assert_eq!(a.is_ok(), b.is_ok());
            if let (Ok(a), Ok(b)) = (a, b) {
                prop_assert_eq!(a.parsed_version().ok(), b.parsed_version().ok());
                prop_assert_eq!(a.candidate_versions().ok(), b.candidate_versions().ok());
            }
        }

        #[test]
        fn proptest_build_plugin_stdin_preserves_unknown_fields(
            (doc, is_conflist) in cni_document(),
            rc in prop::option::of(runtime_config()),
            prev in prop::option::of(cni_result()),
            attachments in prop::option::of(prop::collection::vec(("[0-9a-f]{8}", "eth[0-9]"), 0..3)),
        ) {
            let Ok(cfg) = NetworkConfigList::from_json_str(&doc.to_string(), is_conflist) else {
                return Ok(());
            };
            let valid: Option<Vec<ValidAttachment>> = attachments.map(|v| {
                v.into_iter().map(|(container_id, ifname)| ValidAttachment { container_id, ifname }).collect()
            });
            for plugin in &cfg.plugins {
                let stdin = cfg
                    .build_plugin_stdin(plugin, prev.as_ref(), rc.as_ref(), valid.as_deref())
                    .expect("serializable");
                let out: Map<String, Value> = serde_json::from_slice(&stdin).expect("stdin is a JSON object");
                prop_assert_eq!(out.get("cniVersion").cloned(), Some(Value::from(cfg.cni_version.clone())));
                prop_assert_eq!(out.get("name").cloned(), Some(Value::from(cfg.name.clone())));
                for (k, v) in &plugin.raw {
                    if STRIPPED.contains(&k.as_str()) || k == "cniVersion" || k == "name" {
                        continue;
                    }
                    prop_assert_eq!(out.get(k), Some(v), "unknown field {} lost", k);
                }
                for k in out.keys() {
                    prop_assert!(
                        plugin.raw.contains_key(k)
                            || matches!(k.as_str(), "cniVersion" | "name" | "prevResult" | "runtimeConfig"
                                | "cni.dev/valid-attachments" | "cni.dev/attachments"),
                        "unexpected key {}", k
                    );
                }
                prop_assert!(!out.contains_key("capabilities") && !out.contains_key("cniVersions"));
                prop_assert_eq!(out.get("prevResult").cloned(), prev.as_ref().map(|p| serde_json::to_value(p).unwrap()));
                match out.get("runtimeConfig") {
                    Some(Value::Object(rcm)) => {
                        prop_assert!(!rcm.is_empty());
                        for k in rcm.keys() {
                            prop_assert_eq!(plugin.capabilities.get(k), Some(&true), "{} not enabled", k);
                        }
                    }
                    Some(other) => prop_assert!(false, "runtimeConfig {:?}", other),
                    None => {
                        let filtered = rc.as_ref().map(|r| r.filter_for_capabilities(&plugin.capabilities).unwrap());
                        prop_assert!(filtered.is_none_or(|f| f.is_empty()));
                    }
                }
                let att = valid.as_ref().map(|v| serde_json::to_value(v).unwrap());
                prop_assert_eq!(&out.get("cni.dev/valid-attachments").cloned(), &att);
                prop_assert_eq!(out.get("cni.dev/attachments").cloned(), att);
            }
        }

        #[test]
        fn proptest_plugin_mtu_clamp_never_raises(
            (doc, is_conflist) in cni_document(),
            clamp in prop::option::of(576u32..9000),
            mode in prop::sample::select(vec![MtuClampMode::PerRouteRtaxMtu, MtuClampMode::PluginConfigMtu, MtuClampMode::Both]),
        ) {
            let Ok(cfg) = NetworkConfigList::from_json_str(&doc.to_string(), is_conflist) else {
                return Ok(());
            };
            let plan = ResolvedMtuPlan { underlay: None, clamp_mtu: clamp, mode };
            let out = apply_plugin_config_mtu(&cfg, &plan);
            prop_assert_eq!(out.plugins.len(), cfg.plugins.len());
            let active = clamp.filter(|_| mode != MtuClampMode::PerRouteRtaxMtu);
            for (before, after) in cfg.plugins.iter().zip(&out.plugins) {
                let Some(c) = active else {
                    prop_assert_eq!(before, after);
                    continue;
                };
                let mtu_of = |m: &Map<String, Value>| m.get("mtu").and_then(Value::as_u64);
                match before.plugin_type.as_str() {
                    "bridge" | "ptp" | "macvlan" | "ipvlan" | "tuning" => {
                        prop_assert!(mtu_of(&after.raw).is_some_and(|m| m <= u64::from(c)));
                    }
                    "flannel" => {
                        if let Some(d) = after.raw.get("delegate").and_then(Value::as_object) {
                            prop_assert!(mtu_of(d).is_some_and(|m| m <= u64::from(c)));
                        }
                    }
                    _ => prop_assert_eq!(before, after),
                }
            }
        }

        #[test]
        fn proptest_cni_version_display_parse_round_trip(
            major in any::<u32>(), minor in any::<u32>(), patch in any::<u32>(),
            junk in "\\PC{0,16}",
        ) {
            let v = CniVersion { major, minor, patch };
            prop_assert_eq!(v.to_string().parse::<CniVersion>().ok(), Some(v));
            prop_assert_eq!(v.is_cni_1x(), major == 1 && minor <= 1);
            prop_assert_eq!(v.supports_gc(), v.supports_status());
            if let Ok(p) = junk.parse::<CniVersion>() {
                prop_assert_eq!(junk.trim().split('.').count(), 3);
                prop_assert!(p.to_string().split('.').count() == 3);
            }
        }
    }
}

// ============================================================================ journal / types

fn id_string() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "[a-z0-9-]{0,12}",
        1 => prop::sample::select(vec![
            ".tmp.", "a.tmp.b", ".rkcni.pending", "x.rkcni.committed", ".rkcni-tmp-1", ".", "..",
            "...hidden", "/", "../../etc/passwd", "a/b", "a\\b", "", "名前", "\u{0}", "\n", "net-",
            "-", "--",
        ]).prop_map(str::to_owned),
        1 => "\\PC{0,8}",
        1 => "[\\x00-\\x1f/.]{0,6}",
        1 => "[a-z]{60,80}",
    ]
}

fn tuple() -> impl Strategy<Value = (String, String, String)> {
    (id_string(), id_string(), id_string())
}

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// A unique scratch directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-proptest-{}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn file_name(p: &Path) -> &str {
    p.file_name()
        .and_then(|n| n.to_str())
        .expect("UTF-8 file name")
}

fn pod_args() -> impl Strategy<Value = PodArgs> {
    let tok = || prop_oneof![4 => "[a-zA-Z0-9_.-]{0,10}", 1 => "[a-z]{0,3}[;=\\x00][a-z]{0,3}"];
    (
        tok(),
        tok(),
        tok(),
        tok(),
        prop::collection::btree_map(
            prop_oneof![4 => "[A-Z_]{1,8}", 1 => "[a-z]{0,2}[;=\\x00]?[a-z]{0,2}"],
            tok(),
            0..3,
        ),
    )
        .prop_map(
            |(pod_namespace, pod_name, pod_infra_container_id, pod_uid, extra)| PodArgs {
                pod_namespace,
                pod_name,
                pod_infra_container_id,
                pod_uid,
                extra,
            },
        )
}

fn simple_config(name: &str) -> NetworkConfigList {
    let doc = json!({
        "cniVersion": "1.0.0",
        "cniVersions": ["1.1.0", "0.4.0"],
        "name": name,
        "plugins": [
            {"type": "bridge", "bridge": "cni0", "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.1.0.0/16"}]]}},
            {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true},
        ],
    });
    NetworkConfigList::from_json_str(&doc.to_string(), true).expect("valid config")
}

fn safe_network_name() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z][a-z0-9.-]{0,16}",
        prop::sample::select(vec![
            "review.tmp.net",
            "x.rkcni.pending",
            "net.rkcni.committed",
            "名前",
            ".lead"
        ])
        .prop_map(str::to_owned),
    ]
}

mod proptest_journal {
    use super::*;

    proptest! {
        #![proptest_config(cfg(1))]

        #[test]
        fn proptest_journal_paths_are_safe_and_never_alias(
            tuples in prop::collection::vec(tuple(), 1..6),
            (x, y, z) in tuple(),
        ) {
            let j = ResultJournal::new("/var/lib/cni/results");
            // Concatenation-aliasing candidates: (x+y, z) vs (x, y+z) vs (x, y, z).
            let mut all = tuples;
            all.push((format!("{x}{y}"), z.clone(), String::new()));
            all.push((x.clone(), format!("{y}{z}"), String::new()));
            all.push((x.clone(), y.clone(), z.clone()));
            all.push((format!("{x}-{y}"), z.clone(), String::new()));
            all.push((x, format!("{y}-{z}"), String::new()));
            let mut seen: BTreeMap<String, (String, String, String)> = BTreeMap::new();
            for t in &all {
                let (n, c, i) = (t.0.as_str(), t.1.as_str(), t.2.as_str());
                let paths = [j.committed_path(n, c, i), j.pending_path(n, c, i), j.deleting_path(n, c, i)];
                let suffixes = [".rkcni.committed", ".rkcni.pending", ".rkcni.deleting"];
                for (p, suffix) in paths.iter().zip(suffixes) {
                    prop_assert_eq!(p.parent(), Some(j.state_dir()));
                    let f = file_name(p);
                    prop_assert!(f.ends_with(suffix));
                    prop_assert!(!f.starts_with('.'), "hidden journal file {}", f);
                    prop_assert!(f.len() <= 255);
                    prop_assert!(f.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)));
                    // The other suffixes' scans must never pick this file up.
                    for other in suffixes.iter().filter(|s| **s != suffix) {
                        prop_assert!(!f.ends_with(other));
                    }
                }
                // Deterministic.
                prop_assert_eq!(&paths[0], &j.committed_path(n, c, i));
                let key = file_name(&paths[0]).to_owned();
                if let Some(prev) = seen.insert(key.clone(), t.clone()) {
                    prop_assert_eq!(&prev, t, "journal key {} aliases two tuples", key);
                }
            }
        }

        #[test]
        fn proptest_journal_entries_serde_round_trip(
            name in safe_network_name(),
            (_, cid, ifname) in tuple(),
            netns in "(/var/run/netns/[a-z0-9-]{1,12})?",
            pods in pod_args(),
            rc in runtime_config(),
            result in prop::option::of(cni_result()),
            completed in 0usize..3,
        ) {
            let cfg = simple_config(&name);
            let att = Attachment::new(cid, netns).with_ifname(ifname).with_pod_args(pods).with_runtime_config(rc);
            let mut e = JournalEntry::new_pending(&cfg, &att);
            e.completed_plugins = completed;
            e.result = result.clone();
            let ser = serde_json::to_vec(&e).unwrap();
            prop_assert_eq!(serde_json::from_slice::<JournalEntry>(&ser).ok(), Some(e.clone()));
            prop_assert_eq!(&e.to_attachment(), &att);
            prop_assert_eq!(&e.merge_with_caller(&att), &att);
            let d = JournalEntry::new_deleting(&cfg, &att, result);
            prop_assert_eq!(d.state, JournalState::Deleting);
            prop_assert_eq!(d.completed_plugins, cfg.plugins.len());
            prop_assert_eq!(serde_json::from_slice::<JournalEntry>(&serde_json::to_vec(&d).unwrap()).ok(), Some(d));
        }

        #[test]
        fn proptest_cni_args_and_ids(pods in pod_args(), fallback in pod_args(), seeds in prop::collection::btree_set("\\PC{0,12}", 1..6), attempt in any::<u32>()) {
            let valid_tok = |s: &str| !s.contains([';', '=', '\0']);
            let known = [&pods.pod_namespace, &pods.pod_name, &pods.pod_infra_container_id, &pods.pod_uid];
            let ok = known.iter().all(|v| v.is_empty() || valid_tok(v))
                && pods.extra.iter().all(|(k, v)| !k.is_empty() && valid_tok(k) && valid_tok(v));
            match pods.to_cni_args() {
                Ok(args) => {
                    prop_assert!(ok);
                    let mut parts = args.split(';');
                    prop_assert_eq!(parts.next(), Some("IgnoreUnknown=1"));
                    let mut got = BTreeMap::new();
                    for p in parts {
                        let kv: Vec<&str> = p.split('=').collect();
                        prop_assert_eq!(kv.len(), 2, "ambiguous CNI_ARGS token {}", p);
                        prop_assert!(got.insert(kv[0].to_owned(), kv[1].to_owned()).is_none() || pods.extra.contains_key(kv[0]));
                    }
                    for (k, v) in [("K8S_POD_NAMESPACE", known[0]), ("K8S_POD_NAME", known[1]),
                        ("K8S_POD_INFRA_CONTAINER_ID", known[2]), ("K8S_POD_UID", known[3])] {
                        if !v.is_empty() && !pods.extra.contains_key(k) {
                            prop_assert_eq!(got.get(k), Some(v));
                        }
                    }
                    for (k, v) in &pods.extra {
                        prop_assert_eq!(got.get(k), Some(v));
                    }
                }
                Err(_) => prop_assert!(!ok),
            }
            // Merges: identity with an empty side, idempotent, self wins.
            prop_assert_eq!(pods.merge_with_fallback(&PodArgs::default()), pods.clone());
            prop_assert_eq!(PodArgs::default().merge_with_fallback(&pods), pods.clone());
            prop_assert_eq!(pods.merge_with_fallback(&pods), pods.clone());
            let m = pods.merge_with_fallback(&fallback);
            prop_assert_eq!(&m.pod_name, if pods.pod_name.is_empty() { &fallback.pod_name } else { &pods.pod_name });
            for (k, v) in &pods.extra {
                prop_assert_eq!(m.extra.get(k), Some(v));
            }
            // Container IDs: 64 lowercase hex, deterministic, injective on distinct seeds.
            let ids: BTreeSet<String> = seeds.iter().map(|s| derive_container_id(s)).collect();
            prop_assert_eq!(ids.len(), seeds.len());
            for id in &ids {
                prop_assert_eq!(id.len(), 64);
                prop_assert!(id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            }
            let s = seeds.iter().next().unwrap();
            prop_assert_eq!(derive_sandbox_container_id(s, attempt), derive_sandbox_container_id(s, attempt));
            prop_assert_ne!(derive_sandbox_container_id(s, attempt), derive_sandbox_container_id(s, attempt.wrapping_add(1)));
        }

        #[test]
        fn proptest_result_ip_extraction_never_panics(result in cni_result(), ifname in "eth0|net1|", v6 in any::<bool>()) {
            let ips = result.sandbox_ips(&ifname);
            let unique: BTreeSet<_> = ips.iter().collect();
            prop_assert_eq!(unique.len(), ips.len());
            for ip in &ips {
                prop_assert!(result.ips.iter().any(|c| c.ip_addr() == Some(*ip)));
            }
            let pod = result.pod_ips(&ifname, v6);
            prop_assert!(pod.len() <= 2 && pod.iter().all(|p| ips.contains(p)));
            if pod.len() == 2 {
                prop_assert_eq!(pod[0].is_ipv6(), v6);
            }
            let ser = serde_json::to_string(&result).unwrap();
            prop_assert_eq!(serde_json::from_str::<CniResult>(&ser).ok(), Some(result));
        }
    }

    proptest! {
        // Every case fsyncs several files: run an eighth of the configured cases.
        #![proptest_config(cfg(8))]

        #[test]
        fn proptest_journal_protocol_round_trips_on_disk(
            records in prop::collection::vec((safe_network_name(), tuple(), pod_args()), 1..4),
            result in cni_result(),
            corrupt in prop::option::of(bytes_vec(48)),
        ) {
            let dir = TempDir::new();
            let j = ResultJournal::new(&dir.0);
            let mut written = Vec::new();
            for (name, (_, cid, ifname), pods) in &records {
                let cfg = simple_config(name);
                let att = Attachment::new(cid.clone(), "/var/run/netns/x").with_ifname(ifname.clone()).with_pod_args(pods.clone());
                let e = JournalEntry::new_pending(&cfg, &att);
                let path = j.write_pending(&e).unwrap();
                prop_assert_eq!(path.parent(), Some(dir.0.as_path()));
                prop_assert_eq!(j.load_pending(name, cid, ifname).unwrap(), Some(e.clone()));
                written.push((name.clone(), cid.clone(), ifname.clone(), e));
            }
            if let Some(junk) = &corrupt {
                // A torn/corrupt record must never crash a scan.
                std::fs::write(dir.0.join("torn.rkcni.pending"), junk).unwrap();
            }
            // Distinct tuples are distinct records (last write per tuple wins).
            let mut by_key = BTreeMap::new();
            for (n, c, i, e) in &written {
                by_key.insert((n.clone(), c.clone(), i.clone()), e.clone());
            }
            match j.list_pending() {
                Ok(listed) => prop_assert_eq!(listed.len(), by_key.len()),
                Err(_) => prop_assert!(corrupt.is_some()),
            }
            drop(std::fs::remove_file(dir.0.join("torn.rkcni.pending")));
            for ((n, c, i), e) in &by_key {
                let committed = j.commit(e, result.clone()).unwrap();
                prop_assert!(committed.exists());
                prop_assert_eq!(j.load_pending(n, c, i).unwrap(), None);
                let got = j.load_committed(n, c, i).unwrap().expect("committed");
                prop_assert_eq!(got.state, JournalState::Committed);
                prop_assert_eq!(got.result.as_ref(), Some(&result));
                prop_assert_eq!(got.completed_plugins, got.config_list.plugins.len());
                prop_assert_eq!(&got.config_list, &e.config_list);
                j.write_deleting(&got).unwrap();
                prop_assert_eq!(j.load_deleting(n, c, i).unwrap().map(|d| d.state), Some(JournalState::Deleting));
            }
            let names: BTreeSet<&String> = by_key.keys().map(|k| &k.0).collect();
            for name in names {
                let listed = j.list_committed_for_network(name).unwrap();
                prop_assert_eq!(listed.len(), by_key.keys().filter(|k| &k.0 == name).count());
                prop_assert!(listed.iter().all(|e| &e.network_name == name));
            }
            prop_assert_eq!(j.list_deleting().unwrap().len(), by_key.len());
            for (n, c, i) in by_key.keys() {
                j.remove_deleting(n, c, i).unwrap();
                j.remove_committed(n, c, i).unwrap();
                j.remove_pending(n, c, i).unwrap();
            }
            prop_assert!(j.list_deleting().unwrap().is_empty() && j.list_pending().unwrap().is_empty());
        }
    }
}
