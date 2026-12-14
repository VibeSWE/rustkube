//! Consolidated integration & wire-format verification suite for `rk-proxy-nft`.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use rk_api_core::{ClientIPConfig, Service, ServicePort, ServiceSpec, SessionAffinityConfig};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_proxy_model::{LABEL_SERVICE_NAME, Protocol, ProxyConfig, ProxyState, diff};
use rk_proxy_nft::{
    ApplyKind, BatchAckOutcome, BatchReplyFilter, CtEntry, CtTuple, ERRNO_EBUSY, ERRNO_EEXIST,
    ERRNO_EINVAL, ERRNO_ENOENT, FakeNftBackend, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
    NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END,
    NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFT_MSG_GETGEN, NFT_MSG_NEWGEN, NFT_MSG_NEWTABLE,
    NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, NLMSG_HDRLEN, NftBatch, NftError, NftErrorKind, NftOp,
    PRIO_DSTNAT, PRIO_FILTER, PRIO_MANGLE_FORWARD, PRIO_SRCNAT, ProxyNftApplier,
    RUSTKUBE_MASQ_MARK, RUSTKUBE_MASQ_MASK, RUSTKUBE_TABLE, SET_HAIRPIN_V4, SET_NODEPORT_VMAP_V4,
    SET_SVC_DNAT_SINGLE_V4, SET_SVC_REJECT_V4, SET_SVC_VMAP_V4, TAILSCALE_BYPASS_MARK,
    TAILSCALE_RESERVED_MASK, TAILSCALE_SUBNET_MARK, align4, decode_batch_headers,
    encode_endpoint_v4, encode_getgen_request, encode_hairpin_v4, encode_ifname16,
    encode_svc_key_v4, nft_bitwise_and_params, nft_bitwise_or_params, nft_msg_type, nla_iter,
    parse_batch_ack, parse_batch_commit_reply, parse_genid_reply, parse_genid_reply_for_pid,
};

/// R5 P1-2: a restarted (or same-owner restoring) applier must adopt the
/// owner marker of the live table it resumes — any other pre-existing table
/// is refused as foreign.
#[allow(clippy::panic)]
fn adopt_live_marker<B: rk_proxy_nft::NftBackend>(
    applier: ProxyNftApplier<B>,
    live: &FakeNftBackend,
) -> ProxyNftApplier<B> {
    match rk_proxy_nft::NftBackend::probe_table_owner(live, applier.table_name())
        .expect("probe live table")
    {
        rk_proxy_nft::TableOwnerProbe::Present { userdata: Some(m) } => applier
            .with_owner_marker(m)
            .expect("adopt live owner marker"),
        other => panic!("no owner-marked live table to resume: {other:?}"),
    }
}

fn build_nlmsg_error(seq: u32, errno: i32) -> Vec<u8> {
    build_nlmsg_error_pid(seq, 0, errno)
}

fn build_nlmsg_error_pid(seq: u32, pid: u32, errno: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&36u32.to_ne_bytes());
    out.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    out.extend_from_slice(&0u16.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&pid.to_ne_bytes());
    out.extend_from_slice(&errno.to_ne_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out
}

fn build_newgen_reply(seq: u32, pid: u32, genid: u32) -> Vec<u8> {
    let mut reply = Vec::with_capacity(28);
    reply.extend_from_slice(&28u32.to_ne_bytes());
    reply.extend_from_slice(&nft_msg_type(NFT_MSG_NEWGEN).to_ne_bytes());
    reply.extend_from_slice(&0u16.to_ne_bytes());
    reply.extend_from_slice(&seq.to_ne_bytes());
    reply.extend_from_slice(&pid.to_ne_bytes());
    reply.extend_from_slice(&[0u8, 0, 0, 0]); // nfgenmsg
    reply.extend_from_slice(&8u16.to_ne_bytes()); // nla_len
    reply.extend_from_slice(&1u16.to_ne_bytes()); // NFTA_GEN_ID
    reply.extend_from_slice(&genid.to_be_bytes());
    reply
}

#[test]
fn netlink_batch_wire_format_and_headers_are_byte_exact() {
    let mut batch = NftBatch::with_expected_genid(Some(42));
    batch
        .add_table(NFPROTO_INET, RUSTKUBE_TABLE)
        .expect("add_table");
    assert_eq!(batch.len(), 1);
    let finalized = batch.finalize().expect("finalize");
    let headers = decode_batch_headers(&finalized.wire).expect("decode headers");

    assert_eq!(headers.len(), 3);
    // Frame 0: NFNL_MSG_BATCH_BEGIN (no ACK; includes 8B NFNL_BATCH_GENID attr => 28B total)
    assert_eq!(headers[0].msg_type, NFNL_MSG_BATCH_BEGIN);
    assert_eq!(headers[0].flags & NLM_F_ACK, 0);
    assert_eq!(headers[0].seq, finalized.begin_seq);
    assert_eq!(headers[0].len, 28);

    // Frame 1: NFT_MSG_NEWTABLE (no ACK)
    assert_eq!(headers[1].msg_type, nft_msg_type(NFT_MSG_NEWTABLE));
    assert_eq!(headers[1].flags & NLM_F_ACK, 0);

    // Frame 2: NFNL_MSG_BATCH_END (NLM_F_REQUEST only; NLM_F_ACK omitted so Linux < 6.10
    // and >= 6.10 behave uniformly, with commit confirmed via trailing NFT_MSG_GETGEN).
    assert_eq!(headers[2].msg_type, NFNL_MSG_BATCH_END);
    assert_eq!(headers[2].flags, NLM_F_REQUEST);
    assert_eq!(headers[2].flags & NLM_F_ACK, 0);
    assert_eq!(headers[2].seq, finalized.end_seq);
    assert_eq!(headers[2].len, 20);

    // Cross-checked concat key/value bytes matching Linux 7.0 `nft --debug=netlink`.
    assert_eq!(
        encode_svc_key_v4(Ipv4Addr::new(10, 96, 0, 10), Protocol::Tcp, 80),
        [10, 96, 0, 10, 6, 0, 0, 0, 0, 80, 0, 0]
    );
    assert_eq!(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 0, 10), 8080),
        [10, 244, 0, 10, 0x1f, 0x90, 0, 0]
    );
    assert_eq!(
        encode_hairpin_v4(Ipv4Addr::new(10, 244, 0, 10)),
        [10, 244, 0, 10, 10, 244, 0, 10]
    );

    // GETGEN wire encoding & NEWGEN parsing.
    let (getgen_wire, seq) = encode_getgen_request().expect("getgen");
    let getgen_hdrs = decode_batch_headers(&getgen_wire).expect("decode getgen");
    assert_eq!(getgen_hdrs.len(), 1);
    assert_eq!(getgen_hdrs[0].msg_type, nft_msg_type(NFT_MSG_GETGEN));
    assert_eq!(getgen_hdrs[0].seq, seq);

    let mut reply = Vec::new();
    reply.extend_from_slice(&28u32.to_ne_bytes());
    reply.extend_from_slice(&nft_msg_type(NFT_MSG_NEWGEN).to_ne_bytes());
    reply.extend_from_slice(&0u16.to_ne_bytes());
    reply.extend_from_slice(&seq.to_ne_bytes());
    reply.extend_from_slice(&0u32.to_ne_bytes());
    reply.extend_from_slice(&[0u8, 0, 0, 0]); // nfgenmsg
    reply.extend_from_slice(&8u16.to_ne_bytes()); // nla_len
    reply.extend_from_slice(&1u16.to_ne_bytes()); // NFTA_GEN_ID
    reply.extend_from_slice(&77u32.to_be_bytes());
    assert_eq!(
        parse_genid_reply(&reply, seq).expect("parse genid"),
        Some(77)
    );
}

#[test]
fn nlmsg_ack_and_abort_handling_and_tailscale_non_overlap() {
    // 1. Complete batch ACK (errno == 0 on end_seq).
    let ok_ack = build_nlmsg_error(102, 0);
    let mut first_err = None;
    assert_eq!(
        parse_batch_ack(&ok_ack, 100, 102, &[], &mut first_err).expect("parse ok"),
        BatchAckOutcome::Complete
    );
    assert!(first_err.is_none());

    // 2. Aborted batch (ENOENT = -2 on inner op, no BATCH_END ACK).
    let labels = vec![(
        101,
        "DELSETELEM rustkube_proxy.svc_dnat_single_v4".to_owned(),
    )];
    let abort_msg = build_nlmsg_error(101, -ERRNO_ENOENT);
    let mut abort_err = None;
    assert_eq!(
        parse_batch_ack(&abort_msg, 100, 102, &labels, &mut abort_err).expect("parse abort"),
        BatchAckOutcome::Aborted
    );
    let err = abort_err.expect("captured ENOENT");
    assert!(err.is_desync());
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );
    assert!(err.context().contains("DELSETELEM"));

    // 3. Truncated NLMSG_ERROR fails closed.
    let mut trunc = Vec::new();
    trunc.extend_from_slice(&20u32.to_ne_bytes());
    trunc.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    trunc.extend_from_slice(&0u16.to_ne_bytes());
    trunc.extend_from_slice(&102u32.to_ne_bytes());
    trunc.extend_from_slice(&0u32.to_ne_bytes());
    trunc.extend_from_slice(&0i32.to_ne_bytes());
    assert!(parse_batch_ack(&trunc, 100, 102, &[], &mut None).is_err());

    // 4. Tailscale fwmark non-overlap & bitwise RMW proofs.
    assert_eq!(RUSTKUBE_MASQ_MASK & TAILSCALE_RESERVED_MASK, 0);
    let (or_m, or_x) = nft_bitwise_or_params(RUSTKUBE_MASQ_MARK);
    let (and_m, and_x) = nft_bitwise_and_params(RUSTKUBE_MASQ_MASK);
    for ts_bits in [
        0u32,
        TAILSCALE_SUBNET_MARK,
        TAILSCALE_BYPASS_MARK,
        TAILSCALE_SUBNET_MARK | TAILSCALE_BYPASS_MARK,
    ] {
        let marked = (ts_bits & or_m) ^ or_x;
        assert_eq!(marked & TAILSCALE_RESERVED_MASK, ts_bits);
        assert_eq!((marked & and_m) ^ and_x, RUSTKUBE_MASQ_MARK);
    }

    assert_eq!(encode_ifname16("tailscale0").expect("ifname").len(), 16);
    assert!(encode_ifname16("").is_err());
    assert!(encode_ifname16("bad/iface").is_err());
    assert!(encode_ifname16("1234567890123456").is_err());
    assert_eq!(align4(NLMSG_HDRLEN + 1), NLMSG_HDRLEN + 4);
}

#[test]
fn e1_parse_batch_commit_reply_handles_lt_6_10_ge_6_10_errors_wrapping_and_pid() {
    let filter = BatchReplyFilter {
        begin_seq: 100,
        end_seq: 102,
        gen_seq: 103,
        expected_pid: Some(5555),
    };
    let labels = vec![(101, "NEWSET rustkube_proxy.svc_vmap_v4".to_owned())];

    // 1. Kernel < 6.10 success: ONLY `NFT_MSG_NEWGEN(gen_seq)` arrives.
    let mut err = None;
    let newgen = build_newgen_reply(103, 5555, 42);
    assert!(
        parse_batch_commit_reply(&newgen, filter, &labels, &mut err).expect("lt 6.10 newgen"),
        "NFT_MSG_NEWGEN completes batch"
    );
    assert!(err.is_none());

    // 2. Kernel >= 6.10: `NLMSG_ERROR(0, end_seq)` does NOT complete early; waits for NEWGEN.
    let mut err = None;
    let end_ack = build_nlmsg_error_pid(102, 5555, 0);
    assert!(
        !parse_batch_commit_reply(&end_ack, filter, &labels, &mut err).expect("end ack pending"),
        "BATCH_END ACK alone must stay pending until NEWGEN arrives"
    );
    assert!(err.is_none());
    assert!(
        parse_batch_commit_reply(&newgen, filter, &labels, &mut err).expect("trailing newgen"),
        "trailing NEWGEN completes batch"
    );
    assert!(err.is_none());

    // 3. Inner batch error arrives before `NFT_MSG_NEWGEN` (split buffers): must stay pending
    //    until NEWGEN is drained, then report the inner error with label.
    let mut err = None;
    let inner_eexist = build_nlmsg_error_pid(101, 5555, -ERRNO_EEXIST);
    assert!(
        !parse_batch_commit_reply(&inner_eexist, filter, &labels, &mut err)
            .expect("inner err pending"),
        "inner error alone must not complete before NEWGEN is drained"
    );
    assert!(err.is_some());
    assert!(
        parse_batch_commit_reply(&newgen, filter, &labels, &mut err).expect("newgen drains"),
        "NEWGEN completes after inner error"
    );
    let captured = err.expect("captured EEXIST");
    assert_eq!(
        captured.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EEXIST
        }
    );
    assert!(captured.context().contains("NEWSET"));

    // 4. Coalesced inner error + `NFT_MSG_NEWGEN` in one buffer.
    let mut coalesced = inner_eexist;
    coalesced.extend_from_slice(&newgen);
    let mut err = None;
    assert!(parse_batch_commit_reply(&coalesced, filter, &labels, &mut err).expect("coalesced"));
    assert_eq!(
        err.expect("coalesced EEXIST").kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EEXIST
        }
    );

    // 5. Mismatched `nlmsg_pid` frames (both error and NEWGEN) are ignored.
    let mut err = None;
    let wrong_pid_err = build_nlmsg_error_pid(101, 9999, -ERRNO_ENOENT);
    let wrong_pid_gen = build_newgen_reply(103, 9999, 77);
    let mut wrong_pid_buf = wrong_pid_err;
    wrong_pid_buf.extend_from_slice(&wrong_pid_gen);
    assert!(
        !parse_batch_commit_reply(&wrong_pid_buf, filter, &labels, &mut err)
            .expect("wrong pid ignored")
    );
    assert!(err.is_none());

    // 6. Wrapping sequence numbers across `u32::MAX`.
    let wrap_filter = BatchReplyFilter {
        begin_seq: u32::MAX - 1,
        end_seq: 0,
        gen_seq: 1,
        expected_pid: Some(42),
    };
    let wrap_labels = vec![(u32::MAX, "DELTABLE rustkube_proxy".to_owned())];
    let mut wrap_buf = build_nlmsg_error_pid(u32::MAX, 42, -ERRNO_ENOENT);
    wrap_buf.extend_from_slice(&build_newgen_reply(1, 42, 88));
    let mut wrap_err = None;
    assert!(
        parse_batch_commit_reply(&wrap_buf, wrap_filter, &wrap_labels, &mut wrap_err)
            .expect("wrap")
    );
    let wrap_err = wrap_err.expect("captured wrapped ENOENT");
    assert_eq!(
        wrap_err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );
    assert!(wrap_err.context().contains("DELTABLE"));

    // 7. Malformed `NFT_MSG_NEWGEN` missing `NFTA_GEN_ID` fails closed.
    let mut bad_newgen = Vec::with_capacity(20);
    bad_newgen.extend_from_slice(&20u32.to_ne_bytes());
    bad_newgen.extend_from_slice(&nft_msg_type(NFT_MSG_NEWGEN).to_ne_bytes());
    bad_newgen.extend_from_slice(&0u16.to_ne_bytes());
    bad_newgen.extend_from_slice(&103u32.to_ne_bytes());
    bad_newgen.extend_from_slice(&5555u32.to_ne_bytes());
    bad_newgen.extend_from_slice(&[0u8; 4]); // nfgenmsg only, missing NFTA_GEN_ID
    assert!(parse_batch_commit_reply(&bad_newgen, filter, &labels, &mut None).is_err());
}

/// Astra R2 wire case A: the fence `NFT_MSG_GETGEN` carries no `NLM_F_ACK`, so a
/// zero-errno `NLMSG_ERROR` for `gen_seq` is absorbed — it never completes the
/// commit ahead of a batch error or the real `NFT_MSG_NEWGEN`.
#[test]
fn r2_parse_batch_commit_reply_zero_errno_ack_for_gen_seq_never_completes_fence() {
    let filter = BatchReplyFilter {
        begin_seq: 200,
        end_seq: 202,
        gen_seq: 203,
        expected_pid: Some(77),
    };
    let labels = vec![(201, "NEWTABLE rustkube_proxy".to_owned())];
    let zero_ack_gen = build_nlmsg_error_pid(203, 77, 0);
    let inner_enoent = build_nlmsg_error_pid(201, 77, -ERRNO_ENOENT);
    let newgen = build_newgen_reply(203, 77, 9);

    // 1. Split: zero ACK(gen_seq) -> pending; batch error -> pending; NEWGEN -> done.
    let mut err = None;
    assert!(
        !parse_batch_commit_reply(&zero_ack_gen, filter, &labels, &mut err).expect("zero ack"),
        "zero-errno NLMSG_ERROR for gen_seq must not complete the fence"
    );
    assert!(err.is_none());
    assert!(
        !parse_batch_commit_reply(&inner_enoent, filter, &labels, &mut err).expect("inner err"),
        "batch error alone keeps waiting for NEWGEN"
    );
    assert!(parse_batch_commit_reply(&newgen, filter, &labels, &mut err).expect("newgen"));
    assert_eq!(
        err.expect("batch error preserved").kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );

    // 2. Coalesced in ONE datagram: zero ACK(gen_seq) + batch error + NEWGEN.
    let mut coalesced = zero_ack_gen;
    coalesced.extend_from_slice(&inner_enoent);
    coalesced.extend_from_slice(&newgen);
    let mut err = None;
    assert!(parse_batch_commit_reply(&coalesced, filter, &labels, &mut err).expect("coalesced"));
    assert_eq!(
        err.expect("coalesced batch error").kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );

    // 3. A NON-ZERO `NLMSG_ERROR` for gen_seq still terminates the fence (ambiguous).
    let mut err = None;
    let failing_gen = build_nlmsg_error_pid(203, 77, -ERRNO_EINVAL);
    assert!(parse_batch_commit_reply(&failing_gen, filter, &labels, &mut err).expect("fence err"));
    assert!(err.expect("fence error").is_ambiguous_commit());
}

#[test]
fn bootstrap_tailscale_priorities_incremental_diff_and_desync_recovery() {
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))];
    let svc_single = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "api".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.10".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_sticky_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "sticky".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.0.20".to_owned(),
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: Some(Box::new(SessionAffinityConfig {
                client_ip: Some(Box::new(ClientIPConfig {
                    timeout_seconds: Some(1800),
                })),
            })),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_080,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_zero = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "empty".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            cluster_ip: "10.96.0.99".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |svc: &str, ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc.to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("{svc}-eps"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[svc_single.clone(), svc_sticky_np.clone(), svc_zero.clone()],
        &[
            make_eps("api", &["10.244.1.2"]),
            make_eps("sticky", &["10.244.2.2", "10.244.2.3"]),
        ],
    );
    let rep1 = applier.sync_full(&st1).expect("sync_full");
    assert_eq!(rep1.kind, ApplyKind::FullSync);

    // Verify dedicated `inet rustkube_proxy` table & Tailscale-safe base-chain priorities!
    let snap = applier.backend().state_snapshot();
    let tbl = snap
        .tables
        .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
        .expect("inet rustkube_proxy table");
    assert_eq!(
        tbl.chains["mangle_forward"]
            .hook
            .as_ref()
            .map(|h| (h.hooknum, h.priority)),
        Some((NF_INET_FORWARD, PRIO_MANGLE_FORWARD))
    );
    assert_eq!(
        tbl.chains["prerouting"]
            .hook
            .as_ref()
            .map(|h| (h.hooknum, h.priority)),
        Some((NF_INET_PRE_ROUTING, PRIO_DSTNAT))
    );
    assert_eq!(
        tbl.chains["output"]
            .hook
            .as_ref()
            .map(|h| (h.hooknum, h.priority)),
        Some((NF_INET_LOCAL_OUT, PRIO_DSTNAT))
    );
    assert_eq!(
        tbl.chains["filter_prerouting"]
            .hook
            .as_ref()
            .map(|h| (h.hooknum, h.priority)),
        Some((NF_INET_PRE_ROUTING, PRIO_FILTER))
    );
    assert_eq!(
        tbl.chains["postrouting"]
            .hook
            .as_ref()
            .map(|h| (h.hooknum, h.priority)),
        Some((NF_INET_POST_ROUTING, PRIO_SRCNAT))
    );
    // Single-backend VIP uses fast-path map, sticky uses vmap + timeout map, empty uses reject set.
    assert_eq!(tbl.sets[SET_SVC_DNAT_SINGLE_V4].elements.len(), 1);
    assert_eq!(tbl.sets[SET_SVC_VMAP_V4].elements.len(), 1);
    assert_eq!(tbl.sets[SET_NODEPORT_VMAP_V4].elements.len(), 1);
    assert_eq!(tbl.sets[SET_SVC_REJECT_V4].elements.len(), 1);
    assert_eq!(tbl.sets[SET_HAIRPIN_V4].elements.len(), 3);
    assert!(
        tbl.sets
            .values()
            .any(|s| s.spec.timeout_ms == Some(1_800_000)),
        "sessionAffinity: ClientIP must create timeout set with 1800s = 1_800_000ms"
    );

    // Mutate ONLY `api`'s single backend -> incremental update touches ONLY `svc_dnat_single_v4` + `hairpin_v4`!
    let st2 = ProxyState::from_snapshots(
        &cfg,
        &[svc_single.clone(), svc_sticky_np.clone(), svc_zero.clone()],
        &[
            make_eps("api", &["10.244.1.9"]),
            make_eps("sticky", &["10.244.2.2", "10.244.2.3"]),
        ],
    );
    let d12 = diff(&st1, &st2);
    let rep2 = applier.apply_diff(&d12, &st2).expect("apply_diff");
    assert_eq!(rep2.kind, ApplyKind::Incremental);
    assert!(
        rep2.commit.ops <= 4,
        "single-backend swap must emit <= 4 netlink ops (got {})",
        rep2.commit.ops
    );
    let last = applier.backend().last_batch().expect("last batch");
    assert!(
        !last
            .transaction
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::DeleteTable { .. })),
        "incremental diff must NEVER flush/delete table"
    );

    // Generation-ID conflict (EBUSY) is automatically retried cleanly!
    applier
        .backend()
        .inject_error(NftError::kernel(ERRNO_EBUSY, "genid", "busy"));
    let st3 = ProxyState::from_snapshots(
        &cfg,
        &[svc_single.clone(), svc_sticky_np.clone(), svc_zero.clone()],
        &[
            make_eps("api", &["10.244.1.10"]),
            make_eps("sticky", &["10.244.2.2", "10.244.2.3"]),
        ],
    );
    let rep3 = applier
        .apply_diff(&diff(&st2, &st3), &st3)
        .expect("genid retry succeeds");
    assert_eq!(rep3.kind, ApplyKind::Incremental);
    assert_eq!(rep3.commit.retries, 1);

    // Simulate external out-of-band table deletion -> incremental batch hits ENOENT and
    // automatically recovers via `FullResyncFallback`!
    applier
        .backend()
        .simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
    let st4 = ProxyState::from_snapshots(
        &cfg,
        &[svc_single, svc_sticky_np, svc_zero],
        &[
            make_eps("api", &["10.244.1.11"]),
            make_eps("sticky", &["10.244.2.2", "10.244.2.3"]),
        ],
    );
    let rep4 = applier
        .apply_diff(&diff(&st3, &st4), &st4)
        .expect("desync recovery succeeds");
    assert_eq!(rep4.kind, ApplyKind::FullResyncFallback);
    assert!(
        applier
            .backend()
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
    );

    // Also verify EEXIST triggers `FullResyncFallback`.
    applier
        .backend()
        .inject_error(NftError::kernel(ERRNO_EEXIST, "NEWSET", "exists"));
    let rep5 = applier
        .apply_diff(&diff(&st4, &st1), &st1)
        .expect("EEXIST recovery succeeds");
    assert_eq!(rep5.kind, ApplyKind::FullResyncFallback);

    // Clean teardown removes ONLY our table.
    applier.teardown().expect("teardown");
    assert!(applier.backend().state_snapshot().tables.is_empty());
}

proptest! {
    #[test]
    fn wire_parsers_never_panic_on_arbitrary_bytes(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        seq in any::<u32>(),
    ) {
        let mut err = None;
        drop(parse_batch_ack(&data, seq.wrapping_sub(2), seq, &[], &mut err));
        let mut commit_err = None;
        drop(parse_batch_commit_reply(
            &data,
            BatchReplyFilter {
                begin_seq: seq.wrapping_sub(3),
                end_seq: seq.wrapping_sub(1),
                gen_seq: seq,
                expected_pid: None,
            },
            &[],
            &mut commit_err,
        ));
        drop(parse_genid_reply(&data, seq));
        drop(parse_genid_reply_for_pid(&data, seq, Some(seq)));
        drop(decode_batch_headers(&data));
        for _item in nla_iter(&data) {}
    }

    #[test]
    fn ip_and_endpoint_encoders_produce_fixed_canonical_lengths(
        a in any::<[u8; 4]>(),
        b in any::<[u8; 16]>(),
        port in 1u16..=65535u16,
    ) {
        let v4 = Ipv4Addr::from(a);
        let v6 = Ipv6Addr::from(b);
        prop_assert_eq!(encode_svc_key_v4(v4, Protocol::Tcp, port).len(), 12);
        prop_assert_eq!(encode_endpoint_v4(v4, port).len(), 8);
        prop_assert_eq!(encode_hairpin_v4(v4).len(), 8);
        prop_assert_eq!(rk_proxy_nft::encode_svc_key_v6(v6, Protocol::Udp, port).len(), 24);
        prop_assert_eq!(rk_proxy_nft::encode_endpoint_v6(v6, port).len(), 20);
        prop_assert_eq!(rk_proxy_nft::encode_hairpin_v6(v6).len(), 32);
        let _ = IpAddr::V4(v4);
    }
}

#[test]
fn p1_source_ranges_cluster_cidrs_nodeport_addrs_local_drop_and_priorities() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CHAIN_DNAT_SINGLE_V4, CHAIN_MARK_MASQ_V4, NF_DROP, NftExpr, RTN_LOCAL,
        SET_NODEPORT_ADDRS_V4, SET_NODEPORT_DROP_V4, SET_NODEPORT_REJECT_V4, SET_SVC_DROP_V4,
        SET_SVC_REJECT_V4,
    };

    // P2-4: Tailscale-disjoint NAT priorities (-110 / 110, strictly offset from -100 / 100).
    assert_eq!(PRIO_DSTNAT, -110);
    assert_eq!(PRIO_SRCNAT, 110);
    assert_ne!(PRIO_DSTNAT, -100);
    assert_ne!(PRIO_SRCNAT, 100);

    // P2-5: Verify default (empty node_port_addresses) uses endian-safe 4-byte RTN_LOCAL compare
    // AND excludes incoming `tailscale0` (`iifname != "tailscale0"`).
    {
        let backend = FakeNftBackend::new();
        let mut applier = ProxyNftApplier::new(backend).expect("applier");
        applier.bootstrap().expect("bootstrap");
        let snap = applier.backend().state_snapshot();
        let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
        let disp_nat_name = tbl.chains["prerouting"]
            .rules
            .first()
            .and_then(|r| {
                r.iter().find_map(|e| match e {
                    NftExpr::ImmediateVerdict { chain: Some(c), .. } => Some(c.clone()),
                    _ => None,
                })
            })
            .expect("prerouting must jump to active disp_nat chain");
        let disp_nat = &tbl.chains[&disp_nat_name].rules;
        let np_rule = disp_nat
            .iter()
            .find(|r| {
                r.iter().any(
                    |e| matches!(e, NftExpr::Lookup { set, .. } if set == SET_NODEPORT_VMAP_V4),
                )
            })
            .expect("nodeport v4 rule");
        let rtn_local_4b = u32::from(RTN_LOCAL).to_ne_bytes().to_vec();
        assert!(
            np_rule
                .iter()
                .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == rtn_local_4b)),
            "FIB RTN_LOCAL comparison must be 4-byte host-order u32"
        );
        let ts_ifname = encode_ifname16("tailscale0").expect("ifname");
        assert!(
            np_rule
                .iter()
                .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == ts_ifname)),
            "NodePort match must exclude incoming tailscale0 interface"
        );
    }

    // P1-1 + P1-4 + P1-5 + P1-6: Configure cluster_cidrs + node_port_addresses (including a CGNAT IP to filter).
    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];
    cfg.node_port_addresses = vec![
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10)), // Tailscale CGNAT must be excluded!
    ];

    let mut lb_multi_cidr = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "lb-fw".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.10.1".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            load_balancer_source_ranges: vec![
                "198.51.100.0/24".to_owned(),
                "203.0.113.0/24".to_owned(),
            ],
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_080,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    lb_multi_cidr.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "198.51.100.20".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    // Local pod on node-a AND remote pod on node-b -> externalTrafficPolicy: Local has BOTH
    // internal (2 pods) and external (1 local pod) chains!
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), "lb-fw".to_owned());
    let eps = EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "lb-fw-eps".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }]),
        endpoints: Some(vec![
            Endpoint {
                addresses: Some(vec!["10.244.1.2".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.2.2".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            },
        ]),
        ..EndpointSlice::default()
    };

    let state = ProxyState::from_snapshots(&cfg, &[lb_multi_cidr.clone()], &[eps]);
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&state).expect("sync_full");

    let snap = applier.backend().state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];

    // P1-4: mark_masq_v4 skips 10.244.0.0/16 before setting 0x4000; dnat_single_v4 jumps to it!
    let mark_rules = &tbl.chains[CHAIN_MARK_MASQ_V4].rules;
    assert_eq!(mark_rules.len(), 2);
    assert!(
        mark_rules[0]
            .iter()
            .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == [10, 244, 0, 0]))
    );
    let single_rules = &tbl.chains[CHAIN_DNAT_SINGLE_V4].rules;
    assert!(single_rules[0].iter().any(
        |e| matches!(e, NftExpr::ImmediateVerdict { chain: Some(c), .. } if c == CHAIN_MARK_MASQ_V4)
    ));

    // P1-5: nodeport_addrs_v4 contains ONLY 192.168.1.10 (NOT 100.64.1.10), and active disp_nat uses it!
    let np_addrs = &tbl.sets[SET_NODEPORT_ADDRS_V4].elements;
    assert_eq!(np_addrs.len(), 1);
    assert!(np_addrs.contains_key(&vec![192, 168, 1, 10]));
    let disp_nat_name = tbl.chains["prerouting"]
        .rules
        .first()
        .and_then(|r| {
            r.iter().find_map(|e| match e {
                NftExpr::ImmediateVerdict { chain: Some(c), .. } => Some(c.clone()),
                _ => None,
            })
        })
        .expect("prerouting must jump to disp_nat");
    let np_rule = tbl.chains[&disp_nat_name]
        .rules
        .iter()
        .find(|r| {
            r.iter()
                .any(|e| matches!(e, NftExpr::Lookup { set, .. } if set == SET_NODEPORT_VMAP_V4))
        })
        .expect("nodeport v4 rule");
    assert!(
        np_rule
            .iter()
            .any(|e| matches!(e, NftExpr::Lookup { set, .. } if set == SET_NODEPORT_ADDRS_V4)),
        "configured node_port_addresses must match @nodeport_addrs_v4 instead of fib"
    );

    // P1-1 & P1-6: LB VIP entry chain MUST be `fw_*` allowlist FIRST (for ALL sources including
    // pods!), matching BOTH source CIDRs -> `svc_*` split chain, and ending with explicit NF_DROP!
    let lb_key = encode_svc_key_v4(Ipv4Addr::new(198, 51, 100, 20), Protocol::Tcp, 80).to_vec();
    let lb_chain_name = match tbl.sets[SET_SVC_VMAP_V4].elements.get(&lb_key) {
        Some(rk_proxy_nft::SetElemData::Verdict { chain: Some(c), .. }) => c.clone(),
        other => panic!("expected vmap goto chain for LB VIP, got {other:?}"),
    };
    assert!(
        lb_chain_name.starts_with("fw_"),
        "LB VIP with loadBalancerSourceRanges must enter fw_* allowlist chain FIRST (got {lb_chain_name})"
    );
    let fw_rules = &tbl.chains[&lb_chain_name].rules;
    // Rules 0 & 1: both source_ranges CIDRs -> goto svc_* split chain
    let split_targets: Vec<String> = fw_rules
        .iter()
        .filter_map(|r| {
            r.iter().find_map(|e| match e {
                NftExpr::ImmediateVerdict { chain: Some(c), .. } if c.starts_with("svc_") => {
                    Some(c.clone())
                }
                _ => None,
            })
        })
        .collect();
    assert_eq!(
        split_targets.len(),
        2,
        "must allow union of both loadBalancerSourceRanges CIDRs"
    );
    // Final rule in fw_*: unconditional NF_DROP!
    assert!(
        fw_rules.last().expect("last rule").iter().any(
            |e| matches!(e, NftExpr::ImmediateVerdict { code, chain: None } if *code == NF_DROP)
        ),
        "unmatched loadBalancerSourceRanges must explicitly DROP"
    );
    // Split chain (`svc_*`): routes cluster_cidrs and host-local -> cls_*, external -> ext_*!
    let split_rules = &tbl.chains[&split_targets[0]].rules;
    assert!(
        split_rules[0]
            .iter()
            .any(|e| matches!(e, NftExpr::ImmediateVerdict { chain: Some(c), .. } if c.starts_with("cls_"))),
        "in-cluster pod traffic to Local LB VIP must jump to cluster endpoints chain"
    );
    assert!(
        split_rules
            .last()
            .expect("last split rule")
            .iter()
            .any(|e| matches!(e, NftExpr::ImmediateVerdict { chain: Some(c), .. } if c.starts_with("ext_"))),
        "external allowed traffic to Local LB VIP must jump to local ext_* chain"
    );

    // P1-6: Empty external Local without cluster_cidrs -> DROP set (NOT reject set!).
    let cfg_no_cidrs = ProxyConfig::for_node("node-a");
    let st_empty_local = ProxyState::from_snapshots(&cfg_no_cidrs, &[lb_multi_cidr], &[]);
    applier
        .sync_full(&st_empty_local)
        .expect("sync empty local");
    let snap2 = applier.backend().state_snapshot();
    let tbl2 = &snap2.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let drop_v4 = applier.active_set_name(SET_SVC_DROP_V4);
    let reject_v4 = applier.active_set_name(SET_SVC_REJECT_V4);
    let np_drop_v4 = applier.active_set_name(SET_NODEPORT_DROP_V4);
    let np_reject_v4 = applier.active_set_name(SET_NODEPORT_REJECT_V4);
    assert!(
        tbl2.sets[&drop_v4].elements.contains_key(&lb_key),
        "empty external Local LB VIP must go to svc_drop_v4, NOT svc_reject_v4"
    );
    assert!(!tbl2.sets[&reject_v4].elements.contains_key(&lb_key));
    assert_eq!(tbl2.sets[&np_drop_v4].elements.len(), 1);
    assert_eq!(tbl2.sets[&np_reject_v4].elements.len(), 0);
}

#[test]
fn p1_chunked_4096_elements_and_staged_complete_batch_splitting() {
    use rk_proxy_nft::{
        DEFAULT_MAX_NETLINK_DATAGRAM_BYTES, NFT_MSG_NEWSETELEM, NftTransaction, SetElem,
        SetElemData, split_transaction_into_batches,
    };

    let mut elems = Vec::with_capacity(4096);
    for idx in 0u32..4096 {
        let ip = Ipv4Addr::new(
            10,
            244,
            u8::try_from((idx >> 8) & 0xff).expect("b2"),
            u8::try_from(idx & 0xff).expect("b3"),
        );
        elems.push(SetElem {
            key: idx.to_ne_bytes().to_vec(),
            data: SetElemData::Value(encode_endpoint_v4(ip, 8080).to_vec()),
        });
    }

    let mut txn = NftTransaction::new();
    txn.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: RUSTKUBE_TABLE.to_owned(),
        set: "ep_big".to_owned(),
        elems,
    });

    // Single-batch encoding chunks into >= 16 NEWSETELEM messages, each well below u16::MAX.
    let finalized = txn.encode(Some(1)).expect("encode 4096 elems");
    let headers = decode_batch_headers(&finalized.wire).expect("decode headers");
    let elem_msgs: Vec<_> = headers
        .iter()
        .filter(|h| h.msg_type == nft_msg_type(NFT_MSG_NEWSETELEM))
        .collect();
    assert!(
        elem_msgs.len() >= 16,
        "4096 elems must be chunked into >= 16 messages (got {})",
        elem_msgs.len()
    );
    for h in &elem_msgs {
        assert!(
            usize::from(u16::MAX) > h.len as usize,
            "every chunked NEWSETELEM message must stay well below u16::MAX (got {})",
            h.len
        );
    }

    // Splitting for a 32 KiB datagram limit produces multiple COMPLETE BATCH_BEGIN..BATCH_END
    // datagrams (NEVER splitting a single BATCH_BEGIN..END across send() calls!).
    let sub_batches =
        split_transaction_into_batches(&txn, 32 * 1024).expect("split into complete batches");
    assert!(sub_batches.len() >= 4);
    let mut total_elems = 0usize;
    for sub in &sub_batches {
        let enc = sub.encode(Some(1)).expect("encode sub batch");
        assert!(enc.wire.len() <= 32 * 1024);
        assert!(enc.wire.len() <= DEFAULT_MAX_NETLINK_DATAGRAM_BYTES);
        let hdrs = decode_batch_headers(&enc.wire).expect("valid batch headers");
        assert_eq!(hdrs.first().map(|h| h.msg_type), Some(NFNL_MSG_BATCH_BEGIN));
        assert_eq!(hdrs.last().map(|h| h.msg_type), Some(NFNL_MSG_BATCH_END));
        total_elems += sub.element_counts().0;
    }
    assert_eq!(total_elems, 4096);
}

#[test]
fn p1_ambiguous_commit_forces_full_resync_and_p1_udp_conntrack_eviction_and_p2_stable_affinity() {
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, IPCTNL_MSG_CT_DELETE, IPCTNL_MSG_CT_GET, NftExpr,
        UdpConntrackTuple, ct_entry_matches_removed, ct_msg_type, encode_ct_delete_request,
        encode_ct_dump_request,
    };

    let cleaner = FakeConntrackCleaner::new();
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend)
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone());

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))];
    let udp_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "dns-udp".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.53.1".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: Some(Box::new(SessionAffinityConfig {
                client_ip: Some(Box::new(ClientIPConfig {
                    timeout_seconds: Some(600),
                })),
            })),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_udp_eps = |eps: &[(&str, &str, i32)]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "dns-udp".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "dns-udp-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(eps.first().map_or(5353, |e| e.2)),
                app_protocol: None,
            }]),
            endpoints: Some(
                eps.iter()
                    .map(|(ip, node, _)| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some((*node).to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_udp_eps(&[("10.244.1.53", "node-a", 5353)])],
    );
    applier.sync_full(&st1).expect("sync_full");

    // P2-1: Verify stable per-Service-port affinity map `aff_<short_id>` is shared & has refresh Dynset!
    let snap1 = applier.backend().state_snapshot();
    let tbl1 = &snap1.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let aff_sets: Vec<&String> = tbl1.sets.keys().filter(|k| k.starts_with("aff_")).collect();
    assert_eq!(
        aff_sets.len(),
        1,
        "ClusterIP and NodePort of same ServicePort must share ONE stable affinity map"
    );
    let aff_name = aff_sets[0].clone();
    // Verify affinity lookup rule refreshes timeout on hit via Dynset!
    let has_refresh_rule = tbl1.chains.values().any(|ch| {
        ch.rules.iter().any(|r| {
            let has_lookup = r
                .iter()
                .any(|e| matches!(e, NftExpr::Lookup { set, .. } if set == &aff_name));
            let has_dynset = r.iter().any(|e| {
                matches!(e, NftExpr::Dynset { set, timeout_ms: Some(600_000), .. } if set == &aff_name)
            });
            has_lookup && has_dynset
        })
    });
    assert!(
        has_refresh_rule,
        "ClientIP affinity hit must refresh entry timeout via dynset"
    );

    // P2-1: Add a second endpoint -> affinity map MUST NOT be deleted or recreated!
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_udp_eps(&[
            ("10.244.1.53", "node-a", 5353),
            ("10.244.2.53", "node-b", 5353),
        ])],
    );
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("add endpoint");
    let last_ops = &applier
        .backend()
        .last_batch()
        .expect("batch")
        .transaction
        .ops;
    assert!(
        !last_ops.iter().any(|op| matches!(
            op,
            NftOp::DeleteSet { name, .. } if name == &aff_name
        )),
        "adding an endpoint must NOT destroy the stable affinity map"
    );
    assert!(cleaner.evicted().is_empty());

    // P1-8, RC16FC-07-R5-2: externalTrafficPolicy Cluster -> Local keeps the
    // flows of the still-serving remote endpoint (upstream cleanup.go:74-86
    // ignores traffic policy).
    let mut udp_local = udp_svc.clone();
    udp_local.spec.external_traffic_policy = "Local".to_owned();
    let st3 = ProxyState::from_snapshots(
        &cfg,
        &[udp_local],
        &[make_udp_eps(&[
            ("10.244.1.53", "node-a", 5353),
            ("10.244.2.53", "node-b", 5353),
        ])],
    );
    applier
        .apply_diff(&diff(&st2, &st3), &st3)
        .expect("Cluster -> Local");
    let evicted = cleaner.evicted();
    assert!(
        evicted.is_empty(),
        "Cluster -> Local keeps the serving remote endpoint's UDP flows (got {evicted:?})"
    );
    cleaner.clear();

    // P1-3: Inject AmbiguousCommit -> marks needs_full_resync = true, next apply_diff even with
    // empty diff forces FullResyncFallback!
    applier.backend().inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "nft batch recv",
        "SO_RCVTIMEO timeout after send",
    ));
    let err = applier
        .apply_diff(&diff(&st3, &st2), &st2)
        .expect_err("ambiguous error propagated");
    assert!(err.is_ambiguous_commit());
    assert!(applier.needs_full_resync());

    let empty_diff = diff(&st3, &st3);
    assert!(empty_diff.is_empty());
    let rec = applier
        .apply_diff(&empty_diff, &st3)
        .expect("full resync recovery");
    assert_eq!(rec.kind, ApplyKind::FullResyncFallback);
    assert!(!applier.needs_full_resync());

    // P1-8 wire codec check for pure-Rust ctnetlink requests and matcher.
    let (dump_wire, dump_seq) = encode_ct_dump_request(2).expect("ct dump");
    let dump_hdrs = decode_batch_headers(&dump_wire).expect("hdrs");
    assert_eq!(dump_hdrs.len(), 1);
    assert_eq!(dump_hdrs[0].msg_type, ct_msg_type(IPCTNL_MSG_CT_GET));
    assert_eq!(dump_hdrs[0].seq, dump_seq);

    let ct_entry = CtEntry {
        family: 2,
        orig: CtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 9)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 53, 1)),
            proto: 17,
            src_port: 44_444,
            dst_port: 53,
        },
        reply: CtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 9)),
            proto: 17,
            src_port: 5353,
            dst_port: 44_444,
        },
        id: Some(42),
    };
    let stale = UdpConntrackTuple {
        service_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 53, 1)),
        service_port: 53,
        backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53)),
        backend_port: 5353,
    };
    assert!(ct_entry_matches_removed(&ct_entry, &[stale]));
    let (del_wire, del_seq) = encode_ct_delete_request(&ct_entry).expect("ct delete");
    let del_hdrs = decode_batch_headers(&del_wire).expect("del hdrs");
    assert_eq!(del_hdrs.len(), 1);
    assert_eq!(del_hdrs[0].msg_type, ct_msg_type(IPCTNL_MSG_CT_DELETE));
    assert_eq!(del_hdrs[0].seq, del_seq);
}

#[test]
fn r3_p1_9_large_200_service_1000_endpoint_staged_atomic_cutover_batches() {
    let mut services = Vec::with_capacity(220);
    let mut slices = Vec::with_capacity(220);
    for i in 0u16..220 {
        let svc_name = format!("svc-{i:03}");
        let hi = u8::try_from((i / 200) + 1).expect("hi");
        let lo = u8::try_from((i % 200) + 1).expect("lo");
        services.push(Service {
            metadata: ObjectMeta {
                namespace: "scale".to_owned(),
                name: svc_name.clone(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: format!("10.96.{hi}.{lo}"),
                ports: vec![ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_int(8080),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            ..Service::default()
        });
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.clone());
        let mut endpoints = Vec::with_capacity(5);
        for ep_idx in 0u8..5 {
            endpoints.push(Endpoint {
                addresses: Some(vec![format!("10.244.{}.{lo}", ep_idx + 1 + hi * 10)]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            });
        }
        slices.push(EndpointSlice {
            metadata: ObjectMeta {
                namespace: "scale".to_owned(),
                name: format!("{svc_name}-eps"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(endpoints),
            ..EndpointSlice::default()
        });
    }

    let cfg = ProxyConfig::for_node("node-a");
    let st = ProxyState::from_snapshots(&cfg, &services, &slices);
    assert_eq!(st.service_count(), 220);

    // Enforce a strict 32 KiB per-datagram limit so a 220-service / 1,100-endpoint full sync
    // MUST split into multiple complete staged `NFNL_MSG_BATCH_BEGIN..END` datagrams!
    let max_dgram = 32 * 1024;
    let backend = FakeNftBackend::new().with_max_datagram_bytes(max_dgram);
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    let rep = applier.sync_full(&st).expect("220-service sync_full");
    assert_eq!(rep.kind, ApplyKind::FullSync);

    let history = applier.backend().history();
    assert!(
        history.len() >= 3,
        "220-service / 1,100-endpoint sync must split across >= 3 staged complete batches (got {})",
        history.len()
    );
    let mut first_cutover_idx = None;
    for (idx, rec) in history.iter().enumerate() {
        assert!(
            rec.wire.len() <= max_dgram,
            "batch {idx} wire size {} exceeds limit {max_dgram}",
            rec.wire.len()
        );
        let hdrs = decode_batch_headers(&rec.wire).expect("decode batch headers");
        assert_eq!(
            hdrs.first().map(|h| h.msg_type),
            Some(NFNL_MSG_BATCH_BEGIN),
            "batch {idx} must begin with NFNL_MSG_BATCH_BEGIN"
        );
        assert_eq!(
            hdrs.last().map(|h| h.msg_type),
            Some(NFNL_MSG_BATCH_END),
            "batch {idx} must end with NFNL_MSG_BATCH_END"
        );
        let swaps_base_hooks = rec
            .transaction
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"));
        if swaps_base_hooks && first_cutover_idx.is_none() {
            first_cutover_idx = Some(idx);
        }
    }
    let cutover_idx = first_cutover_idx.expect("cutover batch must swap base hook chains");
    assert!(
        cutover_idx > 0,
        "prepare batches must precede the atomic cutover batch"
    );

    let snap = applier.backend().state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert_eq!(
        tbl.sets[&applier.active_set_name(SET_SVC_VMAP_V4)]
            .elements
            .len(),
        220
    );
}

#[test]
fn r3_p1_1_lb_source_ranges_firewall_enforced_before_pod_cidr_shortcut() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{NF_DROP, NftExpr};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];

    let mut lb_svc = Service {
        metadata: ObjectMeta {
            namespace: "prod".to_owned(),
            name: "restricted-lb".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.20.1".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            load_balancer_source_ranges: vec!["203.0.113.0/24".to_owned()],
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_081,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    lb_svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "198.51.100.50".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), "restricted-lb".to_owned());
    let eps = EndpointSlice {
        metadata: ObjectMeta {
            namespace: "prod".to_owned(),
            name: "restricted-lb-eps".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }]),
        endpoints: Some(vec![Endpoint {
            addresses: Some(vec!["10.244.1.20".to_owned()]),
            conditions: EndpointConditions {
                ready: Some(true),
                serving: Some(true),
                terminating: Some(false),
            },
            node_name: Some("node-a".to_owned()),
            ..Endpoint::default()
        }]),
        ..EndpointSlice::default()
    };

    let st = ProxyState::from_snapshots(&cfg, &[lb_svc], &[eps]);
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st).expect("sync_full");

    let snap = applier.backend().state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let lb_key = encode_svc_key_v4(Ipv4Addr::new(198, 51, 100, 50), Protocol::Tcp, 80).to_vec();
    let entry_chain = match tbl.sets[SET_SVC_VMAP_V4].elements.get(&lb_key) {
        Some(rk_proxy_nft::SetElemData::Verdict { chain: Some(c), .. }) => c.clone(),
        other => panic!("expected vmap goto chain, got {other:?}"),
    };
    assert!(
        entry_chain.starts_with("fw_"),
        "LB VIP must dispatch into fw_* allowlist chain FIRST, got {entry_chain}"
    );
    let fw_rules = &tbl.chains[&entry_chain].rules;
    assert_eq!(fw_rules.len(), 2, "expected 1 allow CIDR rule + 1 NF_DROP");
    // Rule 0 allows ONLY 203.0.113.0/24 -> svc_* (NEVER 10.244.0.0/16!).
    assert!(
        fw_rules[0]
            .iter()
            .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == [203, 0, 113, 0])),
        "allowlist must match 203.0.113.0/24 first"
    );
    assert!(
        !fw_rules.iter().any(|r| r
            .iter()
            .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == [10, 244, 0, 0]))),
        "pod CIDR 10.244.0.0/16 must NEVER bypass loadBalancerSourceRanges in fw_*!"
    );
    // Rule 1 drops everything outside 203.0.113.0/24 (including pods in 10.244.0.0/16!).
    assert!(
        fw_rules[1].iter().any(
            |e| matches!(e, NftExpr::ImmediateVerdict { code, chain: None } if *code == NF_DROP)
        )
    );
}

#[test]
fn r3_p1_4_p1_6_external_cluster_always_masqs_and_local_plus_internal_local_routes_pods_and_host() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CHAIN_MARK_MASQ_V4, NF_DROP, NFTA_FIB_F_SADDR, NftExpr, RTN_LOCAL, encode_nodeport_key,
    };

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];

    // Service A: NodePort with externalTrafficPolicy: Cluster (2 pods) -> NodePort chain MUST
    // set masquerade mark 0x4000 unconditionally for ALL sources including pods, while ClusterIP
    // chain jumps to `mark_masq_v4` (skipping pods).
    let np_cluster = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "np-cluster".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.30.1".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_301,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    // Service B: LoadBalancer with BOTH externalTrafficPolicy: Local AND internalTrafficPolicy: Local
    // and ONLY a remote endpoint on node-b -> internal_endpoints & external_endpoints are empty,
    // YET cluster_endpoints has the remote pod so pod-to-LB AND host-local traffic STILL route to
    // cls_* while external traffic hits NF_DROP!
    let mut lb_both_local = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "lb-both-local".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.30.2".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_302,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    lb_both_local.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "198.51.100.32".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    let make_eps = |svc: &str, eps: &[(&str, &str)]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc.to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("{svc}-eps"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(
                eps.iter()
                    .map(|(ip, node)| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some((*node).to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st = ProxyState::from_snapshots(
        &cfg,
        &[np_cluster, lb_both_local],
        &[
            make_eps(
                "np-cluster",
                &[("10.244.1.1", "node-a"), ("10.244.2.1", "node-b")],
            ),
            make_eps("lb-both-local", &[("10.244.2.99", "node-b")]),
        ],
    );

    // Check model: lb-both-local has empty internal & external, non-empty cluster_endpoints!
    let lb_rule = st
        .services
        .values()
        .find(|r| r.id.name == "lb-both-local")
        .expect("lb-both-local rule");
    assert!(lb_rule.internal_endpoints.is_empty());
    assert!(lb_rule.external_endpoints.is_empty());
    assert_eq!(lb_rule.cluster_endpoints.len(), 1);

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st).expect("sync_full");
    let snap = applier.backend().state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];

    // (a) NodePort external Cluster chain MUST inline-set fwmark 0x4000 for ALL sources (NOT jump mark_masq_v4!).
    let np_key = encode_nodeport_key(Protocol::Tcp, 30_301).to_vec();
    let np_chain = match tbl.sets[SET_NODEPORT_VMAP_V4].elements.get(&np_key) {
        Some(rk_proxy_nft::SetElemData::Verdict { chain: Some(c), .. }) => c.clone(),
        other => panic!("expected NodePort vmap chain, got {other:?}"),
    };
    let np_rules = &tbl.chains[&np_chain].rules;
    assert!(
        !np_rules.iter().any(|r| r.iter().any(|e| matches!(
            e,
            NftExpr::ImmediateVerdict { chain: Some(c), .. } if c == CHAIN_MARK_MASQ_V4
        ))),
        "external Cluster NodePort must NOT skip masquerade for pod-CIDR sources"
    );
    assert!(
        np_rules.iter().any(|r| r.iter().any(|e| matches!(
            e,
            NftExpr::MetaSet { key, .. } if *key == 3 // NFT_META_MARK
        ))),
        "external Cluster NodePort must unconditionally set masquerade fwmark"
    );
    // Internal ClusterIP of np-cluster STILL uses mark_masq_v4 (skips pods)!
    let cip_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 30, 1), Protocol::Tcp, 80).to_vec();
    let cip_chain = match tbl.sets[SET_SVC_VMAP_V4].elements.get(&cip_key) {
        Some(rk_proxy_nft::SetElemData::Verdict { chain: Some(c), .. }) => c.clone(),
        other => panic!("expected ClusterIP vmap chain, got {other:?}"),
    };
    assert!(
        tbl.chains[&cip_chain]
            .rules
            .iter()
            .any(|r| r.iter().any(|e| matches!(
                e,
                NftExpr::ImmediateVerdict { chain: Some(c), .. } if c == CHAIN_MARK_MASQ_V4
            ))),
        "internal ClusterIP chain must skip masquerade for pod-CIDR sources via mark_masq_v4"
    );

    // (b) lb-both-local LB VIP routes BOTH pod CIDR (10.244.0.0/16) AND host-local (fib saddr type local)
    //     to cls_* (containing remote backend 10.244.2.99:8080), while dropping external traffic!
    let lb_key = encode_svc_key_v4(Ipv4Addr::new(198, 51, 100, 32), Protocol::Tcp, 80).to_vec();
    let lb_chain = match tbl.sets[SET_SVC_VMAP_V4].elements.get(&lb_key) {
        Some(rk_proxy_nft::SetElemData::Verdict { chain: Some(c), .. }) => c.clone(),
        other => panic!("expected LB VIP vmap chain, got {other:?}"),
    };
    let lb_rules = &tbl.chains[&lb_chain].rules;
    assert_eq!(
        lb_rules.len(),
        3,
        "expected pod-CIDR rule + fib saddr local rule + NF_DROP"
    );
    // Rule 0: 10.244.0.0/16 -> goto cls_*
    assert!(
        lb_rules[0]
            .iter()
            .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == [10, 244, 0, 0]))
    );
    let cls_target = lb_rules[0]
        .iter()
        .find_map(|e| match e {
            NftExpr::ImmediateVerdict { chain: Some(c), .. } if c.starts_with("cls_") => {
                Some(c.clone())
            }
            _ => None,
        })
        .expect("pod-to-LB must goto cls_*");
    // Rule 1: fib saddr type == RTN_LOCAL -> goto cls_*
    let rtn_local_4b = u32::from(RTN_LOCAL).to_ne_bytes().to_vec();
    assert!(
        lb_rules[1]
            .iter()
            .any(|e| matches!(e, NftExpr::Fib { flags, .. } if *flags == NFTA_FIB_F_SADDR)),
        "host-originated rule must use NFTA_FIB_F_SADDR"
    );
    assert!(
        lb_rules[1]
            .iter()
            .any(|e| matches!(e, NftExpr::Cmp { data, .. } if *data == rtn_local_4b))
    );
    assert!(lb_rules[1].iter().any(|e| matches!(
        e,
        NftExpr::ImmediateVerdict { chain: Some(c), .. } if c == &cls_target
    )));
    // Rule 2: external non-cluster non-local -> NF_DROP
    assert!(lb_rules[2].iter().any(|e| matches!(
        e,
        NftExpr::ImmediateVerdict { code, chain: None } if *code == NF_DROP
    )));
    // Verify cls_* chain actually DNATs to remote endpoint 10.244.2.99:8080!
    let ep_set_name = tbl.chains[&cls_target]
        .rules
        .iter()
        .find_map(|r| {
            r.iter().find_map(|e| match e {
                NftExpr::Lookup { set, .. } if set.starts_with("ep_") => Some(set.clone()),
                _ => None,
            })
        })
        .expect("cls_* endpoint map");
    let want_ep = rk_proxy_nft::SetElemData::Value(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 2, 99), 8080).to_vec(),
    );
    assert!(
        tbl.sets[&ep_set_name]
            .elements
            .values()
            .any(|v| v == &want_ep),
        "cls_* endpoint map must contain remote cluster endpoint 10.244.2.99:8080"
    );
}

#[test]
fn r3_p1_5_failed_node_port_addresses_only_change_retries_cleanly() {
    use rk_proxy_nft::SET_NODEPORT_ADDRS_V4;

    let mut cfg1 = ProxyConfig::for_node("node-a");
    cfg1.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))];
    let st1 = ProxyState::from_snapshots(&cfg1, &[], &[]);

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st1).expect("initial sync");

    // Change ONLY `node_port_addresses` (empty service/dispatch diff!).
    let mut cfg2 = cfg1.clone();
    cfg2.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))];
    let st2 = ProxyState::from_snapshots(&cfg2, &[], &[]);
    let empty_delta = diff(&st1, &st2);
    assert!(empty_delta.is_empty());

    // Inject a clean pre-send Io error on the first attempt.
    applier
        .backend()
        .inject_error(NftError::new(NftErrorKind::Io, "send", "transient io"));
    let err = applier
        .apply_diff(&empty_delta, &st2)
        .expect_err("first attempt fails with Io");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert!(!applier.needs_full_resync());

    // Retry MUST NOT return NoOp — adopted config was NOT mutated before commit!
    let rep = applier
        .apply_diff(&empty_delta, &st2)
        .expect("retry succeeds");
    assert_eq!(
        rep.kind,
        ApplyKind::FullSync,
        "retry after failed node_port_addresses-only change must execute FullSync, not NoOp"
    );
    let snap = applier.backend().state_snapshot();
    let np_addrs_set = applier.active_set_name(SET_NODEPORT_ADDRS_V4);
    let np_addrs =
        &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())].sets[&np_addrs_set].elements;
    assert!(np_addrs.contains_key(&vec![192, 168, 1, 20]));
    assert!(!np_addrs.contains_key(&vec![192, 168, 1, 10]));
}

#[test]
fn r3_p1_8_default_netlink_cleaner_retry_eviction_and_narrow_scope() {
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NetlinkNftBackend, UdpConntrackTuple,
        ct_entry_matches_removed,
    };

    // 1. Standard Linux netlink constructors wire NetlinkConntrackCleaner by default!
    if let Ok(netlink_applier) = ProxyNftApplier::open_netlink() {
        assert!(
            netlink_applier.has_conntrack_cleaner(),
            "ProxyNftApplier::open_netlink() must wire NetlinkConntrackCleaner by default"
        );
    }
    if let Ok(nl_backend) = NetlinkNftBackend::open() {
        let nl_applier = ProxyNftApplier::new(nl_backend).expect("applier from NetlinkNftBackend");
        assert!(
            nl_applier.has_conntrack_cleaner(),
            "ProxyNftApplier::new(NetlinkNftBackend) must wire NetlinkConntrackCleaner by default"
        );
    }

    // 2. Narrow scope + failed eviction retention & retry:
    let cleaner = FakeConntrackCleaner::new();
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend)
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone());

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.node_port_addresses = vec![
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10)), // Tailscale CGNAT excluded!
    ];
    let udp_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-narrow".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.53.10".to_owned(),
            external_ips: vec!["203.0.113.53".to_owned()],
            external_traffic_policy: "Cluster".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |ips: &[(&str, &str)]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-narrow".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-narrow-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|(ip, node)| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some((*node).to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&[
            ("10.244.1.53", "node-a"),
            ("10.244.2.53", "node-b"),
        ])],
    );
    applier.sync_full(&st1).expect("sync_full");

    // Remove the remote endpoint while injecting a transient conntrack failure
    // (RC16FC-07-R5-2: a traffic policy change alone, the old trigger here,
    // keeps every flow of a still-serving endpoint).
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&[("10.244.1.53", "node-a")])],
    );
    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "ctnetlink",
        "transient ct error",
    ));
    let err = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect_err("conntrack error must propagate");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert!(
        applier.has_pending_udp_evictions(),
        "failed UDP eviction tuples must be retained for retry"
    );
    assert!(cleaner.evicted().is_empty());

    // Retry on EMPTY diff MUST flush the retained eviction tuples!
    let empty = diff(&st2, &st2);
    assert!(empty.is_empty());
    applier
        .apply_diff(&empty, &st2)
        .expect("retry flushes pending UDP evictions");
    assert!(!applier.has_pending_udp_evictions());

    let evicted = cleaner.evicted();
    // MUST evict ExternalIP (203.0.113.53:53) and configured NodePort IP (192.168.1.10:30053)!
    assert!(evicted.iter().any(|t| {
        t.service_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))
            && t.service_port == 53
            && t.backend_ip == IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53))
    }));
    assert!(evicted.iter().any(|t| {
        t.service_ip == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
            && t.service_port == 30_053
            && t.backend_ip == IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53))
    }));
    // The removed endpoint's ClusterIP flows go too; the remaining one's never.
    assert!(
        evicted
            .iter()
            .any(|t| t.service_ip == IpAddr::V4(Ipv4Addr::new(10, 96, 53, 10))),
        "a removed endpoint loses its ClusterIP flows (got {evicted:?})"
    );
    assert!(
        !evicted
            .iter()
            .any(|t| t.backend_ip == IpAddr::V4(Ipv4Addr::new(10, 244, 1, 53))),
        "the remaining endpoint keeps its flows (got {evicted:?})"
    );
    // MUST NEVER evict excluded Tailscale CGNAT IP (100.64.1.10)!
    assert!(
        !evicted
            .iter()
            .any(|t| t.service_ip == IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10))),
        "NodePort eviction must exclude Tailscale CGNAT IPs"
    );

    // Unrelated destination IP on same port 30053 MUST NOT match!
    let unrelated_flow = CtEntry {
        family: 2,
        orig: CtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 9)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), // NOT 192.168.1.10!
            proto: 17,
            src_port: 51_000,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 9)),
            proto: 17,
            src_port: 5353,
            dst_port: 51_000,
        },
        id: Some(77),
    };
    let np_tuple = UdpConntrackTuple {
        service_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        service_port: 30_053,
        backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 53)),
        backend_port: 5353,
    };
    assert!(
        !ct_entry_matches_removed(&unrelated_flow, &[np_tuple]),
        "NodePort eviction must NEVER wildcard orig_dst_ip"
    );
}

#[test]
fn r3_p2_1_client_ip_affinity_preserved_on_add_and_flushed_on_endpoint_removal() {
    use rk_proxy_nft::{NFT_MSG_DELSETELEM, SetElemData};

    let cfg = ProxyConfig::for_node("node-a");
    let sticky_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "sticky-app".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.60.1".to_owned(),
            session_affinity: "ClientIP".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let unrelated_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "other-app".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.60.2".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |svc: &str, ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc.to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("{svc}-eps"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");

    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[sticky_svc.clone(), unrelated_svc.clone()],
        &[
            make_eps("sticky-app", &["10.244.1.1", "10.244.1.2"]),
            make_eps("other-app", &["10.244.9.1"]),
        ],
    );
    applier.sync_full(&st1).expect("sync_full");

    let snap1 = applier.backend().state_snapshot();
    let tbl1 = &snap1.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let aff_name = tbl1
        .sets
        .keys()
        .find(|k| k.starts_with("aff_"))
        .expect("affinity map")
        .clone();

    // Seed a simulated active ClientIP affinity binding (`192.0.2.5 -> 10.244.1.2:8080`).
    let client_key = Ipv4Addr::new(192, 0, 2, 5).octets().to_vec();
    applier.backend().seed_set_elem(
        NFPROTO_INET,
        RUSTKUBE_TABLE,
        &aff_name,
        client_key.clone(),
        SetElemData::Value(encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 2), 8080).to_vec()),
    );

    // (a) Add a 3rd endpoint + update unrelated service -> MUST preserve aff_<short_id> (no FlushSet!).
    let st2 = ProxyState::from_snapshots(
        &cfg,
        &[sticky_svc.clone(), unrelated_svc.clone()],
        &[
            make_eps("sticky-app", &["10.244.1.1", "10.244.1.2", "10.244.1.3"]),
            make_eps("other-app", &["10.244.9.2"]),
        ],
    );
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("add endpoint");
    let add_batch = applier.backend().last_batch().expect("add batch");
    assert!(
        !add_batch.transaction.ops.iter().any(|op| matches!(
            op,
            NftOp::FlushSet { set, .. } | NftOp::DeleteSet { name: set, .. } if set == &aff_name
        )),
        "adding an endpoint or updating an unrelated service must NOT flush/delete aff_*"
    );
    let snap2 = applier.backend().state_snapshot();
    assert!(
        snap2.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())].sets[&aff_name]
            .elements
            .contains_key(&client_key),
        "seeded affinity entry must survive endpoint addition"
    );

    // (b) Remove endpoint 10.244.1.2 -> MUST emit FlushSet on aff_<short_id> and clear stale entries!
    let st3 = ProxyState::from_snapshots(
        &cfg,
        &[sticky_svc, unrelated_svc],
        &[
            make_eps("sticky-app", &["10.244.1.1", "10.244.1.3"]),
            make_eps("other-app", &["10.244.9.2"]),
        ],
    );
    applier
        .apply_diff(&diff(&st2, &st3), &st3)
        .expect("remove endpoint");
    let rm_batch = applier.backend().last_batch().expect("remove batch");
    assert!(
        rm_batch
            .transaction
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::FlushSet { set, .. } if set == &aff_name)),
        "removing an endpoint must flush aff_<short_id> to clear stale backends"
    );
    let hdrs = decode_batch_headers(&rm_batch.wire).expect("decode wire");
    assert!(
        hdrs.iter()
            .any(|h| h.msg_type == nft_msg_type(NFT_MSG_DELSETELEM)),
        "FlushSet must encode NFT_MSG_DELSETELEM"
    );
    let snap3 = applier.backend().state_snapshot();
    let aff_set_after = &snap3.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())].sets[&aff_name];
    assert!(
        aff_set_after.elements.is_empty(),
        "stale ClientIP affinity entries must be cleared on endpoint removal"
    );
}

#[test]
fn r4_p1_9a_zero_downtime_blue_green_full_sync_and_mid_prepare_failure_preserves_live_generation() {
    use rk_proxy_nft::NftExpr;

    let build_scale_state = |ep_octet_base: u8| {
        let mut services = Vec::with_capacity(220);
        let mut slices = Vec::with_capacity(220);
        for i in 0usize..220 {
            let svc_name = format!("svc-{i:03}");
            let hi = u8::try_from(i / 200).expect("hi");
            let lo = u8::try_from((i % 200) + 1).expect("lo");
            services.push(Service {
                metadata: ObjectMeta {
                    namespace: "scale".to_owned(),
                    name: svc_name.clone(),
                    ..ObjectMeta::default()
                },
                spec: ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: format!("10.96.{hi}.{lo}"),
                    ports: vec![ServicePort {
                        name: "http".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from_int(8080),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            });
            let mut labels = BTreeMap::new();
            labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.clone());
            let mut endpoints = Vec::with_capacity(5);
            for ep_idx in 0u8..5 {
                endpoints.push(Endpoint {
                    addresses: Some(vec![format!(
                        "10.244.{}.{lo}",
                        ep_octet_base + ep_idx + hi * 10
                    )]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                });
            }
            slices.push(EndpointSlice {
                metadata: ObjectMeta {
                    namespace: "scale".to_owned(),
                    name: format!("{svc_name}-eps"),
                    labels: Some(labels),
                    ..ObjectMeta::default()
                },
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("http".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                }]),
                endpoints: Some(endpoints),
                ..EndpointSlice::default()
            });
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node("node-a"), &services, &slices)
    };

    let st_gen0 = build_scale_state(1);
    let st_gen1 = build_scale_state(50);

    let max_dgram = 32 * 1024;
    let backend = FakeNftBackend::new().with_max_datagram_bytes(max_dgram);
    let mut applier = ProxyNftApplier::new(backend).expect("applier");

    // 1. Initial multi-datagram full sync establishes Gen 0.
    applier.sync_full(&st_gen0).expect("initial sync_full");
    assert_eq!(applier.active_generation(), Some(0));
    let vmap_g0 = applier.active_set_name(SET_SVC_VMAP_V4);
    let snap0 = applier.backend().state_snapshot();
    let tbl0 = &snap0.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert_eq!(tbl0.sets[&vmap_g0].elements.len(), 220);

    // 2. Mid-prepare failure on 2nd full sync (succeed 2 prepare batches, then fail batch #2):
    //    Gen 0 MUST remain 100% live and serving uninterrupted!
    let before_fail_batches = applier.backend().batch_count();
    applier.backend().inject_error_after(
        2,
        NftError::new(NftErrorKind::Io, "prepare-2", "mid-prepare fail"),
    );
    let err = applier
        .sync_full(&st_gen1)
        .expect_err("mid-prepare failure must propagate");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert_eq!(applier.active_generation(), Some(0));

    let snap_after_fail = applier.backend().state_snapshot();
    let tbl_after_fail = &snap_after_fail.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let live_nat_jump = tbl_after_fail.chains["prerouting"]
        .rules
        .first()
        .and_then(|r| {
            r.iter().find_map(|e| match e {
                NftExpr::ImmediateVerdict { chain: Some(c), .. } => Some(c.clone()),
                _ => None,
            })
        })
        .expect("prerouting jump after mid-prepare failure");
    assert_eq!(
        live_nat_jump, "disp_nat_g0",
        "mid-prepare failure MUST leave Gen 0 serving uninterrupted"
    );
    assert_eq!(
        tbl_after_fail.sets[&vmap_g0].elements.len(),
        220,
        "all 220 Gen 0 VIPs must remain live after mid-prepare failure"
    );

    // 3. Retry full sync (Gen 2): verify EVERY prepare batch leaves Gen 0 intact, ZERO DeleteTable,
    //    cutover is EXACTLY 1 datagram, and cleanup retires Gen 0 + orphaned Gen 1 cleanly!
    let retry_start_idx = applier.backend().batch_count();
    assert!(retry_start_idx > before_fail_batches);
    applier
        .sync_full(&st_gen1)
        .expect("retry sync_full succeeds");
    let final_gen = applier.active_generation().expect("active gen");
    assert_eq!(final_gen, 2);

    let history = applier.backend().history();
    let retry_batches = &history[retry_start_idx..];
    assert!(
        retry_batches.len() >= 4,
        "large full sync must span prepare + 1 cutover + cleanup datagrams (got {})",
        retry_batches.len()
    );

    let mut cutover_indices = Vec::new();
    for (rel_idx, rec) in retry_batches.iter().enumerate() {
        assert!(rec.wire.len() <= max_dgram);
        assert!(
            !rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::DeleteTable { .. })),
            "zero-downtime sync_full must NEVER emit DeleteTable (batch {rel_idx})"
        );
        let touches_base_hook = rec.transaction.ops.iter().any(|op| {
            matches!(
                op,
                NftOp::FlushChain { chain, .. }
                    if matches!(
                        chain.as_str(),
                        "prerouting"
                            | "output"
                            | "postrouting"
                            | "filter_prerouting"
                            | "filter_output"
                            | "mangle_forward"
                    )
            )
        });
        if touches_base_hook {
            cutover_indices.push(rel_idx);
        }
    }
    assert_eq!(
        cutover_indices.len(),
        1,
        "full sync cutover MUST be exactly 1 single-datagram batch (got {cutover_indices:?})"
    );
    let cutover_rel = cutover_indices[0];
    assert!(
        cutover_rel >= 2,
        "prepare must span multiple batches before cutover"
    );

    // Verify NO prepare batch touched or deleted any Gen 0 chain or set!
    for (rel_idx, rec) in retry_batches[..cutover_rel].iter().enumerate() {
        assert!(
            !rec.transaction.ops.iter().any(|op| matches!(
                op,
                NftOp::FlushChain { .. }
                    | NftOp::DeleteChain { .. }
                    | NftOp::DeleteSet { .. }
                    | NftOp::DeleteSetElems { .. }
            )),
            "prepare batch {rel_idx} must NEVER flush/delete live Gen 0 objects"
        );
    }

    // Verify final table has Gen 2 active and ZERO leftover Gen 0 or orphaned Gen 1 objects!
    let snap_final = applier.backend().state_snapshot();
    let tbl_final = &snap_final.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(
        !tbl_final.chains.contains_key("disp_nat_g0")
            && !tbl_final.chains.contains_key("disp_nat_g1"),
        "old Gen 0 and orphaned Gen 1 dispatch chains must be cleaned up"
    );
    assert!(
        !tbl_final.sets.contains_key(&vmap_g0),
        "old Gen 0 vmap must be deleted after cutover"
    );
    let vmap_g2 = applier.active_set_name(SET_SVC_VMAP_V4);
    assert_eq!(tbl_final.sets[&vmap_g2].elements.len(), 220);
}

#[test]
fn r4_p1_9b_large_incremental_update_pairs_delete_and_insert_atomically_per_vip() {
    use std::collections::BTreeSet;

    let build_state = |ep_base: u8| {
        let mut services = Vec::with_capacity(210);
        let mut slices = Vec::with_capacity(210);
        for i in 0usize..210 {
            let svc_name = format!("inc-{i:03}");
            let hi = u8::try_from(i / 200).expect("hi");
            let lo = u8::try_from((i % 200) + 1).expect("lo");
            services.push(Service {
                metadata: ObjectMeta {
                    namespace: "inc".to_owned(),
                    name: svc_name.clone(),
                    ..ObjectMeta::default()
                },
                spec: ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: format!("10.97.{hi}.{lo}"),
                    ports: vec![ServicePort {
                        name: "http".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from_int(8080),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            });
            let mut labels = BTreeMap::new();
            labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.clone());
            slices.push(EndpointSlice {
                metadata: ObjectMeta {
                    namespace: "inc".to_owned(),
                    name: format!("{svc_name}-eps"),
                    labels: Some(labels),
                    ..ObjectMeta::default()
                },
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("http".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                }]),
                endpoints: Some(vec![
                    Endpoint {
                        addresses: Some(vec![format!("10.245.{}.{lo}", ep_base + hi * 4)]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    },
                    Endpoint {
                        addresses: Some(vec![format!("10.245.{}.{lo}", ep_base + 1 + hi * 4)]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    },
                ]),
                ..EndpointSlice::default()
            });
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node("node-a"), &services, &slices)
    };

    // Use a tight 16 KiB datagram limit so the 210-VIP cutover MUST span >= 2 datagrams!
    let max_dgram = 16 * 1024;
    let backend = FakeNftBackend::new().with_max_datagram_bytes(max_dgram);
    let mut applier = ProxyNftApplier::new(backend).expect("applier");

    let st1 = build_state(1);
    let st2 = build_state(20);
    applier.sync_full(&st1).expect("initial sync");

    let before_inc = applier.backend().batch_count();
    let rep = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("210-VIP incremental diff");
    assert_eq!(rep.kind, ApplyKind::Incremental);

    let vmap_name = applier.active_set_name(SET_SVC_VMAP_V4);
    let history = applier.backend().history();
    let inc_batches = &history[before_inc..];
    let mut cutover_batch_count = 0usize;
    let mut total_swapped_vips = 0usize;

    for (idx, rec) in inc_batches.iter().enumerate() {
        assert!(rec.wire.len() <= max_dgram);
        let mut deleted_vips: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut added_vips: BTreeSet<Vec<u8>> = BTreeSet::new();
        for op in &rec.transaction.ops {
            match op {
                NftOp::DeleteSetElems { set, keys, .. } if set == &vmap_name => {
                    deleted_vips.extend(keys.iter().cloned());
                }
                NftOp::AddSetElems { set, elems, .. } if set == &vmap_name => {
                    added_vips.extend(elems.iter().map(|e| e.key.clone()));
                }
                _ => {}
            }
        }
        if !deleted_vips.is_empty() || !added_vips.is_empty() {
            cutover_batch_count += 1;
            assert_eq!(
                deleted_vips, added_vips,
                "batch {idx} MUST pair every VIP DeleteSetElems with its replacement AddSetElems in the SAME datagram!"
            );
            total_swapped_vips += added_vips.len();
        }
    }

    assert!(
        cutover_batch_count >= 2,
        "210 modified VIPs at 16 KiB limit must span >= 2 cutover datagrams (got {cutover_batch_count})"
    );
    assert_eq!(total_swapped_vips, 210);
}

#[test]
fn r4_p1_8_nodeport_addr_discovery_error_retains_pending_udp_evictions_and_marks_nft_committed() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};
    use std::sync::{Arc, Mutex};

    type DiscoverQueue = Arc<Mutex<std::collections::VecDeque<Result<Vec<IpAddr>, NftError>>>>;

    let cleaner = FakeConntrackCleaner::new();
    let backend = FakeNftBackend::new();
    let discover_results: DiscoverQueue = Arc::new(Mutex::new(std::collections::VecDeque::from([
        Err(NftError::new(
            NftErrorKind::Io,
            "RTM_GETADDR recv",
            "Resource temporarily unavailable (timeout)",
        )),
        Err(NftError::kernel(
            ERRNO_EBUSY,
            "RTM_GETADDR reply",
            "kernel error -16: Device or resource busy",
        )),
        Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))]),
    ])));
    let discover_clone = Arc::clone(&discover_results);

    let mut applier = ProxyNftApplier::new(backend)
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_ts| {
            discover_clone
                .lock()
                .expect("lock")
                .pop_front()
                .expect("queued discover result")
        });

    // Empty `node_port_addresses` -> triggers dynamic `RTM_GETADDR` discovery!
    let cfg = ProxyConfig::for_node("node-a");
    assert!(cfg.node_port_addresses.is_empty());

    let udp_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-np-discover".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.54.1".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_153,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-np-discover".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-np-discover-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.1.10", "10.244.1.11"])],
    );
    applier.sync_full(&st1).expect("initial sync");

    // Remove backend 10.244.1.11 while RTM_GETADDR times out:
    // nftables MUST commit (`err.nft_committed() == true`), ClusterIP eviction runs, AND
    // NodePort eviction intent stays queued for retry!
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.1.10"])],
    );
    let err1 = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect_err("discovery timeout must propagate");
    assert_eq!(err1.kind(), NftErrorKind::Io);
    assert!(
        err1.nft_committed(),
        "nftables commit succeeded; error must report nft_committed() == true"
    );
    assert!(
        applier.has_pending_udp_evictions(),
        "failed RTM_GETADDR must retain pending UDP NodePort eviction intent"
    );

    // Retry #1 hits NLMSG_ERROR (-EBUSY): still retained!
    let empty = diff(&st2, &st2);
    let err2 = applier
        .apply_diff(&empty, &st2)
        .expect_err("NLMSG_ERROR must propagate");
    assert_eq!(err2.kind(), NftErrorKind::Kernel { errno: ERRNO_EBUSY });
    assert!(applier.has_pending_udp_evictions());

    // Retry #2 succeeds: NodePort tuple (192.168.50.10:30153 -> 10.244.1.11:5353) is evicted!
    applier
        .apply_diff(&empty, &st2)
        .expect("retry succeeds once RTM_GETADDR recovers");
    assert!(!applier.has_pending_udp_evictions());
    assert!(cleaner.evicted().contains(&UdpConntrackTuple {
        service_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10)),
        service_port: 30_153,
        backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 1, 11)),
        backend_port: 5353,
    }));
}

#[test]
fn r4_p2_1_cleanup_flushes_and_deletes_referring_chains_before_deleting_affinity_sets() {
    let cfg = ProxyConfig::for_node("node-a");
    let make_svc = |affinity: &str, timeout: Option<i32>| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "aff-order".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.61.1".to_owned(),
            session_affinity: affinity.to_owned(),
            session_affinity_config: timeout.map(|t| {
                Box::new(SessionAffinityConfig {
                    client_ip: Some(Box::new(ClientIPConfig {
                        timeout_seconds: Some(t),
                    })),
                })
            }),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = || {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "aff-order".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "aff-order-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(vec![
                Endpoint {
                    addresses: Some(vec!["10.244.1.1".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                },
                Endpoint {
                    addresses: Some(vec!["10.244.1.2".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                },
            ]),
            ..EndpointSlice::default()
        }
    };

    let assert_cleanup_order = |ops: &[NftOp], label: &str| {
        let last_flush = ops
            .iter()
            .enumerate()
            .filter_map(|(i, op)| matches!(op, NftOp::FlushChain { .. }).then_some(i))
            .max()
            .unwrap_or_else(|| panic!("{label}: expected FlushChain in cleanup"));
        let last_del_chain = ops
            .iter()
            .enumerate()
            .filter_map(|(i, op)| matches!(op, NftOp::DeleteChain { .. }).then_some(i))
            .max()
            .unwrap_or_else(|| panic!("{label}: expected DeleteChain in cleanup"));
        let first_del_aff_set = ops
            .iter()
            .enumerate()
            .find_map(|(i, op)| match op {
                NftOp::DeleteSet { name, .. } if name.starts_with("aff_") => Some(i),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{label}: expected DeleteSet(aff_*) in cleanup"));
        assert!(
            first_del_aff_set > last_flush,
            "{label}: DeleteSet(aff_*) at {first_del_aff_set} MUST follow last FlushChain at {last_flush}"
        );
        assert!(
            first_del_aff_set > last_del_chain,
            "{label}: DeleteSet(aff_*) at {first_del_aff_set} MUST follow last DeleteChain at {last_del_chain}"
        );
    };

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");

    let st1 = ProxyState::from_snapshots(&cfg, &[make_svc("ClientIP", Some(600))], &[make_eps()]);
    applier.sync_full(&st1).expect("sync_full");

    // (a) Change ClientIP timeout 600s -> 1800s.
    let st2 = ProxyState::from_snapshots(&cfg, &[make_svc("ClientIP", Some(1800))], &[make_eps()]);
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("change affinity timeout");
    assert_cleanup_order(
        &applier
            .backend()
            .last_batch()
            .expect("batch")
            .transaction
            .ops,
        "change affinity timeout",
    );

    // (b) Disable affinity ClientIP -> None.
    let st3 = ProxyState::from_snapshots(&cfg, &[make_svc("None", None)], &[make_eps()]);
    applier
        .apply_diff(&diff(&st2, &st3), &st3)
        .expect("disable affinity");
    assert_cleanup_order(
        &applier
            .backend()
            .last_batch()
            .expect("batch")
            .transaction
            .ops,
        "disable affinity",
    );

    // (c) Re-enable ClientIP and then delete the ClientIP Service entirely.
    let st4 = ProxyState::from_snapshots(&cfg, &[make_svc("ClientIP", Some(900))], &[make_eps()]);
    applier
        .apply_diff(&diff(&st3, &st4), &st4)
        .expect("re-enable affinity");
    let st5 = ProxyState::empty(cfg);
    applier
        .apply_diff(&diff(&st4, &st5), &st5)
        .expect("delete ClientIP service");
    assert_cleanup_order(
        &applier
            .backend()
            .last_batch()
            .expect("batch")
            .transaction
            .ops,
        "delete ClientIP service",
    );
}

#[test]
fn r5_p1_9a_process_restart_allocates_disjoint_gen_and_cleans_stale_gen0_objects() {
    use rk_proxy_nft::NftBackend;
    use std::sync::Arc;

    let cfg = ProxyConfig::for_node("node-a");
    let make_svc = |name: &str, vip: &str, affinity: &str| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: vip.to_owned(),
            session_affinity: affinity.to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |svc_name: &str, ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("{svc_name}-eps"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let svc_keep = make_svc("svc-keep", "10.96.70.1", "ClientIP");
    let svc_gone = make_svc("svc-gone", "10.96.70.2", "None");
    let st_before = ProxyState::from_snapshots(
        &cfg,
        &[svc_keep.clone(), svc_gone],
        &[
            make_eps("svc-keep", &["10.244.1.10", "10.244.1.11"]),
            make_eps("svc-gone", &["10.244.1.20", "10.244.1.21"]),
        ],
    );

    // Process 1 boots on an empty kernel table -> allocates Generation 0.
    let shared_backend = Arc::new(FakeNftBackend::new());
    let (gen0_chains, gen0_sets) = {
        let mut proc1 = ProxyNftApplier::new(Arc::clone(&shared_backend)).expect("proc1");
        proc1.sync_full(&st_before).expect("proc1 sync_full");
        assert_eq!(proc1.active_generation(), Some(0));
        let inv = shared_backend
            .list_table_objects(RUSTKUBE_TABLE)
            .expect("list gen0");
        assert!(inv.regular_chains.iter().any(|c| c == "disp_nat_g0"));
        assert!(inv.sets.iter().any(|s| s == SET_SVC_VMAP_V4));
        (inv.regular_chains, inv.sets)
    };

    // Process 1 exits; while proxy is down, `svc-gone` is deleted!
    // Process 2 starts fresh with ZERO in-memory tracker state over the SAME kernel table.
    let st_after = ProxyState::from_snapshots(
        &cfg,
        &[svc_keep],
        &[make_eps("svc-keep", &["10.244.1.10", "10.244.1.12"])],
    );
    let restart_start_idx = shared_backend.batch_count();
    let mut proc2 = adopt_live_marker(
        ProxyNftApplier::new(Arc::clone(&shared_backend)).expect("proc2"),
        &shared_backend,
    );
    let rep = proc2
        .sync_full(&st_after)
        .expect("fresh restarted applier must pick disjoint gen 1 and clean up gen 0");
    assert_eq!(rep.kind, ApplyKind::FullSync);
    assert_eq!(
        proc2.active_generation(),
        Some(1),
        "restarted applier must allocate generation max_existing_gen + 1 = 1"
    );
    assert!(!proc2.has_pending_cleanup());

    // Verify zero prepare batches touched or deleted Gen 0 objects before atomic cutover.
    let history = shared_backend.history();
    let restart_batches = &history[restart_start_idx..];
    assert!(
        restart_batches.len() >= 3,
        "restart sync_full must run prepare -> cutover -> cleanup (got {} batches)",
        restart_batches.len()
    );
    let cutover_idx = restart_batches
        .iter()
        .position(|rec| {
            rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        })
        .expect("atomic cutover batch");
    assert!(cutover_idx >= 1, "prepare must precede cutover");
    for rec in &restart_batches[..cutover_idx] {
        assert!(
            !rec.transaction.ops.iter().any(|op| matches!(
                op,
                NftOp::FlushChain { .. } | NftOp::DeleteChain { .. } | NftOp::DeleteSet { .. }
            )),
            "prepare must never delete or flush Gen 0 objects"
        );
    }

    // Verify ALL Gen 0 chains and sets are completely deleted, and stale `svc-gone` VIP is gone!
    let snap = shared_backend.state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    for old_chain in &gen0_chains {
        assert!(
            !tbl.chains.contains_key(old_chain),
            "stale Gen 0 chain `{old_chain}` must be deleted after restart cutover"
        );
    }
    for old_set in &gen0_sets {
        assert!(
            !tbl.sets.contains_key(old_set),
            "stale Gen 0 set `{old_set}` must be deleted after restart cutover"
        );
    }
    let vmap_g1 = proc2.active_set_name(SET_SVC_VMAP_V4);
    assert_eq!(vmap_g1, "svc_vmap_v4_g1");
    let keep_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 70, 1), Protocol::Tcp, 80).to_vec();
    let gone_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 70, 2), Protocol::Tcp, 80).to_vec();
    assert!(tbl.sets[&vmap_g1].elements.contains_key(&keep_key));
    assert!(
        !tbl.sets[&vmap_g1].elements.contains_key(&gone_key),
        "deleted svc-gone VIP must NOT exist in Gen 1"
    );
}

#[test]
fn r5_p1_9a_p2_1_cleanup_eagain_after_cutover_adopts_new_gen_and_retries_cleanup() {
    use rk_proxy_nft::{DEFAULT_MAX_GENID_RETRIES, ERRNO_EAGAIN, SetElemData};

    let cfg = ProxyConfig::for_node("node-a");
    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "app".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.71.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "app".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "app-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(&["10.244.1.1"])],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(&["10.244.1.2"])],
    );
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(&["10.244.1.3"])],
    );

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st0).expect("initial Gen 0 sync_full");
    assert_eq!(applier.active_generation(), Some(0));

    // Gen 0 -> Gen 1 full sync runs: batch 0 = prepare, batch 1 = cutover, batch 2 = cleanup.
    // Inject `DEFAULT_MAX_GENID_RETRIES + 1` EAGAIN errors on batch 2 (cleanup ONLY) so
    // prepare & cutover commit cleanly, while cleanup exhausts retries and fails!
    applier.backend().inject_error_after(
        2,
        NftError::kernel(ERRNO_EAGAIN, "cleanup", "transient EAGAIN #0"),
    );
    for i in 1..=DEFAULT_MAX_GENID_RETRIES {
        applier.backend().inject_error(NftError::kernel(
            ERRNO_EAGAIN,
            "cleanup",
            format!("transient EAGAIN #{i}"),
        ));
    }

    let err = applier
        .sync_full(&st1)
        .expect_err("cleanup EAGAIN exhausting retries must propagate");
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(
        err.nft_committed(),
        "cutover already committed; error MUST carry committed_report (nft_committed() == true)"
    );
    assert_eq!(
        err.committed_report().map(|r| r.kind),
        Some(ApplyKind::FullSync)
    );
    assert_eq!(
        applier.active_generation(),
        Some(1),
        "applier MUST immediately adopt Gen 1 after cutover succeeds"
    );
    assert!(
        !applier.needs_full_resync(),
        "cleanup failure must NOT discard active Gen 1 via needs_full_resync"
    );
    assert!(
        applier.has_pending_cleanup(),
        "failed Gen 0 cleanup objects must be retained in pending_cleanup"
    );

    // Gen 0 chains/sets are still present before retry, while Gen 1 is actively serving!
    let snap_mid = applier.backend().state_snapshot();
    let tbl_mid = &snap_mid.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(tbl_mid.chains.contains_key("disp_nat_g0"));
    assert!(tbl_mid.chains.contains_key("disp_nat_g1"));

    // Subsequent incremental diff MUST edit the LIVE Gen 1 cleanly AND drain retained Gen 0 cleanup!
    let rep_inc = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("incremental update on Gen 1 + retained cleanup retry succeeds");
    assert_eq!(rep_inc.kind, ApplyKind::Incremental);
    assert_eq!(applier.active_generation(), Some(1));
    assert!(!applier.has_pending_cleanup());

    let snap_after = applier.backend().state_snapshot();
    let tbl_after = &snap_after.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(
        !tbl_after.chains.contains_key("disp_nat_g0"),
        "retained Gen 0 dispatch chain must be deleted on retry"
    );
    assert!(
        !tbl_after.sets.contains_key(SET_SVC_VMAP_V4),
        "retained Gen 0 vmap set must be deleted on retry"
    );
    let single_g1 = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    assert_eq!(single_g1, "svc_dnat_single_v4_g1");
    let svc_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 71, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl_after.sets[&single_g1].elements.get(&svc_key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 3), 8080).to_vec()
        )),
        "incremental update must program the live Gen 1 map"
    );

    // Also verify retained cleanup completes even on an EMPTY diff!
    applier.backend().inject_error_after(
        2,
        NftError::kernel(ERRNO_EAGAIN, "cleanup-g1", "transient EAGAIN #0"),
    );
    for i in 1..=DEFAULT_MAX_GENID_RETRIES {
        applier.backend().inject_error(NftError::kernel(
            ERRNO_EAGAIN,
            "cleanup-g1",
            format!("transient EAGAIN #{i}"),
        ));
    }
    let err2 = applier
        .sync_full(&st2)
        .expect_err("cleanup failure on Gen 2 sync_full");
    assert!(err2.nft_committed());
    assert_eq!(applier.active_generation(), Some(2));
    assert!(applier.has_pending_cleanup());

    let empty = diff(&st2, &st2);
    let rep_empty = applier
        .apply_diff(&empty, &st2)
        .expect("empty diff retries and completes pending cleanup");
    assert_eq!(rep_empty.kind, ApplyKind::NoOp);
    assert!(rep_empty.commit.ops > 0);
    assert!(!applier.has_pending_cleanup());
    let snap_final = applier.backend().state_snapshot();
    let tbl_final = &snap_final.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(!tbl_final.chains.contains_key("disp_nat_g1"));
}

#[test]
fn r5_p1_9a_p1_9b_oversized_indivisible_cutover_group_rejected_before_any_send() {
    use rk_proxy_nft::{CutoverGroup, pack_op_groups_into_batches};

    // Tiny max_datagram_bytes smaller than the 6-hook cutover group (~1.2 KiB).
    let tiny_limit = 512usize;
    let backend = FakeNftBackend::new().with_max_datagram_bytes(tiny_limit);
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    let st = ProxyState::empty(ProxyConfig::for_node("node-a"));

    let err = applier
        .sync_full(&st)
        .expect_err("6-hook cutover exceeding max_datagram_bytes must fail at compile time");
    assert_eq!(err.kind(), NftErrorKind::InvalidInput);
    assert!(err.is_permanent());
    assert_eq!(
        applier.backend().batch_count(),
        0,
        "must reject BEFORE sending ANY prepare or partial hook-swap datagram"
    );

    // Direct unit check on `pack_op_groups_into_batches`: indivisible multi-op group exceeding limit fails!
    let oversized_group = CutoverGroup::new(vec![
        NftOp::FlushChain {
            family: NFPROTO_INET,
            table: RUSTKUBE_TABLE.to_owned(),
            chain: "prerouting".to_owned(),
        },
        NftOp::FlushChain {
            family: NFPROTO_INET,
            table: RUSTKUBE_TABLE.to_owned(),
            chain: "output".to_owned(),
        },
        NftOp::FlushChain {
            family: NFPROTO_INET,
            table: RUSTKUBE_TABLE.to_owned(),
            chain: "postrouting".to_owned(),
        },
    ]);
    let pack_err = pack_op_groups_into_batches(vec![oversized_group], 128)
        .expect_err("oversized indivisible CutoverGroup must return Err");
    assert_eq!(pack_err.kind(), NftErrorKind::InvalidInput);
}

#[test]
fn r5_p1_8_rtm_getaddr_dump_inconsistencies_retain_pending_nodeport_udp_evictions() {
    use rk_proxy_nft::{
        ERRNO_EAGAIN, FakeConntrackCleaner, NLM_F_DUMP_INTR, NLMSG_ERROR, UdpConntrackTuple,
        parse_rtm_getaddr_datagram,
    };
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    const NLMSG_DONE_TYPE: u16 = 3;
    const RTM_NEWADDR_TYPE: u16 = 20;

    let build_hdr = |len: u32, msg_type: u16, flags: u16, seq: u32| -> [u8; 16] {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&len.to_ne_bytes());
        h[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        h[6..8].copy_from_slice(&flags.to_ne_bytes());
        h[8..12].copy_from_slice(&seq.to_ne_bytes());
        h
    };
    let build_v4_newaddr = |seq: u32, flags: u16, ip: [u8; 4]| -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&build_hdr(32, RTM_NEWADDR_TYPE, flags, seq));
        msg.extend_from_slice(&[2, 24, 0, 0, 1, 0, 0, 0]); // AF_INET ifaddrmsg
        msg.extend_from_slice(&8u16.to_ne_bytes()); // nla_len = 8
        msg.extend_from_slice(&2u16.to_ne_bytes()); // IFA_LOCAL = 2
        msg.extend_from_slice(&ip);
        msg
    };
    let build_done = |seq: u32, flags: u16, status: i32| -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&build_hdr(20, NLMSG_DONE_TYPE, flags, seq));
        msg.extend_from_slice(&status.to_ne_bytes());
        msg
    };
    let build_zero_ack = |seq: u32| -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&build_hdr(36, NLMSG_ERROR, 0, seq));
        msg.extend_from_slice(&0i32.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 16]);
        msg
    };

    // Queue 4 raw dump scenarios parsed via the real `parse_rtm_getaddr_datagram`:
    // 1. NLM_F_DUMP_INTR -> Err(EAGAIN)
    // 2. Negative NLMSG_DONE status (-EBUSY) -> Err(EBUSY)
    // 3. Zero-error NLMSG_ERROR without NLMSG_DONE -> returns Ok(false) -> simulated EOF Protocol Err
    // 4. Clean RTM_NEWADDR + NLMSG_DONE(0) -> Ok([192.168.60.10])
    let seq = 77u32;
    let mut dgram1 = build_v4_newaddr(seq, NLM_F_DUMP_INTR, [192, 168, 60, 10]);
    dgram1.extend_from_slice(&build_done(seq, 0, 0));

    let mut dgram2 = build_v4_newaddr(seq, 0, [192, 168, 60, 10]);
    dgram2.extend_from_slice(&build_done(seq, 0, -ERRNO_EBUSY));

    let dgram3 = build_zero_ack(seq);

    let mut dgram4 = build_zero_ack(seq);
    dgram4.extend_from_slice(&build_v4_newaddr(seq, 0, [192, 168, 60, 10]));
    dgram4.extend_from_slice(&build_done(seq, 0, 0));

    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from([
        dgram1, dgram2, dgram3, dgram4,
    ])));
    let queue_clone = Arc::clone(&queue);

    let cleaner = FakeConntrackCleaner::new();
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend)
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |ts| {
            let buf = queue_clone
                .lock()
                .expect("lock")
                .pop_front()
                .expect("queued datagram");
            let mut addrs = BTreeSet::new();
            let done = parse_rtm_getaddr_datagram(&buf, seq, ts, &mut addrs)?;
            if !done {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "RTM_GETADDR recv",
                    "unexpected EOF before NLMSG_DONE",
                ));
            }
            Ok(addrs.into_iter().collect())
        });

    let cfg = ProxyConfig::for_node("node-a");
    let udp_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-intr".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.72.1".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_253,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-intr".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-intr-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.2.10", "10.244.2.11"])],
    );
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.2.10"])],
    );
    applier.sync_full(&st1).expect("initial sync");

    // Attempt 1: NLM_F_DUMP_INTR -> Err(EAGAIN), nft committed, NodePort intent retained!
    let err1 = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect_err("NLM_F_DUMP_INTR must fail");
    assert_eq!(
        err1.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(err1.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Attempt 2: negative NLMSG_DONE status (-EBUSY) -> Err(EBUSY), intent still retained!
    let empty = diff(&st2, &st2);
    let err2 = applier
        .apply_diff(&empty, &st2)
        .expect_err("negative NLMSG_DONE status must fail");
    assert_eq!(err2.kind(), NftErrorKind::Kernel { errno: ERRNO_EBUSY });
    assert!(applier.has_pending_udp_evictions());

    // Attempt 3: zero-error NLMSG_ERROR without NLMSG_DONE -> Err(Protocol), intent still retained!
    let err3 = applier
        .apply_diff(&empty, &st2)
        .expect_err("zero-error NLMSG_ERROR without NLMSG_DONE must fail");
    assert_eq!(err3.kind(), NftErrorKind::Protocol);
    assert!(applier.has_pending_udp_evictions());

    // Attempt 4: zero-error ACK + RTM_NEWADDR + NLMSG_DONE(0) -> succeeds and evicts NodePort!
    applier
        .apply_diff(&empty, &st2)
        .expect("clean dump succeeds");
    assert!(!applier.has_pending_udp_evictions());
    assert!(cleaner.evicted().contains(&UdpConntrackTuple {
        service_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 60, 10)),
        service_port: 30_253,
        backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 11)),
        backend_port: 5353,
    }));
}

#[test]
fn r5_p1_8_narrowing_node_port_addresses_preserves_snapshotted_eviction_scope() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};
    use std::sync::{Arc, Mutex};

    type DiscoverQueue = Arc<Mutex<std::collections::VecDeque<Result<Vec<IpAddr>, NftError>>>>;

    let all_local_ips = vec![
        IpAddr::V4(Ipv4Addr::new(192, 168, 80, 10)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 80, 11)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
    ];
    let discover_results: DiscoverQueue = Arc::new(Mutex::new(std::collections::VecDeque::from([
        // Fail #1: during endpoint retirement while serving all local addresses.
        Err(NftError::new(
            NftErrorKind::Io,
            "RTM_GETADDR recv",
            "timeout #1",
        )),
        // Fail #2: during sync_full that narrows `node_port_addresses` to a single IP.
        Err(NftError::new(
            NftErrorKind::Io,
            "RTM_GETADDR recv",
            "timeout #2",
        )),
        // Succeed #3: retry AFTER config was narrowed to 1 IP -> MUST STILL evict all 3 IPs!
        Ok(all_local_ips.clone()),
    ])));
    let discover_clone = Arc::clone(&discover_results);

    let cleaner = FakeConntrackCleaner::new();
    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend)
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_ts| {
            discover_clone
                .lock()
                .expect("lock")
                .pop_front()
                .expect("queued discover result")
        });

    let cfg_all = ProxyConfig::for_node("node-a");
    assert!(cfg_all.node_port_addresses.is_empty());

    let udp_svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-scope".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.73.1".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_353,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_eps = |ips: &[&str]| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-scope".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-scope-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(
                ips.iter()
                    .map(|ip| Endpoint {
                        addresses: Some(vec![(*ip).to_owned()]),
                        conditions: EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        },
                        node_name: Some("node-a".to_owned()),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ..EndpointSlice::default()
        }
    };

    let st1 = ProxyState::from_snapshots(
        &cfg_all,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.3.10", "10.244.3.11"])],
    );
    applier.sync_full(&st1).expect("initial sync");

    // Step 1: Retire backend 10.244.3.11 while serving ALL local addresses, and discovery fails!
    let st2 = ProxyState::from_snapshots(
        &cfg_all,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.3.10"])],
    );
    let err1 = applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect_err("discovery timeout #1");
    assert!(err1.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Step 2: Config narrows `node_port_addresses` to ONLY `192.168.80.10` before retry succeeds!
    let mut cfg_narrow = ProxyConfig::for_node("node-a");
    cfg_narrow.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 80, 10))];
    let st_narrow = ProxyState::from_snapshots(
        &cfg_narrow,
        std::slice::from_ref(&udp_svc),
        &[make_eps(&["10.244.3.10"])],
    );
    let err2 = applier
        .sync_full(&st_narrow)
        .expect_err("discovery timeout #2 after narrowed sync_full");
    assert!(err2.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Step 3: Retry succeeds -> MUST STILL evict flows on ALL 3 formerly-served local addresses!
    let empty = diff(&st_narrow, &st_narrow);
    applier
        .apply_diff(&empty, &st_narrow)
        .expect("retry succeeds and drains snapshotted AllLocal intent");
    assert!(!applier.has_pending_udp_evictions());

    let evicted = cleaner.evicted();
    for ip in all_local_ips {
        assert!(
            evicted.contains(&UdpConntrackTuple {
                service_ip: ip,
                service_port: 30_353,
                backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 3, 11)),
                backend_port: 5353,
            }),
            "snapshotted AllLocal eviction scope must still evict formerly-served IP {ip}"
        );
    }
}

#[test]
fn r5_p1_3_getgen_einval_maps_to_unsupported_permanent_error() {
    use rk_proxy_nft::{ERRNO_EINVAL, NLMSG_ERROR, parse_genid_reply};

    let seq = 99u32;
    let mut reply = Vec::with_capacity(36);
    reply.extend_from_slice(&36u32.to_ne_bytes());
    reply.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    reply.extend_from_slice(&0u16.to_ne_bytes());
    reply.extend_from_slice(&seq.to_ne_bytes());
    reply.extend_from_slice(&0u32.to_ne_bytes());
    reply.extend_from_slice(&(-ERRNO_EINVAL).to_ne_bytes());
    reply.extend_from_slice(&[0u8; 16]);

    let err = parse_genid_reply(&reply, seq)
        .expect_err("EINVAL from NFT_MSG_GETGEN must fail as Unsupported");
    assert_eq!(err.kind(), NftErrorKind::Unsupported);
    assert!(err.is_permanent());
}

fn r6_make_svc(
    name: &str,
    vip: &str,
    protocol: &str,
    port: i32,
    target_port: i32,
    node_port: i32,
    affinity: &str,
) -> Service {
    let type_ = if node_port > 0 {
        "NodePort"
    } else {
        "ClusterIP"
    };
    Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: type_.to_owned(),
            cluster_ip: vip.to_owned(),
            session_affinity: affinity.to_owned(),
            session_affinity_config: if affinity == "ClientIP" {
                Some(Box::new(SessionAffinityConfig {
                    client_ip: Some(Box::new(ClientIPConfig {
                        timeout_seconds: Some(3600),
                    })),
                }))
            } else {
                None
            },
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: protocol.to_owned(),
                port,
                target_port: IntOrString::from_int(target_port),
                node_port,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    }
}

fn r6_make_eps(svc_name: &str, protocol: &str, target_port: i32, ips: &[&str]) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.to_owned());
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: format!("{svc_name}-eps"),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("p0".to_owned()),
            protocol: Some(protocol.to_owned()),
            port: Some(target_port),
            app_protocol: None,
        }]),
        endpoints: Some(
            ips.iter()
                .map(|ip| Endpoint {
                    addresses: Some(vec![(*ip).to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                })
                .collect(),
        ),
        ..EndpointSlice::default()
    }
}

#[test]
fn r6_p1_1_cleanup_enoent_after_external_table_wipe_triggers_full_resync() {
    use rk_proxy_nft::{DEFAULT_MAX_GENID_RETRIES, ERRNO_EAGAIN, SetElemData};

    let cfg = ProxyConfig::for_node("node-a");
    let svc = r6_make_svc("wipe-app", "10.96.81.1", "TCP", 80, 8080, 0, "None");
    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("wipe-app", "TCP", 8080, &["10.244.8.1"])],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("wipe-app", "TCP", 8080, &["10.244.8.2"])],
    );

    let backend = FakeNftBackend::new();
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st0).expect("gen 0 sync");
    assert_eq!(applier.active_generation(), Some(0));

    // Gen 0 -> Gen 1 full sync where post-cutover cleanup exhausts retries so Gen 0 stays pending.
    applier.backend().inject_error_after(
        2,
        NftError::kernel(ERRNO_EAGAIN, "cleanup", "transient EAGAIN #0"),
    );
    for i in 1..=DEFAULT_MAX_GENID_RETRIES {
        applier.backend().inject_error(NftError::kernel(
            ERRNO_EAGAIN,
            "cleanup",
            format!("transient EAGAIN #{i}"),
        ));
    }
    let err = applier
        .sync_full(&st1)
        .expect_err("cleanup EAGAIN must propagate with committed_report");
    assert!(err.nft_committed());
    assert_eq!(applier.active_generation(), Some(1));
    assert!(applier.has_pending_cleanup());

    // Simulate external deletion of the entire `inet rustkube_proxy` table BEFORE cleanup retry!
    applier
        .backend()
        .simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
    assert!(
        !applier
            .backend()
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
    );

    // Retry with an EMPTY model diff: cleanup hits ENOENT, checks `list_table_objects`,
    // detects missing active table/generation, and rebuilds ALL rules via FullResyncFallback!
    let empty = diff(&st1, &st1);
    let rep = applier
        .apply_diff(&empty, &st1)
        .expect("empty-diff cleanup retry after wipe must rebuild table");
    assert_eq!(
        rep.kind,
        ApplyKind::FullResyncFallback,
        "cleanup ENOENT with wiped table must NOT silently return NoOp"
    );
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_cleanup());

    let snap = applier.backend().state_snapshot();
    let tbl = snap
        .tables
        .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
        .expect("table must be restored");
    let single_set = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    let vip_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 81, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl.sets[&single_set].elements.get(&vip_key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 8, 2), 8080).to_vec()
        )),
        "Service VIP rule must be restored after external table wipe"
    );

    // Also verify post-cutover cleanup ENOENT during `sync_full` sets `needs_full_resync = true`
    // if the table is wiped right after cutover!
    let wipe_on_cleanup_backend = {
        use rk_proxy_nft::{CommitStats, NftBackend, NftTransaction, TableInventory};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct WipeBeforeCleanupBackend {
            inner: Arc<FakeNftBackend>,
            wipe_at_call: usize,
            calls: AtomicUsize,
        }
        impl NftBackend for WipeBeforeCleanupBackend {
            fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
                let c = self.calls.fetch_add(1, Ordering::SeqCst);
                if c == self.wipe_at_call {
                    self.inner
                        .simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
                }
                self.inner.apply_transaction(txn)
            }
            /// R6 P1-1: pinned batches go through this backend's hooked
            /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
            fn apply_transaction_at_genid(
                &self,
                txn: &rk_proxy_nft::NftTransaction,
                _genid: u32,
            ) -> Result<rk_proxy_nft::CommitStats, NftError> {
                self.apply_transaction(txn)
            }
            fn get_genid(&self) -> Result<u32, NftError> {
                self.inner.get_genid()
            }
            fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
                self.inner.list_table_objects(table)
            }
            fn max_datagram_bytes(&self) -> usize {
                self.inner.max_datagram_bytes()
            }
            fn probe_table_owner(
                &self,
                table: &str,
            ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
                self.inner.probe_table_owner(table)
            }
        }
        let inner = Arc::new(FakeNftBackend::new());
        // Call 0: gen0 bootstrap (merged single). Call 1: gen1 prepare. Call 2: gen1 cutover.
        // Call 3: gen1 cleanup -> wipe table immediately before cleanup executes!
        (
            Arc::clone(&inner),
            WipeBeforeCleanupBackend {
                inner,
                wipe_at_call: 3,
                calls: AtomicUsize::new(0),
            },
        )
    };
    let (inner_wipe, wrapped_wipe) = wipe_on_cleanup_backend;
    let mut applier2 = ProxyNftApplier::new(wrapped_wipe).expect("applier2");
    applier2.sync_full(&st0).expect("gen0");
    let err2 = applier2
        .sync_full(&st1)
        .expect_err("wipe before post-cutover cleanup must fail and flag needs_full_resync");
    assert!(err2.nft_committed());
    assert!(
        applier2.needs_full_resync(),
        "missing active table on cleanup ENOENT MUST set needs_full_resync"
    );
    let rep2 = applier2
        .apply_diff(&empty, &st1)
        .expect("follow-up empty diff recovers via FullResyncFallback");
    assert_eq!(rep2.kind, ApplyKind::FullResyncFallback);
    assert!(!applier2.needs_full_resync());
    assert!(
        inner_wipe
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
    );
}

#[test]
fn r6_p1_2_desync_fallback_runs_inventory_and_allocates_disjoint_gen2_over_live_gen1() {
    use rk_proxy_nft::SetElemData;
    use std::sync::Arc;

    let cfg = ProxyConfig::for_node("node-a");
    let svc_main = r6_make_svc("main-svc", "10.96.82.1", "TCP", 80, 8080, 0, "None");
    let svc_stale = r6_make_svc("stale-svc", "10.96.82.99", "TCP", 80, 8080, 0, "None");

    let st_gen0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_main),
        &[r6_make_eps("main-svc", "TCP", 8080, &["10.244.8.10"])],
    );
    let st_ext_gen1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_stale),
        &[r6_make_eps("stale-svc", "TCP", 8080, &["10.244.8.99"])],
    );
    let st_desired = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_main),
        &[r6_make_eps("main-svc", "TCP", 8080, &["10.244.8.11"])],
    );

    let shared_backend = Arc::new(FakeNftBackend::new());
    let mut applier = ProxyNftApplier::new(Arc::clone(&shared_backend)).expect("main applier");
    applier.sync_full(&st_gen0).expect("main boots Gen 0");
    assert_eq!(applier.active_generation(), Some(0));
    assert!(!applier.needs_full_resync());

    // Simulate an external ruleset restore replacing Gen 0 with a live Gen 1 containing
    // a stale VIP (`10.96.82.99`) while `applier` still tracks Gen 0 (`next_sync_gen == 1`)!
    {
        let mut external_restore = adopt_live_marker(
            ProxyNftApplier::new(Arc::clone(&shared_backend)).expect("external applier"),
            &shared_backend,
        );
        external_restore
            .sync_full(&st_ext_gen1)
            .expect("external restore creates live Gen 1 and removes Gen 0");
        assert_eq!(external_restore.active_generation(), Some(1));
    }

    let history_before = shared_backend.batch_count();
    let rep = applier
        .apply_diff(&diff(&st_gen0, &st_desired), &st_desired)
        .expect("desync fallback must discover live Gen 1 and allocate disjoint Gen 2");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert_eq!(
        applier.active_generation(),
        Some(2),
        "fallback MUST run inventory discovery and allocate strictly disjoint Gen 2 (never live Gen 1)"
    );
    assert!(!applier.has_pending_cleanup());

    // Verify NO prepare batch before cutover touched or created any `_g1` objects!
    let history = shared_backend.history();
    let fallback_batches = &history[history_before..];
    let cutover_idx = fallback_batches
        .iter()
        .position(|rec| {
            rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        })
        .expect("fallback cutover batch");
    assert!(cutover_idx >= 1);
    for rec in &fallback_batches[..cutover_idx] {
        for op in &rec.transaction.ops {
            match op {
                NftOp::AddSet { spec, .. } => {
                    assert!(
                        !spec.name.ends_with("_g1"),
                        "prepare must never prepare into live Gen 1 set `{}`",
                        spec.name
                    );
                }
                NftOp::AddRegularChain { name, .. } => {
                    assert!(
                        !name.ends_with("_g1"),
                        "prepare must never prepare into live Gen 1 chain `{name}`"
                    );
                }
                NftOp::AddSetElems { set, .. } => {
                    assert!(
                        !set.ends_with("_g1"),
                        "prepare must never insert elements into live Gen 1 set `{set}`"
                    );
                }
                _ => {}
            }
        }
    }

    // Verify ALL stale Gen 1 objects and stale VIP `10.96.82.99` are cleaned up, and Gen 2 is live!
    let snap = shared_backend.state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(!tbl.chains.contains_key("disp_nat_g1"));
    assert!(!tbl.sets.contains_key("svc_dnat_single_v4_g1"));
    assert!(tbl.chains.contains_key("disp_nat_g2"));
    let single_g2 = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    assert_eq!(single_g2, "svc_dnat_single_v4_g2");
    let main_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 82, 1), Protocol::Tcp, 80).to_vec();
    let stale_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 82, 99), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl.sets[&single_g2].elements.get(&main_key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 8, 11), 8080).to_vec()
        ))
    );
    assert!(
        !tbl.sets[&single_g2].elements.contains_key(&stale_key),
        "stale VIP from external Gen 1 must NOT exist in Gen 2"
    );
}

#[test]
fn r6_p2_3_partial_cutover_retains_udp_eviction_history_when_desired_reverts() {
    use rk_proxy_nft::{
        CommitStats, FakeConntrackCleaner, NftBackend, NftTransaction, TableInventory,
        UdpConntrackTuple,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Backend wrapper that commits cutover datagram #1 (exposing UDP backend B) and
    // definitively fails cutover datagram #2 with a transient Io error!
    struct FailSecondCutoverBackend {
        inner: Arc<FakeNftBackend>,
        armed: AtomicBool,
        cutover_seen: AtomicUsize,
    }
    impl NftBackend for FailSecondCutoverBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cutover = txn.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::DeleteSetElems { set, .. }
                        if set == SET_SVC_DNAT_SINGLE_V4
                            || set == SET_SVC_VMAP_V4
                            || set == SET_NODEPORT_VMAP_V4
                )
            });
            if self.armed.load(Ordering::SeqCst) && is_cutover {
                let n = self.cutover_seen.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    self.armed.store(false, Ordering::SeqCst);
                    return Err(NftError::new(
                        NftErrorKind::Io,
                        "cutover batch 2",
                        "simulated failure after cutover batch 1 committed",
                    ));
                }
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let cfg = ProxyConfig::for_node("node-a");
    let udp_svc = r6_make_svc("udp-rev", "10.96.83.1", "UDP", 53, 5353, 30_453, "None");
    let mut svcs = vec![udp_svc];
    let mut eps_a = vec![r6_make_eps("udp-rev", "UDP", 5353, &["10.244.9.1"])];
    let mut eps_b = vec![r6_make_eps("udp-rev", "UDP", 5353, &["10.244.9.2"])];

    // Add 24 extra TCP services so `compiled.cutover` spans >= 2 datagrams under a 2 KiB cap!
    for i in 0u8..24 {
        let name = format!("pad-{i:02}");
        let vip = format!("10.96.83.{}", 10 + i);
        svcs.push(r6_make_svc(&name, &vip, "TCP", 80, 8080, 0, "None"));
        eps_a.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.10.{i}")],
        ));
        eps_b.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.11.{i}")],
        ));
    }

    let st_a = ProxyState::from_snapshots(&cfg, &svcs, &eps_a);
    let st_b = ProxyState::from_snapshots(&cfg, &svcs, &eps_b);

    let inner = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(2048));
    let wrapped = Arc::new(FailSecondCutoverBackend {
        inner: Arc::clone(&inner),
        armed: AtomicBool::new(false),
        cutover_seen: AtomicUsize::new(0),
    });
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped))
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 90, 10))]));

    applier.sync_full(&st_a).expect("initial sync_full with A");
    assert!(cleaner.evicted().is_empty());

    // Arm failure on cutover datagram #2: datagram #1 switches UDP service `10.96.83.1` ClusterIP
    // from A -> B, then datagram #2 (which carries NodePort 30453) fails before committing!
    let history_before_partial = inner.batch_count();
    wrapped.armed.store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st_a, &st_b), &st_b)
        .expect_err("second cutover datagram must fail");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert!(
        wrapped.cutover_seen.load(Ordering::SeqCst) >= 2,
        "test must split cutover across >= 2 datagrams so datagram 1 committed"
    );
    assert!(
        applier.needs_full_resync(),
        "partial cutover failure must flag needs_full_resync"
    );

    // Verify directly from committed history which UDP dispatch key actually committed in
    // datagram #1: ClusterIP `10.96.83.1:53` committed, while NodePort `30453` did NOT commit!
    let udp_vip_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 83, 1), Protocol::Udp, 53).to_vec();
    let partial_history = inner.history();
    let committed_partial = &partial_history[history_before_partial..];
    let committed_clusterip = committed_partial.iter().any(|rec| {
        rec.transaction.ops.iter().any(|op| {
            matches!(
                op,
                NftOp::AddSetElems { set, elems, .. }
                    if (set == SET_SVC_DNAT_SINGLE_V4 || set == SET_SVC_VMAP_V4)
                        && elems.iter().any(|e| e.key == udp_vip_key)
            )
        })
    });
    let committed_nodeport = committed_partial.iter().any(|rec| {
        rec.transaction.ops.iter().any(|op| {
            matches!(
                op,
                NftOp::AddSetElems { set, .. } if set == SET_NODEPORT_VMAP_V4
            )
        })
    });
    assert!(
        committed_clusterip,
        "datagram #1 must have committed UDP ClusterIP 10.96.83.1:53"
    );
    assert!(
        !committed_nodeport,
        "NodePort 30453 was in failed datagram #2 and must NOT have committed"
    );
    assert_eq!(
        applier.retained_exposed_udp_route_count(),
        1,
        "only the 1 committed ClusterIP route should be retained as exposed"
    );

    // Desired state now REVERTS back to A before recovery retry!
    // Tracked state still has A and desired state is A — without retaining partially exposed B,
    // recovery would never evict UDP flows opened to B during the partial cutover window!
    let rep = applier
        .apply_diff(&diff(&st_a, &st_a), &st_a)
        .expect("recovery resync back to A succeeds");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_udp_evictions());
    assert_eq!(applier.retained_exposed_udp_route_count(), 0);

    let evicted = cleaner.evicted();
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 83, 1)),
            service_port: 53,
            backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 2)),
            backend_port: 5353,
        }),
        "recovery resync MUST evict ClusterIP UDP flow to partially exposed backend B (evicted={evicted:?})"
    );
    assert!(
        !evicted.contains(&UdpConntrackTuple {
            service_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 90, 10)),
            service_port: 30_453,
            backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 9, 2)),
            backend_port: 5353,
        }),
        "uncommitted NodePort datagram #2 must NOT be falsely marked exposed or evicted (evicted={evicted:?})"
    );
    assert!(
        !evicted
            .iter()
            .any(|t| t.backend_ip == IpAddr::V4(Ipv4Addr::new(10, 244, 9, 1))),
        "active backend A must NOT be evicted"
    );
}

#[test]
fn r6_p2_4_re_enabling_affinity_with_pending_cleanup_allocates_disjoint_map_name() {
    use rk_proxy_nft::{CommitStats, NftBackend, NftTransaction, TableInventory};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Simulates a lost cleanup ACK: executes the DeleteSet(aff_*) transaction in the kernel
    // (deleting the old map), then returns `AmbiguousCommit` so `aff_<id>` remains in
    // `pending_cleanup`!
    struct LostCleanupAckBackend {
        inner: Arc<FakeNftBackend>,
        lose_next_delete_set_ack: AtomicBool,
    }
    impl NftBackend for LostCleanupAckBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let deletes_aff = txn
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::DeleteSet { name, .. } if name.starts_with("aff_")));
            let res = self.inner.apply_transaction(txn)?;
            if deletes_aff && self.lose_next_delete_set_ack.swap(false, Ordering::SeqCst) {
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "nft batch recv",
                    "simulated lost ACK after DeleteSet(aff_*) committed in kernel",
                ));
            }
            Ok(res)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let cfg = ProxyConfig::for_node("node-a");
    let svc_aff = r6_make_svc("aff-svc", "10.96.84.1", "TCP", 80, 8080, 0, "ClientIP");
    let svc_none = r6_make_svc("aff-svc", "10.96.84.1", "TCP", 80, 8080, 0, "None");
    let eps = r6_make_eps("aff-svc", "TCP", 8080, &["10.244.12.1", "10.244.12.2"]);

    // Use a small max_datagram_bytes so disable-affinity runs staged prepare/cutover/cleanup
    // rather than merging into a single datagram!
    let mut svcs_aff = vec![svc_aff];
    let mut svcs_none = vec![svc_none];
    let mut eps_all = vec![eps];
    // Add extra service updated alongside disable-affinity so the diff splits into staged batches.
    let pad_a = r6_make_svc("aff-pad", "10.96.84.2", "TCP", 80, 8080, 0, "None");
    svcs_aff.push(pad_a.clone());
    svcs_none.push(pad_a);
    let mut eps_aff = eps_all.clone();
    eps_aff.push(r6_make_eps(
        "aff-pad",
        "TCP",
        8080,
        &[
            "10.244.12.10",
            "10.244.12.11",
            "10.244.12.12",
            "10.244.12.13",
        ],
    ));
    eps_all.push(r6_make_eps(
        "aff-pad",
        "TCP",
        8080,
        &[
            "10.244.12.20",
            "10.244.12.21",
            "10.244.12.22",
            "10.244.12.23",
        ],
    ));

    let st_aff = ProxyState::from_snapshots(&cfg, &svcs_aff, &eps_aff);
    let st_none = ProxyState::from_snapshots(&cfg, &svcs_none, &eps_all);

    let inner = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(1600));
    let wrapped = Arc::new(LostCleanupAckBackend {
        inner: Arc::clone(&inner),
        lose_next_delete_set_ack: AtomicBool::new(false),
    });
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped)).expect("applier");
    applier
        .sync_full(&st_aff)
        .expect("initial sync with ClientIP");

    let snap0 = inner.state_snapshot();
    let tbl0 = &snap0.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let orig_aff_name = tbl0
        .sets
        .keys()
        .find(|k| k.starts_with("aff_"))
        .cloned()
        .expect("initial affinity map");

    // Step 1: Disable affinity with lost cleanup ACK -> `orig_aff_name` is deleted in kernel
    // yet remains queued in `pending_cleanup`!
    wrapped
        .lose_next_delete_set_ack
        .store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st_aff, &st_none), &st_none)
        .expect_err("lost cleanup ACK must return AmbiguousCommit with committed_report");
    assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit);
    assert!(err.nft_committed());
    assert!(applier.has_pending_cleanup());
    assert!(
        !inner.state_snapshot().tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())]
            .sets
            .contains_key(&orig_aff_name),
        "lost-ACK cleanup actually deleted `{orig_aff_name}` in the kernel"
    );

    // Step 2: Re-enable ClientIP affinity BEFORE cleanup retry!
    // Must allocate a DISJOINT affinity map name so pending cleanup's DeleteSet(`orig_aff_name`)
    // NEVER targets the newly active replacement or hits EBUSY!
    let history_before_reenable = inner.batch_count();
    let rep = applier
        .apply_diff(&diff(&st_none, &st_aff), &st_aff)
        .expect("re-enabling affinity with pending cleanup must succeed without EBUSY");
    assert_eq!(rep.kind, ApplyKind::Incremental);
    assert!(!applier.has_pending_cleanup());

    let snap_after = inner.state_snapshot();
    let tbl_after = &snap_after.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let new_aff_names: Vec<&String> = tbl_after
        .sets
        .keys()
        .filter(|k| k.starts_with("aff_"))
        .collect();
    assert_eq!(new_aff_names.len(), 1, "exactly one live affinity map");
    let new_aff_name = new_aff_names[0];
    assert_ne!(
        new_aff_name, &orig_aff_name,
        "re-enabled affinity map MUST NOT reuse `{orig_aff_name}` while it is in pending_cleanup"
    );

    // Confirm no batch during re-enable ever issued DeleteSet on `new_aff_name`!
    for rec in &inner.history()[history_before_reenable..] {
        for op in &rec.transaction.ops {
            if let NftOp::DeleteSet { name, .. } = op {
                assert_ne!(
                    name, new_aff_name,
                    "pending cleanup must NEVER issue DeleteSet against live `{new_aff_name}`"
                );
            }
        }
    }
}

#[test]
fn r6_p2_5_failed_incremental_prepare_queues_orphans_into_pending_cleanup() {
    use std::collections::BTreeSet;

    let cfg = ProxyConfig::for_node("node-a");
    let mut svcs = Vec::new();
    let mut eps0 = Vec::new();
    let mut eps1 = Vec::new();
    // 6 multi-backend services ensure incremental `prepare` spans >= 2 datagrams at 2 KiB cap.
    for i in 0u8..6 {
        let name = format!("prep-{i:02}");
        let vip = format!("10.96.85.{}", 10 + i);
        svcs.push(r6_make_svc(&name, &vip, "TCP", 80, 8080, 0, "None"));
        eps0.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.13.{i}"), &format!("10.244.14.{i}")],
        ));
        eps1.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.15.{i}"), &format!("10.244.16.{i}")],
        ));
    }

    let st0 = ProxyState::from_snapshots(&cfg, &svcs, &eps0);
    let st1 = ProxyState::from_snapshots(&cfg, &svcs, &eps1);

    let backend = FakeNftBackend::new().with_max_datagram_bytes(2048);
    let mut applier = ProxyNftApplier::new(backend).expect("applier");
    applier.sync_full(&st0).expect("initial Gen 0 sync");
    assert_eq!(applier.active_generation(), Some(0));

    let snap_before = applier.backend().state_snapshot();
    let tbl_before = &snap_before.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let chains_before: BTreeSet<String> = tbl_before.chains.keys().cloned().collect();
    let sets_before: BTreeSet<String> = tbl_before.sets.keys().cloned().collect();

    // Let prepare batch 0 succeed, then fail prepare batch 1 definitively with a transient Io error!
    applier.backend().inject_error_after(
        1,
        NftError::new(NftErrorKind::Io, "prepare batch 2", "transient io error"),
    );
    let err = applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect_err("prepare batch 2 must fail transiently");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert!(
        !applier.needs_full_resync(),
        "definite prepare failure must NOT require full resync"
    );
    assert!(
        applier.has_pending_cleanup(),
        "orphaned chains/sets from committed prepare batch 1 MUST be tracked in has_pending_cleanup()"
    );

    // Record the exact orphaned chains and sets left behind by prepare batch 1.
    let snap_orphan = applier.backend().state_snapshot();
    let tbl_orphan = &snap_orphan.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let orphan_chains: Vec<String> = tbl_orphan
        .chains
        .keys()
        .filter(|c| !chains_before.contains(*c))
        .cloned()
        .collect();
    let orphan_sets: Vec<String> = tbl_orphan
        .sets
        .keys()
        .filter(|s| !sets_before.contains(*s))
        .cloned()
        .collect();
    assert!(
        !orphan_chains.is_empty() && !orphan_sets.is_empty(),
        "prepare batch 1 must have created real kernel chains and sets"
    );

    // Retry the incremental sync: must stay Incremental (Gen 0, NOT full resync) AND delete
    // EVERY orphaned chain and set from the failed prepare batch 1!
    let rep = applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("incremental retry must succeed and clean up prepare orphans");
    assert_eq!(rep.kind, ApplyKind::Incremental);
    assert_eq!(applier.active_generation(), Some(0));
    assert!(!applier.has_pending_cleanup());

    let snap_after = applier.backend().state_snapshot();
    let tbl_after = &snap_after.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    for ch in &orphan_chains {
        assert!(
            !tbl_after.chains.contains_key(ch),
            "orphaned prepare chain `{ch}` leaked after incremental retry"
        );
    }
    for s in &orphan_sets {
        assert!(
            !tbl_after.sets.contains_key(s),
            "orphaned prepare set `{s}` leaked after incremental retry"
        );
    }
}

/// FORWARD DROP diagnostics: an all-tables `NFT_MSG_GETCHAIN` dump of a Docker host
/// (iptables-nft `ip filter FORWARD`, hook forward, priority 0, policy drop) surfaces
/// the hook and policy, so the server can tell pod -> pod traffic would be dropped.
#[test]
fn chain_info_dump_surfaces_a_docker_forward_chain_with_policy_drop() {
    use rk_proxy_nft::{
        AF_UNSPEC, ChainInfo, NF_ACCEPT, NF_DROP, NF_INET_FORWARD, NFPROTO_IPV4, NFT_MSG_NEWCHAIN,
        encode_getchain_dump_all_request, parse_chain_info_dump_datagram,
    };

    const NLMSG_DONE_TYPE: u16 = 3;
    const NFTA_CHAIN_TABLE: u16 = 1;
    const NFTA_CHAIN_NAME: u16 = 3;
    const NFTA_CHAIN_HOOK: u16 = 4;
    const NFTA_CHAIN_POLICY: u16 = 5;
    const NFTA_CHAIN_TYPE: u16 = 7;
    const NFTA_HOOK_HOOKNUM: u16 = 1;
    const NFTA_HOOK_PRIORITY: u16 = 2;
    const NLA_F_NESTED: u16 = 0x8000;

    let nla = |buf: &mut Vec<u8>, kind: u16, val: &[u8]| {
        let len = u16::try_from(4 + val.len()).expect("nla len");
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(val);
        buf.resize(buf.len() + (align4(usize::from(len)) - usize::from(len)), 0);
    };
    let seq = 4242u32;
    let chain = |buf: &mut Vec<u8>,
                 family: u8,
                 table: &[u8],
                 name: &[u8],
                 base: Option<(u32, i32, u32, &[u8])>| {
        let start = buf.len();
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&nft_msg_type(NFT_MSG_NEWCHAIN).to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[family, 0, 0, 0]);
        nla(buf, NFTA_CHAIN_TABLE, table);
        nla(buf, NFTA_CHAIN_NAME, name);
        if let Some((hooknum, prio, policy, ty)) = base {
            let mut hook = Vec::new();
            nla(&mut hook, NFTA_HOOK_HOOKNUM, &hooknum.to_be_bytes());
            nla(&mut hook, NFTA_HOOK_PRIORITY, &prio.to_be_bytes());
            nla(buf, NFTA_CHAIN_HOOK | NLA_F_NESTED, &hook);
            nla(buf, NFTA_CHAIN_POLICY, &policy.to_be_bytes());
            nla(buf, NFTA_CHAIN_TYPE, ty);
        }
        let len = u32::try_from(buf.len() - start).expect("nlmsg len");
        buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    };

    // `nft list chain ip filter FORWARD` on a Docker host:
    //   chain FORWARD { type filter hook forward priority filter; policy drop; ... }
    let mut dump = Vec::new();
    chain(
        &mut dump,
        NFPROTO_IPV4,
        b"filter\0",
        b"FORWARD\0",
        Some((NF_INET_FORWARD, 0, NF_DROP, b"filter\0")),
    );
    chain(&mut dump, NFPROTO_IPV4, b"filter\0", b"DOCKER-USER\0", None);
    chain(
        &mut dump,
        NFPROTO_INET,
        b"firewalld\0",
        b"filter_FORWARD\0",
        Some((NF_INET_FORWARD, 10, NF_ACCEPT, b"filter\0")),
    );
    chain(
        &mut dump,
        NFPROTO_IPV4,
        b"nat\0",
        b"POSTROUTING\0",
        Some((4, 100, NF_ACCEPT, b"nat\0")),
    );
    // Another tool's chain with a non-UTF-8 name is skipped, not an error.
    chain(
        &mut dump,
        NFPROTO_INET,
        b"foreign\0",
        b"\xff\xfe\0",
        Some((NF_INET_FORWARD, 0, NF_DROP, b"filter\0")),
    );
    let mut chains: Vec<ChainInfo> = Vec::new();
    assert!(!parse_chain_info_dump_datagram(&dump, seq, Some(0), &mut chains).expect("parse"));
    let mut done = Vec::new();
    let start = done.len();
    done.extend_from_slice(&20u32.to_ne_bytes());
    done.extend_from_slice(&NLMSG_DONE_TYPE.to_ne_bytes());
    done.extend_from_slice(&0u16.to_ne_bytes());
    done.extend_from_slice(&seq.to_ne_bytes());
    done.extend_from_slice(&0u32.to_ne_bytes());
    done.extend_from_slice(&0i32.to_ne_bytes());
    assert_eq!(done.len() - start, 20);
    assert!(parse_chain_info_dump_datagram(&done, seq, Some(0), &mut chains).expect("done"));

    assert_eq!(chains.len(), 4, "{chains:?}");
    let fwd = &chains[0];
    assert_eq!(
        *fwd,
        ChainInfo {
            family: NFPROTO_IPV4,
            table: "filter".to_owned(),
            name: "FORWARD".to_owned(),
            hooknum: Some(NF_INET_FORWARD),
            priority: Some(0),
            policy: Some(NF_DROP),
            chain_type: Some("filter".to_owned()),
        }
    );
    assert!(fwd.is_base() && fwd.drops_by_policy_on(NF_INET_FORWARD));
    assert!(!chains[1].is_base() && chains[1].policy.is_none());
    assert!(!chains[2].drops_by_policy_on(NF_INET_FORWARD));
    assert_eq!(chains[2].priority, Some(10));
    assert!(!chains[3].drops_by_policy_on(NF_INET_FORWARD));
    let dropping: Vec<_> = chains
        .iter()
        .filter(|c| c.drops_by_policy_on(NF_INET_FORWARD))
        .map(|c| format!("{}/{}", c.table, c.name))
        .collect();
    assert_eq!(dropping, ["filter/FORWARD"]);

    // A frame of another dump (seq) never lands in `out`.
    let mut other = Vec::new();
    assert!(!parse_chain_info_dump_datagram(&dump, seq + 1, Some(0), &mut other).expect("skip"));
    assert!(other.is_empty());

    // The all-tables request carries no NFTA_CHAIN_TABLE filter: nlmsghdr + nfgenmsg only.
    let (req, _seq) = encode_getchain_dump_all_request(AF_UNSPEC).expect("encode");
    assert_eq!(req.len(), 16 + 4);
    assert_eq!(req[16], AF_UNSPEC);
}

#[test]
fn r6_p2_6_foreign_non_utf8_chain_and_set_names_skipped_in_dump_parsers() {
    use rk_proxy_nft::{
        NFT_MSG_NEWCHAIN, NFT_MSG_NEWSET, parse_chain_dump_datagram, parse_set_dump_datagram,
    };

    const NLMSG_DONE_TYPE: u16 = 3;
    const NFTA_CHAIN_TABLE_ATTR: u16 = 1;
    const NFTA_CHAIN_NAME_ATTR: u16 = 3;
    const NFTA_CHAIN_HOOK_ATTR: u16 = 4;
    const NFTA_SET_TABLE_ATTR: u16 = 1;
    const NFTA_SET_NAME_ATTR: u16 = 2;
    const NFTA_SET_FLAGS_ATTR: u16 = 3;
    const NFT_SET_ANON: u32 = 0x1;

    let push_raw_nla = |buf: &mut Vec<u8>, kind: u16, val: &[u8]| {
        let len = u16::try_from(4 + val.len()).expect("nla len");
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(val);
        let pad = align4(usize::from(len)) - usize::from(len);
        buf.resize(buf.len() + pad, 0);
    };
    let finish_msg = |buf: &mut Vec<u8>, start: usize| {
        let len = u32::try_from(buf.len() - start).expect("nlmsg len");
        buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
        let pad = align4(buf.len() - start) - (buf.len() - start);
        buf.resize(buf.len() + pad, 0);
    };
    let start_msg = |buf: &mut Vec<u8>, msg_type: u16, seq: u32| -> usize {
        let start = buf.len();
        buf.extend_from_slice(&0u32.to_ne_bytes()); // len placeholder
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        start
    };

    let seq = 555u32;

    // 1. GETCHAIN dump with foreign non-UTF-8 chain name (even BEFORE table attr!) and
    //    foreign non-UTF-8 table name, followed by owned `rustkube_proxy` chains.
    let mut chain_buf = Vec::new();
    // Foreign table with invalid UTF-8 chain name placed BEFORE table name.
    let s1 = start_msg(&mut chain_buf, nft_msg_type(NFT_MSG_NEWCHAIN), seq);
    chain_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_NAME_ATTR, b"\xff\xfe\0");
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_TABLE_ATTR, b"foreign_tbl\0");
    finish_msg(&mut chain_buf, s1);

    // Foreign table with invalid UTF-8 table name AND invalid UTF-8 chain name.
    let s2 = start_msg(&mut chain_buf, nft_msg_type(NFT_MSG_NEWCHAIN), seq);
    chain_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_TABLE_ATTR, b"\x80\xff\0");
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_NAME_ATTR, b"\xff\xfe\0");
    finish_msg(&mut chain_buf, s2);

    // Owned table base chain + regular chain.
    let s3 = start_msg(&mut chain_buf, nft_msg_type(NFT_MSG_NEWCHAIN), seq);
    chain_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_TABLE_ATTR, b"rustkube_proxy\0");
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_NAME_ATTR, b"prerouting\0");
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_HOOK_ATTR, &[0u8; 4]);
    finish_msg(&mut chain_buf, s3);

    let s4 = start_msg(&mut chain_buf, nft_msg_type(NFT_MSG_NEWCHAIN), seq);
    chain_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_TABLE_ATTR, b"rustkube_proxy\0");
    push_raw_nla(&mut chain_buf, NFTA_CHAIN_NAME_ATTR, b"disp_nat_g0\0");
    finish_msg(&mut chain_buf, s4);

    let sd = start_msg(&mut chain_buf, NLMSG_DONE_TYPE, seq);
    chain_buf.extend_from_slice(&0i32.to_ne_bytes());
    finish_msg(&mut chain_buf, sd);

    let mut parsed_chains = Vec::new();
    let done =
        parse_chain_dump_datagram(&chain_buf, seq, Some(0), RUSTKUBE_TABLE, &mut parsed_chains)
            .expect("foreign non-UTF-8 chain names must be skipped without error");
    assert!(done);
    assert_eq!(
        parsed_chains,
        vec![
            ("prerouting".to_owned(), true),
            ("disp_nat_g0".to_owned(), false),
        ]
    );

    // 2. GETSET dump with foreign non-UTF-8 set name (placed BEFORE table attr),
    //    foreign non-UTF-8 table name, anonymous owned set, and owned named set.
    let mut set_buf = Vec::new();
    let t1 = start_msg(&mut set_buf, nft_msg_type(NFT_MSG_NEWSET), seq);
    set_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut set_buf, NFTA_SET_NAME_ATTR, b"\xff\xfe\0");
    push_raw_nla(&mut set_buf, NFTA_SET_TABLE_ATTR, b"foreign_tbl\0");
    finish_msg(&mut set_buf, t1);

    let t2 = start_msg(&mut set_buf, nft_msg_type(NFT_MSG_NEWSET), seq);
    set_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut set_buf, NFTA_SET_TABLE_ATTR, b"\x80\xff\0");
    push_raw_nla(&mut set_buf, NFTA_SET_NAME_ATTR, b"\xff\xfe\0");
    finish_msg(&mut set_buf, t2);

    // Anonymous set in owned table (skipped without decoding name).
    let t3 = start_msg(&mut set_buf, nft_msg_type(NFT_MSG_NEWSET), seq);
    set_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut set_buf, NFTA_SET_TABLE_ATTR, b"rustkube_proxy\0");
    push_raw_nla(&mut set_buf, NFTA_SET_NAME_ATTR, b"\xff\xfe\0");
    push_raw_nla(
        &mut set_buf,
        NFTA_SET_FLAGS_ATTR,
        &NFT_SET_ANON.to_be_bytes(),
    );
    finish_msg(&mut set_buf, t3);

    // Owned named set.
    let t4 = start_msg(&mut set_buf, nft_msg_type(NFT_MSG_NEWSET), seq);
    set_buf.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut set_buf, NFTA_SET_TABLE_ATTR, b"rustkube_proxy\0");
    push_raw_nla(&mut set_buf, NFTA_SET_NAME_ATTR, b"svc_vmap_v4\0");
    finish_msg(&mut set_buf, t4);

    let td = start_msg(&mut set_buf, NLMSG_DONE_TYPE, seq);
    set_buf.extend_from_slice(&0i32.to_ne_bytes());
    finish_msg(&mut set_buf, td);

    let mut parsed_sets = Vec::new();
    let done_s = parse_set_dump_datagram(&set_buf, seq, Some(0), RUSTKUBE_TABLE, &mut parsed_sets)
        .expect("foreign non-UTF-8 set names must be skipped without error");
    assert!(done_s);
    assert_eq!(parsed_sets, vec!["svc_vmap_v4".to_owned()]);

    // 3. Corrupt non-UTF-8 chain/set name inside OUR OWN table still fails closed with Protocol!
    let mut bad_owned = Vec::new();
    let b1 = start_msg(&mut bad_owned, nft_msg_type(NFT_MSG_NEWCHAIN), seq);
    bad_owned.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    push_raw_nla(&mut bad_owned, NFTA_CHAIN_TABLE_ATTR, b"rustkube_proxy\0");
    push_raw_nla(&mut bad_owned, NFTA_CHAIN_NAME_ATTR, b"\xff\xfe\0");
    finish_msg(&mut bad_owned, b1);
    let mut bad_out = Vec::new();
    let err_owned =
        parse_chain_dump_datagram(&bad_owned, seq, Some(0), RUSTKUBE_TABLE, &mut bad_out)
            .expect_err("non-UTF-8 chain name in our OWN table must still fail closed");
    assert_eq!(err_owned.kind(), NftErrorKind::Protocol);
}

#[test]
fn r7_p1_1_cleanup_enoent_verifies_after_last_enoent_and_survives_transient_inventory_error() {
    use rk_proxy_nft::{CommitStats, ERRNO_EAGAIN, NftBackend, NftTransaction, TableInventory};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let cfg = ProxyConfig::for_node("node-a");
    let svc = r6_make_svc("cleanup-race", "10.96.91.1", "TCP", 80, 8080, 0, "None");
    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("cleanup-race", "TCP", 8080, &["10.244.18.1"])],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("cleanup-race", "TCP", 8080, &["10.244.18.2"])],
    );
    let empty = diff(&st1, &st1);

    // Part A: Table is wiped AFTER the first successful inventory check and BEFORE the first
    // single-op cleanup retry (so EVERY single-op retry returns ENOENT with `saw_ok == false`)!
    struct WipeAfterFirstInventoryBackend {
        inner: Arc<FakeNftBackend>,
        delete_one_retired_on_cleanup_batch: AtomicBool,
        wipe_after_first_inv: AtomicBool,
        inv_calls: AtomicUsize,
        single_retries_ok: AtomicUsize,
        single_retries_enoent: AtomicUsize,
        /// R6 P1-1: owner probes that found the table absent (each batch is
        /// probed before its pinned commit, so a single-op retry against the
        /// wiped table is refused there with `ENOENT`, never sent).
        absent_probes: AtomicUsize,
    }
    impl NftBackend for WipeAfterFirstInventoryBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cleanup_batch = txn.ops.len() > 1
                && txn.ops.iter().any(
                    |op| matches!(op, NftOp::DeleteChain { name, .. } if name == "disp_nat_g0"),
                );
            if is_cleanup_batch
                && self
                    .delete_one_retired_on_cleanup_batch
                    .swap(false, Ordering::SeqCst)
            {
                // Externally delete ONLY one retired Gen 0 chain so the cleanup batch fails with
                // ENOENT while the active Gen 1 generation is still completely intact!
                let mut del = NftTransaction::new();
                del.push(NftOp::FlushChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    chain: "disp_nat_g0".to_owned(),
                });
                del.push(NftOp::DeleteChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    name: "disp_nat_g0".to_owned(),
                });
                self.inner
                    .apply_transaction(&del)
                    .expect("externally delete retired chain");
            }
            let res = self.inner.apply_transaction(txn);
            if txn.ops.len() == 1 {
                match &res {
                    Ok(_) => {
                        self.single_retries_ok.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e)
                        if e.kind()
                            == NftErrorKind::Kernel {
                                errno: ERRNO_ENOENT,
                            } =>
                    {
                        self.single_retries_enoent.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
            res
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            let inv = self.inner.list_table_objects(table)?;
            let n = self.inv_calls.fetch_add(1, Ordering::SeqCst);
            // n == 0 is initial bootstrap discovery; n == 1 is the pre-retry cleanup ENOENT check!
            if n == 1 && self.wipe_after_first_inv.swap(false, Ordering::SeqCst) {
                // Wipe the entire table IMMEDIATELY AFTER returning the intact first inventory
                // check and BEFORE the first single-op cleanup retry executes!
                self.inner
                    .simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
            }
            Ok(inv)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            let probe = self.inner.probe_table_owner(table)?;
            if probe == rk_proxy_nft::TableOwnerProbe::Absent {
                self.absent_probes.fetch_add(1, Ordering::SeqCst);
            }
            Ok(probe)
        }
    }

    let inner_a = Arc::new(FakeNftBackend::new());
    let wrapped_a = Arc::new(WipeAfterFirstInventoryBackend {
        inner: Arc::clone(&inner_a),
        delete_one_retired_on_cleanup_batch: AtomicBool::new(true),
        wipe_after_first_inv: AtomicBool::new(true),
        inv_calls: AtomicUsize::new(0),
        single_retries_ok: AtomicUsize::new(0),
        single_retries_enoent: AtomicUsize::new(0),
        absent_probes: AtomicUsize::new(0),
    });
    let mut applier_a = ProxyNftApplier::new(Arc::clone(&wrapped_a)).expect("applier_a");
    applier_a.sync_full(&st0).expect("gen0");
    let err_a = applier_a
        .sync_full(&st1)
        .expect_err("table wipe after first inventory check must be detected after last ENOENT");
    assert_eq!(
        err_a.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );
    assert!(err_a.nft_committed());
    assert_eq!(
        wrapped_a.single_retries_ok.load(Ordering::SeqCst),
        0,
        "every single-op retry must have failed with ENOENT (saw_ok == false)"
    );
    // R6 P1-1: each single-op retry is owner-probed before its pinned
    // commit; against the wiped table that probe yields the `ENOENT` (the
    // batch is never sent), so the retries hit ENOENT at the probe.
    assert!(
        wrapped_a.absent_probes.load(Ordering::SeqCst) > 0,
        "single-op retries must have executed and hit ENOENT"
    );
    assert_eq!(
        wrapped_a.single_retries_enoent.load(Ordering::SeqCst),
        0,
        "nothing is sent into an absent table"
    );
    assert!(
        applier_a.needs_full_resync(),
        "post-ENOENT inventory check MUST detect table wipe and set needs_full_resync = true"
    );
    let rep_a = applier_a
        .apply_diff(&empty, &st1)
        .expect("follow-up empty diff recovers wiped table via FullResyncFallback");
    assert_eq!(rep_a.kind, ApplyKind::FullResyncFallback);
    assert!(!applier_a.needs_full_resync());
    assert!(
        inner_a
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
    );

    // Part B: Transient EAGAIN on the post-ENOENT inventory check MUST keep
    // `has_pending_cleanup() == true` until a later inventory check succeeds (or detects a wipe)!
    struct TransientPostEnoentInventoryBackend {
        inner: Arc<FakeNftBackend>,
        delete_one_retired_on_cleanup_batch: AtomicBool,
        fail_post_enoent_inv_once: AtomicBool,
        inv_calls: AtomicUsize,
    }
    impl NftBackend for TransientPostEnoentInventoryBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cleanup_batch = txn.ops.len() > 1
                && txn.ops.iter().any(
                    |op| matches!(op, NftOp::DeleteChain { name, .. } if name == "disp_nat_g0"),
                );
            if is_cleanup_batch
                && self
                    .delete_one_retired_on_cleanup_batch
                    .swap(false, Ordering::SeqCst)
            {
                let mut del = NftTransaction::new();
                del.push(NftOp::FlushChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    chain: "disp_nat_g0".to_owned(),
                });
                del.push(NftOp::DeleteChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    name: "disp_nat_g0".to_owned(),
                });
                self.inner
                    .apply_transaction(&del)
                    .expect("externally delete retired chain");
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            let n = self.inv_calls.fetch_add(1, Ordering::SeqCst);
            // n == 0: bootstrap discovery; n == 1: pre-retry check (Ok);
            // n == 2: post-ENOENT verification check -> return transient EAGAIN!
            if n == 2 && self.fail_post_enoent_inv_once.swap(false, Ordering::SeqCst) {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "list_table_objects",
                    "transient EAGAIN during post-ENOENT verification",
                ));
            }
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let inner_b = Arc::new(FakeNftBackend::new());
    let wrapped_b = Arc::new(TransientPostEnoentInventoryBackend {
        inner: Arc::clone(&inner_b),
        delete_one_retired_on_cleanup_batch: AtomicBool::new(true),
        fail_post_enoent_inv_once: AtomicBool::new(true),
        inv_calls: AtomicUsize::new(0),
    });
    let mut applier_b = ProxyNftApplier::new(Arc::clone(&wrapped_b)).expect("applier_b");
    applier_b.sync_full(&st0).expect("gen0");
    let err_b = applier_b
        .sync_full(&st1)
        .expect_err("transient EAGAIN on post-ENOENT inventory check must propagate");
    assert_eq!(
        err_b.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(err_b.nft_committed());
    assert!(!applier_b.needs_full_resync());
    assert!(
        applier_b.has_pending_cleanup(),
        "has_pending_cleanup() MUST remain true when post-ENOENT inventory verification failed transiently"
    );

    // Retry on empty diff: runs the deferred post-ENOENT inventory check, confirms Gen 1 is intact,
    // and clears `has_pending_cleanup()`!
    let rep_b = applier_b
        .apply_diff(&empty, &st1)
        .expect("deferred post-ENOENT inventory verification succeeds on retry");
    assert_eq!(rep_b.kind, ApplyKind::NoOp);
    assert!(!applier_b.has_pending_cleanup());
    assert!(!applier_b.needs_full_resync());
    assert_eq!(
        wrapped_b.inv_calls.load(Ordering::SeqCst),
        4,
        "retry must execute the deferred post-ENOENT inventory check"
    );
}

#[test]
fn r7_p1_2_definite_full_sync_cutover_enoent_triggers_inventory_and_disjoint_gen3() {
    use rk_proxy_nft::{CommitStats, NftBackend, NftTransaction, SetElemData, TableInventory};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut cfg0 = ProxyConfig::for_node("node-a");
    cfg0.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 95, 10))];
    let mut cfg1 = ProxyConfig::for_node("node-a");
    cfg1.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 95, 20))];

    let svc_main = r6_make_svc("cutover-main", "10.96.92.1", "TCP", 80, 8080, 0, "None");
    let svc_ext = r6_make_svc("cutover-ext", "10.96.92.99", "TCP", 80, 8080, 0, "None");

    let st0 = ProxyState::from_snapshots(
        &cfg0,
        std::slice::from_ref(&svc_main),
        &[r6_make_eps("cutover-main", "TCP", 8080, &["10.244.19.1"])],
    );
    let st_cfg1 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc_main),
        &[r6_make_eps("cutover-main", "TCP", 8080, &["10.244.19.2"])],
    );
    let st_ext_gen2 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc_ext),
        &[r6_make_eps("cutover-ext", "TCP", 8080, &["10.244.19.99"])],
    );

    // Backend wrapper: lets main applier prepare Gen 1, then immediately before the Gen 1
    // hook-swap cutover runs, an external restore replaces the table with live Gen 2 (removing
    // `disp_nat_g1`) so the Gen 1 hook swap fails DEFINITELY at index 0 with ENOENT!
    struct ExternalRestoreBeforeCutoverBackend {
        inner: Arc<FakeNftBackend>,
        st_ext: ProxyState,
        armed: AtomicBool,
    }
    impl NftBackend for ExternalRestoreBeforeCutoverBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_gen1_cutover = txn.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::AddRule { chain, exprs, .. }
                        if chain == "prerouting"
                            && exprs.iter().any(|e| matches!(
                                e,
                                rk_proxy_nft::NftExpr::ImmediateVerdict { chain: Some(c), .. }
                                    if c == "disp_nat_g1"
                            ))
                )
            });
            if is_gen1_cutover && self.armed.swap(false, Ordering::SeqCst) {
                // External restore inspects existing Gen 0 + prepared Gen 1, allocates live Gen 2,
                // cuts over to Gen 2, and cleans up Gen 0 + Gen 1 (deleting `disp_nat_g1`).
                let mut ext = adopt_live_marker(
                    ProxyNftApplier::new(Arc::clone(&self.inner)).expect("external applier"),
                    &self.inner,
                );
                ext.sync_full(&self.st_ext)
                    .expect("external restore installs live Gen 2");
                assert_eq!(ext.active_generation(), Some(2));
                // Match real Linux `nft_verdict_init` returning ENOENT for missing `disp_nat_g1`.
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    "NEWRULE prerouting",
                    "jump target chain disp_nat_g1 does not exist after external restore",
                ));
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let inner = Arc::new(FakeNftBackend::new());
    let wrapped = Arc::new(ExternalRestoreBeforeCutoverBackend {
        inner: Arc::clone(&inner),
        st_ext: st_ext_gen2,
        armed: AtomicBool::new(false),
    });
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped)).expect("applier");
    applier.sync_full(&st0).expect("boot Gen 0");
    assert_eq!(applier.active_generation(), Some(0));

    // Config-triggered full sync prepares Gen 1, then cutover hits definite ENOENT at index 0
    // after external restore installed live Gen 2!
    wrapped.armed.store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st0, &st_cfg1), &st_cfg1)
        .expect_err("Gen 1 hook swap must fail with definite ENOENT");
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_ENOENT
        }
    );
    assert!(
        applier.needs_full_resync(),
        "definite full-sync cutover ENOENT MUST set needs_full_resync = true"
    );

    // Next sync MUST run `list_table_objects`, discover live Gen 2, and allocate disjoint Gen 3
    // WITHOUT ever touching or preparing into live Gen 2 (`_g2`)!
    let history_before_retry = inner.batch_count();
    let rep = applier
        .sync_full(&st_cfg1)
        .expect("retry full sync discovers live Gen 2 and allocates disjoint Gen 3");
    assert_eq!(rep.kind, ApplyKind::FullSync);
    assert_eq!(
        applier.active_generation(),
        Some(3),
        "must allocate strictly disjoint Gen 3 over live Gen 2"
    );
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_cleanup());

    let history = inner.history();
    let retry_batches = &history[history_before_retry..];
    let cutover_idx = retry_batches
        .iter()
        .position(|rec| {
            rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        })
        .expect("Gen 3 cutover batch");
    for rec in &retry_batches[..cutover_idx] {
        for op in &rec.transaction.ops {
            match op {
                NftOp::AddSet { spec, .. } => {
                    assert!(
                        !spec.name.ends_with("_g2"),
                        "prepare must NEVER prepare into live Gen 2 set `{}`",
                        spec.name
                    );
                }
                NftOp::AddRegularChain { name, .. } => {
                    assert!(
                        !name.ends_with("_g2"),
                        "prepare must NEVER prepare into live Gen 2 chain `{name}`"
                    );
                }
                NftOp::AddSetElems { set, .. } => {
                    assert!(
                        !set.ends_with("_g2"),
                        "prepare must NEVER insert elements into live Gen 2 set `{set}`"
                    );
                }
                _ => {}
            }
        }
    }

    let snap = inner.state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(!tbl.chains.contains_key("disp_nat_g2"));
    assert!(tbl.chains.contains_key("disp_nat_g3"));
    let single_g3 = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    assert_eq!(single_g3, "svc_dnat_single_v4_g3");
    let main_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 92, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl.sets[&single_g3].elements.get(&main_key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 19, 2), 8080).to_vec()
        ))
    );
}

#[test]
fn r7_p2_3_temporary_udp_nodeport_added_in_ambiguous_cutover_then_reverted_evicts_nodeport() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let cfg = ProxyConfig::for_node("node-a");
    let svc_cluster = r6_make_svc("udp-tmp-np", "10.96.93.1", "UDP", 53, 5353, 0, "None");
    let svc_with_np = r6_make_svc("udp-tmp-np", "10.96.93.1", "UDP", 53, 5353, 30_553, "None");
    let eps = r6_make_eps("udp-tmp-np", "UDP", 5353, &["10.244.20.1"]);

    let st_cluster = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_cluster),
        std::slice::from_ref(&eps),
    );
    let st_with_np = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_with_np),
        std::slice::from_ref(&eps),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 91, 10))]));

    applier
        .sync_full(&st_cluster)
        .expect("initial cluster-only sync");
    assert!(cleaner.evicted().is_empty());

    // Add temporary NodePort 30553 on the SAME backend 10.244.20.1:5353, failing with
    // AmbiguousCommit on the cutover!
    applier.backend().inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "nft batch recv",
        "simulated timeout after adding temporary UDP NodePort",
    ));
    let err = applier
        .apply_diff(&diff(&st_cluster, &st_with_np), &st_with_np)
        .expect_err("ambiguous cutover error must propagate");
    assert!(err.is_ambiguous_commit());
    assert!(applier.needs_full_resync());
    assert!(applier.retained_exposed_udp_route_count() > 0);

    // Desired state reverts back to ClusterIP-only (NodePort removed while SAME backend
    // 10.244.20.1:5353 stays active on ClusterIP)!
    let rep = applier
        .apply_diff(&diff(&st_cluster, &st_cluster), &st_cluster)
        .expect("recovery resync back to ClusterIP-only succeeds");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_udp_evictions());
    assert_eq!(applier.retained_exposed_udp_route_count(), 0);

    let evicted = cleaner.evicted();
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 91, 10)),
            service_port: 30_553,
            backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 20, 1)),
            backend_port: 5353,
        }),
        "recovery MUST evict stale temporary NodePort->backend conntrack entry (evicted={evicted:?})"
    );
    assert!(
        !evicted
            .iter()
            .any(|t| t.service_ip == IpAddr::V4(Ipv4Addr::new(10, 96, 93, 1))),
        "still-active ClusterIP->backend entry must NOT be evicted (evicted={evicted:?})"
    );
}

#[test]
fn r7_p2_4_committed_clusterip_datagram_does_not_evict_untouched_nodeport_on_other_service() {
    use rk_proxy_nft::{
        CommitStats, FakeConntrackCleaner, NftBackend, NftTransaction, TableInventory,
        UdpConntrackTuple,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FailSecondCutoverBackend {
        inner: Arc<FakeNftBackend>,
        armed: AtomicBool,
        cutover_seen: AtomicUsize,
    }
    impl NftBackend for FailSecondCutoverBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cutover = txn.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::DeleteSetElems { set, .. }
                        if set == SET_SVC_DNAT_SINGLE_V4
                            || set == SET_SVC_VMAP_V4
                            || set == SET_NODEPORT_VMAP_V4
                )
            });
            if self.armed.load(Ordering::SeqCst) && is_cutover {
                let n = self.cutover_seen.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    self.armed.store(false, Ordering::SeqCst);
                    return Err(NftError::new(
                        NftErrorKind::Io,
                        "cutover batch 2",
                        "simulated failure before NodePort cutover datagram",
                    ));
                }
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let cfg = ProxyConfig::for_node("node-a");
    // Service A initially owns NodePort 30653 -> backend X (10.244.21.1:5353).
    // Service B initially has ClusterIP 10.96.94.2:53 -> backend Y (10.244.21.2:5353) and NO NodePort.
    let svc_a_0 = r6_make_svc("svc-a", "10.96.94.1", "UDP", 53, 5353, 30_653, "None");
    let svc_b_0 = r6_make_svc("svc-b", "10.96.94.2", "UDP", 53, 5353, 0, "None");

    // Target st1: move NodePort 30653 from Service A to Service B AND switch Service B to backend X!
    let svc_a_1 = r6_make_svc("svc-a", "10.96.94.1", "UDP", 53, 5353, 0, "None");
    let svc_b_1 = r6_make_svc("svc-b", "10.96.94.2", "UDP", 53, 5353, 30_653, "None");

    let mut svcs0 = vec![svc_a_0, svc_b_0];
    let mut svcs1 = vec![svc_a_1, svc_b_1];
    let mut eps0 = vec![
        r6_make_eps("svc-a", "UDP", 5353, &["10.244.21.1"]),
        r6_make_eps("svc-b", "UDP", 5353, &["10.244.21.2"]),
    ];
    let mut eps1 = vec![
        r6_make_eps("svc-a", "UDP", 5353, &["10.244.21.1"]),
        r6_make_eps("svc-b", "UDP", 5353, &["10.244.21.1"]),
    ];

    // Pad with 24 TCP services (`10.96.94.10..33`) so `DispatchKey::Vip(10.96.94.2, Udp, 53)`
    // commits in cutover datagram #1 while `DispatchKey::NodePort(V4, Udp, 30653)` lands in
    // failed cutover datagram #2!
    for i in 0u8..24 {
        let name = format!("np-pad-{i:02}");
        let vip = format!("10.96.94.{}", 10 + i);
        let pad_svc = r6_make_svc(&name, &vip, "TCP", 80, 8080, 0, "None");
        svcs0.push(pad_svc.clone());
        svcs1.push(pad_svc);
        eps0.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.22.{i}")],
        ));
        eps1.push(r6_make_eps(
            &name,
            "TCP",
            8080,
            &[&format!("10.244.23.{i}")],
        ));
    }

    let st0 = ProxyState::from_snapshots(&cfg, &svcs0, &eps0);
    let st1 = ProxyState::from_snapshots(&cfg, &svcs1, &eps1);

    let inner = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(2048));
    let wrapped = Arc::new(FailSecondCutoverBackend {
        inner: Arc::clone(&inner),
        armed: AtomicBool::new(false),
        cutover_seen: AtomicUsize::new(0),
    });
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped))
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 92, 10))]));

    applier.sync_full(&st0).expect("initial sync");
    assert!(cleaner.evicted().is_empty());

    let history_before = inner.batch_count();
    wrapped.armed.store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect_err("second cutover datagram must fail");
    assert_eq!(err.kind(), NftErrorKind::Io);
    assert!(wrapped.cutover_seen.load(Ordering::SeqCst) >= 2);
    assert!(applier.needs_full_resync());

    // Confirm ClusterIP datagram #1 committed Service A (`10.96.94.1:53`) and Service B
    // (`10.96.94.2:53`), while NodePort 30653 (in failed datagram #2) did NOT commit!
    let svc_a_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 94, 1), Protocol::Udp, 53).to_vec();
    let svc_b_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 94, 2), Protocol::Udp, 53).to_vec();
    let committed = &inner.history()[history_before..];
    assert!(
        committed.iter().any(|rec| {
            rec.transaction.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::AddSetElems { set, elems, .. }
                        if (set == SET_SVC_DNAT_SINGLE_V4 || set == SET_SVC_VMAP_V4)
                            && elems.iter().any(|e| e.key == svc_a_key)
                )
            })
        }),
        "Service A's ClusterIP datagram must have committed"
    );
    assert!(
        committed.iter().any(|rec| {
            rec.transaction.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::AddSetElems { set, elems, .. }
                        if (set == SET_SVC_DNAT_SINGLE_V4 || set == SET_SVC_VMAP_V4)
                            && elems.iter().any(|e| e.key == svc_b_key)
                )
            })
        }),
        "Service B's ClusterIP datagram must have committed"
    );
    assert!(
        !committed.iter().any(|rec| {
            rec.transaction.ops.iter().any(|op| {
                matches!(
                    op,
                    NftOp::AddSetElems { set, .. } if set == SET_NODEPORT_VMAP_V4
                )
            })
        }),
        "NodePort 30653 datagram must NOT have committed"
    );
    assert_eq!(
        applier.retained_exposed_udp_route_count(),
        2,
        "only the 2 committed ClusterIP routes (A and B) may be marked exposed — NEVER uncommitted NodePort 30653"
    );

    // Desired state reverts to st0 (Service A keeps NodePort 30653 -> X; Service B drops X back to Y).
    let rep = applier
        .apply_diff(&diff(&st0, &st0), &st0)
        .expect("recovery resync back to st0 succeeds");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert!(!applier.needs_full_resync());
    assert_eq!(applier.retained_exposed_udp_route_count(), 0);

    let evicted = cleaner.evicted();
    // Service B's committed ClusterIP 10.96.94.2:53 -> X MUST be evicted!
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 94, 2)),
            service_port: 53,
            backend_ip: IpAddr::V4(Ipv4Addr::new(10, 244, 21, 1)),
            backend_port: 5353,
        }),
        "committed Service B ClusterIP -> X must be evicted on revert (evicted={evicted:?})"
    );
    // Service A's untouched NodePort 30653 -> X MUST NOT be evicted!
    assert!(
        !evicted.iter().any(|t| t.service_port == 30_653),
        "Service A's untouched live NodePort 30653 -> X must NEVER be evicted (evicted={evicted:?})"
    );
    // Service A's ClusterIP and Service B's active backend Y MUST NOT be evicted!
    assert!(
        !evicted
            .iter()
            .any(|t| t.service_ip == IpAddr::V4(Ipv4Addr::new(10, 96, 94, 1))),
        "Service A's active ClusterIP must NOT be evicted"
    );
    assert!(
        !evicted
            .iter()
            .any(|t| t.backend_ip == IpAddr::V4(Ipv4Addr::new(10, 244, 21, 2))),
        "Service B's active backend Y must NOT be evicted"
    );
}

#[test]
fn r7_p2_5_repeated_ambiguous_full_cutovers_deduplicate_retained_udp_routes() {
    use rk_proxy_nft::{
        CommitStats, FakeConntrackCleaner, NftBackend, NftTransaction, TableInventory,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AmbiguousFullCutoverBackend {
        inner: Arc<FakeNftBackend>,
        fail_cutover: AtomicBool,
    }
    impl NftBackend for AmbiguousFullCutoverBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_full_cutover = txn
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"));
            if is_full_cutover && self.fail_cutover.load(Ordering::SeqCst) {
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "full cutover recv",
                    "simulated repeated ambiguous full cutover",
                ));
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let cfg = ProxyConfig::for_node("node-a");
    let svc1 = r6_make_svc("udp-dedup-1", "10.96.95.1", "UDP", 53, 5353, 30_753, "None");
    let svc2 = r6_make_svc("udp-dedup-2", "10.96.95.2", "UDP", 53, 5353, 30_754, "None");
    let st0 = ProxyState::empty(cfg.clone());
    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[svc1, svc2],
        &[
            r6_make_eps("udp-dedup-1", "UDP", 5353, &["10.244.24.1", "10.244.24.2"]),
            r6_make_eps("udp-dedup-2", "UDP", 5353, &["10.244.24.3", "10.244.24.4"]),
        ],
    );

    let inner = Arc::new(FakeNftBackend::new());
    let wrapped = Arc::new(AmbiguousFullCutoverBackend {
        inner: Arc::clone(&inner),
        fail_cutover: AtomicBool::new(false),
    });
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped))
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 93, 10))]));

    applier.sync_full(&st0).expect("boot Gen 0");
    assert_eq!(applier.retained_exposed_udp_route_count(), 0);

    // Repeat 8 ambiguous full cutovers with identical UDP Services:
    // 2 services * (1 ClusterIP + 1 NodePort) * 2 backends = 8 unique routes.
    wrapped.fail_cutover.store(true, Ordering::SeqCst);
    for attempt in 0..8 {
        let err = applier
            .sync_full(&st1)
            .expect_err("ambiguous full cutover must fail");
        assert!(err.is_ambiguous_commit());
        assert_eq!(
            applier.retained_exposed_udp_route_count(),
            8,
            "attempt #{attempt}: retained exposed UDP route count must stay strictly deduplicated at 8"
        );
    }

    // Allow recovery back to empty st0: drains all 8 deduplicated routes and evicts each once!
    wrapped.fail_cutover.store(false, Ordering::SeqCst);
    applier
        .sync_full(&st0)
        .expect("recovery sync back to empty state succeeds");
    assert_eq!(applier.retained_exposed_udp_route_count(), 0);
    assert_eq!(
        cleaner.evicted().len(),
        8,
        "recovery must evict exactly the 8 unique exposed UDP routes without duplicates"
    );
}

#[test]
fn r8_p1_1_config_change_sync_full_honors_verify_active_gen_and_discovers_gen2() {
    use rk_proxy_nft::{
        CommitStats, ERRNO_EAGAIN, NftBackend, NftTransaction, SetElemData, TableInventory,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let mut cfg0 = ProxyConfig::for_node("node-a");
    cfg0.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 96, 10))];
    let mut cfg1 = ProxyConfig::for_node("node-a");
    cfg1.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 96, 20))];

    let svc = r6_make_svc("verify-gen", "10.96.96.1", "TCP", 80, 8080, 0, "None");
    let svc_ext = r6_make_svc("verify-ext", "10.96.96.99", "TCP", 80, 8080, 0, "None");

    let st0 = ProxyState::from_snapshots(
        &cfg0,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-gen", "TCP", 8080, &["10.244.29.1"])],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg0,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-gen", "TCP", 8080, &["10.244.29.2"])],
    );
    let st_cfg1 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-gen", "TCP", 8080, &["10.244.29.3"])],
    );
    let st_ext_gen2 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc_ext),
        &[r6_make_eps("verify-ext", "TCP", 8080, &["10.244.29.99"])],
    );

    struct PostEnoentEagainBackend {
        inner: Arc<FakeNftBackend>,
        delete_one_retired_on_cleanup_batch: AtomicBool,
        fail_post_enoent_inv_once: AtomicBool,
        inv_calls: AtomicUsize,
    }
    impl NftBackend for PostEnoentEagainBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cleanup_batch = txn.ops.len() > 1
                && txn.ops.iter().any(
                    |op| matches!(op, NftOp::DeleteChain { name, .. } if name == "disp_nat_g0"),
                );
            if is_cleanup_batch
                && self
                    .delete_one_retired_on_cleanup_batch
                    .swap(false, Ordering::SeqCst)
            {
                let mut del = NftTransaction::new();
                del.push(NftOp::FlushChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    chain: "disp_nat_g0".to_owned(),
                });
                del.push(NftOp::DeleteChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    name: "disp_nat_g0".to_owned(),
                });
                self.inner
                    .apply_transaction(&del)
                    .expect("externally delete retired Gen 0 chain");
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            let n = self.inv_calls.fetch_add(1, Ordering::SeqCst);
            // n == 0: initial bootstrap; n == 1: pre-retry ENOENT check (Ok);
            // n == 2: post-ENOENT verification check -> return transient EAGAIN!
            if n == 2 && self.fail_post_enoent_inv_once.swap(false, Ordering::SeqCst) {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "list_table_objects",
                    "transient EAGAIN on post-ENOENT verification",
                ));
            }
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let inner = Arc::new(FakeNftBackend::new());
    let wrapped = Arc::new(PostEnoentEagainBackend {
        inner: Arc::clone(&inner),
        delete_one_retired_on_cleanup_batch: AtomicBool::new(true),
        fail_post_enoent_inv_once: AtomicBool::new(true),
        inv_calls: AtomicUsize::new(0),
    });
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped)).expect("applier");
    applier.sync_full(&st0).expect("boot Gen 0");
    assert_eq!(applier.active_generation(), Some(0));

    // Gen 1 cutover commits, then cleanup hits ENOENT and post-ENOENT inventory check returns
    // transient EAGAIN -> `verify_active_gen == true` while `needs_full_resync == false`!
    let err = applier
        .sync_full(&st1)
        .expect_err("post-ENOENT inventory check must return transient EAGAIN");
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(err.nft_committed());
    assert_eq!(applier.active_generation(), Some(1));
    assert!(!applier.needs_full_resync());
    assert!(applier.has_pending_cleanup());

    // External restore replaces Gen 1 with live Gen 2!
    let mut ext = adopt_live_marker(
        ProxyNftApplier::new(Arc::clone(&inner)).expect("external applier"),
        &inner,
    );
    ext.sync_full(&st_ext_gen2)
        .expect("external restore installs live Gen 2");
    assert_eq!(ext.active_generation(), Some(2));

    // A config-changed apply_diff routes to `sync_full`: because `verify_active_gen` is true,
    // `sync_full` MUST run `list_table_objects`, discover live Gen 2, allocate strictly disjoint
    // Gen 3 without ever preparing into `_g2`, clean up Gen 2, and clear `verify_active_gen`!
    let inv_before = wrapped.inv_calls.load(Ordering::SeqCst);
    let history_before = inner.batch_count();
    let rep = applier
        .apply_diff(&diff(&st1, &st_cfg1), &st_cfg1)
        .expect("config-changed sync_full must discover Gen 2 and allocate disjoint Gen 3");
    assert_eq!(rep.kind, ApplyKind::FullSync);
    assert!(
        wrapped.inv_calls.load(Ordering::SeqCst) > inv_before,
        "sync_full must invoke list_table_objects when verify_active_gen is true"
    );
    assert_eq!(
        applier.active_generation(),
        Some(3),
        "must allocate strictly disjoint Gen 3 over live Gen 2"
    );
    assert!(!applier.needs_full_resync());
    assert!(
        !applier.has_pending_cleanup(),
        "verify_active_gen and discovered Gen 2 cleanup must be cleared after Gen 3 cutover"
    );

    let history = inner.history();
    let batches = &history[history_before..];
    let cutover_idx = batches
        .iter()
        .position(|rec| {
            rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        })
        .expect("Gen 3 cutover batch");
    for rec in &batches[..cutover_idx] {
        for op in &rec.transaction.ops {
            match op {
                NftOp::AddSet { spec, .. } => {
                    assert!(
                        !spec.name.ends_with("_g2"),
                        "prepare must NEVER touch live Gen 2 set `{}`",
                        spec.name
                    );
                }
                NftOp::AddRegularChain { name, .. } => {
                    assert!(
                        !name.ends_with("_g2"),
                        "prepare must NEVER touch live Gen 2 chain `{name}`"
                    );
                }
                NftOp::AddSetElems { set, .. } => {
                    assert!(
                        !set.ends_with("_g2"),
                        "prepare must NEVER insert into live Gen 2 set `{set}`"
                    );
                }
                _ => {}
            }
        }
    }

    let snap = inner.state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(!tbl.chains.contains_key("disp_nat_g2"));
    assert!(tbl.chains.contains_key("disp_nat_g3"));
    let single_g3 = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    assert_eq!(single_g3, "svc_dnat_single_v4_g3");
    let key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 96, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl.sets[&single_g3].elements.get(&key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 29, 3), 8080).to_vec()
        ))
    );
}

/// RC16FC-07-R5-2 (was: R8 P2-2 required evicting the in-cluster flows of a
/// terminating local fallback): a terminating local backend that is still
/// SERVING keeps every UDP flow (upstream cleanup.go:74-86 ignores traffic
/// policy and termination); once it stops serving, its external fallback
/// exposure is evicted and the reconcile deletes its in-cluster flow.
#[test]
fn r8_p2_2_terminating_local_backend_keeps_its_udp_flows_until_it_stops_serving() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let cfg = ProxyConfig::for_node("node-a");
    let ext_ip = "198.51.100.10";
    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 97, 10));
    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-etp-local".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.97.1".to_owned(),
            external_ips: vec![ext_ip.to_owned()],
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_853,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_serving: bool, local_term: bool| {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-etp-local".to_owned());
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-etp-local-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(vec![
                Endpoint {
                    addresses: Some(vec!["10.244.30.1".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(local_ready),
                        serving: Some(local_serving),
                        terminating: Some(local_term),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                },
                Endpoint {
                    addresses: Some(vec!["10.244.30.2".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-b".to_owned()),
                    ..Endpoint::default()
                },
            ]),
            ..EndpointSlice::default()
        }
    };

    // st0: local pod 10.244.30.1 is ready + remote pod 10.244.30.2 is ready.
    //      external_endpoints = [local], cluster_endpoints = [local, remote].
    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(true, true, false)],
    );
    // st1: local pod starts terminating while still serving; remote pod stays ready.
    //      external_endpoints = [local] (external fallback!), cluster_endpoints = [remote]!
    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(false, true, true)],
    );
    // st2: local pod stops serving completely; only remote pod remains.
    //      external_endpoints = [], cluster_endpoints = [remote].
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(false, false, true)],
    );

    let local_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 30, 1));
    let remote_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 30, 2));
    let rule1 = st1.services.values().next().expect("compiled rule in st1");
    assert_eq!(rule1.external_endpoints.len(), 1);
    assert_eq!(rule1.external_endpoints[0].ip, local_ip);
    assert_eq!(rule1.cluster_endpoints.len(), 1);
    assert_eq!(rule1.cluster_endpoints[0].ip, remote_ip);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));

    applier.sync_full(&st0).expect("initial sync");
    assert!(cleaner.evicted().is_empty());

    let in_cluster = rc16fc07_flow(
        17,
        ("10.244.40.9", 9),
        ("10.96.97.1", 53),
        ("10.244.30.1", 5353),
    );
    cleaner.insert_entry(in_cluster);

    // Transition st0 -> st1: the local backend stays in the `external_endpoints`
    // fallback but LEAVES `cluster_endpoints` while it is still serving: no
    // flow to it is evicted (nor the remote backend's).
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("terminating local transition succeeds");
    let evicted1 = cleaner.evicted();
    assert!(
        evicted1.is_empty(),
        "a serving backend keeps its flows: {evicted1:?}"
    );
    assert_eq!(cleaner.entries(), vec![in_cluster]);

    // Transition st1 -> st2: local backend now leaves `external_endpoints` fallback too ->
    // its remaining ExternalOnly exposure on ExternalIP and NodePort MUST now be evicted!
    let count_before_st2 = evicted1.len();
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("final local removal succeeds");
    let evicted2 = &cleaner.evicted()[count_before_st2..];
    for (svc_ip, svc_port) in [
        (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 53),
        (node_ip, 30_853),
    ] {
        assert!(
            evicted2.contains(&UdpConntrackTuple {
                service_ip: svc_ip,
                service_port: svc_port,
                backend_ip: local_ip,
                backend_port: 5353,
            }),
            "retiring remaining ExternalOnly fallback MUST evict ({svc_ip}:{svc_port} -> {local_ip}:5353); evicted2={evicted2:?}"
        );
    }
    assert!(
        cleaner.entries().is_empty(),
        "the reconcile deletes the in-cluster flow of the backend that stopped serving"
    );
    assert!(
        !evicted2.iter().any(|t| t.backend_ip == remote_ip),
        "ready remote backend must NOT be evicted"
    );
}

#[test]
fn r8_p2_3_narrowing_all_local_node_port_scope_to_explicit_evicts_removed_node_addr() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let addr_a = IpAddr::V4(Ipv4Addr::new(192, 168, 98, 10));
    let addr_b = IpAddr::V4(Ipv4Addr::new(192, 168, 98, 20));
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 31, 1));

    let svc = r6_make_svc(
        "udp-scope-narrow",
        "10.96.98.1",
        "UDP",
        53,
        5353,
        30_854,
        "None",
    );
    let eps = r6_make_eps("udp-scope-narrow", "UDP", 5353, &["10.244.31.1"]);

    // Part A: AllLocal { addr_a, addr_b } -> Explicit { addr_a } must evict addr_b and keep addr_a!
    let cfg_all = ProxyConfig::for_node("node-a");
    let mut cfg_explicit = ProxyConfig::for_node("node-a");
    cfg_explicit.node_port_addresses = vec![addr_a];

    let st_all = ProxyState::from_snapshots(
        &cfg_all,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&eps),
    );
    let st_explicit = ProxyState::from_snapshots(
        &cfg_explicit,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&eps),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |ts| {
            if ts.exclude_cgnat_from_nodeport {
                Ok(vec![addr_a, addr_b])
            } else {
                Ok(vec![addr_a, addr_b, cgnat_ip])
            }
        });

    applier.sync_full(&st_all).expect("initial AllLocal sync");
    assert!(cleaner.evicted().is_empty());

    applier
        .apply_diff(&diff(&st_all, &st_explicit), &st_explicit)
        .expect("narrowing AllLocal -> Explicit succeeds");
    let evicted_a = cleaner.evicted();
    assert_eq!(
        evicted_a,
        vec![UdpConntrackTuple {
            service_ip: addr_b,
            service_port: 30_854,
            backend_ip,
            backend_port: 5353,
        }],
        "narrowing AllLocal {{A, B}} -> Explicit {{A}} MUST evict ONLY removed addr B (evicted={evicted_a:?})"
    );

    // Part B: Changing CGNAT exclusion on AllLocal (exclude=false -> exclude=true) must evict
    // ONLY the newly excluded CGNAT address while leaving addr_a and addr_b untouched!
    let mut cfg_all_incl_cgnat = ProxyConfig::for_node("node-a");
    cfg_all_incl_cgnat.tailscale.exclude_cgnat_from_nodeport = false;
    let st_incl_cgnat = ProxyState::from_snapshots(
        &cfg_all_incl_cgnat,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&eps),
    );
    let cleaner_b = FakeConntrackCleaner::new();
    let mut applier_b = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier_b")
        .with_conntrack_cleaner(cleaner_b.clone())
        .with_node_port_addr_discoverer(move |ts| {
            if ts.exclude_cgnat_from_nodeport {
                Ok(vec![addr_a, addr_b])
            } else {
                Ok(vec![addr_a, addr_b, cgnat_ip])
            }
        });
    applier_b
        .sync_full(&st_incl_cgnat)
        .expect("initial AllLocal(include CGNAT) sync");
    assert!(cleaner_b.evicted().is_empty());

    applier_b
        .apply_diff(&diff(&st_incl_cgnat, &st_all), &st_all)
        .expect("enabling CGNAT exclusion on AllLocal succeeds");
    let evicted_b = cleaner_b.evicted();
    assert_eq!(
        evicted_b,
        vec![UdpConntrackTuple {
            service_ip: cgnat_ip,
            service_port: 30_854,
            backend_ip,
            backend_port: 5353,
        }],
        "enabling CGNAT exclusion MUST evict ONLY the newly excluded CGNAT address (evicted={evicted_b:?})"
    );
}

#[test]
fn r8_p2_4_removing_node_port_does_not_evict_live_external_ip_tuple() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 99, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 99, 20));
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 32, 1));
    let cfg = ProxyConfig::for_node("node-a");

    // Service 1 actively serves `(node_ip_1, 30053) -> backend` via `externalIPs`.
    let svc_ext = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "svc-live-extip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.99.1".to_owned(),
            external_ips: vec!["192.168.99.10".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    // Service 2 temporarily serves NodePort `30053 -> backend` and then removes the NodePort.
    let svc_np_on = r6_make_svc("svc-temp-np", "10.96.99.2", "UDP", 53, 5353, 30_053, "None");
    let svc_np_off = r6_make_svc("svc-temp-np", "10.96.99.2", "UDP", 53, 5353, 0, "None");

    let eps = vec![
        r6_make_eps("svc-live-extip", "UDP", 5353, &["10.244.32.1"]),
        r6_make_eps("svc-temp-np", "UDP", 5353, &["10.244.32.1"]),
    ];
    let st0 = ProxyState::from_snapshots(&cfg, &[svc_ext.clone(), svc_np_on], &eps);
    let st1 = ProxyState::from_snapshots(&cfg, &[svc_ext, svc_np_off], &eps);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier.sync_full(&st0).expect("initial sync");
    assert!(cleaner.evicted().is_empty());

    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("removing Service 2 NodePort succeeds");
    let evicted = cleaner.evicted();
    assert!(
        !evicted.contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip,
            backend_port: 5353,
        }),
        "surviving ExternalIP (node_ip_1, 30053) -> backend MUST NOT be evicted (evicted={evicted:?})"
    );
    assert_eq!(
        evicted,
        vec![UdpConntrackTuple {
            service_ip: node_ip_2,
            service_port: 30_053,
            backend_ip,
            backend_port: 5353,
        }],
        "only non-surviving (node_ip_2, 30053) -> backend may be evicted (evicted={evicted:?})"
    );
}

#[test]
fn r8_p2_5_delayed_queued_eviction_revalidates_against_restored_node_port_route() {
    use rk_proxy_nft::{ERRNO_EAGAIN, FakeConntrackCleaner};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 10));
    let cfg = ProxyConfig::for_node("node-a");
    let svc_with_np = r6_make_svc(
        "udp-delayed-np",
        "10.96.100.1",
        "UDP",
        53,
        5353,
        30_054,
        "None",
    );
    let svc_no_np = r6_make_svc("udp-delayed-np", "10.96.100.1", "UDP", 53, 5353, 0, "None");
    let eps = r6_make_eps("udp-delayed-np", "UDP", 5353, &["10.244.33.1"]);

    let st_with_np = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_with_np),
        std::slice::from_ref(&eps),
    );
    let st_no_np = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_no_np),
        std::slice::from_ref(&eps),
    );

    let discover_calls = Arc::new(AtomicUsize::new(0));
    let discover_calls_cb = Arc::clone(&discover_calls);
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| {
            let n = discover_calls_cb.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "RTM_GETADDR",
                    "transient EAGAIN during NodePort eviction address discovery",
                ))
            } else {
                Ok(vec![node_ip])
            }
        });

    applier.sync_full(&st_with_np).expect("initial sync");
    assert!(cleaner.evicted().is_empty());

    // Step 1: Remove NodePort 30054 while local address discovery fails with EAGAIN ->
    // cutover commits and eviction stays queued in `pending_nodeport_udp_evictions`!
    let err = applier
        .apply_diff(&diff(&st_with_np, &st_no_np), &st_no_np)
        .expect_err("transient EAGAIN on address discovery must propagate");
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());
    assert!(cleaner.evicted().is_empty());

    // Step 2: Next cutover restores NodePort 30054 -> backend; retry resolves queued eviction
    // using the SAME local address dump, sees `(node_ip, 30054) -> backend` is active again in
    // the latest committed state, SKIPS the stale eviction, and clears the queued entry!
    applier
        .apply_diff(&diff(&st_no_np, &st_with_np), &st_with_np)
        .expect("restoring NodePort revalidates and drops stale queued eviction");
    assert!(!applier.has_pending_udp_evictions());
    assert_eq!(applier.pending_udp_eviction_count(), 0);
    assert!(
        cleaner.evicted().is_empty(),
        "stale delayed eviction MUST be skipped once NodePort route is restored (evicted={:?})",
        cleaner.evicted()
    );
    assert_eq!(
        discover_calls.load(Ordering::SeqCst),
        2,
        "retry must reuse the single cached local address dump for both queued intent and surviving NodePort expansion"
    );
}

#[test]
fn r9_p1_1_first_verification_read_eagain_after_cleanup_batch_enoent_forces_inventory_and_disjoint_gen3()
 {
    use rk_proxy_nft::{
        CommitStats, ERRNO_EAGAIN, NftBackend, NftTransaction, SetElemData, TableInventory,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let mut cfg0 = ProxyConfig::for_node("node-a");
    cfg0.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 101, 10))];
    let mut cfg1 = ProxyConfig::for_node("node-a");
    cfg1.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 101, 20))];

    let svc = r6_make_svc("verify-first", "10.96.101.1", "TCP", 80, 8080, 0, "None");
    let svc_ext = r6_make_svc(
        "verify-first-ext",
        "10.96.101.99",
        "TCP",
        80,
        8080,
        0,
        "None",
    );

    let st0 = ProxyState::from_snapshots(
        &cfg0,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-first", "TCP", 8080, &["10.244.40.1"])],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg0,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-first", "TCP", 8080, &["10.244.40.2"])],
    );
    let st_cfg1 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc),
        &[r6_make_eps("verify-first", "TCP", 8080, &["10.244.40.3"])],
    );
    let st_ext_gen2 = ProxyState::from_snapshots(
        &cfg1,
        std::slice::from_ref(&svc_ext),
        &[r6_make_eps(
            "verify-first-ext",
            "TCP",
            8080,
            &["10.244.40.99"],
        )],
    );

    struct FirstVerifyEagainBackend {
        inner: Arc<FakeNftBackend>,
        delete_one_retired_on_cleanup_batch: AtomicBool,
        fail_first_post_enoent_inv_once: AtomicBool,
        inv_calls: AtomicUsize,
    }
    impl NftBackend for FirstVerifyEagainBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cleanup_batch = txn.ops.len() > 1
                && txn.ops.iter().any(
                    |op| matches!(op, NftOp::DeleteChain { name, .. } if name == "disp_nat_g0"),
                );
            if is_cleanup_batch
                && self
                    .delete_one_retired_on_cleanup_batch
                    .swap(false, Ordering::SeqCst)
            {
                let mut del = NftTransaction::new();
                del.push(NftOp::FlushChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    chain: "disp_nat_g0".to_owned(),
                });
                del.push(NftOp::DeleteChain {
                    family: NFPROTO_INET,
                    table: RUSTKUBE_TABLE.to_owned(),
                    name: "disp_nat_g0".to_owned(),
                });
                self.inner
                    .apply_transaction(&del)
                    .expect("externally delete retired Gen 0 chain");
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            let n = self.inv_calls.fetch_add(1, Ordering::SeqCst);
            // n == 0: initial bootstrap; n == 1: the VERY FIRST verification read right after
            // cleanup batch ENOENT -> inject transient EAGAIN!
            if n == 1
                && self
                    .fail_first_post_enoent_inv_once
                    .swap(false, Ordering::SeqCst)
            {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "list_table_objects",
                    "transient EAGAIN on very first verification read after batch ENOENT",
                ));
            }
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let inner = Arc::new(FakeNftBackend::new());
    let wrapped = Arc::new(FirstVerifyEagainBackend {
        inner: Arc::clone(&inner),
        delete_one_retired_on_cleanup_batch: AtomicBool::new(true),
        fail_first_post_enoent_inv_once: AtomicBool::new(true),
        inv_calls: AtomicUsize::new(0),
    });
    let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped)).expect("applier");
    applier.sync_full(&st0).expect("boot Gen 0");
    assert_eq!(applier.active_generation(), Some(0));

    // Gen 1 cutover commits, cleanup batch hits ENOENT, and the VERY FIRST inventory read
    // returns EAGAIN -> `verify_active_gen` MUST already be `true`!
    let err = applier
        .sync_full(&st1)
        .expect_err("first verification read after batch ENOENT must return EAGAIN");
    assert_eq!(
        err.kind(),
        NftErrorKind::Kernel {
            errno: ERRNO_EAGAIN
        }
    );
    assert!(err.nft_committed());
    assert_eq!(applier.active_generation(), Some(1));
    assert!(!applier.needs_full_resync());
    assert!(applier.has_pending_cleanup());
    assert_eq!(
        wrapped.inv_calls.load(Ordering::SeqCst),
        2,
        "only bootstrap + first failed verification read should have run"
    );

    // External restore installs live Gen 2!
    let mut ext = adopt_live_marker(
        ProxyNftApplier::new(Arc::clone(&inner)).expect("external applier"),
        &inner,
    );
    ext.sync_full(&st_ext_gen2)
        .expect("external restore installs live Gen 2");
    assert_eq!(ext.active_generation(), Some(2));

    // Config-triggered sync_full MUST run inventory, discover Gen 2, and allocate disjoint Gen 3!
    let inv_before = wrapped.inv_calls.load(Ordering::SeqCst);
    let history_before = inner.batch_count();
    let rep = applier
        .apply_diff(&diff(&st1, &st_cfg1), &st_cfg1)
        .expect("config-triggered sync_full must discover Gen 2 and allocate disjoint Gen 3");
    assert_eq!(rep.kind, ApplyKind::FullSync);
    assert!(
        wrapped.inv_calls.load(Ordering::SeqCst) > inv_before,
        "sync_full must run list_table_objects when first post-ENOENT verification failed"
    );
    assert_eq!(applier.active_generation(), Some(3));
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_cleanup());

    let history = inner.history();
    let batches = &history[history_before..];
    let cutover_idx = batches
        .iter()
        .position(|rec| {
            rec.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        })
        .expect("Gen 3 cutover batch");
    for rec in &batches[..cutover_idx] {
        for op in &rec.transaction.ops {
            match op {
                NftOp::AddSet { spec, .. } => {
                    assert!(
                        !spec.name.ends_with("_g2"),
                        "prepare must NEVER touch live Gen 2 set `{}`",
                        spec.name
                    );
                }
                NftOp::AddRegularChain { name, .. } => {
                    assert!(
                        !name.ends_with("_g2"),
                        "prepare must NEVER touch live Gen 2 chain `{name}`"
                    );
                }
                NftOp::AddSetElems { set, .. } => {
                    assert!(
                        !set.ends_with("_g2"),
                        "prepare must NEVER insert into live Gen 2 set `{set}`"
                    );
                }
                _ => {}
            }
        }
    }

    let snap = inner.state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(!tbl.chains.contains_key("disp_nat_g2"));
    assert!(tbl.chains.contains_key("disp_nat_g3"));
    let single_g3 = applier.active_set_name(SET_SVC_DNAT_SINGLE_V4);
    assert_eq!(single_g3, "svc_dnat_single_v4_g3");
    let key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 101, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl.sets[&single_g3].elements.get(&key),
        Some(&SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 40, 3), 8080).to_vec()
        ))
    );
}

/// RC16FC-07-R5-2: a terminating local fallback that still serves keeps every
/// flow; once it stops serving, the eviction of its external exposure carries
/// the `ExternalOnly` origin filter.
#[test]
fn r9_p2_2_origin_scoped_conntrack_eviction_preserves_external_flow_on_in_cluster_retirement() {
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, UdpConntrackEviction,
        UdpConntrackTuple, UdpExposureOrigins, ct_entry_matches_targets,
    };

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![rk_proxy_model::IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 102, 10));
    let local_backend = IpAddr::V4(Ipv4Addr::new(10, 244, 41, 1));

    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-origin-filter".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.102.1".to_owned(),
            external_ips: vec!["203.0.113.25".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_953,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_serving: bool, local_term: bool| {
        let mut labels = BTreeMap::new();
        labels.insert(
            LABEL_SERVICE_NAME.to_owned(),
            "udp-origin-filter".to_owned(),
        );
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-origin-filter-eps".to_owned(),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(vec![
                Endpoint {
                    addresses: Some(vec!["10.244.41.1".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(local_ready),
                        serving: Some(local_serving),
                        terminating: Some(local_term),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                },
                Endpoint {
                    addresses: Some(vec!["10.244.41.2".to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-b".to_owned()),
                    ..Endpoint::default()
                },
            ]),
            ..EndpointSlice::default()
        }
    };

    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(true, true, false)],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(false, true, true)],
    );
    let st2 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[make_eps(false, false, true)],
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg)
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));

    applier.sync_full(&st0).expect("initial sync");
    assert!(cleaner.evicted_targets().is_empty());

    // Transition st0 -> st1: sole local backend becomes terminating fallback, still serving.
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("st0 -> st1 succeeds");

    // RC16FC-07-R5-2: the local backend is still serving: no flow to it is
    // evicted (upstream cleanup.go:74-86), whatever the origin.
    let targets1 = cleaner.evicted_targets();
    assert!(
        targets1.iter().all(|t| t.tuple.backend_ip != local_backend),
        "targets1={targets1:?}"
    );
    let np_tuple = UdpConntrackTuple {
        service_ip: node_ip,
        service_port: 30_953,
        backend_ip: local_backend,
        backend_port: 5353,
    };
    let udp = Protocol::Udp.number();
    let make_np_ct = |orig_src: IpAddr, src_port: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: orig_src,
            dst_ip: node_ip,
            proto: udp,
            src_port,
            dst_port: 30_953,
        },
        reply: CtTuple {
            src_ip: local_backend,
            dst_ip: orig_src,
            proto: udp,
            src_port: 5353,
            dst_port: src_port,
        },
        id: None,
    };
    let pod_flow = make_np_ct(IpAddr::V4(Ipv4Addr::new(10, 244, 99, 5)), 41_001);
    let host_flow = make_np_ct(node_ip, 41_002);
    let loopback_flow = make_np_ct(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_003);
    let external_client_flow = make_np_ct(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 41_004);

    // Transition st1 -> st2: local backend stops serving completely -> retires `ExternalOnly`!
    cleaner.clear();
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("st1 -> st2 succeeds");
    let targets2 = cleaner.evicted_targets();
    let classifier2 = cleaner.last_classifier();
    assert!(
        targets2.contains(&UdpConntrackEviction::new(
            np_tuple,
            UdpExposureOrigins::ExternalOnly
        )),
        "final NodePort removal MUST carry ExternalOnly origin filter; targets2={targets2:?}"
    );
    assert!(
        ct_entry_matches_targets(&external_client_flow, &targets2, &classifier2),
        "external client flow MUST now be deleted when ExternalOnly retires"
    );
    assert!(
        !ct_entry_matches_targets(&pod_flow, &targets2, &classifier2),
        "ExternalOnly eviction must NOT match pod flows"
    );
    assert!(
        !ct_entry_matches_targets(&host_flow, &targets2, &classifier2),
        "ExternalOnly eviction must NOT match host-local flows"
    );
    assert!(
        !ct_entry_matches_targets(&loopback_flow, &targets2, &classifier2),
        "ExternalOnly eviction must NOT match loopback flows"
    );
}

#[test]
fn r9_p2_3_vip_precedence_prevents_shadowed_node_port_from_suppressing_eviction() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 103, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 103, 20));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 42, 1));
    let backend_b = IpAddr::V4(Ipv4Addr::new(10, 244, 42, 2));
    let cfg = ProxyConfig::for_node("node-a");

    // Service 1 claims `(node_ip_1, 30053)` via ExternalIP (higher priority in `disp_nat` than
    // NodePort!) and transitions its UDP backend from A -> B.
    let svc_ext = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "svc-vip-extip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.103.1".to_owned(),
            external_ips: vec!["192.168.103.10".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_ext_removed_vip = Service {
        spec: ServiceSpec {
            external_ips: Vec::new(),
            ..svc_ext.spec.clone()
        },
        ..svc_ext.clone()
    };

    // Service 2 exposes NodePort `30053` continuously targeting backend A.
    let svc_np = r6_make_svc(
        "svc-shadowed-np",
        "10.96.103.2",
        "UDP",
        53,
        5353,
        30_053,
        "None",
    );

    let st0 = ProxyState::from_snapshots(
        &cfg,
        &[svc_ext.clone(), svc_np.clone()],
        &[
            r6_make_eps("svc-vip-extip", "UDP", 5353, &["10.244.42.1"]),
            r6_make_eps("svc-shadowed-np", "UDP", 5353, &["10.244.42.1"]),
        ],
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[svc_ext.clone(), svc_np.clone()],
        &[
            r6_make_eps("svc-vip-extip", "UDP", 5353, &["10.244.42.2"]),
            r6_make_eps("svc-shadowed-np", "UDP", 5353, &["10.244.42.1"]),
        ],
    );
    // st2: revert svc-vip-extip back to backend A, then st3 removes external_ips so NodePort A
    // actually becomes unshadowed and takes over `(node_ip_1, 30053) -> A`!
    let st3 = ProxyState::from_snapshots(
        &cfg,
        &[svc_ext_removed_vip, svc_np],
        &[
            r6_make_eps("svc-vip-extip", "UDP", 5353, &["10.244.42.1"]),
            r6_make_eps("svc-shadowed-np", "UDP", 5353, &["10.244.42.1"]),
        ],
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier.sync_full(&st0).expect("initial sync");
    assert!(cleaner.evicted().is_empty());

    // Part 1: ExternalIP `(node_ip_1, 30053)` moves from backend A -> B while NodePort 30053
    // still targets A. Because the active ExternalIP shadows NodePort at `(node_ip_1, 30053)`,
    // revalidation MUST NOT suppress eviction of `(node_ip_1, 30053) -> A`!
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("ExternalIP A -> B transition succeeds");
    let evicted1 = cleaner.evicted();
    assert!(
        evicted1.contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "active VIP precedence MUST NOT allow shadowed NodePort to suppress eviction of (node_ip_1, 30053) -> A; evicted1={evicted1:?}"
    );
    assert!(
        !evicted1.iter().any(|t| t.service_ip == node_ip_2),
        "unshadowed NodePort on node_ip_2 must remain untouched"
    );
    assert!(
        !evicted1.iter().any(|t| t.backend_ip == backend_b),
        "new active backend B must not be evicted"
    );

    // Part 2: Once ExternalIP `(node_ip_1, 30053)` is back on A and then removed completely
    // while NodePort 30053 -> A remains active, the VIP is no longer active so NodePort now
    // serves `(node_ip_1, 30053) -> A` and eviction IS skipped!
    cleaner.clear();
    applier
        .apply_diff(&diff(&st1, &st0), &st0)
        .expect("revert ExternalIP B -> A succeeds");
    cleaner.clear();
    applier
        .apply_diff(&diff(&st0, &st3), &st3)
        .expect("removing ExternalIP while NodePort A survives succeeds");
    assert!(
        cleaner.evicted().is_empty(),
        "when ExternalIP is removed and NodePort 30053 -> A becomes unshadowed, (node_ip_1, 30053) -> A survives and must not be evicted; evicted={:?}",
        cleaner.evicted()
    );
}

#[test]
fn r10_p2_1_newly_installed_udp_vip_shadowing_node_port_evicts_stale_node_port_flows() {
    use rk_proxy_nft::{FakeConntrackCleaner, UdpConntrackTuple};

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 104, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 104, 20));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 44, 1));
    let backend_b = IpAddr::V4(Ipv4Addr::new(10, 244, 44, 2));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = r6_make_svc(
        "svc-np-only",
        "10.96.104.2",
        "UDP",
        53,
        5353,
        30_053,
        "None",
    );
    let svc_ext = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "svc-new-extip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.104.1".to_owned(),
            external_ips: vec!["192.168.104.10".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    // Part A: Start with ONLY NodePort 30053 -> A, then add ExternalIP (node_ip_1, 30053) -> B.
    let st_np_only = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_np),
        &[r6_make_eps("svc-np-only", "UDP", 5353, &["10.244.44.1"])],
    );
    let st_with_ext_b = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_ext.clone()],
        &[
            r6_make_eps("svc-np-only", "UDP", 5353, &["10.244.44.1"]),
            r6_make_eps("svc-new-extip", "UDP", 5353, &["10.244.44.2"]),
        ],
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier
        .sync_full(&st_np_only)
        .expect("initial NodePort sync");
    assert!(cleaner.evicted().is_empty());

    applier
        .apply_diff(&diff(&st_np_only, &st_with_ext_b), &st_with_ext_b)
        .expect("adding shadowing ExternalIP succeeds");
    let evicted = cleaner.evicted();
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "newly installed ExternalIP (node_ip_1, 30053) -> B MUST evict shadowed NodePort flow (node_ip_1, 30053) -> A; evicted={evicted:?}"
    );
    assert!(
        !evicted.iter().any(|t| t.service_ip == node_ip_2),
        "unshadowed NodePort on node_ip_2 must remain untouched; evicted={evicted:?}"
    );
    assert!(
        !evicted.iter().any(|t| t.backend_ip == backend_b),
        "new active backend B must not be evicted; evicted={evicted:?}"
    );

    // Part B: Adding ExternalIP (node_ip_1, 30053) -> A (same backend as NodePort) must skip
    // evicting (node_ip_1, 30053) -> A via pre-send revalidation!
    let st_with_ext_a = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_ext.clone()],
        &[
            r6_make_eps("svc-np-only", "UDP", 5353, &["10.244.44.1"]),
            r6_make_eps("svc-new-extip", "UDP", 5353, &["10.244.44.1"]),
        ],
    );
    let cleaner_same = FakeConntrackCleaner::new();
    let mut applier_same = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier_same")
        .with_conntrack_cleaner(cleaner_same.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));
    applier_same
        .sync_full(&st_np_only)
        .expect("initial sync part B");
    applier_same
        .apply_diff(&diff(&st_np_only, &st_with_ext_a), &st_with_ext_a)
        .expect("adding shadowing ExternalIP targeting same backend A succeeds");
    assert!(
        !cleaner_same.evicted().contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "when newly installed ExternalIP also serves backend A, (node_ip_1, 30053) -> A must NOT be evicted; evicted={:?}",
        cleaner_same.evicted()
    );

    // Part C: Explicit `node_port_addresses = [node_ip_2]` (excluding `node_ip_1`) must NOT
    // treat ExternalIP on `node_ip_1` as shadowing the NodePort.
    let mut cfg_explicit = ProxyConfig::for_node("node-a");
    cfg_explicit.node_port_addresses = vec![node_ip_2];
    let st_exp_0 = ProxyState::from_snapshots(
        &cfg_explicit,
        std::slice::from_ref(&svc_np),
        &[r6_make_eps("svc-np-only", "UDP", 5353, &["10.244.44.1"])],
    );
    let st_exp_1 = ProxyState::from_snapshots(
        &cfg_explicit,
        &[svc_np, svc_ext],
        &[
            r6_make_eps("svc-np-only", "UDP", 5353, &["10.244.44.1"]),
            r6_make_eps("svc-new-extip", "UDP", 5353, &["10.244.44.2"]),
        ],
    );
    let cleaner_exp = FakeConntrackCleaner::new();
    let mut applier_exp =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg_explicit)
            .expect("applier_exp")
            .with_conntrack_cleaner(cleaner_exp.clone());
    applier_exp
        .sync_full(&st_exp_0)
        .expect("initial explicit sync");
    applier_exp
        .apply_diff(&diff(&st_exp_0, &st_exp_1), &st_exp_1)
        .expect("explicit non-overlapping ExternalIP sync");
    assert!(
        cleaner_exp.evicted().is_empty(),
        "ExternalIP outside explicit node_port_addresses does not shadow the NodePort; evicted={:?}",
        cleaner_exp.evicted()
    );
}

#[test]
fn r10_p2_2_pending_origin_scoped_eviction_snapshots_cluster_cidrs_across_narrowing() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind};

    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 105, 10));
    let local_backend = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10));

    let mut cfg_wide = ProxyConfig::for_node("node-a");
    cfg_wide.cluster_cidrs = vec![
        IpCidr::parse("10.244.0.0/16").expect("cidr1"),
        IpCidr::parse("10.245.0.0/16").expect("cidr2"),
    ];
    let mut cfg_narrow = ProxyConfig::for_node("node-a");
    cfg_narrow.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr1")];

    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-cidr-snap".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.105.1".to_owned(),
            external_ips: vec!["198.51.100.55".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_955,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_terminating: bool| EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-cidr-snap-slice".to_owned(),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_owned(),
                "udp-cidr-snap".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]),
        endpoints: Some(vec![
            Endpoint {
                addresses: Some(vec!["10.244.1.10".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(local_ready),
                    serving: Some(true),
                    terminating: Some(local_terminating),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.2.20".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            },
        ]),
        ..EndpointSlice::default()
    };

    let st0 = ProxyState::from_snapshots(
        &cfg_wide,
        std::slice::from_ref(&svc),
        &[make_eps(true, false)],
    );
    let st1_retire = ProxyState::from_snapshots(
        &cfg_wide,
        std::slice::from_ref(&svc),
        &[make_eps(false, true)],
    );
    let st2_narrow_cidrs = ProxyState::from_snapshots(
        &cfg_narrow,
        std::slice::from_ref(&svc),
        &[make_eps(false, true)],
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg_wide)
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));

    applier.sync_full(&st0).expect("initial sync");

    // RC16FC-07-R5-2: the local backend leaves `cluster_endpoints` but is still
    // SERVING (terminating fallback): no flow to it is evicted, so an injected
    // conntrack failure is never hit and nothing stays queued, also across the
    // `cluster_cidrs` narrowing (upstream cleanup.go:74-86 ignores traffic
    // policy, termination and source classification).
    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "evict_udp_endpoints",
        "transient ctnetlink error",
    ));
    applier
        .apply_diff(&diff(&st0, &st1_retire), &st1_retire)
        .expect("no eviction is attempted");
    assert!(!applier.has_pending_udp_evictions());
    applier
        .sync_full(&st2_narrow_cidrs)
        .expect("narrowing sync_full");
    assert!(!applier.has_pending_udp_evictions());
    assert!(
        cleaner
            .evicted_targets()
            .iter()
            .all(|t| t.tuple.backend_ip != local_backend),
        "{:?}",
        cleaner.evicted_targets()
    );
}

#[test]
fn r10_p2_3_source_classifier_uses_only_kernel_local_addrs_not_configured_node_port_addrs() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, UdpConntrackTuple,
        ct_entry_matches_targets,
    };

    let kernel_local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 106, 10));
    let moved_peer_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 106, 99));
    let ext_vip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66));
    // RC16FC-07-R5-2: the retired route is the REMOTE backend's in-cluster-only
    // exposure of the external IP (ETP Local), retired because the backend is
    // removed; a still-serving one keeps its flows.
    let remote_backend = IpAddr::V4(Ipv4Addr::new(10, 244, 2, 20));

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];
    // Configure BOTH `kernel_local_ip` AND `moved_peer_ip` in `node_port_addresses`, while the
    // kernel `RTM_GETADDR` discoverer reports ONLY `kernel_local_ip` (simulating `moved_peer_ip`
    // having moved to an external peer!).
    cfg.node_port_addresses = vec![kernel_local_ip, moved_peer_ip];

    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-local-addrs".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.106.1".to_owned(),
            external_ips: vec!["198.51.100.66".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_terminating: bool| EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-local-addrs-slice".to_owned(),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_owned(),
                "udp-local-addrs".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]),
        endpoints: Some(vec![
            Endpoint {
                addresses: Some(vec!["10.244.1.10".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(local_ready),
                    serving: Some(true),
                    terminating: Some(local_terminating),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.2.20".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            },
        ]),
        ..EndpointSlice::default()
    };

    let st0 =
        ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[make_eps(true, false)]);
    let mut remote_gone = make_eps(true, false);
    if let Some(eps) = remote_gone.endpoints.as_mut() {
        eps.truncate(1);
    }
    let st1 = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[remote_gone]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg)
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![kernel_local_ip]));

    applier.sync_full(&st0).expect("initial sync");
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("retire InClusterOnly succeeds");

    let targets = cleaner.evicted_targets();
    let classifier = cleaner.last_classifier();
    assert!(
        classifier.local_node_ips.contains(&kernel_local_ip),
        "kernel RTM_GETADDR local IP MUST be in classifier.local_node_ips; clf={classifier:?}"
    );
    assert!(
        !classifier.local_node_ips.contains(&moved_peer_ip),
        "configured node_port_addresses IP absent from RTM_GETADDR MUST NOT be in classifier.local_node_ips; clf={classifier:?}"
    );
    assert!(
        targets.iter().any(|t| {
            t.tuple
                == UdpConntrackTuple {
                    service_ip: ext_vip,
                    service_port: 53,
                    backend_ip: remote_backend,
                    backend_port: 5353,
                }
        }),
        "expected ExternalIP eviction target; targets={targets:?}"
    );

    let udp = Protocol::Udp.number();
    let make_ct = |orig_src: IpAddr, src_port: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: orig_src,
            dst_ip: ext_vip,
            proto: udp,
            src_port,
            dst_port: 53,
        },
        reply: CtTuple {
            src_ip: remote_backend,
            dst_ip: orig_src,
            proto: udp,
            src_port: 5353,
            dst_port: src_port,
        },
        id: None,
    };
    let peer_flow = make_ct(moved_peer_ip, 43_001);
    let host_flow = make_ct(kernel_local_ip, 43_002);
    let loopback_flow = make_ct(IpAddr::V4(Ipv4Addr::LOCALHOST), 43_003);
    let pod_flow = make_ct(IpAddr::V4(Ipv4Addr::new(10, 244, 5, 5)), 43_004);

    assert!(
        !ct_entry_matches_targets(&peer_flow, &targets, &classifier),
        "traffic from moved peer IP (configured in node_port_addresses but NOT in RTM_GETADDR) MUST be preserved during InClusterOnly retirement!"
    );
    assert!(
        ct_entry_matches_targets(&host_flow, &targets, &classifier),
        "host-local kernel IP flow MUST be evicted during InClusterOnly retirement"
    );
    assert!(
        ct_entry_matches_targets(&loopback_flow, &targets, &classifier),
        "loopback flow MUST be evicted during InClusterOnly retirement"
    );
    assert!(
        ct_entry_matches_targets(&pod_flow, &targets, &classifier),
        "pod CIDR flow MUST be evicted during InClusterOnly retirement"
    );
}

#[test]
fn r10_p2_4_load_balancer_source_ranges_narrowing_evicts_excluded_udp_flows() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, NftError, NftErrorKind,
        UdpConntrackEviction, UdpConntrackTuple, UdpExposureOrigins, ct_entry_matches_targets,
    };

    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 107, 10));
    let lb_vip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
    let local_backend = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10));

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];

    let make_lb_svc = |source_ranges: Vec<String>| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-lb-ranges".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.107.1".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            load_balancer_source_ranges: source_ranges,
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        status: ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: "198.51.100.200".to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_terminating: bool| EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-lb-ranges-slice".to_owned(),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_owned(),
                "udp-lb-ranges".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]),
        endpoints: Some(vec![
            Endpoint {
                addresses: Some(vec!["10.244.1.10".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(local_ready),
                    serving: Some(true),
                    terminating: Some(local_terminating),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.2.20".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            },
        ]),
        ..EndpointSlice::default()
    };

    // Part A: LoadBalancer UDP backend transitions `Both -> ExternalOnly` while
    // `loadBalancerSourceRanges` narrows from unrestricted (`[]`) to `["203.0.113.0/24"]`.
    let st0 =
        ProxyState::from_snapshots(&cfg, &[make_lb_svc(Vec::new())], &[make_eps(true, false)]);
    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[make_lb_svc(vec!["203.0.113.0/24".to_owned()])],
        &[make_eps(false, true)],
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg)
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));

    applier.sync_full(&st0).expect("initial LB sync");
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("Both -> ExternalOnly + source-range narrowing succeeds");

    let lb_tuple = UdpConntrackTuple {
        service_ip: lb_vip,
        service_port: 53,
        backend_ip: local_backend,
        backend_port: 5353,
    };
    let targets1 = cleaner.evicted_targets();
    let classifier1 = cleaner.last_classifier();
    let allowed_cidr = IpCidr::parse("203.0.113.0/24").expect("allowed cidr");
    // RC16FC-07-R5-2: the terminating local backend still serves, so the
    // fallback alone retires nothing; the narrowed source range (an explicit
    // access restriction) still evicts every origin outside it.
    assert!(
        targets1.contains(&UdpConntrackEviction::outside_source_ranges(
            lb_tuple,
            UdpExposureOrigins::Both,
            vec![allowed_cidr],
        )),
        "outside 203.0.113.0/24 eviction missing for LB backend; targets1={targets1:?}"
    );

    let udp = Protocol::Udp.number();
    let make_lb_ct = |orig_src: IpAddr, src_port: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: orig_src,
            dst_ip: lb_vip,
            proto: udp,
            src_port,
            dst_port: 53,
        },
        reply: CtTuple {
            src_ip: local_backend,
            dst_ip: orig_src,
            proto: udp,
            src_port: 5353,
            dst_port: src_port,
        },
        id: None,
    };
    let allowed_ext_flow = make_lb_ct(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 44_001);
    let excluded_ext_flow = make_lb_ct(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 44_002);
    let pod_flow = make_lb_ct(IpAddr::V4(Ipv4Addr::new(10, 244, 99, 5)), 44_003);
    let host_flow = make_lb_ct(node_ip, 44_004);

    assert!(
        !ct_entry_matches_targets(&allowed_ext_flow, &targets1, &classifier1),
        "established external flow from allowed 203.0.113.5 MUST be preserved!"
    );
    assert!(
        ct_entry_matches_targets(&excluded_ext_flow, &targets1, &classifier1),
        "established external flow from newly excluded 198.51.100.10 MUST be evicted!"
    );
    assert!(
        ct_entry_matches_targets(&pod_flow, &targets1, &classifier1),
        "established in-cluster pod flow MUST be evicted!"
    );
    assert!(
        ct_entry_matches_targets(&host_flow, &targets1, &classifier1),
        "established host-local flow MUST be evicted!"
    );

    // Part B: Backend stays active (`Both`) while `loadBalancerSourceRanges` narrows, fails
    // conntrack cleanup transiently, then widens back before retry -> revalidation against the
    // latest `loadBalancerSourceRanges` MUST skip eviction completely!
    cleaner.clear();
    let st_wide = ProxyState::from_snapshots(
        &cfg,
        &[make_lb_svc(vec![
            "203.0.113.0/24".to_owned(),
            "198.51.100.0/24".to_owned(),
        ])],
        &[make_eps(true, false)],
    );
    let st_narrow = ProxyState::from_snapshots(
        &cfg,
        &[make_lb_svc(vec!["203.0.113.0/24".to_owned()])],
        &[make_eps(true, false)],
    );
    applier
        .apply_diff(&diff(&st1, &st_wide), &st_wide)
        .expect("widen to two ranges succeeds");
    cleaner.clear();

    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "evict_udp_endpoints",
        "transient failure on narrow",
    ));
    let _ = applier
        .apply_diff(&diff(&st_wide, &st_narrow), &st_narrow)
        .expect_err("injected cleaner error");
    assert!(applier.has_pending_udp_evictions());

    // Widen back to both ranges before retry: revalidation sees latest committed ranges cover
    // the old ranges again and skips eviction!
    applier
        .apply_diff(&diff(&st_narrow, &st_wide), &st_wide)
        .expect("widen back succeeds");
    assert!(!applier.has_pending_udp_evictions());
    assert!(
        cleaner.evicted_targets().is_empty(),
        "revalidation against widened loadBalancerSourceRanges must skip eviction; targets={:?}",
        cleaner.evicted_targets()
    );

    // Narrow again without error: active `Both` backend evicts newly excluded `198.51.100.10`
    // while preserving `203.0.113.5`!
    applier
        .apply_diff(&diff(&st_wide, &st_narrow), &st_narrow)
        .expect("narrow succeeds");
    let targets2 = cleaner.evicted_targets();
    let classifier2 = cleaner.last_classifier();
    assert!(
        !ct_entry_matches_targets(&allowed_ext_flow, &targets2, &classifier2),
        "allowed 203.0.113.5 MUST be preserved when active Both backend narrows source ranges"
    );
    assert!(
        ct_entry_matches_targets(&excluded_ext_flow, &targets2, &classifier2),
        "newly excluded 198.51.100.10 MUST be evicted when active Both backend narrows source ranges"
    );
}

#[test]
fn r11_p2_1_and_2_cluster_cidrs_narrowing_widening_exact_policy_revalidation() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, NftError, NftErrorKind,
        UdpConntrackTuple, ct_entry_matches_targets,
    };

    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 111, 10));
    let ext_vip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 111));
    let remote_backend = IpAddr::V4(Ipv4Addr::new(10, 244, 2, 20));

    let mut cfg_wide = ProxyConfig::for_node("node-a");
    cfg_wide.cluster_cidrs = vec![
        IpCidr::parse("10.244.0.0/16").expect("cidr1"),
        IpCidr::parse("10.245.0.0/16").expect("cidr2"),
    ];
    let mut cfg_narrow = ProxyConfig::for_node("node-a");
    cfg_narrow.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr1")];

    let svc = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "udp-cidr-reval".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.111.1".to_owned(),
            external_ips: vec!["198.51.100.111".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_111,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_eps = |local_ready: bool, local_terminating: bool, include_remote: bool| {
        let mut endpoints = vec![Endpoint {
            addresses: Some(vec!["10.244.1.10".to_owned()]),
            conditions: EndpointConditions {
                ready: Some(local_ready),
                serving: Some(true),
                terminating: Some(local_terminating),
            },
            node_name: Some("node-a".to_owned()),
            ..Endpoint::default()
        }];
        if include_remote {
            endpoints.push(Endpoint {
                addresses: Some(vec!["10.244.2.20".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            });
        }
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-cidr-reval-slice".to_owned(),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".to_owned(),
                    "udp-cidr-reval".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]),
            endpoints: Some(endpoints),
            ..EndpointSlice::default()
        }
    };

    let udp = Protocol::Udp.number();
    let make_ct =
        |dst_ip: IpAddr, dst_port: u16, backend_ip: IpAddr, orig_src: IpAddr, sp: u16| CtEntry {
            family: NFPROTO_IPV4,
            orig: CtTuple {
                src_ip: orig_src,
                dst_ip,
                proto: udp,
                src_port: sp,
                dst_port,
            },
            reply: CtTuple {
                src_ip: backend_ip,
                dst_ip: orig_src,
                proto: udp,
                src_port: 5353,
                dst_port: sp,
            },
            id: None,
        };

    let dropped_cidr_src = IpAddr::V4(Ipv4Addr::new(10, 245, 7, 42));
    let retained_cidr_src = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 5));
    let external_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg_wide)
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));

    // RC16FC-07-R5-2 (Parts A-C were: narrowing or widening `cluster_cidrs`,
    // alone or with the local backend's terminating fallback, evicted flows by
    // source classification): every backend here keeps SERVING, so none of
    // those changes evicts anything (upstream cleanup.go:74-86 ignores traffic
    // policy and termination).
    let st = |cfg: &ProxyConfig, local_ready: bool| {
        ProxyState::from_snapshots(
            cfg,
            std::slice::from_ref(&svc),
            &[make_eps(local_ready, !local_ready, true)],
        )
    };
    let st_wide_ready = st(&cfg_wide, true);
    applier.sync_full(&st_wide_ready).expect("initial sync");
    cleaner.clear();
    for next in [
        st(&cfg_narrow, true),
        st(&cfg_narrow, false),
        st(&cfg_wide, false),
        st(&cfg_wide, true),
        st(&cfg_narrow, false),
    ] {
        applier.sync_full(&next).expect("sync_full");
        assert!(
            cleaner.recorded_batches().is_empty(),
            "a serving backend keeps its flows: {:?}",
            cleaner.recorded_batches()
        );
    }

    // Part D: Complete removal of InClusterOnly remote backend fails transiently, then retries
    // after `cluster_cidrs` narrows -> BOTH `10.245.7.42` (old CIDR) AND `10.244.1.5` MUST be
    // evicted while `external_src` is preserved!
    applier
        .sync_full(&st_wide_ready)
        .expect("reset to wide ready for part D");
    cleaner.clear();
    let st_wide_no_remote = ProxyState::from_snapshots(
        &cfg_wide,
        std::slice::from_ref(&svc),
        &[make_eps(true, false, false)],
    );
    let st_narrow_no_remote = ProxyState::from_snapshots(
        &cfg_narrow,
        std::slice::from_ref(&svc),
        &[make_eps(true, false, false)],
    );
    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "evict_udp_endpoints",
        "transient failure on remote removal",
    ));
    let err = applier
        .apply_diff(
            &diff(&st_wide_ready, &st_wide_no_remote),
            &st_wide_no_remote,
        )
        .expect_err("transient cleaner error");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    applier
        .sync_full(&st_narrow_no_remote)
        .expect("narrowing sync retries removed InClusterOnly eviction");
    let batches_d = cleaner.recorded_batches();
    let matches_d = |entry: &CtEntry| {
        batches_d
            .iter()
            .any(|(b, clf)| ct_entry_matches_targets(entry, b, clf))
    };
    assert!(
        cleaner.evicted().contains(&UdpConntrackTuple {
            service_ip: ext_vip,
            service_port: 53,
            backend_ip: remote_backend,
            backend_port: 5353,
        }),
        "removed remote_backend ExternalIP tuple must be evicted"
    );
    assert!(
        matches_d(&make_ct(
            ext_vip,
            53,
            remote_backend,
            dropped_cidr_src,
            45_301
        )),
        "completely removed InClusterOnly route MUST still evict 10.245.7.42 from snapshotted old cluster_cidrs!"
    );
    assert!(
        matches_d(&make_ct(
            ext_vip,
            53,
            remote_backend,
            retained_cidr_src,
            45_302
        )),
        "completely removed InClusterOnly route MUST evict 10.244.1.5!"
    );
    assert!(
        !matches_d(&make_ct(ext_vip, 53, remote_backend, external_src, 45_303)),
        "external source never matched retired InClusterOnly -> MUST be preserved!"
    );
}

#[test]
fn r11_p2_3_incremental_vip_delete_ambiguous_records_unshadowed_nodeport_exposure() {
    use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind, UdpConntrackTuple};

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 113, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 113, 11));
    let nonlocal_vip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 113));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 113, 1));
    let backend_b = IpAddr::V4(Ipv4Addr::new(10, 244, 113, 2));
    let backend_c = IpAddr::V4(Ipv4Addr::new(10, 244, 113, 3));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r11-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.113.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_local_vip = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r11-local-vip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.113.2".to_owned(),
            external_ips: vec!["192.168.113.10".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_nonlocal_vip = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r11-nonlocal-vip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.113.3".to_owned(),
            external_ips: vec!["198.51.100.113".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let eps_np = r6_make_eps("r11-np", "UDP", 5353, &["10.244.113.1"]);
    let eps_local_vip = r6_make_eps("r11-local-vip", "UDP", 5353, &["10.244.113.2"]);
    let eps_nonlocal_vip = r6_make_eps("r11-nonlocal-vip", "UDP", 5353, &["10.244.113.3"]);

    let st_with_vips = ProxyState::from_snapshots(
        &cfg,
        &[
            svc_np.clone(),
            svc_local_vip.clone(),
            svc_nonlocal_vip.clone(),
        ],
        &[
            eps_np.clone(),
            eps_local_vip.clone(),
            eps_nonlocal_vip.clone(),
        ],
    );
    let st_np_only = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_np]);

    // Part A: Incremental VIP delete fails with AmbiguousCommit (lost ACK), then recovery restores
    // the VIPs `(node_ip_1, 30053) -> B` and `(198.51.100.113, 30053) -> C`!
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier.sync_full(&st_with_vips).expect("initial sync");
    cleaner.clear();

    applier.backend().inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "nft batch recv",
        "simulated lost ACK on incremental VIP delete",
    ));
    let err = applier
        .apply_diff(&diff(&st_with_vips, &st_np_only), &st_np_only)
        .expect_err("ambiguous VIP delete error must propagate");
    assert!(err.is_ambiguous_commit());
    assert!(applier.needs_full_resync());
    assert!(
        applier.retained_exposed_udp_route_count() > 0,
        "temporarily unshadowed NodePort exposure MUST be recorded on ambiguous VIP delete!"
    );

    // Recovery restores the original VIPs (`st_with_vips`):
    let rep = applier
        .apply_diff(&diff(&st_with_vips, &st_with_vips), &st_with_vips)
        .expect("recovery restoring VIPs succeeds");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert!(!applier.needs_full_resync());
    assert!(!applier.has_pending_udp_evictions());

    let evicted = cleaner.evicted();
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "recovery restoring local VIP (node_ip_1, 30053) -> B MUST evict temporarily unshadowed NodePort flow (node_ip_1, 30053) -> A; evicted={evicted:?}"
    );
    assert!(
        !evicted.contains(&UdpConntrackTuple {
            service_ip: nonlocal_vip,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "nonlocal VIP (198.51.100.113, 30053) NOT in RTM_GETADDR local_node_ips MUST NOT evict NodePort backend A; evicted={evicted:?}"
    );
    assert!(
        !evicted.iter().any(|t| t.service_ip == node_ip_2),
        "unshadowed NodePort on node_ip_2 must remain untouched; evicted={evicted:?}"
    );
    assert!(
        !evicted
            .iter()
            .any(|t| t.backend_ip == backend_b || t.backend_ip == backend_c),
        "restored VIP backends B and C must not be evicted; evicted={evicted:?}"
    );

    // Part B: Same ambiguous VIP delete, but recovery moves forward to `st_np_only` (VIP remains
    // deleted, NodePort 30053 -> A remains active and unshadowed) -> MUST NOT evict (node_ip_1, 30053) -> A!
    let cleaner_fwd = FakeConntrackCleaner::new();
    let mut applier_fwd = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier_fwd")
        .with_conntrack_cleaner(cleaner_fwd.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));
    applier_fwd
        .sync_full(&st_with_vips)
        .expect("initial sync B");
    cleaner_fwd.clear();

    applier_fwd.backend().inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "nft batch recv",
        "simulated lost ACK on incremental VIP delete B",
    ));
    let _ = applier_fwd
        .apply_diff(&diff(&st_with_vips, &st_np_only), &st_np_only)
        .expect_err("ambiguous VIP delete B");
    let rep_fwd = applier_fwd
        .apply_diff(&diff(&st_with_vips, &st_np_only), &st_np_only)
        .expect("recovery moving forward to st_np_only succeeds");
    assert_eq!(rep_fwd.kind, ApplyKind::FullResyncFallback);
    assert!(
        !cleaner_fwd.evicted().contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "when VIP stays deleted, active unshadowed NodePort (node_ip_1, 30053) -> A MUST be preserved; evicted={:?}",
        cleaner_fwd.evicted()
    );
}

#[test]
fn r11_p2_4_all_local_vip_shadowing_requires_kernel_discovered_local_node_ip() {
    use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind, UdpConntrackTuple};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 114, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 114, 11));
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 114, 1));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r11-p4-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.114.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_ext_svc = |name: &str, cluster_ip: &str, ext_ip: &str| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: cluster_ip.to_owned(),
            external_ips: vec![ext_ip.to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let svc_nonlocal = make_ext_svc("r11-p4-nonlocal", "10.96.114.2", "198.51.100.50");
    let svc_cgnat = make_ext_svc("r11-p4-cgnat", "10.96.114.3", "100.64.0.10");
    let svc_local = make_ext_svc("r11-p4-local", "10.96.114.4", "192.168.114.10");

    let eps_np = r6_make_eps("r11-p4-np", "UDP", 5353, &["10.244.114.1"]);
    let eps_nonlocal = r6_make_eps("r11-p4-nonlocal", "UDP", 5353, &["10.244.114.2"]);
    let eps_cgnat = r6_make_eps("r11-p4-cgnat", "UDP", 5353, &["10.244.114.3"]);
    let eps_local = r6_make_eps("r11-p4-local", "UDP", 5353, &["10.244.114.4"]);

    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_np),
        std::slice::from_ref(&eps_np),
    );
    let st1_nonlocal = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_nonlocal.clone()],
        &[eps_np.clone(), eps_nonlocal.clone()],
    );
    let st2_cgnat = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_nonlocal.clone(), svc_cgnat.clone()],
        &[eps_np.clone(), eps_nonlocal.clone(), eps_cgnat.clone()],
    );
    let st3_local = ProxyState::from_snapshots(
        &cfg,
        &[svc_np, svc_nonlocal, svc_cgnat, svc_local],
        &[eps_np, eps_nonlocal, eps_cgnat, eps_local],
    );

    let fail_discovery = Arc::new(AtomicBool::new(false));
    let fail_flag = Arc::clone(&fail_discovery);
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| {
            if fail_flag.load(Ordering::SeqCst) {
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "RTM_GETADDR",
                    "simulated transient RTM_GETADDR failure",
                ));
            }
            // Note: even when `cgnat_ip` is returned by RTM_GETADDR, CGNAT exclusion on
            // `AllLocal` NodePort still excludes it!
            Ok(vec![node_ip_1, node_ip_2, cgnat_ip])
        });

    applier.sync_full(&st0).expect("initial NodePort sync");
    assert!(cleaner.evicted().is_empty());

    // Step 1: Adding nonlocal VIP (198.51.100.50, 30053) -> B MUST emit ZERO eviction!
    applier
        .apply_diff(&diff(&st0, &st1_nonlocal), &st1_nonlocal)
        .expect("nonlocal VIP install succeeds");
    assert!(
        cleaner.evicted().is_empty(),
        "nonlocal VIP (198.51.100.50, 30053) NOT in RTM_GETADDR local_node_ips MUST NOT evict NodePort backend A; evicted={:?}",
        cleaner.evicted()
    );
    assert!(cleaner.recorded_batches().is_empty());
    assert!(!applier.has_pending_udp_evictions());

    // Step 2: Adding Tailscale CGNAT VIP (100.64.0.10, 30053) -> C while CGNAT exclusion is
    // enabled MUST emit ZERO eviction (even though RTM_GETADDR includes 100.64.0.10)!
    applier
        .apply_diff(&diff(&st1_nonlocal, &st2_cgnat), &st2_cgnat)
        .expect("CGNAT VIP install succeeds");
    assert!(
        cleaner.evicted().is_empty(),
        "CGNAT-excluded VIP (100.64.0.10, 30053) MUST NOT evict NodePort backend A; evicted={:?}",
        cleaner.evicted()
    );

    // Step 3: Adding local node IP VIP (node_ip_1, 30053) -> D while RTM_GETADDR transiently
    // fails MUST defer the pending shadowing eviction (not drop or evict blindly)!
    fail_discovery.store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st2_cgnat, &st3_local), &st3_local)
        .expect_err("transient RTM_GETADDR failure must surface error");
    assert!(err.nft_committed(), "nftables cutover must stay committed");
    assert!(
        applier.has_pending_udp_evictions(),
        "local-IP shadowing check must stay deferred on transient RTM_GETADDR failure"
    );
    assert!(cleaner.evicted().is_empty());

    // Step 4: RTM_GETADDR recovers -> empty-diff retry verifies node_ip_1 IS local and evicts
    // (node_ip_1, 30053) -> A while leaving node_ip_2 untouched!
    fail_discovery.store(false, Ordering::SeqCst);
    applier
        .apply_diff(&diff(&st3_local, &st3_local), &st3_local)
        .expect("retry after RTM_GETADDR recovery succeeds");
    assert!(!applier.has_pending_udp_evictions());
    let evicted = cleaner.evicted();
    assert_eq!(
        evicted,
        vec![UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }],
        "local node IP VIP (node_ip_1, 30053) -> D MUST evict ONLY shadowed NodePort flow (node_ip_1, 30053) -> A; evicted={evicted:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r12_p2_1_all_local_vip_shadowing_honors_rtn_local_routes_and_cgnat_exclusion() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        FakeConntrackCleaner, NftError, NftErrorKind, UdpConntrackTuple, UdpSourceClassifier,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let iface_node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 120, 10));
    let route_only_host_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let loopback_route_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let nonlocal_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    let cgnat_route_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 50));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 120, 1));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r12-p1-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.120.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let make_ext_svc = |name: &str, cluster_ip: &str, ext_ip: &str| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: cluster_ip.to_owned(),
            external_ips: vec![ext_ip.to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let svc_nonlocal = make_ext_svc("r12-p1-nonlocal", "10.96.120.2", "198.51.100.50");
    let svc_cgnat = make_ext_svc("r12-p1-cgnat", "10.96.120.3", "100.64.0.50");
    let svc_route_host = make_ext_svc("r12-p1-route-host", "10.96.120.4", "192.0.2.50");
    let svc_loopback = make_ext_svc("r12-p1-loopback", "10.96.120.5", "127.0.0.2");

    let eps_np = r6_make_eps("r12-p1-np", "UDP", 5353, &["10.244.120.1"]);
    let eps_nonlocal = r6_make_eps("r12-p1-nonlocal", "UDP", 5353, &["10.244.120.2"]);
    let eps_cgnat = r6_make_eps("r12-p1-cgnat", "UDP", 5353, &["10.244.120.3"]);
    let eps_route_host = r6_make_eps("r12-p1-route-host", "UDP", 5353, &["10.244.120.4"]);
    let eps_loopback = r6_make_eps("r12-p1-loopback", "UDP", 5353, &["10.244.120.5"]);

    let st0 = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_np),
        std::slice::from_ref(&eps_np),
    );
    let st1 = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_nonlocal.clone()],
        &[eps_np.clone(), eps_nonlocal.clone()],
    );
    let st2 = ProxyState::from_snapshots(
        &cfg,
        &[svc_np.clone(), svc_nonlocal.clone(), svc_cgnat.clone()],
        &[eps_np.clone(), eps_nonlocal.clone(), eps_cgnat.clone()],
    );
    let st3 = ProxyState::from_snapshots(
        &cfg,
        &[
            svc_np.clone(),
            svc_nonlocal.clone(),
            svc_cgnat.clone(),
            svc_route_host.clone(),
        ],
        &[
            eps_np.clone(),
            eps_nonlocal.clone(),
            eps_cgnat.clone(),
            eps_route_host.clone(),
        ],
    );
    let st4 = ProxyState::from_snapshots(
        &cfg,
        &[
            svc_np,
            svc_nonlocal,
            svc_cgnat,
            svc_route_host,
            svc_loopback,
        ],
        &[
            eps_np,
            eps_nonlocal,
            eps_cgnat,
            eps_route_host,
            eps_loopback,
        ],
    );

    let fail_routes = Arc::new(AtomicBool::new(false));
    let fail_routes_flag = Arc::clone(&fail_routes);
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        // RTM_GETADDR only reports interface address `192.168.120.10` (omits route-only IPs).
        .with_node_port_addr_discoverer(move |_| Ok(vec![iface_node_ip]))
        // RTM_GETROUTE reports `RTN_LOCAL` routes: `192.0.2.50/32`, `127.0.0.0/8`, `100.64.0.50/32`.
        .with_local_route_discoverer(move || {
            if fail_routes_flag.load(Ordering::SeqCst) {
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "RTM_GETROUTE",
                    "simulated transient RTM_GETROUTE failure",
                ));
            }
            Ok(vec![
                IpCidr::parse("192.0.2.50/32").expect("host route"),
                IpCidr::parse("127.0.0.0/8").expect("loopback route"),
                IpCidr::parse("100.64.0.50/32").expect("cgnat route"),
            ])
        });

    applier.sync_full(&st0).expect("initial NodePort sync");
    assert!(cleaner.evicted().is_empty());

    // 1. Genuinely non-local VIP emits ZERO eviction.
    applier
        .apply_diff(&diff(&st0, &st1), &st1)
        .expect("nonlocal VIP install");
    assert!(
        cleaner.evicted().is_empty(),
        "nonlocal VIP {nonlocal_ip} MUST NOT evict NodePort backend A; evicted={:?}",
        cleaner.evicted()
    );

    // 2. Tailscale CGNAT VIP emits ZERO eviction even when present in `RTN_LOCAL` routes.
    applier
        .apply_diff(&diff(&st1, &st2), &st2)
        .expect("CGNAT VIP install");
    assert!(
        cleaner.evicted().is_empty(),
        "CGNAT-excluded VIP {cgnat_route_ip} MUST NOT evict NodePort backend A; evicted={:?}",
        cleaner.evicted()
    );

    // 3. Transient `RTM_GETROUTE` failure defers the `192.0.2.50` VIP-shadowing check fail-closed!
    fail_routes.store(true, Ordering::SeqCst);
    let err = applier
        .apply_diff(&diff(&st2, &st3), &st3)
        .expect_err("transient RTM_GETROUTE failure must defer fail-closed");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());
    assert!(cleaner.evicted().is_empty());

    // 4. `RTM_GETROUTE` recovers -> empty-diff retry sees `192.0.2.50/32` IS `RTN_LOCAL` and evicts!
    fail_routes.store(false, Ordering::SeqCst);
    applier
        .apply_diff(&diff(&st3, &st3), &st3)
        .expect("retry after RTM_GETROUTE recovery succeeds");
    assert!(!applier.has_pending_udp_evictions());
    assert_eq!(
        cleaner.evicted(),
        vec![UdpConntrackTuple {
            service_ip: route_only_host_ip,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }],
        "route-only RTN_LOCAL 192.0.2.50/32 MUST trigger AllLocal VIP-shadowing eviction"
    );

    // 5. Loopback prefix `127.0.0.0/8` matches `127.0.0.2` (absent from `RTM_GETADDR`) and evicts!
    cleaner.clear();
    applier
        .apply_diff(&diff(&st3, &st4), &st4)
        .expect("loopback VIP install succeeds");
    assert_eq!(
        cleaner.evicted(),
        vec![UdpConntrackTuple {
            service_ip: loopback_route_ip,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }],
        "route-only RTN_LOCAL 127.0.0.0/8 matching 127.0.0.2 MUST trigger AllLocal VIP-shadowing eviction"
    );

    // 6. `UdpSourceClassifier` also treats route-only `RTN_LOCAL` prefixes as host-local.
    let clf = UdpSourceClassifier {
        cluster_cidrs: Vec::new(),
        local_node_ips: vec![iface_node_ip],
        local_routes: rk_proxy_nft::LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.50/32").expect("host route"),
        ]),
    };
    assert!(clf.is_in_cluster_or_local(route_only_host_ip));
    assert!(!clf.is_in_cluster_or_local(nonlocal_ip));
}

#[test]
#[allow(clippy::too_many_lines)]
fn r12_p2_2_narrowing_lb_source_ranges_preserves_sources_outside_retired_policy() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, UdpConntrackTuple,
        ct_entry_matches_targets,
    };

    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 122, 10));
    let lb_vip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 122));
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 122, 1));
    let udp = Protocol::Udp.number();

    let mut cfg_a = ProxyConfig::for_node("node-a");
    cfg_a.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr a")];
    let mut cfg_b = ProxyConfig::for_node("node-a");
    cfg_b.cluster_cidrs = vec![
        IpCidr::parse("10.244.0.0/16").expect("cidr a"),
        IpCidr::parse("10.245.0.0/16").expect("cidr b"),
    ];

    let make_lb_svc = |source_ranges: Vec<String>| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r12-p2-lb".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.122.1".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            load_balancer_source_ranges: source_ranges,
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        status: ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: "198.51.100.122".to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        },
        ..Service::default()
    };
    let eps = r6_make_eps("r12-p2-lb", "UDP", 5353, &["10.244.122.1"]);

    let make_ct = |src_ip: IpAddr, src_port: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip: lb_vip,
            proto: udp,
            src_port,
            dst_port: 53,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: src_port,
        },
        id: None,
    };

    let flow_evicted = make_ct(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)), 45_001);
    let flow_preserved = make_ct(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 45_002);
    let flow_outside_old = make_ct(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 45_003);
    let expected_tuple = UdpConntrackTuple {
        service_ip: lb_vip,
        service_port: 53,
        backend_ip,
        backend_port: 5353,
    };

    // Part A: Narrow `203.0.113.0/24` -> `203.0.113.0/25` WITHOUT `cluster_cidrs` change.
    {
        let st_old = ProxyState::from_snapshots(
            &cfg_a,
            &[make_lb_svc(vec!["203.0.113.0/24".to_owned()])],
            std::slice::from_ref(&eps),
        );
        let st_new = ProxyState::from_snapshots(
            &cfg_a,
            &[make_lb_svc(vec!["203.0.113.0/25".to_owned()])],
            std::slice::from_ref(&eps),
        );
        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg_a)
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));
        applier.sync_full(&st_old).expect("sync old");
        cleaner.clear();
        applier
            .apply_diff(&diff(&st_old, &st_new), &st_new)
            .expect("narrow without cluster_cidrs change");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(targets.iter().any(|t| t.tuple == expected_tuple));
        assert!(
            ct_entry_matches_targets(&flow_evicted, &targets, &clf),
            "203.0.113.200 (in old /24, outside new /25) MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&flow_preserved, &targets, &clf),
            "203.0.113.10 (in new /25) MUST be preserved; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&flow_outside_old, &targets, &clf),
            "198.51.100.10 (outside old /24) MUST NOT be evicted; targets={targets:?}"
        );
    }

    // Part B: Narrow `203.0.113.0/24` -> `203.0.113.0/25` WITH simultaneous `cluster_cidrs` change.
    {
        let st_old = ProxyState::from_snapshots(
            &cfg_a,
            &[make_lb_svc(vec!["203.0.113.0/24".to_owned()])],
            std::slice::from_ref(&eps),
        );
        let st_new = ProxyState::from_snapshots(
            &cfg_b,
            &[make_lb_svc(vec!["203.0.113.0/25".to_owned()])],
            std::slice::from_ref(&eps),
        );
        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg_a)
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]));
        applier.sync_full(&st_old).expect("sync old B");
        cleaner.clear();
        applier
            .apply_diff(&diff(&st_old, &st_new), &st_new)
            .expect("narrow with cluster_cidrs change");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(targets.iter().any(|t| t.tuple == expected_tuple));
        assert!(
            ct_entry_matches_targets(&flow_evicted, &targets, &clf),
            "203.0.113.200 MUST be evicted across cluster_cidrs change; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&flow_preserved, &targets, &clf),
            "203.0.113.10 MUST be preserved across cluster_cidrs change; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&flow_outside_old, &targets, &clf),
            "198.51.100.10 (outside old /24) MUST NOT be evicted across cluster_cidrs change; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r12_p2_3_atomic_vip_and_nodeport_delete_ambiguous_emits_zero_unshadowed_eviction() {
    use rk_proxy_nft::{
        FakeConntrackCleaner, NftBackend, NftError, NftErrorKind, UdpConntrackTuple,
    };

    let node_ip_1 = IpAddr::V4(Ipv4Addr::new(192, 168, 123, 10));
    let node_ip_2 = IpAddr::V4(Ipv4Addr::new(192, 168, 123, 11));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 123, 1));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r12-p3-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.123.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_local_vip = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r12-p3-local-vip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.123.2".to_owned(),
            external_ips: vec!["192.168.123.10".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let eps_np = r6_make_eps("r12-p3-np", "UDP", 5353, &["10.244.123.1"]);
    let eps_vip = r6_make_eps("r12-p3-local-vip", "UDP", 5353, &["10.244.123.2"]);

    let st_both = ProxyState::from_snapshots(&cfg, &[svc_np, svc_local_vip], &[eps_np, eps_vip]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    // Part A: Atomic single-datagram delete of BOTH shadowing VIP `-> B` AND NodePort `-> A`
    // fails with AmbiguousCommit (lost ACK), then recovery restores `st_both` -> ZERO eviction!
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier.sync_full(&st_both).expect("initial sync");
    cleaner.clear();

    applier.backend().inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "nft batch recv",
        "simulated lost ACK on atomic VIP + NodePort delete",
    ));
    let err = applier
        .apply_diff(&diff(&st_both, &st_empty), &st_empty)
        .expect_err("ambiguous atomic delete must propagate error");
    assert!(err.is_ambiguous_commit());
    assert!(applier.needs_full_resync());
    assert_eq!(
        applier.retained_exposed_udp_route_count(),
        0,
        "atomic delete of BOTH VIP and NodePort in one datagram MUST NOT record unshadowed NodePort exposure!"
    );

    let rep = applier
        .apply_diff(&diff(&st_both, &st_both), &st_both)
        .expect("recovery restoring original state succeeds");
    assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
    assert!(
        cleaner.evicted().is_empty(),
        "recovery after atomic VIP+NodePort delete MUST emit ZERO eviction for (node_ip_1, 30053) -> A; evicted={:?}",
        cleaner.evicted()
    );

    // Part B: Multi-datagram split where VIP delete commits in an EARLIER datagram before the
    // NodePort delete datagram fails -> NodePort WAS genuinely exposed in between, so recovery
    // MUST still evict `(node_ip_1, 30053) -> A`!
    let cleaner_split = FakeConntrackCleaner::new();

    // Use a wrapper backend that allows large sync_full batches, then narrows `max_datagram_bytes`
    // to force VIP-delete and NodePort-delete into separate cutover datagrams during `apply_diff`.
    struct SplitDatagramBackend {
        inner: FakeNftBackend,
        limit: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        fail_on_np_delete: std::sync::Arc<std::sync::atomic::AtomicBool>,
        vip_delete_committed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl NftBackend for SplitDatagramBackend {
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn apply_transaction(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            let deletes_np = txn.ops.iter().any(|op| {
                matches!(
                    op,
                    rk_proxy_nft::NftOp::DeleteSetElems { set, .. }
                        if set.starts_with(rk_proxy_nft::SET_NODEPORT_VMAP_V4)
                )
            });
            if deletes_np
                && self
                    .fail_on_np_delete
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "nft batch send",
                    "simulated failure on NodePort delete datagram after VIP delete committed",
                ));
            }
            let stats = self.inner.apply_transaction(txn)?;
            let expected_vip_key = rk_proxy_nft::encode_svc_key_v4(
                Ipv4Addr::new(192, 168, 123, 10),
                Protocol::Udp,
                30_053,
            );
            let deleted_local_vip = txn.ops.iter().any(|op| {
                matches!(
                    op,
                    rk_proxy_nft::NftOp::DeleteSetElems { keys, .. }
                        if keys.iter().any(|k| k.as_slice() == expected_vip_key.as_slice())
                )
            });
            if deleted_local_vip {
                self.vip_delete_committed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(stats)
        }
        fn list_table_objects(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.limit.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let limit = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(65_536));
    let fail_on_np_delete = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let vip_delete_committed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wrapper = SplitDatagramBackend {
        inner: FakeNftBackend::new(),
        limit: std::sync::Arc::clone(&limit),
        fail_on_np_delete: std::sync::Arc::clone(&fail_on_np_delete),
        vip_delete_committed: std::sync::Arc::clone(&vip_delete_committed),
    };
    let mut applier_split = ProxyNftApplier::new(wrapper)
        .expect("applier_split")
        .with_conntrack_cleaner(cleaner_split.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip_1, node_ip_2]));

    applier_split
        .sync_full(&st_both)
        .expect("initial sync split");
    cleaner_split.clear();

    // Narrow datagram limit (~200 B fits 1 DeleteSetElems + batch header/trailer, NOT 2) so
    // the local VIP delete commits in an earlier datagram BEFORE the NodePort delete fails!
    limit.store(200, std::sync::atomic::Ordering::SeqCst);
    fail_on_np_delete.store(true, std::sync::atomic::Ordering::SeqCst);

    let err_split = applier_split
        .apply_diff(&diff(&st_both, &st_empty), &st_empty)
        .expect_err("split datagram failure on NodePort delete must propagate");
    assert!(!err_split.is_ambiguous_commit());
    assert!(
        vip_delete_committed.load(std::sync::atomic::Ordering::SeqCst),
        "test setup must commit local VIP delete in an earlier datagram before NodePort delete fails"
    );
    assert!(applier_split.needs_full_resync());
    assert!(
        applier_split.retained_exposed_udp_route_count() > 0,
        "when VIP delete commits in an earlier datagram before NodePort delete fails, unshadowed NodePort MUST be recorded!"
    );

    // Restore normal datagram limit and disable injected failure for full-resync recovery.
    limit.store(65_536, std::sync::atomic::Ordering::SeqCst);
    fail_on_np_delete.store(false, std::sync::atomic::Ordering::SeqCst);
    let rep_split = applier_split
        .apply_diff(&diff(&st_both, &st_both), &st_both)
        .expect("recovery restoring st_both after split failure succeeds");
    assert_eq!(rep_split.kind, ApplyKind::FullResyncFallback);
    assert!(
        cleaner_split.evicted().contains(&UdpConntrackTuple {
            service_ip: node_ip_1,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "recovery after split-datagram VIP-first delete MUST evict temporarily unshadowed (node_ip_1, 30053) -> A; evicted={:?}",
        cleaner_split.evicted()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r13_p2_1_retiring_all_local_nodeport_evicts_non_host_rtn_local_prefix_and_respects_cgnat() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, ct_entry_matches_targets,
    };

    let lo_1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let lo_2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let non_cgnat_100 = IpAddr::V4(Ipv4Addr::new(100, 1, 0, 1));
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let nonlocal_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 131, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();

    let cfg = ProxyConfig::for_node("node-a");
    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r13-p1-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.131.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let eps_a = r6_make_eps("r13-p1-np", "UDP", 5353, &["10.244.131.1"]);
    let eps_empty = r6_make_eps("r13-p1-np", "UDP", 5353, &[]);

    let st_with_a = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc_np), &[eps_a]);
    let st_no_a = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc_np), &[eps_empty]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![lo_1]))
        .with_local_route_discoverer(|| {
            Ok(vec![
                IpCidr::parse("127.0.0.0/8").expect("loopback /8"),
                // Overlapping /8 containing Tailscale CGNAT 100.64.0.0/10 -> must exclude CGNAT!
                IpCidr::parse("100.0.0.0/8").expect("100/8"),
                // Sub-prefix fully inside CGNAT 100.64.0.0/10 -> must be skipped completely!
                IpCidr::parse("100.64.0.0/16").expect("cgnat /16"),
            ])
        });

    applier.sync_full(&st_with_a).expect("initial sync");
    cleaner.clear();

    // Remove backend A without adding any VIP.
    applier
        .apply_diff(&diff(&st_with_a, &st_no_a), &st_no_a)
        .expect("remove backend A");

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();

    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    assert!(
        ct_entry_matches_targets(&make_flow(lo_2, 41_001), &targets, &clf),
        "127.0.0.2:30053 -> A inside non-host RTN_LOCAL 127.0.0.0/8 MUST be matched and evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(&make_flow(lo_1, 41_002), &targets, &clf),
        "127.0.0.1:30053 -> A MUST be matched and evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(&make_flow(non_cgnat_100, 41_003), &targets, &clf),
        "100.1.0.1:30053 -> A (in 100.0.0.0/8 outside CGNAT) MUST be matched and evicted; targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(&make_flow(cgnat_ip, 41_004), &targets, &clf),
        "Tailscale CGNAT 100.64.0.1:30053 -> A MUST NOT be matched; targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(&make_flow(nonlocal_dst, 41_005), &targets, &clf),
        "non-local dst 198.51.100.50:30053 -> A MUST NOT be matched; targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 41_006),
            &targets,
            &clf
        ),
        "unspecified dst 0.0.0.0 MUST NOT be matched; targets={targets:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r13_p2_2_non_local_table_rtn_local_route_does_not_suppress_vip_eviction() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        FakeConntrackCleaner, RTN_LOCAL, UdpConntrackTuple, parse_rtm_getroute_datagram,
    };

    // Build a raw RTM_GETROUTE dump datagram containing:
    //  - 192.0.2.50/32 RTN_LOCAL in table 100 (`rtm_table = 100`)
    //  - 192.0.2.51/32 RTN_LOCAL in table 100 (`rtm_table = RT_TABLE_COMPAT(252)` + `RTA_TABLE = 100`)
    //  - 127.0.0.0/8 RTN_LOCAL in `RT_TABLE_LOCAL` (255)
    // and parse it through the real `parse_rtm_getroute_datagram` wire parser.
    let build_route_msg = |seq: u32,
                           rtm_table: u8,
                           rta_table: Option<u32>,
                           ip: Ipv4Addr,
                           prefix_len: u8|
     -> Vec<u8> {
        let mut msg = Vec::with_capacity(64);
        // nlmsghdr: len(4), type=RTM_NEWROUTE(24)(2), flags(2), seq(4), pid(4)
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&24u16.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        // struct rtmsg (12 bytes): AF_INET(2), dst_len, src_len=0, tos=0, table, proto=0, scope=0, type=RTN_LOCAL, flags=0
        msg.extend_from_slice(&[2, prefix_len, 0, 0, rtm_table, 0, 0, RTN_LOCAL, 0, 0, 0, 0]);
        // RTA_DST (type 1, len 8): 4-byte IPv4 addr
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&1u16.to_ne_bytes());
        msg.extend_from_slice(&ip.octets());
        if let Some(tbl) = rta_table {
            // RTA_TABLE (type 15, len 8): u32 table id
            msg.extend_from_slice(&8u16.to_ne_bytes());
            msg.extend_from_slice(&15u16.to_ne_bytes());
            msg.extend_from_slice(&tbl.to_ne_bytes());
        }
        let len = u32::try_from(msg.len()).expect("msg len");
        if let Some(hdr_len) = msg.get_mut(0..4) {
            hdr_len.copy_from_slice(&len.to_ne_bytes());
        }
        msg
    };
    let build_done_msg = |seq: u32| -> Vec<u8> {
        let mut msg = Vec::with_capacity(20);
        msg.extend_from_slice(&20u32.to_ne_bytes());
        msg.extend_from_slice(&3u16.to_ne_bytes()); // NLMSG_DONE
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0i32.to_ne_bytes());
        msg
    };

    let seq = 77u32;
    let mut dump_dgram = Vec::new();
    dump_dgram.extend_from_slice(&build_route_msg(
        seq,
        100,
        None,
        Ipv4Addr::new(192, 0, 2, 50),
        32,
    ));
    dump_dgram.extend_from_slice(&build_route_msg(
        seq,
        252, // RT_TABLE_COMPAT
        Some(100),
        Ipv4Addr::new(192, 0, 2, 51),
        32,
    ));
    dump_dgram.extend_from_slice(&build_route_msg(
        seq,
        255, // RT_TABLE_LOCAL
        None,
        Ipv4Addr::new(127, 0, 0, 0),
        8,
    ));
    dump_dgram.extend_from_slice(&build_done_msg(seq));

    let mut parsed_routes = std::collections::BTreeSet::new();
    let done = parse_rtm_getroute_datagram(&dump_dgram, seq, &mut parsed_routes)
        .expect("parse_rtm_getroute_datagram succeeds");
    assert!(done);
    let parsed_vec: Vec<IpCidr> = parsed_routes.into_iter().collect();
    assert_eq!(
        parsed_vec,
        vec![IpCidr::parse("127.0.0.0/8").expect("loopback")],
        "table-100 RTN_LOCAL routes MUST be filtered out while RT_TABLE_LOCAL 127.0.0.0/8 is kept"
    );

    let iface_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 132, 10));
    let ext_ip_u8 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let ext_ip_attr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 132, 1));
    let cfg = ProxyConfig::for_node("node-a");

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r13-p2-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.132.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let svc_ext = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r13-p2-ext".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.132.2".to_owned(),
            external_ips: vec!["192.0.2.50".to_owned(), "192.0.2.51".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let eps_np = r6_make_eps("r13-p2-np", "UDP", 5353, &["10.244.132.1"]);
    let eps_ext = r6_make_eps("r13-p2-ext", "UDP", 5353, &["10.244.132.1"]);

    let st_with_ext =
        ProxyState::from_snapshots(&cfg, &[svc_np.clone(), svc_ext], &[eps_np.clone(), eps_ext]);
    let st_np_only = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_np]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(vec![iface_ip]))
        .with_local_route_discoverer(move || Ok(parsed_vec.clone()));

    applier.sync_full(&st_with_ext).expect("initial sync");
    cleaner.clear();

    // Remove the ExternalIPs while the AllLocal NodePort still targets the SAME backend A.
    applier
        .apply_diff(&diff(&st_with_ext, &st_np_only), &st_np_only)
        .expect("remove ExternalIPs");

    let evicted = cleaner.evicted();
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: ext_ip_u8,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "table-100 RTN_LOCAL route (rtm_table=100) MUST NOT suppress VIP eviction for 192.0.2.50; evicted={evicted:?}"
    );
    assert!(
        evicted.contains(&UdpConntrackTuple {
            service_ip: ext_ip_attr,
            service_port: 30_053,
            backend_ip: backend_a,
            backend_port: 5353,
        }),
        "table-100 RTN_LOCAL route (RT_TABLE_COMPAT+RTA_TABLE=100) MUST NOT suppress VIP eviction for 192.0.2.51; evicted={evicted:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r13_p2_3_atomic_delete_shadowing_source_restricted_vip_and_nodeport_preserves_outside_allowlist()
{
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, ct_entry_matches_targets,
    };

    let local_l1 = IpAddr::V4(Ipv4Addr::new(192, 168, 133, 10));
    let local_l2 = IpAddr::V4(Ipv4Addr::new(192, 168, 133, 11));
    let lo_1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let lo_vip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let lo_other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 133, 1));
    let src_allowed = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let src_outside = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r13-p3-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.133.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let make_lb_svc = |name: &str, cluster_ip: &str, lb_ips: &[&str]| Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: cluster_ip.to_owned(),
            load_balancer_source_ranges: vec!["203.0.113.0/24".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        status: ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: lb_ips
                    .iter()
                    .map(|ip| LoadBalancerIngress {
                        ip: (*ip).to_owned(),
                        ..LoadBalancerIngress::default()
                    })
                    .collect(),
            },
            ..ServiceStatus::default()
        },
        ..Service::default()
    };

    let svc_lb_both = make_lb_svc("r13-p3-lb", "10.96.133.2", &["192.168.133.10", "127.0.0.2"]);
    let eps_np = r6_make_eps("r13-p3-np", "UDP", 5353, &["10.244.133.1"]);
    let eps_lb = r6_make_eps("r13-p3-lb", "UDP", 5353, &["10.244.133.1"]);

    let make_flow = |src_ip: IpAddr, dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: `AllLocal` NodePort + shadowing source-restricted LB VIP on interface IP `L1`
    // AND on loopback-prefix IP `127.0.0.2` inside `127.0.0.0/8`. Atomic `apply_diff` delete!
    {
        let cfg = ProxyConfig::for_node("node-a");
        let st_both = ProxyState::from_snapshots(
            &cfg,
            &[svc_np.clone(), svc_lb_both.clone()],
            &[eps_np.clone(), eps_lb.clone()],
        );
        let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![local_l1, local_l2, lo_1]))
            .with_local_route_discoverer(|| {
                Ok(vec![IpCidr::parse("127.0.0.0/8").expect("loopback /8")])
            });

        applier.sync_full(&st_both).expect("initial sync");
        cleaner.clear();

        applier
            .apply_diff(&diff(&st_both, &st_empty), &st_empty)
            .expect("atomic delete of VIP + AllLocal NodePort succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();

        // At shadowed interface IP `L1`: allowed source evicted, outside source preserved!
        assert!(
            ct_entry_matches_targets(&make_flow(src_allowed, local_l1, 42_001), &targets, &clf),
            "203.0.113.10 -> L1:30053 -> A (in VIP allowlist) MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&make_flow(src_outside, local_l1, 42_002), &targets, &clf),
            "198.51.100.10 -> L1:30053 -> A (outside shadowing VIP allowlist) MUST NOT be evicted; targets={targets:?}"
        );
        // At unshadowed interface IP `L2`: outside source IS evicted!
        assert!(
            ct_entry_matches_targets(&make_flow(src_outside, local_l2, 42_003), &targets, &clf),
            "198.51.100.10 -> L2:30053 -> A (unshadowed local addr) MUST be evicted; targets={targets:?}"
        );

        // At shadowed loopback-prefix IP `127.0.0.2`: allowed source evicted, outside source preserved!
        assert!(
            ct_entry_matches_targets(&make_flow(src_allowed, lo_vip, 42_004), &targets, &clf),
            "203.0.113.10 -> 127.0.0.2:30053 -> A (in VIP allowlist) MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&make_flow(src_outside, lo_vip, 42_005), &targets, &clf),
            "198.51.100.10 -> 127.0.0.2:30053 -> A (outside shadowing VIP allowlist inside 127.0.0.0/8) MUST NOT be evicted; targets={targets:?}"
        );
        // At unshadowed loopback-prefix IPs `127.0.0.3` and `127.0.0.1`: outside source IS evicted!
        assert!(
            ct_entry_matches_targets(&make_flow(src_outside, lo_other, 42_006), &targets, &clf),
            "198.51.100.10 -> 127.0.0.3:30053 -> A (unshadowed inside 127.0.0.0/8) MUST be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(&make_flow(src_outside, lo_1, 42_007), &targets, &clf),
            "198.51.100.10 -> 127.0.0.1:30053 -> A (unshadowed loopback addr) MUST be evicted; targets={targets:?}"
        );
    }

    // Part B: `Explicit` NodePort `[L1, L2]` + shadowing source-restricted LB VIP on `L1`.
    // Atomic `apply_diff` delete AND atomic `sync_full` delete!
    {
        let mut cfg = ProxyConfig::for_node("node-a");
        cfg.node_port_addresses = vec![local_l1, local_l2];
        let svc_lb_l1 = make_lb_svc("r13-p3-lb", "10.96.133.2", &["192.168.133.10"]);
        let st_both = ProxyState::from_snapshots(&cfg, &[svc_np, svc_lb_l1], &[eps_np, eps_lb]);
        let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

        for use_sync_full in [false, true] {
            let cleaner = FakeConntrackCleaner::new();
            let mut applier =
                ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, &cfg)
                    .expect("applier")
                    .with_conntrack_cleaner(cleaner.clone());
            applier.sync_full(&st_both).expect("initial sync");
            cleaner.clear();

            if use_sync_full {
                applier
                    .sync_full(&st_empty)
                    .expect("sync_full atomic delete succeeds");
            } else {
                applier
                    .apply_diff(&diff(&st_both, &st_empty), &st_empty)
                    .expect("apply_diff atomic delete succeeds");
            }

            let targets = cleaner.evicted_targets();
            let clf = cleaner.last_classifier();
            assert!(
                ct_entry_matches_targets(&make_flow(src_allowed, local_l1, 43_001), &targets, &clf),
                "Explicit(sync_full={use_sync_full}): 203.0.113.10 -> L1:30053 -> A MUST be evicted; targets={targets:?}"
            );
            assert!(
                !ct_entry_matches_targets(
                    &make_flow(src_outside, local_l1, 43_002),
                    &targets,
                    &clf
                ),
                "Explicit(sync_full={use_sync_full}): 198.51.100.10 -> L1:30053 -> A MUST NOT be evicted; targets={targets:?}"
            );
            assert!(
                ct_entry_matches_targets(&make_flow(src_outside, local_l2, 43_003), &targets, &clf),
                "Explicit(sync_full={use_sync_full}): 198.51.100.10 -> L2:30053 -> A MUST be evicted; targets={targets:?}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r14_p2_1_all_local_nodeport_retirement_excludes_broadcast_and_more_specific_non_local_routes() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NLMSG_HDRLEN,
        RTN_LOCAL, align4, ct_entry_matches_targets, parse_rtm_getroute_table_datagram,
    };
    use std::collections::BTreeSet;

    const RTM_NEWROUTE: u16 = 24;
    const NLMSG_DONE: u16 = 3;
    const RTA_DST: u16 = 1;
    const AF_INET_U8: u8 = 2;
    const RTN_UNICAST: u8 = 1;
    const RTN_BROADCAST: u8 = 3;

    let build_rtm_newroute = |seq: u32, rtm_type: u8, cidr: IpCidr| -> Vec<u8> {
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        let (family, dst_len, octets): (u8, u8, Vec<u8>) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len(), v4.network().octets().to_vec()),
            IpCidr::V6(v6) => (10, v6.prefix_len(), v6.network().octets().to_vec()),
        };
        msg.extend_from_slice(&[family, dst_len, 0, 0, 255, 0, 0, rtm_type, 0, 0, 0, 0]);
        let rta_len = u16::try_from(4 + octets.len()).expect("rta_len");
        msg.extend_from_slice(&rta_len.to_ne_bytes());
        msg.extend_from_slice(&RTA_DST.to_ne_bytes());
        msg.extend_from_slice(&octets);
        msg.resize(align4(msg.len()), 0);
        let nl_len = u32::try_from(msg.len()).expect("nl_len");
        msg.splice(0..4, nl_len.to_ne_bytes());
        msg
    };

    let seq = 0x1401_0001u32;
    let mut dump = build_rtm_newroute(seq, RTN_LOCAL, IpCidr::parse("127.0.0.0/8").expect("lo"));
    dump.extend_from_slice(&build_rtm_newroute(
        seq,
        RTN_BROADCAST,
        IpCidr::parse("127.255.255.255/32").expect("lo bcast"),
    ));
    dump.extend_from_slice(&build_rtm_newroute(
        seq,
        RTN_LOCAL,
        IpCidr::parse("192.0.2.0/24").expect("anyip"),
    ));
    dump.extend_from_slice(&build_rtm_newroute(
        seq,
        RTN_UNICAST,
        IpCidr::parse("192.0.2.50/32").expect("unicast override"),
    ));
    let mut done_msg = Vec::with_capacity(NLMSG_HDRLEN + 4);
    done_msg.extend_from_slice(&(u32::try_from(NLMSG_HDRLEN + 4).expect("done")).to_ne_bytes());
    done_msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    done_msg.extend_from_slice(&0u16.to_ne_bytes());
    done_msg.extend_from_slice(&seq.to_ne_bytes());
    done_msg.extend_from_slice(&0u32.to_ne_bytes());
    done_msg.extend_from_slice(&0i32.to_ne_bytes());
    dump.extend_from_slice(&done_msg);

    let mut local_out = BTreeSet::new();
    let mut non_local_out = BTreeSet::new();
    let done = parse_rtm_getroute_table_datagram(&dump, seq, &mut local_out, &mut non_local_out)
        .expect("parse_rtm_getroute_table_datagram succeeds");
    assert!(done);
    let table = LocalRouteTable::new(
        local_out.into_iter().collect(),
        non_local_out.into_iter().collect(),
    );
    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
    assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255))));
    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
    assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))));

    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 141, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();
    let svc_np = r6_make_svc("r14-p1-np", "10.96.141.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r14-p1-np", "UDP", 5353, &["10.244.141.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let table_for_disc = table.clone();
    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
        .with_local_route_table_discoverer(move || Ok(table_for_disc.clone()));

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();
    applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect("retire AllLocal NodePort");

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();
    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 44_001),
            &targets,
            &clf
        ),
        "127.0.0.2:30053 MUST be evicted; targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255)), 44_002),
            &targets,
            &clf
        ),
        "broadcast 127.255.255.255:30053 MUST NOT be evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 44_003),
            &targets,
            &clf
        ),
        "192.0.2.42:30053 MUST be evicted; targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 44_004),
            &targets,
            &clf
        ),
        "more-specific unicast 192.0.2.50:30053 MUST NOT be evicted; targets={targets:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r14_p2_2_pending_local_prefix_eviction_revalidates_against_current_local_routes() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 142, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();
    let svc_np = r6_make_svc("r14-p2-np", "10.96.142.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r14-p2-np", "UDP", 5353, &["10.244.142.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: Full withdrawal of `192.0.2.0/24` before retry while restoring the same backend on
    // an `AllLocal` NodePort -> `192.0.2.42:30053 -> backend` MUST STILL BE EVICTED!
    {
        let routes = Arc::new(Mutex::new(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ])));
        let routes_cb = Arc::clone(&routes);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
            .with_local_route_table_discoverer(move || Ok(routes_cb.lock().expect("lock").clone()));

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        // Retire backend while `192.0.2.0/24` is local, but fail conntrack cleaner so
        // `PendingUdpDst::LocalPrefix(192.0.2.0/24)` stays queued!
        cleaner.inject_error(NftError::new(
            NftErrorKind::Io,
            "ct evict",
            "simulated transient conntrack failure",
        ));
        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("cleaner failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Withdraw `192.0.2.0/24` from `RT_TABLE_LOCAL` AND restore the same backend on the
        // `AllLocal` NodePort before retry flush!
        *routes.lock().expect("lock") = LocalRouteTable::default();
        applier
            .apply_diff(&diff(&st_empty, &st_active), &st_active)
            .expect("restore backend & retry flush succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 45_001),
                &targets,
                &clf
            ),
            "withdrawn 192.0.2.0/24 destination 192.0.2.42:30053 MUST be evicted even when backend is restored on AllLocal NodePort; targets={targets:?}"
        );
        // `127.0.0.1` is STILL an active interface IP serving the restored backend -> preserved!
        assert!(
            !ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 45_002),
                &targets,
                &clf
            ),
            "still-local interface IP 127.0.0.1:30053 MUST NOT be evicted; targets={targets:?}"
        );
    }

    // Part B: Partial withdrawal (`192.0.2.0/24` narrowed to `192.0.2.0/25`, plus a newly added
    // non-local override `192.0.2.50/32`, while interface IP `192.0.2.200` remains on `RTM_GETADDR`
    // and host route `192.0.2.201/32` remains in `RT_TABLE_LOCAL`)!
    {
        let routes = Arc::new(Mutex::new(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ])));
        let iface_ips = Arc::new(Mutex::new(vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)),
        ]));
        let routes_cb = Arc::clone(&routes);
        let iface_cb = Arc::clone(&iface_ips);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(iface_cb.lock().expect("lock").clone()))
            .with_local_route_table_discoverer(move || Ok(routes_cb.lock().expect("lock").clone()));

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        cleaner.inject_error(NftError::new(
            NftErrorKind::Io,
            "ct evict",
            "simulated transient failure",
        ));
        let _ = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("cleaner failure propagates");

        // Narrow `192.0.2.0/24` -> `192.0.2.0/25` + `192.0.2.201/32` with non-local override
        // `192.0.2.50/32`, keeping interface IP `192.0.2.200`.
        *routes.lock().expect("lock") = LocalRouteTable::new(
            vec![
                IpCidr::parse("192.0.2.0/25").expect("surviving /25"),
                IpCidr::parse("192.0.2.201/32").expect("surviving host route"),
            ],
            vec![IpCidr::parse("192.0.2.50/32").expect("new non-local hole")],
        );

        applier
            .apply_diff(&diff(&st_empty, &st_active), &st_active)
            .expect("restore backend & retry flush succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 210)), 45_101),
                &targets,
                &clf
            ),
            "withdrawn half IP 192.0.2.210:30053 MUST be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 45_102),
                &targets,
                &clf
            ),
            "newly overridden non-local hole 192.0.2.50:30053 MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 45_103),
                &targets,
                &clf
            ),
            "still-local sub-prefix IP 192.0.2.42:30053 MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), 45_104),
                &targets,
                &clf
            ),
            "still-local interface IP 192.0.2.200:30053 MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 201)), 45_105),
                &targets,
                &clf
            ),
            "still-local /32 host route 192.0.2.201:30053 MUST NOT be evicted; targets={targets:?}"
        );
    }

    // Part C: `192.0.2.0/24` stays fully local with no new overrides -> restored backend suppresses
    // eviction completely!
    {
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
            .with_local_route_table_discoverer(|| {
                Ok(LocalRouteTable::from_local_prefixes(vec![
                    IpCidr::parse("192.0.2.0/24").expect("local /24"),
                ]))
            });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();
        cleaner.inject_error(NftError::new(
            NftErrorKind::Io,
            "ct evict",
            "simulated transient failure",
        ));
        let _ = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("cleaner failure propagates");

        applier
            .apply_diff(&diff(&st_empty, &st_active), &st_active)
            .expect("restore backend & retry flush succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            !ct_entry_matches_targets(
                &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 45_201),
                &targets,
                &clf
            ),
            "still-local 192.0.2.42:30053 MUST be suppressed when 192.0.2.0/24 was NOT withdrawn; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r14_p2_3_ambiguous_full_sync_and_diff_preserve_vip_shadowing_on_recovery() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_nft::{
        CommitStats, CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, NftBackend,
        NftErrorKind, NftTransaction, TableInventory, ct_entry_matches_targets,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AmbiguousNextTxnBackend {
        inner: Arc<FakeNftBackend>,
        fail_next_ambiguous: AtomicBool,
    }
    impl NftBackend for AmbiguousNextTxnBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            if self.fail_next_ambiguous.swap(false, Ordering::SeqCst) {
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "cutover recv",
                    "simulated lost cutover ACK",
                ));
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }
        fn probe_table_owner(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let local_vip = IpAddr::V4(Ipv4Addr::new(192, 168, 143, 10));
    let local_l2 = IpAddr::V4(Ipv4Addr::new(192, 168, 143, 11));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 143, 1));
    let src_allowed = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let src_outside = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();

    let svc_np = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r14-p3-np".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.143.1".to_owned(),
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                node_port: 30_053,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };

    let svc_lb = Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "r14-p3-lb".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.143.2".to_owned(),
            load_balancer_source_ranges: vec!["203.0.113.0/24".to_owned()],
            ports: vec![ServicePort {
                name: "p0".to_owned(),
                protocol: "UDP".to_owned(),
                port: 30_053,
                target_port: IntOrString::from_int(5353),
                node_port: 0,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        status: ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: "192.168.143.10".to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        },
        ..Service::default()
    };

    let eps_np = r6_make_eps("r14-p3-np", "UDP", 5353, &["10.244.143.1"]);
    let eps_lb = r6_make_eps("r14-p3-lb", "UDP", 5353, &["10.244.143.1"]);

    let cfg = ProxyConfig::for_node("node-a");
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);
    let st_both =
        ProxyState::from_snapshots(&cfg, &[svc_np, svc_lb.clone()], &[eps_np, eps_lb.clone()]);
    let st_lb_only = ProxyState::from_snapshots(&cfg, &[svc_lb], &[eps_lb]);

    let make_flow = |src_ip: IpAddr, dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: Empty -> `sync_full` installing source-restricted local VIP (`203.0.113.0/24`) +
    // same-port NodePort targeting backend `A` with lost ACK -> next sync to empty.
    // Part B: Bootstrapped empty -> atomic single-datagram `apply_diff` installing both with
    // lost ACK -> next sync to empty.
    for use_apply_diff in [false, true] {
        let inner = Arc::new(FakeNftBackend::new());
        let wrapped = Arc::new(AmbiguousNextTxnBackend {
            inner: Arc::clone(&inner),
            fail_next_ambiguous: AtomicBool::new(false),
        });
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped))
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![local_vip, local_l2]));

        if use_apply_diff {
            applier.sync_full(&st_empty).expect("bootstrap empty");
            cleaner.clear();
            wrapped.fail_next_ambiguous.store(true, Ordering::SeqCst);
            let err = applier
                .apply_diff(&diff(&st_empty, &st_both), &st_both)
                .expect_err("ambiguous single-datagram diff must fail");
            assert!(err.is_ambiguous_commit());
        } else {
            wrapped.fail_next_ambiguous.store(true, Ordering::SeqCst);
            let err = applier
                .sync_full(&st_both)
                .expect_err("ambiguous full sync must fail");
            assert!(err.is_ambiguous_commit());
        }
        assert!(applier.needs_full_resync());

        // Recovery sync to empty:
        applier
            .sync_full(&st_empty)
            .expect("recovery sync to empty succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(&make_flow(src_allowed, local_vip, 46_001), &targets, &clf),
            "apply_diff={use_apply_diff}: 203.0.113.10 -> VIP:30053 -> A (in allowlist) MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&make_flow(src_outside, local_vip, 46_002), &targets, &clf),
            "apply_diff={use_apply_diff}: 198.51.100.10 -> VIP:30053 -> A (outside allowlist) MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(&make_flow(src_outside, local_l2, 46_003), &targets, &clf),
            "apply_diff={use_apply_diff}: 198.51.100.10 -> L2:30053 -> A (unshadowed local IP) MUST be evicted; targets={targets:?}"
        );
    }

    // Part C: Empty -> ambiguous `sync_full` installing VIP + NodePort -> recovery `sync_full`
    // keeping ONLY the VIP (dropping NodePort): outside-allowlist flows to VIP MUST STILL NOT be
    // evicted (and allowed VIP flows stay preserved since VIP survives), while L2 IS evicted!
    {
        let inner = Arc::new(FakeNftBackend::new());
        let wrapped = Arc::new(AmbiguousNextTxnBackend {
            inner: Arc::clone(&inner),
            fail_next_ambiguous: AtomicBool::new(true),
        });
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(Arc::clone(&wrapped))
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![local_vip, local_l2]));

        let err = applier
            .sync_full(&st_both)
            .expect_err("ambiguous full sync must fail");
        assert!(err.is_ambiguous_commit());

        applier
            .sync_full(&st_lb_only)
            .expect("recovery sync keeping VIP succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            !ct_entry_matches_targets(&make_flow(src_allowed, local_vip, 46_101), &targets, &clf),
            "surviving VIP allowlist flow 203.0.113.10 -> VIP:30053 -> A MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(&make_flow(src_outside, local_vip, 46_102), &targets, &clf),
            "outside-allowlist flow 198.51.100.10 -> VIP:30053 -> A MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(&make_flow(src_outside, local_l2, 46_103), &targets, &clf),
            "unshadowed local IP 198.51.100.10 -> L2:30053 -> A MUST be evicted; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r15_p2_1_equal_length_local_table_routes_break_ties_by_metric() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteEntry, LocalRouteTable, NFPROTO_IPV4,
        NLMSG_HDRLEN, RTN_LOCAL, UdpSourceClassifier, align4, ct_entry_matches_targets,
        parse_rtm_getroute_entries_datagram,
    };

    const RTM_NEWROUTE: u16 = 24;
    const NLMSG_DONE: u16 = 3;
    const RTA_DST: u16 = 1;
    const RTA_PRIORITY: u16 = 6;
    const AF_INET_U8: u8 = 2;
    const RTN_UNICAST: u8 = 1;

    let build_route = |seq: u32, rtm_type: u8, cidr: IpCidr, metric: Option<u32>| -> Vec<u8> {
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        let (family, dst_len, octets): (u8, u8, Vec<u8>) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len(), v4.network().octets().to_vec()),
            IpCidr::V6(v6) => (10, v6.prefix_len(), v6.network().octets().to_vec()),
        };
        msg.extend_from_slice(&[family, dst_len, 0, 0, 255, 0, 0, rtm_type, 0, 0, 0, 0]);
        let rta_dst_len = u16::try_from(4 + octets.len()).expect("rta_dst_len");
        msg.extend_from_slice(&rta_dst_len.to_ne_bytes());
        msg.extend_from_slice(&RTA_DST.to_ne_bytes());
        msg.extend_from_slice(&octets);
        msg.resize(align4(msg.len()), 0);
        if let Some(prio) = metric {
            msg.extend_from_slice(&8u16.to_ne_bytes());
            msg.extend_from_slice(&RTA_PRIORITY.to_ne_bytes());
            msg.extend_from_slice(&prio.to_ne_bytes());
        }
        let nl_len = u32::try_from(msg.len()).expect("nl_len");
        msg.splice(0..4, nl_len.to_ne_bytes());
        msg
    };

    let seq = 0x1501_0001u32;
    let p_overridden = IpCidr::parse("192.0.2.0/24").expect("overridden /24");
    let p_local_wins = IpCidr::parse("198.51.100.0/24").expect("local wins /24");
    let p_default_zero = IpCidr::parse("203.0.113.50/32").expect("default metric 0 host");

    let mut dump = build_route(seq, RTN_LOCAL, p_overridden, Some(100));
    dump.extend_from_slice(&build_route(seq, RTN_UNICAST, p_overridden, Some(10)));
    dump.extend_from_slice(&build_route(seq, RTN_LOCAL, p_local_wins, Some(10)));
    dump.extend_from_slice(&build_route(seq, RTN_UNICAST, p_local_wins, Some(100)));
    // Omitted RTA_PRIORITY defaults to metric 0, beating metric 5 unicast.
    dump.extend_from_slice(&build_route(seq, RTN_LOCAL, p_default_zero, None));
    dump.extend_from_slice(&build_route(seq, RTN_UNICAST, p_default_zero, Some(5)));
    let mut done_msg = Vec::with_capacity(NLMSG_HDRLEN + 4);
    done_msg.extend_from_slice(&(u32::try_from(NLMSG_HDRLEN + 4).expect("done")).to_ne_bytes());
    done_msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    done_msg.extend_from_slice(&0u16.to_ne_bytes());
    done_msg.extend_from_slice(&seq.to_ne_bytes());
    done_msg.extend_from_slice(&0u32.to_ne_bytes());
    done_msg.extend_from_slice(&0i32.to_ne_bytes());
    dump.extend_from_slice(&done_msg);

    let mut parsed: Vec<LocalRouteEntry> = Vec::new();
    let done = parse_rtm_getroute_entries_datagram(&dump, seq, &mut parsed)
        .expect("parse_rtm_getroute_entries_datagram succeeds");
    assert!(done);

    let table = LocalRouteTable::from_entries(parsed);
    assert!(
        !table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
        "unicast 192.0.2.0/24 metric 10 MUST beat local 192.0.2.0/24 metric 100"
    );
    assert_eq!(
        table.non_local_overrides_for(p_overridden, 100),
        vec![p_overridden],
        "equal-length non-local route with metric 10 < 100 MUST override local /24"
    );
    assert!(
        table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        "local 198.51.100.0/24 metric 10 MUST beat unicast metric 100"
    );
    assert!(
        table.non_local_overrides_for(p_local_wins, 10).is_empty(),
        "higher-metric unicast 100 MUST NOT override local metric 10"
    );
    assert!(
        table.is_local(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))),
        "omitted RTA_PRIORITY (metric 0) local MUST beat unicast metric 5"
    );

    let clf_direct = UdpSourceClassifier {
        cluster_cidrs: Vec::new(),
        local_node_ips: Vec::new(),
        local_routes: table.clone(),
    };
    assert!(!clf_direct.is_in_cluster_or_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
    assert!(clf_direct.is_in_cluster_or_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    assert!(clf_direct.is_in_cluster_or_local(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))));

    // End-to-end AllLocal NodePort retirement must honor metric tie-breaking.
    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 151, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let udp = Protocol::Udp.number();
    let svc_np = r6_make_svc("r15-p1-np", "10.96.151.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r15-p1-np", "UDP", 5353, &["10.244.151.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
        .with_local_route_table_discoverer(move || Ok(table.clone()));

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();
    applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect("retire AllLocal NodePort");

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();
    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 47_001),
            &targets,
            &clf
        ),
        "192.0.2.42 (overridden by unicast metric 10 < local metric 100) MUST NOT be evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 47_002),
            &targets,
            &clf
        ),
        "198.51.100.42 (local metric 10 < unicast metric 100) MUST be evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)), 47_003),
            &targets,
            &clf
        ),
        "203.0.113.50 (local default metric 0 < unicast metric 5) MUST be evicted; targets={targets:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r15_p2_2_ignore_ipv4_tos_specific_routes_in_rt_table_local() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteEntry, LocalRouteTable, NFPROTO_IPV4,
        NLMSG_HDRLEN, RTN_LOCAL, align4, ct_entry_matches_targets,
        parse_rtm_getroute_entries_datagram, parse_rtm_getroute_table_datagram,
    };
    use std::collections::BTreeSet;

    const RTM_NEWROUTE: u16 = 24;
    const NLMSG_DONE: u16 = 3;
    const RTA_DST: u16 = 1;
    const AF_INET_U8: u8 = 2;
    const RTN_UNICAST: u8 = 1;

    let build_route = |seq: u32, rtm_type: u8, tos: u8, cidr: IpCidr| -> Vec<u8> {
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        let (family, dst_len, octets): (u8, u8, Vec<u8>) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len(), v4.network().octets().to_vec()),
            IpCidr::V6(v6) => (10, v6.prefix_len(), v6.network().octets().to_vec()),
        };
        msg.extend_from_slice(&[family, dst_len, 0, tos, 255, 0, 0, rtm_type, 0, 0, 0, 0]);
        let rta_dst_len = u16::try_from(4 + octets.len()).expect("rta_dst_len");
        msg.extend_from_slice(&rta_dst_len.to_ne_bytes());
        msg.extend_from_slice(&RTA_DST.to_ne_bytes());
        msg.extend_from_slice(&octets);
        msg.resize(align4(msg.len()), 0);
        let nl_len = u32::try_from(msg.len()).expect("nl_len");
        msg.splice(0..4, nl_len.to_ne_bytes());
        msg
    };

    let seq = 0x1502_0001u32;
    let local_24 = IpCidr::parse("192.0.2.0/24").expect("local /24");
    let tos_unicast = IpCidr::parse("192.0.2.50/32").expect("tos unicast /32");
    let tos_local = IpCidr::parse("198.51.100.50/32").expect("tos local /32");

    let mut dump = build_route(seq, RTN_LOCAL, 0, local_24);
    dump.extend_from_slice(&build_route(seq, RTN_UNICAST, 0x10, tos_unicast));
    dump.extend_from_slice(&build_route(seq, RTN_LOCAL, 0x10, tos_local));
    let mut done_msg = Vec::with_capacity(NLMSG_HDRLEN + 4);
    done_msg.extend_from_slice(&(u32::try_from(NLMSG_HDRLEN + 4).expect("done")).to_ne_bytes());
    done_msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    done_msg.extend_from_slice(&0u16.to_ne_bytes());
    done_msg.extend_from_slice(&seq.to_ne_bytes());
    done_msg.extend_from_slice(&0u32.to_ne_bytes());
    done_msg.extend_from_slice(&0i32.to_ne_bytes());
    dump.extend_from_slice(&done_msg);

    let mut local_out = BTreeSet::new();
    let mut non_local_out = BTreeSet::new();
    assert!(
        parse_rtm_getroute_table_datagram(&dump, seq, &mut local_out, &mut non_local_out)
            .expect("parse_rtm_getroute_table_datagram succeeds")
    );
    assert_eq!(local_out.into_iter().collect::<Vec<_>>(), vec![local_24]);
    assert!(
        non_local_out.is_empty(),
        "TOS 0x10 unicast route MUST be skipped"
    );

    let mut parsed: Vec<LocalRouteEntry> = Vec::new();
    assert!(
        parse_rtm_getroute_entries_datagram(&dump, seq, &mut parsed)
            .expect("parse_rtm_getroute_entries_datagram succeeds")
    );
    let table = LocalRouteTable::from_entries(parsed);
    assert!(
        table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))),
        "192.0.2.50 MUST remain local because unicast 192.0.2.50/32 tos 0x10 does not match flowi4_tos=0"
    );
    assert!(
        !table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50))),
        "local 198.51.100.50/32 tos 0x10 MUST be ignored for flowi4_tos=0"
    );

    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 152, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let udp = Protocol::Udp.number();
    let svc_np = r6_make_svc("r15-p2-np", "10.96.152.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r15-p2-np", "UDP", 5353, &["10.244.152.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
        .with_local_route_table_discoverer(move || Ok(table.clone()));

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();
    applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect("retire AllLocal NodePort");

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();
    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 47_101),
            &targets,
            &clf
        ),
        "192.0.2.50:30053 MUST be evicted (TOS-0x10 unicast route ignored); targets={targets:?}"
    );
    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)), 47_102),
            &targets,
            &clf
        ),
        "198.51.100.50:30053 MUST NOT be evicted (TOS-0x10 local route ignored); targets={targets:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r15_p2_3_rtm_getaddr_does_not_override_explicit_non_local_route_in_rt_table_local() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, UdpSourceClassifier,
        ct_entry_matches_targets,
    };

    let overridden_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let normal_iface_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51));
    let pod_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 153, 9));
    let routes = LocalRouteTable::new(
        vec![IpCidr::parse("192.0.2.51/32").expect("local .51")],
        vec![IpCidr::parse("192.0.2.50/32").expect("unicast .50")],
    );

    // Part A: `UdpSourceClassifier` must let explicit non-local `RT_TABLE_LOCAL` route win over
    // `RTM_GETADDR` (`local_node_ips`), while keeping `cluster_cidrs` and normal interface IPs.
    let clf_direct = UdpSourceClassifier {
        cluster_cidrs: vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")],
        local_node_ips: vec![overridden_ip, normal_iface_ip],
        local_routes: routes.clone(),
    };
    assert!(
        !clf_direct.is_in_cluster_or_local(overridden_ip),
        "explicit unicast 192.0.2.50/32 in RT_TABLE_LOCAL MUST override RTM_GETADDR"
    );
    assert!(clf_direct.is_in_cluster_or_local(normal_iface_ip));
    assert!(clf_direct.is_in_cluster_or_local(pod_ip));

    let cfg = ProxyConfig::for_node("node-a");
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 153, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();
    let make_flow = |dst_ip: IpAddr, backend_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    let svc_np = r6_make_svc("r15-p3-np", "10.96.153.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r15-p3-np", "UDP", 5353, &["10.244.153.1"]);

    let mut svc_vip_b = r6_make_svc("r15-p3-vip", "10.96.153.2", "UDP", 30_053, 5353, 0, "None");
    svc_vip_b.spec.type_ = "LoadBalancer".to_owned();
    svc_vip_b.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "192.0.2.50".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    let eps_b = r6_make_eps("r15-p3-vip", "UDP", 5353, &["10.244.153.2"]);

    // Part B: `require_dst_local` VIP-shadowing check must NOT treat overridden `.50` as local.
    {
        let st_np = ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(&svc_np),
            std::slice::from_ref(&eps_a),
        );
        let st_np_and_vip = ProxyState::from_snapshots(
            &cfg,
            &[svc_np.clone(), svc_vip_b.clone()],
            &[eps_a.clone(), eps_b.clone()],
        );
        let routes_b = routes.clone();
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![overridden_ip, normal_iface_ip]))
            .with_local_route_table_discoverer(move || Ok(routes_b.clone()));

        applier.sync_full(&st_np).expect("initial sync");
        cleaner.clear();
        applier
            .apply_diff(&diff(&st_np, &st_np_and_vip), &st_np_and_vip)
            .expect("install VIP on overridden .50");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            !ct_entry_matches_targets(&make_flow(overridden_ip, backend_a, 47_201), &targets, &clf),
            "overridden non-local 192.0.2.50 MUST NOT pass require_dst_local; targets={targets:?}"
        );
    }

    // Part C: `AllLocal` interface-IP retirement expansion must exclude overridden `.50` while
    // still evicting normal local interface IP `.51`.
    {
        let st_np = ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(&svc_np),
            std::slice::from_ref(&eps_a),
        );
        let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);
        let routes_c = routes.clone();
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![overridden_ip, normal_iface_ip]))
            .with_local_route_table_discoverer(move || Ok(routes_c.clone()));

        applier.sync_full(&st_np).expect("initial sync");
        cleaner.clear();
        applier
            .apply_diff(&diff(&st_np, &st_empty), &st_empty)
            .expect("retire AllLocal NodePort");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            !ct_entry_matches_targets(&make_flow(overridden_ip, backend_a, 47_202), &targets, &clf),
            "overridden non-local interface IP 192.0.2.50 MUST NOT be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(
                &make_flow(normal_iface_ip, backend_a, 47_203),
                &targets,
                &clf
            ),
            "non-overridden interface IP 192.0.2.51 MUST be evicted; targets={targets:?}"
        );
    }

    // Part D: Retiring VIP `192.0.2.50:30053 -> A` while `AllLocal` NodePort -> A remains active
    // MUST still evict `192.0.2.50:30053 -> A` because `.50` is non-local in `RT_TABLE_LOCAL` and
    // therefore NOT served by the surviving `AllLocal` NodePort!
    {
        let eps_vip_a = r6_make_eps("r15-p3-vip", "UDP", 5353, &["10.244.153.1"]);
        let st_both = ProxyState::from_snapshots(
            &cfg,
            &[svc_np.clone(), svc_vip_b],
            &[eps_a.clone(), eps_vip_a],
        );
        let st_np_only = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![overridden_ip, normal_iface_ip]))
            .with_local_route_table_discoverer(move || Ok(routes.clone()));

        applier.sync_full(&st_both).expect("initial sync");
        cleaner.clear();
        applier
            .apply_diff(&diff(&st_both, &st_np_only), &st_np_only)
            .expect("retire VIP while AllLocal NodePort remains active");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(&make_flow(overridden_ip, backend_a, 47_204), &targets, &clf),
            "retired VIP 192.0.2.50:30053 -> A MUST be evicted because overridden .50 is not served by surviving AllLocal NodePort; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r15_p2_4_cleaner_retry_preserves_confirmed_historical_locality_after_route_withdrawal() {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let cfg = ProxyConfig::for_node("node-a");
    let vip_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 154, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();

    let svc_np = r6_make_svc("r15-p4-np", "10.96.154.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r15-p4-np", "UDP", 5353, &["10.244.154.1"]);

    let mut svc_vip_b = r6_make_svc("r15-p4-vip", "10.96.154.2", "UDP", 30_053, 5353, 0, "None");
    svc_vip_b.spec.type_ = "LoadBalancer".to_owned();
    svc_vip_b.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "192.0.2.50".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    let eps_b = r6_make_eps("r15-p4-vip", "UDP", 5353, &["10.244.154.2"]);

    let st_np = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_np),
        std::slice::from_ref(&eps_a),
    );
    let st_shadowed = ProxyState::from_snapshots(&cfg, &[svc_np, svc_vip_b], &[eps_a, eps_b]);

    let make_flow = |sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip: vip_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: Locality confirmed via `RT_TABLE_LOCAL` (`local 192.0.2.0/24`), cleaner fails
    // transiently, local route is withdrawn before retry -> retry MUST still evict `.50 -> A`!
    {
        let routes = Arc::new(Mutex::new(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ])));
        let routes_cb = Arc::clone(&routes);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
            .with_local_route_table_discoverer(move || Ok(routes_cb.lock().expect("lock").clone()));

        applier.sync_full(&st_np).expect("initial sync");
        cleaner.clear();

        cleaner.inject_error(NftError::new(
            NftErrorKind::Io,
            "ct evict",
            "simulated transient cleaner failure",
        ));
        let err = applier
            .apply_diff(&diff(&st_np, &st_shadowed), &st_shadowed)
            .expect_err("cleaner error propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Withdraw `192.0.2.0/24` before retry!
        *routes.lock().expect("lock") = LocalRouteTable::default();
        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(&make_flow(47_301), &targets, &clf),
            "retry after local-route withdrawal MUST still evict 192.0.2.50:30053 -> A; targets={targets:?}"
        );
    }

    // Part B: Locality confirmed via `RTM_GETADDR` (`192.0.2.50`), cleaner fails transiently,
    // interface IP is removed before retry -> retry MUST still evict `.50 -> A`!
    {
        let addrs = Arc::new(Mutex::new(vec![vip_ip]));
        let addrs_cb = Arc::clone(&addrs);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .expect("applier")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(addrs_cb.lock().expect("lock").clone()));

        applier.sync_full(&st_np).expect("initial sync");
        cleaner.clear();

        cleaner.inject_error(NftError::new(
            NftErrorKind::Io,
            "ct evict",
            "simulated transient cleaner failure",
        ));
        let err = applier
            .apply_diff(&diff(&st_np, &st_shadowed), &st_shadowed)
            .expect_err("cleaner error propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Remove `192.0.2.50` from interface addresses before retry!
        addrs.lock().expect("lock").clear();
        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(&make_flow(47_302), &targets, &clf),
            "retry after interface-IP removal MUST still evict 192.0.2.50:30053 -> A; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r15_p2_5_partial_netlink_discovery_failure_preserves_discovered_routes_and_addrs() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 155, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let udp = Protocol::Udp.number();

    let mut svc_np_local = r6_make_svc("r15-p5-np", "10.96.155.1", "UDP", 53, 5353, 30_053, "None");
    svc_np_local.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_remote = r6_make_eps("r15-p5-np", "UDP", 5353, &["10.244.155.1"]);
    for ep in eps_remote.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }
    let st_active_local = ProxyState::from_snapshots(&cfg, &[svc_np_local], &[eps_remote]);

    let svc_np_cluster = r6_make_svc("r15-p5-np", "10.96.155.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r15-p5-np", "UDP", 5353, &["10.244.155.1"]);
    let st_active_cluster = ProxyState::from_snapshots(&cfg, &[svc_np_cluster], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let make_flow = |src_ip: IpAddr, dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: `RTM_GETROUTE` succeeds (`192.0.2.0/24`), `RTM_GETADDR` fails transiently.
    // Then `192.0.2.0/24` is withdrawn BEFORE `RTM_GETADDR` recovers (`[127.0.0.1]`).
    // Verify BOTH `externalTrafficPolicy: Cluster` (immediate prefix eviction + retry addr) AND
    // `externalTrafficPolicy: Local` (deferred origin-scoped prefix + retry addr) preserve `/24`!
    for use_etp_local in [false, true] {
        let st_active = if use_etp_local {
            &st_active_local
        } else {
            &st_active_cluster
        };
        let flow_src = if use_etp_local {
            // Remote backend under `externalTrafficPolicy: Local` is reachable only in-cluster.
            IpAddr::V4(Ipv4Addr::new(10, 244, 155, 99))
        } else {
            client_src
        };

        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::from_local_prefixes(vec![
                IpCidr::parse("192.0.2.0/24").expect("local /24"),
            ]))));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETADDR transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Withdraw `192.0.2.0/24` BEFORE `RTM_GETADDR` recovers!
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());
        *addrs_state.lock().expect("lock") = Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds once RTM_GETADDR recovers");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any_batch = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        assert!(
            matches_any_batch(&make_flow(
                flow_src,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
                47_401
            )),
            "use_etp_local={use_etp_local}: 192.0.2.42:30053 from previously discovered /24 MUST be evicted even after /24 withdrawal; batches={batches:?}"
        );
        assert!(
            matches_any_batch(&make_flow(
                flow_src,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                47_402
            )),
            "use_etp_local={use_etp_local}: recovered RTM_GETADDR 127.0.0.1:30053 MUST be evicted; batches={batches:?}"
        );
    }

    // Part B: Reverse partial failure — `RTM_GETADDR` succeeds (`[10.0.0.5, 192.0.2.50]`),
    // `RTM_GETROUTE` fails transiently. Before `RTM_GETROUTE` recovers, `10.0.0.5` is removed
    // from `RTM_GETADDR`, and `RTM_GETROUTE` recovers with `local 192.0.2.0/24` + explicit
    // `unicast 192.0.2.50/32`.
    // -> `10.0.0.5` MUST still be evicted, `192.0.2.42` MUST be evicted, and overridden
    //    `192.0.2.50` MUST NOT be evicted!
    {
        let ephemeral_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let overridden_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));

        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_ip, overridden_ip])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active_cluster).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active_cluster, &st_empty), &st_empty)
            .expect_err("RTM_GETROUTE transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Remove `10.0.0.5` from `RTM_GETADDR` before `RTM_GETROUTE` recovers!
        *addrs_state.lock().expect("lock") = Ok(vec![overridden_ip]);
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::new(
            vec![IpCidr::parse("192.0.2.0/24").expect("local /24")],
            vec![IpCidr::parse("192.0.2.50/32").expect("unicast override")],
        ));

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds once RTM_GETROUTE recovers");
        assert!(!applier.has_pending_udp_evictions());

        let targets = cleaner.evicted_targets();
        let clf = cleaner.last_classifier();
        assert!(
            ct_entry_matches_targets(&make_flow(client_src, ephemeral_ip, 47_501), &targets, &clf),
            "10.0.0.5:30053 discovered from RTM_GETADDR before removal MUST be evicted; targets={targets:?}"
        );
        assert!(
            ct_entry_matches_targets(
                &make_flow(client_src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 47_502),
                &targets,
                &clf
            ),
            "192.0.2.42:30053 from recovered RTM_GETROUTE MUST be evicted; targets={targets:?}"
        );
        assert!(
            !ct_entry_matches_targets(
                &make_flow(client_src, overridden_ip, 47_503),
                &targets,
                &clf
            ),
            "192.0.2.50:30053 overridden by unicast 192.0.2.50/32 in RT_TABLE_LOCAL MUST NOT be evicted; targets={targets:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn r16_p2_1_equal_prefix_equal_metric_local_table_selects_first_in_dump_order() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteEntry, LocalRouteTable, NFPROTO_IPV4,
        NLMSG_HDRLEN, RTN_LOCAL, UdpSourceClassifier, align4, ct_entry_matches_targets,
        parse_rtm_getroute_entries_datagram,
    };

    const RTM_NEWROUTE: u16 = 24;
    const NLMSG_DONE: u16 = 3;
    const RTA_DST: u16 = 1;
    const AF_INET_U8: u8 = 2;
    const RTN_UNICAST: u8 = 1;

    let build_route = |seq: u32, rtm_type: u8, cidr: IpCidr| -> Vec<u8> {
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        let (family, dst_len, octets): (u8, u8, Vec<u8>) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len(), v4.network().octets().to_vec()),
            IpCidr::V6(v6) => (10, v6.prefix_len(), v6.network().octets().to_vec()),
        };
        msg.extend_from_slice(&[family, dst_len, 0, 0, 255, 0, 0, rtm_type, 0, 0, 0, 0]);
        let rta_dst_len = u16::try_from(4 + octets.len()).expect("rta_dst_len");
        msg.extend_from_slice(&rta_dst_len.to_ne_bytes());
        msg.extend_from_slice(&RTA_DST.to_ne_bytes());
        msg.extend_from_slice(&octets);
        msg.resize(align4(msg.len()), 0);
        let nl_len = u32::try_from(msg.len()).expect("nl_len");
        msg.splice(0..4, nl_len.to_ne_bytes());
        msg
    };

    let seq = 0x1601_0001u32;
    let p_unicast_first = IpCidr::parse("192.0.2.0/24").expect("unicast first /24");
    let p_local_first = IpCidr::parse("198.51.100.0/24").expect("local first /24");

    // Equal prefix length + equal metric (0): Linux `fib_trie.c` selects the FIRST alias in FIB
    // order (`unicast` before `local` -> non-local wins; `local` before `unicast` -> local wins).
    let mut dump = build_route(seq, RTN_UNICAST, p_unicast_first);
    dump.extend_from_slice(&build_route(seq, RTN_LOCAL, p_unicast_first));
    dump.extend_from_slice(&build_route(seq, RTN_LOCAL, p_local_first));
    dump.extend_from_slice(&build_route(seq, RTN_UNICAST, p_local_first));
    let mut done_msg = Vec::with_capacity(NLMSG_HDRLEN + 4);
    done_msg.extend_from_slice(&(u32::try_from(NLMSG_HDRLEN + 4).expect("done")).to_ne_bytes());
    done_msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    done_msg.extend_from_slice(&0u16.to_ne_bytes());
    done_msg.extend_from_slice(&seq.to_ne_bytes());
    done_msg.extend_from_slice(&0u32.to_ne_bytes());
    done_msg.extend_from_slice(&0i32.to_ne_bytes());
    dump.extend_from_slice(&done_msg);

    let mut parsed: Vec<LocalRouteEntry> = Vec::new();
    assert!(
        parse_rtm_getroute_entries_datagram(&dump, seq, &mut parsed)
            .expect("parse_rtm_getroute_entries_datagram succeeds")
    );
    let table = LocalRouteTable::from_entries(parsed);

    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
        Some(false),
        "unicast 192.0.2.0/24 metric 0 before local 192.0.2.0/24 metric 0 MUST win"
    );
    assert_eq!(
        table.non_local_overrides_for(p_unicast_first, 0),
        vec![p_unicast_first],
        "earlier equal-prefix equal-metric unicast MUST override later local route"
    );
    assert_eq!(
        table.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        Some(true),
        "local 198.51.100.0/24 metric 0 before unicast 198.51.100.0/24 metric 0 MUST win"
    );
    assert!(
        table.non_local_overrides_for(p_local_first, 0).is_empty(),
        "later equal-prefix equal-metric unicast MUST NOT override earlier local route"
    );

    let clf_direct = UdpSourceClassifier {
        cluster_cidrs: Vec::new(),
        local_node_ips: Vec::new(),
        local_routes: table.clone(),
    };
    assert!(!clf_direct.is_in_cluster_or_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
    assert!(clf_direct.is_in_cluster_or_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));

    // End-to-end AllLocal NodePort retirement must respect exact FIB dump-order tie breaking.
    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 161, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let udp = Protocol::Udp.number();
    let svc_np = r6_make_svc("r16-p1-np", "10.96.161.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r16-p1-np", "UDP", 5353, &["10.244.161.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]))
        .with_local_route_table_discoverer(move || Ok(table.clone()));

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();
    applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect("retire AllLocal NodePort");

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();
    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    assert!(
        !ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 48_101),
            &targets,
            &clf
        ),
        "192.0.2.42 (earlier unicast metric 0 beats local metric 0) MUST NOT be evicted; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(
            &make_flow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 48_102),
            &targets,
            &clf
        ),
        "198.51.100.42 (earlier local metric 0 beats unicast metric 0) MUST be evicted; targets={targets:?}"
    );
}

#[test]
fn r16_p2_2_retained_local_route_snapshot_filters_delayed_rtm_getaddr_recovery() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let cfg = ProxyConfig::for_node("node-a");
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 162, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let overridden_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let normal_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let udp = Protocol::Udp.number();

    let svc_np = r6_make_svc("r16-p2-np", "10.96.162.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r16-p2-np", "UDP", 5353, &["10.244.162.1"]);
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np], &[eps_a]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    // At retirement time: `RTM_GETROUTE` returns a winning `unicast 192.0.2.50/32` override
    // while `RTM_GETADDR` fails transiently.
    let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
    let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
        Arc::new(Mutex::new(Ok(LocalRouteTable::new(
            Vec::new(),
            vec![IpCidr::parse("192.0.2.50/32").expect("unicast override")],
        ))));
    let addrs_cb = Arc::clone(&addrs_state);
    let routes_cb = Arc::clone(&routes_state);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| {
            addrs_cb
                .lock()
                .expect("lock")
                .clone()
                .map_err(|()| NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail"))
        })
        .with_local_route_table_discoverer(move || {
            routes_cb
                .lock()
                .expect("lock")
                .clone()
                .map_err(|()| NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail"))
        });

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();

    let err = applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect_err("RTM_GETADDR transient failure propagates");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Before retry: remove `unicast 192.0.2.50/32` while `.50` remains assigned on the host!
    // Delayed `RTM_GETADDR` recovery MUST filter `.50` against the retirement-time route snapshot.
    *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());
    *addrs_state.lock().expect("lock") = Ok(vec![overridden_ip, normal_ip]);

    applier
        .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
        .expect("retry flush succeeds");
    assert!(!applier.has_pending_udp_evictions());

    let make_flow = |dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    let targets = cleaner.evicted_targets();
    let clf = cleaner.last_classifier();
    assert!(
        !ct_entry_matches_targets(&make_flow(overridden_ip, 48_201), &targets, &clf),
        "192.0.2.50 was overridden by unicast 192.0.2.50/32 at retirement time and MUST NOT be evicted on retry; targets={targets:?}"
    );
    assert!(
        ct_entry_matches_targets(&make_flow(normal_ip, 48_202), &targets, &clf),
        "non-overridden 127.0.0.1 MUST still be evicted on retry; targets={targets:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r16_p2_3_origin_scoped_retired_policy_preserves_historical_local_routes_and_addrs() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 163, 1));
    let udp = Protocol::Udp.number();

    let mut svc_np_local = r6_make_svc("r16-p3-np", "10.96.163.1", "UDP", 53, 5353, 30_053, "None");
    svc_np_local.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_remote = r6_make_eps("r16-p3-np", "UDP", 5353, &["10.244.163.1"]);
    for ep in eps_remote.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np_local], &[eps_remote]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let make_flow = |src_ip: IpAddr, dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A (Astra exact scenario): `externalTrafficPolicy: Local` (`InClusterOnly`), remote
    // backend. `RTM_GETROUTE` discovers `192.0.2.0/24`, `RTM_GETADDR` fails, then `192.0.2.0/24`
    // is withdrawn before retry (`RTM_GETADDR` recovers with `[127.0.0.1]`).
    // A host-originated flow from `192.0.2.99` -> `192.0.2.42:30053` (and -> `127.0.0.1:30053`)
    // MUST still be classified as historically host-local and evicted, while external
    // `198.51.100.10` MUST NOT be evicted!
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::from_local_prefixes(vec![
                IpCidr::parse("192.0.2.0/24").expect("local /24"),
            ]))));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETADDR transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Withdraw `192.0.2.0/24` before `RTM_GETADDR` recovers!
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());
        *addrs_state.lock().expect("lock") = Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        let host_src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let dst_anyip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let dst_lo = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(
            matches_any(&make_flow(host_src, dst_anyip, 48_301)),
            "host-originated flow src=192.0.2.99 -> dst=192.0.2.42:30053 MUST be matched and evicted after /24 withdrawal; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(host_src, dst_lo, 48_302)),
            "host-originated flow src=192.0.2.99 -> dst=127.0.0.1:30053 MUST be matched and evicted after /24 withdrawal; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_anyip, 48_303)),
            "external flow src=198.51.100.10 -> dst=192.0.2.42:30053 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
    }

    // Part B: Reverse partial failure — `RTM_GETADDR` succeeds (`[10.0.0.5]`), `RTM_GETROUTE`
    // fails transiently. Before retry, `10.0.0.5` is removed from `RTM_GETADDR` (`[127.0.0.1]`)
    // and `RTM_GETROUTE` recovers (`192.0.2.0/24`). Host-originated flows from `src = 10.0.0.5`
    // MUST still be classified as historically host-local and evicted!
    {
        let ephemeral_host = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETROUTE transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        *addrs_state.lock().expect("lock") = Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ]));

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        let dst_anyip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        assert!(
            matches_any(&make_flow(ephemeral_host, dst_anyip, 48_311)),
            "host-originated flow src=10.0.0.5 -> dst=192.0.2.42:30053 MUST be evicted after interface IP removal; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(ephemeral_host, ephemeral_host, 48_312)),
            "host-originated flow src=10.0.0.5 -> dst=10.0.0.5:30053 MUST be evicted after interface IP removal; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_anyip, 48_313)),
            "external flow src=198.51.100.10 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
    }

    // Part C, RC16FC-07-R5-2: retire while `192.0.2.0/24` is local and
    // `RTM_GETADDR` fails -> re-create the same service (its remote backend
    // SERVING again) after `192.0.2.0/24` is withdrawn -> the deferred eviction
    // is dropped: neither the flow from `192.0.2.99` nor the pod flow is
    // evicted (upstream cleanup.go:74-86 keeps every flow to a serving
    // endpoint, whatever its source classification).
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::from_local_prefixes(vec![
                IpCidr::parse("192.0.2.0/24").expect("local /24"),
            ]))));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETADDR transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Withdraw `192.0.2.0/24`, recover `RTM_GETADDR` with `[127.0.0.1]`, and re-create
        // the `InClusterOnly` service!
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());
        *addrs_state.lock().expect("lock") = Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

        applier
            .apply_diff(&diff(&st_empty, &st_active), &st_active)
            .expect("re-create + retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        let host_src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let pod_src = IpAddr::V4(Ipv4Addr::new(10, 244, 163, 99));
        let dst_lo = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(
            !matches_any(&make_flow(host_src, dst_lo, 48_321)),
            "src=192.0.2.99 -> dst=127.0.0.1:30053 reaches a serving backend and MUST be preserved; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(pod_src, dst_lo, 48_322)),
            "in-cluster pod src=10.244.163.99 -> dst=127.0.0.1:30053 is still allowed by surviving InClusterOnly and MUST be preserved; batches={batches:?}"
        );
    }
}

/// R17/R18 P2-1 regression: retiring an `externalTrafficPolicy: Local` UDP NodePort with CGNAT
/// exclusion enabled while CGNAT-filtered `RTM_GETADDR` fails and unfiltered `RTM_GETADDR`
/// succeeds with `[10.0.0.5, 127.0.0.1, ...]` MUST derive eligible NodePort destination IPs
/// immediately in-memory from the unfiltered dump using the exact CGNAT exclusion predicate
/// (never discarding `10.0.0.5:30053` as a destination while still excluding CGNAT destinations),
/// AND retain `10.0.0.5` for both destination and host-origin source classification across any
/// deferred `RTM_GETROUTE` retry even if `10.0.0.5` is removed before retry.
#[test]
fn r17_p2_1_deferred_nodeport_intent_preserves_unfiltered_local_addrs_when_cgnat_filtered_fails() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    cfg.tailscale.exclude_cgnat_from_nodeport = true;

    let backend_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 171, 1));
    let udp = Protocol::Udp.number();
    let ephemeral_host = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let dst_lo = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let dst_anyip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9));
    let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let mut svc_np_local = r6_make_svc("r17-p1-np", "10.96.171.1", "UDP", 53, 5353, 30_053, "None");
    svc_np_local.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_remote = r6_make_eps("r17-p1-np", "UDP", 5353, &["10.244.171.1"]);
    for ep in eps_remote.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np_local], &[eps_remote]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let make_flow = |src_ip: IpAddr, dst_ip: IpAddr, sport: u16| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip,
            dst_ip,
            proto: udp,
            src_port: sport,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_ip,
            dst_ip: src_ip,
            proto: udp,
            src_port: 5353,
            dst_port: sport,
        },
        id: Some(u32::from(sport)),
    };

    // Part A: `RTM_GETROUTE` succeeds (`192.0.2.0/24`), CGNAT-filtered `RTM_GETADDR` fails,
    // while unfiltered `RTM_GETADDR` succeeds with `[10.0.0.5, 127.0.0.1, 100.64.0.9]`.
    // Eligible non-CGNAT destinations (`10.0.0.5`, `127.0.0.1`) MUST be derived immediately
    // from the unfiltered dump without deferring or dropping `10.0.0.5:30053`!
    {
        let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host, dst_lo, cgnat_ip])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::from_local_prefixes(vec![
                IpCidr::parse("192.0.2.0/24").expect("local /24"),
            ]))));

        let filtered_cb = Arc::clone(&filtered_addrs);
        let unfiltered_cb = Arc::clone(&unfiltered_addrs);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |ts| {
                    let state = if ts.exclude_cgnat_from_nodeport {
                        &filtered_cb
                    } else {
                        &unfiltered_cb
                    };
                    state.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect("unfiltered RTM_GETADDR derives eligible NodePort destinations immediately");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };

        assert!(
            matches_any(&make_flow(ephemeral_host, dst_lo, 48_401)),
            "retired host-origin flow 10.0.0.5 -> 127.0.0.1:30053 MUST be evicted; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(ephemeral_host, dst_anyip, 48_402)),
            "retired host-origin flow 10.0.0.5 -> 192.0.2.42:30053 MUST be evicted; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(dst_lo, ephemeral_host, 48_405)),
            "retired flow 127.0.0.1 -> 10.0.0.5:30053 MUST be evicted via in-memory CGNAT-filtered unfiltered snapshot; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(cgnat_ip, dst_lo, 48_406)),
            "host-origin CGNAT source 100.64.0.9 -> 127.0.0.1:30053 MUST still be evicted; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(dst_lo, cgnat_ip, 48_407)),
            "CGNAT destination 127.0.0.1 -> 100.64.0.9:30053 MUST remain excluded; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_lo, 48_403)),
            "external flow 198.51.100.10 -> 127.0.0.1:30053 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_anyip, 48_404)),
            "external flow 198.51.100.10 -> 192.0.2.42:30053 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
    }

    // Part B (deferred retry): `RTM_GETROUTE` and CGNAT-filtered `RTM_GETADDR` BOTH fail at
    // retirement while unfiltered `RTM_GETADDR` succeeds with `[10.0.0.5, 127.0.0.1]`. Then
    // `10.0.0.5` is removed from host interfaces before `RTM_GETROUTE` recovers (`192.0.2.0/24`)
    // and both `RTM_GETADDR` dumps return only `[127.0.0.1]`. Retry MUST STILL evict BOTH
    // destination `10.0.0.5:30053` AND host-origin `10.0.0.5 -> 127.0.0.1:30053`!
    {
        let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host, dst_lo])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));

        let filtered_cb = Arc::clone(&filtered_addrs);
        let unfiltered_cb = Arc::clone(&unfiltered_addrs);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |ts| {
                    let state = if ts.exclude_cgnat_from_nodeport {
                        &filtered_cb
                    } else {
                        &unfiltered_cb
                    };
                    state.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETROUTE transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Remove `10.0.0.5` from host interfaces before recovery!
        *filtered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        *unfiltered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ]));

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };

        assert!(
            matches_any(&make_flow(ephemeral_host, dst_lo, 48_401)),
            "retired host-origin flow 10.0.0.5 -> 127.0.0.1:30053 MUST be evicted via preserved unfiltered address snapshot; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(ephemeral_host, dst_anyip, 48_402)),
            "retired host-origin flow 10.0.0.5 -> 192.0.2.42:30053 MUST be evicted; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(dst_lo, ephemeral_host, 48_405)),
            "retired destination flow 127.0.0.1 -> 10.0.0.5:30053 MUST be evicted across deferred route retry; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_lo, 48_403)),
            "external flow 198.51.100.10 -> 127.0.0.1:30053 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(ext_src, dst_anyip, 48_404)),
            "external flow 198.51.100.10 -> 192.0.2.42:30053 MUST NOT be evicted for InClusterOnly retirement; batches={batches:?}"
        );
    }
}

/// R17 P2-2 regression: when an exact `RequireLocal` shadowing-VIP eviction target evaluates
/// `RTM_GETROUTE` successfully with no matching entry (no non-local override) while `RTM_GETADDR`
/// fails transiently, retrying MUST preserve that completed retirement-time route decision and
/// evaluate ONLY `RTM_GETADDR` — so a newly added post-retirement non-local `/32` route cannot
/// cancel eviction of the stale `.50:30053 -> A` flow!
#[test]
fn r17_p2_2_require_local_exact_target_preserves_route_decision_when_only_getaddr_retries() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let cfg = ProxyConfig::for_node("node-a");
    let udp = Protocol::Udp.number();
    let vip_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 172, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    let svc_np = r6_make_svc("r17-p2-np", "10.96.172.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r17-p2-np", "UDP", 5353, &["10.244.172.1"]);

    let mut svc_vip = r6_make_svc("r17-p2-vip", "10.96.172.2", "UDP", 30_053, 5354, 0, "None");
    svc_vip.spec.external_ips = vec!["192.0.2.50".to_owned()];
    let eps_b = r6_make_eps("r17-p2-vip", "UDP", 5354, &["10.244.172.2"]);

    let st_np_only = ProxyState::from_snapshots(
        &cfg,
        core::slice::from_ref(&svc_np),
        core::slice::from_ref(&eps_a),
    );
    let st_shadowed = ProxyState::from_snapshots(&cfg, &[svc_np, svc_vip], &[eps_a, eps_b]);

    let stale_flow = CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip: vip_ip,
            proto: udp,
            src_port: 48_501,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: 48_501,
        },
        id: Some(48_501),
    };

    // Part A: `RTM_GETROUTE` succeeds empty (no non-local override for `.50`), `RTM_GETADDR`
    // fails transiently; then a non-local `192.0.2.50/32` route is added before `RTM_GETADDR`
    // recovers with `[192.0.2.50]`. Stale `.50:30053 -> A` MUST still be evicted!
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::default())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_np_only).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_np_only, &st_shadowed), &st_shadowed)
            .expect_err("RTM_GETADDR transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Add a post-retirement non-local `192.0.2.50/32` route before `RTM_GETADDR` recovers
        // with `192.0.2.50` still assigned.
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::new(
            vec![],
            vec![IpCidr::parse("192.0.2.50/32").expect("non-local /32")],
        ));
        *addrs_state.lock().expect("lock") = Ok(vec![vip_ip]);

        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        assert!(
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(&stale_flow, targets, clf)),
            "stale 192.0.2.50:30053 -> A flow MUST be evicted despite post-retirement non-local .50/32 route; batches={batches:?}"
        );
    }

    // Part B (negative control): when `RTM_GETADDR` recovers WITHOUT `192.0.2.50` assigned,
    // `VerifyAssignedLocalAddr` MUST still drop the non-local candidate without spurious eviction.
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::default())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_np_only).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_np_only, &st_shadowed), &st_shadowed)
            .expect_err("RTM_GETADDR transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        *addrs_state.lock().expect("lock") = Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());
        assert!(
            cleaner.recorded_batches().is_empty(),
            "unassigned 192.0.2.50 MUST be dropped with zero spurious evictions"
        );
    }
}

/// R17 P2-3 regression: expanding an origin-sensitive `AllLocal` NodePort retirement across many
/// local host routes and multiple retiring remote backends MUST share the immutable retirement
/// `LocalRouteTable` and canonical `RTM_GETADDR` snapshots via `Arc` (`O(1)` refcount bump per
/// target, zero deep copies of route/address vectors) while keeping
/// `size_of::<UdpConntrackEviction>() <= 64`.
#[test]
fn r17_p2_3_retirement_route_and_addr_snapshots_are_arc_shared_across_targets() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        FakeConntrackCleaner, LocalRouteTable, NftErrorKind, UdpConntrackEviction,
        UdpSourceEvictionPolicy,
    };
    use std::sync::{Arc, Mutex};

    assert!(core::mem::size_of::<UdpConntrackEviction>() <= 64);

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];

    let mut svc_np_local = r6_make_svc("r17-p3-np", "10.96.173.1", "UDP", 53, 5353, 30_053, "None");
    svc_np_local.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_remote = r6_make_eps(
        "r17-p3-np",
        "UDP",
        5353,
        &[
            "10.244.173.1",
            "10.244.173.2",
            "10.244.173.3",
            "10.244.173.4",
        ],
    );
    for ep in eps_remote.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }
    let st_active = ProxyState::from_snapshots(&cfg, &[svc_np_local], &[eps_remote]);
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    // 64 eligible local `/32` host routes x 4 retiring remote backends = 256 route-expanded
    // targets (+ 2 interface addrs x 4 = 8 -> 264 total targets).
    let host_prefixes: Vec<IpCidr> = (1u8..=64)
        .map(|i| IpCidr::parse(&format!("192.0.2.{i}/32")).expect("host /32"))
        .collect();
    let orig_table = LocalRouteTable::from_local_prefixes(host_prefixes);
    let orig_entries_ptr = orig_table.entries_ptr();

    let routes_state: Arc<Mutex<LocalRouteTable>> = Arc::new(Mutex::new(orig_table.clone()));
    let addrs_state: Arc<Mutex<Vec<IpAddr>>> = Arc::new(Mutex::new(vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
    ]));
    let routes_cb = Arc::clone(&routes_state);
    let addrs_cb = Arc::clone(&addrs_state);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |_| Ok(addrs_cb.lock().expect("lock").clone()))
        .with_local_route_table_discoverer(move || Ok(routes_cb.lock().expect("lock").clone()));

    applier.sync_full(&st_active).expect("initial sync");
    cleaner.clear();

    // Fail the first conntrack flush so all 264 expanded targets defer with their retirement-time
    // `local_routes` and `local_addrs` snapshots attached.
    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "ctnetlink",
        "transient cleaner failure",
    ));
    let err = applier
        .apply_diff(&diff(&st_active, &st_empty), &st_empty)
        .expect_err("transient cleaner failure propagates");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Change both routes and interface addresses before retry so every emitted target constructs
    // a `PolicyDiff` carrying both `retired.local_routes` and `retired.local_addrs`.
    *routes_state.lock().expect("lock") = LocalRouteTable::default();
    *addrs_state.lock().expect("lock") = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];

    applier
        .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
        .expect("retry flush succeeds");
    assert!(!applier.has_pending_udp_evictions());

    let targets = cleaner.evicted_targets();
    let nodeport_targets: Vec<&UdpConntrackEviction> = targets
        .iter()
        .filter(|t| t.tuple.service_port == 30_053)
        .collect();
    assert_eq!(
        nodeport_targets.len(),
        (64 + 2) * 4,
        "all 64 host routes + 2 interface addrs x 4 remote backends MUST be emitted"
    );

    let mut first_addrs: Option<&Arc<[IpAddr]>> = None;
    for target in nodeport_targets {
        let Some(UdpSourceEvictionPolicy::PolicyDiff { retired, .. }) =
            target.source_policy.as_deref()
        else {
            panic!("expected PolicyDiff on target {target:?}");
        };
        let retired_routes = retired
            .local_routes
            .as_ref()
            .expect("retired.local_routes snapshot present");
        assert!(
            retired_routes.shares_entries_with(&orig_table),
            "every expanded target MUST Arc-share the original LocalRouteTable backing allocation"
        );
        assert_eq!(retired_routes.entries_ptr(), orig_entries_ptr);

        let retired_addrs = retired
            .local_addrs
            .as_ref()
            .expect("retired.local_addrs snapshot present");
        if let Some(expected_addrs) = first_addrs {
            assert!(
                Arc::ptr_eq(retired_addrs, expected_addrs),
                "every expanded target MUST Arc-share the exact same canonical local_addrs slice"
            );
        } else {
            first_addrs = Some(retired_addrs);
        }
    }
    assert!(first_addrs.is_some());
}

/// R18 P2-2 regression: when an exact `RequireLocal` shadowing-VIP eviction target evaluates
/// `RTM_GETADDR` successfully WITHOUT `192.0.2.50` while `RTM_GETROUTE` fails transiently,
/// retrying MUST preserve that negative `RTM_GETADDR` observation (`VerifyLocalRouteOnly`) and
/// confirm eviction ONLY via an affirmative `RTN_LOCAL` route match (`routes.lookup == Some(true)`),
/// dropping the candidate on empty/non-local routes WITHOUT consulting a newer `RTM_GETADDR` dump
/// that subsequently gained `192.0.2.50`.
#[test]
fn r18_p2_2_require_local_exact_target_preserves_negative_getaddr_when_only_route_retries() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let cfg = ProxyConfig::for_node("node-a");
    let udp = Protocol::Udp.number();
    let vip_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let lo_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let backend_a = IpAddr::V4(Ipv4Addr::new(10, 244, 182, 1));
    let client_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30));

    let svc_np = r6_make_svc("r18-p2-np", "10.96.182.1", "UDP", 53, 5353, 30_053, "None");
    let eps_a = r6_make_eps("r18-p2-np", "UDP", 5353, &["10.244.182.1"]);

    let mut svc_vip = r6_make_svc("r18-p2-vip", "10.96.182.2", "UDP", 30_053, 5354, 0, "None");
    svc_vip.spec.external_ips = vec!["192.0.2.50".to_owned()];
    let eps_b = r6_make_eps("r18-p2-vip", "UDP", 5354, &["10.244.182.2"]);

    let st_np_only = ProxyState::from_snapshots(
        &cfg,
        core::slice::from_ref(&svc_np),
        core::slice::from_ref(&eps_a),
    );
    let st_shadowed = ProxyState::from_snapshots(&cfg, &[svc_np, svc_vip], &[eps_a, eps_b]);

    let stale_flow = CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client_src,
            dst_ip: vip_ip,
            proto: udp,
            src_port: 48_601,
            dst_port: 30_053,
        },
        reply: CtTuple {
            src_ip: backend_a,
            dst_ip: client_src,
            proto: udp,
            src_port: 5353,
            dst_port: 48_601,
        },
        id: Some(48_601),
    };

    // Part A: `RTM_GETROUTE` fails while `RTM_GETADDR` succeeds WITHOUT `192.0.2.50`. Before
    // retry, `RTM_GETROUTE` recovers empty AND `RTM_GETADDR` now includes `192.0.2.50`. The
    // target MUST be dropped with zero spurious eviction!
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![lo_ip])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_np_only).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_np_only, &st_shadowed), &st_shadowed)
            .expect_err("RTM_GETROUTE transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Retry returns empty route table + newer `RTM_GETADDR` containing `192.0.2.50`.
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());
        *addrs_state.lock().expect("lock") = Ok(vec![vip_ip, lo_ip]);

        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());
        assert!(
            cleaner.recorded_batches().is_empty(),
            "post-retirement RTM_GETADDR gaining 192.0.2.50 MUST NOT cause spurious eviction when recovered route table has no RTN_LOCAL match"
        );
    }

    // Part B (positive control): same retirement (`RTM_GETROUTE` fails while `RTM_GETADDR`
    // succeeds without `192.0.2.50`), then retry returns `RTN_LOCAL 192.0.2.0/24` covering `.50`.
    // The target MUST be confirmed and evicted!
    {
        let addrs_state: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![lo_ip])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));
        let addrs_cb = Arc::clone(&addrs_state);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |_| {
                    addrs_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_np_only).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_np_only, &st_shadowed), &st_shadowed)
            .expect_err("RTM_GETROUTE transient failure propagates");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Retry returns `RTN_LOCAL 192.0.2.0/24` (covering `.50`) while `RTM_GETADDR` still lacks `.50`.
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::from_local_prefixes(vec![
            IpCidr::parse("192.0.2.0/24").expect("local /24"),
        ]));

        applier
            .apply_diff(&diff(&st_shadowed, &st_shadowed), &st_shadowed)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        assert!(
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(&stale_flow, targets, clf)),
            "affirmative RTN_LOCAL 192.0.2.0/24 route MUST confirm and evict stale 192.0.2.50:30053 -> A flow; batches={batches:?}"
        );
    }
}

/// R19 P2-1 regression: unfiltered `RTM_GETADDR` fallback during CGNAT-filtered dump failure MUST
/// be order-independent across all pending intents in a flush.
///
/// Retiring IPv4 UDP NodePort `30052` (`externalTrafficPolicy: Cluster`, lower key) and NodePort
/// `30053` (`externalTrafficPolicy: Local`, higher key) in the same diff while CGNAT-filtered
/// `RTM_GETADDR` fails and unfiltered `RTM_GETADDR` returns `[10.0.0.5, ...]` MUST expand and
/// evict BOTH `10.0.0.5:30052` AND `10.0.0.5:30053` even if `10.0.0.5` is removed before the
/// CGNAT-filtered dump recovers. Also verifies cross-step sharing when a concrete origin-sensitive
/// target (not a NodePort intent) populates the unfiltered cache during Step 2.
#[test]
fn r19_p2_1_mixed_cluster_and_local_nodeport_retirement_shares_unfiltered_dump() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    cfg.tailscale.exclude_cgnat_from_nodeport = true;

    let udp = Protocol::Udp.number();
    let ephemeral_host = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let dst_lo = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9));
    let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let backend_cluster = IpAddr::V4(Ipv4Addr::new(10, 244, 191, 1));
    let backend_local = IpAddr::V4(Ipv4Addr::new(10, 244, 191, 2));

    let svc_np_cluster = r6_make_svc(
        "r19-np-cluster",
        "10.96.191.1",
        "UDP",
        53,
        5352,
        30_052,
        "None",
    );
    let eps_cluster = r6_make_eps("r19-np-cluster", "UDP", 5352, &["10.244.191.1"]);

    let mut svc_np_local = r6_make_svc(
        "r19-np-local",
        "10.96.191.2",
        "UDP",
        53,
        5353,
        30_053,
        "None",
    );
    svc_np_local.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_local = r6_make_eps("r19-np-local", "UDP", 5353, &["10.244.191.2"]);
    for ep in eps_local.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }

    let st_active = ProxyState::from_snapshots(
        &cfg,
        &[svc_np_cluster.clone(), svc_np_local],
        &[eps_cluster.clone(), eps_local],
    );
    let st_empty = ProxyState::from_snapshots(&cfg, &[], &[]);

    let make_flow = |src_ip: IpAddr,
                     dst_ip: IpAddr,
                     dst_port: u16,
                     backend_ip: IpAddr,
                     bport: u16,
                     sport: u16| {
        CtEntry {
            family: NFPROTO_IPV4,
            orig: CtTuple {
                src_ip,
                dst_ip,
                proto: udp,
                src_port: sport,
                dst_port,
            },
            reply: CtTuple {
                src_ip: backend_ip,
                dst_ip: src_ip,
                proto: udp,
                src_port: bport,
                dst_port: sport,
            },
            id: Some(u32::from(sport)),
        }
    };

    // Part A: `RTM_GETROUTE` returns empty, CGNAT-filtered `RTM_GETADDR` fails, unfiltered
    // `RTM_GETADDR` returns `[10.0.0.5, 100.64.0.9]`. Port `30052` (Cluster) sorts BEFORE port
    // `30053` (Local), yet BOTH MUST expand and evict `10.0.0.5` immediately (while excluding
    // CGNAT destination `100.64.0.9`), before `10.0.0.5` is removed and filtered recovers.
    {
        let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host, cgnat_ip])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::default())));

        let filtered_cb = Arc::clone(&filtered_addrs);
        let unfiltered_cb = Arc::clone(&unfiltered_addrs);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |ts| {
                    let state = if ts.exclude_cgnat_from_nodeport {
                        &filtered_cb
                    } else {
                        &unfiltered_cb
                    };
                    state.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect("mixed Cluster+Local retirement shares unfiltered RTM_GETADDR dump");
        assert!(!applier.has_pending_udp_evictions());

        // Remove `10.0.0.5` before filtered recovers and run a follow-up no-op sync.
        *filtered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        *unfiltered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("follow-up flush succeeds");

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };

        assert!(
            matches_any(&make_flow(
                ext_src,
                ephemeral_host,
                30_052,
                backend_cluster,
                5352,
                49_101
            )),
            "external -> 10.0.0.5:30052 (Cluster) MUST be evicted via shared unfiltered dump; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(
                ephemeral_host,
                ephemeral_host,
                30_053,
                backend_local,
                5353,
                49_102
            )),
            "host-origin -> 10.0.0.5:30053 (Local) MUST be evicted; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(
                ext_src,
                ephemeral_host,
                30_053,
                backend_local,
                5353,
                49_103
            )),
            "external -> 10.0.0.5:30053 (Local, remote backend) MUST NOT be evicted; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(
                ext_src,
                cgnat_ip,
                30_052,
                backend_cluster,
                5352,
                49_104
            )),
            "CGNAT destination 100.64.0.9:30052 MUST remain excluded; batches={batches:?}"
        );
        assert!(
            !matches_any(&make_flow(
                ephemeral_host,
                cgnat_ip,
                30_053,
                backend_local,
                5353,
                49_105
            )),
            "CGNAT destination 100.64.0.9:30053 MUST remain excluded; batches={batches:?}"
        );
    }

    // Part B: Same mixed `30052 Cluster` + `30053 Local` retirement when `RTM_GETROUTE` ALSO fails
    // transiently; `10.0.0.5` is removed before `RTM_GETROUTE` (empty) and filtered `RTM_GETADDR`
    // (`[127.0.0.1]`) recover -> retry STILL evicts BOTH `10.0.0.5:30052` AND `10.0.0.5:30053`!
    {
        let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> = Arc::new(Mutex::new(Err(())));

        let filtered_cb = Arc::clone(&filtered_addrs);
        let unfiltered_cb = Arc::clone(&unfiltered_addrs);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |ts| {
                    let state = if ts.exclude_cgnat_from_nodeport {
                        &filtered_cb
                    } else {
                        &unfiltered_cb
                    };
                    state.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_active).expect("initial sync");
        cleaner.clear();

        let err = applier
            .apply_diff(&diff(&st_active, &st_empty), &st_empty)
            .expect_err("RTM_GETROUTE failure propagates while expanded targets defer");
        assert!(err.nft_committed());
        assert!(applier.has_pending_udp_evictions());

        // Remove `10.0.0.5` before recovery.
        *filtered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        *unfiltered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
        *routes_state.lock().expect("lock") = Ok(LocalRouteTable::default());

        applier
            .apply_diff(&diff(&st_empty, &st_empty), &st_empty)
            .expect("retry flush succeeds");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        assert!(
            matches_any(&make_flow(
                ext_src,
                ephemeral_host,
                30_052,
                backend_cluster,
                5352,
                49_201
            )),
            "deferred 10.0.0.5:30052 (Cluster) MUST still evict on retry after 10.0.0.5 is removed; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(
                ephemeral_host,
                ephemeral_host,
                30_053,
                backend_local,
                5353,
                49_202
            )),
            "deferred 10.0.0.5:30053 (Local) MUST still evict on retry after 10.0.0.5 is removed; batches={batches:?}"
        );
    }

    // Part C: Cross-step sharing — retire `30052 Cluster` NodePort alongside a concrete
    // `externalTrafficPolicy: Local` ExternalIP service (no `Local` NodePort intent in Step 1).
    // Step 2 queries unfiltered `RTM_GETADDR` (`[10.0.0.5]`) for origin classification, and Pass 2
    // resolves `30052` from that same cached unfiltered dump before `10.0.0.5` disappears!
    {
        let ext_vip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 19));
        let mut svc_ext_local =
            r6_make_svc("r19-ext-local", "10.96.191.3", "UDP", 53, 5354, 0, "None");
        svc_ext_local.spec.external_ips = vec!["203.0.113.19".to_owned()];
        svc_ext_local.spec.external_traffic_policy = "Local".to_owned();
        let mut eps_ext = r6_make_eps("r19-ext-local", "UDP", 5354, &["10.244.191.3"]);
        for ep in eps_ext.endpoints.iter_mut().flatten() {
            ep.node_name = Some("node-b".to_owned());
        }
        let backend_ext = IpAddr::V4(Ipv4Addr::new(10, 244, 191, 3));

        let st_mixed = ProxyState::from_snapshots(
            &cfg,
            &[svc_np_cluster, svc_ext_local],
            &[eps_cluster, eps_ext],
        );

        let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
        let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
            Arc::new(Mutex::new(Ok(vec![ephemeral_host])));
        let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
            Arc::new(Mutex::new(Ok(LocalRouteTable::default())));

        let filtered_cb = Arc::clone(&filtered_addrs);
        let unfiltered_cb = Arc::clone(&unfiltered_addrs);
        let routes_cb = Arc::clone(&routes_state);

        let cleaner = FakeConntrackCleaner::new();
        let mut applier =
            ProxyNftApplier::new(FakeNftBackend::new())
                .expect("applier")
                .with_conntrack_cleaner(cleaner.clone())
                .with_node_port_addr_discoverer(move |ts| {
                    let state = if ts.exclude_cgnat_from_nodeport {
                        &filtered_cb
                    } else {
                        &unfiltered_cb
                    };
                    state.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
                    })
                })
                .with_local_route_table_discoverer(move || {
                    routes_cb.lock().expect("lock").clone().map_err(|()| {
                        NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail")
                    })
                });

        applier.sync_full(&st_mixed).expect("initial sync");
        cleaner.clear();

        applier
            .apply_diff(&diff(&st_mixed, &st_empty), &st_empty)
            .expect("Pass 2 resolves deferred 30052 Cluster NodePort from Step 2 unfiltered dump");
        assert!(!applier.has_pending_udp_evictions());

        let batches = cleaner.recorded_batches();
        let matches_any = |entry: &CtEntry| {
            batches
                .iter()
                .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
        };
        assert!(
            matches_any(&make_flow(
                ext_src,
                ephemeral_host,
                30_052,
                backend_cluster,
                5352,
                49_301
            )),
            "10.0.0.5:30052 (Cluster) MUST be evicted via Pass 2 using Step 2's unfiltered dump; batches={batches:?}"
        );
        assert!(
            matches_any(&make_flow(
                ephemeral_host,
                ext_vip,
                53,
                backend_ext,
                5354,
                49_302
            )),
            "host-origin -> 203.0.113.19:53 (Local ExternalIP) MUST be evicted; batches={batches:?}"
        );
    }
}

/// R20 P2-1 regression: when a concrete origin-sensitive eviction defers during a flush because a
/// surviving `AllLocal` NodePort's CGNAT-filtered `RTM_GETADDR` lookup failed (before unfiltered
/// `RTM_GETADDR` ran), and a later ready target in the same flush succeeds on unfiltered
/// `RTM_GETADDR` (`[10.0.0.5]`) before hitting a transient conntrack cleaner error, the flush
/// MUST backfill `[10.0.0.5]` into the already-deferred concrete target so retrying after
/// `10.0.0.5` is removed still evicts host-origin `10.0.0.5 -> 203.0.113.20:30054`.
#[test]
fn r20_p2_1_cleaner_error_backfills_unfiltered_addrs_into_deferred_concrete_target() {
    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, LocalRouteTable, NFPROTO_IPV4, NftErrorKind,
        ct_entry_matches_targets,
    };
    use std::sync::{Arc, Mutex};

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("pod cidr")];
    cfg.tailscale.exclude_cgnat_from_nodeport = true;

    let udp = Protocol::Udp.number();
    let ephemeral_host = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let dst_lo = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let ext_vip_shared = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let ext_vip_other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21));
    let backend_shared = IpAddr::V4(Ipv4Addr::new(10, 244, 200, 1));
    let backend_other = IpAddr::V4(Ipv4Addr::new(10, 244, 200, 2));

    let mut svc_ext_shared = r6_make_svc(
        "r20-ext-shared-port",
        "10.96.200.1",
        "UDP",
        30_054,
        5354,
        0,
        "None",
    );
    svc_ext_shared.spec.external_ips = vec!["203.0.113.20".to_owned()];
    svc_ext_shared.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_ext_shared = r6_make_eps("r20-ext-shared-port", "UDP", 5354, &["10.244.200.1"]);
    for ep in eps_ext_shared.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }

    let svc_np_surviving = r6_make_svc(
        "r20-np-cluster",
        "10.96.200.2",
        "UDP",
        53,
        5354,
        30_054,
        "None",
    );
    let mut eps_np_surviving = r6_make_eps("r20-np-cluster", "UDP", 5354, &["10.244.200.1"]);
    for ep in eps_np_surviving.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }

    let mut svc_ext_other = r6_make_svc(
        "r20-ext-other-port",
        "10.96.200.3",
        "UDP",
        53,
        5355,
        0,
        "None",
    );
    svc_ext_other.spec.external_ips = vec!["203.0.113.21".to_owned()];
    svc_ext_other.spec.external_traffic_policy = "Local".to_owned();
    let mut eps_ext_other = r6_make_eps("r20-ext-other-port", "UDP", 5355, &["10.244.200.2"]);
    for ep in eps_ext_other.endpoints.iter_mut().flatten() {
        ep.node_name = Some("node-b".to_owned());
    }

    let st_before = ProxyState::from_snapshots(
        &cfg,
        &[svc_ext_shared, svc_np_surviving.clone(), svc_ext_other],
        &[eps_ext_shared, eps_np_surviving.clone(), eps_ext_other],
    );
    let st_after = ProxyState::from_snapshots(&cfg, &[svc_np_surviving], &[eps_np_surviving]);

    let make_flow = |src_ip: IpAddr,
                     dst_ip: IpAddr,
                     dst_port: u16,
                     backend_ip: IpAddr,
                     bport: u16,
                     sport: u16| {
        CtEntry {
            family: NFPROTO_IPV4,
            orig: CtTuple {
                src_ip,
                dst_ip,
                proto: udp,
                src_port: sport,
                dst_port,
            },
            reply: CtTuple {
                src_ip: backend_ip,
                dst_ip: src_ip,
                proto: udp,
                src_port: bport,
                dst_port: sport,
            },
            id: Some(u32::from(sport)),
        }
    };

    let filtered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> = Arc::new(Mutex::new(Err(())));
    let unfiltered_addrs: Arc<Mutex<Result<Vec<IpAddr>, ()>>> =
        Arc::new(Mutex::new(Ok(vec![ephemeral_host])));
    let routes_state: Arc<Mutex<Result<LocalRouteTable, ()>>> =
        Arc::new(Mutex::new(Ok(LocalRouteTable::default())));

    let filtered_cb = Arc::clone(&filtered_addrs);
    let unfiltered_cb = Arc::clone(&unfiltered_addrs);
    let routes_cb = Arc::clone(&routes_state);

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(move |ts| {
            let state = if ts.exclude_cgnat_from_nodeport {
                &filtered_cb
            } else {
                &unfiltered_cb
            };
            state.lock().expect("lock").clone().map_err(|()| {
                NftError::new(NftErrorKind::Io, "RTM_GETADDR", "transient filtered fail")
            })
        })
        .with_local_route_table_discoverer(move || {
            routes_cb
                .lock()
                .expect("lock")
                .clone()
                .map_err(|()| NftError::new(NftErrorKind::Io, "RTM_GETROUTE", "transient fail"))
        });

    applier.sync_full(&st_before).expect("initial sync");
    cleaner.clear();

    // Inject a one-shot conntrack cleaner error during the retirement flush:
    // - `203.0.113.20:30054` defers first because surviving NodePort `30054`'s filtered
    //   `RTM_GETADDR` fails before unfiltered `RTM_GETADDR` runs;
    // - `203.0.113.21:53` then runs `send_ready_udp_evictions`, queries unfiltered `RTM_GETADDR`
    //   (`Ok([10.0.0.5])`), and hits the transient cleaner error;
    // - Exit backfill MUST copy `[10.0.0.5]` into the already-deferred `203.0.113.20:30054` key!
    cleaner.inject_error(NftError::new(
        NftErrorKind::Io,
        "conntrack",
        "transient cleaner failure",
    ));
    let err = applier
        .apply_diff(&diff(&st_before, &st_after), &st_after)
        .expect_err("injected conntrack cleaner failure propagates");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());

    // Remove `10.0.0.5` so both filtered and unfiltered `RTM_GETADDR` now return only loopback.
    *filtered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);
    *unfiltered_addrs.lock().expect("lock") = Ok(vec![dst_lo]);

    applier
        .apply_diff(&diff(&st_after, &st_after), &st_after)
        .expect("retry flush succeeds after cleaner and RTM_GETADDR recover");
    assert!(!applier.has_pending_udp_evictions());

    let batches = cleaner.recorded_batches();
    let matches_any = |entry: &CtEntry| {
        batches
            .iter()
            .any(|(targets, clf)| ct_entry_matches_targets(entry, targets, clf))
    };

    assert!(
        matches_any(&make_flow(
            ephemeral_host,
            ext_vip_shared,
            30_054,
            backend_shared,
            5354,
            49_401
        )),
        "deferred host-origin 10.0.0.5 -> 203.0.113.20:30054 MUST still be evicted on retry after 10.0.0.5 is removed; batches={batches:?}"
    );
    assert!(
        !matches_any(&make_flow(
            ext_src,
            ext_vip_shared,
            30_054,
            backend_shared,
            5354,
            49_402
        )),
        "external -> 203.0.113.20:30054 (Local, remote backend) MUST NOT be evicted; batches={batches:?}"
    );
    assert!(
        matches_any(&make_flow(
            ephemeral_host,
            ext_vip_other,
            53,
            backend_other,
            5355,
            49_403
        )),
        "host-origin 10.0.0.5 -> 203.0.113.21:53 MUST also be evicted on retry; batches={batches:?}"
    );
}

/// R4 P1-3: exclusive, owner-marked table creation and marker-verified
/// ownership.
#[allow(clippy::unwrap_used)]
mod r4_p1_3_table_owner {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rk_proxy_model::ProxyConfig;
    use rk_proxy_nft::{
        CommitStats, FakeNftBackend, NFPROTO_INET, NFT_MSG_NEWTABLE, NFTA_TABLE_USERDATA,
        NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NftBackend, NftBatch, NftError, NftErrorKind,
        NftOp, NftTransaction, OWNER_MARKER_PREFIX, ProxyNftApplier, TableInventory,
        TableOwnerProbe, TableOwnership, TableOwnershipState, decode_batch_headers, nft_msg_type,
        nla_iter, parse_table_dump_datagram,
    };

    fn unique(tag: &str) -> String {
        format!("rk_r4own_{tag}_{}", std::process::id())
    }

    fn applier<B: NftBackend>(b: B, table: &str) -> ProxyNftApplier<B> {
        ProxyNftApplier::with_proxy_config(b, table, &ProxyConfig::for_node("n1")).unwrap()
    }

    fn live(b: &FakeNftBackend, t: &str) -> TableOwnerProbe {
        b.probe_table_owner(t).unwrap()
    }

    fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + payload.len()).unwrap();
        let mut v = Vec::new();
        v.extend_from_slice(&len.to_ne_bytes());
        v.extend_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(payload);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn nlmsg(msg_type: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(16 + body.len()).unwrap();
        let mut v = Vec::new();
        v.extend_from_slice(&len.to_ne_bytes());
        v.extend_from_slice(&msg_type.to_ne_bytes());
        v.extend_from_slice(&flags.to_ne_bytes());
        v.extend_from_slice(&seq.to_ne_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(body);
        v
    }

    fn newtable(seq: u32, name: &str, userdata: Option<&[u8]>) -> Vec<u8> {
        let mut body = vec![NFPROTO_INET, 0, 0, 0];
        let mut n = name.as_bytes().to_vec();
        n.push(0);
        body.extend(nla(1, &n));
        if let Some(u) = userdata {
            body.extend(nla(NFTA_TABLE_USERDATA, u));
        }
        nlmsg(nft_msg_type(NFT_MSG_NEWTABLE), 0x2, seq, &body)
    }

    /// Wire: the exclusive create is `NLM_F_REQUEST | NLM_F_CREATE |
    /// NLM_F_EXCL` with the marker as `NFTA_TABLE_USERDATA` (6); a bad
    /// marker is refused before anything is queued.
    #[test]
    fn exclusive_create_wire_carries_excl_and_userdata() {
        assert_eq!(NFTA_TABLE_USERDATA, 6);
        let mut batch = NftBatch::new();
        batch
            .create_table_exclusive(NFPROTO_INET, "t_excl", b"owner-x")
            .unwrap();
        let fin = batch.finalize().unwrap();
        let headers = decode_batch_headers(&fin.wire).unwrap();
        let h = headers.get(1).unwrap();
        assert_eq!(h.msg_type, nft_msg_type(NFT_MSG_NEWTABLE));
        assert_eq!(
            h.flags & (NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL),
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL
        );
        // Second message: 16 B nlmsghdr + 4 B nfgenmsg, then attributes.
        let first_len = usize::try_from(u32::from_ne_bytes(
            fin.wire.get(..4).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        let start = (first_len + 3) & !3;
        let len2 = usize::try_from(u32::from_ne_bytes(
            fin.wire.get(start..start + 4).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        let attrs = fin.wire.get(start + 20..start + len2).unwrap();
        let ud: Vec<&[u8]> = nla_iter(attrs)
            .filter_map(Result::ok)
            .filter(|(k, _)| *k == NFTA_TABLE_USERDATA)
            .map(|(_, v)| v)
            .collect();
        assert_eq!(ud, [b"owner-x".as_slice()]);
        let mut b = NftBatch::new();
        assert!(b.create_table_exclusive(NFPROTO_INET, "t", b"").is_err());
        assert!(
            b.create_table_exclusive(NFPROTO_INET, "t", &[7u8; 257])
                .is_err()
        );
        assert!(b.is_empty());
    }

    /// Wire: a `GETTABLE` dump yields exactly the named table's marker.
    #[test]
    fn table_dump_parse_reports_presence_and_marker() {
        let seq = 77;
        let mut dgram = newtable(seq, "other", Some(b"theirs"));
        dgram.extend(newtable(seq, "mine", Some(b"ours")));
        dgram.extend(newtable(seq, "bare", None));
        dgram.extend(nlmsg(3, 0x2, seq, &0i32.to_ne_bytes()));
        for (t, want) in [
            (
                "mine",
                TableOwnerProbe::Present {
                    userdata: Some(b"ours".to_vec()),
                },
            ),
            ("bare", TableOwnerProbe::Present { userdata: None }),
            ("absent", TableOwnerProbe::Absent),
        ] {
            let mut p = TableOwnerProbe::Absent;
            assert!(parse_table_dump_datagram(&dgram, seq, Some(0), t, &mut p).unwrap());
            assert_eq!(p, want, "{t}");
        }
    }

    /// R5 P1-4: a matching-sequence `NLMSG_DONE` / data / `NLMSG_ERROR`
    /// from ANOTHER port ID is ignored by all three dump parsers: it can
    /// neither complete the dump nor change or fail its result.
    #[test]
    fn r5_p1_4_dump_parsers_ignore_matching_seq_wrong_port_frames() {
        use rk_proxy_nft::{
            NFT_MSG_NEWCHAIN, NFT_MSG_NEWSET, parse_chain_dump_datagram, parse_set_dump_datagram,
        };

        fn with_pid(mut frame: Vec<u8>, pid: u32) -> Vec<u8> {
            frame[12..16].copy_from_slice(&pid.to_ne_bytes());
            frame
        }
        fn nlmsg_err(seq: u32, errno: i32) -> Vec<u8> {
            let mut body = errno.to_ne_bytes().to_vec();
            body.extend_from_slice(&[0u8; 16]);
            nlmsg(2, 0, seq, &body)
        }
        let (seq, mine, theirs) = (91u32, 4242u32, 4243u32);
        let done = |pid| with_pid(nlmsg(3, 0x2, seq, &0i32.to_ne_bytes()), pid);

        // GETTABLE: wrong-port DONE (and wrong-port ENOENT) BEFORE the real
        // record and the real DONE.
        let mut first = done(theirs);
        first.extend(with_pid(nlmsg_err(seq, -2), theirs));
        first.extend(with_pid(newtable(seq, "ghost", Some(b"x")), theirs));
        let mut p = TableOwnerProbe::Absent;
        assert!(
            !parse_table_dump_datagram(&first, seq, Some(mine), "mine", &mut p).unwrap(),
            "a wrong-port DONE must not complete the dump"
        );
        assert_eq!(p, TableOwnerProbe::Absent);
        let mut second = with_pid(newtable(seq, "mine", Some(b"ours")), mine);
        second.extend(done(mine));
        assert!(parse_table_dump_datagram(&second, seq, Some(mine), "mine", &mut p).unwrap());
        assert_eq!(
            p,
            TableOwnerProbe::Present {
                userdata: Some(b"ours".to_vec())
            }
        );
        let mut ghost = TableOwnerProbe::Absent;
        assert!(!parse_table_dump_datagram(&first, seq, Some(mine), "ghost", &mut ghost).unwrap());
        assert_eq!(ghost, TableOwnerProbe::Absent, "wrong-port record ignored");

        // GETCHAIN / GETSET: wrong-port DONE first, then the real dump.
        let chain = |pid, name: &str| {
            let mut body = vec![NFPROTO_INET, 0, 0, 0];
            body.extend(nla(1, b"rustkube_proxy\0"));
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            body.extend(nla(3, &n));
            with_pid(nlmsg(nft_msg_type(NFT_MSG_NEWCHAIN), 0x2, seq, &body), pid)
        };
        let set = |pid, name: &str| {
            let mut body = vec![NFPROTO_INET, 0, 0, 0];
            body.extend(nla(1, b"rustkube_proxy\0"));
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            body.extend(nla(2, &n));
            with_pid(nlmsg(nft_msg_type(NFT_MSG_NEWSET), 0x2, seq, &body), pid)
        };
        let mut chains = Vec::new();
        let mut d1 = done(theirs);
        d1.extend(chain(theirs, "ghost"));
        assert!(
            !parse_chain_dump_datagram(&d1, seq, Some(mine), "rustkube_proxy", &mut chains)
                .unwrap()
        );
        let mut d2 = chain(mine, "real");
        d2.extend(done(mine));
        assert!(
            parse_chain_dump_datagram(&d2, seq, Some(mine), "rustkube_proxy", &mut chains).unwrap()
        );
        assert_eq!(chains, vec![("real".to_owned(), false)]);
        assert!(
            parse_chain_dump_datagram(
                &with_pid(nlmsg_err(seq, -2), theirs),
                seq,
                Some(mine),
                "rustkube_proxy",
                &mut chains
            )
            .is_ok(),
            "a wrong-port NLMSG_ERROR must not fail the dump"
        );

        let mut sets = Vec::new();
        let mut d1 = done(theirs);
        d1.extend(set(theirs, "ghost"));
        assert!(
            !parse_set_dump_datagram(&d1, seq, Some(mine), "rustkube_proxy", &mut sets).unwrap()
        );
        let mut d2 = set(mine, "real");
        d2.extend(done(mine));
        assert!(
            parse_set_dump_datagram(&d2, seq, Some(mine), "rustkube_proxy", &mut sets).unwrap()
        );
        assert_eq!(sets, vec!["real".to_owned()]);
    }

    /// A fresh table is created exclusively with this instance's unique
    /// marker; later full syncs only re-assert it idempotently.
    #[test]
    fn fresh_table_is_created_exclusively_with_unique_marker() {
        let t = unique("fresh");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(Arc::clone(&b), &t);
        let other = applier(Arc::clone(&b), "rk_r4own_other");
        assert!(a.owner_marker().starts_with(OWNER_MARKER_PREFIX.as_bytes()));
        assert_ne!(a.owner_marker(), other.owner_marker(), "per-instance");
        a.bootstrap().unwrap();
        assert!(a.owns_programmed_table());
        let first = b
            .history()
            .first()
            .unwrap()
            .transaction
            .ops
            .first()
            .cloned();
        assert!(
            matches!(&first, Some(NftOp::CreateTableExclusive { name, owner, .. })
                if *name == t && owner.as_slice() == a.owner_marker()),
            "{first:?}"
        );
        assert_eq!(
            live(&b, &t),
            TableOwnerProbe::Present {
                userdata: Some(a.owner_marker().to_vec())
            }
        );
        let n = b.batch_count();
        a.bootstrap().unwrap();
        assert!(
            b.history().iter().skip(n).all(|r| !r
                .transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::CreateTableExclusive { .. }))),
            "an owned table is never re-created exclusively"
        );
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_some());
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent);
    }

    /// (a) The first (exclusive-create) batch is ambiguous but DID commit:
    /// the live table carries our exact marker, so the applier owns it and
    /// teardown deletes it.
    #[test]
    fn ambiguous_first_batch_with_our_marker_is_owned_and_deleted() {
        let t = unique("amb_ours");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(Arc::clone(&b), &t);
        b.ambiguous_after_next_commits(1);
        let err = a.bootstrap().unwrap_err();
        assert!(err.is_ambiguous_commit(), "{err}");
        assert!(
            a.owns_programmed_table(),
            "marker verified on the live table"
        );
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_some());
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent, "deleted");
    }

    /// Commits nothing on its first batch: instead a foreign same-named
    /// table (`marker`) appears, and the batch reports `AmbiguousCommit`.
    struct ForeignRaceBackend {
        inner: Arc<FakeNftBackend>,
        table: String,
        marker: Option<Vec<u8>>,
        fired: AtomicBool,
    }

    impl NftBackend for ForeignRaceBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            if !self.fired.swap(true, Ordering::SeqCst) {
                self.inner
                    .seed_foreign_table(NFPROTO_INET, &self.table, self.marker.clone());
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "race",
                    "lost ACK; a foreign table won the create",
                ));
            }
            self.inner.apply_transaction(txn)
        }
        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }
        fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    /// (b) The first batch is ambiguous and the live table carries NO
    /// marker or ANOTHER instance's marker: never owned, never deleted, and
    /// (R5 P1-2) every later full sync refuses it without writing a thing.
    #[test]
    fn ambiguous_first_batch_without_our_marker_is_never_owned_or_deleted() {
        for (tag, marker) in [
            ("none", None),
            (
                "other",
                Some(format!("{OWNER_MARKER_PREFIX}someone-else").into_bytes()),
            ),
        ] {
            let t = unique(tag);
            let inner = Arc::new(FakeNftBackend::new());
            let b = ForeignRaceBackend {
                inner: Arc::clone(&inner),
                table: t.clone(),
                marker: marker.clone(),
                fired: AtomicBool::new(false),
            };
            let mut a = applier(b, &t);
            let err = a.bootstrap().unwrap_err();
            assert!(err.is_ambiguous_commit(), "{err}");
            assert!(!a.owns_programmed_table(), "{tag}: foreign table claimed");
            assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned, "{tag}");
            let before = inner.state_snapshot();
            let n = inner.batch_count();
            let err = a.bootstrap().unwrap_err();
            assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{tag}: {err}");
            assert!(err.is_permanent(), "{tag}");
            assert_eq!(inner.batch_count(), n, "{tag}: nothing written");
            assert_eq!(
                inner.state_snapshot(),
                before,
                "{tag}: foreign table untouched"
            );
            assert!(!a.owns_programmed_table(), "{tag}");
            let own = TableOwnership::acquire(&t).unwrap();
            assert!(a.teardown_owned(&own).unwrap().is_none(), "{tag}");
            assert_eq!(
                live(&inner, &t),
                TableOwnerProbe::Present {
                    userdata: marker.clone()
                },
                "{tag}: foreign table survives with its marker"
            );
        }
    }

    /// A pre-existing foreign table (no marker) is refused (R5 P1-2) —
    /// nothing is ever committed into it — and never deleted by teardown.
    #[test]
    fn preexisting_foreign_table_is_never_owned() {
        let t = unique("pre");
        let b = Arc::new(FakeNftBackend::new());
        b.seed_foreign_table(NFPROTO_INET, &t, None);
        let mut a = applier(Arc::clone(&b), &t);
        let err = a.bootstrap().unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
        assert!(!a.owns_programmed_table());
        assert_eq!(b.batch_count(), 0, "no batch into a foreign table");
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_none());
        assert_eq!(live(&b, &t), TableOwnerProbe::Present { userdata: None });
    }
}

/// R5 P1-1..P1-3: generation-pinned, probe-gated `teardown_owned`; startup
/// probe errors propagate; foreign tables are refused; ambiguous create +
/// failed probe stays `PendingVerification`.
#[allow(clippy::unwrap_used)]
mod r5_table_owner {
    use std::sync::Arc;

    use rk_proxy_model::ProxyConfig;
    use rk_proxy_nft::{
        FakeNftBackend, NFPROTO_INET, NftBackend, NftError, NftErrorKind, NftOp,
        OWNER_MARKER_PREFIX, ProxyNftApplier, TableOwnerProbe, TableOwnership, TableOwnershipState,
    };

    fn unique(tag: &str) -> String {
        format!("rk_r5own_{tag}_{}", std::process::id())
    }

    fn applier(b: &Arc<FakeNftBackend>, table: &str) -> ProxyNftApplier<Arc<FakeNftBackend>> {
        ProxyNftApplier::with_proxy_config(Arc::clone(b), table, &ProxyConfig::for_node("n1"))
            .unwrap()
    }

    fn live(b: &FakeNftBackend, t: &str) -> TableOwnerProbe {
        b.probe_table_owner(t).unwrap()
    }

    fn deletes(b: &FakeNftBackend) -> usize {
        b.history()
            .iter()
            .filter(|r| {
                r.transaction
                    .ops
                    .iter()
                    .any(|op| matches!(op, NftOp::DeleteTable { .. }))
            })
            .count()
    }

    fn probe_err() -> NftError {
        NftError::new(
            NftErrorKind::Io,
            "NFT_MSG_GETTABLE recv",
            "simulated probe failure",
        )
    }

    fn foreign() -> Vec<u8> {
        format!("{OWNER_MARKER_PREFIX}someone-else").into_bytes()
    }

    /// P1-1 (a): an owner-probe error at teardown is returned as `Err` —
    /// never a fall-through name-based delete — and ownership is kept, so
    /// a retry with a working probe still deletes our table.
    #[test]
    fn teardown_probe_error_returns_err_and_issues_no_delete() {
        let t = unique("td_err");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        assert_eq!(a.table_ownership(), TableOwnershipState::Owned);
        let own = TableOwnership::acquire(&t).unwrap();
        b.inject_probe_error(probe_err());
        let err = a.teardown_owned(&own).unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
        assert_eq!(deletes(&b), 0, "no delete without a successful probe");
        assert_eq!(b.pinned_genid_conflicts(), 0);
        assert!(matches!(live(&b, &t), TableOwnerProbe::Present { .. }));
        assert_eq!(a.table_ownership(), TableOwnershipState::Owned);
        assert!(a.teardown_owned(&own).unwrap().is_some());
        assert_eq!(deletes(&b), 1);
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent);
    }

    /// P1-1 (b): a table found absent by the owner probe clears ownership
    /// and returns `Ok(None)` without issuing any delete.
    #[test]
    fn teardown_probe_absent_returns_ok_and_issues_no_delete() {
        let t = unique("td_abs");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        b.simulate_external_delete_table(NFPROTO_INET, &t);
        let n = b.batch_count();
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_none());
        assert_eq!(b.batch_count(), n, "no batch at all");
        assert_eq!(deletes(&b), 0);
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
        assert!(!a.is_bootstrapped(), "shadow state reset");
        assert!(a.teardown_owned(&own).unwrap().is_none(), "idempotent");
    }

    /// P1-1: a table replaced out of band by a foreign-marked one before
    /// teardown is left alone: ownership cleared, `Ok(None)`, no delete.
    #[test]
    fn teardown_foreign_marker_returns_ok_and_issues_no_delete() {
        let t = unique("td_for");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        b.seed_foreign_table(NFPROTO_INET, &t, Some(foreign()));
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_none());
        assert_eq!(deletes(&b), 0);
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
        assert_eq!(
            live(&b, &t),
            TableOwnerProbe::Present {
                userdata: Some(foreign())
            }
        );
    }

    /// P1-1 (c): the delete is pinned to the generation read BEFORE the
    /// owner probe. A foreign same-named table replacing ours right after
    /// the probe bumps the generation, so the pinned delete is rejected
    /// (`ERESTART`); the re-probe sees the foreign marker and nothing is
    /// deleted.
    #[test]
    fn teardown_genid_conflict_reprobes_and_skips_a_replaced_table() {
        let t = unique("td_race");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        b.reseed_table_after_next_probe(&t, Some(foreign()));
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_none());
        assert_eq!(b.pinned_genid_conflicts(), 1, "stale-genid delete rejected");
        assert_eq!(deletes(&b), 0, "the foreign replacement is never deleted");
        assert_eq!(
            live(&b, &t),
            TableOwnerProbe::Present {
                userdata: Some(foreign())
            }
        );
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
    }

    /// P1-1 (c'): an unrelated generation bump after the probe (our table
    /// still carries our marker) only costs one re-probe; the second,
    /// freshly pinned delete commits at the generation it read.
    #[test]
    fn teardown_genid_conflict_reprobes_and_deletes_our_table() {
        let t = unique("td_bump");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        b.reseed_table_after_next_probe(&t, Some(a.owner_marker().to_vec()));
        let own = TableOwnership::acquire(&t).unwrap();
        let pre = b.get_genid().unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_some());
        assert_eq!(b.pinned_genid_conflicts(), 1);
        assert_eq!(deletes(&b), 1);
        let rec = b.last_batch().unwrap();
        assert_eq!(rec.genid, pre + 2, "pinned to the re-read generation pre+1");
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent);
    }

    /// P1-2 (a): a startup owner-probe error is propagated; no table is
    /// created and no batch is sent.
    #[test]
    fn startup_probe_error_propagates_without_creating_a_table() {
        let t = unique("st_err");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        b.inject_probe_error(probe_err());
        let err = a.bootstrap().unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
        assert_eq!(b.batch_count(), 0);
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent, "no table created");
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
        // A later, healthy startup creates it exclusively.
        a.bootstrap().unwrap();
        assert!(a.owns_programmed_table());
    }

    /// P1-2 (b): a fully programmed same-named table of ANOTHER instance
    /// (foreign marker, base chains with live jump rules, dispatch chains,
    /// sets) refuses startup and a later reconcile: no base-chain flush, no
    /// chain/set deletion, no batch at all.
    #[test]
    fn foreign_table_refuses_startup_and_reconcile_without_touching_it() {
        let t = unique("st_for");
        let b = Arc::new(FakeNftBackend::new());
        let mut other = applier(&b, &t);
        other.bootstrap().unwrap();
        let before = b.state_snapshot();
        let tbl = before.tables.get(&(NFPROTO_INET, t.clone())).unwrap();
        assert!(
            tbl.chains
                .values()
                .any(|c| c.hook.is_some() && !c.rules.is_empty())
        );
        assert!(!tbl.sets.is_empty());
        let n = b.batch_count();

        let mut a = applier(&b, &t);
        let err = a.bootstrap().unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
        assert!(err.is_permanent());
        assert_eq!(b.batch_count(), n, "startup wrote nothing");
        assert_eq!(b.state_snapshot(), before, "foreign table untouched");
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);

        // Reconcile: our own owned table replaced by a foreign one between
        // full syncs is refused the same way.
        let t2 = unique("rc_for");
        let mut mine = applier(&b, &t2);
        mine.bootstrap().unwrap();
        b.seed_foreign_table(NFPROTO_INET, &t2, Some(foreign()));
        let before = b.state_snapshot();
        let n = b.batch_count();
        let err = mine.bootstrap().unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
        assert_eq!(b.batch_count(), n, "reconcile wrote nothing");
        assert_eq!(b.state_snapshot(), before);
        assert!(!mine.owns_programmed_table());
    }

    /// P1-2: an owned table needs no table op on later full syncs, so a
    /// table deleted out of band is re-created only exclusively + marked
    /// (never by an `NLM_F_CREATE`-only `NEWTABLE`).
    #[test]
    fn table_is_only_ever_created_exclusively() {
        let t = unique("excl_only");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        a.bootstrap().unwrap();
        a.bootstrap().unwrap();
        b.simulate_external_delete_table(NFPROTO_INET, &t);
        a.bootstrap().unwrap();
        assert!(b.history().iter().all(|r| {
            !r.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::AddTable { .. }))
        }));
        let creates = b
            .history()
            .iter()
            .filter(|r| {
                r.transaction
                    .ops
                    .iter()
                    .any(|op| matches!(op, NftOp::CreateTableExclusive { .. }))
            })
            .count();
        assert_eq!(creates, 2, "initial + after the external delete");
        assert_eq!(
            live(&b, &t),
            TableOwnerProbe::Present {
                userdata: Some(a.owner_marker().to_vec())
            }
        );
    }

    /// P1-3: an ambiguous exclusive create whose follow-up probe also fails
    /// leaves ownership `PendingVerification` (not `NotOwned`); teardown
    /// re-probes: still failing -> `Err` (never a silent `Ok`), then our
    /// marker -> deleted.
    #[test]
    fn ambiguous_create_with_failed_probe_is_pending_then_verified_at_teardown() {
        let t = unique("pend");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        b.ambiguous_after_next_commits(1);
        // Probe #1 (startup plan) succeeds; probe #2 (post-ambiguous) fails.
        b.inject_probe_error_after(1, probe_err());
        let err = a.bootstrap().unwrap_err();
        assert!(err.is_ambiguous_commit(), "{err}");
        assert_eq!(
            a.table_ownership(),
            TableOwnershipState::PendingVerification
        );
        assert!(!a.owns_programmed_table());
        assert!(
            matches!(live(&b, &t), TableOwnerProbe::Present { userdata: Some(ref u) } if u == a.owner_marker()),
            "the create did commit"
        );

        let own = TableOwnership::acquire(&t).unwrap();
        b.inject_probe_error(probe_err());
        let err = a.teardown_owned(&own).unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
        assert_eq!(deletes(&b), 0);
        assert_eq!(
            a.table_ownership(),
            TableOwnershipState::PendingVerification,
            "still unknown"
        );

        assert!(a.teardown_owned(&own).unwrap().is_some(), "marker verified");
        assert_eq!(deletes(&b), 1);
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent);
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
    }

    /// P1-3: `PendingVerification` whose table turns out foreign (another
    /// instance won the create) is cleared at teardown without deleting.
    #[test]
    fn pending_verification_with_foreign_table_is_cleared_without_delete() {
        let t = unique("pend_for");
        let b = Arc::new(FakeNftBackend::new());
        let mut a = applier(&b, &t);
        b.ambiguous_after_next_commits(1);
        b.inject_probe_error_after(1, probe_err());
        assert!(a.bootstrap().unwrap_err().is_ambiguous_commit());
        assert_eq!(
            a.table_ownership(),
            TableOwnershipState::PendingVerification
        );
        b.seed_foreign_table(NFPROTO_INET, &t, Some(foreign()));
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(a.teardown_owned(&own).unwrap().is_none());
        assert_eq!(deletes(&b), 0);
        assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned);
    }

    /// `with_owner_marker` adopts only a well-formed marker, before the
    /// first sync, and lets a successor resume exactly that table.
    #[test]
    fn adopted_marker_resumes_only_the_matching_table() {
        let t = unique("adopt");
        let b = Arc::new(FakeNftBackend::new());
        let mut first = applier(&b, &t);
        first.bootstrap().unwrap();
        let marker = first.owner_marker().to_vec();
        drop(first);
        assert!(applier(&b, &t).with_owner_marker(b"x".to_vec()).is_err());
        assert!(
            applier(&b, &t)
                .with_owner_marker([OWNER_MARKER_PREFIX.as_bytes(), &[b'a'; 300]].concat())
                .is_err()
        );
        let mut synced = applier(&b, &unique("adopt2"));
        synced.bootstrap().unwrap();
        assert!(
            synced.with_owner_marker(marker.clone()).is_err(),
            "after sync"
        );
        let mut next = applier(&b, &t).with_owner_marker(marker).unwrap();
        next.bootstrap().unwrap();
        assert!(next.owns_programmed_table());
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(next.teardown_owned(&own).unwrap().is_some());
    }

    /// R7 P1-2: a crash leaves the owned table behind; the restarted
    /// applier adopts the persisted marker and is stopped BEFORE its first
    /// sync (e.g. cancelled while waiting for informer cache sync). Its
    /// ownership is `PendingVerification`, so `teardown_owned` still probes
    /// the kernel under the lock and deletes the survivor — while a table
    /// carrying a different marker is left untouched, and a probe error is
    /// an `Err` (never a silent "not owned").
    #[test]
    fn adopted_marker_teardown_before_first_sync_deletes_crash_survivor_only() {
        let t = unique("crash");
        let b = Arc::new(FakeNftBackend::new());
        let mut first = applier(&b, &t);
        first.bootstrap().unwrap();
        let marker = first.owner_marker().to_vec();
        drop(first); // crash: no teardown, the owned table survives
        assert!(
            matches!(live(&b, &t), TableOwnerProbe::Present { userdata: Some(ref u) } if *u == marker)
        );

        // Restart: adopt the persisted marker, stop before any sync.
        let mut restarted = applier(&b, &t).with_owner_marker(marker.clone()).unwrap();
        assert!(!restarted.is_bootstrapped());
        assert_eq!(
            restarted.table_ownership(),
            TableOwnershipState::PendingVerification
        );
        let own = TableOwnership::acquire(&t).unwrap();
        b.inject_probe_error(probe_err());
        assert_eq!(
            restarted.teardown_owned(&own).unwrap_err().kind(),
            NftErrorKind::Io
        );
        assert_eq!(deletes(&b), 0);
        assert!(
            restarted.teardown_owned(&own).unwrap().is_some(),
            "crash survivor carrying the adopted marker is deleted"
        );
        assert_eq!(deletes(&b), 1);
        assert_eq!(live(&b, &t), TableOwnerProbe::Absent);
        assert_eq!(restarted.table_ownership(), TableOwnershipState::NotOwned);
        drop(own);

        // A same-named table with a different marker survives such a
        // teardown untouched.
        let t2 = unique("crash_foreign");
        b.seed_foreign_table(NFPROTO_INET, &t2, Some(foreign()));
        let mut other = applier(&b, &t2).with_owner_marker(marker).unwrap();
        let own2 = TableOwnership::acquire(&t2).unwrap();
        assert!(other.teardown_owned(&own2).unwrap().is_none());
        assert_eq!(deletes(&b), 1);
        assert_eq!(
            live(&b, &t2),
            TableOwnerProbe::Present {
                userdata: Some(foreign())
            }
        );
    }
}

/// R6 P1-1 (Astra R6): EVERY batch that mutates an existing table —
/// full-sync prepare, cutover and cleanup, and incremental updates — is
/// gated by a fresh owner probe and pinned to the generation read before
/// it, so a table replaced by a foreign one at any point is refused with
/// `ForeignTable` and never written into.
#[allow(clippy::unwrap_used)]
mod r6_owned_batches {
    use std::sync::Arc;

    use rk_proxy_model::{ProxyConfig, ProxyState, diff};
    use rk_proxy_nft::{
        ApplyKind, FakeBatchRecord, FakeNftBackend, NFPROTO_INET, NftErrorKind, NftOp,
        OWNER_MARKER_PREFIX, ProxyNftApplier, TableOwnershipState,
    };

    const DGRAM: usize = 4096;

    fn unique(tag: &str) -> String {
        format!("rk_r6ob_{tag}_{}", std::process::id())
    }

    fn foreign() -> Vec<u8> {
        format!("{OWNER_MARKER_PREFIX}someone-else").into_bytes()
    }

    fn state(n: usize, ep: u8) -> ProxyState {
        let (mut svcs, mut slices) = (Vec::new(), Vec::new());
        for i in 1..=n {
            let name = format!("svc-{i}");
            svcs.push(super::r6_make_svc(
                &name,
                &format!("10.96.7.{i}"),
                "TCP",
                80,
                8080,
                0,
                "None",
            ));
            slices.push(super::r6_make_eps(
                &name,
                "TCP",
                8080,
                &[&format!("10.244.{ep}.{i}")],
            ));
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node("node-a"), &svcs, &slices)
    }

    fn setup(t: &str) -> (Arc<FakeNftBackend>, ProxyNftApplier<Arc<FakeNftBackend>>) {
        let b = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(DGRAM));
        let mut a =
            ProxyNftApplier::with_proxy_config(Arc::clone(&b), t, &ProxyConfig::for_node("node-a"))
                .unwrap();
        a.sync_full(&state(40, 1)).unwrap();
        (b, a)
    }

    /// The live `t` is exactly the empty foreign table the race planted.
    fn assert_foreign_untouched(b: &FakeNftBackend, t: &str, what: &str) {
        let snap = b.state_snapshot();
        let tbl = snap.tables.get(&(NFPROTO_INET, t.to_owned())).unwrap();
        assert_eq!(tbl.userdata, Some(foreign()), "{what}");
        assert!(
            tbl.chains.is_empty() && tbl.sets.is_empty(),
            "{what}: foreign table modified"
        );
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Stage {
        Prepare,
        Cutover,
        Cleanup,
    }

    /// Stages of one full sync's batches: everything before the (single)
    /// base-chain cutover batch is prepare, everything after it cleanup.
    fn stages_of(batches: &[FakeBatchRecord]) -> Vec<Stage> {
        let is_cutover = |r: &FakeBatchRecord| {
            r.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"))
        };
        let mut seen_cutover = false;
        batches
            .iter()
            .map(|r| {
                if is_cutover(r) {
                    seen_cutover = true;
                    Stage::Cutover
                } else if seen_cutover {
                    Stage::Cleanup
                } else {
                    Stage::Prepare
                }
            })
            .collect()
    }

    /// (a) A foreign table replacing ours between `sync_full`'s probe and
    /// ANY of its prepare / cutover / cleanup batches (right after that
    /// batch's own pre-commit probe, so its pinned commit races the
    /// replacement) is refused with `ForeignTable`; nothing is written
    /// into it and no later batch is sent.
    #[test]
    fn full_sync_refuses_a_table_replaced_before_any_stage_batch() {
        // Baseline: the batch sequence of the second full sync.
        let t = unique("full");
        let (b0, mut a0) = setup(&t);
        let h0 = b0.history().len();
        a0.sync_full(&state(40, 2)).unwrap();
        let batches = b0.history().get(h0..).unwrap().to_vec();
        let stages = stages_of(&batches);
        assert_eq!(
            stages.iter().filter(|s| **s == Stage::Cutover).count(),
            1,
            "{stages:?}"
        );
        for (r, s) in batches.iter().zip(&stages) {
            if *s == Stage::Cleanup {
                assert!(
                    r.transaction.ops.iter().any(|op| matches!(
                        op,
                        NftOp::DeleteChain { .. } | NftOp::DeleteSet { .. }
                    )),
                    "post-cutover batch is a retirement batch"
                );
            }
        }
        for s in [Stage::Prepare, Stage::Cutover, Stage::Cleanup] {
            assert!(
                stages.contains(&s),
                "baseline lacks a {s:?} batch: {stages:?}"
            );
        }
        assert!(
            stages.iter().filter(|s| **s == Stage::Prepare).count() > 1,
            "multi-batch prepare expected: {stages:?}"
        );

        // Replacement right after the sync's own plan probe (probe #1).
        {
            let (b, mut a) = setup(&t);
            let h = b.history().len();
            b.reseed_table_after_next_probe(&t, Some(foreign()));
            let err = a.sync_full(&state(40, 2)).unwrap_err();
            assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
            assert_eq!(b.history().len(), h, "no batch after the plan probe");
            assert_foreign_untouched(&b, &t, "after plan probe");
        }

        // Replacement racing batch `j` (right after its probe, #j + 2).
        for (j, stage) in stages.iter().enumerate() {
            let what = format!("batch {j} ({stage:?})");
            let (b, mut a) = setup(&t);
            let h = b.history().len();
            b.reseed_table_after_probes(j + 2, &t, Some(foreign()));
            let err = a.sync_full(&state(40, 2)).unwrap_err();
            assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{what}: {err}");
            assert_eq!(
                b.pinned_genid_conflicts(),
                1,
                "{what}: pinned commit rejected"
            );
            assert_eq!(
                b.history().len(),
                h + j,
                "{what}: only earlier batches committed"
            );
            assert_foreign_untouched(&b, &t, &what);
            assert_eq!(a.table_ownership(), TableOwnershipState::NotOwned, "{what}");
            assert!(a.needs_full_resync(), "{what}");
            // The next reconcile keeps refusing it.
            let err = a.apply_diff(&diff(&state(40, 2), &state(40, 3)), &state(40, 3));
            assert_eq!(
                err.unwrap_err().kind(),
                NftErrorKind::ForeignTable,
                "{what}"
            );
            assert_foreign_untouched(&b, &t, &what);
        }
    }

    /// (b) An incremental update against a table replaced by a foreign one
    /// — between reconciles, or racing the update's own probe — returns
    /// `ForeignTable` without modifying it; a table merely deleted out of
    /// band is recovered by a full resync that re-creates it exclusively.
    #[test]
    fn incremental_update_refuses_a_replaced_table() {
        let t = unique("incr");
        let (s1, s2) = (state(40, 1), state(40, 2));
        let d = diff(&s1, &s2);
        assert!(!d.is_empty());

        // Replaced between reconciles.
        let (b, mut a) = setup(&t);
        b.seed_foreign_table(NFPROTO_INET, &t, Some(foreign()));
        let h = b.history().len();
        let err = a.apply_diff(&d, &s2).unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
        assert_eq!(b.history().len(), h, "nothing sent");
        assert_foreign_untouched(&b, &t, "between reconciles");

        // Replaced right after the update's own probe: the pinned batch is
        // rejected, the re-probe refuses the replacement.
        let (b, mut a) = setup(&t);
        b.reseed_table_after_next_probe(&t, Some(foreign()));
        let h = b.history().len();
        let err = a.apply_diff(&d, &s2).unwrap_err();
        assert_eq!(err.kind(), NftErrorKind::ForeignTable, "{err}");
        assert_eq!(b.pinned_genid_conflicts(), 1);
        assert_eq!(b.history().len(), h, "nothing committed");
        assert_foreign_untouched(&b, &t, "racing the probe");

        // Deleted (not replaced): clean exclusive re-create via full resync.
        let (b, mut a) = setup(&t);
        b.simulate_external_delete_table(NFPROTO_INET, &t);
        let rep = a.apply_diff(&d, &s2).unwrap();
        assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
        assert!(a.owns_programmed_table());
        assert!(b.history().iter().rev().any(|r| {
            r.transaction
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::CreateTableExclusive { .. }))
        }));
    }
}

/// A UDP (or other `proto`) conntrack entry `src -> dst` translated to `be`.
fn rc16fc07_flow(proto: u8, src: (&str, u16), dst: (&str, u16), be: (&str, u16)) -> CtEntry {
    let ip = |s: &str| {
        s.parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    };
    let family = if ip(dst.0).is_ipv6() {
        NFPROTO_IPV6
    } else {
        NFPROTO_IPV4
    };
    let tuple = |(a, ap): (&str, u16), (b, bp): (&str, u16)| CtTuple {
        src_ip: ip(a),
        dst_ip: ip(b),
        proto,
        src_port: ap,
        dst_port: bp,
    };
    CtEntry {
        family,
        orig: tuple(src, dst),
        reply: tuple(be, src),
        id: None,
    }
}

/// An `EndpointSlice` of `svc` (port name `p0`) with `(ip, ready, serving,
/// terminating)` endpoints, its address type taken from the first address.
fn rc16fc07_eps(
    svc: &str,
    proto: &str,
    port: i32,
    eps: &[(&str, bool, bool, bool)],
) -> EndpointSlice {
    let mut slice = r6_make_eps(svc, proto, port, &[]);
    if eps.first().is_some_and(|e| e.0.contains(':')) {
        slice.address_type = "IPv6".to_owned();
    }
    slice.endpoints = Some(
        eps.iter()
            .map(|&(ip, ready, serving, terminating)| Endpoint {
                addresses: Some(vec![ip.to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(ready),
                    serving: Some(serving),
                    terminating: Some(terminating),
                },
                node_name: Some("node-b".to_owned()),
                ..Endpoint::default()
            })
            .collect(),
    );
    slice
}

/// Keeps `all`'s order, for comparing the entries left in a fake cleaner.
fn rc16fc07_order(all: &[CtEntry], left: &[CtEntry]) -> Vec<CtEntry> {
    all.iter().filter(|e| left.contains(e)).copied().collect()
}

/// RC16FC-07 (A2-2, R3-1, R3-2, R4-3): a default stop keeps the table, so UDP
/// flows seen while no proxy ran are translated by the kept rules. The UDP
/// conntrack reconcile is upstream `CleanStaleEntries` (v1.37.3
/// `pkg/proxy/conntrack/cleanup.go`) over the current state, run by every
/// applier's first commit: a flow to a UDP `ip:port` frontend survives only
/// when its reply source is a SERVING endpoint (a draining one included); a
/// NodePort with serving endpoints matches its port on ANY destination
/// (cleanup.go:112-122,149-155), so a flow to a withdrawn or never-local
/// address, and unrelated DNAT on that port, is deleted too. Narrower than
/// upstream (verifier `udp_overlap_clusterip_kept`): a `ClusterIP` frontend
/// that contains the backend keeps the flow, with no fall-through to that
/// NodePort check (cleanup.go:143-147; an external IP still falls through,
/// R4-2). TCP, SCTP and other UDP ports are never touched.
#[test]
fn rc16fc07_udp_reconcile_is_upstream_clean_stale_entries() {
    use std::sync::Arc;

    use rk_proxy_nft::{FakeConntrackCleaner, LocalRouteTable};

    let svcs = [
        r6_make_svc("dns", "10.96.95.1", "UDP", 53, 5353, 30_553, "None"),
        r6_make_svc("dns6", "fd00:96::1", "UDP", 53, 5353, 30_554, "None"),
        r6_make_svc("coll", "10.96.95.8", "UDP", 30_553, 30_553, 0, "None"),
        r6_make_svc("web", "10.96.95.2", "TCP", 80, 8080, 0, "None"),
    ];
    let (t, f) = (true, false);
    let cfg = ProxyConfig::for_node("node-a");
    let state = |new: bool| {
        // old: A and C ready, fd00:244::1; new: A draining (serving), B ready,
        // C terminating and no longer serving, fd00:244::2.
        let dns: &[(&str, bool, bool, bool)] = if new {
            &[
                ("10.244.31.1", f, t, t),
                ("10.244.31.2", t, t, f),
                ("10.244.31.3", f, f, t),
            ]
        } else {
            &[("10.244.31.1", t, t, f), ("10.244.31.3", t, t, f)]
        };
        let dns6 = if new { "fd00:244::2" } else { "fd00:244::1" };
        ProxyState::from_snapshots(
            &cfg,
            &svcs,
            &[
                rc16fc07_eps("dns", "UDP", 5353, dns),
                rc16fc07_eps("dns6", "UDP", 5353, &[(dns6, t, t, f)]),
                rc16fc07_eps("coll", "UDP", 30_553, &[("10.244.32.1", t, t, f)]),
                rc16fc07_eps("web", "TCP", 8080, &[("10.244.31.9", t, t, f)]),
            ],
        )
    };
    let (udp, tcp, sctp) = (17, 6, 132);
    let cl = ("10.244.40.5", 40_000);
    let ext = ("198.51.100.50", 5000);
    let vip_a = rc16fc07_flow(udp, cl, ("10.96.95.1", 53), ("10.244.31.1", 5353));
    let vip_b = rc16fc07_flow(
        udp,
        ("10.244.40.6", 1),
        ("10.96.95.1", 53),
        ("10.244.31.2", 5353),
    );
    let vip_c = rc16fc07_flow(
        udp,
        ("10.244.40.7", 1),
        ("10.96.95.1", 53),
        ("10.244.31.3", 5353),
    );
    // In coll's set, but not in dns's NodePort set on the same number:
    // upstream falls through to the NodePort check and deletes it; kept here.
    let coll = rc16fc07_flow(udp, cl, ("10.96.95.8", 30_553), ("10.244.32.1", 30_553));
    let unrelated = rc16fc07_flow(udp, cl, ("198.51.100.77", 30_553), ("10.0.0.5", 30_553));
    let other_port = rc16fc07_flow(udp, cl, ("198.51.100.77", 30_555), ("10.0.0.5", 30_555));
    let np_live = rc16fc07_flow(udp, ext, ("192.0.2.10", 30_553), ("10.244.31.1", 5353));
    let np_stale = rc16fc07_flow(udp, ext, ("192.0.2.10", 30_553), ("10.244.31.3", 5353));
    // A secondary node address withdrawn before the restart (R4-3).
    let np_withdrawn = rc16fc07_flow(udp, ext, ("192.0.2.99", 30_553), ("10.244.31.3", 5353));
    let np6_stale = rc16fc07_flow(
        udp,
        ("2001:db8::99", 7),
        ("2001:db8::10", 30_554),
        ("fd00:244::1", 5353),
    );
    let vip6 = rc16fc07_flow(
        udp,
        ("fd00:244::9", 7),
        ("fd00:96::1", 53),
        ("fd00:244::2", 5353),
    );
    let tcp_flow = rc16fc07_flow(tcp, cl, ("10.96.95.2", 80), ("10.244.31.3", 8080));
    let sctp_flow = rc16fc07_flow(sctp, cl, ("10.96.95.1", 53), ("10.244.31.3", 5353));
    let all = [
        vip_a,
        vip_b,
        vip_c,
        coll,
        unrelated,
        other_port,
        np_live,
        np_stale,
        np_withdrawn,
        np6_stale,
        vip6,
        tcp_flow,
        sctp_flow,
    ];
    let local = ["192.0.2.10", "2001:db8::10"]
        .map(|a| a.parse::<IpAddr>().unwrap())
        .to_vec();

    let b = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = |b: &Arc<FakeNftBackend>| {
        let local = local.clone();
        ProxyNftApplier::new(Arc::clone(b))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(local.clone()))
            .with_local_route_table_discoverer(|| Ok(LocalRouteTable::default()))
    };
    let mut first = applier(&b);
    first.sync_full(&state(false)).unwrap();
    assert_eq!(
        cleaner.reconciles().len(),
        2,
        "every applier reconciles once per family"
    );
    first.sync_full(&state(false)).unwrap();
    assert_eq!(cleaner.reconciles().len(), 2, "an unchanged state does not");
    drop(first); // default stop: the table stays

    for e in all {
        cleaner.insert_entry(e);
    }
    let mut next = adopt_live_marker(applier(&b), &b);
    next.sync_full(&state(true)).unwrap();
    assert!(!next.has_pending_udp_evictions());
    let kept = [
        vip_a, vip_b, coll, other_port, np_live, vip6, tcp_flow, sctp_flow,
    ];
    assert_eq!(
        rc16fc07_order(&all, &cleaner.entries()),
        rc16fc07_order(&all, &kept)
    );
    assert_eq!(cleaner.reconciles().len(), 4);
}

/// RC16FC-07-R4-1: the reconcile reruns whenever the committed UDP serving
/// state changes, on the same applier: a draining endpoint's flow kept at
/// adoption is deleted once the endpoint stops serving, and again once it
/// disappears, while B's flow survives.
#[test]
fn rc16fc07_udp_reconcile_reruns_when_serving_changes() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r6_make_svc("dns", "10.96.95.1", "UDP", 53, 5353, 0, "None")];
    let (t, f) = (true, false);
    let st = |eps: &[(&str, bool, bool, bool)]| {
        ProxyState::from_snapshots(&cfg, &svcs, &[rc16fc07_eps("dns", "UDP", 5353, eps)])
    };
    let a_ready = st(&[("10.244.31.1", t, t, f)]);
    let draining = st(&[("10.244.31.1", f, t, t), ("10.244.31.2", t, t, f)]);
    let not_serving = st(&[("10.244.31.1", f, f, t), ("10.244.31.2", t, t, f)]);
    let gone = st(&[("10.244.31.2", t, t, f)]);
    let to = |src: &str, be: &str| rc16fc07_flow(17, (src, 9), ("10.96.95.1", 53), (be, 5353));
    let (fa, fb) = (
        to("10.244.40.1", "10.244.31.1"),
        to("10.244.40.2", "10.244.31.2"),
    );

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = || {
        ProxyNftApplier::new(Arc::clone(&backend))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
    };
    let mut first = applier();
    first.sync_full(&a_ready).unwrap();
    drop(first);
    cleaner.insert_entry(fa); // through the kept table, while stopped

    let mut next = adopt_live_marker(applier(), &backend);
    next.sync_full(&draining).unwrap();
    cleaner.insert_entry(fb);
    assert_eq!(cleaner.entries(), vec![fa, fb], "A is draining but serving");

    next.apply_diff(&diff(&draining, &not_serving), &not_serving)
        .unwrap();
    assert_eq!(cleaner.entries(), vec![fb], "A stopped serving");

    next.apply_diff(&diff(&not_serving, &draining), &draining)
        .unwrap();
    cleaner.insert_entry(fa);
    next.apply_diff(&diff(&draining, &gone), &gone).unwrap();
    assert_eq!(cleaner.entries(), vec![fb], "A is gone");
    assert!(!next.has_pending_udp_evictions());
}

/// RC16FC-07-R5-2: the scoped evictions keep every flow to a SERVING endpoint
/// (upstream cleanup.go:74-86), on one applier, whatever the endpoint selection.
/// A UDP NodePort Service with an external IP has only A, ready when the kept
/// table is adopted; flows reach A through the `ClusterIP`, the external IP and
/// the NodePort. A starts draining while B is ready (A leaves the selected
/// routes): every flow to A survives both cleaner methods. A is then removed
/// while both cleaner methods fail (A's scoped evictions are deferred), and is
/// back as draining before the retry: the deferred evictions are dropped.
/// Once A stops serving, its flows are deleted; B's always survive.
#[test]
fn rc16fc07_scoped_evictions_keep_a_draining_endpoint_until_it_stops_serving() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let mut svc = r6_make_svc("dns", "10.96.95.5", "UDP", 53, 5353, 30_653, "None");
    svc.spec.external_ips = vec!["198.51.100.15".to_owned()];
    let svcs = [svc];
    let node_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let (t, f) = (true, false);
    let st = |eps: &[(&str, bool, bool, bool)]| {
        ProxyState::from_snapshots(&cfg, &svcs, &[rc16fc07_eps("dns", "UDP", 5353, eps)])
    };
    let (a, b) = ("10.244.35.1", "10.244.35.2");
    let a_ready = st(&[(a, t, t, f)]);
    let draining = st(&[(a, f, t, t), (b, t, t, f)]);
    let b_only = st(&[(b, t, t, f)]);
    let not_serving = st(&[(a, f, f, t), (b, t, t, f)]);
    let cl = ("10.244.40.5", 9);
    let flows = |be: &str| {
        [
            ("10.96.95.5", 53),
            ("198.51.100.15", 53),
            ("192.0.2.10", 30_653),
        ]
        .map(|dst| rc16fc07_flow(17, cl, dst, (be, 5353)))
    };
    let (fa, fb) = (flows(a), flows(b));
    let all: Vec<CtEntry> = fa.iter().chain(&fb).copied().collect();

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = || {
        ProxyNftApplier::new(Arc::clone(&backend))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(move |_| Ok(vec![node_ip]))
    };
    let mut first = applier();
    first.sync_full(&a_ready).unwrap();
    drop(first);
    for e in fa {
        cleaner.insert_entry(e); // through the kept table, while stopped
    }
    let mut next = adopt_live_marker(applier(), &backend);
    next.sync_full(&a_ready).unwrap();
    for e in fb {
        cleaner.insert_entry(e);
    }

    next.apply_diff(&diff(&a_ready, &draining), &draining)
        .unwrap();
    let a_ip: IpAddr = a.parse().unwrap();
    assert!(
        cleaner.evicted().iter().all(|t| t.backend_ip != a_ip),
        "no scoped eviction targets draining A: {:?}",
        cleaner.evicted()
    );
    assert_eq!(rc16fc07_order(&all, &cleaner.entries()), all, "A drains");

    let fail = || NftError::new(NftErrorKind::Io, "conntrack", "injected");
    cleaner.inject_error(fail());
    cleaner.inject_reconcile_error(fail());
    cleaner.inject_revalidate_error(fail());
    let err = next
        .apply_diff(&diff(&draining, &b_only), &b_only)
        .expect_err("every cleaner method fails");
    assert!(err.nft_committed(), "{err}");
    assert!(next.has_pending_udp_evictions());
    // The first scoped batch and the reconcile failed; later batches may have
    // deleted some A flows already (A was gone then). The deferred ones stay.
    let deferred = cleaner.entries();
    assert!(
        fa.iter().any(|e| deferred.contains(e)),
        "an A flow is still deferred: {deferred:?}"
    );
    next.apply_diff(&diff(&b_only, &draining), &draining)
        .unwrap();
    assert!(!next.has_pending_udp_evictions());
    assert_eq!(
        cleaner.entries(),
        deferred,
        "A serves again before the retry"
    );

    next.apply_diff(&diff(&draining, &not_serving), &not_serving)
        .unwrap();
    assert_eq!(
        cleaner.entries(),
        fb.to_vec(),
        "A stopped serving; B's survive"
    );
}

/// RC16FC-07-R4-2: the reconcile judges a frontend by the Service the
/// dataplane dispatches it to, and an `ip:port` frontend that contains the
/// backend still falls through to the NodePort check (upstream
/// cleanup.go:143-155; only a `ClusterIP`'s verdict is final). A selectorless Service whose external IP X is a node
/// address has only a serving-but-not-ready A on UDP 30553 (a reject-only
/// frontend); another Service's NodePort 30553 moved from A to B. A flow to
/// X:30553 that the NodePort translated to A is deleted. Two Services claim
/// one external IP and port: the flow to the owner's backend survives, the
/// other's is deleted.
#[test]
fn rc16fc07_udp_reconcile_follows_dispatch_ownership_and_falls_through() {
    use std::sync::Arc;

    use rk_proxy_nft::{FakeConntrackCleaner, LocalRouteTable};

    let (t, f) = (true, false);
    let cfg = ProxyConfig::for_node("node-a");
    let with_ext = |mut svc: Service, ip: &str| {
        svc.spec.external_ips = vec![ip.to_owned()];
        svc
    };
    let svcs = [
        with_ext(
            r6_make_svc("ext", "10.96.96.1", "UDP", 30_553, 5353, 0, "None"),
            "192.0.2.10",
        ),
        r6_make_svc("np", "10.96.96.2", "UDP", 53, 5353, 30_553, "None"),
        with_ext(
            r6_make_svc("dup1", "10.96.96.3", "UDP", 53, 5353, 0, "None"),
            "198.51.100.9",
        ),
        with_ext(
            r6_make_svc("dup2", "10.96.96.4", "UDP", 53, 5353, 0, "None"),
            "198.51.100.9",
        ),
    ];
    let state = ProxyState::from_snapshots(
        &cfg,
        &svcs,
        &[
            rc16fc07_eps("ext", "UDP", 5353, &[("10.244.31.1", f, t, f)]),
            rc16fc07_eps("np", "UDP", 5353, &[("10.244.31.2", t, t, f)]),
            rc16fc07_eps("dup1", "UDP", 5353, &[("10.244.33.1", t, t, f)]),
            rc16fc07_eps("dup2", "UDP", 5353, &[("10.244.33.2", t, t, f)]),
        ],
    );
    let cl = ("198.51.100.50", 5000);
    let via_np = rc16fc07_flow(17, cl, ("192.0.2.10", 30_553), ("10.244.31.1", 5353));
    let via_np_b = rc16fc07_flow(17, cl, ("192.0.2.10", 30_553), ("10.244.31.2", 5353));
    let owner = rc16fc07_flow(17, cl, ("198.51.100.9", 53), ("10.244.33.1", 5353));
    let loser = rc16fc07_flow(17, cl, ("198.51.100.9", 53), ("10.244.33.2", 5353));
    let all = [via_np, via_np_b, owner, loser];

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    for e in all {
        cleaner.insert_entry(e);
    }
    let mut applier = ProxyNftApplier::new(Arc::clone(&backend))
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec!["192.0.2.10".parse::<IpAddr>().unwrap()]))
        .with_local_route_table_discoverer(|| Ok(LocalRouteTable::default()));
    applier.sync_full(&state).unwrap();
    // `via_np_b` is deleted too: X:30553 is `ext`'s frontend, whose set lacks
    // B (upstream cleanup.go:143-146 matches the frontend before the NodePort).
    assert_eq!(rc16fc07_order(&all, &cleaner.entries()), vec![owner]);
}

/// RC16FC-07-R4-4: a proxy re-enabled over a RETIRED table (enabled, stopped
/// with a new flow, started with the proxy disabled, then enabled again with
/// the endpoint moved A -> B) creates a fresh table and still reconciles on its
/// first commit, deleting the flow to A.
#[test]
fn rc16fc07_reenabled_proxy_reconciles_flows_a_retired_table_left() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r6_make_svc("dns", "10.96.95.1", "UDP", 53, 5353, 0, "None")];
    let st = |ip: &str| {
        ProxyState::from_snapshots(&cfg, &svcs, &[r6_make_eps("dns", "UDP", 5353, &[ip])])
    };
    let to = |be: &str| rc16fc07_flow(17, ("10.244.40.1", 9), ("10.96.95.1", 53), (be, 5353));

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = || {
        ProxyNftApplier::new(Arc::clone(&backend))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
    };
    let mut first = applier();
    first.sync_full(&st("10.244.31.1")).unwrap();
    drop(first); // default stop keeps the table
    cleaner.insert_entry(to("10.244.31.1"));
    // The proxy-disabled start retires the table; the flow outlives it.
    backend.simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);

    let mut enabled = applier();
    enabled.sync_full(&st("10.244.31.2")).unwrap();
    assert!(enabled.owns_programmed_table(), "a fresh table");
    assert!(cleaner.entries().is_empty(), "the flow to A is deleted");
}

/// RC16FC-07-R3-3: a failed reconcile stays owed and every retry judges flows
/// by the LAST committed state: B is committed, the reconcile fails, C is
/// added (it fails again) and new flows reach C; the successful retry keeps
/// the C and B flows and deletes only the A flow.
#[test]
fn rc16fc07_failed_udp_reconcile_retries_against_the_latest_state() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r6_make_svc("dns", "10.96.95.1", "UDP", 53, 5353, 0, "None")];
    let st = |ips: &[&str]| {
        ProxyState::from_snapshots(&cfg, &svcs, &[r6_make_eps("dns", "UDP", 5353, ips)])
    };
    let (a, b_only, b_c) = (
        st(&["10.244.31.1"]),
        st(&["10.244.31.2"]),
        st(&["10.244.31.2", "10.244.31.3"]),
    );
    let to = |src: &str, be: &str| rc16fc07_flow(17, (src, 9), ("10.96.95.1", 53), (be, 5353));
    let (fa, fb, fc) = (
        to("10.244.40.1", "10.244.31.1"),
        to("10.244.40.2", "10.244.31.2"),
        to("10.244.40.3", "10.244.31.3"),
    );
    let dump_failed = || NftError::new(NftErrorKind::Io, "ct", "dump failed");

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = || {
        ProxyNftApplier::new(Arc::clone(&backend))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
    };
    let mut first = applier();
    first.sync_full(&a).unwrap();
    drop(first);
    cleaner.insert_entry(fa);
    cleaner.insert_entry(fb);
    let done = cleaner.reconciles().len();

    let mut next = adopt_live_marker(applier(), &backend);
    cleaner.inject_reconcile_error(dump_failed());
    cleaner.inject_revalidate_error(dump_failed());
    let err = next.sync_full(&b_only).unwrap_err();
    assert!(err.nft_committed(), "the cutover itself committed: {err}");
    assert!(next.has_pending_udp_evictions(), "the reconcile stays owed");

    cleaner.inject_reconcile_error(dump_failed());
    cleaner.inject_revalidate_error(dump_failed());
    let err = next.apply_diff(&diff(&b_only, &b_c), &b_c).unwrap_err();
    assert!(err.nft_committed(), "C is live: {err}");
    assert!(next.has_pending_udp_evictions());
    cleaner.insert_entry(fc); // a new session to C
    assert_eq!(cleaner.entries(), vec![fa, fb, fc], "nothing deleted yet");

    next.apply_diff(&diff(&b_c, &b_c), &b_c).unwrap();
    assert!(!next.has_pending_udp_evictions());
    assert_eq!(cleaner.entries(), vec![fb, fc]);
    assert_eq!(cleaner.reconciles().len(), done + 1);
}

/// RC16FC-07-R5-1: an apply that fails before anything is sent keeps the last
/// committed state for the owed reconcile. B is committed over A's kept flow
/// and the reconcile fails; the apply towards B+C fails at its first owner
/// probe (transient I/O, nothing sent, no full resync due); C is gone again
/// before the retry, so the controller's diff is empty: the retry still
/// deletes the A flow and keeps B's.
#[test]
fn rc16fc07_definite_apply_failure_keeps_the_owed_udp_reconcile() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r6_make_svc("dns", "10.96.95.6", "UDP", 53, 5353, 0, "None")];
    let st = |ips: &[&str]| {
        ProxyState::from_snapshots(&cfg, &svcs, &[r6_make_eps("dns", "UDP", 5353, ips)])
    };
    let (a, b_only, b_c) = (
        st(&["10.244.36.1"]),
        st(&["10.244.36.2"]),
        st(&["10.244.36.2", "10.244.36.3"]),
    );
    let to = |src: &str, be: &str| rc16fc07_flow(17, (src, 9), ("10.96.95.6", 53), (be, 5353));
    let (fa, fb) = (
        to("10.244.40.1", "10.244.36.1"),
        to("10.244.40.2", "10.244.36.2"),
    );
    let io = |what: &str| NftError::new(NftErrorKind::Io, what, "injected");

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let applier = || {
        ProxyNftApplier::new(Arc::clone(&backend))
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone())
    };
    let mut first = applier();
    first.sync_full(&a).unwrap();
    drop(first);
    cleaner.insert_entry(fa);
    cleaner.insert_entry(fb);

    let mut next = adopt_live_marker(applier(), &backend);
    cleaner.inject_reconcile_error(io("ct dump"));
    cleaner.inject_revalidate_error(io("ct dump"));
    let err = next.sync_full(&b_only).unwrap_err();
    assert!(err.nft_committed(), "B is live: {err}");

    backend.inject_probe_error(io("probe owned table"));
    let err = next
        .apply_diff(&diff(&b_only, &b_c), &b_c)
        .expect_err("the first owner probe fails");
    assert!(!err.nft_committed(), "nothing was sent: {err}");
    assert!(!next.needs_full_resync(), "a definite failure");
    assert!(next.has_pending_udp_evictions(), "the reconcile stays owed");
    assert_eq!(cleaner.entries(), vec![fa, fb]);

    next.apply_diff(&diff(&b_only, &b_only), &b_only).unwrap();
    assert_eq!(cleaner.entries(), vec![fb], "the A flow is deleted");
    assert!(!next.has_pending_udp_evictions());
}

/// RC16FC-07-R5-3: the reconcile runs on upstream's triggers only (a sync whose
/// UDP serving endpoints changed, v1.37.3 nftables/proxier.go:1916-1919 and
/// endpointschangetracker.go:212-229, plus every applier's first apply). After
/// the first reconcile a translated NodePort flow reaches a backend no longer
/// serving, and a session reaches D through another Service's `ClusterIP` on the
/// NodePort number 30553. Adding a selectorless UDP Service without endpoints (a
/// new empty frontend) is no trigger: both survive. An endpoint change of the
/// NodePort Service is one: the NodePort flow is deleted; the `ClusterIP`
/// session keeps its serving backend (verifier `udp_overlap_clusterip_kept`: a
/// `ClusterIP`'s verdict is final, unlike upstream's fall-through to the
/// port-only NodePort check at cleanup.go:143-147).
#[test]
fn rc16fc07_udp_reconcile_runs_only_on_upstream_triggers() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let np = r6_make_svc("np", "10.96.95.7", "UDP", 53, 5353, 30_553, "None");
    let other = r6_make_svc("other", "10.96.95.8", "UDP", 30_553, 5353, 0, "None");
    let empty = r6_make_svc("empty", "10.96.95.9", "UDP", 53, 5353, 0, "None");
    let st = |svcs: &[Service], np_ips: &[&str]| {
        ProxyState::from_snapshots(
            &cfg,
            svcs,
            &[
                r6_make_eps("np", "UDP", 5353, np_ips),
                r6_make_eps("other", "UDP", 5353, &["10.244.37.4"]),
            ],
        )
    };
    let base = st(&[np.clone(), other.clone()], &["10.244.37.2"]);
    let with_empty = st(&[np.clone(), other.clone(), empty], &["10.244.37.2"]);
    let scaled = st(&[np, other], &["10.244.37.2", "10.244.37.3"]);
    let session = rc16fc07_flow(
        17,
        ("10.244.40.7", 9),
        ("10.96.95.8", 30_553),
        ("10.244.37.4", 5353),
    );
    let np_stale = rc16fc07_flow(
        17,
        ("198.51.100.50", 9),
        ("192.0.2.10", 30_553),
        ("10.244.37.9", 5353),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
        .with_node_port_addr_discoverer(|_| Ok(vec!["192.0.2.10".parse::<IpAddr>().unwrap()]));
    applier.sync_full(&base).unwrap();
    assert_eq!(cleaner.reconciles().len(), 1, "the first apply reconciles");
    cleaner.insert_entry(session);
    cleaner.insert_entry(np_stale);

    applier
        .apply_diff(&diff(&base, &with_empty), &with_empty)
        .unwrap();
    assert_eq!(cleaner.reconciles().len(), 1, "a Service-only change");
    assert_eq!(cleaner.entries(), vec![session, np_stale], "both survive");

    applier
        .apply_diff(&diff(&with_empty, &scaled), &scaled)
        .unwrap();
    assert_eq!(cleaner.reconciles().len(), 2, "an endpoint change");
    assert_eq!(
        cleaner.entries(),
        vec![session],
        "the NodePort flow goes; the ClusterIP session on the NodePort number stays"
    );
}

/// RC16FC-07 (verifier `udp_withdrawn_restored`): withdrawing a UDP Service's
/// only endpoint (the Service becomes reject-only) deletes its flows at once;
/// restored, a new flow to it is kept. RC16FC-07 rollback: a flow with a NULL
/// NAT binding to the frontend (`reply` src = the `ClusterIP`, made while no
/// table translated it) is deleted by the next sweep.
#[test]
fn rc16fc07_withdrawn_endpoint_loses_its_udp_flows() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r6_make_svc(
        "wd",
        "10.96.95.10",
        "UDP",
        5353,
        5353,
        0,
        "None",
    )];
    let st = |ips: &[&str]| {
        ProxyState::from_snapshots(&cfg, &svcs, &[r6_make_eps("wd", "UDP", 5353, ips)])
    };
    let (up, withdrawn) = (st(&["10.244.38.1"]), st(&[]));
    let cl = ("10.244.40.8", 40_060);
    let flow = rc16fc07_flow(17, cl, ("10.96.95.10", 5353), ("10.244.38.1", 5353));
    let null_nat = rc16fc07_flow(17, cl, ("10.96.95.10", 5353), ("10.96.95.10", 5353));

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&up).unwrap();
    cleaner.insert_entry(flow);
    applier
        .apply_diff(&diff(&up, &withdrawn), &withdrawn)
        .unwrap();
    assert!(
        cleaner.entries().is_empty(),
        "withdrawn: the flow is deleted"
    );
    assert!(!applier.has_pending_udp_evictions());

    cleaner.insert_entry(null_nat);
    applier.apply_diff(&diff(&withdrawn, &up), &up).unwrap();
    assert!(
        cleaner.entries().is_empty(),
        "restored: the NULL-NAT entry goes"
    );
    cleaner.insert_entry(flow);
    applier.apply_diff(&diff(&up, &up), &up).unwrap();
    assert_eq!(
        cleaner.entries(),
        vec![flow],
        "a flow to the restored endpoint stays"
    );
}

/// RC16FC-07-R4-5: `rustkube uninstall` reads the UDP frontends of the kept
/// table before deleting it ([`rk_proxy_nft::kept_table_udp_frontends`]) and
/// then deletes every UDP conntrack entry the table translated: flows to any
/// UDP Service `ip:port` (served, reject-only, both families) and translated
/// flows to a UDP NodePort at a local destination. A host listener on the
/// NodePort number (not translated), R5-3: another system's DNAT to a remote
/// address on that port (not a local destination), TCP and other UDP ports
/// survive; an absent table finds nothing.
#[test]
fn rc16fc07_uninstall_flushes_the_udp_flows_a_kept_table_translated() {
    use std::sync::Arc;

    use rk_proxy_model::IpCidr;
    use rk_proxy_nft::{
        ConntrackCleaner, FakeConntrackCleaner, LocalRouteTable, kept_table_udp_frontends,
    };

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [
        r6_make_svc("dns", "10.96.95.1", "UDP", 53, 5353, 30_553, "None"),
        r6_make_svc("dns6", "fd00:96::1", "UDP", 53, 5353, 0, "None"),
        r6_make_svc("idle", "10.96.95.3", "UDP", 54, 5353, 0, "None"),
        r6_make_svc("web", "10.96.95.2", "TCP", 80, 8080, 0, "None"),
    ];
    let st = |a: &str| {
        ProxyState::from_snapshots(
            &cfg,
            &svcs,
            &[
                r6_make_eps("dns", "UDP", 5353, &[a]),
                rc16fc07_eps("dns6", "UDP", 5353, &[("fd00:244::1", true, true, false)]),
                r6_make_eps("web", "TCP", 8080, &["10.244.31.9"]),
            ],
        )
    };
    let backend = Arc::new(FakeNftBackend::new());
    let local: Vec<IpCidr> = ["192.0.2.10/32", "127.0.0.0/8"]
        .iter()
        .filter_map(|c| IpCidr::parse(c).ok())
        .collect();
    assert_eq!(local.len(), 2);
    assert!(
        kept_table_udp_frontends(&*backend, RUSTKUBE_TABLE, &local)
            .unwrap()
            .is_empty(),
        "no table"
    );
    let mut applier = ProxyNftApplier::new(Arc::clone(&backend))
        .unwrap()
        .with_node_port_addr_discoverer(|_| Ok(vec!["192.0.2.10".parse::<IpAddr>().unwrap()]))
        .with_local_route_table_discoverer(|| Ok(LocalRouteTable::default()));
    applier.sync_full(&st("10.244.31.1")).unwrap();
    applier.sync_full(&st("10.244.31.2")).unwrap(); // a later generation
    drop(applier); // default stop: the table stays

    let frontends = kept_table_udp_frontends(&*backend, RUSTKUBE_TABLE, &local).unwrap();
    let cl = ("10.244.40.5", 40_000);
    let ext = ("198.51.100.50", 5000);
    let vip = rc16fc07_flow(17, cl, ("10.96.95.1", 53), ("10.244.31.2", 5353));
    let vip6 = rc16fc07_flow(
        17,
        ("fd00:244::9", 7),
        ("fd00:96::1", 53),
        ("fd00:244::1", 5353),
    );
    let idle = rc16fc07_flow(17, cl, ("10.96.95.3", 54), ("10.244.31.1", 5353));
    let np = rc16fc07_flow(17, ext, ("192.0.2.10", 30_553), ("10.244.31.2", 5353));
    let np_host = rc16fc07_flow(17, ext, ("192.0.2.10", 30_553), ("192.0.2.10", 30_553));
    let remote = rc16fc07_flow(17, cl, ("203.0.113.7", 30_553), ("203.0.113.8", 53));
    let tcp = rc16fc07_flow(6, cl, ("10.96.95.2", 80), ("10.244.31.9", 8080));
    let other = rc16fc07_flow(17, cl, ("10.96.95.1", 5353), ("10.244.31.2", 5353));
    let all = [vip, vip6, idle, np, np_host, remote, tcp, other];
    let mut cleaner = FakeConntrackCleaner::new();
    for e in all {
        cleaner.insert_entry(e);
    }
    backend.simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
    assert_eq!(cleaner.reconcile_udp(&frontends).unwrap(), 4);
    assert_eq!(
        rc16fc07_order(&all, &cleaner.entries()),
        vec![np_host, remote, tcp, other]
    );
}

/// RC16FC-07-R6: a UDP Service `name` (`ClusterIP` `vip`, port 53 -> 5353,
/// NodePort `node_port` when non-zero); with `lb`, a LoadBalancer at that
/// ingress IP admitting `ranges` (empty: any source).
fn r7_svc(name: &str, vip: &str, node_port: i32, lb: Option<(&str, &[&str])>) -> Service {
    use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};

    let mut svc = r6_make_svc(name, vip, "UDP", 53, 5353, node_port, "None");
    if let Some((ip, ranges)) = lb {
        svc.spec.type_ = "LoadBalancer".to_owned();
        svc.spec.load_balancer_source_ranges = ranges.iter().map(|r| (*r).to_owned()).collect();
        svc.status = ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: ip.to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        };
    }
    svc
}

/// RC16FC-07-R6: one Service's `(ip, (ready, serving, terminating))` endpoints.
type R7Eps<'a> = &'a [(&'a str, (bool, bool, bool))];

/// RC16FC-07-R6: `(ip, ready, serving, terminating)` endpoints, all ready ...
const R7_READY: (bool, bool, bool) = (true, true, false);
/// ... or draining (terminating but still serving).
const R7_DRAINING: (bool, bool, bool) = (false, true, true);

fn r7_state(cfg: &ProxyConfig, svcs: &[Service], eps: &[(&str, R7Eps<'_>)]) -> ProxyState {
    let slices: Vec<EndpointSlice> = eps
        .iter()
        .map(|(svc, list)| {
            let flat: Vec<(&str, bool, bool, bool)> = list
                .iter()
                .map(|&(ip, (ready, serving, terminating))| (ip, ready, serving, terminating))
                .collect();
            rc16fc07_eps(svc, "UDP", 5353, &flat)
        })
        .collect();
    ProxyState::from_snapshots(cfg, svcs, &slices)
}

/// RC16FC-07-R6-1: on one running applier with live entries, A is ready,
/// then drains while B is ready (both keep their flows, R5-2), then both are
/// removed: every flow to the ClusterIP and to the NodePort goes, A's
/// included, though the global sweep omits the now-empty NodePort and no
/// selection history ever held the drained A.
#[test]
fn r7_drained_then_removed_endpoints_lose_every_flow() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r7_svc("dr", "10.96.97.1", 30_701, None)];
    let (a, b) = ("10.244.71.1", "10.244.71.2");
    let ready = r7_state(&cfg, &svcs, &[("dr", &[(a, R7_READY)])]);
    let drained = r7_state(&cfg, &svcs, &[("dr", &[(a, R7_DRAINING), (b, R7_READY)])]);
    let removed = r7_state(&cfg, &svcs, &[("dr", &[])]);
    let cl = ("10.244.40.9", 4000);
    let ext = ("198.51.100.60", 4001);
    let vip_a = rc16fc07_flow(17, cl, ("10.96.97.1", 53), (a, 5353));
    let np_a = rc16fc07_flow(17, ext, ("192.0.2.10", 30_701), (a, 5353));
    let vip_b = rc16fc07_flow(17, ("10.244.40.10", 4000), ("10.96.97.1", 53), (b, 5353));
    let np_b = rc16fc07_flow(
        17,
        ("198.51.100.61", 4001),
        ("192.0.2.10", 30_701),
        (b, 5353),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&ready).unwrap();
    cleaner.insert_entry(vip_a);
    cleaner.insert_entry(np_a);
    applier
        .apply_diff(&diff(&ready, &drained), &drained)
        .unwrap();
    assert_eq!(
        cleaner.entries(),
        vec![vip_a, np_a],
        "draining A keeps its flows"
    );
    cleaner.insert_entry(vip_b);
    cleaner.insert_entry(np_b);

    applier
        .apply_diff(&diff(&drained, &removed), &removed)
        .unwrap();
    assert!(cleaner.entries().is_empty(), "{:?}", cleaner.entries());
    assert_eq!(applier.pending_udp_eviction_count(), 0);
}

/// RC16FC-07-R6-1: deleting the Service after A drained removes A's flows on
/// every frontend it had.
#[test]
fn r7_service_deleted_after_a_drain_loses_every_flow() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [r7_svc(
        "del",
        "10.96.97.2",
        30_702,
        Some(("198.51.100.202", &[])),
    )];
    let (a, b) = ("10.244.72.1", "10.244.72.2");
    let ready = r7_state(&cfg, &svcs, &[("del", &[(a, R7_READY)])]);
    let drained = r7_state(&cfg, &svcs, &[("del", &[(a, R7_DRAINING), (b, R7_READY)])]);
    let deleted = r7_state(&cfg, &[], &[]);
    let flows = [
        rc16fc07_flow(17, ("10.244.40.9", 4000), ("10.96.97.2", 53), (a, 5353)),
        rc16fc07_flow(
            17,
            ("198.51.100.60", 4001),
            ("192.0.2.10", 30_702),
            (a, 5353),
        ),
        rc16fc07_flow(
            17,
            ("198.51.100.62", 4002),
            ("198.51.100.202", 53),
            (a, 5353),
        ),
    ];

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&ready).unwrap();
    for f in flows {
        cleaner.insert_entry(f);
    }
    applier
        .apply_diff(&diff(&ready, &drained), &drained)
        .unwrap();
    assert_eq!(
        cleaner.entries(),
        flows.to_vec(),
        "draining A keeps its flows"
    );
    applier
        .apply_diff(&diff(&drained, &deleted), &deleted)
        .unwrap();
    assert!(cleaner.entries().is_empty(), "{:?}", cleaner.entries());
}

/// RC16FC-07-R6-1: narrowing `loadBalancerSourceRanges` in a commit of its
/// own after A drained deletes every LoadBalancer flow from an excluded
/// source, the drained A's included; an admitted source, and the
/// `ClusterIP` (no ranges), keep theirs.
#[test]
fn r7_source_range_narrowing_after_a_drain_deletes_excluded_flows() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let lb = "198.51.100.203";
    let open = [r7_svc("nar", "10.96.97.3", 0, Some((lb, &[])))];
    let narrow = [r7_svc(
        "nar",
        "10.96.97.3",
        0,
        Some((lb, &["203.0.113.0/24"])),
    )];
    let (a, b) = ("10.244.73.1", "10.244.73.2");
    let ready = r7_state(&cfg, &open, &[("nar", &[(a, R7_READY)])]);
    let drained_eps: R7Eps<'_> = &[(a, R7_DRAINING), (b, R7_READY)];
    let drained = r7_state(&cfg, &open, &[("nar", drained_eps)]);
    let narrowed = r7_state(&cfg, &narrow, &[("nar", drained_eps)]);
    let excluded_a = rc16fc07_flow(17, ("198.51.100.70", 4000), (lb, 53), (a, 5353));
    let excluded_b = rc16fc07_flow(17, ("198.51.100.71", 4000), (lb, 53), (b, 5353));
    let admitted_a = rc16fc07_flow(17, ("203.0.113.5", 4000), (lb, 53), (a, 5353));
    let cluster_a = rc16fc07_flow(17, ("198.51.100.72", 4000), ("10.96.97.3", 53), (a, 5353));

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&ready).unwrap();
    for f in [excluded_a, admitted_a, cluster_a] {
        cleaner.insert_entry(f);
    }
    applier
        .apply_diff(&diff(&ready, &drained), &drained)
        .unwrap();
    cleaner.insert_entry(excluded_b);
    assert_eq!(cleaner.entries().len(), 4, "draining A keeps its flows");
    applier
        .apply_diff(&diff(&drained, &narrowed), &narrowed)
        .unwrap();
    assert_eq!(cleaner.entries(), vec![admitted_a, cluster_a]);
}

/// RC16FC-07-R6-1: a real scoped failure. Removing the drained A and B fails
/// the revalidation: the apply reports it (committed), the obligation stays
/// (`pending_udp_eviction_count() > 0`, not just the global sweep) and the
/// NodePort flows, which only the revalidation can judge (the global sweep
/// omits an empty NodePort), survive it; an unrelated Service's flow too.
/// The retry deletes the stale flows and keeps the survivor.
#[test]
fn r7_failed_revalidation_stays_owed_and_its_retry_deletes_the_stale_flows() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [
        r7_svc("fail", "10.96.97.4", 30_704, None),
        r7_svc("keep", "10.96.97.5", 0, None),
    ];
    let (a, b, k) = ("10.244.74.1", "10.244.74.2", "10.244.74.9");
    let keep: (&str, R7Eps<'_>) = ("keep", &[(k, R7_READY)]);
    let ready = r7_state(&cfg, &svcs, &[("fail", &[(a, R7_READY)]), keep]);
    let drained = r7_state(
        &cfg,
        &svcs,
        &[("fail", &[(a, R7_DRAINING), (b, R7_READY)]), keep],
    );
    let removed = r7_state(&cfg, &svcs, &[("fail", &[]), keep]);
    let np_a = rc16fc07_flow(
        17,
        ("198.51.100.60", 4001),
        ("192.0.2.10", 30_704),
        (a, 5353),
    );
    let np_b = rc16fc07_flow(
        17,
        ("198.51.100.61", 4001),
        ("192.0.2.10", 30_704),
        (b, 5353),
    );
    let survivor = rc16fc07_flow(17, ("10.244.40.11", 4000), ("10.96.97.5", 53), (k, 5353));

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&ready).unwrap();
    applier
        .apply_diff(&diff(&ready, &drained), &drained)
        .unwrap();
    for f in [np_a, np_b, survivor] {
        cleaner.insert_entry(f);
    }
    cleaner.inject_revalidate_error(NftError::new(NftErrorKind::Io, "ctnetlink", "injected"));
    let err = applier
        .apply_diff(&diff(&drained, &removed), &removed)
        .expect_err("the failed revalidation is reported");
    assert!(err.nft_committed());
    assert!(
        applier.pending_udp_eviction_count() > 0,
        "the obligation stays"
    );
    assert_eq!(
        cleaner.entries(),
        vec![np_a, np_b, survivor],
        "nothing judged yet"
    );

    let revalidations = cleaner.revalidations().len();
    applier
        .apply_diff(&diff(&removed, &removed), &removed)
        .unwrap();
    assert_eq!(cleaner.revalidations().len(), revalidations + 1, "retried");
    assert_eq!(
        cleaner.entries(),
        vec![survivor],
        "stale gone, survivor kept"
    );
    assert_eq!(applier.pending_udp_eviction_count(), 0);
    assert!(!applier.has_pending_udp_evictions());
}

/// RC16FC-07-R6-2: a Service-only edit of a populated UDP Service (a new
/// port number, same name, target and EndpointSlice) is no EndpointSlice
/// trigger: no global sweep runs, so another system's same-port DNAT
/// (remote destination, never a RustKube backend) on a live NodePort's
/// number survives; the revalidation still deletes the flow to the old
/// `ClusterIP` port, which no longer exists.
#[test]
fn r7_service_port_only_edit_keeps_an_unrelated_same_port_dnat() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let np = r7_svc("np", "10.96.97.6", 30_553, None);
    let other = r7_svc("other", "10.96.97.7", 0, None);
    let mut moved = other.clone();
    moved.spec.ports[0].port = 54;
    let eps: &[(&str, R7Eps<'_>)] = &[
        ("np", &[("10.244.75.1", R7_READY)]),
        ("other", &[("10.244.75.4", R7_READY)]),
    ];
    let before = r7_state(&cfg, &[np.clone(), other], eps);
    let after = r7_state(&cfg, &[np, moved], eps);
    let unrelated = rc16fc07_flow(
        17,
        ("10.244.40.5", 40_000),
        ("198.51.100.77", 30_553),
        ("10.0.0.5", 30_553),
    );
    let old_port = rc16fc07_flow(
        17,
        ("10.244.40.6", 4000),
        ("10.96.97.7", 53),
        ("10.244.75.4", 5353),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&before).unwrap();
    let sweeps = cleaner.reconciles().len();
    cleaner.insert_entry(unrelated);
    cleaner.insert_entry(old_port);
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    assert_eq!(
        cleaner.reconciles().len(),
        sweeps,
        "no EndpointSlice trigger"
    );
    assert_eq!(cleaner.entries(), vec![unrelated]);
}

/// RC16FC-07-R6-2: an IPv6-only endpoint change triggers the IPv6 sweep
/// only: another system's IPv4 same-port DNAT on a live IPv4 NodePort's
/// number survives.
#[test]
fn r7_ipv6_only_endpoint_change_sweeps_ipv6_only() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [
        r7_svc("np4", "10.96.97.8", 30_553, None),
        r7_svc("dns6", "fd00:96::7", 0, None),
    ];
    let state = |v6: &str| {
        r7_state(
            &cfg,
            &svcs,
            &[
                ("np4", &[("10.244.76.1", R7_READY)]),
                ("dns6", &[(v6, R7_READY)]),
            ],
        )
    };
    let (before, after) = (state("fd00:244::71"), state("fd00:244::72"));
    let unrelated = rc16fc07_flow(
        17,
        ("10.244.40.5", 40_000),
        ("198.51.100.77", 30_553),
        ("10.0.0.5", 30_553),
    );
    let stale6 = rc16fc07_flow(
        17,
        ("fd00:244::9", 7),
        ("fd00:96::7", 53),
        ("fd00:244::71", 5353),
    );

    let cleaner = FakeConntrackCleaner::new();
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone());
    applier.sync_full(&before).unwrap();
    let sweeps = cleaner.reconciles().len();
    cleaner.insert_entry(unrelated);
    cleaner.insert_entry(stale6);
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    let new_sweeps = cleaner.reconciles();
    let new_sweeps = new_sweeps.get(sweeps..).unwrap_or_default();
    assert_eq!(new_sweeps.len(), 1, "one sweep");
    assert!(
        new_sweeps
            .iter()
            .all(|f| f.has_family(true) && !f.has_family(false))
    );
    assert_eq!(cleaner.entries(), vec![unrelated]);
}

/// RC16FC-07-R6-3: a flow from 198.51.100.10 starts through the kept table
/// while the worker is stopped; the LoadBalancer is narrowed to
/// 203.0.113.0/24 before the restarted applier adopts the table, backend A
/// unchanged. Its first reconciliation deletes the excluded source's flow
/// and keeps the admitted source's and the `ClusterIP` one. When that first
/// dump fails the obligation stays and the next apply deletes it.
#[test]
fn r7_adoption_validates_source_ranges_narrowed_during_downtime() {
    use std::sync::Arc;

    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let lb = "198.51.100.204";
    let a = "10.244.77.1";
    let eps: &[(&str, R7Eps<'_>)] = &[("adopt", &[(a, R7_READY)])];
    let open = r7_state(
        &cfg,
        &[r7_svc("adopt", "10.96.97.9", 0, Some((lb, &[])))],
        eps,
    );
    let narrow = r7_state(
        &cfg,
        &[r7_svc(
            "adopt",
            "10.96.97.9",
            0,
            Some((lb, &["203.0.113.0/24"])),
        )],
        eps,
    );
    let excluded = rc16fc07_flow(17, ("198.51.100.10", 4000), (lb, 53), (a, 5353));
    let admitted = rc16fc07_flow(17, ("203.0.113.10", 4000), (lb, 53), (a, 5353));
    let cluster = rc16fc07_flow(17, ("198.51.100.10", 4001), ("10.96.97.9", 53), (a, 5353));

    for fail_first_dump in [false, true] {
        let b = Arc::new(FakeNftBackend::new());
        let cleaner = FakeConntrackCleaner::new();
        let applier = |b: &Arc<FakeNftBackend>| {
            ProxyNftApplier::new(Arc::clone(b))
                .unwrap()
                .with_conntrack_cleaner(cleaner.clone())
        };
        let mut first = applier(&b);
        first.sync_full(&open).unwrap();
        drop(first); // the worker stops: the table stays
        for f in [excluded, admitted, cluster] {
            cleaner.insert_entry(f);
        }

        let mut next = adopt_live_marker(applier(&b), &b);
        if fail_first_dump {
            cleaner.inject_revalidate_error(NftError::new(
                NftErrorKind::Io,
                "ctnetlink",
                "injected",
            ));
            let err = next
                .sync_full(&narrow)
                .expect_err("the failed dump is reported");
            assert!(err.nft_committed());
            assert!(
                next.pending_udp_eviction_count() > 0,
                "the obligation stays"
            );
            assert!(cleaner.entries().contains(&excluded), "not judged yet");
            next.apply_diff(&diff(&narrow, &narrow), &narrow).unwrap();
        } else {
            next.sync_full(&narrow).unwrap();
        }
        assert_eq!(
            cleaner.entries(),
            vec![admitted, cluster],
            "fail={fail_first_dump}"
        );
        assert_eq!(next.pending_udp_eviction_count(), 0);
    }
}

/// RC16FC-07-R6-1: an uncertain commit leaves its revalidation owed, judged
/// against whichever state the recovery commits. External IP X shadows
/// NodePort 30053 (A) with its own backend B; an attempt to delete X fails
/// with a lost ACK (X may be gone, so the NodePort may serve X:30053 with A)
/// and a session X:30053 -> A appears. A recovery that restores X deletes it
/// (X serves only B); one that commits X's deletion keeps it (the unshadowed
/// NodePort serves A at X:30053). The NodePort's own flow stays throughout.
#[test]
fn r7_uncertain_shadowing_change_is_judged_against_the_recovered_state() {
    use rk_proxy_nft::FakeConntrackCleaner;

    let cfg = ProxyConfig::for_node("node-a");
    let x = "198.51.100.105";
    let (a, b) = (("10.244.45.1", 5353), ("10.244.45.2", 5353));
    let np = r6_make_svc("np", "10.96.105.2", "UDP", 53, 5353, 30_053, "None");
    let mut ext = r6_make_svc("ext", "10.96.105.1", "UDP", 30_053, 5353, 0, "None");
    ext.spec.external_ips = vec![x.to_owned()];
    let eps = [
        r6_make_eps("np", "UDP", 5353, &[a.0]),
        r6_make_eps("ext", "UDP", 5353, &[b.0]),
    ];
    let mut ext_gone = ext.clone();
    ext_gone.spec.external_ips.clear();
    let shadowed = ProxyState::from_snapshots(&cfg, &[np.clone(), ext], &eps);
    let unshadowed = ProxyState::from_snapshots(&cfg, &[np, ext_gone], &eps);
    let np_flow = rc16fc07_flow(17, ("203.0.113.2", 4000), ("192.0.2.20", 30_053), a);
    let x_to_a = rc16fc07_flow(17, ("203.0.113.1", 4000), (x, 30_053), a);

    for (recovered, kept) in [
        (&shadowed, vec![np_flow]),
        (&unshadowed, vec![np_flow, x_to_a]),
    ] {
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new())
            .unwrap()
            .with_conntrack_cleaner(cleaner.clone());
        applier.sync_full(&shadowed).unwrap();
        cleaner.insert_entry(np_flow);
        applier.backend().inject_error(NftError::new(
            NftErrorKind::AmbiguousCommit,
            "nft batch recv",
            "lost ACK",
        ));
        let err = applier
            .apply_diff(&diff(&shadowed, &unshadowed), &unshadowed)
            .expect_err("lost ACK");
        assert!(err.is_ambiguous_commit());
        cleaner.insert_entry(x_to_a);
        assert!(applier.pending_udp_eviction_count() > 0, "owed");

        let rep = applier
            .apply_diff(&diff(recovered, recovered), recovered)
            .unwrap();
        assert_eq!(rep.kind, ApplyKind::FullResyncFallback);
        assert_eq!(cleaner.entries(), kept);
        assert_eq!(applier.pending_udp_eviction_count(), 0);
    }
}
