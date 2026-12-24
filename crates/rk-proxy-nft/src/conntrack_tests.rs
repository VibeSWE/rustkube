use super::*;
use std::time::Duration;

fn build_nlmsg_done(seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20);
    let start = push_nlmsghdr(&mut buf, NLMSG_DONE, 0, seq);
    buf.extend_from_slice(&0i32.to_ne_bytes());
    finalize_nlmsg_at(&mut buf, start).expect("finalize");
    buf
}

fn build_nlmsg_error(seq: u32, errno: i32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(36);
    let start = push_nlmsghdr(&mut buf, NLMSG_ERROR, 0, seq);
    buf.extend_from_slice(&errno.to_ne_bytes());
    buf.extend_from_slice(&[0u8; 16]);
    finalize_nlmsg_at(&mut buf, start).expect("finalize");
    buf
}

fn read_req_seq(server: &OwnedFd) -> u32 {
    let mut buf = [0u8; 64];
    let (n, _) = rustix::net::recv(server, &mut buf, RecvFlags::empty()).expect("recv req");
    assert!(n >= NLMSG_HDRLEN);
    let seq_bytes: [u8; 4] = buf
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .expect("seq slice");
    u32::from_ne_bytes(seq_bytes)
}

fn build_ct_new_msg(seq: u32, entry: &CtEntry) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    let start = push_nlmsghdr(&mut buf, ct_msg_type(IPCTNL_MSG_CT_NEW), 0, seq);
    push_nfgenmsg(&mut buf, entry.family, 0);
    let orig_bytes = encode_ct_tuple(&entry.orig).expect("encode orig");
    let reply_bytes = encode_ct_tuple(&entry.reply).expect("encode reply");
    push_nla(&mut buf, CTA_TUPLE_ORIG | NLA_F_NESTED, &orig_bytes).expect("push orig");
    push_nla(&mut buf, CTA_TUPLE_REPLY | NLA_F_NESTED, &reply_bytes).expect("push reply");
    if let Some(id) = entry.id {
        push_nla_be32(&mut buf, CTA_ID, id).expect("push id");
    }
    finalize_nlmsg_at(&mut buf, start).expect("finalize ct new");
    buf
}

/// F-237: [`NetlinkConntrackCleaner::evict_matching`] deletes exactly
/// the entries its predicate selects (TCP here), by their orig tuple.
#[test]
fn f237_evict_matching_deletes_only_selected_tcp_flows() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let tcp = Protocol::Tcp.number();
    let flow = |src: IpAddr, dst: IpAddr, reply_src: IpAddr, sport: u16, id: u32| CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: src,
            dst_ip: dst,
            proto: tcp,
            src_port: sport,
            dst_port: 443,
        },
        reply: CtTuple {
            src_ip: reply_src,
            dst_ip: src,
            proto: tcp,
            src_port: 6443,
            dst_port: sport,
        },
        id: Some(id),
    };
    let pod = v4(10, 244, 1, 5);
    let voter = v4(192, 0, 2, 7);
    // Through the Service VIP (DNAT): selected by its reply source.
    let to_voter = flow(pod, v4(10, 96, 0, 1), voter, 40_001, 1);
    let elsewhere = flow(pod, v4(10, 96, 0, 1), v4(192, 0, 2, 8), 40_002, 2);
    let want = to_voter.orig;

    let (client, server) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    for s in [&client, &server] {
        sockopt::set_socket_timeout(s, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
    }
    let server_thread = std::thread::spawn(move || {
        let dump_seq = read_req_seq(&server);
        let mut dump = build_ct_new_msg(dump_seq, &to_voter);
        dump.extend_from_slice(&build_ct_new_msg(dump_seq, &elsewhere));
        dump.extend_from_slice(&build_nlmsg_done(dump_seq));
        rustix::net::send(&server, &dump, SendFlags::empty()).expect("send dump");
        let mut buf = [0u8; 256];
        let (n, _) = rustix::net::recv(&server, &mut buf, RecvFlags::empty()).expect("recv");
        let del = buf.get(..n).expect("delete");
        let msg_type = del.get(4..6).and_then(|b| b.try_into().ok());
        let msg_type = u16::from_ne_bytes(msg_type.expect("type"));
        let seq = del.get(8..12).and_then(|b| b.try_into().ok());
        let seq = u32::from_ne_bytes(seq.expect("seq"));
        assert_eq!(msg_type, ct_msg_type(IPCTNL_MSG_CT_DELETE));
        let attrs = del.get(NLMSG_HDRLEN + 4..).expect("attrs");
        let mut orig = None;
        for item in nla_iter(attrs) {
            let (kind, val) = item.expect("nla");
            if kind & NLA_TYPE_MASK == CTA_TUPLE_ORIG {
                orig = parse_ct_tuple_attrs(val).expect("orig");
            }
        }
        assert_eq!(orig, Some(want), "only the flow to the voter is deleted");
        rustix::net::send(&server, &build_nlmsg_error(seq, 0), SendFlags::empty()).expect("ack");
    });
    let mut cleaner = NetlinkConntrackCleaner::from_fd(client);
    let evicted = cleaner
        .evict_matching(NFPROTO_IPV4, |e| e.reply.src_ip == voter)
        .expect("evict_matching");
    server_thread.join().expect("server thread");
    assert_eq!(evicted, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn r12_p2_1_rtm_getroute_local_prefixes_dump_and_error_handling() {
    let build_rtm_newroute = |seq: u32,
                              flags: u16,
                              rtm_type: u8,
                              rtm_flags: u32,
                              src_len: u8,
                              cidr: IpCidr|
     -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, flags, seq);
        let (family, dst_len) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
            IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
        };
        let [f0, f1, f2, f3] = rtm_flags.to_ne_bytes();
        let rtmsg = [
            family, dst_len, src_len, 0, 255, // RT_TABLE_LOCAL
            0, 0, rtm_type, f0, f1, f2, f3,
        ];
        buf.extend_from_slice(&rtmsg);
        match cidr {
            IpCidr::V4(v4) => {
                push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
            }
            IpCidr::V6(v6) => {
                push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
            }
        }
        finalize_nlmsg_at(&mut buf, start).expect("finalize route");
        buf
    };

    // 1. Complete dump: keeps IPv4/IPv6 RTN_LOCAL routes; skips unicast/broadcast/cloned/src-scoped.
    {
        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
        let t = std::thread::spawn(move || {
            let seq = read_req_seq(&server);
            let mut msg = build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                0,
                0,
                IpCidr::parse("192.0.2.50/32").expect("v4 host"),
            );
            msg.extend_from_slice(&build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                0,
                0,
                IpCidr::parse("127.0.0.0/8").expect("v4 loopback prefix"),
            ));
            msg.extend_from_slice(&build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                0,
                0,
                IpCidr::parse("2001:db8::50/128").expect("v6 host"),
            ));
            // Non-RTN_LOCAL (RTN_UNICAST = 1) must be ignored.
            msg.extend_from_slice(&build_rtm_newroute(
                seq,
                0,
                1,
                0,
                0,
                IpCidr::parse("198.51.100.0/24").expect("unicast"),
            ));
            // Cloned route must be ignored.
            msg.extend_from_slice(&build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                RTM_F_CLONED,
                0,
                IpCidr::parse("203.0.113.99/32").expect("cloned"),
            ));
            // Source-scoped route (`src_len != 0`) must be ignored.
            msg.extend_from_slice(&build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                0,
                24,
                IpCidr::parse("203.0.113.100/32").expect("src scoped"),
            ));
            msg.extend_from_slice(&build_nlmsg_done(seq));
            rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
        });
        let prefixes = discover_local_route_prefixes_on_fd(&client).expect("route dump ok");
        t.join().expect("server thread");
        assert_eq!(
            prefixes,
            vec![
                IpCidr::parse("127.0.0.0/8").expect("c1"),
                IpCidr::parse("192.0.2.50/32").expect("c2"),
                IpCidr::parse("2001:db8::50/128").expect("c3"),
            ]
        );
    }

    // 2. NLM_F_DUMP_INTR -> Err(EAGAIN) fail-closed.
    {
        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
        let t = std::thread::spawn(move || {
            let seq = read_req_seq(&server);
            let mut msg = build_rtm_newroute(
                seq,
                NLM_F_DUMP_INTR,
                RTN_LOCAL,
                0,
                0,
                IpCidr::parse("192.0.2.50/32").expect("v4 host"),
            );
            msg.extend_from_slice(&build_nlmsg_done(seq));
            rustix::net::send(&server, &msg, SendFlags::empty()).expect("send intr");
        });
        let err = discover_local_route_prefixes_on_fd(&client)
            .expect_err("NLM_F_DUMP_INTR must fail closed");
        t.join().expect("server thread");
        assert_eq!(
            err.kind(),
            NftErrorKind::Kernel {
                errno: ERRNO_EAGAIN
            }
        );
    }

    // 3. Premature EOF before NLMSG_DONE -> Protocol Err fail-closed.
    {
        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
        let t = std::thread::spawn(move || {
            let seq = read_req_seq(&server);
            let partial = build_rtm_newroute(
                seq,
                0,
                RTN_LOCAL,
                0,
                0,
                IpCidr::parse("192.0.2.50/32").expect("v4 host"),
            );
            rustix::net::send(&server, &partial, SendFlags::empty()).expect("send partial");
        });
        let err = discover_local_route_prefixes_on_fd(&client)
            .expect_err("premature EOF must fail closed");
        t.join().expect("server thread");
        assert_eq!(err.kind(), NftErrorKind::Protocol);
    }

    // 4. Live unprivileged Linux `RTM_GETROUTE` dump returns loopback `RTN_LOCAL` route
    //    covering `127.0.0.2` (confirming real kernel wire encoding & AF_UNSPEC dump).
    let live_prefixes =
        discover_local_route_prefixes().expect("unprivileged live RTM_GETROUTE dump succeeds");
    let loopback_2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    assert!(
        live_prefixes.iter().any(|cidr| cidr.contains(loopback_2)),
        "live Linux RT_TABLE_LOCAL must cover 127.0.0.2 via 127.0.0.0/8; got={live_prefixes:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r13_p2_2_rtm_getroute_ignores_non_local_routing_tables() {
    let build_rtm_newroute_table =
        |seq: u32, rtm_table: u8, rta_table: Option<u32>, cidr: IpCidr| -> Vec<u8> {
            let mut buf = Vec::with_capacity(80);
            let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, seq);
            let (family, dst_len) = match cidr {
                IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
                IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
            };
            let rtmsg = [
                family, dst_len, 0, 0, rtm_table, 0, 0, RTN_LOCAL, 0, 0, 0, 0,
            ];
            buf.extend_from_slice(&rtmsg);
            match cidr {
                IpCidr::V4(v4) => {
                    push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
                }
                IpCidr::V6(v6) => {
                    push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
                }
            }
            if let Some(tbl) = rta_table {
                push_nla(&mut buf, RTA_TABLE, &tbl.to_ne_bytes()).expect("rta table");
            }
            finalize_nlmsg_at(&mut buf, start).expect("finalize route");
            buf
        };

    let (client, server) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
        .expect("timeout");
    let t = std::thread::spawn(move || {
        let seq = read_req_seq(&server);
        // Table 100 via `rtm_table = 100` -> MUST be ignored!
        let mut msg = build_rtm_newroute_table(
            seq,
            100,
            None,
            IpCidr::parse("192.0.2.50/32").expect("t100 u8"),
        );
        // Table 100 via `rtm_table = RT_TABLE_COMPAT` + `RTA_TABLE = 100` -> MUST be ignored!
        msg.extend_from_slice(&build_rtm_newroute_table(
            seq,
            RT_TABLE_COMPAT,
            Some(100),
            IpCidr::parse("192.0.2.51/32").expect("t100 compat"),
        ));
        // `rtm_table = 255` overridden by `RTA_TABLE = 100` -> MUST be ignored!
        msg.extend_from_slice(&build_rtm_newroute_table(
            seq,
            255,
            Some(100),
            IpCidr::parse("192.0.2.52/32").expect("t100 override"),
        ));
        // Real `RT_TABLE_LOCAL` (255) via `rtm_table = 255` -> MUST be accepted!
        msg.extend_from_slice(&build_rtm_newroute_table(
            seq,
            255,
            None,
            IpCidr::parse("192.0.2.60/32").expect("local u8"),
        ));
        // Real `RT_TABLE_LOCAL` (255) via `rtm_table = RT_TABLE_COMPAT` + `RTA_TABLE = 255` -> MUST be accepted!
        msg.extend_from_slice(&build_rtm_newroute_table(
            seq,
            RT_TABLE_COMPAT,
            Some(RT_TABLE_LOCAL),
            IpCidr::parse("192.0.2.61/32").expect("local attr"),
        ));
        // Real `RT_TABLE_LOCAL` prefix `127.0.0.0/8` -> MUST be accepted!
        msg.extend_from_slice(&build_rtm_newroute_table(
            seq,
            255,
            Some(RT_TABLE_LOCAL),
            IpCidr::parse("127.0.0.0/8").expect("loopback"),
        ));
        msg.extend_from_slice(&build_nlmsg_done(seq));
        rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
    });

    let prefixes = discover_local_route_prefixes_on_fd(&client).expect("route dump ok");
    t.join().expect("server thread");
    assert_eq!(
        prefixes,
        vec![
            IpCidr::parse("127.0.0.0/8").expect("c1"),
            IpCidr::parse("192.0.2.60/32").expect("c2"),
            IpCidr::parse("192.0.2.61/32").expect("c3"),
        ],
        "RTN_LOCAL routes in unrelated routing tables (table 100) MUST be ignored"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn r14_p2_1_local_route_table_longest_prefix_excludes_broadcast_and_non_local_overrides() {
    const RTN_UNICAST: u8 = 1;
    const RTN_BROADCAST: u8 = 3;

    // 1. Live unprivileged Linux `RTM_GETROUTE` dump: `127.0.0.2` IS local while
    //    `127.255.255.255` (`broadcast 127.255.255.255/32` in `RT_TABLE_LOCAL`) is NOT!
    let live_table =
        discover_local_route_table().expect("unprivileged live RTM_GETROUTE table dump");
    let lo_host = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let lo_bcast = IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255));
    assert!(
        live_table.is_local(lo_host),
        "127.0.0.2 must be local via 127.0.0.0/8; got={live_table:?}"
    );
    assert!(
        !live_table.is_local(lo_bcast),
        "broadcast 127.255.255.255/32 in RT_TABLE_LOCAL must NOT be local; got={live_table:?}"
    );

    // 2. Mock `socketpair` RTM_GETROUTE dump        // 2. Mock `socketpair` RTM_GETROUTE dump with `local 127.0.0.0/8` + `broadcast
    //    127.255.255.255/32`, `local 192.0.2.0/24` + `unicast 192.0.2.50/32`, and nested
    //    `local 198.51.100.0/24` + `unicast 198.51.100.0/25` + `local 198.51.100.1/32`.
    let build_route = |seq: u32, rtm_type: u8, rtm_table: u8, cidr: IpCidr| -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, seq);
        let (family, dst_len) = match cidr {
            IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
            IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
        };
        let rtmsg = [family, dst_len, 0, 0, rtm_table, 0, 0, rtm_type, 0, 0, 0, 0];
        buf.extend_from_slice(&rtmsg);
        match cidr {
            IpCidr::V4(v4) => {
                push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
            }
            IpCidr::V6(v6) => {
                push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
            }
        }
        finalize_nlmsg_at(&mut buf, start).expect("finalize route");
        buf
    };

    let (client, server) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
        .expect("timeout");
    let t = std::thread::spawn(move || {
        let seq = read_req_seq(&server);
        let mut msg = build_route(
            seq,
            RTN_LOCAL,
            255,
            IpCidr::parse("127.0.0.0/8").expect("lo"),
        );
        msg.extend_from_slice(&build_route(
            seq,
            RTN_BROADCAST,
            255,
            IpCidr::parse("127.255.255.255/32").expect("lo bcast"),
        ));
        msg.extend_from_slice(&build_route(
            seq,
            RTN_LOCAL,
            255,
            IpCidr::parse("192.0.2.0/24").expect("anyip"),
        ));
        msg.extend_from_slice(&build_route(
            seq,
            RTN_UNICAST,
            255,
            IpCidr::parse("192.0.2.50/32").expect("unicast override"),
        ));
        msg.extend_from_slice(&build_route(
            seq,
            RTN_LOCAL,
            255,
            IpCidr::parse("198.51.100.0/24").expect("nested local"),
        ));
        msg.extend_from_slice(&build_route(
            seq,
            RTN_UNICAST,
            255,
            IpCidr::parse("198.51.100.0/25").expect("nested unicast"),
        ));
        msg.extend_from_slice(&build_route(
            seq,
            RTN_LOCAL,
            255,
            IpCidr::parse("198.51.100.1/32").expect("nested local host"),
        ));
        // Non-local table (254 = RT_TABLE_MAIN) must be ignored completely.
        msg.extend_from_slice(&build_route(
            seq,
            RTN_UNICAST,
            254,
            IpCidr::parse("192.0.2.42/32").expect("main table route"),
        ));
        msg.extend_from_slice(&build_nlmsg_done(seq));
        rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
    });
    let table = discover_local_route_table_on_fd(&client).expect("table dump ok");
    t.join().expect("server thread");

    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
    assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255))));
    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
    assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))));
    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200))));
}
