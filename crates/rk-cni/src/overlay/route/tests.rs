use std::net::IpAddr;

use super::*;
use crate::netlink::{nl_messages, parse_rtmsg};
use crate::overlay::golden::{assert_golden, datagrams, one, reply_seq, seq_of};

const VXLAN_INDEX: u32 = 3;
const GW: Ipv4Addr = Ipv4Addr::new(10, 244, 1, 0);
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 3);

#[test]
fn onlink_route_request_matches_iproute2_and_delete_reuses_the_owned_encoder() {
    let route = OnlinkRoute {
        dst: GW,
        dst_len: 24,
        gateway: GW,
        oif: VXLAN_INDEX,
        prefsrc: Some(LOCAL),
        table: TABLE_MAIN,
    };
    let add = one("req_route_add");
    assert_golden(
        "req_route_add",
        &encode_ipv4_onlink_route(&route, 82, seq_of(&add)).unwrap(),
    );
    let del = one("req_route_del");
    assert_golden(
        "req_route_del",
        &crate::netlink::encode_ipv4_owned_route(GW, 24, None, 82, seq_of(&del)).unwrap(),
    );
    assert!(
        encode_ipv4_onlink_route(
            &OnlinkRoute {
                dst_len: 33,
                ..route
            },
            82,
            1
        )
        .is_err()
    );
    // Without a preferred source the attribute is simply absent.
    let bare = encode_ipv4_onlink_route(
        &OnlinkRoute {
            prefsrc: None,
            ..route
        },
        82,
        1,
    )
    .unwrap();
    assert_eq!(bare.len(), add.len() - 8);
}

#[test]
fn kernel_route_dump_shows_the_onlink_overlay_route() {
    let seq = reply_seq("rep_route_dump");
    let mut routes = Vec::new();
    for d in datagrams("rep_route_dump") {
        crate::netlink::parse_route_dump(&d, seq, &mut routes).unwrap();
    }
    let overlay: Vec<_> = routes.iter().filter(|r| r.protocol == 82).collect();
    assert_eq!(overlay.len(), 1, "{routes:?}");
    let r = overlay[0];
    assert_eq!(r.dst, Some(IpAddr::V4(GW)));
    assert_eq!(r.dst_len, 24);
    assert_eq!(r.gateway, Some(IpAddr::V4(GW)));
    assert_eq!(r.prefsrc, Some(IpAddr::V4(LOCAL)));
    assert_eq!(r.oif, Some(VXLAN_INDEX));
    assert_eq!(r.flags & RTNH_F_ONLINK, RTNH_F_ONLINK);
    // Our own request decodes to the same route.
    let ours = encode_ipv4_onlink_route(
        &OnlinkRoute {
            dst: GW,
            dst_len: 24,
            gateway: GW,
            oif: VXLAN_INDEX,
            prefsrc: Some(LOCAL),
            table: TABLE_MAIN,
        },
        82,
        1,
    )
    .unwrap();
    let parsed = parse_rtmsg(nl_messages(&ours).next().unwrap().unwrap().payload).unwrap();
    assert_eq!(
        (parsed.dst, parsed.gateway, parsed.prefsrc, parsed.oif),
        (r.dst, r.gateway, r.prefsrc, r.oif)
    );
}

#[test]
fn table_routes_rules_and_deletes_match_iproute2() {
    const PODS: Ipv4Addr = Ipv4Addr::new(10, 244, 1, 0);
    // `ip route replace $PEER/32 via $PEER dev rk.vxlan onlink table 82 proto 82`,
    // with `PEER` as defined above.
    let add = one("req_route_t82_add");
    let reply_route = OnlinkRoute {
        dst: PEER,
        dst_len: 32,
        gateway: PEER,
        oif: VXLAN_INDEX,
        prefsrc: None,
        table: 82,
    };
    assert_golden(
        "req_route_t82_add",
        &encode_ipv4_onlink_route(&reply_route, 82, seq_of(&add)).unwrap(),
    );
    let del = one("req_route_t82_del");
    assert_golden(
        "req_route_t82_del",
        &encode_ipv4_route_delete(82, PEER, 32, 82, seq_of(&del)).unwrap(),
    );
    // The main-table delete is the owned-route encoder's bytes.
    assert_eq!(
        encode_ipv4_route_delete(TABLE_MAIN, GW, 24, 82, 9).unwrap(),
        crate::netlink::encode_ipv4_owned_route(GW, 24, None, 82, 9).unwrap()
    );
    let rule = SrcRule {
        priority: 82,
        src: PODS,
        src_len: 24,
        table: 82,
    };
    let add = one("req_rule_add");
    assert_golden(
        "req_rule_add",
        &encode_src_rule(RuleOp::Add, &rule, 82, seq_of(&add)).unwrap(),
    );
    let del = one("req_rule_del");
    assert_golden(
        "req_rule_del",
        &encode_src_rule(RuleOp::Delete, &rule, 82, seq_of(&del)).unwrap(),
    );
    for bad in [
        SrcRule { src_len: 0, ..rule },
        SrcRule {
            src_len: 33,
            ..rule
        },
        SrcRule { table: 0, ..rule },
    ] {
        assert!(
            encode_src_rule(RuleOp::Add, &bad, 82, 1).is_err(),
            "{bad:?}"
        );
    }
    assert!(encode_ipv4_route_delete(0, PEER, 32, 82, 1).is_err());
    assert!(encode_ipv4_route_delete(82, PEER, 33, 82, 1).is_err());
    assert!(
        encode_ipv4_onlink_route(
            &OnlinkRoute {
                table: 0,
                ..reply_route
            },
            82,
            1
        )
        .is_err()
    );
}

#[test]
fn kernel_rule_dump_shows_the_owned_source_rule() {
    let seq = reply_seq("rep_rule_dump");
    let mut rules = Vec::new();
    let mut done = false;
    for d in datagrams("rep_rule_dump") {
        done = parse_rule_dump(&d, seq, &mut rules).unwrap().done;
    }
    assert!(done);
    let summary: Vec<(Option<u32>, u32, Option<u8>)> = rules
        .iter()
        .map(|r| (r.priority, r.table, r.protocol))
        .collect();
    // local (pref 0 is absent: FRA_PRIORITY 0 is not sent), ours, main, default.
    assert_eq!(
        summary,
        [
            (None, 255, Some(2)),
            (Some(82), 82, Some(82)),
            (Some(32766), 254, Some(2)),
            (Some(32767), 253, Some(2)),
        ]
    );
    let ours = &rules[1];
    assert_eq!(ours.family, AF_INET);
    assert_eq!(ours.src, Some(Ipv4Addr::new(10, 244, 1, 0)));
    assert_eq!((ours.src_len, ours.dst_len), (24, 0));
    assert_eq!(ours.action, FR_ACT_TO_TBL);
    // Our request decodes to the same rule.
    let req = encode_src_rule(
        RuleOp::Add,
        &SrcRule {
            priority: 82,
            src: Ipv4Addr::new(10, 244, 1, 0),
            src_len: 24,
            table: 82,
        },
        82,
        1,
    )
    .unwrap();
    let parsed = parse_fib_rule(nl_messages(&req).next().unwrap().unwrap().payload).unwrap();
    assert_eq!(
        (
            parsed.src,
            parsed.src_len,
            parsed.priority,
            parsed.table,
            parsed.protocol
        ),
        (
            ours.src,
            ours.src_len,
            ours.priority,
            ours.table,
            ours.protocol
        )
    );
    for len in 0..20 {
        assert_eq!(parse_fib_rule(&vec![0xff; len]).is_some(), len >= 12);
    }
}
