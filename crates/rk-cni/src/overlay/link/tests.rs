use super::*;
use crate::netlink::nl_messages;
use crate::overlay::golden::{assert_golden, datagrams, one, reply_seq, seq_of};

const VXLAN_INDEX: u32 = 3;
const UNDERLAY_INDEX: u32 = 2;
const OWN_MAC: MacAddr = [0x0a, 0x58, 0x0a, 0xf4, 0x01, 0x00];
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 2);

fn spec() -> VxlanSpec<'static> {
    VxlanSpec {
        name: "rk.vxlan",
        vni: 1,
        port: 8472,
        local: LOCAL,
        underlay_index: UNDERLAY_INDEX,
        mtu: 1450,
        mac: OWN_MAC,
    }
}

#[test]
fn vxlan_link_requests_match_iproute2() {
    let add = one("req_link_add");
    assert_golden(
        "req_link_add",
        &encode_vxlan_create(&spec(), seq_of(&add)).unwrap(),
    );
    let up = one("req_link_up");
    assert_golden(
        "req_link_up",
        &encode_link_up(VXLAN_INDEX, seq_of(&up)).unwrap(),
    );
    let del = one("req_link_del");
    assert_golden(
        "req_link_del",
        &encode_link_delete(VXLAN_INDEX, seq_of(&del)).unwrap(),
    );
}

#[test]
fn vxlan_create_refuses_invalid_specs() {
    for bad in [
        VxlanSpec { name: "", ..spec() },
        VxlanSpec {
            name: "sixteen-chars-xx",
            ..spec()
        },
        VxlanSpec {
            name: "a/b",
            ..spec()
        },
        VxlanSpec {
            name: "a b",
            ..spec()
        },
        VxlanSpec {
            vni: MAX_VNI + 1,
            ..spec()
        },
        VxlanSpec { port: 0, ..spec() },
        VxlanSpec {
            underlay_index: 0,
            ..spec()
        },
    ] {
        assert!(encode_vxlan_create(&bad, 1).is_err(), "{bad:?}");
    }
    assert!(
        encode_vxlan_create(
            &VxlanSpec {
                name: "fifteen-chars-x",
                vni: MAX_VNI,
                ..spec()
            },
            1
        )
        .is_ok()
    );
    assert!(encode_link_up(u32::MAX, 1).is_err());
}

#[test]
fn kernel_vxlan_link_reply_decodes() {
    let reply = one("rep_getlink");
    let msg = nl_messages(&reply).next().unwrap().unwrap();
    let link = parse_link_details(msg.payload).expect("link");
    assert_eq!(link.index, VXLAN_INDEX);
    assert_eq!(link.name, "rk.vxlan");
    assert_eq!(link.mtu, Some(1450));
    assert_eq!(link.mac, Some(OWN_MAC));
    assert!(link.is_up());
    assert_eq!(link.kind.as_deref(), Some("vxlan"));
    assert_eq!(
        link.vxlan,
        Some(VxlanInfo {
            vni: Some(1),
            port: Some(8472),
            local: Some(LOCAL),
            underlay_index: Some(UNDERLAY_INDEX),
            learning: Some(false),
        })
    );
}

#[test]
fn kernel_link_dump_lists_every_link_and_only_vxlan_has_details() {
    let seq = reply_seq("rep_link_dump");
    let mut links = Vec::new();
    let mut done = false;
    for d in datagrams("rep_link_dump") {
        done |= parse_link_dump(&d, seq, &mut links).unwrap().done;
    }
    assert!(done);
    let names: Vec<(&str, Option<&str>)> = links
        .iter()
        .map(|l| (l.name.as_str(), l.kind.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("lo", None),
            ("du0", Some("dummy")),
            ("rk.vxlan", Some("vxlan"))
        ]
    );
    assert!(links.iter().filter(|l| l.vxlan.is_some()).count() == 1);
}

#[test]
fn hostile_link_bodies_never_panic() {
    for len in 0..40 {
        // ifi_index -1 is never a link.
        assert!(parse_link_details(&vec![0xffu8; len]).is_none());
    }
    let mut links = Vec::new();
    assert!(parse_link_dump(&[0x05, 0, 0, 0], 1, &mut links).is_ok());
}
