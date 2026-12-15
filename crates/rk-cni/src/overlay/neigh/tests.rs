use super::*;
use crate::overlay::golden::{assert_golden, datagrams, one, reply_seq, seq_of};

const VXLAN_INDEX: u32 = 3;
const UNDERLAY_INDEX: u32 = 2;
const PEER_MAC: MacAddr = [0x0a, 0x58, 0x0a, 0xf4, 0x01, 0x01];
const GW: Ipv4Addr = Ipv4Addr::new(10, 244, 1, 0);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 3);

#[test]
fn neigh_and_fdb_requests_match_iproute2() {
    let n = one("req_neigh_add");
    assert_golden(
        "req_neigh_add",
        &encode_neigh(NeighOp::Replace, VXLAN_INDEX, GW, PEER_MAC, seq_of(&n)).unwrap(),
    );
    let n = one("req_neigh_del");
    assert_golden(
        "req_neigh_del",
        &encode_neigh(NeighOp::Delete, VXLAN_INDEX, GW, PEER_MAC, seq_of(&n)).unwrap(),
    );
    let f = one("req_fdb_add");
    assert_golden(
        "req_fdb_add",
        &encode_fdb(NeighOp::Replace, VXLAN_INDEX, PEER_MAC, PEER, seq_of(&f)).unwrap(),
    );
    let f = one("req_fdb_del");
    assert_golden(
        "req_fdb_del",
        &encode_fdb(NeighOp::Delete, VXLAN_INDEX, PEER_MAC, PEER, seq_of(&f)).unwrap(),
    );
}

#[test]
fn kernel_neigh_dump_decodes_the_permanent_vtep_neighbour() {
    let seq = reply_seq("rep_neigh_dump");
    let mut neighs = Vec::new();
    for d in datagrams("rep_neigh_dump") {
        parse_neigh_dump(&d, seq, &mut neighs).unwrap();
    }
    assert_eq!(
        neighs,
        [KernelNeigh {
            family: AF_INET,
            ifindex: VXLAN_INDEX,
            state: NUD_PERMANENT,
            flags: 0,
            dst: Some(IpAddr::V4(GW)),
            lladdr: Some(PEER_MAC),
        }]
    );
}

#[test]
fn kernel_fdb_dump_decodes_the_self_entry_among_others() {
    let seq = reply_seq("rep_fdb_dump");
    let mut fdb = Vec::new();
    for d in datagrams("rep_fdb_dump") {
        parse_neigh_dump(&d, seq, &mut fdb).unwrap();
    }
    assert_eq!(fdb.len(), 3, "{fdb:?}");
    let ours: Vec<&KernelNeigh> = fdb.iter().filter(|n| n.ifindex == VXLAN_INDEX).collect();
    assert_eq!(
        ours,
        [&KernelNeigh {
            family: AF_BRIDGE,
            ifindex: VXLAN_INDEX,
            state: NUD_NOARP | NUD_PERMANENT,
            flags: NTF_SELF,
            dst: Some(IpAddr::V4(PEER)),
            lladdr: Some(PEER_MAC),
        }]
    );
    // The underlay's multicast entries carry no remote.
    assert!(
        fdb.iter()
            .filter(|n| n.ifindex == UNDERLAY_INDEX)
            .all(|n| n.dst.is_none())
    );
}

#[test]
fn hostile_neigh_bodies_never_panic() {
    for len in 0..40 {
        assert_eq!(parse_ndmsg(&vec![0xffu8; len]).is_some(), len >= 12);
    }
}
