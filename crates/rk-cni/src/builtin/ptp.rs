//! Pure-Rust, zero-`unsafe` `NETLINK_ROUTE` `ptp` CNI plugin (`ipMasq: false`).
//!
//! Creates a veth pair directly via `RTM_NEWLINK` (`VETH_INFO_PEER` +
//! `IFLA_NET_NS_FD`), assigns the host-side `/32` peer route via `RTM_NEWADDR`,
//! brings both ends UP, configures the pod address + routes inside `CNI_NETNS`,
//! and returns a spec-strict CNI 1.0.0 `CniResult`.

use std::fs::File;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::Path;

use serde_json::Value;

use crate::builtin::ipam::{self, AllocatedIpv4};
use crate::error::CniError;
use crate::netlink::{
    AF_INET, AF_UNSPEC, IFLA_IFNAME, IFLA_MTU, NLA_F_NESTED, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_REPLACE, NLM_F_REQUEST, RT_SCOPE_UNIVERSE, finalize_nlmsg, next_seq, open_route_socket,
    push_nla, push_nlmsghdr, send_and_expect_ack,
};
use crate::netns::run_in_netns;
use crate::overlay::{
    MacAddr, OnlinkRoute, TABLE_MAIN, delete_link, link_by_name, replace_ipv4_onlink_route,
    set_link_up,
};
use crate::sha256;
use crate::types::{CniResult, Interface, IpConfig, Route};

const NLM_F_EXCL: u16 = 0x0200;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTPROT_BOOT: u8 = 3;

fn push_ifinfomsg(msg: &mut Vec<u8>, index: i32, flags: u32, change: u32) {
    msg.push(AF_UNSPEC);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&index.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&change.to_ne_bytes());
}

fn nul_bytes(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len().saturating_add(1));
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// Encode `ip link add <host_ifname> [mtu M] type veth peer name <peer_ifname> [mtu M] netns <fd>`.
pub(crate) fn encode_veth_create(
    host_ifname: &str,
    peer_ifname: &str,
    peer_netns_fd: i32,
    mtu: Option<u32>,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let mut peer_payload = Vec::with_capacity(64);
    push_ifinfomsg(&mut peer_payload, 0, 0, 0);
    push_nla(&mut peer_payload, IFLA_IFNAME, &nul_bytes(peer_ifname))?;
    push_nla(
        &mut peer_payload,
        IFLA_NET_NS_FD,
        &peer_netns_fd.to_ne_bytes(),
    )?;
    if let Some(m) = mtu {
        push_nla(&mut peer_payload, IFLA_MTU, &m.to_ne_bytes())?;
    }

    let mut info_data = Vec::with_capacity(peer_payload.len().saturating_add(8));
    // Linux kernel veth.c expects VETH_INFO_PEER without NLA_F_NESTED.
    push_nla(&mut info_data, VETH_INFO_PEER, &peer_payload)?;

    let mut link_info = Vec::with_capacity(info_data.len().saturating_add(24));
    push_nla(&mut link_info, IFLA_INFO_KIND, b"veth\0")?;
    push_nla(&mut link_info, IFLA_INFO_DATA | NLA_F_NESTED, &info_data)?;

    let mut msg = Vec::with_capacity(link_info.len().saturating_add(64));
    push_nlmsghdr(
        &mut msg,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    push_ifinfomsg(&mut msg, 0, 0, 0);
    push_nla(&mut msg, IFLA_IFNAME, &nul_bytes(host_ifname))?;
    if let Some(m) = mtu {
        push_nla(&mut msg, IFLA_MTU, &m.to_ne_bytes())?;
    }
    push_nla(&mut msg, IFLA_LINKINFO | NLA_F_NESTED, &link_info)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ip addr replace <local>[/<prefix>] [peer <peer>/<prefix>] dev <ifindex>`.
pub(crate) fn encode_ipv4_addr_add(
    ifindex: u32,
    local: Ipv4Addr,
    peer: Option<Ipv4Addr>,
    prefix_len: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    if prefix_len > 32 {
        return Err(CniError::netlink(
            "encode IPv4 addr",
            format!("prefix length {prefix_len} > 32"),
        ));
    }
    let mut msg = Vec::with_capacity(48);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct ifaddrmsg (8 bytes): family, prefixlen, flags, scope, index
    msg.push(AF_INET);
    msg.push(prefix_len);
    msg.push(0); // ifa_flags
    msg.push(RT_SCOPE_UNIVERSE);
    msg.extend_from_slice(&ifindex.to_ne_bytes());

    push_nla(&mut msg, IFA_LOCAL, &local.octets())?;
    push_nla(&mut msg, IFA_ADDRESS, &peer.unwrap_or(local).octets())?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

fn add_ipv4_addr(
    ifindex: u32,
    local: Ipv4Addr,
    peer: Option<Ipv4Addr>,
    prefix_len: u8,
) -> Result<(), CniError> {
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_ipv4_addr_add(ifindex, local, peer, prefix_len, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "add IPv4 address")
}

fn create_veth_pair(
    host_ifname: &str,
    peer_ifname: &str,
    netns_path: &Path,
    mtu: Option<u32>,
) -> Result<(), CniError> {
    let ns_file = File::open(netns_path)
        .map_err(|e| CniError::io(format!("open CNI netns {}", netns_path.display()), e))?;
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_veth_create(host_ifname, peer_ifname, ns_file.as_raw_fd(), mtu, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "create ptp veth pair")
}

fn format_mac(mac: Option<MacAddr>) -> String {
    match mac {
        Some([a, b, c, d, e, f]) => {
            format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
        }
        None => String::new(),
    }
}

fn derive_host_veth_name(container_id: &str, ifname: &str, attempt: u8) -> String {
    let seed = format!("{container_id}:{ifname}:{attempt}");
    let [b0, b1, b2, b3, ..] = sha256::digest(seed.as_bytes());
    format!("veth{b0:02x}{b1:02x}{b2:02x}{b3:02x}")
}

fn configure_container_side(
    netns_path: &Path,
    ifname: &str,
    alloc: &AllocatedIpv4,
) -> Result<(String, Vec<Route>), CniError> {
    let ifname_owned = ifname.to_owned();
    let alloc_clone = alloc.clone();
    run_in_netns(netns_path, move || {
        let link = link_by_name(&ifname_owned)?.ok_or_else(|| {
            CniError::netlink(
                "ptp pod link lookup",
                format!("interface '{ifname_owned}' not found in pod netns"),
            )
        })?;
        set_link_up(link.index)?;
        add_ipv4_addr(link.index, alloc_clone.ip, None, alloc_clone.prefix_len)?;

        let mut out_routes = Vec::with_capacity(alloc_clone.routes.len());
        for r in &alloc_clone.routes {
            let gw = r.gw.unwrap_or(alloc_clone.gateway);
            replace_ipv4_onlink_route(
                &OnlinkRoute {
                    dst: r.dst,
                    dst_len: r.dst_len,
                    gateway: gw,
                    oif: link.index,
                    prefsrc: None,
                    table: TABLE_MAIN,
                },
                RTPROT_BOOT,
            )?;
            out_routes.push(Route {
                dst: format!("{}/{}", r.dst, r.dst_len),
                gw: Some(gw.to_string()),
                ..Route::default()
            });
        }
        Ok((format_mac(link.mac), out_routes))
    })
}

/// Execute built-in pure-Rust `ptp` `ADD`.
pub(crate) fn add(
    plugin_json: &Value,
    cni_version: &str,
    container_id: &str,
    netns: &str,
    ifname: &str,
) -> Result<CniResult, CniError> {
    if plugin_json.get("ipMasq").and_then(Value::as_bool) == Some(true) {
        return Err(CniError::invalid_config(
            "built-in ptp does not support ipMasq=true (RustKube uses node-level pod_masq); install external ptp binary in /opt/cni/bin",
        ));
    }
    let ipam_cfg = ipam::parse_config(plugin_json)?;
    let mtu = plugin_json
        .get("mtu")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&m| m >= 68);

    let alloc = ipam::allocate(&ipam_cfg, container_id, ifname)?;
    let netns_path = Path::new(netns);

    let mut host_veth = String::new();
    let mut created = false;
    let mut last_err: Option<CniError> = None;
    for attempt in 0u8..8 {
        let candidate = derive_host_veth_name(container_id, ifname, attempt);
        match create_veth_pair(&candidate, ifname, netns_path, mtu) {
            Ok(()) => {
                host_veth = candidate;
                created = true;
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    if !created {
        drop(ipam::release(&ipam_cfg, container_id, ifname));
        return Err(last_err.unwrap_or_else(|| {
            CniError::netlink("create ptp veth", "failed to create veth pair")
        }));
    }

    let setup_res: Result<CniResult, CniError> = (|| {
        let host_link = link_by_name(&host_veth)?.ok_or_else(|| {
            CniError::netlink(
                "ptp host veth lookup",
                format!("host veth '{host_veth}' vanished after creation"),
            )
        })?;
        // Point-to-point host address: `ip addr add <gw> peer <pod_ip>/32 dev <host_veth>`
        add_ipv4_addr(host_link.index, alloc.gateway, Some(alloc.ip), 32)?;
        set_link_up(host_link.index)?;

        let (pod_mac, routes) = configure_container_side(netns_path, ifname, &alloc)?;
        Ok(CniResult {
            cni_version: cni_version.to_owned(),
            interfaces: vec![
                Interface {
                    name: host_veth.clone(),
                    mac: format_mac(host_link.mac),
                    ..Interface::default()
                },
                Interface {
                    name: ifname.to_owned(),
                    mac: pod_mac,
                    sandbox: netns.to_owned(),
                    ..Interface::default()
                },
            ],
            ips: vec![IpConfig {
                interface: Some(1),
                address: format!("{}/{}", alloc.ip, alloc.prefix_len),
                gateway: Some(alloc.gateway.to_string()),
                ..IpConfig::default()
            }],
            routes,
            ..CniResult::default()
        })
    })();

    if setup_res.is_err() {
        if let Ok(Some(host_link)) = link_by_name(&host_veth) {
            drop(delete_link(host_link.index));
        }
        drop(ipam::release(&ipam_cfg, container_id, ifname));
    }

    setup_res
}

/// Execute built-in pure-Rust `ptp` `DEL`. Idempotent even when netns is gone.
pub(crate) fn del(
    plugin_json: &Value,
    container_id: &str,
    netns: &str,
    ifname: &str,
) -> Result<(), CniError> {
    if !netns.is_empty() && Path::new(netns).exists() {
        let ifname_owned = ifname.to_owned();
        drop(run_in_netns(Path::new(netns), move || {
            if let Some(link) = link_by_name(&ifname_owned)? {
                delete_link(link.index)?;
            }
            Ok(())
        }));
    }
    if let Ok(ipam_cfg) = ipam::parse_config(plugin_json) {
        ipam::release(&ipam_cfg, container_id, ifname)?;
    }
    Ok(())
}

/// Execute built-in pure-Rust `ptp` `CHECK`.
pub(crate) fn check(
    plugin_json: &Value,
    container_id: &str,
    netns: &str,
    ifname: &str,
) -> Result<(), CniError> {
    let ipam_cfg = ipam::parse_config(plugin_json)?;
    ipam::check(&ipam_cfg, container_id, ifname)?;
    let ifname_owned = ifname.to_owned();
    run_in_netns(Path::new(netns), move || {
        let link = link_by_name(&ifname_owned)?.ok_or_else(|| {
            CniError::netlink(
                "ptp CHECK",
                format!("interface '{ifname_owned}' missing in pod netns"),
            )
        })?;
        if !link.is_up() {
            return Err(CniError::netlink(
                "ptp CHECK",
                format!("interface '{ifname_owned}' is DOWN"),
            ));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_veth_create_produces_valid_aligned_nlmsg() {
        let msg = encode_veth_create("veth12345678", "eth0", 7, Some(1230), 42)
            .unwrap_or_else(|e| panic!("encode: {e}"));
        assert_eq!(msg.len() % 4, 0);
        let len_bytes: [u8; 4] = msg
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 4]);
        assert_eq!(u32::from_ne_bytes(len_bytes) as usize, msg.len());
        let ty_bytes: [u8; 2] = msg
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 2]);
        assert_eq!(u16::from_ne_bytes(ty_bytes), RTM_NEWLINK);
    }

    #[test]
    fn encode_ipv4_addr_add_encodes_local_and_peer() {
        let msg = encode_ipv4_addr_add(
            5,
            Ipv4Addr::new(10, 244, 0, 1),
            Some(Ipv4Addr::new(10, 244, 0, 2)),
            32,
            9,
        )
        .unwrap_or_else(|e| panic!("encode addr: {e}"));
        assert_eq!(msg.len() % 4, 0);
        let ty_bytes: [u8; 2] = msg
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 2]);
        assert_eq!(u16::from_ne_bytes(ty_bytes), RTM_NEWADDR);
        // Header (16) + ifaddrmsg (8) + IFA_LOCAL (8) + IFA_ADDRESS (8) = 40
        assert_eq!(msg.len(), 40);
    }
}
