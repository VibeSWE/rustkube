//! IPv6 node addressing and pod subnet validation.
use super::{ServerConfig, ServerError, err_config};
use std::net::{IpAddr, Ipv6Addr};

/// Returns `Some(v6)` when `ip` is a global unicast IPv6 address (matching Go
/// `net.IP.IsGlobalUnicast`: not unspecified, loopback, multicast, or
/// link-local `fe80::/10`, and not an IPv4-mapped address).
#[must_use]
pub(super) fn usable_global_ipv6(ip: Ipv6Addr) -> Option<Ipv6Addr> {
    let [seg0, ..] = ip.segments();
    let is_unicast_link_local = (seg0 & 0xffc0) == 0xfe80;
    if !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_unicast_link_local
        && ip.to_ipv4_mapped().is_none()
    {
        Some(ip)
    } else {
        None
    }
}

/// Secondary InternalIP and a distinct, operator-routed pod subnet per node.
/// IPv4 remains primary. The IPv4 allocator never owns the IPv6 subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6NodeNetwork {
    /// Node address on the underlay.
    pub address: Ipv6Addr,
    /// Local pod allocation block.
    pub pods: rk_apiserver::alloc::IpCidr,
}

impl std::str::FromStr for Ipv6NodeNetwork {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, String> {
        use rk_apiserver::alloc::IpCidr;
        let (ip, subnet) = value
            .split_once(',')
            .ok_or("expected IPv6 address,IPv6 pod CIDR")?;
        let address = ip
            .parse()
            .ok()
            .and_then(usable_global_ipv6)
            .ok_or("expected unicast IPv6 node address")?;
        let pods = subnet.parse::<IpCidr>()?;
        let IpCidr::V6 { addr, prefix } = pods else {
            return Err("expected IPv6 pod subnet".into());
        };
        if !(1..=126).contains(&prefix)
            || usable_global_ipv6(addr).is_none()
            || u128::from(addr) == (u128::from(address) & (u128::MAX << (128 - prefix)))
        {
            return Err("expected usable IPv6 pod subnet separate from node address".into());
        }
        Ok(Self { address, pods })
    }
}

impl ServerConfig {
    pub(crate) fn node_kubelet_config(&self) -> rk_kubelet::KubeletConfig {
        let mut kcfg = rk_kubelet::KubeletConfig::new(&self.node_name);
        configure_node_ips(&mut kcfg, self.node_ip.to_string(), self.ipv6_node_network);
        kcfg
    }

    pub(super) fn validate_ipv6_node_network(&self) -> Result<(), ServerError> {
        if let Some(net) = self.ipv6_node_network {
            use rk_apiserver::alloc::IpCidr;
            let (
                IpAddr::V4(_),
                Some(IpCidr::V6 { addr, prefix }),
                IpCidr::V6 {
                    addr: pod,
                    prefix: bits,
                },
            ) = (self.node_ip, self.secondary_service_cidr, net.pods)
            else {
                return Err(err_config(
                    "--ipv6-node-network requires IPv4 primary and dual-stack --service-cidr",
                ));
            };
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(bits)))
                .unwrap_or(0);
            if u128::from(addr) & mask == u128::from(pod) & mask
                || self
                    .secondary_service_cidr
                    .is_some_and(|s| s.contains_usable(net.address.into()))
            {
                return Err(err_config(
                    "IPv6 service range overlaps node or pod network",
                ));
            }
        }
        Ok(())
    }
}

/// Configure the primary node IP and optional routed secondary family together.
pub fn configure_node_ips(
    kcfg: &mut rk_kubelet::KubeletConfig,
    primary: String,
    secondary: Option<Ipv6NodeNetwork>,
) {
    kcfg.internal_ips = vec![primary];
    if let Some(net) = secondary {
        kcfg.internal_ips.push(net.address.to_string());
    }
    kcfg.secondary_pod_cidr = secondary.map(|net| net.pods.to_string());
}
