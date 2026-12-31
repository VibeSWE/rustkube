//! Service load balancers (`--lb-mode`, [`rk_lb`]): the server's flags,
//! their validation, the `service-lb-controller` settings, the keys
//! published to joined workers, and the per-node layer-2 speaker.
//!
//! ```text
//!   --lb-mode=l2 --lb-pool 198.51.100.240-198.51.100.250
//!        │
//!        ├─ service-lb-controller (elected controller manager)
//!        │     assigns pool addresses → Service status.loadBalancer.ingress
//!        │     picks one announcing node per address → lb.rustkube.io/announced-by
//!        │
//!        └─ speaker (every node: this server's node and each `rustkube agent`)
//!              answers ARP / neighbor solicitations for the addresses given
//!              to ITS node (and only those inside the pools), sends
//!              gratuitous announcements when it takes one over, and goes
//!              quiet on its own when it cannot see its node lease advance
//!              (a partitioned node never keeps answering)
//! ```
//!
//! kube-proxy (rk-proxy) already accepts traffic for every
//! `status.loadBalancer.ingress` address on every node; the speaker only
//! makes the LAN deliver it to one of them.
//!
//! `--lb-mode=node-ip` needs no speaker: the addresses are the nodes' own.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use rk_controller_manager::servicelb::ServiceLbConfig;
use rk_lb::mode::{DEFAULT_FAILOVER_TIMEOUT, MAX_FAILOVER_TIMEOUT, MIN_FAILOVER_TIMEOUT};
use rk_lb::{IpRange, LbMode, PoolSet, PortKey, Protocol};

use crate::config::ServerConfig;
use crate::error::{ServerError, err_config};

/// Node-config key: the server's `--lb-mode`.
pub const KEY_LB_MODE: &str = "lbMode";
/// Node-config key: the pools, as `--lb-pool` values separated by `;`.
pub const KEY_LB_POOLS: &str = "lbPools";
/// Node-config key: the failover timeout in milliseconds.
pub const KEY_LB_FAILOVER_TIMEOUT: &str = "lbFailoverTimeoutMs";
/// Node-config key: `"true"` when the server runs `--lb-avoid-buggy-ips`
/// (every node must agree on which pool addresses exist).
pub const KEY_LB_AVOID_BUGGY_IPS: &str = "lbAvoidBuggyIps";

/// `--lb-*` settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LbSettings {
    /// `--lb-mode` (default `off`).
    pub mode: LbMode,
    /// `--lb-pool` values, in order (`[name=]range[,range]`).
    pub pools: Vec<String>,
    /// `--lb-avoid-buggy-ips`: skip IPv4 `.0` / `.255`.
    pub avoid_buggy_ips: bool,
    /// `--lb-interface`: where the speaker answers (default: the interface
    /// routing to the first pool).
    pub interface: Option<String>,
    /// `--lb-failover-timeout`.
    pub failover_timeout: Duration,
}

impl Default for LbSettings {
    fn default() -> Self {
        Self {
            mode: LbMode::Off,
            pools: Vec::new(),
            avoid_buggy_ips: false,
            interface: None,
            failover_timeout: DEFAULT_FAILOVER_TIMEOUT,
        }
    }
}

impl LbSettings {
    /// The validated pools.
    ///
    /// # Errors
    /// The pool error, naming the flag.
    pub fn pool_set(&self) -> Result<PoolSet, ServerError> {
        PoolSet::parse_flags(&self.pools, self.avoid_buggy_ips)
            .map_err(|e| err_config(format!("--lb-pool: {e}")))
    }

    /// The kubelet lease renew interval this mode needs (`l2`: a quarter of
    /// the failover timeout, so failover is not bounded by the 10 s default).
    #[must_use]
    pub fn lease_renew_interval(&self) -> Option<Duration> {
        (self.mode == LbMode::L2).then(|| rk_lb::mode::lease_renew_interval(self.failover_timeout))
    }
}

/// Applies one `--lb-*` flag (`None`: not one of them).
pub(crate) fn apply_flag(
    lb: &mut LbSettings,
    flag: &str,
    value: &str,
) -> Option<Result<(), ServerError>> {
    Some(match flag {
        "--lb-mode" => LbMode::parse(value)
            .map(|m| lb.mode = m)
            .map_err(|e| err_config(format!("--lb-mode: {e}"))),
        "--lb-pool" => {
            lb.pools.push(value.trim().to_owned());
            Ok(())
        }
        "--lb-interface" => valid_ifname(value).map(|()| lb.interface = Some(value.to_owned())),
        "--lb-failover-timeout" => crate::cli::parse_duration(flag, value).map(|d| {
            lb.failover_timeout = d;
        }),
        _ => return None,
    })
}

fn valid_ifname(name: &str) -> Result<(), ServerError> {
    let ok = !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':');
    if ok {
        Ok(())
    } else {
        Err(err_config(format!(
            "--lb-interface {name:?} is not an interface name (1-15 characters, no '/' or ':')"
        )))
    }
}

/// Checks the `--lb-*` flags against the rest of `cfg`.
///
/// # Errors
/// What is wrong and how to fix it.
pub(crate) fn validate(cfg: &ServerConfig) -> Result<(), ServerError> {
    let lb = &cfg.lb;
    let pools = lb.pool_set()?;
    match lb.mode {
        LbMode::L2 if pools.pools().is_empty() => {
            return Err(err_config(
                "--lb-mode=l2 needs at least one --lb-pool: a range of unused addresses on the \
                 nodes' own network, outside any DHCP range (e.g. --lb-pool \
                 198.51.100.240-198.51.100.250)",
            ));
        }
        LbMode::Off | LbMode::NodeIp if !pools.pools().is_empty() => {
            return Err(err_config(format!(
                "--lb-pool is only used with --lb-mode=l2 (the mode is {}); add --lb-mode=l2 or \
                 drop --lb-pool",
                lb.mode
            )));
        }
        _ => {}
    }
    if lb.interface.is_some() && lb.mode != LbMode::L2 {
        return Err(err_config("--lb-interface is only used with --lb-mode=l2"));
    }
    if !(MIN_FAILOVER_TIMEOUT..=MAX_FAILOVER_TIMEOUT).contains(&lb.failover_timeout) {
        return Err(err_config(format!(
            "--lb-failover-timeout must be between {}s and {}s",
            MIN_FAILOVER_TIMEOUT.as_secs(),
            MAX_FAILOVER_TIMEOUT.as_secs()
        )));
    }
    pools
        .check_forbidden(&forbidden_ranges(cfg))
        .map_err(|e| err_config(format!("--lb-pool: {e}")))
}

/// Address ranges a pool must not touch: the cluster's own networks, this
/// node's address, and addresses no LAN can carry.
fn forbidden_ranges(cfg: &ServerConfig) -> Vec<(IpRange, String)> {
    let mut out = Vec::new();
    let mut add = |range: &str, what: String| {
        if let Ok(r) = IpRange::parse(range) {
            out.push((r, what));
        }
    };
    add(
        &cfg.service_cidr.to_string(),
        format!("the Service network (--service-cidr {})", cfg.service_cidr),
    );
    if let Some(net) = cfg.ipv6_node_network {
        add(
            &net.address.to_string(),
            "this node's IPv6 address".to_owned(),
        );
        add(&net.pods.to_string(), "the IPv6 pod network".to_owned());
    }
    if let Some(v6) = &cfg.secondary_service_cidr {
        add(
            &v6.to_string(),
            format!("the Service network (--service-cidr {v6})"),
        );
    }
    add(
        &cfg.pod_cidr.to_string(),
        format!("the pod network (--pod-cidr {})", cfg.pod_cidr),
    );
    add(
        &cfg.node_ip.to_string(),
        format!("this node's address (--node-ip {})", cfg.node_ip),
    );
    for (r, what) in [
        ("127.0.0.0/8", "loopback"),
        ("::1", "loopback"),
        ("169.254.0.0/16", "link-local"),
        ("fe80::/10", "link-local"),
        ("224.0.0.0/4", "multicast"),
        ("ff00::/8", "multicast"),
        ("0.0.0.0/8", "\"this network\""),
    ] {
        add(r, format!("{what} addresses"));
    }
    out
}

/// The `service-lb-controller` settings of a server started with `cfg`.
///
/// # Errors
/// Unreachable after [`validate`] (the pools parse).
pub(crate) fn controller_config(cfg: &ServerConfig) -> Result<ServiceLbConfig, ServerError> {
    Ok(ServiceLbConfig {
        mode: cfg.lb.mode,
        pools: cfg.lb.pool_set()?,
        failover_timeout: cfg.lb.failover_timeout,
        reserved_ports: reserved_ports(cfg),
        node_port_range: Some((
            cfg.service_node_port_range.start(),
            cfg.service_node_port_range.end(),
        )),
    })
}

/// `node-ip` ports no Service may take: the API server's, the kubelet's
/// and kube-proxy's health ports, DNS on the node.
fn reserved_ports(cfg: &ServerConfig) -> BTreeSet<PortKey> {
    let mut out = BTreeSet::new();
    let tcp = |port| PortKey {
        protocol: Protocol::Tcp,
        port,
    };
    out.insert(tcp(cfg.bind_addr.port()));
    for port in [10250, 10256, 10257, 10259] {
        out.insert(tcp(port));
    }
    if cfg.kubelet_port != 0 {
        out.insert(tcp(cfg.kubelet_port));
    }
    out
}

/// One startup log line naming what the feature does now (or that it is
/// off), so an operator sees it without reading flags back.
#[must_use]
pub fn summary(lb: &LbSettings) -> String {
    match lb.mode {
        LbMode::Off => "mode=off (LoadBalancer Services stay <pending>; --lb-mode=l2 or node-ip \
                        enables them)"
            .to_owned(),
        LbMode::NodeIp => {
            "mode=node-ip (each LoadBalancer Service gets the nodes' own addresses; one Service \
             per port)"
                .to_owned()
        }
        LbMode::L2 => format!(
            "mode=l2 pools={} failover_timeout={}ms interface={}",
            crate::log::quote_value(&lb.pools.join(";")),
            lb.failover_timeout.as_millis(),
            lb.interface.as_deref().unwrap_or("auto")
        ),
    }
}

/// What a worker reads back from the node config.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PublishedLb {
    /// `--lb-mode`.
    pub mode: LbMode,
    /// The pools.
    pub pools: PoolSet,
    /// The failover timeout.
    pub failover_timeout: Option<Duration>,
}

/// Parses the node-config keys (absent: `off`, an older server).
///
/// # Errors
/// A key that does not parse.
pub fn published(data: &std::collections::BTreeMap<String, String>) -> Result<PublishedLb, String> {
    let Some(mode) = data.get(KEY_LB_MODE) else {
        return Ok(PublishedLb::default());
    };
    let mode = LbMode::parse(mode).map_err(|e| format!("{KEY_LB_MODE}: {e}"))?;
    let pool_flags: Vec<&str> = data
        .get(KEY_LB_POOLS)
        .map(|v| v.split(';').filter(|p| !p.trim().is_empty()).collect())
        .unwrap_or_default();
    let avoid = data
        .get(KEY_LB_AVOID_BUGGY_IPS)
        .is_some_and(|v| v.trim() == "true");
    let pools =
        PoolSet::parse_flags(&pool_flags, avoid).map_err(|e| format!("{KEY_LB_POOLS}: {e}"))?;
    let failover_timeout = match data.get(KEY_LB_FAILOVER_TIMEOUT) {
        None => None,
        Some(v) => {
            Some(Duration::from_millis(v.trim().parse().map_err(|e| {
                format!("{KEY_LB_FAILOVER_TIMEOUT} {v:?}: {e}")
            })?))
        }
    };
    Ok(PublishedLb {
        mode,
        pools,
        failover_timeout,
    })
}

/// The interface the speaker answers on: `--lb-interface`, else the one
/// routing to the first pool address.
#[must_use]
pub fn speaker_interface(explicit: Option<&str>, pools: &PoolSet) -> Option<String> {
    if let Some(i) = explicit {
        return Some(i.to_owned());
    }
    let first: IpAddr = pools.pools().first()?.ranges.first()?.start();
    #[cfg(target_os = "linux")]
    {
        rk_lb::sys::route_interface(first)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _unused = first;
        None
    }
}

#[cfg(target_os = "linux")]
pub use speaker::{SpeakerConfig, run_speaker};

#[cfg(target_os = "linux")]
mod speaker;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn cfg_with(lb: LbSettings) -> ServerConfig {
        let mut c = ServerConfig::for_tests("/tmp/rk-unused");
        c.node_ip = "198.51.100.10".parse().unwrap();
        c.lb = lb;
        c
    }

    fn l2(pools: &[&str]) -> LbSettings {
        LbSettings {
            mode: LbMode::L2,
            pools: pools.iter().map(|p| (*p).to_owned()).collect(),
            ..LbSettings::default()
        }
    }

    #[test]
    fn l2_needs_a_pool_and_pools_need_l2() {
        let e = validate(&cfg_with(l2(&[]))).unwrap_err().to_string();
        assert!(e.contains("needs at least one --lb-pool"), "{e}");
        let mut node_ip = l2(&["198.51.100.240-198.51.100.250"]);
        node_ip.mode = LbMode::NodeIp;
        let e = validate(&cfg_with(node_ip)).unwrap_err().to_string();
        assert!(e.contains("only used with --lb-mode=l2"), "{e}");
        validate(&cfg_with(l2(&["198.51.100.240-198.51.100.250"]))).unwrap();
        validate(&cfg_with(LbSettings::default())).unwrap();
    }

    #[test]
    fn dual_stack_pools_exclude_both_node_and_pod_addresses() {
        for pool in ["fd77:1::1", "fd77:2:1::10", "fd77:3::8"] {
            let mut cfg = cfg_with(l2(&[pool]));
            cfg.ipv6_node_network = Some("fd77:1::1,fd77:2:1::/64".parse().unwrap());
            cfg.secondary_service_cidr = Some("fd77:3::/112".parse().unwrap());
            assert!(validate(&cfg).is_err(), "{pool}");
        }
    }

    #[test]
    fn pools_must_not_cover_cluster_networks_or_the_node() {
        for (pool, what) in [
            ("10.96.0.0/24", "Service network"),
            ("10.244.1.0/24", "pod network"),
            ("198.51.100.0/24", "this node's address"),
            ("127.0.0.1", "loopback"),
            ("169.254.1.1", "link-local"),
        ] {
            let e = validate(&cfg_with(l2(&[pool]))).unwrap_err().to_string();
            assert!(e.contains(what), "{pool}: {e}");
        }
    }

    #[test]
    fn failover_timeout_is_bounded() {
        let mut lb = l2(&["198.51.100.240"]);
        lb.failover_timeout = Duration::from_secs(1);
        assert!(validate(&cfg_with(lb.clone())).is_err());
        // 4 s left no failover safety margin (rk_lb::mode::timing_margins_hold).
        lb.failover_timeout = Duration::from_secs(4);
        assert!(validate(&cfg_with(lb.clone())).is_err());
        lb.failover_timeout = Duration::from_secs(6);
        validate(&cfg_with(lb.clone())).unwrap();
        lb.failover_timeout = Duration::from_secs(8);
        validate(&cfg_with(lb.clone())).unwrap();
        assert_eq!(lb.lease_renew_interval(), Some(Duration::from_secs(2)));
        assert_eq!(LbSettings::default().lease_renew_interval(), None);
    }

    #[test]
    fn published_keys_parse() {
        let data = std::collections::BTreeMap::from([
            (KEY_LB_MODE.to_owned(), "l2".to_owned()),
            (
                KEY_LB_POOLS.to_owned(),
                "a=198.51.100.240-198.51.100.241;default=fd00::10".to_owned(),
            ),
            (KEY_LB_FAILOVER_TIMEOUT.to_owned(), "8000".to_owned()),
        ]);
        let p = published(&data).unwrap();
        assert_eq!(p.mode, LbMode::L2);
        assert!(p.pools.contains("198.51.100.241".parse().unwrap()));
        assert!(p.pools.contains("fd00::10".parse().unwrap()));
        assert_eq!(p.failover_timeout, Some(Duration::from_secs(8)));
        assert_eq!(
            published(&std::collections::BTreeMap::new()).unwrap(),
            PublishedLb::default()
        );
        assert!(p.pools.contains("198.51.100.240".parse().unwrap()));
        let mut avoid = data.clone();
        avoid.insert(
            KEY_LB_POOLS.to_owned(),
            "198.51.100.255-198.51.101.0".to_owned(),
        );
        avoid.insert(KEY_LB_AVOID_BUGGY_IPS.to_owned(), "true".to_owned());
        let a = published(&avoid).unwrap();
        assert!(!a.pools.contains("198.51.100.255".parse().unwrap()));
        assert!(!a.pools.contains("198.51.101.0".parse().unwrap()));
        let mut bad = data;
        bad.insert(KEY_LB_MODE.to_owned(), "bgp".to_owned());
        assert!(published(&bad).is_err());
    }

    #[test]
    fn flags_apply() {
        let mut lb = LbSettings::default();
        for (f, v) in [
            ("--lb-mode", "l2"),
            ("--lb-pool", "198.51.100.240-198.51.100.250"),
            ("--lb-interface", "eth0"),
            ("--lb-failover-timeout", "6s"),
        ] {
            apply_flag(&mut lb, f, v).unwrap().unwrap();
        }
        assert_eq!(lb.mode, LbMode::L2);
        assert_eq!(lb.interface.as_deref(), Some("eth0"));
        assert_eq!(lb.failover_timeout, Duration::from_secs(6));
        assert!(
            apply_flag(&mut lb, "--lb-interface", "a/b")
                .unwrap()
                .is_err()
        );
        assert!(apply_flag(&mut lb, "--lb-mode", "bgp").unwrap().is_err());
        assert!(apply_flag(&mut lb, "--other", "x").is_none());
    }
}
