use super::*;

/// R5 P1 (moved from `managed_rt` with the crate split): the loader pin
/// directory exists only in hybrid mode with the proxy enabled.
#[test]
fn socket_lb_loader_pin_dir_rules() {
    let mut cfg = ServerConfig::new("/var/lib/rk");
    cfg.runtime = RuntimeMode::Rt {
        socket: PathBuf::from("/run/rk/rt.sock"),
    };
    cfg.node_name = "worker.example.org".to_owned();
    cfg.proxy_bpf_pin_root = PathBuf::from("/sys/fs/bpf/rk-test");
    let pins = cfg.socket_lb_pin_dir().expect("bpffs-safe node name");
    assert_eq!(cfg.socket_lb_loader_pin_dir(), None, "nftables never pins");
    cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
    assert_eq!(cfg.socket_lb_loader_pin_dir(), Some(pins));
    cfg.enable_proxy = false;
    assert_eq!(cfg.socket_lb_loader_pin_dir(), None, "no proxy, no pins");
    #[cfg(unix)]
    {
        use crate::managed_rt::RuntimeHost;
        cfg.enable_proxy = true;
        assert_eq!(
            RuntimeHost::socket_lb_loader_pin_dir(&cfg),
            ServerConfig::socket_lb_loader_pin_dir(&cfg),
            "the trait delegates to the inherent rule"
        );
    }
}

/// RC16FB-01-A: agent join (24 h default kubelet TTL, or
/// `--kubelet-cert-ttl-secs`) caps only the kubelet signers; ordinary
/// `kube-apiserver-client` certificates keep the cluster signing
/// duration (upstream `--cluster-signing-duration`, 1 y).
#[test]
fn rc17_fb01a_agent_join_caps_only_kubelet_certificates() {
    use rk_controller_manager::csr::DEFAULT_MAX_DURATION;
    let mut c = ServerConfig::new("/var/lib/rk");
    c.enable_controllers = true;
    let off = c.csr_controller_config().unwrap();
    assert_eq!(off.max_duration, DEFAULT_MAX_DURATION);
    assert_eq!(off.client_max_duration, DEFAULT_MAX_DURATION);
    for ttl in [DEFAULT_KUBELET_CERT_TTL, Duration::from_secs(7200)] {
        c.agent_join = Some(AgentJoin {
            kubelet_cert_ttl: ttl,
            ..AgentJoin::default()
        });
        let on = c.csr_controller_config().unwrap();
        assert_eq!(
            on.max_duration, ttl,
            "kubelet signers follow the kubelet TTL"
        );
        assert_eq!(on.client_max_duration, DEFAULT_MAX_DURATION);
    }
}

#[test]
fn cidr_parse_and_first_host() {
    let c: Ipv4Cidr = "10.96.0.0/12".parse().unwrap();
    assert_eq!(c.first_host(), Ipv4Addr::new(10, 96, 0, 1));
    assert!(APISERVER_SERVICE_RANGE.contains_cidr(c));
    let inner: Ipv4Cidr = "10.100.0.0/16".parse().unwrap();
    assert!(APISERVER_SERVICE_RANGE.contains_cidr(inner));
    let outside: Ipv4Cidr = "192.168.0.0/16".parse().unwrap();
    assert!(!APISERVER_SERVICE_RANGE.contains_cidr(outside));
    assert!("10.96.0.1/12".parse::<Ipv4Cidr>().is_err());
    assert!("10.96.0.0".parse::<Ipv4Cidr>().is_err());
    assert!("10.96.0.0/33".parse::<Ipv4Cidr>().is_err());
}

#[test]
fn dual_stack_node_network_checks_families_and_disjoint_ranges() {
    let mut cfg = ServerConfig::for_tests("/tmp/rk-dual");
    assert!(cfg.ipv6_node_network.is_none());
    for invalid in [
        "::,fd77:2::/64",
        "fe80::1,fd77:2::/64",
        "fd77:1::1,10.0.0.0/24",
        "fd77:1::1,fd77:1::/64",
        "fd77:1::1,fd77:2::1/64",
    ] {
        assert!(invalid.parse::<Ipv6NodeNetwork>().is_err(), "{invalid}");
    }
    cfg.ipv6_node_network = Some("fd77:1::1,fd77:2:1::/64".parse().unwrap());
    assert!(cfg.validate().is_err());
    cfg.secondary_service_cidr = Some("fd77:2:1::/112".parse().unwrap());
    assert!(cfg.validate().is_err());
    cfg.secondary_service_cidr = Some("fd77:3::/112".parse().unwrap());
    cfg.validate().unwrap();
    let pc = crate::proxy_controller_config(&cfg);
    assert_eq!(pc.proxy.cluster_cidrs.len(), 2);
    assert_eq!(pc.ebpf.node_addresses.len(), 2);
    assert_eq!(crate::netpol_addon::server_gate_cidrs(&cfg).len(), 2);
}

#[test]
fn validate_rejects_bad_flags() {
    let mut c = ServerConfig::for_tests("/tmp/x");
    assert!(c.validate().is_ok());
    c.node_name = "Bad_Node".into();
    assert!(c.validate().is_err());
    c.node_name = "n1".into();
    // Upstream accepts arbitrary valid CIDRs with >= 8 addresses (e.g. /16, /28, /29).
    for ok in ["192.168.0.0/16", "10.100.0.0/28", "10.43.0.0/16"] {
        c.service_cidr = ok.parse().unwrap();
        assert!(c.validate().is_ok(), "{ok}");
    }
    // Dual-stack v4,v6 is accepted; same-family v4,v4 is rejected.
    c.secondary_service_cidr = Some("fd00:10:100::/112".parse().unwrap());
    assert!(c.validate().is_ok());
    c.secondary_service_cidr = Some("10.200.0.0/28".parse().unwrap());
    assert!(c.validate().is_err());
    c.secondary_service_cidr = Some("fd00::/48".parse().unwrap());
    assert!(c.validate().is_err());
    c.secondary_service_cidr = None;
    // Smaller than /29 (< 8 addresses) or non-zero host bits are rejected.
    c.service_cidr = "10.100.0.0/30".parse().unwrap();
    assert!(c.validate().is_err());
    c.service_cidr = "10.43.0.0/31".parse().unwrap();
    assert!(c.validate().is_err());
    c.service_cidr = Ipv4Cidr {
        addr: Ipv4Addr::new(10, 43, 0, 1),
        prefix: 16,
    };
    assert!(c.validate().is_err(), "host bits set");
    c.service_cidr = APISERVER_SERVICE_RANGE;
    c.compaction.interval = Duration::ZERO;
    assert!(c.validate().is_ok());
    c.compaction.interval = rk_apiserver::MAX_COMPACTION_DURATION + Duration::from_secs(1);
    assert!(c.validate().is_err());
    c.compaction = rk_apiserver::CompactionConfig::default();
    c.compaction.retention = rk_apiserver::MAX_COMPACTION_DURATION + Duration::from_secs(1);
    assert!(c.validate().is_err());
    // F-062: retention below the interval is a config error, never ignored.
    c.compaction =
        rk_apiserver::CompactionConfig::new(Duration::from_secs(600), Duration::from_secs(60));
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("--compaction-retention"), "{err}");
    c.compaction.retention = c.compaction.interval;
    assert!(c.validate().is_ok());
    c.compaction.interval = Duration::ZERO;
    c.compaction.retention = Duration::from_secs(1);
    assert!(
        c.validate().is_ok(),
        "disabled compaction ignores retention"
    );
    c.compaction = rk_apiserver::CompactionConfig::default();
}

/// Opus P2 (rk-controllers-workloads): with the controller manager the
/// lease grace is NodeLifecycle's grace period and must outlast two
/// kubelet Lease renewals; without it the server's own monitor keeps
/// accepting short test graces.
#[test]
fn controller_node_lease_grace_has_a_floor() {
    let mut c = ServerConfig::for_tests("/tmp/x");
    c.agent_join = Some(AgentJoin {
        node_lease_grace: Duration::from_secs(3),
        ..AgentJoin::default()
    });
    c.enable_controllers = false;
    assert!(c.validate().is_ok());
    c.enable_controllers = true;
    assert!(c.validate().is_err());
    c.agent_join = Some(AgentJoin {
        node_lease_grace: MIN_CONTROLLER_NODE_LEASE_GRACE,
        ..AgentJoin::default()
    });
    assert!(c.validate().is_ok());
    c.agent_join = Some(AgentJoin::default());
    assert!(c.validate().is_ok());
}

#[test]
fn kubernetes_endpoint_ip_requires_a_reachable_listener() {
    let mut c = ServerConfig::new("/d");
    c.node_ip = "192.0.2.10".parse().unwrap();
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    assert_eq!(
        c.configured_kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(
        c.kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(192, 0, 2, 10))
    );
    c.bind_addr = "[::]:6443".parse().unwrap();
    assert_eq!(
        c.configured_kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(192, 0, 2, 10))
    );
    // Loopback-only listener: neither `--node-ip` nor host IPv4 discovery is advertised.
    c.bind_addr = "127.0.0.1:6443".parse().unwrap();
    assert_eq!(c.configured_kubernetes_endpoint_ip(), None);
    assert_eq!(c.kubernetes_endpoint_ip(), None);
    // Explicit usable advertise-host wins (like upstream --advertise-address).
    c.advertise_host = Some("203.0.113.5".to_owned());
    assert_eq!(
        c.kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(203, 0, 113, 5))
    );
    c.advertise_host = None;
    // Specific listener address: advertise exactly that.
    c.bind_addr = "198.51.100.7:6443".parse().unwrap();
    assert_eq!(
        c.kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(198, 51, 100, 7))
    );
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    c.node_ip = "127.0.0.1".parse().unwrap();
    assert_eq!(c.configured_kubernetes_endpoint_ip(), None);
}

#[test]
fn kubernetes_endpoint_ip_loopback_and_ipv6_never_advertise_host_ipv4() {
    let host_ipv4 = choose_host_ipv4();
    let mut c = ServerConfig::new("/d");
    c.node_ip = "127.0.0.1".parse().unwrap();
    c.advertise_host = None;

    // Default loopback bind must NEVER fall back to the host's non-loopback IPv4.
    c.bind_addr = "127.0.0.1:6443".parse().unwrap();
    assert_eq!(c.kubernetes_endpoint_ip(), None);
    if let Some(ip) = host_ipv4 {
        assert_ne!(c.kubernetes_endpoint_ip(), Some(ip));
    }

    // Loopback bind + loopback advertise-host also has no reachable non-loopback IPv4.
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert_eq!(c.kubernetes_endpoint_ip(), None);
    c.advertise_host = None;

    // Specific IPv6-only binds must NEVER fall back to the host's IPv4 address.
    c.bind_addr = "[::1]:6443".parse().unwrap();
    assert_eq!(c.kubernetes_endpoint_ip(), None);
    c.bind_addr = "[2001:db8::1]:6443".parse().unwrap();
    assert_eq!(c.kubernetes_endpoint_ip(), None);

    // IPv6 wildcard bind without an explicit IPv4 node_ip must NOT fall back to IPv4 discovery.
    c.bind_addr = "[::]:6443".parse().unwrap();
    assert_eq!(c.kubernetes_endpoint_ip(), None);

    // IPv4 wildcard bind accepts IPv4 on every host interface -> host IPv4 discovery allowed.
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    assert_eq!(c.kubernetes_endpoint_ip(), host_ipv4);
}

fn ha_test_config() -> ServerConfig {
    let mut c = ServerConfig::for_tests("/tmp/x");
    c.disable_agent = true;
    let mut ha = HaClusterConfig {
        node_id: 1,
        ..HaClusterConfig::default()
    };
    for id in 1..=3u64 {
        let port = 7100 + u16::try_from(id).unwrap();
        ha.initial_cluster
            .insert(id, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    c.ha = Some(ha);
    c
}

#[test]
fn ha_election_ticks_default_validate_and_reach_the_voter() {
    let c = ha_test_config();
    let ha = c.ha.clone().unwrap();
    assert_eq!(ha.election_ticks, 20);
    let (data, pki) = (Path::new("/tmp/x"), Path::new("/tmp/x/pki"));
    let voter = ha.to_voter_config(data, pki, WalTuning::default());
    assert_eq!(voter.election_ticks, 20);
    let custom = HaClusterConfig {
        election_ticks: 30,
        ..ha
    };
    custom.validate().unwrap();
    let voter = custom.to_voter_config(data, pki, WalTuning::default());
    assert_eq!(voter.election_ticks, 30);
    for bad in [0, 1, 2, 601] {
        let mut bad_cfg = c.clone();
        if let Some(ha) = bad_cfg.ha.as_mut() {
            ha.election_ticks = bad;
        }
        let err = bad_cfg.validate().unwrap_err().to_string();
        assert!(err.contains("--raft-election-ticks"), "{bad}: {err}");
    }
}

#[test]
fn ha_mode_requires_disable_agent_before_startup() {
    let mut c = ha_test_config();
    assert!(c.validate().is_ok());
    c.disable_agent = false;
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("--disable-agent"), "{err}");
    assert!(err.contains("rustkube agent"), "{err}");
}

#[test]
fn ha_lease_timings_follow_lease_elector_rules_before_startup() {
    let mut c = ha_test_config();
    let set = |c: &mut ServerConfig, lease: u64, renew: u64, retry: u64| {
        let ha = c.ha.as_mut().unwrap();
        ha.lease_duration = Duration::from_millis(lease);
        ha.renew_deadline = Duration::from_millis(renew);
        ha.retry_period = Duration::from_millis(retry);
    };
    // Defaults and the release-gate timings are accepted.
    set(&mut c, 15_000, 10_000, 2_000);
    assert!(c.validate().is_ok());
    set(&mut c, 2_000, 1_500, 400);
    assert!(c.validate().is_ok());
    // `--leader-elect-lease-duration-ms 15500` with default renewal settings:
    // both electors reject fractional seconds, so validation must fail first.
    set(&mut c, 15_500, 10_000, 2_000);
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("whole number of seconds"), "{err}");
    // Every accepted config constructs both electors with the exact same rules.
    for (lease, renew, retry) in [(1_000, 999, 1), (3_000, 2_000, 500), (60_000, 1, 1)] {
        set(&mut c, lease, renew, retry);
        let ours = c.validate().is_ok();
        let ha = c.ha.as_ref().unwrap();
        let elector = ha
            .leader_election_config(crate::ha_server::SCHEDULER_LEASE_NAME, "h".to_owned())
            .validate()
            .is_ok();
        assert!(
            !ours || elector,
            "accepted {lease}/{renew}/{retry} rejected by elector"
        );
    }
    set(&mut c, 2_000, 2_000, 400);
    assert!(c.validate().is_err());
    set(&mut c, 2_000, 1_000, 900);
    assert!(c.validate().is_err());
}

#[test]
fn validate_rejects_bad_cluster_domain() {
    let mut c = ServerConfig::for_tests("/tmp/x");
    for ok in ["cluster.local", "k8s.example.", "corp_x.internal"] {
        c.cluster_domain = ok.into();
        assert!(c.validate().is_ok(), "{ok}");
    }
    for bad in [
        "",
        "cluster.local\nnameserver 6.6.6.6",
        "a b",
        "-x.local",
        "a..b",
    ] {
        c.cluster_domain = bad.into();
        assert!(c.validate().is_err(), "{bad:?}");
    }
}

/// Audit round 2 DO1 / P1-3 / P1-4: external host & address selection:
/// loopback binds stay loopback (never advertising an address the listener
/// does not bind), wildcard `[::]` prefers IPv6 over IPv4 like upstream
/// `ResolveBindAddress(::)`, and an explicit port on `--advertise-host` is
/// never doubled.
#[test]
fn external_host_resolves_bind_like_upstream() {
    let mut c = ServerConfig::new("/x");
    // Loopback-only binds must advertise loopback, never a non-loopback host IP.
    c.bind_addr = "127.0.0.1:6443".parse().unwrap();
    assert_eq!(c.external_host(), "127.0.0.1");
    assert_eq!(c.external_address(6443), "127.0.0.1:6443");
    c.bind_addr = "[::1]:6443".parse().unwrap();
    assert_eq!(c.external_host(), "[::1]");
    assert_eq!(c.external_address(6443), "[::1]:6443");

    // Wildcard IPv4 resolves to host IPv4 (or 127.0.0.1 fallback).
    let want_v4 = choose_host_ipv4().map_or_else(|| "127.0.0.1".to_owned(), |ip| ip.to_string());
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    assert_eq!(c.external_host(), want_v4);

    // Pure wildcard selection rules for `[::]` (upstream preferIPv6) and `0.0.0.0`.
    let v6 = Some(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42));
    let v4 = Some(Ipv4Addr::new(10, 0, 0, 5));
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6, v4, false),
        "[2001:db8::42]"
    );
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, v4, false),
        "10.0.0.5"
    );
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, v4, true),
        "[::1]"
    );
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, None, false),
        "[::1]"
    );
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6, v4, false),
        "10.0.0.5"
    );
    assert_eq!(
        resolve_wildcard_external_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6, None, false),
        "127.0.0.1"
    );

    // Specific non-loopback binds advertise themselves.
    c.bind_addr = "10.9.8.7:6443".parse().unwrap();
    assert_eq!(c.external_host(), "10.9.8.7");
    c.bind_addr = "[2001:db8::5]:6443".parse().unwrap();
    assert_eq!(c.external_host(), "[2001:db8::5]");

    // Explicit --advertise-host without port gets listener port appended;
    // with port preserves that port without doubling.
    c.bind_addr = "127.0.0.1:6443".parse().unwrap();
    c.advertise_host = Some("api.example.test".into());
    assert_eq!(c.external_host(), "api.example.test");
    assert_eq!(c.external_address(6443), "api.example.test:6443");
    c.advertise_host = Some("api.example.test:9443".into());
    assert_eq!(c.external_host(), "api.example.test:9443");
    assert_eq!(c.external_address(6443), "api.example.test:9443");
    c.advertise_host = Some("[2001:db8::9]:9443".into());
    assert_eq!(c.external_host(), "[2001:db8::9]:9443");
    assert_eq!(c.external_address(6443), "[2001:db8::9]:9443");
    c.advertise_host = Some("2001:db8::9".into());
    assert_eq!(c.external_host(), "[2001:db8::9]");
    assert_eq!(c.external_address(6443), "[2001:db8::9]:6443");
}

/// Conformance `ServiceAccountIssuerDiscovery should support OIDC
/// discovery of service account issuer`: the harness runs `--bind-addr
/// 0.0.0.0:6443 --advertise-host 127.0.0.1 --node-ip <eth0>`; the
/// discovery `jwks_uri` (and the serving-certificate SAN derived from it)
/// must be the pod-reachable `kubernetes` endpoint, never loopback, while
/// the admin kubeconfig keeps the loopback host.
#[test]
#[allow(clippy::cognitive_complexity)]
fn loopback_advertise_host_is_kubeconfig_only_on_cluster_listeners() {
    let mut c = ServerConfig::new("/x");
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    c.node_ip = "192.168.104.4".parse().unwrap();
    for adv in [
        "127.0.0.1",
        "127.0.0.1:6443",
        "localhost",
        "LOCALHOST:9443",
        "::1",
        "[::1]:6443",
    ] {
        c.advertise_host = Some(adv.to_owned());
        assert!(c.is_kubeconfig_only_host(adv), "{adv}");
        assert_eq!(c.external_host(), "192.168.104.4", "{adv}");
        assert_eq!(c.external_address(6443), "192.168.104.4:6443", "{adv}");
        assert_eq!(
            c.kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(192, 168, 104, 4)),
            "{adv}"
        );
    }
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert_eq!(c.server_authority(6443), "127.0.0.1:6443");

    // Specific non-loopback listener: its own address.
    c.bind_addr = "10.9.8.7:6443".parse().unwrap();
    assert_eq!(c.external_host(), "10.9.8.7");

    // Non-loopback advertise hosts are used verbatim.
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    for adv in [
        "203.0.113.5",
        "api.example.test",
        "api.example.test:9443",
        "localhost.example",
    ] {
        c.advertise_host = Some(adv.to_owned());
        assert!(!c.is_kubeconfig_only_host(adv), "{adv}");
        assert_eq!(c.external_host(), adv);
    }

    // Loopback-only listeners keep advertising loopback.
    c.bind_addr = "127.0.0.1:6443".parse().unwrap();
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert!(!c.is_kubeconfig_only_host("127.0.0.1"));
    assert_eq!(c.external_host(), "127.0.0.1");
    c.advertise_host = Some("localhost".to_owned());
    assert_eq!(c.external_host(), "localhost");

    // `[::]` with `bindv6only=1` accepts no IPv4: an IPv4 node IP is never
    // published; the IPv6 bind rules apply. Dual-stack `[::]` may use it.
    c.bind_addr = "[::]:6443".parse().unwrap();
    c.node_ip = "192.168.104.4".parse().unwrap();
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert_eq!(
        c.kubernetes_endpoint_ip(),
        Some(Ipv4Addr::new(192, 168, 104, 4))
    );
    let v6_only_host = c.external_host_with(&|| true);
    assert_ne!(v6_only_host, "192.168.104.4");
    assert!(v6_only_host.parse::<Ipv4Addr>().is_err(), "{v6_only_host}");
    assert_eq!(
        v6_only_host,
        resolve_wildcard_external_host(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            choose_host_ipv6(),
            choose_host_ipv4(),
            true
        )
    );
    assert_eq!(c.external_host_with(&|| false), "192.168.104.4");
    // A specific IPv6 listener never takes the IPv4 endpoint either.
    c.bind_addr = "[2001:db8::5]:6443".parse().unwrap();
    assert_eq!(c.external_host_with(&|| false), "[2001:db8::5]");
    let yes: &dyn Fn() -> bool = &|| true;
    let no: &dyn Fn() -> bool = &|| false;
    assert!(listener_accepts_ipv4("0.0.0.0".parse().unwrap(), yes));
    assert!(!listener_accepts_ipv4("::".parse().unwrap(), yes));
    assert!(listener_accepts_ipv4("::".parse().unwrap(), no));
    assert!(!listener_accepts_ipv4("2001:db8::5".parse().unwrap(), no));

    // No usable `kubernetes` endpoint: fall back to the bind rules.
    c.bind_addr = "[::]:6443".parse().unwrap();
    c.node_ip = "127.0.0.1".parse().unwrap();
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert_eq!(c.kubernetes_endpoint_ip(), None);
    c.advertise_host = None;
    let bind_rule = c.external_host();
    c.advertise_host = Some("127.0.0.1".to_owned());
    assert_eq!(c.external_host(), bind_rule);
}

#[test]
fn advertise_host_defaults_and_ipv6_bracketing() {
    let mut c = ServerConfig::new("/d");
    assert_eq!(c.advertise_host(), "127.0.0.1");
    c.bind_addr = "0.0.0.0:6443".parse().unwrap();
    assert_eq!(c.advertise_host(), "127.0.0.1");
    c.bind_addr = "[::1]:6443".parse().unwrap();
    assert_eq!(c.advertise_host(), "[::1]");
    c.advertise_host = Some("::1".into());
    assert_eq!(c.advertise_host(), "[::1]");
    c.advertise_host = Some("[2001:db8::1]".into());
    assert_eq!(c.advertise_host(), "[2001:db8::1]");
    c.advertise_host = Some("2001:db8::2".into());
    assert_eq!(c.advertise_host(), "[2001:db8::2]");
    c.advertise_host = Some("api.example.test".into());
    assert_eq!(c.advertise_host(), "api.example.test");
}

#[test]
fn parses_and_validates_pod_manifest_path_flag() {
    use crate::cli::{Command, is_known_flag, parse_args};
    assert!(is_known_flag("--pod-manifest-path"));

    let Command::RunSingleNode(default_cfg) = parse_args(["server"]).unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(default_cfg.pod_manifest_path, None);

    let Command::RunSingleNode(cfg) =
        parse_args(["server", "--pod-manifest-path", "/etc/kubernetes/manifests"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(
        cfg.pod_manifest_path,
        Some(PathBuf::from("/etc/kubernetes/manifests"))
    );

    let mut bad = ServerConfig::for_tests("/tmp/x");
    bad.pod_manifest_path = Some(PathBuf::new());
    assert!(bad.validate().is_err());
}

#[test]
fn parses_and_validates_volume_plugin_dir_flag() {
    use crate::cli::{Command, is_known_flag, parse_args};
    assert!(is_known_flag("--volume-plugin-dir"));

    let Command::RunSingleNode(default_cfg) = parse_args(["server"]).unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(default_cfg.volume_plugin_dir, None);
    assert_eq!(
        default_cfg.effective_volume_plugin_dir(),
        PathBuf::from(rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR)
    );

    let Command::RunSingleNode(cfg) = parse_args([
        "server",
        "--volume-plugin-dir",
        "/var/lib/kubelet/volumeplugins",
    ])
    .unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(
        cfg.volume_plugin_dir,
        Some(PathBuf::from("/var/lib/kubelet/volumeplugins"))
    );
    assert_eq!(
        cfg.effective_volume_plugin_dir(),
        PathBuf::from("/var/lib/kubelet/volumeplugins")
    );

    for bad_dir in ["", "relative/path", "/bad\0dir"] {
        let mut bad = ServerConfig::for_tests("/tmp/x");
        bad.volume_plugin_dir = Some(PathBuf::from(bad_dir));
        assert!(bad.validate().is_err(), "{bad_dir:?} must be rejected");
    }
}

#[test]
fn system_log_query_is_opt_in() {
    use crate::cli::{Command, is_known_flag, parse_args};
    assert!(is_known_flag("--enable-system-log-query"));
    for (args, on) in [
        (&["server"][..], false),
        (&["server", "--enable-system-log-query"][..], true),
        (&["server", "--enable-system-log-query=false"][..], false),
    ] {
        let Command::RunSingleNode(cfg) = parse_args(args.iter().copied()).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.enable_system_log_query, on, "{args:?}");
    }
}
