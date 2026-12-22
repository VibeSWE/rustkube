//! Consolidated integration & property test suite for `rk-proxy-model`.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use proptest::prelude::*;
use rk_api_core::{
    ClientIPConfig, LoadBalancerIngress, LoadBalancerStatus, Service, ServicePort, ServiceSpec,
    ServiceStatus, SessionAffinityConfig,
};
use rk_api_discovery::{
    Endpoint, EndpointConditions, EndpointHints, EndpointPort, EndpointSlice, ForZone,
};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_proxy_model::{
    BackendEndpoint, DEFAULT_CLIENT_IP_TIMEOUT_SECONDS, DispatchChange, DispatchKey,
    DispatchTarget, IpCidr, IpFamily, Ipv4Cidr, Ipv6Cidr, LABEL_SERVICE_NAME, LogicalNftState,
    ModelError, ModelErrorKind, Protocol, ProxyConfig, ProxyDiff, ProxyState, RUSTKUBE_MASQ_MARK,
    ServicePortId, ServicePortRule, ServiceUpdate, SessionAffinity, TAILSCALE_RESERVED_MASK,
    TailscaleConfig, TrafficClass, TrafficPolicy, UdpSliceDigest, diff, validate_host_port,
    validate_port,
};

fn make_service(ns: &str, name: &str, spec: ServiceSpec) -> Service {
    Service {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec,
        ..Service::default()
    }
}

fn make_slice(
    ns: &str,
    slice_name: &str,
    svc_name: &str,
    address_type: &str,
    ports: Vec<EndpointPort>,
    endpoints: Vec<Endpoint>,
) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.to_owned());
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: slice_name.to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: address_type.to_owned(),
        ports: Some(ports),
        endpoints: Some(endpoints),
        ..EndpointSlice::default()
    }
}

fn ep_ready(ip: &str, node: Option<&str>) -> Endpoint {
    Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(true),
            serving: Some(true),
            terminating: Some(false),
        },
        node_name: node.map(str::to_owned),
        ..Endpoint::default()
    }
}

#[test]
fn skips_headless_and_external_name_services() {
    let cfg = ProxyConfig::for_node("node-a");
    let headless = make_service(
        "default",
        "db-headless",
        ServiceSpec {
            cluster_ip: "None".to_owned(),
            ports: vec![ServicePort {
                name: "pg".to_owned(),
                protocol: "TCP".to_owned(),
                port: 5432,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let headless_list = make_service(
        "default",
        "db-headless-ips",
        ServiceSpec {
            cluster_ips: vec!["None".to_owned()],
            ports: vec![ServicePort {
                port: 5432,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let external_name = make_service(
        "default",
        "ext-api",
        ServiceSpec {
            type_: "ExternalName".to_owned(),
            external_name: "api.example.com".to_owned(),
            ..ServiceSpec::default()
        },
    );

    let state = ProxyState::from_snapshots(&cfg, &[headless, headless_list, external_name], &[]);
    assert_eq!(state.service_count(), 0);
    assert_eq!(state.dispatch_count(), 0);
}

#[test]
fn dual_stack_cluster_ip_and_named_target_ports() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = make_service(
        "app",
        "web",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.1.10".to_owned(),
            cluster_ips: vec!["10.96.1.10".to_owned(), "fd00:10:96::10".to_owned()],
            ports: vec![
                ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    app_protocol: Some("http".to_owned()),
                    port: 80,
                    target_port: IntOrString::from_str("http-backend"),
                    node_port: 0,
                },
                ServicePort {
                    name: "dns".to_owned(),
                    protocol: "UDP".to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(5353),
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "sctp-ctrl".to_owned(),
                    protocol: "SCTP".to_owned(),
                    port: 38412,
                    target_port: IntOrString::from_int(38412),
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    );

    let slice_v4 = make_slice(
        "app",
        "web-v4",
        "web",
        "IPv4",
        vec![
            // EndpointSlice ports carry the owning ServicePort.name ("http"), with resolved port 8080.
            EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: Some("http".to_owned()),
            },
            EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("sctp-ctrl".to_owned()),
                protocol: Some("SCTP".to_owned()),
                port: Some(38412),
                app_protocol: None,
            },
        ],
        vec![ep_ready("10.244.1.2", Some("node-a"))],
    );

    let slice_v6 = make_slice(
        "app",
        "web-v6",
        "web",
        "IPv6",
        vec![
            EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("sctp-ctrl".to_owned()),
                protocol: Some("SCTP".to_owned()),
                port: Some(38412),
                app_protocol: None,
            },
        ],
        vec![ep_ready("fd00:10:244::2", Some("node-a"))],
    );

    let state = ProxyState::from_snapshots(&cfg, &[svc], &[slice_v4, slice_v6]);
    assert_eq!(state.service_count(), 6);
    assert_eq!(state.dispatch_v4.len(), 3);
    assert_eq!(state.dispatch_v6.len(), 3);
    assert!(state.hairpin_v4.contains(&Ipv4Addr::new(10, 244, 1, 2)));
    assert!(
        state
            .hairpin_v6
            .contains(&"fd00:10:244::2".parse::<Ipv6Addr>().expect("v6"))
    );

    let v4_http = state
        .dispatch_v4
        .get(&DispatchKey::Vip {
            ip: IpAddr::V4(Ipv4Addr::new(10, 96, 1, 10)),
            protocol: Protocol::Tcp,
            port: 80,
        })
        .expect("v4 http dispatch");
    let v4_http_rule = state.services.get(&v4_http.service).expect("v4 http rule");
    assert_eq!(v4_http_rule.app_protocol.as_deref(), Some("http"));
    assert_eq!(
        &*v4_http_rule.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 1, 2)),
            8080
        )]
    );
}

#[test]
fn kep_1669_terminating_fallback_and_serving_false_filtering() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = make_service(
        "default",
        "rolling",
        ServiceSpec {
            cluster_ip: "10.96.2.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );

    // Case 1: 1 ready + 1 terminating-serving + 1 non-serving -> ONLY ready selected!
    let slice_mixed = make_slice(
        "default",
        "rolling-1",
        "rolling",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![
            ep_ready("10.244.0.1", Some("node-a")),
            Endpoint {
                addresses: Some(vec!["10.244.0.2".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(false),
                    serving: Some(true),
                    terminating: Some(true),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.0.3".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(false),
                    serving: Some(false),
                    terminating: Some(true),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
        ],
    );
    let st1 = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[slice_mixed]);
    let r1 = st1.services.values().next().expect("rule");
    assert_eq!(
        &*r1.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 0, 1)),
            8080
        )]
    );

    // Case 2 (RC16FC-07-R12, audit2 R11-1): 1 terminating-serving + 1 Ready
    // with serving=false -> the Ready one routes, as upstream
    // (`topology.go:60-81`: `IsReady()` alone picks the primary set; the
    // serving-terminating one is only a fallback when nothing is Ready).
    let mut slice_term = make_slice(
        "default",
        "rolling-1",
        "rolling",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![
            Endpoint {
                addresses: Some(vec!["10.244.0.2".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(false),
                    serving: Some(true),
                    terminating: Some(true),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
            Endpoint {
                addresses: Some(vec!["10.244.0.3".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(false),
                    terminating: Some(false),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            },
        ],
    );
    let st2 = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[slice_term.clone()]);
    let r2 = st2.services.values().next().expect("rule");
    assert_eq!(
        &*r2.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 0, 3)),
            8080
        )]
    );

    // Case 3: 0 ready + 1 terminating-serving + 1 not-ready serving=false ->
    // falls back to terminating-serving!
    if let Some(ep) = slice_term.endpoints.as_mut().and_then(|eps| eps.get_mut(1)) {
        ep.conditions.ready = Some(false);
    }
    let st3 = ProxyState::from_snapshots(&cfg, &[svc], &[slice_term]);
    let r3 = st3.services.values().next().expect("rule");
    assert_eq!(
        &*r3.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 0, 2)),
            8080
        )]
    );
}

#[test]
fn external_and_internal_traffic_policy_local_and_load_balancer_and_affinity() {
    let cfg = ProxyConfig::for_node("node-a");
    let mut svc = make_service(
        "prod",
        "ingress",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.10.1".to_owned(),
            external_ips: vec!["203.0.113.5".to_owned(), "100.64.1.9".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            internal_traffic_policy: Some("Cluster".to_owned()),
            health_check_node_port: 31_999,
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: Some(Box::new(SessionAffinityConfig {
                client_ip: Some(Box::new(ClientIPConfig {
                    timeout_seconds: Some(3600),
                })),
            })),
            load_balancer_source_ranges: vec!["198.51.100.0/24".to_owned()],
            ports: vec![ServicePort {
                name: "https".to_owned(),
                protocol: "TCP".to_owned(),
                port: 443,
                target_port: IntOrString::from_int(8443),
                node_port: 30_443,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![
                LoadBalancerIngress {
                    ip: "198.51.100.10".to_owned(),
                    ..LoadBalancerIngress::default()
                },
                // Tailscale CGNAT IP excluded by default!
                LoadBalancerIngress {
                    ip: "100.100.1.2".to_owned(),
                    ..LoadBalancerIngress::default()
                },
                // KEP-1860 Proxy mode ingress skipped from VIP programming.
                LoadBalancerIngress {
                    ip: "198.51.100.11".to_owned(),
                    ip_mode: Some("Proxy".to_owned()),
                    ..LoadBalancerIngress::default()
                },
            ],
        },
        ..ServiceStatus::default()
    };

    // Only remote endpoint on `node-b` -> externalTrafficPolicy: Local yields 0 external endpoints,
    // while internalTrafficPolicy: Cluster routes to node-b!
    let slice_remote_only = make_slice(
        "prod",
        "ingress-1",
        "ingress",
        "IPv4",
        vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.2.5", Some("node-b"))],
    );

    let state = ProxyState::from_snapshots(&cfg, &[svc], &[slice_remote_only]);
    let rule = state.services.values().next().expect("ingress rule");
    assert_eq!(rule.node_port, Some(30_443));
    assert_eq!(rule.health_check_node_port, Some(31_999));
    assert_eq!(
        rule.session_affinity,
        SessionAffinity::ClientIp {
            timeout_seconds: 3600
        }
    );
    assert_eq!(rule.internal_traffic_policy, TrafficPolicy::Cluster);
    assert_eq!(rule.external_traffic_policy, TrafficPolicy::Local);
    assert_eq!(rule.internal_endpoints.len(), 1);
    assert!(
        rule.external_endpoints.is_empty(),
        "externalTrafficPolicy: Local with 0 local endpoints must drop cleanly"
    );
    assert_eq!(rule.local_endpoint_count, 0);
    // Tailscale CGNAT excluded from externalIPs and loadBalancer.ingress!
    assert!(
        rule.external_ips
            .contains(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    assert!(
        !rule
            .external_ips
            .contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9)))
    );
    assert!(
        rule.load_balancer_ips
            .contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
    );
    assert!(
        !rule
            .load_balancer_ips
            .contains(&IpAddr::V4(Ipv4Addr::new(100, 100, 1, 2)))
    );
    assert!(
        !rule
            .load_balancer_ips
            .contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)))
    );

    let np_target = state
        .dispatch_v4
        .get(&DispatchKey::NodePort {
            family: IpFamily::V4,
            protocol: Protocol::Tcp,
            port: 30_443,
        })
        .expect("nodeport dispatch");
    assert_eq!(np_target.traffic_class, TrafficClass::External);
    assert!(
        !np_target.masquerade,
        "externalTrafficPolicy: Local must preserve client source IP (no masquerade)"
    );

    let lb_target = state
        .dispatch_v4
        .get(&DispatchKey::Vip {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            protocol: Protocol::Tcp,
            port: 443,
        })
        .expect("lb dispatch");
    assert_eq!(
        lb_target.source_ranges,
        vec![IpCidr::parse("198.51.100.0/24").expect("cidr")]
    );
}

#[test]
fn default_client_ip_affinity_timeout_and_zone_hints_and_validations() {
    let cfg = ProxyConfig::for_node("node-a").with_node_zone("zone-a");
    cfg.validate().expect("valid config");

    let svc = make_service(
        "default",
        "sticky-zonal",
        ServiceSpec {
            cluster_ip: "10.96.3.3".to_owned(),
            session_affinity: "ClientIP".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let slice = make_slice(
        "default",
        "sticky-zonal-1",
        "sticky-zonal",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(80),
            app_protocol: None,
        }],
        vec![
            Endpoint {
                addresses: Some(vec!["10.244.1.1".to_owned()]),
                hints: Some(Box::new(EndpointHints {
                    for_zones: vec![ForZone {
                        name: "zone-a".to_owned(),
                    }],
                    for_nodes: Vec::new(),
                })),
                ..ep_ready("10.244.1.1", Some("node-a"))
            },
            Endpoint {
                addresses: Some(vec!["10.244.2.2".to_owned()]),
                hints: Some(Box::new(EndpointHints {
                    for_zones: vec![ForZone {
                        name: "zone-b".to_owned(),
                    }],
                    for_nodes: Vec::new(),
                })),
                ..ep_ready("10.244.2.2", Some("node-b"))
            },
        ],
    );
    let state = ProxyState::from_snapshots(&cfg, &[svc], &[slice]);
    let rule = state.services.values().next().expect("rule");
    assert_eq!(
        rule.session_affinity,
        SessionAffinity::ClientIp {
            timeout_seconds: DEFAULT_CLIENT_IP_TIMEOUT_SECONDS
        }
    );
    assert_eq!(
        &*rule.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 1, 1)),
            80
        )]
    );

    // Port & Tailscale validation checks.
    assert!(validate_port(0).is_err());
    assert!(validate_port(65_536).is_err());
    assert_eq!(validate_port(8080).expect("port"), 8080);
    assert!(cfg.validate_node_port(29_999).is_err());
    assert_eq!(cfg.validate_node_port(30_080).expect("nodeport"), 30_080);
    assert!(validate_host_port(30_080, Some((30_000, 32_767))).is_err());
    assert_eq!(
        validate_host_port(8080, Some((30_000, 32_767))).expect("hostport"),
        8080
    );

    let ts = TailscaleConfig::default();
    assert_eq!(RUSTKUBE_MASQ_MARK & TAILSCALE_RESERVED_MASK, 0);
    assert!(ts.is_tailscale_cgnat(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(ts.is_tailscale_cgnat(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
    assert!(!ts.is_tailscale_cgnat(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
    assert!(ts.is_tailscale_cgnat("fd7a:115c:a1e0::1".parse().expect("v6")));
    assert!(!ts.is_tailscale_cgnat("fd00:10:96::1".parse().expect("v6")));

    let bad_ts = TailscaleConfig {
        fwmark_masq_bit: 0x0004_0000, // overlaps Tailscale subnet mark!
        ..TailscaleConfig::default()
    };
    assert!(bad_ts.validate().is_err());
    assert!(Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 33).is_err());
    assert!(Ipv6Cidr::new(Ipv6Addr::LOCALHOST, 129).is_err());
}

#[derive(Clone, Debug)]
struct GenService {
    name_idx: u8,
    svc_type: u8,
    ip_octet: u8,
    dual_stack: bool,
    port: u16,
    node_port: u16,
    proto: u8,
    ext_local: bool,
    int_local: bool,
    affinity: bool,
    affinity_timeout: u32,
    has_lb_ip: bool,
    lb_octet: u8,
}

#[derive(Clone, Debug)]
struct GenEndpoint {
    svc_idx: u8,
    v6: bool,
    ip_octet: u8,
    ready: bool,
    serving: bool,
    terminating: bool,
    local_node: bool,
}

fn gen_service_strategy() -> impl Strategy<Value = GenService> {
    let part_a = (
        0u8..8,
        0u8..5, // 0=ClusterIP, 1=NodePort, 2=LoadBalancer, 3=Headless, 4=ExternalName
        1u8..250,
        any::<bool>(),
        prop_oneof![Just(80u16), Just(443u16), Just(53u16), Just(8080u16)],
        30_000u16..30_020,
        0u8..3, // TCP, UDP, SCTP
    );
    let part_b = (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        prop_oneof![Just(0u32), Just(600u32), Just(10_800u32)],
        any::<bool>(),
        1u8..50,
    );
    (part_a, part_b).prop_map(
        |(
            (name_idx, svc_type, ip_octet, dual_stack, port, node_port, proto),
            (ext_local, int_local, affinity, affinity_timeout, has_lb_ip, lb_octet),
        )| GenService {
            name_idx,
            svc_type,
            ip_octet,
            dual_stack,
            port,
            node_port,
            proto,
            ext_local,
            int_local,
            affinity,
            affinity_timeout,
            has_lb_ip,
            lb_octet,
        },
    )
}

fn gen_endpoint_strategy() -> impl Strategy<Value = GenEndpoint> {
    (
        0u8..8,
        any::<bool>(),
        1u8..250,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(svc_idx, v6, ip_octet, ready, serving, terminating, local_node)| GenEndpoint {
                svc_idx,
                v6,
                ip_octet,
                ready,
                serving,
                terminating,
                local_node,
            },
        )
}

fn materialize_snapshot(
    svcs: &[GenService],
    eps: &[GenEndpoint],
) -> (Vec<Service>, Vec<EndpointSlice>) {
    let mut services = Vec::with_capacity(svcs.len());
    for (idx, gs) in svcs.iter().enumerate() {
        let name = format!("svc-{}", gs.name_idx);
        let proto = match gs.proto {
            0 => "TCP",
            1 => "UDP",
            _ => "SCTP",
        };
        let (type_, cluster_ip, cluster_ips) = match gs.svc_type {
            3 => ("ClusterIP", "None".to_owned(), vec!["None".to_owned()]),
            4 => ("ExternalName", String::new(), Vec::new()),
            t => {
                let kind = match t {
                    1 => "NodePort",
                    2 => "LoadBalancer",
                    _ => "ClusterIP",
                };
                let v4 = format!("10.96.{}.{}", idx % 200 + 1, gs.ip_octet);
                let ips = if gs.dual_stack {
                    vec![
                        v4.clone(),
                        format!("fd00:10:96::{:x}:{:x}", idx + 1, gs.ip_octet),
                    ]
                } else {
                    vec![v4.clone()]
                };
                (kind, v4, ips)
            }
        };
        let mut svc = make_service(
            "default",
            &name,
            ServiceSpec {
                type_: type_.to_owned(),
                cluster_ip,
                cluster_ips,
                external_traffic_policy: if gs.ext_local { "Local" } else { "Cluster" }.to_owned(),
                internal_traffic_policy: Some(
                    if gs.int_local { "Local" } else { "Cluster" }.to_owned(),
                ),
                session_affinity: if gs.affinity { "ClientIP" } else { "None" }.to_owned(),
                session_affinity_config: if gs.affinity && gs.affinity_timeout > 0 {
                    Some(Box::new(SessionAffinityConfig {
                        client_ip: Some(Box::new(ClientIPConfig {
                            timeout_seconds: i32::try_from(gs.affinity_timeout).ok(),
                        })),
                    }))
                } else {
                    None
                },
                ports: vec![ServicePort {
                    name: "p0".to_owned(),
                    protocol: proto.to_owned(),
                    port: i32::from(gs.port),
                    target_port: IntOrString::from_int(8080),
                    node_port: i32::from(gs.node_port),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        );
        if gs.svc_type == 2 && gs.has_lb_ip {
            svc.status.load_balancer.ingress.push(LoadBalancerIngress {
                ip: format!("198.51.100.{}", gs.lb_octet),
                ..LoadBalancerIngress::default()
            });
        }
        services.push(svc);
    }

    let mut slices = Vec::with_capacity(eps.len());
    for (idx, ge) in eps.iter().enumerate() {
        let svc_name = format!("svc-{}", ge.svc_idx);
        let addr_type = if ge.v6 { "IPv6" } else { "IPv4" };
        let ip = if ge.v6 {
            format!("fd00:10:244::{:x}:{:x}", idx + 1, ge.ip_octet)
        } else {
            format!("10.244.{}.{}", idx % 200 + 1, ge.ip_octet)
        };
        let node = if ge.local_node { "node-a" } else { "node-b" };
        let slice = make_slice(
            "default",
            &format!("eps-{idx}"),
            &svc_name,
            addr_type,
            vec![
                EndpointPort {
                    name: Some("p0".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                },
                EndpointPort {
                    name: Some("p0".to_owned()),
                    protocol: Some("UDP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                },
                EndpointPort {
                    name: Some("p0".to_owned()),
                    protocol: Some("SCTP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                },
            ],
            vec![Endpoint {
                addresses: Some(vec![ip]),
                conditions: EndpointConditions {
                    ready: Some(ge.ready),
                    serving: Some(ge.serving),
                    terminating: Some(ge.terminating),
                },
                node_name: Some(node.to_owned()),
                ..Endpoint::default()
            }],
        );
        slices.push(slice);
    }
    (services, slices)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn incremental_diff_oracle_matches_fresh_full_reconcile(
        steps in proptest::collection::vec(
            (
                proptest::collection::vec(gen_service_strategy(), 0..8),
                proptest::collection::vec(gen_endpoint_strategy(), 0..12),
            ),
            2..6
        )
    ) {
        let cfg = ProxyConfig::for_node("node-a");
        let mut current = ProxyState::empty(cfg.clone());
        let mut logical = LogicalNftState::from_proxy_state(&current);

        for (svcs_spec, eps_spec) in steps {
            let (svcs, slices) = materialize_snapshot(&svcs_spec, &eps_spec);
            let target = ProxyState::from_snapshots(&cfg, &svcs, &slices);
            let d = diff(&current, &target);

            // Applying diff to logical state MUST equal compiling fresh from scratch!
            logical.apply_diff(&d);
            let fresh_logical = LogicalNftState::from_proxy_state(&target);
            prop_assert_eq!(&logical, &fresh_logical);

            // Applying diff to ProxyState MUST equal `target`!
            // (`udp_slices` is no dataplane input and no part of a diff.)
            let mut patched = current.clone();
            d.apply_to_state(&mut patched);
            patched.udp_slices = target.udp_slices;
            prop_assert_eq!(&patched, &target);

            // Diffing identical states MUST be completely empty.
            prop_assert!(diff(&target, &target).is_empty());

            current = target;
        }
    }
}

#[test]
fn p1_and_p2_model_regressions() {
    let cfg = ProxyConfig::for_node("node-a");

    // P1-1: Overlapping externalIPs & loadBalancer.ingress preserves loadBalancerSourceRanges.
    // P1-4: Internal ClusterIP dispatch has masquerade == false (source-classified in dataplane).
    // P2-1: Explicit timeoutSeconds <= 0 clamps to 1s (not 10800s).
    // P2-2: Explicit nodePort is still served when allocateLoadBalancerNodePorts == false.
    let mut lb_svc = make_service(
        "default",
        "lb-overlap",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.20.1".to_owned(),
            external_ips: vec!["198.51.100.50".to_owned()],
            allocate_load_balancer_node_ports: Some(false),
            load_balancer_source_ranges: vec![
                "203.0.113.0/24".to_owned(),
                "192.0.2.0/24".to_owned(),
            ],
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 31_500,
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: Some(Box::new(SessionAffinityConfig {
                client_ip: Some(Box::new(ClientIPConfig {
                    timeout_seconds: Some(0),
                })),
            })),
            ports: vec![ServicePort {
                name: "https".to_owned(),
                protocol: "TCP".to_owned(),
                port: 443,
                target_port: IntOrString::from_int(8443),
                node_port: 30_443,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    lb_svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "198.51.100.50".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    // P1-10 + P2-3: Terminating local endpoint with omitted `serving` defaults to `serving: true`
    // (independent of `ready: false`), uses ONLY the first IP address, AND does NOT count toward
    // `local_endpoint_count` (which counts only ready non-terminating local endpoints)!
    let slice_term = make_slice(
        "default",
        "lb-overlap-1",
        "lb-overlap",
        "IPv4",
        vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: None,
        }],
        vec![Endpoint {
            addresses: Some(vec!["10.244.1.10".to_owned(), "10.244.1.11".to_owned()]),
            conditions: EndpointConditions {
                ready: Some(false),
                serving: None, // omitted -> must default to true!
                terminating: Some(true),
            },
            node_name: Some("node-a".to_owned()),
            ..Endpoint::default()
        }],
    );

    let st = ProxyState::from_snapshots(&cfg, &[lb_svc], &[slice_term]);
    let rule = st.services.values().next().expect("lb rule");
    assert_eq!(
        rule.session_affinity,
        SessionAffinity::ClientIp { timeout_seconds: 1 },
        "explicit timeoutSeconds <= 0 must clamp to 1s"
    );
    assert_eq!(
        rule.node_port,
        Some(30_443),
        "explicit nodePort must be honored even when allocateLoadBalancerNodePorts == false"
    );
    assert_eq!(
        &*rule.external_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)),
            8443
        )],
        "omitted serving defaults to true and only addresses.first() is used"
    );
    assert_eq!(
        rule.local_endpoint_count, 0,
        "healthCheckNodePort local_endpoint_count must exclude terminating fallback endpoints"
    );

    // P1-4: ClusterIP dispatch must NOT unconditionally set masquerade=true.
    let cluster_target = st
        .dispatch_v4
        .get(&DispatchKey::Vip {
            ip: IpAddr::V4(Ipv4Addr::new(10, 96, 20, 1)),
            protocol: Protocol::Tcp,
            port: 443,
        })
        .expect("cluster dispatch");
    assert!(!cluster_target.masquerade);
    assert_eq!(cluster_target.traffic_class, TrafficClass::Internal);

    // P1-1: Overlapping externalIP + LB ingress preserves loadBalancerSourceRanges!
    let lb_target = st
        .dispatch_v4
        .get(&DispatchKey::Vip {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
            protocol: Protocol::Tcp,
            port: 443,
        })
        .expect("lb dispatch");
    assert_eq!(
        lb_target.source_ranges,
        vec![
            IpCidr::parse("192.0.2.0/24").expect("cidr"),
            IpCidr::parse("203.0.113.0/24").expect("cidr"),
        ]
    );
}

#[test]
fn strict_endpoint_slice_port_matching_and_order_independent_app_protocol() {
    let cfg = ProxyConfig::for_node("node-a");

    // Service with named port "http" (targetPort "http-backend" / 8080) and unnamed port.
    let svc_named = make_service(
        "default",
        "strict",
        ServiceSpec {
            cluster_ip: "10.96.30.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );

    // 1. Slice with empty `ports` must NOT synthesize numeric port 8080!
    let slice_empty_ports = make_slice(
        "default",
        "strict-empty",
        "strict",
        "IPv4",
        Vec::new(),
        vec![ep_ready("10.244.1.1", Some("node-a"))],
    );
    // 2. Slice with mismatched EndpointPort.name ("other", port 8080) must NOT match "http"!
    let slice_mismatch = make_slice(
        "default",
        "strict-mismatch",
        "strict",
        "IPv4",
        vec![EndpointPort {
            name: Some("other".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.1.2", Some("node-a"))],
    );
    let st_none = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_named),
        &[slice_empty_ports, slice_mismatch],
    );
    let r_none = st_none.services.values().next().expect("rule");
    assert!(
        r_none.internal_endpoints.is_empty(),
        "empty slice.ports and mismatched EndpointPort.name must yield 0 endpoints"
    );

    // 3. Unnamed ServicePort (name == "") matches EndpointPort with name: None or Some("").
    let svc_unnamed = make_service(
        "default",
        "unnamed",
        ServiceSpec {
            cluster_ip: "10.96.30.2".to_owned(),
            ports: vec![ServicePort {
                name: String::new(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let slice_unnamed = make_slice(
        "default",
        "unnamed-1",
        "unnamed",
        "IPv4",
        vec![EndpointPort {
            name: None,
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.1.3", Some("node-a"))],
    );
    let st_unnamed = ProxyState::from_snapshots(&cfg, &[svc_unnamed], &[slice_unnamed]);
    assert_eq!(
        st_unnamed
            .services
            .values()
            .next()
            .expect("rule")
            .internal_endpoints
            .len(),
        1
    );

    // 4. P2-7: Reversing EndpointSlice order with different `appProtocol` produces identical ProxyState!
    let slice_a = make_slice(
        "default",
        "strict-a",
        "strict",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: Some("https".to_owned()),
        }],
        vec![ep_ready("10.244.1.4", Some("node-a"))],
    );
    let slice_b = make_slice(
        "default",
        "strict-b",
        "strict",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: Some("http".to_owned()),
        }],
        vec![ep_ready("10.244.1.5", Some("node-a"))],
    );
    let st_ab = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_named),
        &[slice_a.clone(), slice_b.clone()],
    );
    let st_ba = ProxyState::from_snapshots(&cfg, &[svc_named], &[slice_b, slice_a]);
    assert_eq!(st_ab, st_ba);
    assert!(diff(&st_ab, &st_ba).is_empty());
    assert_eq!(
        st_ab
            .services
            .values()
            .next()
            .expect("rule")
            .app_protocol
            .as_deref(),
        Some("http")
    );
}

#[test]
fn r3_cluster_endpoints_and_service_wide_distinct_local_endpoint_count() {
    let cfg = ProxyConfig::for_node("node-a");

    // 1. Both internalTrafficPolicy=Local and externalTrafficPolicy=Local with only remote pod ->
    //    internal_endpoints & external_endpoints are empty, while cluster_endpoints retains remote pod!
    let svc_both_local = make_service(
        "default",
        "both-local",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.70.1".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_701,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let remote_slice = make_slice(
        "default",
        "both-local-1",
        "both-local",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.2.50", Some("node-b"))],
    );
    let st_local = ProxyState::from_snapshots(&cfg, &[svc_both_local], &[remote_slice]);
    let r_local = st_local.services.values().next().expect("rule");
    assert!(r_local.internal_endpoints.is_empty());
    assert!(r_local.external_endpoints.is_empty());
    assert_eq!(
        &*r_local.cluster_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 244, 2, 50)),
            8080
        )]
    );

    // 2. Multi-port Service with 2 distinct ready local endpoints serving different ports ->
    //    local_endpoint_count == 2 (service-wide distinct IPs, NOT max over ports!).
    let svc_multi = make_service(
        "prod",
        "multi-hc",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.70.2".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 31_702,
            ports: vec![
                ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_int(8080),
                    node_port: 30_702,
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "metrics".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 9090,
                    target_port: IntOrString::from_int(9090),
                    node_port: 30_703,
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    );
    let slice_p1 = make_slice(
        "prod",
        "multi-hc-http",
        "multi-hc",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.1.10", Some("node-a"))],
    );
    let slice_p2 = make_slice(
        "prod",
        "multi-hc-metrics",
        "multi-hc",
        "IPv4",
        vec![EndpointPort {
            name: Some("metrics".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(9090),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.1.11", Some("node-a"))],
    );
    let st_distinct = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_multi),
        &[slice_p1.clone(), slice_p2],
    );
    assert_eq!(st_distinct.services.len(), 2);
    for rule in st_distinct.services.values() {
        assert_eq!(rule.local_endpoint_count, 2);
        assert_eq!(rule.local_ready_ips.len(), 1);
    }

    // Same local pod serving BOTH ports deduplicates to 1!
    let slice_same = make_slice(
        "prod",
        "multi-hc-metrics-same",
        "multi-hc",
        "IPv4",
        vec![EndpointPort {
            name: Some("metrics".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(9090),
            app_protocol: None,
        }],
        vec![ep_ready("10.244.1.10", Some("node-a"))],
    );
    let st_dedup = ProxyState::from_snapshots(&cfg, &[svc_multi], &[slice_p1, slice_same]);
    for rule in st_dedup.services.values() {
        assert_eq!(rule.local_endpoint_count, 1);
    }
}

/// `ep_ready` carrying a single `forZones` hint.
fn ep_zoned(ip: &str, node: &str, zone: &str) -> Endpoint {
    Endpoint {
        hints: Some(Box::new(EndpointHints {
            for_zones: vec![ForZone {
                name: zone.to_owned(),
            }],
            for_nodes: Vec::new(),
        })),
        ..ep_ready(ip, Some(node))
    }
}

/// Endpoint selection returns sorted, deduplicated copies per traffic class
/// even when the same bucket serves several classes and the input carries
/// unsorted duplicates across slices (internal Local, external and cluster-wide
/// Cluster with topology hints, then without a node zone).
#[test]
fn shared_endpoint_buckets_yield_sorted_deduplicated_lists_per_traffic_class() {
    let svc = make_service(
        "prod",
        "dups",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.9.1".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                node_port: 30_900,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let port = || {
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }]
    };
    let slices = [
        make_slice(
            "prod",
            "dups-a",
            "dups",
            "IPv4",
            port(),
            vec![
                ep_zoned("10.244.0.9", "node-a", "z1"),
                ep_zoned("10.244.0.3", "node-b", "z1"),
                ep_zoned("10.244.0.9", "node-a", "z1"),
            ],
        ),
        make_slice(
            "prod",
            "dups-b",
            "dups",
            "IPv4",
            port(),
            vec![
                ep_zoned("10.244.0.3", "node-b", "z1"),
                ep_zoned("10.244.0.5", "node-a", "z2"),
                ep_zoned("10.244.0.1", "node-c", "z1"),
            ],
        ),
    ];
    let be = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 0, last)), 8080);

    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.node_zone = Some("z1".to_owned());
    let zoned = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &slices);
    assert_eq!(zoned.services.len(), 1);
    let rule = zoned.services.values().next().expect("rule");
    assert_eq!(&*rule.internal_endpoints, &[be(5), be(9)]);
    assert_eq!(&*rule.external_endpoints, &[be(1), be(3), be(9)]);
    assert_eq!(&*rule.cluster_endpoints, &[be(1), be(3), be(9)]);
    assert!(std::sync::Arc::ptr_eq(
        &rule.external_endpoints,
        &rule.cluster_endpoints
    ));
    assert_eq!(rule.local_endpoint_count, 2);
    assert!(
        rule.local_ready_ips.is_empty(),
        "local_ready_ips is only populated when healthCheckNodePort is set"
    );

    cfg.node_zone = None;
    let unzoned = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &slices);
    let rule = unzoned.services.values().next().expect("rule");
    assert_eq!(&*rule.internal_endpoints, &[be(5), be(9)]);
    assert_eq!(&*rule.external_endpoints, &[be(1), be(3), be(5), be(9)]);
    assert_eq!(&*rule.cluster_endpoints, &[be(1), be(3), be(5), be(9)]);
    assert!(std::sync::Arc::ptr_eq(
        &rule.external_endpoints,
        &rule.cluster_endpoints
    ));

    let mut svc = svc;
    for (internal, external) in [
        ("Local", "Local"),
        ("Cluster", "Local"),
        ("Cluster", "Cluster"),
    ] {
        svc.spec.internal_traffic_policy = Some(internal.to_owned());
        svc.spec.external_traffic_policy = external.to_owned();
        let state = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &slices);
        let current = state.services.values().next().expect("rule");
        let expected = |policy: &str| {
            if policy == "Local" {
                &rule.internal_endpoints
            } else {
                &rule.cluster_endpoints
            }
        };
        assert_eq!(&current.internal_endpoints, expected(internal));
        assert_eq!(&current.external_endpoints, expected(external));
        assert_eq!(current.cluster_endpoints, rule.cluster_endpoints);
        assert_eq!(current.local_endpoint_count, 2);
    }
}

/// Service-id triple `(deleted, updated, added)`.
type ServiceIdLists = (
    Vec<rk_proxy_model::ServicePortId>,
    Vec<rk_proxy_model::ServicePortId>,
    Vec<rk_proxy_model::ServicePortId>,
);

/// Lookup-based reference for the service part of [`diff`] (the algorithm the
/// merge-join replaced): deleted and updated ids in `old` key order, added ids
/// in `new` key order.
fn reference_service_diff(old: &ProxyState, new: &ProxyState) -> ServiceIdLists {
    let mut deleted = Vec::new();
    let mut updated = Vec::new();
    for (id, old_rule) in &old.services {
        match new.services.get(id) {
            None => deleted.push(id.clone()),
            Some(new_rule) if new_rule != old_rule => updated.push(id.clone()),
            Some(_) => {}
        }
    }
    let added = new
        .services
        .keys()
        .filter(|id| !old.services.contains_key(*id))
        .cloned()
        .collect();
    (deleted, updated, added)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn merge_join_service_diff_matches_lookup_reference(
        old_svcs in proptest::collection::vec(gen_service_strategy(), 0..8),
        old_eps in proptest::collection::vec(gen_endpoint_strategy(), 0..12),
        new_svcs in proptest::collection::vec(gen_service_strategy(), 0..8),
        new_eps in proptest::collection::vec(gen_endpoint_strategy(), 0..12),
    ) {
        let cfg = ProxyConfig::for_node("node-a");
        let (svcs_a, slices_a) = materialize_snapshot(&old_svcs, &old_eps);
        let (svcs_b, slices_b) = materialize_snapshot(&new_svcs, &new_eps);
        let old = ProxyState::from_snapshots(&cfg, &svcs_a, &slices_a);
        let new = ProxyState::from_snapshots(&cfg, &svcs_b, &slices_b);
        let d = diff(&old, &new);
        let (deleted, updated, added) = reference_service_diff(&old, &new);
        prop_assert_eq!(&d.deleted_services, &deleted);
        let updated_ids: Vec<_> = d.updated_services.iter().map(|u| u.id.clone()).collect();
        prop_assert_eq!(updated_ids, updated);
        let added_ids: Vec<_> = d.added_services.iter().map(|r| r.id.clone()).collect();
        prop_assert_eq!(added_ids, added);
        for upd in &d.updated_services {
            prop_assert_eq!(old.services.get(&upd.id), Some(&upd.old));
            prop_assert_eq!(new.services.get(&upd.id), Some(&upd.new));
        }
    }

    #[test]
    fn incremental_dirty_services_matches_full_compile_and_rollback(
        old_svcs in proptest::collection::vec(gen_service_strategy(), 0..8),
        old_eps in proptest::collection::vec(gen_endpoint_strategy(), 0..12),
        new_svcs in proptest::collection::vec(gen_service_strategy(), 0..8),
        new_eps in proptest::collection::vec(gen_endpoint_strategy(), 0..12),
    ) {
        use std::collections::{BTreeMap, BTreeSet};
        use rk_proxy_model::{DirtyServiceInput, LABEL_SERVICE_NAME};

        let cfg = ProxyConfig::for_node("node-a");
        let (raw_svcs_a, slices_a) = materialize_snapshot(&old_svcs, &old_eps);
        let (raw_svcs_b, slices_b) = materialize_snapshot(&new_svcs, &new_eps);

        // Deduplicate by `(namespace, name)` to match Kubernetes API / informer cache
        // uniqueness semantics (at most one Service per `(namespace, name)`).
        fn dedup_svcs(svcs: Vec<Service>) -> Vec<Service> {
            let mut m = BTreeMap::new();
            for s in svcs {
                m.insert((s.metadata.namespace.clone(), s.metadata.name.clone()), s);
            }
            m.into_values().collect()
        }
        let svcs_a = dedup_svcs(raw_svcs_a);
        let svcs_b = dedup_svcs(raw_svcs_b);

        let initial = ProxyState::from_snapshot_refs(&cfg, &svcs_a, &slices_a);
        let full_target = ProxyState::from_snapshot_refs(&cfg, &svcs_b, &slices_b);
        let full_diff = diff(&initial, &full_target);

        // Compute the exact set of `(namespace, service_name)` keys that differed
        // between snapshot A and snapshot B (either Service or EndpointSlice changed).
        fn map_svcs(svcs: &[Service]) -> BTreeMap<(String, String), &Service> {
            let mut m = BTreeMap::new();
            for s in svcs {
                m.insert((s.metadata.namespace.clone(), s.metadata.name.clone()), s);
            }
            m
        }
        fn map_slices(slices: &[EndpointSlice]) -> BTreeMap<(String, String), Vec<&EndpointSlice>> {
            let mut m: BTreeMap<(String, String), Vec<&EndpointSlice>> = BTreeMap::new();
            for sl in slices {
                if let Some(svc_name) = sl
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(LABEL_SERVICE_NAME))
                    .filter(|s| !s.is_empty())
                {
                    m.entry((sl.metadata.namespace.clone(), svc_name.clone()))
                        .or_default()
                        .push(sl);
                }
            }
            m
        }

        let svcs_a_map = map_svcs(&svcs_a);
        let svcs_b_map = map_svcs(&svcs_b);
        let slices_a_map = map_slices(&slices_a);
        let slices_b_map = map_slices(&slices_b);

        let mut all_keys: BTreeSet<(String, String)> = BTreeSet::new();
        all_keys.extend(svcs_a_map.keys().cloned());
        all_keys.extend(svcs_b_map.keys().cloned());
        all_keys.extend(slices_a_map.keys().cloned());
        all_keys.extend(slices_b_map.keys().cloned());

        let dirty_keys: Vec<(String, String)> = all_keys
            .into_iter()
            .filter(|k| {
                svcs_a_map.get(k) != svcs_b_map.get(k)
                    || slices_a_map.get(k) != slices_b_map.get(k)
            })
            .collect();

        let empty_slices: Vec<&EndpointSlice> = Vec::new();
        let inputs: Vec<DirtyServiceInput<'_>> = dirty_keys
            .iter()
            .map(|k| DirtyServiceInput {
                namespace: &k.0,
                name: &k.1,
                service: svcs_b_map.get(k).copied(),
                slices: slices_b_map.get(k).map_or(&empty_slices, |v| v).as_slice(),
            })
            .collect();

        let mut incremental = initial.clone();
        let (inc_diff, undo) = incremental.apply_dirty_services(&inputs);

        // Incremental compiled state and diff MUST be bit-for-bit identical to full rebuild!
        prop_assert_eq!(&incremental, &full_target);
        prop_assert_eq!(&inc_diff, &full_diff);

        // O(Δ) rollback MUST restore exact pre-update state!
        undo.rollback(&mut incremental);
        prop_assert_eq!(&incremental, &initial);
    }
}

#[test]
fn incremental_dirty_services_handles_vip_conflict_promotion_and_shared_hairpin() {
    use rk_proxy_model::DirtyServiceInput;

    let cfg = ProxyConfig::for_node("node-a");

    let mk_spec = |cluster_ip: &str| ServiceSpec {
        type_: "ClusterIP".to_owned(),
        cluster_ip: cluster_ip.to_owned(),
        external_ips: vec!["198.51.100.5".to_owned()],
        ports: vec![ServicePort {
            name: "http".to_owned(),
            protocol: "TCP".to_owned(),
            port: 80,
            ..ServicePort::default()
        }],
        ..ServiceSpec::default()
    };

    // Two services sharing both an externalIP (conflict!) and a backend pod IP (shared hairpin!).
    let svc_a = make_service("default", "svc-a", mk_spec("10.96.0.10"));
    let svc_b = make_service("default", "svc-b", mk_spec("10.96.0.11"));

    let ep_port = vec![EndpointPort {
        name: Some("http".to_owned()),
        protocol: Some("TCP".to_owned()),
        port: Some(8080),
        ..EndpointPort::default()
    }];
    let ep_a = make_slice(
        "default",
        "svc-a-1",
        "svc-a",
        "IPv4",
        ep_port.clone(),
        vec![ep_ready("10.244.0.9", Some("node-a"))],
    );
    let ep_b = make_slice(
        "default",
        "svc-b-1",
        "svc-b",
        "IPv4",
        ep_port,
        vec![ep_ready("10.244.0.9", Some("node-a"))],
    );

    // Initial state: svc-a wins the shared externalIP 198.51.100.5 because "svc-a" < "svc-b".
    let initial = ProxyState::from_snapshots(
        &cfg,
        &[svc_a.clone(), svc_b.clone()],
        &[ep_a.clone(), ep_b.clone()],
    );

    // Step 1: Delete svc-a -> svc-b MUST be promoted to own 198.51.100.5, while shared
    // hairpin IP 10.244.0.9 MUST remain in hairpin_v4 because svc-b still references it!
    let full_after_del_a = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc_b),
        std::slice::from_ref(&ep_b),
    );
    let expected_diff_1 = diff(&initial, &full_after_del_a);

    let mut inc = initial.clone();
    let (inc_diff_1, undo_1) = inc.apply_dirty_services(&[DirtyServiceInput {
        namespace: "default",
        name: "svc-a",
        service: None,
        slices: &[],
    }]);
    assert_eq!(inc, full_after_del_a);
    assert_eq!(inc_diff_1, expected_diff_1);
    assert!(inc.hairpin_v4.contains(&Ipv4Addr::new(10, 244, 0, 9)));

    // Step 2: Re-add svc-a -> svc-a MUST preempt svc-b on 198.51.100.5!
    let expected_diff_2 = diff(&full_after_del_a, &initial);
    let (inc_diff_2, undo_2) = inc.apply_dirty_services(&[DirtyServiceInput {
        namespace: "default",
        name: "svc-a",
        service: Some(&svc_a),
        slices: &[&ep_a],
    }]);
    assert_eq!(inc, initial);
    assert_eq!(inc_diff_2, expected_diff_2);

    // Verify rollback of both steps.
    undo_2.rollback(&mut inc);
    assert_eq!(inc, full_after_del_a);
    undo_1.rollback(&mut inc);
    assert_eq!(inc, initial);
}

/// KEP-2433 safeguard: topology hints are used only when EVERY ready
/// endpoint carries a zone hint and one of them is for this node's zone;
/// otherwise every ready endpoint stays a backend (never an empty list).
#[test]
fn topology_hints_fall_back_to_all_endpoints_unless_complete_and_matching() {
    let svc = make_service(
        "prod",
        "topo",
        ServiceSpec {
            cluster_ip: "10.96.9.2".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let port = || {
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(80),
            app_protocol: None,
        }]
    };
    let be = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 0, last)), 80);
    let cfg = ProxyConfig::for_node("node-a").with_node_zone("z1");
    let cluster = |eps: Vec<Endpoint>| {
        let slice = make_slice("prod", "topo-1", "topo", "IPv4", port(), eps);
        let state = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[slice]);
        state
            .services
            .values()
            .next()
            .expect("rule")
            .internal_endpoints
            .clone()
    };
    // One endpoint without hints: hints are ignored.
    assert_eq!(
        &*cluster(vec![
            ep_zoned("10.244.0.1", "node-a", "z1"),
            ep_ready("10.244.0.2", Some("node-b")),
        ]),
        &[be(1), be(2)]
    );
    // Every endpoint hinted, none for this zone: all endpoints, not none.
    assert_eq!(
        &*cluster(vec![
            ep_zoned("10.244.0.1", "node-b", "z2"),
            ep_zoned("10.244.0.2", "node-c", "z3"),
        ]),
        &[be(1), be(2)]
    );
    // Complete hints with a match: only this zone's endpoints.
    assert_eq!(
        &*cluster(vec![
            ep_zoned("10.244.0.1", "node-a", "z1"),
            ep_zoned("10.244.0.2", "node-b", "z2"),
        ]),
        &[be(1)]
    );
}

#[test]
fn cidr_membership_is_per_family_and_prefix_exact() {
    let v4 = IpCidr::parse("10.96.0.0/12").expect("v4 cidr");
    let v6 = IpCidr::parse("fd00:10:96::/112").expect("v6 cidr");
    let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
    assert!(v4.contains(ip("10.96.0.1")));
    assert!(v4.contains(ip("10.111.255.255")));
    assert!(!v4.contains(ip("10.112.0.0")));
    assert!(!v4.contains(ip("fd00:10:96::1")));
    assert!(v6.contains(ip("fd00:10:96::ffff")));
    assert!(!v6.contains(ip("fd00:10:96::1:0")));
    assert!(!v6.contains(ip("10.96.0.1")));
}

/// The NodePort range is inclusive at both ends and must be non-empty and
/// start above 0; Tailscale CGNAT addresses are dropped from NodePort binds
/// only when asked.
#[test]
fn node_port_range_validation_and_cgnat_exclusion() {
    let cfg = ProxyConfig::for_node("node-a");
    let (min, max) = cfg.node_port_range;
    cfg.validate().expect("default config");
    assert_eq!(cfg.validate_node_port(i32::from(min)).expect("min"), min);
    assert_eq!(cfg.validate_node_port(i32::from(max)).expect("max"), max);
    assert!(cfg.validate_node_port(i32::from(max) + 1).is_err());
    for (lo, hi) in [(0, 100), (200, 100)] {
        assert!(
            ProxyConfig::for_node("n")
                .with_node_port_range(lo, hi)
                .validate()
                .is_err(),
            "({lo}, {hi})"
        );
    }
    ProxyConfig::for_node("n")
        .with_node_port_range(100, 100)
        .validate()
        .expect("a one-port range");

    let mut cfg = ProxyConfig::for_node("node-a");
    let cgnat = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    cfg.node_port_addresses = vec![cgnat, lan];
    cfg.tailscale.exclude_cgnat_from_nodeport = true;
    assert_eq!(cfg.effective_node_port_addresses(), vec![lan]);
    cfg.tailscale.exclude_cgnat_from_nodeport = false;
    assert_eq!(cfg.effective_node_port_addresses(), vec![cgnat, lan]);
}

/// The incremental diff names exactly what changed in an updated service:
/// endpoints added and removed per class, and affinity / traffic-policy
/// flips (internal OR external); an unchanged state is an empty diff.
#[test]
fn service_update_diff_reports_endpoint_affinity_and_policy_changes() {
    let cfg = ProxyConfig::for_node("node-a");
    let state = |affinity: &str, itp: &str, etp: &str, ips: &[&str]| {
        let svc = make_service(
            "prod",
            "web",
            ServiceSpec {
                type_: "NodePort".to_owned(),
                cluster_ip: "10.96.9.3".to_owned(),
                session_affinity: affinity.to_owned(),
                internal_traffic_policy: Some(itp.to_owned()),
                external_traffic_policy: etp.to_owned(),
                ports: vec![ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    node_port: 30_901,
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        );
        let eps = ips.iter().map(|ip| ep_ready(ip, Some("node-a"))).collect();
        let slice = make_slice(
            "prod",
            "web-1",
            "web",
            "IPv4",
            vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(80),
                app_protocol: None,
            }],
            eps,
        );
        ProxyState::from_snapshots(&cfg, &[svc], &[slice])
    };
    let be = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 0, last)), 80);

    let old = state("None", "Cluster", "Cluster", &["10.244.0.1", "10.244.0.2"]);
    let same = old.diff(&old);
    assert!(same.is_empty());
    assert_eq!(same.touched_service_count(), 0);

    let new = state(
        "ClientIP",
        "Cluster",
        "Cluster",
        &["10.244.0.2", "10.244.0.3"],
    );
    let d = old.diff(&new);
    assert_eq!(d, diff(&old, &new));
    assert!(!d.is_empty());
    assert_eq!(d.touched_service_count(), 1);
    let u = &d.updated_services[0];
    assert_eq!(
        (
            u.added_internal_endpoints.clone(),
            u.removed_internal_endpoints.clone()
        ),
        (vec![be(3)], vec![be(1)])
    );
    assert_eq!(
        (
            u.added_external_endpoints.clone(),
            u.removed_external_endpoints.clone()
        ),
        (vec![be(3)], vec![be(1)])
    );
    assert!(u.affinity_changed);
    assert!(!u.policy_changed);

    // The reverse direction: new endpoints that sort before every old one.
    let back = new.diff(&old);
    let u = &back.updated_services[0];
    assert_eq!(
        (
            u.added_internal_endpoints.clone(),
            u.removed_internal_endpoints.clone()
        ),
        (vec![be(1)], vec![be(3)])
    );

    for (itp, etp) in [("Local", "Cluster"), ("Cluster", "Local")] {
        let flipped = state("None", itp, etp, &["10.244.0.1", "10.244.0.2"]);
        let d = old.diff(&flipped);
        assert_eq!(d.updated_services.len(), 1, "{itp}/{etp}");
        let u = &d.updated_services[0];
        assert!(u.policy_changed, "{itp}/{etp}");
        assert!(!u.affinity_changed, "{itp}/{etp}");
        assert!(u.added_internal_endpoints.is_empty() && u.removed_internal_endpoints.is_empty());
    }
}

/// RC16FC-07-R3-2: `serving_endpoints` is every `serving` endpoint (upstream
/// `IsServing()`), whatever its readiness, termination, node or the traffic
/// policy; an address listed twice counts once, a non-terminating entry winning
/// (upstream `endpointslicecache.go` `addEndpoints`).
#[test]
fn serving_endpoints_follow_upstream_is_serving() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = make_service(
        "default",
        "dns",
        ServiceSpec {
            cluster_ip: "10.96.7.7".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let ep = |ip: &str, ready: bool, serving: bool, terminating: bool| Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(ready),
            serving: Some(serving),
            terminating: Some(terminating),
        },
        node_name: Some("node-b".to_owned()),
        ..Endpoint::default()
    };
    let port = || {
        vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]
    };
    let s1 = make_slice(
        "default",
        "dns-1",
        "dns",
        "IPv4",
        port(),
        vec![
            ep("10.244.7.1", true, true, false),  // ready, remote node
            ep("10.244.7.2", false, true, true),  // draining, still serving
            ep("10.244.7.3", false, false, true), // terminating, not serving
            ep("10.244.7.4", false, true, true),  // superseded below
            ep("10.244.7.5", true, true, false),  // a later terminating copy loses
            ep("10.244.7.6", false, true, false), // serving, not ready
            ep("fd00::7", true, true, false),     // other family
        ],
    );
    let s2 = make_slice(
        "default",
        "dns-2",
        "dns",
        "IPv4",
        port(),
        vec![
            ep("10.244.7.4", false, false, false),
            ep("10.244.7.5", false, false, true),
        ],
    );
    let st = ProxyState::from_snapshots(&cfg, &[svc], &[s1, s2]);
    let rule = st.services.values().next().expect("rule");
    let be = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 7, last)), 5353);
    assert_eq!(rule.serving_endpoints, vec![be(1), be(2), be(5), be(6)]);
    // The new-connection targets are unchanged: Local policy, no local endpoint.
    assert!(rule.internal_endpoints.is_empty());
    assert_eq!(&*rule.cluster_endpoints, &[be(1), be(5)]);
}

/// RC16FC-07-R11 (audit2 R10-2): upstream resolves an `ip:port` listed by
/// several entries BEFORE categorizing it (endpointslicecache.go:235-249):
/// the first seen, replaced by a later non-terminating one. Routing and the
/// serving set come from that same winner. With pod IP reuse, a newer
/// non-terminating, non-serving copy of B supersedes a terminating serving
/// one: B neither serves nor routes (not even as the terminating fallback),
/// in either slice order, for every traffic class; a TCP port alike.
#[test]
fn r11_superseded_duplicate_endpoint_neither_routes_nor_serves() {
    let cfg = ProxyConfig::for_node("node-a");
    for protocol in ["UDP", "TCP"] {
        let svc = make_service(
            "default",
            "dns",
            ServiceSpec {
                cluster_ip: "10.96.7.8".to_owned(),
                ports: vec![ServicePort {
                    name: "dns".to_owned(),
                    protocol: protocol.to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(5353),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        );
        let ep = |serving: bool, terminating: bool| Endpoint {
            addresses: Some(vec!["10.244.8.2".to_owned()]),
            conditions: EndpointConditions {
                ready: Some(false),
                serving: Some(serving),
                terminating: Some(terminating),
            },
            node_name: Some("node-a".to_owned()),
            ..Endpoint::default()
        };
        let port = || {
            vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some(protocol.to_owned()),
                port: Some(5353),
                app_protocol: None,
            }]
        };
        let draining = make_slice(
            "default",
            "dns-1",
            "dns",
            "IPv4",
            port(),
            vec![ep(true, true)],
        );
        let reused = make_slice(
            "default",
            "dns-2",
            "dns",
            "IPv4",
            port(),
            vec![ep(false, false)],
        );
        for slices in [[draining.clone(), reused.clone()], [reused, draining]] {
            let st = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &slices);
            let rule = st.services.values().next().expect("rule");
            let what = format!("{protocol} {}", slices[0].metadata.name);
            assert!(rule.cluster_endpoints.is_empty(), "{what}: cluster");
            assert!(rule.internal_endpoints.is_empty(), "{what}: internal");
            assert!(rule.external_endpoints.is_empty(), "{what}: external");
            assert!(rule.serving_endpoints.is_empty(), "{what}: serving");
        }
    }
}

/// RC16FC-07-R12 (audit2 R11-1): `publishNotReadyAddresses` reuse. The
/// EndpointSlice controller publishes every address Ready=true for such a
/// Service, so a terminating serving copy of B (10.244.8.2) and its
/// unready replacement (serving=false, not terminating) are both Ready.
/// The replacement wins duplicate resolution (the later non-terminating
/// one, endpointslicecache.go:235-249) in either slice order and, being
/// Ready, routes for TCP and UDP alike under both internal traffic
/// policies (`topology.go:60-81,99-122`); it is not serving, so the UDP
/// serving set is empty.
#[test]
fn r12_r11_1_published_ready_replacement_keeps_its_route() {
    let cfg = ProxyConfig::for_node("node-a");
    let be = BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 8, 2)), 5353);
    for protocol in ["UDP", "TCP"] {
        for itp in ["Cluster", "Local"] {
            let svc = make_service(
                "default",
                "dns",
                ServiceSpec {
                    cluster_ip: "10.96.7.9".to_owned(),
                    publish_not_ready_addresses: true,
                    internal_traffic_policy: Some(itp.to_owned()),
                    ports: vec![ServicePort {
                        name: "dns".to_owned(),
                        protocol: protocol.to_owned(),
                        port: 53,
                        target_port: IntOrString::from_int(5353),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
            );
            let ep = |serving: bool, terminating: bool| Endpoint {
                addresses: Some(vec!["10.244.8.2".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    serving: Some(serving),
                    terminating: Some(terminating),
                },
                node_name: Some("node-a".to_owned()),
                ..Endpoint::default()
            };
            let port = || {
                vec![EndpointPort {
                    name: Some("dns".to_owned()),
                    protocol: Some(protocol.to_owned()),
                    port: Some(5353),
                    app_protocol: None,
                }]
            };
            let draining = make_slice(
                "default",
                "dns-1",
                "dns",
                "IPv4",
                port(),
                vec![ep(true, true)],
            );
            let replacement = make_slice(
                "default",
                "dns-2",
                "dns",
                "IPv4",
                port(),
                vec![ep(false, false)],
            );
            for slices in [
                [draining.clone(), replacement.clone()],
                [replacement, draining],
            ] {
                let st = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &slices);
                let rule = st.services.values().next().expect("rule");
                let what = format!("{protocol} {itp} {}", slices[0].metadata.name);
                assert_eq!(&*rule.cluster_endpoints, &[be], "{what}: cluster");
                assert_eq!(&*rule.internal_endpoints, &[be], "{what}: internal");
                assert!(rule.serving_endpoints.is_empty(), "{what}: serving");
            }
        }
    }
}

/// RC16FC-07-R12-2 (regression guard): a Local UDP LoadBalancer whose
/// node-local endpoints are a Ready terminating A (`serving=false`, as
/// `publishNotReadyAddresses` publishes a stopping pod) and a Ready B at a
/// different IP, plus a Ready remote C. Upstream categorizes by `IsReady()`
/// (`topology.go:60-81,99-122`) and counts distinct local Ready IPs for
/// `healthCheckNodePort` (`endpointschangetracker.go:270-298`): A and B
/// route for external (Local) traffic and both count; A, B and C route for
/// cluster traffic. The UDP serving set follows `IsServing()` alone: B and
/// C, not A.
#[test]
fn r12_2_local_lb_counts_a_ready_terminating_endpoint_for_health() {
    let cfg = ProxyConfig::for_node("node-a");
    let mut svc = make_service(
        "default",
        "dns-lb",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.7.10".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 31_998,
            publish_not_ready_addresses: true,
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "203.0.113.20".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    let ep = |ip: &str, node: &str, serving: bool, terminating: bool| Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(true),
            serving: Some(serving),
            terminating: Some(terminating),
        },
        node_name: Some(node.to_owned()),
        ..Endpoint::default()
    };
    let slice = make_slice(
        "default",
        "dns-lb-1",
        "dns-lb",
        "IPv4",
        vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(5353),
            app_protocol: None,
        }],
        vec![
            ep("10.244.9.1", "node-a", false, true),
            ep("10.244.9.2", "node-a", true, false),
            ep("10.244.9.3", "node-b", true, false),
        ],
    );
    let st = ProxyState::from_snapshots(&cfg, &[svc], &[slice]);
    let rule = st.services.values().next().expect("rule");
    let ip = |last: u8| IpAddr::V4(Ipv4Addr::new(10, 244, 9, last));
    let be = |last: u8| BackendEndpoint::new(ip(last), 5353);
    assert_eq!(rule.health_check_node_port, Some(31_998));
    assert_eq!(rule.external_traffic_policy, TrafficPolicy::Local);
    assert_eq!(&*rule.external_endpoints, &[be(1), be(2)], "Local routing");
    assert_eq!(&*rule.cluster_endpoints, &[be(1), be(2), be(3)], "cluster");
    assert_eq!(
        rule.local_ready_ips,
        [ip(1), ip(2)].into_iter().collect(),
        "local Ready IPs"
    );
    assert_eq!(rule.local_endpoint_count, 2, "health count");
    assert_eq!(rule.serving_endpoints, vec![be(2), be(3)], "UDP serving");
}

/// RC16FC-07-R9: the [`rk_proxy_model::UdpSliceDigest`] changes for a family
/// exactly when upstream's UDP conntrack cleanup trigger fires there
/// (`endpointschangetracker.go:211-229`): any change of a slice of a Service
/// whose slices carry a UDP port with endpoints (a readiness flip, a new
/// `resourceVersion`), such a Service appearing or disappearing, keyed by the
/// slice's service-name label whether or not the Service exists. A
/// Service-only change, a TCP-only slice, a UDP port without endpoints, an
/// unlabelled slice and the other family's slices never change it.
#[test]
fn udp_slice_digest_follows_upstream_cleanup_trigger() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = |port: i32| {
        make_service(
            "default",
            "dns",
            ServiceSpec {
                cluster_ip: "10.96.8.8".to_owned(),
                ports: vec![ServicePort {
                    name: "dns".to_owned(),
                    protocol: "UDP".to_owned(),
                    port,
                    target_port: IntOrString::from_int(5353),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        )
    };
    let port = |protocol: &str| {
        vec![EndpointPort {
            name: Some("dns".to_owned()),
            protocol: Some(protocol.to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]
    };
    let slice = |name: &str, family: &str, protocol: &str, eps: Vec<Endpoint>| {
        make_slice("default", name, "dns", family, port(protocol), eps)
    };
    let v4 = || slice("dns-1", "IPv4", "UDP", vec![ep_ready("10.244.8.1", None)]);
    let v6 = slice("dns-6", "IPv6", "UDP", vec![ep_ready("fd00::8", None)]);
    let digest = |svcs: &[Service], slices: &[EndpointSlice]| {
        ProxyState::from_snapshots(&cfg, svcs, slices).udp_slices
    };
    let base = digest(&[svc(53)], &[v4(), v6.clone()]);
    assert_ne!(base.family(IpFamily::V4), 0);
    assert_ne!(base.family(IpFamily::V6), 0);

    // A Service-only change, or no Service at all: unchanged.
    assert_eq!(digest(&[svc(54)], &[v4(), v6.clone()]), base);
    assert_eq!(digest(&[], &[v4(), v6.clone()]), base);

    // Any change of the slice object changes its family only.
    let mut bumped = v4();
    bumped.metadata.resource_version = "2".to_owned();
    let mut flipped = v4();
    if let Some(e) = flipped.endpoints.as_mut().and_then(|e| e.first_mut()) {
        e.conditions.ready = Some(false);
    }
    for changed in [bumped, flipped] {
        let d = digest(&[svc(53)], &[changed, v6.clone()]);
        assert_ne!(d.family(IpFamily::V4), base.family(IpFamily::V4));
        assert_eq!(d.family(IpFamily::V6), base.family(IpFamily::V6));
    }

    // Slices that give no UDP port an endpoint count for nothing; a second UDP
    // slice of the Service changes it.
    let tcp = slice("dns-1", "IPv4", "TCP", vec![ep_ready("10.244.8.1", None)]);
    let empty = slice("dns-1", "IPv4", "UDP", vec![]);
    let mut unlabelled = v4();
    unlabelled.metadata.labels = None;
    for none in [tcp, empty, unlabelled] {
        let d = digest(&[svc(53)], &[none, v6.clone()]);
        assert_eq!(d.family(IpFamily::V4), 0, "{d:?}");
    }
    let second = slice("dns-2", "IPv4", "UDP", vec![ep_ready("10.244.8.2", None)]);
    let d = digest(&[svc(53)], &[v4(), second, v6.clone()]);
    assert_ne!(d.family(IpFamily::V4), base.family(IpFamily::V4));

    // Input order does not matter.
    assert_eq!(digest(&[svc(53)], &[v6, v4()]), base);
}

#[test]
fn service_proxy_name_label_disables_service_proxy_and_updates_restore_it() {
    let cfg = ProxyConfig::for_node("node-a");
    let mut svc = make_service(
        "default",
        "managed-elsewhere",
        ServiceSpec {
            cluster_ip: "10.96.5.10".to_owned(),
            cluster_ips: vec!["10.96.5.10".to_owned()],
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let slice = make_slice(
        "default",
        "slice",
        "managed-elsewhere",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            ..EndpointPort::default()
        }],
        vec![ep_ready("10.0.1.5", Some("node-a"))],
    );
    let state = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&slice),
    );
    assert_eq!(state.service_count(), 1);
    assert_eq!(state.dispatch_count(), 1);

    svc.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "service.kubernetes.io/service-proxy-name".to_owned(),
            "foo-bar".to_owned(),
        );
    let disabled = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&slice),
    );
    assert_eq!(disabled.service_count(), 0);
    assert_eq!(disabled.dispatch_count(), 0);

    svc.metadata.labels = None;
    let restored = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        std::slice::from_ref(&slice),
    );
    assert_eq!(restored.service_count(), 1);
    assert_eq!(restored.dispatch_count(), 1);
}

#[test]
fn headless_labelled_endpoint_slice_is_ignored() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = make_service(
        "default",
        "custom-endpoints",
        ServiceSpec {
            cluster_ip: "10.96.5.11".to_owned(),
            cluster_ips: vec!["10.96.5.11".to_owned()],
            ports: vec![ServicePort {
                name: "port80".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let mut slice = make_slice(
        "default",
        "custom-slice",
        "custom-endpoints",
        "IPv4",
        vec![EndpointPort {
            name: Some("port80".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8090),
            ..EndpointPort::default()
        }],
        vec![ep_ready("10.0.1.6", None)],
    );
    slice
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert("service.kubernetes.io/headless".to_owned(), String::new());

    let state = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[slice]);
    let no_slices = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&svc), &[]);
    assert_eq!(state.service_count(), 1);
    let rule = state
        .services
        .values()
        .next()
        .expect("service rule still present with no backends");
    assert_eq!(rule.internal_endpoints.len(), 0);
    assert_eq!(rule.external_endpoints.len(), 0);
    assert_eq!(state.dispatch_v4, no_slices.dispatch_v4);
    assert_eq!(state.dispatch_v6, no_slices.dispatch_v6);
    assert_eq!(state.services, no_slices.services);

    // Without the label, the same slice produces a backend target.
    let visible = make_slice(
        "default",
        "custom-slice",
        "custom-endpoints",
        "IPv4",
        vec![EndpointPort {
            name: Some("port80".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8090),
            ..EndpointPort::default()
        }],
        vec![ep_ready("10.0.1.6", None)],
    );
    let state = ProxyState::from_snapshots(&cfg, &[svc], &[visible]);
    assert_eq!(state.service_count(), 1);
    let rule = state.services.values().next().expect("service rule");
    assert_eq!(rule.internal_endpoints.len(), 1);
    assert_eq!(rule.internal_endpoints[0].port, 8090);
}

#[test]
fn load_balancer_source_ranges_presence_flag_tracks_spec() {
    let cfg = ProxyConfig::default();

    let mut lb_unrestricted = make_service(
        "default",
        "lb-open",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.50.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    lb_unrestricted.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "198.51.100.20".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    let open_state = ProxyState::from_snapshots(&cfg, &[lb_unrestricted], &[]);
    let open_rule = open_state.services.values().next().expect("open LB rule");
    assert!(!open_rule.has_load_balancer_source_ranges);
    assert!(open_rule.load_balancer_source_ranges.is_empty());

    let mut lb_restricted = make_service(
        "default",
        "lb-restricted",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.50.2".to_owned(),
            cluster_ips: vec!["10.96.50.2".to_owned(), "fd00:10:96::5002".to_owned()],
            load_balancer_source_ranges: vec!["198.51.100.0/24".to_owned()],
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    lb_restricted.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![
                LoadBalancerIngress {
                    ip: "198.51.100.21".to_owned(),
                    ..LoadBalancerIngress::default()
                },
                LoadBalancerIngress {
                    ip: "2001:db8::21".to_owned(),
                    ..LoadBalancerIngress::default()
                },
            ],
        },
        ..ServiceStatus::default()
    };

    let restricted_state = ProxyState::from_snapshots(&cfg, &[lb_restricted], &[]);
    assert_eq!(restricted_state.services.len(), 2);
    for rule in restricted_state.services.values() {
        assert!(
            rule.has_load_balancer_source_ranges,
            "both IPv4 and IPv6 rules must record configured loadBalancerSourceRanges for fail-closed dual-stack"
        );
        if rule.id.family == IpFamily::V4 {
            assert_eq!(rule.load_balancer_source_ranges.len(), 1);
        } else {
            assert!(rule.load_balancer_source_ranges.is_empty());
        }
    }
}

/// KEP-1669: end-to-end two-node matrix covering all 5 upstream `sig-network`
/// terminating-endpoints cases (`internalTrafficPolicy`/`externalTrafficPolicy`
/// x `Cluster`/`Local`, plus `healthCheckNodePort` dropping to 0 on incremental
/// transition from ready -> terminating-only while routing continues to the
/// local terminating endpoint).
#[test]
fn kep1669_two_node_terminating_fallback_all_policies_and_healthcheck() {
    let ep_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 0, 5));
    let expected = [BackendEndpoint::new(ep_ip, 80)];

    let slice_with = |svc_name: &str, ready: bool, serving: bool, terminating: bool| {
        make_slice(
            "default",
            &format!("{svc_name}-eps"),
            svc_name,
            "IPv4",
            vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(80),
                app_protocol: None,
            }],
            vec![Endpoint {
                addresses: Some(vec!["10.244.0.5".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(ready),
                    serving: Some(serving),
                    terminating: Some(terminating),
                },
                node_name: Some("node-0".to_owned()),
                ..Endpoint::default()
            }],
        )
    };

    let cfg_n0 = ProxyConfig::for_node("node-0");
    let cfg_n1 = ProxyConfig::for_node("node-1");

    // 1. internalTrafficPolicy=Cluster: both local (node-0) and remote (node-1) fall back.
    let svc_int_cluster = make_service(
        "default",
        "int-cluster",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.60.1".to_owned(),
            internal_traffic_policy: Some("Cluster".to_owned()),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let sl = slice_with("int-cluster", false, true, true);
    let r0 = ProxyState::from_snapshots(
        &cfg_n0,
        std::slice::from_ref(&svc_int_cluster),
        std::slice::from_ref(&sl),
    );
    let r1 = ProxyState::from_snapshots(&cfg_n1, &[svc_int_cluster], &[sl]);
    assert_eq!(
        &*r0.services.values().next().unwrap().internal_endpoints,
        &expected
    );
    assert_eq!(
        &*r1.services.values().next().unwrap().internal_endpoints,
        &expected
    );

    // 2. internalTrafficPolicy=Local: node-0 falls back to local terminating; node-1 has 0.
    let svc_int_local = make_service(
        "default",
        "int-local",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.60.2".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let sl = slice_with("int-local", false, true, true);
    let r0 = ProxyState::from_snapshots(
        &cfg_n0,
        std::slice::from_ref(&svc_int_local),
        std::slice::from_ref(&sl),
    );
    let r1 = ProxyState::from_snapshots(&cfg_n1, &[svc_int_local], &[sl]);
    assert_eq!(
        &*r0.services.values().next().unwrap().internal_endpoints,
        &expected
    );
    assert!(
        r1.services
            .values()
            .next()
            .unwrap()
            .internal_endpoints
            .is_empty()
    );

    // 3. externalTrafficPolicy=Cluster (NodePort): both node-0 and node-1 fall back.
    let svc_ext_cluster = make_service(
        "default",
        "ext-cluster",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.60.3".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(80),
                node_port: 30_180,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let sl = slice_with("ext-cluster", false, true, true);
    let r0 = ProxyState::from_snapshots(
        &cfg_n0,
        std::slice::from_ref(&svc_ext_cluster),
        std::slice::from_ref(&sl),
    );
    let r1 = ProxyState::from_snapshots(&cfg_n1, &[svc_ext_cluster], &[sl]);
    assert_eq!(
        &*r0.services.values().next().unwrap().external_endpoints,
        &expected
    );
    assert_eq!(
        &*r1.services.values().next().unwrap().external_endpoints,
        &expected
    );

    // 4. externalTrafficPolicy=Local (NodePort): node-0 falls back locally; node-1 has 0 external.
    let svc_ext_local = make_service(
        "default",
        "ext-local",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.60.4".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(80),
                node_port: 30_181,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let sl = slice_with("ext-local", false, true, true);
    let r0 = ProxyState::from_snapshots(
        &cfg_n0,
        std::slice::from_ref(&svc_ext_local),
        std::slice::from_ref(&sl),
    );
    let r1 = ProxyState::from_snapshots(&cfg_n1, &[svc_ext_local], &[sl]);
    assert_eq!(
        &*r0.services.values().next().unwrap().external_endpoints,
        &expected
    );
    assert!(
        r1.services
            .values()
            .next()
            .unwrap()
            .external_endpoints
            .is_empty()
    );

    // 5. LoadBalancer + externalTrafficPolicy=Local + healthCheckNodePort:
    //    incremental ready -> terminating-only transition MUST emit a non-empty diff
    //    so HealthCheckServerManager flips 200 -> 503 while external_endpoints keeps
    //    routing to the local terminating endpoint!
    let svc_hc = make_service(
        "default",
        "lb-hc",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.60.5".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 31_669,
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(80),
                node_port: 30_182,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let sl_ready = slice_with("lb-hc", true, true, false);
    let sl_term = slice_with("lb-hc", false, true, true);
    let mut state = ProxyState::from_snapshots(&cfg_n0, std::slice::from_ref(&svc_hc), &[sl_ready]);
    {
        let rule = state.services.values().next().unwrap();
        assert_eq!(rule.local_endpoint_count, 1);
        assert_eq!(rule.local_ready_ips.len(), 1);
        assert_eq!(&*rule.external_endpoints, &expected);
    }
    let (delta, _undo) = state.apply_dirty_services(&[rk_proxy_model::DirtyServiceInput {
        namespace: "default",
        name: "lb-hc",
        service: Some(&svc_hc),
        slices: &[&sl_term],
    }]);
    assert!(
        !delta.is_empty(),
        "ready -> terminating-only must produce a non-empty diff so healthCheckNodePort updates to 503"
    );
    let rule = state.services.values().next().unwrap();
    assert_eq!(rule.local_endpoint_count, 0);
    assert!(rule.local_ready_ips.is_empty());
    assert_eq!(&*rule.external_endpoints, &expected);
    assert_eq!(&*rule.cluster_endpoints, &expected);
}

#[test]
fn model_error_preserves_kind_and_detail() {
    let err = ModelError::new(ModelErrorKind::InvalidPort, "port 0 out of range");
    assert_eq!(err.kind(), ModelErrorKind::InvalidPort);
    assert_eq!(err.detail(), "port 0 out of range");
}

#[test]
fn cidr_prefix_len_and_tailscale_validation_boundaries() {
    assert_eq!(
        Ipv4Cidr::new(Ipv4Addr::new(10, 20, 30, 40), 24)
            .unwrap()
            .prefix_len(),
        24
    );
    assert_eq!(Ipv4Cidr::tailscale_cgnat().prefix_len(), 10);
    assert_eq!(
        Ipv6Cidr::new(Ipv6Addr::LOCALHOST, 64).unwrap().prefix_len(),
        64
    );
    assert_eq!(Ipv6Cidr::tailscale_ula().prefix_len(), 48);

    // Default config is valid; test each TailscaleConfig::validate invariant independently.
    TailscaleConfig::default().validate().unwrap();

    // Interface name: 1..=15 bytes, no NUL or '/'.
    let mut cfg = TailscaleConfig {
        interface: "a".repeat(15),
        ..TailscaleConfig::default()
    };
    cfg.validate().unwrap();

    for bad_iface in [String::new(), "a".repeat(16), "ts\0x".into(), "ts/0".into()] {
        cfg.interface = bad_iface;
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), ModelErrorKind::InvalidTailscaleConfig);
    }

    // IPv4 MSS boundary: >= 536.
    let mut cfg = TailscaleConfig {
        mss_v4: 536,
        ..TailscaleConfig::default()
    };
    cfg.validate().unwrap();
    cfg.mss_v4 = 535;
    assert_eq!(
        cfg.validate().unwrap_err().kind(),
        ModelErrorKind::InvalidTailscaleConfig
    );
    cfg.mss_v4 = 1240;
    cfg.validate().unwrap();

    // IPv6 MSS boundary: >= 1220.
    let mut cfg = TailscaleConfig {
        mss_v6: 1220,
        ..TailscaleConfig::default()
    };
    cfg.validate().unwrap();
    cfg.mss_v6 = 1440;
    cfg.validate().unwrap();
    cfg.mss_v6 = 1219;
    assert_eq!(
        cfg.validate().unwrap_err().kind(),
        ModelErrorKind::InvalidTailscaleConfig
    );
}

#[test]
fn core_type_accessors_and_short_id_contracts() {
    assert_eq!(IpFamily::V4.suffix(), "v4");
    assert_eq!(IpFamily::V6.suffix(), "v6");

    assert_eq!(Protocol::Tcp.as_str(), "TCP");
    assert_eq!(Protocol::Udp.as_str(), "UDP");
    assert_eq!(Protocol::Sctp.as_str(), "SCTP");
    assert_eq!(Protocol::Tcp.number(), 6);
    assert_eq!(Protocol::Udp.number(), 17);
    assert_eq!(Protocol::Sctp.number(), 132);

    assert_eq!(Protocol::parse(""), Some(Protocol::Tcp));
    assert_eq!(Protocol::parse("tcp"), Some(Protocol::Tcp));
    assert_eq!(Protocol::parse("UDP"), Some(Protocol::Udp));
    assert_eq!(Protocol::parse("udp"), Some(Protocol::Udp));
    assert_eq!(Protocol::parse("SCTP"), Some(Protocol::Sctp));
    assert_eq!(Protocol::parse("ICMP"), None);

    assert_eq!(SessionAffinity::None.client_ip_timeout(), None);
    assert_eq!(
        SessionAffinity::ClientIp {
            timeout_seconds: 300
        }
        .client_ip_timeout(),
        Some(300)
    );

    let vip = DispatchKey::Vip {
        ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
        protocol: Protocol::Tcp,
        port: 8080,
    };
    let np = DispatchKey::NodePort {
        family: IpFamily::V6,
        protocol: Protocol::Udp,
        port: 30_080,
    };
    assert_eq!(vip.port(), 8080);
    assert_eq!(np.port(), 30_080);

    // ProxyState::empty must retain the caller's ProxyConfig (not Default::default()).
    let cfg = ProxyConfig::for_node("worker-7").with_node_zone("az-1");
    let mut empty = ProxyState::empty(cfg.clone());
    assert_eq!(empty.config, cfg);
    assert_eq!(empty.service_count(), 0);
    assert_eq!(empty.dispatch_count(), 0);

    // dispatch_count sums IPv4 and IPv6 entries (2 + 3 = 5, distinct from 2*3 and 2-3).
    let sample_id = |ns: &str, name: &str, port: u16, family: IpFamily| ServicePortId {
        namespace: Arc::from(ns),
        name: Arc::from(name),
        port_name: Arc::from("http"),
        protocol: Protocol::Tcp,
        port,
        family,
    };
    let target = DispatchTarget {
        service: sample_id("default", "web", 80, IpFamily::V4),
        traffic_class: TrafficClass::Internal,
        masquerade: false,
        source_ranges: Vec::new(),
        has_source_ranges: false,
    };
    for p in 1..=2u8 {
        empty.dispatch_v4.insert(
            DispatchKey::Vip {
                ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, p)),
                protocol: Protocol::Tcp,
                port: 80,
            },
            target.clone(),
        );
    }
    assert_eq!(empty.dispatch_count(), 2);
    for p in 1..=3u16 {
        empty.dispatch_v6.insert(
            DispatchKey::Vip {
                ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, p)),
                protocol: Protocol::Tcp,
                port: 80,
            },
            target.clone(),
        );
    }
    assert_eq!(empty.dispatch_count(), 5);

    // short_id: deterministic 64-bit FNV-1a with family prefix, delimiter-separated across fields.
    let id_v4 = sample_id("default", "web", 80, IpFamily::V4);
    let sid = id_v4.short_id();
    assert!(sid.starts_with("v4_"));
    assert_eq!(sid.len(), 19);
    assert_eq!(sid, id_v4.short_id());
    assert_ne!(sid, "xyzzy");

    // Verify exact FNV-1a stability and sensitivity to byte and delimiter XORs.
    let mut expected_h: u64 = 0xcbf2_9ce4_8422_2325;
    for chunk in [
        b"default".as_slice(),
        b"web".as_slice(),
        b"http".as_slice(),
        &[Protocol::Tcp.number()],
        &80u16.to_be_bytes(),
        &[IpFamily::V4 as u8],
    ] {
        for &b in chunk {
            expected_h ^= u64::from(b);
            expected_h = expected_h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        expected_h ^= 0xff;
        expected_h = expected_h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    assert_eq!(sid, format!("v4_{expected_h:016x}"));

    assert_ne!(
        sample_id("a", "bc", 80, IpFamily::V4).short_id(),
        sample_id("ab", "c", 80, IpFamily::V4).short_id()
    );
    assert!(
        sample_id("default", "web", 80, IpFamily::V6)
            .short_id()
            .starts_with("v6_")
    );

    // endpoints_for & should_masquerade on ServicePortRule.
    let ep_int = BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080);
    let ep_ext = BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 8080);
    let mut rule = ServicePortRule {
        id: id_v4,
        cluster_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10)),
        node_port: None,
        app_protocol: None,
        external_ips: BTreeSet::new(),
        load_balancer_ips: BTreeSet::new(),
        load_balancer_source_ranges: Vec::new(),
        has_load_balancer_source_ranges: false,
        internal_traffic_policy: TrafficPolicy::Cluster,
        external_traffic_policy: TrafficPolicy::Cluster,
        session_affinity: SessionAffinity::None,
        health_check_node_port: None,
        internal_endpoints: Arc::from([ep_int]),
        external_endpoints: Arc::from([ep_ext]),
        cluster_endpoints: Arc::from([ep_int, ep_ext]),
        serving_endpoints: Vec::new(),
        local_ready_ips: BTreeSet::new(),
        local_endpoint_count: 0,
    };
    assert_eq!(rule.endpoints_for(TrafficClass::Internal), &[ep_int]);
    assert_eq!(rule.endpoints_for(TrafficClass::External), &[ep_ext]);
    assert!(!rule.should_masquerade(TrafficClass::Internal));
    assert!(rule.should_masquerade(TrafficClass::External));

    rule.external_traffic_policy = TrafficPolicy::Local;
    assert!(!rule.should_masquerade(TrafficClass::Internal));
    assert!(!rule.should_masquerade(TrafficClass::External));
}

#[test]
fn proxy_diff_is_empty_and_count_estimates() {
    let mk_id = |port: u16| ServicePortId {
        namespace: Arc::from("default"),
        name: Arc::from("svc"),
        port_name: Arc::from("p"),
        protocol: Protocol::Tcp,
        port,
        family: IpFamily::V4,
    };
    let mk_ep = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), 80);
    let mk_rule = |port: u16, internal: Vec<BackendEndpoint>, external: Vec<BackendEndpoint>| {
        ServicePortRule {
            id: mk_id(port),
            cluster_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
            node_port: None,
            app_protocol: None,
            external_ips: BTreeSet::new(),
            load_balancer_ips: BTreeSet::new(),
            load_balancer_source_ranges: Vec::new(),
            has_load_balancer_source_ranges: false,
            internal_traffic_policy: TrafficPolicy::Cluster,
            external_traffic_policy: TrafficPolicy::Cluster,
            session_affinity: SessionAffinity::None,
            health_check_node_port: None,
            internal_endpoints: Arc::from(internal),
            external_endpoints: Arc::from(external),
            cluster_endpoints: Arc::from([]),
            serving_endpoints: Vec::new(),
            local_ready_ips: BTreeSet::new(),
            local_endpoint_count: 0,
        }
    };
    let mk_key = |port: u16| DispatchKey::Vip {
        ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
        protocol: Protocol::Tcp,
        port,
    };
    let mk_target = |port: u16| DispatchTarget {
        service: mk_id(port),
        traffic_class: TrafficClass::Internal,
        masquerade: false,
        source_ranges: Vec::new(),
        has_source_ranges: false,
    };
    let mk_update = |port: u16| ServiceUpdate {
        id: mk_id(port),
        old: mk_rule(port, vec![], vec![]),
        new: mk_rule(port, vec![], vec![]),
        added_internal_endpoints: vec![],
        removed_internal_endpoints: vec![],
        added_external_endpoints: vec![],
        removed_external_endpoints: vec![],
        affinity_changed: false,
        policy_changed: false,
    };

    let empty = ProxyDiff::default();
    assert!(empty.is_empty());
    assert_eq!(empty.touched_service_count(), 0);
    assert_eq!(empty.elements_added_estimate(), 0);
    assert_eq!(empty.elements_removed_estimate(), 0);

    // Setting any single field makes is_empty() return false.
    let single_field_diffs = [
        ProxyDiff {
            added_services: vec![mk_rule(80, vec![], vec![])],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            updated_services: vec![mk_update(80)],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            deleted_services: vec![mk_id(80)],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            dispatch_changes: vec![DispatchChange::Remove { key: mk_key(80) }],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            hairpin_v4_added: vec![Ipv4Addr::new(10, 0, 0, 1)],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            hairpin_v4_removed: vec![Ipv4Addr::new(10, 0, 0, 1)],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            hairpin_v6_added: vec![Ipv6Addr::LOCALHOST],
            ..ProxyDiff::default()
        },
        ProxyDiff {
            hairpin_v6_removed: vec![Ipv6Addr::LOCALHOST],
            ..ProxyDiff::default()
        },
    ];
    for (idx, d) in single_field_diffs.iter().enumerate() {
        assert!(!d.is_empty(), "single-field diff {idx} must not be empty");
    }

    // Distinct counts >= 2 (avoiding 2+2 == 2*2) distinguish +, -, and * everywhere.
    let mut upd = mk_update(81);
    upd.added_internal_endpoints = vec![mk_ep(1), mk_ep(2)];
    upd.added_external_endpoints = vec![mk_ep(3), mk_ep(4), mk_ep(5), mk_ep(6)];
    upd.removed_internal_endpoints = vec![mk_ep(7), mk_ep(8)];
    upd.removed_external_endpoints = vec![mk_ep(9), mk_ep(10), mk_ep(11), mk_ep(12)];

    let rich = ProxyDiff {
        added_services: vec![
            mk_rule(
                80,
                vec![mk_ep(1), mk_ep(2)],
                vec![mk_ep(3), mk_ep(4), mk_ep(5)],
            ),
            mk_rule(82, vec![], vec![]),
        ],
        updated_services: vec![upd, mk_update(83), mk_update(84)],
        deleted_services: vec![mk_id(90), mk_id(91), mk_id(92), mk_id(93)],
        dispatch_changes: vec![
            DispatchChange::Upsert {
                key: mk_key(100),
                target: mk_target(100),
            },
            DispatchChange::Upsert {
                key: mk_key(101),
                target: mk_target(101),
            },
            DispatchChange::Remove { key: mk_key(200) },
            DispatchChange::Remove { key: mk_key(201) },
            DispatchChange::Remove { key: mk_key(202) },
        ],
        hairpin_v4_added: vec![Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 1, 2)],
        hairpin_v4_removed: vec![Ipv4Addr::new(10, 0, 2, 1), Ipv4Addr::new(10, 0, 2, 2)],
        hairpin_v6_added: vec![
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3),
        ],
        hairpin_v6_removed: vec![
            Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 3),
        ],
    };
    assert_eq!(rich.touched_service_count(), 2 + 3 + 4);
    // hairpin_v4_added(2) + hairpin_v6_added(3) + added_svc_eps(2+3) + upd_added_eps(2+4) + upserts(2)
    assert_eq!(rich.elements_added_estimate(), 18);
    // hairpin_v4_removed(2) + hairpin_v6_removed(3) + upd_removed_eps(2+4) + removes(3)
    assert_eq!(rich.elements_removed_estimate(), 14);
}

#[test]
fn compile_edge_cases_kinds_ports_ips_and_hints() {
    let cfg = ProxyConfig::for_node("node-a").with_node_zone("zone-1");

    // 1. ExternalName is skipped even when a stale ClusterIP and port are present.
    let ext_with_ip = make_service(
        "default",
        "ext-with-ip",
        ServiceSpec {
            type_: "ExternalName".to_owned(),
            external_name: "example.com".to_owned(),
            cluster_ip: "10.96.0.99".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let st = ProxyState::from_snapshots(&cfg, &[ext_with_ip], &[]);
    assert_eq!(st.service_count(), 0);

    // 2. NodePort service exposes node_port; ClusterIP ignores an explicit node_port.
    let np_svc = make_service(
        "default",
        "np-svc",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.0.50".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 31_000, // ignored because not LoadBalancer
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                node_port: 30_080,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let cip_with_np = make_service(
        "default",
        "cip-with-np",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.51".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                node_port: 30_081,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let lb_cluster_hc = make_service(
        "default",
        "lb-cluster-hc",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.0.52".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            health_check_node_port: 31_001, // ignored because policy is Cluster
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let st = ProxyState::from_snapshots(&cfg, &[np_svc, cip_with_np, lb_cluster_hc], &[]);
    let find_rule = |name: &str| {
        st.services
            .values()
            .find(|r| r.id.name.as_ref() == name)
            .unwrap()
    };
    assert_eq!(find_rule("np-svc").node_port, Some(30_080));
    assert_eq!(find_rule("np-svc").health_check_node_port, None);
    assert!(st.dispatch_v4.contains_key(&DispatchKey::NodePort {
        family: IpFamily::V4,
        protocol: Protocol::Tcp,
        port: 30_080,
    }));
    assert_eq!(find_rule("cip-with-np").node_port, None);
    assert_eq!(find_rule("lb-cluster-hc").health_check_node_port, None);

    // 3. Empty sp.app_protocol falls back to slice app_protocol; non-empty overrides it.
    //    Unspecified/duplicate-family cluster_ips and unspecified/wrong-family external_ips are dropped.
    let svc_ips = make_service(
        "default",
        "ip-filter",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ips: vec![
                "0.0.0.0".to_owned(),
                "10.96.0.60".to_owned(),
                "10.96.0.61".to_owned(),
            ],
            external_ips: vec![
                "0.0.0.0".to_owned(),
                "198.51.100.1".to_owned(),
                "2001:db8::1".to_owned(),
            ],
            ports: vec![ServicePort {
                name: "app".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                app_protocol: Some(String::new()),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    // Slice contains a UDP port with the same name (must not match TCP) plus the matching TCP port.
    let slice_ips = make_slice(
        "default",
        "ip-filter-1",
        "ip-filter",
        "IPv4",
        vec![
            EndpointPort {
                name: Some("app".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(8080),
                app_protocol: Some("quic".to_owned()),
            },
            EndpointPort {
                name: Some("app".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(9090),
                app_protocol: Some("h2c".to_owned()),
            },
        ],
        vec![ep_ready("10.0.0.10", Some("node-a"))],
    );
    let st = ProxyState::from_snapshots(&cfg, &[svc_ips], &[slice_ips]);
    assert_eq!(st.service_count(), 1);
    let rule = st.services.values().next().unwrap();
    assert_eq!(rule.cluster_ip, IpAddr::V4(Ipv4Addr::new(10, 96, 0, 60)));
    assert_eq!(
        rule.external_ips,
        BTreeSet::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))])
    );
    assert_eq!(rule.app_protocol.as_deref(), Some("h2c"));
    assert_eq!(
        &*rule.internal_endpoints,
        &[BackendEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            9090
        )]
    );

    // 4. Empty node_name never matches as local, even when ep.node_name is Some("").
    let cfg_no_node = ProxyConfig::default();
    let local_svc = make_service(
        "default",
        "local-svc",
        ServiceSpec {
            cluster_ip: "10.96.0.70".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let empty_node_slice = make_slice(
        "default",
        "local-svc-1",
        "local-svc",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_ready("10.0.0.20", Some(""))],
    );
    let st = ProxyState::from_snapshots(&cfg_no_node, &[local_svc], &[empty_node_slice]);
    let rule = st.services.values().next().unwrap();
    assert!(rule.internal_endpoints.is_empty());

    // 5. Endpoint with Some(EndpointHints { for_zones: [] }) disables zone-hint filtering
    //    and falls back to all ready endpoints.
    let zone_svc = make_service(
        "default",
        "zone-svc",
        ServiceSpec {
            cluster_ip: "10.96.0.71".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let mut ep_z1 = ep_ready("10.0.0.31", Some("node-a"));
    ep_z1.hints = Some(Box::new(EndpointHints {
        for_zones: vec![ForZone {
            name: "zone-1".to_owned(),
        }],
        ..EndpointHints::default()
    }));
    let mut ep_empty_hints = ep_ready("10.0.0.32", Some("node-b"));
    ep_empty_hints.hints = Some(Box::new(EndpointHints::default()));
    let zone_slice = make_slice(
        "default",
        "zone-svc-1",
        "zone-svc",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_z1, ep_empty_hints],
    );
    let st = ProxyState::from_snapshots(&cfg, &[zone_svc], &[zone_slice]);
    let rule = st.services.values().next().unwrap();
    assert_eq!(rule.internal_endpoints.len(), 2);

    // 6. Not-ready, serving, non-terminating endpoint (e.g. startup) MUST NOT route as fallback.
    let mut ep_starting = ep_ready("10.0.0.40", Some("node-a"));
    ep_starting.conditions.ready = Some(false);
    ep_starting.conditions.serving = Some(true);
    ep_starting.conditions.terminating = Some(false);
    let start_svc = make_service(
        "default",
        "starting-svc",
        ServiceSpec {
            cluster_ip: "10.96.0.72".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let start_slice = make_slice(
        "default",
        "starting-svc-1",
        "starting-svc",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_starting],
    );
    let st = ProxyState::from_snapshots(&cfg, &[start_svc], &[start_slice]);
    assert!(
        st.services
            .values()
            .next()
            .unwrap()
            .internal_endpoints
            .is_empty()
    );
}

#[test]
fn proxy_state_partial_eq_and_hairpin_collection() {
    let base = ProxyState::empty(ProxyConfig::for_node("node-a"));
    assert_eq!(base, base.clone());

    let mk_id = |port: u16, family: IpFamily| ServicePortId {
        namespace: Arc::from("default"),
        name: Arc::from("svc"),
        port_name: Arc::from("http"),
        protocol: Protocol::Tcp,
        port,
        family,
    };
    let ep_v4 = |last: u8| BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), 80);
    let ep_v6 = |last: u16| {
        BackendEndpoint::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last)),
            80,
        )
    };
    let rule = ServicePortRule {
        id: mk_id(80, IpFamily::V4),
        cluster_ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
        node_port: None,
        app_protocol: None,
        external_ips: BTreeSet::new(),
        load_balancer_ips: BTreeSet::new(),
        load_balancer_source_ranges: Vec::new(),
        has_load_balancer_source_ranges: false,
        internal_traffic_policy: TrafficPolicy::Cluster,
        external_traffic_policy: TrafficPolicy::Cluster,
        session_affinity: SessionAffinity::None,
        health_check_node_port: None,
        internal_endpoints: Arc::from([ep_v4(1), ep_v6(1)]),
        external_endpoints: Arc::from([ep_v4(2), ep_v6(2)]),
        cluster_endpoints: Arc::from([ep_v4(3), ep_v6(3)]),
        serving_endpoints: Vec::new(),
        local_ready_ips: BTreeSet::new(),
        local_endpoint_count: 0,
    };

    // collect_hairpin_v4/v6 gather IPs from all three distinct endpoint Arc slices.
    let mut hv4 = BTreeSet::new();
    rule.collect_hairpin_v4(&mut hv4);
    assert_eq!(
        hv4,
        BTreeSet::from([
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 3),
        ])
    );
    let mut hv6 = BTreeSet::new();
    rule.collect_hairpin_v6(&mut hv6);
    assert_eq!(
        hv6,
        BTreeSet::from([
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3),
        ])
    );

    // Differing in any single field makes ProxyState::eq return false.
    let mut s = base.clone();
    s.config.node_name = "node-b".to_owned();
    assert_ne!(base, s);

    let mut s = base.clone();
    s.services.insert(rule.id.clone(), rule.clone());
    assert_ne!(base, s);

    let target = DispatchTarget {
        service: rule.id.clone(),
        traffic_class: TrafficClass::Internal,
        masquerade: false,
        source_ranges: Vec::new(),
        has_source_ranges: false,
    };
    let mut s = base.clone();
    s.dispatch_v4.insert(
        DispatchKey::Vip {
            ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
            protocol: Protocol::Tcp,
            port: 80,
        },
        target.clone(),
    );
    assert_ne!(base, s);

    let mut s = base.clone();
    s.dispatch_v6.insert(
        DispatchKey::Vip {
            ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            protocol: Protocol::Tcp,
            port: 80,
        },
        target,
    );
    assert_ne!(base, s);

    let mut s = base.clone();
    s.hairpin_v4.insert(Ipv4Addr::new(10, 0, 0, 1));
    assert_ne!(base, s);

    let mut s = base.clone();
    s.hairpin_v6.insert(Ipv6Addr::LOCALHOST);
    assert_ne!(base, s);

    let mut s = base.clone();
    s.udp_slices = UdpSliceDigest { v4: 1, v6: 0 };
    assert_ne!(base, s);
}

#[test]
fn apply_dirty_services_mismatched_key_and_hairpin_retention() {
    let cfg = ProxyConfig::for_node("node-a");

    // 1. Mismatched (namespace, name) on DirtyServiceInput ignores the supplied Service object.
    let mut st = ProxyState::empty(cfg.clone());
    let wrong_ns = make_service(
        "other-ns",
        "web",
        ServiceSpec {
            cluster_ip: "10.96.1.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let wrong_name = make_service(
        "default",
        "other-web",
        ServiceSpec {
            cluster_ip: "10.96.1.2".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let (d, _) = st.apply_dirty_services(&[
        rk_proxy_model::DirtyServiceInput {
            namespace: "default",
            name: "web",
            service: Some(&wrong_ns),
            slices: &[],
        },
        rk_proxy_model::DirtyServiceInput {
            namespace: "default",
            name: "web-2",
            service: Some(&wrong_name),
            slices: &[],
        },
    ]);
    assert!(d.is_empty());
    assert_eq!(st.service_count(), 0);

    // 2. Dual-stack shared hairpin retention: svc-a retains v4, svc-b retains v6.
    //    Deleting svc-drop must not exit the scan early once rem_v4 drains before rem_v6.
    let mk_port = || {
        vec![ServicePort {
            name: "http".to_owned(),
            protocol: "TCP".to_owned(),
            port: 80,
            ..ServicePort::default()
        }]
    };
    let mk_ep_port = || {
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }]
    };
    let svc_a = make_service(
        "default",
        "aaa-v4",
        ServiceSpec {
            cluster_ip: "10.96.2.1".to_owned(),
            ports: mk_port(),
            ..ServiceSpec::default()
        },
    );
    let svc_b = make_service(
        "default",
        "bbb-v6",
        ServiceSpec {
            cluster_ip: "fd00:10::2".to_owned(),
            ports: mk_port(),
            ..ServiceSpec::default()
        },
    );
    let svc_drop = make_service(
        "default",
        "zzz-drop",
        ServiceSpec {
            cluster_ips: vec!["10.96.2.3".to_owned(), "fd00:10::3".to_owned()],
            ports: mk_port(),
            ..ServiceSpec::default()
        },
    );
    let sl_a = make_slice(
        "default",
        "aaa-1",
        "aaa-v4",
        "IPv4",
        mk_ep_port(),
        vec![ep_ready("10.0.5.1", Some("node-a"))],
    );
    let sl_b = make_slice(
        "default",
        "bbb-1",
        "bbb-v6",
        "IPv6",
        mk_ep_port(),
        vec![ep_ready("fd00:5::1", Some("node-a"))],
    );
    let sl_drop_v4 = make_slice(
        "default",
        "zzz-1",
        "zzz-drop",
        "IPv4",
        mk_ep_port(),
        vec![ep_ready("10.0.5.1", Some("node-a"))],
    );
    let sl_drop_v6 = make_slice(
        "default",
        "zzz-2",
        "zzz-drop",
        "IPv6",
        mk_ep_port(),
        vec![ep_ready("fd00:5::1", Some("node-a"))],
    );
    let mut st = ProxyState::from_snapshots(
        &cfg,
        &[svc_a, svc_b, svc_drop],
        &[sl_a, sl_b, sl_drop_v4, sl_drop_v6],
    );
    let (d, _) = st.apply_dirty_services(&[rk_proxy_model::DirtyServiceInput {
        namespace: "default",
        name: "zzz-drop",
        service: None,
        slices: &[],
    }]);
    assert!(d.hairpin_v4_removed.is_empty());
    assert!(d.hairpin_v6_removed.is_empty());
    assert!(st.hairpin_v4.contains(&Ipv4Addr::new(10, 0, 5, 1)));
    assert!(
        st.hairpin_v6
            .contains(&Ipv6Addr::new(0xfd00, 5, 0, 0, 0, 0, 0, 1))
    );

    // 3. Hairpin retention when a surviving service only lists the IP in internal_endpoints
    //    or external_endpoints (local terminating fallback while a remote ready endpoint owns
    //    cluster_endpoints).
    let mut ep_local_term = ep_ready("10.0.6.1", Some("node-a"));
    ep_local_term.conditions.ready = Some(false);
    ep_local_term.conditions.serving = Some(true);
    ep_local_term.conditions.terminating = Some(true);
    let ep_remote_ready = ep_ready("10.0.6.2", Some("node-b"));

    for (svc_name, internal_pol, external_pol) in [
        ("keep-int", Some("Local".to_owned()), "Cluster".to_owned()),
        ("keep-ext", None, "Local".to_owned()),
    ] {
        let keep = make_service(
            "default",
            svc_name,
            ServiceSpec {
                cluster_ip: "10.96.3.1".to_owned(),
                internal_traffic_policy: internal_pol,
                external_traffic_policy: external_pol,
                ports: mk_port(),
                ..ServiceSpec::default()
            },
        );
        let drop_svc = make_service(
            "default",
            "drop-svc",
            ServiceSpec {
                cluster_ip: "10.96.3.2".to_owned(),
                ports: mk_port(),
                ..ServiceSpec::default()
            },
        );
        let sl_keep = make_slice(
            "default",
            "keep-1",
            svc_name,
            "IPv4",
            mk_ep_port(),
            vec![ep_local_term.clone(), ep_remote_ready.clone()],
        );
        let sl_drop = make_slice(
            "default",
            "drop-1",
            "drop-svc",
            "IPv4",
            mk_ep_port(),
            vec![ep_ready("10.0.6.1", Some("node-a"))],
        );
        let mut st = ProxyState::from_snapshots(&cfg, &[keep, drop_svc], &[sl_keep, sl_drop]);
        let (d, _) = st.apply_dirty_services(&[rk_proxy_model::DirtyServiceInput {
            namespace: "default",
            name: "drop-svc",
            service: None,
            slices: &[],
        }]);
        assert!(
            d.hairpin_v4_removed.is_empty(),
            "{svc_name} should retain 10.0.6.1 in hairpin_v4"
        );
        assert!(st.hairpin_v4.contains(&Ipv4Addr::new(10, 0, 6, 1)));
    }
}

#[test]
fn localhost_node_port_addr_follows_the_switch_and_the_address_list() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let node = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    // (enabled, nodePortAddresses, expected v4, expected v6)
    let cases = [
        (false, vec![], None, None),
        (false, vec![v4, v6], None, None),
        (true, vec![], Some(v4), Some(v6)),
        (true, vec![v4], Some(v4), None),
        (true, vec![node, v6], None, Some(v6)),
        (true, vec![node], None, None),
    ];
    for (enabled, addresses, want_v4, want_v6) in cases {
        let cfg = ProxyConfig {
            localhost_node_ports: enabled,
            node_port_addresses: addresses.clone(),
            ..Default::default()
        };
        let got = |family| cfg.localhost_node_port_addr(family);
        let case = format!("enabled={enabled} addresses={addresses:?}");
        assert_eq!(got(IpFamily::V4), want_v4, "{case}");
        assert_eq!(got(IpFamily::V6), want_v6, "{case}");
    }
}
