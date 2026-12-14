//! RC16FC-07-R8: the dispatch oracle ([`rk_proxy_nft::dispatch`]) agrees with
//! the ruleset the applier generates, for every model and packet of a matrix
//! that covers each audit scenario A2-* .. R7-* plus every generator branch.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rk_api_core::{
    ClientIPConfig, LoadBalancerIngress, LoadBalancerStatus, Service, ServicePort, ServiceSpec,
    ServiceStatus, SessionAffinityConfig,
};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_proxy_model::{
    IpCidr, Ipv4Cidr, Ipv6Cidr, LABEL_SERVICE_NAME, Protocol, ProxyConfig, ProxyState,
};
use rk_proxy_nft::{
    DropReason, FakeNftBackend, FakeTableState, Outcome, Packet, ProxyNftApplier, dispatch,
};

use super::nft_eval::{EvalOutcome, EvalPacket, eval};

/// This node's addresses: two node IPs, a local ExternalIP, a local address
/// in the (test) Tailscale range, and their IPv6 counterparts.
pub(crate) const LOCAL: [&str; 6] = [
    "192.0.2.10",
    "192.0.2.11",
    "192.0.2.20",
    "198.18.0.7",
    "2001:db8::a",
    "2001:db8:ffff::7",
];

pub(crate) fn ip(s: &str) -> IpAddr {
    s.parse().expect("test address")
}

pub(crate) fn is_local(addr: IpAddr) -> bool {
    LOCAL.iter().any(|l| ip(l) == addr)
}

/// `node-a` with pod CIDR `10.244.0.0/16`, and a Tailscale range moved to
/// `198.18.0.0/15` / `2001:db8:ffff::/48` so tests can hold a local address in it.
pub(crate) fn cfg() -> ProxyConfig {
    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.cluster_cidrs = vec![IpCidr::parse("10.244.0.0/16").expect("cidr")];
    cfg.tailscale.cgnat_v4 = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15).expect("cidr");
    cfg.tailscale.cgnat_v6 =
        Ipv6Cidr::new("2001:db8:ffff::".parse().expect("v6"), 48).expect("cidr");
    cfg
}

/// A Service: `port` -> target 5353, NodePort when non-zero.
#[derive(Clone, Copy)]
pub(crate) struct Svc<'a> {
    pub(crate) name: &'a str,
    pub(crate) proto: &'a str,
    pub(crate) cluster_ip: &'a str,
    pub(crate) port: i32,
    pub(crate) node_port: i32,
    pub(crate) external_ips: &'a [&'a str],
    pub(crate) lb: Option<(&'a str, &'a [&'a str])>,
    pub(crate) etp_local: bool,
    pub(crate) itp_local: bool,
    pub(crate) affinity: bool,
}

pub(crate) const SVC: Svc<'static> = Svc {
    name: "",
    proto: "UDP",
    cluster_ip: "",
    port: 53,
    node_port: 0,
    external_ips: &[],
    lb: None,
    etp_local: false,
    itp_local: false,
    affinity: false,
};

impl Svc<'_> {
    pub(crate) fn build(&self) -> Service {
        let type_ = if self.lb.is_some() {
            "LoadBalancer"
        } else if self.node_port > 0 {
            "NodePort"
        } else {
            "ClusterIP"
        };
        let v6 = self.cluster_ip.contains(':');
        Service {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: self.name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                type_: type_.to_owned(),
                cluster_ip: self.cluster_ip.to_owned(),
                ip_families: vec![if v6 { "IPv6" } else { "IPv4" }.to_owned()],
                external_ips: self.external_ips.iter().map(|s| (*s).to_owned()).collect(),
                external_traffic_policy: if self.etp_local { "Local" } else { "Cluster" }
                    .to_owned(),
                internal_traffic_policy: Some(
                    if self.itp_local { "Local" } else { "Cluster" }.to_owned(),
                ),
                session_affinity: if self.affinity { "ClientIP" } else { "None" }.to_owned(),
                session_affinity_config: self.affinity.then(|| {
                    Box::new(SessionAffinityConfig {
                        client_ip: Some(Box::new(ClientIPConfig {
                            timeout_seconds: Some(600),
                        })),
                    })
                }),
                load_balancer_source_ranges: self
                    .lb
                    .map(|(_, r)| r.iter().map(|s| (*s).to_owned()).collect())
                    .unwrap_or_default(),
                ports: vec![ServicePort {
                    name: "p0".to_owned(),
                    protocol: self.proto.to_owned(),
                    port: self.port,
                    target_port: IntOrString::from_int(5353),
                    node_port: self.node_port,
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            status: ServiceStatus {
                load_balancer: LoadBalancerStatus {
                    ingress: self
                        .lb
                        .map(|(lb_ip, _)| {
                            vec![LoadBalancerIngress {
                                ip: lb_ip.to_owned(),
                                ..LoadBalancerIngress::default()
                            }]
                        })
                        .unwrap_or_default(),
                },
                ..ServiceStatus::default()
            },
            ..Service::default()
        }
    }
}

/// Endpoint conditions `(ready, serving, terminating)`.
pub(crate) type Cond = (bool, bool, bool);
pub(crate) const READY: Cond = (true, true, false);
pub(crate) const DRAINING: Cond = (false, true, true);
pub(crate) const GONE: Cond = (false, false, true);

/// An `EndpointSlice` of `svc` (`proto`, port 5353) with `(ip, node, cond)` endpoints.
pub(crate) fn eps(svc: &str, proto: &str, list: &[(&str, &str, Cond)]) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), svc.to_owned());
    let v6 = list.first().is_some_and(|e| e.0.contains(':'));
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: format!("{svc}-eps"),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: if v6 { "IPv6" } else { "IPv4" }.to_owned(),
        ports: Some(vec![EndpointPort {
            name: Some("p0".to_owned()),
            protocol: Some(proto.to_owned()),
            port: Some(5353),
            app_protocol: None,
        }]),
        endpoints: Some(
            list.iter()
                .map(|&(addr, node, (ready, serving, terminating))| Endpoint {
                    addresses: Some(vec![addr.to_owned()]),
                    conditions: EndpointConditions {
                        ready: Some(ready),
                        serving: Some(serving),
                        terminating: Some(terminating),
                    },
                    node_name: Some(node.to_owned()),
                    ..Endpoint::default()
                })
                .collect(),
        ),
        ..EndpointSlice::default()
    }
}

/// One model of the matrix, tagged with the audit scenarios it covers.
struct Model {
    covers: &'static [&'static str],
    state: ProxyState,
}

fn model(
    covers: &'static [&'static str],
    cfg: &ProxyConfig,
    svcs: &[Svc<'_>],
    slices: &[EndpointSlice],
) -> Model {
    let services: Vec<Service> = svcs.iter().map(Svc::build).collect();
    Model {
        covers,
        state: ProxyState::from_snapshots(cfg, &services, slices),
    }
}

#[allow(clippy::too_many_lines)]
fn matrix() -> Vec<Model> {
    let base = cfg();
    let mut no_pod_cidr = cfg();
    no_pod_cidr.cluster_cidrs.clear();
    let mut np_addrs = cfg();
    np_addrs.node_port_addresses = vec![ip("192.0.2.10"), ip("2001:db8::a")];
    let mut np_addrs_cgnat_only = cfg();
    np_addrs_cgnat_only.node_port_addresses = vec![ip("198.18.0.7")];
    let mut no_ts_exclusion = cfg();
    no_ts_exclusion.tailscale.exclude_cgnat_from_nodeport = false;

    let frontends = Svc {
        name: "fe",
        cluster_ip: "10.96.0.10",
        node_port: 30_053,
        external_ips: &["192.0.2.20", "192.0.2.30"],
        lb: Some(("203.0.113.50", &["198.51.100.0/24"])),
        ..SVC
    };
    let fe_eps = eps(
        "fe",
        "UDP",
        &[
            ("10.244.1.1", "node-a", READY),
            ("10.244.2.1", "node-b", READY),
        ],
    );
    vec![
        // Every frontend kind of one Service, local and nonlocal ExternalIPs,
        // a LoadBalancer with source ranges; numgen over two backends.
        model(
            &[
                "A2-1", "A2-2", "R3-1", "R3-3", "R4-3", "R4-4", "R4-5", "R5-1", "R5-4", "R5-5",
                "R6-3", "R7-3", "R7-5", "R7-6", "R7-7",
            ],
            &base,
            &[frontends],
            std::slice::from_ref(&fe_eps),
        ),
        // Same, all endpoints gone: every frontend rejects.
        model(
            &["R6-1", "R7-1"],
            &base,
            &[frontends],
            &[eps("fe", "UDP", &[])],
        ),
        // Service deleted: nothing is ours.
        model(&["R6-1", "R7-1", "R7-6"], &base, &[], &[]),
        // A draining while B is ready; a Service whose endpoints all drain
        // (terminating fallback); one whose last endpoint stopped serving.
        model(
            &["R3-2", "R4-1", "R5-2", "R6-1"],
            &base,
            &[
                frontends,
                Svc {
                    name: "alldrain",
                    cluster_ip: "10.96.0.11",
                    node_port: 30_054,
                    ..SVC
                },
                Svc {
                    name: "stopped",
                    cluster_ip: "10.96.0.12",
                    node_port: 30_055,
                    ..SVC
                },
            ],
            &[
                eps(
                    "fe",
                    "UDP",
                    &[
                        ("10.244.1.1", "node-a", DRAINING),
                        ("10.244.2.1", "node-b", READY),
                    ],
                ),
                eps("alldrain", "UDP", &[("10.244.3.1", "node-b", DRAINING)]),
                eps("stopped", "UDP", &[("10.244.4.1", "node-b", GONE)]),
            ],
        ),
        // Exact VIP vs same-number NodePort: a populated local ExternalIP
        // shadows another Service's NodePort; a reject-only local ExternalIP
        // does not (falls through), and with no such NodePort it rejects.
        model(
            &["R4-2", "R5-3", "R6-2", "R7-2", "R7-4"],
            &base,
            &[
                Svc {
                    name: "exact",
                    cluster_ip: "10.96.1.1",
                    port: 30_061,
                    external_ips: &["192.0.2.20"],
                    ..SVC
                },
                Svc {
                    name: "np61",
                    cluster_ip: "10.96.1.2",
                    node_port: 30_061,
                    ..SVC
                },
                Svc {
                    name: "rejonly",
                    cluster_ip: "10.96.1.3",
                    port: 30_062,
                    external_ips: &["192.0.2.20", "192.0.2.30"],
                    ..SVC
                },
                Svc {
                    name: "np62",
                    cluster_ip: "10.96.1.4",
                    node_port: 30_062,
                    ..SVC
                },
                Svc {
                    name: "rejonly2",
                    cluster_ip: "10.96.1.5",
                    port: 30_063,
                    external_ips: &["192.0.2.20"],
                    ..SVC
                },
                Svc {
                    name: "nonlocal",
                    cluster_ip: "10.96.1.6",
                    port: 30_064,
                    node_port: 30_064,
                    external_ips: &["192.0.2.30"],
                    ..SVC
                },
            ],
            &[
                eps("exact", "UDP", &[("10.244.5.1", "node-b", READY)]),
                eps("np61", "UDP", &[("10.244.5.2", "node-b", READY)]),
                eps("rejonly", "UDP", &[]),
                eps("np62", "UDP", &[("10.244.5.4", "node-b", READY)]),
                eps("rejonly2", "UDP", &[]),
                eps("nonlocal", "UDP", &[("10.244.5.6", "node-b", READY)]),
            ],
        ),
        // externalTrafficPolicy: Local: local + remote endpoints; remote only
        // (external sources dropped); none at all (pod/host sources return
        // and reject); internalTrafficPolicy: Local with no local endpoint.
        model(
            &["R5-2", "R5-7"],
            &base,
            &[
                Svc {
                    name: "loc",
                    cluster_ip: "10.96.2.1",
                    node_port: 30_071,
                    external_ips: &["192.0.2.20"],
                    etp_local: true,
                    ..SVC
                },
                Svc {
                    name: "rem",
                    cluster_ip: "10.96.2.2",
                    node_port: 30_072,
                    lb: Some(("203.0.113.51", &[])),
                    etp_local: true,
                    ..SVC
                },
                Svc {
                    name: "none",
                    cluster_ip: "10.96.2.3",
                    node_port: 30_073,
                    etp_local: true,
                    ..SVC
                },
                Svc {
                    name: "itp",
                    cluster_ip: "10.96.2.4",
                    node_port: 30_074,
                    itp_local: true,
                    ..SVC
                },
                Svc {
                    name: "locfw",
                    cluster_ip: "10.96.2.5",
                    node_port: 30_075,
                    lb: Some(("203.0.113.52", &["198.51.100.0/25"])),
                    etp_local: true,
                    ..SVC
                },
            ],
            &[
                eps(
                    "loc",
                    "UDP",
                    &[
                        ("10.244.6.1", "node-a", READY),
                        ("10.244.6.2", "node-b", READY),
                    ],
                ),
                eps("rem", "UDP", &[("10.244.6.3", "node-b", READY)]),
                eps("none", "UDP", &[]),
                eps("itp", "UDP", &[("10.244.6.4", "node-b", READY)]),
                eps("locfw", "UDP", &[("10.244.6.5", "node-a", READY)]),
            ],
        ),
        // Local with no endpoints and no pod CIDR: the filter-stage drop set,
        // which the NAT stage does not see (a same-number NodePort applies).
        model(
            &["R7-4"],
            &no_pod_cidr,
            &[
                Svc {
                    name: "none",
                    cluster_ip: "10.96.3.1",
                    port: 30_081,
                    node_port: 30_082,
                    external_ips: &["192.0.2.20"],
                    etp_local: true,
                    ..SVC
                },
                Svc {
                    name: "np81",
                    cluster_ip: "10.96.3.2",
                    node_port: 30_081,
                    ..SVC
                },
                Svc {
                    name: "single",
                    cluster_ip: "10.96.3.3",
                    ..SVC
                },
            ],
            &[
                eps("none", "UDP", &[]),
                eps("np81", "UDP", &[("10.244.7.2", "node-b", READY)]),
                eps("single", "UDP", &[("10.244.7.3", "node-b", READY)]),
            ],
        ),
        // node_port_addresses: only the listed address takes NodePorts.
        model(
            &["R3-1", "R4-3", "R7-3"],
            &np_addrs,
            &[frontends],
            std::slice::from_ref(&fe_eps),
        ),
        // node_port_addresses holding only a Tailscale address: matches nothing.
        model(
            &["R4-3"],
            &np_addrs_cgnat_only,
            &[frontends],
            std::slice::from_ref(&fe_eps),
        ),
        // Tailscale exclusion off: the CGNAT address and tailscale0 take NodePorts.
        model(
            &["R4-3"],
            &no_ts_exclusion,
            &[frontends],
            std::slice::from_ref(&fe_eps),
        ),
        // Single-backend fast path, ClientIP affinity, TCP beside UDP.
        model(
            &["A2-2", "R5-3"],
            &base,
            &[
                Svc {
                    name: "single",
                    cluster_ip: "10.96.4.1",
                    ..SVC
                },
                Svc {
                    name: "aff",
                    cluster_ip: "10.96.4.2",
                    node_port: 30_091,
                    affinity: true,
                    ..SVC
                },
                Svc {
                    name: "tcp",
                    proto: "TCP",
                    cluster_ip: "10.96.4.3",
                    node_port: 30_092,
                    port: 53,
                    ..SVC
                },
            ],
            &[
                eps("single", "UDP", &[("10.244.8.1", "node-b", READY)]),
                eps(
                    "aff",
                    "UDP",
                    &[
                        ("10.244.8.2", "node-b", READY),
                        ("10.244.8.3", "node-a", READY),
                    ],
                ),
                eps("tcp", "TCP", &[("10.244.8.4", "node-b", READY)]),
            ],
        ),
        // IPv6 only.
        model(
            &["R6-2"],
            &base,
            &[Svc {
                name: "v6",
                cluster_ip: "2001:db8:96::10",
                node_port: 30_101,
                external_ips: &["2001:db8::a"],
                ..SVC
            }],
            &[eps(
                "v6",
                "UDP",
                &[
                    ("2001:db8:244::1", "node-b", READY),
                    ("2001:db8:244::2", "node-a", READY),
                ],
            )],
        ),
    ]
}

fn table_of(backend: &FakeNftBackend) -> FakeTableState {
    backend
        .state_snapshot()
        .tables
        .into_values()
        .find(|t| t.chains.contains_key("prerouting"))
        .expect("installed table")
}

fn oracle_as_eval(outcomes: &BTreeSet<Outcome>) -> BTreeSet<EvalOutcome> {
    outcomes
        .iter()
        .map(|o| match *o {
            Outcome::Dnat(b) => EvalOutcome::Dnat(b.ip, b.port),
            Outcome::Drop(_) => EvalOutcome::Drop,
            Outcome::Reject => EvalOutcome::Reject,
            Outcome::Untouched => EvalOutcome::Accept,
        })
        .collect()
}

fn packets(state: &ProxyState) -> Vec<EvalPacket> {
    let mut dsts: BTreeSet<IpAddr> = [
        "192.0.2.10",
        "192.0.2.30",
        "198.51.100.50",
        "198.18.0.7",
        "2001:db8::a",
        "2001:db8::99",
        "2001:db8:ffff::7",
    ]
    .iter()
    .map(|s| ip(s))
    .collect();
    let mut ports: BTreeSet<u16> = BTreeSet::from([9_999, 5_353]);
    for key in state.dispatch_v4.keys().chain(state.dispatch_v6.keys()) {
        ports.insert(key.port());
        if let rk_proxy_model::DispatchKey::Vip { ip: vip, .. } = *key {
            dsts.insert(vip);
        }
    }
    let srcs = [
        "10.244.9.9",
        "192.0.2.10",
        "198.51.100.60",
        "198.51.100.200",
        "203.0.113.99",
        "2001:db8:1::5",
        "2001:db8::a",
    ];
    let mut out = Vec::new();
    for &dst in &dsts {
        for src in srcs
            .iter()
            .map(|s| ip(s))
            .filter(|s| s.is_ipv4() == dst.is_ipv4())
        {
            for &dport in &ports {
                for l4proto in [17, 6] {
                    for iifname in ["eth0", "tailscale0"] {
                        out.push(EvalPacket {
                            src,
                            dst,
                            l4proto,
                            sport: 40_000,
                            dport,
                            iifname,
                        });
                    }
                }
            }
        }
    }
    out
}

/// RC16FC-07-R8: for every model and packet of the matrix, the oracle's
/// outcome set equals the interpreter's over the installed ruleset, and the
/// matrix exercises every outcome kind and every audit scenario.
#[test]
fn r8_dispatch_oracle_agrees_with_the_generated_ruleset() {
    let local = |addr: IpAddr| is_local(addr);
    let mut kinds = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut multi_backend = 0usize;
    for (idx, m) in matrix().into_iter().enumerate() {
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new()).expect("applier");
        applier.sync_full(&m.state).expect("sync_full");
        let table = table_of(applier.backend());
        covered.extend(m.covers.iter().copied());
        for pkt in packets(&m.state) {
            let protocol = if pkt.l4proto == 17 {
                Protocol::Udp
            } else {
                Protocol::Tcp
            };
            let verdict = dispatch(
                &m.state,
                &local,
                &Packet {
                    src: pkt.src,
                    dst: pkt.dst,
                    protocol,
                    dport: pkt.dport,
                    from_tailscale: pkt.iifname == "tailscale0",
                },
            );
            let want = eval(&table, pkt, &local);
            assert_eq!(
                oracle_as_eval(&verdict.outcomes),
                want,
                "model #{idx} {:?}: {pkt:?} (frontend {:?})",
                m.covers,
                verdict.frontend
            );
            for o in &verdict.outcomes {
                kinds.insert(match o {
                    Outcome::Dnat(_) => "dnat",
                    Outcome::Drop(DropReason::SourceRange) => "drop-source-range",
                    Outcome::Drop(DropReason::NoEndpoints) => "drop-no-endpoints",
                    Outcome::Reject => "reject",
                    Outcome::Untouched => "untouched",
                });
            }
            if verdict.outcomes.len() > 1 {
                multi_backend += 1;
            }
        }
    }
    assert_eq!(
        kinds,
        BTreeSet::from([
            "dnat",
            "drop-no-endpoints",
            "drop-source-range",
            "reject",
            "untouched"
        ])
    );
    assert!(multi_backend > 0, "numgen alternatives exercised");
    let findings = [
        "A2-1", "A2-2", "R3-1", "R3-2", "R3-3", "R4-1", "R4-2", "R4-3", "R4-4", "R4-5", "R5-1",
        "R5-2", "R5-3", "R5-4", "R5-5", "R5-7", "R6-1", "R6-2", "R6-3", "R7-1", "R7-2", "R7-3",
        "R7-4", "R7-5", "R7-6", "R7-7",
    ];
    for f in findings {
        assert!(covered.contains(f), "matrix lacks a model for {f}");
    }
}

/// RC16FC-07-R8: named probes from the R7 findings, judged by the oracle and
/// checked against the interpreter.
#[test]
fn r8_dispatch_oracle_finding_probes() {
    let local = |addr: IpAddr| is_local(addr);
    let models = matrix();
    let probe = |m: usize, src: &str, dst: &str, dport: u16| {
        let state = &models[m].state;
        let mut applier = ProxyNftApplier::new(FakeNftBackend::new()).expect("applier");
        applier.sync_full(state).expect("sync_full");
        let pkt = EvalPacket {
            src: ip(src),
            dst: ip(dst),
            l4proto: 17,
            sport: 40_000,
            dport,
            iifname: "eth0",
        };
        let verdict = dispatch(
            state,
            &local,
            &Packet {
                src: pkt.src,
                dst: pkt.dst,
                protocol: Protocol::Udp,
                dport,
                from_tailscale: false,
            },
        );
        assert_eq!(
            oracle_as_eval(&verdict.outcomes),
            eval(&table_of(applier.backend()), pkt, &local)
        );
        verdict.outcomes
    };
    let one = |o: Outcome| BTreeSet::from([o]);
    let dnat = |a: &str| Outcome::Dnat(rk_proxy_model::BackendEndpoint::new(ip(a), 5353));
    // R7-3: another system's destination with our NodePort number is not ours.
    assert_eq!(
        probe(0, "198.51.100.60", "198.51.100.50", 30_053),
        one(Outcome::Untouched)
    );
    // R7-2: the nonlocal ExternalIP is exact; a nonlocal address never takes the NodePort.
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.30", 30_064),
        one(dnat("10.244.5.6"))
    );
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.31", 30_064),
        one(Outcome::Untouched)
    );
    // R7-4: a reject-only local ExternalIP falls through to the same-number
    // NodePort, and rejects when there is none.
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.20", 30_062),
        one(dnat("10.244.5.4"))
    );
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.20", 30_063),
        one(Outcome::Reject)
    );
    // R4-2: a populated exact VIP shadows the same-number NodePort.
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.20", 30_061),
        one(dnat("10.244.5.1"))
    );
    assert_eq!(
        probe(4, "198.51.100.60", "192.0.2.10", 30_061),
        one(dnat("10.244.5.2"))
    );
    // R6-3: outside loadBalancerSourceRanges is an access restriction.
    assert_eq!(
        probe(0, "203.0.113.99", "203.0.113.50", 53),
        one(Outcome::Drop(DropReason::SourceRange))
    );
    // R5-2: the draining A is not a new-flow target.
    assert_eq!(
        probe(3, "10.244.9.9", "10.96.0.10", 53),
        one(dnat("10.244.2.1"))
    );
    // Local policy without endpoints anywhere and no pod CIDR: the drop set
    // is filter-stage, so the same-number NodePort translates.
    assert_eq!(
        probe(6, "198.51.100.60", "192.0.2.20", 30_081),
        one(dnat("10.244.7.2"))
    );
}
