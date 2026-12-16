//! Consolidated integration suite for `rk-proxy-ebpf`:
//!
//! 1. ABI: byte-exact round trips, map spec sizes, tightened Linux 6.12 `<= 2 MiB` budget.
//! 2. Full Service/EndpointSlice -> BPF map sync (IPv4 + IPv6, multi-port,
//!    ClientIP affinity, TCP-only, masquerade/policy parity, VIP reservation)
//!    checked against an independent oracle.
//! 3. The real assembled `connect{4,6}` + `getpeername{4,6}` programs executed
//!    by a strict interpreter (`suite/vm.rs`) against synced maps.
//! 4. Retire-first / backend-before-frontend ordering audited after every map
//!    operation, including failure at every op index and 100% at-capacity replacement.
//! 5. Stale-entry pruning, netns isolation, Service-port affinity sharing, and
//!    cross-service affinity prune-race protection.
//! 6. Budget admission and graceful `hybrid` fallback to nftables.

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "suite/vm.rs"]
mod vm;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use proptest::prelude::*;
use rk_api_core::{
    ClientIPConfig, LoadBalancerIngress, LoadBalancerStatus, Service, ServicePort, ServiceSpec,
    ServiceStatus, SessionAffinityConfig,
};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_proxy_ebpf::abi::{
    BPF_F_NO_PREALLOC, BPF_MAP_TYPE_HASH, FAMILY_V4, FAMILY_V6, SVC_FLAG_AFFINITY,
    SVC_FLAG_NODEPORT,
};
use rk_proxy_ebpf::error::{E2BIG, EINVAL, ENOMEM, ENOSYS, EPERM};
use rk_proxy_ebpf::prog::{self, Family, Hook, MapFds, ProgSpec};
use rk_proxy_ebpf::{
    ASSUMED_POSSIBLE_CPUS, AffinityKey, AffinityVal, BackendKey, BackendVal, BpfMapBackend, BpfPod,
    CGROUP_ROOT_PATH, EbpfConfig, EbpfError, EbpfErrorKind, EbpfMapSync, FallbackStage,
    FastPathOutcome, FastPathStatus, FrontendKey, FrontendKind, HybridDataplane, InMemoryBpfMaps,
    MAP_BUDGET_BYTES, MAP_SPECS, MapImage, MapKind, MapSpec, NetnsKey, NetnsScope, NetnsVal,
    OpKind, SkRevNatVal, SvcKey, SvcKeyV4, SvcKeyV6, SvcVal, compile_frontends,
    total_memlock_upper_bound,
};
use rk_proxy_model::{
    DispatchKey, IpCidr, IpFamily, LABEL_SERVICE_NAME, Protocol, ProxyConfig, ProxyState,
    SessionAffinity, TrafficClass, TrafficPolicy,
};
use vm::{Env, SockAddr};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const NODE: &str = "node-a";
const NODE_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

fn proxy_cfg_with_cidrs() -> ProxyConfig {
    let mut cfg = ProxyConfig::for_node(NODE);
    cfg.cluster_cidrs = vec![
        IpCidr::parse("10.244.0.0/16").unwrap(),
        IpCidr::parse("fd00:244::/48").unwrap(),
    ];
    cfg
}

fn service(name: &str, spec: ServiceSpec) -> Service {
    Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec,
        ..Service::default()
    }
}

fn sport(name: &str, proto: &str, port: i32, target: i32, node_port: i32) -> ServicePort {
    ServicePort {
        name: name.to_owned(),
        protocol: proto.to_owned(),
        port,
        target_port: IntOrString::from_int(target),
        node_port,
        ..ServicePort::default()
    }
}

fn eport(name: &str, proto: &str, port: i32) -> EndpointPort {
    EndpointPort {
        name: Some(name.to_owned()),
        protocol: Some(proto.to_owned()),
        port: Some(port),
        app_protocol: None,
    }
}

fn endpoint(ip: &str, node: &str) -> Endpoint {
    Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(true),
            serving: Some(true),
            terminating: Some(false),
        },
        node_name: Some(node.to_owned()),
        ..Endpoint::default()
    }
}

fn slice(
    name: &str,
    svc: &str,
    family: &str,
    ports: Vec<EndpointPort>,
    eps: Vec<Endpoint>,
) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), svc.to_owned());
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: family.to_owned(),
        ports: Some(ports),
        endpoints: Some(eps),
        ..EndpointSlice::default()
    }
}

fn affinity(timeout: i32) -> Option<Box<SessionAffinityConfig>> {
    Some(Box::new(SessionAffinityConfig {
        client_ip: Some(Box::new(ClientIPConfig {
            timeout_seconds: Some(timeout),
        })),
    }))
}

/// Endpoints of `web` (v4 + v6) and `sticky` / `pool`, parameterised for churn tests.
struct Corpus {
    web_v4: Vec<&'static str>,
    web_v6: Vec<&'static str>,
    sticky: Vec<&'static str>,
}

impl Default for Corpus {
    fn default() -> Self {
        Self {
            web_v4: vec!["10.244.1.2", "10.244.2.3"],
            web_v6: vec!["fd00:244::2", "fd00:244::3"],
            sticky: vec!["10.244.1.4", "10.244.1.5", "10.244.2.6"],
        }
    }
}

fn build(c: &Corpus) -> ProxyState {
    let web = service(
        "web",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.10".to_owned(),
            cluster_ips: vec!["10.96.0.10".to_owned(), "fd00:96::10".to_owned()],
            ip_families: vec!["IPv4".to_owned(), "IPv6".to_owned()],
            ports: vec![
                sport("http", "TCP", 80, 8080, 0),
                sport("dns", "UDP", 53, 5353, 0),
            ],
            ..ServiceSpec::default()
        },
    );
    let sticky = service(
        "sticky",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.20".to_owned(),
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: affinity(600),
            ports: vec![sport("https", "TCP", 443, 8443, 0)],
            ..ServiceSpec::default()
        },
    );
    // Same endpoints as `sticky` without affinity: the BPF fast path.
    let pool = service(
        "pool",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.21".to_owned(),
            ports: vec![sport("https", "TCP", 443, 8443, 0)],
            ..ServiceSpec::default()
        },
    );
    let empty = service(
        "empty",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.30".to_owned(),
            ports: vec![sport("http", "TCP", 80, 8080, 0)],
            ..ServiceSpec::default()
        },
    );
    // NodePort with externalTrafficPolicy: Local and ALL endpoints local + cluster_cidrs configured.
    let np = service(
        "np",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.0.40".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            ports: vec![sport("http", "TCP", 80, 9090, 30080)],
            ..ServiceSpec::default()
        },
    );
    let sctp = service(
        "sctp",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.50".to_owned(),
            ports: vec![sport("s", "SCTP", 9999, 9999, 0)],
            ..ServiceSpec::default()
        },
    );
    let mut lb = service(
        "lb",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.0.60".to_owned(),
            load_balancer_source_ranges: vec!["198.51.100.0/24".to_owned()],
            ports: vec![sport("http", "TCP", 80, 8080, 30081)],
            ..ServiceSpec::default()
        },
    );
    lb.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "203.0.113.9".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };

    let web_ports = || vec![eport("http", "TCP", 8080), eport("dns", "UDP", 5353)];
    let slices = vec![
        slice(
            "web-v4",
            "web",
            "IPv4",
            web_ports(),
            c.web_v4.iter().map(|ip| endpoint(ip, NODE)).collect(),
        ),
        slice(
            "web-v6",
            "web",
            "IPv6",
            web_ports(),
            c.web_v6.iter().map(|ip| endpoint(ip, NODE)).collect(),
        ),
        slice(
            "sticky",
            "sticky",
            "IPv4",
            vec![eport("https", "TCP", 8443)],
            c.sticky.iter().map(|ip| endpoint(ip, NODE)).collect(),
        ),
        slice(
            "pool",
            "pool",
            "IPv4",
            vec![eport("https", "TCP", 8443)],
            c.sticky.iter().map(|ip| endpoint(ip, NODE)).collect(),
        ),
        slice(
            "np",
            "np",
            "IPv4",
            vec![eport("http", "TCP", 9090)],
            vec![endpoint("10.244.1.7", NODE), endpoint("10.244.1.8", NODE)],
        ),
        slice(
            "sctp",
            "sctp",
            "IPv4",
            vec![eport("s", "SCTP", 9999)],
            vec![endpoint("10.244.1.9", NODE)],
        ),
        slice(
            "lb",
            "lb",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![endpoint("10.244.1.11", NODE)],
        ),
    ];
    let services = vec![web, sticky, pool, empty, np, sctp, lb];
    ProxyState::from_snapshots(&proxy_cfg_with_cidrs(), &services, &slices)
}

/// Host network-namespace cookie denied by the default fixture scope.
const HOST_NETNS: u64 = 0x5eed_0000_0000_0001;

/// Pod-netns-only scope (R2 P1-5): ClusterIPs with pod-CIDR source
/// masquerade stay admissible because host-network sockets are denied.
fn ebpf_cfg() -> EbpfConfig {
    EbpfConfig {
        cgroup_path: Some(PathBuf::from("/sys/fs/cgroup/rustkube/test-node")),
        netns_scope: NetnsScope::PodNetns {
            host_netns_cookies: vec![HOST_NETNS],
        },
        node_addresses: vec![IpAddr::V4(NODE_IP)],
        enable_ipv6: true,
        ..EbpfConfig::default()
    }
}

/// Independent oracle: the backend set for every TCP frontend socket LB must own.
fn oracle(state: &ProxyState, cfg: &EbpfConfig) -> BTreeMap<FrontendKey, BTreeSet<BackendVal>> {
    let mut out = BTreeMap::new();
    let mut reserved_vips = BTreeSet::new();
    let has_cidrs = |fam: IpFamily| {
        state.config.cluster_cidrs.iter().any(|c| {
            matches!(
                (fam, c),
                (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
            )
        })
    };
    // R2 P1-2: every TCP packet-path frontend, admitted or not.
    let mut tcp_vips = BTreeSet::new();
    let mut tcp_nodeports = BTreeSet::new();
    for key in state.dispatch_v4.keys().chain(state.dispatch_v6.keys()) {
        match *key {
            DispatchKey::Vip {
                ip,
                protocol: Protocol::Tcp,
                port,
            } => {
                tcp_vips.insert((ip, port));
            }
            DispatchKey::NodePort {
                family,
                protocol: Protocol::Tcp,
                port,
            } => {
                tcp_nodeports.insert((family, port));
            }
            _ => {}
        }
    }
    let collides = |ip: IpAddr, port: u16| {
        tcp_vips.contains(&(ip, port))
            || (tcp_nodeports.contains(&(IpFamily::of_ip(ip), port))
                && (state.config.node_port_addresses.is_empty()
                    || state.config.node_port_addresses.contains(&ip)))
    };
    let host_excluded = matches!(
        &cfg.netns_scope,
        NetnsScope::PodNetns { host_netns_cookies } if !host_netns_cookies.is_empty()
    );
    for nodeports in [false, true] {
        for (key, target) in state.dispatch_v4.iter().chain(&state.dispatch_v6) {
            if matches!(key, DispatchKey::NodePort { .. }) != nodeports {
                continue;
            }
            if key.family() == IpFamily::V6 && !cfg.enable_ipv6 {
                continue;
            }
            if let DispatchKey::Vip { ip, protocol, port } = *key {
                if matches!(protocol, Protocol::Tcp | Protocol::Udp) {
                    reserved_vips.insert(FrontendKey {
                        ip,
                        port,
                        proto: protocol.number(),
                    });
                }
            }
            if key.protocol() != Protocol::Tcp {
                continue;
            }
            let rule = &state.services[&target.service];
            if !target.source_ranges.is_empty() || target.masquerade {
                continue;
            }
            // R2 P1-3: ClientIP affinity stays entirely on nftables.
            if rule.session_affinity != SessionAffinity::None {
                continue;
            }
            // R2 P1-5: source-dependent ClusterIP masquerade needs a scope
            // that provably excludes host-network sockets.
            if target.traffic_class == TrafficClass::Internal
                && has_cidrs(key.family())
                && !host_excluded
            {
                continue;
            }
            if target.traffic_class == TrafficClass::External
                && rule.external_traffic_policy == TrafficPolicy::Local
                && (!has_cidrs(key.family())
                    || rule.external_endpoints.is_empty()
                    || rule.external_endpoints != rule.cluster_endpoints)
            {
                continue;
            }
            let eps = match (target.traffic_class, rule.external_traffic_policy) {
                (TrafficClass::Internal, _) => &rule.internal_endpoints,
                (TrafficClass::External, TrafficPolicy::Local) => &rule.cluster_endpoints,
                (TrafficClass::External, TrafficPolicy::Cluster) => &rule.external_endpoints,
            };
            if eps
                .iter()
                .filter(|ep| IpFamily::of_ip(ep.ip) == key.family())
                .any(|ep| collides(ep.ip, ep.port))
            {
                continue;
            }
            let set: BTreeSet<BackendVal> = eps
                .iter()
                .map(|ep| BackendVal::new(ep.ip, ep.port, 6))
                .collect();
            let ips: Vec<IpAddr> = match *key {
                DispatchKey::Vip { ip, .. } => vec![ip],
                DispatchKey::NodePort { family, .. } => cfg
                    .node_addresses
                    .iter()
                    .copied()
                    .filter(|ip| IpFamily::of_ip(*ip) == family)
                    .collect(),
            };
            for ip in ips {
                let fk = FrontendKey {
                    ip,
                    port: key.port(),
                    proto: 6,
                };
                if out.contains_key(&fk) || (nodeports && reserved_vips.contains(&fk)) {
                    continue;
                }
                out.insert(fk, set.clone());
            }
        }
    }
    out
}

/// Decodes what the (in-memory) kernel maps hold, independently of the mirror.
fn kernel_image(maps: &InMemoryBpfMaps) -> MapImage {
    let mut img = MapImage::default();
    for (k, v) in maps.entries(MapKind::SvcV4) {
        img.svc.insert(
            SvcKey::V4(SvcKeyV4::decode(&k).unwrap()),
            SvcVal::decode(&v).unwrap(),
        );
    }
    for (k, v) in maps.entries(MapKind::SvcV6) {
        img.svc.insert(
            SvcKey::V6(SvcKeyV6::decode(&k).unwrap()),
            SvcVal::decode(&v).unwrap(),
        );
    }
    for (k, v) in maps.entries(MapKind::Backend) {
        img.backends.insert(
            BackendKey::decode(&k).unwrap(),
            BackendVal::decode(&v).unwrap(),
        );
    }
    for (k, v) in maps.entries(MapKind::Netns) {
        img.netns
            .insert(NetnsKey::decode(&k).unwrap(), NetnsVal::decode(&v).unwrap());
    }
    img
}

fn assert_converged(sync: &EbpfMapSync<InMemoryBpfMaps>, state: &ProxyState) {
    let kernel = kernel_image(sync.backend());
    assert_eq!(&kernel, sync.mirror(), "mirror must equal kernel maps");
    assert_eq!(
        kernel.frontend_backends(),
        oracle(state, sync.config()),
        "socket-LB frontends must equal the exact nftables-parity oracle"
    );
    sync.backend().check_invariants().unwrap();
    // Every `(service_id, backend_id)` entry is referenced (no leaks).
    let used: BTreeSet<(u32, u32)> = kernel
        .svc
        .iter()
        .filter(|(k, _)| k.slot() != 0)
        .map(|(_, v)| (v.service_id, v.backend_id))
        .collect();
    let have: BTreeSet<(u32, u32)> = kernel
        .backends
        .keys()
        .map(|k| (k.service_id, k.backend_id))
        .collect();
    assert_eq!(used, have, "no orphaned backends");
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn fe(ip: &str, port: u16, proto: u8) -> FrontendKey {
    FrontendKey {
        ip: ip.parse().unwrap(),
        port,
        proto,
    }
}

// Interpreter plumbing: fake map fds.
const FDS: MapFds = MapFds {
    svc_v4: 100,
    svc_v6: 101,
    backend: 102,
    affinity: 103,
    netns: 104,
    sk_revnat: 105,
};

fn env(netns: u64, sock: u64, now_ns: u64, prandom: u32) -> Env {
    let mut fds = BTreeMap::new();
    fds.insert(100, MapKind::SvcV4);
    fds.insert(101, MapKind::SvcV6);
    fds.insert(102, MapKind::Backend);
    fds.insert(103, MapKind::Affinity);
    fds.insert(104, MapKind::Netns);
    fds.insert(105, MapKind::SkRevNat);
    Env {
        fds,
        socket_cookie: sock,
        netns_cookie: netns,
        now_ns,
        prandom,
        sk_null: false,
        sk_storage_fail: false,
    }
}

fn sa4(ip: &str, port: u16, proto: u32) -> SockAddr {
    SockAddr {
        user_ip4: v4(ip).octets(),
        user_port: port.to_be_bytes(),
        protocol: proto,
        ..SockAddr::default()
    }
}

fn sa6(ip: &str, port: u16, proto: u32) -> SockAddr {
    SockAddr {
        user_ip6: ip.parse::<Ipv6Addr>().unwrap().octets(),
        user_port: port.to_be_bytes(),
        protocol: proto,
        ..SockAddr::default()
    }
}

fn run(family: Family, hook: Hook, sa: SockAddr, maps: &mut InMemoryBpfMaps, e: &Env) -> SockAddr {
    let insns = prog::build(ProgSpec::new(family, hook), &FDS).unwrap();
    let (r0, out) = vm::run(&insns, sa, maps, e).unwrap();
    assert_eq!(r0, 1, "sock_addr programs must always allow");
    out
}

fn dst4(sa: &SockAddr) -> (Ipv4Addr, u16) {
    (
        Ipv4Addr::from(sa.user_ip4),
        u16::from_be_bytes(sa.user_port),
    )
}

fn dst6(sa: &SockAddr) -> (Ipv6Addr, u16) {
    (
        Ipv6Addr::from(sa.user_ip6),
        u16::from_be_bytes(sa.user_port),
    )
}

fn synced(c: &Corpus) -> (EbpfMapSync<InMemoryBpfMaps>, ProxyState) {
    let state = build(c);
    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new().with_audit(), ebpf_cfg());
    sync.sync(&state).unwrap();
    (sync, state)
}

// ---------------------------------------------------------------------------
// 1. ABI & P1-14 Memory Budget
// ---------------------------------------------------------------------------

#[test]
fn abi_sizes_match_map_specs_and_budget_holds() {
    let sizes = [
        (MapKind::SvcV4, 12, 16),
        (MapKind::SvcV6, 24, 16),
        (MapKind::Backend, 8, 20),
        (MapKind::Affinity, 16, 16),
        (MapKind::Netns, 8, 4),
        (MapKind::SkRevNat, 4, 40),
    ];
    for (map, k, v) in sizes {
        assert_eq!(map.spec().key_size, k, "{map:?} key");
        assert_eq!(map.spec().value_size, v, "{map:?} value");
        assert_eq!(MAP_SPECS[map as usize], map.spec());
    }
    assert_eq!(SvcKeyV4::default().encode().len(), 12);
    assert_eq!(SvcKeyV6::default().encode().len(), 24);
    assert_eq!(BackendKey::default().encode().len(), 8);
    assert_eq!(NetnsKey::default().encode().len(), 8);
    assert_eq!(NetnsVal::default().encode().len(), 4);
    assert_eq!(SkRevNatVal::default().encode().len(), 40);
    let total = total_memlock_upper_bound();
    assert!(total <= MAP_BUDGET_BYTES, "{total} > 2 MiB");
    // Saturation sizing from the spike handoff: >= 1,024 svc + 4,096 ep fit.
    assert!(MapKind::SvcV4.spec().max_entries >= 1024 + 4096);
    assert!(MapKind::Backend.spec().max_entries >= 4096);
    assert_eq!(MapKind::SkRevNat.spec().max_entries, 0);
    assert!(
        SvcKeyV4::decode(&[0u8; 11]).is_none(),
        "length-checked decode"
    );
}

#[test]
fn p1_14_tightened_linux_6_12_memory_budget_formula() {
    // Verify the tightened formula strictly accounts for:
    // 1. Per-map struct header + per-possible-CPU lock/pcpu storage (`ASSUMED_POSSIBLE_CPUS == 64`).
    // 2. Linux SLUB kmalloc slab rounding (`48 + 8 + round8(k) + round8(v)` -> 96 B slab for 88 B raw).
    // 3. Bucket table (`next_pow2(max_entries) * 16`).
    // 4. Static SK_STORAGE header + buckets.
    const {
        assert!(ASSUMED_POSSIBLE_CPUS >= 64);
    }

    let svc4 = MapKind::SvcV4.spec();
    let naive_svc4 = u64::from(svc4.max_entries) * (48 + 16 + 16) + 8192 * 16;
    assert!(
        svc4.memlock_upper_bound() > naive_svc4 + 100_000,
        "tightened formula {} must exceed naive {} by slab rounding + 64-CPU pcpu overhead",
        svc4.memlock_upper_bound(),
        naive_svc4
    );

    // Check slab rounding jump across a kmalloc size-class boundary (64 -> 96 B).
    let small = MapSpec {
        name: "small",
        map_type: BPF_MAP_TYPE_HASH,
        key_size: 4,
        value_size: 4,
        max_entries: 1024,
        flags: BPF_F_NO_PREALLOC,
    };
    // 48 + 8 + 8 + 8 = 72 B -> rounds up to 96 B SLUB slab.
    let bigger = MapSpec {
        key_size: 16,
        value_size: 16,
        ..small
    };
    // 48 + 8 + 16 + 16 = 88 B -> also fits in the 96 B SLUB slab.
    assert_eq!(small.memlock_upper_bound(), bigger.memlock_upper_bound());
    let next_slab = MapSpec {
        key_size: 24,
        value_size: 24,
        ..small
    };
    // 48 + 8 + 24 + 24 = 104 B -> jumps to 128 B SLUB slab (+32 B/entry = +32 KiB).
    assert_eq!(
        next_slab.memlock_upper_bound() - bigger.memlock_upper_bound(),
        1024 * 32
    );

    // SK_STORAGE has non-zero static accounting even with max_entries == 0.
    assert!(MapKind::SkRevNat.spec().memlock_upper_bound() >= 16 * 1024);

    // Shrunk default capacities stay strictly <= 2 MiB even under conservative 64-CPU accounting.
    let total = total_memlock_upper_bound();
    assert!(
        total <= MAP_BUDGET_BYTES,
        "total {total} B exceeds 2 MiB budget"
    );
}

proptest! {
    #[test]
    fn abi_round_trips(
        a in any::<[u8; 16]>(), b in any::<[u8; 16]>(), p in any::<[u8; 2]>(), p2 in any::<[u8; 2]>(),
        proto in any::<u8>(), slot in any::<u16>(), id in any::<u32>(), cnt in any::<u16>(),
        fl in any::<u16>(), sid in any::<u32>(), to in any::<u32>(), ck in any::<u64>(),
    ) {
        let k4 = SvcKeyV4 { address: [a[0], a[1], a[2], a[3]], dport: p, proto, pad0: 0, backend_slot: slot, pad1: 0 };
        prop_assert_eq!(SvcKeyV4::decode(&k4.encode()), Some(k4));
        let k6 = SvcKeyV6 { address: a, dport: p, proto, pad0: 0, backend_slot: slot, pad1: 0 };
        prop_assert_eq!(SvcKeyV6::decode(&k6.encode()), Some(k6));
        let sv = SvcVal { backend_id: id, count: cnt, flags: fl, service_id: sid, affinity_timeout_s: to };
        prop_assert_eq!(SvcVal::decode(&sv.encode()), Some(sv));
        let bk = BackendKey { service_id: sid, backend_id: id };
        prop_assert_eq!(BackendKey::decode(&bk.encode()), Some(bk));
        let bv = BackendVal { address: a, port: p, proto, family: FAMILY_V4 };
        prop_assert_eq!(BackendVal::decode(&bv.encode()), Some(bv));
        let ak = AffinityKey { client_cookie: ck, service_id: sid, pad: 0 };
        prop_assert_eq!(AffinityKey::decode(&ak.encode()), Some(ak));
        let av = AffinityVal { last_used_ns: ck, backend_id: id, pad: 0 };
        prop_assert_eq!(AffinityVal::decode(&av.encode()), Some(av));
        let nk = NetnsKey { cookie: ck };
        prop_assert_eq!(NetnsKey::decode(&nk.encode()), Some(nk));
        let nv = NetnsVal { allowed: id };
        prop_assert_eq!(NetnsVal::decode(&nv.encode()), Some(nv));
        let skr = SkRevNatVal {
            vip_address: a,
            vip_port: p,
            family: FAMILY_V6,
            pad0: 0,
            backend_address: b,
            backend_port: p2,
            pad1: [0; 2],
        };
        prop_assert_eq!(SkRevNatVal::decode(&skr.encode()), Some(skr));
        // Network byte order for addresses / ports: what `user_ip4` / `user_port` hold.
        prop_assert_eq!(&k4.encode()[..4], &a[..4]);
        prop_assert_eq!(&k4.encode()[4..6], &p[..]);
    }
}

// ---------------------------------------------------------------------------
// 2. Full Service/EndpointSlice -> map sync & Policy Regression Tests (P1-2..P1-5)
// ---------------------------------------------------------------------------

#[test]
fn full_sync_ipv4_ipv6_multiport_nodeport_and_skips() {
    let state = build(&Corpus::default());
    let (frontends, skipped) = compile_frontends(&state, &ebpf_cfg());
    assert_eq!(skipped.sctp, 1, "SCTP stays on nftables");
    assert_eq!(skipped.udp, 2, "IPv4 + IPv6 UDP stay on nftables conntrack");
    assert_eq!(skipped.source_ranges, 1, "LB VIP with source ranges -> nft");
    assert_eq!(
        skipped.masquerade, 1,
        "lb's Cluster-policy NodePort requires masquerade -> nft"
    );

    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new().with_audit(), ebpf_cfg());
    let report = sync.sync(&state).unwrap();
    assert!(report.reconciled);
    assert_eq!(report.skipped_budget, 0);
    assert_eq!(report.frontends, frontends.len());
    assert_converged(&sync, &state);
    assert!(sync.backend().violations().is_empty());

    let img = sync.mirror().frontend_backends();
    let web_v4: BTreeSet<_> = ["10.244.1.2", "10.244.2.3"]
        .iter()
        .map(|ip| BackendVal::new(ip.parse().unwrap(), 8080, 6))
        .collect();
    assert_eq!(img[&fe("10.96.0.10", 80, 6)], web_v4);
    assert!(
        !img.contains_key(&fe("10.96.0.10", 53, 17)),
        "UDP stays on nftables conntrack"
    );
    let web_v6: BTreeSet<_> = ["fd00:244::2", "fd00:244::3"]
        .iter()
        .map(|ip| BackendVal::new(ip.parse().unwrap(), 8080, 6))
        .collect();
    assert_eq!(img[&fe("fd00:96::10", 80, 6)], web_v6, "IPv6 ClusterIP");
    assert!(img[&fe("10.96.0.30", 80, 6)].is_empty(), "zero endpoints");
    // NodePort with externalTrafficPolicy: Local + cluster_cidrs + all-local endpoints is admitted.
    assert_eq!(img[&fe("192.168.1.10", 30080, 6)].len(), 2);
    assert!(!img.contains_key(&fe("10.96.0.50", 9999, 132)));
    assert!(!img.contains_key(&fe("203.0.113.9", 80, 6)));
    assert!(
        !img.contains_key(&fe("192.168.1.10", 30081, 6)),
        "masqueraded Cluster-policy NodePort stays on nftables"
    );

    // R2 P1-3: the ClientIP-affinity Service port stays entirely on nftables;
    // its affinity-free twin is load-balanced by BPF with no affinity flag.
    assert_eq!(skipped.client_ip_affinity, 1);
    assert_eq!(skipped.source_masquerade, 0, "pod-netns-only scope");
    assert_eq!(skipped.backend_frontend_collision, 0);
    assert!(!img.contains_key(&fe("10.96.0.20", 443, 6)));
    let pool = SvcKey::of(&fe("10.96.0.21", 443, 6), 0);
    let m = sync.mirror().svc[&pool];
    assert_eq!(m.count, 3);
    assert_eq!(m.flags & SVC_FLAG_AFFINITY, 0);
    assert_eq!(m.affinity_timeout_s, 0);
    // Master entries carry NodePort flags and share service_id across frontends.
    let np_cluster = sync.mirror().svc[&SvcKey::of(&fe("10.96.0.40", 80, 6), 0)];
    let np_node = sync.mirror().svc[&SvcKey::of(&fe("192.168.1.10", 30080, 6), 0)];
    assert_eq!(np_node.flags & SVC_FLAG_NODEPORT, SVC_FLAG_NODEPORT);
    assert_eq!(
        np_cluster.service_id, np_node.service_id,
        "ClusterIP and NodePort of the same Service port share one service_id"
    );

    // Zero-endpoint "blackhole": master with count 0 and no slots.
    let empty = SvcKey::of(&fe("10.96.0.30", 80, 6), 0);
    assert_eq!(sync.mirror().svc[&empty].count, 0);
    assert!(
        !sync
            .mirror()
            .svc
            .contains_key(&SvcKey::of(&fe("10.96.0.30", 80, 6), 1))
    );

    // Distinct `(service_id, backend)` entries:
    // web v4 TCP (2) + web v6 TCP (2) + pool (3) + np shared by ClusterIP & NodePort (2) + lb ClusterIP (1) = 10.
    assert_eq!(report.backends, 10);

    // Re-syncing an identical state is a no-op.
    sync.backend_mut().clear_ops();
    let again = sync.sync(&state).unwrap();
    assert_eq!((again.updates, again.deletes), (0, 0));
    assert!(sync.backend().ops().is_empty());
}

#[test]
fn p1_2_skipped_vip_reserves_tuple_so_nodeport_cannot_shadow_firewall() {
    // Service A has a LoadBalancer VIP at `192.168.1.10:30080/TCP` protected by
    // `loadBalancerSourceRanges` (so BPF MUST skip it and let nftables enforce the firewall).
    // Service B has an otherwise-admissible NodePort on `30080/TCP` (externalTrafficPolicy: Local,
    // cluster_cidrs set, all endpoints local) and `node_addresses = [192.168.1.10]`.
    // Service A's skipped VIP MUST reserve `(192.168.1.10, 30080, TCP)` so Service B's NodePort
    // NEVER publishes into BPF and shadows the VIP firewall!
    let mut svc_a = service(
        "restricted-lb",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.1.1".to_owned(),
            load_balancer_source_ranges: vec!["198.51.100.0/24".to_owned()],
            ports: vec![sport("p", "TCP", 30080, 8080, 0)],
            ..ServiceSpec::default()
        },
    );
    svc_a.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: NODE_IP.to_string(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    let svc_b = service(
        "colliding-np",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.1.2".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            ports: vec![sport("p", "TCP", 80, 9090, 30080)],
            ..ServiceSpec::default()
        },
    );
    let slices = vec![
        slice(
            "a",
            "restricted-lb",
            "IPv4",
            vec![eport("p", "TCP", 8080)],
            vec![endpoint("10.244.1.1", NODE)],
        ),
        slice(
            "b",
            "colliding-np",
            "IPv4",
            vec![eport("p", "TCP", 9090)],
            vec![endpoint("10.244.1.2", NODE)],
        ),
    ];
    let state = ProxyState::from_snapshots(&proxy_cfg_with_cidrs(), &[svc_a, svc_b], &slices);
    let (frontends, skips) = compile_frontends(&state, &ebpf_cfg());
    assert!(skips.source_ranges >= 1, "{skips:?}");
    assert_eq!(
        skips.conflicts, 1,
        "NodePort colliding with skipped restricted VIP must be recorded as conflict"
    );
    assert!(
        !frontends
            .iter()
            .any(|f| f.key == fe("192.168.1.10", 30080, 6)),
        "NodePort MUST NOT publish onto a tuple reserved by a skipped VIP firewall"
    );
    // Both ClusterIPs remain cleanly admitted.
    assert!(frontends.iter().any(|f| f.key == fe("10.96.1.1", 30080, 6)));
    assert!(frontends.iter().any(|f| f.key == fe("10.96.1.2", 80, 6)));
}

#[test]
fn p1_3_external_traffic_policy_local_policy_parity_with_nftables() {
    let make_svc = || {
        let mut s = service(
            "etp-local",
            ServiceSpec {
                type_: "LoadBalancer".to_owned(),
                cluster_ip: "10.96.2.1".to_owned(),
                external_traffic_policy: "Local".to_owned(),
                external_ips: vec!["198.51.100.5".to_owned()],
                ports: vec![sport("http", "TCP", 80, 8080, 30090)],
                ..ServiceSpec::default()
            },
        );
        s.status = ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: "203.0.113.5".to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        };
        s
    };

    // Case 1: Empty `cluster_cidrs` (even with local endpoints!) -> external/NodePort/LB
    // frontends MUST NOT enter BPF because nftables classifies non-host sources differently.
    let s1 = ProxyState::from_snapshots(
        &ProxyConfig::for_node(NODE),
        &[make_svc()],
        &[slice(
            "e1",
            "etp-local",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![endpoint("10.244.1.1", NODE)],
        )],
    );
    let (f1, sk1) = compile_frontends(&s1, &ebpf_cfg());
    assert_eq!(
        f1.len(),
        1,
        "only ClusterIP admitted when cluster_cidrs empty"
    );
    assert_eq!(f1[0].key, fe("10.96.2.1", 80, 6));
    assert_eq!(
        sk1.external_local_policy, 3,
        "LB + ExternalIP + NodePort skipped"
    );

    // Case 2: `cluster_cidrs` set, 0 local endpoints (only remote endpoint on node-b) ->
    // nftables drops external sources, so external frontends MUST NOT enter BPF!
    let s2 = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[make_svc()],
        &[slice(
            "e2",
            "etp-local",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![endpoint("10.244.2.1", "node-b")],
        )],
    );
    let (f2, sk2) = compile_frontends(&s2, &ebpf_cfg());
    assert_eq!(f2.len(), 1, "0 local endpoints -> only ClusterIP admitted");
    assert_eq!(f2[0].key, fe("10.96.2.1", 80, 6));
    assert_eq!(sk2.external_local_policy, 3);

    // Case 3: `cluster_cidrs` set, 1 local + 1 remote endpoint -> nftables splits external
    // vs in-cluster sources, so external frontends MUST NOT enter BPF!
    let s3 = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[make_svc()],
        &[slice(
            "e3",
            "etp-local",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![
                endpoint("10.244.1.1", NODE),
                endpoint("10.244.2.1", "node-b"),
            ],
        )],
    );
    let (f3, sk3) = compile_frontends(&s3, &ebpf_cfg());
    assert_eq!(f3.len(), 1, "mixed local+remote -> only ClusterIP admitted");
    assert_eq!(sk3.external_local_policy, 3);

    // Case 4: `cluster_cidrs` set AND all endpoints are local -> identical backend set
    // on both paths, never drops, never masquerades pods -> all 4 frontends admitted!
    let s4 = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[make_svc()],
        &[slice(
            "e4",
            "etp-local",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![endpoint("10.244.1.1", NODE), endpoint("10.244.1.2", NODE)],
        )],
    );
    let (f4, sk4) = compile_frontends(&s4, &ebpf_cfg());
    assert_eq!(sk4.external_local_policy, 0);
    assert_eq!(
        f4.len(),
        4,
        "ClusterIP + LB + ExternalIP + NodePort admitted"
    );
}

#[test]
fn p1_4_masqueraded_external_frontends_are_not_admitted_into_bpf() {
    // `externalTrafficPolicy: Cluster` requires unconditional masquerade in nftables
    // for NodePort, ExternalIP, and LoadBalancer VIPs. Socket-level rewrite would skip
    // masquerade and leak the raw source IP — ONLY ClusterIP may enter BPF!
    let mut svc = service(
        "etp-cluster",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.3.1".to_owned(),
            external_traffic_policy: "Cluster".to_owned(),
            external_ips: vec!["198.51.100.3".to_owned()],
            ports: vec![sport("http", "TCP", 80, 8080, 30091)],
            ..ServiceSpec::default()
        },
    );
    svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: "203.0.113.3".to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    let state = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[svc],
        &[slice(
            "e",
            "etp-cluster",
            "IPv4",
            vec![eport("http", "TCP", 8080)],
            vec![endpoint("10.244.1.3", NODE)],
        )],
    );
    let (frontends, skips) = compile_frontends(&state, &ebpf_cfg());
    assert_eq!(skips.masquerade, 3, "LB + ExternalIP + NodePort skipped");
    assert_eq!(
        frontends.len(),
        1,
        "only non-masqueraded ClusterIP admitted"
    );
    assert_eq!(frontends[0].key, fe("10.96.3.1", 80, 6));
}

#[test]
fn p1_5_refuses_default_or_root_cgroup_and_isolates_netns_cookies() {
    // 1. Default EbpfConfig has `cgroup_path: None` and MUST NOT attach to `/sys/fs/cgroup`.
    let default_cfg = EbpfConfig::default();
    assert_eq!(default_cfg.cgroup_path, None);
    assert_eq!(default_cfg.netns_scope, NetnsScope::CurrentNetns);
    let err = default_cfg.validated_cgroup_path().unwrap_err();
    assert_eq!(err.kind(), EbpfErrorKind::InvalidConfig);
    let dp = rk_proxy_ebpf::open_hybrid(default_cfg);
    assert!(matches!(
        dp.status(),
        FastPathStatus::NftablesOnly(r) if r.kind == EbpfErrorKind::InvalidConfig
    ));

    // 2. Root `/sys/fs/cgroup` (and `/sys/fs/cgroup/` or `/`) is explicitly rejected!
    for bad in [CGROUP_ROOT_PATH, "/sys/fs/cgroup/", "/sys/fs/cgroup/.", "/"] {
        let cfg = EbpfConfig {
            cgroup_path: Some(PathBuf::from(bad)),
            ..EbpfConfig::default()
        };
        assert_eq!(
            cfg.validated_cgroup_path().unwrap_err().kind(),
            EbpfErrorKind::InvalidConfig,
            "root cgroup {bad} must be refused"
        );
        let dp = rk_proxy_ebpf::open_hybrid(cfg);
        assert!(matches!(
            dp.status(),
            FastPathStatus::NftablesOnly(r) if r.kind == EbpfErrorKind::InvalidConfig
        ));
    }

    // 3. Two isolated nodes sharing a cgroup hierarchy with the EXACT SAME ClusterIP
    //    `10.96.0.10:80` but distinct `NetnsScope::Allowed` cookies NEVER rewrite each other!
    let mk_node_state = |backend_ip: &'static str| {
        let svc = service(
            "app",
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: "10.96.0.10".to_owned(),
                ports: vec![sport("http", "TCP", 80, 8080, 0)],
                ..ServiceSpec::default()
            },
        );
        ProxyState::from_snapshots(
            &ProxyConfig::for_node(NODE),
            &[svc],
            &[slice(
                "app",
                "app",
                "IPv4",
                vec![eport("http", "TCP", 8080)],
                vec![endpoint(backend_ip, NODE)],
            )],
        )
    };
    let mut node1 = EbpfMapSync::new(
        InMemoryBpfMaps::new().with_audit(),
        EbpfConfig {
            netns_scope: NetnsScope::Allowed(vec![1001]),
            ..ebpf_cfg()
        },
    );
    let mut node2 = EbpfMapSync::new(
        InMemoryBpfMaps::new().with_audit(),
        EbpfConfig {
            netns_scope: NetnsScope::Allowed(vec![2002]),
            ..ebpf_cfg()
        },
    );
    node1.sync(&mk_node_state("10.244.1.1")).unwrap();
    node2.sync(&mk_node_state("10.244.2.2")).unwrap();

    let vip = sa4("10.96.0.10", 80, 6);
    // Node 1 rewrites netns 1001 -> 10.244.1.1:8080, leaves netns 2002 untouched!
    let n1_own = run(
        Family::V4,
        Hook::Connect,
        vip,
        node1.backend_mut(),
        &env(1001, 1, 0, 0),
    );
    assert_eq!(dst4(&n1_own), (v4("10.244.1.1"), 8080));
    let n1_foreign = run(
        Family::V4,
        Hook::Connect,
        vip,
        node1.backend_mut(),
        &env(2002, 2, 0, 0),
    );
    assert_eq!(
        n1_foreign, vip,
        "node1 MUST NOT rewrite node2's netns socket"
    );

    // Node 2 rewrites netns 2002 -> 10.244.2.2:8080, leaves netns 1001 untouched!
    let n2_own = run(
        Family::V4,
        Hook::Connect,
        vip,
        node2.backend_mut(),
        &env(2002, 3, 0, 0),
    );
    assert_eq!(dst4(&n2_own), (v4("10.244.2.2"), 8080));
    let n2_foreign = run(
        Family::V4,
        Hook::Connect,
        vip,
        node2.backend_mut(),
        &env(1001, 4, 0, 0),
    );
    assert_eq!(
        n2_foreign, vip,
        "node2 MUST NOT rewrite node1's netns socket"
    );

    // Unconfigured / empty Allowed([]) is fail-closed (rewrites nothing).
    let mut closed = EbpfMapSync::new(
        InMemoryBpfMaps::new().with_audit(),
        EbpfConfig {
            netns_scope: NetnsScope::Allowed(vec![]),
            ..ebpf_cfg()
        },
    );
    closed.sync(&mk_node_state("10.244.1.1")).unwrap();
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip,
            closed.backend_mut(),
            &env(1001, 5, 0, 0)
        ),
        vip,
        "empty netns allowlist must fail closed"
    );
}

#[test]
fn ipv6_disabled_programs_only_ipv4() {
    let state = build(&Corpus::default());
    let cfg = EbpfConfig {
        enable_ipv6: false,
        ..ebpf_cfg()
    };
    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new(), cfg);
    sync.sync(&state).unwrap();
    assert_eq!(sync.backend().len(MapKind::SvcV6), 0);
    assert!(sync.backend().len(MapKind::SvcV4) > 0);
}

// ---------------------------------------------------------------------------
// 3. Programs: TCP connect, getpeername (P1-10), UDP pass-through (P1-6..9),
//    Affinity (P1-11, P1-12)
// ---------------------------------------------------------------------------

#[test]
fn programs_are_structurally_valid_and_fit_limits() {
    for spec in ProgSpec::V4.iter().chain(&ProgSpec::V6) {
        let insns = prog::build(*spec, &FDS).unwrap();
        vm::check_structure(&insns).unwrap();
        assert!(insns.len() < 512, "{spec:?}: {} insns", insns.len());
        assert!(spec.name().len() < 16);
        assert_eq!(prog::encode_program(&insns).len(), insns.len() * 8);
    }
}

#[test]
fn connect4_and_connect6_rewrite_clusterip_to_a_backend() {
    let (mut sync, _) = synced(&Corpus::default());
    let maps = sync.backend_mut();
    let mut seen = BTreeSet::new();
    for r in 0..8 {
        let out = run(
            Family::V4,
            Hook::Connect,
            sa4("10.96.0.10", 80, 6),
            maps,
            &env(1, u64::from(r) + 1, 0, r),
        );
        let (ip, port) = dst4(&out);
        assert_eq!(port, 8080);
        assert!(["10.244.1.2", "10.244.2.3"].contains(&ip.to_string().as_str()));
        seen.insert(ip);
    }
    assert_eq!(
        seen.len(),
        2,
        "random slot selection spreads over all backends"
    );

    let out = run(
        Family::V6,
        Hook::Connect,
        sa6("fd00:96::10", 80, 6),
        maps,
        &env(1, 20, 0, 1),
    );
    let (ip6, port6) = dst6(&out);
    assert!(["fd00:244::2", "fd00:244::3"].contains(&ip6.to_string().as_str()));
    assert_eq!(port6, 8080);

    // NodePort on the node address (Local policy + cluster_cidrs + all-local endpoints).
    let out = run(
        Family::V4,
        Hook::Connect,
        sa4("192.168.1.10", 30080, 6),
        maps,
        &env(1, 30, 0, 0),
    );
    assert_eq!(dst4(&out).1, 9090);
}

#[test]
fn programs_pass_through_non_services_zero_endpoints_and_nft_only_frontends() {
    let (mut sync, _) = synced(&Corpus::default());
    let maps = sync.backend_mut();
    for (ip, port, proto) in [
        ("1.1.1.1", 443, 6),     // not a Service
        ("10.96.0.30", 80, 6),   // zero endpoints -> nftables reject
        ("203.0.113.9", 80, 6),  // loadBalancerSourceRanges -> nftables
        ("10.96.0.10", 53, 17),  // UDP -> nftables conntrack
        ("10.96.0.10", 80, 132), // SCTP socket
        ("10.96.0.10", 81, 6),   // wrong port
    ] {
        let sa = sa4(ip, port, proto);
        let out = run(Family::V4, Hook::Connect, sa, maps, &env(1, 1, 0, 0));
        assert_eq!(out, sa, "{ip}:{port}/{proto} must be left to nftables");
    }
    // v4-mapped VIP on an IPv6 socket is not a v6 frontend.
    let mapped = sa6("::ffff:10.96.0.10", 80, 6);
    assert_eq!(
        run(Family::V6, Hook::Connect, mapped, maps, &env(1, 1, 0, 0)),
        mapped
    );
}

#[test]
fn p1_6_to_p1_9_udp_stays_safely_on_nftables_conntrack() {
    // Two UDP Services sharing the exact same UDP backend pod `10.244.1.2:5353`.
    let udp_a = service(
        "udp-a",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.10.1".to_owned(),
            ports: vec![sport("dns", "UDP", 53, 5353, 0)],
            ..ServiceSpec::default()
        },
    );
    let udp_b = service(
        "udp-b",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.10.2".to_owned(),
            ports: vec![sport("dns", "UDP", 53, 5353, 0)],
            ..ServiceSpec::default()
        },
    );
    let state1 = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[udp_a.clone(), udp_b.clone()],
        &[
            slice(
                "ua",
                "udp-a",
                "IPv4",
                vec![eport("dns", "UDP", 5353)],
                vec![endpoint("10.244.1.2", NODE), endpoint("10.244.1.3", NODE)],
            ),
            slice(
                "ub",
                "udp-b",
                "IPv4",
                vec![eport("dns", "UDP", 5353)],
                vec![endpoint("10.244.1.2", NODE)],
            ),
        ],
    );
    let (frontends, skips) = compile_frontends(&state1, &ebpf_cfg());
    assert_eq!(skips.udp, 2, "both UDP Services left to nftables conntrack");
    assert!(frontends.is_empty(), "no UDP frontends enter BPF maps");

    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new().with_audit(), ebpf_cfg());
    sync.sync(&state1).unwrap();
    assert_eq!(sync.backend().len(MapKind::SvcV4), 0);
    assert_eq!(sync.backend().len(MapKind::Backend), 0);

    // P1-6 (unconnected UDP flow consistency): connect4 never rewrites UDP with different prandoms.
    let vip_a = sa4("10.96.10.1", 53, 17);
    for r in 0..8 {
        assert_eq!(
            run(
                Family::V4,
                Hook::Connect,
                vip_a,
                sync.backend_mut(),
                &env(1, 1, 0, r)
            ),
            vip_a,
            "UDP must pass through untouched to nftables conntrack"
        );
    }

    // P1-7 (connected UDP + endpoint swap): replacing backend keeps zero stale BPF UDP state.
    let state2 = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[udp_a, udp_b],
        &[
            slice(
                "ua",
                "udp-a",
                "IPv4",
                vec![eport("dns", "UDP", 5353)],
                vec![endpoint("10.244.9.9", NODE)],
            ),
            slice(
                "ub",
                "udp-b",
                "IPv4",
                vec![eport("dns", "UDP", 5353)],
                vec![endpoint("10.244.9.9", NODE)],
            ),
        ],
    );
    sync.sync(&state2).unwrap();
    assert_eq!(sync.backend().len(MapKind::SvcV4), 0);
    assert_eq!(sync.backend().len(MapKind::SkRevNat), 0);

    // P1-8 (dual-VIP shared UDP backend): both VIPs pass untouched -> zero reply aliasing.
    let vip_b = sa4("10.96.10.2", 53, 17);
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip_a,
            sync.backend_mut(),
            &env(1, 42, 0, 0)
        ),
        vip_a
    );
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip_b,
            sync.backend_mut(),
            &env(1, 42, 0, 0)
        ),
        vip_b
    );

    // P1-9 (>2,049 concurrent UDP sockets): zero global LRU revnat entries created or evicted.
    for sock in 1..=2500u64 {
        let out = run(
            Family::V4,
            Hook::Connect,
            vip_a,
            sync.backend_mut(),
            &env(1, sock, 0, 0),
        );
        assert_eq!(out, vip_a);
    }
    assert_eq!(sync.backend().len(MapKind::SkRevNat), 0);
}

#[test]
fn p1_10_getpeername_restores_original_vip_and_sk_storage_failure_is_fail_closed() {
    let (mut sync, _) = synced(&Corpus::default());
    let maps = sync.backend_mut();

    // 1. IPv4 TCP connect4 rewrites to backend AND stores original VIP in sk_storage;
    //    getpeername4 restores the exact original (VIP, 80), never (backend, 8080)!
    let vip4 = sa4("10.96.0.10", 80, 6);
    let rewritten4 = run(Family::V4, Hook::Connect, vip4, maps, &env(1, 700, 0, 0));
    let (be4_ip, be4_port) = dst4(&rewritten4);
    assert_eq!(be4_port, 8080);
    assert_ne!(be4_ip, v4("10.96.0.10"));
    assert!(
        maps.sk_storage(700).is_some(),
        "sk_storage populated on connect4"
    );

    let peer4 = run(
        Family::V4,
        Hook::Getpeername,
        rewritten4,
        maps,
        &env(1, 700, 0, 0),
    );
    assert_eq!(
        dst4(&peer4),
        (v4("10.96.0.10"), 80),
        "getpeername4 MUST return the original VIP tuple, never the backend port"
    );

    // Unrelated socket (no sk_storage) is untouched by getpeername4.
    let unrelated = run(
        Family::V4,
        Hook::Getpeername,
        rewritten4,
        maps,
        &env(1, 701, 0, 0),
    );
    assert_eq!(unrelated, rewritten4);

    // Same socket querying a different peer (e.g. reused after failed connect) is untouched.
    let other_peer = sa4("10.244.99.99", 8080, 6);
    assert_eq!(
        run(
            Family::V4,
            Hook::Getpeername,
            other_peer,
            maps,
            &env(1, 700, 0, 0)
        ),
        other_peer
    );

    // Closing the socket frees its sk_storage entry (no global LRU needed).
    assert!(maps.sk_storage_close(700));
    assert_eq!(
        run(
            Family::V4,
            Hook::Getpeername,
            rewritten4,
            maps,
            &env(1, 700, 0, 0)
        ),
        rewritten4
    );

    // 2. IPv6 TCP connect6 + getpeername6 restores original IPv6 (VIP, 80).
    let vip6 = sa6("fd00:96::10", 80, 6);
    let rewritten6 = run(Family::V6, Hook::Connect, vip6, maps, &env(1, 800, 0, 1));
    let (be6_ip, be6_port) = dst6(&rewritten6);
    assert_eq!(be6_port, 8080);
    assert_ne!(be6_ip, "fd00:96::10".parse::<Ipv6Addr>().unwrap());
    let peer6 = run(
        Family::V6,
        Hook::Getpeername,
        rewritten6,
        maps,
        &env(1, 800, 0, 0),
    );
    assert_eq!(
        dst6(&peer6),
        ("fd00:96::10".parse::<Ipv6Addr>().unwrap(), 80),
        "getpeername6 MUST return the original IPv6 VIP tuple"
    );

    // 3. Fail-closed: if `bpf_sk_storage_get` returns NULL (ENOMEM) or `ctx->sk == NULL`,
    //    `connect4` / `connect6` MUST abort the rewrite and leave the VIP untouched!
    let mut fail_env = env(1, 900, 0, 0);
    fail_env.sk_storage_fail = true;
    assert_eq!(
        run(Family::V4, Hook::Connect, vip4, maps, &fail_env),
        vip4,
        "sk_storage failure on connect4 must abort rewrite and fall through to nftables"
    );
    assert_eq!(
        run(Family::V6, Hook::Connect, vip6, maps, &fail_env),
        vip6,
        "sk_storage failure on connect6 must abort rewrite and fall through to nftables"
    );
    let mut null_sk_env = env(1, 901, 0, 0);
    null_sk_env.sk_null = true;
    assert_eq!(
        run(Family::V4, Hook::Connect, vip4, maps, &null_sk_env),
        vip4,
        "NULL ctx->sk must abort rewrite and fall through to nftables"
    );
}

// ---------------------------------------------------------------------------
// R2 regressions: ClientIP affinity (P1-3), backend/frontend collisions
// (P1-2), source-dependent ClusterIP masquerade (P1-5), suspend (P1-1) and
// reverse-translation lifetime across fallback / restart (P1-4).
// ---------------------------------------------------------------------------

#[test]
fn r2_p1_3_client_ip_affinity_ports_stay_entirely_on_nftables() {
    // Two otherwise identical, fully admissible Service ports (ClusterIP +
    // ExternalIP + NodePort, externalTrafficPolicy: Local, cluster_cidrs,
    // all-local pods) that differ only in `sessionAffinity`.
    let mk = |name: &str, cluster_ip: &str, ext_ip: &str, node_port: i32, sticky: bool| {
        service(
            name,
            ServiceSpec {
                type_: "NodePort".to_owned(),
                cluster_ip: cluster_ip.to_owned(),
                external_ips: vec![ext_ip.to_owned()],
                external_traffic_policy: "Local".to_owned(),
                session_affinity: if sticky { "ClientIP" } else { "None" }.to_owned(),
                session_affinity_config: if sticky { affinity(600) } else { None },
                ports: vec![sport("https", "TCP", 443, 8443, node_port)],
                ..ServiceSpec::default()
            },
        )
    };
    let state = ProxyState::from_snapshots(
        &proxy_cfg_with_cidrs(),
        &[
            mk("sticky-np", "10.96.20.1", "198.51.100.20", 30443, true),
            mk("plain-np", "10.96.20.2", "198.51.100.21", 30444, false),
        ],
        &[
            slice(
                "s",
                "sticky-np",
                "IPv4",
                vec![eport("https", "TCP", 8443)],
                vec![
                    endpoint("10.244.1.10", NODE),
                    endpoint("10.244.1.11", NODE),
                    endpoint("10.244.1.12", NODE),
                ],
            ),
            slice(
                "p",
                "plain-np",
                "IPv4",
                vec![eport("https", "TCP", 8443)],
                vec![endpoint("10.244.1.20", NODE), endpoint("10.244.1.21", NODE)],
            ),
        ],
    );
    let sticky_fes = [
        ("10.96.20.1", 443),
        ("198.51.100.20", 443),
        ("192.168.1.10", 30443),
    ];
    let plain_fes = [
        ("10.96.20.2", 443),
        ("198.51.100.21", 443),
        ("192.168.1.10", 30444),
    ];

    let (frontends, skips) = compile_frontends(&state, &ebpf_cfg());
    assert_eq!(
        skips.client_ip_affinity, 3,
        "ClusterIP + ExternalIP + NodePort of the ClientIP port: {skips:?}"
    );
    let keys: BTreeSet<FrontendKey> = frontends.iter().map(|f| f.key).collect();
    for (ip, port) in sticky_fes {
        assert!(
            !keys.contains(&fe(ip, port, 6)),
            "ClientIP frontend {ip}:{port} must stay on nftables"
        );
    }
    for (ip, port) in plain_fes {
        assert!(keys.contains(&fe(ip, port, 6)), "{ip}:{port} uses BPF");
    }
    assert!(
        frontends
            .iter()
            .all(|f| f.flags & SVC_FLAG_AFFINITY == 0 && f.affinity_timeout_s == 0),
        "no BPF affinity decision is ever programmed"
    );

    // A stale program-written affinity entry (older build) is pruned.
    let mut maps = InMemoryBpfMaps::new().with_audit();
    maps.inject(
        MapKind::Affinity,
        &AffinityKey {
            client_cookie: 42,
            service_id: 1,
            pad: 0,
        },
        &AffinityVal {
            last_used_ns: 1,
            backend_id: 1,
            pad: 0,
        },
    );
    let mut sync = EbpfMapSync::new(maps, ebpf_cfg());
    let report = sync.sync(&state).unwrap();
    assert_eq!(report.frontends, 3);
    assert_converged(&sync, &state);
    assert_eq!(sync.backend().len(MapKind::Affinity), 0);

    // Every frontend of the ClientIP port reaches nftables untouched (one
    // shared source-IP affinity table); the None-affinity port is rewritten.
    for (i, (ip, port)) in sticky_fes.into_iter().enumerate() {
        let sa = sa4(ip, port, 6);
        let i = u32::try_from(i).unwrap();
        let out = run(
            Family::V4,
            Hook::Connect,
            sa,
            sync.backend_mut(),
            &env(42, u64::from(i) + 1, 0, i),
        );
        assert_eq!(
            out, sa,
            "{ip}:{port} must keep one nftables affinity decision"
        );
    }
    for (i, (ip, port)) in plain_fes.into_iter().enumerate() {
        let i = u32::try_from(i).unwrap();
        let (bip, bport) = dst4(&run(
            Family::V4,
            Hook::Connect,
            sa4(ip, port, 6),
            sync.backend_mut(),
            &env(42, u64::from(i) + 10, 0, i),
        ));
        assert_eq!(bport, 8443);
        assert!(["10.244.1.20", "10.244.1.21"].contains(&bip.to_string().as_str()));
    }
    assert_eq!(sync.backend().len(MapKind::Affinity), 0);
    assert!(sync.backend().violations().is_empty());
}

#[test]
fn r2_p1_2_backend_matching_another_services_frontend_stays_on_nftables() {
    // Service B exposes ExternalIP `192.168.1.10:8080` and NodePort `31000`.
    let svc_b = service(
        "b",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.96.40.2".to_owned(),
            external_ips: vec![NODE_IP.to_string()],
            ports: vec![sport("http", "TCP", 8080, 9000, 31000)],
            ..ServiceSpec::default()
        },
    );
    let cluster_svc = |name: &str, ip: &str| {
        service(
            name,
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: ip.to_owned(),
                ports: vec![sport("http", "TCP", 80, 8080, 0)],
                ..ServiceSpec::default()
            },
        )
    };
    // A's (host-network) backend is B's ExternalIP tuple; A2's is B's
    // NodePort on the node address; A3's is B's ClusterIP tuple; D is clean.
    let services = [
        svc_b,
        cluster_svc("a", "10.96.40.1"),
        cluster_svc("a2", "10.96.40.3"),
        cluster_svc("a3", "10.96.40.4"),
        cluster_svc("d", "10.96.40.5"),
    ];
    let ep_slice = |name: &str, ip: &str, port: i32| {
        slice(
            name,
            name,
            "IPv4",
            vec![eport("http", "TCP", port)],
            vec![endpoint(ip, NODE)],
        )
    };
    let slices = [
        ep_slice("b", "10.244.1.50", 9000),
        ep_slice("a", "192.168.1.10", 8080),
        ep_slice("a2", "192.168.1.10", 31000),
        ep_slice("a3", "10.96.40.2", 8080),
        ep_slice("d", "10.244.1.40", 8080),
    ];
    let state = ProxyState::from_snapshots(&proxy_cfg_with_cidrs(), &services, &slices);
    let (frontends, skips) = compile_frontends(&state, &ebpf_cfg());
    assert_eq!(
        skips.backend_frontend_collision, 3,
        "A (ExternalIP), A2 (NodePort), A3 (ClusterIP): {skips:?}"
    );
    let keys: BTreeSet<FrontendKey> = frontends.iter().map(|f| f.key).collect();
    for vip in ["10.96.40.1", "10.96.40.3", "10.96.40.4"] {
        assert!(
            !keys.contains(&fe(vip, 80, 6)),
            "{vip}: a rewritten socket would be DNATed again to Service B"
        );
    }
    assert!(
        keys.contains(&fe("10.96.40.5", 80, 6)),
        "clean Service D uses BPF"
    );
    assert!(
        keys.contains(&fe("10.96.40.2", 8080, 6)),
        "B's own ClusterIP"
    );

    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new().with_audit(), ebpf_cfg());
    sync.sync(&state).unwrap();
    assert_converged(&sync, &state);
    let a = sa4("10.96.40.1", 80, 6);
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            a,
            sync.backend_mut(),
            &env(7, 1, 0, 0)
        ),
        a,
        "Service A stays on nftables: one DNAT, to A's own backend"
    );
    // An explicit node_port_addresses list narrows the NodePort match: a
    // backend on another address no longer collides with B's NodePort.
    let mut cfg = proxy_cfg_with_cidrs();
    cfg.node_port_addresses = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))];
    let narrowed = ProxyState::from_snapshots(&cfg, &services, &slices);
    let (_, skips) = compile_frontends(&narrowed, &ebpf_cfg());
    assert_eq!(skips.backend_frontend_collision, 2, "A2 no longer collides");
}

#[test]
fn r2_p1_5_clusterip_source_masquerade_requires_host_netns_exclusion() {
    // `build` configures pod CIDRs for both families, so nftables masquerades
    // ClusterIP traffic from non-pod sources.
    let state = build(&Corpus::default());
    let clusterips = 6; // web v4, web v6, pool, empty, np, lb ClusterIPs.
    for scope in [
        NetnsScope::AllInCgroup,
        NetnsScope::CurrentNetns,
        NetnsScope::Allowed(vec![77]),
        NetnsScope::PodNetns {
            host_netns_cookies: vec![],
        },
    ] {
        let cfg = EbpfConfig {
            netns_scope: scope.clone(),
            ..ebpf_cfg()
        };
        let (frontends, skips) = compile_frontends(&state, &cfg);
        assert_eq!(skips.source_masquerade, clusterips, "{scope:?}: {skips:?}");
        assert!(
            frontends.iter().all(|f| f.kind != FrontendKind::ClusterIp),
            "{scope:?}: host-network sources would bypass masquerade"
        );
        assert!(
            frontends
                .iter()
                .any(|f| f.key == fe("192.168.1.10", 30080, 6)),
            "{scope:?}: non-masqueraded NodePort is unaffected"
        );
    }
    // AllInCgroup + pod CIDRs: a host-network socket in the cgroup reaches
    // nftables (and its masquerade) untouched.
    let mut all = EbpfMapSync::new(
        InMemoryBpfMaps::new().with_audit(),
        EbpfConfig {
            netns_scope: NetnsScope::AllInCgroup,
            ..ebpf_cfg()
        },
    );
    all.sync(&state).unwrap();
    assert_converged(&all, &state);
    let vip = sa4("10.96.0.10", 80, 6);
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip,
            all.backend_mut(),
            &env(HOST_NETNS, 1, 0, 0)
        ),
        vip
    );
    // Without pod CIDRs there is no source-dependent masquerade.
    let no_cidrs = {
        let svc = service(
            "app",
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: "10.96.0.10".to_owned(),
                ports: vec![sport("http", "TCP", 80, 8080, 0)],
                ..ServiceSpec::default()
            },
        );
        ProxyState::from_snapshots(
            &ProxyConfig::for_node(NODE),
            &[svc],
            &[slice(
                "app",
                "app",
                "IPv4",
                vec![eport("http", "TCP", 8080)],
                vec![endpoint("10.244.1.1", NODE)],
            )],
        )
    };
    let (f, sk) = compile_frontends(
        &no_cidrs,
        &EbpfConfig {
            netns_scope: NetnsScope::AllInCgroup,
            ..ebpf_cfg()
        },
    );
    assert_eq!((f.len(), sk.source_masquerade), (1, 0));

    // PodNetns with the host cookie: ClusterIPs admitted, the host netns is
    // an explicit deny that wins over the wildcard, pod netns are rewritten.
    let (mut pod, _) = synced(&Corpus::default());
    assert_eq!(
        pod.backend()
            .get::<NetnsKey, NetnsVal>(MapKind::Netns, &NetnsKey { cookie: HOST_NETNS }),
        Some(NetnsVal { allowed: 0 })
    );
    assert_eq!(
        pod.backend()
            .get::<NetnsKey, NetnsVal>(MapKind::Netns, &NetnsKey { cookie: 0 }),
        Some(NetnsVal { allowed: 1 })
    );
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip,
            pod.backend_mut(),
            &env(HOST_NETNS, 2, 0, 0)
        ),
        vip,
        "host-network socket keeps nftables masquerade"
    );
    assert_eq!(
        dst4(&run(
            Family::V4,
            Hook::Connect,
            vip,
            pod.backend_mut(),
            &env(77, 3, 0, 0)
        ))
        .1,
        8080,
        "pod netns socket (pod-CIDR source) takes the fast path"
    );
}

#[test]
fn r2_p1_1_suspend_stops_forward_rewrites_and_resume_publishes_netns_last() {
    let (mut sync, state) = synced(&Corpus::default());
    let vip = sa4("10.96.0.10", 80, 6);
    let rewritten = run(
        Family::V4,
        Hook::Connect,
        vip,
        sync.backend_mut(),
        &env(9, 500, 0, 0),
    );
    assert_ne!(rewritten, vip);

    sync.suspend_forward().unwrap();
    assert!(sync.needs_reconcile());
    assert_eq!(sync.backend().len(MapKind::Netns), 0, "kill switch");
    assert!(
        kernel_image(sync.backend())
            .svc
            .keys()
            .all(|k| k.slot() != 0),
        "no master entry survives a suspend"
    );
    assert!(sync.backend().violations().is_empty());
    assert_eq!(
        run(
            Family::V4,
            Hook::Connect,
            vip,
            sync.backend_mut(),
            &env(9, 501, 0, 0)
        ),
        vip,
        "uncertain nftables state: new connects go to nftables"
    );
    assert_eq!(
        dst4(&run(
            Family::V4,
            Hook::Getpeername,
            rewritten,
            sync.backend_mut(),
            &env(9, 500, 0, 0)
        )),
        (v4("10.96.0.10"), 80),
        "reverse translation of the established socket is untouched"
    );

    // Resume: rk_netns allows are written strictly after every frontend.
    sync.backend_mut().clear_ops();
    let report = sync.sync(&state).unwrap();
    assert!(report.reconciled);
    assert_converged(&sync, &state);
    let ops = sync.backend().ops();
    let wildcard = NetnsKey { cookie: 0 }.encode().to_vec();
    let allow_at = ops
        .iter()
        .position(|o| o.map == MapKind::Netns && o.kind == OpKind::Update && o.key == wildcard)
        .expect("wildcard allow republished");
    let last_svc = ops
        .iter()
        .rposition(|o| matches!(o.map, MapKind::SvcV4 | MapKind::SvcV6 | MapKind::Backend))
        .expect("frontends republished");
    assert!(allow_at > last_svc, "allow published last: {ops:?}");
    let deny = NetnsKey { cookie: HOST_NETNS }.encode().to_vec();
    let deny_at = ops
        .iter()
        .position(|o| o.map == MapKind::Netns && o.key == deny)
        .expect("host deny republished");
    assert!(deny_at < allow_at);
    assert_eq!(
        dst4(&run(
            Family::V4,
            Hook::Connect,
            vip,
            sync.backend_mut(),
            &env(9, 502, 0, 0)
        ))
        .1,
        8080,
        "clean nftables commit: forward rewrites resume"
    );
}

#[test]
fn r2_p1_1_hybrid_suspend_resume_and_failed_suspend_detaches_forward_only() {
    let state = build(&Corpus::default());
    let mut dp = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), ebpf_cfg());
    assert!(matches!(dp.sync(&state), FastPathOutcome::Synced(_)));
    assert_eq!(dp.suspend(), FastPathOutcome::Suspended);
    assert_eq!(dp.status(), &FastPathStatus::Suspended);
    assert!(!dp.status().is_active());
    assert!(matches!(dp.sync(&state), FastPathOutcome::Synced(r) if r.reconciled));
    assert_eq!(dp.status(), &FastPathStatus::Active);

    // A suspend that cannot clear the maps detaches the forward programs.
    dp.map_sync_mut()
        .unwrap()
        .backend_mut()
        .fail_after(0, ENOMEM);
    let FastPathOutcome::FellBack(reason) = dp.suspend() else {
        panic!("failed suspend must fall back");
    };
    assert_eq!(reason.errno, ENOMEM);
    let retained = dp.retained_backend().expect("backend retained");
    assert!(retained.is_detached(), "forward connect programs detached");
    assert_eq!(dp.suspend(), FastPathOutcome::Inactive);
}

#[test]
fn r2_p1_4_fallback_and_restart_keep_getpeername_vip_for_established_sockets() {
    let state = build(&Corpus::default());
    let vip = sa4("10.96.0.10", 80, 6);
    let mut dp = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), ebpf_cfg());
    assert!(matches!(dp.sync(&state), FastPathOutcome::Synced(_)));
    let rewritten = {
        let maps = dp.map_sync_mut().unwrap().backend_mut();
        run(Family::V4, Hook::Connect, vip, maps, &env(9, 600, 0, 0))
    };
    assert_ne!(rewritten, vip);
    let peer = |maps: &mut InMemoryBpfMaps| {
        dst4(&run(
            Family::V4,
            Hook::Getpeername,
            rewritten,
            maps,
            &env(9, 600, 0, 0),
        ))
    };

    // Runtime fallback: forward hooks detached, reverse translation intact.
    dp.map_sync_mut()
        .unwrap()
        .backend_mut()
        .fail_after(0, ENOMEM);
    assert!(matches!(dp.suspend(), FastPathOutcome::FellBack(_)));
    let mut retained = dp
        .retained_backend()
        .expect("fallback retains the backend")
        .restart_reusing_pinned_reverse();
    assert!(dp.retained_backend().unwrap().is_detached());
    assert_eq!(
        dp.retained_backend().unwrap().sk_storage(600),
        retained.sk_storage(600)
    );
    assert_eq!(
        peer(&mut retained),
        (v4("10.96.0.10"), 80),
        "after fallback peer_addr() is still the VIP"
    );

    // Restart: the next instance reopens the pinned rk_sk_revnat + reverse
    // links; reconcile never wipes socket storage.
    let mut dp2 = HybridDataplane::from_load(Ok(retained), ebpf_cfg());
    assert!(matches!(dp2.sync(&state), FastPathOutcome::Synced(r) if r.reconciled));
    let maps = dp2.map_sync_mut().unwrap().backend_mut();
    assert!(maps.sk_storage(600).is_some());
    assert_eq!(
        peer(maps),
        (v4("10.96.0.10"), 80),
        "after restart peer_addr() is still the VIP"
    );
}

// ---------------------------------------------------------------------------
// 4. Atomic update ordering & P1-13 At-Capacity Replacement
// ---------------------------------------------------------------------------

#[test]
fn endpoint_churn_is_backend_before_frontend_with_stable_slots() {
    let (mut sync, _) = synced(&Corpus::default());
    let web = fe("10.96.0.10", 80, 6);
    let kept = BackendVal::new("10.244.2.3".parse().unwrap(), 8080, 6);
    let kept_slot = |s: &EbpfMapSync<InMemoryBpfMaps>| {
        s.mirror()
            .svc
            .iter()
            .find(|(k, v)| {
                k.frontend() == web
                    && k.slot() != 0
                    && s.mirror().backends[&BackendKey {
                        service_id: v.service_id,
                        backend_id: v.backend_id,
                    }] == kept
            })
            .map(|(k, _)| k.slot())
            .unwrap()
    };
    let slot_before = kept_slot(&sync);

    sync.backend_mut().clear_ops();
    let churned = Corpus {
        web_v4: vec!["10.244.2.3", "10.244.3.9", "10.244.3.10"],
        ..Corpus::default()
    };
    let state = build(&churned);
    sync.sync(&state).unwrap();
    assert_converged(&sync, &state);
    assert!(
        sync.backend().violations().is_empty(),
        "{:?}",
        sync.backend().violations()
    );
    assert_eq!(
        kept_slot(&sync),
        slot_before,
        "surviving backend keeps its slot"
    );

    let ops = sync.backend().ops();
    let pos = |pred: &dyn Fn(&rk_proxy_ebpf::MapOp) -> bool| -> Vec<usize> {
        ops.iter()
            .enumerate()
            .filter(|(_, o)| pred(o))
            .map(|(i, _)| i)
            .collect()
    };
    let backend_upd = pos(&|o| o.kind == OpKind::Update && o.map == MapKind::Backend);
    let backend_del = pos(&|o| o.kind == OpKind::Delete && o.map == MapKind::Backend);
    let is_master = |o: &rk_proxy_ebpf::MapOp| {
        o.map == MapKind::SvcV4 && SvcKeyV4::decode(&o.key).unwrap().backend_slot == 0
    };
    let master_upd = pos(&|o| o.kind == OpKind::Update && is_master(o));
    let slot_upd = pos(&|o| o.kind == OpKind::Update && o.map == MapKind::SvcV4 && !is_master(o));
    let svc_any = pos(&|o| o.map == MapKind::SvcV4);
    assert!(!backend_upd.is_empty() && !master_upd.is_empty() && !backend_del.is_empty());
    assert!(
        backend_upd.iter().max() < slot_upd.iter().min(),
        "backends before slots"
    );
    assert!(
        slot_upd.iter().max() < master_upd.iter().min(),
        "slots before masters"
    );
    assert!(
        svc_any.iter().max() < backend_del.iter().min(),
        "backends deleted last"
    );
}

#[test]
fn failure_at_every_operation_never_breaks_the_datapath_and_recovers() {
    let a = Corpus::default();
    let b = Corpus {
        web_v4: vec!["10.244.3.9"],
        web_v6: vec![],
        sticky: vec!["10.244.1.5", "10.244.9.9"],
    };
    // Count the operations of a clean A -> B sync.
    let (mut probe, _) = synced(&a);
    probe.backend_mut().clear_ops();
    probe.sync(&build(&b)).unwrap();
    let total = probe.backend().ops().len();
    assert!(total > 10);

    for k in 0..total {
        let (mut sync, _) = synced(&a);
        sync.backend_mut().fail_after(k, ENOMEM);
        let err = sync.sync(&build(&b)).unwrap_err();
        assert_eq!(err.errno(), ENOMEM);
        assert!(sync.needs_reconcile());
        assert!(
            sync.backend().violations().is_empty(),
            "failure at op {k}: {:?}",
            sync.backend().violations()
        );
        let report = sync.sync(&build(&b)).unwrap();
        assert!(report.reconciled);
        assert_converged(&sync, &build(&b));
    }
}

#[test]
fn p1_13_at_capacity_replacement_succeeds_without_detaching_hybrid() {
    // Part A: Fill `rk_svc_v4` to 100% capacity (`5120 = 2560 frontends x (1 master + 1 slot)`),
    // then in a SINGLE sync replace one frontend with a brand-new frontend!
    // Must succeed without hitting E2BIG or detaching hybrid mode!
    let cap_svc4 = MapKind::SvcV4.spec().max_entries as usize;
    assert_eq!(cap_svc4 % 2, 0);
    let n_svcs = cap_svc4 / 2; // 2560 services x 2 entries = 5120 (100% of rk_svc_v4)

    let make_state = |first_idx: usize| {
        let mut services = Vec::with_capacity(n_svcs);
        let mut slices = Vec::with_capacity(n_svcs);
        for offset in 0..n_svcs {
            let i = first_idx + offset;
            let name = format!("s{i}");
            let ip = format!("10.97.{}.{}", i / 250, i % 250 + 1);
            services.push(service(
                &name,
                ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: ip,
                    ports: vec![sport("p", "TCP", 80, 8080, 0)],
                    ..ServiceSpec::default()
                },
            ));
            slices.push(slice(
                &name,
                &name,
                "IPv4",
                vec![eport("p", "TCP", 8080)],
                vec![endpoint(
                    &format!("10.250.{}.{}", i / 250, i % 250 + 1),
                    NODE,
                )],
            ));
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node(NODE), &services, &slices)
    };

    let state_a = make_state(0);
    let state_b = make_state(1); // retires s0, adds s{n_svcs} at 100% rk_svc_v4 capacity!

    let mut dp = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), ebpf_cfg());
    let FastPathOutcome::Synced(r1) = dp.sync(&state_a) else {
        panic!("initial fill must succeed");
    };
    assert_eq!(r1.frontends, n_svcs);
    assert_eq!(r1.skipped_budget, 0);
    assert_eq!(
        dp.map_sync().unwrap().backend().len(MapKind::SvcV4),
        cap_svc4,
        "rk_svc_v4 must be at 100% capacity"
    );

    let FastPathOutcome::Synced(r2) = dp.sync(&state_b) else {
        panic!("at-capacity frontend replacement MUST succeed without detaching hybrid mode!");
    };
    assert!(dp.status().is_active());
    assert_eq!(r2.frontends, n_svcs);
    assert_eq!(r2.skipped_budget, 0);
    assert_eq!(
        dp.map_sync().unwrap().backend().len(MapKind::SvcV4),
        cap_svc4
    );
    assert!(dp.map_sync().unwrap().backend().violations().is_empty());

    // Part B: Fill `rk_backend` to 100% capacity (4096 backends across 1024 services x 4 eps),
    // then replace one endpoint of a SURVIVING service in a single sync!
    let cap_be = MapKind::Backend.spec().max_entries as usize;
    let n_be_svcs = cap_be / 4; // 1024 services x 4 eps = 4096 backends (100% of rk_backend)
    assert_eq!(n_be_svcs * 5, cap_svc4); // also 100% of rk_svc_v4 (5120)!

    let make_be_state = |swap_first_ep: bool| {
        let mut services = Vec::with_capacity(n_be_svcs);
        let mut slices = Vec::with_capacity(n_be_svcs);
        for i in 0..n_be_svcs {
            let name = format!("b{i}");
            let ip = format!("10.98.{}.{}", i / 250, i % 250 + 1);
            services.push(service(
                &name,
                ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: ip,
                    ports: vec![sport("p", "TCP", 80, 8080, 0)],
                    ..ServiceSpec::default()
                },
            ));
            let eps = (0..4usize)
                .map(|j| {
                    let n = if swap_first_ep && i == 0 && j == 0 {
                        cap_be + 7
                    } else {
                        i * 4 + j
                    };
                    endpoint(&format!("10.251.{}.{}", n / 250, n % 250 + 1), NODE)
                })
                .collect();
            slices.push(slice(
                &name,
                &name,
                "IPv4",
                vec![eport("p", "TCP", 8080)],
                eps,
            ));
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node(NODE), &services, &slices)
    };

    let mut dp2 = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), ebpf_cfg());
    assert!(matches!(
        dp2.sync(&make_be_state(false)),
        FastPathOutcome::Synced(_)
    ));
    assert_eq!(
        dp2.map_sync().unwrap().backend().len(MapKind::Backend),
        cap_be
    );
    assert_eq!(
        dp2.map_sync().unwrap().backend().len(MapKind::SvcV4),
        cap_svc4
    );

    let FastPathOutcome::Synced(r3) = dp2.sync(&make_be_state(true)) else {
        panic!("at-capacity surviving-service backend swap MUST succeed without detaching!");
    };
    assert!(dp2.status().is_active());
    assert_eq!(r3.frontends, n_be_svcs);
    assert_eq!(r3.backends, cap_be);
    assert!(dp2.map_sync().unwrap().backend().violations().is_empty());
}

// ---------------------------------------------------------------------------
// 5. Stale-entry pruning
// ---------------------------------------------------------------------------

#[test]
fn first_sync_prunes_stale_kernel_entries_and_adopts_live_ids() {
    let mut maps = InMemoryBpfMaps::new().with_audit();
    // Leftovers of an earlier process: a frontend that no longer exists...
    let ghost = fe("10.96.9.9", 80, 6);
    let ghost_master = SvcKey::of(&ghost, 0);
    let SvcKey::V4(gm) = ghost_master else {
        panic!()
    };
    maps.inject(
        MapKind::SvcV4,
        &gm,
        &SvcVal {
            count: 1,
            service_id: 77,
            ..SvcVal::default()
        },
    );
    let SvcKey::V4(gs) = SvcKey::of(&ghost, 1) else {
        panic!()
    };
    maps.inject(
        MapKind::SvcV4,
        &gs,
        &SvcVal {
            backend_id: 999,
            count: 1,
            service_id: 77,
            ..SvcVal::default()
        },
    );
    maps.inject(
        MapKind::Backend,
        &BackendKey {
            service_id: 77,
            backend_id: 999,
        },
        &BackendVal::new("10.0.0.1".parse().unwrap(), 1, 6),
    );
    maps.inject(
        MapKind::Affinity,
        &AffinityKey {
            client_cookie: 1,
            service_id: 77,
            pad: 0,
        },
        &AffinityVal {
            last_used_ns: 1,
            backend_id: 999,
            pad: 0,
        },
    );

    let state = build(&Corpus::default());
    let mut sync = EbpfMapSync::new(maps, ebpf_cfg());
    let report = sync.sync(&state).unwrap();
    assert!(report.reconciled);
    assert_eq!(report.pruned_affinity, 1);
    assert_converged(&sync, &state);
    assert!(!sync.mirror().svc.contains_key(&ghost_master));
    assert!(sync.backend().violations().is_empty());

    // A restarted engine adopts the live ids: re-syncing writes nothing.
    let maps = sync.into_backend();
    let mut restarted = EbpfMapSync::new(maps, ebpf_cfg());
    restarted.backend_mut().clear_ops();
    let report = restarted.sync(&state).unwrap();
    assert_eq!((report.updates, report.deletes), (0, 0), "{report:?}");
    assert_converged(&restarted, &state);
}

// ---------------------------------------------------------------------------
// 6. Budget + hybrid fallback
// ---------------------------------------------------------------------------

#[test]
fn budget_admission_skips_frontends_that_do_not_fit_and_keeps_invariants() {
    // 2,100 single-port services x 2 endpoints = 6,300 rk_svc_v4 entries and
    // 4,200 backends: more than the fixed budget allows.
    let mut services = Vec::new();
    let mut slices = Vec::new();
    for i in 0..2100u32 {
        let name = format!("s{i}");
        let ip = format!("10.97.{}.{}", i / 250, i % 250 + 1);
        services.push(service(
            &name,
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: ip,
                ports: vec![sport("p", "TCP", 80, 8080, 0)],
                ..ServiceSpec::default()
            },
        ));
        let eps = (0..2u32)
            .map(|j| {
                let n = i * 2 + j;
                endpoint(&format!("10.250.{}.{}", n / 250, n % 250 + 1), NODE)
            })
            .collect();
        slices.push(slice(
            &name,
            &name,
            "IPv4",
            vec![eport("p", "TCP", 8080)],
            eps,
        ));
    }
    let state = ProxyState::from_snapshots(&ProxyConfig::for_node(NODE), &services, &slices);
    let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new(), ebpf_cfg());
    let report = sync.sync(&state).unwrap();
    assert!(report.skipped_budget > 0, "{report:?}");
    assert!(report.frontends > 1500, "{report:?}");
    for map in MapKind::ALL {
        assert!(
            sync.backend().len(map) <= map.spec().max_entries as usize,
            "{map:?}"
        );
    }
    sync.backend().check_invariants().unwrap();
    // Admitted frontends are complete; skipped ones are absent (nftables).
    let img = sync.mirror().frontend_backends();
    assert!(img.values().all(|b| b.len() == 2));
    assert_eq!(img.len(), report.frontends);
}

/// Backend wrapper recording `detach()` and failing every mutation on demand.
struct Probe {
    inner: InMemoryBpfMaps,
    detached: Arc<AtomicBool>,
    fail_errno: Option<i32>,
}

impl BpfMapBackend for Probe {
    fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError> {
        if let Some(e) = self.fail_errno {
            return Err(EbpfError::new(
                EbpfErrorKind::MapOp,
                e,
                "persistent failure",
            ));
        }
        self.inner.update(map, key, value)
    }
    fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError> {
        if let Some(e) = self.fail_errno {
            return Err(EbpfError::new(
                EbpfErrorKind::MapOp,
                e,
                "persistent failure",
            ));
        }
        self.inner.delete(map, key)
    }
    fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError> {
        self.inner.lookup(map, key, value)
    }
    fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError> {
        self.inner.keys(map)
    }
    fn detach(&mut self) {
        self.detached.store(true, Ordering::SeqCst);
    }
}

#[test]
fn hybrid_falls_back_to_nftables_when_loader_reports_eperm_or_enosys() {
    let state = build(&Corpus::default());
    for (errno, kind) in [
        (EPERM, EbpfErrorKind::Unsupported),
        (ENOSYS, EbpfErrorKind::Unsupported),
        (EINVAL, EbpfErrorKind::VerifierRejected),
    ] {
        let loaded: Result<InMemoryBpfMaps, EbpfError> =
            Err(EbpfError::new(kind, errno, "BPF_MAP_CREATE rk_svc_v4"));
        let mut dp = HybridDataplane::from_load(loaded, ebpf_cfg());
        let FastPathStatus::NftablesOnly(reason) = dp.status().clone() else {
            panic!("errno {errno} must select nftables-only");
        };
        assert_eq!(reason.stage, FallbackStage::Load);
        assert_eq!(reason.errno, errno);
        assert_eq!(reason.capability, errno != EINVAL, "{reason:?}");
        assert!(dp.map_sync().is_none());
        assert_eq!(dp.sync(&state), FastPathOutcome::Inactive);
        assert!(!dp.status().is_active());
    }
}

#[test]
fn hybrid_retries_a_transient_failure_and_retires_on_persistent_failure() {
    let state = build(&Corpus::default());

    // Transient: one failed op, the immediate reconciling retry succeeds.
    let mut maps = InMemoryBpfMaps::new().with_audit();
    maps.fail_after(3, E2BIG);
    let mut dp = HybridDataplane::from_load(Ok(maps), ebpf_cfg());
    assert!(matches!(dp.sync(&state), FastPathOutcome::Synced(r) if r.reconciled));
    assert!(dp.status().is_active());
    assert!(dp.map_sync().unwrap().backend().violations().is_empty());

    // Persistent: detach programs and stay nftables-only from then on.
    let detached = Arc::new(AtomicBool::new(false));
    let probe = Probe {
        inner: InMemoryBpfMaps::new(),
        detached: Arc::clone(&detached),
        fail_errno: Some(ENOMEM),
    };
    let mut dp = HybridDataplane::from_load(Ok(probe), ebpf_cfg());
    let FastPathOutcome::FellBack(reason) = dp.sync(&state) else {
        panic!("persistent failure must retire the fast path");
    };
    assert_eq!(reason.stage, FallbackStage::Sync);
    assert_eq!(reason.errno, ENOMEM);
    assert!(
        detached.load(Ordering::SeqCst),
        "programs detached before fallback"
    );
    assert!(matches!(dp.status(), FastPathStatus::NftablesOnly(_)));
    assert!(
        dp.retained_backend().is_some(),
        "R2 P1-4: the backend (reverse getpeername links) is retained, not dropped"
    );
    assert_eq!(dp.sync(&state), FastPathOutcome::Inactive);
}

#[test]
fn real_kernel_loader_falls_back_cleanly_on_this_host() {
    // A plain directory is not a cgroup: even a fully privileged host fails
    // at BPF_LINK_CREATE, so this never attaches anything. An unprivileged
    // host fails at BPF_MAP_CREATE (EPERM).
    let dir = std::env::temp_dir().join(format!("rk-proxy-ebpf-notcg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = EbpfConfig {
        cgroup_path: Some(dir.clone()),
        netns_scope: NetnsScope::Allowed(vec![1]),
        ..ebpf_cfg()
    };
    let mut dp = rk_proxy_ebpf::open_hybrid(cfg);
    let FastPathStatus::NftablesOnly(reason) = dp.status().clone() else {
        panic!("a non-cgroup attach target must never yield an active fast path");
    };
    assert_eq!(reason.stage, FallbackStage::Load);
    assert_ne!(reason.kind, EbpfErrorKind::Encoding, "{reason:?}");
    assert_eq!(
        dp.sync(&build(&Corpus::default())),
        FastPathOutcome::Inactive
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// R3 P1-5: serializes every privileged scenario that moves THIS process
/// into a test cgroup. `cgroup.procs` moves the whole process (every libtest
/// thread), so two such tests running in parallel would move each other's
/// sockets; the lock is held from before the move until the process is back
/// in its original cgroup.
#[cfg(target_os = "linux")]
static PRIVILEGED_CGROUP_MOVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds [`PRIVILEGED_CGROUP_MOVE`] (a poisoned lock from a failed sibling
/// test is recovered) for the whole privileged scenario.
#[cfg(target_os = "linux")]
fn privileged_cgroup_lock() -> std::sync::MutexGuard<'static, ()> {
    PRIVILEGED_CGROUP_MOVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RAII move of this process into a test cgroup: [`Drop`] writes it back
/// into its original cgroup — also when the scenario panics — while the
/// [`PRIVILEGED_CGROUP_MOVE`] guard (dropped only afterwards) is still held.
#[cfg(target_os = "linux")]
struct CgroupMove<'a> {
    home: PathBuf,
    pid: String,
    _serialized: &'a std::sync::MutexGuard<'static, ()>,
}

#[cfg(target_os = "linux")]
impl<'a> CgroupMove<'a> {
    fn enter(cg: &std::path::Path, serialized: &'a std::sync::MutexGuard<'static, ()>) -> Self {
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = own.trim().strip_prefix("0::").unwrap().to_owned();
        let home = PathBuf::from(CGROUP_ROOT_PATH).join(own.trim_start_matches('/'));
        let pid = std::process::id().to_string();
        std::fs::write(cg.join("cgroup.procs"), &pid).unwrap();
        Self {
            home,
            pid,
            _serialized: serialized,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for CgroupMove<'_> {
    fn drop(&mut self) {
        let restored = std::fs::write(self.home.join("cgroup.procs"), &self.pid);
        assert!(
            restored.is_ok() || std::thread::panicking(),
            "restore original cgroup: {restored:?}"
        );
    }
}

/// Privileged end-to-end check (run as root with `RK_REQUIRE_BPF_ATTACH=1`,
/// e.g. on a real-hardware test node): the kernel verifier accepts all four
/// programs (`connect{4,6}`, `getpeername{4,6}`), TCP `connect()` to a
/// ClusterIP inside the attached node-scoped cgroup reaches a local backend,
/// and `peer_addr()` (`getpeername()`) returns the original VIP tuple!
///
/// R3 P1-5: serialized with every other cgroup-moving scenario and using
/// its own VIP (`10.255.0.1`), so a parallel test never steals its connect.
#[cfg(target_os = "linux")]
#[test]
fn privileged_attach_rewrites_real_sockets_and_preserves_getpeername() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};

    if std::env::var_os("RK_REQUIRE_BPF_ATTACH").is_none() {
        return;
    }
    let serialized = privileged_cgroup_lock();
    let root = PathBuf::from("/sys/fs/cgroup");
    let cg = root.join(format!("rk-proxy-ebpf-e2e-{}", std::process::id()));
    std::fs::create_dir(&cg).unwrap();

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = tcp.local_addr().unwrap().port();
    let cookie = rk_proxy_ebpf::LinuxSocketLb::current_netns_cookie().unwrap();
    let cfg = EbpfConfig {
        cgroup_path: Some(cg.clone()),
        netns_scope: NetnsScope::Allowed(vec![cookie]),
        ..EbpfConfig::default()
    };

    let lb = rk_proxy_ebpf::LinuxSocketLb::open(&cfg)
        .unwrap_or_else(|e| panic!("kernel rejected socket LB: {e}"));
    assert!(lb.attached_links() >= 2);
    let mut sync = EbpfMapSync::new(lb, cfg);
    let vip_ip: IpAddr = "10.255.0.1".parse().unwrap();
    sync.sync(&manual_state_at(vip_ip, &[(80, tport, Protocol::Tcp)]))
        .unwrap();

    let result = {
        let _moved = CgroupMove::enter(&cg, &serialized);
        std::panic::catch_unwind(|| {
            let vip = SocketAddr::new(vip_ip, 80);
            let mut c =
                TcpStream::connect_timeout(&vip, std::time::Duration::from_secs(2)).unwrap();
            assert_eq!(
                c.peer_addr().unwrap(),
                vip,
                "getpeername() must return original VIP tuple"
            );
            let (mut s, _) = tcp.accept().unwrap();
            c.write_all(b"ping").unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
        })
    };
    drop(sync);
    std::fs::remove_dir(&cg).unwrap();
    drop(serialized);
    if let Err(p) = result {
        std::panic::resume_unwind(p);
    }
}

/// R2 P1-4 privileged check (root + bpffs, `RK_REQUIRE_BPF_ATTACH=1`): an
/// established rewritten TCP socket keeps its Service `peer_addr()` after the
/// forward hooks are detached (fallback) AND after the loader is dropped and
/// reopened with the same `pin_dir` (restart), which reuses the pinned
/// `rk_sk_revnat` map and swaps the pinned `getpeername` links in place.
///
/// R3 P1-5: serialized with every other cgroup-moving scenario and using
/// its own VIP (`10.255.0.2`). R3 P1-2/P1-3: the pins live under a
/// bpffs-encoded dotted node name and are released once the test cgroup is
/// retired.
#[cfg(target_os = "linux")]
#[test]
fn privileged_reverse_translation_survives_fallback_and_restart_via_pins() {
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt as _;

    if std::env::var_os("RK_REQUIRE_BPF_ATTACH").is_none() {
        return;
    }
    let serialized = privileged_cgroup_lock();
    let root = PathBuf::from("/sys/fs/cgroup");
    let pid = std::process::id().to_string();
    let cg = root.join(format!("rk-proxy-ebpf-pin-{pid}"));
    std::fs::create_dir(&cg).unwrap();
    let pin_root = PathBuf::from(format!("/sys/fs/bpf/rk-proxy-ebpf-pin-{pid}"));
    let pin_dir = EbpfConfig::node_pin_dir_in(&pin_root, "worker.example.org").unwrap();

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = tcp.local_addr().unwrap().port();
    let cookie = rk_proxy_ebpf::LinuxSocketLb::current_netns_cookie().unwrap();
    let cfg = EbpfConfig {
        cgroup_path: Some(cg.clone()),
        cgroup_fd: Some(rk_proxy_ebpf::CgroupDirFd::new(OwnedFd::from(
            std::fs::File::open(&cg).unwrap(),
        ))),
        netns_scope: NetnsScope::Allowed(vec![cookie]),
        pin_dir: Some(pin_dir.clone()),
        ..EbpfConfig::default()
    };
    let lb = rk_proxy_ebpf::LinuxSocketLb::open(&cfg)
        .unwrap_or_else(|e| panic!("kernel rejected socket LB: {e}"));
    assert!(
        lb.reverse_pinned(),
        "bpffs pins for rk_sk_revnat + getpeername links"
    );
    assert!(!lb.reused_pinned_revnat());
    let mut sync = EbpfMapSync::new(lb, cfg.clone());
    let vip_ip: IpAddr = "10.255.0.2".parse().unwrap();
    sync.sync(&manual_state_at(vip_ip, &[(80, tport, Protocol::Tcp)]))
        .unwrap();

    let result = {
        let _moved = CgroupMove::enter(&cg, &serialized);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let vip = SocketAddr::new(vip_ip, 80);
            let c = TcpStream::connect_timeout(&vip, std::time::Duration::from_secs(2)).unwrap();
            let _server_side = tcp.accept().unwrap();
            assert_eq!(c.peer_addr().unwrap(), vip);

            // Fallback: forward hooks detached, reverse translation intact.
            sync.detach();
            assert_eq!(sync.backend().forward_links(), 0);
            assert!(sync.backend().reverse_links() >= 1);
            assert_eq!(c.peer_addr().unwrap(), vip, "VIP survives fallback");

            // Restart: every fd of the first instance is closed.
            drop(sync);
            assert_eq!(
                c.peer_addr().unwrap(),
                vip,
                "pinned reverse link outlives the loader"
            );
            let lb2 = rk_proxy_ebpf::LinuxSocketLb::open(&cfg).unwrap();
            assert!(lb2.reused_pinned_revnat(), "pinned rk_sk_revnat reopened");
            assert_eq!(lb2.reused_reverse_links(), lb2.reverse_links());
            assert_eq!(c.peer_addr().unwrap(), vip, "VIP survives restart");
            drop(lb2);
        }))
    };
    let cg_id = std::fs::metadata(&cg).unwrap().ino();
    std::fs::remove_dir(&cg).unwrap();
    // R3 P1-3: the cgroup is retired; its pins are released.
    assert!(rk_proxy_ebpf::cleanup_retired_cgroup_pins(&pin_dir, cg_id).unwrap());
    assert!(!rk_proxy_ebpf::cgroup_pin_dir(&pin_dir, cg_id).exists());
    std::fs::remove_dir_all(&pin_root).unwrap();
    drop(serialized);
    if let Err(p) = result {
        std::panic::resume_unwind(p);
    }
}

/// R3 P1-2 privileged check (root, `RK_REQUIRE_BPF_ATTACH=1`): a configured
/// `pin_dir` that is not on bpffs (`BPF_OBJ_PIN` fails) refuses the whole
/// load, so no forward `connect` hook is ever attached without durable
/// reverse translation; `hybrid` then runs nftables-only.
#[cfg(target_os = "linux")]
#[test]
fn privileged_pin_failure_refuses_forward_hooks() {
    use std::os::fd::OwnedFd;

    if std::env::var_os("RK_REQUIRE_BPF_ATTACH").is_none() {
        return;
    }
    let pid = std::process::id();
    let cg = PathBuf::from(CGROUP_ROOT_PATH).join(format!("rk-proxy-ebpf-pinfail-{pid}"));
    std::fs::create_dir(&cg).unwrap();
    let not_bpffs = std::env::temp_dir().join(format!("rk-proxy-ebpf-pinfail-{pid}"));
    let cookie = rk_proxy_ebpf::LinuxSocketLb::current_netns_cookie().unwrap();
    let cfg = EbpfConfig {
        cgroup_path: Some(cg.clone()),
        cgroup_fd: Some(rk_proxy_ebpf::CgroupDirFd::new(OwnedFd::from(
            std::fs::File::open(&cg).unwrap(),
        ))),
        netns_scope: NetnsScope::Allowed(vec![cookie]),
        pin_dir: Some(not_bpffs.clone()),
        ..EbpfConfig::default()
    };
    let err = rk_proxy_ebpf::LinuxSocketLb::open(&cfg).expect_err("pins cannot be established");
    assert!(err.to_string().contains("BPF_OBJ_PIN"), "{err}");
    let dp = rk_proxy_ebpf::open_hybrid(cfg);
    assert!(
        matches!(dp.status(), FastPathStatus::NftablesOnly(r) if r.stage == FallbackStage::Load),
        "{:?}",
        dp.status()
    );
    drop(dp);
    std::fs::remove_dir(&cg).unwrap();
    std::fs::remove_dir_all(&not_bpffs).unwrap();
}

/// A one-frontend-per-entry state at `vip` with a `127.0.0.1` backend.
#[cfg(target_os = "linux")]
fn manual_state_at(vip: IpAddr, ports: &[(u16, u16, Protocol)]) -> ProxyState {
    use rk_proxy_model::{
        BackendEndpoint, DispatchTarget, ServicePortId, ServicePortRule, SessionAffinity,
    };
    let mut state = ProxyState::empty(ProxyConfig::for_node(NODE));
    for &(port, backend_port, protocol) in ports {
        let id = ServicePortId {
            namespace: Arc::from("default"),
            name: Arc::from("e2e"),
            port_name: Arc::from(format!("p{port}")),
            protocol,
            port,
            family: IpFamily::V4,
        };
        let ep = BackendEndpoint::new("127.0.0.1".parse().unwrap(), backend_port);
        let eps: Arc<[BackendEndpoint]> = Arc::from([ep]);
        state.services.insert(
            id.clone(),
            ServicePortRule {
                id: id.clone(),
                cluster_ip: vip,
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
                internal_endpoints: Arc::clone(&eps),
                external_endpoints: Arc::clone(&eps),
                cluster_endpoints: eps,
                serving_endpoints: vec![ep],
                local_ready_ips: BTreeSet::new(),
                local_endpoint_count: 1,
            },
        );
        state.dispatch_v4.insert(
            DispatchKey::Vip {
                ip: vip,
                protocol,
                port,
            },
            DispatchTarget {
                service: id,
                traffic_class: TrafficClass::Internal,
                masquerade: false,
                source_ranges: Vec::new(),
                has_source_ranges: false,
            },
        );
    }
    state
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Random endpoint churn sequences: every sync converges to the oracle
    /// and the datapath invariant holds after every single map operation.
    #[test]
    fn random_churn_converges_and_never_violates_invariants(
        steps in prop::collection::vec(
            (prop::sample::subsequence(vec!["10.244.1.2", "10.244.2.3", "10.244.3.4", "10.244.4.5"], 0..=4),
             prop::sample::subsequence(vec!["fd00:244::2", "fd00:244::3", "fd00:244::4"], 0..=3),
             prop::sample::subsequence(vec!["10.244.1.4", "10.244.1.5", "10.244.2.6", "10.244.7.7"], 0..=4)),
            1..6,
        )
    ) {
        let mut sync = EbpfMapSync::new(InMemoryBpfMaps::new().with_audit(), ebpf_cfg());
        for (web_v4, web_v6, sticky) in steps {
            let state = build(&Corpus { web_v4, web_v6, sticky });
            sync.sync(&state).unwrap();
            assert_converged(&sync, &state);
            prop_assert!(sync.backend().violations().is_empty(), "{:?}", sync.backend().violations());
        }
    }
}
