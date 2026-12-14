//! Pure deterministic compiler transforming Kubernetes `v1/Service` and
//! `discovery.k8s.io/v1/EndpointSlice` snapshots into [`ProxyState`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::hash::{DefaultHasher, Hasher};
use std::net::IpAddr;

use rk_api_core::{Service, ServicePort};
use rk_api_discovery::{Endpoint, EndpointPort, EndpointSlice};

use crate::config::{IpCidr, ProxyConfig, validate_port};
use crate::types::{
    BackendEndpoint, DEFAULT_CLIENT_IP_TIMEOUT_SECONDS, DispatchKey, DispatchTarget, IpFamily,
    MAX_CLIENT_IP_TIMEOUT_SECONDS, Protocol, ProxyState, ServicePortId, ServicePortRule,
    SessionAffinity, TrafficClass, TrafficPolicy, UdpSliceDigest,
};

/// Standard Kubernetes label linking an `EndpointSlice` to its owning `Service`.
pub const LABEL_SERVICE_NAME: &str = "kubernetes.io/service-name";

/// Normalized Kubernetes Service type handled by `rk-proxy-model`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ServiceKind {
    ClusterIp,
    NodePort,
    LoadBalancer,
    ExternalName,
}

impl ServiceKind {
    fn parse(raw: &str) -> Self {
        match raw {
            "NodePort" => Self::NodePort,
            "LoadBalancer" => Self::LoadBalancer,
            "ExternalName" => Self::ExternalName,
            _ => Self::ClusterIp,
        }
    }
}

/// Indexed view of `EndpointSlice`s grouped by `(namespace, service_name, IpFamily)`.
type SliceIndex<'a> = BTreeMap<(&'a str, &'a str, IpFamily), Vec<&'a EndpointSlice>>;

impl ProxyState {
    /// Compiles a complete deterministic [`ProxyState`] from `v1/Service` and
    /// `discovery.k8s.io/v1/EndpointSlice` snapshots.
    ///
    /// Order-independent: produces the exact same [`ProxyState`] regardless of
    /// input slice ordering.
    #[must_use]
    pub fn from_snapshots(
        config: &ProxyConfig,
        services: &[Service],
        slices: &[EndpointSlice],
    ) -> Self {
        Self::from_snapshot_refs(config, services, slices)
    }

    /// Borrowing form of [`Self::from_snapshots`]: compiles straight from
    /// references to `v1/Service` and `discovery.k8s.io/v1/EndpointSlice`
    /// objects held elsewhere (e.g. the `Arc`s of an informer cache), so the
    /// caller never deep-copies them into owned snapshot slices first.
    ///
    /// For the same objects in the same iteration order the result is
    /// identical to [`Self::from_snapshots`] (which delegates here).
    #[must_use]
    pub fn from_snapshot_refs<'s, 'e>(
        config: &ProxyConfig,
        services: impl IntoIterator<Item = &'s Service>,
        slices: impl IntoIterator<Item = &'e EndpointSlice>,
    ) -> Self {
        let slice_index = build_slice_index(slices);
        let udp_slices = udp_slice_digest(&slice_index);

        // Sort services by `(namespace, name)` so any VIP/NodePort conflict resolves
        // deterministically independent of input order.
        let mut sorted_svcs: Vec<&Service> = services.into_iter().collect();
        sorted_svcs.sort_by(|a, b| {
            (a.metadata.namespace.as_str(), a.metadata.name.as_str())
                .cmp(&(b.metadata.namespace.as_str(), b.metadata.name.as_str()))
        });

        let mut state = Self::empty(config.clone());
        state.udp_slices = udp_slices;

        // One buffer for every Service port's endpoint entries.
        let mut scratch = EndpointScratch::new();
        for svc in sorted_svcs {
            compile_service(config, svc, &slice_index, &mut scratch, &mut state);
        }

        // Populate canonical dispatch maps and hairpin sets from sorted `state.services`.
        rebuild_derived_tables(&mut state);
        state
    }
}

fn build_slice_index<'a>(slices: impl IntoIterator<Item = &'a EndpointSlice>) -> SliceIndex<'a> {
    let mut index: SliceIndex<'a> = BTreeMap::new();
    for slice in slices {
        let Some(family) = IpFamily::from_address_type(&slice.address_type) else {
            // Skip FQDN or unknown address types.
            continue;
        };
        let Some(svc_name) = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SERVICE_NAME))
            .map(String::as_str)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        index
            .entry((slice.metadata.namespace.as_str(), svc_name, family))
            .or_default()
            .push(slice);
    }
    index
}

/// RC16FC-07-R9: the [`UdpSliceDigest`] of the indexed slices (the index
/// holds exactly upstream's keys: an IPv4 or IPv6 slice with a non-empty
/// service-name label, `endpointslicecache.go:311-320`).
fn udp_slice_digest(index: &SliceIndex<'_>) -> UdpSliceDigest {
    let mut digest = UdpSliceDigest::default();
    for (&(_, _, family), slices) in index {
        if !slices.iter().any(|s| slice_has_udp_endpoints(s)) {
            continue;
        }
        let sum = digest.family_mut(family);
        for slice in slices {
            // `Debug` of the whole object, streamed into the hasher (which
            // never fails).
            let mut hasher = DefaultHasher::new();
            let _ = write!(HashWriter(&mut hasher), "{slice:?}").ok();
            *sum = sum.wrapping_add(hasher.finish());
        }
    }
    digest
}

/// Whether `slice` gives a UDP `ServicePortName` at least one endpoint
/// (upstream `endpointInfoByServicePort` and `addEndpoints`,
/// `endpointslicecache.go:168-253`: a port with a non-zero number, any
/// endpoint with an address; `endpointsMapFromEndpointInfo` drops a port
/// without endpoints, :291-306). A port without a name counts as the unnamed
/// port `""`, as this compiler resolves it ([`find_ep_port_by_name`]), and
/// a missing protocol as the API default `TCP`.
fn slice_has_udp_endpoints(slice: &EndpointSlice) -> bool {
    let udp_port = slice.ports.as_deref().unwrap_or_default().iter().any(|p| {
        ep_port_protocol_matches(p, Protocol::Udp)
            && p.port.is_some_and(|n| validate_port(n).is_ok())
    });
    udp_port
        && slice
            .endpoints
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|e| e.addresses.as_deref().is_some_and(|a| !a.is_empty()))
}

/// Feeds formatted text into a [`Hasher`] without allocating.
struct HashWriter<'a>(&'a mut DefaultHasher);

impl fmt::Write for HashWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write(s.as_bytes());
        Ok(())
    }
}

fn extract_cluster_ips(svc: &Service) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(2);
    if !svc.spec.cluster_ips.is_empty() {
        for raw in &svc.spec.cluster_ips {
            if raw.eq_ignore_ascii_case("None") {
                return Vec::new();
            }
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if !ip.is_unspecified()
                    && !ips
                        .iter()
                        .any(|existing: &IpAddr| IpFamily::of_ip(*existing) == IpFamily::of_ip(ip))
                {
                    ips.push(ip);
                }
            }
        }
        return ips;
    }

    let raw = svc.spec.cluster_ip.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("None") {
        return Vec::new();
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        if !ip.is_unspecified() {
            ips.push(ip);
        }
    }
    ips
}

fn parse_session_affinity(svc: &Service) -> SessionAffinity {
    if !svc.spec.session_affinity.eq_ignore_ascii_case("ClientIP") {
        return SessionAffinity::None;
    }
    let timeout = match svc
        .spec
        .session_affinity_config
        .as_deref()
        .and_then(|cfg| cfg.client_ip.as_deref())
        .and_then(|cip| cip.timeout_seconds)
    {
        None => DEFAULT_CLIENT_IP_TIMEOUT_SECONDS,
        Some(secs) if secs <= 0 => 1,
        Some(secs) => u32::try_from(secs)
            .unwrap_or(MAX_CLIENT_IP_TIMEOUT_SECONDS)
            .min(MAX_CLIENT_IP_TIMEOUT_SECONDS),
    };
    SessionAffinity::ClientIp {
        timeout_seconds: timeout,
    }
}

fn compile_service<'a>(
    config: &ProxyConfig,
    svc: &Service,
    slice_index: &SliceIndex<'a>,
    scratch: &mut EndpointScratch<'a>,
    state: &mut ProxyState,
) {
    if svc.metadata.name.is_empty() {
        return;
    }
    let kind = ServiceKind::parse(&svc.spec.type_);
    if kind == ServiceKind::ExternalName {
        return;
    }

    // Headless services (`clusterIP: None` or empty) are handled via DNS, not proxy NAT.
    let cluster_ips = extract_cluster_ips(svc);
    if cluster_ips.is_empty() {
        return;
    }

    let internal_policy = svc
        .spec
        .internal_traffic_policy
        .as_deref()
        .map_or(TrafficPolicy::Cluster, TrafficPolicy::parse);
    let external_policy = TrafficPolicy::parse(&svc.spec.external_traffic_policy);
    let session_affinity = parse_session_affinity(svc);
    let health_check_node_port = if kind == ServiceKind::LoadBalancer
        && external_policy == TrafficPolicy::Local
        && svc.spec.health_check_node_port > 0
    {
        validate_port(svc.spec.health_check_node_port).ok()
    } else {
        None
    };

    for cluster_ip in cluster_ips {
        let family = IpFamily::of_ip(cluster_ip);
        let family_slices = slice_index
            .get(&(
                svc.metadata.namespace.as_str(),
                svc.metadata.name.as_str(),
                family,
            ))
            .map_or(&[][..], Vec::as_slice);

        let external_ips = collect_family_ips(
            svc.spec.external_ips.iter().map(String::as_str),
            family,
            config,
        );
        let load_balancer_ips = if kind == ServiceKind::LoadBalancer {
            collect_lb_ingress_ips(svc, family, config)
        } else {
            BTreeSet::new()
        };
        let load_balancer_source_ranges = collect_source_ranges(svc, family);

        let mut family_rules = Vec::with_capacity(svc.spec.ports.len());

        for sp in &svc.spec.ports {
            let Some(protocol) = Protocol::parse(&sp.protocol) else {
                continue;
            };
            let Ok(port) = validate_port(sp.port) else {
                continue;
            };
            let node_port = resolve_node_port(config, kind, sp);

            let resolved = resolve_endpoints(
                config,
                sp,
                protocol,
                family,
                internal_policy,
                external_policy,
                family_slices,
                scratch,
            );

            let id = ServicePortId {
                namespace: svc.metadata.namespace.clone(),
                name: svc.metadata.name.clone(),
                port_name: sp.name.clone(),
                protocol,
                port,
                family,
            };

            let app_protocol = sp
                .app_protocol
                .clone()
                .filter(|s| !s.is_empty())
                .or(resolved.app_protocol);

            family_rules.push(ServicePortRule {
                id,
                cluster_ip,
                node_port,
                app_protocol,
                external_ips: external_ips.clone(),
                load_balancer_ips: load_balancer_ips.clone(),
                load_balancer_source_ranges: load_balancer_source_ranges.clone(),
                internal_traffic_policy: internal_policy,
                external_traffic_policy: external_policy,
                session_affinity,
                health_check_node_port,
                internal_endpoints: resolved.internal,
                external_endpoints: resolved.external,
                cluster_endpoints: resolved.cluster,
                serving_endpoints: resolved.serving,
                local_ready_ips: resolved.local_ready_ips,
                local_endpoint_count: 0,
            });
        }

        // A single port already owns the complete set. Only multi-port
        // services need a second set to deduplicate addresses across ports.
        let service_local_count = match family_rules.as_slice() {
            [only] => only.local_ready_ips.len(),
            rules => {
                let mut ips = BTreeSet::new();
                for rule in rules {
                    ips.extend(rule.local_ready_ips.iter().copied());
                }
                ips.len()
            }
        };
        for mut rule in family_rules {
            rule.local_endpoint_count = service_local_count;
            let id = rule.id.clone();
            state.services.insert(id, rule);
        }
    }
}

fn resolve_node_port(config: &ProxyConfig, kind: ServiceKind, sp: &ServicePort) -> Option<u16> {
    // Per Kubernetes Service API: `allocateLoadBalancerNodePorts: false` only suppresses
    // automatic NodePort allocation; any explicit non-zero `spec.ports[].nodePort` MUST
    // continue to be served until cleared.
    let exposes_node_port = matches!(kind, ServiceKind::NodePort | ServiceKind::LoadBalancer);
    if !exposes_node_port || sp.node_port <= 0 {
        return None;
    }
    config.validate_node_port(sp.node_port).ok()
}

fn collect_family_ips<'a>(
    raw_ips: impl Iterator<Item = &'a str>,
    family: IpFamily,
    config: &ProxyConfig,
) -> BTreeSet<IpAddr> {
    let mut set = BTreeSet::new();
    for raw in raw_ips {
        let Ok(ip) = raw.trim().parse::<IpAddr>() else {
            continue;
        };
        if IpFamily::of_ip(ip) != family || ip.is_unspecified() {
            continue;
        }
        if config.tailscale.exclude_cgnat_from_nodeport && config.tailscale.is_tailscale_cgnat(ip) {
            continue;
        }
        set.insert(ip);
    }
    set
}

fn collect_lb_ingress_ips(
    svc: &Service,
    family: IpFamily,
    config: &ProxyConfig,
) -> BTreeSet<IpAddr> {
    let mut set = BTreeSet::new();
    for ing in &svc.status.load_balancer.ingress {
        // KEP-1860: `ipMode: Proxy` means the external load balancer proxies directly
        // to NodePorts rather than routing VIP packets to nodes.
        if ing
            .ip_mode
            .as_deref()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("Proxy"))
        {
            continue;
        }
        let Ok(ip) = ing.ip.trim().parse::<IpAddr>() else {
            continue;
        };
        if IpFamily::of_ip(ip) != family || ip.is_unspecified() {
            continue;
        }
        if config.tailscale.exclude_cgnat_from_nodeport && config.tailscale.is_tailscale_cgnat(ip) {
            continue;
        }
        set.insert(ip);
    }
    set
}

fn collect_source_ranges(svc: &Service, family: IpFamily) -> Vec<IpCidr> {
    let mut out = Vec::new();
    for raw in &svc.spec.load_balancer_source_ranges {
        let Ok(cidr) = IpCidr::parse(raw) else {
            continue;
        };
        let matches_family = matches!(
            (family, cidr),
            (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
        );
        if matches_family {
            out.push(cidr);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

struct ResolvedEndpoints {
    internal: Vec<BackendEndpoint>,
    external: Vec<BackendEndpoint>,
    cluster: Vec<BackendEndpoint>,
    serving: Vec<BackendEndpoint>,
    local_ready_ips: BTreeSet<IpAddr>,
    app_protocol: Option<String>,
}

struct EndpointBuckets {
    primary_all: Vec<BackendEndpoint>,
    primary_local: Vec<BackendEndpoint>,
    primary_zone_hinted: Vec<BackendEndpoint>,
    all_primary_have_zone_hints: bool,
    terminating_all: Vec<BackendEndpoint>,
    terminating_local: Vec<BackendEndpoint>,
    /// UDP only (`track_serving`): the serving targets (upstream
    /// `IsServing`), from the same winning entry per target as routing.
    serving: Vec<BackendEndpoint>,
    track_serving: bool,
    app_protocol: Option<String>,
}

impl EndpointBuckets {
    fn new() -> Self {
        Self {
            primary_all: Vec::new(),
            primary_local: Vec::new(),
            primary_zone_hinted: Vec::new(),
            all_primary_have_zone_hints: true,
            terminating_all: Vec::new(),
            terminating_local: Vec::new(),
            serving: Vec::new(),
            track_serving: false,
            app_protocol: None,
        }
    }
}

/// Every addressed endpoint entry of one Service port and family:
/// `(target, order seen, entry)`; reused across Service ports.
type EndpointScratch<'a> = Vec<(BackendEndpoint, usize, &'a Endpoint)>;

#[allow(clippy::too_many_arguments)]
fn resolve_endpoints<'a>(
    config: &ProxyConfig,
    sp: &ServicePort,
    protocol: Protocol,
    family: IpFamily,
    internal_policy: TrafficPolicy,
    external_policy: TrafficPolicy,
    slices: &[&'a EndpointSlice],
    entries: &mut EndpointScratch<'a>,
) -> ResolvedEndpoints {
    let mut buckets = EndpointBuckets::new();
    // Only UDP flows are reconciled against the serving set (upstream
    // `CleanStaleEntries`); other protocols never pay for it.
    buckets.track_serving = protocol == Protocol::Udp;
    entries.clear();

    for &slice in slices {
        let Some((target_port, slice_app_proto)) = resolve_slice_port(sp, protocol, slice) else {
            continue;
        };
        if let Some(proto) = slice_app_proto {
            match &mut buckets.app_protocol {
                None => buckets.app_protocol = Some(proto),
                Some(existing) if proto < *existing => *existing = proto,
                Some(_) => {}
            }
        }
        let Some(endpoints) = slice.endpoints.as_deref() else {
            continue;
        };
        for ep in endpoints {
            if let Some(target) = endpoint_target(ep, family, target_port) {
                entries.push((target, entries.len(), ep));
            }
        }
    }
    // RC16FC-07-R10-2: upstream `addEndpoints` (endpointslicecache.go:
    // 235-249) keeps ONE entry per `ip:port` before anything is
    // categorized: the first seen, replaced by any later non-terminating
    // one (pod IP reuse, or an endpoint moving between slices). Routing and
    // the serving set both come from that winner, so a superseded copy can
    // never route traffic or keep a flow.
    entries.sort_unstable_by_key(|&(target, seq, _)| (target, seq));
    for group in entries.chunk_by(|a, b| a.0 == b.0) {
        let Some(&(target, _, first)) = group.first() else {
            continue;
        };
        let winner = group
            .iter()
            .skip(1)
            .rfind(|(_, _, ep)| !ep.conditions.terminating.unwrap_or(false))
            .map_or(first, |&(_, _, ep)| ep);
        classify_endpoint(config, winner, target, &mut buckets);
    }

    let has_node_zone = config.node_zone.is_some();
    // Cluster-wide routing is always required. Reuse that sorted result
    // for each matching policy, and resolve the local bucket at most once.
    let cluster = select_policy_endpoints(TrafficPolicy::Cluster, has_node_zone, &mut buckets);
    let mut local = || select_policy_endpoints(TrafficPolicy::Local, has_node_zone, &mut buckets);
    let (internal, external) = match (internal_policy, external_policy) {
        (TrafficPolicy::Cluster, TrafficPolicy::Cluster) => (cluster.clone(), cluster.clone()),
        (TrafficPolicy::Cluster, TrafficPolicy::Local) => (cluster.clone(), local()),
        (TrafficPolicy::Local, TrafficPolicy::Cluster) => (local(), cluster.clone()),
        (TrafficPolicy::Local, TrafficPolicy::Local) => {
            let endpoints = local();
            (endpoints.clone(), endpoints)
        }
    };
    let local_ready_ips = collect_unique_local_ips(&buckets);
    // Already sorted and unique: one winner per target, in target order.
    let serving = std::mem::take(&mut buckets.serving);

    ResolvedEndpoints {
        internal,
        external,
        cluster,
        serving,
        local_ready_ips,
        app_protocol: buckets.app_protocol,
    }
}

/// The routing target of `ep` (its first address, kube-proxy's choice,
/// with `target_port`), if it has one in `family`.
fn endpoint_target(ep: &Endpoint, family: IpFamily, target_port: u16) -> Option<BackendEndpoint> {
    // Per discovery.k8s.io/v1 Endpoint: kube-proxy uses ONLY the first address of each
    // logical Endpoint entry (`endpoint.addresses.first()`).
    let raw_addr = ep.addresses.as_deref().and_then(<[String]>::first)?;
    let ip = raw_addr.trim().parse::<IpAddr>().ok()?;
    if IpFamily::of_ip(ip) != family || ip.is_unspecified() {
        return None;
    }
    Some(BackendEndpoint::new(ip, target_port))
}

/// Categorizes `ep`, the winning entry for `target`; called once per
/// target, in target order.
fn classify_endpoint(
    config: &ProxyConfig,
    ep: &Endpoint,
    target: BackendEndpoint,
    buckets: &mut EndpointBuckets,
) {
    let is_ready = ep.conditions.ready.unwrap_or(true);
    let is_terminating = ep.conditions.terminating.unwrap_or(false);
    // Per discovery.k8s.io/v1 EndpointConditions: omitted `serving` defaults to `true`
    // independent of `ready`.
    let is_serving = ep.conditions.serving.unwrap_or(true);
    if buckets.track_serving && is_serving {
        buckets.serving.push(target);
    }

    // RC16FC-07-R12 (audit2 R11-1): categorized as upstream kube-proxy
    // (Kubernetes v1.37.3 `pkg/proxy/topology.go:60-81,99-122`): a Ready
    // endpoint routes (`IsReady()`), whatever `serving` and `terminating`
    // say; a not-Ready one is a fallback only while Serving AND
    // Terminating (KEP-1669, used when no Ready endpoint exists). A
    // `publishNotReadyAddresses` replacement (Ready=true with any other
    // conditions) therefore keeps the route it won in duplicate
    // resolution. Serving-set membership (above) uses `IsServing()` alone.
    let is_primary = is_ready;
    let is_terminating_fallback = !is_ready && is_serving && is_terminating;
    if !is_primary && !is_terminating_fallback {
        return;
    }

    let is_local =
        !config.node_name.is_empty() && ep.node_name.as_deref() == Some(config.node_name.as_str());

    let (has_zone_hints, matches_local_zone) =
        match (config.node_zone.as_deref(), ep.hints.as_deref()) {
            (Some(local_zone), Some(hints)) if !hints.for_zones.is_empty() => {
                (true, hints.for_zones.iter().any(|fz| fz.name == local_zone))
            }
            _ => (false, false),
        };

    if is_primary {
        buckets.primary_all.push(target);
        if is_local {
            buckets.primary_local.push(target);
        }
        if !has_zone_hints {
            buckets.all_primary_have_zone_hints = false;
        } else if matches_local_zone {
            buckets.primary_zone_hinted.push(target);
        }
    } else {
        buckets.terminating_all.push(target);
        if is_local {
            buckets.terminating_local.push(target);
        }
    }
}

/// Returns the sorted, deduplicated endpoints `policy` routes to.
///
/// Deduplicate before copying so duplicate entries across slices do
/// not increase the capacity retained by the resulting service rules.
fn select_policy_endpoints(
    policy: TrafficPolicy,
    has_node_zone: bool,
    buckets: &mut EndpointBuckets,
) -> Vec<BackendEndpoint> {
    let chosen = match policy {
        TrafficPolicy::Local => {
            if !buckets.primary_local.is_empty() {
                &mut buckets.primary_local
            } else {
                &mut buckets.terminating_local
            }
        }
        TrafficPolicy::Cluster => {
            if !buckets.primary_all.is_empty() {
                // KEP-2433 safeguard: only apply Topology Aware Routing when every
                // ready endpoint carries zone hints and at least one matches this zone.
                if has_node_zone
                    && buckets.all_primary_have_zone_hints
                    && !buckets.primary_zone_hinted.is_empty()
                {
                    &mut buckets.primary_zone_hinted
                } else {
                    &mut buckets.primary_all
                }
            } else {
                &mut buckets.terminating_all
            }
        }
    };
    chosen.sort_unstable();
    chosen.dedup();
    chosen.clone()
}

fn collect_unique_local_ips(buckets: &EndpointBuckets) -> BTreeSet<IpAddr> {
    // `healthCheckNodePort` counts the distinct local Ready endpoint IPs, as upstream
    // (Kubernetes v1.37.3 `pkg/proxy/endpointschangetracker.go:270-298`
    // `getLocalReadyEndpointIPs`: `IsReady() && IsLocal()`, squashed by IP). A Ready
    // terminating endpoint counts (RC16FC-07-R12-2); a node with only not-Ready
    // (serving terminating) local endpoints reports none, so load balancers drain it.
    buckets.primary_local.iter().map(|ep| ep.ip).collect()
}

/// Strictly resolves the backend target port from an `EndpointSlice` for a `ServicePort`,
/// matching upstream `pkg/proxy/endpointslicecache.go`:
///
/// * If `slice.ports` is omitted or empty, returns `None` (never synthesizes a numeric port).
/// * Matches strictly by `(EndpointPort.name == ServicePort.name, protocol)` where omitted
///   `EndpointPort.name` normalizes to `""` (unnamed single-port match when `ServicePort.name`
///   is empty).
/// * Never falls back to an unrelated `EndpointPort` by `targetPort` name or numeric port.
fn resolve_slice_port(
    sp: &ServicePort,
    protocol: Protocol,
    slice: &EndpointSlice,
) -> Option<(u16, Option<String>)> {
    let ep_ports = slice.ports.as_deref().filter(|p| !p.is_empty())?;
    find_ep_port_by_name(ep_ports, &sp.name, protocol)
}

fn find_ep_port_by_name(
    ep_ports: &[EndpointPort],
    want_name: &str,
    protocol: Protocol,
) -> Option<(u16, Option<String>)> {
    for ep in ep_ports {
        if !ep_port_protocol_matches(ep, protocol) {
            continue;
        }
        let ep_name = ep.name.as_deref().unwrap_or("");
        if ep_name == want_name {
            let port = ep.port.and_then(|p| validate_port(p).ok())?;
            return Some((port, ep.app_protocol.clone().filter(|s| !s.is_empty())));
        }
    }
    None
}

fn ep_port_protocol_matches(ep: &EndpointPort, want: Protocol) -> bool {
    let proto_str = ep.protocol.as_deref().unwrap_or("TCP");
    Protocol::parse(proto_str) == Some(want)
}

/// Deterministically rebuilds `dispatch_v4`, `dispatch_v6`, `hairpin_v4`, and
/// `hairpin_v6` from `state.services`.
pub(crate) fn rebuild_derived_tables(state: &mut ProxyState) {
    state.dispatch_v4.clear();
    state.dispatch_v6.clear();
    state.hairpin_v4.clear();
    state.hairpin_v6.clear();

    for (id, rule) in &state.services {
        let dispatch = match id.family {
            IpFamily::V4 => &mut state.dispatch_v4,
            IpFamily::V6 => &mut state.dispatch_v6,
        };

        // 1. ClusterIP VIP (Internal traffic class).
        dispatch
            .entry(DispatchKey::Vip {
                ip: rule.cluster_ip,
                protocol: id.protocol,
                port: id.port,
            })
            .or_insert_with(|| DispatchTarget {
                service: id.clone(),
                traffic_class: TrafficClass::Internal,
                masquerade: rule.should_masquerade(TrafficClass::Internal),
                source_ranges: Vec::new(),
            });

        // 2. LoadBalancer ingress VIPs (External traffic class + optional source ranges).
        // Inserted BEFORE `externalIPs` so overlapping VIPs preserve `loadBalancerSourceRanges`!
        for &lb_ip in &rule.load_balancer_ips {
            dispatch
                .entry(DispatchKey::Vip {
                    ip: lb_ip,
                    protocol: id.protocol,
                    port: id.port,
                })
                .or_insert_with(|| DispatchTarget {
                    service: id.clone(),
                    traffic_class: TrafficClass::External,
                    masquerade: rule.should_masquerade(TrafficClass::External),
                    source_ranges: rule.load_balancer_source_ranges.clone(),
                });
        }

        // 3. ExternalIPs (External traffic class).
        for &ext_ip in &rule.external_ips {
            dispatch
                .entry(DispatchKey::Vip {
                    ip: ext_ip,
                    protocol: id.protocol,
                    port: id.port,
                })
                .or_insert_with(|| DispatchTarget {
                    service: id.clone(),
                    traffic_class: TrafficClass::External,
                    masquerade: rule.should_masquerade(TrafficClass::External),
                    source_ranges: Vec::new(),
                });
        }

        // 4. NodePort (External traffic class).
        if let Some(node_port) = rule.node_port {
            dispatch
                .entry(DispatchKey::NodePort {
                    family: id.family,
                    protocol: id.protocol,
                    port: node_port,
                })
                .or_insert_with(|| DispatchTarget {
                    service: id.clone(),
                    traffic_class: TrafficClass::External,
                    masquerade: rule.should_masquerade(TrafficClass::External),
                    source_ranges: Vec::new(),
                });
        }

        rule.collect_hairpin_v4(&mut state.hairpin_v4);
        rule.collect_hairpin_v6(&mut state.hairpin_v6);
    }
}
