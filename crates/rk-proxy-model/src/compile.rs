//! Pure deterministic compiler transforming Kubernetes `v1/Service` and
//! `discovery.k8s.io/v1/EndpointSlice` snapshots into [`ProxyState`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rk_api_core::{Service, ServicePort};
use rk_api_discovery::{Endpoint, EndpointPort, EndpointSlice};

use crate::config::{IpCidr, ProxyConfig, validate_port};
use crate::diff::{DispatchChange, ProxyDiff, service_update};
use crate::types::{
    BackendEndpoint, DEFAULT_CLIENT_IP_TIMEOUT_SECONDS, DispatchKey, DispatchTarget, IpFamily,
    MAX_CLIENT_IP_TIMEOUT_SECONDS, Protocol, ProxyState, ServicePortId, ServicePortRule,
    SessionAffinity, TrafficClass, TrafficPolicy,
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

/// Input snapshot for a single dirty `(namespace, service_name)` key during
/// incremental [`ProxyState::apply_dirty_services`] compilation.
#[derive(Copy, Clone, Debug)]
pub struct DirtyServiceInput<'a> {
    /// Service namespace.
    pub namespace: &'a str,
    /// Service name.
    pub name: &'a str,
    /// Current `v1/Service` object, or `None` if deleted.
    pub service: Option<&'a Service>,
    /// Current `discovery.k8s.io/v1/EndpointSlice` objects belonging to this service.
    pub slices: &'a [&'a EndpointSlice],
}

/// Compact `O(Δ)` undo patch capturing the exact pre-update entries overwritten by
/// [`ProxyState::apply_dirty_services`], allowing instant rollback if a downstream
/// dataplane commit fails without cloning the entire [`ProxyState`].
#[derive(Clone, Debug, Default)]
pub struct ProxyStateUndo {
    prev_services: Vec<(ServicePortId, Option<ServicePortRule>)>,
    prev_dispatch_v4: Vec<(DispatchKey, Option<DispatchTarget>)>,
    prev_dispatch_v6: Vec<(DispatchKey, Option<DispatchTarget>)>,
    hairpin_v4_added: Vec<Ipv4Addr>,
    hairpin_v4_removed: Vec<Ipv4Addr>,
    hairpin_v6_added: Vec<Ipv6Addr>,
    hairpin_v6_removed: Vec<Ipv6Addr>,
}

impl ProxyStateUndo {
    /// Reverts `state` back to the exact pre-update snapshot in `O(Δ)` time.
    pub fn rollback(self, state: &mut ProxyState) {
        for (id, prev) in self.prev_services {
            match prev {
                Some(rule) => {
                    state.services.insert(id, rule);
                }
                None => {
                    state.services.remove(&id);
                }
            }
        }
        for (key, prev) in self.prev_dispatch_v4 {
            match prev {
                Some(target) => {
                    state.dispatch_v4.insert(key, target);
                }
                None => {
                    state.dispatch_v4.remove(&key);
                }
            }
        }
        for (key, prev) in self.prev_dispatch_v6 {
            match prev {
                Some(target) => {
                    state.dispatch_v6.insert(key, target);
                }
                None => {
                    state.dispatch_v6.remove(&key);
                }
            }
        }
        for ip in self.hairpin_v4_added {
            state.hairpin_v4.remove(&ip);
        }
        for ip in self.hairpin_v4_removed {
            state.hairpin_v4.insert(ip);
        }
        for ip in self.hairpin_v6_added {
            state.hairpin_v6.remove(&ip);
        }
        for ip in self.hairpin_v6_removed {
            state.hairpin_v6.insert(ip);
        }
    }
}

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

        // Sort services by `(namespace, name)` so any VIP/NodePort conflict resolves
        // deterministically independent of input order.
        let mut sorted_svcs: Vec<&Service> = services.into_iter().collect();
        sorted_svcs.sort_by(|a, b| {
            (a.metadata.namespace.as_str(), a.metadata.name.as_str())
                .cmp(&(b.metadata.namespace.as_str(), b.metadata.name.as_str()))
        });

        let mut state = Self::empty(config.clone());

        for svc in sorted_svcs {
            compile_service_into(config, svc, &slice_index, &mut state.services);
        }

        // Populate canonical dispatch maps and hairpin sets from sorted `state.services`.
        rebuild_derived_tables(&mut state);
        state
    }

    /// Incrementally recompiles ONLY the dirty `(namespace, service_name)` keys
    /// listed in `updates`, mutating `self` in place and returning both the exact
    /// [`ProxyDiff`] and a compact `O(Δ)` [`ProxyStateUndo`] rollback patch.
    ///
    /// Produces bit-for-bit identical [`ProxyState`] and [`ProxyDiff`] output to
    /// rebuilding the entire cluster via [`Self::from_snapshot_refs`] and calling
    /// [`crate::diff`], including VIP/NodePort conflict resolution and shared
    /// hairpin backend IP reference tracking.
    #[allow(clippy::too_many_lines)]
    pub fn apply_dirty_services(
        &mut self,
        updates: &[DirtyServiceInput<'_>],
    ) -> (ProxyDiff, ProxyStateUndo) {
        if updates.is_empty() {
            return (ProxyDiff::default(), ProxyStateUndo::default());
        }

        // Deduplicate and order dirty `(namespace, name)` keys canonically.
        let mut unique_updates: BTreeMap<(&str, &str), &DirtyServiceInput<'_>> = BTreeMap::new();
        for upd in updates {
            unique_updates.insert((upd.namespace, upd.name), upd);
        }

        let mut old_dirty_rules: BTreeMap<ServicePortId, ServicePortRule> = BTreeMap::new();
        let mut new_dirty_rules: BTreeMap<ServicePortId, ServicePortRule> = BTreeMap::new();

        for (&(ns, name), upd) in &unique_updates {
            // Remove existing rules for `(ns, name)` via O(log N + ports) range scan.
            let lower = ServicePortId {
                namespace: Arc::from(ns),
                name: Arc::from(name),
                port_name: Arc::from(""),
                protocol: Protocol::Tcp,
                port: 0,
                family: IpFamily::V4,
            };
            let existing_ids: Vec<ServicePortId> = self
                .services
                .range(lower..)
                .take_while(|(id, _)| id.namespace.as_ref() == ns && id.name.as_ref() == name)
                .map(|(id, _)| id.clone())
                .collect();
            for id in existing_ids {
                if let Some(old_rule) = self.services.remove(&id) {
                    old_dirty_rules.insert(id, old_rule);
                }
            }

            if let Some(svc) = upd.service {
                if svc.metadata.namespace == ns && svc.metadata.name == name {
                    let local_slices = build_slice_index(upd.slices.iter().copied());
                    compile_service_into(&self.config, svc, &local_slices, &mut new_dirty_rules);
                }
            }
        }

        let mut diff = ProxyDiff::default();
        let mut undo = ProxyStateUndo::default();
        let mut changed_old_rules: Vec<ServicePortRule> = Vec::new();
        let mut changed_new_rules: Vec<ServicePortRule> = Vec::new();
        let mut dirty_changed_ids: BTreeSet<ServicePortId> = BTreeSet::new();

        // Ordered merge-join over `old_dirty_rules` and `new_dirty_rules` mirrors `diff::diff`.
        let mut old_iter = old_dirty_rules.into_iter();
        let mut new_iter = new_dirty_rules.into_iter();
        let mut old_next = old_iter.next();
        let mut new_next = new_iter.next();
        loop {
            match (old_next, new_next) {
                (Some((old_id, old_rule)), Some((new_id, new_rule))) => match old_id.cmp(&new_id) {
                    core::cmp::Ordering::Less => {
                        diff.deleted_services.push(old_id.clone());
                        dirty_changed_ids.insert(old_id.clone());
                        undo.prev_services.push((old_id, Some(old_rule.clone())));
                        changed_old_rules.push(old_rule);
                        old_next = old_iter.next();
                        new_next = Some((new_id, new_rule));
                    }
                    core::cmp::Ordering::Greater => {
                        diff.added_services.push(new_rule.clone());
                        dirty_changed_ids.insert(new_id.clone());
                        undo.prev_services.push((new_id.clone(), None));
                        changed_new_rules.push(new_rule.clone());
                        self.services.insert(new_id, new_rule);
                        old_next = Some((old_id, old_rule));
                        new_next = new_iter.next();
                    }
                    core::cmp::Ordering::Equal => {
                        if new_rule == old_rule {
                            // Unchanged rule: put back untouched without touching derived tables.
                            self.services.insert(old_id, old_rule);
                        } else {
                            diff.updated_services
                                .push(service_update(&old_id, &old_rule, &new_rule));
                            dirty_changed_ids.insert(old_id.clone());
                            undo.prev_services
                                .push((old_id.clone(), Some(old_rule.clone())));
                            changed_old_rules.push(old_rule);
                            changed_new_rules.push(new_rule.clone());
                            self.services.insert(new_id, new_rule);
                        }
                        old_next = old_iter.next();
                        new_next = new_iter.next();
                    }
                },
                (Some((old_id, old_rule)), None) => {
                    diff.deleted_services.push(old_id.clone());
                    dirty_changed_ids.insert(old_id.clone());
                    undo.prev_services.push((old_id, Some(old_rule.clone())));
                    changed_old_rules.push(old_rule);
                    old_next = old_iter.next();
                    new_next = None;
                }
                (None, Some((new_id, new_rule))) => {
                    diff.added_services.push(new_rule.clone());
                    dirty_changed_ids.insert(new_id.clone());
                    undo.prev_services.push((new_id.clone(), None));
                    changed_new_rules.push(new_rule.clone());
                    self.services.insert(new_id, new_rule);
                    old_next = None;
                    new_next = new_iter.next();
                }
                (None, None) => break,
            }
        }

        if changed_old_rules.is_empty() && changed_new_rules.is_empty() {
            return (diff, undo);
        }

        // Incremental dispatch map reconciliation (IPv4 then IPv6) preserving exact conflict order.
        update_dispatch_family_incremental(
            IpFamily::V4,
            &self.services,
            &changed_old_rules,
            &changed_new_rules,
            &dirty_changed_ids,
            &mut self.dispatch_v4,
            &mut diff.dispatch_changes,
            &mut undo.prev_dispatch_v4,
        );
        update_dispatch_family_incremental(
            IpFamily::V6,
            &self.services,
            &changed_old_rules,
            &changed_new_rules,
            &dirty_changed_ids,
            &mut self.dispatch_v6,
            &mut diff.dispatch_changes,
            &mut undo.prev_dispatch_v6,
        );

        // Incremental hairpin IP set reconciliation.
        update_hairpin_incremental(
            &self.services,
            &changed_old_rules,
            &changed_new_rules,
            &mut self.hairpin_v4,
            &mut self.hairpin_v6,
            &mut diff,
            &mut undo,
        );

        (diff, undo)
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

fn compile_service_into(
    config: &ProxyConfig,
    svc: &Service,
    slice_index: &SliceIndex<'_>,
    out_services: &mut BTreeMap<ServicePortId, ServicePortRule>,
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

    let svc_namespace: Arc<str> = Arc::from(svc.metadata.namespace.as_str());
    let svc_name: Arc<str> = Arc::from(svc.metadata.name.as_str());
    let populate_local_ready_ips = health_check_node_port.is_some();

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
        let mut service_local_ready_ips: BTreeSet<IpAddr> = BTreeSet::new();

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
                populate_local_ready_ips,
                &mut service_local_ready_ips,
            );

            let id = ServicePortId {
                namespace: Arc::clone(&svc_namespace),
                name: Arc::clone(&svc_name),
                port_name: Arc::from(sp.name.as_str()),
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
                local_ready_ips: resolved.local_ready_ips,
                local_endpoint_count: 0,
            });
        }

        let service_local_count = service_local_ready_ips.len();
        for mut rule in family_rules {
            rule.local_endpoint_count = service_local_count;
            let id = rule.id.clone();
            out_services.insert(id, rule);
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
    internal: Arc<[BackendEndpoint]>,
    external: Arc<[BackendEndpoint]>,
    cluster: Arc<[BackendEndpoint]>,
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
            app_protocol: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_endpoints(
    config: &ProxyConfig,
    sp: &ServicePort,
    protocol: Protocol,
    family: IpFamily,
    internal_policy: TrafficPolicy,
    external_policy: TrafficPolicy,
    slices: &[&EndpointSlice],
    populate_local_ready_ips: bool,
    service_local_ready_ips: &mut BTreeSet<IpAddr>,
) -> ResolvedEndpoints {
    let mut buckets = EndpointBuckets::new();

    for slice in slices {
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
            classify_endpoint(config, ep, family, target_port, &mut buckets);
        }
    }

    // Collect distinct ready (non-terminating) local endpoint IPs BEFORE moving buckets.
    // KEP-1669: `healthCheckNodePort` counts ONLY distinct ready (non-terminating) local
    // endpoint target IPs so external load balancers drain traffic away from terminating pods.
    service_local_ready_ips.extend(buckets.primary_local.iter().map(|ep| ep.ip));
    let local_ready_ips = if populate_local_ready_ips {
        buckets.primary_local.iter().map(|ep| ep.ip).collect()
    } else {
        BTreeSet::new()
    };

    let has_node_zone = config.node_zone.is_some();
    let cluster: Arc<[BackendEndpoint]> =
        take_policy_endpoints(TrafficPolicy::Cluster, has_node_zone, &mut buckets).into();

    let local: Option<Arc<[BackendEndpoint]>> = if internal_policy == TrafficPolicy::Local
        || external_policy == TrafficPolicy::Local
    {
        let local_vec = take_policy_endpoints(TrafficPolicy::Local, has_node_zone, &mut buckets);
        if local_vec.as_slice() == &*cluster {
            Some(Arc::clone(&cluster))
        } else {
            Some(local_vec.into())
        }
    } else {
        None
    };

    let internal = match internal_policy {
        TrafficPolicy::Cluster => Arc::clone(&cluster),
        TrafficPolicy::Local => match &local {
            Some(eps) => Arc::clone(eps),
            None => Arc::clone(&cluster),
        },
    };
    let external = match external_policy {
        TrafficPolicy::Cluster => Arc::clone(&cluster),
        TrafficPolicy::Local => match local {
            Some(eps) => eps,
            None => Arc::clone(&cluster),
        },
    };

    ResolvedEndpoints {
        internal,
        external,
        cluster,
        local_ready_ips,
        app_protocol: buckets.app_protocol,
    }
}

fn classify_endpoint(
    config: &ProxyConfig,
    ep: &Endpoint,
    family: IpFamily,
    target_port: u16,
    buckets: &mut EndpointBuckets,
) {
    let is_ready = ep.conditions.ready.unwrap_or(true);
    let is_terminating = ep.conditions.terminating.unwrap_or(false);
    // Per discovery.k8s.io/v1 EndpointConditions: omitted `serving` defaults to `true`
    // independent of `ready`.
    let is_serving = ep.conditions.serving.unwrap_or(true);

    // KEP-1669: non-serving endpoints MUST NEVER receive traffic.
    if !is_serving {
        return;
    }

    let is_primary = is_ready && !is_terminating;
    let is_terminating_fallback = is_serving && is_terminating;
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

    // Per discovery.k8s.io/v1 Endpoint: kube-proxy uses ONLY the first address of each
    // logical Endpoint entry (`endpoint.addresses.first()`).
    let Some(raw_addr) = ep.addresses.as_deref().and_then(<[String]>::first) else {
        return;
    };
    let Ok(ip) = raw_addr.trim().parse::<IpAddr>() else {
        return;
    };
    if IpFamily::of_ip(ip) != family || ip.is_unspecified() {
        return;
    }
    let target = BackendEndpoint::new(ip, target_port);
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

/// Takes, sorts, and deduplicates the endpoint bucket selected by `policy`.
///
/// `TrafficPolicy::Cluster` and `TrafficPolicy::Local` choose disjoint buckets
/// (`primary_all`/`primary_zone_hinted`/`terminating_all` vs `primary_local`/`terminating_local`),
/// so each needed policy moves its bucket out once and shares the resulting
/// `Arc<[BackendEndpoint]>` across matching traffic classes.
fn take_policy_endpoints(
    policy: TrafficPolicy,
    has_node_zone: bool,
    buckets: &mut EndpointBuckets,
) -> Vec<BackendEndpoint> {
    let chosen = match policy {
        TrafficPolicy::Local => {
            if !buckets.primary_local.is_empty() {
                core::mem::take(&mut buckets.primary_local)
            } else {
                core::mem::take(&mut buckets.terminating_local)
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
                    core::mem::take(&mut buckets.primary_zone_hinted)
                } else {
                    core::mem::take(&mut buckets.primary_all)
                }
            } else {
                core::mem::take(&mut buckets.terminating_all)
            }
        }
    };
    let mut chosen = chosen;
    chosen.sort_unstable();
    chosen.dedup();
    chosen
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

/// Visits every `(DispatchKey, DispatchTarget)` emitted by `(id, rule)` in exact
/// [`rebuild_derived_tables`] precedence order:
/// 1. `ClusterIP`, 2. `LoadBalancer` ingress IPs, 3. `externalIPs`, 4. `NodePort`.
fn for_each_rule_dispatch(
    id: &ServicePortId,
    rule: &ServicePortRule,
    emit: &mut dyn FnMut(DispatchKey, DispatchTarget),
) {
    // 1. ClusterIP VIP (Internal traffic class).
    emit(
        DispatchKey::Vip {
            ip: rule.cluster_ip,
            protocol: id.protocol,
            port: id.port,
        },
        DispatchTarget {
            service: id.clone(),
            traffic_class: TrafficClass::Internal,
            masquerade: rule.should_masquerade(TrafficClass::Internal),
            source_ranges: Vec::new(),
        },
    );

    // 2. LoadBalancer ingress VIPs (External traffic class + optional source ranges).
    // Inserted BEFORE `externalIPs` so overlapping VIPs preserve `loadBalancerSourceRanges`!
    for &lb_ip in &rule.load_balancer_ips {
        emit(
            DispatchKey::Vip {
                ip: lb_ip,
                protocol: id.protocol,
                port: id.port,
            },
            DispatchTarget {
                service: id.clone(),
                traffic_class: TrafficClass::External,
                masquerade: rule.should_masquerade(TrafficClass::External),
                source_ranges: rule.load_balancer_source_ranges.clone(),
            },
        );
    }

    // 3. ExternalIPs (External traffic class).
    for &ext_ip in &rule.external_ips {
        emit(
            DispatchKey::Vip {
                ip: ext_ip,
                protocol: id.protocol,
                port: id.port,
            },
            DispatchTarget {
                service: id.clone(),
                traffic_class: TrafficClass::External,
                masquerade: rule.should_masquerade(TrafficClass::External),
                source_ranges: Vec::new(),
            },
        );
    }

    // 4. NodePort (External traffic class).
    if let Some(node_port) = rule.node_port {
        emit(
            DispatchKey::NodePort {
                family: id.family,
                protocol: id.protocol,
                port: node_port,
            },
            DispatchTarget {
                service: id.clone(),
                traffic_class: TrafficClass::External,
                masquerade: rule.should_masquerade(TrafficClass::External),
                source_ranges: Vec::new(),
            },
        );
    }
}

/// Visits every [`DispatchKey`] emitted by `(id, rule)` without allocating [`DispatchTarget`]s.
fn for_each_rule_dispatch_key(
    id: &ServicePortId,
    rule: &ServicePortRule,
    mut visit: impl FnMut(DispatchKey),
) {
    visit(DispatchKey::Vip {
        ip: rule.cluster_ip,
        protocol: id.protocol,
        port: id.port,
    });
    for &lb_ip in &rule.load_balancer_ips {
        visit(DispatchKey::Vip {
            ip: lb_ip,
            protocol: id.protocol,
            port: id.port,
        });
    }
    for &ext_ip in &rule.external_ips {
        visit(DispatchKey::Vip {
            ip: ext_ip,
            protocol: id.protocol,
            port: id.port,
        });
    }
    if let Some(node_port) = rule.node_port {
        visit(DispatchKey::NodePort {
            family: id.family,
            protocol: id.protocol,
            port: node_port,
        });
    }
}

/// Reconciles one IP family's dispatch map incrementally for `changed_old_rules` ->
/// `changed_new_rules`, guaranteeing bit-for-bit equivalence with [`rebuild_derived_tables`].
#[allow(clippy::too_many_arguments)]
fn update_dispatch_family_incremental(
    family: IpFamily,
    all_services: &BTreeMap<ServicePortId, ServicePortRule>,
    changed_old_rules: &[ServicePortRule],
    changed_new_rules: &[ServicePortRule],
    dirty_changed_ids: &BTreeSet<ServicePortId>,
    dispatch: &mut BTreeMap<DispatchKey, DispatchTarget>,
    changes_out: &mut Vec<DispatchChange>,
    undo_out: &mut Vec<(DispatchKey, Option<DispatchTarget>)>,
) {
    let mut dirty_new: BTreeMap<DispatchKey, DispatchTarget> = BTreeMap::new();
    let mut candidates: BTreeSet<DispatchKey> = BTreeSet::new();

    for rule in changed_new_rules {
        if rule.id.family != family {
            continue;
        }
        for_each_rule_dispatch(&rule.id, rule, &mut |key, target| {
            candidates.insert(key);
            dirty_new.entry(key).or_insert(target);
        });
    }
    for rule in changed_old_rules {
        if rule.id.family != family {
            continue;
        }
        for_each_rule_dispatch_key(&rule.id, rule, |key| {
            candidates.insert(key);
        });
    }

    if candidates.is_empty() {
        return;
    }

    let mut old_snapshot: BTreeMap<DispatchKey, Option<DispatchTarget>> = BTreeMap::new();
    let mut released_keys: BTreeSet<DispatchKey> = BTreeSet::new();

    for &key in &candidates {
        let cur_opt = dispatch.get(&key).cloned();
        let d_new = dirty_new.remove(&key);
        match (&cur_opt, d_new) {
            (None, Some(new_target)) => {
                dispatch.insert(key, new_target);
            }
            (None, None) => {}
            (Some(cur), Some(new_target)) => {
                if !dirty_changed_ids.contains(&cur.service) {
                    if new_target.service < cur.service {
                        dispatch.insert(key, new_target);
                    }
                } else if new_target.service <= cur.service {
                    dispatch.insert(key, new_target);
                } else {
                    dispatch.remove(&key);
                    released_keys.insert(key);
                }
            }
            (Some(cur), None) => {
                if dirty_changed_ids.contains(&cur.service) {
                    dispatch.remove(&key);
                    released_keys.insert(key);
                }
            }
        }
        old_snapshot.insert(key, cur_opt);
    }

    // Only when a previously winning dirty rule released a key (or its ServicePortId
    // increased), scan `all_services` in canonical ascending `ServicePortId` order to
    // promote any shadowed fallback owner.
    if !released_keys.is_empty() {
        for (id, rule) in all_services {
            if id.family != family {
                continue;
            }
            let mut matched_any = false;
            for_each_rule_dispatch_key(id, rule, |k| {
                if released_keys.contains(&k) {
                    matched_any = true;
                }
            });
            if !matched_any {
                continue;
            }
            for_each_rule_dispatch(id, rule, &mut |k, target| {
                if released_keys.remove(&k) {
                    dispatch.entry(k).or_insert(target);
                }
            });
            if released_keys.is_empty() {
                break;
            }
        }
    }

    // Emit Removes then Upserts in ascending `DispatchKey` order (identical to `diff_dispatch_map`).
    for (&key, old_opt) in &old_snapshot {
        if old_opt.is_some() && !dispatch.contains_key(&key) {
            changes_out.push(DispatchChange::Remove { key });
            undo_out.push((key, old_opt.clone()));
        }
    }
    for (&key, old_opt) in &old_snapshot {
        if let Some(new_target) = dispatch.get(&key) {
            if old_opt.as_ref() != Some(new_target) {
                changes_out.push(DispatchChange::Upsert {
                    key,
                    target: new_target.clone(),
                });
                undo_out.push((key, old_opt.clone()));
            }
        }
    }
}

fn rule_contains_hairpin_candidates(
    rule: &ServicePortRule,
    rem_v4: &mut BTreeSet<Ipv4Addr>,
    rem_v6: &mut BTreeSet<Ipv6Addr>,
) {
    let mut scan = |eps: &[BackendEndpoint]| {
        for ep in eps {
            match ep.ip {
                IpAddr::V4(v4) if !rem_v4.is_empty() => {
                    rem_v4.remove(&v4);
                }
                IpAddr::V6(v6) if !rem_v6.is_empty() => {
                    rem_v6.remove(&v6);
                }
                _ => {}
            }
        }
    };
    scan(&rule.cluster_endpoints);
    if !Arc::ptr_eq(&rule.internal_endpoints, &rule.cluster_endpoints) {
        scan(&rule.internal_endpoints);
    }
    if !Arc::ptr_eq(&rule.external_endpoints, &rule.cluster_endpoints)
        && !Arc::ptr_eq(&rule.external_endpoints, &rule.internal_endpoints)
    {
        scan(&rule.external_endpoints);
    }
}

fn update_hairpin_incremental(
    all_services: &BTreeMap<ServicePortId, ServicePortRule>,
    changed_old_rules: &[ServicePortRule],
    changed_new_rules: &[ServicePortRule],
    hairpin_v4: &mut BTreeSet<Ipv4Addr>,
    hairpin_v6: &mut BTreeSet<Ipv6Addr>,
    diff: &mut ProxyDiff,
    undo: &mut ProxyStateUndo,
) {
    let mut old_v4 = BTreeSet::new();
    let mut old_v6 = BTreeSet::new();
    for rule in changed_old_rules {
        rule.collect_hairpin_v4(&mut old_v4);
        rule.collect_hairpin_v6(&mut old_v6);
    }

    let mut new_v4 = BTreeSet::new();
    let mut new_v6 = BTreeSet::new();
    for rule in changed_new_rules {
        rule.collect_hairpin_v4(&mut new_v4);
        rule.collect_hairpin_v6(&mut new_v6);
    }

    for &ip in new_v4.difference(&old_v4) {
        if hairpin_v4.insert(ip) {
            diff.hairpin_v4_added.push(ip);
            undo.hairpin_v4_added.push(ip);
        }
    }
    for &ip in new_v6.difference(&old_v6) {
        if hairpin_v6.insert(ip) {
            diff.hairpin_v6_added.push(ip);
            undo.hairpin_v6_added.push(ip);
        }
    }

    let mut rem_v4: BTreeSet<Ipv4Addr> = old_v4.difference(&new_v4).copied().collect();
    let mut rem_v6: BTreeSet<Ipv6Addr> = old_v6.difference(&new_v6).copied().collect();

    if !rem_v4.is_empty() || !rem_v6.is_empty() {
        for rule in all_services.values() {
            rule_contains_hairpin_candidates(rule, &mut rem_v4, &mut rem_v6);
            if rem_v4.is_empty() && rem_v6.is_empty() {
                break;
            }
        }
        for ip in rem_v4 {
            if hairpin_v4.remove(&ip) {
                diff.hairpin_v4_removed.push(ip);
                undo.hairpin_v4_removed.push(ip);
            }
        }
        for ip in rem_v6 {
            if hairpin_v6.remove(&ip) {
                diff.hairpin_v6_removed.push(ip);
                undo.hairpin_v6_removed.push(ip);
            }
        }
    }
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
        for_each_rule_dispatch(id, rule, &mut |key, target| {
            dispatch.entry(key).or_insert(target);
        });

        rule.collect_hairpin_v4(&mut state.hairpin_v4);
        rule.collect_hairpin_v6(&mut state.hairpin_v6);
    }
}
