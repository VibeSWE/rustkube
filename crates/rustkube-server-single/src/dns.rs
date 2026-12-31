//! Optional in-process cluster DNS server powered by [`rk_dns_wire`] (ADR-023).
//!
//! When [`DnsMode::InProcess`] is selected (`--dns-mode in-process`), the
//! server runs the zero-alloc `rk-dns-wire` UDP/TCP server directly inside
//! `rustkube-server-single`, fed by the **shared** `v1/Service` informer (the
//! exact same informer injected into `Kubelet`) and a `discovery.k8s.io/v1`
//! `EndpointSlice` informer. The default remains [`DnsMode::CoreDns`] so
//! existing deployments and conformance suites expecting `kube-system/coredns`
//! keep unchanged behavior.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rk_api_core::Service;
use rk_api_discovery::EndpointSlice;
use rk_controller_manager::resource::Kube;
use rk_dns_wire::{
    CatalogBuilder, CatalogConfig, DnsCatalog, EndpointRecord, PortProtocol, ServiceKind,
    ServicePort, ServiceRecord,
};
use rk_kubelet::api::ServiceObj;

use crate::error::{ServerError, err_config, err_server};

#[cfg(unix)]
use rk_dns_wire::{CatalogHandle, DnsServer, DnsServerConfig, ServerStats};
#[cfg(unix)]
use rk_informer::{OverflowPolicy, SharedIndexInformer, ShutdownSignal, SubscriptionConfig};
#[cfg(unix)]
use tokio::task::JoinHandle;

/// Typed `EndpointSlice` informer object shared by the in-process DNS syncer.
pub type EndpointSliceObj = Kube<EndpointSlice>;

/// Standard label linking an `EndpointSlice` to its parent `Service`.
const LABEL_SERVICE_NAME: &str = "kubernetes.io/service-name";

/// Cluster DNS serving mode (`--dns-mode`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsMode {
    /// Deploy the stock `kube-system/coredns` add-on pod (default).
    #[default]
    CoreDns,
    /// Serve cluster DNS in-process via `rk-dns-wire`, fed by shared
    /// `Service` and `EndpointSlice` informers (no CoreDNS pod deployed).
    InProcess,
}

impl DnsMode {
    /// Parses `--dns-mode` (`coredns` or `in-process`).
    ///
    /// # Errors
    /// [`ServerError`] on an unrecognized mode string.
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "coredns" => Ok(Self::CoreDns),
            "in-process" | "inprocess" => Ok(Self::InProcess),
            other => Err(err_config(format!(
                "invalid --dns-mode {other:?}: expected \"coredns\" or \"in-process\""
            ))),
        }
    }

    /// Canonical CLI name of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoreDns => "coredns",
            Self::InProcess => "in-process",
        }
    }
}

fn map_protocol(proto: &str) -> PortProtocol {
    if proto.eq_ignore_ascii_case("udp") {
        PortProtocol::Udp
    } else if proto.eq_ignore_ascii_case("sctp") {
        PortProtocol::Sctp
    } else {
        PortProtocol::Tcp
    }
}

fn map_service_ports(svc: &Service) -> Vec<ServicePort> {
    let mut out = Vec::with_capacity(svc.spec.ports.len());
    for p in &svc.spec.ports {
        if let Ok(port) = u16::try_from(p.port) {
            if port > 0 {
                out.push(ServicePort::new(
                    p.name.as_str(),
                    map_protocol(&p.protocol),
                    port,
                ));
            }
        }
    }
    out
}

fn map_slice_ports(slice: &EndpointSlice) -> Vec<ServicePort> {
    let Some(ports) = slice.ports.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(ports.len());
    for p in ports {
        let Some(raw_port) = p.port else {
            continue;
        };
        if let Ok(port) = u16::try_from(raw_port) {
            if port > 0 {
                let name = p.name.as_deref().unwrap_or("");
                let proto = p.protocol.as_deref().unwrap_or("TCP");
                out.push(ServicePort::new(name, map_protocol(proto), port));
            }
        }
    }
    out
}

fn collect_cluster_ips(svc: &Service) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for raw in &svc.spec.cluster_ips {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    if ips.is_empty() && !svc.spec.cluster_ip.is_empty() && svc.spec.cluster_ip != "None" {
        if let Ok(ip) = svc.spec.cluster_ip.parse::<IpAddr>() {
            ips.push(ip);
        }
    }
    ips
}

/// Validates that `name` can be encoded as a DNS wire domain name (total
/// length `<= 253` bytes, each dot-separated label `1..=63` ASCII bytes).
fn is_valid_wire_name(name: &str) -> bool {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.is_ascii() {
        return false;
    }
    trimmed
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

/// Validates a single DNS label (`1..=63` ASCII bytes, no dots).
fn is_valid_wire_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 63 && label.is_ascii() && !label.contains('.')
}

/// Collects local host interface IPv4 and IPv6 addresses on Linux so wildcard
/// `:53` listeners never forward recursively to secondary local interfaces.
#[cfg(unix)]
fn local_host_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(fib) = std::fs::read_to_string("/proc/net/fib_trie") {
            let mut prev_ip: Option<std::net::Ipv4Addr> = None;
            for line in fib.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("/32 host LOCAL") {
                    if let Some(v4) = prev_ip.take() {
                        let ip = IpAddr::V4(v4);
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                } else {
                    prev_ip = trimmed
                        .trim_start_matches(|c: char| !c.is_ascii_digit())
                        .parse::<std::net::Ipv4Addr>()
                        .ok();
                }
            }
        }
        if let Ok(if_inet6) = std::fs::read_to_string("/proc/net/if_inet6") {
            for line in if_inet6.lines() {
                let Some(hex) = line.split_whitespace().next() else {
                    continue;
                };
                if hex.len() != 32 {
                    continue;
                }
                if let Ok(raw) = u128::from_str_radix(hex, 16) {
                    let ip = IpAddr::V6(std::net::Ipv6Addr::from(raw));
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    ips
}

#[cfg(unix)]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Parses upstream DNS resolver addresses from `resolv_conf` (or
/// `/etc/resolv.conf`), excluding unspecified addresses and any local address
/// that would recurse back onto `bind_addr` (while keeping remote external
/// resolvers when binding wildcard `0.0.0.0:53` / `[::]:53`).
#[cfg(unix)]
fn load_upstream_resolvers(
    resolv_conf: Option<&std::path::Path>,
    bind_addr: SocketAddr,
    node_ip: IpAddr,
) -> Vec<SocketAddr> {
    let path = resolv_conf.unwrap_or_else(|| std::path::Path::new("/etc/resolv.conf"));
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let bind_ip = canonical_ip(bind_addr.ip());
    let node_ip = canonical_ip(node_ip);
    let wildcard_53 = bind_addr.port() == 53 && bind_ip.is_unspecified();
    let local_ips: Vec<IpAddr> = if wildcard_53 {
        local_host_ips().into_iter().map(canonical_ip).collect()
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for line in contents.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = stripped.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(ip) = token.parse::<IpAddr>() else {
            continue;
        };
        let canon = canonical_ip(ip);
        if canon.is_unspecified() {
            continue;
        }
        // Avoid recursive forwarding back into the in-process DNS listener
        // (including IPv4-mapped IPv6 and any local interface IP when bound on
        // wildcard `:53`) while preserving remote external resolvers.
        let is_self = bind_addr.port() == 53
            && (canon == bind_ip
                || (wildcard_53
                    && (canon.is_loopback() || canon == node_ip || local_ips.contains(&canon))));
        if is_self {
            continue;
        }
        let addr = SocketAddr::new(ip, 53);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Builds an immutable [`DnsCatalog`] snapshot from the current informer caches
/// of `v1/Service` and `discovery.k8s.io/v1/EndpointSlice`.
///
/// Unrepresentable individual Service or ExternalName records (e.g. a label
/// exceeding the 63-byte DNS wire limit) are logged and skipped so a single
/// malformed object never freezes catalog updates for the rest of the cluster.
///
/// # Errors
/// [`ServerError`] if `cluster_domain` or catalog construction fails.
pub fn build_catalog(
    cluster_domain: &str,
    services: &[Arc<ServiceObj>],
    slices: &[Arc<EndpointSliceObj>],
) -> Result<Arc<DnsCatalog>, ServerError> {
    // Group EndpointSlices by `(namespace, service_name)` for headless Services.
    let mut slices_by_svc: BTreeMap<(&str, &str), Vec<&EndpointSlice>> = BTreeMap::new();
    for slice_obj in slices {
        let slice = &slice_obj.0;
        let Some(svc_name) = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|m| m.get(LABEL_SERVICE_NAME))
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        slices_by_svc
            .entry((slice.metadata.namespace.as_str(), svc_name))
            .or_default()
            .push(slice);
    }

    let cfg = CatalogConfig {
        cluster_domain: cluster_domain.to_owned(),
        ..CatalogConfig::default()
    };
    let mut builder = CatalogBuilder::with_config(cfg);

    let domain_trimmed = cluster_domain.trim_end_matches('.');
    for svc_obj in services {
        let svc = &svc_obj.0;
        let svc_fqdn_len =
            svc.metadata.name.len() + 1 + svc.metadata.namespace.len() + 5 + domain_trimmed.len();
        if !is_valid_wire_label(&svc.metadata.namespace)
            || !is_valid_wire_label(&svc.metadata.name)
            || svc_fqdn_len > 253
        {
            crate::log::warn(
                "in-process-dns",
                "skip_unrepresentable_service",
                format!(
                    "namespace={} name={}",
                    crate::log::quote_value(&svc.metadata.namespace),
                    crate::log::quote_value(&svc.metadata.name),
                ),
            );
            continue;
        }
        let ports = map_service_ports(svc);
        let record = if svc.spec.type_.eq_ignore_ascii_case("ExternalName")
            && !svc.spec.external_name.is_empty()
        {
            if !is_valid_wire_name(&svc.spec.external_name) {
                crate::log::warn(
                    "in-process-dns",
                    "skip_unrepresentable_external_name",
                    format!(
                        "namespace={} name={} target={}",
                        crate::log::quote_value(&svc.metadata.namespace),
                        crate::log::quote_value(&svc.metadata.name),
                        crate::log::quote_value(&svc.spec.external_name),
                    ),
                );
                continue;
            }
            ServiceRecord::external_name(
                svc.metadata.namespace.as_str(),
                svc.metadata.name.as_str(),
                svc.spec.external_name.as_str(),
            )
        } else if svc.spec.cluster_ip == "None" {
            let endpoints = slices_by_svc
                .get(&(svc.metadata.namespace.as_str(), svc.metadata.name.as_str()))
                .map_or_else(Vec::new, |svc_slices| {
                    collect_headless_endpoints(svc, svc_slices, svc_fqdn_len)
                });
            ServiceRecord {
                namespace: svc.metadata.namespace.clone(),
                name: svc.metadata.name.clone(),
                kind: ServiceKind::Headless {
                    endpoints,
                    publish_not_ready_addresses: svc.spec.publish_not_ready_addresses,
                },
                ports,
            }
        } else {
            let cluster_ips = collect_cluster_ips(svc);
            if cluster_ips.is_empty() {
                continue;
            }
            ServiceRecord::cluster_ip(
                svc.metadata.namespace.as_str(),
                svc.metadata.name.as_str(),
                cluster_ips,
                ports,
            )
        };
        builder.add_service(record);
    }

    let catalog = builder
        .build()
        .map_err(|e| err_server(format!("build rk-dns-wire catalog: {e}")))?;
    Ok(Arc::new(catalog))
}

fn collect_headless_endpoints(
    svc: &Service,
    svc_slices: &[&EndpointSlice],
    svc_fqdn_len: usize,
) -> Vec<EndpointRecord> {
    let mut endpoints = Vec::new();
    for slice in svc_slices {
        let ep_ports = map_slice_ports(slice);
        for ep in slice.endpoints.iter().flatten() {
            let ready = ep.conditions.ready.unwrap_or(true);
            let hostname = ep
                .hostname
                .as_deref()
                .filter(|h| is_valid_wire_label(h) && h.len() + 1 + svc_fqdn_len <= 253)
                .map(str::to_owned);
            for raw_addr in ep.addresses.iter().flatten() {
                let Ok(ip) = raw_addr.parse::<IpAddr>() else {
                    continue;
                };
                // When `hostname` is absent/rejected, `rk-dns-wire` synthesizes
                // a dashed IP label; validate the effective FQDN length so one
                // oversized endpoint never aborts the entire catalog rebuild.
                let eff_label_len = hostname
                    .as_deref()
                    .map_or_else(|| ip.to_string().len(), str::len);
                if eff_label_len == 0
                    || eff_label_len > 63
                    || eff_label_len + 1 + svc_fqdn_len > 253
                {
                    crate::log::warn(
                        "in-process-dns",
                        "skip_unrepresentable_endpoint",
                        format!(
                            "namespace={} service={} ip={ip}",
                            crate::log::quote_value(&svc.metadata.namespace),
                            crate::log::quote_value(&svc.metadata.name),
                        ),
                    );
                    continue;
                }
                endpoints.push(EndpointRecord {
                    ip,
                    hostname: hostname.clone(),
                    ports: ep_ports.clone(),
                    ready,
                });
            }
        }
    }
    endpoints
}

/// Running in-process `rk-dns-wire` server + informer catalog syncer handle.
#[cfg(unix)]
pub struct InProcessDnsHandle {
    server: DnsServer,
    sync_task: JoinHandle<()>,
}

#[cfg(unix)]
impl core::fmt::Debug for InProcessDnsHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InProcessDnsHandle")
            .field("udp_addr", &self.server.udp_local_addr())
            .field("tcp_addr", &self.server.tcp_local_addr())
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
impl InProcessDnsHandle {
    /// Bound UDP socket address of the in-process DNS server.
    #[must_use]
    pub const fn udp_local_addr(&self) -> SocketAddr {
        self.server.udp_local_addr()
    }

    /// Bound TCP listener address, if TCP was enabled.
    #[must_use]
    pub const fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.server.tcp_local_addr()
    }

    /// Live atomic catalog handle for inspection or direct hot-swap.
    #[must_use]
    pub fn catalog_handle(&self) -> CatalogHandle {
        self.server.catalog_handle()
    }

    /// Live query and packet statistics counters.
    #[must_use]
    pub fn stats(&self) -> &ServerStats {
        self.server.stats()
    }

    /// Stops the informer syncer and shuts down the `rk-dns-wire` UDP/TCP
    /// worker threads cleanly off the async executor.
    pub async fn shutdown(self) {
        self.sync_task.abort();
        let _joined = self.sync_task.await;
        let server = self.server;
        let _stopped = tokio::task::spawn_blocking(move || server.shutdown()).await;
    }
}

/// Starts the in-process `rk-dns-wire` server on `bind_addr`, awaiting initial
/// `Service` and `EndpointSlice` informer cache synchronization before serving
/// authoritative answers, and forwarding external queries to configured
/// upstream resolvers until `shutdown` fires.
///
/// # Errors
/// [`ServerError`] if informer synchronization times out/cancels, socket
/// binding fails, informer subscription fails, or initial catalog construction
/// fails.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub async fn start_in_process_dns(
    bind_addr: SocketAddr,
    node_ip: IpAddr,
    cluster_domain: String,
    resolv_conf: Option<&std::path::Path>,
    svc_inf: SharedIndexInformer<ServiceObj>,
    eps_inf: SharedIndexInformer<EndpointSliceObj>,
    factory_handle: &rk_informer::FactoryHandle,
    sync_timeout: std::time::Duration,
    sync_cancel: &mut ShutdownSignal,
    mut run_shutdown: ShutdownSignal,
) -> Result<InProcessDnsHandle, ServerError> {
    let sub_cfg = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);
    let mut svc_sub = svc_inf
        .subscribe(sub_cfg)
        .map_err(|e| err_server(format!("subscribe in-process dns services: {e}")))?;
    let mut eps_sub = eps_inf
        .subscribe(sub_cfg)
        .map_err(|e| err_server(format!("subscribe in-process dns endpointslices: {e}")))?;

    // Wait for both Service and EndpointSlice informers to complete their
    // initial LIST sync BEFORE binding sockets and serving authoritative
    // NXDOMAIN answers, honoring external startup/bringup cancellation.
    let synced = tokio::select! {
        () = sync_cancel.cancelled() => {
            return Err(crate::error::err_cancelled(
                "startup cancelled waiting for in-process DNS informer sync",
            ));
        }
        () = run_shutdown.cancelled() => {
            return Err(crate::error::err_cancelled(
                "shutdown triggered waiting for in-process DNS informer sync",
            ));
        }
        () = tokio::time::sleep(sync_timeout) => {
            return Err(err_server(
                "timed out waiting for in-process DNS informer cache sync",
            ));
        }
        res = factory_handle.wait_for_cache_sync() => res,
    };
    synced.map_err(|e| err_server(format!("in-process DNS informer cache sync failed: {e}")))?;

    let initial_services = svc_inf.lister().snapshot().list_all();
    let initial_slices = eps_inf.lister().snapshot().list_all();
    let initial_catalog = build_catalog(&cluster_domain, &initial_services, &initial_slices)?;

    let mut srv_cfg = DnsServerConfig::new(bind_addr);
    if bind_addr.port() != 0 {
        srv_cfg.tcp_bind = Some(bind_addr);
    }
    srv_cfg.upstreams = load_upstream_resolvers(resolv_conf, bind_addr, node_ip);
    let server = DnsServer::start(srv_cfg, initial_catalog)
        .map_err(|e| err_server(format!("start in-process rk-dns-wire on {bind_addr}: {e}")))?;
    let handle = server.catalog_handle();

    let sync_task = tokio::spawn(async move {
        let rebuild = |catalog_handle: &CatalogHandle| {
            let svcs = svc_inf.lister().snapshot().list_all();
            let eps = eps_inf.lister().snapshot().list_all();
            match build_catalog(&cluster_domain, &svcs, &eps) {
                Ok(next) => catalog_handle.swap(next),
                Err(e) => crate::log::warn(
                    "in-process-dns",
                    "catalog_rebuild_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                ),
            }
        };

        // Perform one post-subscribe sync in case events arrived between the
        // initial snapshot and subscription registration.
        rebuild(&handle);

        loop {
            let woke = tokio::select! {
                () = run_shutdown.cancelled() => false,
                ev = svc_sub.recv() => ev.is_some(),
                ev = eps_sub.recv() => ev.is_some(),
            };
            if !woke {
                break;
            }
            // Drain any immediately queued events to coalesce bursts into one
            // atomic catalog swap.
            while svc_sub.try_recv().is_ok() {}
            while eps_sub.try_recv().is_ok() {}
            rebuild(&handle);
        }
    });

    Ok(InProcessDnsHandle { server, sync_task })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rk_api_core::{ServicePort as K8sServicePort, ServiceSpec};
    use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort};
    use rk_api_meta::ObjectMeta;
    use rk_dns_wire::{DnsClass, RecordType, ResolveOutcome, Transport, WireName, encode_query};

    fn make_service(ns: &str, name: &str, cluster_ip: &str, port: i32) -> Arc<ServiceObj> {
        Arc::new(rk_kubelet::api::Typed(Service {
            metadata: ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                cluster_ip: cluster_ip.to_owned(),
                cluster_ips: if cluster_ip == "None" {
                    Vec::new()
                } else {
                    vec![cluster_ip.to_owned()]
                },
                ports: vec![K8sServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port,
                    ..K8sServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            ..Service::default()
        }))
    }

    fn make_slice(ns: &str, svc_name: &str, ip: &str, hostname: &str) -> Arc<EndpointSliceObj> {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.to_owned());
        Arc::new(Kube(EndpointSlice {
            metadata: ObjectMeta {
                namespace: ns.to_owned(),
                name: format!("{svc_name}-abcde"),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec![ip.to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    ..EndpointConditions::default()
                },
                hostname: Some(hostname.to_owned()),
                ..Endpoint::default()
            }]),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                ..EndpointPort::default()
            }]),
            ..EndpointSlice::default()
        }))
    }

    #[test]
    fn dns_mode_parse_and_roundtrip() {
        assert_eq!(DnsMode::default(), DnsMode::CoreDns);
        assert_eq!(DnsMode::parse("coredns").unwrap(), DnsMode::CoreDns);
        assert_eq!(DnsMode::parse("in-process").unwrap(), DnsMode::InProcess);
        assert_eq!(DnsMode::parse("inprocess").unwrap(), DnsMode::InProcess);
        assert!(DnsMode::parse("unknown").is_err());
        assert_eq!(DnsMode::CoreDns.as_str(), "coredns");
        assert_eq!(DnsMode::InProcess.as_str(), "in-process");
    }

    #[test]
    fn dual_stack_service_resolves_both_families_with_ipv6_primary() {
        let mut svc = make_service("default", "web", "fd77:3::20", 80);
        Arc::get_mut(&mut svc)
            .unwrap()
            .0
            .spec
            .cluster_ips
            .push("10.96.10.20".into());
        let catalog = build_catalog("cluster.local", &[svc], &[]).unwrap();
        let name = WireName::from_dotted("web.default.svc.cluster.local").unwrap();
        for (ty, address) in [
            (RecordType::A, vec![10, 96, 10, 20]),
            (
                RecordType::AAAA,
                "fd77:3::20"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
            ),
        ] {
            let mut q = [0; 512];
            let mut r = [0; 1232];
            let n = encode_query(1, &name, ty, DnsClass::IN, None, &mut q).unwrap();
            let ResolveOutcome::Responded { len, .. } =
                catalog.resolve_packet(q.get(..n).unwrap(), Transport::Udp, 1232, false, &mut r)
            else {
                panic!("missing DNS answer")
            };
            assert!(
                r.get(..len)
                    .unwrap()
                    .windows(address.len())
                    .any(|w| w == address)
            );
        }
    }

    #[test]
    fn build_catalog_resolves_clusterip_and_headless_endpointslice() {
        let svcs = vec![
            make_service("default", "web", "10.96.10.20", 80),
            make_service("default", "db", "None", 5432),
        ];
        let slices = vec![make_slice("default", "db", "10.244.0.15", "db-0")];
        let catalog = build_catalog("cluster.local", &svcs, &slices).expect("build catalog");
        assert_eq!(catalog.service_count(), 2);

        // ClusterIP Service A lookup.
        let mut qbuf = [0_u8; 512];
        let mut rbuf = [0_u8; 1232];
        let qname = WireName::from_dotted("web.default.svc.cluster.local").unwrap();
        let qlen = encode_query(
            0x1234,
            &qname,
            RecordType::A,
            DnsClass::IN,
            Some(1232),
            &mut qbuf,
        )
        .expect("encode query");
        let outcome = catalog.resolve_packet(
            qbuf.get(..qlen).expect("query slice"),
            Transport::Udp,
            1232,
            false,
            &mut rbuf,
        );
        let ResolveOutcome::Responded { len, rcode, .. } = outcome else {
            assert_eq!(outcome, ResolveOutcome::Drop, "expected Responded");
            return;
        };
        assert_eq!(rcode, rk_dns_wire::Rcode::NOERROR);
        assert!(
            rbuf.get(..len)
                .expect("resp slice")
                .windows(4)
                .any(|w| w == [10, 96, 10, 20]),
            "expected ClusterIP 10.96.10.20 in A response"
        );

        // Headless StatefulSet pod hostname A lookup from synced EndpointSlice.
        let pod_qname = WireName::from_dotted("db-0.db.default.svc.cluster.local").unwrap();
        let qlen = encode_query(
            0x5678,
            &pod_qname,
            RecordType::A,
            DnsClass::IN,
            Some(1232),
            &mut qbuf,
        )
        .expect("encode headless query");
        let outcome = catalog.resolve_packet(
            qbuf.get(..qlen).expect("headless query slice"),
            Transport::Udp,
            1232,
            false,
            &mut rbuf,
        );
        let ResolveOutcome::Responded { len, rcode, .. } = outcome else {
            assert_eq!(outcome, ResolveOutcome::Drop, "expected Responded");
            return;
        };
        assert_eq!(rcode, rk_dns_wire::Rcode::NOERROR);
        assert!(
            rbuf.get(..len)
                .expect("headless resp slice")
                .windows(4)
                .any(|w| w == [10, 244, 0, 15]),
            "expected EndpointSlice IP 10.244.0.15 in headless A response"
        );
    }

    #[test]
    fn build_catalog_isolates_unrepresentable_external_name_and_filters_self_upstreams() {
        let bad_ext = Arc::new(rk_kubelet::api::Typed(Service {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "bad-ext".to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                type_: "ExternalName".to_owned(),
                // 64-byte label exceeds the 63-byte DNS wire label cap.
                external_name: format!("{}.example.com", "a".repeat(64)),
                ..ServiceSpec::default()
            },
            ..Service::default()
        }));
        let good = make_service("default", "good-svc", "10.96.2.10", 80);
        let catalog = build_catalog("cluster.local", &[bad_ext, good], &[])
            .expect("one unrepresentable ExternalName must not freeze the catalog");

        let qname = WireName::from_dotted("good-svc.default.svc.cluster.local").unwrap();
        let mut qbuf = [0_u8; 512];
        let mut rbuf = [0_u8; 1232];
        let qlen = encode_query(0x1111, &qname, RecordType::A, DnsClass::IN, None, &mut qbuf)
            .expect("encode");
        let outcome = catalog.resolve_packet(
            qbuf.get(..qlen).expect("slice"),
            Transport::Udp,
            512,
            false,
            &mut rbuf,
        );
        let ResolveOutcome::Responded { len, rcode, .. } = outcome else {
            panic!("expected Responded, got {outcome:?}");
        };
        assert_eq!(rcode, rk_dns_wire::Rcode::NOERROR);
        assert!(
            rbuf.get(..len)
                .expect("resp")
                .windows(4)
                .any(|w| w == [10, 96, 2, 10])
        );

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let rc = dir.path().join("resolv.conf");
            std::fs::write(
                &rc,
                "# comment\nnameserver 0.0.0.0\nnameserver 10.0.0.2\nnameserver 8.8.8.8\nnameserver 8.8.8.8\n",
            )
            .expect("write resolv.conf");
            let upstreams = load_upstream_resolvers(
                Some(&rc),
                "0.0.0.0:53".parse().expect("wildcard bind"),
                "10.0.0.2".parse().expect("node ip"),
            );
            assert_eq!(upstreams, vec!["8.8.8.8:53".parse().expect("8.8.8.8")]);
        }
    }
}
