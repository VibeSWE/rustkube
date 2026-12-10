//! Pluggable `APIService` → extension API server address resolution
//! (upstream `kube-aggregator` `ServiceResolver`).
//!
//! The pipeline reads the referenced `Service` and its `EndpointSlice`s
//! (`kubernetes.io/service-name=<name>`) from storage and hands them to the
//! configured [`ServiceResolver`]:
//!
//! * [`EndpointResolver`] (default, upstream `NewEndpointServiceResolver`):
//!   every ready endpoint address of the Service port's slices — callers
//!   rotate across them and fail over to the next on a dial error;
//! * [`ClusterIpResolver`] (upstream `NewClusterIPServiceResolver`): the
//!   Service's `spec.clusterIP` and port;
//! * [`StaticResolver`]: fixed addresses per Service (in-process extension
//!   servers, test harnesses, out-of-cluster targets).
//!
//! A failure is an [`Unavailable`] carrying the upstream availability
//! reason (`ServiceNotFound`, `ServicePortError`, `EndpointsNotFound`,
//! `MissingEndpoints`, …) the availability controller reports.
//!
//! **Address policy** (both Service-backed resolvers): only `ClusterIP`,
//! `NodePort` and `LoadBalancer` Services resolve — an `ExternalName`
//! Service is refused (`ServiceAccessError`) and never triggers a DNS lookup
//! or a dial (upstream `ResolveEndpoint`) — and only IP literals that are
//! neither unspecified, loopback, link-local, multicast nor broadcast are
//! dialed ([`dialable_ip`], upstream endpoint address validation): an
//! `APIService` can never point the aggregator at the node itself or at a
//! cloud metadata endpoint.
//!
//! **Host-network endpoints are dialed**, exactly like upstream
//! `kube-aggregator` (`ResolveEndpoint` picks any ready slice address and
//! never looks at the backing pod): metrics-server, KEDA and other
//! extension API servers are commonly deployed with `hostNetwork: true`, and
//! the classic registration (selectorless `Service` + hand-written
//! `Endpoints`) names a node or VM address with no `targetRef` at all. This
//! differs on purpose from the `services/proxy` / `pods/proxy` subresources
//! ([`crate::node_proxy`]), which refuse host-network pods by default: any
//! user granted `services/proxy` can aim those at a Service, while an
//! `APIService` (cluster-scoped, `apiregistration.k8s.io`) is a
//! cluster-admin write, and every aggregated request still presents only
//! the front-proxy client certificate over TLS verified against the
//! `APIService`'s `caBundle`. The non-negotiable part of the policy — no
//! loopback, link-local, unspecified, multicast or broadcast destination,
//! whatever the endpoint's `targetRef` — applies to every endpoint.
//! [`mirrored_endpoint_slices`] keeps each address's `targetRef` and
//! `nodeName`, like upstream's EndpointSlice mirroring controller.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use rk_api_core::Service;
use rk_api_discovery::EndpointSlice;

/// `EndpointSlice` label naming the owning Service.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// A resolved extension API server address (`host` is an IP literal or a
/// DNS name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// IP address or host name.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Target {
    /// `host:port` (IPv6 hosts bracketed).
    #[must_use]
    pub fn authority(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

/// Why an `APIService` is not available (its `Available=False` reason and
/// message).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unavailable {
    /// Condition reason (`ServiceNotFound`, `MissingEndpoints`, …).
    pub reason: &'static str,
    /// Condition message.
    pub message: String,
}

impl Unavailable {
    /// An unavailability with `reason` and `message`.
    #[must_use]
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    /// `ServiceNotFound`.
    #[must_use]
    pub fn service_not_found(namespace: &str, name: &str) -> Self {
        Self::new(
            "ServiceNotFound",
            format!("service/{name} in {namespace:?} is not present"),
        )
    }
}

/// What a resolver sees for one `spec.service` reference.
#[derive(Clone, Copy, Debug)]
pub struct ResolveContext<'a> {
    /// `spec.service.namespace`.
    pub namespace: &'a str,
    /// `spec.service.name`.
    pub name: &'a str,
    /// `spec.service.port` (defaulted to `443`).
    pub port: i32,
    /// The stored Service (`None` when absent).
    pub service: Option<&'a Service>,
    /// The Service's `EndpointSlice`s.
    pub endpoint_slices: &'a [EndpointSlice],
}

/// Resolves an `APIService`'s Service reference to a dialable address.
pub trait ServiceResolver: Send + Sync + core::fmt::Debug {
    /// The address to dial, or why the service is unavailable.
    fn resolve(&self, ctx: &ResolveContext<'_>) -> Result<Target, Unavailable>;

    /// Every dialable address, in preference order (callers rotate across
    /// them and fail over on dial errors); default: [`Self::resolve`] alone.
    fn resolve_all(&self, ctx: &ResolveContext<'_>) -> Result<Vec<Target>, Unavailable> {
        self.resolve(ctx).map(|t| vec![t])
    }

    /// Whether [`ResolveContext::endpoint_slices`] is read (when `false`
    /// the pipeline skips listing them).
    fn uses_endpoint_slices(&self) -> bool {
        true
    }
}

/// Whether `ip` may be dialed by the aggregator: never unspecified,
/// loopback, link-local (`169.254/16`, `fe80::/10`: cloud metadata),
/// multicast or broadcast — IPv4-mapped IPv6 addresses by their IPv4 rules.
#[must_use]
pub fn dialable_ip(ip: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| {
        !(a.is_unspecified()
            || a.is_loopback()
            || a.is_link_local()
            || a.is_multicast()
            || a.is_broadcast())
    };
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(m) => v4(m),
            None => {
                let link_local = a.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80);
                !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || link_local)
            }
        },
    }
}

/// Upstream `ResolveEndpoint` / `ResolveCluster`: only `ClusterIP` (the
/// default), `NodePort` and `LoadBalancer` Services are routable. An
/// `ExternalName` Service would make the aggregator resolve and dial an
/// arbitrary external name with the front-proxy client certificate.
fn routable_type(svc: &Service, ctx: &ResolveContext<'_>) -> Result<(), Unavailable> {
    match svc.spec.type_.as_str() {
        "" | "ClusterIP" | "NodePort" | "LoadBalancer" => Ok(()),
        other => Err(Unavailable::new(
            "ServiceAccessError",
            format!(
                "service/{} in {:?} has unsupported type {other:?}",
                ctx.name, ctx.namespace
            ),
        )),
    }
}

fn port_u16(p: i32) -> Option<u16> {
    u16::try_from(p).ok().filter(|p| *p != 0)
}

/// The Service of `ctx` and its port named by `ctx.port`.
fn service_port<'a>(
    ctx: &ResolveContext<'a>,
) -> Result<(&'a Service, &'a rk_api_core::ServicePort), Unavailable> {
    let svc = ctx
        .service
        .ok_or_else(|| Unavailable::service_not_found(ctx.namespace, ctx.name))?;
    let port = svc
        .spec
        .ports
        .iter()
        .find(|p| p.port == ctx.port)
        .ok_or_else(|| {
            Unavailable::new(
                "ServicePortError",
                format!(
                    "service/{} in {:?} is not listening on port {}",
                    ctx.name, ctx.namespace, ctx.port
                ),
            )
        })?;
    Ok((svc, port))
}

/// Upstream endpoint resolution: every ready, dialable address of the
/// Service port's `EndpointSlice`s ([`ServiceResolver::resolve_all`]; `resolve`
/// is the first). `ExternalName` Services are refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct EndpointResolver;

impl ServiceResolver for EndpointResolver {
    fn resolve(&self, ctx: &ResolveContext<'_>) -> Result<Target, Unavailable> {
        self.resolve_all(ctx)?
            .into_iter()
            .next()
            .ok_or_else(|| Unavailable::new("MissingEndpoints", "no dialable endpoint address"))
    }

    fn resolve_all(&self, ctx: &ResolveContext<'_>) -> Result<Vec<Target>, Unavailable> {
        let (svc, sp) = service_port(ctx)?;
        routable_type(svc, ctx)?;
        if ctx.endpoint_slices.is_empty() {
            return Err(Unavailable::new(
                "EndpointsNotFound",
                format!(
                    "cannot find endpoints for service/{} in {:?}",
                    ctx.name, ctx.namespace
                ),
            ));
        }
        let mut out: Vec<Target> = Vec::new();
        for slice in ctx.endpoint_slices {
            let Some(port) = slice
                .ports
                .iter()
                .flatten()
                .find(|p| p.name.as_deref().unwrap_or("") == sp.name)
                .and_then(|p| p.port)
                .and_then(port_u16)
            else {
                continue;
            };
            let ready = slice
                .endpoints
                .iter()
                .flatten()
                .filter(|e| e.conditions.ready.unwrap_or(true))
                .flat_map(|e| e.addresses.iter().flatten());
            for addr in ready {
                // IP literals only (`FQDN` slices are never dialed).
                let Ok(ip) = addr.parse::<IpAddr>() else {
                    continue;
                };
                if !dialable_ip(ip) {
                    continue;
                }
                let t = Target {
                    host: ip.to_string(),
                    port,
                };
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        if out.is_empty() {
            return Err(Unavailable::new(
                "MissingEndpoints",
                format!(
                    "endpoints for service/{} in {:?} have no addresses with port name {:?}",
                    ctx.name, ctx.namespace, sp.name
                ),
            ));
        }
        Ok(out)
    }
}

/// Upstream ClusterIP resolution: `spec.clusterIP:port` (for API servers
/// that can reach Service VIPs).
#[derive(Clone, Copy, Debug, Default)]
pub struct ClusterIpResolver;

impl ServiceResolver for ClusterIpResolver {
    fn resolve(&self, ctx: &ResolveContext<'_>) -> Result<Target, Unavailable> {
        let (svc, sp) = service_port(ctx)?;
        routable_type(svc, ctx)?;
        let ip = svc
            .spec
            .cluster_ip
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| dialable_ip(*ip))
            .ok_or_else(|| {
                Unavailable::new(
                    "ServiceAccessError",
                    format!(
                        "service/{} in {:?} has no routable cluster IP ({:?})",
                        ctx.name, ctx.namespace, svc.spec.cluster_ip
                    ),
                )
            })?;
        let port = port_u16(sp.port)
            .ok_or_else(|| Unavailable::new("ServicePortError", "invalid port"))?;
        Ok(Target {
            host: ip.to_string(),
            port,
        })
    }

    fn uses_endpoint_slices(&self) -> bool {
        false
    }
}

/// Fixed addresses per `(namespace, name)` Service reference. With
/// [`StaticResolver::require_service`] (the default) the referenced Service
/// must exist (`ServiceNotFound` otherwise), like upstream availability.
#[derive(Clone, Debug)]
pub struct StaticResolver {
    targets: BTreeMap<(String, String), Target>,
    require_service: bool,
}

impl Default for StaticResolver {
    fn default() -> Self {
        Self {
            targets: BTreeMap::new(),
            require_service: true,
        }
    }
}

impl StaticResolver {
    /// An empty resolver (every reference unresolvable).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps Service `namespace/name` to `target`.
    #[must_use]
    pub fn with(mut self, namespace: &str, name: &str, target: Target) -> Self {
        self.targets
            .insert((namespace.to_owned(), name.to_owned()), target);
        self
    }

    /// Whether the referenced Service object must exist.
    #[must_use]
    pub const fn require_service(mut self, required: bool) -> Self {
        self.require_service = required;
        self
    }
}

impl ServiceResolver for StaticResolver {
    fn resolve(&self, ctx: &ResolveContext<'_>) -> Result<Target, Unavailable> {
        if self.require_service && ctx.service.is_none() {
            return Err(Unavailable::service_not_found(ctx.namespace, ctx.name));
        }
        self.targets
            .get(&(ctx.namespace.to_owned(), ctx.name.to_owned()))
            .cloned()
            .ok_or_else(|| Unavailable::service_not_found(ctx.namespace, ctx.name))
    }

    fn uses_endpoint_slices(&self) -> bool {
        false
    }
}

/// `Endpoints` label opting a selectorless Service's `Endpoints` out of
/// EndpointSlice mirroring (upstream `endpointslice.kubernetes.io/skip-mirror`).
pub const SKIP_MIRROR_LABEL: &str = "endpointslice.kubernetes.io/skip-mirror";

/// The `EndpointSlice`s upstream's EndpointSlice mirroring controller derives
/// from the hand-written `Endpoints` of a selectorless Service: one slice per
/// subset and IP family, `addresses` ready and `notReadyAddresses` not ready,
/// each address's `targetRef`, `nodeName` and `hostname` kept, the subset's
/// ports copied; non-IP addresses are dropped, and `Endpoints`
/// labelled `endpointslice.kubernetes.io/skip-mirror=true` mirror nothing.
#[must_use]
pub fn mirrored_endpoint_slices(ep: &rk_api_core::Endpoints) -> Vec<EndpointSlice> {
    use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort};
    let skip = ep
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(SKIP_MIRROR_LABEL))
        .is_some_and(|v| v == "true");
    if skip {
        return Vec::new();
    }
    let mut out = Vec::new();
    for subset in &ep.subsets {
        let ports: Vec<EndpointPort> = subset
            .ports
            .iter()
            .map(|p| EndpointPort {
                name: Some(p.name.clone()),
                protocol: Some(if p.protocol.is_empty() {
                    "TCP".to_owned()
                } else {
                    p.protocol.clone()
                }),
                port: Some(p.port),
                app_protocol: p.app_protocol.clone(),
            })
            .collect();
        for (family, v6) in [("IPv4", false), ("IPv6", true)] {
            let mut endpoints = Vec::new();
            let all = subset
                .addresses
                .iter()
                .map(|a| (a, true))
                .chain(subset.not_ready_addresses.iter().map(|a| (a, false)));
            for (addr, ready) in all {
                let Ok(ip) = addr.ip.parse::<IpAddr>() else {
                    continue;
                };
                if ip.is_ipv6() != v6 {
                    continue;
                }
                endpoints.push(Endpoint {
                    addresses: Some(vec![ip.to_string()]),
                    conditions: EndpointConditions {
                        ready: Some(ready),
                        serving: Some(ready),
                        terminating: Some(false),
                    },
                    hostname: (!addr.hostname.is_empty()).then(|| addr.hostname.clone()),
                    node_name: addr.node_name.clone(),
                    target_ref: addr.target_ref.clone(),
                    ..Endpoint::default()
                });
            }
            if endpoints.is_empty() {
                continue;
            }
            let mut slice = EndpointSlice {
                address_type: family.to_owned(),
                endpoints: Some(endpoints),
                ports: Some(ports.clone()),
                ..EndpointSlice::default()
            };
            slice.metadata.namespace.clone_from(&ep.metadata.namespace);
            slice.metadata.labels = Some(BTreeMap::from([(
                SERVICE_NAME_LABEL.to_owned(),
                ep.metadata.name.clone(),
            )]));
            out.push(slice);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::ServicePort;
    use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort};

    fn service(port: i32, name: &str) -> Service {
        let mut s = Service::default();
        s.spec.cluster_ip = "10.0.0.7".into();
        s.spec.ports.push(ServicePort {
            name: name.into(),
            port,
            ..ServicePort::default()
        });
        s
    }

    fn slice(addr: &str, ready: bool, port: i32, name: &str) -> EndpointSlice {
        EndpointSlice {
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec![addr.into()]),
                conditions: EndpointConditions {
                    ready: Some(ready),
                    ..EndpointConditions::default()
                },
                ..Endpoint::default()
            }]),
            ports: Some(vec![EndpointPort {
                name: Some(name.into()),
                port: Some(port),
                ..EndpointPort::default()
            }]),
            ..EndpointSlice::default()
        }
    }

    fn ctx<'a>(svc: Option<&'a Service>, slices: &'a [EndpointSlice]) -> ResolveContext<'a> {
        ResolveContext {
            namespace: "ns",
            name: "api",
            port: 443,
            service: svc,
            endpoint_slices: slices,
        }
    }

    /// Hand-written `Endpoints` of a selectorless Service resolve exactly
    /// like the slices upstream's mirroring controller derives from them:
    /// ready addresses only, per IP family, `skip-mirror` honoured.
    #[test]
    fn mirrored_endpoints_resolve_like_slices() {
        use rk_api_core::{EndpointAddress, EndpointSubset, Endpoints};
        let addr = |ip: &str| EndpointAddress {
            ip: ip.into(),
            ..EndpointAddress::default()
        };
        let mut ep = Endpoints::default();
        ep.metadata.name = "api".into();
        ep.metadata.namespace = "ns".into();
        ep.subsets.push(EndpointSubset {
            addresses: vec![addr("10.1.2.3"), addr("fd00::7"), addr("not-an-ip")],
            not_ready_addresses: vec![addr("10.1.2.4")],
            ports: vec![rk_api_core::EndpointPort {
                name: "https".into(),
                port: 8443,
                ..rk_api_core::EndpointPort::default()
            }],
        });
        let slices = mirrored_endpoint_slices(&ep);
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0].address_type, "IPv4");
        assert_eq!(slices[1].address_type, "IPv6");
        assert_eq!(
            slices[0].metadata.labels.as_ref().unwrap()[SERVICE_NAME_LABEL],
            "api"
        );
        let svc = service(443, "https");
        let got = EndpointResolver
            .resolve_all(&ctx(Some(&svc), &slices))
            .unwrap();
        assert_eq!(
            got,
            [
                Target {
                    host: "10.1.2.3".into(),
                    port: 8443
                },
                Target {
                    host: "fd00::7".into(),
                    port: 8443
                },
            ]
        );
        ep.metadata.labels = Some(BTreeMap::from([(
            SKIP_MIRROR_LABEL.to_owned(),
            "true".to_owned(),
        )]));
        assert!(mirrored_endpoint_slices(&ep).is_empty());
        assert!(mirrored_endpoint_slices(&Endpoints::default()).is_empty());
    }

    /// Astra R1 P1-5: mirroring keeps `targetRef` / `nodeName`; a
    /// host-network extension endpoint (a node address backed by a
    /// `hostNetwork` pod, or no `targetRef` at all) is dialed like upstream,
    /// while loopback / link-local / unspecified / multicast addresses are
    /// refused whatever their `targetRef`.
    #[test]
    fn mirroring_keeps_target_refs_and_host_network_policy_is_explicit() {
        use rk_api_core::{EndpointAddress, EndpointSubset, Endpoints, ObjectReference};
        let pod_ref = |name: &str| {
            Some(Box::new(ObjectReference {
                kind: "Pod".into(),
                namespace: "ns".into(),
                name: name.into(),
                uid: format!("uid-{name}"),
                ..ObjectReference::default()
            }))
        };
        let addr = |ip: &str, target: &str| EndpointAddress {
            ip: ip.into(),
            node_name: Some("node-a".into()),
            target_ref: if target.is_empty() {
                None
            } else {
                pod_ref(target)
            },
            ..EndpointAddress::default()
        };
        let mut ep = Endpoints::default();
        ep.metadata.name = "api".into();
        ep.metadata.namespace = "ns".into();
        ep.subsets.push(EndpointSubset {
            addresses: vec![
                // A `hostNetwork: true` metrics-server pod on the node IP.
                addr("192.168.10.5", "metrics-server-host"),
                // A classic hand-written registration: no targetRef.
                addr("192.168.10.6", ""),
                // Never dialed, even when backed by a pod.
                addr("127.0.0.1", "sneaky"),
                addr("169.254.169.254", "metadata"),
                addr("0.0.0.0", "unspecified"),
                addr("224.0.0.9", "multicast"),
            ],
            not_ready_addresses: Vec::new(),
            ports: vec![rk_api_core::EndpointPort {
                name: "https".into(),
                port: 4443,
                ..rk_api_core::EndpointPort::default()
            }],
        });
        let slices = mirrored_endpoint_slices(&ep);
        assert_eq!(slices.len(), 1);
        let eps = slices[0].endpoints.as_deref().unwrap();
        assert_eq!(eps.len(), 6);
        let tr = eps[0].target_ref.as_deref().unwrap();
        assert_eq!(
            (tr.kind.as_str(), tr.namespace.as_str(), tr.name.as_str()),
            ("Pod", "ns", "metrics-server-host")
        );
        assert_eq!(tr.uid, "uid-metrics-server-host");
        assert_eq!(eps[0].node_name.as_deref(), Some("node-a"));
        assert!(eps[1].target_ref.is_none());
        let svc = service(443, "https");
        let hosts: Vec<String> = EndpointResolver
            .resolve_all(&ctx(Some(&svc), &slices))
            .unwrap()
            .iter()
            .map(Target::authority)
            .collect();
        assert_eq!(hosts, ["192.168.10.5:4443", "192.168.10.6:4443"]);
    }

    #[test]
    fn endpoint_resolution_reasons() {
        let r = EndpointResolver;
        assert_eq!(
            r.resolve(&ctx(None, &[])).unwrap_err().reason,
            "ServiceNotFound"
        );
        let other_port = service(8443, "https");
        assert_eq!(
            r.resolve(&ctx(Some(&other_port), &[])).unwrap_err().reason,
            "ServicePortError"
        );
        let svc = service(443, "https");
        assert_eq!(
            r.resolve(&ctx(Some(&svc), &[])).unwrap_err().reason,
            "EndpointsNotFound"
        );
        let not_ready = [slice("10.1.0.5", false, 6443, "https")];
        assert_eq!(
            r.resolve(&ctx(Some(&svc), &not_ready)).unwrap_err().reason,
            "MissingEndpoints"
        );
        let ready = [
            slice("10.1.0.5", false, 6443, "https"),
            slice("10.1.0.6", true, 6443, "https"),
        ];
        assert_eq!(
            r.resolve(&ctx(Some(&svc), &ready)).unwrap(),
            Target {
                host: "10.1.0.6".into(),
                port: 6443
            }
        );
        assert_eq!(
            ClusterIpResolver
                .resolve(&ctx(Some(&svc), &[]))
                .unwrap()
                .authority(),
            "10.0.0.7:443"
        );
    }

    #[test]
    fn external_name_services_are_never_resolved() {
        let mut svc = service(443, "https");
        svc.spec.type_ = "ExternalName".into();
        svc.spec.external_name = "evil.example.com".into();
        let slices = [slice("10.1.0.6", true, 6443, "https")];
        for r in [
            &EndpointResolver as &dyn ServiceResolver,
            &ClusterIpResolver as &dyn ServiceResolver,
        ] {
            let e = r.resolve_all(&ctx(Some(&svc), &slices)).unwrap_err();
            assert_eq!(e.reason, "ServiceAccessError", "{r:?}");
            assert!(e.message.contains("ExternalName"), "{e:?}");
        }
    }

    #[test]
    fn address_policy_and_multi_endpoint_selection() {
        let svc = service(443, "https");
        // Loopback, link-local (metadata), unspecified, multicast and
        // non-IP addresses are never dialed.
        let hostile = [
            slice("127.0.0.1", true, 6443, "https"),
            slice("169.254.169.254", true, 6443, "https"),
            slice("0.0.0.0", true, 6443, "https"),
            slice("224.0.0.1", true, 6443, "https"),
            slice("::1", true, 6443, "https"),
            slice("fe80::1", true, 6443, "https"),
            slice("::ffff:127.0.0.1", true, 6443, "https"),
            slice("metadata.google.internal", true, 6443, "https"),
        ];
        assert_eq!(
            EndpointResolver
                .resolve_all(&ctx(Some(&svc), &hostile))
                .unwrap_err()
                .reason,
            "MissingEndpoints"
        );
        let many = [
            slice("10.1.0.5", true, 6443, "https"),
            slice("10.1.0.6", true, 6443, "https"),
            slice("10.1.0.5", true, 6443, "https"),
            slice("10.1.0.7", false, 6443, "https"),
        ];
        let all = EndpointResolver
            .resolve_all(&ctx(Some(&svc), &many))
            .unwrap();
        let hosts: Vec<&str> = all.iter().map(|t| t.host.as_str()).collect();
        assert_eq!(hosts, ["10.1.0.5", "10.1.0.6"]);
        let mut loopback_vip = service(443, "https");
        loopback_vip.spec.cluster_ip = "127.0.0.1".into();
        assert_eq!(
            ClusterIpResolver
                .resolve(&ctx(Some(&loopback_vip), &[]))
                .unwrap_err()
                .reason,
            "ServiceAccessError"
        );
        assert!(!ClusterIpResolver.uses_endpoint_slices());
        assert!(!StaticResolver::new().uses_endpoint_slices());
        assert!(EndpointResolver.uses_endpoint_slices());
    }

    #[test]
    fn static_resolution() {
        let t = Target {
            host: "::1".into(),
            port: 9443,
        };
        let r = StaticResolver::new().with("ns", "api", t.clone());
        assert_eq!(
            r.resolve(&ctx(None, &[])).unwrap_err().reason,
            "ServiceNotFound"
        );
        let svc = service(443, "");
        assert_eq!(r.resolve(&ctx(Some(&svc), &[])).unwrap(), t);
        assert_eq!(t.authority(), "[::1]:9443");
        let lax = StaticResolver::new()
            .with("ns", "api", t.clone())
            .require_service(false);
        assert_eq!(lax.resolve(&ctx(None, &[])).unwrap(), t);
    }
}
