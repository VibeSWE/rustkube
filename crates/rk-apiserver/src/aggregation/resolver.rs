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
