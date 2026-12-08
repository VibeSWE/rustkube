//! Upstream target resolution from storage (upstream `pod.LogLocation`,
//! `streamLocation`, `pod.ResourceLocation`, `node.ResourceLocation`,
//! Service `ResourceLocation` + `proxy.RandomEndpoint`).

use std::net::IpAddr;

use rk_api_core::{Node, Pod, Service};
use rk_api_discovery::EndpointSlice;
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::{ApiPipeline, decode_stored};
use crate::registry;

/// `kubernetes.io/service-name` EndpointSlice label.
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// An upstream host: an IP, or a DNS name resolved at dial time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Host {
    fn parse(s: &str) -> Self {
        s.parse::<IpAddr>()
            .map_or_else(|_not_ip| Self::Name(s.to_owned()), Self::Ip)
    }
}

/// How an upstream is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// Verified-kubelet mTLS transport to the kubelet of `node`: besides
    /// the chain / address verification, its serving leaf must identify
    /// `node` itself (see `transport::kubelet_leaf_identifies`).
    Kubelet { node: String },
    /// Plain (`http:`) or backend-CA verified (`https:`) proxy transport
    /// (non-kubelet node ports).
    Backend { https: bool },
    /// Pod / service endpoint proxy transport: plain (`http:`) or, for
    /// `https:`, the [`super::tls::EndpointTls`] client (upstream
    /// `CreateProxyTransport` by default).
    Endpoint { https: bool },
}

/// A resolved upstream location.
#[derive(Clone, Debug)]
pub(crate) struct Upstream {
    pub(crate) via: Via,
    pub(crate) host: Host,
    pub(crate) port: u16,
    /// Proxy kinds: every resolved address must be global unicast
    /// (upstream `address not allowed`).
    pub(crate) proxyable_only: bool,
}

impl Upstream {
    /// `host:port` (`[v6]:port`).
    pub(crate) fn authority(&self) -> String {
        match &self.host {
            Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", self.port),
            Host::Name(n) => format!("{n}:{}", self.port),
        }
    }
}

/// Go `net.IP.IsGlobalUnicast` (IPv4-mapped IPv6 judged as IPv4).
#[must_use]
pub(crate) fn is_global_unicast(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            let link_local = (v6.segments().first().copied().unwrap_or(0) & 0xffc0) == 0xfe80;
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || link_local)
        }
    }
}

/// The default destination restriction refuses `spec.hostNetwork` pods:
/// their "pod IP" is the node's address, so `pods/proxy` / `services/proxy`
/// would otherwise reach node-host listeners (the kubelet, node-local
/// daemons) through the pod proxy. `allow` is the explicit
/// [`NodeProxyConfig::allow_non_global_unicast`](super::NodeProxyConfig)
/// override.
pub(crate) fn guard_host_network(pod: &Pod, allow: bool) -> ApiResult<()> {
    if pod.spec.host_network && !allow {
        return Err(host_network_refused(&pod.metadata.name));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn host_network_refused(pod: &str) -> ApiError {
    ApiError::bad_request(format!(
        "address not allowed: pod {pod:?} uses the host network (spec.hostNetwork); proxying to node-host listeners is refused"
    ))
}

/// The stored Pod (`404 pods "name" not found`).
pub(crate) async fn get_pod<S: KvStore>(
    p: &ApiPipeline<S>,
    ns: &str,
    name: &str,
) -> ApiResult<Pod> {
    p.lookup::<Pod>(ns, name)
        .await?
        .ok_or_else(|| ApiError::not_found(gr("", "pods"), name))
}

/// The UID the kubelet request names so it reaches exactly this Pod (never a
/// same-name previous Pod whose sandbox is still on the node): the kubelet API
/// UID segment grammar (hex digits and dashes, at most 64 bytes; every UID the
/// API server assigns is a UUID). `None` only for a UID outside that grammar.
pub(crate) fn kubelet_pod_uid(pod: &Pod) -> Option<&str> {
    let uid = pod.metadata.uid.as_str();
    (!uid.is_empty() && uid.len() <= 64 && uid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        .then_some(uid)
}

/// Upstream `validateContainer`: the named container must exist (regular,
/// init or ephemeral); without a name, a single-container pod's container is
/// used and anything else is ambiguous (`400`).
pub(crate) fn select_container(pod: &Pod, requested: Option<&str>) -> ApiResult<String> {
    let containers = pod.spec.containers.as_deref().unwrap_or_default();
    let all = || {
        containers
            .iter()
            .map(|c| c.name.as_str())
            .chain(pod.spec.init_containers.iter().map(|c| c.name.as_str()))
            .chain(
                pod.spec
                    .ephemeral_containers
                    .iter()
                    .map(|c| c.ephemeral_container_common.name.as_str()),
            )
    };
    let name = &pod.metadata.name;
    match requested {
        Some(c) if all().any(|n| n == c) => Ok(c.to_owned()),
        Some(c) => Err(ApiError::bad_request(format!(
            "container {c} is not valid for pod {name}"
        ))),
        None => match containers {
            [only] => Ok(only.name.clone()),
            [] => Err(ApiError::bad_request(format!(
                "a container name must be specified for pod {name}"
            ))),
            _ => Err(ApiError::bad_request(format!(
                "a container name must be specified for pod {name}, choose one of: [{}]",
                all().collect::<Vec<_>>().join(" ")
            ))),
        },
    }
}

/// `spec.nodeName`, or `400` for an unscheduled pod.
pub(crate) fn node_of(pod: &Pod) -> ApiResult<&str> {
    let n = pod.spec.node_name.as_str();
    if n.is_empty() {
        return Err(ApiError::bad_request(format!(
            "pod {} does not have a host assigned",
            pod.metadata.name
        )));
    }
    Ok(n)
}

/// `Node.status.declaredFeatures` entry of kubelets that terminate
/// WebSocket exec / attach / port-forward themselves (upstream
/// `ExtendWebSocketsToKubelet`); every other kubelet is assumed to speak
/// SPDY/3.1 only.
pub const KUBELET_WEBSOCKETS_FEATURE: &str = "ExtendWebSocketsToKubelet";

/// A kubelet's address, port and declared streaming capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KubeletEndpoint {
    /// The `Node` name (the identity its serving certificate must carry).
    pub(crate) node: String,
    pub(crate) host: Host,
    pub(crate) port: u16,
    /// The node declares [`KUBELET_WEBSOCKETS_FEATURE`].
    pub(crate) websockets: bool,
}

/// Upstream `GetConnectionInfo`: the preferred `status.addresses` entry,
/// `status.daemonEndpoints.kubeletEndpoint.port` (else `default_port`) and
/// the node's declared features.
pub(crate) async fn kubelet_endpoint<S: KvStore>(
    p: &ApiPipeline<S>,
    node_name: &str,
    preferred: &[String],
    default_port: u16,
) -> ApiResult<KubeletEndpoint> {
    let node = p
        .lookup::<Node>("", node_name)
        .await?
        .ok_or_else(|| ApiError::not_found(gr("", "nodes"), node_name))?;
    let addrs = &node.status.addresses;
    let host = preferred
        .iter()
        .find_map(|t| {
            addrs
                .iter()
                .find(|a| a.type_ == *t && !a.address.is_empty())
        })
        .ok_or_else(|| {
            let known: Vec<String> = addrs
                .iter()
                .map(|a| format!("{}: {}", a.type_, a.address))
                .collect();
            ApiError::unavailable(format!(
                "no preferred addresses found for node {node_name:?}; known addresses: [{}]",
                known.join(", ")
            ))
        })?;
    let port = u16::try_from(node.status.daemon_endpoints.kubelet_endpoint.port)
        .ok()
        .filter(|&p| p != 0)
        .unwrap_or(default_port);
    let websockets = node
        .status
        .declared_features
        .iter()
        .any(|f| f == KUBELET_WEBSOCKETS_FEATURE);
    Ok(KubeletEndpoint {
        node: node_name.to_owned(),
        host: Host::parse(&host.address),
        port,
        websockets,
    })
}

/// Primary pod IP (`status.podIPs[0]`, else `status.podIP`).
fn pod_ip(pod: &Pod) -> Option<IpAddr> {
    pod.status
        .pod_ips
        .first()
        .map_or(pod.status.pod_ip.as_str(), |p| p.ip.as_str())
        .parse()
        .ok()
}

fn numeric_port(s: &str) -> Option<u16> {
    s.parse::<u16>().ok().filter(|&p| p != 0)
}

/// `pods/proxy` target: pod IP + the requested (numeric, or named container)
/// port, else the first declared container port, else the scheme default.
pub(crate) fn pod_proxy_target(pod: &Pod, scheme: &str, port: &str) -> ApiResult<(IpAddr, u16)> {
    let ip = pod_ip(pod).ok_or_else(|| ApiError::bad_request("address not allowed"))?;
    let containers = pod.spec.containers.as_deref().unwrap_or_default();
    let declared = containers.iter().flat_map(|c| c.ports.iter());
    let port = if port.is_empty() {
        containers
            .iter()
            .find_map(|c| c.ports.first())
            .and_then(|p| u16::try_from(p.container_port).ok())
            .filter(|&p| p != 0)
            .unwrap_or(if scheme == "https" { 443 } else { 80 })
    } else if let Some(n) = numeric_port(port) {
        n
    } else {
        let mut named = declared.filter(|p| p.name == port);
        named
            .next()
            .and_then(|p| u16::try_from(p.container_port).ok())
            .filter(|&p| p != 0)
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "pod {} has no container port named {port:?}",
                    pod.metadata.name
                ))
            })?
    };
    Ok((ip, port))
}

/// Upstream Service `ResourceLocation`: a numeric port selects the Service
/// port of that number (its name keys the EndpointSlice port), a name (or
/// `""`) is used directly; a random ready endpoint whose address belongs to
/// a pod in the namespace is chosen (`503` when there is none).
///
/// * Only the Service's own slices are decoded: a stored slice whose bytes
///   cannot contain the `kubernetes.io/service-name: <name>` label (both
///   strings must appear verbatim in the protobuf) is skipped undecoded, and
///   the label is checked exactly after decoding.
/// * Dual-stack: endpoints of the Service's primary IP family
///   (`spec.ipFamilies[0]`) are tried first, the other family only when no
///   primary-family endpoint qualifies.
/// * Unless `allow_host_network`, endpoints backed by `spec.hostNetwork`
///   pods are refused (see [`guard_host_network`]).
pub(crate) async fn service_target<S: KvStore>(
    p: &ApiPipeline<S>,
    ns: &str,
    name: &str,
    port: &str,
    allow_host_network: bool,
) -> ApiResult<(IpAddr, u16)> {
    let svc = p
        .lookup::<Service>(ns, name)
        .await?
        .ok_or_else(|| ApiError::not_found(gr("", "services"), name))?;
    let port_name = match port.parse::<i64>() {
        Ok(n) => svc
            .spec
            .ports
            .iter()
            .find(|sp| i64::from(sp.port) == n)
            .map(|sp| sp.name.clone())
            .ok_or_else(|| {
                ApiError::unavailable(format!("no service port {n} found for service {name:?}"))
            })?,
        Err(_) => port.to_owned(),
    };
    let primary = svc.spec.ip_families.first().map(String::as_str);
    let slices = service_slices(p, ns, name).await?;
    // (primary family, address, port, pod)
    let mut candidates: Vec<(bool, IpAddr, u16, String)> = Vec::new();
    for s in &slices {
        if s.address_type == "FQDN" {
            continue;
        }
        let Some(sp) = s
            .ports
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|sp| sp.name.as_deref().unwrap_or("") == port_name)
        else {
            continue;
        };
        let Some(num) = sp
            .port
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&n| n != 0)
        else {
            continue;
        };
        for ep in s.endpoints.as_deref().unwrap_or_default() {
            if ep.conditions.ready == Some(false) {
                continue;
            }
            let Some(addr) = ep
                .addresses
                .as_deref()
                .and_then(<[String]>::first)
                .and_then(|a| a.parse::<IpAddr>().ok())
            else {
                continue;
            };
            let Some(tr) = ep.target_ref.as_deref() else {
                continue;
            };
            if tr.kind == "Pod" && tr.namespace == ns && !tr.name.is_empty() {
                let is_primary = primary.is_none_or(|f| f == family_of(addr));
                candidates.push((is_primary, addr, num, tr.name.clone()));
            }
        }
    }
    let mut host_network_only = false;
    for want_primary in [true, false] {
        let group: Vec<&(bool, IpAddr, u16, String)> =
            candidates.iter().filter(|c| c.0 == want_primary).collect();
        let n = group.len();
        let start = random_index(n);
        for i in 0..n {
            let Some(&&(_, addr, num, ref pod_name)) = group.get((start + i) % n) else {
                continue;
            };
            // Upstream `isValidAddress`: only proxy to addresses that are pods.
            let Some(pod) = p.lookup::<Pod>(ns, pod_name).await? else {
                continue;
            };
            let owns = pod.status.pod_ip.parse::<IpAddr>().ok() == Some(addr)
                || pod
                    .status
                    .pod_ips
                    .iter()
                    .any(|pi| pi.ip.parse::<IpAddr>().ok() == Some(addr));
            if !owns {
                continue;
            }
            if guard_host_network(&pod, allow_host_network).is_err() {
                host_network_only = true;
                continue;
            }
            return Ok((addr, num));
        }
    }
    if host_network_only {
        return Err(ApiError::bad_request(format!(
            "address not allowed: every ready endpoint of service {name:?} is a host-network pod (spec.hostNetwork); proxying to node-host listeners is refused"
        )));
    }
    Err(ApiError::unavailable(format!(
        "no endpoints available for service {name:?}"
    )))
}

/// `IPv4` / `IPv6` (`spec.ipFamilies` vocabulary).
const fn family_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IPv4",
        IpAddr::V6(_) => "IPv6",
    }
}

/// Whether `needle` occurs in `hay`.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// The EndpointSlices labelled `kubernetes.io/service-name: <service>` in
/// `ns`. Entries are pre-filtered on their raw bytes (the label key and the
/// service name must both occur in the encoding), so the other services'
/// slices are never decoded; survivors are decoded and matched exactly.
async fn service_slices<S: KvStore>(
    p: &ApiPipeline<S>,
    ns: &str,
    service: &str,
) -> ApiResult<Vec<EndpointSlice>> {
    let (entries, _rev) = p
        .list_entries(&registry::ENDPOINTSLICES.collection_prefix(ns), None)
        .await
        .map_err(|e| ApiError::store(gr("discovery.k8s.io", "endpointslices"), "", &e))?;
    let mut out = Vec::new();
    for e in &entries {
        if !(contains(&e.value, SERVICE_NAME_LABEL.as_bytes())
            && contains(&e.value, service.as_bytes()))
        {
            continue;
        }
        let s: EndpointSlice = decode_stored(e)?;
        let owned = s
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(SERVICE_NAME_LABEL))
            .is_some_and(|v| v == service);
        if owned {
            out.push(s);
        }
    }
    Ok(out)
}

fn random_index(n: usize) -> usize {
    if n < 2 {
        return 0;
    }
    let mut b = [0_u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).is_err() {
        return 0;
    }
    let r = u64::from_le_bytes(b);
    usize::try_from(r % u64::try_from(n).unwrap_or(u64::MAX)).unwrap_or(0)
}

/// `nodes/proxy` target: the kubelet of `node` (no port, or the kubelet
/// port) over the verified kubelet transport, else `scheme://address:port`
/// over the proxy transport.
pub(crate) fn node_proxy_target(
    node: &str,
    kubelet: (Host, u16),
    scheme: &str,
    port: &str,
) -> ApiResult<Upstream> {
    let (host, kport) = kubelet;
    if port.is_empty() || numeric_port(port) == Some(kport) {
        return Ok(Upstream {
            via: Via::Kubelet {
                node: node.to_owned(),
            },
            host,
            port: kport,
            proxyable_only: true,
        });
    }
    let port = numeric_port(port)
        .ok_or_else(|| ApiError::bad_request(format!("invalid node port {port:?}")))?;
    Ok(Upstream {
        via: Via::Backend {
            https: scheme == "https",
        },
        host,
        port,
        proxyable_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{Container, ContainerPort};

    fn pod(containers: &[(&str, &[(&str, i32)])]) -> Pod {
        let mut p = Pod::default();
        p.metadata.name = "web".to_owned();
        p.spec.containers = Some(
            containers
                .iter()
                .map(|(n, ports)| Container {
                    name: (*n).to_owned(),
                    ports: ports
                        .iter()
                        .map(|(pn, cp)| ContainerPort {
                            name: (*pn).to_owned(),
                            container_port: *cp,
                            ..ContainerPort::default()
                        })
                        .collect(),
                    ..Container::default()
                })
                .collect(),
        );
        p.status.pod_ip = "10.1.2.3".to_owned();
        p
    }

    #[test]
    fn container_selection_matches_upstream() {
        let one = pod(&[("app", &[])]);
        assert_eq!(select_container(&one, None).unwrap(), "app");
        assert_eq!(select_container(&one, Some("app")).unwrap(), "app");
        assert_eq!(select_container(&one, Some("x")).unwrap_err().code(), 400);
        let two = pod(&[("a", &[]), ("b", &[])]);
        let e = select_container(&two, None).unwrap_err();
        assert_eq!(e.code(), 400);
        assert_eq!(
            e.message(),
            "a container name must be specified for pod web, choose one of: [a b]"
        );
        assert_eq!(select_container(&pod(&[]), None).unwrap_err().code(), 400);
        assert_eq!(node_of(&one).unwrap_err().code(), 400);
    }

    #[test]
    fn pod_proxy_ports() {
        let p = pod(&[("a", &[]), ("b", &[("http", 8080), ("metrics", 9090)])]);
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(pod_proxy_target(&p, "", "").unwrap(), (ip, 8080));
        assert_eq!(pod_proxy_target(&p, "", "metrics").unwrap(), (ip, 9090));
        assert_eq!(pod_proxy_target(&p, "", "81").unwrap(), (ip, 81));
        assert_eq!(pod_proxy_target(&p, "", "nope").unwrap_err().code(), 400);
        assert_eq!(
            pod_proxy_target(&pod(&[("a", &[])]), "https", "").unwrap(),
            (ip, 443)
        );
    }

    #[test]
    fn host_network_pods_are_refused_unless_allowed() {
        let mut p = pod(&[("a", &[])]);
        assert!(guard_host_network(&p, false).is_ok());
        p.spec.host_network = true;
        let e = guard_host_network(&p, false).unwrap_err();
        assert_eq!(e.code(), 400);
        assert!(
            e.message().starts_with("address not allowed"),
            "{}",
            e.message()
        );
        assert!(guard_host_network(&p, true).is_ok());
    }

    #[test]
    fn byte_prefilter_and_families() {
        assert!(contains(
            b"xxkubernetes.io/service-nameyy",
            SERVICE_NAME_LABEL.as_bytes()
        ));
        assert!(!contains(
            b"kubernetes.io/service",
            SERVICE_NAME_LABEL.as_bytes()
        ));
        assert!(contains(b"abc", b""));
        assert_eq!(family_of("10.0.0.1".parse().unwrap()), "IPv4");
        assert_eq!(family_of("fd00::1".parse().unwrap()), "IPv6");
    }

    #[test]
    fn global_unicast_like_go() {
        for (ip, want) in [
            ("10.0.0.1", true),
            ("8.8.8.8", true),
            ("127.0.0.1", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("169.254.1.1", false),
            ("224.0.0.1", false),
            ("2001:db8::1", true),
            ("::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:10.0.0.1", true),
        ] {
            assert_eq!(is_global_unicast(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn node_targets() {
        let k = (Host::Ip("10.0.0.9".parse().unwrap()), 10250);
        let kubelet = Via::Kubelet {
            node: "n1".to_owned(),
        };
        let t = node_proxy_target("n1", k.clone(), "", "").unwrap();
        assert_eq!((&t.via, t.port), (&kubelet, 10250));
        let t = node_proxy_target("n1", k.clone(), "", "10250").unwrap();
        assert_eq!(t.via, kubelet);
        let t = node_proxy_target("n1", k.clone(), "https", "9100").unwrap();
        assert_eq!((&t.via, t.port), (&Via::Backend { https: true }, 9100));
        assert_eq!(t.authority(), "10.0.0.9:9100");
        assert_eq!(node_proxy_target("n1", k, "", "x").unwrap_err().code(), 400);
    }
}
