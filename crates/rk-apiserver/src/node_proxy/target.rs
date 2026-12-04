//! Upstream target resolution from storage (upstream `pod.LogLocation`,
//! `streamLocation`, `pod.ResourceLocation`, `node.ResourceLocation`,
//! Service `ResourceLocation` + `proxy.RandomEndpoint`).

use std::net::IpAddr;

use rk_api_core::{Node, Pod, Service};
use rk_api_discovery::EndpointSlice;
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// Verified-kubelet mTLS transport.
    Kubelet,
    /// Plain (`http:`) or backend-CA verified (`https:`) proxy transport.
    Backend { https: bool },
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

/// Upstream `GetConnectionInfo`: the preferred `status.addresses` entry and
/// `status.daemonEndpoints.kubeletEndpoint.port` (else `default_port`).
pub(crate) async fn kubelet_endpoint<S: KvStore>(
    p: &ApiPipeline<S>,
    node_name: &str,
    preferred: &[String],
    default_port: u16,
) -> ApiResult<(Host, u16)> {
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
    Ok((Host::parse(&host.address), port))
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
pub(crate) async fn service_target<S: KvStore>(
    p: &ApiPipeline<S>,
    ns: &str,
    name: &str,
    port: &str,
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
    let slices: Vec<EndpointSlice> = p.list_all::<EndpointSlice>(ns).await?;
    let mut candidates: Vec<(IpAddr, u16, String)> = Vec::new();
    for s in &slices {
        let owned = s
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(SERVICE_NAME_LABEL))
            .is_some_and(|v| v == name);
        if !owned || s.address_type == "FQDN" {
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
                candidates.push((addr, num, tr.name.clone()));
            }
        }
    }
    let n = candidates.len();
    let start = random_index(n);
    for i in 0..n {
        let Some((addr, num, pod_name)) = candidates.get((start + i) % n) else {
            continue;
        };
        // Upstream `isValidAddress`: only proxy to addresses that are pods.
        let Some(pod) = p.lookup::<Pod>(ns, pod_name).await? else {
            continue;
        };
        let owns = pod.status.pod_ip.parse::<IpAddr>().ok() == Some(*addr)
            || pod
                .status
                .pod_ips
                .iter()
                .any(|pi| pi.ip.parse::<IpAddr>().ok() == Some(*addr));
        if owns {
            return Ok((*addr, *num));
        }
    }
    Err(ApiError::unavailable(format!(
        "no endpoints available for service {name:?}"
    )))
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

/// `nodes/proxy` target: the kubelet (no port, or the kubelet port) over the
/// verified kubelet transport, else `scheme://address:port` over the proxy
/// transport.
pub(crate) fn node_proxy_target(
    kubelet: (Host, u16),
    scheme: &str,
    port: &str,
) -> ApiResult<Upstream> {
    let (host, kport) = kubelet;
    if port.is_empty() || numeric_port(port) == Some(kport) {
        return Ok(Upstream {
            via: Via::Kubelet,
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
        let t = node_proxy_target(k.clone(), "", "").unwrap();
        assert_eq!((t.via, t.port), (Via::Kubelet, 10250));
        let t = node_proxy_target(k.clone(), "", "10250").unwrap();
        assert_eq!(t.via, Via::Kubelet);
        let t = node_proxy_target(k.clone(), "https", "9100").unwrap();
        assert_eq!((t.via, t.port), (Via::Backend { https: true }, 9100));
        assert_eq!(t.authority(), "10.0.0.9:9100");
        assert_eq!(node_proxy_target(k, "", "x").unwrap_err().code(), 400);
    }
}
