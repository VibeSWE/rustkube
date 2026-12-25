//! What a `core/v1` Service asks of the load balancer, and the names that
//! mark what RustKube owns.
//!
//! **Which Services.** `spec.type: LoadBalancer` with `spec.loadBalancerClass`
//! unset or [`CLASS`]. Any other class belongs to another implementation
//! (MetalLB, the Tailscale operator, a cloud controller) and is never
//! touched.
//!
//! **Ownership.** The controller adds [`FINALIZER`] before it writes any
//! address and removes it only after the address is released, so a Service
//! carrying it is one whose `status.loadBalancer` RustKube wrote. That is
//! also what lets the controller clean up after itself when the feature is
//! turned off (`--lb-mode=off`) without touching other implementations'
//! Services.
//!
//! [`FINALIZER_CLEANUP`], the name Kubernetes itself uses, goes on and comes
//! off together with it for tools that look for that one. It never marks a
//! Service as RustKube's, because cloud controllers use it too.
//!
//! **Annotations.** Each setting has a RustKube spelling and MetalLB's two
//! spellings, so manifests written for MetalLB work unchanged. Setting two
//! spellings to different values is an error, never a silent pick.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rk_api_core::Service;

use crate::ipam::{FamilyPolicy, PortKey, Protocol, Request, SvcKey};
use crate::pool::Family;

/// `spec.loadBalancerClass` RustKube implements (besides unset).
pub const CLASS: &str = "rustkube.io/lb";
/// Finalizer marking a Service whose load-balancer addresses RustKube owns.
pub const FINALIZER: &str = "lb.rustkube.io/release";
/// Upstream's finalizer for load balancers (`k8s.io/cloud-provider`,
/// `LoadBalancerCleanupFinalizer`), carried next to [`FINALIZER`].
pub const FINALIZER_CLEANUP: &str = "service.kubernetes.io/load-balancer-cleanup";
/// Requested addresses (comma-separated, at most one per family).
pub const ANNOTATION_IPS: [&str; 3] = [
    "lb.rustkube.io/load-balancer-ips",
    "metallb.io/loadBalancerIPs",
    "metallb.universe.tf/loadBalancerIPs",
];
/// Address pool to allocate from.
pub const ANNOTATION_POOL: [&str; 3] = [
    "lb.rustkube.io/address-pool",
    "metallb.io/address-pool",
    "metallb.universe.tf/address-pool",
];
/// Sharing key: Services with the same key may share an address.
///
/// The key is matched across namespaces, as in MetalLB: Services in
/// different namespaces with the same key (and non-clashing ports) share one
/// address. Anyone allowed to create LoadBalancer Services can therefore
/// join an existing shared address by reusing its key; use separate pools
/// (`address-pool`) to keep tenants apart.
pub const ANNOTATION_SHARED: [&str; 3] = [
    "lb.rustkube.io/allow-shared-ip",
    "metallb.io/allow-shared-ip",
    "metallb.universe.tf/allow-shared-ip",
];
/// Written by the controller in layer-2 mode: `ip=node[,ip=node]`, the node
/// announcing each address.
pub const ANNOTATION_ANNOUNCED_BY: &str = "lb.rustkube.io/announced-by";
/// Upstream well-known Node label excluding a node from external load
/// balancers.
pub const LABEL_EXCLUDE_NODE: &str = "node.kubernetes.io/exclude-from-external-load-balancers";

/// `true` for `type: LoadBalancer` with a class RustKube implements.
#[must_use]
pub fn class_is_ours(svc: &Service) -> bool {
    svc.spec.type_ == "LoadBalancer"
        && svc
            .spec
            .load_balancer_class
            .as_deref()
            .is_none_or(|c| c == CLASS)
}

/// `true` when the Service should hold load-balancer addresses now (ours and
/// not being deleted).
#[must_use]
pub fn wants_addresses(svc: &Service) -> bool {
    class_is_ours(svc) && svc.metadata.deletion_timestamp.is_none()
}

/// `true` when RustKube owns the Service's load-balancer status.
#[must_use]
pub fn is_owned(svc: &Service) -> bool {
    svc.metadata.finalizers.iter().any(|f| f == FINALIZER)
}

/// Adds the finalizers a Service with RustKube's addresses carries; `true`
/// when one was missing (a Service served by a release that only knew
/// [`FINALIZER`] gets the other one here).
pub fn add_finalizers(svc: &mut Service) -> bool {
    let mut added = false;
    for f in [FINALIZER, FINALIZER_CLEANUP] {
        if !svc.metadata.finalizers.iter().any(|have| have == f) {
            svc.metadata.finalizers.push(f.to_owned());
            added = true;
        }
    }
    added
}

/// Removes both finalizers. Only for a Service RustKube owns ([`is_owned`]).
pub fn remove_finalizers(svc: &mut Service) {
    svc.metadata
        .finalizers
        .retain(|f| f != FINALIZER && f != FINALIZER_CLEANUP);
}

/// The Service's key.
#[must_use]
pub fn key(svc: &Service) -> SvcKey {
    SvcKey::new(&svc.metadata.namespace, &svc.metadata.name)
}

/// The IP addresses in `status.loadBalancer.ingress` (hostnames and
/// unparsable entries skipped), in order.
#[must_use]
pub fn status_ips(svc: &Service) -> Vec<IpAddr> {
    svc.status
        .load_balancer
        .ingress
        .iter()
        .filter_map(|i| i.ip.trim().parse().ok())
        .collect()
}

/// Canonical `k=v,...` of the selector when `externalTrafficPolicy: Local`.
#[must_use]
pub fn local_selector(svc: &Service) -> Option<String> {
    (svc.spec.external_traffic_policy == "Local").then(|| {
        svc.spec
            .selector
            .as_ref()
            .map(|sel| {
                sel.iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    })
}

/// The Service's families (`ipFamilies[0]` is the primary; an empty list,
/// which defaulting never leaves, reads as IPv4 single-stack).
#[must_use]
pub fn family_policy(svc: &Service) -> FamilyPolicy {
    let primary = svc
        .spec
        .ip_families
        .first()
        .and_then(|f| Family::parse(f))
        .unwrap_or(Family::V4);
    match svc.spec.ip_family_policy.as_deref() {
        Some("PreferDualStack") => FamilyPolicy::PreferDual(primary),
        Some("RequireDualStack") => FamilyPolicy::RequireDual(primary),
        _ => FamilyPolicy::Single(primary),
    }
}

/// The value of one setting across its spellings.
///
/// # Errors
/// Two spellings set to different values.
pub fn annotation<'a>(
    annotations: Option<&'a BTreeMap<String, String>>,
    spellings: &[&str],
) -> Result<Option<&'a str>, String> {
    let mut found: Option<(&str, &str)> = None;
    for name in spellings {
        let Some(v) = annotations.and_then(|a| a.get(*name)) else {
            continue;
        };
        let v = v.trim();
        match found {
            Some((first, prev)) if prev != v => {
                return Err(format!(
                    "annotations {first} ({prev:?}) and {name} ({v:?}) disagree; keep one"
                ));
            }
            Some(_) => {}
            None => found = Some((name, v)),
        }
    }
    Ok(found.map(|(_, v)| v).filter(|v| !v.is_empty()))
}

/// The allocator request of `svc`.
///
/// # Errors
/// An operator-facing message: an unparsable requested address, conflicting
/// spellings, or `spec.loadBalancerIP` disagreeing with the annotation.
pub fn request(svc: &Service) -> Result<Request, String> {
    let ann = svc.metadata.annotations.as_ref();
    let mut requested: Vec<IpAddr> = Vec::new();
    if let Some(list) = annotation(ann, &ANNOTATION_IPS)? {
        for part in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let ip: IpAddr = part.parse().map_err(|e| {
                format!(
                    "{} value {part:?} is not an IP address: {e}",
                    ANNOTATION_IPS[0]
                )
            })?;
            if !requested.contains(&ip) {
                requested.push(ip);
            }
        }
    }
    let legacy = svc.spec.load_balancer_ip.trim();
    if !legacy.is_empty() {
        let ip: IpAddr = legacy
            .parse()
            .map_err(|e| format!("spec.loadBalancerIP {legacy:?} is not an IP address: {e}"))?;
        if requested.is_empty() {
            requested.push(ip);
        } else if !requested.contains(&ip) {
            return Err(format!(
                "spec.loadBalancerIP {ip} is not among the {} addresses; set only one of them",
                ANNOTATION_IPS[0]
            ));
        }
    }
    let ports = ports(svc)?;
    Ok(Request {
        key: key(svc),
        families: family_policy(svc),
        requested,
        pool: annotation(ann, &ANNOTATION_POOL)?.map(str::to_owned),
        sharing_key: annotation(ann, &ANNOTATION_SHARED)?.map(str::to_owned),
        ports,
        local_selector: local_selector(svc),
    })
}

/// The Service's `(protocol, port)` set.
///
/// # Errors
/// A port with a protocol other than TCP, UDP or SCTP.
pub fn ports(svc: &Service) -> Result<BTreeSet<PortKey>, String> {
    let mut out = BTreeSet::new();
    for p in &svc.spec.ports {
        let protocol = Protocol::parse(&p.protocol)
            .ok_or_else(|| format!("port {} has unknown protocol {:?}", p.port, p.protocol))?;
        if let Ok(port) = u16::try_from(p.port) {
            out.insert(PortKey { protocol, port });
        }
    }
    Ok(out)
}

/// Parses [`ANNOTATION_ANNOUNCED_BY`] (`ip=node,...`); malformed entries are
/// skipped.
#[must_use]
pub fn parse_announced_by(value: &str) -> BTreeMap<IpAddr, String> {
    value
        .split(',')
        .filter_map(|e| {
            let (ip, node) = e.split_once('=')?;
            let node = node.trim();
            (!node.is_empty())
                .then(|| ip.trim().parse().ok().map(|ip| (ip, node.to_owned())))
                .flatten()
        })
        .collect()
}

/// Formats [`ANNOTATION_ANNOUNCED_BY`] (sorted by address).
#[must_use]
pub fn format_announced_by(map: &BTreeMap<IpAddr, String>) -> String {
    map.iter()
        .map(|(ip, node)| format!("{ip}={node}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use rk_api_core::ServicePort;

    use super::*;

    fn svc() -> Service {
        let mut s = Service::default();
        s.metadata.namespace = "ns".to_owned();
        s.metadata.name = "web".to_owned();
        s.spec.type_ = "LoadBalancer".to_owned();
        s.spec.ip_families = vec!["IPv4".to_owned()];
        s.spec.ports = vec![
            ServicePort {
                port: 80,
                ..ServicePort::default()
            },
            ServicePort {
                port: 53,
                protocol: "UDP".to_owned(),
                ..ServicePort::default()
            },
        ];
        s
    }

    fn annotate(s: &mut Service, k: &str, v: &str) {
        s.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(k.to_owned(), v.to_owned());
    }

    #[test]
    fn class_selection() {
        let mut s = svc();
        assert!(class_is_ours(&s));
        s.spec.load_balancer_class = Some(CLASS.to_owned());
        assert!(class_is_ours(&s));
        s.spec.load_balancer_class = Some("tailscale".to_owned());
        assert!(!class_is_ours(&s));
        s.spec.load_balancer_class = None;
        s.spec.type_ = "NodePort".to_owned();
        assert!(!class_is_ours(&s));
    }

    #[test]
    fn metallb_spellings_are_accepted_and_conflicts_refused() {
        let mut s = svc();
        annotate(
            &mut s,
            "metallb.universe.tf/loadBalancerIPs",
            "10.0.0.5, fd00::5",
        );
        annotate(&mut s, "metallb.io/address-pool", "lan");
        annotate(&mut s, "metallb.io/allow-shared-ip", "web");
        let r = request(&s).unwrap();
        assert_eq!(
            r.requested,
            vec![
                "10.0.0.5".parse::<IpAddr>().unwrap(),
                "fd00::5".parse().unwrap()
            ]
        );
        assert_eq!(r.pool.as_deref(), Some("lan"));
        assert_eq!(r.sharing_key.as_deref(), Some("web"));
        assert_eq!(r.ports.len(), 2);
        annotate(&mut s, "lb.rustkube.io/address-pool", "dmz");
        assert!(request(&s).unwrap_err().contains("disagree"));
    }

    #[test]
    fn legacy_load_balancer_ip_merges_or_conflicts() {
        let mut s = svc();
        s.spec.load_balancer_ip = "10.0.0.7".to_owned();
        assert_eq!(request(&s).unwrap().requested.len(), 1);
        annotate(&mut s, ANNOTATION_IPS[0], "10.0.0.8");
        assert!(request(&s).is_err());
        s.spec.load_balancer_ip = "bogus".to_owned();
        assert!(request(&s).is_err());
    }

    #[test]
    fn local_policy_selector_is_canonical() {
        let mut s = svc();
        assert_eq!(local_selector(&s), None);
        s.spec.external_traffic_policy = "Local".to_owned();
        s.spec.selector = Some(BTreeMap::from([
            ("b".to_owned(), "2".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ]));
        assert_eq!(local_selector(&s).as_deref(), Some("a=1,b=2"));
    }

    #[test]
    fn announced_by_round_trips() {
        let m = parse_announced_by(" 10.0.0.1=node-a,fd00::1=node-b,junk,=x,10.0.0.2= ");
        assert_eq!(m.len(), 2);
        assert_eq!(parse_announced_by(&format_announced_by(&m)), m);
    }
}
