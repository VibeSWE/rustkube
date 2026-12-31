//! Kubernetes networking warnings, emitted after successful validation.
//! Field paths are formatted lazily so canonical addresses allocate nothing.

use std::fmt::Display;
use std::net::IpAddr;

use rk_api_core::Service;
use rk_api_discovery::EndpointSlice;
use rk_api_meta::validation::{parse_cidr_sloppy, parse_ip_sloppy};
use rk_api_networking::{NetworkPolicy, NetworkPolicyPeer};

/// Compare the standard formatter's output in place, without building an
/// intermediate string for each IPv6 address or prefix.
fn matches_display(value: &str, canonical: std::fmt::Arguments<'_>) -> bool {
    struct Remaining<'a>(&'a str);
    impl std::fmt::Write for Remaining<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.strip_prefix(s).ok_or(std::fmt::Error)?;
            Ok(())
        }
    }
    let mut remaining = Remaining(value);
    std::fmt::write(&mut remaining, canonical).is_ok() && remaining.0.is_empty()
}

/// The built-in EndpointSlice controllers already normalize IPs. FQDN
/// deprecation is reported on create only, even for controller-owned slices.
pub(super) fn endpoint_slice(slice: &EndpointSlice, create: bool) -> Vec<String> {
    let mut out = Vec::new();
    if create && slice.address_type == "FQDN" {
        out.push("spec.addressType: FQDN endpoints are deprecated".to_owned());
    }
    if matches!(
        slice
            .metadata
            .label("endpointslice.kubernetes.io/managed-by"),
        Some("endpointslice-controller.k8s.io" | "endpointslicemirroring-controller.k8s.io")
    ) {
        return out;
    }
    for (i, ep) in slice.endpoints.iter().flatten().enumerate() {
        for (j, addr) in ep.addresses.iter().flatten().enumerate() {
            warn_ip(
                &mut out,
                format_args!("endpoints[{i}].addresses[{j}]"),
                addr,
            );
        }
    }
    out
}

/// apimachinery `GetWarningsForIP`. Updates may retain pre-strict addresses.
fn warn_ip(out: &mut Vec<String>, path: impl Display, value: &str) {
    let Ok(ip) = value.parse::<IpAddr>() else {
        if let Some(ip) = parse_ip_sloppy(value) {
            nonstandard_ip(out, path, value, ip);
        }
        return;
    };
    if ip.is_ipv4() {
        return;
    }
    if ip.to_canonical().is_ipv4() {
        nonstandard_ip(out, path, value, ip);
    } else if !matches_display(value, format_args!("{ip}")) {
        out.push(format!(
            "{path}: IPv6 address {value:?} should be in RFC 5952 canonical format (\"{ip}\")"
        ));
    }
}

#[cold]
fn nonstandard_ip(out: &mut Vec<String>, path: impl Display, value: &str, ip: IpAddr) {
    out.push(format!(
        "{path}: non-standard IP address {value:?} is invalid: use \"{}\"",
        ip.to_canonical()
    ));
}

/// apimachinery `GetWarningsForCIDR`. An ambiguous network with leading
/// zeroes produces both warnings, in that order.
fn warn_cidr(out: &mut Vec<String>, path: impl Display, value: &str) {
    let Some((ip, network, bits)) = parse_cidr_sloppy(value) else {
        return;
    };
    let Some((address, prefix)) = value.split_once('/') else {
        return;
    };
    let masked = network.to_canonical();
    let network_bits = if masked.is_ipv4() && network.is_ipv6() {
        bits.saturating_sub(96)
    } else {
        bits
    };
    let ambiguous = ip.to_canonical() != masked;
    if ambiguous {
        let width = if ip.is_ipv4() { 32 } else { 128 };
        out.push(format!("{path}: CIDR value {value:?} is ambiguous in this context (should be \"{masked}/{network_bits}\" or \"{}/{width}\"?)", ip.to_canonical()));
    }
    if (prefix.len() > 1 && prefix.starts_with('0'))
        || address.parse::<IpAddr>().is_err()
        || ip != ip.to_canonical()
    {
        out.push(format!(
            "{path}: non-standard CIDR value {value:?} is invalid: use \"{masked}/{network_bits}\""
        ));
    } else if !ambiguous
        && ip.is_ipv6()
        && !matches_display(value, format_args!("{network}/{bits}"))
    {
        out.push(format!("{path}: IPv6 CIDR value {value:?} should be in RFC 5952 canonical format (\"{network}/{bits}\")"));
    }
}

fn peers(out: &mut Vec<String>, path: impl Display, peers: &[NetworkPolicyPeer]) {
    for (j, peer) in peers.iter().enumerate() {
        let Some(block) = &peer.ip_block else {
            continue;
        };
        warn_cidr(out, format_args!("{path}[{j}].ipBlock.cidr"), &block.cidr);
        for (k, value) in block.except.iter().enumerate() {
            warn_cidr(out, format_args!("{path}[{j}].ipBlock.except[{k}]"), value);
        }
    }
}

/// `pkg/registry/networking/networkpolicy/strategy.go` visits ingress before egress.
pub(super) fn network_policy(policy: &NetworkPolicy) -> Vec<String> {
    let mut out = Vec::new();
    for (i, rule) in policy.spec.ingress.iter().enumerate() {
        peers(&mut out, format_args!("spec.ingress[{i}].from"), &rule.from);
    }
    for (i, rule) in policy.spec.egress.iter().enumerate() {
        peers(&mut out, format_args!("spec.egress[{i}].to"), &rule.to);
    }
    out
}

/// Shared by the Ingress and Service status strategies. The warning path
/// points to the list entry, while validation errors use its `ip` field.
pub(super) fn load_balancer_status<'a>(addresses: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out = Vec::new();
    for (i, ip) in addresses.enumerate() {
        if !ip.is_empty() {
            warn_ip(
                &mut out,
                format_args!("status.loadBalancer.ingress[{i}]"),
                ip,
            );
        }
    }
    out
}

/// `pkg/api/service/warnings.go` (`GetWarningsForService`).
pub(super) fn service(svc: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let spec = &svc.spec;
    if svc
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key("service.kubernetes.io/topology-aware-hints"))
    {
        out.push("annotation service.kubernetes.io/topology-aware-hints is deprecated, please use service.kubernetes.io/topology-mode instead".into());
    }
    if !matches!(spec.cluster_ip.as_str(), "" | "None") {
        for (i, ip) in spec.cluster_ips.iter().enumerate() {
            warn_ip(&mut out, format_args!("spec.clusterIPs[{i}]"), ip);
        }
    }
    let headless = spec.type_ == "ClusterIP" && spec.cluster_ip == "None";
    if headless {
        if !spec.load_balancer_ip.is_empty() {
            out.push("spec.loadBalancerIP is ignored for headless services".into());
        }
        if !spec.external_ips.is_empty() {
            out.push("spec.externalIPs is ignored for headless services".into());
        }
        if spec.session_affinity != "None" {
            out.push("spec.SessionAffinity is ignored for headless services".into());
        }
    }
    for (i, ip) in spec.external_ips.iter().enumerate() {
        warn_ip(&mut out, format_args!("spec.externalIPs[{i}]"), ip);
    }
    if !spec.external_ips.is_empty() && !headless && spec.type_ != "ExternalName" {
        out.push(
            "spec.externalIPs is deprecated and may no longer be implemented in some clusters"
                .into(),
        );
    }
    if !spec.load_balancer_ip.is_empty() {
        warn_ip(&mut out, "spec.loadBalancerIP", &spec.load_balancer_ip);
    }
    for (i, cidr) in spec.load_balancer_source_ranges.iter().enumerate() {
        warn_cidr(
            &mut out,
            format_args!("spec.loadBalancerSourceRanges[{i}]"),
            cidr,
        );
    }
    if spec.type_ == "ExternalName" && !spec.external_ips.is_empty() {
        out.push("spec.externalIPs is ignored when spec.type is \"ExternalName\"".into());
    }
    if spec.type_ != "ExternalName" && !spec.external_name.is_empty() {
        out.push("spec.externalName is ignored when spec.type is not \"ExternalName\"".into());
    }
    if spec.traffic_distribution.as_deref() == Some("PreferClose") {
        out.push(
            "spec.trafficDistribution: \"PreferClose\" is deprecated; use \"PreferSameZone\""
                .into(),
        );
    }
    out
}

/// Kubernetes `endpointsWarnings` skips addresses normalized by the Endpoints
/// controller. User-managed subsets can retain pre-strict IP spellings.
pub(super) fn endpoints(ep: &rk_api_core::Endpoints) -> Vec<String> {
    let mut out = Vec::new();
    if ep
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get("endpoints.kubernetes.io/managed-by"))
        .is_some_and(|owner| owner == "endpoint-controller")
    {
        return out;
    }
    for (i, subset) in ep.subsets.iter().enumerate() {
        for (field, addresses) in [
            ("addresses", &subset.addresses),
            ("notReadyAddresses", &subset.not_ready_addresses),
        ] {
            for (j, address) in addresses.iter().enumerate() {
                warn_ip(
                    &mut out,
                    format_args!("subsets[{i}].{field}[{j}].ip"),
                    &address.ip,
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_network_warnings_follow_apimachinery_order_and_mask_width() {
        let mut out = Vec::new();
        warn_cidr(&mut out, "addr", "010.002.0.1/08");
        warn_cidr(&mut out, "addr", "::ffff:192.0.2.1/120");
        warn_ip(&mut out, "addr", "::ffff:192.0.2.1");
        warn_ip(&mut out, "addr", "10.020.0.1");
        assert_eq!(
            out,
            [
                r#"addr: CIDR value "010.002.0.1/08" is ambiguous in this context (should be "10.0.0.0/8" or "10.2.0.1/32"?)"#,
                r#"addr: non-standard CIDR value "010.002.0.1/08" is invalid: use "10.0.0.0/8""#,
                r#"addr: CIDR value "::ffff:192.0.2.1/120" is ambiguous in this context (should be "192.0.2.0/24" or "192.0.2.1/128"?)"#,
                r#"addr: non-standard CIDR value "::ffff:192.0.2.1/120" is invalid: use "192.0.2.0/24""#,
                r#"addr: non-standard IP address "::ffff:192.0.2.1" is invalid: use "192.0.2.1""#,
                r#"addr: non-standard IP address "10.020.0.1" is invalid: use "10.20.0.1""#,
            ]
        );
    }
}
