//! `discovery.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/discovery/validation` (Kubernetes v1.37.3)
//! for `EndpointSlice`.

use std::net::IpAddr;

use rk_api_core::validation::validate_non_special_ip;

use crate::discovery_v1::{Endpoint, EndpointHints, EndpointPort, EndpointSlice};

pub use rk_api_meta::validation::*;

/// `supportedAddressTypes` (sorted).
pub const ADDRESS_TYPES: [&str; 3] = ["FQDN", "IPv4", "IPv6"];
/// `maxEndpoints`.
pub const MAX_ENDPOINTS: usize = 1000;
/// `maxAddresses` per endpoint.
pub const MAX_ADDRESSES: usize = 100;
/// `maxPorts`.
pub const MAX_PORTS: usize = 20_000;
/// `maxTopologyLabels`.
pub const MAX_TOPOLOGY_LABELS: usize = 16;
/// `maxZoneHints` / `maxNodeHints`.
pub const MAX_HINTS: usize = 8;

const PROTOCOLS: [&str; 3] = ["SCTP", "TCP", "UDP"];

fn too_many(path: &FieldPath, actual: usize, max: usize) -> FieldError {
    let to_i64 = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    FieldError::too_many(path, to_i64(actual), to_i64(max))
}

/// `validation.IsFullyQualifiedDomainName`.
fn validate_fqdn(name: &str, path: &FieldPath) -> ErrorList {
    if name.is_empty() {
        return FieldError::required(path, "").into();
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let errs = is_dns1123_subdomain(name);
    if !errs.is_empty() {
        return FieldError::invalid(path, name, errs.join(",")).into();
    }
    if !name.contains('.') {
        return FieldError::invalid(
            path,
            name,
            "should be a domain with at least two segments separated by dots",
        )
        .into();
    }
    for label in name.split('.') {
        let errs = is_dns1123_label(label);
        if !errs.is_empty() {
            return FieldError::invalid(path, label, errs.join(",")).into();
        }
    }
    ErrorList::new()
}

fn validate_address(address_type: &str, address: &str, path: &FieldPath) -> ErrorList {
    let (family_ok, msg) = match (address_type, address.parse::<IpAddr>()) {
        ("IPv4", parsed) => (
            matches!(parsed, Ok(IpAddr::V4(_))),
            "must be a valid IPv4 address",
        ),
        ("IPv6", parsed) => (
            matches!(parsed, Ok(IpAddr::V6(_))),
            "must be a valid IPv6 address",
        ),
        ("FQDN", _) => return validate_fqdn(address, path),
        _ => return ErrorList::new(),
    };
    if family_ok {
        validate_non_special_ip(address, path)
    } else {
        FieldError::invalid(path, address, msg).into()
    }
}

fn validate_hints(h: &EndpointHints, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (field, names) in [
        (
            "forZones",
            h.for_zones
                .iter()
                .map(|z| z.name.as_str())
                .collect::<Vec<_>>(),
        ),
        (
            "forNodes",
            h.for_nodes
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
        ),
    ] {
        let fp = path.child(field);
        if names.len() > MAX_HINTS {
            errs.push(too_many(&fp, names.len(), MAX_HINTS));
            return errs;
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, name) in names.into_iter().enumerate() {
            let np = fp.index(i).child("name");
            if !seen.insert(name) {
                errs.push(FieldError::duplicate(&np, name));
            }
            let msgs = if field == "forZones" {
                is_valid_label_value(name)
            } else {
                name_is_dns_subdomain(name, false)
            };
            errs.append(invalid_each(&np, name, msgs));
        }
    }
    errs
}

fn validate_endpoint(ep: &Endpoint, address_type: &str, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let ap = path.child("addresses");
    let addresses = ep.addresses.as_deref().unwrap_or_default();
    if addresses.is_empty() {
        errs.push(FieldError::required(&ap, "must contain at least 1 address"));
    } else if addresses.len() > MAX_ADDRESSES {
        errs.push(too_many(&ap, addresses.len(), MAX_ADDRESSES));
    }
    for (i, a) in addresses.iter().enumerate() {
        errs.append(validate_address(address_type, a, &ap.index(i)));
    }
    if let Some(n) = ep.node_name.as_deref() {
        errs.append(invalid_each(
            &path.child("nodeName"),
            n,
            name_is_dns_subdomain(n, false),
        ));
    }
    let tp = path.child("deprecatedTopology");
    let topo = ep.deprecated_topology.as_ref();
    let topo_len = topo.map_or(0, std::collections::BTreeMap::len);
    if topo_len > MAX_TOPOLOGY_LABELS {
        errs.push(too_many(&tp, topo_len, MAX_TOPOLOGY_LABELS));
    }
    errs.append(validate_labels(topo, &tp));
    const ZONE: &str = "topology.kubernetes.io/zone";
    if topo.is_some_and(|t| t.contains_key(ZONE)) {
        errs.push(FieldError::internal(
            &tp.key(ZONE),
            "must be specified in `zone` field",
        ));
    }
    if let Some(h) = ep.hostname.as_deref() {
        errs.append(validate_dns1123_label(h, &path.child("hostname")));
    }
    if let Some(h) = ep.hints.as_deref() {
        errs.append(validate_hints(h, &path.child("hints")));
    }
    errs
}

fn validate_port(
    p: &EndpointPort,
    names: &mut std::collections::BTreeSet<String>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let name = p.name.as_deref().unwrap_or_default();
    let np = path.child("name");
    if !name.is_empty() {
        errs.append(validate_dns1123_label(name, &np));
    }
    if !names.insert(name.to_owned()) {
        errs.push(FieldError::duplicate(&np, name));
    }
    match p.protocol.as_deref() {
        None => errs.push(FieldError::required(&path.child("protocol"), "")),
        Some(proto) if !PROTOCOLS.contains(&proto) => {
            errs.push(FieldError::not_supported(
                &path.child("protocol"),
                proto,
                &PROTOCOLS,
            ));
        }
        Some(_) => {}
    }
    if let Some(port) = p.port {
        let v = i64::from(port);
        errs.append(invalid_each(&path.child("port"), v, is_valid_port_num(v)));
    }
    if let Some(ap) = p.app_protocol.as_deref() {
        errs.append(validate_qualified_name(ap, &path.child("appProtocol")));
    }
    errs
}

fn validate_ports(ports: &[EndpointPort]) -> ErrorList {
    let path = FieldPath::new("ports");
    if ports.len() > MAX_PORTS {
        return too_many(&path, ports.len(), MAX_PORTS).into();
    }
    let mut names = std::collections::BTreeSet::new();
    let mut errs = ErrorList::new();
    for (i, p) in ports.iter().enumerate() {
        errs.append(validate_port(p, &mut names, &path.index(i)));
    }
    errs
}

/// `ValidateEndpointSlice(new, old)`: namespaced DNS-subdomain name;
/// supported `addressType`; at most 20000 uniquely named ports; at most
/// 1000 endpoints of 1..=100 addresses valid for the address type. On
/// update, endpoint errors are dropped when `endpoints` is unchanged
/// (older releases accepted that data).
fn validate_endpoint_slice_impl(s: &EndpointSlice, old: Option<&EndpointSlice>) -> ErrorList {
    let mut errs = validate_object_meta(
        &s.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    let at = FieldPath::new("addressType");
    if s.address_type.is_empty() {
        errs.push(FieldError::required(&at, ""));
    } else if !ADDRESS_TYPES.contains(&s.address_type.as_str()) {
        errs.push(FieldError::not_supported(
            &at,
            &s.address_type,
            &ADDRESS_TYPES,
        ));
    }
    errs.append(validate_ports(s.ports.as_deref().unwrap_or_default()));
    let endpoints = s.endpoints.as_deref().unwrap_or_default();
    let ep = FieldPath::new("endpoints");
    let mut endpoint_errs = ErrorList::new();
    if endpoints.len() > MAX_ENDPOINTS {
        endpoint_errs.push(too_many(&ep, endpoints.len(), MAX_ENDPOINTS));
    } else {
        for (i, e) in endpoints.iter().enumerate() {
            endpoint_errs.append(validate_endpoint(e, &s.address_type, &ep.index(i)));
        }
    }
    let unchanged = old.is_some_and(|o| o.endpoints == s.endpoints);
    if !unchanged {
        errs.append(endpoint_errs);
    }
    errs
}

/// `ValidateEndpointSliceCreate`.
#[must_use]
pub fn validate_endpoint_slice(s: &EndpointSlice) -> ErrorList {
    validate_endpoint_slice_impl(s, None)
}

/// `ValidateEndpointSliceUpdate`: metadata update rules,
/// `ValidateEndpointSlice(new, old)` (endpoint errors ignored when
/// `endpoints` did not change) and an immutable `addressType`.
#[must_use]
pub fn validate_endpoint_slice_update(new: &EndpointSlice, old: &EndpointSlice) -> ErrorList {
    let mut errs = validate_endpoint_slice_impl(new, Some(old));
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    ));
    errs.append(validate_immutable_field(
        &new.address_type,
        &old.address_type,
        &FieldPath::new("addressType"),
        || BadValue::from(&new.address_type),
    ));
    errs
}
