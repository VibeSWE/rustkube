//! `discovery.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/discovery/validation` (Kubernetes v1.37.3)
//! for `EndpointSlice`.

use std::net::IpAddr;

use rk_api_core::validation::{
    is_valid_ip_for_legacy_field, is_valid_ip_strict, validate_non_special_ip,
};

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

/// One address of `endpoints[i].addresses` (pkg/apis/discovery/validation/
/// validation.go:110-136): per-family IP parsing errors and the special-range
/// checks sit on the address's own path, the family mismatch on the
/// `addresses` list path (`ap`).
fn validate_address(address_type: &str, address: &str, ap: &FieldPath, i: usize) -> ErrorList {
    let path = ap.index(i);
    let (ip_errs, want_v6, msg) = match address_type {
        // `IsValidIPForLegacyField` (strict: no leading 0s / IPv4-mapped).
        "IPv4" => (
            is_valid_ip_for_legacy_field(address),
            false,
            "must be an IPv4 address",
        ),
        // `IsValidIP` (strict and canonical).
        "IPv6" => (is_valid_ip_strict(address), true, "must be an IPv6 address"),
        "FQDN" => return validate_fqdn(address, &path),
        _ => return ErrorList::new(),
    };
    if !ip_errs.is_empty() {
        return invalid_each(&path, address, ip_errs);
    }
    let mut errs = ErrorList::new();
    if matches!(address.parse::<IpAddr>(), Ok(IpAddr::V6(_))) != want_v6 {
        errs.push(FieldError::invalid(ap, address, msg));
    }
    errs.append(validate_non_special_ip(address, &path));
    errs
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
    // Declarative `+k8s:required` (validate.RequiredSlice: no detail) takes
    // over the handwritten "must contain at least 1 address"
    // (MarkCoveredByDeclarative, validation.go:106).
    if addresses.is_empty() {
        errs.push(FieldError::required(&ap, ""));
    } else if addresses.len() > MAX_ADDRESSES {
        errs.push(too_many(&ap, addresses.len(), MAX_ADDRESSES));
    }
    for (i, a) in addresses.iter().enumerate() {
        errs.append(validate_address(address_type, a, &ap, i));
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
    // Declarative validation (pkg/apis/discovery/v1/
    // zz_generated.validations.go `Validate_EndpointSlice`): an unchanged
    // `addressType` is not revalidated on update, and a changed one stops at
    // `Immutable` (short-circuit; [`validate_endpoint_slice_update`]).
    let at = FieldPath::new("addressType");
    let unchanged_type = old.is_some_and(|o| o.address_type == s.address_type);
    if !unchanged_type {
        if s.address_type.is_empty() {
            errs.push(FieldError::required(&at, ""));
        } else if old.is_none() && !ADDRESS_TYPES.contains(&s.address_type.as_str()) {
            errs.push(FieldError::not_supported(
                &at,
                &s.address_type,
                &ADDRESS_TYPES,
            ));
        }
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
    // validate.Immutable: `Invalid(path, nil, "field is immutable")`
    // (staging/src/k8s.io/apimachinery/pkg/api/validate/immutable.go:38),
    // after `RequiredValue` short-circuits an emptied type.
    if !new.address_type.is_empty() && new.address_type != old.address_type {
        errs.push(FieldError::immutable(
            &FieldPath::new("addressType"),
            BadValue::Null,
        ));
    }
    errs
}
