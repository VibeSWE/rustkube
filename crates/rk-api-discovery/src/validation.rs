//! `discovery.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/discovery/validation` (Kubernetes v1.38.0)
//! for `EndpointSlice`, followed by the declarative rules of
//! `pkg/apis/discovery/v1/zz_generated.validations.go`.

use std::net::IpAddr;

use rk_api_core::semantic_eq;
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

/// One address of `endpoints[i].addresses` (pkg/apis/discovery/validation/
/// validation.go:110-136): per-family IP parsing errors and the special-range
/// checks sit on the address's own path, the family mismatch on the
/// `addresses` list path (`ap`).
fn validate_address(address_type: &str, address: &str, ap: &FieldPath, i: usize) -> ErrorList {
    let path = ap.index(i);
    let (ip_errs, want_v6, msg) = match address_type {
        // `IsValidIPForLegacyField` (strict: no leading 0s / IPv4-mapped).
        "IPv4" => (
            is_valid_ip_for_legacy_field(&path, address, &[]),
            false,
            "must be an IPv4 address",
        ),
        // `IsValidIP` (strict and canonical).
        "IPv6" => (
            is_valid_ip_strict(&path, address),
            true,
            "must be an IPv6 address",
        ),
        "FQDN" => return validate_fqdn(address, &path),
        _ => return ErrorList::new(),
    };
    if !ip_errs.is_empty() {
        return ip_errs;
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
            "reserved key was not removed in conversion",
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
    // `port` is not range-checked: `validatePorts` never looks at it.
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

/// Handwritten `ValidateEndpointSlice(new, old)`: namespaced DNS-subdomain
/// name; at most 20000 uniquely named ports; at most 1000 endpoints whose
/// addresses are valid for the address type. On update, endpoint errors are
/// dropped when `endpoints` is unchanged (older releases accepted that data).
fn validate_handwritten(s: &EndpointSlice, endpoints_unchanged: bool) -> ErrorList {
    let mut errs = validate_object_meta(
        &s.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_ports(s.ports.as_deref().unwrap_or_default()));
    if endpoints_unchanged {
        return errs;
    }
    let endpoints = s.endpoints.as_deref().unwrap_or_default();
    let ep = FieldPath::new("endpoints");
    if endpoints.len() > MAX_ENDPOINTS {
        errs.push(too_many(&ep, endpoints.len(), MAX_ENDPOINTS));
        return errs;
    }
    for (i, e) in endpoints.iter().enumerate() {
        errs.append(validate_endpoint(e, &s.address_type, &ep.index(i)));
    }
    errs
}

/// Declarative `Validate_EndpointSlice`: `addressType` is required, immutable
/// and an enum; every endpoint has 1..=100 addresses, even when the slice has
/// too many endpoints. Unchanged fields are not revalidated on update.
fn validate_declarative(
    s: &EndpointSlice,
    old: Option<&EndpointSlice>,
    endpoints_unchanged: bool,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if old.is_none_or(|o| o.address_type != s.address_type) {
        let at = FieldPath::new("addressType");
        // `Immutable` and `RequiredValue` both run before the short circuit,
        // so emptying the type on update reports both.
        if old.is_some() {
            errs.push(FieldError::immutable(&at, BadValue::Null));
        }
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
    if endpoints_unchanged {
        return errs;
    }
    let ep = FieldPath::new("endpoints");
    for (i, e) in s.endpoints.iter().flatten().enumerate() {
        let n = e.addresses.as_ref().map_or(0, Vec::len);
        if n == 0 {
            errs.push(FieldError::required(&ep.index(i).child("addresses"), ""));
        } else if n > MAX_ADDRESSES {
            errs.push(too_many(&ep.index(i).child("addresses"), n, MAX_ADDRESSES));
        }
    }
    errs
}

/// `ValidateEndpointSliceCreate`, then the declarative rules.
#[must_use]
pub fn validate_endpoint_slice(s: &EndpointSlice) -> ErrorList {
    let mut errs = validate_handwritten(s, false);
    errs.append(validate_declarative(s, None, false));
    errs
}

/// `rest.ValidateUpdate`: metadata update rules, `ValidateEndpointSliceUpdate`,
/// then the declarative rules (immutable `addressType`). Endpoint errors are
/// ignored when `endpoints` is semantically unchanged (nil equals empty).
#[must_use]
pub fn validate_endpoint_slice_update(new: &EndpointSlice, old: &EndpointSlice) -> ErrorList {
    let unchanged = semantic_eq(&new.endpoints, &old.endpoints);
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_handwritten(new, unchanged));
    errs.append(validate_declarative(new, Some(old), unchanged));
    errs
}
