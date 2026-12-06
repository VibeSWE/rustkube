//! `core/v1` validation: ports of `k8s.io/kubernetes/pkg/apis/core/validation`
//! (Kubernetes v1.37.3) for the Phase-1 kinds.
//!
//! Every function returns an [`ErrorList`] whose paths, types and messages
//! match upstream, so `errs.to_status(GroupResource::new("", "Pod"), name)`
//! reproduces the apiserver's 422 response. The shared primitives
//! ([`FieldPath`], [`FieldError`], DNS / label validators, `ObjectMeta`
//! validation) live in `rk_api_meta::validation` and are re-exported here.
//!
//! Validation runs on **defaulted** objects (as the apiserver does after
//! `SetDefaults_*`): e.g. an empty `restartPolicy` is reported as `Required`.
//!
//! Known, documented deviations from upstream:
//! * struct-valued bad values (Go `%#v` of a nested struct) are omitted from
//!   messages; scalars, strings, `[]string` and `map[string]string` render
//!   exactly;
//! * the `pod updates may not change fields other than ...` message omits
//!   upstream's trailing `cmp.Diff` dump;
//! * feature-gated rules follow the v1.37 default gate set, and checks that
//!   need cluster configuration (service CIDRs, IP allocation) live in the
//!   registries, except the node-port range check, which
//!   [`validate_service_with_options`] performs against
//!   [`ServiceValidationOptions::node_port_range`] (default `30000-32767`).

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

mod misc;
mod pod;
mod service;

pub use rk_api_meta::validation::*;

pub use self::misc::{
    validate_binding, validate_config_map, validate_config_map_update, validate_endpoints,
    validate_endpoints_update, validate_limit_range, validate_limit_range_update,
    validate_namespace, validate_namespace_update, validate_node, validate_node_update,
    validate_secret, validate_secret_update, validate_service_account,
    validate_service_account_update, validate_taint_effect, validate_tolerations,
};
pub use self::pod::{
    APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX, MIRROR_POD_ANNOTATION_KEY, POD_DELETION_COST,
    PodValidationOptions, ValidVolumes, is_valid_sysctl_name, validate_container_ports,
    validate_containers, validate_env, validate_env_from, validate_pod, validate_pod_spec,
    validate_pod_spec_with_options, validate_pod_specific_annotation_updates,
    validate_pod_specific_annotations, validate_pod_specific_annotations_with_options,
    validate_pod_template_spec, validate_pod_template_spec_with_options, validate_pod_update,
    validate_probe, validate_resource_requirements, validate_volume_devices, validate_volumes,
};
pub use self::service::{
    DEFAULT_NODE_PORT_RANGE, MAX_CLIENT_IP_SERVICE_AFFINITY_SECONDS, ServiceValidationOptions,
    validate_service, validate_service_update, validate_service_update_with_options,
    validate_service_with_options,
};

use rk_api_meta::IntOrString;

/// `supportedPortProtocols` (sorted, as `sets.List` prints it).
pub const SUPPORTED_PORT_PROTOCOLS: [&str; 3] = ["SCTP", "TCP", "UDP"];

/// `core.MaxSecretSize` (1 MiB): ConfigMap and Secret payload limit.
pub const MAX_SECRET_SIZE: usize = 1024 * 1024;

/// `fileModeErrorMsg`.
pub const FILE_MODE_ERROR_MSG: &str = "must be a number between 0 and 0777 (octal), both inclusive";

/// `ValidatePortNumOrName`.
#[must_use]
pub fn validate_port_num_or_name(port: &IntOrString, path: &FieldPath) -> ErrorList {
    if port.is_string() {
        let s = port.str_value();
        invalid_each(path, s.as_ref(), is_valid_port_name(&s))
    } else {
        let v = i64::from(port.int_val());
        invalid_each(path, v, is_valid_port_num(v))
    }
}

/// Port protocol: `Required` when empty, else one of
/// [`SUPPORTED_PORT_PROTOCOLS`].
fn validate_protocol(protocol: &str, path: &FieldPath) -> ErrorList {
    if protocol.is_empty() {
        FieldError::required(path, "").into()
    } else if !SUPPORTED_PORT_PROTOCOLS.contains(&protocol) {
        FieldError::not_supported(path, protocol, &SUPPORTED_PORT_PROTOCOLS).into()
    } else {
        ErrorList::new()
    }
}

/// One `netutils.ParseIPSloppy` dotted-decimal IPv4 octet: decimal digits
/// (leading `0`s allowed, read as decimal) up to `255`.
fn sloppy_octet(s: &str) -> Option<u8> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = s.trim_start_matches('0');
    if trimmed.len() > 3 {
        return None;
    }
    if trimmed.is_empty() {
        return Some(0);
    }
    trimmed.parse().ok()
}

fn sloppy_v4(s: &str) -> Option<std::net::Ipv4Addr> {
    let mut it = s.split('.');
    let mut o = [0u8; 4];
    for slot in &mut o {
        *slot = sloppy_octet(it.next()?)?;
    }
    it.next().is_none().then(|| std::net::Ipv4Addr::from(o))
}

/// `k8s.io/utils/net.ParseIPSloppy` (Go 1.16 `net.ParseIP`): like a strict
/// parse, but IPv4 octets (also an IPv6 address's embedded IPv4 tail) may
/// carry leading `0`s, read as decimal. `(addr, strict)` where `strict` is
/// whether `netip.ParseAddr` accepts the text too.
#[must_use]
pub fn parse_ip_sloppy(value: &str) -> Option<(std::net::IpAddr, bool)> {
    use std::net::IpAddr;
    if let Ok(a) = value.parse::<IpAddr>() {
        return Some((a, true));
    }
    if !value.contains(':') {
        return sloppy_v4(value).map(|a| (IpAddr::V4(a), false));
    }
    // An IPv6 literal whose dotted IPv4 tail has leading zeros.
    let (head, tail) = value.rsplit_once(':')?;
    let v4 = sloppy_v4(tail)?;
    let fixed = format!("{head}:{v4}");
    match fixed.parse::<IpAddr>() {
        Ok(a @ IpAddr::V6(_)) => Some((a, false)),
        _ => None,
    }
}

/// Whether `a` is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, Go
/// `netip.Addr.Is4In6`).
fn is_4in6(a: std::net::IpAddr) -> bool {
    matches!(a, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// `validation.IsValidIPForLegacyField` with `StrictIPCIDRValidation` on
/// (beta, default-on since v1.36; staging/src/k8s.io/apimachinery/pkg/util/
/// validation/ip.go:31-52, 81-87): the messages for an invalid legacy IP
/// field value (empty when valid; non-canonical IPv6 is accepted).
#[must_use]
pub fn is_valid_ip_for_legacy_field(value: &str) -> Vec<String> {
    let Some((addr, strict)) = parse_ip_sloppy(value) else {
        return vec!["must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)".to_owned()];
    };
    let mut out = Vec::new();
    if !strict {
        // ParseIPSloppy accepted what netip.ParseAddr rejects.
        out.push("must not have leading 0s".to_owned());
    } else if is_4in6(addr) {
        out.push("must not be an IPv4-mapped IPv6 address".to_owned());
    }
    out
}

/// `validation.IsValidIP` (ip.go:91-101): strict parsing plus RFC 5952
/// canonical form.
#[must_use]
pub fn is_valid_ip_strict(value: &str) -> Vec<String> {
    let mut out = is_valid_ip_for_legacy_field(value);
    if out.is_empty() {
        if let Some((addr, _)) = parse_ip_sloppy(value) {
            let canonical = addr.to_string();
            if canonical != value {
                out.push(format!("must be in canonical form ({canonical:?})"));
            }
        }
    }
    out
}

/// `ValidateNonSpecialIP` / `ValidateEndpointIP`: a valid IP outside the
/// unspecified, loopback and link-local (unicast / multicast) ranges
/// (parsed with `netutils.ParseIPSloppy`, so leading-zero IPv4 octets are
/// left to [`is_valid_ip_for_legacy_field`]; pkg/apis/core/validation/
/// validation.go:8748-8768).
#[must_use]
pub fn validate_non_special_ip(ip: &str, path: &FieldPath) -> ErrorList {
    use std::net::IpAddr;
    let Some((addr, _)) = parse_ip_sloppy(ip) else {
        return FieldError::invalid(path, ip, "must be a valid IP address").into();
    };
    let first6 = |a: std::net::Ipv6Addr| a.segments().first().copied().unwrap_or_default();
    let msg = match addr {
        a if a.is_unspecified() => Some(format!("may not be unspecified ({ip})")),
        a if a.is_loopback() => {
            Some("may not be in the loopback range (127.0.0.0/8, ::1/128)".to_owned())
        }
        IpAddr::V4(v4) if v4.is_link_local() => Some(LINK_LOCAL.to_owned()),
        IpAddr::V6(v6) if first6(v6) & 0xffc0 == 0xfe80 => Some(LINK_LOCAL.to_owned()),
        IpAddr::V4(v4) if matches!(v4.octets(), [224, 0, 0, _]) => {
            Some(LINK_LOCAL_MULTICAST.to_owned())
        }
        IpAddr::V6(v6) if first6(v6) & 0xff0f == 0xff02 => Some(LINK_LOCAL_MULTICAST.to_owned()),
        _ => None,
    };
    msg.map_or_else(ErrorList::new, |m| FieldError::invalid(path, ip, m).into())
}

const LINK_LOCAL: &str = "may not be in the link-local range (169.254.0.0/16, fe80::/10)";
const LINK_LOCAL_MULTICAST: &str =
    "may not be in the link-local multicast range (224.0.0.0/24, ff02::/10)";
