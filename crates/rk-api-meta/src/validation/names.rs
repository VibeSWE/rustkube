//! `k8s.io/apimachinery/pkg/util/validation` string validators and the
//! `api/validation/path` + `api/validation` name functions.
//!
//! Each `is_*` function returns upstream's list of human-readable messages
//! (empty = valid); the regular expressions are hand-written byte matchers
//! (no `regex` dependency) equivalent to the anchored upstream patterns.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{ErrorList, FieldError, FieldPath};

/// `validation.DNS1123LabelMaxLength`.
pub const DNS1123_LABEL_MAX_LENGTH: usize = 63;
/// `validation.DNS1123SubdomainMaxLength`.
pub const DNS1123_SUBDOMAIN_MAX_LENGTH: usize = 253;
/// `validation.DNS1035LabelMaxLength`.
pub const DNS1035_LABEL_MAX_LENGTH: usize = 63;
/// `validation.LabelValueMaxLength`.
pub const LABEL_VALUE_MAX_LENGTH: usize = 63;
/// `qualifiedNameMaxLength` (name part of a qualified name).
pub const QUALIFIED_NAME_MAX_LENGTH: usize = 63;
/// `apimachineryvalidation.TotalAnnotationSizeLimitB` (256 KiB).
pub const TOTAL_ANNOTATION_SIZE_LIMIT: usize = 256 * 1024;

/// `ValidateNameFunc`: `(name, prefix) -> messages`; `prefix` is true when
/// validating a `generateName` prefix.
pub type ValidateNameFn = fn(&str, bool) -> Vec<String>;

const DNS1123_LABEL_FMT: &str = "[a-z0-9]([-a-z0-9]*[a-z0-9])?";
const DNS1123_LABEL_ERR: &str = "a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character";
const DNS1123_SUBDOMAIN_FMT: &str =
    "[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*";
const DNS1123_SUBDOMAIN_ERR: &str = "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character";
const WILDCARD_DNS1123_SUBDOMAIN_FMT: &str =
    "\\*\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*";
const WILDCARD_DNS1123_SUBDOMAIN_ERR: &str = "a wildcard DNS-1123 subdomain must start with '*.', followed by a valid DNS subdomain, which must consist of lower case alphanumeric characters, '-' or '.' and end with an alphanumeric character";
const HTTP_PATH_FMT: &str = r"[A-Za-z0-9/\-._~%!$&'()*+,;=:]+";
const DNS1035_LABEL_FMT: &str = "[a-z]([-a-z0-9]*[a-z0-9])?";
const DNS1035_LABEL_ERR: &str = "a DNS-1035 label must consist of lower case alphanumeric characters or '-', start with an alphabetic character, and end with an alphanumeric character";
const QUALIFIED_NAME_FMT: &str = "([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]";
const QUALIFIED_NAME_ERR: &str = "must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
const LABEL_VALUE_FMT: &str = "(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?";
const LABEL_VALUE_ERR: &str = "a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
const CONFIG_MAP_KEY_FMT: &str = "[-._a-zA-Z0-9]+";
const CONFIG_MAP_KEY_ERR: &str =
    "a valid config key must consist of alphanumeric characters, '-', '_' or '.'";
const PERCENT_FMT: &str = "[0-9]+%";
const PERCENT_ERR: &str =
    "a valid percent string must be a numeric string followed by an ending '%'";
const RELAXED_ENV_VAR_ERR: &str = "a valid environment variable name must consist only of printable ASCII characters other than '='";

/// `validation.MaxLenError`.
#[must_use]
pub fn max_len_error(length: usize) -> String {
    format!("must be no more than {length} characters")
}

/// `validation.InclusiveRangeError`.
#[must_use]
pub fn inclusive_range_error(lo: i64, hi: i64) -> String {
    format!("must be between {lo} and {hi}, inclusive")
}

/// `validation.RegexError`.
fn regex_error(msg: &str, fmt: &str, examples: &[&str]) -> String {
    let mut s = String::from(msg);
    if examples.is_empty() {
        s.push_str(" (regex used for validation is '");
    } else {
        s.push_str(" (e.g. ");
        for (i, e) in examples.iter().enumerate() {
            if i > 0 {
                s.push_str(" or ");
            }
            s.push('\'');
            s.push_str(e);
            s.push_str("', ");
        }
        s.push_str("regex used for validation is '");
    }
    s.push_str(fmt);
    s.push_str("')");
    s
}

const fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`.
fn matches_dns1123_label(s: &[u8]) -> bool {
    match (s.first(), s.last()) {
        (Some(&f), Some(&l)) => {
            is_lower_alnum(f)
                && is_lower_alnum(l)
                && s.iter().all(|&b| is_lower_alnum(b) || b == b'-')
        }
        _ => false,
    }
}

/// `^<label>(\.<label>)*$`.
fn matches_dns1123_subdomain(s: &[u8]) -> bool {
    !s.is_empty() && s.split(|&b| b == b'.').all(matches_dns1123_label)
}

/// `^[a-z]([-a-z0-9]*[a-z0-9])?$`.
fn matches_dns1035_label(s: &[u8]) -> bool {
    matches!(s.first(), Some(f) if f.is_ascii_lowercase()) && matches_dns1123_label(s)
}

/// `^([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]$`.
fn matches_qualified_name(s: &[u8]) -> bool {
    match (s.first(), s.last()) {
        (Some(f), Some(l)) => {
            f.is_ascii_alphanumeric()
                && l.is_ascii_alphanumeric()
                && s.iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        }
        _ => false,
    }
}

/// `validation.IsDNS1123Label`.
#[must_use]
pub fn is_dns1123_label(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > DNS1123_LABEL_MAX_LENGTH {
        errs.push(max_len_error(DNS1123_LABEL_MAX_LENGTH));
    }
    if !matches_dns1123_label(value.as_bytes()) {
        if matches_dns1123_subdomain(value.as_bytes()) {
            errs.push("must not contain dots".to_owned());
        } else {
            errs.push(regex_error(
                DNS1123_LABEL_ERR,
                DNS1123_LABEL_FMT,
                &["my-name", "123-abc"],
            ));
        }
    }
    errs
}

/// `validation.IsDNS1123Subdomain`.
#[must_use]
pub fn is_dns1123_subdomain(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errs.push(max_len_error(DNS1123_SUBDOMAIN_MAX_LENGTH));
    }
    if !matches_dns1123_subdomain(value.as_bytes()) {
        errs.push(regex_error(
            DNS1123_SUBDOMAIN_ERR,
            DNS1123_SUBDOMAIN_FMT,
            &["example.com"],
        ));
    }
    errs
}

/// `validation.IsWildcardDNS1123Subdomain`
/// (`staging/src/k8s.io/apimachinery/pkg/util/validation/validation.go:252`).
#[must_use]
pub fn is_wildcard_dns1123_subdomain(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errs.push(max_len_error(DNS1123_SUBDOMAIN_MAX_LENGTH));
    }
    let ok = value
        .strip_prefix("*.")
        .is_some_and(|rest| matches_dns1123_subdomain(rest.as_bytes()));
    if !ok {
        errs.push(regex_error(
            WILDCARD_DNS1123_SUBDOMAIN_ERR,
            WILDCARD_DNS1123_SUBDOMAIN_FMT,
            &["*.example.com"],
        ));
    }
    errs
}

/// `validation.IsDomainPrefixedPath`
/// (`staging/src/k8s.io/apimachinery/pkg/util/validation/validation.go:96`).
#[must_use]
pub fn is_domain_prefixed_path(path: &FieldPath, dp_path: &str) -> ErrorList {
    let mut errs = ErrorList::new();
    if dp_path.is_empty() {
        errs.push(FieldError::required(path, ""));
        return errs;
    }
    let Some((host, tail)) = dp_path.split_once('/') else {
        errs.push(FieldError::invalid(
            path,
            dp_path,
            "must be a domain-prefixed path (such as \"acme.io/foo\")",
        ));
        return errs;
    };
    if host.is_empty() || tail.is_empty() {
        errs.push(FieldError::invalid(
            path,
            dp_path,
            "must be a domain-prefixed path (such as \"acme.io/foo\")",
        ));
        return errs;
    }
    for msg in is_dns1123_subdomain(host) {
        errs.push(FieldError::invalid(path, host, msg));
    }
    let tail_ok = tail.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'-'
                    | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
            )
    });
    if !tail_ok {
        errs.push(FieldError::invalid(
            path,
            tail,
            regex_error("Invalid path", HTTP_PATH_FMT, &[]),
        ));
    }
    errs
}

/// `validation.IsDNS1035Label`.
#[must_use]
pub fn is_dns1035_label(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > DNS1035_LABEL_MAX_LENGTH {
        errs.push(max_len_error(DNS1035_LABEL_MAX_LENGTH));
    }
    if !matches_dns1035_label(value.as_bytes()) {
        errs.push(regex_error(
            DNS1035_LABEL_ERR,
            DNS1035_LABEL_FMT,
            &["my-name", "abc-123"],
        ));
    }
    errs
}

/// `content.IsLabelKey`, which `validation.IsQualifiedName` names too (label
/// keys, annotation keys, finalizers).
#[must_use]
pub fn is_qualified_name(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let mut parts = value.split('/');
    let (first, second, third) = (parts.next(), parts.next(), parts.next());
    let name = match (first, second, third) {
        (Some(name), None, _) => name,
        (Some(prefix), Some(name), None) => {
            if prefix.is_empty() {
                errs.push("prefix part must be non-empty".to_owned());
            } else {
                errs.extend(
                    is_dns1123_subdomain(prefix)
                        .into_iter()
                        .map(|m| format!("prefix part {m}")),
                );
            }
            name
        }
        _ => {
            errs.push(format!(
                "a valid label key {} with an optional DNS subdomain prefix and '/' (e.g. 'example.com/MyName')",
                regex_error(
                    QUALIFIED_NAME_ERR,
                    QUALIFIED_NAME_FMT,
                    &["MyName", "my.name", "123-abc"]
                )
            ));
            return errs;
        }
    };
    if name.is_empty() {
        errs.push("name part must be non-empty".to_owned());
    } else if name.len() > QUALIFIED_NAME_MAX_LENGTH {
        errs.push(format!(
            "name part {}",
            max_len_error(QUALIFIED_NAME_MAX_LENGTH)
        ));
    }
    if !matches_qualified_name(name.as_bytes()) {
        errs.push(format!(
            "name part {}",
            regex_error(
                QUALIFIED_NAME_ERR,
                QUALIFIED_NAME_FMT,
                &["MyName", "my.name", "123-abc"]
            )
        ));
    }
    errs
}

/// `validation.IsValidLabelValue`.
#[must_use]
pub fn is_valid_label_value(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > LABEL_VALUE_MAX_LENGTH {
        errs.push(max_len_error(LABEL_VALUE_MAX_LENGTH));
    }
    if !(value.is_empty() || matches_qualified_name(value.as_bytes())) {
        errs.push(regex_error(
            LABEL_VALUE_ERR,
            LABEL_VALUE_FMT,
            &["MyValue", "my_value", "12345"],
        ));
    }
    errs
}

/// `validation.IsConfigMapKey` (ConfigMap / Secret data keys).
#[must_use]
pub fn is_config_map_key(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errs.push(max_len_error(DNS1123_SUBDOMAIN_MAX_LENGTH));
    }
    let ok = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if !ok {
        errs.push(regex_error(
            CONFIG_MAP_KEY_ERR,
            CONFIG_MAP_KEY_FMT,
            &["key.name", "KEY_NAME", "key-name"],
        ));
    }
    if value == "." {
        errs.push("must not be '.'".to_owned());
    } else if value == ".." {
        errs.push("must not be '..'".to_owned());
    } else if value.starts_with("..") {
        errs.push("must not start with '..'".to_owned());
    }
    errs
}

/// `validation.IsRelaxedEnvVarName` (the only env-var rule since
/// `RelaxedEnvironmentVariableValidation` went GA).
#[must_use]
pub fn is_env_var_name(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.is_empty() {
        errs.push("environment variable name must be non-empty".to_owned());
    }
    if value.chars().any(|c| !(' '..='~').contains(&c) || c == '=') {
        errs.push(RELAXED_ENV_VAR_ERR.to_owned());
    }
    errs
}

/// `validation.IsHTTPHeaderName`: a non-empty run of alphanumerics and `-`.
#[must_use]
pub fn is_http_header_name(value: &str) -> Vec<String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if !value.is_empty() && value.bytes().all(ok) {
        return Vec::new();
    }
    vec![regex_error(
        "a valid HTTP header must consist of alphanumeric characters or '-'",
        "[-A-Za-z0-9]+",
        &["X-Header-Name"],
    )]
}

/// `validation.IsValidPortNum`.
#[must_use]
pub fn is_valid_port_num(port: i64) -> Vec<String> {
    if (1..=65535).contains(&port) {
        Vec::new()
    } else {
        vec![inclusive_range_error(1, 65535)]
    }
}

/// `validation.IsValidPortName` (IANA_SVC_NAME).
#[must_use]
pub fn is_valid_port_name(port: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let b = port.as_bytes();
    if b.len() > 15 {
        errs.push(max_len_error(15));
    }
    if b.is_empty() || !b.iter().all(|&c| is_lower_alnum(c) || c == b'-') {
        errs.push(
            "must contain only alpha-numeric characters (a-z, 0-9), and hyphens (-)".to_owned(),
        );
    }
    if !b.iter().any(u8::is_ascii_lowercase) {
        errs.push("must contain at least one letter (a-z)".to_owned());
    }
    if port.contains("--") {
        errs.push("must not contain consecutive hyphens".to_owned());
    }
    if b.first() == Some(&b'-') || b.last() == Some(&b'-') {
        errs.push("must not begin or end with a hyphen".to_owned());
    }
    errs
}

/// `validation.IsValidPercent`.
#[must_use]
pub fn is_valid_percent(percent: &str) -> Vec<String> {
    let ok = percent
        .strip_suffix('%')
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    if ok {
        Vec::new()
    } else {
        vec![regex_error(PERCENT_ERR, PERCENT_FMT, &["1%", "93%"])]
    }
}

/// `path.IsValidPathSegmentName`.
#[must_use]
pub fn is_valid_path_segment_name(name: &str) -> Vec<String> {
    if name == "." || name == ".." {
        return vec![format!("may not be '{name}'")];
    }
    path_segment_contains(name)
}

fn path_segment_contains(name: &str) -> Vec<String> {
    ["/", "%"]
        .iter()
        .filter(|bad| name.contains(**bad))
        .map(|bad| format!("may not contain '{bad}'"))
        .collect()
}

/// `path.ValidatePathSegmentName` (RBAC object names).
#[must_use]
pub fn validate_path_segment_name(name: &str, prefix: bool) -> Vec<String> {
    if prefix {
        path_segment_contains(name)
    } else {
        is_valid_path_segment_name(name)
    }
}

/// `netutils.ParseIPSloppy`: parses an IPv4 or IPv6 literal, tolerating
/// leading decimal zeros in IPv4 octets (matching Go's `k8s.io/utils/net`).
#[must_use]
pub fn parse_ip_sloppy(value: &str) -> Option<IpAddr> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip);
    }
    if !value.contains(':') {
        return parse_ipv4_sloppy(value).map(IpAddr::V4);
    }
    // Sloppy IPv4 embedded at the end of an IPv6 literal (e.g. `::ffff:010.0.0.1`).
    if let Some((head, tail)) = value.rsplit_once(':') {
        if tail.contains('.') {
            let v4 = parse_ipv4_sloppy(tail)?;
            let normalized = format!("{head}:{v4}");
            return normalized.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
        }
    }
    None
}

fn parse_ipv4_sloppy(value: &str) -> Option<Ipv4Addr> {
    let mut parts = value.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let trimmed = p.trim_start_matches('0');
        let s = if trimmed.is_empty() { "0" } else { trimmed };
        *slot = s.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn is_ipv4_mapped_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// Masks `ip` to its network address for `prefix` bits.
#[must_use]
pub fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32_u8.saturating_sub(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128_u8.saturating_sub(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Returns true iff `addr` belongs to the CIDR `(network, prefix)`.
#[must_use]
pub fn cidr_contains(network: IpAddr, prefix: u8, addr: IpAddr) -> bool {
    matches!(
        (network, addr),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    ) && mask_ip(addr, prefix) == mask_ip(network, prefix)
}

/// `netutils.ParseCIDRSloppy`: returns `(ip, masked_network, prefix_len)`.
#[must_use]
pub fn parse_cidr_sloppy(value: &str) -> Option<(IpAddr, IpAddr, u8)> {
    let (ip_str, bits_str) = value.split_once('/')?;
    let ip = parse_ip_sloppy(ip_str)?;
    let max: u8 = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if bits_str.is_empty() || !bits_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = bits_str.trim_start_matches('0');
    let s = if trimmed.is_empty() { "0" } else { trimmed };
    let prefix = s.parse::<u8>().ok()?;
    if prefix > max {
        return None;
    }
    Some((ip, mask_ip(ip, prefix), prefix))
}

fn parse_ip_strict_internal(path: &FieldPath, value: &str) -> (Option<IpAddr>, ErrorList) {
    let mut errs = ErrorList::new();
    let Some(sloppy) = parse_ip_sloppy(value) else {
        errs.push(FieldError::invalid(
            path,
            value,
            "must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)",
        ));
        return (None, errs);
    };
    match value.parse::<IpAddr>() {
        Err(_) => {
            errs.push(FieldError::invalid(path, value, "must not have leading 0s"));
        }
        Ok(addr) => {
            if is_ipv4_mapped_v6(addr) {
                errs.push(FieldError::invalid(
                    path,
                    value,
                    "must not be an IPv4-mapped IPv6 address",
                ));
            }
        }
    }
    (Some(sloppy), errs)
}

/// `validation.IsValidIPForLegacyField` with
/// `StrictIPCIDRValidation` (GA and locked on since v1.38)
/// (`staging/src/k8s.io/apimachinery/pkg/util/validation/ip.go:81`).
#[must_use]
pub fn is_valid_ip_for_legacy_field(
    path: &FieldPath,
    value: &str,
    valid_old_ips: &[&str],
) -> ErrorList {
    if valid_old_ips.contains(&value) {
        return ErrorList::new();
    }
    parse_ip_strict_internal(path, value).1
}

/// `validation.IsValidIP` (strict + canonical form,
/// `staging/src/k8s.io/apimachinery/pkg/util/validation/ip.go:91`).
#[must_use]
pub fn is_valid_ip_strict(path: &FieldPath, value: &str) -> ErrorList {
    let (parsed, mut errs) = parse_ip_strict_internal(path, value);
    let Some(ip) = parsed else {
        return errs;
    };
    if !errs.is_empty() {
        return errs;
    }
    let canonical = ip.to_string();
    if value != canonical {
        errs.push(FieldError::invalid(
            path,
            value,
            format!("must be in canonical form ({canonical:?})"),
        ));
    }
    errs
}

fn parse_cidr_strict_internal(path: &FieldPath, value: &str) -> (Option<(IpAddr, u8)>, ErrorList) {
    let mut errs = ErrorList::new();
    let Some((_, masked, prefix)) = parse_cidr_sloppy(value) else {
        errs.push(FieldError::invalid(
            path,
            value,
            "must be a valid CIDR value, (e.g. 10.9.8.0/24 or 2001:db8::/64)",
        ));
        return (None, errs);
    };
    if let Some((ip_str, bits_str)) = value.split_once('/') {
        let strict_bits = !bits_str.is_empty()
            && (bits_str.len() == 1 || !bits_str.starts_with('0'))
            && bits_str.bytes().all(|b| b.is_ascii_digit());
        match (ip_str.parse::<IpAddr>(), strict_bits) {
            (Ok(strict_ip), true) => {
                if is_ipv4_mapped_v6(strict_ip) {
                    errs.push(FieldError::invalid(
                        path,
                        value,
                        "must not have an IPv4-mapped IPv6 address",
                    ));
                } else if strict_ip != masked {
                    errs.push(FieldError::invalid(
                        path,
                        value,
                        "must not have bits set beyond the prefix length",
                    ));
                }
            }
            _ => {
                errs.push(FieldError::invalid(
                    path,
                    value,
                    "must not have leading 0s in IP or prefix length",
                ));
            }
        }
    }
    (Some((masked, prefix)), errs)
}

/// `validation.IsValidCIDRForLegacyField` with
/// `StrictIPCIDRValidation` (GA and locked on since v1.38)
/// (`staging/src/k8s.io/apimachinery/pkg/util/validation/ip.go:185`).
#[must_use]
pub fn is_valid_cidr_for_legacy_field(
    path: &FieldPath,
    value: &str,
    valid_old_cidrs: &[&str],
) -> ErrorList {
    if valid_old_cidrs.contains(&value) {
        return ErrorList::new();
    }
    parse_cidr_strict_internal(path, value).1
}

/// `validation.IsValidCIDR` (strict + canonical form,
/// `staging/src/k8s.io/apimachinery/pkg/util/validation/ip.go:198`).
#[must_use]
pub fn is_valid_cidr_strict(path: &FieldPath, value: &str) -> ErrorList {
    let (parsed, mut errs) = parse_cidr_strict_internal(path, value);
    let Some((masked, prefix)) = parsed else {
        return errs;
    };
    if !errs.is_empty() {
        return errs;
    }
    let canonical = format!("{masked}/{prefix}");
    if value != canonical {
        errs.push(FieldError::invalid(
            path,
            value,
            format!("must be in canonical form ({canonical:?})"),
        ));
    }
    errs
}

/// `netutils.ParseIPSloppy`-free strict IP check (`IsValidIP`): the message
/// list is empty for a valid IPv4 / IPv6 literal.
#[must_use]
pub fn is_valid_ip(value: &str) -> Vec<String> {
    if value.parse::<IpAddr>().is_ok() {
        Vec::new()
    } else {
        vec!["must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)".to_owned()]
    }
}

/// `IsValidCIDR`: `<ip>/<prefix>` with the prefix in range for the family.
#[must_use]
pub fn is_valid_cidr(value: &str) -> Vec<String> {
    let ok = value.split_once('/').is_some_and(|(ip, bits)| {
        let max = match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => 32,
            Ok(IpAddr::V6(_)) => 128,
            Err(_) => return false,
        };
        !bits.is_empty()
            && bits.len() <= 3
            && bits.bytes().all(|b| b.is_ascii_digit())
            && !(bits.len() > 1 && bits.starts_with('0'))
            && bits.parse::<u32>().is_ok_and(|n| n <= max)
    });
    if ok {
        Vec::new()
    } else {
        vec!["must be a valid CIDR value, (e.g. 10.9.8.0/24 or 2001:db8::/64)".to_owned()]
    }
}

/// Longest masked `generateName` prefix [`with_masked_trailing_dash`] builds
/// in a stack buffer; longer ones (which fail every length check anyway) take
/// the heap path.
const MASK_STACK_LEN: usize = 256;

/// `check(maskTrailingDash(name))` without allocating: the masked copy
/// (`name[..len - 2] + "a"`, see [`mask_trailing_dash`]) is built on the
/// stack. A byte cut that splits a multi-byte character (not UTF-8) and
/// over-long names fall back to [`mask_trailing_dash`], so the checked string
/// is always byte-identical to it.
fn with_masked_trailing_dash(name: &str, check: fn(&str) -> Vec<String>) -> Vec<String> {
    let bytes = name.as_bytes();
    if bytes.len() <= 1 || !name.ends_with('-') {
        return check(name);
    }
    let head = bytes.get(..bytes.len() - 2).unwrap_or_default();
    let mut buf = [0_u8; MASK_STACK_LEN];
    if let Some(dst) = buf.get_mut(..=head.len()) {
        let (masked_head, tail) = dst.split_at_mut(head.len());
        masked_head.copy_from_slice(head);
        tail.fill(b'a');
        if let Ok(masked) = std::str::from_utf8(dst) {
            return check(masked);
        }
    }
    check(&mask_trailing_dash(name))
}

/// `maskTrailingDash` (apimachinery v0.37.3 `api/validation/generic.go:80`):
/// a `generateName` prefix may end in `-`. Upstream replaces the LAST TWO
/// bytes (`name[:len(name)-2] + "a"`), not just the dash: `"ab_-"` masks to
/// `"aa"` (accepted) and a 64-byte label prefix ending in `-` masks to 63
/// bytes. When the byte cut splits a multi-byte character (Go keeps the
/// dangling lead bytes, which then fail the regex), each dangling byte
/// becomes `_` so the byte length and the verdict stay identical.
fn mask_trailing_dash(name: &str) -> std::borrow::Cow<'_, str> {
    let bytes = name.as_bytes();
    if bytes.len() <= 1 || !name.ends_with('-') {
        return std::borrow::Cow::Borrowed(name);
    }
    let head = bytes.get(..bytes.len() - 2).unwrap_or_default();
    let mut out = match std::str::from_utf8(head) {
        Ok(h) => h.to_owned(),
        Err(e) => {
            let valid = head.get(..e.valid_up_to()).unwrap_or_default();
            let mut h = String::from_utf8_lossy(valid).into_owned();
            h.extend(std::iter::repeat_n('_', head.len() - valid.len()));
            h
        }
    };
    out.push('a');
    std::borrow::Cow::Owned(out)
}

/// `apimachineryvalidation.NameIsDNSSubdomain`.
#[must_use]
pub fn name_is_dns_subdomain(name: &str, prefix: bool) -> Vec<String> {
    if prefix {
        with_masked_trailing_dash(name, is_dns1123_subdomain)
    } else {
        is_dns1123_subdomain(name)
    }
}

/// `apimachineryvalidation.NameIsDNSLabel`.
#[must_use]
pub fn name_is_dns_label(name: &str, prefix: bool) -> Vec<String> {
    if prefix {
        with_masked_trailing_dash(name, is_dns1123_label)
    } else {
        is_dns1123_label(name)
    }
}

/// `apimachineryvalidation.NameIsDNS1035Label`.
#[must_use]
pub fn name_is_dns1035_label(name: &str, prefix: bool) -> Vec<String> {
    if prefix {
        with_masked_trailing_dash(name, is_dns1035_label)
    } else {
        is_dns1035_label(name)
    }
}

/// Most `clientConfig.service.path` failures [`webhook_service_path_errors`]
/// reports: diagnostics stay O(1) however many segments a path has.
pub const WEBHOOK_SERVICE_PATH_MAX_ERRORS: usize = 4;

/// Longest prefix of a `clientConfig.service.path` echoed back as a field
/// error's value ([`webhook_service_path_echo`]).
pub const WEBHOOK_SERVICE_PATH_ECHO_MAX: usize = 256;

/// The `path` rule of `k8s.io/apiserver/pkg/util/webhook`
/// `ValidateWebhookService` (admission webhooks and CRD conversion webhooks
/// share it): the error details for `clientConfig.service.path`, each one a
/// separate `field.Invalid` (valued with [`webhook_service_path_echo`]),
/// at most [`WEBHOOK_SERVICE_PATH_MAX_ERRORS`] of them.
///
/// * `""` and `"/"` are valid (the request goes to `/`); `"//"` is not;
/// * otherwise the path must start with `/`; one trailing `/` is allowed;
/// * every `/`-separated segment must be non-empty and a DNS-1123
///   subdomain — so no `..` / `.` traversal, no `%`-escapes, no query
///   (`?`), fragment (`#`), whitespace, `@` or upper case.
///
/// Empty exactly when [`first_webhook_service_path_error`] is `None`.
#[must_use]
pub fn webhook_service_path_errors(path: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if path.is_empty() || path == "/" {
        return errs;
    }
    if path == "//" {
        errs.push("segment[0] may not be empty".to_owned());
        return errs;
    }
    if !path.starts_with('/') {
        errs.push("must start with a '/'".to_owned());
    }
    // Go `urlPath[1:]`: drop the first character, whatever it is.
    let mut chars = path.chars();
    let _first = chars.next();
    let rest = chars.as_str();
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    for (i, step) in rest.split('/').enumerate() {
        if errs.len() >= WEBHOOK_SERVICE_PATH_MAX_ERRORS {
            break;
        }
        if step.is_empty() {
            errs.push(format!("segment[{i}] may not be empty"));
            continue;
        }
        for failure in is_dns1123_subdomain(step) {
            errs.push(format!("segment[{i}]: {failure}"));
        }
    }
    errs.truncate(WEBHOOK_SERVICE_PATH_MAX_ERRORS);
    errs
}

/// The first `clientConfig.service.path` failure of
/// [`webhook_service_path_errors`] as a fixed reason, without allocating
/// and without echoing the path (the per-call guard of an already stored
/// configuration). `None` when the path is valid.
#[must_use]
pub fn first_webhook_service_path_error(path: &str) -> Option<&'static str> {
    if path.is_empty() || path == "/" {
        return None;
    }
    if path == "//" {
        return Some("segment may not be empty");
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Some("must start with a '/'");
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    for step in rest.split('/') {
        if step.is_empty() {
            return Some("segment may not be empty");
        }
        if step.len() > DNS1123_SUBDOMAIN_MAX_LENGTH || !matches_dns1123_subdomain(step.as_bytes())
        {
            return Some("segment must be a lowercase RFC 1123 subdomain");
        }
    }
    None
}

/// `path` as echoed in a `service.path` field error: at most
/// [`WEBHOOK_SERVICE_PATH_ECHO_MAX`] bytes IN TOTAL (a longer path is cut on
/// a character boundary and marked with a trailing `...`), so every
/// reported error is bounded.
#[must_use]
pub fn webhook_service_path_echo(path: &str) -> String {
    if path.len() <= WEBHOOK_SERVICE_PATH_ECHO_MAX {
        return path.to_owned();
    }
    // Room for the `...` marker: the echo is at most the cap in total.
    let mut end = WEBHOOK_SERVICE_PATH_ECHO_MAX.saturating_sub(ELLIPSIS.len());
    while !path.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = path.get(..end).unwrap_or_default().to_owned();
    out.push_str(ELLIPSIS);
    out
}

/// The truncation marker of [`webhook_service_path_echo`].
const ELLIPSIS: &str = "...";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_labels() {
        assert!(is_dns1123_label("my-name").is_empty());
        assert!(is_dns1123_label("123-abc").is_empty());
        assert_eq!(
            is_dns1123_label("a.b"),
            vec!["must not contain dots".to_owned()]
        );
        assert_eq!(
            is_dns1123_label("Ab"),
            vec!["a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character (e.g. 'my-name',  or '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')".to_owned()]
        );
        assert_eq!(
            is_dns1123_label(&"a".repeat(64))
                .first()
                .map(String::as_str),
            Some("must be no more than 63 characters")
        );
        assert!(is_dns1123_subdomain("example.com").is_empty());
        assert!(!is_dns1123_subdomain("example..com").is_empty());
        assert!(!is_dns1123_subdomain("-a").is_empty());
        assert!(is_dns1035_label("abc-123").is_empty());
        assert!(!is_dns1035_label("1abc").is_empty());
        assert!(name_is_dns_subdomain("foo-", true).is_empty());
        // Upstream drops the two last bytes (`name[:len(name)-2] + "a"`);
        // verdicts observed with apimachinery v0.37.3 `NameIsDNSSubdomain` /
        // `NameIsDNSLabel` / `NameIsDNS1035Label` (prefix = true).
        let a = |n: usize| "a".repeat(n);
        for ok in [
            "web-".to_owned(),
            "ab_-".to_owned(),
            "a_-".to_owned(),
            "_-".to_owned(),
            "--".to_owned(),
            "aB-".to_owned(),
            format!("{}-", a(62)),
            format!("{}-", a(63)),
        ] {
            assert!(name_is_dns_subdomain(&ok, true).is_empty(), "{ok}");
            assert!(name_is_dns_label(&ok, true).is_empty(), "{ok}");
            assert!(name_is_dns1035_label(&ok, true).is_empty(), "{ok}");
        }
        for bad in ["-", "Ab-", "\u{e9}-", "a\u{e9}-"] {
            assert!(!name_is_dns_subdomain(bad, true).is_empty(), "{bad}");
            assert!(!name_is_dns_label(bad, true).is_empty(), "{bad}");
        }
        // 253 + "-": subdomain accepted (252 + "a"), label too long.
        let long = format!("{}-", a(253));
        assert!(name_is_dns_subdomain(&long, true).is_empty());
        assert_eq!(
            name_is_dns_label(&long, true),
            ["must be no more than 63 characters"]
        );
        assert_eq!(mask_trailing_dash("web-"), "wea");
        assert_eq!(mask_trailing_dash("a\u{e9}-"), "a_a");
        assert!(!name_is_dns_subdomain("foo-", false).is_empty());
    }

    /// The stack-buffer mask checks exactly the string [`mask_trailing_dash`]
    /// builds, including split multi-byte characters and over-long names.
    #[test]
    fn stack_mask_matches_mask_trailing_dash() {
        fn echo(s: &str) -> Vec<String> {
            vec![s.to_owned()]
        }
        let long = format!("{}-", "b".repeat(MASK_STACK_LEN + 3));
        let edge = format!("{}-", "c".repeat(MASK_STACK_LEN));
        let names = [
            "",
            "-",
            "a",
            "a-",
            "-a",
            "--",
            "web-",
            "web",
            "ab_-",
            "a\u{e9}-",
            "\u{e9}-",
            "\u{e9}\u{e9}-",
            "a\u{1f600}-",
            "x\u{1f600}y-",
            long.as_str(),
            edge.as_str(),
        ];
        for name in names {
            assert_eq!(
                with_masked_trailing_dash(name, echo),
                echo(&mask_trailing_dash(name)),
                "{name:?}"
            );
        }
    }

    #[test]
    fn qualified_names_and_label_values() {
        assert!(is_qualified_name("example.com/MyName").is_empty());
        assert!(is_qualified_name("app.kubernetes.io/name").is_empty());
        assert_eq!(
            is_qualified_name("/a"),
            vec!["prefix part must be non-empty".to_owned()]
        );
        assert_eq!(is_qualified_name("a/").len(), 2);
        assert_eq!(is_qualified_name("a/b/c").len(), 1);
        assert!(is_valid_label_value("").is_empty());
        assert!(is_valid_label_value("my_value").is_empty());
        assert!(!is_valid_label_value("-x").is_empty());
    }

    #[test]
    fn misc() {
        assert!(is_config_map_key("key.name").is_empty());
        assert_eq!(
            is_config_map_key("..a"),
            vec!["must not start with '..'".to_owned()]
        );
        assert_eq!(is_config_map_key(".").len(), 1);
        assert!(!is_config_map_key("a/b").is_empty());
        assert!(is_env_var_name("A B").is_empty());
        assert!(!is_env_var_name("A=B").is_empty());
        assert!(is_valid_port_num(65535).is_empty());
        assert!(!is_valid_port_num(0).is_empty());
        assert!(is_valid_port_name("http").is_empty());
        assert_eq!(is_valid_port_name("80").len(), 1);
        assert!(is_valid_percent("25%").is_empty());
        assert!(!is_valid_percent("%").is_empty());
        assert_eq!(
            is_valid_path_segment_name(".."),
            vec!["may not be '..'".to_owned()]
        );
        assert_eq!(is_valid_path_segment_name("a/%").len(), 2);
        assert!(is_valid_cidr("10.0.0.0/8").is_empty());
        assert!(!is_valid_cidr("10.0.0.0/33").is_empty());
        assert!(is_valid_ip("2001:db8::ffff").is_empty());
        assert!(!is_valid_ip("10.0.0").is_empty());
    }

    #[test]
    fn webhook_service_path_matches_upstream() {
        for ok in ["", "/", "/always-deny", "/a/b.c/d-e/", "/v1.k8s.io/x"] {
            assert!(webhook_service_path_errors(ok).is_empty(), "{ok:?}");
        }
        assert_eq!(
            webhook_service_path_errors("//"),
            ["segment[0] may not be empty"]
        );
        assert_eq!(
            webhook_service_path_errors("noslash"),
            ["must start with a '/'"]
        );
        assert_eq!(
            webhook_service_path_errors("/a//b"),
            ["segment[1] may not be empty"]
        );
        for bad in [
            "/../etc/passwd",
            "/a/..",
            "/a/./b",
            "/x?timeout=1s",
            "/x#frag",
            "/%2e%2e/x",
            "/UPPER",
            "/a b",
            "/user@host",
            "/a\\b",
            "/a\r\nHost: evil",
        ] {
            assert!(!webhook_service_path_errors(bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn webhook_service_path_first_error_agrees_and_is_bounded() {
        for path in [
            "",
            "/",
            "//",
            "/a",
            "/a/",
            "/a//b",
            "noslash",
            "n",
            "/../x",
            "/x?y",
            "/x#y",
            "/UP",
            "/a\r\nb",
            "/é",
            "é/a",
            "/ok.example.com/v1/",
        ] {
            assert_eq!(
                first_webhook_service_path_error(path).is_none(),
                webhook_service_path_errors(path).is_empty(),
                "{path:?}"
            );
        }
        // Thousands of bad segments: a bounded number of bounded errors.
        let huge = "/A".repeat(10_000);
        let errs = webhook_service_path_errors(&huge);
        assert_eq!(errs.len(), WEBHOOK_SERVICE_PATH_MAX_ERRORS);
        assert!(errs.iter().all(|e| e.len() < 512), "{errs:?}");
        let echo = webhook_service_path_echo(&huge);
        assert_eq!(echo.len(), WEBHOOK_SERVICE_PATH_ECHO_MAX);
        assert!(echo.ends_with("..."));
        let multibyte = format!("/{}", "é".repeat(400));
        let echoed = webhook_service_path_echo(&multibyte);
        assert!(
            echoed.len() <= WEBHOOK_SERVICE_PATH_ECHO_MAX,
            "{}",
            echoed.len()
        );
        assert!(echoed.ends_with("..."));
        // Exactly at the cap: echoed verbatim.
        let at_cap = format!("/{}", "a".repeat(WEBHOOK_SERVICE_PATH_ECHO_MAX - 1));
        assert_eq!(webhook_service_path_echo(&at_cap), at_cap);
        assert_eq!(webhook_service_path_echo("/short"), "/short");
        assert_eq!(
            first_webhook_service_path_error("/x?token=secret"),
            Some("segment must be a lowercase RFC 1123 subdomain")
        );
    }
}
