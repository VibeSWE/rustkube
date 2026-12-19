//! Cluster proxy URL resolution and `NO_PROXY` matching for HTTP, HTTPS, and SOCKS5 proxies.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};
use crate::model::ClusterConfig;
use crate::secret::SecretString;

/// Supported proxy URL schemes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ProxyScheme {
    /// Plain HTTP proxy (`http://`).
    Http,
    /// TLS-wrapped HTTP proxy (`https://`).
    Https,
    /// SOCKS5 proxy (`socks5://`).
    Socks5,
}

impl ProxyScheme {
    /// Returns the lowercase URL scheme name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }

    /// Returns the conventional default port for this scheme.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            Self::Socks5 => 1080,
        }
    }
}

/// Parsed proxy URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyUrl {
    /// Proxy transport scheme.
    pub scheme: ProxyScheme,
    /// Proxy host without IPv6 brackets.
    pub host: String,
    /// Proxy port.
    pub port: u16,
    /// Optional proxy basic-auth username.
    pub username: Option<String>,
    /// Optional proxy basic-auth password.
    pub password: Option<SecretString>,
}

fn invalid_proxy(detail: &str) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidProxyUrl, detail)
}

fn invalid_url(detail: &str) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidUrl, detail)
}

fn parse_port_text(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = text.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn parse_authority(
    authority: &str,
    default_port: u16,
    error: fn(&str) -> KubeconfigError,
) -> Result<(String, u16), KubeconfigError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(error("unterminated IPv6 host bracket"));
        };
        if host.is_empty() {
            return Err(error("host must not be empty"));
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_text) = after.strip_prefix(':') {
            parse_port_text(port_text).ok_or_else(|| error("port is invalid"))?
        } else {
            return Err(error("unexpected characters after IPv6 host"));
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port_text)) = authority.rsplit_once(':') {
        if !host.contains(':') {
            if host.is_empty() {
                return Err(error("host must not be empty"));
            }
            let port = parse_port_text(port_text).ok_or_else(|| error("port is invalid"))?;
            return Ok((host.to_owned(), port));
        }
        if authority.parse::<Ipv6Addr>().is_ok() {
            return Ok((authority.to_owned(), default_port));
        }
        return Err(error("IPv6 hosts must be enclosed in brackets"));
    }
    if authority.is_empty() {
        return Err(error("host must not be empty"));
    }
    Ok((authority.to_owned(), default_port))
}

fn strip_brackets(host: &str) -> &str {
    if let Some(inner) = host.strip_prefix('[') {
        if let Some(rest) = inner.strip_suffix(']') {
            return rest;
        }
    }
    host
}

fn format_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

impl ProxyUrl {
    /// Parses a proxy URL with `http://`, `https://`, or `socks5://` scheme.
    ///
    /// # Errors
    /// Returns [`KubeconfigErrorKind::InvalidProxyUrl`] for malformed URLs or unsupported schemes.
    pub fn from_url(url: &str) -> Result<Self, KubeconfigError> {
        let trimmed = url.trim();
        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(invalid_proxy("proxy URL is missing scheme"));
        };
        let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "https" => ProxyScheme::Https,
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            "ftp" | "file" => {
                return Err(invalid_proxy("unsupported proxy URL scheme"));
            }
            _ => return Err(invalid_proxy("unsupported proxy URL scheme")),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority.is_empty() {
            return Err(invalid_proxy("proxy URL host is empty"));
        }
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((user, pass)) => {
                    let username = if user.is_empty() {
                        None
                    } else {
                        Some(user.to_owned())
                    };
                    (username, Some(SecretString::new(pass)))
                }
                None => (
                    if info.is_empty() {
                        None
                    } else {
                        Some(info.to_owned())
                    },
                    None,
                ),
            },
            None => (None, None),
        };
        let (host, port) = parse_authority(hostport, scheme.default_port(), invalid_proxy)?;
        Ok(Self {
            scheme,
            host,
            port,
            username,
            password,
        })
    }

    /// Returns the unredacted proxy URL including credentials, suitable for a transport connector.
    #[must_use]
    pub fn full_url(&self) -> String {
        let mut out = String::new();
        out.push_str(self.scheme.as_str());
        out.push_str("://");
        if let Some(username) = &self.username {
            out.push_str(username);
            if let Some(password) = &self.password {
                out.push(':');
                out.push_str(password.expose_secret());
            }
            out.push('@');
        }
        out.push_str(&format_host(&self.host));
        out.push(':');
        out.push_str(&self.port.to_string());
        out
    }

    /// Returns a display form without credentials.
    #[must_use]
    pub fn redacted_url(&self) -> String {
        let mut out = String::new();
        out.push_str(self.scheme.as_str());
        out.push_str("://");
        out.push_str(&format_host(&self.host));
        out.push(':');
        out.push_str(&self.port.to_string());
        out
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_url())
    }
}

impl FromStr for ProxyUrl {
    type Err = KubeconfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_url(s)
    }
}

struct TargetUrl {
    https: bool,
    host: String,
    port: u16,
}

fn parse_target_url(server: &str) -> Result<Option<TargetUrl>, KubeconfigError> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(invalid_url("server URL is missing scheme"));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let (https, default_port) = match scheme.as_str() {
        "https" => (true, 443u16),
        "http" => (false, 80u16),
        _ => return Err(invalid_url("unsupported server URL scheme")),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let hostport = match authority.rsplit_once('@') {
        Some((_userinfo, hostport)) => hostport,
        None => authority,
    };
    let (host, port) = parse_authority(hostport, default_port, invalid_url)?;
    Ok(Some(TargetUrl { https, host, port }))
}

fn parse_ip_host(host: &str) -> Option<IpAddr> {
    strip_brackets(host).parse::<IpAddr>().ok()
}

fn is_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match parse_ip_host(host) {
        Some(IpAddr::V4(addr)) => addr.is_loopback(),
        Some(IpAddr::V6(addr)) => addr.is_loopback(),
        None => false,
    }
}

fn get_env_any<F>(env: &F, names: &[&str]) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for name in names {
        if let Some(value) = env(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn ip_in_cidr(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(address), IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(address) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(address), IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(address) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn cidr_matches(pattern: &str, host: &str, target_ip: Option<IpAddr>) -> bool {
    let Some((network_text, prefix_text)) = pattern.split_once('/') else {
        return false;
    };
    let Ok(network) = network_text
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    else {
        return false;
    };
    let Ok(prefix) = prefix_text.parse::<u8>() else {
        return false;
    };
    let ip = target_ip.or_else(|| parse_ip_host(host));
    match ip {
        Some(address) => ip_in_cidr(address, network, prefix),
        None => false,
    }
}

fn split_no_proxy_entry(entry: &str) -> (String, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            if after.is_empty() {
                return (host.to_owned(), None);
            }
            if let Some(port_text) = after.strip_prefix(':') {
                if let Some(port) = parse_port_text(port_text) {
                    return (host.to_owned(), Some(port));
                }
            }
            return (entry.to_owned(), None);
        }
    }
    if entry.contains('/') {
        return (entry.to_owned(), None);
    }
    if let Some((host, port_text)) = entry.rsplit_once(':') {
        if !host.contains(':') {
            if let Some(port) = parse_port_text(port_text) {
                return (host.to_owned(), Some(port));
            }
        }
    }
    (entry.to_owned(), None)
}

fn has_subdomain_suffix(host: &str, suffix: &str) -> bool {
    // Guard against CVE-2025-22870: IPv6 literals / zone IDs (e.g. `::1%25.example.com`)
    // must never match DNS domain-suffix rules.
    if host.contains(':') || host.contains('%') {
        return false;
    }
    let Some(prefix_len) = host.len().checked_sub(suffix.len()) else {
        return false;
    };
    if prefix_len == 0 || !host.ends_with(suffix) {
        return false;
    }
    host.as_bytes().get(prefix_len - 1).copied() == Some(b'.')
}

/// Returns `true` when `host` (and optional `port`) matches a `NO_PROXY` list.
///
/// Supports `*`, exact host names, `.suffix` domain suffixes, `*.suffix` wildcard subdomains,
/// exact IP literals, CIDR ranges (IPv4 and IPv6), bracketed IPv6 literals, and optional
/// `host:port` entries.
#[must_use]
pub fn no_proxy_matches(host: &str, port: Option<u16>, no_proxy: &str) -> bool {
    let trimmed_host = strip_brackets(host.trim()).trim_end_matches('.');
    let host_lower = trimmed_host.to_ascii_lowercase();
    if host_lower.is_empty() {
        return false;
    }
    let target_ip = parse_ip_host(&host_lower);
    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let entry_lower = entry.to_ascii_lowercase();
        let (pattern_host, pattern_port) = split_no_proxy_entry(&entry_lower);
        if let Some(required_port) = pattern_port {
            if port != Some(required_port) {
                continue;
            }
        }
        if pattern_host.contains('/') {
            if cidr_matches(&pattern_host, &host_lower, target_ip) {
                return true;
            }
            continue;
        }
        let pattern = strip_brackets(pattern_host.as_str()).trim_end_matches('.');
        if pattern == "*" {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix('.') {
            if has_subdomain_suffix(&host_lower, suffix) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if has_subdomain_suffix(&host_lower, suffix) {
                return true;
            }
            continue;
        }
        if let Some(pattern_ip) = parse_ip_host(pattern) {
            if target_ip == Some(pattern_ip) {
                return true;
            }
            continue;
        }
        // Upstream Go golang.org/x/net/http/httpproxy: bare domains match
        // both the apex host and any subdomain (CVE-2025-22870 IPv6 zone guard
        // inside `has_subdomain_suffix` remains enforced).
        if host_lower == pattern || has_subdomain_suffix(&host_lower, pattern) {
            return true;
        }
    }
    false
}

/// Resolves the effective proxy for a cluster using process environment variables.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] when a proxy or server URL is malformed.
pub fn resolve_proxy(cluster: &ClusterConfig) -> Result<Option<ProxyUrl>, KubeconfigError> {
    resolve_proxy_with_env(cluster, |name| std::env::var(name).ok())
}

/// Resolves the effective proxy for a cluster using an injected environment lookup.
///
/// Cluster `proxy_url` takes precedence over environment variables. Otherwise `NO_PROXY` is
/// checked, then `HTTPS_PROXY` (for HTTPS targets) or `HTTP_PROXY` (for HTTP targets), then
/// `ALL_PROXY`.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] when a proxy or server URL is malformed.
pub fn resolve_proxy_with_env<F>(
    cluster: &ClusterConfig,
    env: F,
) -> Result<Option<ProxyUrl>, KubeconfigError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(proxy_url) = cluster
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return ProxyUrl::from_url(proxy_url).map(Some);
    }
    let Some(target) = parse_target_url(&cluster.server)? else {
        return Ok(None);
    };
    if is_local_host(&target.host) {
        return Ok(None);
    }
    if let Some(no_proxy) = get_env_any(&env, &["NO_PROXY", "no_proxy"]) {
        if no_proxy_matches(&target.host, Some(target.port), &no_proxy) {
            return Ok(None);
        }
    }
    let proxy_value = if target.https {
        get_env_any(&env, &["HTTPS_PROXY", "https_proxy"])
    } else {
        get_env_any(&env, &["HTTP_PROXY", "http_proxy"])
    }
    .or_else(|| get_env_any(&env, &["ALL_PROXY", "all_proxy"]));
    match proxy_value {
        Some(value) => ProxyUrl::from_url(&value).map(Some),
        None => Ok(None),
    }
}
