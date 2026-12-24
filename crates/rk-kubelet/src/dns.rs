//! Pod `/etc/resolv.conf` generation (upstream `pkg/kubelet/network/dns/dns.go`).
//!
//! Renders per-pod resolver configuration from `pod.spec.dnsPolicy`,
//! `pod.spec.dnsConfig`, the kubelet's configured `cluster_dns` / `cluster_domain`,
//! and the node's upstream `resolv.conf`.

use std::net::IpAddr;
use std::path::Path;

use rk_api_core::core_v1 as v1;

use crate::config::KubeletConfig;

/// Systemd-resolved upstream (non-stub) resolv.conf fallback when
/// `/etc/resolv.conf` contains only loopback stub entries (`127.0.0.53`).
const SYSTEMD_UPSTREAM_RESOLV_CONF: &str = "/run/systemd/resolve/resolv.conf";

/// Upstream kubelet `validation.MaxDNSNameservers`: at most 3 resolvers.
pub const MAX_DNS_NAMESERVERS: usize = 3;
/// Upstream `validation.MaxDNSSearchPaths`.
pub const MAX_DNS_SEARCH_PATHS: usize = 32;
/// Maximum length of the rendered `search` list (domains joined by spaces):
/// upstream `validation.MaxDNSSearchListChars`, the same 2,048-character
/// bound `rk-api-core` admits a pod `dnsConfig` with (a list the API
/// accepted is never silently truncated here).
pub const MAX_DNS_SEARCH_LIST_CHARS: usize = 2048;

/// `true` for a resolver search domain / cluster domain: RFC 1123 labels
/// (`[A-Za-z0-9_-]`, 1..=63 bytes, no leading/trailing `-`), at most 253
/// bytes, optional single trailing dot. Rejects whitespace, control
/// characters and everything else that could inject resolver directives.
#[must_use]
pub fn is_valid_dns_domain(s: &str) -> bool {
    let d = s.strip_suffix('.').unwrap_or(s);
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// F-138: the one cluster-domain spelling a server publishes and every
/// kubelet (embedded or `rustkube agent`) renders: [`is_valid_dns_domain`]
/// grammar (the server's `--cluster-domain` rule), surrounding whitespace
/// and one trailing dot dropped, ASCII-lowercased (DNS names are case
/// insensitive). `None`: not a valid domain.
#[must_use]
pub fn normalize_cluster_domain(s: &str) -> Option<String> {
    let d = s.trim();
    if !is_valid_dns_domain(d) {
        return None;
    }
    Some(d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase())
}

/// `true` for a resolver option name (`ndots`, `edns0`, `single-request-reopen`, ...).
fn is_valid_option_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `true` for a resolver option value (`5`, `2`, ...).
fn is_valid_option_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `true` for a host `options` token (`name` or `name:value`).
fn is_valid_option_token(s: &str) -> bool {
    match s.split_once(':') {
        Some((k, v)) => is_valid_option_name(k) && is_valid_option_value(v),
        None => is_valid_option_name(s),
    }
}

/// Parsed entries from a host `/etc/resolv.conf` file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ParsedResolv {
    nameservers: Vec<String>,
    searches: Vec<String>,
    options: Vec<String>,
}

/// `true` for an IPv6 address scoped to a host interface (`fe80::1%eth0`),
/// which only resolves in the host network namespace.
fn is_zoned_ip(s: &str) -> bool {
    s.split_once('%').is_some_and(|(addr, zone)| {
        addr.parse::<std::net::Ipv6Addr>().is_ok()
            && !zone.is_empty()
            && zone.bytes().all(|b| b.is_ascii_graphic() && b != b'%')
    })
}

/// Upstream `Configurer.loopbackNameservers`: localhost per node IP family,
/// `127.0.0.1` without node IPs.
fn loopback_nameservers(node_ips: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for ip in node_ips.iter().filter_map(|ip| ip.parse::<IpAddr>().ok()) {
        let server = if ip.is_ipv6() { "::1" } else { "127.0.0.1" };
        push_unique(&mut out, server.to_owned());
    }
    if out.is_empty() {
        out.push("127.0.0.1".to_owned());
    }
    out
}

fn push_unique(dst: &mut Vec<String>, item: String) {
    if !item.is_empty() && !dst.iter().any(|x| x == &item) {
        dst.push(item);
    }
}

/// `pod_network`: drop the nameservers a pod network namespace cannot reach
/// (loopback stubs and interface-scoped addresses).
fn parse_resolv_conf(raw: &str, pod_network: bool) -> ParsedResolv {
    let mut out = ParsedResolv::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(kw) = parts.next() else {
            continue;
        };
        match kw {
            // Host entries are best-effort: anything that is not a valid
            // IP / domain / option token is dropped, never rendered.
            "nameserver" => {
                if let Some(ns) = parts.next() {
                    let usable = if pod_network {
                        ns.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback())
                    } else {
                        ns.parse::<IpAddr>().is_ok() || is_zoned_ip(ns)
                    };
                    if usable {
                        push_unique(&mut out.nameservers, ns.to_owned());
                    }
                }
            }
            "search" | "domain" => {
                for dom in parts.filter(|d| is_valid_dns_domain(d)) {
                    push_unique(&mut out.searches, dom.to_owned());
                }
            }
            "options" => {
                for opt in parts.filter(|o| is_valid_option_token(o)) {
                    push_unique(&mut out.options, opt.to_owned());
                }
            }
            _ => {}
        }
    }
    out
}

/// Reads the node's `resolv.conf` verbatim (for `hostNetwork` pods, where a
/// loopback stub such as `127.0.0.53` IS reachable).
#[must_use]
pub fn read_host_resolv_conf_raw(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Reads the node's upstream `resolv.conf`. When `path` is `/etc/resolv.conf`
/// and contains only loopback nameservers (e.g., `systemd-resolved`'s
/// `127.0.0.53` stub, which is unreachable from inside a pod network
/// namespace), automatically falls back to `/run/systemd/resolve/resolv.conf`
/// if readable.
#[must_use]
pub fn read_host_resolv_conf(path: &Path) -> Option<String> {
    let primary = std::fs::read_to_string(path).ok();
    if let Some(ref text) = primary {
        if !parse_resolv_conf(text, true).nameservers.is_empty() {
            return primary;
        }
    }
    if path == Path::new("/etc/resolv.conf") {
        if let Ok(upstream) = std::fs::read_to_string(SYSTEMD_UPSTREAM_RESOLV_CONF) {
            if !parse_resolv_conf(&upstream, true).nameservers.is_empty() {
                return Some(upstream);
            }
        }
    }
    primary
}

fn merge_option(options: &mut Vec<String>, opt: &v1::PodDNSConfigOption) -> Result<(), String> {
    let key = opt.name.trim();
    if !is_valid_option_name(key) {
        return Err(format!("invalid dnsConfig option name {:?}", opt.name));
    }
    let formatted = match opt
        .value
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(v) if is_valid_option_value(v) => format!("{key}:{v}"),
        Some(v) => return Err(format!("invalid dnsConfig option {key:?} value {v:?}")),
        None => key.to_owned(),
    };
    if let Some(slot) = options.iter_mut().find(|existing| {
        existing
            .split_once(':')
            .map_or(existing.as_str(), |(k, _)| k)
            == key
    }) {
        *slot = formatted;
    } else {
        options.push(formatted);
    }
    Ok(())
}

/// Merges `pod.spec.dnsConfig`, rejecting (never rendering) any token that
/// is not a valid IP / domain / option, and any list over the API limits.
fn apply_pod_dns_config(out: &mut ParsedResolv, dns_cfg: &v1::PodDNSConfig) -> Result<(), String> {
    if dns_cfg.nameservers.len() > MAX_DNS_NAMESERVERS {
        return Err(format!(
            "dnsConfig has {} nameservers (max {MAX_DNS_NAMESERVERS})",
            dns_cfg.nameservers.len()
        ));
    }
    if dns_cfg.searches.len() > MAX_DNS_SEARCH_PATHS {
        return Err(format!(
            "dnsConfig has {} searches (max {MAX_DNS_SEARCH_PATHS})",
            dns_cfg.searches.len()
        ));
    }
    for ns in &dns_cfg.nameservers {
        let trimmed = ns.trim();
        if trimmed.parse::<IpAddr>().is_err() {
            return Err(format!("invalid dnsConfig nameserver {ns:?}"));
        }
        push_unique(&mut out.nameservers, trimmed.to_owned());
    }
    for search in &dns_cfg.searches {
        let trimmed = search.trim();
        // Upstream `validatePodDNSConfig` accepts the root search path `"."`
        // as-is (and RFC 1123 labels with underscores in the rest).
        if trimmed != "." && !is_valid_dns_domain(trimmed) {
            return Err(format!("invalid dnsConfig search domain {search:?}"));
        }
        push_unique(&mut out.searches, trimmed.to_owned());
    }
    for opt in &dns_cfg.options {
        merge_option(&mut out.options, opt)?;
    }
    Ok(())
}

/// Applies the resolver limits to the MERGED configuration (upstream kubelet
/// truncates rather than fails here): the first [`MAX_DNS_NAMESERVERS`]
/// nameservers, and the longest search prefix with at most
/// [`MAX_DNS_SEARCH_PATHS`] entries and [`MAX_DNS_SEARCH_LIST_CHARS`] chars.
fn apply_limits(out: &mut ParsedResolv) {
    out.nameservers.truncate(MAX_DNS_NAMESERVERS);
    let mut chars = 0usize;
    let mut keep = 0usize;
    for (i, d) in out.searches.iter().enumerate() {
        let next = chars + usize::from(i > 0) + d.len();
        if i >= MAX_DNS_SEARCH_PATHS || next > MAX_DNS_SEARCH_LIST_CHARS {
            break;
        }
        chars = next;
        keep = i + 1;
    }
    out.searches.truncate(keep);
}

fn format_resolv_conf(r: &ParsedResolv) -> String {
    let mut s = String::new();
    for ns in &r.nameservers {
        s.push_str("nameserver ");
        s.push_str(ns);
        s.push('\n');
    }
    if !r.searches.is_empty() {
        s.push_str("search ");
        for (idx, dom) in r.searches.iter().enumerate() {
            if idx > 0 {
                s.push(' ');
            }
            s.push_str(dom);
        }
        s.push('\n');
    }
    if !r.options.is_empty() {
        s.push_str("options ");
        for (idx, opt) in r.options.iter().enumerate() {
            if idx > 0 {
                s.push(' ');
            }
            s.push_str(opt);
        }
        s.push('\n');
    }
    s
}

/// Resolved pod DNS configuration suitable for both `/etc/resolv.conf`
/// rendering (Linux) and CRI `PodSandboxConfig.dns_config` (Linux & Windows).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodDnsConfig {
    /// DNS resolver IP addresses (`<= 3`).
    pub servers: Vec<String>,
    /// DNS search domains (`<= 32`).
    pub searches: Vec<String>,
    /// Resolver options (`name` or `name:value`).
    pub options: Vec<String>,
}

/// Resolves pod DNS servers, search domains, and options according to
/// `pod.spec.dnsPolicy`, `pod.spec.dnsConfig`, `cfg.cluster_dns`,
/// `cfg.cluster_domain`, and `host_resolv`.
///
/// # Errors
/// An invalid `cluster_dns` / `cluster_domain` / `dnsConfig` token or list
/// over API limits.
pub fn resolve_pod_dns_config(
    pod: &v1::Pod,
    cfg: &KubeletConfig,
    host_resolv: Option<&str>,
) -> Result<Option<PodDnsConfig>, String> {
    let policy = if pod.spec.dns_policy.is_empty() {
        "ClusterFirst"
    } else {
        pod.spec.dns_policy.as_str()
    };

    let use_cluster = match policy {
        "ClusterFirstWithHostNet" => true,
        "Default" | "None" => false,
        _ => !pod.spec.host_network,
    };

    if use_cluster && cfg.cluster_dns.is_empty() && pod.spec.dns_config.is_none() {
        return Ok(None);
    }

    let mut out = ParsedResolv::default();

    if policy == "None" {
        // Only `pod.spec.dnsConfig` populates the resolver config.
    } else if use_cluster {
        let host = host_resolv.map(|h| parse_resolv_conf(h, !pod.spec.host_network));
        if cfg.cluster_dns.is_empty() {
            if let Some(h) = &host {
                for ns in &h.nameservers {
                    push_unique(&mut out.nameservers, ns.clone());
                }
            }
        }
        for ns in &cfg.cluster_dns {
            if ns.parse::<IpAddr>().is_err() {
                return Err(format!("invalid kubelet cluster DNS address {ns:?}"));
            }
            push_unique(&mut out.nameservers, ns.clone());
        }
        let domain = cfg.cluster_domain.trim().trim_end_matches('.');
        if !domain.is_empty() {
            if !is_valid_dns_domain(domain) {
                return Err(format!(
                    "invalid kubelet cluster domain {:?}",
                    cfg.cluster_domain
                ));
            }
            let ns = if pod.metadata.namespace.is_empty() {
                "default"
            } else {
                pod.metadata.namespace.as_str()
            };
            push_unique(&mut out.searches, format!("{ns}.svc.{domain}"));
            push_unique(&mut out.searches, format!("svc.{domain}"));
            push_unique(&mut out.searches, domain.to_owned());
        }
        if let Some(h) = host {
            for d in h.searches {
                push_unique(&mut out.searches, d);
            }
        }
        push_unique(&mut out.options, "ndots:5".to_owned());
    } else if let Some(host) = host_resolv {
        let pod_network = !pod.spec.host_network;
        out = parse_resolv_conf(host, pod_network);
        // Upstream `GetPodDNS` (1.38): localhost when no inherited nameserver
        // is usable from the pod network.
        if pod_network && out.nameservers.is_empty() {
            out.nameservers = loopback_nameservers(&cfg.internal_ips);
        }
    }

    if let Some(dns_cfg) = pod.spec.dns_config.as_deref() {
        apply_pod_dns_config(&mut out, dns_cfg)?;
    }
    apply_limits(&mut out);

    if out.nameservers.is_empty() && out.searches.is_empty() && out.options.is_empty() {
        return Ok(None);
    }
    Ok(Some(PodDnsConfig {
        servers: out.nameservers,
        searches: out.searches,
        options: out.options,
    }))
}

/// Resolves CRI `PodSandboxConfig.dns_config` for `pod` (fail-closed on
/// invalid `cluster_dns`, `cluster_domain`, or `dnsConfig`).
///
/// # Errors
/// Invalid resolver configuration or list over API limits.
pub fn sandbox_dns_config(
    pod: &v1::Pod,
    cfg: &KubeletConfig,
) -> Result<Option<PodDnsConfig>, String> {
    let host_resolv = if pod.spec.host_network {
        read_host_resolv_conf_raw(&cfg.resolv_conf_path)
    } else {
        read_host_resolv_conf(&cfg.resolv_conf_path)
    };
    resolve_pod_dns_config(pod, cfg, host_resolv.as_deref())
}

/// Renders `/etc/resolv.conf` for a kubelet pod worker (returns `Ok(None)` on
/// Windows pods, which receive DNS via CRI `PodSandboxConfig.dns_config`).
///
/// # Errors
/// Invalid resolver configuration or list over API limits.
pub fn render_pod_resolv_for_worker(
    pod: &v1::Pod,
    cfg: &KubeletConfig,
) -> Result<Option<String>, String> {
    if crate::windows_sec::is_windows_pod(pod) {
        return Ok(None);
    }
    let host_resolv = if pod.spec.host_network {
        read_host_resolv_conf_raw(&cfg.resolv_conf_path)
    } else {
        read_host_resolv_conf(&cfg.resolv_conf_path)
    };
    render_pod_resolv_conf(pod, cfg, host_resolv.as_deref())
}

/// Renders the pod's `/etc/resolv.conf` contents according to `pod.spec.dnsPolicy`,
/// `pod.spec.dnsConfig`, `cfg.cluster_dns` / `cfg.cluster_domain`, and the host's
/// `resolv.conf` (`host_resolv`: verbatim for `hostNetwork` pods, the
/// pod-reachable upstream variant otherwise — see [`read_host_resolv_conf`]).
///
/// # Errors
/// An invalid `cluster_dns` / `cluster_domain` / `dnsConfig` token or a
/// `dnsConfig` list over the API limits (never rendered, so no resolver
/// directive can be injected).
pub fn render_pod_resolv_conf(
    pod: &v1::Pod,
    cfg: &KubeletConfig,
    host_resolv: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(resolved) = resolve_pod_dns_config(pod, cfg, host_resolv)? else {
        return Ok(None);
    };
    let parsed = ParsedResolv {
        nameservers: resolved.servers,
        searches: resolved.searches,
        options: resolved.options,
    };
    Ok(Some(format_resolv_conf(&parsed)))
}

/// Reads the host `/etc/hosts` file (used for `hostNetwork: true` pods when no
/// kubelet-managed hosts file is generated).
#[must_use]
pub fn read_host_etc_hosts(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Renders the kubelet-managed `/etc/hosts` file for `pod` (upstream
/// `pkg/kubelet/kubelet_pods.go:hostsEntries` + `hostsEntriesFromHostAliases`).
///
/// * For non-`hostNetwork` pods: writes the standard header
///   (`# Kubernetes-managed hosts file.`), IPv4/IPv6 loopback entries, one
///   entry per non-empty IP in `pod_ips` with the pod's FQDN (when
///   `spec.subdomain` is set) and hostname, followed by every entry in
///   `spec.hostAliases` in declaration order.
/// * For `hostNetwork: true` pods (upstream `nodeHostsFileContent`): the
///   `# Kubernetes-managed hosts file (host network).` header, the host's
///   `/etc/hosts` verbatim, then the `spec.hostAliases` entries; `None` when
///   the host file could not be read (the container keeps its image's file).
#[must_use]
pub fn render_pod_hosts(
    pod: &v1::Pod,
    pod_ips: &[String],
    cfg: &KubeletConfig,
    host_etc_hosts: Option<&str>,
) -> Option<String> {
    use core::fmt::Write as _;

    if pod.spec.host_network {
        let host = host_etc_hosts?;
        let mut out = String::with_capacity(host.len() + 64);
        out.push_str(MANAGED_HOSTS_HEADER_HOST_NETWORK);
        out.push_str(host);
        push_host_aliases(&mut out, pod);
        return Some(out);
    }

    // Upstream `managedHostsFileContent` (no `fe00::3` line).
    let mut out = String::from(
        "# Kubernetes-managed hosts file.\n\
         127.0.0.1\tlocalhost\n\
         ::1\tlocalhost ip6-localhost ip6-loopback\n\
         fe00::0\tip6-localnet\n\
         fe00::0\tip6-mcastprefix\n\
         fe00::1\tip6-allnodes\n\
         fe00::2\tip6-allrouters\n",
    );

    // Upstream `GeneratePodHostNameAndDomain`: a `hostnameOverride` is the
    // hostname and the pod has no domain (no FQDN entry).
    let (hostname, subdomain) = match pod.spec.hostname_override.as_deref() {
        Some(o) => (o, ""),
        None if pod.spec.hostname.is_empty() => {
            (pod.metadata.name.as_str(), pod.spec.subdomain.as_str())
        }
        None => (pod.spec.hostname.as_str(), pod.spec.subdomain.as_str()),
    };
    let ns = if pod.metadata.namespace.is_empty() {
        "default"
    } else {
        pod.metadata.namespace.as_str()
    };
    let domain = cfg.cluster_domain.trim().trim_end_matches('.');
    let fqdn = if !hostname.is_empty() && !subdomain.is_empty() {
        if domain.is_empty() {
            Some(format!("{hostname}.{subdomain}.{ns}.svc"))
        } else {
            Some(format!("{hostname}.{subdomain}.{ns}.svc.{domain}"))
        }
    } else {
        None
    };

    if !hostname.is_empty() {
        for ip in pod_ips {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            if let Some(fqdn) = &fqdn {
                let _ok = writeln!(out, "{ip}\t{fqdn}\t{hostname}");
            } else {
                let _ok = writeln!(out, "{ip}\t{hostname}");
            }
        }
    }

    push_host_aliases(&mut out, pod);
    Some(out)
}

/// Header of a `hostNetwork` pod's kubelet-managed `/etc/hosts` (upstream
/// `managedHostsHeaderWithHostNetwork`; deliberately NOT prefixed by the
/// pod-network header, which the conformance suite keys on).
pub const MANAGED_HOSTS_HEADER_HOST_NETWORK: &str =
    "# Kubernetes-managed hosts file (host network).\n";

/// Upstream `hostsEntriesFromHostAliases`.
fn push_host_aliases(out: &mut String, pod: &v1::Pod) {
    use core::fmt::Write as _;
    let mut aliases = pod
        .spec
        .host_aliases
        .iter()
        .filter(|a| !a.ip.trim().is_empty() && !a.hostnames.is_empty())
        .peekable();
    if aliases.peek().is_none() {
        return;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n# Entries added by HostAliases.\n");
    for alias in aliases {
        let _ok = writeln!(out, "{}\t{}", alias.ip.trim(), alias.hostnames.join("\t"));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cluster_domain_spellings_normalize_to_one() {
        for (input, want) in [
            ("cluster.local", "cluster.local"),
            ("k8s.example.", "k8s.example"),
            ("K8s.Example", "k8s.example"),
            (" corp_zone.Internal. ", "corp_zone.internal"),
        ] {
            assert_eq!(
                normalize_cluster_domain(input).as_deref(),
                Some(want),
                "{input:?}"
            );
        }
        for bad in ["", ".", "a..b", "-a.b", "a b", "a\nsearch evil", "x.."] {
            assert_eq!(normalize_cluster_domain(bad), None, "{bad:?}");
        }
    }

    use super::*;

    fn pod_in(ns: &str, policy: &str) -> v1::Pod {
        let mut p = v1::Pod::default();
        p.metadata.name = "app".to_owned();
        p.metadata.namespace = ns.to_owned();
        p.spec.dns_policy = policy.to_owned();
        p
    }

    fn kubelet_cfg() -> KubeletConfig {
        let mut cfg = KubeletConfig::new("node-1");
        cfg.cluster_dns = vec!["10.96.0.10".to_owned()];
        cfg.cluster_domain = "cluster.local".to_owned();
        cfg
    }

    #[test]
    fn cluster_first_renders_exact_kube_dns_resolv_conf() {
        let pod = pod_in("demo", "ClusterFirst");
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None)
            .unwrap()
            .expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 10.96.0.10\nsearch demo.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n"
        );
    }

    #[test]
    fn default_policy_uses_host_upstream_and_filters_loopback() {
        let pod = pod_in("kube-system", "Default");
        let host = "nameserver 127.0.0.53\nnameserver 192.0.2.53\nsearch example.net\n";
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), Some(host))
            .unwrap()
            .expect("resolv.conf");
        assert_eq!(rendered, "nameserver 192.0.2.53\nsearch example.net\n");
    }

    #[test]
    fn none_policy_uses_only_pod_dns_config() {
        let mut pod = pod_in("default", "None");
        pod.spec.dns_config = Some(Box::new(v1::PodDNSConfig {
            nameservers: vec!["1.1.1.1".to_owned()],
            searches: vec!["custom.local".to_owned()],
            options: vec![v1::PodDNSConfigOption {
                name: "ndots".to_owned(),
                value: Some("2".to_owned()),
            }],
        }));
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None)
            .unwrap()
            .expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 1.1.1.1\nsearch custom.local\noptions ndots:2\n"
        );
    }

    #[test]
    fn cluster_first_merges_dns_config_options() {
        let mut pod = pod_in("default", "ClusterFirst");
        pod.spec.dns_config = Some(Box::new(v1::PodDNSConfig {
            nameservers: Vec::new(),
            searches: vec!["extra.internal".to_owned()],
            options: vec![
                v1::PodDNSConfigOption {
                    name: "ndots".to_owned(),
                    value: Some("3".to_owned()),
                },
                v1::PodDNSConfigOption {
                    name: "edns0".to_owned(),
                    value: None,
                },
            ],
        }));
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None)
            .unwrap()
            .expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 10.96.0.10\nsearch default.svc.cluster.local svc.cluster.local cluster.local extra.internal\noptions ndots:3 edns0\n"
        );
    }

    #[test]
    fn dns_config_accepts_root_and_underscore_search_paths() {
        let mut pod = pod_in("default", "ClusterFirst");
        pod.spec.dns_config = Some(dns_cfg(&[], &[".", "_sip._tcp.abc_d.example.com"], &[]));
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None)
            .unwrap()
            .expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 10.96.0.10\nsearch default.svc.cluster.local svc.cluster.local cluster.local . _sip._tcp.abc_d.example.com\noptions ndots:5\n"
        );
    }

    #[test]
    fn returns_none_when_cluster_dns_unconfigured_and_no_dns_config() {
        let pod = pod_in("default", "ClusterFirst");
        let cfg = KubeletConfig::new("node-1");
        assert_eq!(render_pod_resolv_conf(&pod, &cfg, None), Ok(None));
    }

    fn dns_cfg(
        ns: &[&str],
        search: &[&str],
        opts: &[(&str, Option<&str>)],
    ) -> Box<v1::PodDNSConfig> {
        Box::new(v1::PodDNSConfig {
            nameservers: ns.iter().map(|s| (*s).to_owned()).collect(),
            searches: search.iter().map(|s| (*s).to_owned()).collect(),
            options: opts
                .iter()
                .map(|(n, v)| v1::PodDNSConfigOption {
                    name: (*n).to_owned(),
                    value: v.map(str::to_owned),
                })
                .collect(),
        })
    }

    /// R1 P2: tokens that could inject resolver directives are rejected.
    #[test]
    fn dns_config_tokens_are_strictly_validated() {
        let cfg = kubelet_cfg();
        let bad = [
            dns_cfg(&["1.1.1.1\nnameserver 6.6.6.6"], &[], &[]),
            dns_cfg(&["not-an-ip"], &[], &[]),
            dns_cfg(&[], &["ok.local\noptions debug"], &[]),
            dns_cfg(&[], &["bad domain"], &[]),
            dns_cfg(&[], &["-lead.example"], &[]),
            dns_cfg(&[], &[], &[("ndots 1", None)]),
            dns_cfg(&[], &[], &[("ndots", Some("1\nnameserver 6.6.6.6"))]),
            dns_cfg(&[], &[], &[("", Some("1"))]),
            dns_cfg(&["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"], &[], &[]),
        ];
        for d in bad {
            let mut pod = pod_in("default", "None");
            pod.spec.dns_config = Some(d.clone());
            assert!(render_pod_resolv_conf(&pod, &cfg, None).is_err(), "{d:?}");
        }
        let mut c = kubelet_cfg();
        c.cluster_domain = "cluster.local\nnameserver 6.6.6.6".to_owned();
        assert!(render_pod_resolv_conf(&pod_in("d", "ClusterFirst"), &c, None).is_err());
        let mut c = kubelet_cfg();
        c.cluster_dns = vec!["10.96.0.10 6.6.6.6".to_owned()];
        assert!(render_pod_resolv_conf(&pod_in("d", "ClusterFirst"), &c, None).is_err());
    }

    /// R1 P2: merged lists obey the resolver limits (3 nameservers, 32
    /// searches, 2,048 chars), keeping the highest-priority entries.
    #[test]
    fn merged_limits_truncate_nameservers_and_searches() {
        let host_search: Vec<String> = (0..40)
            .map(|i| format!("h{i:02}.example.internal"))
            .collect();
        let host = format!(
            "nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nsearch {}\n",
            host_search.join(" ")
        );
        let mut pod = pod_in("default", "Default");
        pod.spec.dns_config = Some(dns_cfg(&["198.51.100.1"], &[], &[]));
        let r = render_pod_resolv_conf(&pod, &kubelet_cfg(), Some(&host))
            .unwrap()
            .unwrap();
        let ns: Vec<&str> = r.lines().filter(|l| l.starts_with("nameserver ")).collect();
        assert_eq!(
            ns,
            [
                "nameserver 192.0.2.1",
                "nameserver 192.0.2.2",
                "nameserver 192.0.2.3"
            ]
        );
        let search = r.lines().find_map(|l| l.strip_prefix("search ")).unwrap();
        assert!(
            search.len() <= MAX_DNS_SEARCH_LIST_CHARS,
            "{}",
            search.len()
        );
        assert!(search.split(' ').count() <= MAX_DNS_SEARCH_PATHS);
        assert!(search.starts_with("h00.example.internal h01.example.internal"));
    }

    /// R2 P2: a search list between 256 and 2,048 characters (accepted by
    /// `rk-api-core`) is rendered in full, not truncated at 256.
    #[test]
    fn search_list_up_to_2048_chars_is_kept() {
        let searches: Vec<String> = (0..20)
            .map(|i| format!("s{i:02}.{}.example.internal", "a".repeat(40)))
            .collect();
        let refs: Vec<&str> = searches.iter().map(String::as_str).collect();
        let joined = searches.join(" ");
        assert!(
            joined.len() > 256 && joined.len() <= 2048,
            "{}",
            joined.len()
        );
        let mut pod = pod_in("default", "None");
        pod.spec.dns_config = Some(dns_cfg(&["198.51.100.1"], &refs, &[]));
        let r = render_pod_resolv_conf(&pod, &kubelet_cfg(), None)
            .unwrap()
            .unwrap();
        let search = r.lines().find_map(|l| l.strip_prefix("search ")).unwrap();
        assert_eq!(search, joined);
        assert_eq!(MAX_DNS_SEARCH_LIST_CHARS, 2048);
    }

    /// R1 P2: `Default` works without any kubelet `cluster_dns`.
    #[test]
    fn default_policy_renders_without_cluster_dns() {
        let cfg = KubeletConfig::new("node-1");
        let host = "nameserver 192.0.2.53\nsearch example.net\n";
        let r = render_pod_resolv_conf(&pod_in("kube-system", "Default"), &cfg, Some(host));
        assert_eq!(
            r,
            Ok(Some(
                "nameserver 192.0.2.53\nsearch example.net\n".to_owned()
            ))
        );
    }

    /// R1 P2: `ClusterFirst` keeps the host's search suffixes after the
    /// cluster ones (upstream behaviour); host nameservers are not used.
    #[test]
    fn cluster_first_appends_host_search_suffixes() {
        let host = "nameserver 192.0.2.53\nsearch corp.example lab.example\noptions rotate\n";
        let r = render_pod_resolv_conf(&pod_in("demo", "ClusterFirst"), &kubelet_cfg(), Some(host));
        assert_eq!(
            r,
            Ok(Some(
                "nameserver 10.96.0.10\nsearch demo.svc.cluster.local svc.cluster.local cluster.local corp.example lab.example\noptions ndots:5\n"
                    .to_owned()
            ))
        );
    }

    /// R1 P2: a `hostNetwork` pod shares the host's loopback, so the
    /// `127.0.0.53` stub is kept for `Default` (and hostNetwork `ClusterFirst`).
    #[test]
    fn host_network_default_keeps_loopback_stub() {
        let host = "nameserver 127.0.0.53\nsearch example.net\noptions edns0 trust-ad\n";
        for policy in ["Default", "ClusterFirst"] {
            let mut pod = pod_in("default", policy);
            pod.spec.host_network = true;
            let r = render_pod_resolv_conf(&pod, &kubelet_cfg(), Some(host))
                .unwrap()
                .unwrap();
            assert_eq!(
                r,
                "nameserver 127.0.0.53\nsearch example.net\noptions edns0 trust-ad\n"
            );
        }
        // Not hostNetwork: the unreachable stub is dropped, which leaves no
        // inherited nameserver, so localhost is named (upstream v1.38
        // `GetPodDNS`, dns.go:477-481; a resolver without any uses it too).
        let r = render_pod_resolv_conf(&pod_in("default", "Default"), &kubelet_cfg(), Some(host));
        assert_eq!(
            r,
            Ok(Some(
                "nameserver 127.0.0.1\nsearch example.net\noptions edns0 trust-ad\n".to_owned()
            ))
        );
    }

    /// Upstream `TestGetPodDNSFiltersUnusableInheritedNameservers`.
    #[test]
    fn inherited_nameservers_unusable_from_the_pod_network_are_filtered() {
        const HOST: &str =
            "nameserver 1.1.1.1\nnameserver fe80::1%3\nnameserver 2001:4860:4860::8888\n";
        let servers = |policy: &str, host_network: bool, host: &str, node_ips: &[&str]| {
            let mut pod = v1::Pod::default();
            policy.clone_into(&mut pod.spec.dns_policy);
            pod.spec.host_network = host_network;
            let mut cfg = kubelet_cfg();
            cfg.internal_ips = node_ips.iter().map(|ip| (*ip).to_owned()).collect();
            resolve_pod_dns_config(&pod, &cfg, Some(host))
                .expect("resolves")
                .expect("config")
                .servers
        };
        assert_eq!(
            servers("Default", false, HOST, &[]),
            ["1.1.1.1", "2001:4860:4860::8888"]
        );
        assert_eq!(
            servers("Default", true, HOST, &[]),
            ["1.1.1.1", "fe80::1%3", "2001:4860:4860::8888"]
        );
        let zoned = "nameserver fe80::1%3\nnameserver 2001:db8::1%eth0\nnameserver not-an-ip\n";
        assert_eq!(servers("Default", false, zoned, &[]), ["127.0.0.1"]);
        assert_eq!(servers("Default", false, zoned, &["2001:db8::1"]), ["::1"]);
        assert_eq!(
            servers("Default", false, zoned, &["10.0.0.1", "2001:db8::1"]),
            ["127.0.0.1", "::1"]
        );

        // An explicit nameserver is appended to the localhost fallback.
        let mut pod = v1::Pod::default();
        "Default".clone_into(&mut pod.spec.dns_policy);
        pod.spec.dns_config = Some(Box::new(v1::PodDNSConfig {
            nameservers: vec!["9.9.9.9".to_owned()],
            ..v1::PodDNSConfig::default()
        }));
        let cfg = KubeletConfig {
            internal_ips: Vec::new(),
            ..kubelet_cfg()
        };
        let got = resolve_pod_dns_config(&pod, &cfg, Some(zoned))
            .expect("resolves")
            .expect("config");
        assert_eq!(got.servers, ["127.0.0.1", "9.9.9.9"]);
    }

    /// Host files are parsed leniently: garbage tokens are dropped, never rendered.
    #[test]
    fn host_garbage_tokens_are_dropped() {
        let host = "nameserver bogus\nnameserver 192.0.2.9\nsearch ok.example bad!dom\noptions ndots:2 we$ird\n";
        let r = render_pod_resolv_conf(&pod_in("default", "Default"), &kubelet_cfg(), Some(host));
        assert_eq!(
            r,
            Ok(Some(
                "nameserver 192.0.2.9\nsearch ok.example\noptions ndots:2\n".to_owned()
            ))
        );
    }

    #[test]
    fn dns_domain_validation() {
        for ok in ["cluster.local", "cluster.local.", "a_b.example", "x"] {
            assert!(is_valid_dns_domain(ok), "{ok}");
        }
        let long_label = "a".repeat(64);
        for bad in [
            "",
            ".",
            "a..b",
            "a b",
            "a\nb",
            "-a.b",
            "a-.b",
            long_label.as_str(),
        ] {
            assert!(!is_valid_dns_domain(bad), "{bad:?}");
        }
    }

    /// Upstream `GeneratePodHostNameAndDomain`: `hostnameOverride` wins
    /// over `hostname` and drops the subdomain FQDN.
    #[test]
    fn render_pod_hosts_uses_the_hostname_override_without_a_domain() {
        let mut pod = pod_in("prod", "ClusterFirst");
        pod.metadata.name = "web-0".to_owned();
        pod.spec.hostname = "custom-host".to_owned();
        pod.spec.subdomain = "headless".to_owned();
        pod.spec.hostname_override = Some("override-host".to_owned());
        let rendered = render_pod_hosts(&pod, &["10.244.0.5".to_owned()], &kubelet_cfg(), None)
            .expect("managed hosts");
        assert!(
            rendered.contains("10.244.0.5\toverride-host\n"),
            "{rendered}"
        );
        assert!(!rendered.contains("custom-host"), "{rendered}");
        assert!(!rendered.contains("headless"), "{rendered}");
    }

    #[test]
    fn render_pod_hosts_includes_loopback_pod_fqdn_and_host_aliases() {
        let mut pod = pod_in("prod", "ClusterFirst");
        pod.metadata.name = "web-0".to_owned();
        pod.spec.hostname = "custom-host".to_owned();
        pod.spec.subdomain = "headless".to_owned();
        pod.spec.host_aliases = vec![
            v1::HostAlias {
                ip: "127.0.0.1".to_owned(),
                hostnames: vec!["foo.local".to_owned(), "bar.local".to_owned()],
            },
            v1::HostAlias {
                ip: "10.1.2.3".to_owned(),
                hostnames: vec!["foo.remote".to_owned()],
            },
        ];
        let rendered = render_pod_hosts(
            &pod,
            &["10.244.0.5".to_owned(), "fd00::5".to_owned()],
            &kubelet_cfg(),
            None,
        )
        .expect("managed hosts");
        assert!(rendered.starts_with("# Kubernetes-managed hosts file.\n"));
        assert!(rendered.contains("127.0.0.1\tlocalhost\n"));
        assert!(rendered.contains("::1\tlocalhost ip6-localhost ip6-loopback\n"));
        assert!(
            rendered
                .contains("10.244.0.5\tcustom-host.headless.prod.svc.cluster.local\tcustom-host\n"),
            "{rendered}"
        );
        assert!(
            rendered
                .contains("fd00::5\tcustom-host.headless.prod.svc.cluster.local\tcustom-host\n"),
            "{rendered}"
        );
        assert!(rendered.contains("# Entries added by HostAliases.\n"));
        let idx1 = rendered
            .find("127.0.0.1\tfoo.local\tbar.local\n")
            .expect("alias 1");
        let idx2 = rendered.find("10.1.2.3\tfoo.remote\n").expect("alias 2");
        assert!(idx1 < idx2, "hostAliases preserve order");

        assert!(!rendered.contains("fe00::3"), "{rendered}");

        // hostNetwork pods get the host-network header, the host's
        // /etc/hosts verbatim, then the hostAliases entries (upstream
        // `nodeHostsFileContent`); never the pod-network header.
        pod.spec.host_network = true;
        let host_raw = "127.0.0.1 localhost host-node";
        let hn = render_pod_hosts(
            &pod,
            &["192.168.1.10".to_owned()],
            &kubelet_cfg(),
            Some(host_raw),
        )
        .expect("host-network hosts");
        assert_eq!(
            hn,
            "# Kubernetes-managed hosts file (host network).\n\
             127.0.0.1 localhost host-node\n\
             \n# Entries added by HostAliases.\n\
             127.0.0.1\tfoo.local\tbar.local\n\
             10.1.2.3\tfoo.remote\n"
        );
        assert!(!hn.contains("# Kubernetes-managed hosts file.\n"));
        assert_eq!(
            render_pod_hosts(&pod, &[], &kubelet_cfg(), None),
            None,
            "unreadable host file: leave the image's /etc/hosts alone"
        );
    }
}
