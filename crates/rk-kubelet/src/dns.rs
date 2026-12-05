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

/// Parsed entries from a host `/etc/resolv.conf` file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ParsedResolv {
    nameservers: Vec<String>,
    searches: Vec<String>,
    options: Vec<String>,
}

fn is_loopback_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn push_unique(dst: &mut Vec<String>, item: String) {
    if !item.is_empty() && !dst.iter().any(|x| x == &item) {
        dst.push(item);
    }
}

fn parse_resolv_conf(raw: &str, filter_loopback: bool) -> ParsedResolv {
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
            "nameserver" => {
                if let Some(ns) = parts.next() {
                    if !filter_loopback || !is_loopback_ip(ns) {
                        push_unique(&mut out.nameservers, ns.to_owned());
                    }
                }
            }
            "search" | "domain" => {
                for dom in parts {
                    push_unique(&mut out.searches, dom.to_owned());
                }
            }
            "options" => {
                for opt in parts {
                    push_unique(&mut out.options, opt.to_owned());
                }
            }
            _ => {}
        }
    }
    out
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

fn merge_option(options: &mut Vec<String>, opt: &v1::PodDNSConfigOption) {
    let key = opt.name.trim();
    if key.is_empty() {
        return;
    }
    let formatted = match opt
        .value
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(v) => format!("{key}:{v}"),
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
}

fn apply_pod_dns_config(out: &mut ParsedResolv, dns_cfg: &v1::PodDNSConfig) {
    for ns in &dns_cfg.nameservers {
        let trimmed = ns.trim();
        if !trimmed.is_empty() {
            push_unique(&mut out.nameservers, trimmed.to_owned());
        }
    }
    for search in &dns_cfg.searches {
        let trimmed = search.trim();
        if !trimmed.is_empty() {
            push_unique(&mut out.searches, trimmed.to_owned());
        }
    }
    for opt in &dns_cfg.options {
        merge_option(&mut out.options, opt);
    }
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

/// Renders the pod's `/etc/resolv.conf` contents according to `pod.spec.dnsPolicy`,
/// `pod.spec.dnsConfig`, `cfg.cluster_dns` / `cfg.cluster_domain`, and the host's
/// upstream `resolv.conf`.
///
/// Returns `None` when the kubelet has no `cluster_dns` configured and the pod
/// specifies no `dnsConfig` (preserving minimal/hermetic test setups).
#[must_use]
pub fn render_pod_resolv_conf(
    pod: &v1::Pod,
    cfg: &KubeletConfig,
    host_resolv: Option<&str>,
) -> Option<String> {
    if cfg.cluster_dns.is_empty() && pod.spec.dns_config.is_none() {
        return None;
    }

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

    let mut out = ParsedResolv::default();

    if policy == "None" {
        // Only `pod.spec.dnsConfig` populates the resolver config.
    } else if use_cluster {
        if !cfg.cluster_dns.is_empty() {
            for ns in &cfg.cluster_dns {
                push_unique(&mut out.nameservers, ns.clone());
            }
        } else if let Some(host) = host_resolv {
            let parsed = parse_resolv_conf(host, true);
            for ns in parsed.nameservers {
                push_unique(&mut out.nameservers, ns);
            }
        }
        let domain = cfg.cluster_domain.trim().trim_end_matches('.');
        if !domain.is_empty() {
            let ns = if pod.metadata.namespace.is_empty() {
                "default"
            } else {
                pod.metadata.namespace.as_str()
            };
            push_unique(&mut out.searches, format!("{ns}.svc.{domain}"));
            push_unique(&mut out.searches, format!("svc.{domain}"));
            push_unique(&mut out.searches, domain.to_owned());
        }
        push_unique(&mut out.options, "ndots:5".to_owned());
    } else if let Some(host) = host_resolv {
        // `dnsPolicy: Default` (or `ClusterFirst` with `hostNetwork: true`):
        // inherit host upstream resolvers, filtering out unreachable loopback stubs.
        let filter_loopback = !pod.spec.host_network;
        let parsed = parse_resolv_conf(host, filter_loopback);
        out = parsed;
    }

    if let Some(dns_cfg) = pod.spec.dns_config.as_deref() {
        apply_pod_dns_config(&mut out, dns_cfg);
    }

    if out.nameservers.is_empty() && out.searches.is_empty() && out.options.is_empty() {
        return None;
    }
    Some(format_resolv_conf(&out))
}

#[cfg(test)]
mod tests {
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
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None).expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 10.96.0.10\nsearch demo.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n"
        );
    }

    #[test]
    fn default_policy_uses_host_upstream_and_filters_loopback() {
        let pod = pod_in("kube-system", "Default");
        let host = "nameserver 127.0.0.53\nnameserver 192.0.2.53\nsearch example.net\n";
        let rendered =
            render_pod_resolv_conf(&pod, &kubelet_cfg(), Some(host)).expect("resolv.conf");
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
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None).expect("resolv.conf");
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
        let rendered = render_pod_resolv_conf(&pod, &kubelet_cfg(), None).expect("resolv.conf");
        assert_eq!(
            rendered,
            "nameserver 10.96.0.10\nsearch default.svc.cluster.local svc.cluster.local cluster.local extra.internal\noptions ndots:3 edns0\n"
        );
    }

    #[test]
    fn returns_none_when_cluster_dns_unconfigured_and_no_dns_config() {
        let pod = pod_in("default", "ClusterFirst");
        let cfg = KubeletConfig::new("node-1");
        assert_eq!(render_pod_resolv_conf(&pod, &cfg, None), None);
    }
}
