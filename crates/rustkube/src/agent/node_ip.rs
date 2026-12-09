//! The worker's default Node `InternalIP` (F-125): without `--node-ip` the
//! agent advertises the local address the kernel uses to reach the API
//! server, so another node on the same network can route to this one's pods
//! (the default host-gw pod network routes every peer `podCIDR` via its
//! `InternalIP`) and the API server can dial the kubelet endpoint. A UDP
//! `connect` only selects the route; nothing is sent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};

/// The source address toward the API server at `server_url`
/// (`https://HOST[:PORT][/...]`; the default port is 443). Blocking: it may
/// resolve a host name.
///
/// # Errors
/// An actionable message (ending in "pass --node-ip") when the URL has no
/// usable host, the host does not resolve, no route leads to it, or the
/// route's source is a loopback address while the server is not local.
pub fn toward(server_url: &str) -> Result<IpAddr, String> {
    let fail = |why: String| {
        Err(format!(
            "cannot pick this node's IP toward the API server {server_url:?}: {why}; pass --node-ip"
        ))
    };
    let (host, port) = match host_port(server_url) {
        Ok(hp) => hp,
        Err(e) => return fail(e),
    };
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) => return fail(format!("resolve {host}: {e}")),
    };
    let mut last = format!("{host} resolves to no address");
    for addr in addrs {
        match source_for(addr) {
            Ok(ip) if ip.is_unspecified() => last = format!("no source address toward {addr}"),
            Ok(ip) if ip.is_loopback() && !addr.ip().is_loopback() => {
                last = format!("the route toward {addr} leaves from loopback {ip}");
            }
            Ok(ip) => return Ok(ip),
            Err(e) => last = format!("no route toward {addr}: {e}"),
        }
    }
    fail(last)
}

fn source_for(addr: SocketAddr) -> std::io::Result<IpAddr> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind)?;
    sock.connect(addr)?;
    Ok(sock.local_addr()?.ip())
}

/// `(host, port)` of an `http(s)://` URL; IPv6 literals lose their brackets.
fn host_port(url: &str) -> Result<(String, u16), String> {
    let (rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (r, 443)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, 80)
    } else {
        return Err("not an http(s) URL".to_owned());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').ok_or("unclosed [ in host")?;
        (h, tail.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("no host".to_owned());
    }
    let port = match port {
        Some(p) => p.parse().map_err(|e| format!("invalid port {p:?}: {e}"))?,
        None => default_port,
    };
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_parses_server_urls() {
        let ok = |u: &str| host_port(u).unwrap_or_else(|e| panic!("{u}: {e}"));
        assert_eq!(ok("https://10.0.0.1:6443"), ("10.0.0.1".to_owned(), 6443));
        assert_eq!(
            ok("https://cp.example:6443/"),
            ("cp.example".to_owned(), 6443)
        );
        assert_eq!(ok("https://cp.example"), ("cp.example".to_owned(), 443));
        assert_eq!(ok("https://[fd00::1]:6443/x"), ("fd00::1".to_owned(), 6443));
        assert_eq!(ok("https://[fd00::1]"), ("fd00::1".to_owned(), 443));
        for bad in [
            "10.0.0.1:6443",
            "https://",
            "https://:6443",
            "https://h:port",
            "https://[::1",
        ] {
            assert!(host_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_an_omitted_node_ip_is_detected() {
        use crate::agent::{AgentCommand, AgentConfig, BootstrapSource, parse_args};

        let parse = |extra: &[&str]| {
            let mut a: Vec<String> = [
                "--server",
                "https://10.0.0.1:6443",
                "--ca-cert",
                "/ca.crt",
                "--bootstrap-token",
                "abcdef.0123456789abcdef",
                "--node-name",
                "w1",
            ]
            .map(str::to_owned)
            .to_vec();
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            match parse_args(&a) {
                Ok(AgentCommand::Run(cfg)) => *cfg,
                other => panic!("{other:?}"),
            }
        };
        assert!(parse(&[]).node_ip_auto);
        let cfg = parse(&["--node-ip", "10.0.0.7"]);
        assert!(!cfg.node_ip_auto);
        assert_eq!(cfg.node_ip, "10.0.0.7");
        // Library callers keep the explicit default.
        let lib = AgentConfig::new(BootstrapSource::Kubeconfig("/k".into()), "w1");
        assert!(!lib.node_ip_auto);
        assert_eq!(lib.node_ip, "127.0.0.1");
    }

    #[test]
    fn a_local_server_is_reached_from_loopback() {
        assert_eq!(
            toward("https://127.0.0.1:6443"),
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn errors_say_pass_node_ip() {
        for url in ["ftp://x", "https://:6443", "https://h:port"] {
            let e = toward(url).expect_err(url);
            assert!(e.ends_with("pass --node-ip"), "{e}");
        }
    }
}
