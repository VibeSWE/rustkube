//! The worker's default Node `InternalIP` (F-125): without `--node-ip` the
//! agent advertises the local address the kernel uses to reach the API
//! server, so another node on the same network can route to this one's pods
//! (the default host-gw pod network routes every peer `podCIDR` via its
//! `InternalIP`) and the API server can dial the kubelet endpoint. A UDP
//! `connect` only selects the route; nothing is sent. With the managed
//! default network only a routable IPv4 source qualifies (F-143).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};

use super::server_lb::ApiRoute;

/// This node's IP for `--node-ip` autodetection (F-162): with the API
/// balancer, the route toward each API server address a probe verified
/// (preference order), then toward each `--server` URL; without it, toward
/// `direct_url`. The first qualifying source wins (see [`toward`]).
///
/// # Errors
/// No candidate yields a qualifying source (the message ends in
/// "pass --node-ip ...").
pub async fn detect(
    route: Option<&ApiRoute>,
    direct_url: &str,
    peer_ipv4: bool,
) -> Result<IpAddr, String> {
    let urls = route.map_or_else(|| vec![direct_url.to_owned()], ApiRoute::node_ip_targets);
    tokio::task::spawn_blocking(move || toward_any(&urls, peer_ipv4))
        .await
        .map_err(|e| format!("node IP detection: {e}"))?
}

/// The source address toward the API server at `server_url`
/// (`https://HOST[:PORT][/...]`; the default port is 443). Blocking: it may
/// resolve a host name.
///
/// `peer_ipv4` (F-143): the RustKube-managed default network routes peer
/// pods via an IPv4 `InternalIP` on a shared link, so only a non-loopback,
/// non-link-local IPv4 source qualifies (IPv6 server addresses are skipped;
/// a local API frontend reached over loopback needs `--node-ip`). The API
/// connection itself is unaffected: this only picks the advertised address.
///
/// # Errors
/// An actionable message (ending in "pass --node-ip") when the URL has no
/// usable host, the host does not resolve, no route leads to it, or the
/// route's source does not qualify.
pub fn toward(server_url: &str, peer_ipv4: bool) -> Result<IpAddr, String> {
    toward_any(&[server_url.to_owned()], peer_ipv4)
}

/// [`toward`] each of `servers` in order; the first qualifying source wins.
///
/// # Errors
/// As [`toward`], listing why each server was skipped.
pub fn toward_any(servers: &[String], peer_ipv4: bool) -> Result<IpAddr, String> {
    let mut why = Vec::with_capacity(servers.len());
    for s in servers {
        match attempt(s, peer_ipv4) {
            Ok(ip) => return Ok(ip),
            Err(e) if servers.len() == 1 => why.push(e),
            Err(e) => why.push(format!("{s}: {e}")),
        }
    }
    if why.is_empty() {
        why.push("no API server address".to_owned());
    }
    let want = if peer_ipv4 {
        " (the default pod network needs this node's IPv4 address on the network shared \
         with the other nodes)"
    } else {
        ""
    };
    Err(format!(
        "cannot pick this node's IP toward the API server {:?}: {}; pass --node-ip{want}",
        servers.join(", "),
        why.join("; ")
    ))
}

/// One server URL: the qualifying route source, or why there is none.
fn attempt(server_url: &str, peer_ipv4: bool) -> Result<IpAddr, String> {
    let (host, port) = host_port(server_url)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .collect();
    let mut last = format!("{host} resolves to no address");
    for addr in addrs {
        if peer_ipv4 && !addr.is_ipv4() {
            last = format!("{host} has no IPv4 address (skipped {addr})");
            continue;
        }
        match source_for(addr).map_err(|e| format!("no route toward {addr}: {e}")) {
            Ok(src) => match qualify(addr, src, peer_ipv4) {
                Ok(ip) => return Ok(ip),
                Err(why) => last = why,
            },
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// Whether the route source `src` toward `addr` may be advertised.
fn qualify(addr: SocketAddr, src: IpAddr, peer_ipv4: bool) -> Result<IpAddr, String> {
    if src.is_unspecified() {
        return Err(format!("no source address toward {addr}"));
    }
    if src.is_loopback() && (peer_ipv4 || !addr.ip().is_loopback()) {
        return Err(format!(
            "the route toward {addr} leaves from loopback {src}"
        ));
    }
    if peer_ipv4 {
        match src {
            IpAddr::V4(v4) if v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() => {
                return Err(format!(
                    "the route toward {addr} leaves from {src}, which other nodes cannot route to"
                ));
            }
            IpAddr::V4(_) => {}
            IpAddr::V6(_) => return Err(format!("the route toward {addr} leaves from IPv6 {src}")),
        }
    }
    Ok(src)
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
            toward("https://127.0.0.1:6443", false),
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        // F-143: never advertised for the managed default network.
        let e = toward("https://127.0.0.1:6443", true).expect_err("loopback");
        assert!(e.contains("leaves from loopback 127.0.0.1"), "{e}");
        assert!(
            e.contains("pass --node-ip (the default pod network needs"),
            "{e}"
        );
        let e = toward("https://[::1]:6443", true).expect_err("v6");
        assert!(e.contains("has no IPv4 address"), "{e}");
    }

    #[test]
    fn the_default_network_needs_a_routable_ipv4_source() {
        // F-143: what the host-gw planner can use as a peer next hop.
        let api: SocketAddr = "198.51.100.10:6443"
            .parse()
            .unwrap_or_else(|e| panic!("{e}"));
        let v6api: SocketAddr = "[2001:db8::10]:6443"
            .parse()
            .unwrap_or_else(|e| panic!("{e}"));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(qualify(api, ip("192.0.2.7"), true), Ok(ip("192.0.2.7")));
        for bad in ["127.0.0.1", "169.254.1.2", "0.0.0.0", "2001:db8::7"] {
            assert!(qualify(api, ip(bad), true).is_err(), "{bad}");
        }
        // Without the default network the API route source is used as is.
        assert_eq!(
            qualify(v6api, ip("2001:db8::7"), false),
            Ok(ip("2001:db8::7"))
        );
        assert_eq!(
            qualify(api, ip("169.254.1.2"), false),
            Ok(ip("169.254.1.2"))
        );
        assert!(qualify(api, ip("127.0.0.1"), false).is_err());
        let local: SocketAddr = "127.0.0.1:6443".parse().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(qualify(local, ip("127.0.0.1"), false), Ok(ip("127.0.0.1")));
    }

    #[test]
    fn errors_say_pass_node_ip() {
        for url in ["ftp://x", "https://:6443", "https://h:port"] {
            let e = toward(url, false).expect_err(url);
            assert!(e.ends_with("pass --node-ip"), "{e}");
        }
    }

    #[test]
    fn every_server_is_tried_before_asking_for_node_ip() {
        // F-162: an unresolvable first server does not decide it.
        let urls = |u: &[&str]| u.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            toward_any(
                &urls(&["https://rk-f162.invalid:6443", "https://127.0.0.1:6443"]),
                false
            ),
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        let e = toward_any(
            &urls(&["https://rk-f162.invalid:6443", "https://[::1]:6443"]),
            true,
        )
        .expect_err("none qualifies");
        assert!(e.contains("https://rk-f162.invalid:6443: resolve"), "{e}");
        assert!(
            e.contains("https://[::1]:6443: ::1 has no IPv4 address"),
            "{e}"
        );
        assert!(
            e.contains("pass --node-ip (the default pod network needs"),
            "{e}"
        );
        let e = toward_any(&[], false).expect_err("empty");
        assert!(e.contains("no API server address"), "{e}");
    }
}
