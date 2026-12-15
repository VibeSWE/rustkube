//! Lightweight async HTTP `healthCheckNodePort` server manager for
//! `LoadBalancer` Services with `externalTrafficPolicy: Local`.
//!
//! Opens one `tokio::net::TcpListener` per active `healthCheckNodePort` on the
//! configured bind address and serves:
//! * `200 OK` with `{"service":{"namespace":"...","name":"..."},"localEndpoints":N}\n`
//!   when `local_endpoints > 0` (counting ready non-terminating local endpoints only).
//! * `503 Service Unavailable` with the same JSON schema when `local_endpoints == 0`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use rk_proxy_model::{IpFamily, ProxyState};
use rustix::net::sockopt;
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::{ProxyError, ProxyErrorKind};

/// Per-connection I/O timeout guarding health-check listeners against stalled clients.
const HEALTH_CONN_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum HTTP request header bytes read from a health-check probe client.
const MAX_HEALTH_REQ_BYTES: usize = 4096;

/// Upper bound on concurrent probe connections per `healthCheckNodePort` listener.
const MAX_CONCURRENT_HEALTH_CONNS: usize = 64;

/// Health-check status served for one `healthCheckNodePort` LoadBalancer Service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceHealthTarget {
    /// Service namespace.
    pub namespace: String,
    /// Service name.
    pub name: String,
    /// Number of distinct local Ready endpoint IPs for this Service (a Ready
    /// terminating endpoint counts, as upstream).
    pub local_endpoints: usize,
}

struct ActiveHealthListener {
    state_tx: watch::Sender<ServiceHealthTarget>,
    shutdown_tx: watch::Sender<bool>,
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

/// Manages TCP HTTP listeners for all active `healthCheckNodePort` Services on a node.
pub struct HealthCheckServerManager {
    bind_addr: IpAddr,
    listeners: BTreeMap<u16, ActiveHealthListener>,
    last_sync_failed: bool,
}

impl HealthCheckServerManager {
    /// Creates a new [`HealthCheckServerManager`] binding listeners to `bind_addr`.
    #[must_use]
    pub fn new(bind_addr: IpAddr) -> Self {
        Self {
            bind_addr,
            listeners: BTreeMap::new(),
            last_sync_failed: false,
        }
    }

    /// Returns `true` when the most recent [`Self::sync_targets`] / [`Self::sync_from_state`]
    /// encountered a bind failure and must be retried even on an empty Service/EndpointSlice diff.
    #[inline]
    #[must_use]
    pub const fn needs_retry(&self) -> bool {
        self.last_sync_failed
    }

    /// Reconciles active listeners directly from a compiled [`ProxyState`].
    pub async fn sync_from_state(&mut self, state: &ProxyState) -> Result<(), ProxyError> {
        let desired = collect_health_targets(state);
        self.sync_targets(&desired).await
    }

    /// Reconciles active TCP listeners against the desired `(port -> target)` map.
    ///
    /// * Closes listeners for ports no longer present in `desired`.
    /// * Updates existing listeners in-place without dropping active sockets.
    /// * Opens new listeners for newly added `healthCheckNodePort`s.
    /// * On any transient bind failure, does NOT mark the failed port as active and sets
    ///   [`Self::needs_retry`] so the controller retries with backoff.
    pub async fn sync_targets(
        &mut self,
        desired: &BTreeMap<u16, ServiceHealthTarget>,
    ) -> Result<(), ProxyError> {
        let stale_ports: Vec<u16> = self
            .listeners
            .keys()
            .copied()
            .filter(|port| !desired.contains_key(port))
            .collect();
        for port in stale_ports {
            if let Some(active) = self.listeners.remove(&port) {
                active.shutdown_tx.send_replace(true);
                drop(active.task.await);
            }
        }

        let mut first_err: Option<ProxyError> = None;
        for (&port, target) in desired {
            if let Some(active) = self.listeners.get(&port) {
                active.state_tx.send_replace(target.clone());
                continue;
            }
            let bind_sock = SocketAddr::new(self.bind_addr, port);
            let listener = match bind_health_listener(self.bind_addr, port).await {
                Ok(l) => l,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ProxyError::new(
                            ProxyErrorKind::Dataplane,
                            format!("bind healthCheckNodePort {bind_sock}: {err}"),
                        ));
                    }
                    continue;
                }
            };
            let local_addr = listener.local_addr().unwrap_or(bind_sock);
            let (state_tx, state_rx) = watch::channel(target.clone());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            // PERF-ALLOW(spawn-in-loop): bounded 1 task per active healthCheckNodePort Service.
            let task = tokio::spawn(run_health_listener(listener, state_rx, shutdown_rx));
            self.listeners.insert(
                port,
                ActiveHealthListener {
                    state_tx,
                    shutdown_tx,
                    local_addr,
                    task,
                },
            );
        }

        if let Some(err) = first_err {
            self.last_sync_failed = true;
            return Err(err);
        }
        self.last_sync_failed = false;
        Ok(())
    }

    /// Returns the sorted list of currently active `healthCheckNodePort` ports.
    #[must_use]
    pub fn active_ports(&self) -> Vec<u16> {
        self.listeners.keys().copied().collect()
    }

    /// Returns the bound local [`SocketAddr`] for `port`, if currently active.
    #[must_use]
    pub fn local_addr(&self, port: u16) -> Option<SocketAddr> {
        self.listeners.get(&port).map(|l| l.local_addr)
    }

    /// Gracefully closes all active health-check listeners and awaits their tasks.
    pub async fn shutdown(&mut self) {
        self.last_sync_failed = false;
        let listeners = core::mem::take(&mut self.listeners);
        for (_, active) in listeners {
            active.shutdown_tx.send_replace(true);
            drop(active.task.await);
        }
    }
}

struct HealthAccum {
    namespace: String,
    name: String,
    v4_ips: BTreeSet<IpAddr>,
    v6_ips: BTreeSet<IpAddr>,
    fallback_max: usize,
}

/// Extracts the desired `(healthCheckNodePort -> ServiceHealthTarget)` map from `state`.
///
/// Counts distinct local Ready endpoint target IPs across ALL ports of the Service
/// within each IP family (matching upstream `endpointschangetracker.go:270-298`),
/// NOT `max` over individual ports!
#[must_use]
pub fn collect_health_targets(state: &ProxyState) -> BTreeMap<u16, ServiceHealthTarget> {
    let mut acc: BTreeMap<u16, HealthAccum> = BTreeMap::new();
    for rule in state.services.values() {
        let Some(port) = rule.health_check_node_port else {
            continue;
        };
        let entry = acc.entry(port).or_insert_with(|| HealthAccum {
            namespace: rule.id.namespace.clone(),
            name: rule.id.name.clone(),
            v4_ips: BTreeSet::new(),
            v6_ips: BTreeSet::new(),
            fallback_max: 0,
        });
        if entry.namespace == rule.id.namespace && entry.name == rule.id.name {
            match rule.id.family {
                IpFamily::V4 => entry.v4_ips.extend(rule.local_ready_ips.iter().copied()),
                IpFamily::V6 => entry.v6_ips.extend(rule.local_ready_ips.iter().copied()),
            }
            entry.fallback_max = entry.fallback_max.max(rule.local_endpoint_count);
        }
    }

    acc.into_iter()
        .map(|(port, a)| {
            let distinct_count = a.v4_ips.len().max(a.v6_ips.len()).max(a.fallback_max);
            (
                port,
                ServiceHealthTarget {
                    namespace: a.namespace,
                    name: a.name,
                    local_endpoints: distinct_count,
                },
            )
        })
        .collect()
}

/// Binds a `healthCheckNodePort` TCP listener on `bind_addr:port`.
///
/// When `bind_addr` is `[::]` (`Ipv6Addr::UNSPECIFIED`), creates a dual-stack IPv6
/// socket with `IPV6_V6ONLY = false` so BOTH IPv4 and IPv6 probes succeed on the same
/// port; falls back cleanly to `0.0.0.0:port` ONLY when the kernel reports IPv6 is
/// unavailable (`EAFNOSUPPORT` or `EADDRNOTAVAIL`).
async fn bind_health_listener(bind_addr: IpAddr, port: u16) -> std::io::Result<TcpListener> {
    if bind_addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        match bind_dual_stack_v6(port) {
            Ok(listener) => return Ok(listener),
            Err(err) if is_ipv6_unavailable(&err) => {
                return TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
                    .await;
            }
            Err(err) => return Err(err),
        }
    }
    TcpListener::bind(SocketAddr::new(bind_addr, port)).await
}

fn is_ipv6_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(raw)
            if raw == rustix::io::Errno::AFNOSUPPORT.raw_os_error()
                || raw == rustix::io::Errno::ADDRNOTAVAIL.raw_os_error()
    )
}

fn bind_dual_stack_v6(port: u16) -> std::io::Result<TcpListener> {
    let fd = rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(std::io::Error::from)?;
    sockopt::set_socket_reuseaddr(&fd, true).map_err(std::io::Error::from)?;
    sockopt::set_ipv6_v6only(&fd, false).map_err(std::io::Error::from)?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    rustix::net::bind(&fd, &addr).map_err(std::io::Error::from)?;
    rustix::net::listen(&fd, 128).map_err(std::io::Error::from)?;
    let std_listener = std::net::TcpListener::from(fd);
    TcpListener::from_std(std_listener)
}

async fn run_health_listener(
    listener: TcpListener,
    state_rx: watch::Receiver<ServiceHealthTarget>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_CONNS));
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                            let target = state_rx.borrow().clone();
                            // PERF-ALLOW(spawn-in-loop): TCP accept loop bounded by MAX_CONCURRENT_HEALTH_CONNS semaphore.
                            tokio::spawn(async move {
                                handle_health_connection(stream, target).await;
                                drop(permit);
                            });
                        }
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }
}

async fn handle_health_connection(mut stream: TcpStream, target: ServiceHealthTarget) {
    let mut req_buf = vec![0u8; MAX_HEALTH_REQ_BYTES];
    let mut total_read = 0usize;

    // Drain the probe's HTTP request headers (bounded size & timeout).
    let read_fut = async {
        while total_read < req_buf.len() {
            let Some(dst) = req_buf.get_mut(total_read..) else {
                break;
            };
            match stream.read(dst).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total_read += n;
                    let filled = req_buf.get(..total_read).unwrap_or(&[]);
                    if filled.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    };
    drop(tokio::time::timeout(HEALTH_CONN_TIMEOUT, read_fut).await);

    let response = format_health_http_response(&target);
    drop(tokio::time::timeout(HEALTH_CONN_TIMEOUT, stream.write_all(response.as_bytes())).await);
    drop(tokio::time::timeout(HEALTH_CONN_TIMEOUT, stream.shutdown()).await);
}

/// Formats a Kubernetes-compatible HTTP/1.1 health-check response (`200 OK` or
/// `503 Service Unavailable`) with JSON payload `{"service":{...},"localEndpoints":N}\n`.
#[must_use]
pub fn format_health_http_response(target: &ServiceHealthTarget) -> String {
    let ns = escape_json_string(&target.namespace);
    let name = escape_json_string(&target.name);
    let body = format!(
        "{{\"service\":{{\"namespace\":\"{ns}\",\"name\":\"{name}\"}},\"localEndpoints\":{}}}\n",
        target.local_endpoints
    );
    let status = if target.local_endpoints > 0 {
        "200 OK"
    } else {
        "503 Service Unavailable"
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn escape_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32).ok();
            }
            c => out.push(c),
        }
    }
    out
}
