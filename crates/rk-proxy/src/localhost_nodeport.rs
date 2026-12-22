//! Userspace TCP proxy for NodePorts dialed on `127.0.0.1` / `::1`.
//!
//! A loopback connection cannot be DNATed to a pod: its source stays
//! `127.0.0.1`, and the kernel drops the pod's replies unless
//! `route_localnet` is set, which also exposes every loopback-only service of
//! the node to its network neighbours. As upstream
//! (`pkg/proxy/localnodeportproxy`), the node listens on the loopback address
//! instead and relays each connection to an endpoint; the nftables ruleset
//! leaves loopback TCP alone while [`localhost_node_ports`] is
//! set, so the two never compete for a connection.
//!
//! [`localhost_node_ports`]: rk_proxy_model::ProxyConfig::localhost_node_ports
//!
//! TCP only. A Service without endpoints has no listener, so its port refuses
//! connections.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_proxy_model::{
    BackendEndpoint, DispatchKey, IpFamily, Protocol, ProxyState, SessionAffinity, TrafficPolicy,
};
use rustix::net::sockopt;
use tokio::io::copy_bidirectional_with_sizes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

/// Upstream's dial timeout toward an endpoint.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Go's default TCP keep-alive, so a vanished peer does not pin a relay.
const KEEPALIVE: Duration = Duration::from_secs(15);
/// First and longest delay between attempts to bind a port in use.
const BIND_RETRY_MIN: Duration = Duration::from_secs(1);
const BIND_RETRY_MAX: Duration = Duration::from_secs(30);
/// Relayed connections of the node; further ones wait in the accept queue.
const MAX_RELAYS: usize = 2048;
/// Pause after a failed `accept` (fd exhaustion must not spin).
const ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
const RELAY_BUF: usize = 16 * 1024;

/// What one loopback NodePort listener serves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalhostTarget {
    /// Backends (never empty in [`collect_localhost_targets`]).
    pub endpoints: Arc<[BackendEndpoint]>,
    /// `sessionAffinity: ClientIP` timeout.
    pub affinity: Option<Duration>,
}

/// The loopback listeners `state` calls for; empty unless
/// [`ProxyConfig::localhost_node_ports`](rk_proxy_model::ProxyConfig::localhost_node_ports) is set.
#[must_use]
pub fn collect_localhost_targets(state: &ProxyState) -> BTreeMap<SocketAddr, LocalhostTarget> {
    let mut out = BTreeMap::new();
    for (family, dispatch) in [
        (IpFamily::V4, &state.dispatch_v4),
        (IpFamily::V6, &state.dispatch_v6),
    ] {
        let Some(ip) = state.config.localhost_node_port_addr(family) else {
            continue;
        };
        for (key, target) in dispatch {
            let DispatchKey::NodePort {
                protocol: Protocol::Tcp,
                port,
                ..
            } = *key
            else {
                continue;
            };
            let Some(rule) = state.services.get(&target.service) else {
                continue;
            };
            // Host traffic ignores `externalTrafficPolicy: Local`, as in the
            // nftables split chain.
            let endpoints = match rule.external_traffic_policy {
                TrafficPolicy::Local => &rule.cluster_endpoints,
                TrafficPolicy::Cluster => &rule.external_endpoints,
            };
            if endpoints.is_empty() {
                continue;
            }
            let affinity = match rule.session_affinity {
                SessionAffinity::None => None,
                SessionAffinity::ClientIp { timeout_seconds } => {
                    Some(Duration::from_secs(u64::from(timeout_seconds)))
                }
            };
            out.insert(
                SocketAddr::new(ip, port),
                LocalhostTarget {
                    endpoints: Arc::clone(endpoints),
                    affinity,
                },
            );
        }
    }
    out
}

/// Endpoint choice of one listener: round-robin, or one shared pin under
/// `ClientIP` affinity (every loopback client has the same source IP).
///
/// Invariants (`RustKube.N13LocalhostNodePort`): the pick is a current
/// endpoint; a pin used within the timeout is kept while its endpoint lives.
#[derive(Debug)]
struct Picker {
    target: LocalhostTarget,
    next: usize,
    pin: Option<(BackendEndpoint, Instant)>,
}

impl Picker {
    fn new(target: LocalhostTarget) -> Self {
        Self {
            target,
            next: 0,
            pin: None,
        }
    }

    fn update(&mut self, target: &LocalhostTarget) {
        if self.target != *target {
            if self.target.affinity != target.affinity {
                self.pin = None;
            }
            self.target = target.clone();
        }
    }

    fn pick(&mut self, now: Instant) -> Option<BackendEndpoint> {
        let endpoints = &self.target.endpoints;
        if let (Some(timeout), Some((ep, used))) = (self.target.affinity, self.pin) {
            if now.duration_since(used) <= timeout && endpoints.contains(&ep) {
                self.pin = Some((ep, now));
                return Some(ep);
            }
        }
        let ep = *endpoints.get(self.next.checked_rem(endpoints.len())?)?;
        self.next = self.next.wrapping_add(1);
        self.pin = self.target.affinity.map(|_| (ep, now));
        Some(ep)
    }
}

fn lock(m: &Mutex<Picker>) -> MutexGuard<'_, Picker> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Listener {
    picker: Arc<Mutex<Picker>>,
    bound: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Owns the loopback NodePort listeners of a node.
///
/// A port another process holds is retried in the background with backoff: it
/// must not fail the nftables sync that serves every other Service.
pub struct LocalhostNodePortProxy {
    listeners: BTreeMap<SocketAddr, Listener>,
    relays: Arc<Semaphore>,
    bind_failures: u64,
}

impl Default for LocalhostNodePortProxy {
    fn default() -> Self {
        Self {
            listeners: BTreeMap::new(),
            relays: Arc::new(Semaphore::new(MAX_RELAYS)),
            bind_failures: 0,
        }
    }
}

impl LocalhostNodePortProxy {
    /// Reconciles the listeners with `state`.
    pub async fn sync_from_state(&mut self, state: &ProxyState) {
        self.sync(&collect_localhost_targets(state)).await;
    }

    /// Reconciles the listeners with `desired`. A removed port closes its
    /// listener and connections; a changed one keeps both, and only new
    /// connections see the new endpoints.
    pub async fn sync(&mut self, desired: &BTreeMap<SocketAddr, LocalhostTarget>) {
        let stale: Vec<SocketAddr> = self
            .listeners
            .keys()
            .filter(|addr| !desired.contains_key(addr))
            .copied()
            .collect();
        for addr in stale {
            if let Some(l) = self.listeners.remove(&addr) {
                l.stop().await;
            }
        }
        for (&addr, target) in desired {
            if let Some(l) = self.listeners.get(&addr) {
                lock(&l.picker).update(target);
                continue;
            }
            let first = match TcpListener::bind(addr).await {
                Ok(l) => Some(l),
                Err(e) if is_family_unavailable(&e) => continue,
                Err(_) => {
                    self.bind_failures = self.bind_failures.saturating_add(1);
                    None
                }
            };
            let picker = Arc::new(Mutex::new(Picker::new(target.clone())));
            let bound = Arc::new(AtomicBool::new(first.is_some()));
            let (stop, stop_rx) = watch::channel(false);
            // PERF-ALLOW(spawn-in-loop): one task per TCP NodePort.
            let task = tokio::spawn(run_listener(
                addr,
                first,
                Arc::clone(&picker),
                Arc::clone(&bound),
                Arc::clone(&self.relays),
                stop_rx,
            ));
            self.listeners.insert(
                addr,
                Listener {
                    picker,
                    bound,
                    stop,
                    task,
                },
            );
        }
    }

    /// Addresses currently accepting connections.
    #[must_use]
    pub fn listening(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter(|(_, l)| l.bound.load(Ordering::Acquire))
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// Ports found in use when first wanted.
    #[must_use]
    pub const fn bind_failures(&self) -> u64 {
        self.bind_failures
    }

    /// Closes every listener and relayed connection.
    pub async fn shutdown(&mut self) {
        for (_, l) in core::mem::take(&mut self.listeners) {
            l.stop().await;
        }
    }
}

impl Listener {
    /// The port is free again once this returns.
    async fn stop(self) {
        self.stop.send_replace(true);
        drop(self.task.await);
    }
}

/// The node has no such address family (e.g. IPv6 disabled).
fn is_family_unavailable(e: &std::io::Error) -> bool {
    [
        rustix::io::Errno::AFNOSUPPORT,
        rustix::io::Errno::ADDRNOTAVAIL,
    ]
    .iter()
    .any(|errno| e.raw_os_error() == Some(errno.raw_os_error()))
}

async fn run_listener(
    addr: SocketAddr,
    first: Option<TcpListener>,
    picker: Arc<Mutex<Picker>>,
    bound: Arc<AtomicBool>,
    relays: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    tokio::select! {
        biased;
        // Also ends when the owner is dropped. Losing the race drops the
        // listener and its connections with the other branch.
        _ = stop.wait_for(|s| *s) => {}
        () = async {
            let listener = match first {
                Some(l) => l,
                None => bind_with_retry(addr).await,
            };
            bound.store(true, Ordering::Release);
            accept_loop(&listener, &picker, &relays).await;
        } => {}
    }
}

async fn bind_with_retry(addr: SocketAddr) -> TcpListener {
    let mut delay = BIND_RETRY_MIN;
    loop {
        tokio::time::sleep(delay).await;
        if let Ok(l) = TcpListener::bind(addr).await {
            return l;
        }
        delay = (delay * 2).min(BIND_RETRY_MAX);
    }
}

async fn accept_loop(listener: &TcpListener, picker: &Mutex<Picker>, relays: &Arc<Semaphore>) {
    // Dropping the set closes every relayed connection.
    let mut conns = JoinSet::new();
    loop {
        let Ok(permit) = Arc::clone(relays).acquire_owned().await else {
            return;
        };
        let client = loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((client, _)) => break client,
                    Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
                },
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        };
        let ep = lock(picker).pick(Instant::now());
        // PERF-ALLOW(spawn-in-loop): accept loop bounded by the relay semaphore.
        conns.spawn(async move {
            relay(client, ep).await;
            drop(permit);
        });
    }
}

/// Relays until both directions ended, passing a half-close on. A failure is
/// passed on as a reset: a clean close would make a cut reply look complete.
async fn relay(mut client: TcpStream, ep: Option<BackendEndpoint>) {
    let dialed = match ep {
        Some(ep) => tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect((ep.ip, ep.port))).await,
        None => return abort(&client),
    };
    let Ok(Ok(mut backend)) = dialed else {
        return abort(&client);
    };
    for s in [&client, &backend] {
        let _ = s.set_nodelay(true).ok();
        let _ = sockopt::set_socket_keepalive(s, true).ok();
        let _ = sockopt::set_tcp_keepidle(s, KEEPALIVE).ok();
        let _ = sockopt::set_tcp_keepintvl(s, KEEPALIVE).ok();
    }
    let copied =
        copy_bidirectional_with_sizes(&mut client, &mut backend, RELAY_BUF, RELAY_BUF).await;
    if copied.is_err() {
        abort(&client);
        abort(&backend);
    }
}

/// Makes the coming close send RST.
fn abort(s: &TcpStream) {
    let _ = sockopt::set_socket_linger(s, Some(Duration::ZERO)).ok();
}

#[cfg(test)]
#[path = "localhost_nodeport_tests.rs"]
mod tests;
