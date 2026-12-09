//! API server failover for `rustkube agent` (F-153): every client talks to
//! `https://127.0.0.1:<port>`, a loopback TCP balancer relays each connection
//! to one API server, and TLS stays end to end (clients verify
//! [`SERVER_NAME`], in every RustKube API server certificate, against the
//! pinned cluster CA). Endpoints: the `--server` seeds (preferred in order,
//! never dropped) plus the addresses `default/kubernetes` publishes (at most
//! [`MAX_LEARNED`]). Only an endpoint whose latest probe verified a
//! [`SERVER_NAME`] certificate from the pinned CA is dialed; with none the
//! connection is refused, never relayed to an unverified endpoint. Relays to
//! an endpoint that turns unhealthy are closed, so watches move on.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::Endpoints;
use rk_client_api::{GetOptions, NamespaceScope, RkClient as _};
use rk_controller_manager::resource::Kube;
use rk_informer::ShutdownSignal;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;

use super::{AgentError, agent_err, enroll_ctx};

/// TLS server name every client and probe verifies, whichever endpoint
/// serves the connection.
pub const SERVER_NAME: &str = "kubernetes.default.svc";
/// Probe interval.
pub const PROBE_EVERY: Duration = Duration::from_secs(5);
/// Connect + handshake budget of one probe (each).
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Consecutive probe failures that mark a healthy endpoint down (a refused
/// relay dial marks it down at once).
const PROBE_FAILS_DOWN: u32 = 2;
/// Relay dial budget per endpoint.
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a connection waits for a probe round when nothing is healthy.
const WAIT_HEALTHY: Duration = Duration::from_secs(6);
/// `default/kubernetes` read interval.
pub const LEARN_EVERY: Duration = Duration::from_secs(30);
/// Learned endpoints kept (oldest dropped first).
pub const MAX_LEARNED: usize = 16;

const _: () = assert!(PROBE_TIMEOUT.as_secs() < PROBE_EVERY.as_secs());
const _: () = assert!(WAIT_HEALTHY.as_secs() > PROBE_EVERY.as_secs());

/// Where an endpoint came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// `--server` (or the kubeconfig's server).
    Seed,
    /// `default/kubernetes`.
    Learned,
}

impl Source {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Learned => "learned",
        }
    }
}

struct Endpoint {
    /// `host:port` (a dial target).
    target: String,
    source: Source,
    healthy: AtomicBool,
    fails: AtomicU32,
    /// Bumped when the endpoint turns unhealthy: closes its relays.
    down: watch::Sender<u64>,
}

impl Endpoint {
    fn new(target: String, source: Source) -> Arc<Self> {
        Arc::new(Self {
            target,
            source,
            healthy: AtomicBool::new(false),
            fails: AtomicU32::new(0),
            down: watch::channel(0).0,
        })
    }

    fn mark_up(&self) {
        self.fails.store(0, Ordering::Relaxed);
        if !self.healthy.swap(true, Ordering::AcqRel) {
            rustkube_server_single::log::info(
                "api-lb",
                "endpoint_up",
                format!("target={} source={}", self.target, self.source.as_str()),
            );
        }
    }

    /// `threshold` consecutive failures turn a healthy endpoint down.
    fn mark_failed(&self, threshold: u32, reason: &str) {
        let fails = self.fails.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if fails >= threshold && self.healthy.swap(false, Ordering::AcqRel) {
            self.down.send_modify(|g| *g = g.wrapping_add(1));
            rustkube_server_single::log::warn(
                "api-lb",
                "endpoint_down",
                format!(
                    "target={} source={} reason={reason}",
                    self.target,
                    self.source.as_str()
                ),
            );
        }
    }
}

struct Shared {
    endpoints: Mutex<Vec<Arc<Endpoint>>>,
    tls: TlsConnector,
    name: ServerName<'static>,
    /// Bumped after every probe round.
    round: watch::Sender<u64>,
    /// Wakes the prober early (new endpoint, nothing healthy).
    wake: Notify,
}

impl Shared {
    fn snapshot(&self) -> Vec<Arc<Endpoint>> {
        self.endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Healthy endpoints in preference order (seeds first, in `--server`
    /// order; then learned, oldest first).
    fn healthy(&self) -> Vec<Arc<Endpoint>> {
        let mut eps = self.snapshot();
        eps.retain(|e| e.healthy.load(Ordering::Acquire));
        eps.sort_by_key(|e| e.source == Source::Learned);
        eps
    }

    /// Adds learned targets not known yet; returns how many were added.
    fn learn(&self, targets: Vec<String>) -> usize {
        let mut added = Vec::new();
        {
            let mut eps = self
                .endpoints
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for t in targets {
                if eps.iter().any(|e| e.target == t) {
                    continue;
                }
                let ep = Endpoint::new(t, Source::Learned);
                added.push(Arc::clone(&ep));
                eps.push(ep);
            }
            while eps.iter().filter(|e| e.source == Source::Learned).count() > MAX_LEARNED {
                let Some(i) = eps.iter().position(|e| e.source == Source::Learned) else {
                    break;
                };
                let gone = eps.remove(i);
                gone.down.send_modify(|g| *g = g.wrapping_add(1));
            }
        }
        for ep in &added {
            rustkube_server_single::log::info(
                "api-lb",
                "endpoint_learned",
                format!("target={}", ep.target),
            );
        }
        if !added.is_empty() {
            self.wake.notify_one();
        }
        added.len()
    }

    async fn probe_round(self: &Arc<Self>) {
        let mut set = JoinSet::new();
        for ep in self.snapshot() {
            let me = Arc::clone(self);
            set.spawn(async move {
                match probe(&me.tls, &me.name, &ep.target).await {
                    Ok(()) => ep.mark_up(),
                    Err(why) => ep.mark_failed(PROBE_FAILS_DOWN, &why),
                }
            });
        }
        while set.join_next().await.is_some() {}
        self.round.send_modify(|r| *r = r.wrapping_add(1));
    }

    /// Waits for up to `wait` for a probe round to report a healthy endpoint.
    async fn wait_healthy(self: &Arc<Self>, wait: Duration) {
        let mut rounds = self.round.subscribe();
        self.wake.notify_one();
        let _timed_out = tokio::time::timeout(wait, async {
            while self.healthy().is_empty() {
                if rounds.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
    }
}

/// One probe: TCP connect, then a TLS handshake that must verify a
/// certificate for `name` chaining to the pinned CA.
async fn probe(tls: &TlsConnector, name: &ServerName<'static>, target: &str) -> Result<(), String> {
    let tcp = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_elapsed| "connect timeout".to_owned())?
        .map_err(|e| format!("connect: {e}"))?;
    let mut tls_stream = tokio::time::timeout(PROBE_TIMEOUT, tls.connect(name.clone(), tcp))
        .await
        .map_err(|_elapsed| "tls handshake timeout".to_owned())?
        .map_err(|e| format!("tls: {e}"))?;
    let _closed = tls_stream.shutdown().await;
    Ok(())
}

/// The balancer of a running agent: clients use [`ApiRoute::url`] with the
/// TLS server name [`SERVER_NAME`] ([`ApiRoute::apply`]).
pub struct ApiRoute {
    url: String,
    origin: String,
    shared: Arc<Shared>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl core::fmt::Debug for ApiRoute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiRoute")
            .field("url", &self.url)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl ApiRoute {
    /// Binds the balancer on an ephemeral loopback port, probes `servers`
    /// once and starts relaying.
    ///
    /// # Errors
    /// An invalid server URL, an unusable CA, or no loopback socket.
    pub async fn start(servers: &[String], ca_ders: &[Vec<u8>]) -> Result<Self, AgentError> {
        let mut path = None;
        let mut seeds: Vec<Arc<Endpoint>> = Vec::with_capacity(servers.len());
        for s in servers {
            let (target, p) = split_url(s)?;
            if path.get_or_insert_with(|| p.clone()) != &p {
                return Err(agent_err(format!(
                    "--server {s}: every server must use the same URL path"
                )));
            }
            if !seeds.iter().any(|e| e.target == target) {
                seeds.push(Endpoint::new(target, Source::Seed));
            }
        }
        let origin = servers
            .first()
            .cloned()
            .ok_or_else(|| agent_err("no --server"))?;
        let path = path.unwrap_or_default();
        let shared = Arc::new(Shared {
            endpoints: Mutex::new(seeds),
            tls: TlsConnector::from(probe_tls_config(ca_ders)?),
            name: ServerName::try_from(SERVER_NAME)
                .map_err(|e| agent_err(format!("{SERVER_NAME}: {e}")))?,
            round: watch::channel(0).0,
            wake: Notify::new(),
        });
        let listener = TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
            .await
            .map_err(|e| agent_err(format!("api balancer: bind 127.0.0.1: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| agent_err(format!("api balancer: {e}")))?
            .port();
        shared.probe_round().await;
        if shared.healthy().is_empty() {
            rustkube_server_single::log::warn(
                "api-lb",
                "no_healthy_endpoint",
                format!("servers={} (connections wait for one)", servers.join(",")),
            );
        }
        let prober = tokio::spawn(run_prober(Arc::clone(&shared)));
        let acceptor = tokio::spawn(run_acceptor(listener, Arc::clone(&shared)));
        let url = format!("https://127.0.0.1:{port}{path}");
        rustkube_server_single::log::info(
            "api-lb",
            "started",
            format!("url={url} servers={} name={SERVER_NAME}", servers.join(",")),
        );
        Ok(Self {
            url,
            origin,
            shared,
            tasks: Mutex::new(vec![prober, acceptor]),
        })
    }

    /// The loopback URL clients use.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The first `--server` URL (the route toward the control plane, e.g.
    /// for `--node-ip` autodetection).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Points `cfg` at the balancer.
    #[must_use]
    pub fn apply(
        &self,
        mut cfg: rk_client_remote::RemoteClientConfig,
    ) -> rk_client_remote::RemoteClientConfig {
        cfg.server_url.clone_from(&self.url);
        cfg.with_tls_server_name(SERVER_NAME)
    }

    /// Endpoint targets currently healthy (preference order).
    #[must_use]
    pub fn healthy_targets(&self) -> Vec<String> {
        self.shared
            .healthy()
            .into_iter()
            .map(|e| e.target.clone())
            .collect()
    }

    /// Learns the API servers the control plane publishes in
    /// `default/kubernetes`, every [`LEARN_EVERY`] until `stop`.
    pub fn learn_from(&self, client: rk_client_remote::RemoteClient, mut stop: ShutdownSignal) {
        let shared = Arc::clone(&self.shared);
        let task = tokio::spawn(async move {
            let ctx = enroll_ctx();
            loop {
                let got = client
                    .get_typed::<Kube<Endpoints>>(
                        &ctx,
                        NamespaceScope::Namespaced("default".to_owned()),
                        "kubernetes",
                        &GetOptions::default(),
                    )
                    .await;
                match got {
                    Ok(ep) => {
                        shared.learn(published_targets(&ep.0));
                    }
                    Err(e) if e.is_forbidden() => {
                        rustkube_server_single::log::warn(
                            "api-lb",
                            "learn_forbidden",
                            format!("default/kubernetes: {e} (only --server endpoints are used)"),
                        );
                        return;
                    }
                    Err(_) => {}
                }
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(LEARN_EVERY) => {}
                }
            }
        });
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
    }

    /// Stops the balancer (relayed connections are closed with the runtime).
    pub fn shutdown(&self) {
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            t.abort();
        }
    }
}

impl Drop for ApiRoute {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn run_prober(shared: Arc<Shared>) {
    loop {
        tokio::select! {
            () = shared.wake.notified() => {}
            () = tokio::time::sleep(PROBE_EVERY) => {}
        }
        shared.probe_round().await;
    }
}

async fn run_acceptor(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok((inbound, _peer)) => {
                // PERF-ALLOW(spawn-in-loop): TCP accept loop, one relay task per agent client connection.
                tokio::spawn(relay(inbound, Arc::clone(&shared)));
            }
            Err(e) => {
                rustkube_server_single::log::warn("api-lb", "accept", e.to_string());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Relays `inbound` to the first healthy endpoint that accepts the dial;
/// with none, waits once for a probe round, then drops the connection.
async fn relay(mut inbound: TcpStream, shared: Arc<Shared>) {
    for attempt in 0..2 {
        if attempt > 0 {
            shared.wait_healthy(WAIT_HEALTHY).await;
        }
        for ep in shared.healthy() {
            let dialed = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(&ep.target)).await;
            let mut out = match dialed {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    ep.mark_failed(1, &format!("dial: {e}"));
                    continue;
                }
                Err(_elapsed) => {
                    ep.mark_failed(1, "dial timeout");
                    continue;
                }
            };
            let mut down = ep.down.subscribe();
            if !ep.healthy.load(Ordering::Acquire) {
                continue;
            }
            let _nodelay = out.set_nodelay(true);
            tokio::select! {
                _done = tokio::io::copy_bidirectional(&mut inbound, &mut out) => {}
                _down = down.changed() => {}
            }
            return;
        }
    }
    rustkube_server_single::log::warn(
        "api-lb",
        "no_healthy_endpoint",
        "connection refused: no API server passed the pinned-CA probe",
    );
}

/// The TLS config of the probes: the pinned cluster CA only, no client
/// certificate.
fn probe_tls_config(ca_ders: &[Vec<u8>]) -> Result<Arc<rustls::ClientConfig>, AgentError> {
    let mut roots = RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| agent_err(format!("cluster CA: {e}")))?;
    }
    if roots.is_empty() {
        return Err(agent_err("cluster CA: no certificate"));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| agent_err(format!("tls: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// `https://HOST[:PORT][/PATH]` → (`HOST:PORT` dial target, `/PATH`).
///
/// # Errors
/// Not an `https://` URL, or no host.
pub fn split_url(url: &str) -> Result<(String, String), AgentError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| agent_err(format!("--server {url}: must be an https:// URL")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let path = path.trim_end_matches('/');
    if authority.is_empty() || authority.contains('@') {
        return Err(agent_err(format!("--server {url}: no host")));
    }
    let has_port = match authority.rfind(']') {
        Some(close) => authority.get(close..).is_some_and(|t| t.contains(':')),
        None => authority.contains(':'),
    };
    let target = if has_port {
        authority.to_owned()
    } else {
        format!("{authority}:443")
    };
    Ok((target, path.to_owned()))
}

/// Dial targets of the ready addresses `default/kubernetes` publishes, on
/// its `https` port (or its only port).
#[must_use]
pub fn published_targets(ep: &Endpoints) -> Vec<String> {
    let mut out = Vec::new();
    for subset in &ep.subsets {
        let port = match subset.ports.as_slice() {
            [only] => Some(only.port),
            ports => ports.iter().find(|p| p.name == "https").map(|p| p.port),
        };
        let Some(port) = port.and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0) else {
            continue;
        };
        for a in &subset.addresses {
            if let Ok(ip) = a.ip.parse::<IpAddr>() {
                let t = SocketAddr::new(ip, port).to_string();
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{EndpointAddress, EndpointPort, EndpointSubset};

    #[test]
    fn split_url_defaults_the_port_and_keeps_the_path() {
        let ok = |u: &str| split_url(u).unwrap();
        assert_eq!(
            ok("https://192.0.2.1:6443"),
            ("192.0.2.1:6443".into(), String::new())
        );
        assert_eq!(
            ok("https://cp.example"),
            ("cp.example:443".into(), String::new())
        );
        assert_eq!(
            ok("https://[2001:db8::1]"),
            ("[2001:db8::1]:443".into(), String::new())
        );
        assert_eq!(
            ok("https://[2001:db8::1]:6443/k8s/"),
            ("[2001:db8::1]:6443".into(), "/k8s".into())
        );
        for bad in [
            "http://192.0.2.1:6443",
            "https://",
            "https://u@h:1",
            "192.0.2.1",
        ] {
            assert!(split_url(bad).is_err(), "{bad}");
        }
    }

    fn addr(ip: &str) -> EndpointAddress {
        EndpointAddress {
            ip: ip.to_owned(),
            ..EndpointAddress::default()
        }
    }

    fn port(name: &str, port: i32) -> EndpointPort {
        EndpointPort {
            name: name.to_owned(),
            port,
            ..EndpointPort::default()
        }
    }

    #[test]
    fn published_targets_take_ready_addresses_on_the_https_port() {
        let ep = Endpoints {
            subsets: vec![
                EndpointSubset {
                    addresses: vec![addr("192.0.2.1"), addr("2001:db8::2"), addr("bogus")],
                    not_ready_addresses: vec![addr("192.0.2.9")],
                    ports: vec![port("metrics", 9090), port("https", 6443)],
                },
                EndpointSubset {
                    addresses: vec![addr("192.0.2.3"), addr("192.0.2.1")],
                    ports: vec![port("", 7443)],
                    ..EndpointSubset::default()
                },
                EndpointSubset {
                    addresses: vec![addr("192.0.2.4")],
                    ports: vec![port("a", 1), port("b", 2)],
                    ..EndpointSubset::default()
                },
            ],
            ..Endpoints::default()
        };
        assert_eq!(
            published_targets(&ep),
            [
                "192.0.2.1:6443",
                "[2001:db8::2]:6443",
                "192.0.2.3:7443",
                "192.0.2.1:7443"
            ]
        );
    }

    fn shared_with(eps: Vec<Arc<Endpoint>>) -> Shared {
        Shared {
            endpoints: Mutex::new(eps),
            tls: TlsConnector::from(probe_tls_config(&[]).unwrap_or_else(|_| {
                #[allow(deprecated)]
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                Arc::new(
                    rustls::ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_root_certificates(RootCertStore::empty())
                        .with_no_client_auth(),
                )
            })),
            name: ServerName::try_from(SERVER_NAME).unwrap(),
            round: watch::channel(0).0,
            wake: Notify::new(),
        }
    }

    #[test]
    fn learning_is_bounded_and_keeps_seeds() {
        let shared = shared_with(vec![Endpoint::new("192.0.2.1:6443".into(), Source::Seed)]);
        assert_eq!(
            shared.learn(vec!["192.0.2.1:6443".into()]),
            0,
            "a seed is not relearned"
        );
        let many: Vec<String> = (0..MAX_LEARNED + 3)
            .map(|i| format!("198.51.100.{i}:6443"))
            .collect();
        assert_eq!(shared.learn(many), MAX_LEARNED + 3);
        let eps = shared.snapshot();
        assert_eq!(eps.len(), MAX_LEARNED + 1);
        assert_eq!(eps[0].source, Source::Seed);
        assert_eq!(
            eps[1].target, "198.51.100.3:6443",
            "oldest learned dropped first"
        );
        assert!(
            shared.healthy().is_empty(),
            "nothing is healthy before a probe"
        );
    }

    #[test]
    fn healthy_prefers_seeds_in_order_and_needs_two_failed_probes() {
        let a = Endpoint::new("192.0.2.1:1".into(), Source::Seed);
        let l = Endpoint::new("198.51.100.1:1".into(), Source::Learned);
        let b = Endpoint::new("192.0.2.2:1".into(), Source::Seed);
        let shared = shared_with(vec![Arc::clone(&a), Arc::clone(&l), Arc::clone(&b)]);
        for e in [&a, &l, &b] {
            e.mark_up();
        }
        let order = |s: &Shared| {
            s.healthy()
                .iter()
                .map(|e| e.target.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            order(&shared),
            ["192.0.2.1:1", "192.0.2.2:1", "198.51.100.1:1"]
        );
        let down = a.down.subscribe();
        a.mark_failed(PROBE_FAILS_DOWN, "x");
        assert!(
            a.healthy.load(Ordering::Acquire),
            "one failed probe keeps it up"
        );
        a.mark_failed(PROBE_FAILS_DOWN, "x");
        assert!(down.has_changed().unwrap(), "relays to it are closed");
        assert_eq!(order(&shared), ["192.0.2.2:1", "198.51.100.1:1"]);
        a.mark_up();
        assert_eq!(
            order(&shared)[0],
            "192.0.2.1:1",
            "the first seed is preferred again"
        );
    }

    /// `default/kubernetes` as the HA apiserver lease reconciler publishes it
    /// (F-153b): one subset, the live voters' addresses on the `https` port.
    fn voters(last_octets: &[u8]) -> Endpoints {
        Endpoints {
            subsets: vec![EndpointSubset {
                addresses: last_octets
                    .iter()
                    .map(|o| addr(&format!("192.0.2.{o}")))
                    .collect(),
                ports: vec![port("https", 6443)],
                ..EndpointSubset::default()
            }],
            ..Endpoints::default()
        }
    }

    /// F-153b: an agent seeded with ONE voter discovers the others from
    /// `default/kubernetes` and follows membership changes: a stopped voter
    /// stays known but is only dialed while its probes pass, a rejoining one
    /// is not duplicated, and an added one is learned.
    #[test]
    fn learning_follows_voters_stopping_rejoining_and_being_added() {
        let shared = shared_with(vec![Endpoint::new("192.0.2.12:6443".into(), Source::Seed)]);
        let learn = |octets: &[u8]| shared.learn(published_targets(&voters(octets)));
        let known = |s: &Shared| {
            s.snapshot()
                .iter()
                .map(|e| e.target.clone())
                .collect::<Vec<_>>()
        };
        let healthy = |s: &Shared| {
            s.healthy()
                .iter()
                .map(|e| e.target.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            learn(&[11, 12, 13]),
            2,
            "the two other voters are discovered"
        );
        for e in shared.snapshot() {
            e.mark_up();
        }
        assert_eq!(
            healthy(&shared),
            ["192.0.2.12:6443", "192.0.2.11:6443", "192.0.2.13:6443"]
        );

        // Voter .11 stops: it leaves the published set and fails its probes.
        assert_eq!(learn(&[12, 13]), 0);
        let v11 = Arc::clone(&shared.snapshot()[1]);
        v11.mark_failed(PROBE_FAILS_DOWN, "refused");
        v11.mark_failed(PROBE_FAILS_DOWN, "refused");
        assert_eq!(healthy(&shared), ["192.0.2.12:6443", "192.0.2.13:6443"]);

        // It rejoins: published again, not duplicated, dialed once it probes up.
        assert_eq!(learn(&[11, 12, 13]), 0);
        v11.mark_up();
        assert_eq!(healthy(&shared).len(), 3);

        // A fourth voter is added.
        assert_eq!(learn(&[11, 12, 13, 14]), 1);
        assert_eq!(
            known(&shared).last().map(String::as_str),
            Some("192.0.2.14:6443")
        );
        assert_eq!(known(&shared).len(), 4);
    }

    /// A TLS backend that writes `id` after the handshake.
    async fn backend(ca: &rk_authn::ClusterCa, id: u8) -> (SocketAddr, JoinHandle<()>) {
        let spec = rk_authn::LeafCertSpec::server(
            "kube-apiserver".to_owned(),
            vec![SERVER_NAME.to_owned()],
            Vec::new(),
        )
        .with_usages(rk_authn::LeafKeyUsage::ServerAuth);
        let leaf = ca.sign_leaf(&spec, &rk_authn::SystemClock).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf.key_pkcs8_der.to_vec().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut t) = acc.accept(s).await {
                        let _w = t.write_all(&[id]).await;
                        let _s = t.shutdown().await;
                    }
                });
            }
        });
        (addr, task)
    }

    /// Which backend a verified client reaches through the balancer.
    async fn reach(route: &ApiRoute, ca: &rk_authn::ClusterCa) -> Option<u8> {
        use tokio::io::AsyncReadExt as _;
        let (target, _) = split_url(route.url()).unwrap();
        let tls = TlsConnector::from(probe_tls_config(&[ca.cert_der().to_vec()]).unwrap());
        let tcp = TcpStream::connect(target).await.ok()?;
        let mut s = tls
            .connect(ServerName::try_from(SERVER_NAME).unwrap(), tcp)
            .await
            .ok()?;
        let mut b = [0_u8; 1];
        s.read_exact(&mut b).await.ok()?;
        Some(b[0])
    }

    /// The balancer dials only endpoints that pass the pinned-CA probe: a
    /// seed with another CA's certificate is never used, a dead seed fails
    /// over to a learned endpoint, and with no verified endpoint left the
    /// connection is refused instead of reaching the unverified one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relays_only_to_endpoints_with_a_pinned_ca_certificate() {
        let new_ca = || {
            rk_authn::ClusterCa::generate(
                &rk_authn::CaBootstrapConfig::default(),
                &rk_authn::SystemClock,
            )
            .unwrap()
        };
        let (cluster, rogue_ca) = (new_ca(), new_ca());
        let (rogue, _r) = backend(&rogue_ca, 9).await;
        let (good, good_task) = backend(&cluster, 1).await;
        let servers = [format!("https://{rogue}"), format!("https://{good}/")];
        let route = ApiRoute::start(&servers, &[cluster.cert_der().to_vec()])
            .await
            .unwrap();
        assert_eq!(route.origin(), servers[0]);
        assert_eq!(route.healthy_targets(), [good.to_string()]);
        assert_eq!(reach(&route, &cluster).await, Some(1));

        let (learned, learned_task) = backend(&cluster, 2).await;
        assert_eq!(
            route
                .shared
                .learn(vec![learned.to_string(), rogue.to_string()]),
            1
        );
        route.shared.probe_round().await;
        assert_eq!(
            reach(&route, &cluster).await,
            Some(1),
            "the seed stays preferred"
        );

        good_task.abort();
        let _gone = good_task.await;
        assert_eq!(
            reach(&route, &cluster).await,
            Some(2),
            "fails over to the learned one"
        );
        assert_eq!(route.healthy_targets(), [learned.to_string()]);

        learned_task.abort();
        let _gone = learned_task.await;
        assert_eq!(
            reach(&route, &cluster).await,
            None,
            "never the unverified seed"
        );
        assert!(route.healthy_targets().is_empty());
    }
}
