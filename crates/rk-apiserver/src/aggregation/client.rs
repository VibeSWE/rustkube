//! One-shot client connections to extension API servers: bounded dial,
//! verified mTLS handshake, then an HTTP/2 or HTTP/1.1 (with upgrades)
//! connection chosen by the negotiated ALPN protocol.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::resolver::Target;
use crate::node_proxy::transport::{BoxError, ConnGuard, ReqBody};

/// The request side of one upstream connection.
pub(crate) enum Sender {
    /// HTTP/1.1 (upgrades enabled).
    H1(http1::SendRequest<ReqBody>),
    /// HTTP/2.
    H2(http2::SendRequest<ReqBody>),
}

/// One connected upstream: its sender, the guard owning the connection
/// task (dropping it closes the connection) and the authority used for
/// `Host` / `:authority`.
pub(crate) struct Upstream {
    pub(crate) sender: Sender,
    pub(crate) guard: ConnGuard,
    pub(crate) authority: String,
}

impl Upstream {
    /// Whether the connection speaks HTTP/2.
    pub(crate) const fn is_h2(&self) -> bool {
        matches!(self.sender, Sender::H2(_))
    }

    /// Sends `req` (whose URI is the origin-form path and query): HTTP/2
    /// requests get an absolute `https://<authority>` URI, HTTP/1.1 ones a
    /// `Host` header.
    pub(crate) async fn send(
        &mut self,
        mut req: Request<ReqBody>,
    ) -> Result<Response<Incoming>, String> {
        let pq = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned();
        match &mut self.sender {
            Sender::H2(s) => {
                *req.uri_mut() = format!("https://{}{pq}", self.authority)
                    .parse()
                    .map_err(|e| format!("invalid upstream URI: {e}"))?;
                *req.version_mut() = http::Version::HTTP_2;
                req.headers_mut().remove(http::header::HOST);
                s.ready().await.map_err(|e| e.to_string())?;
                s.send_request(req).await.map_err(|e| e.to_string())
            }
            Sender::H1(s) => {
                // Origin-form (`/path?query`) only: an absolute-form URI
                // received from an HTTP/2 client must never leak the
                // front end's authority to the extension.
                *req.uri_mut() = pq
                    .parse()
                    .map_err(|e| format!("invalid upstream URI: {e}"))?;
                *req.version_mut() = http::Version::HTTP_11;
                if let Ok(h) = http::HeaderValue::from_str(&self.authority) {
                    req.headers_mut().insert(http::header::HOST, h);
                }
                s.ready().await.map_err(|e| e.to_string())?;
                s.send_request(req).await.map_err(|e| e.to_string())
            }
        }
    }
}

/// Most addresses one request tries (rotation start + failover).
pub(crate) const MAX_DIAL_ATTEMPTS: usize = 3;

/// Floor of one endpoint's share of the dial budget while more endpoints
/// remain: only keeps a share from rounding down to zero — never a floor
/// that could eat the later endpoints' shares (a fixed floor above
/// `rem / left` would give a short overall timeout wholly to the first,
/// possibly stalled, endpoint).
pub(crate) const MIN_ENDPOINT_DIAL: Duration = Duration::from_millis(1);

/// The dial budget of the next endpoint when `left` endpoints (this one
/// included) share the remaining budget `rem`: an equal share
/// `rem / left` (at least [`MIN_ENDPOINT_DIAL`], at most `rem`); the last
/// endpoint gets all of `rem`. A stalled (blackholed) endpoint therefore
/// times out early enough for every next one to get its fair share before
/// the overall deadline — however short that deadline is.
pub(crate) fn endpoint_budget(rem: Duration, left: usize) -> Duration {
    if left <= 1 {
        return rem;
    }
    let share = rem / u32::try_from(left).unwrap_or(u32::MAX);
    share.max(MIN_ENDPOINT_DIAL).min(rem)
}

/// Maximum idle lifetime of a pooled HTTP/2 extension API server connection.
const H2_POOL_IDLE_TTL: Duration = Duration::from_secs(90);
/// Maximum distinct `(host, port, server_name, tls_cfg)` entries in the shared
/// HTTP/2 aggregation connection pool.
const H2_POOL_MAX_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct H2PoolKey {
    host: String,
    port: u16,
    server_name: String,
    tls_ptr: usize,
}

struct PooledH2 {
    sender: http2::SendRequest<ReqBody>,
    authority: String,
    tls_weak: Weak<rustls::ClientConfig>,
    /// Shares the connection driver lifetime while pooled; pool eviction only
    /// drops the pool's handle, keeping in-flight streams alive until their own
    /// `ConnGuard` handles drop.
    conn_guard: ConnGuard,
    last_used: StdInstant,
}

fn h2_pool() -> &'static Mutex<HashMap<H2PoolKey, PooledH2>> {
    static POOL: OnceLock<Mutex<HashMap<H2PoolKey, PooledH2>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn server_name_key(sn: &ServerName<'_>) -> String {
    match sn {
        ServerName::DnsName(d) => d.as_ref().to_owned(),
        ServerName::IpAddress(ip) => format!("{ip:?}"),
        _ => String::new(),
    }
}

fn take_pooled_h2(
    target: &Target,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
) -> Option<(http2::SendRequest<ReqBody>, String, ConnGuard)> {
    let key = H2PoolKey {
        host: target.host.clone(),
        port: target.port,
        server_name: server_name_key(server_name),
        tls_ptr: Arc::as_ptr(tls) as usize,
    };
    let now = StdInstant::now();
    let mut pool = h2_pool().lock().unwrap_or_else(PoisonError::into_inner);
    let entry = pool.get_mut(&key)?;
    let tls_alive =
        entry.tls_weak.strong_count() > 0 && entry.tls_weak.as_ptr() == Arc::as_ptr(tls);
    if !tls_alive
        || entry.sender.is_closed()
        || now.saturating_duration_since(entry.last_used) > H2_POOL_IDLE_TTL
    {
        pool.remove(&key);
        return None;
    }
    entry.last_used = now;
    Some((
        entry.sender.clone(),
        entry.authority.clone(),
        entry.conn_guard.share_conn(),
    ))
}

fn evict_pooled_h2(
    target: &Target,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
) {
    let key = H2PoolKey {
        host: target.host.clone(),
        port: target.port,
        server_name: server_name_key(server_name),
        tls_ptr: Arc::as_ptr(tls) as usize,
    };
    let mut pool = h2_pool().lock().unwrap_or_else(PoisonError::into_inner);
    pool.remove(&key);
}

fn put_pooled_h2(
    target: &Target,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
    sender: http2::SendRequest<ReqBody>,
    authority: String,
    conn_guard: ConnGuard,
) {
    if sender.is_closed() {
        return;
    }
    let key = H2PoolKey {
        host: target.host.clone(),
        port: target.port,
        server_name: server_name_key(server_name),
        tls_ptr: Arc::as_ptr(tls) as usize,
    };
    let now = StdInstant::now();
    let mut pool = h2_pool().lock().unwrap_or_else(PoisonError::into_inner);
    pool.retain(|_, v| {
        v.tls_weak.strong_count() > 0
            && !v.sender.is_closed()
            && now.saturating_duration_since(v.last_used) <= H2_POOL_IDLE_TTL
    });
    if pool.len() >= H2_POOL_MAX_ENTRIES && !pool.contains_key(&key) {
        if let Some(oldest) = pool
            .iter()
            .min_by_key(|(_, v)| v.last_used)
            .map(|(k, _)| k.clone())
        {
            pool.remove(&oldest);
        }
    }
    pool.insert(
        key,
        PooledH2 {
            sender,
            authority,
            tls_weak: Arc::downgrade(tls),
            conn_guard,
            last_used: now,
        },
    );
}

/// [`connect`] to the first of `targets` (starting at `start`, rotating)
/// that accepts, trying at most [`MAX_DIAL_ATTEMPTS`] of them, all within
/// `timeout` overall: each dial gets its [`endpoint_budget`] of what is
/// left, so one stalled endpoint never consumes the whole deadline.
///
/// Reuses multiplexed HTTP/2 connections from the bounded aggregation pool
/// when `tls` offers `h2` ALPN and a healthy pooled connection exists for the
/// target; upgrades (`h1`-only TLS config) bypass the HTTP/2 pool.
pub(crate) async fn connect_any(
    targets: &[Target],
    start: usize,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Upstream, String> {
    Box::pin(connect_any_inner(
        targets,
        start,
        server_name,
        tls,
        timeout,
        true,
    ))
    .await
}

/// Like [`connect_any`], but always dials a fresh connection (used by
/// APIService discovery/availability health probes so a stopped listener
/// cannot appear healthy via a stale pooled HTTP/2 connection) and evicts any
/// pooled connection to targets that fail to accept.
pub(crate) async fn connect_any_fresh(
    targets: &[Target],
    start: usize,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Upstream, String> {
    Box::pin(connect_any_inner(
        targets,
        start,
        server_name,
        tls,
        timeout,
        false,
    ))
    .await
}

async fn connect_any_inner(
    targets: &[Target],
    start: usize,
    server_name: &ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
    timeout: Duration,
    use_pool: bool,
) -> Result<Upstream, String> {
    let n = targets.len();
    let attempts = n.min(MAX_DIAL_ATTEMPTS);
    let allows_h2 = tls.alpn_protocols.iter().any(|p| p.as_slice() == b"h2");
    if use_pool && allows_h2 && attempts > 0 {
        for i in 0..attempts {
            let Some(t) = targets.get((start + i) % n) else {
                continue;
            };
            if let Some((mut sender, authority, guard)) = take_pooled_h2(t, server_name, tls) {
                if sender.ready().await.is_ok() {
                    return Ok(Upstream {
                        sender: Sender::H2(sender),
                        guard,
                        authority,
                    });
                }
                evict_pooled_h2(t, server_name, tls);
            }
        }
    }
    let deadline = Instant::now() + timeout;
    let mut last = "no endpoint addresses".to_owned();
    for i in 0..attempts {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let Some(t) = targets.get((start + i) % n) else {
            continue;
        };
        let budget = endpoint_budget(rem, attempts - i);
        match Box::pin(connect(t, server_name.clone(), Arc::clone(tls), budget)).await {
            Ok(up) => {
                if use_pool && allows_h2 {
                    if let Sender::H2(ref s) = up.sender {
                        put_pooled_h2(
                            t,
                            server_name,
                            tls,
                            s.clone(),
                            up.authority.clone(),
                            up.guard.share_conn(),
                        );
                    }
                }
                return Ok(up);
            }
            Err(e) => {
                if allows_h2 {
                    evict_pooled_h2(t, server_name, tls);
                }
                let at = t.authority();
                last = if e.contains(&at) {
                    e
                } else {
                    format!("{at}: {e}")
                };
            }
        }
    }
    Err(last)
}

/// Dials `target`, completes the TLS handshake for `server_name` with
/// `tls` (whose ALPN offer decides HTTP/2 vs HTTP/1.1) and the HTTP
/// handshake, all within `timeout`.
pub(crate) async fn connect(
    target: &Target,
    server_name: ServerName<'static>,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Upstream, String> {
    let authority = match &server_name {
        ServerName::DnsName(n) => format!("{}:{}", n.as_ref(), target.port),
        _ => target.authority(),
    };
    let fut = async move {
        let addrs: Vec<_> = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|e| format!("resolving {:?}: {e}", target.host))?
            .collect();
        let mut last = None;
        let mut tcp = None;
        for a in addrs {
            match TcpStream::connect(a).await {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = Some(e.to_string()),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            format!(
                "dial tcp {}: {}",
                target.authority(),
                last.unwrap_or_else(|| "no addresses".to_owned())
            )
        })?;
        drop(tcp.set_nodelay(true));
        let stream = TlsConnector::from(tls)
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        let io = TokioIo::new(stream);
        let (cancel, cancelled) = oneshot::channel::<()>();
        let sender = if h2 {
            let (s, conn) = Box::pin(
                http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .max_send_buf_size(64 * 1024)
                    .initial_stream_window_size(1024 * 1024)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .max_header_list_size(64 * 1024)
                    .keep_alive_interval(Some(Duration::from_secs(30)))
                    .keep_alive_timeout(Duration::from_secs(20))
                    .handshake::<_, ReqBody>(io),
            )
            .await
            .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                tokio::select! {
                    _done = conn => {}
                    _cancelled = cancelled => {}
                }
            });
            Sender::H2(s)
        } else {
            let (s, conn) = Box::pin(
                http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake::<_, ReqBody>(io),
            )
            .await
            .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let conn = conn.with_upgrades();
                tokio::select! {
                    _done = conn => {}
                    _cancelled = cancelled => {}
                }
            });
            Sender::H1(s)
        };
        Ok(Upstream {
            sender,
            guard: ConnGuard::new(cancel),
            authority,
        })
    };
    tokio::time::timeout(timeout, Box::pin(fut))
        .await
        .map_err(|_elapsed| "dial timeout".to_owned())?
}

/// An empty request body.
pub(crate) fn empty_body() -> ReqBody {
    Empty::<Bytes>::new()
        .map_err(|never| -> BoxError { match never {} })
        .boxed()
}

/// Reads a complete response body of at most `limit` bytes.
pub(crate) async fn read_limited(body: Incoming, limit: usize) -> Result<Bytes, String> {
    Limited::new(body, limit)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_budget_is_split_across_remaining_endpoints() {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        // The last endpoint gets everything left.
        assert_eq!(endpoint_budget(s(3), 1), s(3));
        assert_eq!(endpoint_budget(s(3), 0), s(3));
        // Equal shares while more remain.
        assert_eq!(endpoint_budget(s(3), 2), ms(1500));
        assert_eq!(endpoint_budget(s(3), 3), s(1));
        // R4 P1-7: short budgets are still shared fairly — no floor above
        // `rem / left` hands the whole deadline to the first endpoint.
        assert_eq!(endpoint_budget(ms(300), 3), ms(100));
        assert_eq!(endpoint_budget(ms(200), 2), ms(100));
        assert_eq!(endpoint_budget(ms(100), 3), ms(100) / 3);
        // Floored only against rounding to zero, never beyond what is left.
        assert_eq!(
            endpoint_budget(Duration::from_nanos(2), 2),
            Duration::from_nanos(2)
        );
        assert_eq!(
            endpoint_budget(Duration::from_micros(3), 3),
            Duration::from_micros(3)
        );
        assert_eq!(endpoint_budget(ms(3), 3), MIN_ENDPOINT_DIAL);
    }

    /// A TLS server for `api.ns.svc` (a fresh CA): `(listener task, port,
    /// client config trusting the CA)`. It completes every handshake and
    /// holds the connection open.
    async fn healthy_tls_server() -> (tokio::task::JoinHandle<()>, u16, Arc<rustls::ClientConfig>) {
        use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let ca = ClusterCa::generate(
            &CaBootstrapConfig {
                common_name: "ext-ca".to_owned(),
                ..CaBootstrapConfig::default()
            },
            &SystemClock,
        )
        .unwrap();
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::server("api", vec!["api.ns.svc".to_owned()], Vec::new()),
                &SystemClock,
            )
            .unwrap();
        let server = rustls::ServerConfig::builder_with_provider(super::super::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = l.accept().await else {
                    continue;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        // Held open until the client hangs up.
                        let mut tls = tls;
                        let mut buf = [0_u8; 64];
                        while let Ok(n) = tokio::io::AsyncReadExt::read(&mut tls, &mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let client = rustls::ClientConfig::builder_with_provider(super::super::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(super::super::tls::ca_roots(ca.cert_pem().as_bytes()).unwrap())
            .with_no_client_auth();
        (task, port, Arc::new(client))
    }

    /// R4 P1-7: under a short overall dial timeout (200ms for two
    /// endpoints) a stalled first endpoint gets only its fair share (100ms,
    /// not a 250ms floor eating the whole deadline), so the healthy second
    /// endpoint is still dialed and connected.
    ///
    /// F-135: the contract is pinned by order and outcome, not by a
    /// wall-clock upper bound (which flaked at 260-289ms on loaded CI).
    /// If the stalled endpoint could eat the whole 200ms, nothing would be
    /// left for the second dial and `connect_any` would fail. So success,
    /// plus proof that the stall was dialed first and held for at least its
    /// share, is the whole contract. Timers never fire early, so the lower
    /// bound is load-independent.
    #[tokio::test]
    async fn a_short_dial_timeout_still_fails_over_to_a_healthy_endpoint() {
        let (server, healthy, tls) = healthy_tls_server().await;
        // Accepts TCP (backlog), never answers the TLS handshake.
        let stall = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let targets = [
            Target {
                host: "127.0.0.1".to_owned(),
                port: stall.local_addr().unwrap().port(),
            },
            Target {
                host: "127.0.0.1".to_owned(),
                port: healthy,
            },
        ];
        let name = ServerName::try_from("api.ns.svc").unwrap();
        let total = Duration::from_millis(200);
        let t0 = Instant::now();
        let up = connect_any(&targets, 0, &name, &tls, total).await;
        let took = t0.elapsed();
        let up = up.unwrap_or_else(|e| panic!("no failover within {total:?} ({took:?}): {e}"));
        assert_eq!(up.authority, format!("api.ns.svc:{healthy}"));
        assert!(!up.is_h2());
        // Order: the stalled endpoint was dialed first (its TCP connect sits
        // in the listener backlog) and held for at least its 100ms share
        // before failover.
        let first = tokio::time::timeout(Duration::from_secs(5), stall.accept()).await;
        assert!(matches!(first, Ok(Ok(_))), "stalled endpoint never dialed");
        assert!(took >= Duration::from_millis(100), "{took:?}");
        drop(up);
        drop(stall);
        server.abort();
    }

    /// P1-7: a stalled first endpoint (accepts TCP, never answers the TLS
    /// handshake) fails over to the next one within the overall budget.
    #[tokio::test]
    async fn a_stalled_endpoint_fails_over_within_the_deadline() {
        let stall = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let refused = {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            l.local_addr().unwrap().port()
        };
        let targets = [
            Target {
                host: "127.0.0.1".to_owned(),
                port: stall.local_addr().unwrap().port(),
            },
            Target {
                host: "127.0.0.1".to_owned(),
                port: refused,
            },
        ];
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(super::super::tls::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let name = ServerName::try_from("api.ns.svc").unwrap();
        let t0 = Instant::now();
        let e = connect_any(&targets, 0, &name, &tls, Duration::from_secs(2))
            .await
            .err()
            .unwrap();
        // The stalled endpoint got half the budget, then the second one was
        // dialed (and refused) — well before the overall deadline.
        assert!(
            t0.elapsed() < Duration::from_millis(1800),
            "{:?}",
            t0.elapsed()
        );
        assert!(e.contains(&format!("127.0.0.1:{refused}")), "{e}");
        drop(stall);
    }
}
