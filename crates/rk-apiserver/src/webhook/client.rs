//! The pooled, strictly verified HTTPS client of admission and conversion
//! webhooks.
//!
//! Trust is **only** the configuration's `caBundle`:
//!
//! * no system / webpki roots, no "insecure skip verify" switch, no custom
//!   verifier — rustls' standard WebPKI verification against a
//!   [`rustls::RootCertStore`] built from the bundle alone;
//! * an empty bundle, a bundle with no certificate, a malformed PEM block,
//!   a non-`CERTIFICATE` PEM section or a certificate rustls refuses as a
//!   trust anchor fails the call closed ([`CallError::Trust`]) — a bundle is
//!   never partially trusted;
//! * the server name verified is `<service>.<namespace>.svc` for Service
//!   references and the URL host otherwise;
//! * the bundle is validated when a configuration is installed (`400`), and
//!   any text outside its PEM blocks is refused.
//!
//! Destinations are policed before any dial ([`check_destination`]):
//! loopback, link-local (including the `169.254.169.254` metadata
//! service and `fe80::/10`), unspecified and multicast addresses are
//! refused unless loopback is explicitly allowed for tests
//! ([`WebhookClient::new`]). A refused destination is a call error (the
//! webhook's `failurePolicy` decides); zero bytes are sent.
//!
//! Each [`rustls::ClientConfig`] is built once per distinct bundle (keyed by
//! its SHA-256, bounded cache) and HTTP/1.1 keep-alive connections are pooled
//! per `(address, server name, bundle)` (bounded). Redirects are refused, the
//! response body is bounded ([`MAX_RESPONSE_BYTES`]) and the whole exchange
//! (dial, TLS handshake, request, response) runs under the per-webhook
//! timeout.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// Largest accepted webhook response body (upstream caps admission
/// responses at a few MiB).
pub const MAX_RESPONSE_BYTES: usize = 3 * 1024 * 1024;
/// Most distinct `caBundle`s whose TLS configuration is cached.
const MAX_TLS_CONFIGS: usize = 256;
/// Most pooled idle connections per endpoint.
const MAX_IDLE_PER_ENDPOINT: usize = 4;
/// Most endpoints with pooled idle connections.
const MAX_IDLE_ENDPOINTS: usize = 256;

type Sender = SendRequest<Full<Bytes>>;

/// A failed webhook call. Both kinds are failures of the call (subject to
/// an admission webhook's `failurePolicy`); neither ever sends a byte to an
/// untrusted server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The trust configuration is unusable (empty / malformed `caBundle`,
    /// invalid server name, `ExternalName` Service, client identity): the
    /// server is never contacted.
    Trust(String),
    /// Dial, TLS, HTTP or timeout failure, or a refused destination.
    Call(String),
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Trust(e) | Self::Call(e) => f.write_str(e),
        }
    }
}

/// Where one webhook call goes.
#[derive(Debug, Clone, Copy)]
pub struct Endpoint<'a> {
    /// Candidate resolved addresses to dial in order (must be non-empty).
    pub addrs: &'a [SocketAddr],
    /// The TLS server name (and `Host`).
    pub server_name: &'a str,
    /// The request path (with leading `/`).
    pub path: &'a str,
    /// The PEM `caBundle`.
    pub ca_bundle: &'a [u8],
}

/// The API server's client certificate for webhook mTLS.
pub struct ClientIdentity {
    /// Leaf-first certificate chain.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's private key.
    pub key: PrivateKeyDer<'static>,
}

impl core::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("chain", &self.chain.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Clone for ClientIdentity {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    addr: SocketAddr,
    server_name: String,
    bundle: [u8; 32],
}

/// The pooled webhook client.
pub struct WebhookClient {
    identity: Option<ClientIdentity>,
    allow_loopback: bool,
    configs: Mutex<HashMap<[u8; 32], Arc<rustls::ClientConfig>>>,
    idle: Mutex<HashMap<PoolKey, Vec<Sender>>>,
}

impl core::fmt::Debug for WebhookClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookClient")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn trust(msg: impl Into<String>) -> CallError {
    CallError::Trust(msg.into())
}

#[cold]
#[inline(never)]
fn call(msg: impl Into<String>) -> CallError {
    CallError::Call(msg.into())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// Whether `bundle` holds nothing but whitespace-separated PEM blocks
/// (`-----BEGIN <label>-----` … `-----END <label>-----`).
fn only_pem_blocks(bundle: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(bundle) else {
        return false;
    };
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let Some(after_begin) = rest.strip_prefix("-----BEGIN ") else {
            return false;
        };
        let Some((label, body)) = after_begin.split_once("-----") else {
            return false;
        };
        let end = format!("-----END {label}-----");
        let Some(pos) = body.find(&end) else {
            return false;
        };
        rest = body.get(pos + end.len()..).unwrap_or("").trim_start();
    }
    true
}

/// The trust anchors of a PEM `caBundle`, all or nothing.
///
/// # Errors
/// An empty bundle, a bundle without certificates, any malformed or
/// non-`CERTIFICATE` PEM section, text outside the PEM blocks, or a
/// certificate rustls refuses.
pub fn parse_ca_bundle(bundle: &[u8]) -> Result<rustls::RootCertStore, String> {
    if bundle.iter().all(u8::is_ascii_whitespace) {
        return Err(
            "caBundle is empty: refusing to call the webhook without pinned roots".to_owned(),
        );
    }
    if !only_pem_blocks(bundle) {
        return Err("caBundle contains data outside of its PEM blocks".to_owned());
    }
    let sections = bundle.windows(11).filter(|w| *w == b"-----BEGIN ").count();
    let mut store = rustls::RootCertStore::empty();
    let mut certs = 0usize;
    for c in CertificateDer::pem_slice_iter(bundle) {
        let c = c.map_err(|e| format!("caBundle contains an invalid PEM block: {e}"))?;
        store
            .add(c)
            .map_err(|e| format!("caBundle contains an invalid certificate: {e}"))?;
        certs += 1;
    }
    if certs == 0 {
        return Err("caBundle contains no PEM certificate".to_owned());
    }
    if sections != certs {
        return Err("caBundle contains non-certificate PEM sections".to_owned());
    }
    Ok(store)
}

/// The webhook destination policy: loopback (unless `allow_loopback`),
/// link-local (`169.254.0.0/16` — the cloud metadata service — and
/// `fe80::/10`), unspecified, broadcast and multicast addresses are never
/// dialed. IPv4-mapped IPv6 addresses are judged as IPv4.
///
/// # Errors
/// The refusal.
pub fn check_destination(ip: IpAddr, allow_loopback: bool) -> Result<(), CallError> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    let why = match ip {
        IpAddr::V4(v4) if v4.is_loopback() => (!allow_loopback).then_some("loopback"),
        IpAddr::V4(v4) if v4.is_link_local() => Some("link-local (metadata)"),
        IpAddr::V4(v4) if v4.is_unspecified() => Some("unspecified"),
        IpAddr::V4(v4) if v4.is_broadcast() => Some("broadcast"),
        IpAddr::V4(v4) if v4.is_multicast() => Some("multicast"),
        IpAddr::V6(v6) if v6.is_loopback() => (!allow_loopback).then_some("loopback"),
        IpAddr::V6(v6) if v6.is_unspecified() => Some("unspecified"),
        IpAddr::V6(v6) if v6.is_multicast() => Some("multicast"),
        IpAddr::V6(v6) if v6.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80) => {
            Some("link-local")
        }
        IpAddr::V4(_) | IpAddr::V6(_) => None,
    };
    match why {
        None => Ok(()),
        Some(why) => Err(call(format!(
            "webhook destination {ip} is not allowed ({why} address)"
        ))),
    }
}

fn host_header(server_name: &str, port: u16) -> String {
    let bare = server_name.trim_matches(['[', ']']);
    let is_v6 = bare.contains(':');
    match (is_v6, port == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{port}"),
        (false, true) => server_name.to_owned(),
        (false, false) => format!("{server_name}:{port}"),
    }
}

fn bundle_digest(bundle: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, bundle);
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(d.as_ref()) {
        *o = *b;
    }
    out
}

impl WebhookClient {
    /// A client presenting `identity` (if any) to webhooks; loopback
    /// destinations are refused unless `allow_loopback` (tests only).
    #[must_use]
    pub fn new(identity: Option<ClientIdentity>, allow_loopback: bool) -> Self {
        Self {
            identity,
            allow_loopback,
            configs: Mutex::new(HashMap::new()),
            idle: Mutex::new(HashMap::new()),
        }
    }

    /// Whether loopback destinations are allowed (tests only).
    #[must_use]
    pub const fn allows_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Number of cached TLS configurations (one per distinct `caBundle`).
    #[must_use]
    pub fn cached_configs(&self) -> usize {
        self.configs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The (cached) TLS configuration of `bundle`.
    ///
    /// # Errors
    /// [`CallError::Trust`] for an unusable bundle or client identity.
    pub fn tls_config(
        &self,
        bundle: &[u8],
    ) -> Result<(Arc<rustls::ClientConfig>, [u8; 32]), CallError> {
        let digest = bundle_digest(bundle);
        if let Some(c) = self
            .configs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&digest)
        {
            return Ok((Arc::clone(c), digest));
        }
        let roots = parse_ca_bundle(bundle).map_err(trust)?;
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| trust(format!("webhook tls: {e}")))?
            .with_root_certificates(roots);
        let mut cfg = match &self.identity {
            None => builder.with_no_client_auth(),
            Some(id) => builder
                .with_client_auth_cert(id.chain.clone(), id.key.clone_key())
                .map_err(|e| trust(format!("webhook client certificate: {e}")))?,
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let mut map = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_TLS_CONFIGS {
            map.clear();
        }
        map.insert(digest, Arc::clone(&cfg));
        Ok((cfg, digest))
    }

    fn take_idle_any(&self, addrs: &[SocketAddr], key: &mut PoolKey) -> Option<Sender> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        for &addr in addrs {
            key.addr = addr;
            let Some(list) = idle.get_mut(key) else {
                continue;
            };
            while let Some(s) = list.pop() {
                if !s.is_closed() {
                    return Some(s);
                }
            }
            idle.remove(key);
        }
        None
    }

    #[cfg(test)]
    fn has_idle(&self, addr: SocketAddr, server_name: &str, ca_bundle: &[u8]) -> bool {
        let key = PoolKey {
            addr,
            server_name: server_name.to_owned(),
            bundle: bundle_digest(ca_bundle),
        };
        let idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.get(&key)
            .is_some_and(|list| list.iter().any(|s| !s.is_closed()))
    }

    fn put_idle(&self, key: PoolKey, s: Sender) {
        if s.is_closed() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() >= MAX_IDLE_ENDPOINTS && !idle.contains_key(&key) {
            idle.clear();
        }
        let list = idle.entry(key).or_default();
        if list.len() < MAX_IDLE_PER_ENDPOINT {
            list.push(s);
        }
    }

    /// Dials candidate addresses in order until one TCP connection succeeds,
    /// splitting remaining connect budget across remaining candidates so an
    /// unresponsive first address cannot starve later addresses before
    /// `deadline`.
    async fn connect_tcp(
        addrs: &[SocketAddr],
        deadline: tokio::time::Instant,
    ) -> Result<(SocketAddr, tokio::net::TcpStream), CallError> {
        let mut last_err: Option<CallError> = None;
        let total = addrs.len();
        for (idx, &addr) in addrs.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(last_err.unwrap_or_else(|| call("context deadline exceeded")));
            }
            let remaining_addrs = total.saturating_sub(idx);
            let attempt_budget = if remaining_addrs > 1 {
                let div = u32::try_from(remaining_addrs).unwrap_or(u32::MAX);
                let split = remaining / div;
                if split.is_zero() { remaining } else { split }
            } else {
                remaining
            };
            match tokio::time::timeout(attempt_budget, tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => return Ok((addr, tcp)),
                Ok(Err(e)) => {
                    last_err = Some(call(format!("dial tcp {addr}: {e}")));
                }
                Err(_elapsed) => {
                    last_err = Some(call(format!("dial tcp {addr}: i/o timeout")));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| call("webhook endpoint has no destination addresses")))
    }

    async fn connect(
        cfg: Arc<rustls::ClientConfig>,
        addrs: &[SocketAddr],
        name: ServerName<'static>,
        deadline: tokio::time::Instant,
    ) -> Result<(SocketAddr, Sender), CallError> {
        let (addr, tcp) = Self::connect_tcp(addrs, deadline).await?;
        let _nodelay = tcp.set_nodelay(true);
        let tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, tcp)
            .await
            .map_err(|e| call(format!("tls: failed to verify certificate: {e}")))?;
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|e| call(format!("http handshake: {e}")))?;
        tokio::spawn(async move {
            let _done = conn.await;
        });
        Ok((addr, sender))
    }

    /// POSTs `body` to `ep` within `timeout`; returns the `2xx` response
    /// body.
    ///
    /// # Errors
    /// [`CallError::Trust`] for an unusable trust configuration (checked
    /// before dialing), [`CallError::Call`] for an empty address list, a
    /// refused destination ([`check_destination`], checked on every candidate
    /// before dialing) and everything else.
    pub async fn post(
        &self,
        ep: &Endpoint<'_>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, CallError> {
        if ep.addrs.is_empty() {
            return Err(call("webhook endpoint has no destination addresses"));
        }
        for addr in ep.addrs {
            check_destination(addr.ip(), self.allow_loopback)?;
        }
        let (cfg, bundle) = self.tls_config(ep.ca_bundle)?;
        let name = ServerName::try_from(ep.server_name.to_owned()).map_err(|e| {
            trust(format!(
                "invalid webhook server name {:?}: {e}",
                ep.server_name
            ))
        })?;
        let deadline = tokio::time::Instant::now() + timeout;
        let fut = self.exchange(cfg, ep, name, bundle, Bytes::from(body), deadline);
        match tokio::time::timeout_at(deadline, fut).await {
            Ok(r) => r,
            Err(_elapsed) => Err(call(format!(
                "context deadline exceeded (timeout {}s)",
                timeout.as_secs()
            ))),
        }
    }

    async fn exchange(
        &self,
        cfg: Arc<rustls::ClientConfig>,
        ep: &Endpoint<'_>,
        name: ServerName<'static>,
        bundle: [u8; 32],
        body: Bytes,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, CallError> {
        let Some(&first_addr) = ep.addrs.first() else {
            return Err(call("webhook endpoint has no destination addresses"));
        };
        let mut key = PoolKey {
            addr: first_addr,
            server_name: ep.server_name.to_owned(),
            bundle,
        };
        let mut sender = match self.take_idle_any(ep.addrs, &mut key) {
            Some(s) => s,
            None => {
                let (addr, s) = Self::connect(cfg, ep.addrs, name, deadline).await?;
                key.addr = addr;
                s
            }
        };
        sender
            .ready()
            .await
            .map_err(|e| call(format!("connection closed: {e}")))?;
        let host = host_header(ep.server_name, key.addr.port());
        let req = http::Request::post(ep.path)
            .header(http::header::HOST, host)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ACCEPT, "application/json")
            .body(Full::new(body))
            .map_err(|e| call(format!("invalid webhook request: {e}")))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| call(format!("webhook request failed: {e}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(call(format!(
                "webhook responded with a redirect ({status}): redirects are not followed"
            )));
        }
        let declared = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if declared.is_some_and(|n| n > MAX_RESPONSE_BYTES) {
            return Err(call(format!(
                "webhook response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| call(format!("reading webhook response: {e}")))?
            .to_bytes();
        if !status.is_success() {
            let snippet: String = String::from_utf8_lossy(&collected)
                .chars()
                .take(256)
                .collect();
            return Err(call(format!(
                "the server responded with status {}: {snippet}",
                status.as_u16()
            )));
        }
        self.put_idle(key, sender);
        Ok(collected.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_are_all_or_nothing() {
        assert!(parse_ca_bundle(b"").is_err());
        assert!(parse_ca_bundle(b"  \n").is_err());
        assert!(parse_ca_bundle(b"not pem at all").is_err());
        let bad = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        assert!(parse_ca_bundle(bad).is_err());
        let garbage_der = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(parse_ca_bundle(garbage_der).is_err());
        let key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(parse_ca_bundle(key).is_err());
    }

    #[test]
    fn text_outside_pem_blocks_is_refused() {
        assert!(only_pem_blocks(
            b"  -----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n\n"
        ));
        assert!(only_pem_blocks(
            b"-----BEGIN A-----\nx\n-----END A-----\n-----BEGIN B-----\ny\n-----END B-----"
        ));
        for bad in [
            &b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\ntrailing garbage"[..],
            b"leading -----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\nAA\n",
            b"-----BEGIN CERTIFICATE-----\nAA\n-----END OTHER-----\n",
        ] {
            assert!(!only_pem_blocks(bad));
            let e = parse_ca_bundle(bad).unwrap_err();
            assert!(e.contains("outside of its PEM blocks"), "{e}");
        }
    }

    #[test]
    fn destination_policy() {
        let refused = [
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for ip in refused {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(check_destination(ip, false).is_err(), "{ip}");
        }
        for ip in ["127.0.0.1", "::1"] {
            assert!(check_destination(ip.parse().unwrap(), true).is_ok());
        }
        for ip in ["169.254.169.254", "fe80::1", "0.0.0.0"] {
            assert!(check_destination(ip.parse().unwrap(), true).is_err());
        }
        for ip in [
            "10.96.0.1",
            "192.168.1.2",
            "8.8.8.8",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(
                check_destination(ip.parse().unwrap(), false).is_ok(),
                "{ip}"
            );
        }
    }

    #[test]
    fn invalid_bundles_fail_before_dialing() {
        let c = WebhookClient::new(None, false);
        assert!(matches!(c.tls_config(b""), Err(CallError::Trust(_))));
        assert_eq!(c.cached_configs(), 0);
    }

    #[test]
    fn host_header_formats_ipv4_ipv6_and_dns() {
        assert_eq!(host_header("localhost", 443), "localhost");
        assert_eq!(host_header("localhost", 8443), "localhost:8443");
        assert_eq!(host_header("127.0.0.1", 8443), "127.0.0.1:8443");
        assert_eq!(host_header("::1", 443), "[::1]");
        assert_eq!(host_header("::1", 8443), "[::1]:8443");
        assert_eq!(host_header("[::1]", 8443), "[::1]:8443");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_rejects_empty_and_disallowed_candidates_before_dialing() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let c_lo = WebhookClient::new(None, true);
        let empty = Endpoint {
            addrs: &[],
            server_name: "localhost",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_lo
            .post(&empty, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("no destination"), "{err}");

        let ok_lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let meta = SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443));
        let mixed = Endpoint {
            addrs: &[ok_lo, meta],
            server_name: "localhost",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_lo
            .post(&mixed, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("is not allowed"), "{err}");

        let c_strict = WebhookClient::new(None, false);
        let pub_addr = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 1), 443));
        let v6_lo = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));
        let mixed_strict = Endpoint {
            addrs: &[pub_addr, v6_lo],
            server_name: "hooks.webhooks.svc",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_strict
            .post(&mixed_strict, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("is not allowed"), "{err}");
        assert!(!c_lo.has_idle(ok_lo, "localhost", b""));
    }
}
