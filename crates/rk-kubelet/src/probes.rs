//! `startupProbe` / `livenessProbe` / `readinessProbe` and lifecycle-hook
//! handlers: `exec` (runtime `ExecSync`; failure messages carry only the
//! exit status — never the argv, stdout or stderr, which routinely embed
//! credentials and end up in `Unhealthy` Events), `httpGet` (HTTP/1.1 or HTTPS with
//! certificate verification skipped like upstream, custom headers, same-host
//! redirects followed up to 10 requests, final `200 <= code < 400`),
//! `tcpSocket` (connect) and `grpc` (`grpc.health.v1.Health/Check` over
//! HTTP/2 cleartext; `SERVING` **and** a final `grpc-status: 0` = success).
//!
//! One probe worker task per `(container id, probe kind)`, started with the
//! container and aborted when it stops, honouring `initialDelaySeconds`,
//! `periodSeconds`, `timeoutSeconds`, `successThreshold` and
//! `failureThreshold`. `startupProbe` gates liveness and readiness until it
//! succeeds. Results live in [`ProbeManager`]; transitions and failures are
//! pushed as [`ProbeEvent`]s so the pod worker re-syncs immediately.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::IntOrString;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::runtime::PodRuntime;

/// Probe kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProbeKind {
    /// `startupProbe`.
    Startup,
    /// `livenessProbe`.
    Liveness,
    /// `readinessProbe`.
    Readiness,
}

impl ProbeKind {
    /// Upstream event wording (`Liveness probe failed: ...`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Startup => "Startup",
            Self::Liveness => "Liveness",
            Self::Readiness => "Readiness",
        }
    }
}

/// Normalised probe timing (API defaults applied).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeTiming {
    /// `initialDelaySeconds`.
    pub initial_delay: Duration,
    /// `periodSeconds` (default 10).
    pub period: Duration,
    /// `timeoutSeconds` (default 1).
    pub timeout: Duration,
    /// `successThreshold` (default 1; liveness/startup forced to 1).
    pub success_threshold: u32,
    /// `failureThreshold` (default 3).
    pub failure_threshold: u32,
}

fn secs(v: i32, default: u64) -> Duration {
    Duration::from_secs(u64::try_from(v).ok().filter(|v| *v > 0).unwrap_or(default))
}

impl ProbeTiming {
    /// From an API probe.
    #[must_use]
    pub fn of(p: &v1::Probe, kind: ProbeKind) -> Self {
        let succ = u32::try_from(p.success_threshold)
            .ok()
            .filter(|v| *v > 0)
            .unwrap_or(1);
        Self {
            initial_delay: Duration::from_secs(u64::try_from(p.initial_delay_seconds).unwrap_or(0)),
            period: secs(p.period_seconds, 10),
            timeout: secs(p.timeout_seconds, 1),
            success_threshold: if kind == ProbeKind::Readiness {
                succ
            } else {
                1
            },
            failure_threshold: u32::try_from(p.failure_threshold)
                .ok()
                .filter(|v| *v > 0)
                .unwrap_or(3),
        }
    }
}

/// Outcome of one handler execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandlerOutcome {
    /// Success (upstream `probe.Success` or `probe.Warning`).
    pub ok: bool,
    /// Upstream `probe.Warning`: a success that is also reported as a
    /// `ProbeWarning` event ([`Self::message`] is its detail).
    pub warning: bool,
    /// Failure or warning detail (upstream event message suffix).
    pub message: String,
}

impl HandlerOutcome {
    fn ok() -> Self {
        Self {
            ok: true,
            warning: false,
            message: String::new(),
        }
    }
    fn fail(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            warning: false,
            message: message.into(),
        }
    }
    fn warning(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            warning: true,
            message: message.into(),
        }
    }
}

/// Resolves an `IntOrString` port (named ports via the container's `ports`).
#[must_use]
pub fn resolve_port(port: &IntOrString, c: &v1::Container) -> Option<u16> {
    if let Some(n) = port.as_int() {
        return u16::try_from(n).ok().filter(|p| *p > 0);
    }
    let name = port.str_value();
    c.ports
        .iter()
        .find(|p| p.name == name.as_ref())
        .and_then(|p| u16::try_from(p.container_port).ok())
        .or_else(|| name.parse::<u16>().ok())
}

/// Requests in one HTTP probe (initial + redirects), upstream
/// `RedirectChecker` ("stopped after 10 redirects").
pub const MAX_HTTP_REQUESTS: usize = 10;
/// Maximum response head the probe reads.
const MAX_HEAD: usize = 8 * 1024;
/// Upstream `maxRespBodyLength` (pkg/probe/http): at most 10 KiB of a
/// response body is read.
const MAX_BODY: usize = 10 * 1024;

/// An `http(s)://host:port/path` probe target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeUrl {
    /// `https` scheme.
    pub https: bool,
    /// Host (IPv6 without brackets).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Path + query (starts with `/`).
    pub path: String,
}

fn split_authority(auth: &str, https: bool) -> Option<(String, u16)> {
    let default = if https { 443 } else { 80 };
    if let Some(rest) = auth.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => default,
            None => return None,
        };
        return Some((h.to_owned(), port));
    }
    match auth.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok()?)),
        None => Some((auth.to_owned(), default)),
    }
}

impl ProbeUrl {
    /// `host:port` (bracketed IPv6) for `Host` / `:authority`.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Resolves a `Location` header against this URL (`None` = unusable).
    #[must_use]
    pub fn join(&self, location: &str) -> Option<Self> {
        let loc = location.split('#').next().unwrap_or_default().trim();
        let lower = loc.to_ascii_lowercase();
        let (https, rest) = if lower.starts_with("https://") {
            (true, loc.get(8..)?)
        } else if lower.starts_with("http://") {
            (false, loc.get(7..)?)
        } else if let Some(r) = loc.strip_prefix("//") {
            (self.https, r)
        } else if loc.starts_with('/') {
            return Some(Self {
                path: loc.to_owned(),
                ..self.clone()
            });
        } else if loc.is_empty() || loc.starts_with('?') {
            // RFC 3986 §5.2.2: an empty / query-only reference keeps the
            // full current path (`/health/check` + `?v=1`), never its dir.
            let base = self.path.split('?').next().unwrap_or("/");
            let base = if base.is_empty() { "/" } else { base };
            return Some(Self {
                path: if loc.is_empty() {
                    self.path.clone()
                } else {
                    format!("{base}{loc}")
                },
                ..self.clone()
            });
        } else if loc.contains("://") {
            return None;
        } else {
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = base.rsplit_once('/').map_or("", |(d, _)| d);
            return Some(Self {
                path: format!("{dir}/{loc}"),
                ..self.clone()
            });
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (auth, path) = rest.split_at(end);
        let (host, port) = split_authority(auth, https)?;
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else if path.is_empty() {
            "/".to_owned()
        } else {
            path.to_owned()
        };
        Some(Self {
            https,
            host,
            port,
            path,
        })
    }
}

impl core::fmt::Display for ProbeUrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.authority(), self.path)
    }
}

/// Status line + `Location` of one HTTP response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    /// Status code.
    pub code: u16,
    /// `Location` header, if any.
    pub location: Option<String>,
    /// The first [`MAX_BODY`] bytes of the body, read only for a 3xx (the
    /// `ProbeWarning` detail); empty otherwise.
    pub body: String,
}

fn build_request(url: &ProbeUrl, headers: &[v1::HTTPHeader]) -> String {
    let path = if url.path.is_empty() { "/" } else { &url.path };
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let mut has_host = false;
    let mut has_ua = false;
    let mut has_accept = false;
    for h in headers {
        let lname = h.name.to_ascii_lowercase();
        if h.name.contains(['\r', '\n', ':']) || h.value.contains(['\r', '\n']) {
            continue;
        }
        has_host |= lname == "host";
        has_ua |= lname == "user-agent";
        has_accept |= lname == "accept";
        req.push_str(&h.name);
        req.push_str(": ");
        req.push_str(&h.value);
        req.push_str("\r\n");
    }
    if !has_host {
        req.push_str("Host: ");
        req.push_str(&url.authority());
        req.push_str("\r\n");
    }
    if !has_ua {
        req.push_str("User-Agent: kube-probe/1.33\r\n");
    }
    if !has_accept {
        req.push_str("Accept: */*\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    req
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
) -> Result<HttpResponse, String> {
    s.write_all(build_request(url, headers).as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    s.flush().await.map_err(|e| format!("write: {e}"))?;
    let mut buf = vec![0u8; MAX_HEAD];
    let mut n = 0;
    while let Some(slot) = buf.get_mut(n..) {
        if slot.is_empty() {
            break;
        }
        let k = s.read(slot).await.map_err(|e| format!("read: {e}"))?;
        if k == 0 {
            break;
        }
        n += k;
        if buf
            .get(..n)
            .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
        {
            break;
        }
    }
    let head_len = buf
        .get(..n)
        .and_then(|b| b.windows(4).position(|w| w == b"\r\n\r\n"))
        .map_or(n, |i| i.saturating_add(4));
    let head = String::from_utf8_lossy(buf.get(..head_len).unwrap_or_default()).into_owned();
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("malformed HTTP response {line:?}"));
    }
    let code = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line {line:?}"))?;
    let fields: Vec<(&str, &str)> = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let field = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    };
    let location = field("location").map(str::to_owned);
    let body = if (300..400).contains(&code) {
        let buffered = buf.get(head_len..n).unwrap_or_default();
        redirect_body(
            s,
            buffered,
            field("content-length"),
            field("transfer-encoding"),
        )
        .await
    } else {
        String::new()
    };
    Ok(HttpResponse {
        code,
        location,
        body,
    })
}

/// The body of a 3xx (at most [`MAX_BODY`] bytes, lossy UTF-8): what was
/// buffered with the head plus the rest of the stream.
async fn redirect_body<S: AsyncRead + Unpin>(
    s: &mut S,
    buffered: &[u8],
    content_length: Option<&str>,
    transfer_encoding: Option<&str>,
) -> String {
    let chunked = transfer_encoding.is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let length = content_length
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|_| !chunked);
    let mut body = buffered.to_vec();
    read_body(s, &mut body, length).await;
    let body = if chunked { dechunk(&body) } else { body };
    String::from_utf8_lossy(body.get(..MAX_BODY).unwrap_or(&body)).into_owned()
}

/// Reads the rest of a body into `body`: up to `length` (`Content-Length`)
/// or end of stream, never past [`MAX_BODY`] (+ chunk framing). A read
/// error ends the body where it is (it is only a warning's detail).
async fn read_body<S: AsyncRead + Unpin>(s: &mut S, body: &mut Vec<u8>, length: Option<usize>) {
    let want = length.unwrap_or(MAX_BODY + 1024).min(MAX_BODY + 1024);
    // Straight into `body` (no stack buffer: the probe future stays small);
    // a read error ends the body like end of stream.
    let left = u64::try_from(want.saturating_sub(body.len())).unwrap_or(0);
    let _bytes_or_err = (&mut *s).take(left).read_to_end(body).await.is_ok();
    body.truncate(want);
}

/// Decodes `Transfer-Encoding: chunked` (as far as it goes).
fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = raw.windows(2).position(|w| w == b"\r\n") {
        let size = raw
            .get(..eol)
            .and_then(|l| std::str::from_utf8(l).ok())
            .and_then(|l| usize::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16).ok());
        let Some(size) = size.filter(|n| *n > 0) else {
            break;
        };
        let start = eol.saturating_add(2);
        let end = start.saturating_add(size).min(raw.len());
        out.extend_from_slice(raw.get(start..end).unwrap_or_default());
        raw = raw
            .get(end.saturating_add(2).min(raw.len())..)
            .unwrap_or_default();
    }
    out
}

/// `InsecureSkipVerify`: upstream HTTPS probes never verify the serving
/// certificate, but handshake signatures are still checked.
#[derive(Debug)]
struct SkipVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CFG: std::sync::OnceLock<Result<Arc<ClientConfig>, String>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        // ADR-020: the single `ring` crypto backend (as in `rustkube-oci`).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify(provider)))
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    })
    .clone()
}

/// One HTTP(S) `GET` (no redirect handling).
///
/// # Errors
/// Connect / TLS / I/O / parse failures as text.
pub async fn http_get(url: &ProbeUrl, headers: &[v1::HTTPHeader]) -> Result<HttpResponse, String> {
    let mut tcp = TcpStream::connect((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("dial tcp {}: {e}", url.authority()))?;
    if !url.https {
        return exchange(&mut tcp, url, headers).await;
    }
    let name = ServerName::try_from(url.host.clone()).map_err(|e| format!("tls: {e}"))?;
    let mut tls = tokio_rustls::TlsConnector::from(tls_config()?)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    exchange(&mut tls, url, headers).await
}

/// `GET` following same-host redirects (at most [`MAX_HTTP_REQUESTS`]
/// requests). A redirect to another host is not followed: its 3xx response
/// is the result, exactly like upstream ("Probe terminated redirects").
///
/// # Errors
/// Transport failures or too many redirects.
pub async fn http_get_following(
    mut url: ProbeUrl,
    headers: &[v1::HTTPHeader],
) -> Result<HttpResponse, String> {
    let origin = url.host.clone();
    let mut requests = 0usize;
    loop {
        requests += 1;
        let r = http_get(&url, headers).await?;
        if !(300..400).contains(&r.code) {
            return Ok(r);
        }
        let Some(next) = r.location.as_deref().and_then(|l| url.join(l)) else {
            return Ok(r);
        };
        if !next.host.eq_ignore_ascii_case(&origin) {
            return Ok(r);
        }
        if requests >= MAX_HTTP_REQUESTS {
            return Err("stopped after 10 redirects".to_owned());
        }
        url = next;
    }
}

async fn run_http(
    a: &v1::HTTPGetAction,
    c: &v1::Container,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    let host = if a.host.is_empty() {
        default_host
    } else {
        a.host.as_str()
    };
    let Some(port) = resolve_port(&a.port, c) else {
        return HandlerOutcome::fail(format!("invalid port {:?}", a.port.str_value()));
    };
    let path = if a.path.is_empty() {
        "/".to_owned()
    } else if a.path.starts_with('/') {
        a.path.clone()
    } else {
        format!("/{}", a.path)
    };
    let url = ProbeUrl {
        https: a.scheme.eq_ignore_ascii_case("HTTPS"),
        host: host.to_owned(),
        port,
        path,
    };
    let shown = url.to_string();
    match tokio::time::timeout(timeout, http_get_following(url, &a.http_headers)).await {
        Err(_) => HandlerOutcome::fail(format!("Get \"{shown}\": context deadline exceeded")),
        Ok(Err(e)) => HandlerOutcome::fail(format!("Get \"{shown}\": {e}")),
        // Upstream `DoHTTPProbe`: a final 3xx is `probe.Warning` (success,
        // plus a `ProbeWarning` event carrying the body).
        Ok(Ok(r)) if (300..400).contains(&r.code) => HandlerOutcome::warning(format!(
            "Probe terminated redirects, Response body: {}",
            r.body
        )),
        Ok(Ok(r)) if (200..300).contains(&r.code) => HandlerOutcome::ok(),
        Ok(Ok(r)) => HandlerOutcome::fail(format!("HTTP probe failed with statuscode: {}", r.code)),
    }
}

/// `grpc.health.v1.HealthCheckResponse.ServingStatus` names.
fn serving_status_name(v: u64) -> &'static str {
    match v {
        1 => "SERVING",
        2 => "NOT_SERVING",
        3 => "SERVICE_UNKNOWN",
        _ => "UNKNOWN",
    }
}

fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &x) in b.iter().enumerate().take(10) {
        v |= u64::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Encodes a length-prefixed `HealthCheckRequest { service }` gRPC message.
#[must_use]
pub fn grpc_health_request(service: &str) -> Vec<u8> {
    let mut msg = Vec::new();
    if !service.is_empty() {
        msg.push(0x0a);
        let mut n = service.len();
        while n >= 0x80 {
            msg.push(u8::try_from(n & 0x7f).unwrap_or(0) | 0x80);
            n >>= 7;
        }
        msg.push(u8::try_from(n).unwrap_or(0));
        msg.extend_from_slice(service.as_bytes());
    }
    let mut out = vec![0u8];
    out.extend_from_slice(&u32::try_from(msg.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&msg);
    out
}

/// Decodes the `status` of exactly one length-prefixed `HealthCheckResponse`
/// (`None` for anything [`grpc_health_decode`] rejects).
#[must_use]
pub fn grpc_health_status(frame: &[u8]) -> Option<u64> {
    grpc_health_decode(frame).ok()
}

/// Strictly decodes the unary `HealthCheckResponse` message of a gRPC
/// response body: the 5-byte frame header (`compressed: u8`, `len: u32`
/// big-endian) is validated — a compressed message (no `grpc-encoding` is
/// ever negotiated), a body shorter than `5 + len` (truncated) or longer
/// (trailing data / a second message) is rejected — and the protobuf is
/// decoded from exactly `body[5..5 + len]`.
///
/// # Errors
/// The reason the body is not exactly one well-formed response message.
pub fn grpc_health_decode(body: &[u8]) -> Result<u64, String> {
    let (header, msg) = body.split_first_chunk::<5>().ok_or_else(|| {
        format!(
            "truncated health response: {} byte frame header",
            body.len()
        )
    })?;
    let [compressed, len @ ..] = *header;
    if compressed != 0 {
        return Err("compressed health response is not supported".to_owned());
    }
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|e| e.to_string())?;
    if msg.len() < len {
        return Err(format!(
            "truncated health response: declared {len} bytes, received {}",
            msg.len()
        ));
    }
    if msg.len() > len {
        return Err(format!(
            "malformed health response: {} bytes after the {len} byte message",
            msg.len() - len
        ));
    }
    let mut i = 0;
    let mut status = 0;
    let bad = || "malformed health response".to_owned();
    while let Some(rest) = msg.get(i..).filter(|r| !r.is_empty()) {
        let (tag, k) = read_varint(rest).ok_or_else(bad)?;
        i += k;
        match tag & 7 {
            0 => {
                let (v, k) = msg.get(i..).and_then(read_varint).ok_or_else(bad)?;
                i += k;
                if tag >> 3 == 1 {
                    status = v;
                }
            }
            2 => {
                let (n, k) = msg.get(i..).and_then(read_varint).ok_or_else(bad)?;
                i = usize::try_from(n)
                    .ok()
                    .and_then(|n| i.checked_add(k)?.checked_add(n))
                    .filter(|end| *end <= msg.len())
                    .ok_or_else(bad)?;
            }
            _ => return Err(bad()),
        }
    }
    Ok(status)
}

fn grpc_status_of(h: &http::HeaderMap) -> Option<(String, String)> {
    let code = h.get("grpc-status")?.to_str().ok()?.to_owned();
    let msg = h
        .get("grpc-message")
        .and_then(|m| m.to_str().ok())
        .unwrap_or("")
        .to_owned();
    Some((code, msg))
}

async fn grpc_call(
    client: h2::client::SendRequest<Bytes>,
    authority: &str,
    service: &str,
) -> Result<u64, String> {
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("http://{authority}/grpc.health.v1.Health/Check"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "kube-probe/1.33")
        .body(())
        .map_err(|e| e.to_string())?;
    let mut client = client.ready().await.map_err(|e| e.to_string())?;
    let (resp, mut stream) = client.send_request(req, false).map_err(|e| e.to_string())?;
    stream
        .send_data(Bytes::from(grpc_health_request(service)), true)
        .map_err(|e| e.to_string())?;
    let resp = resp.await.map_err(|e| e.to_string())?;
    if resp.status() != http::StatusCode::OK {
        return Err(format!("unexpected HTTP status {}", resp.status()));
    }
    let head_status = grpc_status_of(resp.headers());
    if let Some((code, msg)) = head_status.as_ref().filter(|(c, _)| c != "0") {
        return Err(format!("rpc error: code = {code} desc = {msg}"));
    }
    let mut body = resp.into_body();
    let mut buf = Vec::new();
    let mut data_frames = 0usize;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        data_frames = data_frames.saturating_add(1);
        let _released = body.flow_control().release_capacity(chunk.len()).is_err();
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_HEAD {
            return Err("health response too large".to_owned());
        }
    }
    let trailers = body.trailers().await.map_err(|e| e.to_string())?;
    // The RPC only completed if a final `grpc-status` arrived. Per gRPC over
    // HTTP/2, only a *Trailers-Only* response (zero DATA frames) may carry
    // it in the initial HEADERS; once any message was received it MUST come
    // in the trailing HEADERS — a stream that carried a SERVING message and
    // then ended without trailers is truncated, never healthy.
    let trailer_status = trailers.as_ref().and_then(grpc_status_of);
    let status = if data_frames == 0 {
        trailer_status.or(head_status)
    } else {
        trailer_status
    };
    match status {
        None => Err("rpc error: stream ended without grpc-status".to_owned()),
        Some((code, msg)) if code != "0" => Err(format!("rpc error: code = {code} desc = {msg}")),
        Some(_) => grpc_health_decode(&buf),
    }
}

/// One `grpc.health.v1.Health/Check` over HTTP/2 cleartext; returns the
/// serving status.
///
/// # Errors
/// Connect / protocol / RPC failures as text.
pub async fn grpc_health_check(host: &str, port: u16, service: &str) -> Result<u64, String> {
    let url = ProbeUrl {
        https: false,
        host: host.to_owned(),
        port,
        path: String::new(),
    };
    let authority = url.authority();
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("failed to connect service {authority:?}: {e}"))?;
    let (client, conn) = h2::client::handshake(tcp)
        .await
        .map_err(|e| format!("failed to connect service {authority:?}: {e}"))?;
    // The connection is driven in this task and dropped with it: no
    // detached tasks outlive the probe timeout.
    tokio::select! {
        r = grpc_call(client, &authority, service) => r,
        c = conn => Err(c.map_or_else(|e| e.to_string(), |()| "connection closed".to_owned())),
    }
}

async fn run_grpc(a: &v1::GRPCAction, default_host: &str, timeout: Duration) -> HandlerOutcome {
    let Some(port) = u16::try_from(a.port).ok().filter(|p| *p > 0) else {
        return HandlerOutcome::fail(format!("invalid port {}", a.port));
    };
    let service = a.service.as_deref().unwrap_or("");
    match tokio::time::timeout(timeout, grpc_health_check(default_host, port, service)).await {
        Err(_) => HandlerOutcome::fail(format!(
            "timeout: health rpc did not complete within {}s",
            timeout.as_secs()
        )),
        Ok(Err(e)) => HandlerOutcome::fail(e),
        Ok(Ok(1)) => HandlerOutcome::ok(),
        Ok(Ok(v)) => HandlerOutcome::fail(format!(
            "service unhealthy (responded with {:?})",
            serving_status_name(v)
        )),
    }
}

async fn run_tcp(
    a: &v1::TCPSocketAction,
    c: &v1::Container,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    let host = if a.host.is_empty() {
        default_host
    } else {
        a.host.as_str()
    };
    let Some(port) = resolve_port(&a.port, c) else {
        return HandlerOutcome::fail(format!("invalid port {:?}", a.port.str_value()));
    };
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Err(_) => HandlerOutcome::fail(format!("dial tcp {host}:{port}: i/o timeout")),
        Ok(Err(e)) => HandlerOutcome::fail(format!("dial tcp {host}:{port}: {e}")),
        Ok(Ok(_)) => HandlerOutcome::ok(),
    }
}

/// Redacted failure of an exec handler: the exit status only.
#[must_use]
pub fn exec_failure(exit_code: i32) -> HandlerOutcome {
    HandlerOutcome::fail(format!("command exited with status {exit_code}"))
}

async fn run_exec<R: PodRuntime>(
    rt: &R,
    cid: &str,
    cmd: &[String],
    timeout: Duration,
) -> HandlerOutcome {
    if cmd.is_empty() {
        return HandlerOutcome::fail("exec: empty command");
    }
    // Never echo the argv, stdout or stderr: probe commands and their
    // output routinely embed credentials, and the message becomes a
    // cluster-readable `Unhealthy` Event.
    match rt.exec_sync(cid, cmd, timeout).await {
        Ok(r) if r.timed_out => HandlerOutcome::fail("command timed out"),
        Ok(r) if r.exit_code == 0 => HandlerOutcome::ok(),
        Ok(r) => exec_failure(r.exit_code),
        Err(e) => HandlerOutcome::fail(format!("exec failed: {:?}", e.kind())),
    }
}

/// Executes a probe handler once.
pub async fn run_probe<R: PodRuntime>(
    rt: &R,
    cid: &str,
    p: &v1::ProbeHandler,
    c: &v1::Container,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    if let Some(e) = &p.exec {
        run_exec(rt, cid, &e.command, timeout).await
    } else if let Some(h) = &p.http_get {
        run_http(h, c, default_host, timeout).await
    } else if let Some(t) = &p.tcp_socket {
        run_tcp(t, c, default_host, timeout).await
    } else if let Some(g) = &p.grpc {
        run_grpc(g, default_host, timeout).await
    } else {
        HandlerOutcome::fail("probe has no handler")
    }
}

/// Executes a lifecycle hook (`postStart` / `preStop`) bounded by `timeout`.
pub async fn run_hook<R: PodRuntime>(
    rt: &R,
    cid: &str,
    h: &v1::LifecycleHandler,
    c: &v1::Container,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    if let Some(e) = &h.exec {
        run_exec(rt, cid, &e.command, timeout).await
    } else if let Some(g) = &h.http_get {
        run_http(g, c, default_host, timeout).await
    } else if let Some(t) = &h.tcp_socket {
        run_tcp(t, c, default_host, timeout).await
    } else if let Some(s) = &h.sleep {
        let d = Duration::from_secs(u64::try_from(s.seconds).unwrap_or(0)).min(timeout);
        tokio::time::sleep(d).await;
        HandlerOutcome::ok()
    } else {
        HandlerOutcome::fail("lifecycle handler has no action")
    }
}

/// Pushed to the kubelet on every probe failure and every result transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeEvent {
    /// Pod UID.
    pub pod_uid: String,
    /// Container id.
    pub container_id: String,
    /// Container name.
    pub container_name: String,
    /// Kind.
    pub kind: ProbeKind,
    /// Result after this probe (`true` = success).
    pub result: bool,
    /// The stored result changed.
    pub transition: bool,
    /// Failure message (empty on success), or with [`Self::warning`] the
    /// `ProbeWarning` message.
    pub message: String,
    /// Upstream `probe.Warning`: record [`Self::message`] as a Warning
    /// `ProbeWarning` event (not `Unhealthy`).
    pub warning: bool,
}

type Key = (String, ProbeKind);

/// Stored probe state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeState {
    /// No decision yet (startup / readiness start here).
    Pending,
    /// Threshold of successes reached.
    Success,
    /// Threshold of failures reached.
    Failure,
}

/// One container's probe workers (upstream keys workers by pod UID +
/// container name, `prober_manager.go` `probeKey`; results stay keyed by
/// container id, as upstream's `results.Manager`).
#[derive(Debug)]
struct Workers {
    pod_uid: String,
    name: String,
    handles: Vec<(ProbeKind, JoinHandle<()>)>,
    revoked: Arc<Revocation>,
}

/// Publication rights of one generation of a container's probe workers
/// (one [`ProbeManager::start`]): flipped under the results lock, and read
/// by the workers under that lock before they store a result or emit an
/// event ([`Worker::record`]). `JoinHandle::abort` does not end a poll
/// already running on another thread, so a probe completing concurrently
/// with a stop must never re-insert its result or report it afterwards.
#[derive(Debug, Default)]
struct Revocation {
    /// Liveness / startup probing stopped for a terminating pod
    /// ([`ProbeManager::stop_liveness_and_startup`]).
    halted: AtomicBool,
    /// Every kind: the workers were removed ([`ProbeManager::stop`]).
    removed: AtomicBool,
}

impl Revocation {
    fn revoked(&self, kind: ProbeKind) -> bool {
        self.removed.load(Ordering::Relaxed)
            || (kind != ProbeKind::Readiness && self.halted.load(Ordering::Relaxed))
    }
}

/// Probe results + worker registry.
#[derive(Debug)]
pub struct ProbeManager {
    results: Arc<Mutex<HashMap<Key, ProbeState>>>,
    workers: Mutex<HashMap<String, Workers>>,
    events: mpsc::Sender<ProbeEvent>,
}

/// What a container's probe workers need.
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    /// Pod UID.
    pub pod_uid: String,
    /// Container id.
    pub container_id: String,
    /// Container spec.
    pub container: v1::Container,
    /// Default host for `httpGet` / `tcpSocket` (pod IP or host IP).
    pub host: String,
    /// Time already elapsed since the container started (adoption).
    pub running_for: Duration,
    /// Adopted container already reported `started` (skip startup gating).
    pub seed_started: bool,
    /// Adopted container already reported `ready`.
    pub seed_ready: bool,
}

impl ProbeManager {
    /// New manager pushing [`ProbeEvent`]s into `events`.
    #[must_use]
    pub fn new(events: mpsc::Sender<ProbeEvent>) -> Self {
        Self {
            results: Arc::new(Mutex::new(HashMap::new())),
            workers: Mutex::new(HashMap::new()),
            events,
        }
    }

    /// Current state (`None` = no such probe).
    #[must_use]
    pub fn state(&self, container_id: &str, kind: ProbeKind) -> Option<ProbeState> {
        self.results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(container_id.to_owned(), kind))
            .copied()
    }

    /// Current result as a bool (`Pending` = `false`, `None` = no such probe).
    #[must_use]
    pub fn result(&self, container_id: &str, kind: ProbeKind) -> Option<bool> {
        self.state(container_id, kind)
            .map(|s| s == ProbeState::Success)
    }

    /// `started`: running and startup probe (if any) succeeded.
    #[must_use]
    pub fn started(&self, container_id: &str, c: &v1::Container) -> bool {
        c.startup_probe.is_none() || self.result(container_id, ProbeKind::Startup) == Some(true)
    }

    /// `ready`: started and readiness probe (if any) succeeded.
    #[must_use]
    pub fn ready(&self, container_id: &str, c: &v1::Container) -> bool {
        self.started(container_id, c)
            && (c.readiness_probe.is_none()
                || self.result(container_id, ProbeKind::Readiness) == Some(true))
    }

    /// `true` when the liveness or startup probe has failed (container must be restarted).
    #[must_use]
    pub fn unhealthy(&self, container_id: &str) -> Option<ProbeKind> {
        [ProbeKind::Liveness, ProbeKind::Startup]
            .into_iter()
            .find(|k| self.state(container_id, *k) == Some(ProbeState::Failure))
    }

    /// `true` if workers are registered for `container_id`.
    #[must_use]
    pub fn is_probing(&self, container_id: &str) -> bool {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(container_id)
    }

    /// Starts probe workers for a running container (idempotent).
    pub fn start<R: PodRuntime>(&self, rt: &Arc<R>, target: ProbeTarget) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        if workers.contains_key(&target.container_id) {
            return;
        }
        let mut handles = Vec::new();
        let c = &target.container;
        let probes = [
            (ProbeKind::Startup, c.startup_probe.as_deref()),
            (ProbeKind::Liveness, c.liveness_probe.as_deref()),
            (ProbeKind::Readiness, c.readiness_probe.as_deref()),
        ];
        let has_startup = c.startup_probe.is_some();
        // Upstream `prober_manager.UpdatePodStatus`: once the container is
        // started, a readiness probe with no result yet runs at once
        // (`manualTriggerCh`) instead of after its period.
        let started = Arc::new(Notify::new());
        let revoked = Arc::new(Revocation::default());
        {
            let mut res = self.results.lock().unwrap_or_else(PoisonError::into_inner);
            for (kind, p) in &probes {
                if p.is_some() {
                    let seeded = match kind {
                        ProbeKind::Liveness => true,
                        ProbeKind::Startup => target.seed_started,
                        ProbeKind::Readiness => target.seed_ready,
                    };
                    let initial = if seeded {
                        ProbeState::Success
                    } else {
                        ProbeState::Pending
                    };
                    res.insert((target.container_id.clone(), *kind), initial);
                }
            }
        }
        for (kind, p) in probes {
            let Some(p) = p else { continue };
            let w = Worker {
                rt: Arc::clone(rt),
                results: Arc::clone(&self.results),
                events: self.events.clone(),
                target: target.clone(),
                kind,
                probe: p.clone(),
                has_startup,
                started: Arc::clone(&started),
                revoked: Arc::clone(&revoked),
            };
            handles.push((kind, tokio::spawn(w.run())));
        }
        workers.insert(
            target.container_id,
            Workers {
                pod_uid: target.pod_uid,
                name: target.container.name,
                handles,
                revoked,
            },
        );
    }

    /// Upstream `prober_manager.StopLivenessAndStartup`, called by
    /// `SyncTerminatingPod` before `killPod` (`pkg/kubelet/kubelet.go:2374`):
    /// the liveness and startup workers of every container of `pod_uid`
    /// whose name `regular` accepts (upstream: `pod.Spec.Containers`,
    /// `prober_manager.go:244-258`) stop (`worker.stop()`, quiet: their
    /// in-flight results are dropped, no further `Unhealthy` events), by
    /// pod identity — no runtime listing. Stored results are kept: a
    /// container that never passed its startup probe stays not started,
    /// so its readiness probe stays gated (upstream readiness checks the
    /// reported `Started`, `worker.go:335-345`). Readiness keeps probing
    /// until the container is stopped (`RemovePod` only after `killPod`,
    /// `kubelet.go:2387`). Idempotent.
    pub fn stop_liveness_and_startup(&self, pod_uid: &str, regular: impl Fn(&str) -> bool) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        for w in workers
            .values_mut()
            .filter(|w| w.pod_uid == pod_uid && regular(&w.name))
        {
            // Under the results lock: a worker finishing a probe right now
            // either stored its result before, or drops it (`Worker::record`).
            {
                let _results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
                w.revoked.halted.store(true, Ordering::Relaxed);
            }
            w.handles.retain(|(kind, h)| {
                let keep = *kind == ProbeKind::Readiness;
                if !keep {
                    h.abort();
                }
                keep
            });
        }
    }

    /// Upstream `prober_manager.RemovePod` after `killPod`
    /// (`pkg/kubelet/kubelet.go:2387`, `prober_manager.go:260-274`): stops
    /// every remaining worker of `pod_uid` and forgets their results, by pod
    /// identity, including containers the runtime no longer lists.
    pub fn remove_pod(&self, pod_uid: &str) {
        let ids: Vec<String> = self
            .workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, w)| w.pod_uid == pod_uid)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.stop(&id);
        }
    }

    /// Number of containers of `pod_uid` with registered workers.
    #[must_use]
    pub fn pod_workers(&self, pod_uid: &str) -> usize {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|w| w.pod_uid == pod_uid)
            .count()
    }

    /// Kinds of `container_id` whose workers are still running.
    #[must_use]
    pub fn running_kinds(&self, container_id: &str) -> Vec<ProbeKind> {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(container_id)
            .map(|w| w.handles.iter().map(|(k, _)| *k).collect())
            .unwrap_or_default()
    }

    /// Stops a container's workers and forgets its results. Their
    /// publication is revoked under the results lock first (keeping lock
    /// order `workers` → `results` so a concurrent `start` cannot interleave
    /// between removing the registration and clearing results): a probe that
    /// completes after this returns neither stores its result nor emits an
    /// event (`Worker::record`).
    pub fn stop(&self, container_id: &str) {
        let w = {
            let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
            let w = workers.remove(container_id);
            let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(w) = &w {
                w.revoked.removed.store(true, Ordering::Relaxed);
            }
            results.retain(|(cid, _), _| cid != container_id);
            w
        };
        if let Some(w) = w {
            for (_, h) in w.handles {
                h.abort();
            }
        }
    }

    /// Runs `f` with the stored readiness result of `container_id`
    /// (`Pending` = `false`) while holding the results lock, so it never
    /// interleaves with [`Self::stop`]: a container whose workers were
    /// stopped has no result and `f` is not called. Upstream the kubelet
    /// sync loop forwards readiness updates to `SetContainerReadiness`
    /// (`kubelet.go:2813-2815`); applying the stored result instead of a
    /// queued event's means an update queued before a stop is never
    /// applied after it.
    pub fn apply_readiness(&self, container_id: &str, f: impl FnOnce(bool)) {
        let results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = results.get(&(container_id.to_owned(), ProbeKind::Readiness)) {
            f(*s == ProbeState::Success);
        }
    }

    /// Stops every worker (kubelet shutdown; containers keep running).
    pub fn stop_all(&self) {
        let ids: Vec<String> = self
            .workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        for id in ids {
            self.stop(&id);
        }
    }
}

struct Worker<R> {
    rt: Arc<R>,
    results: Arc<Mutex<HashMap<Key, ProbeState>>>,
    events: mpsc::Sender<ProbeEvent>,
    target: ProbeTarget,
    kind: ProbeKind,
    probe: v1::Probe,
    has_startup: bool,
    /// Signalled by the startup worker when its probe succeeds; the
    /// readiness worker then probes without waiting out its period.
    started: Arc<Notify>,
    /// This generation's publication rights.
    revoked: Arc<Revocation>,
}

impl<R: PodRuntime> Worker<R> {
    fn get(&self, kind: ProbeKind) -> Option<bool> {
        self.results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(self.target.container_id.clone(), kind))
            .map(|s| *s == ProbeState::Success)
    }

    /// Stores `decided` (if any) and reports the probe — one locked step,
    /// so neither happens once this generation's publication was revoked.
    /// `None` when revoked; else the current result.
    fn record(
        &self,
        decided: Option<bool>,
        ok: bool,
        warning: bool,
        message: &str,
    ) -> Option<bool> {
        let key = (self.target.container_id.clone(), self.kind);
        let mut r = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        if self.revoked.revoked(self.kind) {
            return None;
        }
        let transition = decided.is_some_and(|v| {
            let state = if v {
                ProbeState::Success
            } else {
                ProbeState::Failure
            };
            r.insert(key.clone(), state) != Some(state)
        });
        let current = decided
            .or_else(|| r.get(&key).map(|s| *s == ProbeState::Success))
            .unwrap_or(false);
        if !ok || warning || transition {
            // Upstream `prober.runProbe`: "<Kind> probe warning: …"
            // (`ProbeWarning`) / "<Kind> probe failed: …" (`Unhealthy`).
            let msg = if warning {
                format!("{} probe warning: {message}", self.kind.label())
            } else if ok {
                String::new()
            } else {
                format!("{} probe failed: {message}", self.kind.label())
            };
            self.emit(current, transition, msg, warning);
        }
        Some(current)
    }

    fn emit(&self, result: bool, transition: bool, message: String, warning: bool) {
        // Bounded: a full queue only drops the event; the pod worker's periodic
        // resync still observes the stored result.
        let _dropped = self
            .events
            .try_send(ProbeEvent {
                pod_uid: self.target.pod_uid.clone(),
                container_id: self.target.container_id.clone(),
                container_name: self.target.container.name.clone(),
                kind: self.kind,
                result,
                transition,
                message,
                warning,
            })
            .is_err();
    }

    async fn run(self) {
        // An adopted container whose startup probe already succeeded never
        // re-runs it (upstream: startup probes stop once successful).
        if self.kind == ProbeKind::Startup && self.get(ProbeKind::Startup) == Some(true) {
            return;
        }
        let timing = ProbeTiming::of(&self.probe, self.kind);
        let delay = timing.initial_delay.saturating_sub(self.target.running_for);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let (mut succ, mut fail) = (0u32, 0u32);
        loop {
            let gated = self.kind != ProbeKind::Startup
                && self.has_startup
                && self.get(ProbeKind::Startup) != Some(true);
            if !gated {
                let out = run_probe(
                    &*self.rt,
                    &self.target.container_id,
                    &self.probe.probe_handler,
                    &self.target.container,
                    &self.target.host,
                    timing.timeout,
                )
                .await;
                if out.ok {
                    succ = succ.saturating_add(1);
                    fail = 0;
                } else {
                    fail = fail.saturating_add(1);
                    succ = 0;
                }
                let decided = if out.ok && succ >= timing.success_threshold {
                    Some(true)
                } else if !out.ok && fail >= timing.failure_threshold {
                    Some(false)
                } else {
                    None
                };
                let Some(current) = self.record(decided, out.ok, out.warning, &out.message) else {
                    return;
                };
                // A succeeded startup probe never runs again; a failed
                // liveness / startup probe holds until the container restarts.
                if self.kind == ProbeKind::Startup && current {
                    // A stored permit: the readiness worker may be probing
                    // or between checks right now.
                    self.started.notify_one();
                    return;
                }
                if self.kind != ProbeKind::Readiness && decided == Some(false) {
                    return;
                }
            }
            if self.kind == ProbeKind::Readiness && gated {
                let _woken_or_elapsed =
                    tokio::time::timeout(timing.period, self.started.notified()).await;
            } else {
                tokio::time::sleep(timing.period).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> ProbeUrl {
        ProbeUrl {
            https: false,
            host: "10.0.0.5".to_owned(),
            port: 8080,
            path: "/a/b?q=1".to_owned(),
        }
    }

    #[test]
    fn redirect_locations_resolve_like_net_url() {
        let b = base();
        let j = |l: &str| b.join(l).expect(l);
        assert_eq!(j("/x").path, "/x");
        assert_eq!(j("c").path, "/a/c");
        assert_eq!(j("/x#frag").path, "/x");
        let abs = j("https://10.0.0.5/ok");
        assert!(abs.https);
        assert_eq!((abs.port, abs.path.as_str()), (443, "/ok"));
        let v6 = j("http://[fd00::1]:9000?y=2");
        assert_eq!(v6.host, "fd00::1");
        assert_eq!((v6.port, v6.path.as_str()), (9000, "/?y=2"));
        assert_eq!(v6.authority(), "[fd00::1]:9000");
        let rel = j("//other:81/p");
        assert_eq!(
            (rel.host.as_str(), rel.port, rel.https),
            ("other", 81, false)
        );
        assert!(b.join("ftp://x/").is_none());
        assert!(b.join("http://h:notaport/").is_none());
        assert_eq!(b.to_string(), "http://10.0.0.5:8080/a/b?q=1");
    }

    #[test]
    fn query_only_redirects_keep_the_full_current_path() {
        let b = ProbeUrl {
            path: "/health/check".to_owned(),
            ..base()
        };
        let j = |l: &str| b.join(l).expect(l).path;
        assert_eq!(j("?verbose=1"), "/health/check?verbose=1");
        assert_eq!(j("#frag"), "/health/check");
        let q = ProbeUrl {
            path: "/health/check?old=1".to_owned(),
            ..base()
        };
        assert_eq!(q.join("?new=2").expect("join").path, "/health/check?new=2");
        let root = ProbeUrl {
            path: "/".to_owned(),
            ..base()
        };
        assert_eq!(root.join("?x").expect("join").path, "/?x");
        assert_eq!(
            j("other"),
            "/health/other",
            "relative paths still use the dir"
        );
    }

    #[test]
    fn exec_failures_never_carry_output() {
        let f = exec_failure(3);
        assert!(!f.ok);
        assert_eq!(f.message, "command exited with status 3");
    }

    #[test]
    fn grpc_health_messages_round_trip() {
        assert_eq!(grpc_health_request(""), vec![0, 0, 0, 0, 0]);
        let req = grpc_health_request("db");
        assert_eq!(req, vec![0, 0, 0, 0, 4, 0x0a, 2, b'd', b'b']);
        let long = "s".repeat(200);
        let req = grpc_health_request(&long);
        assert_eq!(req.get(5..8), Some(&[0x0a, 0xc8, 0x01][..]));
        assert_eq!(grpc_health_status(&[0, 0, 0, 0, 2, 0x08, 1]), Some(1));
        assert_eq!(grpc_health_status(&[0, 0, 0, 0, 0]), Some(0));
        // Unknown length-delimited field skipped, then status = NOT_SERVING.
        assert_eq!(
            grpc_health_status(&[0, 0, 0, 0, 6, 0x12, 2, b'x', b'y', 0x08, 2]),
            Some(2)
        );
        assert_eq!(grpc_health_status(&[0, 0, 0]), None);
        assert_eq!(grpc_health_status(&[0, 0, 0, 0, 1, 0x0d]), None);
        assert_eq!(serving_status_name(2), "NOT_SERVING");
    }

    fn exec_probe(argv: &str, failure_threshold: i32) -> Option<Box<v1::Probe>> {
        Some(Box::new(v1::Probe {
            probe_handler: v1::ProbeHandler {
                exec: Some(Box::new(v1::ExecAction {
                    command: vec![argv.to_owned()],
                })),
                ..v1::ProbeHandler::default()
            },
            period_seconds: 1,
            failure_threshold,
            ..v1::Probe::default()
        }))
    }

    async fn wait_state(m: &ProbeManager, id: &str, kind: ProbeKind, want: ProbeState) {
        for _ in 0..200 {
            if m.state(id, kind) == Some(want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{kind:?} never reached {want:?}: {:?}", m.state(id, kind));
    }

    fn target(id: &str, container: &v1::Container) -> ProbeTarget {
        ProbeTarget {
            pod_uid: "uid-1".to_owned(),
            container_id: id.to_owned(),
            container: container.clone(),
            host: "127.0.0.1".to_owned(),
            running_for: Duration::ZERO,
            seed_started: false,
            seed_ready: false,
        }
    }

    /// Fake runtime whose `app` / `side` execs answer per argv[0]: `ready`
    /// follows `healthy`, `live` and `startup` always fail.
    fn runtime(healthy: &Arc<AtomicBool>) -> Arc<crate::fake::FakeRuntime> {
        use crate::fake::{ContainerScript, FakeRuntime};
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::SystemClock);
        let rt = Arc::new(FakeRuntime::new(clock));
        for name in ["app", "side"] {
            let h = Arc::clone(healthy);
            rt.script(
                name,
                ContainerScript::default().with_exec(move |argv| {
                    let code = match argv.first().map(String::as_str) {
                        Some("ready") => i32::from(!h.load(Ordering::SeqCst)),
                        _ => 1,
                    };
                    (Duration::ZERO, code, String::new())
                }),
            );
        }
        rt
    }

    /// F-334 r3 (audit F334-R2-6): a probe of a stopped generation that
    /// completes after [`ProbeManager::stop`] (an abort does not end a poll
    /// already running on another thread) neither re-inserts its result nor
    /// emits an event, and the readiness result is no longer applied
    /// ([`ProbeManager::apply_readiness`]). A newer generation of the same
    /// container id is unaffected by the old one's revocation.
    #[tokio::test(start_paused = true)]
    async fn a_probe_completing_after_its_removal_publishes_nothing() {
        let healthy = Arc::new(AtomicBool::new(true));
        let rt = runtime(&healthy);
        let id = rt.start_container_out_of_band("uid-1", "p", "ns", "app", "busybox");
        let (tx, mut rx) = mpsc::channel(256);
        let m = ProbeManager::new(tx);
        let container = v1::Container {
            name: "app".to_owned(),
            readiness_probe: exec_probe("ready", 1),
            ..v1::Container::default()
        };
        m.start(&rt, target(&id, &container));
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;
        // A second handle on this generation, standing in for the worker
        // task that is past its last await when the stop happens.
        let late = |revoked: Arc<Revocation>| Worker {
            rt: Arc::clone(&rt),
            results: Arc::clone(&m.results),
            events: m.events.clone(),
            target: target(&id, &container),
            kind: ProbeKind::Readiness,
            probe: *exec_probe("ready", 1).expect("probe"),
            has_startup: false,
            started: Arc::new(Notify::new()),
            revoked,
        };
        let gen1 = late(Arc::clone(
            &m.workers
                .lock()
                .expect("workers")
                .get(&id)
                .expect("registered")
                .revoked,
        ));
        m.stop(&id);
        while rx.try_recv().is_ok() {}
        assert_eq!(gen1.record(Some(false), false, false, "late"), None);
        assert_eq!(gen1.record(Some(true), true, false, ""), None);
        assert_eq!(
            m.state(&id, ProbeKind::Readiness),
            None,
            "result re-inserted"
        );
        assert!(rx.try_recv().is_err(), "event emitted after removal");
        let mut applied = None;
        m.apply_readiness(&id, |r| applied = Some(r));
        assert_eq!(applied, None, "a removed container's readiness applied");

        // A new generation (restart with the same id) publishes normally.
        m.start(&rt, target(&id, &container));
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;
        assert_eq!(gen1.record(Some(false), false, false, "late"), None);
        assert_eq!(
            m.state(&id, ProbeKind::Readiness),
            Some(ProbeState::Success)
        );
        m.apply_readiness(&id, |r| applied = Some(r));
        assert_eq!(applied, Some(true));
        m.stop(&id);
    }

    /// F-334 (audit F334-2), upstream `StopLivenessAndStartup`
    /// (`prober_manager.go:244-258`, `kubelet.go:2374`): stopping a
    /// terminating pod's liveness / startup workers never synthesizes a
    /// startup success. A container whose startup probe is still pending
    /// stays not started and its readiness probe stays gated (upstream
    /// `worker.go:335-345`), even with a passing readiness handler.
    #[tokio::test(start_paused = true)]
    async fn stopping_startup_never_makes_a_pending_container_ready() {
        let healthy = Arc::new(AtomicBool::new(true));
        let rt = runtime(&healthy);
        let id = rt.start_container_out_of_band("uid-1", "p", "ns", "app", "busybox");
        let (tx, mut rx) = mpsc::channel(256);
        let m = ProbeManager::new(tx);
        let container = v1::Container {
            name: "app".to_owned(),
            startup_probe: exec_probe("startup", 1000),
            liveness_probe: exec_probe("live", 1),
            readiness_probe: exec_probe("ready", 1),
            ..v1::Container::default()
        };
        m.start(&rt, target(&id, &container));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(m.state(&id, ProbeKind::Startup), Some(ProbeState::Pending));

        m.stop_liveness_and_startup("uid-1", |n| n == "app");
        assert_eq!(m.running_kinds(&id), vec![ProbeKind::Readiness]);
        while rx.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(m.state(&id, ProbeKind::Startup), Some(ProbeState::Pending));
        assert_eq!(
            m.state(&id, ProbeKind::Readiness),
            Some(ProbeState::Pending)
        );
        assert!(!m.started(&id, &container));
        assert!(!m.ready(&id, &container));
        // Quiet: the stopped workers never report again; readiness is gated.
        let mut evs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            evs.push(ev);
        }
        assert!(evs.is_empty(), "{evs:?}");
        assert_eq!(
            rt.op_names()
                .iter()
                .filter(|o| o.contains(" ready"))
                .count(),
            0
        );
        m.remove_pod("uid-1");
        assert_eq!(m.pod_workers("uid-1"), 0);
    }

    /// F-334, upstream `SyncTerminatingPod` (`kubelet.go:2374,2387`): a
    /// started container of a terminating pod keeps its readiness probe —
    /// failure and recovery both register — while its liveness probe is
    /// stopped quietly (a failing liveness handler records nothing).
    /// `remove_pod` then stops every worker of the pod by identity,
    /// including one whose container the runtime no longer lists, and leaves
    /// other pods alone (audit F334-4).
    #[tokio::test(start_paused = true)]
    async fn terminating_pods_keep_probing_readiness_only() {
        let healthy = Arc::new(AtomicBool::new(true));
        let rt = runtime(&healthy);
        let id = rt.start_container_out_of_band("uid-1", "p", "ns", "app", "busybox");
        let (tx, mut rx) = mpsc::channel(256);
        let m = ProbeManager::new(tx);
        let container = v1::Container {
            name: "app".to_owned(),
            liveness_probe: exec_probe("live", 1000),
            readiness_probe: exec_probe("ready", 1),
            ..v1::Container::default()
        };
        m.start(&rt, target(&id, &container));
        // A container the runtime no longer lists, and another pod's.
        let side = v1::Container {
            name: "side".to_owned(),
            readiness_probe: exec_probe("ready", 1),
            ..v1::Container::default()
        };
        m.start(&rt, target("vanished-0", &side));
        let mut other = target("other-0", &side);
        other.pod_uid = "uid-2".to_owned();
        m.start(&rt, other);
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;
        assert_eq!(m.pod_workers("uid-1"), 2);

        m.stop_liveness_and_startup("uid-1", |n| n == "app");
        assert_eq!(m.running_kinds(&id), vec![ProbeKind::Readiness]);
        assert_eq!(m.state(&id, ProbeKind::Liveness), Some(ProbeState::Success));
        while rx.try_recv().is_ok() {}

        healthy.store(false, Ordering::SeqCst);
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Failure).await;
        assert!(!m.ready(&id, &container));
        let mut evs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            evs.push(ev);
        }
        assert!(
            evs.iter()
                .any(|e| e.kind == ProbeKind::Readiness && e.transition && !e.result),
            "{evs:?}"
        );
        assert!(
            evs.iter().all(|e| e.kind == ProbeKind::Readiness),
            "{evs:?}"
        );
        assert_eq!(m.state(&id, ProbeKind::Liveness), Some(ProbeState::Success));
        assert_eq!(m.unhealthy(&id), None);
        healthy.store(true, Ordering::SeqCst);
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;

        m.remove_pod("uid-1");
        assert_eq!(m.pod_workers("uid-1"), 0);
        assert!(!m.is_probing(&id) && !m.is_probing("vanished-0"));
        assert_eq!(m.state(&id, ProbeKind::Readiness), None);
        assert_eq!(m.state("vanished-0", ProbeKind::Readiness), None);
        assert_eq!(m.pod_workers("uid-2"), 1);
        m.stop_all();
    }
}
