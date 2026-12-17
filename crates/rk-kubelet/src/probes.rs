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
//! `failureThreshold`. While unready, a container gets a bounded set of
//! earlier readiness checks. `startupProbe` gates liveness and readiness until it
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

mod chunked;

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
/// Maximum HTTP/1.1 response body drained to keep a probe socket reusable.
const MAX_KEEPALIVE_DRAIN: usize = 64 * 1024;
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

fn build_request_with_connection(
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
    keep_alive: bool,
) -> (String, bool) {
    let path = if url.path.is_empty() { "/" } else { &url.path };
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let mut has_host = false;
    let mut has_ua = false;
    let mut has_accept = false;
    let mut has_connection = false;
    let mut allow_keep_alive = keep_alive;
    for h in headers {
        let lname = h.name.to_ascii_lowercase();
        if h.name.contains(['\r', '\n', ':']) || h.value.contains(['\r', '\n']) {
            continue;
        }
        has_host |= lname == "host";
        has_ua |= lname == "user-agent";
        has_accept |= lname == "accept";
        if lname == "connection" {
            has_connection = true;
            if h.value
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("close"))
            {
                allow_keep_alive = false;
            }
        }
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
    if !has_connection {
        if keep_alive {
            req.push_str("Connection: keep-alive\r\n");
        } else {
            req.push_str("Connection: close\r\n");
        }
    }
    req.push_str("\r\n");
    (req, allow_keep_alive)
}

fn build_request(url: &ProbeUrl, headers: &[v1::HTTPHeader]) -> String {
    build_request_with_connection(url, headers, false).0
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
async fn exchange_bytes<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    req_bytes: &[u8],
    allow_keep_alive: bool,
    buf: &mut Vec<u8>,
) -> Result<(HttpResponse, bool), String> {
    s.write_all(req_bytes)
        .await
        .map_err(|e| format!("write: {e}"))?;
    s.flush().await.map_err(|e| format!("write: {e}"))?;
    buf.clear();
    let mut chunk = [0u8; 1024];
    let mut info_responses = 0u8;
    let (
        proto,
        code,
        head_end,
        location,
        conn_close,
        has_transfer_encoding,
        is_chunked,
        content_length,
        content_length_invalid,
    ) = loop {
        let mut head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        while head_end.is_none() && buf.len() < MAX_HEAD {
            let want = (MAX_HEAD - buf.len()).min(chunk.len());
            let Some(slot) = chunk.get_mut(..want) else {
                break;
            };
            let k = s.read(slot).await.map_err(|e| format!("read: {e}"))?;
            if k == 0 {
                break;
            }
            if let Some(read) = slot.get(..k) {
                buf.extend_from_slice(read);
            }
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = Some(pos + 4);
                break;
            }
        }
        let head_slice = match head_end {
            Some(end) => buf.get(..end).unwrap_or(buf.as_slice()),
            None => buf.as_slice(),
        };
        let head = String::from_utf8_lossy(head_slice);
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let proto = parts.next().unwrap_or("").to_owned();
        if !proto.starts_with("HTTP/1.") {
            return Err(format!("malformed HTTP response {line:?}"));
        }
        let code = parts
            .next()
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed HTTP status line {line:?}"))?;

        // RFC 9110 §15.2: skip interim 1xx informational responses (e.g. 100
        // Continue, 102 Processing, 103 Early Hints) and read the final response
        // so the next keep-alive probe never consumes this request's final response.
        if (100..200).contains(&code) && code != 101 {
            if let Some(end) = head_end {
                if info_responses < 8 {
                    info_responses += 1;
                    buf.drain(..end);
                    continue;
                }
            }
            // Too many or incomplete 1xx headers: do not reuse socket.
            return Ok((
                HttpResponse {
                    code,
                    location: None,
                    body: String::new(),
                },
                false,
            ));
        }

        let mut location = None;
        let mut conn_close = false;
        let mut has_transfer_encoding = false;
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        let mut content_length_invalid = false;
        for l in lines.take_while(|l| !l.is_empty()) {
            let Some((k, v)) = l.split_once(':') else {
                conn_close = true;
                continue;
            };
            if k != k.trim() || v.contains(['\r', '\n']) {
                conn_close = true;
            }
            let k = k.trim();
            let v = v.trim_matches([' ', '\t']);
            if k.eq_ignore_ascii_case("location") && location.is_none() {
                location = Some(v.to_owned());
            } else if k.eq_ignore_ascii_case("connection") {
                if v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                    conn_close = true;
                }
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                is_chunked = !has_transfer_encoding && v.eq_ignore_ascii_case("chunked");
                has_transfer_encoding = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                // RFC 9112 §6.3: reject invalid or conflicting Content-Length
                // values for connection reuse.
                for part in v.split(',') {
                    match part.trim().parse::<usize>() {
                        Ok(n) => {
                            if let Some(prev) = content_length {
                                if prev != n {
                                    content_length_invalid = true;
                                }
                            } else {
                                content_length = Some(n);
                            }
                        }
                        Err(_) => {
                            content_length_invalid = true;
                        }
                    }
                }
            }
        }
        break (
            proto,
            code,
            head_end,
            location,
            conn_close,
            has_transfer_encoding,
            is_chunked,
            content_length,
            content_length_invalid,
        );
    };

    if head_end.is_none() {
        return Err("incomplete HTTP response headers".to_owned());
    }
    if content_length_invalid {
        return Err("conflicting or invalid Content-Length header".to_owned());
    }

    if (300..400).contains(&code) {
        let buffered = head_end.and_then(|end| buf.get(end..)).unwrap_or_default();
        let body = redirect_body(
            s,
            buffered,
            content_length.filter(|_| !is_chunked),
            is_chunked,
        )
        .await;
        return Ok((
            HttpResponse {
                code,
                location,
                body,
            },
            false,
        ));
    }

    let mut reusable = false;
    let persistent =
        allow_keep_alive && proto == "HTTP/1.1" && !conn_close && !(100..200).contains(&code);
    if persistent && is_chunked && content_length.is_none() && code != 204 {
        if let Some(end) = head_end {
            reusable = chunked::drain(s, buf, end, &mut chunk).await.is_some();
        }
    } else if persistent && !has_transfer_encoding {
        let body_len = if matches!(code, 204 | 304) {
            Some(0)
        } else {
            content_length.filter(|&n| n <= MAX_KEEPALIVE_DRAIN)
        };
        if let (Some(end), Some(expected_body)) = (head_end, body_len) {
            let already = buf.len().saturating_sub(end);
            if already == expected_body {
                reusable = true;
            } else if already < expected_body {
                let mut remaining = expected_body - already;
                let mut drain_ok = true;
                while remaining > 0 {
                    let want = remaining.min(chunk.len());
                    let Some(slot) = chunk.get_mut(..want) else {
                        drain_ok = false;
                        break;
                    };
                    match s.read(slot).await {
                        Ok(0) | Err(_) => {
                            drain_ok = false;
                            break;
                        }
                        Ok(k) => {
                            remaining = remaining.saturating_sub(k);
                        }
                    }
                }
                reusable = drain_ok;
            }
        }
    }

    Ok((
        HttpResponse {
            code,
            location,
            body: String::new(),
        },
        reusable,
    ))
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
    buf: &mut Vec<u8>,
) -> Result<HttpResponse, String> {
    let req = build_request(url, headers);
    exchange_bytes(s, req.as_bytes(), false, buf)
        .await
        .map(|(r, _)| r)
}

/// The body of a 3xx (at most [`MAX_BODY`] bytes, lossy UTF-8): what was
/// buffered with the head plus the rest of the stream.
async fn redirect_body<S: AsyncRead + Unpin>(
    s: &mut S,
    buffered: &[u8],
    length: Option<usize>,
    chunked: bool,
) -> String {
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
        let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify(provider)))
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::in_memory_sessions(256);
        Ok(Arc::new(cfg))
    })
    .clone()
}

enum HttpProbeConn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl HttpProbeConn {
    async fn dial(url: &ProbeUrl) -> Result<Self, String> {
        let tcp = TcpStream::connect((url.host.as_str(), url.port))
            .await
            .map_err(|e| format!("dial tcp {}: {e}", url.authority()))?;
        drop(tcp.set_nodelay(true));
        if !url.https {
            return Ok(Self::Plain(tcp));
        }
        let name = ServerName::try_from(url.host.clone()).map_err(|e| format!("tls: {e}"))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        Ok(Self::Tls(Box::new(tls)))
    }

    /// Returns `true` only when the idle connection has neither EOF nor
    /// unsolicited pending bytes (including TLS-buffered plaintext/records).
    fn is_clean_idle(&mut self) -> bool {
        let mut byte = [0u8; 1];
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let mut read_buf = tokio::io::ReadBuf::new(&mut byte);
        let poll = match self {
            Self::Plain(s) => core::pin::Pin::new(s).poll_read(&mut cx, &mut read_buf),
            Self::Tls(s) => core::pin::Pin::new(&mut **s).poll_read(&mut cx, &mut read_buf),
        };
        matches!(poll, core::task::Poll::Pending)
    }

    async fn exchange(
        &mut self,
        req_bytes: &[u8],
        allow_keep_alive: bool,
        buf: &mut Vec<u8>,
    ) -> Result<(HttpResponse, bool), String> {
        match self {
            Self::Plain(s) => exchange_bytes(s, req_bytes, allow_keep_alive, buf).await,
            Self::Tls(s) => exchange_bytes(&mut **s, req_bytes, allow_keep_alive, buf).await,
        }
    }
}

async fn http_get_with_buf(
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
    buf: &mut Vec<u8>,
) -> Result<HttpResponse, String> {
    let mut tcp = TcpStream::connect((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("dial tcp {}: {e}", url.authority()))?;
    drop(tcp.set_nodelay(true));
    if !url.https {
        return exchange(&mut tcp, url, headers, buf).await;
    }
    let name = ServerName::try_from(url.host.clone()).map_err(|e| format!("tls: {e}"))?;
    let mut tls = tokio_rustls::TlsConnector::from(tls_config()?)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    exchange(&mut tls, url, headers, buf).await
}

/// One HTTP(S) `GET` (no redirect handling).
///
/// # Errors
/// Connect / TLS / I/O / parse failures as text.
pub async fn http_get(url: &ProbeUrl, headers: &[v1::HTTPHeader]) -> Result<HttpResponse, String> {
    let mut buf = Vec::new();
    http_get_with_buf(url, headers, &mut buf).await
}

async fn http_get_following_with_buf(
    mut url: ProbeUrl,
    headers: &[v1::HTTPHeader],
    buf: &mut Vec<u8>,
) -> Result<HttpResponse, String> {
    let origin = url.host.clone();
    let mut requests = 0usize;
    loop {
        requests += 1;
        let r = http_get_with_buf(&url, headers, buf).await?;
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

/// `GET` following same-host redirects (at most [`MAX_HTTP_REQUESTS`]
/// requests). A redirect to another host is not followed: its 3xx response
/// is the result, exactly like upstream ("Probe terminated redirects").
///
/// # Errors
/// Transport failures or too many redirects.
pub async fn http_get_following(
    url: ProbeUrl,
    headers: &[v1::HTTPHeader],
) -> Result<HttpResponse, String> {
    let mut buf = Vec::new();
    http_get_following_with_buf(url, headers, &mut buf).await
}

fn build_http_url(
    a: &v1::HTTPGetAction,
    c: &v1::Container,
    default_host: &str,
) -> Result<ProbeUrl, String> {
    let host = if a.host.is_empty() {
        default_host
    } else {
        a.host.as_str()
    };
    let Some(port) = resolve_port(&a.port, c) else {
        return Err(format!("invalid port {:?}", a.port.str_value()));
    };
    let path = if a.path.is_empty() {
        "/".to_owned()
    } else if a.path.starts_with('/') {
        a.path.clone()
    } else {
        format!("/{}", a.path)
    };
    Ok(ProbeUrl {
        https: a.scheme.eq_ignore_ascii_case("HTTPS"),
        host: host.to_owned(),
        port,
        path,
    })
}

async fn http_get_cached_following(
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
    req_bytes: &[u8],
    allow_keep_alive: bool,
    buf: &mut Vec<u8>,
    cached_conn: &mut Option<HttpProbeConn>,
) -> Result<HttpResponse, String> {
    // First hop: reuse cached keep-alive connection when available, retrying
    // cleanly once on a fresh dial if the idle socket was closed by the server.
    let first = if let Some(mut conn) = cached_conn
        .take()
        .and_then(|mut c| c.is_clean_idle().then_some(c))
    {
        match conn.exchange(req_bytes, allow_keep_alive, buf).await {
            Ok((r, reusable)) => {
                if reusable {
                    *cached_conn = Some(conn);
                }
                r
            }
            Err(_) => {
                let mut fresh = HttpProbeConn::dial(url).await?;
                let (r, reusable) = fresh.exchange(req_bytes, allow_keep_alive, buf).await?;
                if reusable {
                    *cached_conn = Some(fresh);
                }
                r
            }
        }
    } else {
        let mut fresh = HttpProbeConn::dial(url).await?;
        let (r, reusable) = fresh.exchange(req_bytes, allow_keep_alive, buf).await?;
        if reusable {
            *cached_conn = Some(fresh);
        }
        r
    };

    if !(300..400).contains(&first.code) {
        return Ok(first);
    }
    let origin = url.host.as_str();
    let Some(mut next_url) = first.location.as_deref().and_then(|l| url.join(l)) else {
        return Ok(first);
    };
    if !next_url.host.eq_ignore_ascii_case(origin) {
        return Ok(first);
    }
    // Follow remaining redirects (up to MAX_HTTP_REQUESTS total requests).
    let mut requests = 1usize;
    loop {
        if requests >= MAX_HTTP_REQUESTS {
            return Err("stopped after 10 redirects".to_owned());
        }
        requests += 1;
        let r = http_get_with_buf(&next_url, headers, buf).await?;
        if !(300..400).contains(&r.code) {
            return Ok(r);
        }
        let Some(next) = r.location.as_deref().and_then(|l| next_url.join(l)) else {
            return Ok(r);
        };
        if !next.host.eq_ignore_ascii_case(origin) {
            return Ok(r);
        }
        next_url = next;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_http_cached(
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
    req_bytes: &[u8],
    allow_keep_alive: bool,
    shown: &str,
    timeout: Duration,
    buf: &mut Vec<u8>,
    cached_conn: &mut Option<HttpProbeConn>,
) -> HandlerOutcome {
    match tokio::time::timeout(
        timeout,
        http_get_cached_following(url, headers, req_bytes, allow_keep_alive, buf, cached_conn),
    )
    .await
    {
        Err(_) => {
            *cached_conn = None;
            HandlerOutcome::fail(format!("Get \"{shown}\": context deadline exceeded"))
        }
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

async fn run_http_url(
    url: ProbeUrl,
    headers: &[v1::HTTPHeader],
    timeout: Duration,
    buf: &mut Vec<u8>,
) -> HandlerOutcome {
    let shown = url.to_string();
    match tokio::time::timeout(timeout, http_get_following_with_buf(url, headers, buf)).await {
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

async fn run_http(
    a: &v1::HTTPGetAction,
    c: &v1::Container,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    let url = match build_http_url(a, c, default_host) {
        Ok(u) => u,
        Err(msg) => return HandlerOutcome::fail(msg),
    };
    let mut buf = Vec::new();
    run_http_url(url, &a.http_headers, timeout, &mut buf).await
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

enum GrpcCallErr {
    /// Connection / HTTP2 transport failure (stale or reset connection).
    Transport(String),
    /// Application / gRPC protocol failure over a healthy HTTP2 connection.
    Rpc(String),
}

impl GrpcCallErr {
    fn into_message(self) -> String {
        match self {
            Self::Transport(m) | Self::Rpc(m) => m,
        }
    }
}

struct GrpcProbeConn {
    client: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

impl Drop for GrpcProbeConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl GrpcProbeConn {
    async fn connect(host: &str, port: u16, authority: &str) -> Result<Self, String> {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("failed to connect service {authority:?}: {e}"))?;
        drop(tcp.set_nodelay(true));
        let (client, conn) = h2::client::handshake(tcp)
            .await
            .map_err(|e| format!("failed to connect service {authority:?}: {e}"))?;
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        Ok(Self { client, driver })
    }
}

async fn grpc_call_with_body(
    client: h2::client::SendRequest<Bytes>,
    authority: &str,
    body_bytes: Bytes,
) -> Result<u64, GrpcCallErr> {
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("http://{authority}/grpc.health.v1.Health/Check"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "kube-probe/1.33")
        .body(())
        .map_err(|e| GrpcCallErr::Rpc(e.to_string()))?;
    let mut client = client
        .ready()
        .await
        .map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
    let (resp, mut stream) = client
        .send_request(req, false)
        .map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
    stream
        .send_data(body_bytes, true)
        .map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
    let resp = resp
        .await
        .map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
    if resp.status() != http::StatusCode::OK {
        return Err(GrpcCallErr::Rpc(format!(
            "unexpected HTTP status {}",
            resp.status()
        )));
    }
    let head_status = grpc_status_of(resp.headers());
    if let Some((code, msg)) = head_status.as_ref().filter(|(c, _)| c != "0") {
        return Err(GrpcCallErr::Rpc(format!(
            "rpc error: code = {code} desc = {msg}"
        )));
    }
    let mut body = resp.into_body();
    let mut buf = Vec::new();
    let mut data_frames = 0usize;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
        data_frames = data_frames.saturating_add(1);
        let _released = body.flow_control().release_capacity(chunk.len()).is_err();
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_HEAD {
            return Err(GrpcCallErr::Rpc("health response too large".to_owned()));
        }
    }
    let trailers = body
        .trailers()
        .await
        .map_err(|e| GrpcCallErr::Transport(e.to_string()))?;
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
        None => Err(GrpcCallErr::Rpc(
            "rpc error: stream ended without grpc-status".to_owned(),
        )),
        Some((code, msg)) if code != "0" => Err(GrpcCallErr::Rpc(format!(
            "rpc error: code = {code} desc = {msg}"
        ))),
        Some(_) => grpc_health_decode(&buf).map_err(GrpcCallErr::Rpc),
    }
}

async fn grpc_call(
    client: h2::client::SendRequest<Bytes>,
    authority: &str,
    service: &str,
) -> Result<u64, String> {
    grpc_call_with_body(client, authority, Bytes::from(grpc_health_request(service)))
        .await
        .map_err(GrpcCallErr::into_message)
}

async fn grpc_health_check_cached(
    host: &str,
    port: u16,
    authority: &str,
    body_bytes: &Bytes,
    cached_conn: &mut Option<GrpcProbeConn>,
) -> Result<u64, String> {
    if let Some(conn) = cached_conn.take() {
        if !conn.driver.is_finished() {
            match grpc_call_with_body(conn.client.clone(), authority, body_bytes.clone()).await {
                Ok(status) => {
                    *cached_conn = Some(conn);
                    return Ok(status);
                }
                Err(GrpcCallErr::Rpc(msg)) => {
                    if !conn.driver.is_finished() {
                        *cached_conn = Some(conn);
                    }
                    return Err(msg);
                }
                Err(GrpcCallErr::Transport(_)) => {
                    // Stale / GOAWAY / closed h2 connection: drop (aborts driver)
                    // and reconnect cleanly below.
                    drop(conn);
                }
            }
        }
    }
    let conn = GrpcProbeConn::connect(host, port, authority).await?;
    match grpc_call_with_body(conn.client.clone(), authority, body_bytes.clone()).await {
        Ok(status) => {
            *cached_conn = Some(conn);
            Ok(status)
        }
        Err(GrpcCallErr::Rpc(msg)) => {
            if !conn.driver.is_finished() {
                *cached_conn = Some(conn);
            }
            Err(msg)
        }
        Err(GrpcCallErr::Transport(msg)) => Err(msg),
    }
}

async fn run_grpc_cached(
    host: &str,
    port: u16,
    authority: &str,
    body_bytes: &Bytes,
    timeout: Duration,
    cached_conn: &mut Option<GrpcProbeConn>,
) -> HandlerOutcome {
    match tokio::time::timeout(
        timeout,
        grpc_health_check_cached(host, port, authority, body_bytes, cached_conn),
    )
    .await
    {
        Err(_) => {
            *cached_conn = None;
            HandlerOutcome::fail(format!(
                "timeout: health rpc did not complete within {}s",
                timeout.as_secs()
            ))
        }
        Ok(Err(e)) => HandlerOutcome::fail(e),
        Ok(Ok(1)) => HandlerOutcome::ok(),
        Ok(Ok(v)) => HandlerOutcome::fail(format!(
            "service unhealthy (responded with {:?})",
            serving_status_name(v)
        )),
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
    drop(tcp.set_nodelay(true));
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

async fn run_grpc_resolved(
    host: &str,
    port: u16,
    service: &str,
    timeout: Duration,
) -> HandlerOutcome {
    match tokio::time::timeout(timeout, grpc_health_check(host, port, service)).await {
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

async fn run_grpc(a: &v1::GRPCAction, default_host: &str, timeout: Duration) -> HandlerOutcome {
    let Some(port) = u16::try_from(a.port).ok().filter(|p| *p > 0) else {
        return HandlerOutcome::fail(format!("invalid port {}", a.port));
    };
    let service = a.service.as_deref().unwrap_or("");
    run_grpc_resolved(default_host, port, service, timeout).await
}

async fn run_tcp_resolved(host: &str, port: u16, timeout: Duration) -> HandlerOutcome {
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Err(_) => HandlerOutcome::fail(format!("dial tcp {host}:{port}: i/o timeout")),
        Ok(Err(e)) => HandlerOutcome::fail(format!("dial tcp {host}:{port}: {e}")),
        Ok(Ok(_)) => HandlerOutcome::ok(),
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
    run_tcp_resolved(host, port, timeout).await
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

type ProbeSlots = [Option<ProbeState>; 3];

fn slot_get(slots: ProbeSlots, kind: ProbeKind) -> Option<ProbeState> {
    let [startup, liveness, readiness] = slots;
    match kind {
        ProbeKind::Startup => startup,
        ProbeKind::Liveness => liveness,
        ProbeKind::Readiness => readiness,
    }
}

fn slot_mut(slots: &mut ProbeSlots, kind: ProbeKind) -> &mut Option<ProbeState> {
    let [startup, liveness, readiness] = slots;
    match kind {
        ProbeKind::Startup => startup,
        ProbeKind::Liveness => liveness,
        ProbeKind::Readiness => readiness,
    }
}

/// Per-probe-worker reusable connection and buffer state (never shared across pods).
#[derive(Default)]
struct ProbeConnState {
    http_buf: Vec<u8>,
    http_conn: Option<HttpProbeConn>,
    grpc_conn: Option<GrpcProbeConn>,
}

/// Pre-resolved probe action (named container ports and static request bytes
/// resolved once at [`ProbeManager::start`], so probe workers never retain a
/// full `v1::Container` or re-format request headers on every tick).
enum ResolvedHandler {
    Exec(Vec<String>),
    Http {
        url: ProbeUrl,
        headers: Vec<v1::HTTPHeader>,
        request_bytes: Bytes,
        allow_keep_alive: bool,
        shown_url: Arc<str>,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Grpc {
        host: String,
        port: u16,
        authority: Arc<str>,
        request_body: Bytes,
    },
    Invalid(String),
}

impl ResolvedHandler {
    fn from_probe(p: &v1::ProbeHandler, c: &v1::Container, default_host: &str) -> Self {
        if let Some(e) = &p.exec {
            Self::Exec(e.command.clone())
        } else if let Some(h) = &p.http_get {
            match build_http_url(h, c, default_host) {
                Ok(url) => {
                    let (req_str, allow_keep_alive) =
                        build_request_with_connection(&url, &h.http_headers, true);
                    let shown_url: Arc<str> = Arc::from(url.to_string());
                    Self::Http {
                        url,
                        headers: h.http_headers.clone(),
                        request_bytes: Bytes::from(req_str),
                        allow_keep_alive,
                        shown_url,
                    }
                }
                Err(msg) => Self::Invalid(msg),
            }
        } else if let Some(t) = &p.tcp_socket {
            let host = if t.host.is_empty() {
                default_host
            } else {
                t.host.as_str()
            };
            match resolve_port(&t.port, c) {
                Some(port) => Self::Tcp {
                    host: host.to_owned(),
                    port,
                },
                None => Self::Invalid(format!("invalid port {:?}", t.port.str_value())),
            }
        } else if let Some(g) = &p.grpc {
            match u16::try_from(g.port).ok().filter(|p| *p > 0) {
                Some(port) => {
                    let url = ProbeUrl {
                        https: false,
                        host: default_host.to_owned(),
                        port,
                        path: String::new(),
                    };
                    let authority: Arc<str> = Arc::from(url.authority());
                    let service = g.service.as_deref().unwrap_or("");
                    let request_body = Bytes::from(grpc_health_request(service));
                    Self::Grpc {
                        host: default_host.to_owned(),
                        port,
                        authority,
                        request_body,
                    }
                }
                None => Self::Invalid(format!("invalid port {}", g.port)),
            }
        } else {
            Self::Invalid("probe has no handler".to_owned())
        }
    }

    async fn run<R: PodRuntime>(
        &self,
        rt: &R,
        cid: &str,
        timeout: Duration,
        state: &mut ProbeConnState,
    ) -> HandlerOutcome {
        match self {
            Self::Exec(cmd) => run_exec(rt, cid, cmd, timeout).await,
            Self::Http {
                url,
                headers,
                request_bytes,
                allow_keep_alive,
                shown_url,
            } => {
                run_http_cached(
                    url,
                    headers,
                    request_bytes,
                    *allow_keep_alive,
                    shown_url,
                    timeout,
                    &mut state.http_buf,
                    &mut state.http_conn,
                )
                .await
            }
            Self::Tcp { host, port } => run_tcp_resolved(host, *port, timeout).await,
            Self::Grpc {
                host,
                port,
                authority,
                request_body,
            } => {
                run_grpc_cached(
                    host,
                    *port,
                    authority,
                    request_body,
                    timeout,
                    &mut state.grpc_conn,
                )
                .await
            }
            Self::Invalid(msg) => HandlerOutcome::fail(msg.clone()),
        }
    }
}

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
    results: Arc<Mutex<HashMap<String, ProbeSlots>>>,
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
    /// Container name.
    pub container_name: Arc<str>,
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
            .get(container_id)
            .and_then(|&slots| slot_get(slots, kind))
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
        let guard = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        let slots = *guard.get(container_id)?;
        [ProbeKind::Liveness, ProbeKind::Startup]
            .into_iter()
            .find(|&k| slot_get(slots, k) == Some(ProbeState::Failure))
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
    pub fn start<R: PodRuntime>(
        &self,
        rt: &Arc<R>,
        container: &v1::Container,
        target: ProbeTarget,
    ) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        if workers.contains_key(&target.container_id) {
            return;
        }
        let probes = [
            (ProbeKind::Startup, container.startup_probe.as_deref()),
            (ProbeKind::Liveness, container.liveness_probe.as_deref()),
            (ProbeKind::Readiness, container.readiness_probe.as_deref()),
        ];
        let has_startup = container.startup_probe.is_some();
        // Upstream `prober_manager.UpdatePodStatus`: once the container is
        // started, a readiness probe with no result yet runs at once
        // (`manualTriggerCh`) instead of waiting out its period. Notify stores
        // the permit even if success races the wait below.
        let startup_ready =
            (has_startup && !target.seed_started && container.readiness_probe.is_some())
                .then(|| Arc::new(Notify::new()));
        let revoked = Arc::new(Revocation::default());
        let mut slots: ProbeSlots = [None; 3];
        let mut any_probe = false;
        for (kind, p) in &probes {
            if p.is_some() {
                any_probe = true;
                let seeded = match kind {
                    ProbeKind::Liveness => true,
                    ProbeKind::Startup => target.seed_started,
                    ProbeKind::Readiness => target.seed_ready,
                };
                *slot_mut(&mut slots, *kind) = Some(if seeded {
                    ProbeState::Success
                } else {
                    ProbeState::Pending
                });
            }
        }
        if any_probe {
            self.results
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(target.container_id.clone(), slots);
        }
        let cid = target.container_id.clone();
        let pod_uid = target.pod_uid.clone();
        let name = target.container_name.as_ref().to_owned();
        let worker_target = Arc::new(target);
        let mut handles = Vec::new();
        for (kind, p) in probes {
            let Some(p) = p else { continue };
            let timing = ProbeTiming::of(p, kind);
            let handler =
                ResolvedHandler::from_probe(&p.probe_handler, container, &worker_target.host);
            let w = Worker {
                rt: Arc::clone(rt),
                results: Arc::clone(&self.results),
                events: self.events.clone(),
                target: Arc::clone(&worker_target),
                kind,
                timing,
                handler,
                has_startup,
                startup_ready: startup_ready.clone(),
                revoked: Arc::clone(&revoked),
            };
            // PERF-ALLOW(spawn-in-loop): statically bounded 3-element probe list (startup, readiness, liveness).
            handles.push((kind, tokio::spawn(w.run())));
        }
        workers.insert(
            cid,
            Workers {
                pod_uid,
                name,
                handles,
                revoked,
            },
        );
    }

    fn halt_liveness_and_startup(&self, w: &mut Workers) {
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
            self.halt_liveness_and_startup(w);
        }
    }

    /// Stops only the liveness and startup workers of the exact container
    /// incarnation `container_id`, leaving any other attempt of the same
    /// container name untouched while keeping `container_id`'s readiness
    /// worker running until [`Self::stop`] after confirmed container stop.
    /// Stored probe results are preserved. Idempotent.
    pub fn stop_liveness_and_startup_for_id(&self, container_id: &str) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = workers.get_mut(container_id) {
            self.halt_liveness_and_startup(w);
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
            results.remove(container_id);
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
        if let Some(&slots) = results.get(container_id) {
            if let Some(s) = slot_get(slots, ProbeKind::Readiness) {
                f(s == ProbeState::Success);
            }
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
    results: Arc<Mutex<HashMap<String, ProbeSlots>>>,
    events: mpsc::Sender<ProbeEvent>,
    target: Arc<ProbeTarget>,
    kind: ProbeKind,
    timing: ProbeTiming,
    handler: ResolvedHandler,
    has_startup: bool,
    /// Signalled by the startup worker when its probe succeeds; the
    /// readiness worker then probes without waiting out its period.
    startup_ready: Option<Arc<Notify>>,
    /// This generation's publication rights.
    revoked: Arc<Revocation>,
}

/// After a failed readiness probe, check for a newly listening server
/// without waiting a full period. Bound extra work for a persistently
/// unhealthy container and keep the original next regular check on time.
#[derive(Default)]
struct ReadinessRetries {
    regular: Option<tokio::time::Instant>,
    attempt: usize,
}

impl ReadinessRetries {
    fn delay(&mut self, period: Duration) -> Duration {
        const RETRY_MS: [u64; 4] = [100, 200, 400, 800];
        let now = tokio::time::Instant::now();
        let regular = *self.regular.get_or_insert(now + period);
        if now >= regular {
            return period;
        }
        let remaining = regular - now;
        let Some(&ms) = RETRY_MS.get(self.attempt) else {
            return remaining;
        };
        self.attempt += 1;
        remaining.min(Duration::from_millis(ms))
    }
}

impl<R: PodRuntime> Worker<R> {
    fn get(&self, kind: ProbeKind) -> Option<bool> {
        self.results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&self.target.container_id)
            .and_then(|&slots| slot_get(slots, kind))
            .map(|s| s == ProbeState::Success)
    }

    /// Stores `decided` (if any) and reports the probe — one locked step,
    /// so neither happens once this generation's publication was revoked.
    /// `None` when revoked; else the current result.
    /// During accelerated initial readiness, `early` suppresses repeated
    /// failure events before the regular probe time.
    fn record(
        &self,
        decided: Option<bool>,
        ok: bool,
        warning: bool,
        early: bool,
        message: &str,
    ) -> Option<bool> {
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
            if let Some(slots) = r.get_mut(&self.target.container_id) {
                let slot = slot_mut(slots, self.kind);
                let changed = *slot != Some(state);
                *slot = Some(state);
                changed
            } else {
                let mut slots = [None; 3];
                *slot_mut(&mut slots, self.kind) = Some(state);
                r.insert(self.target.container_id.clone(), slots);
                true
            }
        });
        let current = decided
            .or_else(|| {
                r.get(&self.target.container_id)
                    .and_then(|&slots| slot_get(slots, self.kind))
                    .map(|s| s == ProbeState::Success)
            })
            .unwrap_or(false);
        if (!ok && !early) || warning || transition {
            // Upstream `prober.runProbe`: "<Kind> probe warning: …"
            // (`ProbeWarning`) / "<Kind> probe failed: …" (`Unhealthy`).
            let msg = if warning {
                format!("{} probe warning: {message}", self.kind.label())
            } else if ok || early {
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
                container_name: self.target.container_name.as_ref().to_owned(),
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
        let timing = self.timing;
        let delay = timing.initial_delay.saturating_sub(self.target.running_for);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let (mut succ, mut fail) = (0u32, 0u32);
        let mut conn_state = ProbeConnState::default();
        // Only accelerate initial readiness. Once Ready, even an application
        // that repeatedly loses readiness keeps its configured probe cadence.
        let mut retries = (self.kind == ProbeKind::Readiness && !self.target.seed_ready)
            .then(ReadinessRetries::default);
        loop {
            let mut delay = timing.period;
            let gated = self.kind != ProbeKind::Startup
                && self.has_startup
                && self.get(ProbeKind::Startup) != Some(true);
            if gated && self.kind == ProbeKind::Readiness {
                if let Some(started) = &self.startup_ready {
                    started.notified().await;
                    continue;
                }
            }
            if !gated {
                // Keep reporting transitions, but avoid writing another
                // Unhealthy event for each extra startup check.
                let early = retries
                    .as_ref()
                    .and_then(|r| r.regular)
                    .is_some_and(|due| tokio::time::Instant::now() < due);
                let out = self
                    .handler
                    .run(
                        &*self.rt,
                        &self.target.container_id,
                        timing.timeout,
                        &mut conn_state,
                    )
                    .await;
                if conn_state.http_buf.capacity() > MAX_HEAD {
                    conn_state.http_buf = Vec::new();
                }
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
                let Some(current) = self.record(decided, out.ok, out.warning, early, &out.message)
                else {
                    return;
                };
                // A succeeded startup probe never runs again; a failed
                // liveness / startup probe holds until the container restarts.
                if self.kind == ProbeKind::Startup && current {
                    if let Some(started) = &self.startup_ready {
                        started.notify_one();
                    }
                    return;
                }
                // Preserve normal spacing between qualifying successes and
                // between failures while a Ready container is still healthy.
                if current {
                    retries = None;
                } else if !out.ok {
                    if let Some(retries) = &mut retries {
                        delay = retries.delay(timing.period);
                    }
                }
                if self.kind != ProbeKind::Readiness && decided == Some(false) {
                    return;
                }
            }
            tokio::time::sleep(delay).await;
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

    #[tokio::test]
    async fn http_probe_reuses_keep_alive_connection_and_retries_stale_socket() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let drop_next = Arc::new(AtomicBool::new(false));
        let accepts_srv = Arc::clone(&accepts);
        let drop_srv = Arc::clone(&drop_next);

        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let drop_flag = Arc::clone(&drop_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if drop_flag.swap(false, Ordering::SeqCst) {
                            // Simulate server closing an idle keep-alive socket on write.
                            break;
                        }
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if stream.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let url = ProbeUrl {
            https: false,
            host: "127.0.0.1".to_owned(),
            port: addr.port(),
            path: "/healthz".to_owned(),
        };
        let (req_str, allow_ka) = build_request_with_connection(&url, &[], true);
        let req_bytes = Bytes::from(req_str);
        let shown = url.to_string();
        let mut buf = Vec::new();
        let mut cached = None;

        for _ in 0..3 {
            let out = run_http_cached(
                &url,
                &[],
                &req_bytes,
                allow_ka,
                &shown,
                Duration::from_secs(2),
                &mut buf,
                &mut cached,
            )
            .await;
            assert!(out.ok, "{out:?}");
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "3 probes should reuse 1 keep-alive TCP connection"
        );
        assert!(cached.is_some());

        // Next request hits a dropped server socket and must transparently retry once.
        drop_next.store(true, Ordering::SeqCst);
        let out = run_http_cached(
            &url,
            &[],
            &req_bytes,
            allow_ka,
            &shown,
            Duration::from_secs(2),
            &mut buf,
            &mut cached,
        )
        .await;
        assert!(out.ok, "stale socket retry must succeed: {out:?}");
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn grpc_probe_reuses_persistent_h2_connection_and_reconnects_on_close() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let close_after_next = Arc::new(AtomicBool::new(false));
        let accepts_srv = Arc::clone(&accepts);
        let close_srv = Arc::clone(&close_after_next);

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let close_flag = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((_req, mut respond))) = conn.accept().await {
                        if close_flag.swap(false, Ordering::SeqCst) {
                            drop(respond);
                            break;
                        }
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(())
                            .expect("resp");
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            break;
                        };
                        let payload = Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 1]);
                        if send.send_data(payload, false).is_err() {
                            break;
                        }
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                        drop(send.send_trailers(trailers));
                    }
                });
            }
        });

        let authority = format!("127.0.0.1:{}", addr.port());
        let body = Bytes::from(grpc_health_request(""));
        let mut cached = None;

        for _ in 0..3 {
            let out = run_grpc_cached(
                "127.0.0.1",
                addr.port(),
                &authority,
                &body,
                Duration::from_secs(2),
                &mut cached,
            )
            .await;
            assert!(out.ok, "{out:?}");
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "3 gRPC probes should reuse 1 persistent h2 connection"
        );

        // Server drops the h2 connection; probe must reconnect cleanly and succeed.
        close_after_next.store(true, Ordering::SeqCst);
        let out = run_grpc_cached(
            "127.0.0.1",
            addr.port(),
            &authority,
            &body,
            Duration::from_secs(2),
            &mut cached,
        )
        .await;
        assert!(out.ok, "gRPC reconnect must succeed: {out:?}");
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        drop(cached);
        srv.abort();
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
            container_name: Arc::from(container.name.as_str()),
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
        m.start(&rt, &container, target(&id, &container));
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;
        // A second handle on this generation, standing in for the worker
        // task that is past its last await when the stop happens.
        let late = |revoked: Arc<Revocation>| {
            let probe = *exec_probe("ready", 1).expect("probe");
            let timing = ProbeTiming::of(&probe, ProbeKind::Readiness);
            let handler =
                ResolvedHandler::from_probe(&probe.probe_handler, &container, "127.0.0.1");
            Worker {
                rt: Arc::clone(&rt),
                results: Arc::clone(&m.results),
                events: m.events.clone(),
                target: Arc::new(target(&id, &container)),
                kind: ProbeKind::Readiness,
                timing,
                handler,
                has_startup: false,
                startup_ready: None,
                revoked,
            }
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
        assert_eq!(gen1.record(Some(false), false, false, false, "late"), None);
        assert_eq!(gen1.record(Some(true), true, false, false, ""), None);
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
        m.start(&rt, &container, target(&id, &container));
        wait_state(&m, &id, ProbeKind::Readiness, ProbeState::Success).await;
        assert_eq!(gen1.record(Some(false), false, false, false, "late"), None);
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
        m.start(&rt, &container, target(&id, &container));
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
        m.start(&rt, &container, target(&id, &container));
        // A container the runtime no longer lists, and another pod's.
        let side = v1::Container {
            name: "side".to_owned(),
            readiness_probe: exec_probe("ready", 1),
            ..v1::Container::default()
        };
        m.start(&rt, &side, target("vanished-0", &side));
        let mut other = target("other-0", &side);
        other.pod_uid = "uid-2".to_owned();
        m.start(&rt, &side, other);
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
