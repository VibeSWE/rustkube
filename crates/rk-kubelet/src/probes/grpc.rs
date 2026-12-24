//! `grpc` probe client: `grpc.health.v1.Health/Check` over HTTP/2, in
//! cleartext or (`mode: TLS`, Kubernetes 1.38 `GRPCContainerProbeTLS`) over
//! TLS without certificate verification. Failure texts follow upstream
//! `pkg/probe/grpc/grpc.go`.

use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use super::{HandlerOutcome, MAX_HEAD, ProbeUrl, drive, go_seconds, tls_config_h2, user_agent};

/// `codes.*` numbers with a dedicated probe message.
const DEADLINE_EXCEEDED: &str = "4";
const UNIMPLEMENTED: &str = "12";
const UNAVAILABLE: &str = "14";

/// `true` for `grpc.mode: TLS`; `Plaintext` and an unset mode are cleartext.
pub(super) fn uses_tls(a: &v1::GRPCAction) -> bool {
    a.mode.as_deref() == Some("TLS")
}

/// `grpc.health.v1.HealthCheckResponse.ServingStatus` names.
pub(super) fn serving_status_name(v: u64) -> &'static str {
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
    /// The server answered with a non-OK `grpc-status`.
    Status {
        /// Numeric `codes.Code`.
        code: String,
        /// `grpc-message`.
        message: String,
    },
}

impl GrpcCallErr {
    /// Upstream `grpcProber.Probe`'s failure text. `Unavailable` is also what
    /// grpc-go reports for a broken transport.
    fn into_message(self, authority: &str, timeout: Duration) -> String {
        match self {
            Self::Transport(m) => connect_failure(authority, &m),
            Self::Rpc(m) => format!("error: health rpc probe failed: {m}"),
            Self::Status { code, message } => match code.as_str() {
                UNAVAILABLE => connect_failure(authority, &message),
                UNIMPLEMENTED => format!(
                    "error: this server does not implement the grpc health protocol \
                     (grpc.health.v1.Health): {message}"
                ),
                DEADLINE_EXCEEDED => deadline_exceeded(timeout),
                _ => format!(
                    "error: health rpc probe failed: rpc error: code = {code} desc = {message}"
                ),
            },
        }
    }
}

/// grpc-go's `HTTPStatusConvTab` for the statuses with their own message.
fn http_status_error(status: http::StatusCode) -> GrpcCallErr {
    let message = format!("unexpected HTTP status code received from server: {status}");
    let code = match status.as_u16() {
        404 => UNIMPLEMENTED,
        429 | 502 | 503 | 504 => UNAVAILABLE,
        _ => return GrpcCallErr::Rpc(message),
    };
    GrpcCallErr::Status {
        code: code.to_owned(),
        message,
    }
}

fn connect_failure(authority: &str, detail: &str) -> String {
    format!("error: failed to connect service at {authority:?}: {detail}")
}

fn deadline_exceeded(timeout: Duration) -> String {
    format!(
        "timeout: health rpc did not complete within {}",
        go_seconds(timeout)
    )
}

type ClientStream = h2::client::Connection<BoxedIo, Bytes>;
type BoxedIo = std::pin::Pin<Box<dyn GrpcIo>>;

trait GrpcIo: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> GrpcIo for T {}

/// Where and how a gRPC probe connects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct GrpcEndpoint {
    host: String,
    port: u16,
    /// `host:port` (`net.JoinHostPort`), also the `:authority`.
    authority: String,
    tls: bool,
}

impl GrpcEndpoint {
    pub(super) fn new(host: &str, port: u16, tls: bool) -> Self {
        let url = ProbeUrl {
            https: false,
            host: host.to_owned(),
            port,
            path: String::new(),
        };
        Self {
            authority: url.authority(),
            host: url.host,
            port,
            tls,
        }
    }

    /// Dials the server; the returned connection must be polled for the
    /// client to make progress.
    async fn dial(&self) -> Result<(h2::client::SendRequest<Bytes>, ClientStream), String> {
        self.dial_stream()
            .await
            .map_err(|e| connect_failure(&self.authority, &e))
    }

    async fn dial_stream(&self) -> Result<(h2::client::SendRequest<Bytes>, ClientStream), String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| format!("dial tcp {}: {e}", self.authority))?;
        drop(tcp.set_nodelay(true));
        let io: BoxedIo = if self.tls {
            let name = ServerName::try_from(self.host.clone()).map_err(|e| format!("tls: {e}"))?;
            let tls = tokio_rustls::TlsConnector::from(tls_config_h2()?)
                .connect(name, tcp)
                .await
                .map_err(|e| format!("tls: {e}"))?;
            // grpc-go refuses a TLS peer that did not negotiate `h2`.
            if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
                return Err("cannot check peer: missing selected ALPN property".to_owned());
            }
            Box::pin(tls)
        } else {
            Box::pin(tcp)
        };
        h2::client::handshake(io).await.map_err(|e| e.to_string())
    }

    fn uri(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}/grpc.health.v1.Health/Check", self.authority)
    }
}

pub(super) struct GrpcProbeConn {
    client: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

impl Drop for GrpcProbeConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl GrpcProbeConn {
    async fn connect(endpoint: &GrpcEndpoint) -> Result<Self, String> {
        let (client, conn) = endpoint.dial().await?;
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        Ok(Self { client, driver })
    }
}

async fn grpc_call_with_body(
    client: h2::client::SendRequest<Bytes>,
    endpoint: &GrpcEndpoint,
    body_bytes: Bytes,
) -> Result<u64, GrpcCallErr> {
    let req = http::Request::builder()
        .method("POST")
        .uri(endpoint.uri())
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", user_agent())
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
        return Err(http_status_error(resp.status()));
    }
    let head_status = grpc_status_of(resp.headers());
    if let Some((code, message)) = head_status.clone().filter(|(c, _)| c != "0") {
        return Err(GrpcCallErr::Status { code, message });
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
        Some((code, message)) if code != "0" => Err(GrpcCallErr::Status { code, message }),
        Some(_) => grpc_health_decode(&buf).map_err(GrpcCallErr::Rpc),
    }
}

async fn grpc_health_check_cached(
    endpoint: &GrpcEndpoint,
    body_bytes: &Bytes,
    timeout: Duration,
    cached_conn: &mut Option<GrpcProbeConn>,
) -> Result<u64, String> {
    if let Some(conn) = cached_conn.take() {
        if !conn.driver.is_finished() {
            match grpc_call_with_body(conn.client.clone(), endpoint, body_bytes.clone()).await {
                Ok(status) => {
                    *cached_conn = Some(conn);
                    return Ok(status);
                }
                // Stale / GOAWAY / closed h2 connection: drop (aborts driver)
                // and reconnect cleanly below.
                Err(GrpcCallErr::Transport(_)) => drop(conn),
                Err(e) => {
                    if !conn.driver.is_finished() {
                        *cached_conn = Some(conn);
                    }
                    return Err(e.into_message(&endpoint.authority, timeout));
                }
            }
        }
    }
    let conn = GrpcProbeConn::connect(endpoint).await?;
    let result = grpc_call_with_body(conn.client.clone(), endpoint, body_bytes.clone()).await;
    let transport_failed = matches!(result, Err(GrpcCallErr::Transport(_)));
    if !transport_failed && !conn.driver.is_finished() {
        *cached_conn = Some(conn);
    }
    result.map_err(|e| e.into_message(&endpoint.authority, timeout))
}

pub(super) async fn run_grpc_cached(
    endpoint: &GrpcEndpoint,
    body_bytes: &Bytes,
    timeout: Duration,
    cached_conn: &mut Option<GrpcProbeConn>,
) -> HandlerOutcome {
    let check = grpc_health_check_cached(endpoint, body_bytes, timeout, cached_conn);
    let result = tokio::time::timeout(timeout, check).await;
    if result.is_err() {
        *cached_conn = None;
    }
    outcome(result, timeout)
}

fn outcome<E>(result: Result<Result<u64, String>, E>, timeout: Duration) -> HandlerOutcome {
    match result {
        Err(_) => HandlerOutcome::fail(deadline_exceeded(timeout)),
        Ok(Err(e)) => HandlerOutcome::fail(e),
        Ok(Ok(1)) => HandlerOutcome::ok(),
        Ok(Ok(v)) => HandlerOutcome::fail(format!(
            "service unhealthy (responded with {:?})",
            serving_status_name(v)
        )),
    }
}

async fn health_check(
    endpoint: &GrpcEndpoint,
    service: &str,
    timeout: Duration,
) -> Result<u64, String> {
    let (client, conn) = endpoint.dial().await?;
    let body = Bytes::from(grpc_health_request(service));
    // The connection is driven in this task and dropped with it: no
    // detached tasks outlive the probe timeout.
    drive(grpc_call_with_body(client, endpoint, body), conn)
        .await
        .map_err(|e| e.into_message(&endpoint.authority, timeout))
}

/// One `grpc.health.v1.Health/Check` over HTTP/2 cleartext; returns the
/// serving status.
///
/// # Errors
/// Connect / protocol / RPC failures as text.
pub async fn grpc_health_check(host: &str, port: u16, service: &str) -> Result<u64, String> {
    let endpoint = GrpcEndpoint::new(host, port, false);
    health_check(&endpoint, service, Duration::from_secs(1)).await
}

/// The `grpc` handler of a probe run outside the cached worker path.
pub(super) async fn run_grpc(
    a: &v1::GRPCAction,
    default_host: &str,
    timeout: Duration,
) -> HandlerOutcome {
    let Some(port) = u16::try_from(a.port).ok().filter(|p| *p > 0) else {
        return HandlerOutcome::fail(format!("invalid port {}", a.port));
    };
    let endpoint = GrpcEndpoint::new(default_host, port, uses_tls(a));
    let service = a.service.as_deref().unwrap_or("");
    let check = health_check(&endpoint, service, timeout);
    outcome(tokio::time::timeout(timeout, check).await, timeout)
}
