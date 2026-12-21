//! Security-confined loopback reverse proxy for CRI v1 streaming endpoints
//! (`Exec`, `Attach`, `PortForward`).
//!
//! Every invariant enforced here corresponds 1-to-1 with the Lean 4 specification
//! (`RustKube.N0` in the external `rustkube-kctl-lean` proof suite):
//!
//! 1. **URL confinement (`validate_cri_stream_url`)**: accepts only plain `http://`
//!    on an explicit non-zero port (`1..=65535`) targeting literal `127.0.0.1`,
//!    `[::1]`, or `localhost` (dialed directly as `127.0.0.1` — zero DNS lookup
//!    or DNS-rebinding surface), with no userinfo (`@`), no fragment (`#`), no
//!    control characters or backslashes, an origin-form path starting with `/`,
//!    and bounded length (`<= MAX_STREAM_URL_BYTES`).
//! 2. **Default-deny header sanitization**: forwards only the explicit upgrade
//!    allowlist to the CRI streaming server (never `Authorization`, `Cookie`,
//!    `Proxy-Authorization`, `X-Remote-*`, `Forwarded`, or client `Host`).
//! 3. **No redirects & bounded errors**: only `101 Switching Protocols` opens a
//!    bidirectional tunnel; `3xx` redirects are unconditionally refused (`502`),
//!    and non-`101` upstream responses never leak arbitrary headers or unbounded
//!    bodies.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use http::header::{CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::Body as _;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::body::{self, ResBody};
use crate::error::BackendError;

/// Maximum CRI streaming URL length accepted (`RustKube.N0::MAX_STREAM_URL_BYTES`).
pub const MAX_STREAM_URL_BYTES: usize = 4096;

/// Connect deadline when dialing the local CRI streaming server.
const CRI_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/1.1 upgrade handshake deadline with the local CRI streaming server.
const CRI_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum upstream error response body bytes read on non-101 replies.
const MAX_UPSTREAM_ERR_BYTES: usize = 8 * 1024;

/// A CRI streaming URL proven to target a local loopback TCP socket without DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStreamUrl {
    /// Concrete loopback socket address dialed directly (never via DNS).
    pub dial_addr: SocketAddr,
    /// Canonical `Host` header value sent to the CRI streaming server.
    pub host_header: String,
    /// Validated origin-form path (and optional query) starting with `/`.
    pub path_and_query: String,
}

impl ValidatedStreamUrl {
    /// Returns a copy with numeric `port=<p>` query parameters appended when
    /// `ports` is non-empty and the URL does not already carry a `port=` parameter.
    #[must_use]
    pub fn with_port_query(&self, ports: &[u16]) -> Self {
        if ports.is_empty() {
            return self.clone();
        }
        let has_port_param = self
            .path_and_query
            .split_once('?')
            .is_some_and(|(_, q)| q.split('&').any(|pair| pair.starts_with("port=")));
        if has_port_param {
            return self.clone();
        }
        let mut path_and_query = self.path_and_query.clone();
        let mut sep = if path_and_query.contains('?') {
            '&'
        } else {
            '?'
        };
        for p in ports {
            path_and_query.push(sep);
            path_and_query.push_str("port=");
            path_and_query.push_str(&p.to_string());
            sep = '&';
        }
        Self {
            dial_addr: self.dial_addr,
            host_header: self.host_header.clone(),
            path_and_query,
        }
    }
}

/// Validates a CRI `Exec`/`Attach`/`PortForward` streaming URL as strictly
/// loopback-only HTTP with an explicit non-zero port, no userinfo/fragment/
/// control bytes, and an origin-form path.
///
/// Matches `RustKube.N0.validateCriStreamUrl`.
///
/// # Errors
/// [`BackendError`] (`Internal`) naming the violated confinement rule.
pub fn validate_cri_stream_url(raw: &str) -> Result<ValidatedStreamUrl, BackendError> {
    if raw.len() > MAX_STREAM_URL_BYTES {
        return Err(BackendError::internal(format!(
            "CRI streaming URL exceeds {MAX_STREAM_URL_BYTES} bytes"
        )));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b' ')
    {
        return Err(BackendError::internal(
            "CRI streaming URL contains forbidden control, space, or backslash byte",
        ));
    }
    if raw.contains('#') {
        return Err(BackendError::internal(
            "CRI streaming URL must not contain a fragment",
        ));
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err(BackendError::internal(
            "CRI streaming URL must use plain http:// loopback scheme",
        ));
    };
    let Some((authority, tail)) = rest.split_once('/') else {
        return Err(BackendError::internal(
            "CRI streaming URL must include an origin-form path",
        ));
    };
    if authority.contains('@') {
        return Err(BackendError::internal(
            "CRI streaming URL must not contain userinfo",
        ));
    }

    let (dial_addr, host_header) = parse_loopback_authority(authority)?;
    let path_and_query = format!("/{tail}");
    if path_and_query.parse::<http::uri::PathAndQuery>().is_err() {
        return Err(BackendError::internal(
            "CRI streaming URL path/query is malformed",
        ));
    }

    Ok(ValidatedStreamUrl {
        dial_addr,
        host_header,
        path_and_query,
    })
}

fn parse_loopback_authority(authority: &str) -> Result<(SocketAddr, String), BackendError> {
    if let Some(port_str) = authority.strip_prefix("[::1]:") {
        let port = parse_nonzero_port(port_str)?;
        return Ok((
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)),
            format!("[::1]:{port}"),
        ));
    }
    let Some((host, port_str)) = authority.split_once(':') else {
        return Err(BackendError::internal(
            "CRI streaming URL must specify an explicit loopback host:port",
        ));
    };
    let port = parse_nonzero_port(port_str)?;
    if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
        // Dial literal 127.0.0.1 directly even for "localhost" to eliminate DNS rebinding.
        Ok((
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            format!("127.0.0.1:{port}"),
        ))
    } else {
        Err(BackendError::internal(format!(
            "CRI streaming URL host {host:?} is not a permitted loopback address"
        )))
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, BackendError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BackendError::internal(
            "CRI streaming URL port must be a decimal integer",
        ));
    }
    let port = raw.parse::<u16>().map_err(|e| {
        BackendError::internal(format!("CRI streaming URL port is out of range: {e}"))
    })?;
    if port == 0 {
        return Err(BackendError::internal(
            "CRI streaming URL port must be non-zero",
        ));
    }
    Ok(port)
}

/// Default-deny allowlist of client HTTP headers forwarded to the local CRI
/// streaming server (`RustKube.N0::isAllowedRequestHeader`).
#[must_use]
pub fn is_allowed_request_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "upgrade"
            | "connection"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "sec-websocket-protocol"
            | "x-stream-protocol-version"
    )
}

/// Default-deny allowlist of upstream `101 Switching Protocols` response headers
/// forwarded back to the API server (`RustKube.N0::isAllowedResponseHeader`).
#[must_use]
pub fn is_allowed_response_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "upgrade"
            | "connection"
            | "sec-websocket-accept"
            | "sec-websocket-protocol"
            | "x-stream-protocol-version"
    )
}

/// Build the sanitized HTTP/1.1 upgrade request sent to the validated CRI
/// streaming endpoint.
///
/// # Errors
/// Invalid header/URI construction.
pub(crate) fn build_upstream_request(
    method: &Method,
    client_headers: &HeaderMap,
    url: &ValidatedStreamUrl,
) -> Result<Request<ResBody>, BackendError> {
    let uri: Uri = url
        .path_and_query
        .parse()
        .map_err(|e| BackendError::internal(format!("CRI streaming URI: {e}")))?;
    let host_val = HeaderValue::from_str(&url.host_header)
        .map_err(|e| BackendError::internal(format!("CRI streaming Host header: {e}")))?;
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, host_val);
    for (name, value) in client_headers {
        if is_allowed_request_header(name) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(ResBody::empty())
        .map_err(|e| BackendError::internal(format!("build CRI streaming request: {e}")))
}

/// Outcome of the upstream CRI streaming handshake.
pub(crate) enum ProxyHandshake {
    /// Upstream answered `101 Switching Protocols`; `response` should be
    /// returned to the client and `tunnel` spawned on the server's task tracker.
    Upgraded {
        response: Response<ResBody>,
        response_upgrade: String,
        protocol: String,
        tunnel: BoxFutureTunnel,
    },
    /// Upstream returned a non-101 status or failed to connect/upgrade.
    Rejected(Response<ResBody>),
}

pub(crate) type BoxFutureTunnel =
    core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send + 'static>>;

/// Connects to the validated loopback CRI streaming URL, performs the HTTP/1.1
/// upgrade handshake without following redirects, and returns either the
/// sanitized `101` response + bidirectional tunnel future or a bounded error response.
pub(crate) async fn handshake_and_prepare_tunnel(
    client_req: Request<Incoming>,
    validated: &ValidatedStreamUrl,
    shutdown: watch::Receiver<bool>,
    permit: Option<OwnedSemaphorePermit>,
    conn_permit: ArcPermit,
) -> ProxyHandshake {
    let upstream_req =
        match build_upstream_request(client_req.method(), client_req.headers(), validated) {
            Ok(r) => r,
            Err(e) => return ProxyHandshake::Rejected(body::from_backend_error(&e)),
        };

    let (sender, conn_task, upstream_resp) =
        match connect_and_send_upgrade(validated.dial_addr, upstream_req).await {
            Ok(triple) => triple,
            Err(resp) => return ProxyHandshake::Rejected(resp),
        };

    let status = upstream_resp.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let out = reject_non_upgrade(status, upstream_resp.into_body()).await;
        conn_task.abort();
        return ProxyHandshake::Rejected(out);
    }

    build_upgraded_tunnel(
        client_req,
        upstream_resp,
        sender,
        conn_task,
        shutdown,
        permit,
        conn_permit,
    )
}

async fn connect_and_send_upgrade(
    dial_addr: SocketAddr,
    upstream_req: Request<ResBody>,
) -> Result<
    (
        http1::SendRequest<ResBody>,
        tokio::task::JoinHandle<()>,
        Response<Incoming>,
    ),
    Response<ResBody>,
> {
    let tcp = match tokio::time::timeout(CRI_PROXY_CONNECT_TIMEOUT, TcpStream::connect(dial_addr))
        .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(body::text(
                StatusCode::BAD_GATEWAY,
                format!("failed to connect to CRI streaming endpoint: {e}\n"),
            ));
        }
        Err(_) => {
            return Err(body::text(
                StatusCode::GATEWAY_TIMEOUT,
                "timed out connecting to CRI streaming endpoint\n",
            ));
        }
    };
    drop(tcp.set_nodelay(true));

    let (mut sender, conn) = match tokio::time::timeout(
        CRI_PROXY_HANDSHAKE_TIMEOUT,
        http1::handshake(TokioIo::new(tcp)),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            return Err(body::text(
                StatusCode::BAD_GATEWAY,
                format!("CRI streaming HTTP handshake failed: {e}\n"),
            ));
        }
        Err(_) => {
            return Err(body::text(
                StatusCode::GATEWAY_TIMEOUT,
                "CRI streaming HTTP handshake timed out\n",
            ));
        }
    };

    let conn_task = tokio::spawn(async move {
        drop(conn.with_upgrades().await);
    });

    match tokio::time::timeout(
        CRI_PROXY_HANDSHAKE_TIMEOUT,
        sender.send_request(upstream_req),
    )
    .await
    {
        Ok(Ok(resp)) => Ok((sender, conn_task, resp)),
        Ok(Err(e)) => {
            conn_task.abort();
            Err(body::text(
                StatusCode::BAD_GATEWAY,
                format!("CRI streaming request failed: {e}\n"),
            ))
        }
        Err(_) => {
            conn_task.abort();
            Err(body::text(
                StatusCode::GATEWAY_TIMEOUT,
                "CRI streaming request timed out\n",
            ))
        }
    }
}

async fn reject_non_upgrade(status: StatusCode, body_stream: Incoming) -> Response<ResBody> {
    if status.is_redirection() {
        return body::text(
            StatusCode::BAD_GATEWAY,
            "CRI streaming endpoint returned an unexpected redirect\n",
        );
    }
    let msg = read_bounded_error(body_stream).await;
    let mapped = match status {
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND => status,
        _ => StatusCode::BAD_GATEWAY,
    };
    if msg.is_empty() {
        body::text(
            mapped,
            format!("CRI streaming endpoint returned {status}\n"),
        )
    } else {
        body::text(mapped, msg)
    }
}

fn build_upgraded_tunnel(
    client_req: Request<Incoming>,
    upstream_resp: Response<Incoming>,
    sender: http1::SendRequest<ResBody>,
    conn_task: tokio::task::JoinHandle<()>,
    mut stop: watch::Receiver<bool>,
    permit: Option<OwnedSemaphorePermit>,
    conn_permit: ArcPermit,
) -> ProxyHandshake {
    let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    let mut response_upgrade = String::new();
    let mut protocol = String::new();
    for (name, value) in upstream_resp.headers() {
        if is_allowed_response_header(name) {
            if let Ok(text) = value.to_str() {
                if name == UPGRADE {
                    text.trim().clone_into(&mut response_upgrade);
                } else if name.as_str() == "sec-websocket-protocol"
                    || name.as_str() == "x-stream-protocol-version"
                {
                    text.trim().clone_into(&mut protocol);
                }
            }
            resp_builder = resp_builder.header(name, value);
        }
    }
    if !upstream_resp.headers().contains_key(CONNECTION) {
        resp_builder = resp_builder.header(CONNECTION, "Upgrade");
    }
    let response = match resp_builder.body(ResBody::empty()) {
        Ok(r) => r,
        Err(e) => {
            conn_task.abort();
            return ProxyHandshake::Rejected(body::text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to build CRI upgrade response: {e}\n"),
            ));
        }
    };

    let client_upgrade = hyper::upgrade::on(client_req);
    let upstream_upgrade = hyper::upgrade::on(upstream_resp);
    let tunnel: BoxFutureTunnel = Box::pin(async move {
        let _conn_permit = conn_permit;
        let _stream_permit = permit;
        let _sender = sender;
        let (mut client_io, mut upstream_io) = tokio::select! {
            biased;
            _ = stop.changed() => {
                conn_task.abort();
                return;
            }
            res = async { tokio::try_join!(client_upgrade, upstream_upgrade) } => match res {
                Ok((c, u)) => (TokioIo::new(c), TokioIo::new(u)),
                Err(_) => {
                    conn_task.abort();
                    return;
                }
            },
        };
        tokio::select! {
            biased;
            _ = stop.changed() => {}
            _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {}
        }
        conn_task.abort();
    });

    ProxyHandshake::Upgraded {
        response,
        response_upgrade,
        protocol,
        tunnel,
    }
}

pub(crate) type ArcPermit = std::sync::Arc<OwnedSemaphorePermit>;

/// Outcome of attempting an optional CRI streaming reverse-proxy before falling
/// through to the local `ProcessIo` / `NetnsDialer` path.
pub(crate) enum CriProxyOutcome {
    /// Request was handled (either `101` upgraded tunnel or bounded error).
    Handled(Response<ResBody>),
    /// Backend does not use CRI streaming proxy; continue on the local path.
    Passthrough(Box<Request<Incoming>>),
}

pub(crate) fn port_forward_ports(
    upgrade: &crate::portforward::PortForwardUpgrade,
) -> (Vec<u16>, Vec<i32>) {
    match upgrade {
        crate::portforward::PortForwardUpgrade::WsChannel { ports, .. } => (
            ports.clone(),
            ports.iter().copied().map(i32::from).collect(),
        ),
        crate::portforward::PortForwardUpgrade::WsSpdyTunnel { .. }
        | crate::portforward::PortForwardUpgrade::Spdy => (Vec::new(), Vec::new()),
    }
}

pub(crate) const fn port_forward_upgrade_meta(
    upgrade: &crate::portforward::PortForwardUpgrade,
) -> (&'static str, &'static str) {
    match upgrade {
        crate::portforward::PortForwardUpgrade::WsChannel {
            echo_protocol: false,
            ..
        } => ("websocket", ""),
        crate::portforward::PortForwardUpgrade::WsChannel {
            base64: true,
            echo_protocol: true,
            ..
        } => ("websocket", "v4.base64.channel.k8s.io"),
        crate::portforward::PortForwardUpgrade::WsChannel {
            base64: false,
            echo_protocol: true,
            ..
        } => ("websocket", "v4.channel.k8s.io"),
        crate::portforward::PortForwardUpgrade::WsSpdyTunnel { .. } => {
            ("websocket", "SPDY/3.1+portforward.k8s.io")
        }
        crate::portforward::PortForwardUpgrade::Spdy => ("SPDY/3.1", "portforward.k8s.io"),
    }
}

/// Optional CRI streaming reverse-proxy hook (runs strictly AFTER authn/authz/
/// method/query/upgrade validation).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_cri_proxy(
    req: Request<Incoming>,
    kind: crate::backend::StreamProxyKind<'_>,
    ws_ports: &[u16],
    backend: &std::sync::Arc<dyn crate::backend::StreamingBackend>,
    shutdown: &watch::Receiver<bool>,
    permit: &mut Option<OwnedSemaphorePermit>,
    conn_permit: &ArcPermit,
) -> (
    CriProxyOutcome,
    Option<(String, String, StatusCode)>,
    Option<BoxFutureTunnel>,
) {
    let raw_url = match backend.stream_proxy_url(kind).await {
        Ok(Some(url)) => url,
        Ok(None) => return (CriProxyOutcome::Passthrough(Box::new(req)), None, None),
        Err(err) => {
            let resp = body::from_backend_error(&err);
            let status = resp.status();
            return (
                CriProxyOutcome::Handled(resp),
                Some((String::new(), String::new(), status)),
                None,
            );
        }
    };
    let validated = match validate_cri_stream_url(&raw_url) {
        Ok(v) => v.with_port_query(ws_ports),
        Err(err) => {
            let resp = body::from_backend_error(&err);
            let status = resp.status();
            return (
                CriProxyOutcome::Handled(resp),
                Some((String::new(), String::new(), status)),
                None,
            );
        }
    };
    match handshake_and_prepare_tunnel(
        req,
        &validated,
        shutdown.clone(),
        permit.take(),
        std::sync::Arc::clone(conn_permit),
    )
    .await
    {
        ProxyHandshake::Upgraded {
            response,
            response_upgrade,
            protocol,
            tunnel,
        } => {
            let status = response.status();
            (
                CriProxyOutcome::Handled(response),
                Some((response_upgrade, protocol, status)),
                Some(tunnel),
            )
        }
        ProxyHandshake::Rejected(resp) => {
            let status = resp.status();
            (
                CriProxyOutcome::Handled(resp),
                Some((String::new(), String::new(), status)),
                None,
            )
        }
    }
}

async fn read_bounded_error(mut body: Incoming) -> String {
    let mut buf = Vec::new();
    let read = async {
        while let Some(frame) =
            core::future::poll_fn(|cx| core::pin::Pin::new(&mut body).poll_frame(cx)).await
        {
            let Ok(frame) = frame else { break };
            if let Ok(data) = frame.into_data() {
                let remaining = MAX_UPSTREAM_ERR_BYTES.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = remaining.min(data.len());
                if let Some(slice) = data.get(..take) {
                    buf.extend_from_slice(slice);
                }
                if buf.len() >= MAX_UPSTREAM_ERR_BYTES {
                    break;
                }
            }
        }
    };
    drop(tokio::time::timeout(Duration::from_secs(2), read).await);
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{AUTHORIZATION, COOKIE, LOCATION, PROXY_AUTHORIZATION, SET_COOKIE};

    #[test]
    fn accepts_valid_loopback_urls() {
        let v4 = validate_cri_stream_url("http://127.0.0.1:41235/exec/tok-123?tty=1").unwrap();
        assert_eq!(v4.dial_addr, "127.0.0.1:41235".parse().unwrap());
        assert_eq!(v4.host_header, "127.0.0.1:41235");
        assert_eq!(v4.path_and_query, "/exec/tok-123?tty=1");

        let lh = validate_cri_stream_url("http://LOCALHOST:9000/attach/abc").unwrap();
        assert_eq!(lh.dial_addr, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(lh.host_header, "127.0.0.1:9000");

        let v6 = validate_cri_stream_url("http://[::1]:10010/portforward/xyz").unwrap();
        assert_eq!(v6.dial_addr, "[::1]:10010".parse().unwrap());
        assert_eq!(v6.host_header, "[::1]:10010");
        assert_eq!(v6.path_and_query, "/portforward/xyz");
    }

    #[test]
    fn rejects_ssrf_and_malformed_urls() {
        let bad = [
            "https://127.0.0.1:41235/exec/tok",
            "file:///etc/passwd",
            "http://169.254.169.254:80/latest/meta-data",
            "http://0.0.0.0:41235/exec/tok",
            "http://127.0.0.2:41235/exec/tok",
            "http://[::ffff:127.0.0.1]:41235/exec/tok",
            "http://127.0.0.1.evil.com:41235/exec/tok",
            "http://127.0.0.1@evil.com:41235/exec/tok",
            "http://user:pass@127.0.0.1:41235/exec/tok",
            "http://127.0.0.1:0/exec/tok",
            "http://127.0.0.1/exec/tok",
            "http://127.0.0.1:+80/exec/tok",
            "http://127.0.0.1:41235",
            "http://127.0.0.1:41235/exec/tok#frag",
            "http://127.0.0.1:41235/exec/tok\r\nX-Injected: 1",
            "http://127.0.0.1:41235/exec\\tok",
            "http://127.0.0.1:41235/exec tok",
        ];
        for url in bad {
            assert!(
                validate_cri_stream_url(url).is_err(),
                "expected rejection for {url:?}"
            );
        }
        let oversized = format!(
            "http://127.0.0.1:41235/{}",
            "a".repeat(MAX_STREAM_URL_BYTES)
        );
        assert!(validate_cri_stream_url(&oversized).is_err());
    }

    #[test]
    fn sanitizes_request_and_response_headers() {
        let url = validate_cri_stream_url("http://127.0.0.1:41235/exec/tok").unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(UPGRADE, HeaderValue::from_static("websocket"));
        hdrs.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        hdrs.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        hdrs.insert("sec-websocket-version", HeaderValue::from_static("13"));
        hdrs.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        hdrs.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        hdrs.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic secret"),
        );
        hdrs.insert(COOKIE, HeaderValue::from_static("session=secret"));
        hdrs.insert(HOST, HeaderValue::from_static("evil.example:10250"));
        hdrs.insert("x-remote-user", HeaderValue::from_static("system:masters"));
        hdrs.insert("x-rustkube-pod-uid", HeaderValue::from_static("uid-1"));

        let req = build_upstream_request(&Method::GET, &hdrs, &url).unwrap();
        assert_eq!(req.headers().get(HOST).unwrap(), "127.0.0.1:41235");
        assert_eq!(req.headers().get(UPGRADE).unwrap(), "websocket");
        assert_eq!(
            req.headers().get("sec-websocket-protocol").unwrap(),
            "v5.channel.k8s.io"
        );
        assert!(req.headers().get(AUTHORIZATION).is_none());
        assert!(req.headers().get(PROXY_AUTHORIZATION).is_none());
        assert!(req.headers().get(COOKIE).is_none());
        assert!(req.headers().get("x-remote-user").is_none());
        assert!(req.headers().get("x-rustkube-pod-uid").is_none());

        assert!(!is_allowed_response_header(&LOCATION));
        assert!(!is_allowed_response_header(&SET_COOKIE));
        assert!(!is_allowed_response_header(&AUTHORIZATION));
        assert!(is_allowed_response_header(&UPGRADE));
        assert!(is_allowed_response_header(&CONNECTION));
    }

    #[test]
    fn appends_port_query_once() {
        let url = validate_cri_stream_url("http://127.0.0.1:41235/portforward/tok").unwrap();
        let with_ports = url.with_port_query(&[8080, 8443]);
        assert_eq!(
            with_ports.path_and_query,
            "/portforward/tok?port=8080&port=8443"
        );
        // Does not duplicate when already present.
        assert_eq!(
            with_ports.with_port_query(&[9999]).path_and_query,
            "/portforward/tok?port=8080&port=8443"
        );
    }
}
