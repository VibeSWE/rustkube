//! Shared WebSocket channel upgrade transport over `kctl-client`'s TLS connector.
//!
//! Establishes RFC 6455 upgrades (`v5.channel.k8s.io` preferred) using the
//! kubeconfig TLS/CA/mTLS configuration and auth headers, exposing a
//! reusable-buffer [`WsChannelStream`] for exec, attach, and port-forward.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE, USER_AGENT};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use kctl_client::{HttpsConnector, KubeClient};
use kctl_cmd_core::CmdError;
use kctl_dyndoc::ScratchBuf;
use kctl_kubeconfig::{ExecAuth, ResolvedClientConfig};
use kctl_stream::{
    ChannelId, ResizeEvent, SUBPROTOCOL_V1, SUBPROTOCOL_V4, SUBPROTOCOL_V5, WsDecoder, WsOpcode,
    encode_resize_frame, encode_ws_client_frame, generate_ws_key, verify_ws_accept,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::util::cmd_error;

/// Requested channel subprotocols in upstream client preference order.
pub const CHANNEL_UPGRADE_PROTOCOLS: &[&str] = &[SUBPROTOCOL_V5, SUBPROTOCOL_V4, SUBPROTOCOL_V1];

pub(crate) const USER_AGENT_VALUE: &str = concat!("kctl/", env!("CARGO_PKG_VERSION"));
const MAX_UPGRADE_ERROR_BODY: usize = 64 * 1024;
const READ_CHUNK_SIZE: usize = 8192;

/// Resolved connection settings plus auth headers for raw streaming requests.
pub(crate) struct ResolvedConnection {
    pub(crate) config: ResolvedClientConfig,
    pub(crate) headers: Vec<(String, String)>,
}

/// Description of a raw HTTP request sent through the shared connector.
pub(crate) struct RawHttpRequest<'a> {
    pub(crate) method: Method,
    pub(crate) path_and_query: &'a str,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Option<Vec<u8>>,
}

/// Resolves TLS/auth material from the active client configuration (preserving CLI overrides).
pub(crate) fn resolve_connection(client: &KubeClient) -> Result<ResolvedConnection, CmdError> {
    let mut config = client.resolved_config().clone();
    config.server = normalize_url(client.base_url());
    if config.token.is_none()
        && config.client_certificate_path.is_none()
        && config.client_certificate_data.is_none()
        && config.username.is_none()
    {
        if let Some(exec) = config.exec.clone() {
            let mut auth = ExecAuth::new();
            let cred = auth
                .credential(&exec, None)
                .map_err(|error| cmd_error(format!("kubeconfig error: {}", error.detail())))?;
            if let Some(token) = cred.token {
                config.token = Some(token);
            }
            if let Some(cert) = cred.client_certificate_data {
                config.client_certificate_data = Some(cert);
            }
            if let Some(key) = cred.client_key_data {
                config.client_key_data = Some(key);
            }
        }
    }
    let headers = auth_headers(&config);
    Ok(ResolvedConnection { config, headers })
}

fn normalize_url(value: &str) -> String {
    value.trim().trim_end_matches('/').to_owned()
}

fn auth_headers(config: &ResolvedClientConfig) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if let Some(token) = config.token.as_ref().filter(|token| !token.is_empty()) {
        headers.push((
            "authorization".to_owned(),
            format!("Bearer {}", token.expose_secret()),
        ));
    } else if let (Some(username), Some(password)) = (config.username.as_deref(), &config.password)
    {
        if !username.is_empty() && !password.is_empty() {
            let credentials = format!("{username}:{}", password.expose_secret());
            let encoded = kctl_kubeconfig::encode_base64(credentials.as_bytes());
            headers.push(("authorization".to_owned(), format!("Basic {encoded}")));
        }
    }
    if let Some(user) = config
        .impersonate
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        headers.push(("impersonate-user".to_owned(), user.to_owned()));
    }
    if let Some(uid) = config
        .impersonate_uid
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        headers.push(("impersonate-uid".to_owned(), uid.to_owned()));
    }
    for group in &config.impersonate_groups {
        if !group.is_empty() {
            headers.push(("impersonate-group".to_owned(), group.clone()));
        }
    }
    headers
}

pub(crate) fn build_http1_client(
    config: &ResolvedClientConfig,
    connect_timeout: Duration,
) -> Result<LegacyClient<HttpsConnector, Full<Bytes>>, CmdError> {
    let connector = HttpsConnector::from_config_http1(config, connect_timeout)?;
    Ok(LegacyClient::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .timer(TokioTimer::new())
        .build::<_, Full<Bytes>>(connector))
}

pub(crate) fn build_uri(client: &KubeClient, path_and_query: &str) -> Result<Uri, CmdError> {
    let combined = format!("{}{}", client.base_url(), path_and_query);
    combined
        .parse()
        .map_err(|_error| cmd_error("request URL is malformed"))
}

pub(crate) fn apply_headers(
    mut builder: http::request::Builder,
    headers: &[(String, String)],
) -> Result<http::request::Builder, CmdError> {
    for (name, value) in headers {
        let header_name = http::HeaderName::try_from(name.as_str())
            .map_err(|_error| cmd_error(format!("invalid request header name `{name}`")))?;
        let header_value = http::HeaderValue::from_str(value)
            .map_err(|_error| cmd_error(format!("invalid request header value for `{name}`")))?;
        builder = builder.header(header_name, header_value);
    }
    Ok(builder)
}

/// Collects a bounded response body from a hyper incoming body stream.
pub(crate) async fn collect_body_limited(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, CmdError> {
    let mut output = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|error| cmd_error(format!("response body read failed: {error}")))?;
        if let Ok(data) = frame.into_data() {
            let next_len = output.len().saturating_add(data.len());
            if next_len > max_bytes {
                return Err(cmd_error(format!(
                    "response body exceeds configured limit of {max_bytes} bytes"
                )));
            }
            output.extend_from_slice(&data);
        }
    }
    Ok(output)
}

/// Sends a raw HTTP request over the kubeconfig-authenticated connector.
pub(crate) async fn send_raw_http(
    client: &KubeClient,
    request: RawHttpRequest<'_>,
) -> Result<Response<Incoming>, CmdError> {
    let connection = resolve_connection(client)?;
    let http = build_http1_client(&connection.config, client.options().connect_timeout)?;
    let uri = build_uri(client, request.path_and_query)?;
    let mut builder = Request::builder()
        .method(request.method)
        .uri(uri)
        .header(USER_AGENT, USER_AGENT_VALUE);
    builder = apply_headers(builder, &connection.headers)?;
    builder = apply_headers(builder, &request.headers)?;
    let body = request.body.map_or_else(Bytes::new, Bytes::from);
    let built = builder
        .body(Full::new(body))
        .map_err(|_error| cmd_error("failed to build HTTP request"))?;
    let timeout = client.options().request_timeout;
    match tokio::time::timeout(timeout, http.request(built)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => Err(cmd_error(format!("HTTP request failed: {error}"))),
        Err(_) => Err(cmd_error(format!(
            "HTTP request timed out after {timeout:?}"
        ))),
    }
}

/// Structured failure from a WebSocket upgrade attempt, preserving the HTTP
/// status so callers can decide whether to fall back to SPDY/3.1.
pub(crate) struct UpgradeAttemptError {
    pub(crate) status: Option<StatusCode>,
    pub(crate) detail: String,
}

impl UpgradeAttemptError {
    /// Returns `true` when the server rejected the WebSocket upgrade in a way
    /// that indicates a legacy SPDY/3.1 endpoint should be tried.
    pub(crate) fn should_fallback_to_spdy(&self) -> bool {
        match self.status {
            Some(status) => matches!(status.as_u16(), 200 | 400 | 406 | 426 | 501),
            None => false,
        }
    }
}

const _: () = assert!(core::mem::size_of::<UpgradeAttemptError>() <= 40);

fn upgrade_attempt_error(
    status: Option<StatusCode>,
    detail: impl Into<String>,
) -> UpgradeAttemptError {
    UpgradeAttemptError {
        status,
        detail: detail.into(),
    }
}

/// Attempts an HTTP/1.1 WebSocket upgrade and returns structured status
/// information on failure for fallback decisions.
pub(crate) async fn try_upgrade_websocket(
    client: &KubeClient,
    path_and_query: &str,
    protocols: &[&str],
) -> Result<WsChannelStream, UpgradeAttemptError> {
    let connection = resolve_connection(client)
        .map_err(|error| upgrade_attempt_error(None, error.detail().to_owned()))?;
    let http = build_http1_client(&connection.config, client.options().connect_timeout)
        .map_err(|error| upgrade_attempt_error(None, error.detail().to_owned()))?;
    let uri = build_uri(client, path_and_query)
        .map_err(|error| upgrade_attempt_error(None, error.detail().to_owned()))?;
    let key = generate_ws_key();
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", key.as_str())
        .header(USER_AGENT, USER_AGENT_VALUE);
    if !protocols.is_empty() {
        let joined = protocols.join(", ");
        builder = builder.header("sec-websocket-protocol", joined);
    }
    builder = apply_headers(builder, &connection.headers)
        .map_err(|error| upgrade_attempt_error(None, error.detail().to_owned()))?;
    let request = builder.body(Full::new(Bytes::new())).map_err(|_error| {
        upgrade_attempt_error(None, "failed to build WebSocket upgrade request")
    })?;
    let timeout = client.options().request_timeout;
    let response = match tokio::time::timeout(timeout, http.request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            return Err(upgrade_attempt_error(
                None,
                format!("WebSocket upgrade request failed: {error}"),
            ));
        }
        Err(_) => {
            return Err(upgrade_attempt_error(
                None,
                format!("WebSocket upgrade timed out after {timeout:?}"),
            ));
        }
    };
    let status = response.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let body = collect_body_limited(response.into_body(), MAX_UPGRADE_ERROR_BODY)
            .await
            .map_err(|error| upgrade_attempt_error(Some(status), error.detail().to_owned()))?;
        let detail = kctl_wire::Status::from_json(&body)
            .ok()
            .map(|parsed| parsed.message)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| format!("WebSocket upgrade failed with HTTP {}", status.as_u16()));
        return Err(upgrade_attempt_error(Some(status), detail));
    }
    let accept = response
        .headers()
        .get("sec-websocket-accept")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !verify_ws_accept(&key, accept) {
        return Err(upgrade_attempt_error(
            Some(status),
            "WebSocket handshake failed: Sec-WebSocket-Accept mismatch",
        ));
    }
    let negotiated = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let upgraded = hyper::upgrade::on(response).await.map_err(|error| {
        upgrade_attempt_error(Some(status), format!("WebSocket upgrade failed: {error}"))
    })?;
    Ok(WsChannelStream::new(TokioIo::new(upgraded), negotiated))
}

/// Upgrades an HTTP/1.1 connection to a Kubernetes WebSocket channel stream.
///
/// # Errors
/// Returns a command error when configuration resolution, the TCP/TLS
/// connection, the HTTP upgrade, or `Sec-WebSocket-Accept` verification fails.
pub async fn upgrade_websocket(
    client: &KubeClient,
    path_and_query: &str,
    protocols: &[&str],
) -> Result<WsChannelStream, CmdError> {
    try_upgrade_websocket(client, path_and_query, protocols)
        .await
        .map_err(|error| cmd_error(error.detail))
}

enum DecodedFrame {
    Continue,
    NeedMore,
    Message,
    Ping(Vec<u8>),
    Close,
}

/// Multiplexed Kubernetes WebSocket channel stream with reusable buffers.
pub struct WsChannelStream {
    io: TokioIo<Upgraded>,
    decoder: WsDecoder,
    protocol: Option<String>,
    message: ScratchBuf,
    control: ScratchBuf,
    read_buf: Vec<u8>,
    write_buf: ScratchBuf,
    fragment_active: bool,
    mask_counter: u64,
    mask_seed: u64,
}

impl WsChannelStream {
    fn new(io: TokioIo<Upgraded>, protocol: Option<String>) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let mask_seed = u64::try_from(nanos).unwrap_or(u64::MAX);
        Self {
            io,
            decoder: WsDecoder::new(),
            protocol,
            message: ScratchBuf::with_capacity(256),
            control: ScratchBuf::with_capacity(16),
            read_buf: vec![0u8; READ_CHUNK_SIZE],
            write_buf: ScratchBuf::with_capacity(READ_CHUNK_SIZE),
            fragment_active: false,
            mask_counter: 0,
            mask_seed,
        }
    }

    /// Returns the server-selected WebSocket subprotocol, when advertised.
    #[must_use]
    pub fn negotiated_protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    fn next_mask(&mut self) -> [u8; 4] {
        self.mask_counter = self.mask_counter.wrapping_add(1);
        let mixed = self
            .mask_seed
            .wrapping_add(self.mask_counter.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let high = u32::try_from(mixed >> 32).unwrap_or(0);
        let low = u32::try_from(mixed & 0xFFFF_FFFF).unwrap_or(0);
        let [a, b, c, d] = high.to_le_bytes();
        let [e, f, g, h] = low.to_le_bytes();
        [a ^ e, b ^ f, c ^ g, d ^ h]
    }

    async fn write_message(
        &mut self,
        channel: Option<ChannelId>,
        payload: &[u8],
    ) -> Result<(), CmdError> {
        self.write_buf.reset();
        let mask = self.next_mask();
        encode_ws_client_frame(
            WsOpcode::Binary,
            true,
            mask,
            channel,
            payload,
            &mut self.write_buf,
        );
        let Self { io, write_buf, .. } = self;
        io.write_all(write_buf.as_slice())
            .await
            .map_err(|error| cmd_error(format!("WebSocket write failed: {error}")))?;
        io.flush()
            .await
            .map_err(|error| cmd_error(format!("WebSocket flush failed: {error}")))?;
        Ok(())
    }

    async fn write_control(&mut self, opcode: WsOpcode, payload: &[u8]) -> Result<(), CmdError> {
        self.write_buf.reset();
        let mask = self.next_mask();
        encode_ws_client_frame(opcode, true, mask, None, payload, &mut self.write_buf);
        let Self { io, write_buf, .. } = self;
        io.write_all(write_buf.as_slice())
            .await
            .map_err(|error| cmd_error(format!("WebSocket control write failed: {error}")))?;
        io.flush()
            .await
            .map_err(|error| cmd_error(format!("WebSocket control flush failed: {error}")))?;
        Ok(())
    }

    /// Sends a Kubernetes channel frame carrying `payload`.
    ///
    /// # Errors
    /// Returns a command error when the WebSocket write fails.
    pub async fn send_channel(
        &mut self,
        channel: ChannelId,
        payload: &[u8],
    ) -> Result<(), CmdError> {
        self.write_message(Some(channel), payload).await
    }

    /// Sends a raw binary WebSocket message (already carrying a channel byte).
    ///
    /// # Errors
    /// Returns a command error when the WebSocket write fails.
    pub async fn send_raw(&mut self, payload: &[u8]) -> Result<(), CmdError> {
        self.write_message(None, payload).await
    }

    /// Sends a terminal resize event on [`ChannelId::Resize`].
    ///
    /// # Errors
    /// Returns a command error when the WebSocket write fails.
    pub async fn send_resize(&mut self, event: ResizeEvent) -> Result<(), CmdError> {
        let mut frame = ScratchBuf::with_capacity(48);
        encode_resize_frame(event, &mut frame);
        self.send_raw(frame.as_slice()).await
    }

    /// Receives the next Kubernetes channel message into a reusable buffer.
    ///
    /// Returns `Ok(None)` on a clean WebSocket close or EOF without a partial
    /// frame. The payload excludes the leading channel byte.
    ///
    /// # Errors
    /// Returns a command error for malformed frames, invalid channel bytes, or
    /// transport failures.
    pub async fn recv_into(&mut self, out: &mut ScratchBuf) -> Result<Option<ChannelId>, CmdError> {
        loop {
            loop {
                let action = self.decode_one()?;
                match action {
                    DecodedFrame::Continue => continue,
                    DecodedFrame::NeedMore => break,
                    DecodedFrame::Ping(payload) => {
                        self.write_control(WsOpcode::Pong, &payload).await?;
                    }
                    DecodedFrame::Close => return Ok(None),
                    DecodedFrame::Message => {
                        let bytes = self.message.as_slice();
                        let Some(&first) = bytes.first() else {
                            self.message.reset();
                            return Err(cmd_error("empty Kubernetes channel message"));
                        };
                        let channel = ChannelId::from_u8(first)
                            .map_err(|error| cmd_error(format!("stream decode failed: {error}")))?;
                        let payload = bytes.get(1..).unwrap_or(&[]);
                        out.reset();
                        out.push_bytes(payload);
                        self.message.reset();
                        return Ok(Some(channel));
                    }
                }
            }
            let read = {
                let Self { io, read_buf, .. } = self;
                io.read(read_buf)
                    .await
                    .map_err(|error| cmd_error(format!("WebSocket read failed: {error}")))?
            };
            if read == 0 {
                let pending = self.decoder.buffered_len() > 0
                    || self.fragment_active
                    || !self.message.is_empty();
                if pending {
                    return Err(cmd_error("WebSocket stream ended mid-frame"));
                }
                return Ok(None);
            }
            let Self {
                decoder, read_buf, ..
            } = self;
            let chunk = read_buf.get(..read).unwrap_or(&[]);
            decoder
                .feed(chunk)
                .map_err(|error| cmd_error(format!("stream decode failed: {error}")))?;
        }
    }

    fn decode_one(&mut self) -> Result<DecodedFrame, CmdError> {
        let Self {
            decoder,
            message,
            control,
            fragment_active,
            ..
        } = self;
        let Some(frame) = decoder
            .next_frame()
            .map_err(|error| cmd_error(format!("stream decode failed: {error}")))?
        else {
            return Ok(DecodedFrame::NeedMore);
        };
        match frame.opcode {
            WsOpcode::Ping => {
                control.reset();
                control.push_bytes(frame.payload);
                Ok(DecodedFrame::Ping(control.as_slice().to_vec()))
            }
            WsOpcode::Pong => Ok(DecodedFrame::Continue),
            WsOpcode::Close => Ok(DecodedFrame::Close),
            WsOpcode::Binary | WsOpcode::Text => {
                message.reset();
                message.push_bytes(frame.payload);
                *fragment_active = !frame.fin;
                if frame.fin {
                    Ok(DecodedFrame::Message)
                } else {
                    Ok(DecodedFrame::Continue)
                }
            }
            WsOpcode::Continuation => {
                if !*fragment_active {
                    return Err(cmd_error("unexpected WebSocket continuation frame"));
                }
                message.push_bytes(frame.payload);
                if frame.fin {
                    *fragment_active = false;
                    Ok(DecodedFrame::Message)
                } else {
                    Ok(DecodedFrame::Continue)
                }
            }
        }
    }
}

impl std::fmt::Debug for WsChannelStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WsChannelStream")
            .field("protocol", &self.protocol)
            .field("buffered", &self.decoder.buffered_len())
            .finish()
    }
}
