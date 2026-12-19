//! SPDY/3.1 channel upgrade transport fallback for exec, attach, and port-forward.
//!
//! Establishes an HTTP/1.1 `Upgrade: SPDY/3.1` connection over the same
//! kubeconfig-aware TLS/plain connector and auth headers used by
//! [`crate::ws_transport`], then multiplexes named Kubernetes streams with the
//! zero-alloc SPDY/3.1 codecs from `kctl-stream`.

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE, USER_AGENT};
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use kctl_client::KubeClient;
use kctl_cmd_core::CmdError;
use kctl_dyndoc::ScratchBuf;
use kctl_stream::{
    ChannelId, MAX_SPDY_PAYLOAD_LEN, SUBPROTOCOL_SPDY_3_1, SUBPROTOCOL_V4, SpdyControlType,
    SpdyDecoder, SpdyFrameRef, SpdyHeaderEncoder, encode_resize_frame, encode_spdy_ping,
    try_encode_spdy_data_frame, try_encode_spdy_window_update,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::util::cmd_error;
use crate::ws_transport::{
    USER_AGENT_VALUE, WsChannelStream, apply_headers, build_http1_client, build_uri,
    collect_body_limited, resolve_connection,
};

/// `X-Stream-Protocol-Version` value requested for exec/attach over SPDY.
pub const SPDY_CHANNEL_PROTOCOL: &str = SUBPROTOCOL_V4;
/// `X-Stream-Protocol-Version` value requested for port-forward over SPDY.
pub const SPDY_PORT_FORWARD_PROTOCOL: &str = "portforward.k8s.io";
/// HTTP upgrade token for SPDY/3.1.
pub const SPDY_UPGRADE_TOKEN: &str = SUBPROTOCOL_SPDY_3_1;

const MAX_SPDY_UPGRADE_ERROR_BODY: usize = 64 * 1024;
const READ_CHUNK_SIZE: usize = 8192;

/// Fixed client-initiated odd stream identifiers for exec/attach sub-streams.
const EXEC_ERROR_STREAM_ID: u32 = 1;
const EXEC_STDIN_STREAM_ID: u32 = 3;
const EXEC_STDOUT_STREAM_ID: u32 = 5;
const EXEC_STDERR_STREAM_ID: u32 = 7;
const EXEC_RESIZE_STREAM_ID: u32 = 9;

/// Fixed client-initiated odd stream identifiers for port-forward sub-streams.
const PORT_FORWARD_ERROR_STREAM_ID: u32 = 1;
const PORT_FORWARD_DATA_STREAM_ID: u32 = 3;

enum SpdyAction {
    NeedMore,
    Data {
        stream_id: u32,
        fin: bool,
        len: usize,
    },
    Ping(u32),
    Reset {
        stream_id: u32,
    },
    GoAway,
    Ignore,
}

/// Multiplexed Kubernetes SPDY/3.1 stream with reusable buffers.
pub struct SpdyChannelStream {
    io: TokioIo<Upgraded>,
    decoder: SpdyDecoder,
    header_encoder: SpdyHeaderEncoder,
    protocol: Option<String>,
    inbound: Vec<(u32, ChannelId)>,
    outbound: Vec<(ChannelId, u32)>,
    payload: ScratchBuf,
    write_buf: ScratchBuf,
    read_buf: Vec<u8>,
    port_forward: bool,
    terminal_finished: bool,
}

impl SpdyChannelStream {
    fn new(io: TokioIo<Upgraded>, protocol: Option<String>) -> Self {
        Self {
            io,
            decoder: SpdyDecoder::new(),
            header_encoder: SpdyHeaderEncoder::new(),
            protocol,
            inbound: Vec::new(),
            outbound: Vec::new(),
            payload: ScratchBuf::with_capacity(READ_CHUNK_SIZE),
            write_buf: ScratchBuf::with_capacity(READ_CHUNK_SIZE),
            read_buf: vec![0u8; READ_CHUNK_SIZE],
            port_forward: false,
            terminal_finished: false,
        }
    }

    /// Returns the server-selected SPDY stream protocol, when advertised.
    #[must_use]
    pub fn negotiated_protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    fn add_stream(
        &mut self,
        stream_id: u32,
        stream_type: &str,
        port: u16,
        request_id: u32,
        channel: ChannelId,
        outbound: bool,
    ) {
        self.header_encoder.encode_syn_stream(
            stream_id,
            0,
            stream_type,
            port,
            request_id,
            &mut self.write_buf,
        );
        self.inbound.push((stream_id, channel));
        if outbound {
            self.outbound.push((channel, stream_id));
        }
    }

    fn channel_for(&self, stream_id: u32) -> Option<ChannelId> {
        self.inbound
            .iter()
            .find(|(id, _)| *id == stream_id)
            .map(|(_, channel)| *channel)
    }

    fn stream_for(&self, channel: ChannelId) -> Option<u32> {
        self.outbound
            .iter()
            .find(|(mapped, _)| *mapped == channel)
            .map(|(_, stream_id)| *stream_id)
    }

    async fn flush_write(&mut self) -> Result<(), CmdError> {
        {
            let Self { io, write_buf, .. } = self;
            if !write_buf.is_empty() {
                io.write_all(write_buf.as_slice())
                    .await
                    .map_err(|error| cmd_error(format!("SPDY write failed: {error}")))?;
                io.flush()
                    .await
                    .map_err(|error| cmd_error(format!("SPDY flush failed: {error}")))?;
            }
        }
        self.write_buf.reset();
        Ok(())
    }

    /// Sends channel payload bytes on the stream mapped to `channel`.
    ///
    /// # Errors
    /// Returns a command error when the channel is not open for writing or the
    /// SPDY write fails.
    pub async fn send_channel(
        &mut self,
        channel: ChannelId,
        payload: &[u8],
    ) -> Result<(), CmdError> {
        if channel == ChannelId::Close {
            return Ok(());
        }
        let Some(stream_id) = self.stream_for(channel) else {
            return Err(cmd_error(format!(
                "SPDY channel {channel:?} is not open for writing"
            )));
        };
        if payload.is_empty() {
            self.write_buf.reset();
            try_encode_spdy_data_frame(stream_id, false, &[], &mut self.write_buf)
                .map_err(|error| cmd_error(format!("SPDY encode failed: {error}")))?;
            return self.flush_write().await;
        }
        for chunk in payload.chunks(MAX_SPDY_PAYLOAD_LEN) {
            self.write_buf.reset();
            try_encode_spdy_data_frame(stream_id, false, chunk, &mut self.write_buf)
                .map_err(|error| cmd_error(format!("SPDY encode failed: {error}")))?;
            self.flush_write().await?;
        }
        Ok(())
    }

    /// Sends an empty DATA frame with `FIN` set on the stream mapped to `channel`.
    ///
    /// # Errors
    /// Returns a command error when the SPDY write fails.
    pub async fn send_fin(&mut self, channel: ChannelId) -> Result<(), CmdError> {
        let Some(stream_id) = self.stream_for(channel) else {
            return Ok(());
        };
        self.write_buf.reset();
        try_encode_spdy_data_frame(stream_id, true, &[], &mut self.write_buf)
            .map_err(|error| cmd_error(format!("SPDY encode failed: {error}")))?;
        self.flush_write().await
    }

    /// Sends a terminal resize event on the SPDY resize stream.
    ///
    /// # Errors
    /// Returns a command error when the SPDY write fails.
    pub async fn send_resize(&mut self, event: kctl_stream::ResizeEvent) -> Result<(), CmdError> {
        let Some(stream_id) = self.stream_for(ChannelId::Resize) else {
            return Ok(());
        };
        let mut frame = ScratchBuf::with_capacity(48);
        encode_resize_frame(event, &mut frame);
        let payload = frame.as_slice().get(1..).unwrap_or(&[]);
        self.write_buf.reset();
        try_encode_spdy_data_frame(stream_id, false, payload, &mut self.write_buf)
            .map_err(|error| cmd_error(format!("SPDY encode failed: {error}")))?;
        self.flush_write().await
    }

    /// Receives the next DATA frame payload mapped to its Kubernetes channel.
    ///
    /// Replies to `PING` controls, emits `WINDOW_UPDATE` credits for consumed
    /// stream data, and returns `Ok(None)` on graceful EOF or `GOAWAY`.
    ///
    /// # Errors
    /// Returns a command error for malformed frames or transport failures.
    pub async fn recv_into(&mut self, out: &mut ScratchBuf) -> Result<Option<ChannelId>, CmdError> {
        loop {
            if self.terminal_finished {
                return Ok(None);
            }
            let action = {
                let frame = self
                    .decoder
                    .next_frame()
                    .map_err(|error| cmd_error(format!("stream decode failed: {error}")))?;
                match frame {
                    None => SpdyAction::NeedMore,
                    Some(SpdyFrameRef::Data {
                        stream_id,
                        fin,
                        payload,
                    }) => {
                        let len = payload.len();
                        self.payload.reset();
                        self.payload.push_bytes(payload);
                        SpdyAction::Data {
                            stream_id,
                            fin,
                            len,
                        }
                    }
                    Some(SpdyFrameRef::Control {
                        control_type,
                        payload,
                        ..
                    }) => match control_type {
                        SpdyControlType::Ping => {
                            SpdyAction::Ping(read_be_u32(payload).unwrap_or(0))
                        }
                        SpdyControlType::RstStream => SpdyAction::Reset {
                            stream_id: read_be_u32(payload).unwrap_or(0),
                        },
                        SpdyControlType::GoAway => SpdyAction::GoAway,
                        _ => SpdyAction::Ignore,
                    },
                }
            };
            match action {
                SpdyAction::NeedMore => {
                    let read = {
                        let Self { io, read_buf, .. } = self;
                        io.read(read_buf)
                            .await
                            .map_err(|error| cmd_error(format!("SPDY read failed: {error}")))?
                    };
                    if read == 0 {
                        if self.decoder.buffered_len() > 0 {
                            return Err(cmd_error("SPDY stream ended mid-frame"));
                        }
                        return Ok(None);
                    }
                    let chunk = self.read_buf.get(..read).unwrap_or(&[]);
                    self.decoder
                        .feed(chunk)
                        .map_err(|error| cmd_error(format!("stream decode failed: {error}")))?;
                }
                SpdyAction::Data {
                    stream_id,
                    fin,
                    len,
                } => {
                    let Some(channel) = self.channel_for(stream_id) else {
                        continue;
                    };
                    let terminal = channel == ChannelId::Error
                        || (self.port_forward && channel == ChannelId::Stdout);
                    if len == 0 {
                        if terminal && fin {
                            return Ok(None);
                        }
                        continue;
                    }
                    if terminal && fin {
                        self.terminal_finished = true;
                    }
                    let delta = u32::try_from(len).unwrap_or(u32::MAX) & 0x7FFF_FFFF;
                    if delta > 0 {
                        self.write_buf.reset();
                        try_encode_spdy_window_update(stream_id, delta, &mut self.write_buf)
                            .map_err(|error| cmd_error(format!("SPDY encode failed: {error}")))?;
                        self.flush_write().await?;
                    }
                    out.reset();
                    out.push_bytes(self.payload.as_slice());
                    self.payload.reset();
                    return Ok(Some(channel));
                }
                SpdyAction::Ping(ping_id) => {
                    self.write_buf.reset();
                    encode_spdy_ping(ping_id, &mut self.write_buf);
                    self.flush_write().await?;
                }
                SpdyAction::Reset { stream_id } => {
                    if let Some(channel) = self.channel_for(stream_id) {
                        if matches!(
                            channel,
                            ChannelId::Error | ChannelId::Stdout | ChannelId::Stderr
                        ) {
                            out.reset();
                            return Ok(Some(ChannelId::Error));
                        }
                    }
                }
                SpdyAction::GoAway => return Ok(None),
                SpdyAction::Ignore => {}
            }
        }
    }
}

impl std::fmt::Debug for SpdyChannelStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SpdyChannelStream")
            .field("protocol", &self.protocol)
            .field("buffered", &self.decoder.buffered_len())
            .finish()
    }
}

fn read_be_u32(bytes: &[u8]) -> Option<u32> {
    let chunk = bytes.get(..4)?;
    let mut iter = chunk.iter().copied();
    Some(u32::from_be_bytes([
        iter.next()?,
        iter.next()?,
        iter.next()?,
        iter.next()?,
    ]))
}

async fn upgrade_spdy_connection(
    client: &KubeClient,
    path_and_query: &str,
    protocols: &[&str],
) -> Result<(TokioIo<Upgraded>, Option<String>), CmdError> {
    let connection = resolve_connection(client)?;
    let http = build_http1_client(&connection.config, client.options().connect_timeout)?;
    let uri = build_uri(client, path_and_query)?;
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, SPDY_UPGRADE_TOKEN)
        .header(USER_AGENT, USER_AGENT_VALUE);
    for protocol in protocols {
        builder = builder.header("x-stream-protocol-version", *protocol);
    }
    builder = apply_headers(builder, &connection.headers)?;
    let request = builder
        .body(Full::new(Bytes::new()))
        .map_err(|_error| cmd_error("failed to build SPDY upgrade request"))?;
    let timeout = client.options().request_timeout;
    let response = match tokio::time::timeout(timeout, http.request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            return Err(cmd_error(format!("SPDY upgrade request failed: {error}")));
        }
        Err(_) => {
            return Err(cmd_error(format!(
                "SPDY upgrade timed out after {timeout:?}"
            )));
        }
    };
    let status = response.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let body = collect_body_limited(response.into_body(), MAX_SPDY_UPGRADE_ERROR_BODY).await?;
        let detail = kctl_wire::Status::from_json(&body)
            .ok()
            .map(|parsed| parsed.message)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| format!("SPDY upgrade failed with HTTP {}", status.as_u16()));
        return Err(cmd_error(detail));
    }
    let upgrade = response
        .headers()
        .get(UPGRADE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case(SPDY_UPGRADE_TOKEN) {
        return Err(cmd_error(format!(
            "SPDY upgrade failed: unexpected Upgrade header `{upgrade}`"
        )));
    }
    let negotiated = response
        .headers()
        .get("x-stream-protocol-version")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(|error| cmd_error(format!("SPDY upgrade failed: {error}")))?;
    Ok((TokioIo::new(upgraded), negotiated))
}

/// Opens a SPDY/3.1 exec/attach connection and its named sub-streams.
///
/// Opens `error` (stream 1) unconditionally, plus `stdin` (3), `stdout` (5),
/// `stderr` (7, skipped when `tty` is `true` because stderr merges into the
/// PTY), and `resize` (9) when requested.
///
/// # Errors
/// Returns a command error when the SPDY upgrade or initial stream setup fails.
pub async fn open_spdy_exec_stream(
    client: &KubeClient,
    path_and_query: &str,
    stdin: bool,
    stdout: bool,
    stderr: bool,
    tty: bool,
) -> Result<SpdyChannelStream, CmdError> {
    let (io, protocol) =
        upgrade_spdy_connection(client, path_and_query, &[SPDY_CHANNEL_PROTOCOL]).await?;
    let mut stream = SpdyChannelStream::new(io, protocol);
    stream.add_stream(EXEC_ERROR_STREAM_ID, "error", 0, 0, ChannelId::Error, false);
    if stdin {
        stream.add_stream(EXEC_STDIN_STREAM_ID, "stdin", 0, 0, ChannelId::Stdin, true);
    }
    if stdout {
        stream.add_stream(
            EXEC_STDOUT_STREAM_ID,
            "stdout",
            0,
            0,
            ChannelId::Stdout,
            false,
        );
    }
    if stderr && !tty {
        stream.add_stream(
            EXEC_STDERR_STREAM_ID,
            "stderr",
            0,
            0,
            ChannelId::Stderr,
            false,
        );
    }
    if tty {
        stream.add_stream(
            EXEC_RESIZE_STREAM_ID,
            "resize",
            0,
            0,
            ChannelId::Resize,
            true,
        );
    }
    stream.flush_write().await?;
    Ok(stream)
}

/// Opens a SPDY/3.1 port-forward connection with an `error`/`data` stream pair.
///
/// Both sub-streams carry the remote `port` and `requestID` headers.
///
/// # Errors
/// Returns a command error when the SPDY upgrade or initial stream setup fails.
pub async fn open_spdy_port_forward_stream(
    client: &KubeClient,
    path_and_query: &str,
    remote_port: u16,
) -> Result<SpdyChannelStream, CmdError> {
    let (io, protocol) =
        upgrade_spdy_connection(client, path_and_query, &[SPDY_PORT_FORWARD_PROTOCOL]).await?;
    let mut stream = SpdyChannelStream::new(io, protocol);
    stream.port_forward = true;
    stream.add_stream(
        PORT_FORWARD_ERROR_STREAM_ID,
        "error",
        remote_port,
        0,
        ChannelId::Error,
        false,
    );
    stream.add_stream(
        PORT_FORWARD_DATA_STREAM_ID,
        "data",
        remote_port,
        0,
        ChannelId::Stdout,
        false,
    );
    stream
        .outbound
        .push((ChannelId::Stdin, PORT_FORWARD_DATA_STREAM_ID));
    stream.flush_write().await?;
    Ok(stream)
}

/// Transport-agnostic Kubernetes channel stream (WebSocket or SPDY/3.1).
pub enum ChannelStream {
    /// Modern WebSocket channel transport.
    WebSocket(WsChannelStream),
    /// Legacy SPDY/3.1 multiplexed stream transport.
    Spdy(SpdyChannelStream),
}

const _: () = assert!(core::mem::size_of::<ChannelStream>() <= 1024);

impl ChannelStream {
    /// Returns the server-selected stream protocol, when advertised.
    #[must_use]
    pub fn negotiated_protocol(&self) -> Option<&str> {
        match self {
            Self::WebSocket(stream) => stream.negotiated_protocol(),
            Self::Spdy(stream) => stream.negotiated_protocol(),
        }
    }

    /// Returns `true` when this stream uses the SPDY/3.1 transport.
    #[must_use]
    pub const fn is_spdy(&self) -> bool {
        matches!(self, Self::Spdy(_))
    }

    /// Sends a Kubernetes channel frame carrying `payload`.
    ///
    /// # Errors
    /// Returns a command error when the underlying transport write fails.
    pub async fn send_channel(
        &mut self,
        channel: ChannelId,
        payload: &[u8],
    ) -> Result<(), CmdError> {
        match self {
            Self::WebSocket(stream) => stream.send_channel(channel, payload).await,
            Self::Spdy(stream) => stream.send_channel(channel, payload).await,
        }
    }

    /// Sends an end-of-stream marker on a channel (SPDY `FIN`; no-op for WebSocket).
    ///
    /// # Errors
    /// Returns a command error when the underlying transport write fails.
    pub async fn send_fin(&mut self, channel: ChannelId) -> Result<(), CmdError> {
        match self {
            Self::WebSocket(_) => Ok(()),
            Self::Spdy(stream) => stream.send_fin(channel).await,
        }
    }

    /// Sends a terminal resize event on the resize channel/stream.
    ///
    /// # Errors
    /// Returns a command error when the underlying transport write fails.
    pub async fn send_resize(&mut self, event: kctl_stream::ResizeEvent) -> Result<(), CmdError> {
        match self {
            Self::WebSocket(stream) => stream.send_resize(event).await,
            Self::Spdy(stream) => stream.send_resize(event).await,
        }
    }

    /// Receives the next Kubernetes channel payload into a reusable buffer.
    ///
    /// # Errors
    /// Returns a command error for malformed frames or transport failures.
    pub async fn recv_into(&mut self, out: &mut ScratchBuf) -> Result<Option<ChannelId>, CmdError> {
        match self {
            Self::WebSocket(stream) => stream.recv_into(out).await,
            Self::Spdy(stream) => stream.recv_into(out).await,
        }
    }
}

impl std::fmt::Debug for ChannelStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WebSocket(stream) => formatter.debug_tuple("WebSocket").field(stream).finish(),
            Self::Spdy(stream) => formatter.debug_tuple("Spdy").field(stream).finish(),
        }
    }
}
