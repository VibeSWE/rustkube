//! Kubernetes WebSocket channel protocols on top of [`WsCodec`].
//!
//! * [`ExecCodec`]: `v1`–`v5.channel.k8s.io` exec/attach — one leading channel byte per
//!   binary message; resize JSON on channel 4 (v3+); `Status` on channel 3 (JSON v4+,
//!   plain text before); v5 `[255, ch]` CLOSE (KEP-4006).
//! * [`serve_exec`]: pumps a WebSocket transport ⇄ [`ChannelSet`] (ping/pong + close handshake).
//! * [`PortForwardCodec`]: `v4.channel.k8s.io` port-forward — channels `2i` (data) and
//!   `2i+1` (error) per requested port, the first message on every channel prefixed with
//!   the port as 2-byte little-endian.
//!
//! Inbound handling mirrors upstream `wsstream`: messages for channels that do not exist,
//! are not enabled for the request, flow the wrong way (e.g. a client writing to stdout)
//! or were already half-closed are dropped; only a malformed v5 CLOSE signal (or one
//! naming a nonexistent channel) is fatal.

use bytes::{Buf, Bytes, BytesMut};
use std::future::poll_fn;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::frame::{CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec, opcode};
use crate::Role;
use crate::channel::{
    CLOSE_CHANNEL, Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize,
    status,
};
use crate::error::{Error, Result};
use crate::util::join2_drain;

const fn bit(channel: Channel) -> u8 {
    1 << channel as u8
}

/// Translates WebSocket binary messages ⇄ [`ChannelMsg`] for one negotiated protocol and
/// one end of the connection.
#[derive(Debug, Clone)]
pub struct ExecCodec {
    protocol: StreamProtocol,
    local: Role,
    /// Channels in use (bit per [`Channel`]).
    enabled: u8,
    /// Inbound channels half-closed by a v5 `[255, ch]` signal.
    closed: u8,
}

impl ExecCodec {
    /// Codec for the negotiated `protocol` at the `local` end, with every channel the
    /// protocol defines enabled (restrict with [`ExecCodec::with_options`]).
    pub fn new(protocol: StreamProtocol, local: Role) -> Self {
        let mut enabled =
            bit(Channel::Stdin) | bit(Channel::Stdout) | bit(Channel::Stderr) | bit(Channel::Error);
        if protocol.supports_resize() {
            enabled |= bit(Channel::Resize);
        }
        Self {
            protocol,
            local,
            enabled,
            closed: 0,
        }
    }

    /// Enable only the channels the request's `opts` use (`error` always; `resize` only
    /// with a TTY on v3+). Messages on other channels are dropped.
    #[must_use]
    pub fn with_options(mut self, opts: StreamOptions) -> Self {
        for ch in Channel::ALL {
            if !opts.expects(ch) {
                self.enabled &= !bit(ch);
            }
        }
        self
    }

    /// Negotiated protocol.
    pub fn protocol(&self) -> StreamProtocol {
        self.protocol
    }

    /// The end this codec runs at.
    pub fn role(&self) -> Role {
        self.local
    }

    /// Whether `channel` is enabled for this exchange.
    pub fn is_enabled(&self, channel: Channel) -> bool {
        self.enabled & bit(channel) != 0
    }

    /// Whether data on `channel` flows *towards* this end.
    fn is_inbound(&self, channel: Channel) -> bool {
        channel.is_client_to_server() == (self.local == Role::Server)
    }

    /// Decode one binary message payload. Empty messages (upstream's "connection
    /// established" signal and keepalives) and dropped messages (see the module docs)
    /// decode to `None`.
    pub fn decode(&mut self, mut payload: Bytes) -> Result<Option<ChannelMsg>> {
        let Some(&id) = payload.first() else {
            return Ok(None);
        };
        if id == CLOSE_CHANNEL && self.protocol.supports_close() {
            let [_, target] = payload[..] else {
                return Err(Error::Protocol(
                    "v5 CLOSE signal must be exactly [255, channel]",
                ));
            };
            let channel = Channel::from_u8(target).ok_or(Error::InvalidChannel(target))?;
            if !self.accepts(channel) {
                return Ok(None);
            }
            self.closed |= bit(channel);
            return Ok(Some(ChannelMsg::Close(channel)));
        }
        // Unknown ids — including 255 before v5 — are ignored, as upstream does.
        let Some(channel) = Channel::from_u8(id) else {
            return Ok(None);
        };
        if !self.accepts(channel) {
            return Ok(None);
        }
        payload.advance(1);
        if payload.is_empty() {
            return Ok(None);
        }
        Ok(Some(match channel {
            Channel::Resize => {
                let (sizes, _) = TerminalSize::decode_stream(&payload)?;
                match sizes.last() {
                    Some(size) => ChannelMsg::Resize(*size),
                    None => return Err(Error::Json),
                }
            }
            Channel::Error => ChannelMsg::Status(payload),
            data => ChannelMsg::Data(data, payload),
        }))
    }

    /// Whether inbound traffic on `channel` is surfaced: enabled, flowing towards us and
    /// not yet half-closed.
    fn accepts(&self, channel: Channel) -> bool {
        self.is_enabled(channel) && self.is_inbound(channel) && self.closed & bit(channel) == 0
    }

    /// Encode `msg` as one binary WebSocket frame into `dst`.
    ///
    /// Fails with [`Error::InvalidChannel`] for a channel this end may not write (e.g. a
    /// client writing stdout, a server writing resize), that the protocol lacks, or that
    /// is not enabled for this exchange (e.g. stdout on a server restricted with
    /// [`ExecCodec::with_options`] to `stdout: false`).
    /// `Close` is a no-op before v5 (those protocols cannot half-close a channel), and a
    /// `Status` is rendered as plain text — or omitted on success — before v4.
    pub fn encode(&self, msg: &ChannelMsg, ws: &mut WsCodec, dst: &mut BytesMut) -> Result<()> {
        let outbound = |ch: Channel| {
            if self.is_inbound(ch) || !self.is_enabled(ch) {
                Err(Error::InvalidChannel(ch as u8))
            } else {
                Ok(())
            }
        };
        match msg {
            ChannelMsg::Data(ch, data) => {
                outbound(*ch)?;
                if matches!(ch, Channel::Error | Channel::Resize) {
                    return Err(Error::InvalidChannel(*ch as u8));
                }
                ws.encode_frame(opcode::BINARY, &[&[*ch as u8], data], dst);
            }
            ChannelMsg::Status(payload) => {
                outbound(Channel::Error)?;
                if let Some(payload) = status::encode_for(self.protocol, payload) {
                    ws.encode_frame(opcode::BINARY, &[&[Channel::Error as u8], &payload], dst);
                }
            }
            ChannelMsg::Resize(size) => {
                outbound(Channel::Resize)?;
                if !self.protocol.supports_resize() {
                    return Err(Error::InvalidChannel(Channel::Resize as u8));
                }
                ws.encode_frame(
                    opcode::BINARY,
                    &[&[Channel::Resize as u8], &size.to_json()],
                    dst,
                );
            }
            ChannelMsg::Close(ch) => {
                outbound(*ch)?;
                if self.protocol.supports_close() {
                    ws.encode_frame(opcode::BINARY, &[&[CLOSE_CHANNEL, *ch as u8]], dst);
                }
            }
        }
        Ok(())
    }

    /// Server side: the empty message upstream kubelet writes on the lowest writable
    /// channel to tell the client the streams are established.
    pub fn encode_ready(&self, opts: StreamOptions, ws: &mut WsCodec, dst: &mut BytesMut) {
        let channel = if opts.stdout {
            Channel::Stdout
        } else if opts.expects(Channel::Stderr) {
            Channel::Stderr
        } else {
            Channel::Error
        };
        ws.encode_frame(opcode::BINARY, &[&[channel as u8]], dst);
    }
}

/// Pump a WebSocket exec/attach transport ⇄ a [`ChannelSet`] until the closing handshake
/// completes.
///
/// Decoded client/server messages go to `set.tx` (awaiting capacity, so a slow consumer
/// pauses socket reads); messages from `set.rx` are encoded to the socket. When `set.rx`
/// ends, a normal Close frame is sent; the pump returns once the peer's Close (or EOF)
/// arrives. Pings are answered. With `ready` (server side), the codec is restricted to
/// the request's channels and the ready signal is sent first. `codec` must have been
/// built for `role`.
pub async fn serve_exec<T>(
    io: T,
    role: Role,
    codec: ExecCodec,
    set: ChannelSet,
    ready: Option<StreamOptions>,
    max_message: usize,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite,
{
    if codec.role() != role {
        return Err(Error::Protocol("exec codec built for the other role"));
    }
    let codec = match ready {
        Some(opts) => codec.with_options(opts),
        None => codec,
    };
    let (rd, wr) = tokio::io::split(io);
    let ChannelSet { tx, rx } = set;
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Message>(4);
    let reader = exec_read_loop(rd, role, codec.clone(), tx, ctrl_tx, max_message);
    let writer = exec_write_loop(wr, role, codec, rx, ctrl_rx, ready);
    // A reader failure queues `Close(1002)` for the writer: let the writer put it on the
    // wire (and flush) before the reader's error is reported.
    join2_drain(Box::pin(reader), Box::pin(writer)).await
}

async fn exec_read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    role: Role,
    mut codec: ExecCodec,
    tx: mpsc::Sender<ChannelMsg>,
    ctrl: mpsc::Sender<Message>,
    max_message: usize,
) -> Result<()> {
    let mut ws = WsCodec::new(role, max_message);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    loop {
        let msg = match ws.decode(&mut buf) {
            Ok(Some(msg)) => msg,
            Ok(None) => {
                if rd.read_buf(&mut buf).await? == 0 {
                    return Ok(());
                }
                continue;
            }
            Err(err) => return close_with_protocol_error(&ctrl, err).await,
        };
        match msg {
            Message::Binary(payload) => match codec.decode(payload) {
                // The local consumer may have gone away; keep draining until Close.
                Ok(Some(event)) => {
                    drop(tx.send(event).await);
                }
                Ok(None) => {}
                Err(err) => return close_with_protocol_error(&ctrl, err).await,
            },
            Message::Text(_) => {
                let err = Error::Protocol("text message on a binary channel protocol");
                return close_with_protocol_error(&ctrl, err).await;
            }
            Message::Ping(data) => {
                // Writer task may already have exited.
                drop(ctrl.send(Message::Pong(data)).await);
            }
            Message::Pong(_) => {}
            Message::Close(reason) => {
                let echo = reason.map(|(code, _)| (code, Bytes::new()));
                // Writer task may already have exited.
                drop(ctrl.send(Message::Close(echo)).await);
                return Ok(());
            }
        }
    }
}

/// Ask the writer to send `Close(1002)` and fail with `err`.
async fn close_with_protocol_error(ctrl: &mpsc::Sender<Message>, err: Error) -> Result<()> {
    // Best-effort protocol-error Close notification before returning `err`.
    drop(
        ctrl.send(Message::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
            .await,
    );
    Err(err)
}

async fn exec_write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    role: Role,
    codec: ExecCodec,
    mut rx: mpsc::Receiver<ChannelMsg>,
    mut ctrl: mpsc::Receiver<Message>,
    ready: Option<StreamOptions>,
) -> Result<()> {
    enum Next {
        Data(ChannelMsg),
        Ctrl(Message),
        LocalDone,
        PeerDone,
    }
    let mut ws = WsCodec::new(role, usize::MAX);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    if let Some(opts) = ready {
        codec.encode_ready(opts, &mut ws, &mut buf);
    }
    let mut local_open = true;
    let mut close_sent = false;
    loop {
        if !buf.is_empty() {
            wr.write_all(&buf).await?;
            wr.flush().await?;
            buf.clear();
        }
        let next = poll_fn(|cx| {
            if let Poll::Ready(msg) = ctrl.poll_recv(cx) {
                return Poll::Ready(msg.map_or(Next::PeerDone, Next::Ctrl));
            }
            if local_open {
                if let Poll::Ready(msg) = rx.poll_recv(cx) {
                    return Poll::Ready(msg.map_or(Next::LocalDone, Next::Data));
                }
            }
            Poll::Pending
        })
        .await;
        match next {
            Next::Data(msg) => {
                if !close_sent {
                    match codec.encode(&msg, &mut ws, &mut buf) {
                        // A message this end may not send is dropped, not fatal.
                        Ok(()) | Err(Error::InvalidChannel(_)) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            Next::Ctrl(Message::Close(reason)) => {
                if !close_sent {
                    ws.encode(&Message::Close(reason), &mut buf);
                }
                wr.write_all(&buf).await?;
                wr.flush().await?;
                // Best-effort transport shutdown after flushing Close frame.
                drop(wr.shutdown().await);
                return Ok(());
            }
            Next::Ctrl(msg) => ws.encode(&msg, &mut buf),
            Next::LocalDone => {
                local_open = false;
                close_sent = true;
                ws.encode(
                    &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                    &mut buf,
                );
            }
            Next::PeerDone => {
                wr.write_all(&buf).await?;
                // Best-effort transport shutdown after peer closed.
                drop(wr.shutdown().await);
                return Ok(());
            }
        }
    }
}

/// Events decoded by [`PortForwardCodec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortForwardMsg {
    /// Bytes on the data channel of port number `index` (position in the request's port list).
    Data {
        /// Port index.
        index: usize,
        /// Payload.
        payload: Bytes,
    },
    /// Bytes on the error channel of port `index`.
    Error {
        /// Port index.
        index: usize,
        /// Payload (error text).
        payload: Bytes,
    },
}

/// Most ports one `v4.channel.k8s.io` port-forward request may carry: two channels per
/// port must fit the one-byte channel id without wrapping (upstream caps it the same way).
pub const MAX_PORT_FORWARD_PORTS: usize = 128;

/// `v4.channel.k8s.io` port-forward codec.
///
/// The server prefixes the first message it sends on every channel with the port
/// (2-byte little-endian); the client strips and validates that prefix. Client → server
/// data carries no prefix, and client → server bytes on an error (odd) channel are
/// discarded, as upstream `wsstream` does (the error channel is write-only for the server).
#[derive(Debug, Clone)]
pub struct PortForwardCodec {
    role: Role,
    ports: Vec<u16>,
    /// Per channel: has the port prefix been sent (server) / received (client)?
    prefixed: Vec<bool>,
}

impl PortForwardCodec {
    /// Codec for the requested `ports` (in `?ports=` order). Fails for more than
    /// [`MAX_PORT_FORWARD_PORTS`] ports, whose channel ids would wrap and alias.
    pub fn new(role: Role, ports: Vec<u16>) -> Result<Self> {
        if ports.len() > MAX_PORT_FORWARD_PORTS {
            return Err(Error::Protocol(
                "port-forward request with more than 128 ports",
            ));
        }
        let channels = ports.len() * 2;
        Ok(Self {
            role,
            ports,
            prefixed: vec![false; channels],
        })
    }

    /// Requested ports.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Server: announce every channel up-front, as kubelet does on connect.
    pub fn encode_initial(&mut self, ws: &mut WsCodec, dst: &mut BytesMut) {
        for (channel, prefixed) in self.prefixed.iter_mut().enumerate() {
            if !*prefixed {
                let Ok(ch_u8) = u8::try_from(channel) else {
                    break;
                };
                if let Some(&port_num) = self.ports.get(channel / 2) {
                    *prefixed = true;
                    let port = port_num.to_le_bytes();
                    ws.encode_frame(opcode::BINARY, &[&[ch_u8], &port], dst);
                }
            }
        }
    }

    /// Encode data for port `index`.
    pub fn encode_data(
        &mut self,
        index: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        self.encode(index.saturating_mul(2), data, ws, dst)
    }

    /// Encode an error message for port `index`. Server only: the client may not write
    /// error channels ([`Error::InvalidChannel`]).
    pub fn encode_error(
        &mut self,
        index: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        let channel = index.saturating_mul(2).saturating_add(1);
        if self.role == Role::Client {
            return Err(Error::InvalidChannel(
                u8::try_from(channel).unwrap_or(u8::MAX),
            ));
        }
        self.encode(channel, data, ws, dst)
    }

    fn encode(
        &mut self,
        channel: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        let Some(prefixed) = self.prefixed.get_mut(channel) else {
            return Err(Error::InvalidChannel(
                u8::try_from(channel).unwrap_or(u8::MAX),
            ));
        };
        let Ok(ch_u8) = u8::try_from(channel) else {
            return Err(Error::InvalidChannel(u8::MAX));
        };
        let id = [ch_u8];
        if self.role == Role::Server && !*prefixed {
            let Some(&port_num) = self.ports.get(channel / 2) else {
                return Err(Error::InvalidChannel(ch_u8));
            };
            *prefixed = true;
            let port = port_num.to_le_bytes();
            ws.encode_frame(opcode::BINARY, &[&id, &port, data], dst);
        } else {
            ws.encode_frame(opcode::BINARY, &[&id, data], dst);
        }
        Ok(())
    }

    /// Decode one binary message payload; `None` for prefix-only or empty messages.
    pub fn decode(&mut self, mut payload: Bytes) -> Result<Option<PortForwardMsg>> {
        let Some(&id) = payload.first() else {
            return Ok(None);
        };
        payload.advance(1);
        let channel = usize::from(id);
        let Some(prefixed) = self.prefixed.get_mut(channel) else {
            return Err(Error::InvalidChannel(id));
        };
        if self.role == Role::Client && !*prefixed {
            let Some(&[b0, b1]) = payload.first_chunk::<2>() else {
                return Err(Error::Protocol(
                    "port-forward channel opened without a port prefix",
                ));
            };
            let port = u16::from_le_bytes([b0, b1]);
            if self.ports.get(channel / 2) != Some(&port) {
                return Err(Error::Protocol(
                    "port-forward prefix names an unexpected port",
                ));
            }
            payload.advance(2);
            *prefixed = true;
        }
        if self.role == Role::Server && channel % 2 == 1 {
            // Error channels are server → client only.
            return Ok(None);
        }
        if payload.is_empty() {
            return Ok(None);
        }
        let index = channel / 2;
        Ok(Some(if channel % 2 == 0 {
            PortForwardMsg::Data { index, payload }
        } else {
            PortForwardMsg::Error { index, payload }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode `msg` with `codec` and return the binary payload the peer receives.
    fn wire(codec: &ExecCodec, msg: &ChannelMsg) -> Bytes {
        let role = codec.role();
        let mut ws = WsCodec::new(role, 1 << 20);
        let mut peer = WsCodec::new(
            if role == Role::Client {
                Role::Server
            } else {
                Role::Client
            },
            1 << 20,
        );
        let mut buf = BytesMut::new();
        codec.encode(msg, &mut ws, &mut buf).unwrap();
        if buf.is_empty() {
            return Bytes::new();
        }
        match peer.decode(&mut buf).unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn size(width: u16, height: u16) -> TerminalSize {
        TerminalSize { width, height }
    }

    #[test]
    fn exec_channels_round_trip_per_protocol() {
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        for msg in [
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"ls\n")),
            ChannelMsg::Resize(size(80, 24)),
        ] {
            assert_eq!(server.decode(wire(&client, &msg)).unwrap(), Some(msg));
        }
        let mut client_rx = ExecCodec::new(StreamProtocol::V5, Role::Client);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"out")),
            ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"err")),
            ChannelMsg::Status(crate::channel::status::exit_code(2)),
            ChannelMsg::Close(Channel::Stdout),
        ] {
            assert_eq!(client_rx.decode(wire(&server, &msg)).unwrap(), Some(msg));
        }
        // Exact v5 CLOSE bytes: [255, 0].
        let close = wire(&client, &ChannelMsg::Close(Channel::Stdin));
        assert_eq!(&close[..], &[255, 0]);
        assert_eq!(
            server.decode(close).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
        // Exact resize bytes.
        assert_eq!(
            &wire(&client, &ChannelMsg::Resize(size(1, 2)))[..],
            b"\x04{\"Width\":1,\"Height\":2}"
        );
    }

    #[test]
    fn version_gating() {
        let v4 = ExecCodec::new(StreamProtocol::V4, Role::Client);
        assert!(wire(&v4, &ChannelMsg::Close(Channel::Stdin)).is_empty());
        let mut v4_server = ExecCodec::new(StreamProtocol::V4, Role::Server);
        // 255 is not a channel before v5: ignored like any unknown channel (upstream).
        assert_eq!(
            v4_server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            None
        );
        assert_eq!(v4_server.decode(Bytes::from_static(&[9, 1])).unwrap(), None);
        let v2 = ExecCodec::new(StreamProtocol::V2, Role::Client);
        let mut ws = WsCodec::new(Role::Client, 64);
        assert!(
            v2.encode(
                &ChannelMsg::Resize(size(1, 1)),
                &mut ws,
                &mut BytesMut::new()
            )
            .is_err()
        );
        // v2 has no resize channel: the message is dropped.
        let mut v2_server = ExecCodec::new(StreamProtocol::V2, Role::Server);
        assert_eq!(
            v2_server.decode(Bytes::from_static(b"\x04{}")).unwrap(),
            None
        );
        // v1–v3 error channel is plain text; it is surfaced raw.
        let mut v2_client = ExecCodec::new(StreamProtocol::V2, Role::Client);
        assert_eq!(
            v2_client.decode(Bytes::from_static(b"\x03boom")).unwrap(),
            Some(ChannelMsg::Status(Bytes::from_static(b"boom")))
        );
        // Ready signal / empty messages are not events.
        let mut v4_client = ExecCodec::new(StreamProtocol::V4, Role::Client);
        assert_eq!(v4_client.decode(Bytes::from_static(&[1])).unwrap(), None);
        assert_eq!(v4_client.decode(Bytes::new()).unwrap(), None);
        // Go's json.Encoder appends a newline: still one resize event.
        assert_eq!(
            ExecCodec::new(StreamProtocol::V3, Role::Server)
                .decode(Bytes::from_static(b"\x04{\"Width\":3,\"Height\":4}\n"))
                .unwrap(),
            Some(ChannelMsg::Resize(size(3, 4)))
        );
    }

    #[test]
    fn plain_text_status_before_v4() {
        for proto in [StreamProtocol::V1, StreamProtocol::V2, StreamProtocol::V3] {
            let server = ExecCodec::new(proto, Role::Server);
            assert!(
                wire(
                    &server,
                    &ChannelMsg::Status(crate::channel::status::success())
                )
                .is_empty(),
                "success sends nothing before v4"
            );
            assert_eq!(
                &wire(
                    &server,
                    &ChannelMsg::Status(crate::channel::status::exit_code(3))
                )[..],
                b"\x03command terminated with non-zero exit code: 3"
            );
        }
        let v4 = ExecCodec::new(StreamProtocol::V4, Role::Server);
        let json = crate::channel::status::exit_code(3);
        let payload = wire(&v4, &ChannelMsg::Status(json.clone()));
        assert_eq!(&payload[1..], &json[..]);
    }

    #[test]
    fn exec_enforces_enabled_channels_and_direction() {
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server).with_options(opts);
        // stdin not requested: dropped.
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00evil")).unwrap(),
            None
        );
        // A client may not write stdout/stderr/error: dropped.
        for id in [1u8, 2, 3] {
            assert_eq!(
                server.decode(Bytes::from(vec![id, b'x'])).unwrap(),
                None,
                "{id}"
            );
        }
        // Resize without a TTY: dropped.
        assert_eq!(
            server
                .decode(Bytes::from_static(b"\x04{\"Width\":1,\"Height\":1}"))
                .unwrap(),
            None
        );
        // Closing a channel the client does not write is ignored.
        assert_eq!(server.decode(Bytes::from_static(&[255, 1])).unwrap(), None);

        // Events after a v5 CLOSE are ignored; a second CLOSE is a no-op.
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00a")).unwrap(),
            Some(ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"a")))
        );
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00late")).unwrap(),
            None
        );
        assert_eq!(server.decode(Bytes::from_static(&[255, 0])).unwrap(), None);

        // The client drops what only a client may send (stdin, resize).
        let mut client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        assert_eq!(client.decode(Bytes::from_static(b"\x00x")).unwrap(), None);
        assert_eq!(
            client
                .decode(Bytes::from_static(b"\x04{\"Width\":1,\"Height\":1}"))
                .unwrap(),
            None
        );

        // Encoding refuses the wrong direction.
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"x")),
            ChannelMsg::Status(Bytes::from_static(b"{}")),
            ChannelMsg::Close(Channel::Stdout),
        ] {
            assert!(
                client.encode(&msg, &mut ws, &mut BytesMut::new()).is_err(),
                "{msg:?}"
            );
        }
    }

    /// A server restricted to `stdout: false` (or no TTY) can never put stdout, stderr,
    /// resize or their v5 CLOSE on the wire; the always-enabled error channel still works.
    #[test]
    fn encode_refuses_disabled_channels() {
        let opts = StreamOptions {
            stdin: true,
            stdout: false,
            stderr: true,
            tty: true, // stderr is merged into stdout with a TTY
        };
        let server = ExecCodec::new(StreamProtocol::V5, Role::Server).with_options(opts);
        let mut ws = WsCodec::new(Role::Server, 1 << 10);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"leak")),
            ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"leak")),
            ChannelMsg::Close(Channel::Stdout),
            ChannelMsg::Close(Channel::Stderr),
        ] {
            let mut buf = BytesMut::new();
            assert!(
                matches!(
                    server.encode(&msg, &mut ws, &mut buf),
                    Err(Error::InvalidChannel(_))
                ),
                "{msg:?}"
            );
            assert!(buf.is_empty(), "{msg:?} reached the wire");
        }
        let status = ChannelMsg::Status(crate::channel::status::exit_code(1));
        assert!(!wire(&server, &status).is_empty());

        // A client without a TTY never sends resize; without stdin, never stdin or its CLOSE.
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client).with_options(opts);
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        for msg in [
            ChannelMsg::Resize(size(80, 24)),
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"x")),
            ChannelMsg::Close(Channel::Stdin),
        ] {
            let mut buf = BytesMut::new();
            assert!(client.encode(&msg, &mut ws, &mut buf).is_err(), "{msg:?}");
            assert!(buf.is_empty(), "{msg:?} reached the wire");
        }
    }

    /// A malformed v5 CLOSE fails the pump, but only after the `Close(1002)` the reader
    /// queued has been written and flushed to the peer.
    #[tokio::test]
    async fn malformed_v5_close_flushes_close_1002_before_failing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(4096);
        let (front, backend) = ChannelSet::pair(8);
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let mut peer = WsCodec::new(Role::Client, 1 << 16);
        let mut wire = BytesMut::new();
        peer.encode(
            &Message::Binary(Bytes::from_static(&[CLOSE_CHANNEL])),
            &mut wire,
        );
        b.write_all(&wire).await.unwrap();
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Server);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            serve_exec(a, Role::Server, codec, front, Some(opts), 1 << 16),
        )
        .await
        .unwrap();
        assert!(matches!(res, Err(Error::Protocol(_))), "{res:?}");
        let mut back = BytesMut::new();
        while b.read_buf(&mut back).await.unwrap() > 0 {}
        let mut frames = Vec::new();
        while let Some(msg) = peer.decode(&mut back).unwrap() {
            frames.push(msg);
        }
        assert_eq!(
            frames.last(),
            Some(&Message::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new())))),
            "{frames:?}"
        );
        drop(backend);
    }

    #[test]
    fn v5_close_must_be_exactly_two_bytes() {
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        for bad in [&[255u8][..], &[255, 0, 0], &[255, 0, 1, 2]] {
            assert!(
                matches!(
                    server.decode(Bytes::copy_from_slice(bad)),
                    Err(Error::Protocol(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 7])),
            Err(Error::InvalidChannel(7))
        );
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
    }

    #[test]
    fn port_forward_prefix_on_first_frame_per_channel() {
        let mut server = PortForwardCodec::new(Role::Server, vec![8080, 443]).unwrap();
        let mut client = PortForwardCodec::new(Role::Client, vec![8080, 443]).unwrap();
        let mut sws = WsCodec::new(Role::Server, 1 << 16);
        let mut cws = WsCodec::new(Role::Client, 1 << 16);
        let mut buf = BytesMut::new();
        server.encode_initial(&mut sws, &mut buf);
        let mut frames = Vec::new();
        while let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() {
            frames.push(b);
        }
        // 8080 = 0x1F90 → LE [0x90, 0x1F]; 443 = 0x01BB → [0xBB, 0x01].
        assert_eq!(
            frames,
            [
                &[0, 0x90, 0x1F][..],
                &[1, 0x90, 0x1F],
                &[2, 0xBB, 0x01],
                &[3, 0xBB, 0x01]
            ]
        );
        for f in frames {
            assert_eq!(client.decode(f).unwrap(), None);
        }
        server.encode_data(1, b"hello", &mut sws, &mut buf).unwrap();
        let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x02hello", "no second prefix");
        assert_eq!(
            client.decode(b).unwrap(),
            Some(PortForwardMsg::Data {
                index: 1,
                payload: Bytes::from_static(b"hello")
            })
        );

        // Lazily prefixed first frame (data + prefix in one message), then the client
        // sends unprefixed data back.
        let mut server = PortForwardCodec::new(Role::Server, vec![5000]).unwrap();
        let mut client = PortForwardCodec::new(Role::Client, vec![5000]).unwrap();
        server
            .encode_error(0, b"refused", &mut sws, &mut buf)
            .unwrap();
        let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x01\x88\x13refused");
        assert_eq!(
            client.decode(b).unwrap(),
            Some(PortForwardMsg::Error {
                index: 0,
                payload: Bytes::from_static(b"refused")
            })
        );
        client.encode_data(0, b"GET /", &mut cws, &mut buf).unwrap();
        let Some(Message::Binary(b)) = sws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x00GET /");
        assert_eq!(
            server.decode(b).unwrap(),
            Some(PortForwardMsg::Data {
                index: 0,
                payload: Bytes::from_static(b"GET /")
            })
        );

        // Wrong port in prefix / unknown channel.
        let mut client = PortForwardCodec::new(Role::Client, vec![80]).unwrap();
        assert!(client.decode(Bytes::from_static(&[0, 81, 0])).is_err());
        assert_eq!(
            client.decode(Bytes::from_static(&[2, 80, 0])),
            Err(Error::InvalidChannel(2))
        );
    }

    #[test]
    fn port_forward_caps_ports_and_discards_client_error_channel_bytes() {
        // 129 ports would need channel 257, which wraps to 1 and aliases port 1's error
        // channel: rejected. 128 ports (channels 0..=255) are fine.
        assert!(PortForwardCodec::new(Role::Server, (1..=129).collect()).is_err());
        assert!(PortForwardCodec::new(Role::Client, (1..=129).collect()).is_err());
        let mut server = PortForwardCodec::new(Role::Server, (1..=128).collect()).unwrap();
        assert_eq!(
            server.decode(Bytes::from_static(&[254, b'x'])).unwrap(),
            Some(PortForwardMsg::Data {
                index: 127,
                payload: Bytes::from_static(b"x")
            })
        );
        // Client → server bytes on an error (odd) channel are discarded.
        assert_eq!(server.decode(Bytes::from_static(&[1, b'x'])).unwrap(), None);
        assert_eq!(
            server.decode(Bytes::from_static(&[255, b'x'])).unwrap(),
            None
        );
        // ...and a client may not write one.
        let mut client = PortForwardCodec::new(Role::Client, vec![80]).unwrap();
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        assert_eq!(
            client.encode_error(0, b"x", &mut ws, &mut BytesMut::new()),
            Err(Error::InvalidChannel(1))
        );
    }
}
