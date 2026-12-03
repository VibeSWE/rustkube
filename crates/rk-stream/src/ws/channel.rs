//! Kubernetes WebSocket channel protocols on top of [`WsCodec`].
//!
//! * [`ExecCodec`]: `v1`–`v5.channel.k8s.io` exec/attach — one leading channel byte per
//!   binary message; resize JSON on channel 4 (v3+); `Status` on channel 3 (JSON v4+);
//!   v5 `[255, ch]` CLOSE (KEP-4006).
//! * [`serve_exec`]: pumps a WebSocket transport ⇄ [`ChannelSet`] (ping/pong + close handshake).
//! * [`PortForwardCodec`]: `v4.channel.k8s.io` port-forward — channels `2i` (data) and
//!   `2i+1` (error) per requested port, the first message on every channel prefixed with
//!   the port as 2-byte little-endian.

use bytes::{Buf, Bytes, BytesMut};
use std::future::poll_fn;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::frame::{CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec, opcode};
use crate::Role;
use crate::channel::{
    CLOSE_CHANNEL, Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize,
};
use crate::error::{Error, Result};
use crate::util::join2;

/// Translates WebSocket binary messages ⇄ [`ChannelMsg`] for one negotiated protocol.
#[derive(Debug, Clone, Copy)]
pub struct ExecCodec {
    protocol: StreamProtocol,
}

impl ExecCodec {
    /// Codec for the negotiated `protocol`.
    pub fn new(protocol: StreamProtocol) -> Self {
        Self { protocol }
    }

    /// Negotiated protocol.
    pub fn protocol(&self) -> StreamProtocol {
        self.protocol
    }

    /// Decode one binary message payload. Empty messages (upstream's "connection
    /// established" signal and keepalives) decode to `None`.
    pub fn decode(&self, mut payload: Bytes) -> Result<Option<ChannelMsg>> {
        let Some(&id) = payload.first() else {
            return Ok(None);
        };
        payload.advance(1);
        if id == CLOSE_CHANNEL {
            if !self.protocol.supports_close() {
                return Err(Error::InvalidChannel(id));
            }
            let target = payload
                .first()
                .copied()
                .ok_or(Error::Protocol("CLOSE signal without a channel"))?;
            let channel = Channel::from_u8(target).ok_or(Error::InvalidChannel(target))?;
            return Ok(Some(ChannelMsg::Close(channel)));
        }
        let channel = Channel::from_u8(id).ok_or(Error::InvalidChannel(id))?;
        if payload.is_empty() {
            return Ok(None);
        }
        Ok(Some(match channel {
            Channel::Resize if !self.protocol.supports_resize() => {
                return Err(Error::InvalidChannel(id));
            }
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

    /// Encode `msg` as one binary WebSocket frame into `dst`.
    ///
    /// `Close` is a no-op before v5 (those protocols cannot half-close a channel).
    pub fn encode(&self, msg: &ChannelMsg, ws: &mut WsCodec, dst: &mut BytesMut) -> Result<()> {
        match msg {
            ChannelMsg::Data(ch, data) => {
                ws.encode_frame(opcode::BINARY, &[&[*ch as u8], data], dst)
            }
            ChannelMsg::Status(status) => {
                ws.encode_frame(opcode::BINARY, &[&[Channel::Error as u8], status], dst)
            }
            ChannelMsg::Resize(size) => {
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
/// arrives. Pings are answered. With `ready`, the server-side ready signal is sent first.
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
    let (rd, wr) = tokio::io::split(io);
    let ChannelSet { tx, rx } = set;
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Message>(4);
    let reader = exec_read_loop(rd, role, codec, tx, ctrl_tx, max_message);
    let writer = exec_write_loop(wr, role, codec, rx, ctrl_rx, ready);
    join2(Box::pin(reader), Box::pin(writer)).await
}

async fn exec_read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    role: Role,
    codec: ExecCodec,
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
            Err(err) => {
                let _ = ctrl
                    .send(Message::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                    .await;
                return Err(err);
            }
        };
        match msg {
            Message::Binary(payload) => {
                if let Some(event) = codec.decode(payload)? {
                    // The local consumer may have gone away; keep draining until Close.
                    let _ = tx.send(event).await;
                }
            }
            Message::Text(_) => {
                return Err(Error::Protocol("text message on a binary channel protocol"));
            }
            Message::Ping(data) => {
                let _ = ctrl.send(Message::Pong(data)).await;
            }
            Message::Pong(_) => {}
            Message::Close(reason) => {
                let echo = reason.map(|(code, _)| (code, Bytes::new()));
                let _ = ctrl.send(Message::Close(echo)).await;
                return Ok(());
            }
        }
    }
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
                    codec.encode(&msg, &mut ws, &mut buf)?;
                }
            }
            Next::Ctrl(Message::Close(reason)) => {
                if !close_sent {
                    ws.encode(&Message::Close(reason), &mut buf);
                }
                wr.write_all(&buf).await?;
                wr.flush().await?;
                let _ = wr.shutdown().await;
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
                let _ = wr.shutdown().await;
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

/// `v4.channel.k8s.io` port-forward codec.
///
/// The server prefixes the first message it sends on every channel with the port
/// (2-byte little-endian); the client strips and validates that prefix. Client → server
/// data carries no prefix.
#[derive(Debug, Clone)]
pub struct PortForwardCodec {
    role: Role,
    ports: Vec<u16>,
    /// Per channel: has the port prefix been sent (server) / received (client)?
    prefixed: Vec<bool>,
}

impl PortForwardCodec {
    /// Codec for the requested `ports` (in `?ports=` order).
    pub fn new(role: Role, ports: Vec<u16>) -> Self {
        let channels = ports.len() * 2;
        Self {
            role,
            ports,
            prefixed: vec![false; channels],
        }
    }

    /// Requested ports.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Server: announce every channel up-front, as kubelet does on connect.
    pub fn encode_initial(&mut self, ws: &mut WsCodec, dst: &mut BytesMut) {
        for channel in 0..self.prefixed.len() {
            if !self.prefixed[channel] {
                self.prefixed[channel] = true;
                let port = self.ports[channel / 2].to_le_bytes();
                ws.encode_frame(opcode::BINARY, &[&[channel as u8], &port], dst);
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
        self.encode(index * 2, data, ws, dst)
    }

    /// Encode an error message for port `index` (server only in practice).
    pub fn encode_error(
        &mut self,
        index: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        self.encode(index * 2 + 1, data, ws, dst)
    }

    fn encode(
        &mut self,
        channel: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        if channel >= self.prefixed.len() {
            return Err(Error::InvalidChannel(channel.min(255) as u8));
        }
        let id = [channel as u8];
        if self.role == Role::Server && !self.prefixed[channel] {
            self.prefixed[channel] = true;
            let port = self.ports[channel / 2].to_le_bytes();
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
        if channel >= self.prefixed.len() {
            return Err(Error::InvalidChannel(id));
        }
        if self.role == Role::Client && !self.prefixed[channel] {
            if payload.len() < 2 {
                return Err(Error::Protocol(
                    "port-forward channel opened without a port prefix",
                ));
            }
            let port = u16::from_le_bytes([payload[0], payload[1]]);
            if port != self.ports[channel / 2] {
                return Err(Error::Protocol(
                    "port-forward prefix names an unexpected port",
                ));
            }
            payload.advance(2);
            self.prefixed[channel] = true;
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

    fn wire(codec: &ExecCodec, role: Role, msg: &ChannelMsg) -> Bytes {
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

    #[test]
    fn exec_channels_round_trip_per_protocol() {
        let v5 = ExecCodec::new(StreamProtocol::V5);
        for msg in [
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"ls\n")),
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"out")),
            ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"err")),
            ChannelMsg::Status(crate::channel::status::exit_code(2)),
            ChannelMsg::Resize(TerminalSize {
                width: 80,
                height: 24,
            }),
            ChannelMsg::Close(Channel::Stdin),
        ] {
            let payload = wire(&v5, Role::Client, &msg);
            assert_eq!(v5.decode(payload).unwrap(), Some(msg));
        }
        // Exact v5 CLOSE bytes: [255, 0].
        assert_eq!(
            &wire(&v5, Role::Server, &ChannelMsg::Close(Channel::Stdin))[..],
            &[255, 0]
        );
        // Exact resize bytes.
        assert_eq!(
            &wire(
                &v5,
                Role::Client,
                &ChannelMsg::Resize(TerminalSize {
                    width: 1,
                    height: 2
                })
            )[..],
            b"\x04{\"Width\":1,\"Height\":2}"
        );
    }

    #[test]
    fn version_gating() {
        let v4 = ExecCodec::new(StreamProtocol::V4);
        assert!(wire(&v4, Role::Client, &ChannelMsg::Close(Channel::Stdin)).is_empty());
        assert_eq!(
            v4.decode(Bytes::from_static(&[255, 0])),
            Err(Error::InvalidChannel(255))
        );
        let v2 = ExecCodec::new(StreamProtocol::V2);
        let mut ws = WsCodec::new(Role::Client, 64);
        assert!(
            v2.encode(
                &ChannelMsg::Resize(TerminalSize {
                    width: 1,
                    height: 1
                }),
                &mut ws,
                &mut BytesMut::new()
            )
            .is_err()
        );
        assert_eq!(
            v2.decode(Bytes::from_static(b"\x04{}")),
            Err(Error::InvalidChannel(4))
        );
        // v1–v3 error channel is plain text; it is surfaced raw.
        assert_eq!(
            v2.decode(Bytes::from_static(b"\x03boom")).unwrap(),
            Some(ChannelMsg::Status(Bytes::from_static(b"boom")))
        );
        // Ready signal / empty messages are not events; unknown channels are errors.
        assert_eq!(v4.decode(Bytes::from_static(&[1])).unwrap(), None);
        assert_eq!(v4.decode(Bytes::new()).unwrap(), None);
        assert_eq!(
            v4.decode(Bytes::from_static(&[9, 1])),
            Err(Error::InvalidChannel(9))
        );
        // Go's json.Encoder appends a newline: still one resize event.
        assert_eq!(
            ExecCodec::new(StreamProtocol::V3)
                .decode(Bytes::from_static(b"\x04{\"Width\":3,\"Height\":4}\n"))
                .unwrap(),
            Some(ChannelMsg::Resize(TerminalSize {
                width: 3,
                height: 4
            }))
        );
    }

    #[test]
    fn port_forward_prefix_on_first_frame_per_channel() {
        let mut server = PortForwardCodec::new(Role::Server, vec![8080, 443]);
        let mut client = PortForwardCodec::new(Role::Client, vec![8080, 443]);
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
        let mut server = PortForwardCodec::new(Role::Server, vec![5000]);
        let mut client = PortForwardCodec::new(Role::Client, vec![5000]);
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
        let mut client = PortForwardCodec::new(Role::Client, vec![80]);
        assert!(client.decode(Bytes::from_static(&[0, 81, 0])).is_err());
        assert_eq!(
            client.decode(Bytes::from_static(&[2, 80, 0])),
            Err(Error::InvalidChannel(2))
        );
    }
}
