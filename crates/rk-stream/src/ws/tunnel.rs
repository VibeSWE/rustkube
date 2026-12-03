//! A WebSocket connection presented as a byte stream, for the
//! `SPDY/3.1+portforward.k8s.io` subprotocol: `kubectl port-forward` (≥ 1.30) tunnels a
//! complete SPDY/3.1 session through binary messages (client-go `TunnelingConnection`:
//! each write is one binary message, no channel prefix). Wrap the upgraded transport in
//! a [`WsTunnel`] and hand it to [`crate::spdy::Session::new`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frame::{CLOSE_NORMAL, Message, WsCodec, opcode};
use crate::Role;

const READ_CHUNK: usize = 8 * 1024;

/// Byte-stream view of a WebSocket connection carrying binary messages.
#[derive(Debug)]
pub struct WsTunnel<T> {
    io: T,
    codec: WsCodec,
    rbuf: BytesMut,
    current: Bytes,
    wbuf: BytesMut,
    max_buffered_write: usize,
    max_message: usize,
    read_closed: bool,
    close_sent: bool,
}

impl<T> WsTunnel<T> {
    /// Wrap an upgraded transport. Each write becomes one binary message of at most
    /// `max_message` bytes, which is also the largest inbound message accepted.
    pub fn new(io: T, role: Role, max_message: usize) -> Self {
        Self {
            io,
            codec: WsCodec::new(role, max_message),
            rbuf: BytesMut::with_capacity(READ_CHUNK),
            current: Bytes::new(),
            wbuf: BytesMut::new(),
            max_buffered_write: max_message.max(READ_CHUNK) * 2,
            max_message,
            read_closed: false,
            close_sent: false,
        }
    }

    /// Unwrap the transport.
    pub fn into_inner(self) -> T {
        self.io
    }
}

impl<T: AsyncWrite + Unpin> WsTunnel<T> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.wbuf.is_empty() {
            let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let _ = self.wbuf.split_to(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsTunnel<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.current.is_empty() {
                let n = this.current.len().min(buf.remaining());
                buf.put_slice(&this.current.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            match this.codec.decode(&mut this.rbuf).map_err(io::Error::from)? {
                Some(Message::Binary(payload)) => this.current = payload,
                Some(Message::Ping(data)) => {
                    this.codec.encode(&Message::Pong(data), &mut this.wbuf);
                    // Best effort; anything left goes out with the next write/flush.
                    if let Poll::Ready(Err(err)) = this.poll_drain(cx) {
                        return Poll::Ready(Err(err));
                    }
                }
                Some(Message::Pong(_)) => {}
                Some(Message::Text(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text message in tunnel",
                    )));
                }
                Some(Message::Close(_)) => {
                    this.read_closed = true;
                    if !this.close_sent {
                        this.close_sent = true;
                        this.codec.encode(
                            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                            &mut this.wbuf,
                        );
                        let _ = this.poll_drain(cx);
                    }
                    return Poll::Ready(Ok(()));
                }
                None => {
                    let start = this.rbuf.len();
                    this.rbuf.resize(start + READ_CHUNK, 0);
                    let mut read = ReadBuf::new(&mut this.rbuf[start..]);
                    let res = Pin::new(&mut this.io).poll_read(cx, &mut read);
                    let n = read.filled().len();
                    this.rbuf.truncate(start + n);
                    std::task::ready!(res)?;
                    if n == 0 {
                        this.read_closed = true;
                    }
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsTunnel<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.wbuf.len() >= this.max_buffered_write {
            std::task::ready!(this.poll_drain(cx))?;
        }
        let n = data.len().min(this.max_message);
        this.codec
            .encode_frame(opcode::BINARY, &[&data[..n]], &mut this.wbuf);
        if let Poll::Ready(Err(err)) = this.poll_drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            this.codec.encode(
                &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                &mut this.wbuf,
            );
        }
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
