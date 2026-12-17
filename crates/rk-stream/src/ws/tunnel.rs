//! A WebSocket connection presented as a byte stream, for the
//! `SPDY/3.1+portforward.k8s.io` subprotocol: `kubectl port-forward` (≥ 1.30) tunnels a
//! complete SPDY/3.1 session through binary messages (client-go `TunnelingConnection`:
//! each write is one binary message, no channel prefix). Wrap the upgraded transport in
//! a [`WsTunnel`] and hand it to [`crate::spdy::Session::new`].

use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frame::{CLOSE_NORMAL, Message, WsCodec, opcode};
use crate::Role;
use crate::util::shrink_if_empty_and_large;

const READ_CHUNK: usize = 8 * 1024;

/// Byte-stream view of a WebSocket connection carrying binary messages.
///
/// # Control frames and backpressure
///
/// Pings are answered with at most **one** queued Pong: a newer Ping replaces an unsent
/// reply (RFC 6455 §5.5.3), and a Pong only enters the write buffer once the previous
/// drain has completed. A peer flooding Pings while never reading therefore cannot grow
/// memory. The read side only drives the transport's write half while the write side is
/// idle (empty write buffer), so it never steals the writer task's wakeup.
///
/// On a peer Close, the acknowledgement is flushed before EOF is reported when the write
/// side is idle; otherwise it is queued behind pending data and flushed by the next
/// write, flush or shutdown (writes then fail with `BrokenPipe` once it is out).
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
    /// Reply to the most recent unanswered Ping.
    pending_pong: Option<Bytes>,
    /// The read side queued bytes into an idle write buffer and must finish draining
    /// them itself (no writer task is waiting on the transport).
    read_drives_write: bool,
}

impl<T> WsTunnel<T> {
    /// Wrap an upgraded transport. Each write becomes one binary message of at most
    /// `max_message` bytes (clamped to ≥ 1), which is also the largest inbound message
    /// accepted.
    pub fn new(io: T, role: Role, max_message: usize) -> Self {
        let max_message = max_message.max(1);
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
            pending_pong: None,
            read_drives_write: false,
        }
    }

    /// Bytes encoded but not yet accepted by the transport.
    pub fn buffered_write(&self) -> usize {
        self.wbuf.len()
    }

    /// Unwrap the transport.
    pub fn into_inner(self) -> T {
        self.io
    }
}

impl<T: AsyncWrite + Unpin> WsTunnel<T> {
    /// Write out `wbuf`, admitting the pending Pong only once the buffer has fully
    /// drained (control replies never pile up behind a stalled peer).
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.wbuf.is_empty() {
                shrink_if_empty_and_large(&mut self.wbuf);
                match self.pending_pong.take() {
                    Some(data) if !self.close_sent => {
                        self.codec.encode(&Message::Pong(data), &mut self.wbuf);
                    }
                    _ => return Poll::Ready(Ok(())),
                }
            }
            let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wbuf.advance(n);
        }
    }

    /// Queue the Close frame (once). Any unsent Pong is dropped: nothing may follow Close.
    fn queue_close(&mut self) {
        if !self.close_sent {
            self.close_sent = true;
            self.pending_pong = None;
            self.codec.encode(
                &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                &mut self.wbuf,
            );
        }
    }

    /// Drain `wbuf`, then flush the transport.
    fn poll_drain_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    /// Drain and flush from the read side; only legal while `read_drives_write`, which
    /// stays set until the transport's `poll_flush` has actually completed (or failed).
    fn poll_read_side_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = self.poll_drain_flush(cx);
        if res.is_ready() {
            self.read_drives_write = false;
        }
        res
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
            if this.read_drives_write {
                match this.poll_read_side_drain(cx) {
                    // The peer may already be gone; that only ends the handshake early.
                    Poll::Ready(Err(_)) if this.read_closed => {
                        this.wbuf.clear();
                        shrink_if_empty_and_large(&mut this.wbuf);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    // Finish the closing handshake — Close written *and flushed* — before
                    // reporting EOF.
                    Poll::Pending if this.read_closed => return Poll::Pending,
                    // Completed drain, or a Pong still on its way out: keep reading meanwhile.
                    Poll::Ready(Ok(())) | Poll::Pending => {}
                }
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            let msg = this.codec.decode(&mut this.rbuf).map_err(io::Error::from)?;
            shrink_if_empty_and_large(&mut this.rbuf);
            match msg {
                Some(Message::Binary(payload)) => this.current = payload,
                Some(Message::Ping(data)) => {
                    if !this.close_sent {
                        // Coalesce: only the latest Ping is answered.
                        this.pending_pong = Some(data);
                        if this.wbuf.is_empty() {
                            this.read_drives_write = true;
                        }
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
                        // If the write side is idle, flush the acknowledgement here;
                        // otherwise it goes out behind the pending data.
                        this.read_drives_write |= this.wbuf.is_empty();
                        this.queue_close();
                    }
                }
                None => {
                    let mut stack = [MaybeUninit::<u8>::uninit(); READ_CHUNK];
                    let mut read = ReadBuf::uninit(&mut stack);
                    std::task::ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
                    let filled = read.filled();
                    if filled.is_empty() {
                        this.read_closed = true;
                    } else {
                        this.rbuf.extend_from_slice(filled);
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
        // The write side owns the transport's write half from here.
        this.read_drives_write = false;
        if this.close_sent {
            // Push out a queued Close acknowledgement, then refuse.
            std::task::ready!(this.poll_drain(cx))?;
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.wbuf.len() >= this.max_buffered_write {
            std::task::ready!(this.poll_drain(cx))?;
        }
        let n = data.len().min(this.max_message);
        let chunk = data.get(..n).unwrap_or(data);
        this.codec
            .encode_frame(opcode::BINARY, &[chunk], &mut this.wbuf);
        if let Poll::Ready(Err(err)) = this.poll_drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read_drives_write = false;
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read_drives_write = false;
        if !this.close_sent {
            // Answer a pending Ping first: nothing may follow our Close.
            if this.pending_pong.is_some() {
                std::task::ready!(this.poll_drain(cx))?;
            }
            this.queue_close();
        }
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A peer floods Pings and never reads: the tunnel keeps at most one Pong pending
    /// and the write buffer stays bounded instead of growing per Ping.
    #[tokio::test]
    async fn ping_flood_without_reader_keeps_one_pong() {
        // Tiny transport buffer: the first Pong already fills it.
        let (a, mut b) = tokio::io::duplex(64);
        let mut tunnel = WsTunnel::new(a, Role::Server, 1024);
        let mut peer = WsCodec::new(Role::Client, 1024);
        let mut flood = BytesMut::new();
        for i in 0..2_000u32 {
            peer.encode(
                &Message::Ping(Bytes::from(vec![u8::try_from(i & 0xff).unwrap_or(0); 100])),
                &mut flood,
            );
        }
        peer.encode(&Message::Binary(Bytes::from_static(b"data")), &mut flood);
        let writer = tokio::spawn(async move {
            b.write_all(&flood).await.unwrap();
            b // keep the peer end open, never reading
        });
        let mut got = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tunnel.read_exact(&mut got),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&got, b"data");
        assert!(
            tunnel.buffered_write() <= 2 * (125 + 14),
            "write buffer grew to {} bytes",
            tunnel.buffered_write()
        );
        assert!(tunnel.pending_pong.is_some(), "latest Pong still owed");
        drop(writer.await.unwrap());
    }

    /// Transport whose `poll_flush` stays pending for a while (re-waking itself), and
    /// which records whether a flush ever completed.
    struct SlowFlush<T> {
        io: T,
        pending_flushes: usize,
        flushed: bool,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for SlowFlush<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for SlowFlush<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.flushed = false;
            Pin::new(&mut self.io).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.pending_flushes > 0 {
                self.pending_flushes -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            std::task::ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// EOF is only reported once the transport's flush of the Close acknowledgement has
    /// actually completed, not merely once the bytes were handed to `poll_write`.
    #[tokio::test]
    async fn eof_waits_for_close_ack_flush_to_complete() {
        let (a, mut b) = tokio::io::duplex(4096);
        let slow = SlowFlush {
            io: a,
            pending_flushes: 3,
            flushed: false,
        };
        let mut tunnel = WsTunnel::new(slow, Role::Server, 1024);
        let mut peer = WsCodec::new(Role::Client, 1024);
        let mut wire = BytesMut::new();
        peer.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
            &mut wire,
        );
        b.write_all(&wire).await.unwrap();
        let mut sink = Vec::new();
        assert_eq!(tunnel.read_to_end(&mut sink).await.unwrap(), 0);
        assert!(tunnel.io.flushed, "EOF reported before the flush completed");
        assert_eq!(tunnel.io.pending_flushes, 0);
        assert!(!tunnel.read_drives_write);
        let mut back = BytesMut::new();
        b.read_buf(&mut back).await.unwrap();
        assert_eq!(
            peer.decode(&mut back).unwrap(),
            Some(Message::Close(Some((CLOSE_NORMAL, Bytes::new()))))
        );
    }

    /// The Close acknowledgement reaches the peer before EOF is reported.
    #[tokio::test]
    async fn close_ack_is_flushed_before_eof() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut tunnel = WsTunnel::new(a, Role::Server, 1024);
        let mut peer = WsCodec::new(Role::Client, 1024);
        let mut wire = BytesMut::new();
        peer.encode(&Message::Ping(Bytes::from_static(b"p")), &mut wire);
        peer.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
            &mut wire,
        );
        b.write_all(&wire).await.unwrap();
        let mut sink = Vec::new();
        assert_eq!(tunnel.read_to_end(&mut sink).await.unwrap(), 0);
        let mut back = BytesMut::new();
        let mut frames = Vec::new();
        while frames.len() < 2 {
            let n = b.read_buf(&mut back).await.unwrap();
            assert!(n > 0, "peer saw EOF before the close ack");
            while let Some(msg) = peer.decode(&mut back).unwrap() {
                frames.push(msg);
            }
        }
        assert_eq!(
            frames,
            [
                Message::Pong(Bytes::from_static(b"p")),
                Message::Close(Some((CLOSE_NORMAL, Bytes::new())))
            ]
        );
        assert!(tunnel.write(b"late").await.is_err());
    }

    #[tokio::test]
    async fn large_frames_shrink_rbuf_and_wbuf_and_pending_read_does_not_grow_rbuf() {
        use std::future::poll_fn;

        let big_len = crate::util::MAX_RETAINED_BUF + 16 * 1024;
        let (a, b) = tokio::io::duplex(big_len * 2);
        let mut server = WsTunnel::new(a, Role::Server, big_len * 2);
        let mut client = WsTunnel::new(b, Role::Client, big_len * 2);

        let payload = vec![0xABu8; big_len];
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client.flush().await.unwrap();
            client
        });

        let mut received = vec![0u8; big_len];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);

        let client = writer.await.unwrap();
        assert!(
            client.wbuf.capacity() <= crate::util::MAX_RETAINED_BUF,
            "wbuf retained {} bytes",
            client.wbuf.capacity()
        );
        assert!(
            server.rbuf.capacity() <= crate::util::MAX_RETAINED_BUF,
            "rbuf retained {} bytes",
            server.rbuf.capacity()
        );

        // Polling read when the peer is idle (Pending) must not grow or allocate rbuf.
        server.rbuf = BytesMut::new();
        let mut scratch = [0u8; 16];
        let mut rbuf = ReadBuf::new(&mut scratch);
        let polled =
            poll_fn(|cx| Poll::Ready(Pin::new(&mut server).poll_read(cx, &mut rbuf))).await;
        assert!(polled.is_pending());
        assert_eq!(
            server.rbuf.capacity(),
            0,
            "Pending poll_read must not grow rbuf"
        );
        drop(client);
    }
}
