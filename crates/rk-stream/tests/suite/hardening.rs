//! Regression tests for the Astra 6.2 / DeepSeek 1017 review findings (and the Astra 6.2
//! re-verification polish): session lifecycle, flow-control and header-cap hardening,
//! and exec channel enforcement.
//!
//! Most tests drive an `rk-stream` [`Session`] against a hand-rolled raw SPDY peer so
//! they can send exactly the hostile frames a real implementation never would.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rk_stream::spdy::frame::{self, Frame, goaway, kind, rst};
use rk_stream::spdy::headers::HeaderEncoder;
use rk_stream::spdy::session::{MAX_TRAILING_HEADER_BYTES, MAX_TRAILING_HEADER_FRAMES};
use rk_stream::spdy::{Headers, Session, SessionConfig, exec::ExecStreams};
use rk_stream::ws::{
    ExecCodec, ExecWsConfig, ExecWsOptions, Message, WsCodec, serve_exec, serve_exec_with_options,
};
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Error, Role, StreamOptions, StreamProtocol, TerminalSize,
    channel::status,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(20);

fn pair(client_cfg: SessionConfig, server_cfg: SessionConfig) -> (Session, Session) {
    let (a, b) = tokio::io::duplex(16 * 1024);
    let (client, client_conn) = Session::new(a, Role::Client, client_cfg);
    let (server, server_conn) = Session::new(b, Role::Server, server_cfg);
    tokio::spawn(client_conn);
    tokio::spawn(server_conn);
    (client, server)
}

/// The far end of a transport, speaking raw SPDY/3.1 frames.
struct RawPeer {
    io: DuplexStream,
    buf: BytesMut,
    enc: HeaderEncoder,
}

impl RawPeer {
    /// Start `role` on one end of a duplex and return it with a raw peer on the other.
    fn start(role: Role, cfg: SessionConfig) -> (Session, Self) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (session, conn) = Session::new(a, role, cfg);
        tokio::spawn(conn);
        let peer = Self {
            io: b,
            buf: BytesMut::new(),
            enc: HeaderEncoder::default(),
        };
        (session, peer)
    }

    async fn frame(&mut self) -> Option<Frame> {
        loop {
            if let Some(frame) = frame::decode(&mut self.buf, 1 << 24).unwrap() {
                return Some(frame);
            }
            if self.io.read_buf(&mut self.buf).await.unwrap() == 0 {
                return None;
            }
        }
    }

    /// Next frame for which `pick` returns `Some`, skipping everything else.
    async fn expect<R>(&mut self, mut pick: impl FnMut(&Frame) -> Option<R>) -> R {
        timeout(T, async {
            loop {
                let frame = self.frame().await.expect("transport closed");
                if let Some(r) = pick(&frame) {
                    return r;
                }
            }
        })
        .await
        .expect("expected frame never arrived")
    }

    async fn expect_rst(&mut self, stream: u32) -> u32 {
        self.expect(|f| match *f {
            Frame::RstStream { stream_id, status } if stream_id == stream => Some(status),
            _ => None,
        })
        .await
    }

    async fn expect_syn(&mut self) -> u32 {
        self.expect(|f| match *f {
            Frame::SynStream { stream_id, .. } => Some(stream_id),
            _ => None,
        })
        .await
    }

    fn block(&mut self, headers: &Headers) -> BytesMut {
        let mut block = BytesMut::new();
        self.enc.encode(headers, &mut block);
        block
    }

    fn syn_stream(&mut self, out: &mut BytesMut, id: u32, headers: &Headers) {
        let block = self.block(headers);
        frame::encode_syn_stream(out, 0, id, 0, &block);
    }

    fn reply_or_headers(&mut self, out: &mut BytesMut, kind: u16, id: u32, headers: &Headers) {
        let block = self.block(headers);
        frame::encode_reply_or_headers(out, kind, 0, id, &block);
    }

    async fn send(&mut self, out: BytesMut) {
        self.io.write_all(&out).await.unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn dropping_unpolled_driver_closes_session() {
    let (a, _b) = tokio::io::duplex(1024);
    let (session, conn) = Session::new(a, Role::Client, SessionConfig::default());
    let opener = tokio::spawn({
        let session = session.clone();
        async move { session.open_stream(Headers::new(), false).await.map(drop) }
    });
    let acceptor = tokio::spawn({
        let session = session.clone();
        async move { session.accept().await.is_none() }
    });
    // Let both park on the (never polled) connection.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!opener.is_finished() && !acceptor.is_finished());

    drop(conn);
    assert_eq!(
        timeout(T, opener).await.unwrap().unwrap(),
        Err(Error::ConnectionClosed)
    );
    assert!(timeout(T, acceptor).await.unwrap().unwrap());
    assert!(session.is_closed());
    assert_eq!(session.ping().await, Err(Error::ConnectionClosed));
    assert!(session.open_stream(Headers::new(), false).await.is_err());
}

#[tokio::test]
async fn write_after_transport_shutdown_returns_error() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            let s = server.accept().await.unwrap();
            s.reply(&Headers::new(), false).unwrap();
            s
        }
    });
    let s = timeout(T, client.open_stream(Headers::new(), false))
        .await
        .unwrap()
        .unwrap();
    let mut peer = timeout(T, accept).await.unwrap().unwrap();
    s.send(b"before").await.unwrap();

    client.close();
    // Refused at once, not queued behind a writer that is about to exit.
    assert_eq!(s.send(b"after").await, Err(Error::ConnectionClosed));
    assert_eq!(s.close(), Err(Error::ConnectionClosed));

    // Once the writer has shut the transport down, writes still fail (also via AsyncWrite).
    timeout(T, async {
        while !server.is_gone_away() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(s.send(b"after").await, Err(Error::ConnectionClosed));
    let mut s = s;
    let err = s.write_all(b"after").await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);

    // Everything queued before close() was delivered; nothing after it.
    let mut got = Vec::new();
    while let Ok(Ok(Some(chunk))) = timeout(Duration::from_millis(500), peer.recv()).await {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"before");
}

#[tokio::test]
async fn goaway_resolves_unprocessed_open() {
    let (client, mut raw) = RawPeer::start(Role::Client, SessionConfig::default());
    let first = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .open_stream(Headers::new().with("n", "1"), false)
                .await
        }
    });
    assert_eq!(raw.expect_syn().await, 1);
    let second = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .open_stream(Headers::new().with("n", "3"), false)
                .await
        }
    });
    assert_eq!(raw.expect_syn().await, 3);

    // The peer processed stream 1 only, then goes away.
    let mut out = BytesMut::new();
    raw.reply_or_headers(&mut out, kind::SYN_REPLY, 1, &Headers::new());
    frame::encode_goaway(&mut out, 1, goaway::OK);
    raw.send(out).await;

    assert_eq!(
        timeout(T, second).await.unwrap().unwrap().unwrap_err(),
        Error::GoneAway,
        "stream 3 > last_good_stream_id fails promptly"
    );
    let mut stream = timeout(T, first).await.unwrap().unwrap().unwrap();
    assert!(client.is_gone_away());
    assert_eq!(
        client.open_stream(Headers::new(), false).await.unwrap_err(),
        Error::GoneAway
    );

    // Stream 1 (≤ last_good_stream_id) still drains.
    let mut out = BytesMut::new();
    frame::encode_data(&mut out, 1, frame::FLAG_FIN, b"drain");
    raw.send(out).await;
    assert_eq!(
        timeout(T, stream.recv()).await.unwrap().unwrap(),
        Some(Bytes::from_static(b"drain"))
    );
    assert_eq!(timeout(T, stream.recv()).await.unwrap().unwrap(), None);
    stream.send(b"still writable").await.unwrap();
}

#[tokio::test]
async fn reply_then_immediate_reset_still_opens_the_stream() {
    // A peer that replies, sends data and resets in one burst (e.g. a server that finishes
    // and drops its streams) must not turn a successful open into an error.
    let (client, mut raw) = RawPeer::start(Role::Client, SessionConfig::default());
    let open = tokio::spawn({
        let client = client.clone();
        async move { client.open_stream(Headers::new(), false).await }
    });
    assert_eq!(raw.expect_syn().await, 1);
    let mut out = BytesMut::new();
    raw.reply_or_headers(&mut out, kind::SYN_REPLY, 1, &Headers::new());
    frame::encode_data(&mut out, 1, 0, b"last words");
    frame::encode_rst_stream(&mut out, 1, rst::CANCEL);
    raw.send(out).await;
    let mut stream = timeout(T, open).await.unwrap().unwrap().unwrap();
    assert_eq!(
        timeout(T, stream.recv()).await.unwrap().unwrap(),
        Some(Bytes::from_static(b"last words"))
    );
    assert_eq!(
        timeout(T, stream.recv()).await.unwrap(),
        Err(Error::StreamReset(rst::CANCEL))
    );
}

// ---------------------------------------------------------------------------------------
// Header and flow-control hardening
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn trailing_headers_are_capped_per_stream() {
    let (server, mut raw) = RawPeer::start(Role::Server, SessionConfig::default());
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 1, &Headers::new().with("streamtype", "a"));
    raw.send(out).await;
    let mut stream = timeout(T, server.accept()).await.unwrap().unwrap();
    stream.reply(&Headers::new(), false).unwrap();

    // Up to the frame cap is accepted and merged.
    let mut out = BytesMut::new();
    for i in 0..MAX_TRAILING_HEADER_FRAMES {
        raw.reply_or_headers(
            &mut out,
            kind::HEADERS,
            1,
            &Headers::new().with(&format!("t{i}"), "v"),
        );
    }
    raw.send(out).await;
    timeout(T, async {
        while stream.trailing_headers().len() < usize::from(MAX_TRAILING_HEADER_FRAMES) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // One more frame resets the stream with FRAME_TOO_LARGE.
    let mut out = BytesMut::new();
    raw.reply_or_headers(&mut out, kind::HEADERS, 1, &Headers::new().with("x", "y"));
    raw.send(out).await;
    assert_eq!(raw.expect_rst(1).await, rst::FRAME_TOO_LARGE);
    assert_eq!(
        timeout(T, stream.recv()).await.unwrap(),
        Err(Error::StreamReset(rst::FRAME_TOO_LARGE))
    );

    // A single oversized trailing block (byte cap) does the same.
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 3, &Headers::new().with("streamtype", "b"));
    raw.reply_or_headers(
        &mut out,
        kind::HEADERS,
        3,
        &Headers::new().with("big", &"v".repeat(MAX_TRAILING_HEADER_BYTES + 1)),
    );
    raw.send(out).await;
    let stream3 = timeout(T, server.accept()).await.unwrap().unwrap();
    assert_eq!(raw.expect_rst(3).await, rst::FRAME_TOO_LARGE);
    assert!(stream3.trailing_headers().is_empty());

    // The zlib context stayed in sync: later header blocks still decode.
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 5, &Headers::new().with("streamtype", "after"));
    raw.send(out).await;
    let stream5 = timeout(T, server.accept()).await.unwrap().unwrap();
    assert_eq!(stream5.headers().get("streamtype"), Some("after"));
    assert!(!server.is_closed());
}

#[tokio::test]
async fn strict_receive_window_has_no_empty_buffer_bypass() {
    let cfg = SessionConfig {
        initial_window_size: 4096,
        strict_recv_window: true,
        ..SessionConfig::default()
    };
    let (server, mut raw) = RawPeer::start(Role::Server, cfg);

    // One frame larger than the window on an *empty* stream is still a violation.
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 1, &Headers::new());
    frame::encode_data(&mut out, 1, 0, &[0u8; 5000]);
    raw.send(out).await;
    let s1 = timeout(T, server.accept()).await.unwrap().unwrap();
    assert_eq!(raw.expect_rst(1).await, rst::FLOW_CONTROL_ERROR);
    assert_eq!(s1.buffered_bytes(), 0, "nothing was buffered");

    // Consumed-but-unacknowledged bytes still count against the window.
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 3, &Headers::new());
    frame::encode_data(&mut out, 3, 0, &[1u8; 1500]);
    raw.send(out).await;
    let mut s3 = timeout(T, server.accept()).await.unwrap().unwrap();
    assert_eq!(
        timeout(T, s3.recv()).await.unwrap().unwrap().unwrap().len(),
        1500
    );
    // 1500 consumed (< window/2, so no WINDOW_UPDATE yet) + 3000 > 4096.
    let mut out = BytesMut::new();
    frame::encode_data(&mut out, 3, 0, &[2u8; 3000]);
    raw.send(out).await;
    assert_eq!(raw.expect_rst(3).await, rst::FLOW_CONTROL_ERROR);

    // Within the window is fine.
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 5, &Headers::new());
    frame::encode_data(&mut out, 5, frame::FLAG_FIN, &[3u8; 4096]);
    raw.send(out).await;
    let mut s5 = timeout(T, server.accept()).await.unwrap().unwrap();
    assert_eq!(
        timeout(T, s5.recv()).await.unwrap().unwrap().unwrap().len(),
        4096
    );
    assert_eq!(timeout(T, s5.recv()).await.unwrap().unwrap(), None);
}

#[tokio::test]
async fn strict_session_window_overrun_goes_away() {
    let cfg = SessionConfig {
        initial_window_size: 64 * 1024,
        session_window_size: 64 * 1024,
        strict_recv_window: true,
        ..SessionConfig::default()
    };
    let (server, mut raw) = RawPeer::start(Role::Server, cfg);
    let mut out = BytesMut::new();
    for id in [1u32, 3] {
        raw.syn_stream(&mut out, id, &Headers::new());
    }
    // 2 × 40 KiB: each fits its stream window, together they overrun the 64 KiB session.
    frame::encode_data(&mut out, 1, 0, &vec![0u8; 40 * 1024]);
    frame::encode_data(&mut out, 3, 0, &vec![0u8; 40 * 1024]);
    raw.send(out).await;
    let status = raw
        .expect(|f| match *f {
            Frame::GoAway { status, .. } => Some(status),
            _ => None,
        })
        .await;
    assert_eq!(status, goaway::PROTOCOL_ERROR);
    timeout(T, async {
        while !server.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn window_update_overflow_resets_stream_and_session() {
    let (client, mut raw) = RawPeer::start(Role::Client, SessionConfig::default());
    let open = tokio::spawn({
        let client = client.clone();
        async move { client.open_stream(Headers::new(), false).await }
    });
    assert_eq!(raw.expect_syn().await, 1);
    let mut out = BytesMut::new();
    raw.reply_or_headers(&mut out, kind::SYN_REPLY, 1, &Headers::new());
    raw.send(out).await;
    let stream = timeout(T, open).await.unwrap().unwrap().unwrap();

    // 64 KiB + (2³¹ − 1) overflows the stream window: FLOW_CONTROL_ERROR, not saturation.
    let mut out = BytesMut::new();
    frame::encode_window_update(&mut out, 1, 0x7FFF_FFFF);
    raw.send(out).await;
    assert_eq!(raw.expect_rst(1).await, rst::FLOW_CONTROL_ERROR);
    assert_eq!(
        stream.send(b"x").await,
        Err(Error::StreamReset(rst::FLOW_CONTROL_ERROR))
    );

    // The same on the session window ends the session with GOAWAY(PROTOCOL_ERROR).
    let mut out = BytesMut::new();
    frame::encode_window_update(&mut out, 0, 0x7FFF_FFFF);
    raw.send(out).await;
    let status = raw
        .expect(|f| match *f {
            Frame::GoAway { status, .. } => Some(status),
            _ => None,
        })
        .await;
    assert_eq!(status, goaway::PROTOCOL_ERROR);
    timeout(T, async {
        while !client.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn aggregate_receive_buffer_is_bounded_across_streams() {
    // Without strict windows an empty stream may take one oversized frame, but the
    // connection as a whole stays bounded: 64 streams × 64 KiB frames must not all land.
    let cfg = SessionConfig {
        initial_window_size: 1024,
        max_recv_buffer: 128 * 1024,
        ..SessionConfig::default()
    };
    let (server, mut raw) = RawPeer::start(Role::Server, cfg);
    let ids: Vec<u32> = (0..64).map(|i| 2 * i + 1).collect();
    let mut out = BytesMut::new();
    for &id in &ids {
        raw.syn_stream(&mut out, id, &Headers::new());
    }
    for &id in &ids {
        frame::encode_data(&mut out, id, frame::FLAG_FIN, &vec![id as u8; 64 * 1024]);
    }
    let RawPeer { mut io, .. } = raw;
    let writer = tokio::spawn(async move {
        io.write_all(&out).await.unwrap();
        io
    });
    let mut streams = Vec::new();
    for _ in &ids {
        streams.push(timeout(T, server.accept()).await.unwrap().unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let buffered = server.buffered_bytes();
    assert!(
        buffered > 0 && buffered <= 128 * 1024 + 64 * 1024,
        "connection buffered {buffered} bytes"
    );
    // Reading everything still delivers every byte, in order, per stream.
    for (stream, &id) in streams.iter_mut().zip(&ids) {
        let mut got = Vec::new();
        while let Some(chunk) = timeout(T, stream.recv()).await.unwrap().unwrap() {
            got.extend_from_slice(&chunk);
        }
        assert!(got.len() == 64 * 1024 && got.iter().all(|&b| b == id as u8));
        assert!(server.buffered_bytes() <= 128 * 1024 + 64 * 1024);
    }
    drop(writer.await.unwrap());
}

// ---------------------------------------------------------------------------------------
// Exec over SPDY
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_rejects_unrequested_stdin_and_discards_wrong_direction_data() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: false,
        stdout: true,
        stderr: false,
        tty: false,
    };
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, StreamProtocol::V4)
            .await
            .unwrap();
        assert!(streams.stdin.is_none());
        let (front, mut backend) = ChannelSet::pair(8);
        let pump = tokio::spawn(streams.serve(front));
        backend
            .tx
            .send(ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"ok")))
            .await
            .unwrap();
        // Give the client time to push bytes the wrong way before finishing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend
            .tx
            .send(ChannelMsg::Status(status::success()))
            .await
            .unwrap();
        let mut seen = Vec::new();
        drop(backend.tx);
        while let Some(msg) = backend.rx.recv().await {
            seen.push(msg);
        }
        pump.await.unwrap().unwrap();
        seen
    });

    let stream = |kind: &str| Headers::new().with("streamtype", kind);
    let error = client.open_stream(stream("error"), false).await.unwrap();
    assert_eq!(
        timeout(T, client.open_stream(stream("stdin"), false))
            .await
            .unwrap()
            .unwrap_err(),
        Error::StreamReset(rst::PROTOCOL_ERROR),
        "stdin=false: the stdin stream is refused"
    );
    let mut stdout = client.open_stream(stream("stdout"), false).await.unwrap();
    // Client → server bytes on stdout/error flow the wrong way and are discarded.
    stdout.send(b"evil").await.unwrap();
    error.send(b"evil").await.unwrap();
    assert_eq!(
        timeout(T, stdout.recv()).await.unwrap().unwrap(),
        Some(Bytes::from_static(b"ok"))
    );
    let seen = timeout(T, server_task).await.unwrap().unwrap();
    assert!(seen.is_empty(), "backend saw {seen:?}");

    // v5 is WebSocket-only.
    assert_eq!(
        ExecStreams::open(&client, opts, StreamProtocol::V5)
            .await
            .unwrap_err(),
        Error::UnsupportedProtocol
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_status_stream_is_capped() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: false,
        stdout: true,
        stderr: false,
        tty: false,
    };
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, StreamProtocol::V4)
            .await
            .unwrap();
        // A hostile server streams an endless "status".
        let error = streams.error.as_ref().unwrap();
        let chunk = vec![b'x'; 8 * 1024];
        while error.send(&chunk).await.is_ok() {}
        streams
    });
    let streams = ExecStreams::open(&client, opts, StreamProtocol::V4)
        .await
        .unwrap();
    let (front, _user) = ChannelSet::pair(8);
    let err = timeout(T, streams.run_client(front))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(err, Error::FrameTooLarge { max, .. } if max == status::MAX_STATUS_BYTES),
        "{err:?}"
    );
    drop(timeout(T, server_task).await.unwrap().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_v2_carries_plain_text_status() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: false,
        stdout: true,
        stderr: true,
        tty: false,
    };
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, StreamProtocol::V2)
            .await
            .unwrap();
        let (front, backend) = ChannelSet::pair(8);
        let pump = tokio::spawn(streams.serve(front));
        backend
            .tx
            .send(ChannelMsg::Status(status::exit_code(9)))
            .await
            .unwrap();
        drop(backend);
        pump.await.unwrap().unwrap();
    });
    let streams = ExecStreams::open(&client, opts, StreamProtocol::V2)
        .await
        .unwrap();
    let (front, mut user) = ChannelSet::pair(8);
    let pump = tokio::spawn(streams.run_client(front));
    let payload = loop {
        match timeout(T, user.rx.recv()).await.unwrap().unwrap() {
            ChannelMsg::Status(payload) => break payload,
            ChannelMsg::Close(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(
        &payload[..],
        b"command terminated with non-zero exit code: 9"
    );
    assert_eq!(
        status::parse_for(StreamProtocol::V2, &payload).unwrap(),
        status::Outcome::Failure("command terminated with non-zero exit code: 9".into())
    );
    timeout(T, pump).await.unwrap().unwrap().unwrap();
    timeout(T, server_task).await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------------------
// Astra 6.2 re-verification polish
// ---------------------------------------------------------------------------------------

/// Wait until `cond` holds (or panic after `T`).
async fn eventually(mut cond: impl FnMut() -> bool) {
    timeout(T, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition never held");
}

#[tokio::test]
async fn partial_reads_keep_the_remainder_under_the_receive_cap() {
    // A 1-byte `AsyncRead` of a 1024-byte chunk must leave 1023 bytes accounted for in
    // the connection-wide buffer, so the next 1024-byte frame does *not* fit yet.
    let cfg = SessionConfig {
        max_recv_buffer: 1024,
        ..SessionConfig::default()
    };
    let (server, mut raw) = RawPeer::start(Role::Server, cfg);
    let mut out = BytesMut::new();
    raw.syn_stream(&mut out, 1, &Headers::new());
    frame::encode_data(&mut out, 1, 0, &[b'a'; 1024]);
    frame::encode_data(&mut out, 1, frame::FLAG_FIN, &[b'b'; 1024]);
    raw.send(out).await;
    let mut stream = timeout(T, server.accept()).await.unwrap().unwrap();
    eventually(|| server.buffered_bytes() == 1024).await;

    let mut one = [0u8; 1];
    assert_eq!(timeout(T, stream.read(&mut one)).await.unwrap().unwrap(), 1);
    assert_eq!(one[0], b'a');
    // Give the reader every chance to (wrongly) buffer the second frame.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        server.buffered_bytes(),
        1023,
        "remainder left the accounting"
    );
    assert_eq!(stream.buffered_bytes(), 1023);

    // Small reads drain the first chunk in place; the cap holds throughout.
    let mut got = vec![b'a'];
    let mut small = [0u8; 100];
    loop {
        let n = timeout(T, stream.read(&mut small)).await.unwrap().unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&small[..n]);
        assert!(server.buffered_bytes() <= 1024);
    }
    assert_eq!(got.len(), 2048);
    assert!(got[..1024].iter().all(|&b| b == b'a'));
    assert!(got[1024..].iter().all(|&b| b == b'b'));
    assert_eq!(server.buffered_bytes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_late_duplicate_and_unrequested_streams_are_refused() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: false,
    };
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, StreamProtocol::V4)
            .await
            .unwrap();
        let (front, mut backend) = ChannelSet::pair(8);
        let pump = tokio::spawn(streams.serve(front));
        let msg = timeout(T, backend.rx.recv()).await.unwrap();
        drop(backend);
        timeout(T, pump).await.unwrap().unwrap().unwrap();
        msg
    });
    let streams = ExecStreams::open(&client, opts, StreamProtocol::V4)
        .await
        .unwrap();
    // While `serve` runs, late duplicates and unrequested stream types are refused at
    // once instead of waiting forever for a SYN_REPLY.
    for kind in ["stdout", "stdin", "error", "stderr", "resize", "bogus"] {
        let headers = Headers::new().with("streamtype", kind);
        assert_eq!(
            timeout(T, client.open_stream(headers, false))
                .await
                .expect("late stream never answered")
                .unwrap_err(),
            Error::StreamReset(rst::REFUSED_STREAM),
            "{kind}"
        );
    }
    // The real streams are unaffected.
    streams
        .stdin
        .as_ref()
        .unwrap()
        .send(b"still here")
        .await
        .unwrap();
    assert_eq!(
        timeout(T, server_task).await.unwrap().unwrap(),
        Some(ChannelMsg::Data(
            Channel::Stdin,
            Bytes::from_static(b"still here")
        ))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_stdout_reset_does_not_stop_stdin_or_resize() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: true,
    };
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, StreamProtocol::V4)
            .await
            .unwrap();
        let (front, mut backend) = ChannelSet::pair(8);
        let pump = tokio::spawn(streams.serve(front));
        let mut seen = Vec::new();
        while seen.len() < 2 {
            seen.push(timeout(T, backend.rx.recv()).await.unwrap().unwrap());
        }
        drop(backend);
        timeout(T, pump).await.unwrap().unwrap().unwrap();
        seen
    });
    let streams = ExecStreams::open(&client, opts, StreamProtocol::V4)
        .await
        .unwrap();
    // The client abandons stdout: a stream-local reset of a discarded stream.
    streams.stdout.as_ref().unwrap().reset(rst::CANCEL);
    tokio::time::sleep(Duration::from_millis(100)).await;
    streams
        .stdin
        .as_ref()
        .unwrap()
        .send(b"after reset")
        .await
        .unwrap();
    streams
        .resize
        .as_ref()
        .unwrap()
        .send(b"{\"Width\":3,\"Height\":4}\n")
        .await
        .unwrap();
    let mut seen = timeout(T, server_task).await.unwrap().unwrap();
    seen.sort_by_key(|msg| matches!(msg, ChannelMsg::Resize(_)));
    assert_eq!(
        seen,
        [
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"after reset")),
            ChannelMsg::Resize(TerminalSize {
                width: 3,
                height: 4
            }),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_serve_exec_full_channel_still_detects_peer_disconnect() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: false,
    };
    // Tiny ChannelSet capacity=2; the consumer does not read `backend.rx` until after the
    // disconnect, so `wire_set.tx` fills!
    let (wire_set, mut backend) = ChannelSet::pair(2);
    let server_task = tokio::spawn(serve_exec(
        server_io,
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(opts),
        1024 * 1024,
    ));

    // Client sends 3 stdin frames (fills capacity=2 + 1 pending in exec_read_loop), then drops IO.
    let mut client_io = client_io;
    let mut ws = rk_stream::ws::WsCodec::new(Role::Client, 1024 * 1024);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let mut out = BytesMut::new();
    for _ in 0..3 {
        codec
            .encode(
                &ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"fill-channel")),
                &mut ws,
                &mut out,
            )
            .unwrap();
    }
    client_io.write_all(&out).await.unwrap();
    client_io.flush().await.unwrap();
    // Wait briefly so the server fills `wire_set.tx` and enters backpressure.
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(client_io);

    // Every frame decoded before the disconnect is still owed to the consumer (P1-2): once
    // it reads them, the pump finishes promptly.
    let mut got = 0usize;
    timeout(Duration::from_secs(1), async {
        while let Some(msg) = backend.rx.recv().await {
            assert_eq!(
                msg,
                ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"fill-channel"))
            );
            got += 1;
        }
    })
    .await
    .expect("buffered frames were not delivered after peer disconnect");
    assert_eq!(got, 3);
    timeout(Duration::from_secs(1), server_task)
        .await
        .expect("ws serve_exec hung on peer disconnect while tx channel was full")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_serve_exec_5_queued_events_and_close_terminates_cleanly() {
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: false,
    };

    // Part A: cap=2 channel + 5 data events + Close with default config -> Close echoed at
    // once (consumer paused), then all 5 events delivered in order before the pump ends.
    {
        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (wire_set, mut backend) = ChannelSet::pair(2);
        let server_task = tokio::spawn(serve_exec(
            server_io,
            Role::Server,
            ExecCodec::new(StreamProtocol::V5, Role::Server),
            wire_set,
            Some(opts),
            1024 * 1024,
        ));

        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let mut out = BytesMut::new();
        for i in 0..5u8 {
            codec
                .encode(
                    &ChannelMsg::Data(Channel::Stdin, Bytes::from(vec![b'a' + i; 32])),
                    &mut ws,
                    &mut out,
                )
                .unwrap();
        }
        ws.encode(&Message::Close(Some((1000, Bytes::new()))), &mut out);
        client_io.write_all(&out).await.unwrap();
        client_io.flush().await.unwrap();

        // Server must echo Close(1000) and exit cleanly without hanging.
        let mut read_buf = BytesMut::new();
        let mut saw_close = false;
        timeout(Duration::from_secs(1), async {
            loop {
                while let Some(msg) = ws.decode(&mut read_buf).unwrap() {
                    if matches!(msg, Message::Close(Some((1000, _)))) {
                        saw_close = true;
                        return;
                    }
                }
                if client_io.read_buf(&mut read_buf).await.unwrap() == 0 {
                    return;
                }
            }
        })
        .await
        .expect("timed out waiting for Close echo");
        assert!(saw_close, "server did not echo Close(1000)");
        let mut got = Vec::new();
        timeout(Duration::from_secs(1), async {
            while let Some(msg) = backend.rx.recv().await {
                got.push(msg);
            }
        })
        .await
        .expect("queued events were not delivered after Close");
        let want: Vec<_> = (0..5u8)
            .map(|i| ChannelMsg::Data(Channel::Stdin, Bytes::from(vec![b'a' + i; 32])))
            .collect();
        assert_eq!(got, want, "Close dropped already-decoded events");
        timeout(Duration::from_secs(1), server_task)
            .await
            .expect("serve_exec hung after 5 queued events + Close")
            .unwrap()
            .unwrap();
    }

    // Part B: 5 data events exceeding cap=2 (queued, reads still live) and a silent peer
    // that never answers Ping -> terminates via Pong timeout within < 1s!
    {
        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (wire_set, _backend) = ChannelSet::pair(2);
        let cfg = ExecWsConfig {
            max_pending_events: 8,
            max_pending_bytes: 1024 * 1024,
            backpressure_ping_interval: Duration::from_millis(40),
            pong_timeout: Some(Duration::from_millis(150)),
            close_send_timeout: Duration::from_secs(1),
        };
        let server_task = tokio::spawn(serve_exec_with_options(
            server_io,
            Role::Server,
            ExecCodec::new(StreamProtocol::V5, Role::Server),
            wire_set,
            Some(opts),
            1024 * 1024,
            ExecWsOptions {
                config: cfg,
                ..ExecWsOptions::default()
            },
        ));

        let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let mut out = BytesMut::new();
        for i in 0..5u8 {
            codec
                .encode(
                    &ChannelMsg::Data(Channel::Stdin, Bytes::from(vec![b'x' + (i % 3); 64])),
                    &mut ws,
                    &mut out,
                )
                .unwrap();
        }
        // The peer then goes silent: it never answers Ping frames (nor reads at all).
        client_io.write_all(&out).await.unwrap();
        client_io.flush().await.unwrap();

        let res = timeout(Duration::from_secs(1), server_task)
            .await
            .expect("serve_exec hung past Pong timeout with >cap queued events")
            .unwrap();
        assert_eq!(res, Err(Error::ConnectionClosed));
        drop(client_io);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_serve_exec_backpressured_resizes_never_reverse_order() {
    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: true,
    };
    let (wire_set, mut backend) = ChannelSet::pair(2);
    let server_task = tokio::spawn(serve_exec(
        server_io,
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(opts),
        1024 * 1024,
    ));

    let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let mut out = BytesMut::new();
    // Fill capacity=2 with two stdin frames so the VERY FIRST backpressured message is Resize(80,24),
    // followed immediately by Resize(120,40)!
    for payload in [b"one".as_slice(), b"two".as_slice()] {
        codec
            .encode(
                &ChannelMsg::Data(Channel::Stdin, Bytes::copy_from_slice(payload)),
                &mut ws,
                &mut out,
            )
            .unwrap();
    }
    codec
        .encode(
            &ChannelMsg::Resize(TerminalSize {
                width: 80,
                height: 24,
            }),
            &mut ws,
            &mut out,
        )
        .unwrap();
    codec
        .encode(
            &ChannelMsg::Resize(TerminalSize {
                width: 120,
                height: 40,
            }),
            &mut ws,
            &mut out,
        )
        .unwrap();
    client_io.write_all(&out).await.unwrap();
    client_io.flush().await.unwrap();

    // Give reader a moment to fill tx (2 slots) and coalesce both backpressured resizes.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut resizes = Vec::new();
    let mut saw_data = 0usize;
    timeout(Duration::from_secs(1), async {
        while saw_data < 2 || resizes.is_empty() {
            let msg = backend.rx.recv().await.expect("backend.rx closed early");
            match msg {
                ChannelMsg::Resize(sz) => resizes.push(sz),
                ChannelMsg::Data(Channel::Stdin, _) => saw_data += 1,
                _ => {}
            }
        }
    })
    .await
    .expect("timed out draining backend.rx");

    // Now send Close(1000) and confirm no stale (80, 24) arrives afterwards.
    let mut close_out = BytesMut::new();
    ws.encode(&Message::Close(Some((1000, Bytes::new()))), &mut close_out);
    client_io.write_all(&close_out).await.unwrap();
    client_io.flush().await.unwrap();
    timeout(Duration::from_secs(1), async {
        while let Some(msg) = backend.rx.recv().await {
            if let ChannelMsg::Resize(sz) = msg {
                resizes.push(sz);
            }
        }
    })
    .await
    .expect("timed out draining remaining backend.rx");

    assert!(
        !resizes.is_empty(),
        "expected at least one resize to be delivered"
    );
    assert_eq!(
        resizes.last().copied(),
        Some(TerminalSize {
            width: 120,
            height: 40
        }),
        "resizes were reversed under backpressure: {resizes:?}"
    );
    // Ensure (80, 24) never appeared AFTER (120, 40).
    let pos_120 = resizes.iter().position(|&s| {
        s == TerminalSize {
            width: 120,
            height: 40,
        }
    });
    let pos_80 = resizes.iter().rposition(|&s| {
        s == TerminalSize {
            width: 80,
            height: 24,
        }
    });
    if let (Some(p120), Some(p80)) = (pos_120, pos_80) {
        assert!(
            p80 < p120,
            "older resize (80,24) delivered after newer (120,40): {resizes:?}"
        );
    }

    drop(backend.tx);
    timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_serve_exec_full_ctrl_queue_still_flushes_close_echo() {
    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: false,
    };
    let (wire_set, mut backend) = ChannelSet::pair(2);
    let server_task = tokio::spawn(serve_exec(
        server_io,
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(opts),
        1024 * 1024,
    ));

    let mut ws = WsCodec::new(Role::Client, 1024 * 1024);
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let mut out = BytesMut::new();
    // Fill tx (cap=2) + 1 queued so inbound backpressure is active.
    for _ in 0..3 {
        codec
            .encode(
                &ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"fill")),
                &mut ws,
                &mut out,
            )
            .unwrap();
    }
    // Flood 8 Pings (> ctrl channel capacity 4) immediately followed by Close(1000) in one burst!
    for i in 0..8u8 {
        ws.encode(&Message::Ping(Bytes::from(vec![i])), &mut out);
    }
    ws.encode(&Message::Close(Some((1000, Bytes::new()))), &mut out);
    client_io.write_all(&out).await.unwrap();
    client_io.flush().await.unwrap();

    // Client MUST receive the Close(1000) echo even though ctrl queue was saturated by Pings!
    let mut read_buf = BytesMut::new();
    let mut saw_close = false;
    timeout(Duration::from_secs(1), async {
        loop {
            while let Some(msg) = ws.decode(&mut read_buf).unwrap() {
                if matches!(msg, Message::Close(Some((1000, _)))) {
                    saw_close = true;
                    return;
                }
            }
            if client_io.read_buf(&mut read_buf).await.unwrap() == 0 {
                return;
            }
        }
    })
    .await
    .expect("timed out waiting for Close echo after full ctrl queue");
    assert!(
        saw_close,
        "Close(1000) echo was dropped when ctrl queue was full"
    );

    let mut got = 0usize;
    timeout(Duration::from_secs(1), async {
        while let Some(msg) = backend.rx.recv().await {
            assert_eq!(
                msg,
                ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"fill"))
            );
            got += 1;
        }
    })
    .await
    .expect("queued events were not delivered after Close");
    assert_eq!(got, 3);
    timeout(Duration::from_secs(1), server_task)
        .await
        .expect("serve_exec hung after Close echo")
        .unwrap()
        .unwrap();
}

// -----------------------------------------------------------------------------
// Astra 6.2 R4: WebSocket exec backpressure, Close drain and write deadlines.
// -----------------------------------------------------------------------------

const EXEC_OPTS: StreamOptions = StreamOptions {
    stdin: true,
    stdout: true,
    stderr: false,
    tty: false,
};

fn stdin(fill: u8, len: usize) -> ChannelMsg {
    ChannelMsg::Data(Channel::Stdin, Bytes::from(vec![fill; len]))
}

/// Client → server WebSocket frames for `msgs` (v5).
fn client_frames(msgs: &[ChannelMsg]) -> BytesMut {
    let codec = ExecCodec::new(StreamProtocol::V5, Role::Client);
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    let mut out = BytesMut::new();
    for msg in msgs {
        codec.encode(msg, &mut ws, &mut out).unwrap();
    }
    out
}

fn close_frame(ws: &mut WsCodec, out: &mut BytesMut) {
    ws.encode(&Message::Close(Some((1000, Bytes::new()))), out);
}

/// A client that answers every server `Ping` with a `Pong` (counting them) and writes
/// whatever frames the test hands it.
struct ResponsivePeer {
    cmd: mpsc::Sender<BytesMut>,
    task: tokio::task::JoinHandle<bool>,
}

impl ResponsivePeer {
    fn spawn(io: DuplexStream) -> (Self, Arc<AtomicUsize>) {
        let pongs = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&pongs);
        let (cmd, mut cmd_rx) = mpsc::channel::<BytesMut>(16);
        let task = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(io);
            let mut ws = WsCodec::new(Role::Client, 1 << 20);
            let mut rbuf = BytesMut::new();
            let mut saw_close = false;
            let mut cmd_open = true;
            loop {
                tokio::select! {
                    cmd = cmd_rx.recv(), if cmd_open => match cmd {
                        Some(bytes) => wr.write_all(&bytes).await.unwrap(),
                        None => cmd_open = false,
                    },
                    n = rd.read_buf(&mut rbuf) => {
                        if n.unwrap() == 0 {
                            return saw_close;
                        }
                        while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                            match msg {
                                Message::Ping(p) => {
                                    let mut out = BytesMut::new();
                                    ws.encode(&Message::Pong(p), &mut out);
                                    wr.write_all(&out).await.unwrap();
                                    counter.fetch_add(1, Ordering::SeqCst);
                                }
                                Message::Close(_) => saw_close = true,
                                _ => {}
                            }
                        }
                    }
                }
            }
        });
        (Self { cmd, task }, pongs)
    }

    async fn send(&self, msgs: &[ChannelMsg]) {
        self.cmd.send(client_frames(msgs)).await.unwrap();
    }

    async fn send_close(&self) {
        let mut out = BytesMut::new();
        close_frame(&mut WsCodec::new(Role::Client, 1 << 20), &mut out);
        self.cmd.send(out).await.unwrap();
    }

    /// Whether the peer saw the server's Close before EOF.
    async fn finish(self) -> bool {
        drop(self.cmd);
        timeout(T, self.task).await.unwrap().unwrap()
    }
}

/// Read `io` until a `Pong` carrying `want` arrives (`true`) or `within` elapses.
async fn wait_for_pong(
    io: &mut DuplexStream,
    ws: &mut WsCodec,
    rbuf: &mut BytesMut,
    want: &[u8],
    within: Duration,
) -> bool {
    timeout(within, async {
        loop {
            while let Some(msg) = ws.decode(rbuf).unwrap() {
                if matches!(&msg, Message::Pong(p) if &p[..] == want) {
                    return;
                }
            }
            if io.read_buf(rbuf).await.unwrap() == 0 {
                std::future::pending::<()>().await;
            }
        }
    })
    .await
    .is_ok()
}

/// P1-1: a responsive peer whose stdin fills the inbound queue (consumer paused) keeps
/// answering Pings and is never timed out; its `Resize` is delivered immediately; when a
/// further data frame parks (socket reads paused) the Pong deadline is suspended rather
/// than enforced; and once the consumer resumes every stdin byte arrives intact, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_responsive_peer_with_full_stdin_queue_is_never_timed_out() {
    const CHUNK: usize = 8 * 1024;
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let (wire_set, mut backend) = ChannelSet::pair(2);
    let (resize_tx, mut resize_rx) = tokio::sync::watch::channel(None);
    let cfg = ExecWsConfig {
        max_pending_events: 64,
        max_pending_bytes: 8 * CHUNK,
        backpressure_ping_interval: Duration::from_millis(30),
        pong_timeout: Some(Duration::from_millis(150)),
        close_send_timeout: Duration::from_secs(1),
    };
    let server_task = tokio::spawn(serve_exec_with_options(
        server_io,
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(StreamOptions {
            tty: true,
            ..EXEC_OPTS
        }),
        1 << 20,
        ExecWsOptions {
            config: cfg,
            resize_tx: Some(resize_tx),
            ..ExecWsOptions::default()
        },
    ));
    let (peer, pongs) = ResponsivePeer::spawn(client_io);

    // Phase 1: 2 frames fill `set.tx`, 8 more fill the queue to exactly `max_pending_bytes`.
    let phase1: Vec<_> = (0..10u8).map(|i| stdin(i, CHUNK)).collect();
    peer.send(&phase1).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !server_task.is_finished(),
        "responsive peer was timed out with a full stdin queue"
    );
    assert!(
        pongs.load(Ordering::SeqCst) >= 2,
        "no liveness Ping/Pong was exchanged under backpressure"
    );

    // A Resize sent now is read and delivered at once despite the full stdin queue.
    let want = TerminalSize {
        width: 132,
        height: 43,
    };
    peer.send(&[ChannelMsg::Resize(want)]).await;
    timeout(
        Duration::from_millis(500),
        resize_rx.wait_for(|s| *s == Some(want)),
    )
    .await
    .expect("Resize was blocked behind the full stdin queue")
    .unwrap();

    // Phase 2: one more frame does not fit and parks, pausing reads. The peer keeps
    // answering, but its Pongs sit unread: the deadline is suspended, not enforced.
    peer.send(&[stdin(10, CHUNK)]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !server_task.is_finished(),
        "responsive peer was timed out while socket reads were paused"
    );

    // Phase 3: the consumer resumes: every stdin frame arrives intact and in order.
    for i in 0..11u8 {
        let msg = timeout(Duration::from_secs(1), backend.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg, stdin(i, CHUNK), "stdin frame {i}");
    }
    // Reads resumed and the queued Pongs cleared the deadline.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !server_task.is_finished(),
        "responsive peer was timed out after reads resumed"
    );

    peer.send_close().await;
    assert_eq!(
        timeout(Duration::from_secs(1), backend.rx.recv())
            .await
            .unwrap(),
        None
    );
    timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(peer.finish().await, "peer never saw the Close echo");
}

/// P1-1 / P2-5: `max_pending_bytes` is strict. With a 1 MiB cap and `set.tx` full, a
/// second 600 KiB frame is never queued next to the first: it parks and socket reads
/// pause, so a Ping sent behind it stays unanswered until the consumer frees room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_max_pending_bytes_is_strict_for_600kib_frames() {
    const BIG: usize = 600 * 1024;
    let (mut client_io, server_io) = tokio::io::duplex(4 << 20);
    let (wire_set, mut backend) = ChannelSet::pair(1);
    let cfg = ExecWsConfig {
        max_pending_events: 16,
        max_pending_bytes: 1024 * 1024,
        backpressure_ping_interval: Duration::from_secs(60),
        pong_timeout: Some(Duration::from_secs(60)),
        close_send_timeout: Duration::from_secs(1),
    };
    let server_task = tokio::spawn(serve_exec_with_options(
        server_io,
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(EXEC_OPTS),
        1 << 20,
        ExecWsOptions {
            config: cfg,
            ..ExecWsOptions::default()
        },
    ));

    // f0 -> `set.tx`; f1 -> queue (600 KiB); f2 would make 1200 KiB > 1 MiB -> parked.
    let mut out = client_frames(&[stdin(0, BIG), stdin(1, BIG), stdin(2, BIG)]);
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    ws.encode(&Message::Ping(Bytes::from_static(b"probe")), &mut out);
    client_io.write_all(&out).await.unwrap();

    let mut rbuf = BytesMut::new();
    assert!(
        !wait_for_pong(
            &mut client_io,
            &mut ws,
            &mut rbuf,
            b"probe",
            Duration::from_millis(400)
        )
        .await,
        "the Ping behind the parked frame was read: two 600 KiB frames shared a 1 MiB queue"
    );

    // The consumer takes f0: f1 moves to `set.tx`, f2 now fits, reads resume -> Pong.
    assert_eq!(backend.rx.recv().await.unwrap(), stdin(0, BIG));
    assert!(
        wait_for_pong(
            &mut client_io,
            &mut ws,
            &mut rbuf,
            b"probe",
            Duration::from_secs(2)
        )
        .await,
        "socket reads did not resume once the queue had room"
    );
    assert_eq!(backend.rx.recv().await.unwrap(), stdin(1, BIG));
    assert_eq!(backend.rx.recv().await.unwrap(), stdin(2, BIG));

    let mut out = BytesMut::new();
    close_frame(&mut ws, &mut out);
    client_io.write_all(&out).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), backend.rx.recv())
            .await
            .unwrap(),
        None
    );
    timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// P1-2: a clean Close never drops already-decoded events. The client's consumer is
/// paused while the server sends stdout, a final `Status` and Close; the Close is echoed
/// at once, and when the consumer resumes it still receives every stdout frame and the
/// `Status`, in order, before `rx` ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_close_preserves_buffered_stdout_and_status() {
    let (client_io, mut server_io) = tokio::io::duplex(1 << 20);
    let (wire_set, mut app) = ChannelSet::pair(2);
    let client_task = tokio::spawn(serve_exec(
        client_io,
        Role::Client,
        ExecCodec::new(StreamProtocol::V5, Role::Client),
        wire_set,
        None,
        1 << 20,
    ));

    let server_codec = ExecCodec::new(StreamProtocol::V5, Role::Server);
    let mut ws = WsCodec::new(Role::Server, 1 << 20);
    let mut out = BytesMut::new();
    let mut want = Vec::new();
    for i in 0..10u32 {
        let msg = ChannelMsg::Data(Channel::Stdout, Bytes::from(format!("out-{i}")));
        server_codec.encode(&msg, &mut ws, &mut out).unwrap();
        want.push(msg);
    }
    let exit = ChannelMsg::Status(status::exit_code(7));
    server_codec.encode(&exit, &mut ws, &mut out).unwrap();
    want.push(exit);
    close_frame(&mut ws, &mut out);
    server_io.write_all(&out).await.unwrap();

    // The Close is echoed while the consumer is still paused.
    let mut rbuf = BytesMut::new();
    timeout(Duration::from_secs(1), async {
        loop {
            while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                if matches!(msg, Message::Close(Some((1000, _)))) {
                    return;
                }
            }
            assert!(
                server_io.read_buf(&mut rbuf).await.unwrap() > 0,
                "EOF before the Close echo"
            );
        }
    })
    .await
    .expect("Close was not echoed promptly");

    let mut got = Vec::new();
    timeout(Duration::from_secs(1), async {
        while let Some(msg) = app.rx.recv().await {
            got.push(msg);
        }
    })
    .await
    .expect("buffered events were not delivered after Close");
    assert_eq!(got, want, "Close dropped buffered stdout / Status");
    timeout(Duration::from_secs(1), client_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// A transport whose reads work but whose writes, flushes and shutdown never make
/// progress (a peer that stopped reading, with full socket buffers).
struct StalledWriter(DuplexStream);

impl AsyncRead for StalledWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for StalledWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

/// P1-3: a socket write that never completes cannot outlive `pong_timeout` once a
/// liveness Ping is requested — whether the stall hits an earlier frame (the ready
/// signal) or the Ping itself (whose deadline starts before the write).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_stalled_socket_writer_terminates_within_pong_timeout() {
    for ready in [Some(EXEC_OPTS), None] {
        let (_peer, server_io) = tokio::io::duplex(64 * 1024);
        let (wire_set, _backend) = ChannelSet::pair(2);
        let (ping_tx, ping_rx) = mpsc::channel(1);
        let cfg = ExecWsConfig {
            pong_timeout: Some(Duration::from_millis(200)),
            ..ExecWsConfig::default()
        };
        let server_task = tokio::spawn(serve_exec_with_options(
            StalledWriter(server_io),
            Role::Server,
            ExecCodec::new(StreamProtocol::V5, Role::Server),
            wire_set,
            ready,
            1 << 20,
            ExecWsOptions {
                config: cfg,
                ping_rx: Some(ping_rx),
                ..ExecWsOptions::default()
            },
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        ping_tx.send(()).await.unwrap();
        let res = timeout(Duration::from_secs(2), server_task)
            .await
            .expect("a stalled socket write outlived pong_timeout")
            .unwrap();
        assert_eq!(res, Err(Error::ConnectionClosed), "ready={ready:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "ready={ready:?}: took {:?}",
            started.elapsed()
        );
    }
}

/// P1-3: with the writer stalled and its queue full, the Close reply cannot be queued:
/// the bounded wait expires and the pump reports that error — it neither hangs nor
/// claims a clean close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_close_reply_into_stalled_full_ctrl_queue_is_an_error() {
    let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
    let (wire_set, _backend) = ChannelSet::pair(2);
    let cfg = ExecWsConfig {
        pong_timeout: Some(Duration::from_millis(300)),
        close_send_timeout: Duration::from_millis(100),
        ..ExecWsConfig::default()
    };
    // The ready signal is the first write and it stalls: the writer never drains `ctrl`.
    let server_task = tokio::spawn(serve_exec_with_options(
        StalledWriter(server_io),
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        Some(EXEC_OPTS),
        1 << 20,
        ExecWsOptions {
            config: cfg,
            ..ExecWsOptions::default()
        },
    ));
    let mut ws = WsCodec::new(Role::Client, 1 << 20);
    let mut out = BytesMut::new();
    for i in 0..8u8 {
        ws.encode(&Message::Ping(Bytes::from(vec![i])), &mut out);
    }
    close_frame(&mut ws, &mut out);
    peer.write_all(&out).await.unwrap();
    let res = timeout(Duration::from_secs(2), server_task)
        .await
        .expect("pump hung on a Close reply it could not queue")
        .unwrap();
    assert_eq!(res, Err(Error::Io(std::io::ErrorKind::TimedOut)));
}

/// P1-3 / P2-6: ordinary open + data + peer Close needs no Tokio time driver — the pump
/// runs to completion on a current-thread runtime built WITHOUT `enable_time()`.
#[test]
fn ws_ordinary_exec_and_close_need_no_time_driver() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (wire_set, mut backend) = ChannelSet::pair(8);
        let server = serve_exec(
            server_io,
            Role::Server,
            ExecCodec::new(StreamProtocol::V5, Role::Server),
            wire_set,
            Some(EXEC_OPTS),
            1 << 20,
        );
        let app = async {
            backend
                .tx
                .send(ChannelMsg::Data(
                    Channel::Stdout,
                    Bytes::from_static(b"hello"),
                ))
                .await
                .unwrap();
            let mut got = Vec::new();
            while let Some(msg) = backend.rx.recv().await {
                got.push(msg);
            }
            got
        };
        let client = async {
            let out = client_frames(&[stdin(1, 3), stdin(2, 3), ChannelMsg::Close(Channel::Stdin)]);
            client_io.write_all(&out).await.unwrap();
            let mut ws = WsCodec::new(Role::Client, 1 << 20);
            let mut rbuf = BytesMut::new();
            let mut frames = Vec::new();
            let mut closed = false;
            loop {
                while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                    let hello = matches!(&msg, Message::Binary(b) if &b[..] == b"\x01hello");
                    frames.push(msg);
                    if hello && !closed {
                        closed = true;
                        let mut out = BytesMut::new();
                        close_frame(&mut ws, &mut out);
                        client_io.write_all(&out).await.unwrap();
                    }
                }
                if client_io.read_buf(&mut rbuf).await.unwrap() == 0 {
                    return frames;
                }
            }
        };
        let (res, got, frames) = tokio::join!(server, app, client);
        assert_eq!(res, Ok(()));
        assert_eq!(
            got,
            [stdin(1, 3), stdin(2, 3), ChannelMsg::Close(Channel::Stdin)]
        );
        assert_eq!(
            frames.last(),
            Some(&Message::Close(Some((1000, Bytes::new())))),
            "{frames:?}"
        );
    });
}

// -----------------------------------------------------------------------------
// Astra 6.2 R5: Ping flush ordering, write deadline vs. paused reads, timer-free Close.
// -----------------------------------------------------------------------------

/// A write gate shared by a test and [`GatedIo`]: while closed, writes and flushes park
/// (registering the waker) until the test opens it.
#[derive(Clone, Default)]
struct Gate(Arc<std::sync::Mutex<(bool, Option<std::task::Waker>)>>);

impl Gate {
    fn set_closed(&self, closed: bool) {
        let waker = {
            let mut g = self.0.lock().unwrap();
            g.0 = closed;
            if closed { None } else { g.1.take() }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn poll_open(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut g = self.0.lock().unwrap();
        if g.0 {
            g.1 = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

/// A transport whose writes and flushes wait for a [`Gate`].
struct GatedIo {
    io: DuplexStream,
    gate: Gate,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.gate.poll_open(cx));
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.gate.poll_open(cx));
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// R5 P1-1: a Ping requested while a data write is pending (inside the write deadline
/// guard) is put on the wire as soon as that write completes — before the writer idles —
/// so a responsive peer answers it and is never timed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_ping_requested_during_pending_write_is_sent_before_idle() {
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let gate = Gate::default();
    gate.set_closed(true);
    let (wire_set, mut backend) = ChannelSet::pair(4);
    let (ping_tx, ping_rx) = mpsc::channel(1);
    let cfg = ExecWsConfig {
        backpressure_ping_interval: Duration::from_secs(60),
        pong_timeout: Some(Duration::from_millis(300)),
        ..ExecWsConfig::default()
    };
    let server_task = tokio::spawn(serve_exec_with_options(
        GatedIo {
            io: server_io,
            gate: gate.clone(),
        },
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        None,
        1 << 20,
        ExecWsOptions {
            config: cfg,
            ping_rx: Some(ping_rx),
            ..ExecWsOptions::default()
        },
    ));
    let (peer, pongs) = ResponsivePeer::spawn(client_io);

    // A stdout write starts and stays pending on the closed gate...
    backend
        .tx
        .send(ChannelMsg::Data(
            Channel::Stdout,
            Bytes::from_static(b"out"),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // ...a Ping is requested meanwhile (its deadline starts now)...
    ping_tx.send(()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // ...and the write completes well before `pong_timeout`.
    gate.set_closed(false);

    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        pongs.load(Ordering::SeqCst) >= 1,
        "the Ping requested during a pending write never reached the wire"
    );
    assert!(
        !server_task.is_finished(),
        "a responsive peer was timed out: the Ping was not sent before idling"
    );

    peer.send_close().await;
    assert_eq!(
        timeout(Duration::from_secs(1), backend.rx.recv())
            .await
            .unwrap(),
        None
    );
    timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(peer.finish().await, "peer never saw the Close echo");
}

/// R5 P1-2: paused socket reads suspend only the Pong wait, never an in-progress write.
/// With an inbound frame parked (reads paused) AND the socket writer stalled, a requested
/// Ping's write still terminates within `pong_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_stalled_write_with_paused_reads_terminates_within_pong_timeout() {
    let (mut client_io, server_io) = tokio::io::duplex(1 << 20);
    let (wire_set, _backend) = ChannelSet::pair(1);
    let (ping_tx, ping_rx) = mpsc::channel(1);
    let cfg = ExecWsConfig {
        max_pending_events: 1,
        max_pending_bytes: 1024,
        backpressure_ping_interval: Duration::from_secs(60),
        pong_timeout: Some(Duration::from_millis(200)),
        close_send_timeout: Duration::from_secs(1),
    };
    let server_task = tokio::spawn(serve_exec_with_options(
        StalledWriter(server_io),
        Role::Server,
        ExecCodec::new(StreamProtocol::V5, Role::Server),
        wire_set,
        None,
        1 << 20,
        ExecWsOptions {
            config: cfg,
            ping_rx: Some(ping_rx),
            ..ExecWsOptions::default()
        },
    ));

    // f0 -> `set.tx` (never consumed), f1 -> queue, f2 parks: socket reads pause.
    client_io
        .write_all(&client_frames(&[stdin(0, 64), stdin(1, 64), stdin(2, 64)]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!server_task.is_finished());

    let started = std::time::Instant::now();
    ping_tx.send(()).await.unwrap();
    let res = timeout(Duration::from_secs(2), server_task)
        .await
        .expect("a stalled socket write outlived pong_timeout while reads were paused")
        .unwrap();
    assert_eq!(res, Err(Error::ConnectionClosed));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "took {:?}",
        started.elapsed()
    );
}

/// A transport whose every write, flush and shutdown returns `Poll::Pending` once (waking
/// itself immediately) before making progress.
struct YieldOnce {
    io: DuplexStream,
    write: bool,
    flush: bool,
    shutdown: bool,
}

impl YieldOnce {
    fn new(io: DuplexStream) -> Self {
        Self {
            io,
            write: false,
            flush: false,
            shutdown: false,
        }
    }
}

/// Alternate: `Pending` (self-woken) on one call, ready on the next.
fn yield_once(yielded: &mut bool, cx: &mut Context<'_>) -> Poll<()> {
    if *yielded {
        *yielded = false;
        Poll::Ready(())
    } else {
        *yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncRead for YieldOnce {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for YieldOnce {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(yield_once(&mut this.write, cx));
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(yield_once(&mut this.flush, cx));
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(yield_once(&mut this.shutdown, cx));
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// R5 P1-4: plain `serve_exec` arms no deadline, so an ordinary Close completes on a
/// current-thread runtime WITHOUT `enable_time()` even when the transport's Close write,
/// flush and shutdown each return `Poll::Pending` once (no `sleep_until`, no panic).
#[test]
fn ws_serve_exec_close_over_pending_transport_needs_no_time_driver() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (wire_set, mut backend) = ChannelSet::pair(8);
        let server = serve_exec(
            YieldOnce::new(server_io),
            Role::Server,
            ExecCodec::new(StreamProtocol::V5, Role::Server),
            wire_set,
            Some(EXEC_OPTS),
            1 << 20,
        );
        let app = async {
            backend
                .tx
                .send(ChannelMsg::Data(
                    Channel::Stdout,
                    Bytes::from_static(b"hello"),
                ))
                .await
                .unwrap();
            let mut got = Vec::new();
            while let Some(msg) = backend.rx.recv().await {
                got.push(msg);
            }
            got
        };
        let client = async {
            client_io
                .write_all(&client_frames(&[stdin(1, 3)]))
                .await
                .unwrap();
            let mut ws = WsCodec::new(Role::Client, 1 << 20);
            let mut rbuf = BytesMut::new();
            let mut frames = Vec::new();
            let mut closed = false;
            loop {
                while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                    let hello = matches!(&msg, Message::Binary(b) if &b[..] == b"\x01hello");
                    frames.push(msg);
                    if hello && !closed {
                        closed = true;
                        let mut out = BytesMut::new();
                        close_frame(&mut ws, &mut out);
                        client_io.write_all(&out).await.unwrap();
                    }
                }
                if client_io.read_buf(&mut rbuf).await.unwrap() == 0 {
                    return frames;
                }
            }
        };
        let (res, got, frames) = tokio::join!(server, app, client);
        assert_eq!(res, Ok(()));
        assert_eq!(got, [stdin(1, 3)]);
        assert_eq!(
            frames.last(),
            Some(&Message::Close(Some((1000, Bytes::new())))),
            "{frames:?}"
        );
    });
}
