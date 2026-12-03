//! Regression tests for the Astra 6.2 / DeepSeek 1017 review findings (and the Astra 6.2
//! re-verification polish): session lifecycle, flow-control and header-cap hardening,
//! and exec channel enforcement.
//!
//! Most tests drive an `rk-stream` [`Session`] against a hand-rolled raw SPDY peer so
//! they can send exactly the hostile frames a real implementation never would.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rk_stream::spdy::frame::{self, Frame, goaway, kind, rst};
use rk_stream::spdy::headers::HeaderEncoder;
use rk_stream::spdy::session::{MAX_TRAILING_HEADER_BYTES, MAX_TRAILING_HEADER_FRAMES};
use rk_stream::spdy::{Headers, Session, SessionConfig, exec::ExecStreams};
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Error, Role, StreamOptions, StreamProtocol, TerminalSize,
    channel::status,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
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
