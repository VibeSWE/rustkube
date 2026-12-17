//! Rust ⇄ Rust end-to-end tests over in-memory transports.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rk_stream::spdy::frame::{self, rst};
use rk_stream::spdy::headers::HeaderDecoder;
use rk_stream::spdy::{
    Headers, SendFlowControl, Session, SessionConfig, exec::ExecStreams, portforward,
};
use rk_stream::ws::WsCodec;
use rk_stream::ws::{ExecCodec, WsTunnel, serve_exec};
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Error, Role, StreamOptions, StreamProtocol, TerminalSize,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 253) as u8).collect()
}

/// Server that replies with `x-echo: <streamtype>` and echoes every stream until FIN.
fn spawn_echo_server(server: Session) {
    tokio::spawn(async move {
        while let Some(mut stream) = server.accept().await {
            tokio::spawn(async move {
                let kind = stream.headers().get("streamtype").unwrap_or("").to_owned();
                stream
                    .reply(&Headers::new().with("x-echo", &kind), false)
                    .unwrap();
                while let Ok(Some(chunk)) = stream.recv().await {
                    if stream.send(&chunk).await.is_err() {
                        return;
                    }
                }
                drop(stream.close());
            });
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_echo_large_transfer_with_enforced_windows() {
    // Small windows force many WINDOW_UPDATE round trips; both ends are rk-stream, so
    // `Auto` sees SETTINGS and enforces flow control.
    let cfg = SessionConfig {
        initial_window_size: 8 * 1024,
        max_send_frame: 3000,
        ..SessionConfig::default()
    };
    let (client, server) = pair(cfg.clone(), cfg);
    spawn_echo_server(server);
    let stream = timeout(
        T,
        client.open_stream(Headers::new().with("streamType", "stdout"), false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        stream.reply_headers().unwrap().get("x-echo"),
        Some("stdout")
    );
    let payload = pattern(2 * 1024 * 1024 + 123);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&payload).await.unwrap();
        wr.shutdown().await.unwrap();
        wr
    });
    let mut got = Vec::new();
    timeout(T, rd.read_to_end(&mut got)).await.unwrap().unwrap();
    assert_eq!(got.len(), expected.len());
    assert!(got == expected);
    drop(writer.await.unwrap());
    timeout(T, client.ping()).await.unwrap().unwrap();
}

#[tokio::test]
async fn spdy_many_concurrent_streams_and_server_initiated_streams() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    // Server opens a stream towards the client (even id) while the client echoes.
    spawn_echo_server(client.clone());
    let s = timeout(
        T,
        server.open_stream(Headers::new().with("streamtype", "push"), false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(s.id() % 2, 0);
    s.send(b"from-server").await.unwrap();
    s.close().unwrap();
    let mut s = s;
    assert_eq!(
        &timeout(T, s.recv()).await.unwrap().unwrap().unwrap()[..],
        b"from-server"
    );
    assert_eq!(timeout(T, s.recv()).await.unwrap().unwrap(), None);
    timeout(T, server.ping()).await.unwrap().unwrap();

    spawn_echo_server(server);
    let mut tasks = Vec::new();
    for i in 0..32u32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = client
                .open_stream(Headers::new().with("streamtype", &i.to_string()), false)
                .await
                .unwrap();
            assert_eq!(s.id() % 2, 1);
            let msg = format!("hello-{i}").repeat(100);
            s.send(msg.as_bytes()).await.unwrap();
            s.close().unwrap();
            let mut got = Vec::new();
            while let Some(chunk) = s.recv().await.unwrap() {
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, msg.as_bytes());
        }));
    }
    for t in tasks {
        timeout(T, t).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn spdy_reset_and_goaway() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            let mut s = server.accept().await.unwrap();
            s.reply(&Headers::new(), false).unwrap();
            s.recv().await
        }
    });
    let s = client.open_stream(Headers::new(), false).await.unwrap();
    s.reset(rst::CANCEL);
    assert_eq!(
        timeout(T, accept).await.unwrap().unwrap(),
        Err(Error::StreamReset(rst::CANCEL))
    );
    assert_eq!(s.send(b"x").await, Err(Error::StreamReset(rst::CANCEL)));

    // A refused stream surfaces as a reset error on open.
    let refuse = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.unwrap().reset(rst::REFUSED_STREAM) }
    });
    assert_eq!(
        timeout(T, client.open_stream(Headers::new(), false))
            .await
            .unwrap()
            .unwrap_err(),
        Error::StreamReset(rst::REFUSED_STREAM)
    );
    refuse.await.unwrap();

    server.close();
    timeout(T, async {
        while !client.is_gone_away() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client.open_stream(Headers::new(), false).await.unwrap_err(),
        Error::GoneAway
    );
}

#[tokio::test]
async fn spdy_strict_receive_window_resets_overrunning_peer() {
    // The client ignores windows (like Go spdystream); the strict server resets the stream
    // instead of buffering beyond its 4 KiB window.
    let client_cfg = SessionConfig {
        send_flow_control: SendFlowControl::Ignore,
        ..SessionConfig::default()
    };
    let server_cfg = SessionConfig {
        initial_window_size: 4096,
        strict_recv_window: true,
        ..SessionConfig::default()
    };
    let (client, server) = pair(client_cfg, server_cfg);
    let accepted = tokio::spawn(async move {
        let s = server.accept().await.unwrap();
        s.reply(&Headers::new(), false).unwrap();
        // Never read; keep the stream alive.
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(s);
    });
    let s = client.open_stream(Headers::new(), false).await.unwrap();
    let err = timeout(T, async {
        loop {
            if let Err(err) = s.send(&[0u8; 4096]).await {
                return err;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(err, Error::StreamReset(rst::FLOW_CONTROL_ERROR));
    accepted.abort();
}

#[tokio::test]
async fn spdy_backpressure_without_peer_flow_control_does_not_lose_data() {
    // Peer ignores windows; the receiver applies TCP backpressure instead of growing its
    // buffers, and every byte still arrives once the reader catches up.
    let client_cfg = SessionConfig {
        send_flow_control: SendFlowControl::Ignore,
        ..SessionConfig::default()
    };
    let server_cfg = SessionConfig {
        initial_window_size: 4096,
        ..SessionConfig::default()
    };
    let (client, server) = pair(client_cfg, server_cfg);
    let total = 512 * 1024;
    let writer = tokio::spawn(async move {
        let s = client.open_stream(Headers::new(), false).await.unwrap();
        s.send(&pattern(total)).await.unwrap();
        s.close().unwrap();
        s
    });
    let mut s = server.accept().await.unwrap();
    s.reply(&Headers::new(), false).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // 512 KiB were pushed at a 4 KiB window: at most one 32 KiB frame may be buffered.
    let buffered = s.buffered_bytes();
    assert!(
        buffered > 0 && buffered <= 32 * 1024,
        "buffered {buffered} bytes"
    );
    let mut got = Vec::new();
    while let Some(chunk) = timeout(T, s.recv()).await.unwrap().unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert!(got == pattern(total));
    drop(writer.await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_exec_channel_set_end_to_end() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let opts = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: true,
        tty: true,
    };
    let proto = StreamProtocol::V4;

    // Server: accept streams, bridge to a fake container that upper-cases stdin.
    let server_task = tokio::spawn(async move {
        let streams = ExecStreams::accept(&server, opts, proto).await.unwrap();
        assert!(streams.stderr.is_none(), "tty exec has no stderr");
        let (front, mut backend) = ChannelSet::pair(8);
        let pump = tokio::spawn(streams.serve(front));
        let mut resizes = Vec::new();
        while let Some(msg) = backend.rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdin, data) => {
                    let upper = Bytes::from(data.to_ascii_uppercase());
                    backend
                        .tx
                        .send(ChannelMsg::Data(Channel::Stdout, upper))
                        .await
                        .unwrap();
                }
                ChannelMsg::Resize(size) => resizes.push(size),
                ChannelMsg::Close(Channel::Stdin) => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        backend
            .tx
            .send(ChannelMsg::Status(rk_stream::channel::status::exit_code(3)))
            .await
            .unwrap();
        drop(backend);
        pump.await.unwrap().unwrap();
        resizes
    });

    let streams = ExecStreams::open(&client, opts, proto).await.unwrap();
    let (front, mut user) = ChannelSet::pair(8);
    let pump = tokio::spawn(streams.run_client(front));
    user.tx
        .send(ChannelMsg::Resize(TerminalSize {
            width: 100,
            height: 30,
        }))
        .await
        .unwrap();
    user.tx
        .send(ChannelMsg::Data(
            Channel::Stdin,
            Bytes::from_static(b"echo hi\n"),
        ))
        .await
        .unwrap();
    let mut stdout = Vec::new();
    let status = loop {
        match timeout(T, user.rx.recv()).await.unwrap().unwrap() {
            ChannelMsg::Data(Channel::Stdout, data) => {
                stdout.extend_from_slice(&data);
                if stdout.ends_with(b"\n") {
                    user.tx
                        .send(ChannelMsg::Close(Channel::Stdin))
                        .await
                        .unwrap();
                }
            }
            ChannelMsg::Status(status) => break status,
            ChannelMsg::Close(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(stdout, b"ECHO HI\n");
    assert_eq!(
        rk_stream::channel::status::parse(&status).unwrap(),
        rk_stream::channel::status::Outcome::ExitCode(3)
    );
    timeout(T, pump).await.unwrap().unwrap().unwrap();
    assert_eq!(
        timeout(T, server_task).await.unwrap().unwrap(),
        vec![TerminalSize {
            width: 100,
            height: 30
        }]
    );
}

#[tokio::test]
async fn spdy_port_forward_pairing() {
    let (client, server) = pair(SessionConfig::default(), SessionConfig::default());
    let server_task = tokio::spawn(async move {
        let mut pairer = portforward::PortForwardPairer::new(16);
        let mut served = 0;
        while served < 2 {
            let stream = server.accept().await.unwrap();
            if let Some(mut pf) = pairer.push(stream).unwrap() {
                served += 1;
                tokio::spawn(async move {
                    let prefix = format!("{}#{}:", pf.port, pf.request_id);
                    while let Some(chunk) = pf.data.recv().await.unwrap() {
                        pf.data.send(prefix.as_bytes()).await.unwrap();
                        pf.data.send(&chunk).await.unwrap();
                    }
                    pf.data.close().unwrap();
                    pf.error.close().unwrap();
                });
            }
        }
        pairer.pending()
    });
    for (port, id) in [(8080u16, "0"), (9090, "1")] {
        let mut pf = timeout(T, portforward::open(&client, port, id))
            .await
            .unwrap()
            .unwrap();
        pf.data.send(b"ping").await.unwrap();
        pf.data.close().unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = timeout(T, pf.data.recv()).await.unwrap().unwrap() {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, format!("{port}#{id}:ping").as_bytes());
        assert_eq!(
            timeout(T, pf.error.recv()).await.unwrap().unwrap(),
            None,
            "no error text"
        );
    }
    assert_eq!(server_task.await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_v5_exec_end_to_end() {
    for proto in [StreamProtocol::V5, StreamProtocol::V4, StreamProtocol::V3] {
        let (a, b) = tokio::io::duplex(4096);
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: true,
        };
        let (server_front, mut backend) = ChannelSet::pair(8);
        let (client_front, mut user) = ChannelSet::pair(8);
        let server = tokio::spawn(serve_exec(
            b,
            Role::Server,
            ExecCodec::new(proto, Role::Server),
            server_front,
            Some(opts),
            1 << 20,
        ));
        let client = tokio::spawn(serve_exec(
            a,
            Role::Client,
            ExecCodec::new(proto, Role::Client),
            client_front,
            None,
            1 << 20,
        ));

        user.tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 7,
                height: 9,
            }))
            .await
            .unwrap();
        user.tx
            .send(ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"abc")))
            .await
            .unwrap();
        user.tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();

        assert_eq!(
            backend.rx.recv().await,
            Some(ChannelMsg::Resize(TerminalSize {
                width: 7,
                height: 9
            }))
        );
        assert_eq!(
            backend.rx.recv().await,
            Some(ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"abc")))
        );
        if proto.supports_close() {
            assert_eq!(
                backend.rx.recv().await,
                Some(ChannelMsg::Close(Channel::Stdin)),
                "[255, 0] half-close"
            );
        }
        backend
            .tx
            .send(ChannelMsg::Data(
                Channel::Stdout,
                Bytes::from_static(b"out"),
            ))
            .await
            .unwrap();
        backend
            .tx
            .send(ChannelMsg::Status(rk_stream::channel::status::success()))
            .await
            .unwrap();
        drop(backend); // backend done → server sends Close frame.

        assert_eq!(
            timeout(T, user.rx.recv()).await.unwrap(),
            Some(ChannelMsg::Data(
                Channel::Stdout,
                Bytes::from_static(b"out")
            ))
        );
        // v4+ carry the JSON `Status`; v1–v3 send nothing on success (plain-text error
        // channel, as kubelet does).
        let expected = proto
            .json_status()
            .then(|| ChannelMsg::Status(rk_stream::channel::status::success()));
        assert_eq!(timeout(T, user.rx.recv()).await.unwrap(), expected);
        drop(user);
        timeout(T, server).await.unwrap().unwrap().unwrap();
        timeout(T, client).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spdy_over_websocket_tunnel() {
    let (a, b) = tokio::io::duplex(8192);
    let (client, cconn) = Session::new(
        WsTunnel::new(a, Role::Client, 32 * 1024),
        Role::Client,
        SessionConfig::default(),
    );
    let (server, sconn) = Session::new(
        WsTunnel::new(b, Role::Server, 32 * 1024),
        Role::Server,
        SessionConfig::default(),
    );
    tokio::spawn(cconn);
    tokio::spawn(sconn);
    spawn_echo_server(server);
    let mut pf = timeout(T, portforward::open(&client, 80, "7"))
        .await
        .unwrap()
        .unwrap();
    let payload = pattern(300_000);
    let (data, _error) = (&mut pf.data, &pf.error);
    let (mut rd, mut wr) = tokio::io::split(data);
    let send = async {
        wr.write_all(&payload).await.unwrap();
        wr.shutdown().await.unwrap();
    };
    let mut got = Vec::new();
    let recv = rd.read_to_end(&mut got);
    let (_, n) = timeout(T, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    assert_eq!(n.unwrap(), payload.len());
    assert!(got == payload);
    timeout(T, client.ping()).await.unwrap().unwrap();
}

/// Deterministic garbage through every decoder: errors are fine, panics are not.
#[test]
fn decoders_reject_garbage_without_panicking() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..4000 {
        let len = (next() % 400) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        match round % 4 {
            // Plausible SPDY control-frame header.
            0 if bytes.len() > 8 => {
                bytes[0] = 0x80;
                bytes[1] = 3;
                bytes[2] = 0;
                bytes[3] = (next() % 10) as u8;
                bytes[5] = 0;
            }
            // Valid zlib+dictionary header followed by garbage deflate data.
            1 => bytes
                .splice(0..0, [0x78, 0xF9, 0xE3, 0xC6, 0xA7, 0xC2])
                .for_each(drop),
            _ => {}
        }
        let mut buf = BytesMut::from(&bytes[..]);
        while let Ok(Some(_)) = frame::decode(&mut buf, 1 << 16) {}
        drop(Headers::decode_block(&bytes));
        drop(HeaderDecoder::new(1 << 16).decode(&bytes));
        for role in [Role::Client, Role::Server] {
            let mut ws = WsCodec::new(role, 1 << 16);
            let mut buf = BytesMut::from(&bytes[..]);
            while let Ok(Some(_)) = ws.decode(&mut buf) {}
        }
        for proto in StreamProtocol::WEBSOCKET_PREFERENCE {
            for role in [Role::Client, Role::Server] {
                drop(ExecCodec::new(proto, role).decode(Bytes::from(bytes.clone())));
            }
        }
        for role in [Role::Client, Role::Server] {
            drop(
                rk_stream::ws::PortForwardCodec::new(role, vec![80, 443])
                    .unwrap()
                    .decode(Bytes::from(bytes.clone())),
            );
        }
        drop(TerminalSize::decode_stream(&bytes));
        drop(rk_stream::channel::status::parse(&bytes));
    }
}
