//! Scripted peer for the transport cache. The independent h2 integration
//! suite exercises HPACK and flow control against real server machinery.

use super::*;
use std::os::unix::net::UnixListener;

fn accept(listener: &UnixListener) -> Conn {
    let (socket, _) = listener.accept().unwrap();
    let mut peer = Conn::new(socket, Instant::now() + Duration::from_secs(5), 4096);
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, PREFACE);
    assert_eq!(peer.read_frame().unwrap().ty, T_SETTINGS);
    peer.write_frame(T_SETTINGS, 0, 0, &[]).unwrap();
    peer
}

fn reply(peer: &mut Conn, stream: u32) {
    loop {
        let frame = peer.read_frame().unwrap();
        match frame.ty {
            T_HEADERS => {
                assert_eq!(frame.stream, stream);
                break;
            }
            T_WINDOW_UPDATE => assert_eq!(frame.stream, 0),
            T_SETTINGS => assert_eq!(frame.flags, F_ACK),
            other => panic!("unexpected frame {other}"),
        }
    }
    let frame = peer.read_frame().unwrap();
    assert_eq!(
        (frame.ty, frame.stream, frame.flags),
        (T_DATA, stream, F_END_STREAM)
    );
    assert_eq!(frame.payload.as_slice(), &[0; GRPC_PREFIX_LEN]);
    // Ensure the client can write its SETTINGS ACK before we close even
    // when the restarted server handles only one request.
    if stream == 1 {
        let ack = peer.read_frame().unwrap();
        assert_eq!((ack.ty, ack.flags), (T_SETTINGS, F_ACK));
    }
    let mut block = Vec::new();
    hpack::put_indexed(&mut block, 8);
    hpack::put_literal(&mut block, 31, b"", b"application/grpc");
    peer.write_frame(T_HEADERS, F_END_HEADERS, stream, &block)
        .unwrap();
    peer.write_frame(T_DATA, 0, stream, &[0, 0, 0, 0, 1, 42])
        .unwrap();
    block.clear();
    hpack::put_literal(&mut block, 0, b"grpc-status", b"0");
    peer.write_frame(T_HEADERS, F_END_HEADERS | F_END_STREAM, stream, &block)
        .unwrap();
}

#[test]
fn consecutive_calls_share_one_socket_then_reconnect_after_restart() {
    let path = std::env::temp_dir().join(format!("rk-kms-reuse-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let transport = UnixSocketTransport::new(&path);
    let call = || {
        let result = transport
            .call(KmsMethod::Status, &[], Duration::from_secs(2))
            .unwrap();
        assert_eq!(result.as_slice(), &[42]);
    };
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut peer = accept(&listener);
            for stream in [1, 3, 5] {
                reply(&mut peer, stream);
            }
        });
        for _ in 0..3 {
            call();
        }
        server.join().unwrap();
    });
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(listener);
    std::fs::remove_file(&path).unwrap();
    let restarted = UnixListener::bind(&path).unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| reply(&mut accept(&restarted), 1));
        call();
        server.join().unwrap();
    });
    std::fs::remove_file(path).unwrap();
}

struct TempSock(PathBuf);

impl TempSock {
    fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rk-kms-{label}-{}-{id}.sock", std::process::id()));
        drop(std::fs::remove_file(&path));
        Self(path)
    }
}

impl Drop for TempSock {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

fn seed_cached(transport: &UnixSocketTransport, stream: u32, since: Instant) -> Conn {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut conn = Conn::new(ours, deadline, 4096);
    conn.stream = stream;
    *transport.idle.lock().unwrap() = Some(CachedConn { conn, since });
    Conn::new(theirs, deadline, 4096)
}

fn read_request(peer: &mut Conn, stream: u32) {
    loop {
        let frame = peer.read_frame().unwrap();
        match frame.ty {
            T_HEADERS => {
                assert_eq!(frame.stream, stream);
                break;
            }
            T_WINDOW_UPDATE | T_SETTINGS => {}
            other => panic!("unexpected frame {other}"),
        }
    }
    let data = peer.read_frame().unwrap();
    assert_eq!(
        (data.ty, data.stream, data.flags),
        (T_DATA, stream, F_END_STREAM)
    );
}

fn pair_conn(deadline: Instant) -> (Conn, Conn) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    (
        Conn::new(ours, deadline, 4096),
        Conn::new(theirs, deadline, 4096),
    )
}

#[test]
fn cached_freshness_enforces_ttl_and_stream_id_bounds() {
    assert!(cached_is_fresh(Duration::ZERO, 1));
    assert!(cached_is_fresh(
        IDLE_TTL.saturating_sub(Duration::from_nanos(1)),
        LAST_STREAM - 2
    ));
    assert!(!cached_is_fresh(IDLE_TTL, 1));
    assert!(!cached_is_fresh(Duration::ZERO, LAST_STREAM));
    assert!(!cached_is_fresh(IDLE_TTL, LAST_STREAM));

    for (label, stream, age) in [
        ("ttl", 1, IDLE_TTL + Duration::from_millis(10)),
        ("stream", LAST_STREAM, Duration::ZERO),
    ] {
        let sock = TempSock::new(label);
        let listener = UnixListener::bind(&sock.0).unwrap();
        let transport = UnixSocketTransport::new(&sock.0);
        let _old_peer = seed_cached(&transport, stream, Instant::now().checked_sub(age).unwrap());
        std::thread::scope(|scope| {
            let server = scope.spawn(|| reply(&mut accept(&listener), 1));
            let res = transport
                .call(KmsMethod::Status, &[], Duration::from_secs(2))
                .unwrap();
            assert_eq!(res.as_slice(), &[42]);
            server.join().unwrap();
        });
    }
}

#[test]
fn retry_policy_protects_sent_encrypt_and_retries_safe_cases() {
    // 1. Non-Encrypt (Status) dropped after request sent -> retries on fresh socket.
    {
        let sock = TempSock::new("retry-status");
        let listener = UnixListener::bind(&sock.0).unwrap();
        let transport = UnixSocketTransport::new(&sock.0);
        let mut stale_peer = seed_cached(&transport, 1, Instant::now());
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                read_request(&mut stale_peer, 3);
                drop(stale_peer);
                reply(&mut accept(&listener), 1);
            });
            let res = transport
                .call(KmsMethod::Status, &[], Duration::from_secs(2))
                .unwrap();
            assert_eq!(res.as_slice(), &[42]);
            server.join().unwrap();
        });
    }

    // 2. Encrypt dropped after request sent -> fails closed without dialing again.
    {
        let sock = TempSock::new("no-retry-encrypt");
        let listener = UnixListener::bind(&sock.0).unwrap();
        listener.set_nonblocking(true).unwrap();
        let transport = UnixSocketTransport::new(&sock.0);
        let mut stale_peer = seed_cached(&transport, 1, Instant::now());
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                read_request(&mut stale_peer, 3);
                drop(stale_peer);
            });
            let err = transport
                .call(KmsMethod::Encrypt, &[], Duration::from_secs(2))
                .unwrap_err();
            assert_eq!(err.kind(), KmsErrorKind::ProviderUnavailable);
            server.join().unwrap();
        });
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    // 3. Encrypt whose write fails before request_sent (peer already gone) -> retries.
    {
        let sock = TempSock::new("retry-encrypt-unsent");
        let listener = UnixListener::bind(&sock.0).unwrap();
        let transport = UnixSocketTransport::new(&sock.0);
        let stale_peer = seed_cached(&transport, 1, Instant::now());
        drop(stale_peer);
        std::thread::scope(|scope| {
            let server = scope.spawn(|| reply(&mut accept(&listener), 1));
            let res = transport
                .call(KmsMethod::Encrypt, &[], Duration::from_secs(2))
                .unwrap();
            assert_eq!(res.as_slice(), &[42]);
            server.join().unwrap();
        });
    }

    // 4. Encrypt refused with RST_STREAM(REFUSED_STREAM) -> retries.
    {
        let sock = TempSock::new("retry-encrypt-refused");
        let listener = UnixListener::bind(&sock.0).unwrap();
        let transport = UnixSocketTransport::new(&sock.0);
        let mut stale_peer = seed_cached(&transport, 1, Instant::now());
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                read_request(&mut stale_peer, 3);
                stale_peer
                    .write_frame(T_RST_STREAM, 0, 3, &RST_REFUSED_STREAM.to_be_bytes())
                    .unwrap();
                reply(&mut accept(&listener), 1);
            });
            let res = transport
                .call(KmsMethod::Encrypt, &[], Duration::from_secs(2))
                .unwrap();
            assert_eq!(res.as_slice(), &[42]);
            server.join().unwrap();
        });
    }
}

#[test]
fn conn_io_and_stream_frames_cover_edge_cases() {
    let future = Instant::now() + Duration::from_secs(5);
    let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();

    // write_parts and read_exact only mark stale on ProviderUnavailable, not Timeout.
    let (mut conn, _peer) = pair_conn(past);
    assert_eq!(
        conn.write_parts(&mut [IoSlice::new(b"x")])
            .unwrap_err()
            .kind(),
        KmsErrorKind::Timeout
    );
    assert!(!conn.stale && !conn.draining);
    let mut b = [0u8; 1];
    assert_eq!(
        conn.read_exact(&mut b).unwrap_err().kind(),
        KmsErrorKind::Timeout
    );
    assert!(!conn.stale);

    let (mut conn, peer) = pair_conn(future);
    drop(peer);
    assert_eq!(
        conn.read_exact(&mut b).unwrap_err().kind(),
        KmsErrorKind::ProviderUnavailable
    );
    assert!(conn.stale);

    // process_one: WINDOW_UPDATE updates window; RST_STREAM on another stream is ignored.
    let (mut conn, mut peer) = pair_conn(future);
    peer.write_frame(T_WINDOW_UPDATE, 0, 0, &16u32.to_be_bytes())
        .unwrap();
    conn.process_one().unwrap();
    assert_eq!(conn.conn_window, DEFAULT_WINDOW + 16);
    peer.write_frame(T_RST_STREAM, 0, conn.stream + 2, &0u32.to_be_bytes())
        .unwrap();
    conn.process_one().unwrap();

    // on_rst_stream: only REFUSED_STREAM sets stale + refused.
    let (mut conn, _peer) = pair_conn(future);
    let _ = conn.on_rst_stream(&0u32.to_be_bytes());
    assert!(!conn.stale && !conn.refused);
    let _ = conn.on_rst_stream(&RST_REFUSED_STREAM.to_be_bytes());
    assert!(conn.stale && conn.refused);

    // on_data: guard conditions and incremental window replenishment.
    let (mut conn, mut peer) = pair_conn(future);
    assert_eq!(
        conn.on_data(0, 1, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.resp.got_headers = true;
    assert_eq!(
        conn.on_data(0, 3, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.resp.done = true;
    assert_eq!(
        conn.on_data(0, 1, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.resp.done = false;
    conn.consumed = RECV_WINDOW / 2 - 1;
    conn.stream_consumed = RECV_WINDOW / 2 - 1;
    conn.on_data(0, 1, &[0]).unwrap();
    assert_eq!(conn.consumed, 0);
    assert_eq!(conn.stream_consumed, 0);
    let f0 = peer.read_frame().unwrap();
    let f1 = peer.read_frame().unwrap();
    assert_eq!((f0.ty, f0.stream), (T_WINDOW_UPDATE, 0));
    assert_eq!((f1.ty, f1.stream), (T_WINDOW_UPDATE, 1));

    // on_headers: wrong stream and already done.
    let (mut conn, _peer) = pair_conn(future);
    assert_eq!(
        conn.on_headers(0, 3, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.resp.done = true;
    assert_eq!(
        conn.on_headers(0, 1, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );

    // on_continuation: requires in_block and matching stream.
    let (mut conn, _peer) = pair_conn(future);
    assert_eq!(
        conn.on_continuation(0, 1, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.resp.in_block = true;
    assert_eq!(
        conn.on_continuation(0, 3, &[]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.on_continuation(0, 1, &[]).unwrap();
}

#[test]
fn conn_window_update_and_goaway_cover_edge_cases() {
    let future = Instant::now() + Duration::from_secs(5);
    // on_window_update: zero, stream 0, self.stream, other stream, exact max, overflow.
    let (mut conn, _peer) = pair_conn(future);
    assert_eq!(
        conn.on_window_update(0, &0u32.to_be_bytes())
            .unwrap_err()
            .kind(),
        KmsErrorKind::ProtocolError
    );
    conn.on_window_update(0, &10u32.to_be_bytes()).unwrap();
    assert_eq!(conn.conn_window, DEFAULT_WINDOW + 10);
    assert_eq!(conn.stream_window, DEFAULT_WINDOW);
    conn.on_window_update(1, &20u32.to_be_bytes()).unwrap();
    assert_eq!(conn.stream_window, DEFAULT_WINDOW + 20);
    conn.on_window_update(3, &30u32.to_be_bytes()).unwrap();
    assert_eq!(conn.conn_window, DEFAULT_WINDOW + 10);
    assert_eq!(conn.stream_window, DEFAULT_WINDOW + 20);
    conn.conn_window = i64::from(0x7fff_ffff_u32) - 5;
    conn.on_window_update(0, &5u32.to_be_bytes()).unwrap();
    assert_eq!(conn.conn_window, i64::from(0x7fff_ffff_u32));
    conn.conn_window = i64::from(0x7fff_ffff_u32) - 5;
    assert_eq!(
        conn.on_window_update(0, &6u32.to_be_bytes())
            .unwrap_err()
            .kind(),
        KmsErrorKind::ProtocolError
    );
    assert_eq!(
        conn.on_window_update(0, &7u32.to_be_bytes())
            .unwrap_err()
            .kind(),
        KmsErrorKind::ProtocolError
    );

    // on_goaway: length check, reserved bit masking, boundary comparisons, done flag.
    let goaway_payload = |last: u32, extra: &[u8]| {
        let mut p = Vec::with_capacity(8 + extra.len());
        p.extend_from_slice(&last.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(extra);
        p
    };
    let (mut conn, _peer) = pair_conn(future);
    conn.stream = 3;
    assert_eq!(
        conn.on_goaway(&[0u8; 7]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
    conn.on_goaway(&goaway_payload(5, &[1])).unwrap();
    assert!(conn.goaway && !conn.stale);
    conn.on_goaway(&goaway_payload(3, &[])).unwrap();
    assert!(!conn.stale);
    let (mut conn, _peer) = pair_conn(future);
    conn.stream = 3;
    conn.resp.done = true;
    conn.on_goaway(&goaway_payload(1, &[])).unwrap();
    assert!(!conn.stale);
    let (mut conn, _peer) = pair_conn(future);
    conn.stream = 3;
    assert_eq!(
        conn.on_goaway(&goaway_payload(0x8000_0001, &[]))
            .unwrap_err()
            .kind(),
        KmsErrorKind::ProviderUnavailable
    );
    assert!(conn.stale && conn.refused);
    let (mut conn, _peer) = pair_conn(future);
    conn.stream = 3;
    assert_eq!(
        conn.on_goaway(&goaway_payload(1, &[])).unwrap_err().kind(),
        KmsErrorKind::ProviderUnavailable
    );
}
