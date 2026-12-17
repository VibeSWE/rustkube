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
