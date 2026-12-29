use super::*;

#[test]
fn idle_supervisor_defers_buffers_and_reclaims_conn_slots() {
    let (mut rt, _anchor_peer, dir) = testkit::rt("idle-mem");
    assert_eq!(rt.buf.capacity(), 0);
    assert_eq!(rt.scratch.capacity(), 0);
    assert_eq!(rt.logbuf.capacity(), 0);
    assert_eq!(rt.journal.scratch_capacity(), 0);
    assert_eq!(rt.conns.slot_count(), 0);
    assert_eq!(rt.conns.capacity(), 0);
    assert_eq!(rt.conn_serial.capacity(), 0);
    assert_eq!(rt.slots.capacity(), 0);

    // A small control handshake (Version) keeps `buf`/`scratch` tiny instead of
    // allocating 64/128 KiB buffers.
    let (srv_fd, cli_fd) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let idx = rt.conns.insert(Conn::new(srv_fd, (0, 1))).unwrap();
    rt.conn_serial.push(1);
    let mut req_bytes = Vec::new();
    assert!(crate::api::encode_frame(
        &mut req_bytes,
        &Frame::Request {
            req_id: 7,
            req: crate::api::Request::Version,
        },
    ));
    transport::send_frame(&cli_fd, &req_bytes, &[]).unwrap();
    rt.conn_ready(idx, epoll::EventFlags::IN);
    assert!(rt.buf.capacity() < 4096, "buf cap={}", rt.buf.capacity());
    assert!(
        rt.scratch.capacity() < 4096,
        "scratch cap={}",
        rt.scratch.capacity()
    );
    assert_eq!(rt.logbuf.capacity(), 0);
    let mut resp_buf = Vec::new();
    let (n, _) = transport::recv_frame(&cli_fd, &mut resp_buf)
        .unwrap()
        .unwrap();
    assert!(matches!(
        crate::api::decode_frame(resp_buf.get(..n).unwrap()),
        Ok(Frame::Response {
            req_id: 7,
            resp: crate::api::Response::Version { .. }
        })
    ));

    // Oversized `rt.buf` (> SCRATCH_CAP_LIMIT) is released once `conn_ready` drains.
    rt.buf = Vec::with_capacity(crate::api::MAX_FRAME);
    rt.conn_ready(idx, epoll::EventFlags::IN);
    assert_eq!(rt.buf.capacity(), 0);

    // Closing all connections reclaims both `conns` and `conn_serial`.
    let mut extra_peers = Vec::new();
    for _ in 0..8 {
        let (s, p) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let j = rt.conns.insert(Conn::new(s, (0, 2))).unwrap();
        if rt.conn_serial.len() <= j {
            rt.conn_serial.resize(j + 1, 1);
        }
        extra_peers.push(p);
    }
    for j in (0..rt.conns.slot_count()).rev() {
        rt.drop_conn(j);
    }
    assert_eq!(rt.conns.slot_count(), 0);
    assert_eq!(rt.conns.capacity(), 0);
    assert_eq!(rt.conn_serial.capacity(), 0);
    drop((cli_fd, extra_peers, rt));
    drop(std::fs::remove_dir_all(&dir));
}
