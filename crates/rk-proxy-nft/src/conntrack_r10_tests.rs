//! RC16FC-07-R10: audit2 r9's R9-4 and R9-6 against a socket-backed
//! [`NetlinkConntrackCleaner`]: a peer thread plays the kernel over a UNIX
//! `SEQPACKET` socketpair.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::thread::JoinHandle;

use super::r10_shim as shim;
use super::*;

/// How long the peer waits for a request it expects.
const PEER_WAIT: Duration = Duration::from_secs(2);

/// A UDP flow from a client to `10.96.120.1:53`, translated to
/// `10.244.120.<be>:5353`.
fn udp(be: u8, id: u32) -> CtEntry {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let udp = Protocol::Udp.number();
    let client = v4(203, 0, 113, 9);
    CtEntry {
        family: NFPROTO_IPV4,
        orig: CtTuple {
            src_ip: client,
            dst_ip: v4(10, 96, 120, 1),
            proto: udp,
            src_port: 4000,
            dst_port: 53,
        },
        reply: CtTuple {
            src_ip: v4(10, 244, 120, be),
            dst_ip: client,
            proto: udp,
            src_port: 5353,
            dst_port: 4000,
        },
        id: Some(id),
    }
}

/// A cleaner on one end (receive timeout `client_timeout`) and the peer's
/// end.
fn pair(client_timeout: Duration) -> (NetlinkConntrackCleaner, OwnedFd) {
    let (client, peer) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    sockopt::set_socket_timeout(&client, Timeout::Recv, Some(client_timeout)).expect("timeout");
    sockopt::set_socket_timeout(&peer, Timeout::Recv, Some(PEER_WAIT)).expect("timeout");
    (NetlinkConntrackCleaner::from_fd(client), peer)
}

/// The next request's `(type, seq, orig tuple)`, or `None` if none came
/// within the peer's wait.
fn next_request(peer: &OwnedFd) -> Option<(u16, u32, Option<CtTuple>)> {
    let mut buf = [0u8; 512];
    let (n, _) = rustix::net::recv(peer, &mut buf, RecvFlags::empty()).ok()?;
    let msg = buf.get(..n)?;
    let msg_type = u16::from_ne_bytes(msg.get(4..6)?.try_into().ok()?);
    let seq = u32::from_ne_bytes(msg.get(8..12)?.try_into().ok()?);
    let mut orig = None;
    for item in nla_iter(msg.get(NLMSG_HDRLEN + 4..).unwrap_or_default()) {
        let (kind, val) = item.ok()?;
        if kind & NLA_TYPE_MASK == CTA_TUPLE_ORIG {
            orig = parse_ct_tuple_attrs(val).ok()?;
        }
    }
    Some((msg_type, seq, orig))
}

fn send(peer: &OwnedFd, bytes: &[u8]) {
    rustix::net::send(peer, bytes, SendFlags::empty()).expect("peer send");
}

fn done(seq: u32, interrupted: bool) -> Vec<u8> {
    let flags = if interrupted { NLM_F_DUMP_INTR } else { 0 };
    let mut buf = Vec::with_capacity(20);
    let start = push_nlmsghdr(&mut buf, NLMSG_DONE, flags, seq);
    buf.extend_from_slice(&0i32.to_ne_bytes());
    finalize_nlmsg_at(&mut buf, start).expect("finalize");
    buf
}

fn ack(seq: u32, errno: i32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(36);
    let start = push_nlmsghdr(&mut buf, NLMSG_ERROR, 0, seq);
    buf.extend_from_slice(&errno.to_ne_bytes());
    buf.extend_from_slice(&[0u8; 16]);
    finalize_nlmsg_at(&mut buf, start).expect("finalize");
    buf
}

fn row(seq: u32, entry: &CtEntry) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    let start = push_nlmsghdr(&mut buf, ct_msg_type(IPCTNL_MSG_CT_NEW), 0, seq);
    push_nfgenmsg(&mut buf, entry.family, 0);
    let orig = encode_ct_tuple(&entry.orig).expect("orig");
    let reply = encode_ct_tuple(&entry.reply).expect("reply");
    push_nla(&mut buf, CTA_TUPLE_ORIG | NLA_F_NESTED, &orig).expect("orig");
    push_nla(&mut buf, CTA_TUPLE_REPLY | NLA_F_NESTED, &reply).expect("reply");
    if let Some(id) = entry.id {
        push_nla_be32(&mut buf, CTA_ID, id).expect("id");
    }
    finalize_nlmsg_at(&mut buf, start).expect("finalize");
    buf
}

/// Answers one dump request with `rows`, interrupted or not; `false` if no
/// dump request came.
fn answer_dump(peer: &OwnedFd, rows: &[CtEntry], interrupted: bool) -> bool {
    let Some((_, seq, _)) = next_request(peer) else {
        return false;
    };
    let mut msg: Vec<u8> = rows.iter().flat_map(|e| row(seq, e)).collect();
    msg.extend_from_slice(&done(seq, interrupted));
    send(peer, &msg);
    true
}

/// Answers delete requests with `errnos` in turn (`None`: stay silent) and
/// returns the orig tuple of every delete received; then, with `last`,
/// collects any further delete (none may follow).
fn answer_deletes(peer: &OwnedFd, errnos: &[Option<i32>], last: bool) -> Vec<CtTuple> {
    let mut seen = Vec::new();
    for errno in errnos {
        let Some((msg_type, seq, orig)) = next_request(peer) else {
            break;
        };
        assert_eq!(msg_type, ct_msg_type(IPCTNL_MSG_CT_DELETE));
        seen.push(orig.expect("delete carries its orig tuple"));
        if let Some(errno) = errno {
            send(peer, &ack(seq, *errno));
        }
    }
    if last {
        if let Some((_, _, orig)) = next_request(peer) {
            seen.extend(orig);
        }
    }
    seen
}

fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
    std::thread::spawn(f)
}

/// R9-4: a dump interrupted (`NLM_F_DUMP_INTR`) on all 5 attempts. The
/// cleaner still deletes the stale row of the last partial result
/// (upstream cleanup.go:51-59), then reports an incomplete pass, never a
/// clean one, so the family stays due. The next pass sees a complete dump
/// and deletes the stale entry on the unchanged target, leaving the live one.
#[test]
fn r10_r9_4_dump_intr_exhaustion_cleans_best_effort_then_recovers() {
    let (mut cleaner, peer) = pair(PEER_WAIT);
    let (stale, stale2, live) = (udp(9, 1), udp(8, 2), udp(1, 3));
    let peer_thread = spawn(move || {
        for _ in 0..4 {
            assert!(
                answer_dump(&peer, &[], true),
                "an interrupted dump is retried"
            );
        }
        assert!(answer_dump(&peer, &[stale, live], true), "5th attempt");
        let first = answer_deletes(&peer, &[Some(0)], false);
        assert!(answer_dump(&peer, &[stale2, live], false), "the next pass");
        let second = answer_deletes(&peer, &[Some(0)], true);
        (first, second)
    });
    let is_stale = |e: &CtEntry| e.reply.src_ip != live.reply.src_ip;
    let err = cleaner
        .evict_matching(NFPROTO_IPV4, is_stale)
        .expect_err("5 interrupted dumps are no clean pass");
    assert!(shim::is_incomplete(&err), "incomplete pass: {err}");
    assert_eq!(cleaner.evict_matching(NFPROTO_IPV4, is_stale).unwrap(), 1);
    let (first, second) = peer_thread.join().expect("peer");
    assert_eq!(first, vec![stale.orig], "best effort on the partial rows");
    assert_eq!(second, vec![stale2.orig]);
}

/// R9-6: the kernel refuses the first delete (`-EBUSY`); the second is
/// still sent and succeeds, and the pass reports the refusal.
#[test]
fn r10_r9_6_kernel_refusal_does_not_stop_the_next_delete() {
    let (mut cleaner, peer) = pair(PEER_WAIT);
    let (a, b) = (udp(8, 1), udp(9, 2));
    let peer_thread = spawn(move || {
        assert!(answer_dump(&peer, &[a, b], false));
        answer_deletes(&peer, &[Some(-16), Some(0)], true)
    });
    let err = cleaner
        .evict_matching(NFPROTO_IPV4, |_| true)
        .expect_err("refused");
    assert!(
        matches!(err.kind(), NftErrorKind::Kernel { errno: 16 }),
        "{err}"
    );
    assert_eq!(peer_thread.join().expect("peer"), vec![a.orig, b.orig]);
}

/// R9-6: the peer goes silent after the first delete. The cleaner's receive
/// timeout ends the pass with a transport error: no second delete is sent
/// into a dead socket.
#[test]
fn r10_r9_6_silent_peer_aborts_the_pass() {
    let (mut cleaner, peer) = pair(Duration::from_millis(300));
    let (a, b) = (udp(8, 1), udp(9, 2));
    let peer_thread = spawn(move || {
        assert!(answer_dump(&peer, &[a, b], false));
        answer_deletes(&peer, &[None], true)
    });
    let err = cleaner
        .evict_matching(NFPROTO_IPV4, |_| true)
        .expect_err("silent");
    assert!(
        !matches!(err.kind(), NftErrorKind::Kernel { .. }),
        "a transport error: {err}"
    );
    assert_eq!(
        peer_thread.join().expect("peer"),
        vec![a.orig],
        "the pass stops at the first unanswered delete"
    );
}

/// R9-6: a pass past its deadline stops before its next delete and reports
/// an incomplete pass.
#[test]
fn r10_r9_6_pass_deadline_stops_with_incomplete() {
    let (cleaner, peer) = pair(PEER_WAIT);
    let mut cleaner = shim::with_deadline(cleaner, Duration::ZERO);
    let a = udp(8, 1);
    let peer_thread = spawn(move || {
        assert!(answer_dump(&peer, &[a], false));
        answer_deletes(&peer, &[], true)
    });
    let err = cleaner
        .evict_matching(NFPROTO_IPV4, |_| true)
        .expect_err("deadline");
    assert!(shim::is_incomplete(&err), "incomplete pass: {err}");
    assert_eq!(peer_thread.join().expect("peer"), vec![], "no delete");
}

/// R11 (audit2 R10-3): the pass deadline holds INSIDE a multipart dump. A
/// peer streams rows on time but sends `NLMSG_DONE` only after 1.2 s; with
/// a 400 ms deadline the pass stops near the deadline as incomplete (no row
/// matched, so a late but complete dump would have looked clean). The next
/// pass does not read the abandoned reply: it runs on a fresh socket and
/// deletes its stale entry, while the old socket sees nothing more.
#[test]
fn r11_r10_3_deadline_stops_a_slow_dump_and_the_next_pass_gets_a_fresh_socket() {
    let (cleaner, peer) = pair(PEER_WAIT);
    let mut cleaner = shim::with_deadline(cleaner, Duration::from_millis(400));
    let (fresh, peer2) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    sockopt::set_socket_timeout(&fresh, Timeout::Recv, Some(PEER_WAIT)).expect("timeout");
    sockopt::set_socket_timeout(&peer2, Timeout::Recv, Some(PEER_WAIT)).expect("timeout");
    shim::with_replacement(&mut cleaner, fresh);
    let (live, stale) = (udp(1, 1), udp(9, 2));
    let slow = spawn(move || {
        let Some((_, seq, _)) = next_request(&peer) else {
            return Some("no dump request".to_owned());
        };
        for _ in 0..4 {
            // A closed reader (the cleaner gave up) is fine.
            rustix::net::send(&peer, &row(seq, &live), SendFlags::empty()).ok();
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(800));
        rustix::net::send(&peer, &done(seq, false), SendFlags::empty()).ok();
        next_request(&peer).map(|(t, _, _)| format!("old socket got request type {t}"))
    });
    let fresh_peer = spawn(move || {
        assert!(answer_dump(&peer2, &[live, stale], false), "fresh dump");
        answer_deletes(&peer2, &[Some(0)], true)
    });
    let is_stale = |e: &CtEntry| e.reply.src_ip == stale.reply.src_ip;
    let start = std::time::Instant::now();
    let err = cleaner
        .evict_matching(NFPROTO_IPV4, is_stale)
        .expect_err("a dump still running at the deadline is no clean pass");
    let took = start.elapsed();
    assert!(shim::is_incomplete(&err), "incomplete pass: {err}");
    assert!(
        took < Duration::from_millis(900),
        "stopped near the deadline: {took:?}"
    );
    assert_eq!(cleaner.evict_matching(NFPROTO_IPV4, is_stale).unwrap(), 1);
    assert_eq!(fresh_peer.join().expect("fresh peer"), vec![stale.orig]);
    assert_eq!(slow.join().expect("slow peer"), None);
}
