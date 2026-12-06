//! Kubelet API connections: `SO_PEERCRED` admission, bounded per-connection output
//! queues, and cursor-based event streaming out of the journal's replay ring.
//!
//! * Admission: the peer uid must be in the allow-list (default: rt's own uid). The
//!   socket lives in a `0700` directory and is itself `0600`; `SO_PEERCRED` is the
//!   second fence (it also defeats an fd passed to an unprivileged process).
//! * Back-pressure: every connection owns a FIFO of encoded frames (+ fds). rt never
//!   blocks on a client: frames are flushed on `EPOLLOUT`; a connection whose queue
//!   exceeds [`MAX_OUT_BYTES`] is dropped (the kubelet reconnects and resubscribes
//!   from its last seq).
//! * Events: a subscribed connection holds a cursor (`next_seq`). [`Conn::pump_events`]
//!   copies pre-encoded frames from the ring while the queue is below
//!   [`EVENT_HIGH_WATER`]; a cursor that fell out of the ring gets `ResyncRequired`
//!   (never a silent gap) and must `Snapshot`.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use crate::api::{self, Frame, Response};
use crate::journal::Journal;
use crate::transport;

/// Max concurrent API connections.
pub const MAX_CONNS: usize = 64;
/// Per-connection queued-output limit; exceeded ⇒ connection dropped.
pub const MAX_OUT_BYTES: usize = 8 * 1024 * 1024;
/// Event streaming pauses while more than this is queued (resumes on `EPOLLOUT`).
pub const EVENT_HIGH_WATER: usize = 256 * 1024;

/// `SO_PEERCRED` uid admission.
#[must_use]
pub fn uid_allowed(uid: u32, allowed: &[u32]) -> bool {
    allowed.contains(&uid)
}

#[derive(Debug)]
struct Outgoing {
    bytes: Box<[u8]>,
    fds: Vec<OwnedFd>,
}

/// One kubelet connection.
#[derive(Debug)]
pub struct Conn {
    /// Socket (non-blocking).
    pub fd: OwnedFd,
    /// Peer uid / pid (`SO_PEERCRED`).
    pub peer: (u32, i32),
    out: VecDeque<Outgoing>,
    out_bytes: usize,
    /// Next event seq to stream (`Some` once subscribed).
    pub next_seq: Option<u64>,
    /// `EPOLLOUT` currently requested.
    pub want_out: bool,
    /// Wire protocol version spoken by this peer (`API_VERSION_V1` or `API_VERSION_V2`).
    pub proto: u8,
}

/// Outcome of a queue/flush operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    /// Everything queued was sent.
    Drained,
    /// Data remains; wait for `EPOLLOUT`.
    Blocked,
    /// Peer gone or over budget: drop the connection.
    Drop,
}

impl Conn {
    /// Wraps an accepted socket.
    #[must_use]
    pub fn new(fd: OwnedFd, peer: (u32, i32)) -> Self {
        Self {
            fd,
            peer,
            out: VecDeque::new(),
            out_bytes: 0,
            next_seq: None,
            want_out: false,
            proto: api::API_VERSION_V1,
        }
    }

    /// Bytes queued.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.out_bytes
    }

    /// Queues `frame` (+ fds) encoded at this connection's wire protocol version and tries to flush.
    pub fn send(&mut self, frame: &Frame, fds: Vec<OwnedFd>, scratch: &mut Vec<u8>) -> Flow {
        api::encode_frame_version(scratch, self.proto, frame);
        self.push_raw(scratch.as_slice().into(), fds)
    }

    /// Queues an already-encoded frame and tries to flush.
    pub fn push_raw(&mut self, bytes: Box<[u8]>, fds: Vec<OwnedFd>) -> Flow {
        if self.out_bytes + bytes.len() > MAX_OUT_BYTES {
            return Flow::Drop;
        }
        self.out_bytes += bytes.len();
        self.out.push_back(Outgoing { bytes, fds });
        self.flush()
    }

    /// Sends queued frames until `EAGAIN`.
    pub fn flush(&mut self) -> Flow {
        while let Some(o) = self.out.front() {
            let fds: Vec<BorrowedFd<'_>> = o.fds.iter().map(AsFd::as_fd).collect();
            match transport::send_frame(&self.fd, &o.bytes, &fds) {
                Ok(()) => {
                    if let Some(o) = self.out.pop_front() {
                        self.out_bytes -= o.bytes.len();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Flow::Blocked,
                Err(_) => return Flow::Drop,
            }
        }
        Flow::Drained
    }

    /// Streams ring events from the cursor while under [`EVENT_HIGH_WATER`].
    pub fn pump_events(&mut self, journal: &Journal, scratch: &mut Vec<u8>) -> Flow {
        let mut flow = Flow::Drained;
        while let Some(next) = self.next_seq {
            if next > journal.head_seq() || self.out_bytes > EVENT_HIGH_WATER {
                break;
            }
            let Some(e) = journal.entry(next) else {
                // Fell out of the ring: explicit resync, never a silent gap.
                self.next_seq = None;
                let resp = Response::ResyncRequired {
                    oldest_seq: journal.oldest_seq(),
                    head_seq: journal.head_seq(),
                };
                return self.send(&Frame::Response { req_id: 0, resp }, Vec::new(), scratch);
            };
            self.next_seq = Some(next + 1);
            flow = self.push_raw(e.frame.clone(), Vec::new());
            if flow == Flow::Drop {
                return flow;
            }
        }
        if flow == Flow::Drained && !self.out.is_empty() {
            Flow::Blocked
        } else {
            flow
        }
    }
}

/// Fixed-capacity connection table (index = epoll tag payload).
#[derive(Debug, Default)]
pub struct Conns {
    slots: Vec<Option<Conn>>,
}

impl Conns {
    /// Inserts; `None` if [`MAX_CONNS`] are open.
    pub fn insert(&mut self, c: Conn) -> Option<usize> {
        if let Some(i) = self.slots.iter().position(Option::is_none) {
            if let Some(s) = self.slots.get_mut(i) {
                *s = Some(c);
            }
            return Some(i);
        }
        if self.slots.len() >= MAX_CONNS {
            return None;
        }
        self.slots.push(Some(c));
        Some(self.slots.len() - 1)
    }

    /// Connection `i` (shared).
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&Conn> {
        self.slots.get(i).and_then(Option::as_ref)
    }

    /// Connection `i`.
    pub fn get_mut(&mut self, i: usize) -> Option<&mut Conn> {
        self.slots.get_mut(i).and_then(Option::as_mut)
    }

    /// Removes connection `i`.
    pub fn take(&mut self, i: usize) -> Option<Conn> {
        self.slots.get_mut(i).and_then(Option::take)
    }

    /// Indices of open connections.
    #[must_use]
    pub fn indices(&self) -> Vec<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|_| i))
            .collect()
    }

    /// Open connections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// No open connections.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::EventKind;
    use crate::ids::ContainerId;
    use crate::journal::JournalLimits;
    use rustix::net::{AddressFamily, SocketFlags, SocketType};

    fn pair() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap()
    }

    fn journal(tag: &str, ring: usize) -> Journal {
        let d = std::env::temp_dir().join(format!("rk-srv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let limits = JournalLimits {
            ring_events: ring,
            ..JournalLimits::default()
        };
        let (mut j, _) = Journal::open(&d, limits).unwrap();
        for _ in 0..10 {
            j.append(
                EventKind::ContainerRemoved(ContainerId::new("c1").unwrap()),
                1,
            )
            .unwrap();
        }
        j
    }

    fn recv_all(fd: &OwnedFd) -> Vec<Frame> {
        let mut buf = Vec::new();
        let mut v = Vec::new();
        while let Ok(Some((n, _))) = transport::recv_frame(fd, &mut buf) {
            v.push(api::decode_frame(buf.get(..n).unwrap()).unwrap());
        }
        v
    }

    #[test]
    fn uid_admission() {
        assert!(uid_allowed(0, &[0]));
        assert!(!uid_allowed(1000, &[0]));
    }

    #[test]
    fn cursor_streams_in_order_without_gaps_or_dups() {
        let j = journal("order", 64);
        let (a, b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let mut s = Vec::new();
        c.next_seq = Some(4);
        assert_eq!(c.pump_events(&j, &mut s), Flow::Drained);
        let seqs: Vec<u64> = recv_all(&b)
            .into_iter()
            .map(|f| match f {
                Frame::Event(e) => e.seq,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(seqs, (4..=10).collect::<Vec<_>>());
        assert_eq!(c.next_seq, Some(11));
    }

    #[test]
    fn evicted_cursor_gets_resync() {
        let j = journal("resync", 4);
        let (a, b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let mut s = Vec::new();
        c.next_seq = Some(2);
        c.pump_events(&j, &mut s);
        let frames = recv_all(&b);
        assert!(
            matches!(
                frames.as_slice(),
                [Frame::Response {
                    resp: Response::ResyncRequired {
                        oldest_seq: 7,
                        head_seq: 10
                    },
                    ..
                }]
            ),
            "{frames:?}"
        );
        assert_eq!(c.next_seq, None);
    }

    #[test]
    fn stalled_peer_blocks_then_drops_over_budget() {
        let (a, _b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let big: Box<[u8]> = vec![0u8; 64 * 1024].into();
        let mut saw_blocked = false;
        loop {
            match c.push_raw(big.clone(), Vec::new()) {
                Flow::Blocked => saw_blocked = true,
                Flow::Drained => {}
                Flow::Drop => break,
            }
        }
        assert!(saw_blocked && c.queued() <= MAX_OUT_BYTES);
    }

    #[test]
    fn conn_table_is_bounded() {
        let mut t = Conns::default();
        let mut keep = Vec::new();
        for _ in 0..MAX_CONNS {
            let (a, b) = pair();
            keep.push(b);
            assert!(t.insert(Conn::new(a, (0, 0))).is_some());
        }
        let (a, _b) = pair();
        assert!(t.insert(Conn::new(a, (0, 0))).is_none());
        assert!(t.take(3).is_some());
        let (a, _b) = pair();
        assert_eq!(t.insert(Conn::new(a, (0, 0))), Some(3));
        assert_eq!(t.len(), MAX_CONNS);
    }
}
