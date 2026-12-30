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
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::api::{self, Frame, Response};
use crate::journal::Journal;
use crate::transport;

/// Max concurrent API connections.
pub const MAX_CONNS: usize = 64;
/// Per-connection queued-output limit; exceeded ⇒ connection dropped.
pub const MAX_OUT_BYTES: usize = 8 * 1024 * 1024;
/// Event streaming pauses while more than this is queued (resumes on `EPOLLOUT`).
pub const EVENT_HIGH_WATER: usize = 256 * 1024;
/// How long an `ExecOwned` reply waits after `sendmsg` for [`crate::api::Request::ExecAck`]
/// before rt concludes the reply was lost and `SIGKILL`s the exec process.
pub const EXEC_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Runtime-side kill ownership of an exec'd process until its reply is
/// delivered (and, for `ExecOwned`, acknowledged by the client). Dropping an
/// armed guard immediately `SIGKILL`s the process through its pidfd.
#[derive(Debug)]
pub struct ExecGuard {
    pidfd: Option<OwnedFd>,
}

impl ExecGuard {
    /// Arms a kill-on-drop guard for `pidfd`.
    #[must_use]
    pub fn new(pidfd: OwnedFd) -> Self {
        Self { pidfd: Some(pidfd) }
    }

    /// Releases ownership without killing the process.
    pub fn disarm(&mut self) {
        self.pidfd = None;
    }
}

impl Drop for ExecGuard {
    fn drop(&mut self) {
        if let Some(pidfd) = self.pidfd.take() {
            let _ignored =
                rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
        }
    }
}

/// Kill-ownership handoff policy attached to an outgoing `Response::Exec` frame.
#[derive(Debug)]
pub enum ExecHandoff {
    /// Legacy `Request::Exec`: kill if `sendmsg` fails or the connection drops
    /// before `sendmsg`; disarmed as soon as `sendmsg` succeeds.
    UntilSent(ExecGuard),
    /// `Request::ExecOwned`: retain kill ownership even after `sendmsg` succeeds
    /// until `Request::ExecAck { exec_req_id }` arrives on this connection (or
    /// the connection closes / `timeout` elapses).
    UntilAck {
        /// Request id of the `ExecOwned` call.
        req_id: u32,
        /// Armed pidfd guard.
        guard: ExecGuard,
        /// Ack deadline window after `sendmsg` succeeds.
        timeout: Duration,
    },
}

/// `SO_PEERCRED` uid admission.
#[must_use]
pub fn uid_allowed(uid: u32, allowed: &[u32]) -> bool {
    allowed.contains(&uid)
}

#[derive(Debug)]
struct Outgoing {
    bytes: Arc<[u8]>,
    fds: Vec<OwnedFd>,
    handoff: Option<ExecHandoff>,
}

/// Sends a frame (+ up to [`api::MAX_API_FDS`] fds) using a stack array of
/// `BorrowedFd`s (zero heap allocation).
fn send_with_stack_fds(sock: &OwnedFd, bytes: &[u8], fds: &[OwnedFd]) -> io::Result<()> {
    if fds.is_empty() {
        return transport::send_frame(sock, bytes, &[]);
    }
    if fds.len() > api::MAX_API_FDS {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut stack = [sock.as_fd(); api::MAX_API_FDS];
    for (dst, src) in stack.iter_mut().zip(fds.iter()) {
        *dst = src.as_fd();
    }
    let slice = stack.get(..fds.len()).unwrap_or_default();
    transport::send_frame(sock, bytes, slice)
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
    /// `ExecOwned` replies already sent on the socket, awaiting client `ExecAck`.
    pending_exec_acks: Vec<(u32, ExecGuard, Instant)>,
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
            pending_exec_acks: Vec::new(),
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

    /// Sends (or queues on `WouldBlock`) `frame` (+ fds) encoded at this
    /// connection's wire protocol version.
    ///
    /// When the output queue is empty, attempts a direct `sendmsg` straight
    /// from `scratch` using a stack fd array so the common unblocked path
    /// performs zero heap allocations.
    pub fn send(&mut self, frame: &Frame, fds: Vec<OwnedFd>, scratch: &mut Vec<u8>) -> Flow {
        api::encode_frame_version(scratch, self.proto, frame);
        let flow = self.send_encoded(scratch.as_slice(), fds, None);
        crate::rt::reset_scratch(scratch);
        flow
    }

    /// Sends (or queues on `WouldBlock`) an exec response frame (+ fds) encoded
    /// at this connection's wire protocol version with kill-on-drop `handoff`
    /// protection.
    pub fn send_exec(
        &mut self,
        frame: &Frame,
        fds: Vec<OwnedFd>,
        handoff: ExecHandoff,
        scratch: &mut Vec<u8>,
    ) -> Flow {
        api::encode_frame_version(scratch, self.proto, frame);
        let flow = self.send_encoded(scratch.as_slice(), fds, Some(handoff));
        crate::rt::reset_scratch(scratch);
        flow
    }

    /// Sends (or queues on `WouldBlock`) an already-encoded frame slice without
    /// allocating an `Arc<[u8]>` unless the socket blocks.
    pub(crate) fn send_raw_slice(&mut self, bytes: &[u8], fds: Vec<OwnedFd>) -> Flow {
        self.send_encoded(bytes, fds, None)
    }

    fn send_encoded(
        &mut self,
        bytes: &[u8],
        fds: Vec<OwnedFd>,
        handoff: Option<ExecHandoff>,
    ) -> Flow {
        if self.out.is_empty() {
            if bytes.len() > MAX_OUT_BYTES {
                return Flow::Drop;
            }
            match send_with_stack_fds(&self.fd, bytes, &fds) {
                Ok(()) => {
                    self.complete_handoff(handoff);
                    return Flow::Drained;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.out_bytes += bytes.len();
                    self.out.push_back(Outgoing {
                        bytes: Arc::from(bytes),
                        fds,
                        handoff,
                    });
                    return Flow::Blocked;
                }
                Err(_) => return Flow::Drop,
            }
        }
        self.push_raw_with_handoff(Arc::from(bytes), fds, handoff)
    }

    fn complete_handoff(&mut self, handoff: Option<ExecHandoff>) {
        match handoff {
            None => {}
            Some(ExecHandoff::UntilSent(mut guard)) => guard.disarm(),
            Some(ExecHandoff::UntilAck {
                req_id,
                guard,
                timeout,
            }) => {
                self.pending_exec_acks
                    .push((req_id, guard, Instant::now() + timeout));
            }
        }
    }

    /// Disarms kill ownership for a sent `ExecOwned` response once the client
    /// acknowledges receipt via `Request::ExecAck`.
    pub fn ack_exec(&mut self, exec_req_id: u32) -> bool {
        if let Some(pos) = self
            .pending_exec_acks
            .iter()
            .position(|(id, _, _)| *id == exec_req_id)
        {
            let (_, mut guard, _) = self.pending_exec_acks.swap_remove(pos);
            guard.disarm();
            if self.pending_exec_acks.is_empty() && self.pending_exec_acks.capacity() > 8 {
                self.pending_exec_acks = Vec::new();
            }
            true
        } else {
            false
        }
    }

    /// Earliest `ExecAck` deadline on this connection, if any.
    #[must_use]
    pub fn next_exec_ack_deadline(&self) -> Option<Instant> {
        self.pending_exec_acks.iter().map(|(_, _, d)| *d).min()
    }

    /// Kills (drops) any unacknowledged `ExecOwned` whose deadline passed.
    pub fn expire_exec_acks(&mut self, now: Instant) -> usize {
        let before = self.pending_exec_acks.len();
        self.pending_exec_acks.retain(|(_, _, d)| *d > now);
        if self.pending_exec_acks.is_empty() && self.pending_exec_acks.capacity() > 8 {
            self.pending_exec_acks = Vec::new();
        }
        before.saturating_sub(self.pending_exec_acks.len())
    }

    /// R3 P1-2: `SIGKILL`s every exec this connection still owns — sent
    /// `ExecOwned` replies awaiting `ExecAck` **and** exec replies still
    /// queued behind a full socket — and returns how many. Called right
    /// before `Reexec` replaces the process image: `execve` closes the
    /// `O_CLOEXEC` pidfds without running any [`ExecGuard`] `Drop`, and the
    /// connections (hence any later `ExecAck`) die with the old image, so an
    /// unacknowledged exec would otherwise be orphaned.
    pub fn abort_exec_handoffs(&mut self) -> usize {
        let mut killed = self.pending_exec_acks.len();
        self.pending_exec_acks.clear(); // each dropped guard SIGKILLs its process
        for o in &mut self.out {
            if let Some(handoff) = o.handoff.take() {
                killed += 1;
                drop(handoff); // armed guard ⇒ SIGKILL
            }
        }
        killed
    }

    /// Sends (or queues on `WouldBlock`) an already-encoded shared frame.
    pub fn push_raw(&mut self, bytes: Arc<[u8]>, fds: Vec<OwnedFd>) -> Flow {
        if self.out.is_empty() {
            if bytes.len() > MAX_OUT_BYTES {
                return Flow::Drop;
            }
            match send_with_stack_fds(&self.fd, &bytes, &fds) {
                Ok(()) => return Flow::Drained,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.out_bytes += bytes.len();
                    self.out.push_back(Outgoing {
                        bytes,
                        fds,
                        handoff: None,
                    });
                    return Flow::Blocked;
                }
                Err(_) => return Flow::Drop,
            }
        }
        self.push_raw_with_handoff(bytes, fds, None)
    }

    fn push_raw_with_handoff(
        &mut self,
        bytes: Arc<[u8]>,
        fds: Vec<OwnedFd>,
        handoff: Option<ExecHandoff>,
    ) -> Flow {
        if self.out_bytes + bytes.len() > MAX_OUT_BYTES {
            return Flow::Drop;
        }
        self.out_bytes += bytes.len();
        self.out.push_back(Outgoing {
            bytes,
            fds,
            handoff,
        });
        self.flush()
    }

    /// Sends queued frames until `EAGAIN`.
    pub fn flush(&mut self) -> Flow {
        while let Some(o) = self.out.front() {
            match send_with_stack_fds(&self.fd, &o.bytes, &o.fds) {
                Ok(()) => {
                    if let Some(o) = self.out.pop_front() {
                        self.out_bytes -= o.bytes.len();
                        self.complete_handoff(o.handoff);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Flow::Blocked,
                Err(_) => return Flow::Drop,
            }
        }
        if self.out.is_empty() && self.out.capacity() > 64 {
            self.out = VecDeque::new();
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
            flow = self.push_raw(Arc::clone(&e.frame), Vec::new());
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

    /// Removes connection `i`, trimming trailing empty slots and releasing the
    /// backing table once no connections remain open.
    pub fn take(&mut self, i: usize) -> Option<Conn> {
        let conn = self.slots.get_mut(i).and_then(Option::take)?;
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        if self.slots.is_empty() {
            self.slots = Vec::new();
        }
        Some(conn)
    }

    /// Upper bound (exclusive) of connection slot indices; slots below it may be
    /// closed. Lets the per-wakeup tick walk the table without collecting
    /// [`Self::indices`].
    #[must_use]
    pub(crate) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn capacity(&self) -> usize {
        self.slots.capacity()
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

    /// Earliest `ExecAck` deadline across all open connections.
    #[must_use]
    pub fn next_exec_ack_deadline(&self) -> Option<Instant> {
        self.slots
            .iter()
            .flatten()
            .filter_map(Conn::next_exec_ack_deadline)
            .min()
    }

    /// Expires (kills) all overdue unacknowledged `ExecOwned` replies across
    /// every connection; returns how many were expired.
    pub fn expire_exec_acks(&mut self, now: Instant) -> usize {
        self.slots
            .iter_mut()
            .flatten()
            .map(|c| c.expire_exec_acks(now))
            .sum()
    }

    /// [`Conn::abort_exec_handoffs`] across every connection (pre-`Reexec`).
    pub fn abort_exec_handoffs(&mut self) -> usize {
        self.slots
            .iter_mut()
            .flatten()
            .map(Conn::abort_exec_handoffs)
            .sum()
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
        drop(std::fs::remove_dir_all(&d));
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
        let big: Arc<[u8]> = Arc::from(vec![0u8; 64 * 1024]);
        let mut saw_blocked = false;
        loop {
            match c.push_raw(Arc::clone(&big), Vec::new()) {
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

    /// The tick walks `0..slot_count()` in place: that visits exactly the open
    /// connections `indices()` lists, holes included.
    #[test]
    fn slot_range_covers_exactly_the_open_indices() {
        let mut t = Conns::default();
        assert_eq!(t.slot_count(), 0);
        let mut keep = Vec::new();
        for _ in 0..5 {
            let (a, b) = pair();
            keep.push(b);
            assert!(t.insert(Conn::new(a, (0, 0))).is_some());
        }
        assert!(t.take(1).is_some());
        assert!(t.take(4).is_some());
        let walked: Vec<usize> = (0..t.slot_count())
            .filter(|&i| t.get(i).is_some())
            .collect();
        assert_eq!(walked, t.indices());
        assert_eq!(walked, [0, 2, 3]);
        assert_eq!(t.slot_count(), 4, "trailing closed slot trimmed");
    }

    #[test]
    fn conns_trims_trailing_holes_and_releases_table_when_empty() {
        let mut t = Conns::default();
        let mut peers = Vec::new();
        for _ in 0..10 {
            let (a, b) = pair();
            peers.push(b);
            assert!(t.insert(Conn::new(a, (0, 0))).is_some());
        }
        assert_eq!(t.slot_count(), 10);
        for i in (5..10).rev() {
            assert!(t.take(i).is_some());
        }
        assert_eq!(t.slot_count(), 5);
        assert_eq!(t.indices(), [0, 1, 2, 3, 4]);
        for i in 0..5 {
            assert!(t.take(i).is_some());
        }
        assert_eq!(t.slot_count(), 0);
        assert_eq!(t.capacity(), 0);
        let (a, _b) = pair();
        assert_eq!(t.insert(Conn::new(a, (0, 0))), Some(0));
    }

    fn spawn_sleeper() -> (std::process::Child, OwnedFd) {
        let child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        (child, pidfd)
    }

    /// R2 P1-3: runtime-side kill ownership kills an exec process whenever
    /// `sendmsg` fails (`Flow::Drop`), the connection drops before `ExecAck`,
    /// or `ExecAck` expires — and disarms cleanly once `ExecAck` arrives.
    #[test]
    fn exec_guard_kills_on_lost_reply_and_disarms_on_ack() {
        use std::os::unix::process::ExitStatusExt as _;

        let exec_frame = |req_id: u32, pid: i32| Frame::Response {
            req_id,
            resp: Response::Exec { pid, tty: false },
        };
        let mut scratch = Vec::new();

        // 1. Peer already closed -> send_exec returns Flow::Drop -> drop(conn) SIGKILLs.
        let (mut child, pidfd) = spawn_sleeper();
        let (a, b) = pair();
        drop(b);
        let mut c = Conn::new(a, (0, 1));
        let guard = ExecGuard::new(pidfd.try_clone().unwrap());
        let flow = c.send_exec(
            &exec_frame(1, i32::try_from(child.id()).unwrap()),
            vec![pidfd],
            ExecHandoff::UntilSent(guard),
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drop);
        drop(c);
        let st = child.wait().unwrap();
        assert_eq!(st.signal(), Some(9));

        // 2. Reply sent into kernel buffer, then client closes without ExecAck -> SIGKILL.
        let (mut child, pidfd) = spawn_sleeper();
        let (a, b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let guard = ExecGuard::new(pidfd.try_clone().unwrap());
        let flow = c.send_exec(
            &exec_frame(2, i32::try_from(child.id()).unwrap()),
            vec![pidfd],
            ExecHandoff::UntilAck {
                req_id: 2,
                guard,
                timeout: EXEC_ACK_TIMEOUT,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert!(c.next_exec_ack_deadline().is_some());
        drop(b);
        drop(c);
        let st = child.wait().unwrap();
        assert_eq!(st.signal(), Some(9));

        // 3. Reply sent, ExecAck deadline expires -> expire_exec_acks SIGKILLs.
        let (mut child, pidfd) = spawn_sleeper();
        let (a, _b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let guard = ExecGuard::new(pidfd.try_clone().unwrap());
        let flow = c.send_exec(
            &exec_frame(3, i32::try_from(child.id()).unwrap()),
            vec![pidfd],
            ExecHandoff::UntilAck {
                req_id: 3,
                guard,
                timeout: Duration::ZERO,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert_eq!(
            c.expire_exec_acks(Instant::now() + Duration::from_millis(1)),
            1
        );
        let st = child.wait().unwrap();
        assert_eq!(st.signal(), Some(9));

        // 4. Reply sent and ExecAck received -> disarmed, process stays alive after Conn drop.
        let (mut child, pidfd) = spawn_sleeper();
        let (a, _b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let guard = ExecGuard::new(pidfd.try_clone().unwrap());
        let flow = c.send_exec(
            &exec_frame(4, i32::try_from(child.id()).unwrap()),
            vec![pidfd],
            ExecHandoff::UntilAck {
                req_id: 4,
                guard,
                timeout: EXEC_ACK_TIMEOUT,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert!(c.ack_exec(4));
        assert!(c.next_exec_ack_deadline().is_none());
        drop(c);
        assert!(child.try_wait().unwrap().is_none());
        drop(child.kill());
        drop(child.wait());
    }

    /// R3 P1-2: right before `Reexec`, every exec still owned by a connection
    /// — a sent `ExecOwned` reply awaiting `ExecAck`, and an exec reply still
    /// queued behind a full socket — is `SIGKILL`ed (never orphaned by
    /// `execve` closing the pidfds without `Drop`); an acknowledged exec
    /// belongs to its client and survives.
    #[test]
    fn abort_exec_handoffs_kills_every_unacknowledged_exec_before_reexec() {
        use std::os::unix::process::ExitStatusExt as _;

        let exec_frame = |req_id: u32, child: &std::process::Child| Frame::Response {
            req_id,
            resp: Response::Exec {
                pid: i32::try_from(child.id()).unwrap(),
                tty: false,
            },
        };
        let mut scratch = Vec::new();
        let mut conns = Conns::default();
        let mut peers = Vec::new();

        // 1. Reply sent, `ExecAck` still outstanding.
        let (mut unacked, pidfd) = spawn_sleeper();
        let (a, b) = pair();
        peers.push(b);
        let mut c = Conn::new(a, (0, 1));
        let flow = c.send_exec(
            &exec_frame(1, &unacked),
            vec![pidfd.try_clone().unwrap()],
            ExecHandoff::UntilAck {
                req_id: 1,
                guard: ExecGuard::new(pidfd),
                timeout: EXEC_ACK_TIMEOUT,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert!(c.next_exec_ack_deadline().is_some());
        conns.insert(c).unwrap();

        // 2. Reply still queued behind a full socket buffer (never sent).
        let (mut queued, pidfd) = spawn_sleeper();
        let (a, b) = pair();
        peers.push(b);
        let mut c = Conn::new(a, (0, 1));
        let big: Arc<[u8]> = Arc::from(vec![0u8; 64 * 1024]);
        while c.push_raw(Arc::clone(&big), Vec::new()) != Flow::Blocked {}
        let flow = c.send_exec(
            &exec_frame(2, &queued),
            vec![pidfd.try_clone().unwrap()],
            ExecHandoff::UntilAck {
                req_id: 2,
                guard: ExecGuard::new(pidfd),
                timeout: EXEC_ACK_TIMEOUT,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Blocked);
        conns.insert(c).unwrap();

        // 3. Acknowledged: the client owns it now.
        let (mut acked, pidfd) = spawn_sleeper();
        let (a, b) = pair();
        peers.push(b);
        let mut c = Conn::new(a, (0, 1));
        let flow = c.send_exec(
            &exec_frame(3, &acked),
            vec![pidfd.try_clone().unwrap()],
            ExecHandoff::UntilAck {
                req_id: 3,
                guard: ExecGuard::new(pidfd),
                timeout: EXEC_ACK_TIMEOUT,
            },
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert!(c.ack_exec(3));
        conns.insert(c).unwrap();

        assert_eq!(conns.abort_exec_handoffs(), 2);
        assert_eq!(unacked.wait().unwrap().signal(), Some(9));
        assert_eq!(queued.wait().unwrap().signal(), Some(9));
        assert!(conns.next_exec_ack_deadline().is_none());
        assert_eq!(conns.abort_exec_handoffs(), 0, "idempotent");
        assert!(acked.try_wait().unwrap().is_none(), "acked exec survives");
        drop(acked.kill());
        drop(acked.wait());
        drop(peers);
    }

    #[test]
    fn direct_send_bypasses_queue_and_arc_fanout_shares_ring_frames() {
        let j = journal("fanout", 64);

        // 1. Direct send on empty queue sends straight to the kernel socket without
        //    allocating into `out`.
        let (a, b) = pair();
        let mut c = Conn::new(a, (0, 1));
        let mut scratch = Vec::with_capacity(128 * 1024);
        let flow = c.send(
            &Frame::Response {
                req_id: 7,
                resp: Response::Ok,
            },
            Vec::new(),
            &mut scratch,
        );
        assert_eq!(flow, Flow::Drained);
        assert_eq!(c.out.capacity(), 0, "direct send never allocated out queue");
        assert!(
            scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
            "oversized scratch released after send"
        );
        let frames = recv_all(&b);
        assert_eq!(frames.len(), 1);

        // 2. When two subscribers stall (socket buffer full), `pump_events` queues
        //    `Arc::clone`s pointing to the exact same `RingEntry::frame` allocation.
        let (a1, b1) = pair();
        let (a2, b2) = pair();
        let mut c1 = Conn::new(a1, (0, 1));
        let mut c2 = Conn::new(a2, (0, 2));
        let filler: Arc<[u8]> = Arc::from(vec![0u8; 64 * 1024]);
        while c1.push_raw(Arc::clone(&filler), Vec::new()) != Flow::Blocked {}
        while c2.push_raw(Arc::clone(&filler), Vec::new()) != Flow::Blocked {}
        // Shrink queued bytes below EVENT_HIGH_WATER by draining filler from the
        // front is not needed if we keep out_bytes <= EVENT_HIGH_WATER: verify
        // by pushing 1 KiB frames until blocked instead.
        drop((c1, b1, c2, b2));

        let (a1, b1) = pair();
        let (a2, b2) = pair();
        let mut c1 = Conn::new(a1, (0, 1));
        let mut c2 = Conn::new(a2, (0, 2));
        let small: Arc<[u8]> = Arc::from(vec![0u8; 1024]);
        while c1.push_raw(Arc::clone(&small), Vec::new()) != Flow::Blocked {}
        while c2.push_raw(Arc::clone(&small), Vec::new()) != Flow::Blocked {}
        assert!(c1.queued() <= EVENT_HIGH_WATER && c2.queued() <= EVENT_HIGH_WATER);
        c1.next_seq = Some(1);
        c2.next_seq = Some(1);
        assert_eq!(c1.pump_events(&j, &mut scratch), Flow::Blocked);
        assert_eq!(c2.pump_events(&j, &mut scratch), Flow::Blocked);

        let entry1 = j.entry(1).unwrap();
        let q1 = c1.out.iter().find(|o| Arc::ptr_eq(&o.bytes, &entry1.frame));
        let q2 = c2.out.iter().find(|o| Arc::ptr_eq(&o.bytes, &entry1.frame));
        assert!(q1.is_some() && q2.is_some(), "subscribers share Arc<[u8]>");

        // 3. Draining a large queue (> 64 entries) resets `VecDeque` capacity to 0.
        let (a3, b3) = pair();
        let mut c3 = Conn::new(a3, (0, 3));
        let tiny: Arc<[u8]> = Arc::from(vec![0u8; 16]);
        while c3.out.len() < 80 {
            let _ = c3.push_raw(Arc::clone(&tiny), Vec::new());
        }
        assert!(c3.out.capacity() > 64);
        let mut drain_buf = Vec::new();
        while c3.flush() == Flow::Blocked {
            while let Ok(Some(_)) = transport::recv_frame(&b3, &mut drain_buf) {}
        }
        assert!(c3.out.is_empty());
        assert_eq!(c3.out.capacity(), 0);
        drop((b1, b2, b3));
    }
}
