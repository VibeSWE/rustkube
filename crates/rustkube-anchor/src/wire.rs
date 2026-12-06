//! Versioned, fixed-size, allocation-free record protocol over `AF_UNIX`
//! `SOCK_SEQPACKET`, shared by `rustkube-anchor` ↔ `rustkube-rt` and
//! `rustkube-launch` → `rustkube-rt`.
//!
//! Every record is exactly [`MSG_LEN`] bytes plus up to [`MAX_FDS`] descriptors in one
//! `SCM_RIGHTS` control message. `SEQPACKET` preserves boundaries, so a reader never
//! reassembles, and the kernel attaches the fds atomically to their record.
//!
//! | op | direction | fds | meaning |
//! |----|-----------|-----|---------|
//! | `Launched` | launch → rt | pidfd, stdout, stderr (+ stdin for exec) | process started; launcher exits next |
//! | `Store` | rt → anchor | pidfd, stdout, stderr (+ stdin writer) | park these fds under `id` (always answered) |
//! | `StoreAck` | anchor → rt | – | parked (`aux` = slot, `status` = raw status if reaped *before* `Store`) |
//! | `StoreRejected` | anchor → rt | – | not parked, fds closed (`aux` = [`reject`] reason) |
//! | `Remove` | rt → anchor | – | container finished & logs drained; drop slot |
//! | `LogError` | rt → anchor | – | a CRI log append failed; sticky, replayed as `Entry.flags` [`flags::LOG_ERROR`] |
//! | `Hello` | rt → anchor | – | (re)connected: replay all slots |
//! | `Entry` | anchor → rt | pidfd, stdout, stderr (+ stdin writer) | one slot (+ anchor-reaped status) |
//! | `End` | anchor → rt | – | replay done (`aux` = slots, `aux2` = capacity) |
//! | `Sync`/`SyncAck` | rt ↔ anchor | – | barrier (`aux` = live slots, `aux2` = capacity) |
//! | `Reaped` | anchor → rt | – | anchor reaped `id` (`status`), unsolicited |
//! | `Watch` | rt → anchor | pidfd | reap-promptly hint for a non-container child (exec session) |
//! | `CloseStdin` | rt → anchor | – | close the parked stdin writer of incarnation `(id, pid)` (`stdinOnce` consumed it) |
//!
//! `CloseStdin` is only ever sent to an anchor that accepted a 4-fd `Store`
//! (an older anchor rejects 4 fds with [`reject::BAD_FDS`] and rt retries
//! with 3), so a peer that predates the op never receives it.
//!
//! Layout (little endian): `[0..3] b"RKA"`, `[3] version` ([`VERSION`]), `[4] op`,
//! `[5] flags`, `[6] has_status` (0/1), `[7] 0`, `[8..12] pid`, `[12..16] raw_status`
//! (0 unless `has_status`), `[16..20] aux`, `[20..24] aux2`, `[24] id len`,
//! `[25..88] id`. A peer speaking another protocol version is detected explicitly
//! ([`DecodeError::Version`]) instead of being parsed as garbage, because anchor and rt
//! upgrade independently. [`Msg::decode`] never panics (proptest-covered).

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

/// Max container id length (a single path component, see [`ContainerId`]).
pub const MAX_ID: usize = 63;
/// Wire size of one record.
pub const MSG_LEN: usize = 25 + MAX_ID;
/// Max fds per record (exec handoff: pidfd + stdin + stdout + stderr).
pub const MAX_FDS: usize = 4;
/// Protocol magic.
pub const MAGIC: [u8; 3] = *b"RKA";
/// Protocol version carried in byte 3 of every record.
pub const VERSION: u8 = 1;

const _: () = assert!(MSG_LEN == 88);
const _: () = assert!(MAX_ID < 256, "id length is one byte");
const _: () = assert!(core::mem::size_of::<Msg>() <= 96);
const _: () = assert!(core::mem::size_of::<ContainerId>() == 64);

/// Record opcode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Op {
    /// launch → rt.
    Launched = 1,
    /// rt → anchor.
    Store = 2,
    /// rt → anchor.
    Remove = 3,
    /// rt → anchor.
    Hello = 4,
    /// anchor → rt.
    Entry = 5,
    /// anchor → rt.
    End = 6,
    /// rt → anchor.
    Sync = 7,
    /// anchor → rt.
    SyncAck = 8,
    /// anchor → rt.
    Reaped = 9,
    /// anchor → rt: `Store` accepted.
    StoreAck = 10,
    /// anchor → rt: `Store` refused (see [`reject`]).
    StoreRejected = 11,
    /// rt → anchor: a log append for `id` failed (sticky across rt generations).
    LogError = 12,
    /// rt → anchor: watch this pidfd and reap its process promptly.
    Watch = 13,
    /// rt → anchor: close the parked stdin writer of `(id, pid)`.
    CloseStdin = 14,
}

impl Op {
    /// Decodes an opcode byte.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Launched,
            2 => Self::Store,
            3 => Self::Remove,
            4 => Self::Hello,
            5 => Self::Entry,
            6 => Self::End,
            7 => Self::Sync,
            8 => Self::SyncAck,
            9 => Self::Reaped,
            10 => Self::StoreAck,
            11 => Self::StoreRejected,
            12 => Self::LogError,
            13 => Self::Watch,
            14 => Self::CloseStdin,
            _ => return None,
        })
    }
}

/// `Msg.flags` bits.
pub mod flags {
    /// `Entry`: some rt generation reported `LogError` for this slot, so its CRI log is
    /// known to be incomplete even if the current rt never fails an append.
    pub const LOG_ERROR: u8 = 1;
}

/// `StoreRejected.aux` reasons.
pub mod reject {
    /// Fixed slot table is full (`--max-slots`).
    pub const TABLE_FULL: u32 = 1;
    /// `Store` did not carry exactly 3 fds.
    pub const BAD_FDS: u32 = 2;
}

/// Container id: fixed inline buffer matching `[A-Za-z0-9_][A-Za-z0-9._-]{0,62}`.
///
/// The id becomes a path component (`<cgroup_pod>/<id>`, state records), so it can
/// never be empty, `.`/`..`, start with `.` or `-`, or contain a separator / NUL.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ContainerId {
    len: u8,
    buf: [u8; MAX_ID],
}

impl ContainerId {
    /// Empty id (only valid for id-less ops).
    pub const EMPTY: Self = Self {
        len: 0,
        buf: [0; MAX_ID],
    };

    /// Validates and copies `s`.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        Self::from_bytes(s.as_bytes())
    }

    /// Validates and copies raw bytes.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let (&first, _) = b.split_first()?;
        if b.len() > MAX_ID
            || !(first.is_ascii_alphanumeric() || first == b'_')
            || !b
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return None;
        }
        let mut buf = [0; MAX_ID];
        buf.get_mut(..b.len())?.copy_from_slice(b);
        Some(Self {
            len: u8::try_from(b.len()).ok()?,
            buf,
        })
    }

    /// The id as `&str` (always ASCII by construction).
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// `true` for [`Self::EMPTY`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for ContainerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for ContainerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One decoded record (fds travel separately in [`Fds`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msg {
    /// Opcode.
    pub op: Op,
    /// Op-specific bit flags ([`flags`]).
    pub flags: u8,
    /// Container id (or [`ContainerId::EMPTY`]).
    pub id: ContainerId,
    /// Process pid in the anchor's/rt's pid namespace (0 if n/a).
    pub pid: i32,
    /// Raw `wait(2)` status recorded by the anchor, if it reaped the process.
    pub status: Option<i32>,
    /// Op-specific: slot count, slot index, reject reason, launch feature bits.
    pub aux: u32,
    /// Op-specific: table capacity.
    pub aux2: u32,
}

/// Why a record was refused by [`Msg::decode`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// Wrong length.
    Length,
    /// Not an `RKA` record.
    Magic,
    /// An `RKA` record from another protocol version (carries the peer's version).
    Version(u8),
    /// Unknown opcode, non-canonical status/reserved bytes, or invalid id.
    Malformed,
}

impl Msg {
    /// Record with only an opcode.
    #[must_use]
    pub const fn bare(op: Op) -> Self {
        Self {
            op,
            flags: 0,
            id: ContainerId::EMPTY,
            pid: 0,
            status: None,
            aux: 0,
            aux2: 0,
        }
    }

    /// Record for `id`/`pid` (other fields zero).
    #[must_use]
    pub const fn for_id(op: Op, id: ContainerId, pid: i32) -> Self {
        Self {
            id,
            pid,
            ..Self::bare(op)
        }
    }

    /// Encodes into the fixed wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; MSG_LEN] {
        let mut b = [0u8; MSG_LEN];
        let (head, rest) = b.split_at_mut(8);
        head.copy_from_slice(&[
            MAGIC[0],
            MAGIC[1],
            MAGIC[2],
            VERSION,
            self.op as u8,
            self.flags,
            u8::from(self.status.is_some()),
            0,
        ]);
        let (nums, idpart) = rest.split_at_mut(16);
        let words = [
            self.pid.to_le_bytes(),
            self.status.unwrap_or(0).to_le_bytes(),
            self.aux.to_le_bytes(),
            self.aux2.to_le_bytes(),
        ];
        for (dst, w) in nums.chunks_exact_mut(4).zip(words) {
            dst.copy_from_slice(&w);
        }
        if let Some((len, id)) = idpart.split_first_mut() {
            *len = self.id.len;
            id.copy_from_slice(&self.id.buf);
        }
        b
    }

    /// Decodes and validates the fixed wire format.
    ///
    /// # Errors
    /// [`DecodeError`] for anything but a canonical record of this [`VERSION`].
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let b: &[u8; MSG_LEN] = b.try_into().map_err(|_len| DecodeError::Length)?;
        let (head, rest) = b.split_at(8);
        let &[m0, m1, m2, ver, op, flags, has_status, r1] = head else {
            return Err(DecodeError::Length);
        };
        if [m0, m1, m2] != MAGIC {
            return Err(DecodeError::Magic);
        }
        if ver != VERSION {
            return Err(DecodeError::Version(ver));
        }
        if has_status > 1 || r1 != 0 {
            return Err(DecodeError::Malformed);
        }
        let op = Op::from_u8(op).ok_or(DecodeError::Malformed)?;
        let (nums, idpart) = rest.split_at(16);
        let mut w = [0u32; 4];
        for (dst, src) in w.iter_mut().zip(nums.chunks_exact(4)) {
            let arr: [u8; 4] = src.try_into().map_err(|_len| DecodeError::Length)?;
            *dst = u32::from_le_bytes(arr);
        }
        let [pid, raw_status, aux, aux2] = w;
        let raw_status = i32::from_le_bytes(raw_status.to_le_bytes());
        let status = match (has_status, raw_status) {
            (1, raw) => Some(raw),
            (_, 0) => None,
            _ => return Err(DecodeError::Malformed),
        };
        let (&len, idbytes) = idpart.split_first().ok_or(DecodeError::Length)?;
        let len = usize::from(len);
        let (used, pad) = idbytes
            .split_at_checked(len)
            .ok_or(DecodeError::Malformed)?;
        if pad.iter().any(|&p| p != 0) {
            return Err(DecodeError::Malformed);
        }
        let id = if len == 0 {
            ContainerId::EMPTY
        } else {
            ContainerId::from_bytes(used).ok_or(DecodeError::Malformed)?
        };
        Ok(Self {
            op,
            flags,
            id,
            pid: i32::from_le_bytes(pid.to_le_bytes()),
            status,
            aux,
            aux2,
        })
    }
}

/// Up to [`MAX_FDS`] received descriptors, inline (no allocation).
#[derive(Debug, Default)]
pub struct Fds(pub [Option<OwnedFd>; MAX_FDS]);

impl Fds {
    /// Number of fds present.
    #[must_use]
    pub fn count(&self) -> usize {
        self.0.iter().filter(|f| f.is_some()).count()
    }

    /// Takes exactly one fd (`Watch`), or `None` for any other count.
    pub fn take1(&mut self) -> Option<OwnedFd> {
        match &mut self.0 {
            [a @ Some(_), None, None, None] => a.take(),
            _ => None,
        }
    }

    /// Takes exactly three fds (pidfd, stdout, stderr), or `None` for any other count.
    pub fn take3(&mut self) -> Option<[OwnedFd; 3]> {
        match &mut self.0 {
            [a @ Some(_), b @ Some(_), c @ Some(_), None] => {
                Some([a.take()?, b.take()?, c.take()?])
            }
            _ => None,
        }
    }

    /// Takes exactly four fds (exec handoff: pidfd, stdin, stdout, stderr).
    pub fn take4(&mut self) -> Option<[OwnedFd; 4]> {
        match &mut self.0 {
            [a @ Some(_), b @ Some(_), c @ Some(_), d @ Some(_)] => {
                Some([a.take()?, b.take()?, c.take()?, d.take()?])
            }
            _ => None,
        }
    }
}

/// Sends `msg` with `fds` attached via `SCM_RIGHTS` (one `sendmsg`, retried on
/// `EINTR`). On a non-blocking socket a full send buffer surfaces as
/// [`io::ErrorKind::WouldBlock`]; nothing is partially sent (`SEQPACKET` is atomic).
///
/// # Errors
/// `sendmsg` failure, or `EINVAL` if more than [`MAX_FDS`] fds are passed.
pub fn send<S: AsFd>(sock: S, msg: &Msg, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let bytes = msg.encode();
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let n = loop {
        match rustix::net::sendmsg(
            &sock,
            &[IoSlice::new(&bytes)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    if n == MSG_LEN {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::WriteZero))
    }
}

/// Receives one record and its fds (`MSG_CMSG_CLOEXEC`, retried on `EINTR`).
/// `Ok(None)` on EOF.
///
/// # Errors
/// `recvmsg` failure (incl. `EAGAIN` on non-blocking sockets), truncation, a
/// protocol-version mismatch, or a malformed record (`InvalidData`).
pub fn recv<S: AsFd>(sock: S) -> io::Result<Option<(Msg, Fds)>> {
    let mut bytes = [0u8; MSG_LEN];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let r = loop {
        match rustix::net::recvmsg(
            &sock,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    let mut fds = Fds::default();
    let mut extra = false;
    for cmsg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
            for fd in iter {
                match fds.0.iter_mut().find(|s| s.is_none()) {
                    Some(slot) => *slot = Some(fd),
                    None => extra = true, // dropped (closed) here
                }
            }
        }
    }
    if r.bytes == 0 && fds.count() == 0 {
        return Ok(None);
    }
    if extra || r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) || r.bytes != MSG_LEN {
        return Err(invalid("truncated record"));
    }
    match Msg::decode(&bytes) {
        Ok(msg) => Ok(Some((msg, fds))),
        Err(DecodeError::Version(v)) => Err(version_mismatch(v)),
        Err(_) => Err(invalid("bad record")),
    }
}

#[cold]
#[inline(never)]
fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

#[cold]
#[inline(never)]
fn version_mismatch(v: u8) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("peer speaks RKA protocol v{v}, this binary speaks v{VERSION}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    use std::io::{Read, Write};

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    #[test]
    fn id_validation() {
        assert!(ContainerId::new("c13").is_some());
        assert!(ContainerId::new("pod_a.ctr-1").is_some());
        assert!(ContainerId::new("_x").is_some());
        for bad in [
            "", ".", "..", ".hidden", "-bad", "-", "a/b", "a\\b", "a b", "a\0b", "../x", "/abs",
            "é",
        ] {
            assert!(ContainerId::new(bad).is_none(), "{bad:?} must be rejected");
        }
        assert!(ContainerId::new(&"x".repeat(MAX_ID)).is_some());
        assert!(ContainerId::new(&"x".repeat(MAX_ID + 1)).is_none());
        assert!(ContainerId::EMPTY.is_empty());
    }

    #[test]
    fn encode_decode_roundtrip_and_rejections() {
        let m = Msg {
            op: Op::Entry,
            flags: flags::LOG_ERROR,
            id: id("c13"),
            pid: 4242,
            status: Some(42 << 8),
            aux: 7,
            aux2: 256,
        };
        assert_eq!(Msg::decode(&m.encode()), Ok(m));
        let bare = Msg::bare(Op::Hello);
        assert_eq!(Msg::decode(&bare.encode()), Ok(bare));
        let mutate = |i: usize, v: u8| {
            let mut b = m.encode();
            b[i] = v;
            Msg::decode(&b)
        };
        assert_eq!(mutate(0, b'X'), Err(DecodeError::Magic));
        assert_eq!(mutate(3, 2), Err(DecodeError::Version(2)));
        assert_eq!(mutate(4, 99), Err(DecodeError::Malformed));
        assert_eq!(mutate(6, 2), Err(DecodeError::Malformed));
        assert_eq!(mutate(7, 1), Err(DecodeError::Malformed));
        assert_eq!(mutate(24, 64), Err(DecodeError::Malformed));
        assert_eq!(
            mutate(87, 1),
            Err(DecodeError::Malformed),
            "non-zero id padding"
        );
        let mut b = Msg::bare(Op::Hello).encode();
        b[12] = 1; // raw status without has_status
        assert_eq!(Msg::decode(&b), Err(DecodeError::Malformed));
        assert_eq!(
            Msg::decode(&m.encode()[..MSG_LEN - 1]),
            Err(DecodeError::Length)
        );
        // An id smuggled past `ContainerId::new` on the wire is rejected too.
        let mut b = m.encode();
        b[24] = 2;
        b[25..27].copy_from_slice(b"..");
        b[27] = 0;
        assert_eq!(Msg::decode(&b), Err(DecodeError::Malformed));
    }

    /// `StoreAck` carries an explicit `Option<i32>`: every raw status survives the wire,
    /// and "not reaped" never aliases a real status.
    #[test]
    fn store_ack_carries_optional_status() {
        for status in [
            None,
            Some(0),
            Some(7 << 8),
            Some(9),
            Some(i32::MIN),
            Some(-1),
        ] {
            let m = Msg {
                status,
                aux: 3,
                ..Msg::for_id(Op::StoreAck, id("c07"), 77)
            };
            let b = m.encode();
            assert_eq!(b[6], u8::from(status.is_some()));
            let got = Msg::decode(&b).unwrap();
            assert_eq!((got.status, got.op, got.aux), (status, Op::StoreAck, 3));
        }
    }

    #[test]
    fn version_mismatch_is_reported_by_recv() {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut rec = Msg::bare(Op::Hello).encode();
        rec[3] = VERSION + 1;
        rustix::net::send(&a, &rec, SendFlags::empty()).unwrap();
        let e = recv(&b).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("protocol v2"), "{e}");
    }

    /// `SCM_RIGHTS` round trip of a pidfd + three pipe ends over SEQPACKET; the received
    /// pipe ends are the same open file descriptions.
    #[test]
    fn scm_rights_roundtrip() {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let (r1, w1) = rustix::pipe::pipe().unwrap();
        let (r2, w2) = rustix::pipe::pipe().unwrap();
        let (r3, w3) = rustix::pipe::pipe().unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let msg = Msg::for_id(Op::Launched, id("c00"), 1);
        send(
            &a,
            &msg,
            &[pidfd.as_fd(), r1.as_fd(), r2.as_fd(), w3.as_fd()],
        )
        .unwrap();
        send(&a, &Msg::bare(Op::Hello), &[]).unwrap();
        drop((r1, r2, w3, pidfd));

        let (got, mut fds) = recv(&b).unwrap().unwrap();
        assert_eq!(got, msg);
        assert!(fds.take3().is_none(), "4 fds is not 3");
        let [_pidfd, r1, r2, w3] = fds.take4().unwrap();
        std::fs::File::from(w1).write_all(b"out").unwrap();
        std::fs::File::from(w2).write_all(b"err").unwrap();
        std::fs::File::from(w3).write_all(b"in").unwrap();
        let mut s = String::new();
        std::fs::File::from(r1).read_to_string(&mut s).unwrap();
        assert_eq!(s, "out");
        s.clear();
        std::fs::File::from(r2).read_to_string(&mut s).unwrap();
        assert_eq!(s, "err");
        s.clear();
        std::fs::File::from(r3).read_to_string(&mut s).unwrap();
        assert_eq!(s, "in");

        let (hello, fds) = recv(&b).unwrap().unwrap();
        assert_eq!(hello.op, Op::Hello);
        assert_eq!(fds.count(), 0);
        drop(a);
        assert!(recv(&b).unwrap().is_none());
    }

    /// A full non-blocking `SEQPACKET` socket reports `WouldBlock` (the anchor's
    /// drop-stalled-client contract) instead of blocking.
    #[test]
    fn full_nonblocking_socket_would_block() {
        let (a, _b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&a, 4096).ok();
        let mut sent = 0;
        let err = loop {
            match send(&a, &Msg::bare(Op::Reaped), &[]) {
                Ok(()) => sent += 1,
                Err(e) => break e,
            }
            assert!(sent < 1_000_000, "send buffer never filled");
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "after {sent} sends");
    }

    mod prop {
        use super::super::*;
        use proptest::prelude::*;

        fn any_op() -> impl Strategy<Value = Op> {
            (1u8..=14).prop_map(|b| Op::from_u8(b).unwrap())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1024))]

            /// Arbitrary bytes never panic the decoder; accepted records re-encode to the
            /// exact bytes they were decoded from (the encoding is canonical).
            #[test]
            fn decode_arbitrary_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
                if let Ok(m) = Msg::decode(&bytes) {
                    prop_assert_eq!(&m.encode()[..], &bytes[..]);
                }
            }

            /// Mutating a valid record never panics and never yields an invalid id.
            #[test]
            fn decode_mutated_never_panics(idx in 0usize..MSG_LEN, val in any::<u8>(), pid in any::<i32>()) {
                let mut b = Msg::for_id(Op::Entry, ContainerId::new("c13").unwrap(), pid).encode();
                b[idx] = val;
                if let Ok(m) = Msg::decode(&b) {
                    prop_assert!(m.id.is_empty() || ContainerId::new(m.id.as_str()) == Some(m.id));
                    prop_assert_eq!(m.encode(), b);
                }
            }

            /// Every valid record round-trips exactly.
            #[test]
            fn roundtrip(
                op in any_op(),
                id in "[A-Za-z0-9_][A-Za-z0-9._-]{0,62}",
                pid in any::<i32>(),
                status in proptest::option::of(any::<i32>()),
                aux in any::<u32>(),
                aux2 in any::<u32>(),
                fl in any::<u8>(),
            ) {
                let m = Msg { op, flags: fl, id: ContainerId::new(&id).unwrap(), pid, status, aux, aux2 };
                prop_assert_eq!(Msg::decode(&m.encode()), Ok(m));
            }

            /// Accepted ids are always a single, non-dot, non-option path component.
            #[test]
            fn container_id_is_single_safe_component(s in "\\PC{0,70}") {
                if let Some(id) = ContainerId::new(&s) {
                    let s = id.as_str();
                    prop_assert!(!s.is_empty() && s.len() <= MAX_ID);
                    prop_assert!(s != "." && s != "..");
                    prop_assert!(!s.starts_with('.') && !s.starts_with('-'));
                    prop_assert!(!s.contains('/') && !s.contains('\0'));
                    let parent = std::path::Path::new("/sys/fs/cgroup/rk");
                    let leaf = parent.join(s);
                    prop_assert_eq!(leaf.parent(), Some(parent));
                    prop_assert_eq!(leaf.components().count(), parent.components().count() + 1);
                }
            }

            /// Dense coverage of the dot/dash edge cases.
            #[test]
            fn container_id_alphabet(s in "[.a_-]{0,6}") {
                let ok = ContainerId::new(&s).is_some();
                let expect = !s.is_empty() && !s.starts_with('.') && !s.starts_with('-');
                prop_assert_eq!(ok, expect, "{:?}", s);
            }
        }
    }
}
