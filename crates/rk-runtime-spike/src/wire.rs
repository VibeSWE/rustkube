//! Fixed-size, allocation-free control protocol over `AF_UNIX` `SOCK_SEQPACKET`.
//!
//! Every message is exactly [`MSG_LEN`] bytes plus up to [`MAX_FDS`] descriptors in
//! one `SCM_RIGHTS` control message. `SEQPACKET` preserves boundaries, so a reader
//! never reassembles, and the kernel attaches the fds atomically to their record.
//!
//! | op | direction | fds | meaning |
//! |----|-----------|-----|---------|
//! | `Launched` | launch → rt | pidfd, stdout, stderr | container started; launcher exits next |
//! | `Store` | rt → anchor | pidfd, stdout, stderr | park these fds under `id` (always answered) |
//! | `StoreAck` | anchor → rt | – | slot parked (`aux` = slot index, `status` = raw status if the anchor reaped the payload *before* `Store`) |
//! | `StoreRejected` | anchor → rt | – | not parked, fds closed (`aux` = [`reject`] reason) |
//! | `Remove` | rt → anchor | – | container finished & logged; drop slot |
//! | `LogError` | rt → anchor | – | a CRI log append for `id` failed; persisted in the slot, replayed as `Entry.flags` [`flags::LOG_ERROR`] |
//! | `Hello` | rt → anchor | – | (re)connected: replay all slots |
//! | `Entry` | anchor → rt | pidfd, stdout, stderr | one slot (+ anchor-reaped status, if any; `flags` [`flags::LOG_ERROR`]) |
//! | `End` | anchor → rt | – | replay done (`aux` = slot count, `aux2` = capacity, `flags` = [`flags::BOOTSTRAPPED`]) |
//! | `Sync`/`SyncAck` | rt ↔ anchor | – | barrier (`aux` = live slot count, `aux2` = capacity); `Sync.flags` [`flags::BOOTSTRAPPED`] marks initial launch complete |
//! | `Reaped` | anchor → rt | – | anchor reaped `id` (`status`), unsolicited |
//!
//! Layout (little endian): `[0..4] magic`, `[4] op`, `[5] flags`, `[6] has_status`
//! (0/1), `[7] 0`, `[8..12] pid`, `[12..16] raw_status` (0 unless `has_status`),
//! `[16..20] aux`, `[20..24] aux2`, `[24] id len`, `[25..64] id`. `Option<i32>` is an
//! explicit presence byte, so every raw `wait(2)` status (incl. `i32::MIN`) is
//! representable. [`Msg::decode`] never panics on arbitrary input (proptest-covered).

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

/// Wire size of one message.
pub const MSG_LEN: usize = 64;
/// Max fds per message (pidfd + stdout + stderr).
pub const MAX_FDS: usize = 3;
/// Max container id length.
pub const MAX_ID: usize = MSG_LEN - 25;
/// `RK02`: `[6]` became the `has_status` byte (was reserved; `RK01` used an
/// `i32::MIN` sentinel).
const MAGIC: [u8; 4] = *b"RK02";

/// Message opcode.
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
}

/// `Msg.flags` bits.
pub mod flags {
    /// `Sync`: rt finished the initial launch. `End`/`SyncAck`: the anchor has seen that
    /// `Sync`, so a respawned rt must not launch the initial set again.
    pub const BOOTSTRAPPED: u8 = 1;
    /// `Entry`: some rt generation reported `LogError` for this slot, so its CRI log is
    /// known to be incomplete even if the current rt never fails an append.
    pub const LOG_ERROR: u8 = 2;
}

/// `StoreRejected.aux` reasons.
pub mod reject {
    /// Fixed slot table is full (`--max-slots`).
    pub const TABLE_FULL: u32 = 1;
    /// `Store` did not carry exactly 3 fds.
    pub const BAD_FDS: u32 = 2;
}

impl Op {
    fn from_u8(b: u8) -> Option<Self> {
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
            _ => return None,
        })
    }
}

/// Container id: fixed inline buffer, `[A-Za-z0-9_][A-Za-z0-9._-]{0,MAX_ID-1}`.
///
/// The id becomes a path component (`<log_dir>/<id>.log`, `<cgroup_parent>/<id>`), so
/// it can never be empty, `.`/`..`, start with `.` or `-`, or contain a separator.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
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
        let b = s.as_bytes();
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
        #[allow(clippy::cast_possible_truncation)] // MAX_ID < 256
        Some(Self {
            len: b.len() as u8,
            buf,
        })
    }

    /// The id as `&str` (always ASCII by construction).
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("?")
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

/// One decoded control message (fds travel separately in [`Fds`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msg {
    /// Opcode.
    pub op: Op,
    /// Container id (or [`ContainerId::EMPTY`]).
    pub id: ContainerId,
    /// Container pid in the anchor's/rt's pid namespace (0 if n/a).
    pub pid: i32,
    /// Raw `wait(2)` status recorded by the anchor, if it reaped the container
    /// (`Reaped`, `Entry`, and `StoreAck` for a payload reaped before `Store`).
    pub status: Option<i32>,
    /// Op-specific: slot count (`End`/`SyncAck`), feature flags (`Launched`), slot index
    /// (`StoreAck`), reason (`StoreRejected`).
    pub aux: u32,
    /// Op-specific: table capacity (`End`/`SyncAck`).
    pub aux2: u32,
    /// Op-specific bit flags ([`flags`]).
    pub flags: u8,
}

impl Msg {
    /// Message with only an opcode.
    #[must_use]
    pub fn bare(op: Op) -> Self {
        Self {
            op,
            id: ContainerId::EMPTY,
            pid: 0,
            status: None,
            aux: 0,
            aux2: 0,
            flags: 0,
        }
    }

    /// Message for `id`/`pid` (other fields zero).
    #[must_use]
    pub fn for_id(op: Op, id: ContainerId, pid: i32) -> Self {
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
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = self.op as u8;
        b[5] = self.flags;
        b[6] = u8::from(self.status.is_some());
        b[8..12].copy_from_slice(&self.pid.to_le_bytes());
        b[12..16].copy_from_slice(&self.status.unwrap_or(0).to_le_bytes());
        b[16..20].copy_from_slice(&self.aux.to_le_bytes());
        b[20..24].copy_from_slice(&self.aux2.to_le_bytes());
        b[24] = self.id.len;
        b[25..].copy_from_slice(&self.id.buf);
        b
    }

    /// Decodes and validates the fixed wire format.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let b: &[u8; MSG_LEN] = b.try_into().ok()?;
        let [m0, m1, m2, m3, op, flags, has_status, r1, rest @ ..] = b;
        if [*m0, *m1, *m2, *m3] != MAGIC || *has_status > 1 || *r1 != 0 {
            return None;
        }
        let op = Op::from_u8(*op)?;
        let [
            p0,
            p1,
            p2,
            p3,
            s0,
            s1,
            s2,
            s3,
            a0,
            a1,
            a2,
            a3,
            x0,
            x1,
            x2,
            x3,
            len,
            id @ ..,
        ] = rest;
        let raw_status = i32::from_le_bytes([*s0, *s1, *s2, *s3]);
        let status = match (*has_status, raw_status) {
            (1, raw) => Some(raw),
            (_, 0) => None,
            _ => return None, // non-canonical: raw bytes without has_status
        };
        let id = if *len == 0 {
            ContainerId::EMPTY
        } else {
            ContainerId::new(std::str::from_utf8(id.get(..usize::from(*len))?).ok()?)?
        };
        Some(Self {
            op,
            id,
            pid: i32::from_le_bytes([*p0, *p1, *p2, *p3]),
            status,
            aux: u32::from_le_bytes([*a0, *a1, *a2, *a3]),
            aux2: u32::from_le_bytes([*x0, *x1, *x2, *x3]),
            flags: *flags,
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

    /// Takes exactly three fds (pidfd, stdout, stderr), or `None`.
    pub fn take3(&mut self) -> Option<[OwnedFd; 3]> {
        if self.count() != 3 {
            return None;
        }
        let [a, b, c] = &mut self.0;
        Some([a.take()?, b.take()?, c.take()?])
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

/// Receives one message and its fds (`MSG_CMSG_CLOEXEC`, retried on `EINTR`).
/// `Ok(None)` on EOF.
///
/// # Errors
/// `recvmsg` failure (incl. `EAGAIN` on non-blocking sockets), truncation, or a
/// malformed record.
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated record",
        ));
    }
    let msg = Msg::decode(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad record"))?;
    Ok(Some((msg, fds)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    use std::io::{Read, Write};

    #[test]
    fn id_validation() {
        assert!(ContainerId::new("c13").is_some());
        assert!(ContainerId::new("pod_a.ctr-1").is_some());
        assert!(ContainerId::new("").is_none());
        assert!(ContainerId::new("a/b").is_none());
        assert!(ContainerId::new("_x").is_some());
        for bad in [
            ".", "..", ".hidden", "-bad", "-", "a\\b", "a b", "a\0b", "../x", "/abs", "é",
        ] {
            assert!(ContainerId::new(bad).is_none(), "{bad:?} must be rejected");
        }
        assert!(ContainerId::new(&"x".repeat(MAX_ID)).is_some());
        assert!(ContainerId::new(&"x".repeat(MAX_ID + 1)).is_none());
    }

    #[test]
    fn encode_decode_roundtrip() {
        let m = Msg {
            op: Op::Entry,
            id: ContainerId::new("c13").unwrap(),
            pid: 4242,
            status: Some(42 << 8),
            aux: 7,
            aux2: 256,
            flags: flags::BOOTSTRAPPED,
        };
        assert_eq!(Msg::decode(&m.encode()), Some(m));
        let bare = Msg::bare(Op::Hello);
        assert_eq!(Msg::decode(&bare.encode()), Some(bare));
        let mut bad = m.encode();
        bad[0] = b'X';
        assert_eq!(Msg::decode(&bad), None);
        let mut bad = m.encode();
        bad[4] = 99;
        assert_eq!(Msg::decode(&bad), None);
        let mut bad = m.encode();
        bad[24] = 60;
        assert_eq!(Msg::decode(&bad), None);
        let mut bad = m.encode();
        bad[7] = 1; // reserved
        assert_eq!(Msg::decode(&bad), None);
        let mut bad = m.encode();
        bad[6] = 2; // has_status is a bool
        assert_eq!(Msg::decode(&bad), None);
        let mut bad = Msg::bare(Op::Hello).encode();
        bad[12] = 1; // raw status without has_status
        assert_eq!(Msg::decode(&bad), None);
        assert_eq!(Msg::decode(&m.encode()[..MSG_LEN - 1]), None);
        // An id smuggled past `ContainerId::new` on the wire is rejected too.
        let mut bad = m.encode();
        bad[24] = 2;
        bad[25..27].copy_from_slice(b"..");
        assert_eq!(Msg::decode(&bad), None);
    }

    /// `StoreAck` carries an explicit `Option<i32>` (`has_status` + `raw_status`): an
    /// early-reaped payload's status survives the wire for every raw value, and "not
    /// reaped" never aliases a real status.
    #[test]
    fn store_ack_carries_optional_status() {
        let id = ContainerId::new("c07").unwrap();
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
                ..Msg::for_id(Op::StoreAck, id, 77)
            };
            let b = m.encode();
            assert_eq!(b[6], u8::from(status.is_some()));
            let got = Msg::decode(&b).unwrap();
            assert_eq!(got.status, status);
            assert_eq!((got.op, got.id, got.aux), (Op::StoreAck, id, 3));
        }
    }

    /// `SCM_RIGHTS` round trip of a pidfd + two pipe read ends over SEQPACKET; the
    /// received pipe ends are the same open file descriptions.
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
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let msg = Msg::for_id(Op::Store, ContainerId::new("c00").unwrap(), 1);
        send(&a, &msg, &[pidfd.as_fd(), r1.as_fd(), r2.as_fd()]).unwrap();
        send(&a, &Msg::bare(Op::Hello), &[]).unwrap();
        drop((r1, r2, pidfd));

        let (got, mut fds) = recv(&b).unwrap().unwrap();
        assert_eq!(got, msg);
        let [_pidfd, r1, r2] = fds.take3().unwrap();
        std::fs::File::from(w1).write_all(b"out").unwrap();
        std::fs::File::from(w2).write_all(b"err").unwrap();
        let mut s = String::new();
        std::fs::File::from(r1).read_to_string(&mut s).unwrap();
        assert_eq!(s, "out");
        s.clear();
        std::fs::File::from(r2).read_to_string(&mut s).unwrap();
        assert_eq!(s, "err");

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
        // Best-effort small SO_SNDBUF so the non-blocking fill test completes quickly.
        #[allow(clippy::let_underscore_must_use)]
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&a, 4096);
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
            (1u8..=12).prop_map(|b| Op::from_u8(b).unwrap())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            /// Arbitrary bytes (any length) never panic the decoder; anything it accepts
            /// re-encodes to the same bytes it was decoded from (modulo id padding).
            #[test]
            fn decode_arbitrary_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
                if let Some(m) = Msg::decode(&bytes) {
                    prop_assert_eq!(bytes.len(), MSG_LEN);
                    prop_assert_eq!(Msg::decode(&m.encode()), Some(m));
                }
            }

            /// Mutating a valid record never panics and never yields an invalid id.
            #[test]
            fn decode_mutated_never_panics(
                idx in 0usize..MSG_LEN,
                val in any::<u8>(),
                pid in any::<i32>(),
                aux in any::<u32>(),
            ) {
                let mut b = Msg { aux, ..Msg::for_id(Op::Entry, ContainerId::new("c13").unwrap(), pid) }.encode();
                b[idx] = val;
                if let Some(m) = Msg::decode(&b) {
                    prop_assert!(m.id == ContainerId::EMPTY || ContainerId::new(m.id.as_str()) == Some(m.id));
                }
            }

            /// Every valid message round-trips exactly.
            #[test]
            fn roundtrip(
                op in any_op(),
                id in "[A-Za-z0-9_][A-Za-z0-9._-]{0,38}",
                pid in any::<i32>(),
                status in proptest::option::of(any::<i32>()),
                aux in any::<u32>(),
                aux2 in any::<u32>(),
                fl in any::<u8>(),
            ) {
                let m = Msg { op, id: ContainerId::new(&id).unwrap(), pid, status, aux, aux2, flags: fl };
                prop_assert_eq!(Msg::decode(&m.encode()), Some(m));
            }

            /// Accepted ids are always a single, non-dot, non-option path component.
            #[test]
            fn container_id_is_single_safe_component(s in "\\PC{0,48}") {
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

            /// Same, for ids built only from the allowed alphabet (dense coverage of the
            /// dot/dash edge cases).
            #[test]
            fn container_id_alphabet(s in "[.a_-]{0,6}") {
                let ok = ContainerId::new(&s).is_some();
                let expect = !s.is_empty() && !s.starts_with('.') && !s.starts_with('-');
                prop_assert_eq!(ok, expect, "{:?}", s);
            }
        }
    }
}
