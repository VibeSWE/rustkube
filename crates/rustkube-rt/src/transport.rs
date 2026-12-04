//! `SOCK_SEQPACKET` + `SCM_RIGHTS` frame transport for the kubelet API (one frame per
//! datagram, at most [`api::MAX_FRAME`] bytes and [`api::MAX_API_FDS`] fds).

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
};

use crate::api::{MAX_API_FDS, MAX_FRAME};

/// Sends one frame with `fds` attached. `WouldBlock` on a full non-blocking socket;
/// nothing is ever partially sent.
///
/// # Errors
/// `sendmsg` failure, oversize frame, or too many fds.
pub fn send_frame<S: AsFd>(sock: S, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > MAX_API_FDS || bytes.len() > MAX_FRAME {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_API_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let n = loop {
        match rustix::net::sendmsg(
            &sock,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    if n == bytes.len() {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::WriteZero))
    }
}

/// Receives one frame into `buf` (resized to [`MAX_FRAME`]); returns its length and fds
/// (`MSG_CMSG_CLOEXEC`). `Ok(None)` on EOF.
///
/// # Errors
/// `recvmsg` failure (incl. `WouldBlock`), or a truncated frame / fd set
/// (`InvalidData`; any fds received are closed).
pub fn recv_frame<S: AsFd>(
    sock: S,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    buf.resize(MAX_FRAME, 0);
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_API_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let r = loop {
        match rustix::net::recvmsg(
            &sock,
            &mut [IoSliceMut::new(buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    let mut fds = Vec::new();
    for cmsg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
            fds.extend(iter);
        }
    }
    if r.bytes == 0 && fds.is_empty() {
        return Ok(None);
    }
    if r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) || fds.len() > MAX_API_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated frame",
        ));
    }
    Ok(Some((r.bytes, fds)))
}

/// Creates a `SOCK_SEQPACKET` socket.
///
/// # Errors
/// `socket` failure.
pub fn seqpacket(nonblocking: bool) -> io::Result<OwnedFd> {
    let mut fl = SocketFlags::CLOEXEC;
    if nonblocking {
        fl |= SocketFlags::NONBLOCK;
    }
    Ok(rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        fl,
        None,
    )?)
}

/// Binds + listens on `path` (a stale socket file is replaced; the socket is `0600`).
///
/// # Errors
/// `bind`/`listen`/`chmod` failure.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let fd = seqpacket(true)?;
    rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
    rustix::fs::chmod(path, rustix::fs::Mode::from_raw_mode(0o600))?;
    rustix::net::listen(&fd, 128)?;
    Ok(fd)
}

/// Connects (blocking) to `path`.
///
/// # Errors
/// `connect` failure.
pub fn connect(path: &Path) -> io::Result<OwnedFd> {
    let fd = seqpacket(false)?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_and_fds_roundtrip() {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let (r, w) = rustix::pipe::pipe().unwrap();
        send_frame(&a, b"hello", &[r.as_fd(), w.as_fd()]).unwrap();
        let mut buf = Vec::new();
        let (n, fds) = recv_frame(&b, &mut buf).unwrap().unwrap();
        assert_eq!((buf.get(..n).unwrap(), fds.len()), (&b"hello"[..], 2));
        assert!(send_frame(&a, &vec![0; MAX_FRAME + 1], &[]).is_err());
        drop(a);
        assert!(recv_frame(&b, &mut buf).unwrap().is_none());
    }
}
