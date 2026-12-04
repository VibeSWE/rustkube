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

/// Binds + listens on `path` (the socket is `0600`). Only a **stale** socket
/// is replaced: one whose `connect(2)` is refused with `ECONNREFUSED` (a
/// socket inode with no listener). A non-socket file, a socket a live
/// listener still answers (another runtime, even with a full backlog), a
/// live listener of ANOTHER socket type (`EPROTOTYPE`, e.g. a `SOCK_STREAM`
/// server), or any other connect failure (`EACCES`, ...) is never unlinked.
///
/// # Errors
/// `AlreadyExists` for a non-socket file, `AddrInUse` for a live listener
/// (any socket type), the connect error for an unusable / foreign socket,
/// else the `bind`/`listen`/`chmod` failure.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::FileTypeExt as _;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(m) if !m.file_type().is_socket() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Ok(_) => {
            // Non-blocking probe: never stalls on a full backlog.
            let probe = seqpacket(true)?;
            match rustix::net::connect(&probe, &SocketAddrUnix::new(path)?) {
                Err(rustix::io::Errno::CONNREFUSED) => std::fs::remove_file(path).or_else(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })?,
                Err(rustix::io::Errno::NOENT) => {} // raced away
                Ok(())
                | Err(
                    rustix::io::Errno::AGAIN
                    | rustix::io::Errno::INPROGRESS
                    | rustix::io::Errno::PROTOTYPE,
                ) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{} is served by a live listener", path.display()),
                    ));
                }
                Err(e) => {
                    let e = io::Error::from(e);
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "{}: not a stale socket ({e}); refusing to replace it",
                            path.display()
                        ),
                    ));
                }
            }
        }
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
    fn listen_replaces_only_stale_sockets() {
        let dir = std::env::temp_dir().join(format!("rk-rt-listen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rt.sock");
        drop(std::fs::remove_file(&path));
        // A non-socket file is never unlinked.
        std::fs::write(&path, b"keep").unwrap();
        assert_eq!(
            listen(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();
        // A live listener is never displaced.
        let live = listen(&path).unwrap();
        assert_eq!(listen(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        // Once it is gone the stale socket is replaced.
        drop(live);
        let again = listen(&path).unwrap();
        drop(again);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R2 P1-1: a LIVE listener of another socket type (`connect` from a
    /// `SOCK_SEQPACKET` probe fails with `EPROTOTYPE`) is never unlinked.
    #[test]
    fn listen_never_unlinks_a_live_stream_listener() {
        let dir = std::env::temp_dir().join(format!("rk-rt-listen-stream-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rt.sock");
        drop(std::fs::remove_file(&path));
        let stream = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(listen(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists(), "never unlinked");
        std::os::unix::net::UnixStream::connect(&path).expect("stream listener still served");
        drop(stream);
        // Now stale (refused): replaced.
        drop(listen(&path).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
