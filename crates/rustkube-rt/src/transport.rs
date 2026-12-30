//! `SOCK_SEQPACKET` + `SCM_RIGHTS` frame transport for the kubelet API (one frame per
//! datagram, at most [`api::MAX_FRAME`] bytes and [`api::MAX_API_FDS`] fds).

use std::ffi::OsStr;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};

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

/// Receives one frame into `buf` (growing `buf` only to the incoming frame's
/// size, up to [`MAX_FRAME`]); returns its length and fds (`MSG_CMSG_CLOEXEC`).
/// `Ok(None)` on EOF.
///
/// # Errors
/// `recvmsg` failure (incl. `WouldBlock`), or a truncated frame / fd set
/// (`InvalidData`; any fds received are closed).
pub fn recv_frame<S: AsFd>(
    sock: S,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    // When `buf` is smaller than `MAX_FRAME`, peek the next SEQPACKET datagram
    // length first so small control frames (and `WouldBlock` / EOF) never force
    // a 128 KiB allocation + zero-fill.
    let mut oversized = false;
    if buf.len() < MAX_FRAME {
        let full = loop {
            let mut probe = [0u8; 0];
            match rustix::net::recv(&sock, &mut probe, RecvFlags::PEEK | RecvFlags::TRUNC) {
                Err(rustix::io::Errno::INTR) => {}
                r => break r?.1,
            }
        };
        if full > MAX_FRAME {
            oversized = true;
        } else if buf.len() < full {
            buf.resize(full, 0);
        }
    }
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_API_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut discard = [0u8; 1];
    let r = loop {
        let dst: &mut [u8] = if oversized {
            &mut discard
        } else {
            let cap = buf.len().min(MAX_FRAME);
            buf.get_mut(..cap).unwrap_or_default()
        };
        match rustix::net::recvmsg(
            &sock,
            &mut [IoSliceMut::new(dst)],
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
    if oversized {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated frame",
        ));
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

/// Suffix of the sibling lockfile that serializes [`listen`] callers on one
/// socket path (`<sock>.lock`, created `0600` next to the socket, kept).
pub const LISTEN_LOCK_SUFFIX: &str = ".lock";

/// How long [`listen`] waits for another caller's probe → unlink → bind →
/// listen critical section on the same socket path.
pub const LISTEN_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Takes the exclusive `flock` on `<sock>.lock` (opened `O_NOFOLLOW`
/// relative to the socket's parent dirfd), retrying non-blocking until
/// [`LISTEN_LOCK_WAIT`].
fn lock_listen_path(parent: &OwnedFd, sock_name: &OsStr, path: &Path) -> io::Result<OwnedFd> {
    let mut lock_name = sock_name.to_os_string();
    lock_name.push(LISTEN_LOCK_SUFFIX);
    let lock = rustix::fs::openat(
        parent,
        lock_name.as_os_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let deadline = Instant::now() + LISTEN_LOCK_WAIT;
    loop {
        match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(lock),
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR)
                if Instant::now() < deadline =>
            {
                crate::util::pause(Duration::from_millis(5));
            }
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{}: another listener holds {}{LISTEN_LOCK_SUFFIX}",
                        path.display(),
                        path.display()
                    ),
                ));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Binds + listens on `path` (the socket is `0600`). Only a **stale** socket
/// is replaced: one whose `connect(2)` is refused with `ECONNREFUSED` (a
/// socket inode with no listener). A non-socket file, a socket a live
/// listener still answers (another runtime, even with a full backlog), a
/// live listener of ANOTHER socket type (`EPROTOTYPE`, e.g. a `SOCK_STREAM`
/// server), or any other connect failure (`EACCES`, ...) is never unlinked.
///
/// The whole probe → unlink → bind → `chmod` → listen sequence runs under an
/// exclusive `flock` on the sibling `<sock>.lock` (opened through the
/// socket's parent dirfd): two concurrent callers can never both see the
/// old socket as stale — the second one only probes after the first one's
/// socket is LISTENING, finds it live, and never unlinks it. The unlink and
/// `chmod` go through the same pinned parent dirfd. The lockfile is kept
/// (unlinking a lockfile reopens the race).
///
/// # Errors
/// `AlreadyExists` for a non-socket file, `AddrInUse` for a live listener
/// (any socket type), the connect error for an unusable / foreign socket,
/// `WouldBlock` when another caller holds the lock past
/// [`LISTEN_LOCK_WAIT`], else the `bind`/`listen`/`chmod` failure.
///
/// This convenience form opens the parent by pathname; a caller holding a
/// validated parent fd (rt's pinned run dir) uses [`listen_at`] instead.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: socket path needs a parent and a name", path.display()),
        ));
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let dir = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    listen_at(&dir, name, path)
}

/// `/proc/self/fd/<fd>[/<name>]`: an `AF_UNIX` address that resolves
/// THROUGH the open fd (the magic link), never through the original path.
fn fd_sock_addr(fd: &OwnedFd, name: Option<&OsStr>) -> io::Result<SocketAddrUnix> {
    use std::os::fd::AsRawFd as _;
    let mut p = std::ffi::OsString::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    if let Some(n) = name {
        p.push("/");
        p.push(n);
    }
    Ok(SocketAddrUnix::new(Path::new(&p))?)
}

/// [`listen`] on `<parent_fd>/<sock_name>`: the lock, the `stat`, the stale
/// probe, the unlink, the `bind` and the `chmod` ALL operate on the pinned
/// `parent` inode — never on `path` (diagnostics only). The probe opens the
/// existing entry `O_PATH | O_NOFOLLOW` relative to `parent`, checks it is a
/// socket and connects to `/proc/self/fd/<that fd>` (resolves straight to
/// that socket inode); `bind` goes to `/proc/self/fd/<parent>/<sock_name>`.
/// A directory renamed/replaced at `path` meanwhile can therefore never make
/// a stale socket THERE look like ours and get our live listener unlinked.
///
/// This is how rt binds its API socket: `dir` is the run dir's pinned,
/// validated fd (never dropped and re-opened by pathname).
///
/// # Errors
/// `InvalidInput` when `name` is not one path component, else as
/// [`listen`].
pub fn listen_at(dir: &OwnedFd, name: &OsStr, path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    let raw = name.as_bytes();
    if raw.is_empty() || raw.contains(&b'/') || raw == b"." || raw == b".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: socket name must be one path component", path.display()),
        ));
    }
    let _lock = lock_listen_path(dir, name, path)?;
    match rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
        Ok(entry) => {
            let st = rustix::fs::fstat(&entry)?;
            if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            // Non-blocking probe of THAT inode: never stalls on a full
            // backlog, never resolves the original pathname.
            let probe = seqpacket(true)?;
            match rustix::net::connect(&probe, &fd_sock_addr(&entry, None)?) {
                Err(rustix::io::Errno::CONNREFUSED) => {
                    // Only unlink if the name still names the probed inode.
                    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(now) if (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino) => {
                            match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
                                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                                Err(e) => return Err(e.into()),
                            }
                        }
                        Err(rustix::io::Errno::NOENT) => {}
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!("{} changed while probing it", path.display()),
                            ));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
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
    rustix::net::bind(&fd, &fd_sock_addr(dir, Some(name))?)?;
    rustix::fs::chmodat(dir, name, Mode::from_raw_mode(0o600), AtFlags::empty())?;
    rustix::net::listen(&fd, 128)?;
    Ok(fd)
}

/// Default bound on [`connect`] (and thus `Client::connect`).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connects to `path` WITHOUT ever blocking past `timeout`: the socket is
/// created `SOCK_NONBLOCK | SOCK_CLOEXEC` and a refused-for-now connect (a
/// stalled listener whose backlog is full: `EAGAIN`) is retried until the
/// deadline; an `EINPROGRESS` connect is awaited with `poll(POLLOUT)` and
/// its `SO_ERROR` checked. The connected socket is switched back to
/// blocking mode (callers bound their I/O with socket timeouts).
///
/// # Errors
/// `TimedOut` when no connection was established within `timeout`, else
/// the `connect` failure.
pub fn connect_timeout(path: &Path, timeout: Duration) -> io::Result<OwnedFd> {
    let deadline = Instant::now() + timeout;
    let addr = SocketAddrUnix::new(path)?;
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "connect {}: no connection within {}ms (listener stalled / backlog full)",
                path.display(),
                timeout.as_millis()
            ),
        )
    };
    loop {
        let fd = seqpacket(true)?;
        match rustix::net::connect(&fd, &addr) {
            Ok(()) => return into_blocking(fd),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::INPROGRESS) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if !crate::util::wait_writable(&fd, left) {
                    return Err(timed_out());
                }
                return match rustix::net::sockopt::socket_error(&fd)? {
                    Ok(()) => into_blocking(fd),
                    Err(e) => Err(e.into()),
                };
            }
            Err(rustix::io::Errno::AGAIN) => {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                // AF_UNIX reports a full backlog as EAGAIN (nothing in
                // flight): retry on a fresh socket shortly.
                let left = deadline.saturating_duration_since(Instant::now());
                crate::util::pause(left.min(Duration::from_millis(10)));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn into_blocking(fd: OwnedFd) -> io::Result<OwnedFd> {
    let fl = rustix::fs::fcntl_getfl(&fd)?;
    rustix::fs::fcntl_setfl(&fd, fl & !OFlags::NONBLOCK)?;
    Ok(fd)
}

/// Outcome of one non-blocking `SOCK_SEQPACKET` connect attempt.
#[derive(Debug)]
pub enum NonblockingConnect {
    /// Connected immediately.
    Connected(OwnedFd),
    /// Handshake in progress (`EINPROGRESS`); wait for writable and call
    /// [`finish_nonblocking_connect`].
    InProgress(OwnedFd),
    /// Listener backlog temporarily full (`EAGAIN`); wait briefly and retry.
    BacklogFull,
}

/// Attempts one non-blocking `AF_UNIX` `SOCK_SEQPACKET` connect to `path`.
///
/// # Errors
/// Socket creation or immediate `connect(2)` failure other than `EINPROGRESS` / `EAGAIN`.
pub fn try_connect_nonblocking(path: &Path) -> io::Result<NonblockingConnect> {
    let addr = SocketAddrUnix::new(path)?;
    loop {
        let fd = seqpacket(true)?;
        match rustix::net::connect(&fd, &addr) {
            Ok(()) => return Ok(NonblockingConnect::Connected(fd)),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::INPROGRESS) => return Ok(NonblockingConnect::InProgress(fd)),
            Err(rustix::io::Errno::AGAIN) => return Ok(NonblockingConnect::BacklogFull),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Verifies `SO_ERROR` after a non-blocking connect became writable.
///
/// # Errors
/// `getsockopt(SO_ERROR)` failure or the completed connect error.
pub fn finish_nonblocking_connect(fd: OwnedFd) -> io::Result<OwnedFd> {
    match rustix::net::sockopt::socket_error(&fd)? {
        Ok(()) => Ok(fd),
        Err(e) => Err(e.into()),
    }
}

/// [`connect_timeout`] with [`CONNECT_TIMEOUT`].
///
/// # Errors
/// See [`connect_timeout`].
pub fn connect(path: &Path) -> io::Result<OwnedFd> {
    connect_timeout(path, CONNECT_TIMEOUT)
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

    #[test]
    fn recv_frame_sizes_buffer_lazily_and_drains_oversized() {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();

        // 1. WouldBlock on empty socket does not allocate `buf`.
        let mut buf = Vec::new();
        let err = recv_frame(&b, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(buf.capacity(), 0);

        // 2. Small frame + fds grows `buf` only to the frame size, never MAX_FRAME.
        let (r, w) = rustix::pipe::pipe().unwrap();
        send_frame(&a, b"hello", &[r.as_fd(), w.as_fd()]).unwrap();
        drop((r, w));
        let (n, fds) = recv_frame(&b, &mut buf).unwrap().unwrap();
        assert_eq!((buf.get(..n).unwrap(), fds.len()), (&b"hello"[..], 2));
        assert!(
            buf.capacity() < 4096,
            "small frame must not allocate MAX_FRAME: cap={}",
            buf.capacity()
        );

        // 3. Steady-state same-size frame reuses `buf` without reallocating.
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        send_frame(&a, b"world", &[]).unwrap();
        let (n, fds) = recv_frame(&b, &mut buf).unwrap().unwrap();
        assert_eq!((buf.get(..n).unwrap(), fds.len()), (&b"world"[..], 0));
        assert_eq!((buf.as_ptr(), buf.capacity()), (ptr, cap));

        // 4. Exact MAX_FRAME datagram succeeds without truncation.
        let full = vec![0xABu8; MAX_FRAME];
        let mut full_buf = Vec::new();
        send_frame(&a, &full, &[]).unwrap();
        let (n, _) = recv_frame(&b, &mut full_buf).unwrap().unwrap();
        assert_eq!(n, MAX_FRAME);
        assert_eq!(full_buf.get(..n).unwrap(), full.as_slice());

        // 5. Oversized datagram (> MAX_FRAME) is rejected, drained cleanly (next valid
        //    frame arrives), closes attached fds, and does not allocate `buf`.
        //    Raise socket buffers so the kernel accepts a MAX_FRAME + 1 SEQPACKET send.
        let _ignored = rustix::net::sockopt::set_socket_send_buffer_size(&a, 256 * 1024);
        let _ignored = rustix::net::sockopt::set_socket_recv_buffer_size(&b, 256 * 1024);
        let oversized = vec![0x55u8; MAX_FRAME + 1];
        let (or, ow) = rustix::pipe::pipe().unwrap();
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ctrl = SendAncillaryBuffer::new(&mut space);
        let fd_slice = [or.as_fd()];
        assert!(ctrl.push(SendAncillaryMessage::ScmRights(&fd_slice)));
        let sent_oversized = rustix::net::sendmsg(
            &a,
            &[IoSlice::new(&oversized)],
            &mut ctrl,
            SendFlags::NOSIGNAL,
        );
        drop(or);
        if sent_oversized.is_ok() {
            send_frame(&a, b"after", &[]).unwrap();
            let mut empty_buf = Vec::new();
            let err = recv_frame(&b, &mut empty_buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(empty_buf.capacity(), 0);
            // The attached fd was received and dropped, so writing to `ow` sees EPIPE.
            assert_eq!(
                rustix::io::write(&ow, b"x"),
                Err(rustix::io::Errno::PIPE),
                "oversized frame's SCM_RIGHTS fd must be closed"
            );
            let (n, _) = recv_frame(&b, &mut empty_buf).unwrap().unwrap();
            assert_eq!(empty_buf.get(..n).unwrap(), b"after");
        }
        drop(ow);

        // 6. EOF on a fresh buffer does not allocate.
        drop(a);
        let mut eof_buf = Vec::new();
        assert!(recv_frame(&b, &mut eof_buf).unwrap().is_none());
        assert_eq!(eof_buf.capacity(), 0);
    }

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rk-rt-{tag}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn stale_socket(path: &Path) {
        drop(std::fs::remove_file(path));
        let l = seqpacket(false).unwrap();
        rustix::net::bind(&l, &SocketAddrUnix::new(path).unwrap()).unwrap();
        rustix::net::listen(&l, 4).unwrap();
        drop(l); // the inode stays: connect now gets ECONNREFUSED
    }

    /// R3 P1-2: two concurrent `listen` calls on the same STALE socket path:
    /// exactly one wins, and the winner's live socket is never unlinked by
    /// the loser (the `<sock>.lock` flock serializes probe → unlink → bind
    /// → listen). Repeated to give the race many chances.
    #[test]
    fn concurrent_listens_on_a_stale_socket_never_unlink_the_winner() {
        let dir = test_dir("listen-race");
        let path = dir.join("rt.sock");
        for round in 0..50 {
            stale_socket(&path);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let spawn = || {
                let (b, p) = (std::sync::Arc::clone(&barrier), path.clone());
                std::thread::spawn(move || {
                    b.wait();
                    listen(&p)
                })
            };
            let (a, b) = (spawn(), spawn());
            let results = [a.join().unwrap(), b.join().unwrap()];
            let winners: Vec<&OwnedFd> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
            assert_eq!(
                winners.len(),
                1,
                "round {round}: exactly one wins: {results:?}"
            );
            let loser = results.iter().find_map(|r| r.as_ref().err()).unwrap();
            assert_eq!(
                loser.kind(),
                io::ErrorKind::AddrInUse,
                "round {round}: {loser}"
            );
            // The winner's socket is still bound at the path and listening.
            let c = connect_timeout(&path, Duration::from_secs(2))
                .unwrap_or_else(|e| panic!("round {round}: winner unlinked: {e}"));
            let winner = winners.first().unwrap();
            assert!(
                rustix::net::accept(winner).is_ok(),
                "round {round}: the connection reached the winner"
            );
            drop(c);
        }
        // The lock is released with each call: a later listen re-acquires it.
        stale_socket(&path);
        drop(listen(&path).unwrap());
        assert!(dir.join("rt.sock.lock").exists(), "lockfile kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R3 P1-4: a `SOCK_SEQPACKET` listener that never `accept`s, with a
    /// FULL backlog: `connect` (and `Client::connect_timeout`) fails with
    /// `TimedOut` promptly instead of blocking forever.
    #[test]
    fn connect_never_blocks_past_its_timeout_on_a_full_backlog() {
        let dir = test_dir("connect-full");
        let path = dir.join("rt.sock");
        drop(std::fs::remove_file(&path));
        let l = seqpacket(false).unwrap();
        rustix::net::bind(&l, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&l, 0).unwrap();
        let mut held = Vec::new();
        let mut full = false;
        for _ in 0..64 {
            let fd = seqpacket(true).unwrap();
            if rustix::net::connect(&fd, &SocketAddrUnix::new(&path).unwrap()).is_err() {
                full = true;
                break;
            }
            held.push(fd);
        }
        assert!(full, "backlog never filled");
        let t0 = Instant::now();
        let e = connect_timeout(&path, Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        let t0 = Instant::now();
        let e =
            crate::client::Client::connect_timeout(&path, Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        // Once the backlog drains, a connect succeeds (blocking-mode socket).
        drop(held);
        drop(l);
        let live = listen(&path).unwrap();
        let c = connect(&path).unwrap();
        let fl = rustix::fs::fcntl_getfl(&c).unwrap();
        assert!(
            !fl.contains(OFlags::NONBLOCK),
            "connected socket is blocking"
        );
        drop((c, live));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R4 P1-6: the stale-socket probe and `bind` go through the PINNED
    /// parent fd. A live listener lives in dir A; A is renamed away and a
    /// new dir B at A's old path holds a STALE socket under the same name.
    /// `listen` on A's pinned fd (with the original path now naming B's
    /// stale socket) must see A's LIVE listener (`AddrInUse`) and never
    /// unlink it.
    #[test]
    fn listen_probes_the_pinned_parent_never_the_original_path() {
        let base = std::env::temp_dir().join(format!("rk-rt-pinned-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        let a = base.join("run");
        std::fs::create_dir_all(&a).unwrap();
        let path = a.join("rt.sock");
        let live = listen(&path).unwrap();
        let a_fd = rustix::fs::open(
            &a,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let moved = base.join("run-moved");
        std::fs::rename(&a, &moved).unwrap();
        // Dir B at the original path, with a stale socket of the same name.
        std::fs::create_dir(&a).unwrap();
        let stale = seqpacket(false).unwrap();
        rustix::net::bind(&stale, &SocketAddrUnix::new(path.as_path()).unwrap()).unwrap();
        drop(stale);

        let e = listen_at(&a_fd, OsStr::new("rt.sock"), &path).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse, "{e}");
        let still = moved.join("rt.sock");
        assert!(
            std::fs::symlink_metadata(&still).is_ok(),
            "the live listener's socket is never unlinked"
        );
        let c = connect_timeout(&still, Duration::from_secs(1)).unwrap();
        drop(c);
        // Once A's listener is gone, ITS stale socket (not B's) is replaced,
        // and the new socket is bound inside the pinned dir A.
        drop(live);
        let again = listen_at(&a_fd, OsStr::new("rt.sock"), &path).unwrap();
        assert!(connect_timeout(&still, Duration::from_secs(1)).is_ok());
        assert!(
            std::fs::symlink_metadata(&path).is_ok(),
            "B's stale socket untouched"
        );
        drop(again);
        assert!(listen_at(&a_fd, OsStr::new("../x"), &path).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
