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
    let _lock = lock_listen_path(&dir, name, path)?;
    match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Socket => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Ok(_) => {
            // Non-blocking probe: never stalls on a full backlog.
            let probe = seqpacket(true)?;
            match rustix::net::connect(&probe, &SocketAddrUnix::new(path)?) {
                Err(rustix::io::Errno::CONNREFUSED) => {
                    match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
                        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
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
    rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
    rustix::fs::chmodat(&dir, name, Mode::from_raw_mode(0o600), AtFlags::empty())?;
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
}
