//! `SCM_RIGHTS` file-descriptor passing between the kubelet and a runtime helper.
//!
//! The kubelet never enters a container itself. For exec/attach/port-forward it opens
//! one `AF_UNIX` `SOCK_SEQPACKET` connection per operation to the runtime helper
//! (e.g. the `rustkube-rt` supervisor adapter) and sends one request datagram; the
//! helper does the privileged work (spawn in the container's namespaces, `setns` into
//! the pod netns and `connect`) and answers with one datagram carrying the resulting
//! descriptors as `SCM_RIGHTS` ancillary data:
//!
//! ```text
//!  kubelet ──Exec{ns,pod,uid,container,flags,argv}──▶ helper
//!          ◀──Started{Pty|Pipes(mask)} + SCM_RIGHTS[master] | [stdin_w,stdout_r,stderr_r]
//!          ◀──Exit{code}                (same connection, once the process exits)
//!  kubelet ──Dial{ns,pod,uid,port}──────────────────▶ helper
//!          ◀──Started{Socket} + SCM_RIGHTS[tcp fd]   (connected inside the pod netns)
//!          ◀──Error{kind,message}                    (any failure, e.g. ECONNREFUSED)
//! ```
//!
//! * [`ScmBackend`] — the kubelet half, a [`StreamingBackend`] (async, epoll-driven).
//! * [`HelperServer`] / [`HelperHandler`] — the helper half (blocking, one bounded OS
//!   thread per connection, at most [`MAX_HELPER_CONNECTIONS`]).
//! * [`dial_in_netns`] — `setns(CLONE_NEWNET)` on a throwaway thread + `connect`.
//!
//! Everything is safe `rustix` (`sendmsg`/`recvmsg` with typed ancillary buffers,
//! `MSG_CMSG_CLOEXEC`); frames are bounded ([`MAX_FRAME`], [`MAX_FDS`]) and a
//! truncated datagram or fd set is rejected (received fds are closed).

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
};
use tokio::io::unix::AsyncFd;

use crate::backend::{
    BoxFuture, ConfinedLogTarget, ContainerLogResolver, ContainerLogStatus, ContainerRef, PodRef,
    ProcessIo, ProcessStdio, StreamRequest, StreamingBackend, locate_cri_log_confined,
    locate_followed_cri_log_confined,
};
use crate::error::{BackendError, ErrorKind};

/// Largest datagram either side sends or accepts.
pub const MAX_FRAME: usize = 64 * 1024;
/// Most descriptors attached to one datagram (stdin, stdout, stderr).
pub const MAX_FDS: usize = 3;
/// Concurrent helper connections served by one [`HelperServer`].
pub const MAX_HELPER_CONNECTIONS: usize = 256;
/// Stack size of the helper's per-connection threads.
const HELPER_THREAD_STACK: usize = 256 * 1024;
/// Stack size of the throwaway netns-dial thread.
const NETNS_THREAD_STACK: usize = 128 * 1024;

const OP_EXEC: u8 = 1;
const OP_ATTACH: u8 = 2;
const OP_DIAL: u8 = 3;
const OP_STARTED: u8 = 0x80;
const OP_ERROR: u8 = 0x81;
const OP_EXIT: u8 = 0x82;

const STDIO_PIPES: u8 = 0;
const STDIO_PTY: u8 = 1;
const STDIO_SOCKET: u8 = 2;

const FLAG_STDIN: u8 = 1;
const FLAG_STDOUT: u8 = 2;
const FLAG_STDERR: u8 = 4;
const FLAG_TTY: u8 = 8;

// ---------------------------------------------------------------------------------
// Datagram transport.
// ---------------------------------------------------------------------------------

/// Send one datagram with `fds` attached (`MSG_NOSIGNAL`). Never partially sent.
///
/// # Errors
/// `sendmsg` failure (incl. `WouldBlock`), an oversized frame or too many fds.
pub fn send_frame<S: AsFd>(sock: S, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > MAX_FDS || bytes.len() > MAX_FRAME {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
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

/// Receive one datagram into `buf` (resized to [`MAX_FRAME`]); returns its length and
/// the attached fds (`MSG_CMSG_CLOEXEC`), or `None` at EOF.
///
/// # Errors
/// `recvmsg` failure (incl. `WouldBlock`), or a truncated datagram / fd set
/// (`InvalidData`; every received fd is closed).
pub fn recv_frame<S: AsFd>(
    sock: S,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    buf.resize(MAX_FRAME, 0);
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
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
    if r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) || fds.len() > MAX_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated SCM_RIGHTS datagram",
        ));
    }
    Ok(Some((r.bytes, fds)))
}

/// A connected (or listening) `SOCK_SEQPACKET` socket.
fn seqpacket(nonblocking: bool) -> io::Result<OwnedFd> {
    let mut flags = SocketFlags::CLOEXEC;
    if nonblocking {
        flags |= SocketFlags::NONBLOCK;
    }
    Ok(rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags,
        None,
    )?)
}

/// Async receive on a non-blocking socket registered with the reactor.
async fn recv_frame_async(
    sock: &AsyncFd<OwnedFd>,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    loop {
        let mut guard = sock.readable().await?;
        if let Ok(res) = guard.try_io(|inner| recv_frame(inner.get_ref(), buf)) {
            return res;
        }
    }
}

// ---------------------------------------------------------------------------------
// Wire codec.
// ---------------------------------------------------------------------------------

/// A request from the kubelet to the runtime helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperRequest {
    /// Run a command in a container.
    Exec {
        /// Target container.
        target: ContainerRef,
        /// Options and argv.
        req: StreamRequest,
    },
    /// Attach to a container's main process.
    Attach {
        /// Target container.
        target: ContainerRef,
        /// Options (argv empty).
        req: StreamRequest,
    },
    /// Connect to `port` inside the pod's network namespace.
    Dial {
        /// Target pod.
        pod: PodRef,
        /// TCP port.
        port: u16,
    },
}

/// Which descriptors a `Started` reply carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartedKind {
    /// Pipes; `mask` bits [`FLAG_STDIN`]/[`FLAG_STDOUT`]/[`FLAG_STDERR`] say which fds
    /// follow, in that order.
    Pipes(u8),
    /// One PTY master fd.
    Pty,
    /// One connected TCP socket fd.
    Socket,
}

impl StartedKind {
    fn fd_count(self) -> usize {
        match self {
            Self::Pipes(mask) => {
                (mask & (FLAG_STDIN | FLAG_STDOUT | FLAG_STDERR)).count_ones() as usize
            }
            Self::Pty | Self::Socket => 1,
        }
    }
}

/// A reply from the runtime helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperReply {
    /// The operation started; descriptors are attached.
    Started(StartedKind),
    /// The operation failed.
    Error {
        /// Classification.
        kind: ErrorKind,
        /// Human-readable message (shown to the API client).
        message: String,
    },
    /// The exec'd / attached process exited with this Kubernetes exit code.
    Exit(i32),
}

fn put_str(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u16::try_from(s.len()).map_err(|_e| io::Error::from(io::ErrorKind::InvalidInput))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_pod(out: &mut Vec<u8>, pod: &PodRef) -> io::Result<()> {
    put_str(out, &pod.namespace)?;
    put_str(out, &pod.name)?;
    put_str(out, pod.uid.as_deref().unwrap_or(""))
}

const fn flags(req: &StreamRequest) -> u8 {
    (if req.stdin { FLAG_STDIN } else { 0 })
        | (if req.stdout { FLAG_STDOUT } else { 0 })
        | (if req.stderr { FLAG_STDERR } else { 0 })
        | (if req.tty { FLAG_TTY } else { 0 })
}

impl HelperRequest {
    /// Encode into `out` (cleared first).
    ///
    /// # Errors
    /// A string longer than 64 KiB or a frame over [`MAX_FRAME`].
    pub fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        match self {
            Self::Exec { target, req } | Self::Attach { target, req } => {
                out.push(if matches!(self, Self::Exec { .. }) {
                    OP_EXEC
                } else {
                    OP_ATTACH
                });
                put_pod(out, &target.pod)?;
                put_str(out, &target.container)?;
                out.push(flags(req));
                let argc = u16::try_from(req.command.len())
                    .map_err(|_e| io::Error::from(io::ErrorKind::InvalidInput))?;
                out.extend_from_slice(&argc.to_le_bytes());
                for arg in &req.command {
                    put_str(out, arg)?;
                }
            }
            Self::Dial { pod, port } => {
                out.push(OP_DIAL);
                put_pod(out, pod)?;
                out.extend_from_slice(&port.to_le_bytes());
            }
        }
        if out.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request too large",
            ));
        }
        Ok(())
    }

    /// Decode and re-validate (names must still be valid Kubernetes names).
    ///
    /// # Errors
    /// Malformed or invalid requests.
    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        let mut r = Reader(buf);
        let op = r.u8()?;
        let pod = PodRef {
            namespace: r.string()?,
            name: r.string()?,
            uid: Some(r.string()?).filter(|u| !u.is_empty()),
        };
        let valid_pod = crate::route::is_dns1123_label(&pod.namespace)
            && crate::route::is_dns1123_subdomain(&pod.name)
            && pod.uid.as_deref().is_none_or(crate::route::is_uid);
        if !valid_pod {
            return Err(invalid("invalid pod reference"));
        }
        let req = match op {
            OP_EXEC | OP_ATTACH => {
                let container = r.string()?;
                if !crate::route::is_dns1123_label(&container) {
                    return Err(invalid("invalid container name"));
                }
                let f = r.u8()?;
                let argc = r.u16()?;
                let mut command =
                    Vec::with_capacity(usize::from(argc).min(crate::route::MAX_COMMAND_ARGS));
                for _ in 0..argc {
                    command.push(r.string()?);
                }
                let req = StreamRequest {
                    command,
                    stdin: f & FLAG_STDIN != 0,
                    stdout: f & FLAG_STDOUT != 0,
                    stderr: f & FLAG_STDERR != 0,
                    tty: f & FLAG_TTY != 0,
                };
                let target = ContainerRef { pod, container };
                if op == OP_EXEC {
                    Self::Exec { target, req }
                } else {
                    Self::Attach { target, req }
                }
            }
            OP_DIAL => Self::Dial {
                pod,
                port: r.u16()?,
            },
            _ => return Err(invalid("unknown helper request")),
        };
        r.end()?;
        Ok(req)
    }
}

impl HelperReply {
    /// Encode into `out` (cleared first).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        match self {
            Self::Started(kind) => {
                out.push(OP_STARTED);
                match kind {
                    StartedKind::Pipes(mask) => out.extend_from_slice(&[STDIO_PIPES, *mask]),
                    StartedKind::Pty => out.extend_from_slice(&[STDIO_PTY, 0]),
                    StartedKind::Socket => out.extend_from_slice(&[STDIO_SOCKET, 0]),
                }
            }
            Self::Error { kind, message } => {
                out.push(OP_ERROR);
                out.push(kind.code());
                let cut = floor_boundary(message, 4096);
                // Infallible: `cut` <= 4096 bytes.
                drop(put_str(out, message.get(..cut).unwrap_or("")));
            }
            Self::Exit(code) => {
                out.push(OP_EXIT);
                out.extend_from_slice(&code.to_le_bytes());
            }
        }
    }

    /// Decode one reply.
    ///
    /// # Errors
    /// Malformed replies.
    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        let mut r = Reader(buf);
        let reply = match r.u8()? {
            OP_STARTED => {
                let kind = r.u8()?;
                let mask = r.u8()?;
                Self::Started(match kind {
                    STDIO_PIPES => {
                        StartedKind::Pipes(mask & (FLAG_STDIN | FLAG_STDOUT | FLAG_STDERR))
                    }
                    STDIO_PTY => StartedKind::Pty,
                    STDIO_SOCKET => StartedKind::Socket,
                    _ => return Err(invalid("unknown stdio kind")),
                })
            }
            OP_ERROR => Self::Error {
                kind: ErrorKind::from_code(r.u8()?),
                message: r.string()?,
            },
            OP_EXIT => Self::Exit(i32::from_le_bytes(r.array()?)),
            _ => return Err(invalid("unknown helper reply")),
        };
        r.end()?;
        Ok(reply)
    }
}

fn floor_boundary(s: &str, max: usize) -> usize {
    if s.len() <= max {
        return s.len();
    }
    (0..=max)
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0)
}

#[cold]
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("short frame"))?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn string(&mut self) -> io::Result<String> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_e| invalid("string is not UTF-8"))
    }

    fn end(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("trailing bytes in frame"))
        }
    }
}

// ---------------------------------------------------------------------------------
// Kubelet half.
// ---------------------------------------------------------------------------------

/// [`StreamingBackend`] that delegates exec/attach/port-forward to a runtime helper
/// over `SCM_RIGHTS`, and resolves logs deterministically under the CRI pod-log root
/// using an explicit [`ContainerLogResolver`].
#[derive(Clone)]
pub struct ScmBackend {
    socket: PathBuf,
    log_root: PathBuf,
    log_resolver: Arc<dyn ContainerLogResolver>,
}

impl core::fmt::Debug for ScmBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScmBackend")
            .field("socket", &self.socket)
            .field("log_root", &self.log_root)
            .finish_non_exhaustive()
    }
}

impl ScmBackend {
    /// Helper listening on `socket`; CRI logs under `log_root` (`/var/log/pods`), resolved
    /// deterministically from explicit runtime metadata via `log_resolver` (never guessing
    /// pod UIDs or previous attempts from filesystem `mtime`).
    #[must_use]
    pub fn new(
        socket: impl Into<PathBuf>,
        log_root: impl Into<PathBuf>,
        log_resolver: Arc<dyn ContainerLogResolver>,
    ) -> Self {
        Self {
            socket: socket.into(),
            log_root: log_root.into(),
            log_resolver,
        }
    }

    /// Open a connection, send `req`, and wait for the first reply.
    async fn call(
        &self,
        req: &HelperRequest,
    ) -> Result<(AsyncFd<OwnedFd>, StartedKind, Vec<OwnedFd>), BackendError> {
        let mut buf = Vec::with_capacity(256);
        req.encode(&mut buf)?;
        let sock = seqpacket(true)?;
        let addr = SocketAddrUnix::new(self.socket.as_path())?;
        rustix::net::connect(&sock, &addr).map_err(|e| {
            BackendError::new(
                ErrorKind::Unavailable,
                format!("runtime helper {}: {e}", self.socket.display()),
            )
        })?;
        send_frame(&sock, &buf, &[])?;
        // `OwnedFd` exclusively owns the descriptor for the lifetime of `AsyncFd` (safe under `#![forbid(unsafe_code)]`).
        #[allow(deprecated)]
        let sock = AsyncFd::new(sock)?;
        let Some((n, fds)) = recv_frame_async(&sock, &mut buf).await? else {
            return Err(BackendError::new(
                ErrorKind::Unavailable,
                "runtime helper closed the connection",
            ));
        };
        match HelperReply::decode(buf.get(..n).unwrap_or_default())? {
            HelperReply::Started(kind) if fds.len() == kind.fd_count() => Ok((sock, kind, fds)),
            HelperReply::Started(_) => Err(BackendError::internal(
                "runtime helper attached the wrong number of descriptors",
            )),
            HelperReply::Error { kind, message } => Err(BackendError::new(kind, message)),
            HelperReply::Exit(_) => Err(BackendError::internal("unexpected exit before start")),
        }
    }

    async fn start_process(&self, req: HelperRequest) -> Result<ProcessIo, BackendError> {
        let (sock, kind, fds) = self.call(&req).await?;
        let mut fds = fds.into_iter();
        let stdio = match kind {
            StartedKind::Pty => ProcessStdio::Pty {
                master: fds
                    .next()
                    .ok_or_else(|| BackendError::internal("missing pty fd"))?,
            },
            StartedKind::Pipes(mask) => {
                let mut take = |bit: u8| if mask & bit != 0 { fds.next() } else { None };
                ProcessStdio::Pipes {
                    stdin: take(FLAG_STDIN),
                    stdout: take(FLAG_STDOUT),
                    stderr: take(FLAG_STDERR),
                }
            }
            StartedKind::Socket => {
                return Err(BackendError::internal("helper answered exec with a socket"));
            }
        };
        let exit = Box::pin(async move {
            let mut buf = Vec::new();
            loop {
                match recv_frame_async(&sock, &mut buf).await? {
                    None => {
                        return Err(BackendError::new(
                            ErrorKind::Unavailable,
                            "runtime helper closed the connection before the exit status",
                        ));
                    }
                    Some((n, _fds)) => match HelperReply::decode(buf.get(..n).unwrap_or_default())?
                    {
                        HelperReply::Exit(code) => return Ok(code),
                        HelperReply::Error { kind, message } => {
                            return Err(BackendError::new(kind, message));
                        }
                        HelperReply::Started(_) => {}
                    },
                }
            }
        });
        Ok(ProcessIo {
            stdio,
            exit,
            detach_on_stdin_close: false,
        })
    }
}

impl StreamingBackend for ScmBackend {
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(self.start_process(HelperRequest::Exec {
            target: target.clone(),
            req: req.clone(),
        }))
    }

    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(self.start_process(HelperRequest::Attach {
            target: target.clone(),
            req: StreamRequest {
                command: Vec::new(),
                ..req.clone()
            },
        }))
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async move {
            let req = HelperRequest::Dial {
                pod: pod.clone(),
                port,
            };
            let (_sock, kind, fds) = self.call(&req).await?;
            match (kind, fds.into_iter().next()) {
                (StartedKind::Socket, Some(fd)) => Ok(fd),
                _ => Err(BackendError::internal(
                    "helper answered dial without a socket",
                )),
            }
        })
    }

    fn log_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        locate_cri_log_confined(&self.log_root, target, previous, Some(&*self.log_resolver))
    }

    fn resolve_followed_status(
        self: Arc<Self>,
        target: ContainerRef,
        followed_dirs: Vec<String>,
        followed_file_name: String,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                locate_followed_cri_log_confined(
                    &self.log_root,
                    &target,
                    &followed_dirs,
                    &followed_file_name,
                    &*self.log_resolver,
                )
            })
            .await
            .map_err(|e| BackendError::internal(format!("followed log status task failed: {e}")))?
        })
    }
}

// ---------------------------------------------------------------------------------
// Helper half.
// ---------------------------------------------------------------------------------

/// A process started by a [`HelperHandler`].
pub struct Spawned {
    /// Descriptors to pass to the kubelet (the helper's copies are closed once sent).
    pub stdio: ProcessStdio,
    /// Blocks until the process exits; returns its Kubernetes exit code.
    pub wait: Box<dyn FnOnce() -> i32 + Send>,
}

impl core::fmt::Debug for Spawned {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Spawned")
            .field("stdio", &self.stdio)
            .finish_non_exhaustive()
    }
}

/// Privileged runtime operations behind the helper socket (blocking; each call runs on
/// its connection's own thread).
pub trait HelperHandler: Send + Sync + 'static {
    /// Start `req.command` in the container.
    ///
    /// # Errors
    /// Any failure; reported to the kubelet as an `Error` reply.
    fn exec(&self, target: &ContainerRef, req: &StreamRequest) -> Result<Spawned, BackendError>;

    /// Attach to the container's main process.
    ///
    /// # Errors
    /// Any failure; reported to the kubelet as an `Error` reply.
    fn attach(&self, target: &ContainerRef, req: &StreamRequest) -> Result<Spawned, BackendError>;

    /// Connect to `port` inside the pod's network namespace (see [`dial_in_netns`]).
    ///
    /// # Errors
    /// Any failure (e.g. `Refused`); reported to the kubelet as an `Error` reply.
    fn dial(&self, pod: &PodRef, port: u16) -> Result<OwnedFd, BackendError>;
}

/// Running helper: accepts on a `SOCK_SEQPACKET` listener, one thread per connection.
#[derive(Debug)]
pub struct HelperServer {
    listener: Arc<OwnedFd>,
    /// Exclusive advisory lock on `<socket>.lock` held for the lifetime of the server so
    /// concurrent `HelperServer::bind` calls cannot race between `bind` and `listen` or
    /// unlink an active/half-bound socket.
    _lock: OwnedFd,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HelperServer {
    /// Bind `path` (mode `0600`) and serve `handler`.
    ///
    /// Acquires an exclusive non-blocking `flock` on sibling `<path>.lock` (held for the
    /// lifetime of `HelperServer`) before inspecting or replacing `path`:
    /// * non-sockets (regular files, symlinks, directories) return `AlreadyExists`;
    /// * another active or starting `HelperServer` immediately sees `EWOULDBLOCK` → `AddrInUse`;
    /// * actively listening sockets return `AddrInUse`;
    /// * only a confirmed stale Unix socket (`connect` → `ConnectionRefused`) is unlinked.
    ///
    /// # Errors
    /// Existing non-socket/active socket, lock contention, or `bind` / `listen` / thread
    /// spawn failures.
    pub fn bind(path: &Path, handler: Arc<dyn HelperHandler>) -> io::Result<Self> {
        // Fast-reject existing non-sockets before creating a sibling lock file.
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket path {}", path.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let lock_fd = rustix::fs::open(
            &lock_path,
            rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::from_raw_mode(0o600),
        )?;
        match rustix::fs::flock(
            &lock_fd,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        ) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("helper socket {} is already active", path.display()),
                ));
            }
            Err(e) => return Err(io::Error::from(e)),
        }

        // Re-check `path` while holding the exclusive sibling lock so probe/unlink/bind/listen
        // are completely serialized against concurrent `HelperServer::bind` callers.
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("refusing to remove non-socket path {}", path.display()),
                    ));
                }
                let probe = seqpacket(true)?;
                let addr = SocketAddrUnix::new(path)?;
                match rustix::net::connect(&probe, &addr) {
                    Ok(())
                    | Err(
                        rustix::io::Errno::INPROGRESS
                        | rustix::io::Errno::AGAIN
                        | rustix::io::Errno::PROTOTYPE,
                    ) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("helper socket {} is already active", path.display()),
                        ));
                    }
                    Err(rustix::io::Errno::CONNREFUSED) => {
                        // Confirmed stale socket: safe to unlink under exclusive lock.
                        std::fs::remove_file(path)?;
                    }
                    Err(e) => return Err(io::Error::from(e)),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = seqpacket(false)?;
        rustix::net::bind(&listener, &SocketAddrUnix::new(path)?)?;
        rustix::fs::chmod(path, rustix::fs::Mode::from_raw_mode(0o600))?;
        rustix::net::listen(&listener, 128)?;
        let listener = Arc::new(listener);
        let stop = Arc::new(AtomicBool::new(false));
        let (l, s) = (Arc::clone(&listener), Arc::clone(&stop));
        let thread = std::thread::Builder::new()
            .name("rk-scm-helper".into())
            .stack_size(HELPER_THREAD_STACK)
            .spawn(move || accept_loop(&l, &s, &handler))?;
        Ok(Self {
            listener,
            _lock: lock_fd,
            stop,
            thread: Some(thread),
        })
    }

    /// Stop accepting (in-flight connections finish on their own threads).
    pub fn shutdown(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocked `accept` with an error.
        let _shutdown = rustix::net::shutdown(&*self.listener, rustix::net::Shutdown::Both);
        if let Some(t) = self.thread.take() {
            drop(t.join());
        }
    }
}

impl Drop for HelperServer {
    fn drop(&mut self) {
        self.stop_now();
    }
}

fn accept_loop(listener: &OwnedFd, stop: &AtomicBool, handler: &Arc<dyn HelperHandler>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        let conn = match rustix::net::accept_with(listener, SocketFlags::CLOEXEC) {
            Ok(c) => c,
            Err(rustix::io::Errno::INTR | rustix::io::Errno::CONNABORTED) => continue,
            Err(_) => break,
        };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_HELPER_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            reply_error(
                &conn,
                &BackendError::new(ErrorKind::Unavailable, "helper busy"),
            );
            continue;
        }
        let (handler, active2) = (Arc::clone(handler), Arc::clone(&active));
        let spawned = std::thread::Builder::new()
            .name("rk-scm-conn".into())
            .stack_size(HELPER_THREAD_STACK)
            .spawn(move || {
                serve_helper_conn(&conn, &*handler);
                active2.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn reply_error(conn: &OwnedFd, err: &BackendError) {
    let mut buf = Vec::new();
    HelperReply::Error {
        kind: err.kind(),
        message: err.message().to_owned(),
    }
    .encode(&mut buf);
    // The kubelet may already be gone.
    drop(send_frame(conn, &buf, &[]));
}

fn send_started(conn: &OwnedFd, kind: StartedKind, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut buf = Vec::new();
    HelperReply::Started(kind).encode(&mut buf);
    send_frame(conn, &buf, fds)
}

struct ReapGuard(Option<Box<dyn FnOnce() -> i32 + Send>>);

impl ReapGuard {
    fn reap(mut self) -> i32 {
        self.0.take().map_or(0, |w| w())
    }
}

impl Drop for ReapGuard {
    fn drop(&mut self) {
        if let Some(w) = self.0.take() {
            let _code = w();
        }
    }
}

fn serve_helper_conn(conn: &OwnedFd, handler: &dyn HelperHandler) {
    let mut buf = Vec::new();
    let req = match recv_frame(conn, &mut buf) {
        Ok(Some((n, _fds))) => HelperRequest::decode(buf.get(..n).unwrap_or_default()),
        _ => return,
    };
    let req = match req {
        Ok(r) => r,
        Err(e) => return reply_error(conn, &BackendError::bad_request(e.to_string())),
    };
    let spawned = match &req {
        HelperRequest::Exec { target, req } => handler.exec(target, req),
        HelperRequest::Attach { target, req } => handler.attach(target, req),
        HelperRequest::Dial { pod, port } => {
            match handler.dial(pod, *port) {
                Ok(fd) => drop(send_started(conn, StartedKind::Socket, &[fd.as_fd()])),
                Err(e) => reply_error(conn, &e),
            }
            return;
        }
    };
    let Spawned { stdio, wait } = match spawned {
        Ok(s) => s,
        Err(e) => return reply_error(conn, &e),
    };
    // Ensure the spawned child is ALWAYS reaped even if SCM descriptor delivery fails
    // because the kubelet peer disconnected mid-handshake.
    let reaper = ReapGuard(Some(wait));
    let sent = match &stdio {
        ProcessStdio::Pty { master } => send_started(conn, StartedKind::Pty, &[master.as_fd()]),
        ProcessStdio::Pipes {
            stdin,
            stdout,
            stderr,
        } => {
            let mut mask = 0u8;
            let mut fds = Vec::with_capacity(MAX_FDS);
            for (bit, fd) in [
                (FLAG_STDIN, stdin),
                (FLAG_STDOUT, stdout),
                (FLAG_STDERR, stderr),
            ] {
                if let Some(fd) = fd {
                    mask |= bit;
                    fds.push(fd.as_fd());
                }
            }
            send_started(conn, StartedKind::Pipes(mask), &fds)
        }
        // The helper wire protocol has no TTY-attach shape; a handler that hands
        // one back is refused rather than silently downgraded to pipes.
        ProcessStdio::AttachTty { .. } => {
            reply_error(
                conn,
                &BackendError::internal("runtime helper cannot relay a TTY attach"),
            );
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    };
    // Close the helper's copies so EOF / SIGPIPE propagate between kubelet and process.
    drop(stdio);
    let code = reaper.reap();
    if sent.is_ok() {
        HelperReply::Exit(code).encode(&mut buf);
        drop(send_frame(conn, &buf, &[]));
    }
}

// ---------------------------------------------------------------------------------
// Pod network namespace dialing.
// ---------------------------------------------------------------------------------

/// Connect to `127.0.0.1:port` **inside** the network namespace at `netns`
/// (`/proc/<pid>/ns/net` or `/var/run/netns/<name>`).
///
/// A dedicated short-lived thread `setns(CLONE_NEWNET)`s into the namespace, connects
/// (bounded by `timeout`) and exits, so no other thread ever changes namespace. The
/// connected socket keeps the pod's namespace for its whole life. Needs
/// `CAP_SYS_ADMIN`.
///
/// # Errors
/// `Refused` when nothing listens on the port, `NotFound` for a missing namespace,
/// other I/O failures otherwise.
pub fn dial_in_netns(netns: &Path, port: u16, timeout: Duration) -> Result<OwnedFd, BackendError> {
    dial_in_netns_pinned(netns, None, port, timeout)
}

/// Like [`dial_in_netns`], and when `expected_dev_ino` is `Some((dev, ino))`, verifies
/// via `fstat` on the opened netns fd BEFORE `setns(CLONE_NEWNET)` that the bind-mounted
/// network namespace inode matches the sandbox pinned at port-forward session creation
/// (upstream `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:355`).
///
/// # Errors
/// `NotFound` when the namespace file is missing or its `(dev, ino)` changed (sandbox
/// replaced), `Refused` when nothing listens on `port`, or other I/O errors.
pub fn dial_in_netns_pinned(
    netns: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    port: u16,
    timeout: Duration,
) -> Result<OwnedFd, BackendError> {
    let ns = rustix::fs::open(
        netns,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| BackendError::from(e).with_context(&format!("open {}", netns.display())))?;
    if let Some((want_dev, want_ino)) = expected_dev_ino {
        let st = rustix::fs::fstat(&ns)
            .map_err(|e| BackendError::from(e).with_context("fstat netns"))?;
        #[allow(clippy::useless_conversion)]
        let got = (u64::from(st.st_dev), u64::from(st.st_ino));
        if got != (want_dev, want_ino) {
            return Err(BackendError::not_found(format!(
                "sandbox network namespace replaced (expected {want_dev}:{want_ino}, found {}:{})",
                got.0, got.1
            )));
        }
    }
    let joined = std::thread::Builder::new()
        .name("rk-netns-dial".into())
        .stack_size(NETNS_THREAD_STACK)
        .spawn(move || -> Result<OwnedFd, BackendError> {
            rustix::thread::move_into_link_name_space(
                ns.as_fd(),
                Some(rustix::thread::LinkNameSpaceType::Network),
            )
            .map_err(|e| BackendError::from(e).with_context("setns(CLONE_NEWNET)"))?;
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
                BackendError::from(e).with_context(&format!(
                    "failed to connect to localhost:{port} inside namespace"
                ))
            })?;
            drop(stream.set_nodelay(true));
            Ok(OwnedFd::from(stream))
        })?
        .join();
    joined.unwrap_or_else(|_panic| Err(BackendError::internal("netns dial thread panicked")))
}

impl BackendError {
    /// Prefix the message with `context`, keeping the kind.
    #[cold]
    #[must_use]
    pub fn with_context(self, context: &str) -> Self {
        let kind = self.kind();
        Self::new(kind, format!("{context}: {}", self.message()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod() -> PodRef {
        PodRef {
            namespace: "ns".into(),
            name: "p.q".into(),
            uid: Some("ab-12".into()),
        }
    }

    #[test]
    fn request_and_reply_codec_round_trip() {
        let mut buf = Vec::new();
        for req in [
            HelperRequest::Exec {
                target: ContainerRef {
                    pod: pod(),
                    container: "c".into(),
                },
                req: StreamRequest {
                    command: vec!["sh".into(), "-c".into(), "exit 3".into()],
                    stdin: true,
                    stdout: true,
                    stderr: false,
                    tty: true,
                },
            },
            HelperRequest::Attach {
                target: ContainerRef {
                    pod: PodRef { uid: None, ..pod() },
                    container: "c".into(),
                },
                req: StreamRequest {
                    stdout: true,
                    ..StreamRequest::default()
                },
            },
            HelperRequest::Dial {
                pod: pod(),
                port: 8080,
            },
        ] {
            req.encode(&mut buf).unwrap();
            assert_eq!(HelperRequest::decode(&buf).unwrap(), req);
            assert!(HelperRequest::decode(buf.get(..buf.len() - 1).unwrap()).is_err());
        }
        for reply in [
            HelperReply::Started(StartedKind::Pipes(FLAG_STDIN | FLAG_STDERR)),
            HelperReply::Started(StartedKind::Pty),
            HelperReply::Started(StartedKind::Socket),
            HelperReply::Error {
                kind: ErrorKind::Refused,
                message: "connection refused".into(),
            },
            HelperReply::Exit(-1),
        ] {
            reply.encode(&mut buf);
            assert_eq!(HelperReply::decode(&buf).unwrap(), reply);
        }
        assert_eq!(StartedKind::Pipes(FLAG_STDIN | FLAG_STDERR).fd_count(), 2);
        // Traversal in a name is refused by the helper even if a client sends it.
        let mut evil = vec![OP_DIAL];
        put_str(&mut evil, "..").unwrap();
        put_str(&mut evil, "p").unwrap();
        put_str(&mut evil, "").unwrap();
        evil.extend_from_slice(&80u16.to_le_bytes());
        assert!(HelperRequest::decode(&evil).is_err());
        assert!(HelperRequest::decode(&[0xff]).is_err());
    }

    #[test]
    fn scm_rights_round_trip_over_socketpair() {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let (r, w) = rustix::pipe::pipe().unwrap();
        send_frame(&a, b"hi", &[r.as_fd(), w.as_fd()]).unwrap();
        drop((r, w));
        let mut buf = Vec::new();
        let (n, fds) = recv_frame(&b, &mut buf).unwrap().unwrap();
        assert_eq!((n, fds.len()), (2, 2));
        let (r, w) = (fds.first().unwrap(), fds.get(1).unwrap());
        rustix::io::write(w, b"through the passed pipe").unwrap();
        let mut out = [0u8; 64];
        let got = rustix::io::read(r, &mut out).unwrap();
        assert_eq!(out.get(..got).unwrap(), b"through the passed pipe");
        assert!(send_frame(&a, &vec![0; MAX_FRAME + 1], &[]).is_err());
        drop(a);
        assert!(recv_frame(&b, &mut buf).unwrap().is_none());
    }

    struct DummyHandler;
    impl HelperHandler for DummyHandler {
        fn exec(&self, _t: &ContainerRef, _r: &StreamRequest) -> Result<Spawned, BackendError> {
            Err(BackendError::not_found("dummy"))
        }
        fn attach(&self, _t: &ContainerRef, _r: &StreamRequest) -> Result<Spawned, BackendError> {
            Err(BackendError::not_found("dummy"))
        }
        fn dial(&self, _p: &PodRef, _port: u16) -> Result<OwnedFd, BackendError> {
            Err(BackendError::not_found("dummy"))
        }
    }

    #[test]
    fn helper_bind_safe_stale_socket_recovery() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Regular file must NEVER be unlinked.
        let reg = dir.path().join("important.dat");
        std::fs::write(&reg, b"keep-me").unwrap();
        let err = HelperServer::bind(&reg, Arc::new(DummyHandler)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&reg).unwrap(), b"keep-me");

        // 2. Symlink must NEVER be unlinked.
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        let err = HelperServer::bind(&link, Arc::new(DummyHandler)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&reg).unwrap(), b"keep-me");

        // 3. Actively listening socket must return AddrInUse and remain live.
        let sock = dir.path().join("helper.sock");
        let first = HelperServer::bind(&sock, Arc::new(DummyHandler)).unwrap();
        let err = HelperServer::bind(&sock, Arc::new(DummyHandler)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        first.shutdown();

        // 4. Stale socket (bound, then dropped without unlinking) IS recovered cleanly.
        let stale_path = dir.path().join("stale.sock");
        {
            let stale = seqpacket(false).unwrap();
            rustix::net::bind(&stale, &SocketAddrUnix::new(&stale_path).unwrap()).unwrap();
            rustix::net::listen(&stale, 16).unwrap();
        }
        let recovered = HelperServer::bind(&stale_path, Arc::new(DummyHandler)).unwrap();
        recovered.shutdown();
    }

    #[test]
    fn helper_reaps_child_even_when_scm_reply_fails() {
        struct ReapTrackerHandler {
            reaped: Arc<AtomicBool>,
            peer_closed: Arc<std::sync::Barrier>,
        }
        impl HelperHandler for ReapTrackerHandler {
            fn exec(&self, _t: &ContainerRef, _r: &StreamRequest) -> Result<Spawned, BackendError> {
                // Wait until the client has disconnected so `send_started` fails with EPIPE.
                self.peer_closed.wait();
                let (r, w) = rustix::pipe::pipe()?;
                let reaped = Arc::clone(&self.reaped);
                let wait = Box::new(move || -> i32 {
                    // Dropping `r` in helper after failed send should unblock / reap.
                    drop(w);
                    reaped.store(true, Ordering::SeqCst);
                    0
                });
                Ok(Spawned {
                    stdio: ProcessStdio::Pipes {
                        stdin: None,
                        stdout: Some(r),
                        stderr: None,
                    },
                    wait,
                })
            }
            fn attach(
                &self,
                _t: &ContainerRef,
                _r: &StreamRequest,
            ) -> Result<Spawned, BackendError> {
                Err(BackendError::not_found("unused"))
            }
            fn dial(&self, _p: &PodRef, _port: u16) -> Result<OwnedFd, BackendError> {
                Err(BackendError::not_found("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("reap.sock");
        let reaped = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handler = Arc::new(ReapTrackerHandler {
            reaped: Arc::clone(&reaped),
            peer_closed: Arc::clone(&barrier),
        });
        let server = HelperServer::bind(&sock_path, handler).unwrap();

        // Connect, send Exec request, close client socket BEFORE helper sends Started.
        let client = seqpacket(false).unwrap();
        rustix::net::connect(&client, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
        let mut req_buf = Vec::new();
        HelperRequest::Exec {
            target: ContainerRef {
                pod: pod(),
                container: "c".into(),
            },
            req: StreamRequest {
                command: vec!["sh".into()],
                stdout: true,
                ..StreamRequest::default()
            },
        }
        .encode(&mut req_buf)
        .unwrap();
        send_frame(&client, &req_buf, &[]).unwrap();
        drop(client);
        barrier.wait();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !reaped.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            reaped.load(Ordering::SeqCst),
            "spawned child must be reaped even if SCM_RIGHTS delivery fails"
        );
        server.shutdown();
    }

    #[test]
    fn helper_bind_concurrent_startup_race_safe() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("concurrent.sock");
        let threads = 8usize;
        let barrier = Arc::new(std::sync::Barrier::new(threads));

        let mut joins = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p = sock_path.clone();
            let b = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                b.wait();
                HelperServer::bind(&p, Arc::new(DummyHandler))
            }));
        }

        let mut winner = None;
        let mut addr_in_use = 0usize;
        for j in joins {
            match j.join().unwrap() {
                Ok(srv) => {
                    assert!(
                        winner.is_none(),
                        "at most one concurrent HelperServer::bind may succeed"
                    );
                    winner = Some(srv);
                }
                Err(e) => {
                    assert_eq!(
                        e.kind(),
                        io::ErrorKind::AddrInUse,
                        "losing concurrent HelperServer::bind must return AddrInUse, got {e:?}"
                    );
                    addr_in_use += 1;
                }
            }
        }
        let winner = winner.expect("exactly one concurrent HelperServer::bind must win");
        assert_eq!(addr_in_use, threads - 1);

        // Confirm the winning listener was never unlinked and still accepts connections!
        let client = seqpacket(false).unwrap();
        rustix::net::connect(&client, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
        drop(client);
        winner.shutdown();
    }
}
