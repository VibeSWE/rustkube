//! Unary and server-streaming gRPC **server** over HTTP/2 on a Unix domain
//! socket (bare `hyper` 1.x), the counterpart of
//! [`UdsChannel`](crate::grpc::UdsChannel).
//!
//! Used by production in-process drivers that also expose a CSI socket
//! (`rk-csi-local`'s `local.csi.rustkube.io`) and by the [`mock`](crate::mock)
//! registrar / driver. Responses use the grpc-go wire shapes: a
//! headers/data/trailers response on success and the trailers-only form on
//! error. A server-streaming method ([`GrpcHandler::is_streaming`]) answers
//! with the headers at once, one DATA frame per message as the handler
//! produces it and the final status in the trailers.
//!
//! Every connection reads through `h2_authority::AuthorityFix`: grpc-go clients that dial
//! the socket path (stock device plugins on `kubelet.sock`) send a
//! percent-encoded `:authority` that `h2` would reset with `PROTOCOL_ERROR`.
//!
//! ## Resource bounds ([`ServeOptions`])
//!
//! * request bodies are collected through [`http_body_util::Limited`]: a
//!   body longer than [`MAX_REQUEST_BYTES`] is rejected with
//!   `RESOURCE_EXHAUSTED` as soon as the limit is crossed, so at most one
//!   frame beyond the limit is ever buffered;
//! * accepted connections are bounded by a semaphore (the accept loop stops
//!   accepting while every permit is taken), HTTP/2 streams per connection
//!   by `SETTINGS_MAX_CONCURRENT_STREAMS`, and in-flight handler calls
//!   server-wide by a second semaphore (a streaming call holds its permit
//!   only while [`GrpcHandler::call_streaming`] sets the stream up; the
//!   stream itself counts against the per-connection stream limit).
//!
//! ## Socket lifecycle
//!
//! [`serve_uds`] only replaces a *stale* socket (a socket inode whose
//! `connect(2)` is refused: nobody accepts on it); a live server, a socket
//! that cannot be probed (`EACCES`, resource exhaustion, ...) or any
//! non-socket file at the path is an error and is never unlinked. The
//! handle remembers the `(st_dev, st_ino)` it bound and only ever unlinks
//! that inode, so a server dropped after another one re-bound the path
//! never removes its successor's socket.
//!
//! Start-up (probe, stale unlink, `bind`) and shutdown (identity check,
//! unlink) of one path are serialized across threads *and* processes by an
//! exclusive `flock(2)` on the sibling `<socket>.lock` file, opened
//! relative to the pinned parent directory: two concurrent starters can
//! never both judge the socket stale and unlink each other's fresh socket,
//! and a stopping server can never unlink a socket a starter bound between
//! its identity check and its unlink.
//! [`GrpcServerHandle::shutdown`] stops accepting and drains in-flight
//! requests (HTTP/2 `GOAWAY`) before unlinking.

use std::convert::Infallible;
use std::ffi::OsString;
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Either, Full, LengthLimitError, Limited};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::grpc::{MAX_RESPONSE_BYTES, decode_unary_frame, encode_frame};
use crate::h2_authority::AuthorityFix;
use crate::proto::Message;
use crate::status::{Code, Status, encode_grpc_message};

/// Largest request body accepted: one 5-byte frame header plus a message of
/// the gRPC default receive limit (4 MiB).
pub const MAX_REQUEST_BYTES: usize = MAX_RESPONSE_BYTES + 5;

/// The messages of a server-streaming response, in order. The stream ends
/// with `OK` when every sender is dropped, or with the first `Err` as its
/// final status. When the client cancels (or its connection breaks) the
/// receiver is dropped, so the handler's `send` fails and
/// [`mpsc::Sender::closed`] resolves.
pub type MessageStream = mpsc::Receiver<Result<Vec<u8>, Status>>;

/// The sending half of a [`MessageStream`].
pub type MessageSender = mpsc::Sender<Result<Vec<u8>, Status>>;

/// A gRPC service: unary methods, optionally server-streaming ones.
pub trait GrpcHandler: Send + Sync + 'static {
    /// Handles the unary `method` with the raw request message.
    fn call(
        &self,
        method: &str,
        request: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send;

    /// Whether `method` is server-streaming (served by
    /// [`call_streaming`](Self::call_streaming) instead of
    /// [`call`](Self::call)). None by default.
    fn is_streaming(&self, _method: &str) -> bool {
        false
    }

    /// Opens the server-streaming `method` with the raw request message;
    /// an `Err` is sent as a trailers-only response.
    fn call_streaming(
        &self,
        method: &str,
        _request: Bytes,
    ) -> impl Future<Output = Result<MessageStream, Status>> + Send {
        let status = Status::new(
            Code::Unimplemented,
            format!("unknown streaming method {method}"),
        );
        std::future::ready(Err(status))
    }
}

/// Resource bounds and peer/permission hardening of a served socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeOptions {
    /// Concurrently accepted connections (further clients wait in the
    /// listen backlog until a connection closes).
    pub max_connections: usize,
    /// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` per connection.
    pub max_concurrent_streams: u32,
    /// Handler calls in flight across every connection.
    pub max_concurrent_calls: usize,
    /// Longest request body ([`MAX_REQUEST_BYTES`]).
    pub max_request_bytes: usize,
    /// Optional POSIX permissions applied to the bound socket inside the
    /// startup lock (`chmodat` relative to the pinned parent directory).
    pub socket_mode: Option<u32>,
    /// Optional `SO_PEERCRED` UID allowlist checked immediately on `accept()`
    /// before any HTTP/2 frame is read. When `Some`, missing credentials or
    /// non-matching UIDs are dropped immediately (fail closed).
    pub peer_uid_allowlist: Option<Arc<[u32]>>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_concurrent_streams: 32,
            max_concurrent_calls: 64,
            max_request_bytes: MAX_REQUEST_BYTES,
            socket_mode: None,
            peer_uid_allowlist: None,
        }
    }
}

/// A running UDS gRPC server. Dropping it stops accepting, aborts the server
/// task and unlinks the socket it bound (never a successor's socket).
#[derive(Debug)]
pub struct GrpcServerHandle {
    path: PathBuf,
    inode: Option<(u64, u64)>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl GrpcServerHandle {
    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Graceful stop: no new connections, every live connection gets an
    /// HTTP/2 `GOAWAY` and its in-flight requests run to completion (up to
    /// `grace`, after which the remaining connections are aborted), then
    /// the socket this server bound is unlinked.
    pub async fn shutdown(mut self, grace: Duration) {
        self.stop.send_replace(true);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(grace, &mut task).await.is_err() {
                task.abort();
                drop(task.await);
            }
        }
        // `Drop` unlinks our own socket inode.
    }
}

impl Drop for GrpcServerHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        unlink_if_ours(&self.path, self.inode);
    }
}

/// The socket's pinned parent directory, its final component and the held
/// exclusive `flock` on `<socket>.lock` (released when dropped).
struct SocketLock {
    parent: OwnedFd,
    name: OsString,
    _lock: OwnedFd,
}

/// `<name>.lock`: never ends in `.sock`, so plugin watchers ignore it.
fn lock_name(name: &std::ffi::OsStr) -> OsString {
    let mut n = name.to_owned();
    n.push(".lock");
    n
}

/// Pins `path`'s parent directory and takes the exclusive start-up /
/// shutdown lock of `path` (blocking until a concurrent holder releases
/// it; holders only probe, unlink and `bind`, never block).
fn lock_socket_path(path: &Path) -> io::Result<SocketLock> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("socket path {} has no file name", path.display()),
        )
    })?;
    let parent = rustix::fs::open(
        socket_parent(path),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let lock = rustix::fs::openat(
        &parent,
        lock_name(name).as_bytes(),
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    rustix::fs::flock(&lock, FlockOperation::LockExclusive)?;
    Ok(SocketLock {
        parent,
        name: name.to_owned(),
        _lock: lock,
    })
}

fn socket_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn socket_changed(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("{} changed during socket startup", path.display()),
    )
}

impl SocketLock {
    fn check_parent(&self, path: &Path) -> io::Result<()> {
        let pinned = rustix::fs::fstat(&self.parent)?;
        if dev_ino(&rustix::fs::stat(socket_parent(path))?) != dev_ino(&pinned) {
            return Err(socket_changed(path));
        }
        Ok(())
    }

    /// `lstat` of the socket entry relative to the pinned parent.
    fn entry(&self) -> io::Result<Option<rustix::fs::Stat>> {
        match rustix::fs::statat(
            &self.parent,
            self.name.as_bytes(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(st) => Ok(Some(st)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Unlinks the entry only if it still is the socket inode `ours`.
    fn unlink_if(&self, path: &Path, ours: (u64, u64)) -> io::Result<()> {
        self.check_parent(path)?;
        if !self
            .entry()?
            .is_some_and(|st| is_socket(&st) && dev_ino(&st) == ours)
        {
            return Err(socket_changed(path));
        }
        rustix::fs::unlinkat(
            &self.parent,
            self.name.as_bytes(),
            rustix::fs::AtFlags::empty(),
        )?;
        Ok(())
    }

    /// Snapshots direct-child, non-hidden `*.sock` Unix sockets in the pinned
    /// parent directory (excluding [`Self::name`]). Symlinks are never followed
    /// or recorded; callers invoke this before `bind` and pass the snapshot to
    /// [`Self::clear_sibling_sockets`] after `bind` succeeds.
    fn snapshot_sibling_sockets(&self, path: &Path) -> io::Result<Vec<(OsString, (u64, u64))>> {
        use std::ffi::OsStr;

        use rustix::fs::{AtFlags, Dir, Mode, OFlags};

        self.check_parent(path)?;
        let parent_st = rustix::fs::lstat(socket_parent(path))?;
        if rustix::fs::FileType::from_raw_mode(parent_st.st_mode) != rustix::fs::FileType::Directory
        {
            // Never sweep sibling sockets through a symlinked directory path
            // (e.g. `/var/lib/kubelet/device-plugins -> /run`).
            return Ok(Vec::new());
        }
        let dir = rustix::fs::openat(
            &self.parent,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        if dev_ino(&rustix::fs::fstat(&dir)?) != dev_ino(&rustix::fs::fstat(&self.parent)?) {
            return Err(socket_changed(path));
        }
        let own = self.name.as_bytes();
        let mut out = Vec::new();
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if bytes == own
                || bytes.starts_with(b".")
                || !bytes.ends_with(b".sock")
                || bytes.contains(&b'/')
                || bytes.contains(&b'\0')
            {
                continue;
            }
            let st = match rustix::fs::statat(&self.parent, bytes, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if is_socket(&st) {
                out.push((OsStr::from_bytes(bytes).to_owned(), dev_ino(&st)));
            }
        }
        Ok(out)
    }

    /// Unlinks each previously snapshotted sibling socket only if the parent
    /// directory is still `path`'s parent and the entry is still the exact
    /// same non-symlink socket inode (and never `ours` or [`Self::name`]).
    fn clear_sibling_sockets(
        &self,
        path: &Path,
        candidates: &[(OsString, (u64, u64))],
        ours: (u64, u64),
    ) {
        use rustix::fs::AtFlags;

        for (name, expected) in candidates {
            if *expected == ours || name == &self.name {
                continue;
            }
            if self.check_parent(path).is_err() {
                break;
            }
            let matches = match rustix::fs::statat(
                &self.parent,
                name.as_bytes(),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(st) => is_socket(&st) && dev_ino(&st) == *expected,
                Err(_) => false,
            };
            if matches {
                let _removed =
                    rustix::fs::unlinkat(&self.parent, name.as_bytes(), AtFlags::empty());
            }
        }
    }
}

fn is_socket(st: &rustix::fs::Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Socket
}

#[allow(clippy::useless_conversion)]
fn dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    (u64::from(st.st_dev), u64::from(st.st_ino))
}

/// Unlinks `path` only if it is still the socket inode we bound, under the
/// path's start-up / shutdown lock (a starter can never bind in between).
fn unlink_if_ours(path: &Path, inode: Option<(u64, u64)>) {
    let Some(ours) = inode else {
        return;
    };
    match lock_socket_path(path) {
        Ok(lock) => {
            let _removed = lock.unlink_if(path, ours);
        }
        // The parent directory is gone (or unreadable): there is nothing
        // we could unlink safely.
        Err(_e) => {}
    }
}

type UnaryBody = Either<
    Full<Bytes>,
    http_body_util::combinators::WithTrailers<
        Full<Bytes>,
        std::future::Ready<Option<Result<HeaderMap, Infallible>>>,
    >,
>;

type RespBody = Either<UnaryBody, StreamBody>;

fn status_headers(status: &Status, headers: &mut HeaderMap) {
    headers.insert("grpc-status", HeaderValue::from(status.code().as_i32()));
    if let Ok(v) = HeaderValue::from_str(&encode_grpc_message(status.message())) {
        headers.insert("grpc-message", v);
    }
}

/// Response body of a server-streaming call: one DATA frame per message,
/// then the trailers.
#[derive(Debug)]
struct StreamBody {
    rx: MessageStream,
    done: bool,
}

impl StreamBody {
    fn trailers(&mut self, status: &Status) -> Frame<Bytes> {
        self.done = true;
        let mut trailers = HeaderMap::new();
        status_headers(status, &mut trailers);
        Frame::trailers(trailers)
    }
}

impl hyper::body::Body for StreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        let frame = match this.rx.poll_recv(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(Ok(msg))) => match encode_frame(&msg) {
                Ok(f) => Frame::data(f),
                Err(status) => this.trailers(&status),
            },
            Poll::Ready(Some(Err(status))) => this.trailers(&status),
            Poll::Ready(None) => this.trailers(&Status::new(Code::Ok, "")),
        };
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

fn grpc_response(body: RespBody) -> Response<RespBody> {
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    resp
}

#[cold]
#[inline(never)]
fn body_error(e: &(dyn std::error::Error + Send + Sync + 'static), max: usize) -> Status {
    if e.downcast_ref::<LengthLimitError>().is_some() {
        Status::new(
            Code::ResourceExhausted,
            format!("received message larger than max (request body exceeds {max} bytes)"),
        )
    } else {
        Status::new(Code::Internal, e.to_string())
    }
}

async fn handle<H: GrpcHandler>(
    handler: Arc<H>,
    calls: Arc<Semaphore>,
    max_body: usize,
    req: Request<Incoming>,
) -> Response<RespBody> {
    let method = req.uri().path().to_owned();
    // Incremental limit: `Limited` fails the collection as soon as the
    // running total crosses `max_body`, never buffering the whole body.
    let body = match Limited::new(req.into_body(), max_body).collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return trailers_only(&body_error(e.as_ref(), max_body)),
    };
    let msg = match decode_unary_frame(body) {
        Ok(msg) => msg,
        Err(e) => return trailers_only(&e),
    };
    let Ok(_permit) = calls.acquire().await else {
        return trailers_only(&Status::new(Code::Unavailable, "server is shutting down"));
    };
    if handler.is_streaming(&method) {
        return match handler.call_streaming(&method, msg).await {
            Ok(rx) => grpc_response(Either::Right(StreamBody { rx, done: false })),
            Err(status) => trailers_only(&status),
        };
    }
    let result = handler.call(&method, msg).await;
    match result {
        Ok(bytes) => {
            let frame = match encode_frame(&bytes) {
                Ok(f) => f,
                Err(status) => return trailers_only(&status),
            };
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let body = Full::new(frame).with_trailers(std::future::ready(Some(Ok(trailers))));
            grpc_response(Either::Left(Either::Right(body)))
        }
        // Errors use the trailers-only form, like grpc-go.
        Err(status) => trailers_only(&status),
    }
}

fn trailers_only(status: &Status) -> Response<RespBody> {
    let mut resp = grpc_response(Either::Left(Either::Left(Full::new(Bytes::new()))));
    *resp.status_mut() = StatusCode::OK;
    status_headers(status, resp.headers_mut());
    resp
}

/// Removes a stale socket at `path` (caller holds `lock`). A live socket
/// (something accepts on it) is `AddrInUse`; any other file type is
/// `AlreadyExists`. Only a `connect(2)` that proves nobody listens —
/// `ECONNREFUSED` — makes a socket stale. Any other probe failure
/// (`ENOENT` after the initial stat, `EACCES`, `EAGAIN`, ...) is
/// returned and the socket is left alone. The unlink is relative to the
/// pinned parent and only removes the very inode that was probed.
fn clear_stale_socket(lock: &SocketLock, path: &Path) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

    lock.check_parent(path)?;
    // Pin the socket itself through the locked directory. A replacement at
    // the original pathname must never supply the refusal for this inode.
    let entry = match rustix::fs::openat(
        &lock.parent,
        lock.name.as_bytes(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(entry) => entry,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let st = rustix::fs::fstat(&entry)?;
    if !is_socket(&st) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        ));
    }
    // A full accept queue must not stall the caller (which can be the
    // kubelet's health check) or other users of the socket lock.
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let pinned = format!("/proc/self/fd/{}", entry.as_raw_fd());
    match rustix::net::connect(&fd, &SocketAddrUnix::new(pinned.as_str())?) {
        Ok(()) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("a live server already serves {}", path.display()),
        )),
        Err(rustix::io::Errno::CONNREFUSED) => lock.unlink_if(path, dev_ino(&st)),
        Err(e) => Err(io::Error::new(
            io::Error::from(e).kind(),
            format!(
                "cannot tell whether {} is stale ({e}); refusing to replace it",
                path.display()
            ),
        )),
    }
}

/// Binds `path` (replacing a stale socket) and serves `handler` with the
/// default [`ServeOptions`].
///
/// # Errors
/// Bind failures; `AddrInUse` if a live server already serves `path`;
/// `AlreadyExists` if a non-socket file is in the way.
pub fn serve_uds<H: GrpcHandler>(path: &Path, handler: Arc<H>) -> io::Result<GrpcServerHandle> {
    serve_uds_with(path, handler, ServeOptions::default())
}

/// Binds `path` (replacing a stale socket), then removes pre-existing
/// direct-child, non-hidden `*.sock` Unix sockets in the same pinned directory
/// that were present before `path` was bound.
///
/// Used by the device-plugin registration server (`kubelet.sock`) to implement
/// the upstream kubelet restart handshake (plugins that watch their own socket
/// for removal — such as the Intel GPU plugin — restart and re-register). Both
/// the pre-bind snapshot and the post-bind unlink run under the exclusive
/// `<path>.lock` critical section, only after `path` is confirmed not live:
///
/// * a live server already serving `path` fails with `AddrInUse` (or
///   `WouldBlock` on a full accept queue) without touching any sibling socket;
/// * plugins reacting to their socket's removal immediately find `path` bound
///   and listening;
/// * any socket created or replaced with a new inode after `path` was bound is
///   left untouched;
/// * symlinks, regular files (including `<path>.lock` and checkpoints),
///   directories, FIFOs, hidden entries, non-`.sock` sockets and nested
///   subdirectories are never followed or removed.
///
/// # Errors
/// As [`serve_uds`].
pub fn serve_uds_clearing_siblings<H: GrpcHandler>(
    path: &Path,
    handler: Arc<H>,
) -> io::Result<GrpcServerHandle> {
    serve_uds_inner(path, handler, ServeOptions::default(), true)
}

/// [`serve_uds`] with explicit resource bounds.
///
/// # Errors
/// As [`serve_uds`]; `InvalidInput` for zero limits.
pub fn serve_uds_with<H: GrpcHandler>(
    path: &Path,
    handler: Arc<H>,
    opts: ServeOptions,
) -> io::Result<GrpcServerHandle> {
    serve_uds_inner(path, handler, opts, false)
}

fn serve_uds_inner<H: GrpcHandler>(
    path: &Path,
    handler: Arc<H>,
    opts: ServeOptions,
    clear_siblings: bool,
) -> io::Result<GrpcServerHandle> {
    if opts.max_connections == 0
        || opts.max_concurrent_calls == 0
        || opts.max_concurrent_streams == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ServeOptions limits must be non-zero",
        ));
    }
    let (listener, inode) = {
        // Probe + stale unlink + bind are one critical section per path.
        // Clients must also be able to address the public path.
        rustix::net::SocketAddrUnix::new(path)?;
        let lock = lock_socket_path(path)?;
        clear_stale_socket(&lock, path)?;
        let siblings = if clear_siblings {
            lock.snapshot_sibling_sockets(path)?
        } else {
            Vec::new()
        };
        lock.check_parent(path)?;
        // Bind through the same directory as the probe and unlink.
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", lock.parent.as_raw_fd()));
        let listener = UnixListener::bind(pinned.join(&lock.name))?;
        if let Some(mode) = opts.socket_mode {
            rustix::fs::chmodat(
                &lock.parent,
                lock.name.as_bytes(),
                rustix::fs::Mode::from_raw_mode(mode),
                rustix::fs::AtFlags::empty(),
            )?;
        }
        let inode = lock
            .entry()?
            .filter(is_socket)
            .ok_or_else(|| socket_changed(path))?;
        if dev_ino(&rustix::fs::lstat(path)?) != dev_ino(&inode) {
            return Err(socket_changed(path));
        }
        let ours = dev_ino(&inode);
        if clear_siblings && !siblings.is_empty() {
            lock.clear_sibling_sockets(path, &siblings, ours);
        }
        (listener, Some(ours))
    };
    let (stop, stop_rx) = watch::channel(false);
    let task = tokio::spawn(accept_loop(listener, handler, opts, stop_rx));
    Ok(GrpcServerHandle {
        path: path.to_owned(),
        inode,
        stop,
        task: Some(task),
    })
}

async fn accept_loop<H: GrpcHandler>(
    listener: UnixListener,
    handler: Arc<H>,
    opts: ServeOptions,
    mut stop: watch::Receiver<bool>,
) {
    let conn_permits = Arc::new(Semaphore::new(opts.max_connections));
    let calls = Arc::new(Semaphore::new(opts.max_concurrent_calls));
    // Connection tasks live in a JoinSet owned by the accept loop, so
    // aborting the server (drop of the handle) also kills every live
    // connection, like a real driver process exiting.
    let mut conns = tokio::task::JoinSet::new();
    loop {
        // Back-pressure: no accept without a connection permit.
        let permit = tokio::select! {
            p = Arc::clone(&conn_permits).acquire_owned() => match p {
                Ok(p) => p,
                Err(_closed) => break,
            },
            _ = stop.changed() => break,
            Some(_finished) = conns.join_next(), if !conns.is_empty() => continue,
        };
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_e) => {
                    // EMFILE / ECONNABORTED: back off instead of spinning.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
            _ = stop.changed() => break,
            Some(_finished) = conns.join_next(), if !conns.is_empty() => continue,
        };
        if let Some(allowed) = &opts.peer_uid_allowlist {
            let authorized = stream
                .peer_cred()
                .ok()
                .is_some_and(|cred| allowed.contains(&cred.uid()));
            if !authorized {
                drop(stream);
                drop(permit);
                continue;
            }
        }
        let handler = Arc::clone(&handler);
        let calls = Arc::clone(&calls);
        let mut conn_stop = stop.clone();
        conns.spawn(async move {
            let _permit = permit;
            let svc = hyper::service::service_fn(move |req| {
                let (handler, calls) = (Arc::clone(&handler), Arc::clone(&calls));
                async move {
                    Ok::<_, Infallible>(handle(handler, calls, opts.max_request_bytes, req).await)
                }
            });
            // Never raise `header_table_size` above the RFC 7541 default:
            // `AuthorityFix` decodes client header blocks with that limit.
            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .max_concurrent_streams(opts.max_concurrent_streams)
                .serve_connection(TokioIo::new(AuthorityFix::new(stream)), svc);
            tokio::pin!(conn);
            tokio::select! {
                _served = conn.as_mut() => {}
                _ = conn_stop.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _drained = conn.await;
                }
            }
        });
    }
    // Stop accepting, then drain: every connection got `GOAWAY` from its
    // own task and finishes its in-flight streams.
    drop(listener);
    while conns.join_next().await.is_some() {}
}

/// Decodes a unary request message, mapping malformed payloads to
/// `INVALID_ARGUMENT` (grpc-go's behaviour for undecodable requests).
///
/// # Errors
/// `INVALID_ARGUMENT` for malformed protobuf.
pub fn decode_request<M: Message>(bytes: &[u8]) -> Result<M, Status> {
    M::decode(bytes).map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::csi::{NodeStageVolumeRequest, NodeStageVolumeResponse};
    use crate::grpc::UdsChannel;

    const METHOD: &str = "/csi.v1.Node/NodeStageVolume";
    const T: Duration = Duration::from_secs(10);

    /// Counts calls and the peak number of concurrent calls.
    #[derive(Default)]
    struct Slow {
        calls: AtomicUsize,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        delay_ms: u64,
    }

    impl GrpcHandler for Slow {
        async fn call(&self, _method: &str, _request: Bytes) -> Result<Vec<u8>, Status> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(NodeStageVolumeResponse {}.encode_to_vec())
        }
    }

    fn slow(delay_ms: u64) -> Arc<Slow> {
        Arc::new(Slow {
            delay_ms,
            ..Slow::default()
        })
    }

    async fn call(
        ch: &UdsChannel,
        req: &NodeStageVolumeRequest,
        t: Duration,
    ) -> Result<(), Status> {
        ch.unary::<NodeStageVolumeRequest, NodeStageVolumeResponse>(METHOD, req, t)
            .await
            .map(drop)
    }

    fn small() -> NodeStageVolumeRequest {
        NodeStageVolumeRequest {
            volume_id: "v".into(),
            ..NodeStageVolumeRequest::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn oversized_request_body_is_resource_exhausted_before_the_handler() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let h = slow(0);
        let _srv = serve_uds(&sock, Arc::clone(&h)).unwrap();
        let ch = UdsChannel::new(&sock);
        let big = NodeStageVolumeRequest {
            volume_id: "x".repeat(MAX_RESPONSE_BYTES + 1024),
            ..NodeStageVolumeRequest::default()
        };
        let e = call(&ch, &big, T).await.unwrap_err();
        assert_eq!(e.code(), Code::ResourceExhausted, "{e}");
        assert_eq!(h.calls.load(Ordering::SeqCst), 0);
        // The connection stays usable for well-sized requests.
        call(&ch, &small(), T).await.unwrap();
        assert_eq!(h.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_handler_calls_are_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let h = slow(40);
        let opts = ServeOptions {
            max_concurrent_calls: 2,
            ..ServeOptions::default()
        };
        let _srv = serve_uds_with(&sock, Arc::clone(&h), opts).unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let ch = UdsChannel::new(&sock);
            tasks.spawn(async move { call(&ch, &small(), T).await });
        }
        while let Some(r) = tasks.join_next().await {
            r.unwrap().unwrap();
        }
        assert_eq!(h.calls.load(Ordering::SeqCst), 8);
        let peak = h.peak.load(Ordering::SeqCst);
        assert!((1..=2).contains(&peak), "peak concurrency {peak}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_connections_are_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let opts = ServeOptions {
            max_connections: 1,
            ..ServeOptions::default()
        };
        let _srv = serve_uds_with(&sock, slow(0), opts).unwrap();
        let a = UdsChannel::new(&sock);
        call(&a, &small(), T).await.unwrap();
        // `a` keeps its connection: a second client is not served.
        let b = UdsChannel::new(&sock);
        let e = call(&b, &small(), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::DeadlineExceeded, "{e}");
        drop(a);
        let deadline = std::time::Instant::now() + T;
        loop {
            match call(&b, &small(), Duration::from_millis(500)).await {
                Ok(()) => break,
                Err(e) => assert!(std::time::Instant::now() < deadline, "{e}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn socket_replacement_and_unlink_are_inode_safe() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let first = serve_uds(&sock, slow(0)).unwrap();
        // A live server is never replaced.
        let e = serve_uds(&sock, slow(0)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse, "{e}");
        // A successor re-binds the path behind the first server's back ...
        std::fs::remove_file(&sock).unwrap();
        let second = serve_uds(&sock, slow(0)).unwrap();
        // ... and dropping the first server leaves the successor's socket.
        drop(first);
        assert!(sock.exists());
        call(&UdsChannel::new(&sock), &small(), T).await.unwrap();
        drop(second);
        assert!(!sock.exists());
        // Non-socket files are never removed.
        std::fs::write(&sock, b"keep").unwrap();
        let e = serve_uds(&sock, slow(0)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(std::fs::read(&sock).unwrap(), b"keep");
        // A stale socket (nobody accepting) is replaced.
        std::fs::remove_file(&sock).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        let _third = serve_uds(&sock, slow(0)).unwrap();
    }

    #[test]
    fn missing_probe_path_does_not_unlink_the_pinned_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("before");
        let moved = tmp.path().join("after");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("kubelet.sock");
        let _foreign = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let lock = lock_socket_path(&path).unwrap();
        // The pinned directory still has a live socket, but the original
        // pathname has vanished. It must not authorize an unlink.
        std::fs::rename(dir, &moved).unwrap();
        let result = clear_stale_socket(&lock, &path);
        drop(std::os::unix::net::UnixStream::connect(moved.join("kubelet.sock")).unwrap());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn replaced_probe_path_does_not_unlink_the_pinned_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("before");
        let moved = tmp.path().join("after");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("kubelet.sock");
        let _foreign = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let lock = lock_socket_path(&path).unwrap();
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::create_dir(&dir).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let stale = path.metadata().unwrap().ino();
        let result = clear_stale_socket(&lock, &path);
        drop(std::os::unix::net::UnixStream::connect(moved.join("kubelet.sock")).unwrap());
        assert_eq!(path.metadata().unwrap().ino(), stale);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_accept_queue_refuses_replacement_without_blocking() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("kubelet.sock");
        let listener = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&listener, 0).unwrap();
        let _queued = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let ino = path.metadata().unwrap().ino();
        let lock = lock_socket_path(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let probe = path.clone();
        let task = std::thread::Builder::new()
            .name("socket-probe".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                drop(tx.send(clear_stale_socket(&lock, &probe)));
            })
            .unwrap();
        let result = rx.recv_timeout(Duration::from_secs(5));
        drop(listener); // unblock a regressed blocking connect before joining
        task.join().unwrap();
        assert_eq!(
            result.unwrap().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(path.metadata().unwrap().ino(), ino);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unprobeable_socket_is_never_unlinked() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            // CAP_DAC_OVERRIDE bypasses the socket mode: no EACCES to see.
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        // A socket nobody listens on whose mode refuses our `connect(2)`
        // (EACCES): we cannot prove it is stale, so it must survive.
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        let ino = std::fs::symlink_metadata(&sock).unwrap().ino();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let e = serve_uds(&sock, slow(0)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        let md = std::fs::symlink_metadata(&sock).unwrap();
        assert!(md.file_type().is_socket());
        assert_eq!(md.ino(), ino, "the unprobeable socket was replaced");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_starters_never_unlink_each_others_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        for round in 0..20 {
            // Start every round from a stale socket: each starter would judge
            // it stale without the lock and unlink a racing winner's socket.
            drop(std::fs::remove_file(&sock));
            drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
            let barrier = Arc::new(std::sync::Barrier::new(6));
            let mut tasks = Vec::new();
            for _ in 0..6 {
                let (sock, barrier) = (sock.clone(), Arc::clone(&barrier));
                tasks.push(tokio::task::spawn_blocking(move || {
                    barrier.wait();
                    serve_uds(&sock, slow(0))
                }));
            }
            let mut winners = Vec::new();
            for t in tasks {
                match t.await.unwrap() {
                    Ok(h) => winners.push(h),
                    Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse, "round {round}: {e}"),
                }
            }
            assert_eq!(winners.len(), 1, "round {round}: exactly one starter binds");
            // The winner's socket is still in place and serving.
            let ino = std::fs::symlink_metadata(&sock).unwrap().ino();
            assert_eq!(winners.first().unwrap().inode.map(|(_, i)| i), Some(ino));
            call(&UdsChannel::new(&sock), &small(), T).await.unwrap();
            drop(winners);
            assert!(
                !sock.exists(),
                "round {round}: the winner unlinks its own socket"
            );
        }
        // The lock file is a sibling the watcher never treats as a socket.
        assert!(tmp.path().join("s.sock.lock").is_file());
    }

    const STREAM: &str = "/test.Stream/Watch";

    fn msg(i: usize) -> Vec<u8> {
        NodeStageVolumeRequest {
            volume_id: format!("m{i}"),
            ..NodeStageVolumeRequest::default()
        }
        .encode_to_vec()
    }

    /// Streams `count` messages on [`STREAM`], each after one `step`
    /// permit (the first one without), then ends with `end`.
    struct Streamer {
        count: usize,
        end: Option<Status>,
        step: Arc<Semaphore>,
        /// Notified when a send fails because the client cancelled.
        cancelled: Arc<tokio::sync::Notify>,
    }

    fn streamer(count: usize, end: Option<Status>) -> Arc<Streamer> {
        Arc::new(Streamer {
            count,
            end,
            step: Arc::new(Semaphore::new(0)),
            cancelled: Arc::new(tokio::sync::Notify::new()),
        })
    }

    impl GrpcHandler for Streamer {
        async fn call(&self, _method: &str, _request: Bytes) -> Result<Vec<u8>, Status> {
            Ok(msg(99))
        }

        fn is_streaming(&self, method: &str) -> bool {
            method == STREAM
        }

        async fn call_streaming(
            &self,
            _method: &str,
            request: Bytes,
        ) -> Result<MessageStream, Status> {
            let req: NodeStageVolumeRequest = decode_request(&request)?;
            assert_eq!(req.volume_id, "watch");
            let (tx, rx): (MessageSender, _) = mpsc::channel(1);
            let (count, end, step) = (self.count, self.end.clone(), Arc::clone(&self.step));
            let cancelled = Arc::clone(&self.cancelled);
            tokio::spawn(async move {
                for i in 0..count {
                    if i > 0 {
                        step.acquire().await.unwrap().forget();
                    }
                    if tx.send(Ok(msg(i))).await.is_err() {
                        cancelled.notify_one();
                        return;
                    }
                }
                if let Some(status) = end {
                    drop(tx.send(Err(status)).await);
                }
            });
            Ok(rx)
        }
    }

    async fn open(
        ch: &UdsChannel,
    ) -> Result<crate::grpc::Streaming<NodeStageVolumeRequest>, Status> {
        let req = NodeStageVolumeRequest {
            volume_id: "watch".into(),
            ..NodeStageVolumeRequest::default()
        };
        ch.server_streaming(STREAM, &req, T).await
    }

    async fn next_id(
        s: &mut crate::grpc::Streaming<NodeStageVolumeRequest>,
    ) -> Result<Option<String>, Status> {
        tokio::time::timeout(T, s.message())
            .await
            .unwrap()
            .map(|m| m.map(|m| m.volume_id))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn server_streaming_delivers_each_message_as_it_is_produced() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let h = streamer(3, None);
        let _srv = serve_uds(&sock, Arc::clone(&h)).unwrap();
        let ch = UdsChannel::new(&sock);
        let mut s = open(&ch).await.unwrap();
        // The server holds message 1 back until the client saw message 0:
        // the stream is live, not collected at its end.
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m0"));
        h.step.add_permits(1);
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m1"));
        h.step.add_permits(1);
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m2"));
        assert_eq!(next_id(&mut s).await.unwrap(), None);
        assert_eq!(next_id(&mut s).await.unwrap(), None, "the end repeats");
        // Unary calls share the connection with the stream's handler.
        let r: NodeStageVolumeRequest = ch.unary("/test.Stream/Get", &small(), T).await.unwrap();
        assert_eq!(r.volume_id, "m99");
        // A unary method read as a stream: one message, then OK.
        let mut u = ch
            .server_streaming::<_, NodeStageVolumeRequest>("/test.Stream/Get", &small(), T)
            .await
            .unwrap();
        assert_eq!(next_id(&mut u).await.unwrap().as_deref(), Some("m99"));
        assert_eq!(next_id(&mut u).await.unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn server_streaming_final_error_status_reaches_the_client() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let end = Status::new(Code::FailedPrecondition, "device gone");
        let _srv = serve_uds(&sock, streamer(1, Some(end.clone()))).unwrap();
        let ch = UdsChannel::new(&sock);
        let mut s = open(&ch).await.unwrap();
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m0"));
        assert_eq!(next_id(&mut s).await.unwrap_err(), end);
        assert_eq!(next_id(&mut s).await.unwrap_err(), end, "the end repeats");
        // A streaming method the handler does not implement fails at open.
        struct NoStreams;
        impl GrpcHandler for NoStreams {
            async fn call(&self, _method: &str, _request: Bytes) -> Result<Vec<u8>, Status> {
                Ok(Vec::new())
            }
            fn is_streaming(&self, _method: &str) -> bool {
                true
            }
        }
        let sock2 = tmp.path().join("n.sock");
        let _srv2 = serve_uds(&sock2, Arc::new(NoStreams)).unwrap();
        let e = open(&UdsChannel::new(&sock2)).await.unwrap_err();
        assert_eq!(e.code(), Code::Unimplemented, "{e}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dropping_the_stream_cancels_it_on_the_server() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        // An endless producer, one message per permit: it can never finish
        // into the channel's buffer before the RST_STREAM lands, so the
        // only way out is a send failing once the cancel has dropped the
        // server-side receiver.
        let h = streamer(usize::MAX, None);
        let _srv = serve_uds(&sock, Arc::clone(&h)).unwrap();
        let ch = UdsChannel::new(&sock);
        let mut s = open(&ch).await.unwrap();
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m0"));
        drop(s);
        let cancelled = h.cancelled.notified();
        tokio::pin!(cancelled);
        tokio::time::timeout(T, async {
            loop {
                h.step.add_permits(1);
                let tick = Duration::from_millis(10);
                if tokio::time::timeout(tick, &mut cancelled).await.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("the server-side receiver is dropped when the client cancels");
        // The shared connection still serves new streams.
        let mut again = open(&ch).await.unwrap();
        assert_eq!(next_id(&mut again).await.unwrap().as_deref(), Some("m0"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dead_server_breaks_the_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let h = streamer(2, None);
        let srv = serve_uds(&sock, Arc::clone(&h)).unwrap();
        let ch = UdsChannel::new(&sock);
        let mut s = open(&ch).await.unwrap();
        assert_eq!(next_id(&mut s).await.unwrap().as_deref(), Some("m0"));
        // The plugin process dies mid-stream: an error, never a clean end.
        drop(srv);
        let e = next_id(&mut s).await.unwrap_err();
        assert!(
            matches!(e.code(), Code::Unavailable | Code::Internal),
            "{e}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn graceful_shutdown_drains_in_flight_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("s.sock");
        let h = slow(300);
        let srv = serve_uds(&sock, Arc::clone(&h)).unwrap();
        let ch = UdsChannel::new(&sock);
        let pending = tokio::spawn(async move { call(&ch, &small(), T).await });
        while h.calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        srv.shutdown(T).await;
        pending.await.unwrap().unwrap();
        assert!(!sock.exists());
    }

    #[test]
    fn sibling_cleanup_skips_replaced_inodes_and_swapped_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("dp");
        let moved = tmp.path().join("dp-moved");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("kubelet.sock");
        let replaced = dir.join("replaced.sock");
        let kept_on_swap = dir.join("swap.sock");
        let old_srv = std::os::unix::net::UnixListener::bind(&replaced).unwrap();
        let _swap_srv = std::os::unix::net::UnixListener::bind(&kept_on_swap).unwrap();

        let lock = lock_socket_path(&path).unwrap();
        let snap = lock.snapshot_sibling_sockets(&path).unwrap();
        assert_eq!(snap.len(), 2);

        // Replace `replaced.sock` with a fresh socket inode (simulating a
        // plugin that recreated its socket after `kubelet.sock` was bound).
        // Keep the old inode referenced (and `old_srv` open) so the filesystem
        // cannot immediately recycle `old_ino` to `_new_srv`.
        let old_ino = std::fs::symlink_metadata(&replaced).unwrap().ino();
        let old_pinned = dir.join(".replaced.old");
        std::fs::rename(&replaced, &old_pinned).unwrap();
        let _new_srv = std::os::unix::net::UnixListener::bind(&replaced).unwrap();
        let new_ino = std::fs::symlink_metadata(&replaced).unwrap().ino();
        assert_ne!(new_ino, old_ino);
        let _keep_old = old_srv;

        // Only pass `replaced.sock` first to verify inode-mismatch preservation.
        let only_replaced: Vec<_> = snap
            .iter()
            .filter(|(n, _)| n == "replaced.sock")
            .cloned()
            .collect();
        lock.clear_sibling_sockets(&path, &only_replaced, (0, 0));
        assert_eq!(std::fs::symlink_metadata(&replaced).unwrap().ino(), new_ino);

        // Swap the parent directory: cleanup must abort without unlinking.
        let swap_ino = std::fs::symlink_metadata(&kept_on_swap).unwrap().ino();
        std::fs::rename(&dir, &moved).unwrap();
        lock.clear_sibling_sockets(&path, &snap, (0, 0));
        assert_eq!(
            std::fs::symlink_metadata(moved.join("swap.sock"))
                .unwrap()
                .ino(),
            swap_ino
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_uds_clearing_siblings_respects_guard_and_scope() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let path = dir.join("kubelet.sock");
        let live_sibling = dir.join("live.sock");
        let stale_sibling = dir.join("stale.sock");
        let _live = UnixListener::bind(&live_sibling).unwrap();
        let live_ino = std::fs::symlink_metadata(&live_sibling).unwrap().ino();
        drop(UnixListener::bind(&stale_sibling).unwrap());
        let stale_ino = std::fs::symlink_metadata(&stale_sibling).unwrap().ino();
        let victim = outside.path().join("victim.sock");
        let _victim_srv = UnixListener::bind(&victim).unwrap();
        let victim_ino = std::fs::symlink_metadata(&victim).unwrap().ino();
        let link = dir.join("link.sock");
        symlink(&victim, &link).unwrap();
        let hidden = dir.join(".hidden.sock");
        let _hidden_srv = UnixListener::bind(&hidden).unwrap();
        let no_ext = dir.join("other");
        let _no_ext_srv = UnixListener::bind(&no_ext).unwrap();
        let reg = dir.join("checkpoint");
        std::fs::write(&reg, b"data").unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let nested = sub.join("nested.sock");
        let _nested_srv = UnixListener::bind(&nested).unwrap();

        // Live listener on kubelet.sock -> AddrInUse, siblings untouched.
        let incumbent = serve_uds(&path, slow(0)).unwrap();
        let err = serve_uds_clearing_siblings(&path, slow(0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        assert_eq!(
            std::fs::symlink_metadata(&live_sibling).unwrap().ino(),
            live_ino
        );
        assert_eq!(
            std::fs::symlink_metadata(&stale_sibling).unwrap().ino(),
            stale_ino
        );
        incumbent.shutdown(T).await;

        // Non-socket at kubelet.sock -> AlreadyExists, siblings untouched.
        std::fs::write(&path, b"not-a-socket").unwrap();
        let err = serve_uds_clearing_siblings(&path, slow(0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(
            std::fs::symlink_metadata(&live_sibling).unwrap().ino(),
            live_ino
        );
        std::fs::remove_file(&path).unwrap();

        // Plain serve_uds leaves sibling sockets untouched.
        let plain = serve_uds(&path, slow(0)).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&live_sibling).unwrap().ino(),
            live_ino
        );
        assert_eq!(
            std::fs::symlink_metadata(&stale_sibling).unwrap().ino(),
            stale_ino
        );
        plain.shutdown(T).await;

        // serve_uds_clearing_siblings removes live + stale `*.sock` siblings
        // and preserves everything outside scope (including kubelet.sock.lock).
        let srv = serve_uds_clearing_siblings(&path, slow(0)).unwrap();
        assert!(path.exists());
        assert!(dir.join("kubelet.sock.lock").exists());
        assert!(!live_sibling.exists());
        assert!(!stale_sibling.exists());
        assert!(std::fs::symlink_metadata(&link).is_ok());
        assert_eq!(
            std::fs::symlink_metadata(&victim).unwrap().ino(),
            victim_ino
        );
        assert!(hidden.exists());
        assert!(no_ext.exists());
        assert_eq!(std::fs::read(&reg).unwrap(), b"data");
        assert!(nested.exists());
        srv.shutdown(T).await;

        // A symlinked directory path never clears sibling sockets in its target.
        let sym_target = tempfile::tempdir().unwrap();
        let target_sock = sym_target.path().join("keep.sock");
        let _target_srv = UnixListener::bind(&target_sock).unwrap();
        let target_ino = std::fs::symlink_metadata(&target_sock).unwrap().ino();
        let sym_dir = outside.path().join("dp-link");
        symlink(sym_target.path(), &sym_dir).unwrap();
        let sym_srv = serve_uds_clearing_siblings(&sym_dir.join("kubelet.sock"), slow(0)).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&target_sock).unwrap().ino(),
            target_ino
        );
        sym_srv.shutdown(T).await;
    }
}
