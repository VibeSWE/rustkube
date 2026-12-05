//! Unary gRPC **server** over HTTP/2 on a Unix domain socket (bare
//! `hyper` 1.x), the counterpart of [`UdsChannel`](crate::grpc::UdsChannel).
//!
//! Used by production in-process drivers that also expose a CSI socket
//! (`rk-csi-local`'s `local.csi.rustkube.io`) and by the [`mock`](crate::mock)
//! registrar / driver. Responses use the grpc-go wire shapes: a
//! headers/data/trailers response on success and the trailers-only form on
//! error.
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
//!   server-wide by a second semaphore.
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
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Either, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::grpc::{MAX_RESPONSE_BYTES, decode_unary_frame, encode_frame};
use crate::proto::Message;
use crate::status::{Code, Status, encode_grpc_message};

/// Largest request body accepted: one 5-byte frame header plus a message of
/// the gRPC default receive limit (4 MiB).
pub const MAX_REQUEST_BYTES: usize = MAX_RESPONSE_BYTES + 5;

/// A unary gRPC service.
pub trait GrpcHandler: Send + Sync + 'static {
    /// Handles `method` with the raw request message.
    fn call(
        &self,
        method: &str,
        request: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send;
}

/// Resource bounds of a served socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_concurrent_streams: 32,
            max_concurrent_calls: 64,
            max_request_bytes: MAX_REQUEST_BYTES,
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
    let parent_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = rustix::fs::open(
        parent_path,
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

impl SocketLock {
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
    fn unlink_if(&self, ours: (u64, u64)) -> io::Result<()> {
        match self.entry()? {
            Some(st) if is_socket(&st) && dev_ino(&st) == ours => {
                match rustix::fs::unlinkat(
                    &self.parent,
                    self.name.as_bytes(),
                    rustix::fs::AtFlags::empty(),
                ) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            _ => Ok(()),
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
            let _removed = lock.unlink_if(ours);
        }
        // The parent directory is gone (or unreadable): there is nothing
        // we could unlink safely.
        Err(_e) => {}
    }
}

type RespBody = Either<
    Full<Bytes>,
    http_body_util::combinators::WithTrailers<
        Full<Bytes>,
        std::future::Ready<Option<Result<HeaderMap, Infallible>>>,
    >,
>;

fn status_headers(status: &Status, headers: &mut HeaderMap) {
    headers.insert("grpc-status", HeaderValue::from(status.code().as_i32()));
    if let Ok(v) = HeaderValue::from_str(&encode_grpc_message(status.message())) {
        headers.insert("grpc-message", v);
    }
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
    let result = match decode_unary_frame(body) {
        Ok(msg) => match calls.acquire().await {
            Ok(_permit) => handler.call(&method, msg).await,
            Err(_closed) => Err(Status::new(Code::Unavailable, "server is shutting down")),
        },
        Err(e) => Err(e),
    };
    match result {
        Ok(bytes) => {
            let frame = match encode_frame(&bytes) {
                Ok(f) => f,
                Err(status) => return trailers_only(&status),
            };
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let body = Full::new(frame).with_trailers(std::future::ready(Some(Ok(trailers))));
            let mut resp = Response::new(Either::Right(body));
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
            resp
        }
        // Errors use the trailers-only form, like grpc-go.
        Err(status) => trailers_only(&status),
    }
}

fn trailers_only(status: &Status) -> Response<RespBody> {
    let mut resp = Response::new(Either::Left(Full::new(Bytes::new())));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    status_headers(status, resp.headers_mut());
    resp
}

/// Removes a stale socket at `path` (caller holds `lock`). A live socket
/// (something accepts on it) is `AddrInUse`; any other file type is
/// `AlreadyExists`. Only a `connect(2)` that proves nobody listens —
/// `ECONNREFUSED` (or the entry vanishing, `ENOENT`) — makes a socket
/// stale: any other probe failure (`EACCES`, `EAGAIN`, `EMFILE`, ...) is
/// returned and the socket is left alone. The unlink is relative to the
/// pinned parent and only removes the very inode that was probed.
fn clear_stale_socket(lock: &SocketLock, path: &Path) -> io::Result<()> {
    let Some(st) = lock.entry()? else {
        return Ok(());
    };
    if !is_socket(&st) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_live) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("a live server already serves {}", path.display()),
        )),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            lock.unlink_if(dev_ino(&st))
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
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

/// [`serve_uds`] with explicit resource bounds.
///
/// # Errors
/// As [`serve_uds`]; `InvalidInput` for zero limits.
pub fn serve_uds_with<H: GrpcHandler>(
    path: &Path,
    handler: Arc<H>,
    opts: ServeOptions,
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
        let lock = lock_socket_path(path)?;
        clear_stale_socket(&lock, path)?;
        let listener = UnixListener::bind(path)?;
        let inode = lock.entry()?.filter(is_socket).map(|st| dev_ino(&st));
        (listener, inode)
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
            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(opts.max_concurrent_streams)
                .serve_connection(TokioIo::new(stream), svc);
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
#[allow(clippy::unwrap_used, clippy::panic)]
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
}
