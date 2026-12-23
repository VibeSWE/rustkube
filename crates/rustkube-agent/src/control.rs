//! Portable local Unix control socket for `rustkube-agent`:
//! `drain` / `rejoin` / `status` without stopping the agent.
//!
//! ```text
//! rustkube-agent drain  [--grace 20s] [--critical 6s] [--data-dir D] [--if-running]
//! rustkube-agent rejoin [--data-dir D] [--if-running]
//! rustkube-agent status [--data-dir D] [--if-running]
//! ```
//!
//! Mirrors the Linux `rustkube agent` control socket protocol on
//! `<data-dir>/agent.sock` (mode `0600`, exclusive `agent.sock.lock`,
//! `peer_cred` restricted to root or socket owner) while avoiding Linux-only
//! `socket(2)` flags so it works natively on macOS (Apple Silicon) as well as
//! Linux.

#![cfg_attr(not(unix), allow(dead_code))]

use std::future::Future;
#[cfg(not(unix))]
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use rk_kubelet::node_drain::{CordonState, DrainReport, RejoinReport};
use rk_kubelet::node_shutdown::NodeShutdownConfig;

/// Control socket file name inside the agent's data directory.
pub(crate) const SOCKET_FILE: &str = "agent.sock";
/// Default drain grace when neither the request nor the agent's
/// `--shutdown-grace-period` sets one.
pub(crate) const DEFAULT_DRAIN_GRACE: Duration = Duration::from_secs(20);
/// Longest control request line accepted.
#[cfg(unix)]
const MAX_REQUEST: u64 = 256;
/// How long a client may take to send its request line.
#[cfg(unix)]
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Client-side slack on top of a drain's grace (cordon + event writes).
#[cfg(unix)]
const DRAIN_CLIENT_SLACK: Duration = Duration::from_secs(30);
/// Client timeout for `rejoin` / `status`.
#[cfg(unix)]
const SHORT_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// One local control request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Request {
    /// Drain with this budget (`None`: the agent's configured default).
    Drain(Option<NodeShutdownConfig>),
    /// End a drain and reopen admission.
    Rejoin,
    /// Report current leave mode and cordon status.
    Status,
}

impl Request {
    /// Wire encoding (without trailing newline).
    #[must_use]
    pub(crate) fn encode(&self) -> String {
        match self {
            Self::Drain(None) => "drain".to_owned(),
            Self::Drain(Some(b)) => format!(
                "drain {} {}",
                b.grace_period.as_millis(),
                b.grace_period_critical_pods.as_millis()
            ),
            Self::Rejoin => "rejoin".to_owned(),
            Self::Status => "status".to_owned(),
        }
    }

    /// Parses one wire request line.
    ///
    /// # Errors
    /// Returns a human-readable error for unknown verbs or invalid durations.
    pub(crate) fn parse(line: &str) -> Result<Self, String> {
        let mut words = line.split_ascii_whitespace();
        let verb = words.next().unwrap_or_default();
        let rest: Vec<&str> = words.collect();
        match (verb, rest.as_slice()) {
            ("drain", []) => Ok(Self::Drain(None)),
            ("drain", [total, critical]) => {
                let ms = |v: &str| {
                    v.parse::<u64>()
                        .map(Duration::from_millis)
                        .map_err(|_e| format!("bad duration {v:?}"))
                };
                drain_budget(ms(total)?, ms(critical)?).map(|b| Self::Drain(Some(b)))
            }
            ("rejoin", []) => Ok(Self::Rejoin),
            ("status", []) => Ok(Self::Status),
            _ => Err(format!("unknown request {line:?}")),
        }
    }
}

/// Builds a validated positive drain budget (`total`, with `critical` reserved
/// for critical pods).
///
/// # Errors
/// Returns an error if `total` is zero or `critical` exceeds `total`.
pub(crate) fn drain_budget(
    total: Duration,
    critical: Duration,
) -> Result<NodeShutdownConfig, String> {
    let b = NodeShutdownConfig::new(total, critical);
    if !b.enabled() {
        return Err("the drain grace period must be positive".to_owned());
    }
    b.validate()?;
    Ok(b)
}

/// One control response line: `ok <text>` or `err <text>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Response {
    /// Success, with a human-readable summary.
    Ok(String),
    /// Failure, with a human-readable reason.
    Err(String),
}

impl Response {
    /// Wire encoding (flattening embedded newlines).
    #[must_use]
    pub(crate) fn encode(&self) -> String {
        let (tag, text) = match self {
            Self::Ok(t) => ("ok", t),
            Self::Err(t) => ("err", t),
        };
        format!("{tag} {}", text.replace(['\n', '\r'], "; "))
    }

    /// Parses one wire response line.
    ///
    /// # Errors
    /// Returns an error if the prefix is neither `ok` nor `err`.
    pub(crate) fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim_end_matches(['\n', '\r']);
        let (tag, text) = line.split_once(' ').unwrap_or((line, ""));
        match tag {
            "ok" => Ok(Self::Ok(text.to_owned())),
            "err" => Ok(Self::Err(text.to_owned())),
            _ => Err(format!("malformed response {line:?}")),
        }
    }
}

/// Boxed `Send` future for [`LeaveOps`].
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Operations exposed over the local control socket.
pub(crate) trait LeaveOps: Send + Sync + 'static {
    /// Runs [`rk_kubelet::Kubelet::drain`].
    fn drain(&self, budget: NodeShutdownConfig) -> BoxFuture<'_, Result<DrainReport, String>>;
    /// Runs [`rk_kubelet::Kubelet::rejoin`].
    fn rejoin(&self) -> BoxFuture<'_, Result<RejoinReport, String>>;
    /// Returns a one-line status summary.
    fn status(&self) -> BoxFuture<'_, String>;
}

fn cordon_text(c: CordonState) -> &'static str {
    match c {
        CordonState::Done => "done",
        CordonState::Foreign => "left alone (cordoned by someone else)",
        CordonState::Pending => "pending (retried until the API is reachable)",
    }
}

/// Human-readable summary line for a completed drain.
#[must_use]
pub(crate) fn drain_summary(r: &DrainReport) -> String {
    let late = r.requested.saturating_sub(r.terminated);
    let late = if late == 0 {
        String::new()
    } else {
        format!(", {late} still stopping")
    };
    let verb = if r.superseded {
        "drain ended by a rejoin"
    } else {
        "drained"
    };
    format!(
        "{verb}: cordon {}; {} pod(s) terminated{late}",
        cordon_text(r.cordon),
        r.terminated
    )
}

/// Human-readable summary line for a completed rejoin.
#[must_use]
pub(crate) fn rejoin_summary(r: &RejoinReport) -> String {
    let idle = if r.was_draining {
        ""
    } else {
        " (was not draining)"
    };
    let cancelled = if r.cancelled > 0 {
        format!("; {} queued kill(s) cancelled", r.cancelled)
    } else {
        String::new()
    };
    format!(
        "rejoined: admitting pods; uncordon {}{idle}{cancelled}",
        cordon_text(r.cordon)
    )
}

/// Why a client control request did not get a response.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ClientError {
    /// No running agent is serving the socket.
    NotRunning,
    /// Any other I/O or protocol error.
    Io(String),
}

#[cfg(unix)]
mod unix_impl {
    use std::io::{Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use rk_kubelet::node_shutdown::NodeShutdownConfig;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    use super::{
        ClientError, DEFAULT_DRAIN_GRACE, DRAIN_CLIENT_SLACK, LeaveOps, MAX_REQUEST,
        REQUEST_READ_TIMEOUT, Request, Response, SHORT_CLIENT_TIMEOUT, drain_summary,
        rejoin_summary,
    };

    /// Exclusive ownership lock on `<socket>.lock`, pinned to the non-symlink
    /// parent directory fd.
    #[derive(Debug)]
    pub(crate) struct SocketLock {
        parent_fd: std::os::fd::OwnedFd,
        name: std::ffi::OsString,
        _lock: std::os::fd::OwnedFd,
    }

    /// Bound Unix control socket; unlinks its own inode on drop while still
    /// holding the exclusive [`SocketLock`].
    #[derive(Debug)]
    pub(crate) struct ControlServer {
        listener: UnixListener,
        path: PathBuf,
        owner_uid: u32,
        dev: u64,
        ino: u64,
        lock: Arc<SocketLock>,
    }

    fn control_lock_name(name: &std::ffi::OsStr) -> std::ffi::OsString {
        let mut os = name.to_os_string();
        os.push(".lock");
        os
    }

    #[cfg(target_os = "macos")]
    fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
        (u64::from(st.st_dev.cast_unsigned()), st.st_ino)
    }

    #[cfg(not(target_os = "macos"))]
    fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
        (st.st_dev, st.st_ino)
    }

    /// Portable non-blocking Unix stream probe (works on macOS and Linux
    /// without Linux-only `SOCK_NONBLOCK`/`SOCK_CLOEXEC` socket flags).
    fn is_stale_socket(path: &Path) -> Result<bool, String> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        use rustix::io::{Errno, FdFlags, fcntl_setfd};
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, connect, socket};

        let addr = SocketAddrUnix::new(path)
            .map_err(|e| format!("socket path {}: {e}", path.display()))?;
        let sock = socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .map_err(|e| format!("probe socket {}: {e}", path.display()))?;
        let _cloexec = fcntl_setfd(&sock, FdFlags::CLOEXEC);
        let fl = fcntl_getfl(&sock)
            .map_err(|e| format!("probe socket flags {}: {e}", path.display()))?;
        fcntl_setfl(&sock, fl | OFlags::NONBLOCK)
            .map_err(|e| format!("probe socket nonblock {}: {e}", path.display()))?;
        match connect(&sock, &addr) {
            Ok(()) | Err(Errno::INPROGRESS | Errno::AGAIN) => Ok(false),
            Err(Errno::CONNREFUSED) => Ok(true),
            Err(e) => Err(format!("probe {}: {e}", path.display())),
        }
    }

    impl Drop for ControlServer {
        fn drop(&mut self) {
            use rustix::fs::{AtFlags, FileType, statat, unlinkat};
            if let Ok(st) = statat(
                &self.lock.parent_fd,
                self.lock.name.as_os_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                if FileType::from_raw_mode(st.st_mode) == FileType::Socket
                    && stat_dev_ino(&st) == (self.dev, self.ino)
                {
                    let _unlinked = unlinkat(
                        &self.lock.parent_fd,
                        self.lock.name.as_os_str(),
                        AtFlags::empty(),
                    );
                }
            }
        }
    }

    impl ControlServer {
        /// Acquires the non-blocking exclusive ownership lock for `path`.
        ///
        /// # Errors
        /// Returns an error if another agent owns the data directory or the
        /// parent directory / lockfile cannot be opened safely.
        pub(crate) fn acquire_lock(path: &Path) -> Result<SocketLock, String> {
            use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
            use rustix::io::Errno;

            let name = path
                .file_name()
                .ok_or_else(|| format!("socket path {} has no file name", path.display()))?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent_fd = open(
                parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| format!("open dir {}: {e}", parent.display()))?;
            let lock_name = control_lock_name(name);
            let lock_fd = openat(
                &parent_fd,
                lock_name.as_os_str(),
                OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| format!("open lock {}: {e}", path.display()))?;
            match flock(&lock_fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => Ok(SocketLock {
                    parent_fd,
                    name: name.to_os_string(),
                    _lock: lock_fd,
                }),
                Err(Errno::AGAIN) => Err(format!(
                    "{}: another agent already holds this data directory lock",
                    path.display()
                )),
                Err(e) => Err(format!("lock {}: {e}", path.display())),
            }
        }

        /// Binds `path` (`0600`) under an already-held [`SocketLock`].
        ///
        /// # Errors
        /// Returns an error if another listener is active, `path` is not a
        /// socket, or bind/chmod fails.
        pub(crate) fn bind_with_lock(lock: Arc<SocketLock>, path: &Path) -> Result<Self, String> {
            use rustix::fs::{AtFlags, FileType, Mode, chmodat, statat, unlinkat};
            use rustix::io::Errno;

            match statat(
                &lock.parent_fd,
                lock.name.as_os_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
                        return Err(format!("{}: exists and is not a socket", path.display()));
                    }
                    match is_stale_socket(path) {
                        Ok(true) => {
                            unlinkat(&lock.parent_fd, lock.name.as_os_str(), AtFlags::empty())
                                .map_err(|e| format!("{}: {e}", path.display()))?;
                        }
                        Ok(false) => {
                            return Err(format!(
                                "{}: another agent is already serving this data directory",
                                path.display()
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
            let listener =
                UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
            let st = match statat(
                &lock.parent_fd,
                lock.name.as_os_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => st,
                Ok(_) => {
                    return Err(format!(
                        "{}: replaced by non-socket after bind",
                        path.display()
                    ));
                }
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            match chmodat(
                &lock.parent_fd,
                lock.name.as_os_str(),
                Mode::from_raw_mode(0o600),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(()) => {}
                Err(Errno::NOSYS | Errno::OPNOTSUPP) => {
                    chmodat(
                        &lock.parent_fd,
                        lock.name.as_os_str(),
                        Mode::from_raw_mode(0o600),
                        AtFlags::empty(),
                    )
                    .map_err(|e| format!("chmod {}: {e}", path.display()))?;
                }
                Err(e) => return Err(format!("chmod {}: {e}", path.display())),
            }
            let (dev, ino) = stat_dev_ino(&st);
            Ok(Self {
                listener,
                path: path.to_path_buf(),
                owner_uid: st.st_uid,
                dev,
                ino,
                lock,
            })
        }

        /// Socket path.
        #[must_use]
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// Serves control requests until the task is aborted.
        pub(crate) async fn serve<O: LeaveOps>(self, ops: Arc<O>, default: NodeShutdownConfig) {
            const MAX_CONTROL_CONNS: usize = 64;
            let state = Arc::new(ServerState::default());
            let _drain_abort = AbortDrainOnDrop(Arc::clone(&state));
            let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNS));
            let mut conns = tokio::task::JoinSet::new();
            loop {
                while conns.try_join_next().is_some() {}
                let Ok((stream, _addr)) = self.listener.accept().await else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let allowed = stream
                    .peer_cred()
                    .is_ok_and(|c| c.uid() == 0 || c.uid() == self.owner_uid);
                if !allowed {
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let ops = Arc::clone(&ops);
                let state = Arc::clone(&state);
                let default = default.clone();
                let lock = Arc::clone(&self.lock);
                // PERF-ALLOW(spawn-in-loop): Unix control socket accept loop bounded by MAX_CONTROL_CONNS Semaphore and tracked in JoinSet.
                conns.spawn(async move {
                    Box::pin(handle_conn(stream, ops, state, default)).await;
                    drop(permit);
                    drop(lock);
                });
            }
        }
    }

    struct AbortDrainOnDrop(Arc<ServerState>);

    impl Drop for AbortDrainOnDrop {
        fn drop(&mut self) {
            if let Some(handle) = self.0.lock().take() {
                handle.abort();
            }
        }
    }

    #[derive(Default)]
    struct ServerState {
        drain: Mutex<Option<tokio::task::AbortHandle>>,
    }

    impl ServerState {
        fn lock(&self) -> std::sync::MutexGuard<'_, Option<tokio::task::AbortHandle>> {
            self.drain.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    async fn handle_conn<O: LeaveOps>(
        stream: UnixStream,
        ops: Arc<O>,
        state: Arc<ServerState>,
        default: NodeShutdownConfig,
    ) {
        let (rd, mut wr) = stream.into_split();
        let mut line = String::new();
        let mut rd = BufReader::new(rd).take(MAX_REQUEST);
        let read = tokio::time::timeout(REQUEST_READ_TIMEOUT, rd.read_line(&mut line)).await;
        let response = match read {
            Ok(Ok(_)) => match Request::parse(line.trim()) {
                Ok(req) => Box::pin(execute(req, &ops, &state, default)).await,
                Err(e) => Response::Err(e),
            },
            Ok(Err(e)) => Response::Err(format!("read request: {e}")),
            Err(_) => Response::Err("request timed out".to_owned()),
        };
        let mut out = response.encode();
        out.push('\n');
        drop(wr.write_all(out.as_bytes()).await);
        drop(wr.shutdown().await);
    }

    async fn execute<O: LeaveOps>(
        req: Request,
        ops: &Arc<O>,
        state: &Arc<ServerState>,
        default: NodeShutdownConfig,
    ) -> Response {
        match req {
            Request::Drain(budget) => {
                let budget = budget.unwrap_or(default);
                let task = {
                    let mut cur = state.lock();
                    if cur.as_ref().is_some_and(|h| !h.is_finished()) {
                        drop(cur);
                        return Response::Err("a drain is already in progress".to_owned());
                    }
                    let ops = Arc::clone(ops);
                    let task = tokio::spawn(async move { ops.drain(budget).await });
                    *cur = Some(task.abort_handle());
                    task
                };
                match task.await {
                    Ok(Ok(report)) => Response::Ok(drain_summary(&report)),
                    Ok(Err(e)) => Response::Err(e),
                    Err(e) if e.is_cancelled() => {
                        Response::Err("drain cancelled by a rejoin".to_owned())
                    }
                    Err(e) => Response::Err(format!("drain failed: {e}")),
                }
            }
            Request::Rejoin => {
                if let Some(h) = state.lock().take() {
                    h.abort();
                }
                match ops.rejoin().await {
                    Ok(r) => Response::Ok(rejoin_summary(&r)),
                    Err(e) => Response::Err(e),
                }
            }
            Request::Status => Response::Ok(ops.status().await),
        }
    }

    /// Sends `req` to the running agent at `socket` and returns its reply.
    ///
    /// # Errors
    /// Returns [`ClientError::NotRunning`] if the socket is absent or refused,
    /// or [`ClientError::Io`] on any other failure.
    pub(crate) fn request(socket: &Path, req: &Request) -> Result<Response, ClientError> {
        use std::io::ErrorKind;
        let timeout = match req {
            Request::Drain(b) => {
                b.as_ref()
                    .map_or(DEFAULT_DRAIN_GRACE, NodeShutdownConfig::total)
                    + DRAIN_CLIENT_SLACK
            }
            Request::Rejoin | Request::Status => SHORT_CLIENT_TIMEOUT,
        };
        let mut stream = match std::os::unix::net::UnixStream::connect(socket) {
            Ok(s) => s,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                return Err(ClientError::NotRunning);
            }
            Err(e) => {
                return Err(ClientError::Io(format!(
                    "connect {}: {e}",
                    socket.display()
                )));
            }
        };
        let io = |e: std::io::Error| ClientError::Io(e.to_string());
        stream.set_read_timeout(Some(timeout)).map_err(io)?;
        stream
            .write_all(format!("{}\n", req.encode()).as_bytes())
            .map_err(io)?;
        let mut buf = String::new();
        stream.take(4096).read_to_string(&mut buf).map_err(io)?;
        Response::parse(buf.lines().next().unwrap_or_default()).map_err(ClientError::Io)
    }
}

#[cfg(unix)]
pub(crate) use unix_impl::{ControlServer, request};

#[cfg(not(unix))]
pub(crate) fn request(_socket: &Path, _req: &Request) -> Result<Response, ClientError> {
    Err(ClientError::Io(
        "local agent control socket commands (drain/rejoin/status) are only supported on Unix hosts"
            .to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn periods(total: u64, critical: u64) -> NodeShutdownConfig {
        drain_budget(Duration::from_secs(total), Duration::from_secs(critical)).unwrap()
    }

    #[test]
    fn requests_and_responses_round_trip() {
        for r in [
            Request::Drain(None),
            Request::Drain(Some(periods(20, 6))),
            Request::Rejoin,
            Request::Status,
        ] {
            assert_eq!(Request::parse(&r.encode()), Ok(r));
        }
        assert_eq!(
            Request::Drain(Some(periods(20, 6))).encode(),
            "drain 20000 6000"
        );
        assert!(Request::parse("drain 1000 2000").is_err());
        assert!(Request::parse("drain 0 0").is_err());
        assert!(Request::parse("unknown").is_err());
        assert_eq!(
            Response::Ok("a\nb".to_owned()).encode(),
            "ok a; b",
            "control replies stay single-line"
        );
        assert_eq!(
            Response::parse("ok ready"),
            Ok(Response::Ok("ready".to_owned()))
        );
        assert_eq!(
            Response::parse("err nope"),
            Ok(Response::Err("nope".to_owned()))
        );
        assert!(Response::parse("wat").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_control_socket_round_trips_drain_rejoin_status() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FakeOps {
            drained: AtomicBool,
        }

        impl LeaveOps for FakeOps {
            fn drain(
                &self,
                _budget: NodeShutdownConfig,
            ) -> BoxFuture<'_, Result<DrainReport, String>> {
                self.drained.store(true, Ordering::SeqCst);
                Box::pin(async {
                    Ok(DrainReport {
                        requested: 2,
                        terminated: 2,
                        cordon: CordonState::Done,
                        superseded: false,
                    })
                })
            }

            fn rejoin(&self) -> BoxFuture<'_, Result<RejoinReport, String>> {
                let was = self.drained.swap(false, Ordering::SeqCst);
                Box::pin(async move {
                    Ok(RejoinReport {
                        was_draining: was,
                        cancelled: 0,
                        cordon: CordonState::Done,
                    })
                })
            }

            fn status(&self) -> BoxFuture<'_, String> {
                let d = self.drained.load(Ordering::SeqCst);
                Box::pin(async move {
                    if d {
                        "mode=drain".to_owned()
                    } else {
                        "mode=none".to_owned()
                    }
                })
            }
        }

        let dir = std::env::temp_dir().join(format!("rk-agent-ctl-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join(SOCKET_FILE);
        let lock = Arc::new(ControlServer::acquire_lock(&sock).unwrap());
        let srv = ControlServer::bind_with_lock(Arc::clone(&lock), &sock).unwrap();
        let ops = Arc::new(FakeOps {
            drained: AtomicBool::new(false),
        });
        let task = tokio::spawn(srv.serve(ops, periods(20, 6)));

        let s = sock.clone();
        let r = tokio::task::spawn_blocking(move || request(&s, &Request::Status))
            .await
            .unwrap();
        assert_eq!(r, Ok(Response::Ok("mode=none".to_owned())));

        let s = sock.clone();
        let r = tokio::task::spawn_blocking(move || request(&s, &Request::Drain(None)))
            .await
            .unwrap();
        assert_eq!(
            r,
            Ok(Response::Ok(
                "drained: cordon done; 2 pod(s) terminated".to_owned()
            ))
        );

        let s = sock.clone();
        let r = tokio::task::spawn_blocking(move || request(&s, &Request::Rejoin))
            .await
            .unwrap();
        assert_eq!(
            r,
            Ok(Response::Ok(
                "rejoined: admitting pods; uncordon done".to_owned()
            ))
        );

        task.abort();
        drop(task.await);
        drop(lock);
        drop(std::fs::remove_dir_all(&dir));
    }
}
