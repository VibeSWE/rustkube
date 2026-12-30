//! Local control socket of a running `rustkube agent`: drain / rejoin /
//! status without stopping the agent.
//!
//! ```text
//! rustkube agent drain  [--grace 30s] [--critical 10s] [--data-dir D] [--if-running]
//! rustkube agent rejoin [--data-dir D] [--if-running]
//! rustkube agent status [--data-dir D]
//! ```
//!
//! # Socket
//!
//! `<data-dir>/agent.sock` ([`SOCKET_FILE`]), mode `0600`; a connection is
//! served only when its peer (`SO_PEERCRED`) is root or the socket's owner
//! (the agent's user). A stale socket from a crashed agent is replaced at
//! bind; a live one (another agent on the same data dir) is refused. One
//! request line per connection, one response line back ([`Request`],
//! [`Response`]): small, versionless, never parsed by anything but this
//! module.
//!
//! # Semantics
//!
//! * `drain` runs [`rk_kubelet::Kubelet::drain`] (cordon, stay `Ready`,
//!   reject and terminate pods) and answers once the kill pass ended. Only
//!   one drain runs at a time.
//! * `rejoin` first cancels a drain still in flight, then runs
//!   [`rk_kubelet::Kubelet::rejoin`].
//! * `status` reports the leave mode and the cordon.
//!
//! A lid close / suspend does not go through here: the kubelet's logind
//! client drains on `PrepareForSleep` itself (`--drain-on-sleep`).

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_kubelet::node_drain::{CordonState, DrainReport, RejoinReport};
use rk_kubelet::node_shutdown::NodeShutdownConfig;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Control socket file name inside the agent's data directory.
pub const SOCKET_FILE: &str = "agent.sock";
/// Drain grace when neither the request nor the agent's
/// `--shutdown-grace-period` sets one.
pub const DEFAULT_DRAIN_GRACE: Duration = Duration::from_secs(30);
/// Longest request line accepted.
const MAX_REQUEST: u64 = 256;
/// How long a client may take to send its request line.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Client-side slack on top of a drain's grace (cordon + event writes).
const DRAIN_CLIENT_SLACK: Duration = Duration::from_secs(30);
/// Client timeout of `rejoin` / `status`.
const SHORT_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// One control request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// Drain with this budget (`None`: the agent's default).
    Drain(Option<NodeShutdownConfig>),
    /// End a drain.
    Rejoin,
    /// Report the leave mode and cordon.
    Status,
}

impl Request {
    /// The request line (without the newline).
    #[must_use]
    pub fn encode(&self) -> String {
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

    /// Parses a request line.
    ///
    /// # Errors
    /// Unknown verb or malformed / invalid periods.
    pub fn parse(line: &str) -> Result<Self, String> {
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

/// A drain budget of `total`, `critical` of it for critical pods.
///
/// # Errors
///
/// `total` is zero or `critical` exceeds it.
pub fn drain_budget(total: Duration, critical: Duration) -> Result<NodeShutdownConfig, String> {
    let b = NodeShutdownConfig::new(total, critical);
    if !b.enabled() {
        return Err("the drain grace period must be positive".to_owned());
    }
    b.validate()?;
    Ok(b)
}

/// One control response line: `ok <text>` / `err <text>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// Success, with a human-readable summary.
    Ok(String),
    /// Failure.
    Err(String),
}

impl Response {
    /// The response line (newlines in the text flattened).
    #[must_use]
    pub fn encode(&self) -> String {
        let (tag, text) = match self {
            Self::Ok(t) => ("ok", t),
            Self::Err(t) => ("err", t),
        };
        format!("{tag} {}", text.replace(['\n', '\r'], "; "))
    }

    /// Parses a response line.
    ///
    /// # Errors
    /// Neither `ok` nor `err`.
    pub fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim_end_matches(['\n', '\r']);
        let (tag, text) = line.split_once(' ').unwrap_or((line, ""));
        match tag {
            "ok" => Ok(Self::Ok(text.to_owned())),
            "err" => Ok(Self::Err(text.to_owned())),
            _ => Err(format!("malformed response {line:?}")),
        }
    }
}

/// Boxed `Send` future (the operations run on spawned tasks).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the control server drives (the agent's kubelet; a fake in tests).
pub trait LeaveOps: Send + Sync + 'static {
    /// [`rk_kubelet::Kubelet::drain`].
    fn drain(&self, budget: NodeShutdownConfig) -> BoxFuture<'_, Result<DrainReport, String>>;
    /// [`rk_kubelet::Kubelet::rejoin`].
    fn rejoin(&self) -> BoxFuture<'_, Result<RejoinReport, String>>;
    /// One-line status.
    fn status(&self) -> BoxFuture<'_, String>;
}

fn cordon_text(c: CordonState) -> &'static str {
    match c {
        CordonState::Done => "done",
        CordonState::Foreign => "left alone (cordoned by someone else)",
        CordonState::Pending => "pending (retried until the API is reachable)",
    }
}

/// Summary line of a finished drain.
#[must_use]
pub fn drain_summary(r: &DrainReport) -> String {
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

/// Summary line of a rejoin.
#[must_use]
pub fn rejoin_summary(r: &RejoinReport) -> String {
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

/// Exclusive, lifetime-held ownership lock on `<socket>.lock`, pinned to the
/// non-symlink parent directory fd to prevent symlink swaps.
#[derive(Debug)]
pub struct SocketLock {
    parent_fd: std::os::fd::OwnedFd,
    name: std::ffi::OsString,
    _lock: std::os::fd::OwnedFd,
}

/// The bound control socket; removes its own inode on drop while still holding
/// the exclusive [`SocketLock`].
///
/// Field declaration order matters: Rust runs `Drop::drop` before dropping
/// fields, so `lock` is released only after `unlinkat` completes.
#[derive(Debug)]
pub struct ControlServer {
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

fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    (st.st_dev, st.st_ino)
}

/// Non-blocking probe of an existing Unix stream socket. Returns `Ok(true)` if
/// stale (`ECONNREFUSED`), `Ok(false)` if a listener appears active (connected,
/// in progress, or backlog full), or `Err` on any other error (e.g. `EACCES`).
fn is_stale_socket(path: &Path) -> Result<bool, String> {
    use rustix::io::Errno;
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
    };

    let addr =
        SocketAddrUnix::new(path).map_err(|e| format!("socket path {}: {e}", path.display()))?;
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("probe socket {}: {e}", path.display()))?;
    match connect(&sock, &addr) {
        Ok(()) | Err(Errno::INPROGRESS | Errno::AGAIN) => Ok(false),
        Err(Errno::CONNREFUSED) => Ok(true),
        Err(e) => Err(format!("probe {}: {e}", path.display())),
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        use rustix::fs::{AtFlags, FileType, statat, unlinkat};
        // `self.lock` is still held exclusively; never block or unlink unlocked.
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
    /// Acquires the non-blocking exclusive ownership lock for `path`
    /// (`<path>.lock`, mode `0600`, `O_NOFOLLOW`, pinned to the non-symlink
    /// parent directory). Callers hold the returned [`SocketLock`] (or pass it
    /// into [`Self::bind_with_lock`]) for the entire owner lifetime.
    ///
    /// # Errors
    /// Another agent holds the lock, a symlink is encountered, or opening the
    /// parent directory / lockfile fails.
    pub fn acquire_lock(path: &Path) -> Result<SocketLock, String> {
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

    /// Binds `path` (`0600`) using an already-acquired shared [`SocketLock`].
    /// Callers retain their own `Arc<SocketLock>` clone through full manager
    /// shutdown so aborting [`Self::serve`] before shutdown completes cannot
    /// release ownership early.
    ///
    /// # Security note
    /// Prefers `chmodat(..., AtFlags::SYMLINK_NOFOLLOW)` (`fchmodat2` on Linux
    /// 6.6+). On older kernels returning `ENOSYS`/`EOPNOTSUPP`, falls back to
    /// `AtFlags::empty()` immediately after `statat(..., SYMLINK_NOFOLLOW)`
    /// confirmed a socket inside the pinned `O_NOFOLLOW` parent directory;
    /// callers must ensure the parent directory is private (e.g. `0o700`,
    /// owned by the agent user).
    ///
    /// # Errors
    /// A live listener, non-socket/symlink, or bind/chmod error occurred.
    pub fn bind_with_lock(lock: Arc<SocketLock>, path: &Path) -> Result<Self, String> {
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

    /// Acquires the non-blocking exclusive lock and binds `path` (`0600`).
    ///
    /// # Errors
    /// Another agent owns `path`, `path` is not a socket, or lock/bind/chmod failed.
    pub fn bind(path: &Path) -> Result<Self, String> {
        let lock = Arc::new(Self::acquire_lock(path)?);
        Self::bind_with_lock(lock, path)
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serves until the task is aborted. `default` is the drain grace when
    /// a request does not set one.
    pub async fn serve<O: LeaveOps>(self, ops: Arc<O>, default: NodeShutdownConfig) {
        const MAX_CONTROL_CONNS: usize = 64;
        let state = Arc::new(ServerState::default());
        let _drain_abort = AbortDrainOnDrop(Arc::clone(&state));
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNS));
        let mut conns = tokio::task::JoinSet::new();
        loop {
            while conns.try_join_next().is_some() {}
            let Ok((stream, _addr)) = self.listener.accept().await else {
                // e.g. `EMFILE`: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(100)).await;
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
            // PERF-ALLOW(spawn-in-loop): Unix socket accept loop bounded by MAX_CONTROL_CONNS Semaphore and tracked in JoinSet.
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

/// The drain in flight (aborted by a rejoin or server shutdown).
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

/// Why a client request did not get a response.
#[derive(Debug, Eq, PartialEq)]
pub enum ClientError {
    /// No agent serves the socket (missing, or connection refused).
    NotRunning,
    /// Anything else.
    Io(String),
}

/// Sends `req` to the agent at `socket` and waits for the response.
///
/// # Errors
/// [`ClientError`].
pub fn request(socket: &Path, req: &Request) -> Result<Response, ClientError> {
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
            Request::Drain(Some(periods(30, 10))),
            Request::Rejoin,
            Request::Status,
        ] {
            assert_eq!(Request::parse(&r.encode()), Ok(r));
        }
        assert_eq!(
            Request::Drain(Some(periods(30, 10))).encode(),
            "drain 30000 10000"
        );
        assert!(
            Request::parse("drain 1000 2000").is_err(),
            "critical > total"
        );
        assert!(Request::parse("drain 0 0").is_err());
        assert!(Request::parse("drain x 0").is_err());
        assert!(Request::parse("reboot").is_err());
        assert!(Request::parse("status now").is_err());
        for r in [
            Response::Ok("drained: 2".to_owned()),
            Response::Err(String::new()),
        ] {
            assert_eq!(Response::parse(&r.encode()), Ok(r));
        }
        assert_eq!(
            Response::Ok("a\nb".to_owned()).encode(),
            "ok a; b",
            "one line on the wire"
        );
        assert!(Response::parse("maybe").is_err());
    }

    #[test]
    fn summaries_are_readable() {
        let r = DrainReport {
            requested: 2,
            terminated: 1,
            cordon: CordonState::Pending,
            superseded: false,
        };
        assert_eq!(
            drain_summary(&r),
            "drained: cordon pending (retried until the API is reachable); \
             1 pod(s) terminated, 1 still stopping"
        );
        let j = RejoinReport {
            was_draining: true,
            cancelled: 1,
            cordon: CordonState::Foreign,
        };
        assert_eq!(
            rejoin_summary(&j),
            "rejoined: admitting pods; uncordon left alone (cordoned by someone else); \
             1 queued kill(s) cancelled"
        );
    }

    /// Fake kubelet: a drain that takes `drain_for` (or forever).
    #[allow(unused_imports)]
    use std::os::unix::fs::PermissionsExt as _;
    #[derive(Default)]
    struct FakeOps {
        drain_for: Option<Duration>,
        drained: Mutex<Vec<NodeShutdownConfig>>,
        rejoined: Mutex<usize>,
    }

    impl LeaveOps for FakeOps {
        fn drain(&self, budget: NodeShutdownConfig) -> BoxFuture<'_, Result<DrainReport, String>> {
            Box::pin(async move {
                self.drained.lock().unwrap().push(budget);
                match self.drain_for {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
                Ok(DrainReport {
                    requested: 1,
                    terminated: 1,
                    cordon: CordonState::Done,
                    superseded: false,
                })
            })
        }

        fn rejoin(&self) -> BoxFuture<'_, Result<RejoinReport, String>> {
            Box::pin(async move {
                *self.rejoined.lock().unwrap() += 1;
                Ok(RejoinReport {
                    was_draining: true,
                    cancelled: 0,
                    cordon: CordonState::Done,
                })
            })
        }

        fn status(&self) -> BoxFuture<'_, String> {
            Box::pin(async { "mode=none".to_owned() })
        }
    }

    fn temp_socket(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rk-agent-ctl-{tag}-{}-{nanos:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(SOCKET_FILE)
    }

    async fn call(sock: &Path, req: Request) -> Result<Response, ClientError> {
        let sock = sock.to_path_buf();
        tokio::task::spawn_blocking(move || request(&sock, &req))
            .await
            .unwrap()
    }

    /// Binds `sock` again after its server was aborted. A connection task that
    /// is still finishing on another worker keeps the lock for a moment, so
    /// only that refusal is retried, for up to 5 s.
    async fn bind_after_stop(sock: &Path) -> ControlServer {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match ControlServer::bind(sock) {
                Ok(server) => return server,
                Err(e) => assert!(
                    e.contains("already holds") && tokio::time::Instant::now() < deadline,
                    "{e}"
                ),
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// End to end over a real socket: `0600`, drain with the agent default,
    /// a second drain refused while one runs, a rejoin cancelling the
    /// drain in flight, a stale socket replaced and a live one refused,
    /// and `NotRunning` once the server is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socket_drain_rejoin_status() {
        let sock = temp_socket("e2e");
        let server = ControlServer::bind(&sock).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(ControlServer::bind(&sock).is_err(), "live socket refused");
        let ops = Arc::new(FakeOps {
            drain_for: Some(Duration::from_millis(50)),
            drained: Mutex::new(Vec::new()),
            rejoined: Mutex::new(0),
        });
        let serving = tokio::spawn(server.serve(Arc::clone(&ops), periods(7, 0)));

        assert_eq!(
            call(&sock, Request::Status).await,
            Ok(Response::Ok("mode=none".to_owned()))
        );
        let r = call(&sock, Request::Drain(None)).await.unwrap();
        assert_eq!(
            r,
            Response::Ok("drained: cordon done; 1 pod(s) terminated".to_owned())
        );
        assert_eq!(
            *ops.drained.lock().unwrap(),
            [periods(7, 0)],
            "agent default"
        );
        let r = call(&sock, Request::Drain(Some(periods(3, 1))))
            .await
            .unwrap();
        assert!(matches!(r, Response::Ok(_)), "{r:?}");
        assert_eq!(ops.drained.lock().unwrap().last(), Some(&periods(3, 1)));
        serving.abort();
        drop(serving.await);
        assert!(!sock.exists(), "socket removed with the server");
        assert_eq!(
            call(&sock, Request::Status).await,
            Err(ClientError::NotRunning)
        );

        // A drain that never ends: a second drain is refused, a rejoin
        // cancels it.
        let slow = Arc::new(FakeOps {
            drain_for: None,
            drained: Mutex::new(Vec::new()),
            rejoined: Mutex::new(0),
        });
        // Stale socket file left by a crashed agent.
        let stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(stale);
        let server = bind_after_stop(&sock).await;
        let serving = tokio::spawn(server.serve(Arc::clone(&slow), periods(7, 0)));
        let first = {
            let sock = sock.clone();
            tokio::spawn(async move { call(&sock, Request::Drain(None)).await })
        };
        while slow.drained.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            call(&sock, Request::Drain(None)).await,
            Ok(Response::Err("a drain is already in progress".to_owned()))
        );
        let r = call(&sock, Request::Rejoin).await.unwrap();
        assert_eq!(
            r,
            Response::Ok("rejoined: admitting pods; uncordon done".to_owned())
        );
        assert_eq!(
            first.await.unwrap(),
            Ok(Response::Err("drain cancelled by a rejoin".to_owned()))
        );
        assert_eq!(*slow.rejoined.lock().unwrap(), 1);
        serving.abort();
        drop(serving.await);
        drop(std::fs::remove_dir_all(sock.parent().unwrap()));
    }

    #[tokio::test]
    async fn bind_rejects_dangling_symlink_and_drop_checks_inode() {
        let dir = std::env::temp_dir().join(format!("rk-ctrl-test-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join(SOCKET_FILE);

        // Dangling symlink must be refused as non-socket (not unlinked).
        std::os::unix::fs::symlink(dir.join("missing.target"), &sock).unwrap();
        let err = ControlServer::bind(&sock).unwrap_err();
        assert!(err.contains("not a socket"), "{err}");
        assert!(std::fs::symlink_metadata(&sock).is_ok());
        std::fs::remove_file(&sock).unwrap();

        // Lockfile symlink must be refused via O_NOFOLLOW.
        let lock_path = dir.join(format!("{SOCKET_FILE}.lock"));
        drop(std::fs::remove_file(&lock_path));
        std::os::unix::fs::symlink(dir.join("victim.lock"), &lock_path).unwrap();
        assert!(ControlServer::acquire_lock(&sock).is_err());
        std::fs::remove_file(&lock_path).unwrap();

        // Bind first server; a competing bind must fail immediately (non-blocking).
        let first = ControlServer::bind(&sock).unwrap();
        let err = ControlServer::bind(&sock).unwrap_err();
        assert!(err.contains("already holds"), "{err}");

        // Replace the socket path with a raw socket inode while `first` runs,
        // then drop `first`: it must NOT unlink the replacement socket, and it
        // must release the lock so a restarted server can bind.
        let moved = dir.join("old.sock");
        std::fs::rename(&sock, &moved).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(first);
        assert!(
            std::fs::symlink_metadata(&sock).is_ok(),
            "dropping the old ControlServer must not unlink a replaced socket"
        );
        // Lock was released on drop; probing the live replacement still refuses bind.
        let err = ControlServer::bind(&sock).unwrap_err();
        assert!(err.contains("already serving"), "{err}");
        drop(replacement);
        // Now stale (ECONNREFUSED): restarted server unlinks stale socket and binds.
        let restarted = ControlServer::bind(&sock).unwrap();
        // Dropping/aborting before first poll of `serve` releases socket + lock.
        let slow = Arc::new(FakeOps::default());
        let task = tokio::spawn(restarted.serve(slow, periods(7, 0)));
        task.abort();
        drop(task.await);
        assert!(std::fs::symlink_metadata(&sock).is_err());
        assert!(ControlServer::acquire_lock(&sock).is_ok());

        // Shared `Arc<SocketLock>` held by the manager keeps ownership across
        // `serve` abort (paused manager shutdown) until the manager drops it.
        let mgr_lock = Arc::new(ControlServer::acquire_lock(&sock).unwrap());
        let srv = ControlServer::bind_with_lock(Arc::clone(&mgr_lock), &sock).unwrap();
        let slow = Arc::new(FakeOps {
            drain_for: Some(Duration::from_secs(30)),
            ..FakeOps::default()
        });
        let serving = tokio::spawn(srv.serve(Arc::clone(&slow), periods(7, 0)));
        let drain_call = {
            let sock = sock.clone();
            tokio::spawn(async move { call(&sock, Request::Drain(None)).await })
        };
        while slow.drained.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Abort server while drain is in flight and manager shutdown is still running.
        serving.abort();
        drop(serving.await);
        // Socket is unlinked, in-flight drain caller gets an error, and lock stays held.
        assert!(std::fs::symlink_metadata(&sock).is_err());
        assert!(drain_call.await.unwrap().is_err());
        assert!(ControlServer::acquire_lock(&sock).is_err());
        // Dropping manager lock after shutdown finishes releases ownership.
        drop(mgr_lock);
        assert!(ControlServer::acquire_lock(&sock).is_ok());
        drop(std::fs::remove_dir_all(&dir));
    }
}
