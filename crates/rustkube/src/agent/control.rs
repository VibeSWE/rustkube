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
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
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

/// The bound control socket; removes its own inode on drop.
#[derive(Debug)]
pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    owner_uid: u32,
    dev: u64,
    ino: u64,
}

fn control_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_socket_lock(path: &Path) -> Result<std::fs::File, String> {
    let lock_path = control_lock_path(path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| format!("lock {}: {e}", lock_path.display()))?;
    Ok(file)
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
        let _lock = acquire_socket_lock(&self.path).ok();
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino {
                drop(std::fs::remove_file(&self.path));
            }
        }
    }
}

impl ControlServer {
    /// Binds `path` (`0600`). A stale socket (`ECONNREFUSED`) is replaced under
    /// `<path>.lock`; a live one (or a non-socket / symlink) is refused.
    ///
    /// # Errors
    /// Another agent serves `path`, `path` is not a socket, or the lock / bind / chmod failed.
    pub fn bind(path: &Path) -> Result<Self, String> {
        let _lock = acquire_socket_lock(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(format!("{}: exists and is not a socket", path.display()));
                }
                if !is_stale_socket(path)? {
                    return Err(format!(
                        "{}: another agent is already serving this data directory",
                        path.display()
                    ));
                }
                std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        let listener =
            UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
        let meta =
            std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            owner_uid: meta.uid(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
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
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNS));
        loop {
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
            // PERF-ALLOW(spawn-in-loop): Unix socket accept loop bounded by MAX_CONTROL_CONNS Semaphore.
            drop(tokio::spawn(async move {
                Box::pin(handle_conn(stream, ops, state, default)).await;
                drop(permit);
            }));
        }
    }
}

/// The drain in flight (aborted by a rejoin).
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
        let server = ControlServer::bind(&sock).unwrap();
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

        // Bind first server, replace the socket path with a new socket inode,
        // then drop the first server: it must NOT unlink the replacement socket.
        let first = ControlServer::bind(&sock).unwrap();
        let moved = dir.join("old.sock");
        std::fs::rename(&sock, &moved).unwrap();
        let second = ControlServer::bind(&sock).unwrap();
        drop(first);
        assert!(
            std::fs::symlink_metadata(&sock).is_ok(),
            "dropping the old ControlServer must not unlink the new server's socket"
        );
        drop(second);
        assert!(std::fs::symlink_metadata(&sock).is_err());
        drop(std::fs::remove_dir_all(&dir));
    }
}
