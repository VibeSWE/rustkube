//! Local control socket of a running `rustkube agent`: drain / rejoin /
//! status without stopping the agent, and the systemd sleep hook that
//! drains before suspend (lid close, hibernate) and rejoins on resume.
//!
//! ```text
//! rustkube agent drain  [--grace 30s] [--critical 0s] [--data-dir D] [--if-running]
//! rustkube agent rejoin [--data-dir D] [--if-running]
//! rustkube agent status [--data-dir D]
//! rustkube agent sleep-hook [--grace 10s] [--data-dir D] [--bin PATH] [--install [--unit-dir DIR]]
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
//! # Sleep hook
//!
//! [`sleep_unit`] renders a `oneshot` unit `WantedBy=` / `Before=sleep.target`
//! with `StopWhenUnneeded=yes` and `RemainAfterExit=yes`: systemd starts it
//! (drain) before every suspend / hibernate — a lid close included — and
//! does not suspend until it returned, and stops it (rejoin) when
//! `sleep.target` goes away on resume. Ordering on `sleep.target` is not
//! capped by logind's `InhibitDelayMaxSec` (5 s by default), so no logind
//! configuration and no D-Bus client are needed. The drain is `-`-prefixed:
//! a failing drain never blocks the suspend, and the unit still counts as
//! started so the resume runs the rejoin.

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_kubelet::node_shutdown::{
    CordonState, NodeShutdownReport, RejoinReport, ShutdownGracePeriods,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Control socket file name inside the agent's data directory.
pub const SOCKET_FILE: &str = "agent.sock";
/// Drain grace when neither the request nor the agent's
/// `--shutdown-grace-period` sets one.
pub const DEFAULT_DRAIN_GRACE: Duration = Duration::from_secs(30);
/// Default drain grace of the sleep hook (a closed lid should not keep the
/// machine awake for long).
pub const DEFAULT_SLEEP_GRACE: Duration = Duration::from_secs(10);
/// Unit file name written by `sleep-hook --install`.
pub const SLEEP_UNIT_NAME: &str = "rustkube-agent-sleep.service";
/// Default unit directory for `sleep-hook --install`.
pub const SYSTEM_UNIT_DIR: &str = "/etc/systemd/system";
/// Longest request line accepted.
const MAX_REQUEST: u64 = 256;
/// How long a client may take to send its request line.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Client-side slack on top of a drain's grace (cordon + event writes).
const DRAIN_CLIENT_SLACK: Duration = Duration::from_secs(30);
/// Client timeout of `rejoin` / `status`.
const SHORT_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// One control request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Drain with these periods (`None`: the agent's default).
    Drain(Option<ShutdownGracePeriods>),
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
            Self::Drain(Some(p)) => {
                format!("drain {} {}", p.total.as_millis(), p.critical.as_millis())
            }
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
                ShutdownGracePeriods::new(ms(total)?, ms(critical)?).map(|p| Self::Drain(Some(p)))
            }
            ("rejoin", []) => Ok(Self::Rejoin),
            ("status", []) => Ok(Self::Status),
            _ => Err(format!("unknown request {line:?}")),
        }
    }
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
    fn drain(&self, periods: ShutdownGracePeriods) -> BoxFuture<'_, NodeShutdownReport>;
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
pub fn drain_summary(r: &NodeShutdownReport) -> String {
    let cordon = r.cordon.map_or("n/a (shutting down)", cordon_text);
    let late = if r.timed_out.is_empty() {
        String::new()
    } else {
        format!(
            ", {} still cleaning up: {}",
            r.timed_out.len(),
            r.timed_out.join(",")
        )
    };
    format!(
        "drained: cordon {cordon}; {} pod(s) terminated{late}",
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

/// The bound control socket; removes its file on drop.
#[derive(Debug)]
pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    owner_uid: u32,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.path));
    }
}

impl ControlServer {
    /// Binds `path` (`0600`). A stale socket (nothing accepts on it) is
    /// replaced; a live one is refused.
    ///
    /// # Errors
    /// Another agent serves `path`, or the bind / chmod failed.
    pub fn bind(path: &Path) -> Result<Self, String> {
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(format!(
                    "{}: another agent is already serving this data directory",
                    path.display()
                ));
            }
            let meta =
                std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if !meta.file_type().is_socket() {
                return Err(format!("{}: exists and is not a socket", path.display()));
            }
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        let listener =
            UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
        let owner_uid = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .uid();
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            owner_uid,
        })
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serves until the task is aborted. `default` is the drain grace when
    /// a request does not set one.
    pub async fn serve<O: LeaveOps>(self, ops: Arc<O>, default: ShutdownGracePeriods) {
        let state = Arc::new(ServerState::default());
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
            let ops = Arc::clone(&ops);
            let state = Arc::clone(&state);
            drop(tokio::spawn(async move {
                Box::pin(handle_conn(stream, ops, state, default)).await;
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
    default: ShutdownGracePeriods,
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
    default: ShutdownGracePeriods,
) -> Response {
    match req {
        Request::Drain(periods) => {
            let periods = periods.unwrap_or(default);
            let task = {
                let mut cur = state.lock();
                if cur.as_ref().is_some_and(|h| !h.is_finished()) {
                    return Response::Err("a drain is already in progress".to_owned());
                }
                let ops = Arc::clone(ops);
                let task = tokio::spawn(async move { ops.drain(periods).await });
                *cur = Some(task.abort_handle());
                task
            };
            match task.await {
                Ok(report) => Response::Ok(drain_summary(&report)),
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
pub fn request(socket: &Path, req: Request) -> Result<Response, ClientError> {
    use std::io::ErrorKind;
    let timeout = match req {
        Request::Drain(p) => p.map_or(DEFAULT_DRAIN_GRACE, |p| p.total) + DRAIN_CLIENT_SLACK,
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

/// A path systemd takes verbatim in `ExecStart=` (absolute, no
/// whitespace, quotes, `$` / `%` expansions or control characters).
fn unit_safe_path(p: &Path) -> Result<&str, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("{}: not UTF-8", p.display()))?;
    let ok = p.is_absolute()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@".contains(c));
    if ok {
        Ok(s)
    } else {
        Err(format!(
            "{s:?}: must be absolute and only contain [A-Za-z0-9/._-+:@] to be used in a unit"
        ))
    }
}

/// The sleep-hook unit (see the module docs) for the agent binary `bin`
/// serving `data_dir`, draining with `grace`.
///
/// # Errors
/// A path unfit for a unit file, or a zero grace.
pub fn sleep_unit(bin: &Path, data_dir: &Path, grace: Duration) -> Result<String, String> {
    let bin = unit_safe_path(bin)?;
    let dir = unit_safe_path(data_dir)?;
    let secs = grace.as_secs();
    if secs == 0 {
        return Err("--grace must be at least 1s".to_owned());
    }
    let start_timeout = secs + DRAIN_CLIENT_SLACK.as_secs();
    Ok(format!(
        "# Generated by `rustkube agent sleep-hook`.
# Before every suspend / hibernate (a lid close included) systemd runs the
# drain and waits for it: the node cordons itself and its pods are
# terminated and replaced elsewhere. On resume the unit stops and the
# node rejoins. A failed drain never blocks the suspend.
[Unit]
Description=Drain the RustKube agent before system sleep
Before=sleep.target
StopWhenUnneeded=yes

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-{bin} agent drain --if-running --data-dir {dir} --grace {secs}s
ExecStop=-{bin} agent rejoin --if-running --data-dir {dir}
TimeoutStartSec={start_timeout}
TimeoutStopSec={stop}

[Install]
WantedBy=sleep.target
",
        stop = SHORT_CLIENT_TIMEOUT.as_secs() + 5,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn periods(total: u64, critical: u64) -> ShutdownGracePeriods {
        ShutdownGracePeriods::new(Duration::from_secs(total), Duration::from_secs(critical))
            .unwrap()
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
        let r = NodeShutdownReport {
            requested: 2,
            terminated: 1,
            timed_out: vec!["u1".to_owned()],
            cordon: Some(CordonState::Pending),
        };
        assert_eq!(
            drain_summary(&r),
            "drained: cordon pending (retried until the API is reachable); \
             1 pod(s) terminated, 1 still cleaning up: u1"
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

    #[test]
    fn sleep_unit_orders_before_sleep_and_rejoins_on_stop() {
        let u = sleep_unit(
            Path::new("/usr/local/bin/rustkube"),
            Path::new("/var/lib/rustkube-agent"),
            Duration::from_secs(10),
        )
        .unwrap();
        for line in [
            "Before=sleep.target",
            "StopWhenUnneeded=yes",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "ExecStart=-/usr/local/bin/rustkube agent drain --if-running \
             --data-dir /var/lib/rustkube-agent --grace 10s",
            "ExecStop=-/usr/local/bin/rustkube agent rejoin --if-running \
             --data-dir /var/lib/rustkube-agent",
            "TimeoutStartSec=40",
            "WantedBy=sleep.target",
        ] {
            assert!(u.lines().any(|l| l == line), "missing {line:?} in\n{u}");
        }
        assert!(
            sleep_unit(
                Path::new("rustkube"),
                Path::new("/d"),
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            sleep_unit(
                Path::new("/b"),
                Path::new("/my dir"),
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(sleep_unit(Path::new("/b"), Path::new("/$HOME"), Duration::from_secs(1)).is_err());
        assert!(sleep_unit(Path::new("/b"), Path::new("/d"), Duration::ZERO).is_err());
    }

    /// Fake kubelet: a drain that takes `drain_for` (or forever).
    struct FakeOps {
        drain_for: Option<Duration>,
        drained: Mutex<Vec<ShutdownGracePeriods>>,
        rejoined: Mutex<usize>,
    }

    impl LeaveOps for FakeOps {
        fn drain(&self, periods: ShutdownGracePeriods) -> BoxFuture<'_, NodeShutdownReport> {
            Box::pin(async move {
                self.drained.lock().unwrap().push(periods);
                match self.drain_for {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
                NodeShutdownReport {
                    requested: 1,
                    terminated: 1,
                    timed_out: Vec::new(),
                    cordon: Some(CordonState::Done),
                }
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
        tokio::task::spawn_blocking(move || request(&sock, req))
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
}
