//! Opt-in node log queries: `/logs/?query=<service|file>` (upstream `NodeLogQuery`,
//! `pkg/kubelet/kubelet_server_journal.go`, `KubeletConfiguration.enableSystemLogQuery`).
//!
//! ```text
//!  query=kubelet                 journald unit kubelet.service, else <log dir>/kubelet,
//!                                kubelet.log or kubelet/kubelet.log
//!  query=/foo.log, /logs/foo.log <log dir>/foo.log
//!  sinceTime untilTime tailLines boot pattern        services in journald only
//! ```
//!
//! * **No shell:** `journalctl` is executed directly from a fixed absolute path with a
//!   cleared environment. Service names are restricted to upstream's safe character set
//!   and every caller value is the `=value` half of one argument.
//! * **No path escape:** files are opened with `openat2(RESOLVE_BENEATH)` under the log
//!   directory (`..`, absolute symlinks and magic links cannot leave it), and only
//!   regular files are read.
//! * **Bounded:** at most [`MAX_CONCURRENT_QUERIES`] at once, [`QUERY_TIMEOUT`] and
//!   [`MAX_OUTPUT_BYTES`] each. `journalctl` is killed at a bound, when the client goes
//!   away and on server shutdown.
//!
//! Directories are not listed and truncated answers carry a notice. Pattern
//! validation uses Rust regex syntax, which differs in some details from Go's.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::StatusCode;
use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;
use tokio::process::{Child, Command};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::logs::Timestamp;
use crate::route::Query;

/// Upstream `nodeLogDir`.
const NODE_LOG_DIR: &str = "/var/log";
/// Where distributions install `journalctl`; never looked up through `PATH`.
const JOURNALCTL_PATHS: [&str; 3] = [
    "/usr/bin/journalctl",
    "/bin/journalctl",
    "/run/current-system/sw/bin/journalctl",
];
/// Upstream's deadline for one query.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Most log bytes one query returns.
pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Most queries served at once (`503` beyond).
pub const MAX_CONCURRENT_QUERIES: usize = 8;
/// Upstream `maxTailLines`.
const MAX_TAIL_LINES: i64 = 100_000;
/// Upstream `maxServiceLength`.
const MAX_SERVICE_LEN: usize = 256;
/// Upstream `maxServices`.
const MAX_SERVICES: usize = 4;
/// Longest accepted `pattern`.
const MAX_PATTERN_LEN: usize = 4096;
/// Most bytes read of `journalctl`'s list of units.
const MAX_UNIT_LIST_BYTES: usize = 4 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const CHANNEL_CHUNKS: usize = 4;
/// How long a client that stopped reading may delay the notice that ends its answer.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(1);

/// Node log query settings; giving one to
/// [`KubeletServer::with_node_log_query`](crate::KubeletServer::with_node_log_query)
/// enables the endpoint.
#[derive(Debug, Clone)]
pub struct NodeLogQuery {
    journalctl: PathBuf,
    log_dir: PathBuf,
    timeout: Duration,
    max_bytes: u64,
    permits: Arc<Semaphore>,
}

impl Default for NodeLogQuery {
    /// The host's journal and `/var/log`.
    fn default() -> Self {
        let found = JOURNALCTL_PATHS.iter().find(|p| Path::new(p).exists());
        Self::new(found.unwrap_or(&JOURNALCTL_PATHS[0]), NODE_LOG_DIR)
    }
}

impl NodeLogQuery {
    /// Query the journal through the `journalctl` executable and files under `log_dir`.
    #[must_use]
    pub fn new(journalctl: impl Into<PathBuf>, log_dir: impl Into<PathBuf>) -> Self {
        Self {
            journalctl: journalctl.into(),
            log_dir: log_dir.into(),
            timeout: QUERY_TIMEOUT,
            max_bytes: MAX_OUTPUT_BYTES,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES)),
        }
    }

    /// Replace the per-query bounds.
    #[must_use]
    pub fn with_bounds(mut self, timeout: Duration, max_bytes: u64, concurrent: usize) -> Self {
        self.timeout = timeout;
        self.max_bytes = max_bytes;
        self.permits = Arc::new(Semaphore::new(concurrent));
        self
    }

    pub(crate) fn try_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }
}

/// A refused query.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    pub(crate) message: String,
}

#[cold]
fn malformed(message: impl Into<String>) -> Refusal {
    Refusal {
        status: StatusCode::BAD_REQUEST,
        message: message.into(),
    }
}

/// Upstream answers a well-formed query it will not serve with `406`.
#[cold]
fn refused(message: impl Into<String>) -> Refusal {
    Refusal {
        status: StatusCode::NOT_ACCEPTABLE,
        message: message.into(),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    /// Unix seconds.
    since: Option<i64>,
    /// Unix seconds.
    until: Option<i64>,
    tail_lines: Option<i64>,
    boot: Option<i64>,
    pattern: Option<String>,
}

/// What a request asks for.
#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    Services(Vec<String>, Options),
    /// Relative to the log directory.
    File(String),
}

/// A checked query, ready to [`run`].
#[derive(Debug)]
pub(crate) enum Prepared {
    Services(ServiceQuery),
    File(File),
}

#[derive(Debug)]
pub(crate) struct ServiceQuery {
    services: Vec<String>,
    options: Options,
}

fn is_safe_service(s: &str) -> bool {
    s.len() <= MAX_SERVICE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:@".contains(&b))
}

/// A non-empty value of `key`; upstream reads an empty one as absent.
fn value<'q>(query: &'q Query, key: &str) -> Option<&'q str> {
    query.get(key).filter(|v| !v.is_empty())
}

fn integer(query: &Query, key: &str) -> Result<Option<i64>, Refusal> {
    value(query, key)
        .map(|v| {
            v.parse()
                .map_err(|e| malformed(format!("{key}: Invalid value: {v:?}: {e}")))
        })
        .transpose()
}

fn time(query: &Query, key: &str) -> Result<Option<Timestamp>, Refusal> {
    value(query, key)
        .map(|v| {
            Timestamp::parse_rfc3339(v).ok_or_else(|| {
                malformed(format!("{key}: Invalid value: {v:?}: invalid time format"))
            })
        })
        .transpose()
}

/// Upstream `newNodeLogQuery` and `validate`. `path` is what follows `/logs/`; `None`
/// when the request names neither a query nor a file.
fn parse(path: &str, query: &Query) -> Result<Option<Wanted>, Refusal> {
    let (mut services, mut files) = (Vec::new(), Vec::new());
    for q in query.get_all("query") {
        // A slash marks a file, as upstream.
        if q.contains(['/', '\\']) {
            files.push(q);
        } else if !q.trim().is_empty() {
            services.push(q.to_owned());
        }
    }
    if services.is_empty() && files.is_empty() && query.get("query").is_some() {
        return Err(malformed("query: Invalid value: may not be empty"));
    }
    let since = time(query, "sinceTime")?;
    let until = time(query, "untilTime")?;
    let options = Options {
        since: since.map(|t| t.secs),
        until: until.map(|t| t.secs),
        tail_lines: integer(query, "tailLines")?,
        boot: integer(query, "boot")?,
        pattern: value(query, "pattern").map(str::to_owned),
    };
    let has_options = options != Options::default();
    if services.is_empty() && files.is_empty() && !has_options {
        return Ok((!path.is_empty()).then(|| Wanted::File(path.to_owned())));
    }

    if !path.is_empty() {
        return Err(refused("path not allowed in query mode"));
    }
    if let Some(bad) = services.iter().find(|s| !is_safe_service(s)) {
        return Err(refused(format!(
            "query: Invalid value: {bad:?}: unsupported characters or longer than {MAX_SERVICE_LEN} bytes"
        )));
    }
    if services.len() > MAX_SERVICES {
        return Err(refused(format!(
            "query: Too many: {}: must have at most {MAX_SERVICES} items",
            services.len()
        )));
    }
    if let (Some(since), Some(until)) = (since, until) {
        if since > until {
            return Err(refused(
                "untilTime: Invalid value: must be after `sinceTime`",
            ));
        }
    }
    if options.boot.is_some_and(|b| b > 0) {
        return Err(refused("boot: Invalid value: must be less than 1"));
    }
    if options
        .tail_lines
        .is_some_and(|n| !(0..=MAX_TAIL_LINES).contains(&n))
    {
        return Err(refused(format!(
            "tailLines: Invalid value: must be between 0 and {MAX_TAIL_LINES}, inclusive"
        )));
    }
    if let Some(p) = &options.pattern {
        if p.len() > MAX_PATTERN_LEN || p.contains('\0') {
            return Err(refused(format!(
                "pattern: Invalid value: contains NUL or is longer than {MAX_PATTERN_LEN} bytes"
            )));
        }
        // Reject malformed patterns before committing a 200 and starting journalctl.
        // Parse only; the journal performs the actual matching.
        if regex_syntax::parse(p).is_err() {
            return Err(refused(
                "pattern: Invalid value: invalid regular expression",
            ));
        }
    }
    match (files.as_slice(), services.is_empty()) {
        ([], true) => Err(refused(
            "query: Required value: cannot be empty with options",
        )),
        ([], false) => Ok(Some(Wanted::Services(services, options))),
        (_, false) => Err(refused(
            "query: Invalid value: cannot specify a file and service",
        )),
        ([_], true) if has_options => Err(refused(
            "query: Invalid value: cannot specify file with options",
        )),
        ([file], true) => Ok(Some(Wanted::File(
            // `\` comes from Windows clients.
            file.replace('\\', "/").trim_start_matches('/').to_owned(),
        ))),
        (_, true) => Err(refused(
            "query: Invalid value: cannot specify more than one file",
        )),
    }
}

/// Check the request and, for a file, open it. `None` when nothing was asked for.
pub(crate) async fn prepare(
    cfg: &NodeLogQuery,
    path: &str,
    query: &Query,
) -> Result<Option<Prepared>, Refusal> {
    let file = match parse(path, query)? {
        None => return Ok(None),
        Some(Wanted::Services(services, options)) => {
            return Ok(Some(Prepared::Services(ServiceQuery { services, options })));
        }
        Some(Wanted::File(file)) => file,
    };
    match open_file(&cfg.log_dir, file.clone()).await {
        Ok(f) => Ok(Some(Prepared::File(f))),
        Err(e) if !path.is_empty() && e.kind() == io::ErrorKind::NotFound => Err(Refusal {
            status: StatusCode::NOT_FOUND,
            message: "404 page not found".to_owned(),
        }),
        Err(e) => Err(refused(format!("query: Invalid value: {file:?}: {e}"))),
    }
}

/// Open the regular file `name` under `dir` without following anything out of `dir`.
async fn open_file(dir: &Path, name: String) -> io::Result<File> {
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || open_beneath(&dir, &name))
        .await
        .map_err(io::Error::other)?
}

#[cfg(target_os = "linux")]
fn open_beneath(dir: &Path, name: &str) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let root = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let name = if name.is_empty() { "." } else { name };
    // NONBLOCK: opening a FIFO must not wait for a writer.
    let file = File::from(rustix::fs::openat2(
        &root,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )?);
    let kind = file.metadata()?.file_type();
    if kind.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    if !kind.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn open_beneath(_dir: &Path, _name: &str) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Why a copy ended before its source did.
#[derive(Debug)]
enum Stop {
    /// The client is gone.
    Closed,
    /// The byte bound; the notice was sent.
    Truncated,
}

/// The response body, cut at the byte bound.
struct Out {
    tx: mpsc::Sender<io::Result<Bytes>>,
    max: u64,
    left: u64,
}

impl Out {
    async fn send(&self, chunk: Bytes) -> Result<(), Stop> {
        let sent = self.tx.send(Ok(chunk)).await;
        sent.map_err(|_closed| Stop::Closed)
    }

    async fn write(&mut self, mut chunk: Bytes) -> Result<(), Stop> {
        let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let cut = len > self.left;
        if cut {
            chunk.truncate(usize::try_from(self.left).unwrap_or(usize::MAX));
        }
        self.left = self.left.saturating_sub(len);
        if !chunk.is_empty() {
            self.send(chunk).await?;
        }
        if cut {
            let notice = format!("\nerror: output truncated at {} bytes\n", self.max);
            self.send(notice.into()).await?;
            return Err(Stop::Truncated);
        }
        Ok(())
    }

    async fn line(&mut self, line: String) -> Result<(), Stop> {
        self.write(line.into()).await
    }
}

/// The body of `query`, and the task that fills it.
pub(crate) fn run(
    cfg: NodeLogQuery,
    query: Prepared,
    permit: OwnedSemaphorePermit,
    mut shutdown: watch::Receiver<bool>,
) -> (
    mpsc::Receiver<io::Result<Bytes>>,
    impl Future<Output = ()> + Send + 'static,
) {
    let (tx, rx) = mpsc::channel(CHANNEL_CHUNKS);
    let driver = async move {
        let _permit = permit;
        let mut out = Out {
            tx: tx.clone(),
            max: cfg.max_bytes,
            left: cfg.max_bytes,
        };
        let copy = async {
            match query {
                Prepared::Services(q) => copy_services(&cfg, &q, &mut out).await,
                Prepared::File(file) => copy_file(file, &mut out).await,
            }
        };
        // Ending `copy` early kills and reaps its `journalctl` (`kill_on_drop`).
        let copied = tokio::select! {
            copied = tokio::time::timeout(cfg.timeout, copy) => copied,
            _ = shutdown.changed() => return,
        };
        if copied.is_err() {
            let notice = format!("\nerror: output stopped after {:?}\n", cfg.timeout);
            // A client that is gone or no longer reads cannot be told.
            drop(tokio::time::timeout(NOTICE_TIMEOUT, tx.send(Ok(notice.into()))).await);
        }
    };
    (rx, driver)
}

async fn copy_services(cfg: &NodeLogQuery, q: &ServiceQuery, out: &mut Out) -> Result<(), Stop> {
    // A unit journald has never seen may log to a file instead.
    let units = journal_units(cfg).await;
    let (journal, files): (Vec<&str>, Vec<&str>) = q
        .services
        .iter()
        .map(String::as_str)
        .partition(|s| units.contains(&format!("{s}.service")));
    if !journal.is_empty() {
        copy_journal(cfg, &journal_args(&q.options, &journal), out).await?;
    }
    if files.is_empty() {
        return Ok(());
    }
    if q.options != Options::default() {
        return out
            .line(format!(
                "\noptions present and query resolved to log files for {files:?}\ntry without specifying options\n"
            ))
            .await;
    }
    for service in files {
        copy_service_file(cfg, service, out).await?;
    }
    Ok(())
}

/// Upstream `heuristicsCopyFileLogs`: the first of the usual names that is a file.
async fn copy_service_file(cfg: &NodeLogQuery, service: &str, out: &mut Out) -> Result<(), Stop> {
    for name in [
        service.to_owned(),
        format!("{service}.log"),
        format!("{service}/{service}.log"),
    ] {
        match open_file(&cfg.log_dir, name).await {
            Ok(file) => return copy_file(file, out).await,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::IsADirectory
                        | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => {
                return out
                    .line(format!("\nerror getting log for {service}: {e}\n"))
                    .await;
            }
        }
    }
    out.line(format!("\nlog not found for {service}\n")).await
}

async fn copy_file(mut file: File, out: &mut Out) -> Result<(), Stop> {
    loop {
        let read = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0; CHUNK];
            let n = file.read(&mut buf)?;
            buf.truncate(n);
            io::Result::Ok((file, buf))
        })
        .await
        .map_err(io::Error::other)
        .and_then(|r| r);
        match read {
            Ok((_, buf)) if buf.is_empty() => return Ok(()),
            Ok((f, buf)) => {
                file = f;
                out.write(buf.into()).await?;
            }
            Err(e) => return out.line(format!("\nerror reading log: {e}\n")).await,
        }
    }
}

/// Upstream `getLoggingCmd`, with times as unambiguous Unix seconds.
fn journal_args(options: &Options, services: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = ["--utc", "--no-pager", "--output=short-precise"]
        .map(str::to_owned)
        .into();
    if let Some(t) = options.since {
        args.push(format!("--since=@{}", t.max(0)));
    }
    if let Some(t) = options.until {
        args.push(format!("--until=@{}", t.max(0)));
    }
    if let Some(n) = options.tail_lines {
        args.extend(["--pager-end".to_owned(), format!("--lines={n}")]);
    }
    args.extend(services.iter().map(|s| format!("--unit={s}")));
    if let Some(p) = &options.pattern {
        args.push(format!("--grep={p}"));
    }
    if let Some(b) = options.boot {
        args.push(format!("--boot={b}"));
    }
    args
}

/// Start `journalctl`; its stdout and stderr share the returned pipe, as upstream.
fn spawn_journalctl(cfg: &NodeLogQuery, args: &[String]) -> io::Result<(Child, pipe::Receiver)> {
    let (tx, rx) = pipe::pipe()?;
    let stdout = tx.into_blocking_fd()?;
    let stderr = stdout.try_clone()?;
    // The command, and with it our write ends, is dropped here: the pipe ends with the child.
    let child = Command::new(&cfg.journalctl)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C.UTF-8")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .kill_on_drop(true)
        .spawn()?;
    Ok((child, rx))
}

/// Every unit in the journal, one per line; empty when there is no usable journal.
async fn journal_units(cfg: &NodeLogQuery) -> String {
    let args = ["--field=_SYSTEMD_UNIT".to_owned()];
    let Ok((mut child, mut pipe)) = spawn_journalctl(cfg, &args) else {
        return String::new();
    };
    let mut list = Vec::new();
    while list.len() < MAX_UNIT_LIST_BYTES {
        match pipe.read_buf(&mut list).await {
            Ok(0) => {
                return match child.wait().await {
                    Ok(status) if status.success() => String::from_utf8_lossy(&list).into_owned(),
                    _ => String::new(),
                };
            }
            Ok(_) => {}
            Err(_) => return String::new(),
        }
    }
    String::from_utf8_lossy(&list).into_owned()
}

async fn copy_journal(cfg: &NodeLogQuery, args: &[String], out: &mut Out) -> Result<(), Stop> {
    let Ok((mut child, mut pipe)) = spawn_journalctl(cfg, args) else {
        return out
            .line("\nerror: journal output not available\n".to_owned())
            .await;
    };
    let mut buf = BytesMut::new();
    loop {
        buf.reserve(CHUNK);
        let read = tokio::select! {
            read = pipe.read_buf(&mut buf) => read,
            // A pattern that matches nothing writes nothing: notice the client leaving.
            () = out.tx.closed() => return Err(Stop::Closed),
        };
        match read {
            // `journalctl` explains a failure on stderr, which the client has by now.
            Ok(0) => {
                drop(child.wait().await);
                return Ok(());
            }
            Ok(_) => out.write(buf.split().freeze()).await?,
            Err(e) => return out.line(format!("\nerror reading journal: {e}\n")).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(path: &str, query: &str) -> Result<Option<Wanted>, u16> {
        parse(path, &Query::parse(query).unwrap()).map_err(|r| r.status.as_u16())
    }

    fn args(query: &str) -> Vec<String> {
        match wanted("", query) {
            Ok(Some(Wanted::Services(services, options))) => {
                let services: Vec<&str> = services.iter().map(String::as_str).collect();
                journal_args(&options, &services).split_off(3)
            }
            other => panic!("{query}: {other:?}"),
        }
    }

    #[test]
    fn journal_arguments() {
        assert_eq!(args("query=kubelet"), ["--unit=kubelet"]);
        assert_eq!(
            args("query=kubelet&query=a@b.c&boot=-1&tailLines=3&pattern=x%20--file=/etc/shadow"),
            [
                "--pager-end",
                "--lines=3",
                "--unit=kubelet",
                "--unit=a@b.c",
                "--grep=x --file=/etc/shadow",
                "--boot=-1"
            ]
        );
        // The offset counts, and empty options are absent ones.
        assert_eq!(
            args(
                "query=-k&sinceTime=1970-01-01T01:00:00%2B01:00&untilTime=1970-01-01T00:01:00Z&boot=&pattern="
            ),
            ["--since=@0", "--until=@60", "--unit=-k"]
        );
    }

    #[test]
    fn files_and_no_query() {
        let file = |f: &str| Ok(Some(Wanted::File(f.to_owned())));
        assert_eq!(wanted("", ""), Ok(None));
        assert_eq!(wanted("", "unknown=1"), Ok(None));
        assert_eq!(wanted("foo.log", ""), file("foo.log"));
        assert_eq!(wanted("", "query=/foo.log"), file("foo.log"));
        assert_eq!(wanted("", "query=foo%5Cbar.log"), file("foo/bar.log"));
        assert_eq!(wanted("", "query=//etc/passwd"), file("etc/passwd"));
    }

    #[test]
    fn upstream_refusals() {
        for q in [
            "query",
            "query=",
            "query=%20%20",
            "query=kubelet&sinceTime=yesterday",
            "query=kubelet&untilTime=2026-01-01",
            "query=kubelet&tailLines=all",
            "query=kubelet&boot=x",
        ] {
            assert_eq!(wanted("", q), Err(400), "{q}");
        }
        let long = format!("query={}", "a".repeat(MAX_SERVICE_LEN + 1));
        let pattern = format!("query=a&pattern={}", "a".repeat(MAX_PATTERN_LEN + 1));
        for q in [
            "query=foo%3Brm",
            "query=foo%20bar",
            "query=*",
            "query=%24(id)",
            "query=foo%0A",
            &long,
            &pattern,
            "query=a&pattern=%00",
            "query=a&pattern=%5B",
            "query=a&pattern=(unclosed",
            "query=a&pattern=[z-a]",
            "query=a&query=b&query=c&query=d&query=e",
            "query=/a&query=/b",
            "query=/a&query=b",
            "query=/a&tailLines=1",
            "tailLines=1",
            "query=a&boot=1",
            "query=a&tailLines=-1",
            "query=a&tailLines=100001",
            "query=a&sinceTime=2026-01-02T00:00:00Z&untilTime=2026-01-01T00:00:00Z",
        ] {
            assert_eq!(wanted("", q), Err(406), "{q}");
        }
        assert_eq!(wanted("foo.log", "query=kubelet"), Err(406));
    }
}
