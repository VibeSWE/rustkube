//! `rustkube ctl pods|ps|logs|exec` — native runtime inspection over `rt.sock`.
//!
//! ```text
//! rustkube ctl pods [--runtime-socket PATH] [-o json] [-q]
//! rustkube ctl ps   [--runtime-socket PATH] [-a|--all] [--pod UID] [-o json] [-q]
//! rustkube ctl logs [--runtime-socket PATH] [--tail N] [-t|--timestamps] <CONTAINER-ID>
//! rustkube ctl exec [--runtime-socket PATH] [-i] [-t] <CONTAINER-ID> [--] <CMD> [ARG…]
//! ```
//!
//! The native `rustkube-rt` runtime deliberately exposes **no CRI gRPC facade**
//! (upstream `crictl` only works against the opt-in delegated `cri:<socket>`
//! backend), so these commands are the `crictl pods|ps|logs|exec` equivalent for a
//! node running the native runtime: they speak the rt API on its `SOCK_SEQPACKET`
//! socket (`--runtime-socket`, default [`DEFAULT_RUNTIME_SOCKET`]) through the very
//! same typed client the kubelet links ([`rustkube_rt::client::Client`]) — no
//! protocol code lives here.
//!
//! * `rustkube ctl pods` lists sandboxes (`{"ok":true,"items":[{"pod_uid","name",
//!   "namespace","ready",…}]}` with `-o json`).
//! * `rustkube ctl ps` lists running containers (`--all`: every state;
//!   `{"ok":true,"containers":[{"id","pod_uid","name","state":"CONTAINER_RUNNING",…}]}`).
//! * `rustkube ctl logs` replays the container's CRI log (rotated files oldest
//!   first, then the live file): `stdout` records go to stdout, `stderr` records to
//!   stderr; `--tail N` keeps the last `N` lines across both streams; `--timestamps`
//!   prefixes each line with its RFC 3339 nano timestamp.
//! * `rustkube ctl exec` runs a command in a running container and propagates its
//!   exit code **verbatim** (remote `exit 42` ⇒ exit `42`, nothing added to stderr);
//!   stdout and stderr stay separate.
//!
//! Container IDs may be given as a unique prefix. Exit codes: `0` success, `1`
//! runtime failure (socket unreachable, unknown container, I/O), `2` usage error;
//! `exec` exits with the remote command's code once it ran. `-o json` failures are
//! the one `{"ok":false,"error":{"kind","exit_code","message"}}` object on stdout.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use rustkube_rt::api::{ContainerState, ContainerStatus, ExitInfo, SandboxState, SandboxStatus};
use rustkube_rt::client::{Client, ExecSession};
use rustkube_rt::crilog::{self, StreamKind};
use rustkube_rt::ids::PodUid;

use crate::json::{self, Obj};
use crate::snapshot::Spec;
use crate::{help, usage_or_json, wants_json};

/// Default `rustkube-rt` API socket.
pub const DEFAULT_RUNTIME_SOCKET: &str = "/run/rustkube/rt.sock";

/// Exit code of a runtime failure (unreachable socket, unknown container, I/O).
pub const EXIT_RUNTIME: u8 = 1;

/// The native inspection subcommands.
pub const SUBCOMMANDS: [&str; 4] = ["pods", "ps", "logs", "exec"];

/// How long `exec` keeps draining output after the process exited (a background
/// child may hold the pipes open forever).
const EXIT_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// `ctl pods --help`.
pub const PODS_USAGE: &str = "\
usage: rustkube ctl pods [--runtime-socket PATH] [-o text|json] [-q]

List the pod sandboxes of the native rustkube-rt runtime (no CRI facade).

  --runtime-socket PATH   rustkube-rt API socket (default /run/rustkube/rt.sock)
  -o, --output text|json  output format (default text)
  -q, --quiet             print pod UIDs only
";

/// `ctl ps --help`.
pub const PS_USAGE: &str = "\
usage: rustkube ctl ps [--runtime-socket PATH] [-a|--all] [--pod UID] [-o text|json] [-q]

List the containers of the native rustkube-rt runtime (running only unless --all).

  --runtime-socket PATH   rustkube-rt API socket (default /run/rustkube/rt.sock)
  -a, --all               include created and exited containers
  -p, --pod UID           only containers of this pod UID
  -o, --output text|json  output format (default text)
  -q, --quiet             print container IDs only
";

/// `ctl logs --help`.
pub const LOGS_USAGE: &str = "\
usage: rustkube ctl logs [--runtime-socket PATH] [--tail N] [-t|--timestamps] <CONTAINER-ID>

Print a native rustkube-rt container's CRI log: stdout records on stdout, stderr
records on stderr (rotated files first).

  --runtime-socket PATH   rustkube-rt API socket (default /run/rustkube/rt.sock)
  --tail N                only the last N lines across both streams (--tail=-1: all)
  -t, --timestamps        prefix each line with its RFC 3339 timestamp
";

/// `ctl exec --help`.
pub const EXEC_USAGE: &str = "\
usage: rustkube ctl exec [--runtime-socket PATH] [-i] [-t] <CONTAINER-ID> [--] <CMD> [ARG...]

Run a command in a running native rustkube-rt container; its exit code is
propagated verbatim and stdout/stderr stay separate.

  --runtime-socket PATH   rustkube-rt API socket (default /run/rustkube/rt.sock)
  -i, --stdin             forward this process' stdin
  -t, --tty               allocate a pseudo-terminal
";

const COMMON: Spec = &[
    (
        "--runtime-socket",
        &["--socket", "--runtime-endpoint", "-r"],
        true,
    ),
    ("--help", &["-h"], false),
];
const PODS: Spec = &[("--output", &["-o"], true), ("--quiet", &["-q"], false)];
const PS: Spec = &[
    ("--output", &["-o"], true),
    ("--quiet", &["-q"], false),
    ("--all", &["-a"], false),
    ("--pod", &["-p"], true),
];
const LOGS: Spec = &[("--tail", &[], true), ("--timestamps", &["-t"], false)];
const EXEC: Spec = &[("--stdin", &["-i"], false), ("--tty", &["-t"], false)];

/// `true` for `pods`, `ps`, `logs` and `exec`.
#[must_use]
pub fn is_subcommand(s: &str) -> bool {
    SUBCOMMANDS.contains(&s)
}

#[derive(Debug, Default)]
struct Parsed {
    vals: BTreeMap<&'static str, String>,
    pos: Vec<String>,
}

impl Parsed {
    fn get(&self, k: &str) -> Option<&str> {
        self.vals.get(k).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.vals.contains_key(k)
    }
}

fn lookup(spec: Spec, flag: &str) -> Option<(&'static str, bool)> {
    spec.iter()
        .chain(COMMON.iter())
        .find(|(c, aliases, _)| *c == flag || aliases.contains(&flag))
        .map(|&(c, _, v)| (c, v))
}

fn set(p: &mut Parsed, canon: &'static str, val: String) -> Result<(), String> {
    if p.vals.insert(canon, val).is_some() {
        return Err(format!("`{canon}` given twice"));
    }
    Ok(())
}

/// `-it` ⇒ `-i -t` when every letter is a known value-less short flag.
fn expand_shorts(spec: Spec, a: &str) -> Option<Vec<&'static str>> {
    let letters = a.strip_prefix('-')?;
    if letters.len() < 2 || letters.starts_with('-') {
        return None;
    }
    letters
        .chars()
        .map(|c| match lookup(spec, &format!("-{c}")) {
            Some((canon, false)) => Some(canon),
            _ => None,
        })
        .collect()
}

/// Parses flags and positionals. With `cmd_tail` (exec), everything after the first
/// positional (the container ID) is the command, an optional leading `--` dropped.
fn parse(args: &[String], spec: Spec, cmd_tail: bool) -> Result<Parsed, String> {
    let mut p = Parsed::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            p.pos.extend(it.cloned());
            break;
        }
        if !a.starts_with('-') || a == "-" {
            p.pos.push(a.clone());
            if cmd_tail {
                let rest: Vec<String> = it.cloned().collect();
                match rest.split_first() {
                    Some((dd, tail)) if dd == "--" => p.pos.extend_from_slice(tail),
                    _ => p.pos.extend(rest),
                }
                break;
            }
            continue;
        }
        if let Some(flags) = expand_shorts(spec, a) {
            for f in flags {
                set(&mut p, f, String::new())?;
            }
            continue;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (a.as_str(), None),
        };
        let (canon, takes) = lookup(spec, flag).ok_or_else(|| format!("unknown flag `{flag}`"))?;
        let val = match (takes, inline) {
            (true, Some(v)) => v,
            (true, None) => match it.next() {
                Some(v) if v.starts_with('-') && v != "-" => {
                    return Err(format!(
                        "`{flag}` needs a value (got the option `{v}`; use `{flag}={v}` if meant literally)"
                    ));
                }
                Some(v) => v.clone(),
                None => return Err(format!("`{flag}` needs a value")),
            },
            (false, None) => String::new(),
            (false, Some(_)) => return Err(format!("`{flag}` takes no value")),
        };
        set(&mut p, canon, val)?;
    }
    Ok(p)
}

enum Failure {
    Usage(String),
    Runtime { kind: &'static str, msg: String },
}

#[cold]
#[inline(never)]
fn rt_failure(what: &str, e: &io::Error) -> Failure {
    let kind = if e.kind() == io::ErrorKind::NotFound {
        "not_found"
    } else {
        "runtime"
    };
    Failure::Runtime {
        kind,
        msg: format!("{what}: {e}"),
    }
}

/// Runs `ctl <sub> <args>` for a native inspection subcommand ([`is_subcommand`]).
pub fn run(sub: &str, args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (spec, text, cmd_tail): (Spec, &str, bool) = match sub {
        "pods" => (PODS, PODS_USAGE, false),
        "ps" => (PS, PS_USAGE, false),
        "logs" => (LOGS, LOGS_USAGE, false),
        "exec" => (EXEC, EXEC_USAGE, true),
        _ => {
            return usage_or_json(
                out,
                err,
                false,
                "ctl",
                "unknown `ctl` command",
                crate::USAGE,
            );
        }
    };
    // `exec` prints no JSON, and its command may legitimately contain `-o json`.
    let as_json = sub != "exec" && wants_json(args);
    let command = format!("ctl {sub}");
    let p = match parse(args, spec, cmd_tail) {
        Ok(p) if p.has("--help") => return help(out, text),
        Ok(p) => p,
        Err(msg) => {
            return usage_or_json(
                out,
                err,
                as_json,
                &command,
                &format!("{command}: {msg}"),
                text,
            );
        }
    };
    let json_out = match p.get("--output") {
        None | Some("text" | "table") => false,
        Some("json") => true,
        Some(o) => {
            let msg = format!("{command}: unknown output format `{o}` (text|json)");
            return usage_or_json(out, err, as_json, &command, &msg, text);
        }
    };
    let result = match sub {
        "pods" => cmd_pods(&p, json_out, out),
        "ps" => cmd_ps(&p, json_out, out),
        "logs" => cmd_logs(&p, out, err),
        _ => cmd_exec(&p, out, err),
    };
    match result {
        Ok(code) => code,
        Err(Failure::Usage(msg)) => usage_or_json(
            out,
            err,
            json_out,
            &command,
            &format!("{command}: {msg}"),
            text,
        ),
        Err(Failure::Runtime { kind, msg }) => {
            print_failure(out, err, json_out, &command, kind, &msg);
            EXIT_RUNTIME
        }
    }
}

fn print_failure(
    out: &mut dyn Write,
    err: &mut dyn Write,
    json: bool,
    command: &str,
    kind: &str,
    msg: &str,
) {
    if json {
        let body = Obj::new()
            .str("kind", kind)
            .num("exit_code", u64::from(EXIT_RUNTIME))
            .str("message", msg)
            .finish();
        let o = Obj::new()
            .bool("ok", false)
            .str("command", command)
            .raw("error", &body)
            .finish();
        drop(writeln!(out, "{o}"));
    } else {
        drop(writeln!(err, "rustkube: {command}: {msg}"));
    }
}

fn socket_path(p: &Parsed) -> PathBuf {
    let raw = p.get("--runtime-socket").unwrap_or(DEFAULT_RUNTIME_SOCKET);
    PathBuf::from(raw.strip_prefix("unix://").unwrap_or(raw))
}

fn connect(p: &Parsed) -> Result<Client, Failure> {
    let path = socket_path(p);
    Client::connect(&path).map_err(|e| Failure::Runtime {
        kind: "unavailable",
        msg: format!("connect to rustkube-rt at {}: {e}", path.display()),
    })
}

fn io_failure(e: &io::Error) -> Failure {
    rt_failure("write output", e)
}

/// RFC 3339 UTC with 9 fractional digits.
fn rfc3339(ns: u64) -> String {
    let mut b = Vec::with_capacity(30);
    crilog::push_rfc3339_nanos(&mut b, UNIX_EPOCH + Duration::from_nanos(ns));
    String::from_utf8(b).unwrap_or_default()
}

/// RFC 3339 UTC to the second (table cells).
fn rfc3339_secs(ns: u64) -> String {
    let full = rfc3339(ns);
    match full.get(..19) {
        Some(s) => format!("{s}Z"),
        None => full,
    }
}

fn sandbox_state(s: SandboxState) -> &'static str {
    match s {
        SandboxState::Ready => "SANDBOX_READY",
        SandboxState::NotReady => "SANDBOX_NOTREADY",
    }
}

fn container_state(s: ContainerState) -> &'static str {
    match s {
        ContainerState::Created => "CONTAINER_CREATED",
        ContainerState::Running => "CONTAINER_RUNNING",
        ContainerState::Exited => "CONTAINER_EXITED",
    }
}

fn sandbox_json(s: &SandboxStatus) -> String {
    let uid = s.spec.pod_uid.as_str();
    Obj::new()
        .str("id", uid)
        .str("pod_uid", uid)
        .str("name", &s.spec.name)
        .str("namespace", &s.spec.namespace)
        .str("hostname", &s.spec.hostname)
        .str("state", sandbox_state(s.state))
        .bool("ready", s.state == SandboxState::Ready)
        .num("created_ns", s.created_ns)
        .str("created_at", &rfc3339(s.created_ns))
        .finish()
}

fn exit_json(e: &ExitInfo) -> String {
    Obj::new()
        .int("code", i64::from(e.code))
        .int("signal", i64::from(e.signal))
        .str("reason", e.reason.as_str())
        .str("via", e.via.as_str())
        .num("oom_kills", e.oom_kills)
        .num("finished_ns", e.finished_ns)
        .finish()
}

fn container_json(c: &ContainerStatus) -> String {
    let drained = match c.logs_drained {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };
    Obj::new()
        .str("id", c.id.as_str())
        .str("pod_uid", c.pod_uid.as_str())
        .str("name", &c.name)
        .str("state", container_state(c.state))
        .int("pid", i64::from(c.pid))
        .num("created_ns", c.created_ns)
        .str("created_at", &rfc3339(c.created_ns))
        .num("started_ns", c.started_ns)
        .raw(
            "exit",
            &c.exit.as_ref().map_or_else(|| "null".to_owned(), exit_json),
        )
        .str("log_path", &c.log_path)
        .bool("log_incomplete", c.log_incomplete)
        .raw("logs_drained", drained)
        .finish()
}

/// Left-aligned columns, three spaces apart, trailing blanks trimmed.
fn table(out: &mut dyn Write, header: &[&str], rows: &[Vec<String>]) -> io::Result<()> {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for r in rows {
        for (w, c) in widths.iter_mut().zip(r) {
            *w = (*w).max(c.len());
        }
    }
    let line = |cells: Vec<&str>| -> String {
        let padded: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, &w)| format!("{c:<w$}"))
            .collect();
        padded.join("   ").trim_end().to_owned()
    };
    writeln!(out, "{}", line(header.to_vec()))?;
    for r in rows {
        writeln!(out, "{}", line(r.iter().map(String::as_str).collect()))?;
    }
    Ok(())
}

fn cmd_pods(p: &Parsed, as_json: bool, out: &mut dyn Write) -> Result<u8, Failure> {
    let mut c = connect(p)?;
    let mut list = c
        .list_sandboxes()
        .map_err(|e| rt_failure("list sandboxes", &e))?;
    list.sort_by(|a, b| b.created_ns.cmp(&a.created_ns));
    let printed = if as_json {
        let o = Obj::new()
            .bool("ok", true)
            .str("command", "ctl pods")
            .raw("items", &json::array(list.iter().map(sandbox_json)))
            .finish();
        writeln!(out, "{o}")
    } else if p.has("--quiet") {
        list.iter()
            .try_for_each(|s| writeln!(out, "{}", s.spec.pod_uid))
    } else {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|s| {
                vec![
                    s.spec.pod_uid.as_str().to_owned(),
                    rfc3339_secs(s.created_ns),
                    sandbox_state(s.state).to_owned(),
                    s.spec.name.clone(),
                    s.spec.namespace.clone(),
                ]
            })
            .collect();
        table(
            out,
            &["POD UID", "CREATED", "STATE", "NAME", "NAMESPACE"],
            &rows,
        )
    };
    printed.map_err(|e| io_failure(&e))?;
    Ok(0)
}

fn cmd_ps(p: &Parsed, as_json: bool, out: &mut dyn Write) -> Result<u8, Failure> {
    let pod = match p.get("--pod") {
        None => None,
        Some(s) => {
            Some(PodUid::new(s).ok_or_else(|| Failure::Usage(format!("invalid pod UID `{s}`")))?)
        }
    };
    let mut c = connect(p)?;
    let mut list = c
        .list_containers(pod)
        .map_err(|e| rt_failure("list containers", &e))?;
    if !p.has("--all") {
        list.retain(|s| s.state == ContainerState::Running);
    }
    list.sort_by(|a, b| b.created_ns.cmp(&a.created_ns));
    let printed = if as_json {
        let o = Obj::new()
            .bool("ok", true)
            .str("command", "ctl ps")
            .raw("containers", &json::array(list.iter().map(container_json)))
            .finish();
        writeln!(out, "{o}")
    } else if p.has("--quiet") {
        list.iter()
            .try_for_each(|s| writeln!(out, "{}", s.id.as_str()))
    } else {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|s| {
                vec![
                    s.id.as_str().to_owned(),
                    rfc3339_secs(s.created_ns),
                    container_state(s.state).to_owned(),
                    s.name.clone(),
                    s.pod_uid.as_str().to_owned(),
                    s.pid.to_string(),
                    s.exit.map_or_else(String::new, |e| e.code.to_string()),
                ]
            })
            .collect();
        table(
            out,
            &[
                "CONTAINER",
                "CREATED",
                "STATE",
                "NAME",
                "POD UID",
                "PID",
                "EXIT",
            ],
            &rows,
        )
    };
    printed.map_err(|e| io_failure(&e))?;
    Ok(0)
}

/// The container named by `arg`: an exact ID, else a unique ID prefix.
fn resolve(c: &mut Client, arg: &str) -> Result<ContainerStatus, Failure> {
    let mut list = c
        .list_containers(None)
        .map_err(|e| rt_failure("list containers", &e))?;
    if let Some(i) = list.iter().position(|s| s.id.as_str() == arg) {
        return Ok(list.swap_remove(i));
    }
    let mut hits = list.into_iter().filter(|s| s.id.as_str().starts_with(arg));
    match (hits.next(), hits.next()) {
        (Some(one), None) => Ok(one),
        (None, _) => Err(Failure::Runtime {
            kind: "not_found",
            msg: format!("container `{arg}` not found"),
        }),
        (Some(_), Some(_)) => Err(Failure::Runtime {
            kind: "runtime",
            msg: format!("container ID prefix `{arg}` is ambiguous"),
        }),
    }
}

fn one_container_arg(p: &Parsed) -> Result<&str, Failure> {
    match p.pos.as_slice() {
        [one] if !one.is_empty() => Ok(one.as_str()),
        [] => Err(Failure::Usage("missing <CONTAINER-ID>".to_owned())),
        _ => Err(Failure::Usage(
            "expected exactly one <CONTAINER-ID>".to_owned(),
        )),
    }
}

fn cmd_logs(p: &Parsed, out: &mut dyn Write, err: &mut dyn Write) -> Result<u8, Failure> {
    let tail = match p.get("--tail") {
        None | Some("-1" | "all") => None,
        Some(v) => Some(
            v.parse::<usize>()
                .map_err(|e| Failure::Usage(format!("invalid --tail `{v}`: {e}")))?,
        ),
    };
    let arg = one_container_arg(p)?;
    let mut c = connect(p)?;
    let st = resolve(&mut c, arg)?;
    if st.log_path.is_empty() {
        return Err(Failure::Runtime {
            kind: "not_found",
            msg: format!("container `{}` has no CRI log path", st.id.as_str()),
        });
    }
    let opts = LogOpts {
        tail,
        timestamps: p.has("--timestamps"),
    };
    write_logs(Path::new(&st.log_path), opts, out, err)
        .map_err(|e| rt_failure(&format!("read log {}", st.log_path), &e))?;
    Ok(0)
}

/// `ctl logs` output options.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogOpts {
    /// Keep only the last `N` lines across both streams.
    pub tail: Option<usize>,
    /// Prefix each line with its RFC 3339 timestamp.
    pub timestamps: bool,
}

/// One reassembled log line (`P` fragments joined up to their `F` record).
#[derive(Debug)]
struct LogLine {
    stream: StreamKind,
    ts: Vec<u8>,
    content: Vec<u8>,
    complete: bool,
}

fn emit(line: &LogLine, ts: bool, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let w: &mut dyn Write = match line.stream {
        StreamKind::Stdout => out,
        StreamKind::Stderr => err,
    };
    if ts {
        w.write_all(&line.ts)?;
        w.write_all(b" ")?;
    }
    w.write_all(&line.content)?;
    if line.complete {
        w.write_all(b"\n")?;
    }
    Ok(())
}

/// Replays the CRI log at `live` (rotated siblings oldest first, then `live`):
/// `stdout` lines to `out`, `stderr` lines to `err`. Missing files are empty;
/// malformed records are skipped.
///
/// # Errors
/// Reading a log file or writing the output failed.
pub fn write_logs(
    live: &Path,
    opts: LogOpts,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<()> {
    let mut files = match crilog::rotated_files(live) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    files.push(live.to_path_buf());
    let mut ring: VecDeque<LogLine> = VecDeque::new();
    let mut sink = |line: LogLine| -> io::Result<()> {
        match opts.tail {
            None => emit(&line, opts.timestamps, out, err),
            Some(0) => Ok(()),
            Some(n) => {
                if ring.len() == n {
                    drop(ring.pop_front());
                }
                ring.push_back(line);
                Ok(())
            }
        }
    };
    let mut pending: [Option<LogLine>; 2] = [None, None];
    for f in &files {
        let file = match File::open(f) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        read_records(BufReader::new(file), &mut pending, &mut sink)?;
    }
    for line in pending.into_iter().flatten() {
        sink(line)?;
    }
    drop(sink);
    for line in &ring {
        emit(line, opts.timestamps, out, err)?;
    }
    out.flush()?;
    err.flush()
}

fn read_records(
    mut r: impl BufRead,
    pending: &mut [Option<LogLine>; 2],
    sink: &mut dyn FnMut(LogLine) -> io::Result<()>,
) -> io::Result<()> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf)? == 0 {
            return Ok(());
        }
        let rec = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let Some((stream, full, content)) = crilog::parse_cri_line(rec) else {
            continue;
        };
        let slot = match stream {
            StreamKind::Stdout => pending.get_mut(0),
            StreamKind::Stderr => pending.get_mut(1),
        };
        let Some(slot) = slot else { continue };
        let line = slot.get_or_insert_with(|| LogLine {
            stream,
            ts: rec.get(..30).unwrap_or_default().to_vec(),
            content: Vec::new(),
            complete: false,
        });
        line.content.extend_from_slice(content);
        if !full {
            continue;
        }
        if let Some(mut done) = slot.take() {
            done.complete = true;
            sink(done)?;
        }
    }
}

fn cmd_exec(p: &Parsed, out: &mut dyn Write, err: &mut dyn Write) -> Result<u8, Failure> {
    let Some((arg, argv)) = p.pos.split_first() else {
        return Err(Failure::Usage("missing <CONTAINER-ID>".to_owned()));
    };
    if argv.is_empty() {
        return Err(Failure::Usage("missing <CMD>".to_owned()));
    }
    let mut c = connect(p)?;
    let st = resolve(&mut c, arg)?;
    if st.state != ContainerState::Running {
        return Err(Failure::Runtime {
            kind: "runtime",
            msg: format!(
                "container `{}` is not running ({})",
                st.id.as_str(),
                container_state(st.state)
            ),
        });
    }
    let tty = p.has("--tty");
    let mut session = c
        .exec(st.id, argv.to_vec(), tty)
        .map_err(|e| rt_failure(&format!("exec in `{}`", st.id.as_str()), &e))?;
    if let Err(e) = pump_exec(&mut session, p.has("--stdin"), tty, out, err) {
        // Never leave the command running behind a failed client.
        drop(rustix::process::pidfd_send_signal(
            &session.pidfd,
            rustix::process::Signal::KILL,
        ));
        return Err(rt_failure("exec streams", &e));
    }
    match wait_exit(&session) {
        Some(code) => Ok(u8::try_from(code).unwrap_or(EXIT_RUNTIME)),
        None => Err(Failure::Runtime {
            kind: "runtime",
            msg: "the command exited but the kernel published no exit status \
                  (PIDFD_INFO_EXIT needs Linux >= 6.15)"
                .to_owned(),
        }),
    }
}

/// Blocks until the exec'd process exits: its Kubernetes exit code, or `None` when
/// the kernel publishes no exit status.
fn wait_exit(s: &ExecSession) -> Option<i32> {
    loop {
        if let Some(code) = s.wait(Duration::from_secs(1)) {
            return Some(code);
        }
        if rustkube_rt::util::wait_readable(&s.pidfd, Duration::ZERO) {
            return s.wait(Duration::ZERO);
        }
    }
}

fn spawn_reader(kind: StreamKind, fd: OwnedFd, tx: mpsc::SyncSender<(StreamKind, Vec<u8>)>) {
    drop(std::thread::spawn(move || {
        let mut f = File::from(fd);
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match f.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    let chunk = buf.get(..n).unwrap_or_default().to_vec();
                    if tx.send((kind, chunk)).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // EIO on a pty master once the slave side closed: end of output.
                Err(_) => return,
            }
        }
    }));
}

/// Copies the session's output to `out` / `err` until both streams hit EOF (or
/// [`EXIT_DRAIN_GRACE`] after the process exited); forwards stdin when asked.
fn pump_exec(
    session: &mut ExecSession,
    forward_stdin: bool,
    tty: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<()> {
    let missing = || io::Error::new(io::ErrorKind::InvalidData, "rt sent too few exec fds");
    let mut stdio = std::mem::take(&mut session.stdio).into_iter();
    let (stdin_w, readers) = if tty {
        let master = stdio.next().ok_or_else(missing)?;
        let input = if forward_stdin {
            Some(master.try_clone()?)
        } else {
            None
        };
        (input, vec![(StreamKind::Stdout, master)])
    } else {
        let stdin_w = stdio.next().ok_or_else(missing)?;
        let o = stdio.next().ok_or_else(missing)?;
        let e = stdio.next().ok_or_else(missing)?;
        (
            Some(stdin_w),
            vec![(StreamKind::Stdout, o), (StreamKind::Stderr, e)],
        )
    };
    match stdin_w {
        Some(w) if forward_stdin => {
            drop(std::thread::spawn(move || {
                let mut f = File::from(w);
                drop(io::copy(&mut io::stdin().lock(), &mut f));
            }));
        }
        // Not forwarded: closing our end is EOF for the command.
        other => drop(other),
    }
    let (tx, rx) = mpsc::sync_channel::<(StreamKind, Vec<u8>)>(16);
    for (kind, fd) in readers {
        spawn_reader(kind, fd, tx.clone());
    }
    drop(tx);
    let mut grace: Option<Instant> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok((kind, chunk)) => {
                let w: &mut dyn Write = match kind {
                    StreamKind::Stdout => &mut *out,
                    StreamKind::Stderr => &mut *err,
                };
                w.write_all(&chunk)?;
                w.flush()?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => match grace {
                Some(deadline) if Instant::now() >= deadline => return Ok(()),
                Some(_) => {}
                None => {
                    if rustkube_rt::util::wait_readable(&session.pidfd, Duration::ZERO) {
                        grace = Some(Instant::now() + EXIT_DRAIN_GRACE);
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn exec_parse_splits_command_after_container_id() {
        let p = parse(
            &v(&["--runtime-socket", "/s", "cid", "--", "sh", "-c", "exit 3"]),
            EXEC,
            true,
        )
        .expect("parse");
        assert_eq!(p.get("--runtime-socket"), Some("/s"));
        assert_eq!(p.pos, v(&["cid", "sh", "-c", "exit 3"]));
        let p = parse(&v(&["-it", "cid", "ls", "-la"]), EXEC, true).expect("parse");
        assert!(p.has("--stdin") && p.has("--tty"));
        assert_eq!(p.pos, v(&["cid", "ls", "-la"]));
    }

    #[test]
    fn parse_rejects_unknown_and_swallowed_options() {
        assert!(parse(&v(&["--bogus"]), PODS, false).is_err());
        assert!(parse(&v(&["--runtime-socket", "--all"]), PS, false).is_err());
        assert!(parse(&v(&["-a", "--all"]), PS, false).is_err());
        let p = parse(&v(&["--tail=-1", "-t", "c"]), LOGS, false).expect("parse");
        assert_eq!(p.get("--tail"), Some("-1"));
        assert!(p.has("--timestamps"));
    }

    #[test]
    fn partial_records_join_and_tail_counts_both_streams() {
        let log = b"2026-12-06T00:00:01.000000001Z stdout P par\n\
2026-12-06T00:00:02.000000002Z stderr F e1\n\
2026-12-06T00:00:03.000000003Z stdout F tial\n\
garbage line\n\
2026-12-06T00:00:04.000000004Z stdout F o2\n";
        let mut lines = Vec::new();
        let mut pending: [Option<LogLine>; 2] = [None, None];
        read_records(
            &log[..],
            &mut pending,
            &mut |l: LogLine| -> io::Result<()> {
                lines.push(l);
                Ok(())
            },
        )
        .expect("records");
        let got: Vec<(&[u8], &[u8])> = lines
            .iter()
            .map(|l| (l.content.as_slice(), l.ts.get(..19).unwrap_or_default()))
            .collect();
        assert_eq!(
            got,
            vec![
                (&b"e1"[..], &b"2026-12-06T00:00:02"[..]),
                (&b"partial"[..], &b"2026-12-06T00:00:01"[..]),
                (&b"o2"[..], &b"2026-12-06T00:00:04"[..]),
            ]
        );
        assert!(pending.iter().all(Option::is_none));
    }
}
