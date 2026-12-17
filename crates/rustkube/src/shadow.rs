//! `rustkube controller-manager --shadow-read-only`: the RustKube
//! Deployment / ReplicaSet / EndpointSlice controllers shadowing a live
//! cluster (e.g. K3s) whose own controller manager owns the writes; see
//! [`rk_controller_manager::shadow`] for the zero-write invariant and the
//! evaluation model.
//!
//! **Exit codes:** `0` zero semantic diffs, `1` diverged, `2` usage error,
//! `3` incomplete or failed run (informers could not sync, a controller
//! errored, a mutating request had to be refused, unreadable kubeconfig),
//! `4` refused: the RBAC preflight found that the identity is NOT
//! read-only (`--rbac-preflight=required`, the default), so no controller
//! was started.
//!
//! **Output:** a human summary by default; `-o json` prints exactly one JSON
//! object (the report, or `{"ok":false,…}` on refusal / error) on stdout.
//! `--report FILE` always receives the same JSON object: written to a fresh
//! `0600` temporary file created exclusively (`O_CREAT | O_EXCL |
//! O_NOFOLLOW`, unpredictable name) in the same directory, synced, then
//! renamed over `FILE`; a symbolic link at `FILE` is refused, never
//! followed, so a shared directory can not be used to truncate another
//! file.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_controller_manager::shadow::{
    RbacPreflight, ShadowConfig, ShadowController, ShadowReport, Verdict, preflight_read_only,
    run_shadow,
};

use crate::json;

/// Exit code: the run could not capture every intent, or failed.
pub const EXIT_INCOMPLETE: u8 = 3;
/// Exit code: the identity is not read-only.
pub const EXIT_REFUSED: u8 = 4;

/// `rustkube controller-manager --help`.
pub const USAGE: &str = "\
usage: rustkube controller-manager --shadow-read-only (--kubeconfig FILE [--context NAME] | --in-cluster)
                                   [--settle DUR] [--measure DUR] [--sync-timeout DUR]
                                   [--namespace NS] [--controllers LIST] [--workers N]
                                   [--max-endpoints-per-slice N] [--rbac-preflight MODE]
                                   [--report FILE] [-o json]

Runs the RustKube Deployment, ReplicaSet and EndpointSlice controllers against a
live cluster in dry-run SHADOW mode and diffs what they would write against what
the cluster's own controller manager wrote. Nothing is ever written: every
POST/PUT/PATCH/DELETE is refused client-side before dispatch, even when the token
could write. Use the read-only identity from
tools/dogfood-controllers-shadow-k3s/rbac-readonly.yaml.

  --shadow-read-only         required (the only mode of this command)
  --kubeconfig FILE          kubeconfig of the read-only identity (required unless --in-cluster)
  --context NAME             kubeconfig context
  --in-cluster               use the in-cluster ServiceAccount
  --settle DUR               warm-up window, writes discarded (default 30s; 0 skips)
  --measure DUR              measured window (default 20s)
  --sync-timeout DUR         informer sync bound per phase (default 60s)
  --namespace NS             shadow one namespace only
  --controllers LIST         subset of deployment,replicaset,endpointslice (default all)
  --workers N                workers per controller (default 2)
  --max-endpoints-per-slice N   match the cluster's setting (default 100)
  --rbac-preflight MODE      required (default: refuse unless read-only), warn, off (no POSTs at all)
  --report FILE              also write the JSON object to FILE
  -o json                    print the JSON object instead of the summary

DUR: 500ms, 30s, 2m, 1h or bare seconds.
exit codes: 0 zero-diff, 1 diverged, 2 usage, 3 incomplete/error, 4 identity not read-only
";

/// `--rbac-preflight` mode.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Preflight {
    /// Verify; refuse to run unless the identity is read-only.
    Required,
    /// Verify and report, but run anyway (the client gate still holds).
    Warn,
    /// No access / rules reviews (zero non-GET requests).
    Off,
}

/// Parsed command line.
#[derive(Clone, Debug)]
pub struct ShadowArgs {
    /// `--kubeconfig`.
    pub kubeconfig: Option<PathBuf>,
    /// `--context`.
    pub context: Option<String>,
    /// `--in-cluster`.
    pub in_cluster: bool,
    /// `--report`.
    pub report: Option<PathBuf>,
    /// `-o json`.
    pub json: bool,
    /// `--rbac-preflight`.
    pub preflight: Preflight,
    /// Shadow configuration.
    pub config: ShadowConfig,
}

/// `500ms`, `30s`, `2m`, `1h` or bare seconds.
///
/// # Errors
///
/// Not a duration.
pub fn parse_duration(flag: &str, v: &str) -> Result<Duration, String> {
    let bad = || format!("{flag}: expected a duration like 30s, got {v:?}");
    if let Some(ms) = v.strip_suffix("ms") {
        return ms
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|_e| bad());
    }
    let (num, mult) = if let Some(n) = v.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = v.strip_suffix('m') {
        (n, 60)
    } else {
        (v.strip_suffix('s').unwrap_or(v), 1)
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .map(Duration::from_secs)
        .ok_or_else(bad)
}

fn parse_count(flag: &str, v: &str) -> Result<usize, String> {
    v.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{flag}: expected a positive integer, got {v:?}"))
}

fn parse_controllers(v: &str) -> Result<Vec<ShadowController>, String> {
    let mut out = Vec::new();
    for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let item = item.strip_suffix("-controller").unwrap_or(item);
        let c = ShadowController::ALL
            .into_iter()
            .find(|c| c.as_str() == item)
            .ok_or_else(|| {
                format!("--controllers: unknown controller {item:?} (deployment, replicaset, endpointslice)")
            })?;
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if out.is_empty() {
        return Err("--controllers: empty list".to_owned());
    }
    Ok(out)
}

/// Flags that take a value.
const VALUE_FLAGS: [&str; 12] = [
    "--kubeconfig",
    "--context",
    "--settle",
    "--measure",
    "--sync-timeout",
    "--namespace",
    "--controllers",
    "--workers",
    "--max-endpoints-per-slice",
    "--rbac-preflight",
    "--report",
    "-o",
];

/// Splits argv into `(flag, value)` pairs; a value never starts with `-`
/// unless written as `--flag=-value`.
fn pairs(args: &[String]) -> Result<Vec<(String, Option<String>)>, String> {
    let mut out = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with('-') => (f.to_owned(), Some(v.to_owned())),
            _ => (a.clone(), None),
        };
        if !flag.starts_with('-') {
            return Err(format!("unexpected argument {a:?}"));
        }
        let wants = VALUE_FLAGS.contains(&flag.as_str()) || flag == "--output";
        let value = match (inline, wants) {
            (Some(_), false) if flag != "--shadow-read-only" && flag != "--in-cluster" => {
                return Err(format!("{flag} does not take a value"));
            }
            (Some(v), _) => Some(v),
            (None, true) => match it.peek() {
                Some(v) if !v.starts_with('-') => it.next().cloned(),
                _ => return Err(format!("{flag} requires a value")),
            },
            (None, false) => None,
        };
        out.push((flag, value));
    }
    Ok(out)
}

fn flag_bool(flag: &str, v: Option<&str>) -> Result<bool, String> {
    match v {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(format!("{flag}: expected true|false, got {other:?}")),
    }
}

fn parse_preflight(v: &str) -> Result<Preflight, String> {
    match v {
        "required" => Ok(Preflight::Required),
        "warn" => Ok(Preflight::Warn),
        "off" => Ok(Preflight::Off),
        _ => Err(format!(
            "--rbac-preflight: expected required|warn|off, got {v:?}"
        )),
    }
}

/// Applies a [`ShadowConfig`] flag; `Ok(false)` when `flag` is not one.
fn config_flag(c: &mut ShadowConfig, flag: &str, v: &str) -> Result<bool, String> {
    match flag {
        "--settle" => c.settle = parse_duration(flag, v)?,
        "--measure" => c.measure = parse_duration(flag, v)?,
        "--sync-timeout" => c.sync_timeout = parse_duration(flag, v)?,
        "--namespace" => c.namespace = Some(v.to_owned()).filter(|s| !s.is_empty()),
        "--controllers" => c.controllers = parse_controllers(v)?,
        "--workers" => c.workers = parse_count(flag, v)?,
        "--max-endpoints-per-slice" => c.max_endpoints_per_slice = parse_count(flag, v)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// Parses `rustkube controller-manager …` arguments (`Ok(None)` = help).
///
/// # Errors
///
/// A usage error message.
pub fn parse_args(args: &[String]) -> Result<Option<ShadowArgs>, String> {
    let mut shadow = false;
    let mut a = ShadowArgs {
        kubeconfig: None,
        context: None,
        in_cluster: false,
        report: None,
        json: false,
        preflight: Preflight::Required,
        config: ShadowConfig::default(),
    };
    for (flag, value) in pairs(args)? {
        let v = value.as_deref().unwrap_or_default();
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--shadow-read-only" => shadow = flag_bool(&flag, value.as_deref())?,
            "--in-cluster" => a.in_cluster = flag_bool(&flag, value.as_deref())?,
            "--kubeconfig" => a.kubeconfig = Some(PathBuf::from(v)),
            "--context" => a.context = Some(v.to_owned()),
            "--report" => a.report = Some(PathBuf::from(v)),
            "-o" | "--output" if v == "json" => a.json = true,
            "-o" | "--output" => return Err(format!("{flag}: only `json` is supported")),
            "--rbac-preflight" => a.preflight = parse_preflight(v)?,
            other => {
                if !config_flag(&mut a.config, other, v)? {
                    return Err(format!("unknown flag {other:?}"));
                }
            }
        }
    }
    if !shadow {
        return Err(
            "only --shadow-read-only is supported (the live controller manager runs inside rustkube-server-single)"
                .to_owned(),
        );
    }
    if a.in_cluster == a.kubeconfig.is_some() {
        return Err("exactly one of --kubeconfig FILE or --in-cluster is required".to_owned());
    }
    if a.config.measure.is_zero() {
        return Err("--measure must be greater than zero".to_owned());
    }
    Ok(Some(a))
}

fn build_client(a: &ShadowArgs) -> Result<RemoteClient, String> {
    let cfg = match (&a.kubeconfig, &a.context) {
        (Some(p), Some(ctx)) => RemoteClientConfig::from_kubeconfig_file_with_context(p, ctx),
        (Some(p), None) => RemoteClientConfig::from_kubeconfig_file(p),
        (None, _) => RemoteClientConfig::in_cluster(),
    }
    .map_err(|e| format!("client config: {e}"))?;
    RemoteClient::from_config(cfg.with_user_agent(concat!(
        "rustkube-controller-shadow/",
        env!("CARGO_PKG_VERSION")
    )))
    .map_err(|e| format!("client: {e}"))
}

enum Failure {
    Refused(RbacPreflight),
    Error(String),
}

async fn execute(client: RemoteClient, a: &ShadowArgs) -> Result<ShadowReport, Failure> {
    let client = rustkube_server_single::NodeClient::Remote(client);
    let preflight = if a.preflight == Preflight::Off {
        None
    } else {
        let ns = a.config.namespace.as_deref();
        let p = Box::pin(preflight_read_only(&client, &a.config.request, ns))
            .await
            .map_err(|e| Failure::Error(format!("rbac preflight: {e}")))?;
        if a.preflight == Preflight::Required && !p.is_read_only() {
            return Err(Failure::Refused(p));
        }
        Some(p)
    };
    let mut report = Box::pin(run_shadow(client, &a.config))
        .await
        .map_err(|e| Failure::Error(format!("shadow run: {e}")))?;
    report.rbac_preflight = preflight;
    report.refresh_verdict();
    Ok(report)
}

fn failure_json(kind: &str, code: u8, message: &str, preflight: Option<&RbacPreflight>) -> String {
    let error = json::Obj::new()
        .str("kind", kind)
        .num("exit_code", u64::from(code))
        .str("message", message)
        .finish();
    let mut o = json::Obj::new()
        .bool("ok", false)
        .str("command", "controller-manager")
        .str("mode", "shadow-read-only")
        .raw("error", &error);
    if let Some(p) = preflight {
        o = o.raw("rbac_preflight", &p.to_json());
    }
    o.finish()
}

/// Distinguishes the temporary report files of one process.
static REPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Creates `path` as a NEW private (`0600`) file: fails if anything,
/// including a (dangling) symbolic link, already exists there.
fn create_private(path: &Path) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let mode = Mode::RUSR | Mode::WUSR;
    let fd = rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )?;
    // Exactly 0600 whatever the umask.
    rustix::fs::fchmod(&fd, mode)?;
    Ok(File::from(fd))
}

/// `Ok` when `path` is absent or a regular file (never a symbolic link).
fn check_report_target(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "--report {}: is a symbolic link; refusing to replace it",
            path.display()
        )),
        Ok(m) if !m.is_file() => Err(format!("--report {}: not a regular file", path.display())),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("--report {}: {e}", path.display())),
    }
}

/// Writes `body` to `path`: exclusive `0600` temporary file with an
/// unpredictable name in the same directory, `sync_all`, then an atomic
/// rename over `path` (refused when `path` is a symbolic link).
fn write_report(path: &Path, body: &str) -> Result<(), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("--report {}: not a file path", path.display()))?;
    check_report_target(path)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = REPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        ".{name}.{}.{seq}.{nanos:x}.tmp",
        std::process::id()
    ));
    let fail = |e: std::io::Error| format!("--report {}: {e}", path.display());
    let mut file = create_private(&tmp).map_err(fail)?;
    let written = file
        .write_all(body.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(fail)
        .and_then(|()| check_report_target(path))
        .and_then(|()| std::fs::rename(&tmp, path).map_err(fail))
        .and_then(|()| {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::File::open(parent)
                    .and_then(|d| d.sync_all())
                    .map_err(fail)?;
            }
            Ok(())
        });
    drop(file);
    if written.is_err() {
        drop(std::fs::remove_file(&tmp));
    }
    written
}

fn summary(report: &ShadowReport) -> String {
    let mut lines = vec![
        format!(
            "rustkube controller-manager --shadow-read-only: verdict {} ({} divergence(s))",
            verdict_label(report.verdict),
            report.total_divergences
        ),
        format!(
            "  gate: {} reads forwarded, {} mutations blocked, {} mutations forwarded",
            report.gate.reads_forwarded,
            report.gate.mutations_blocked,
            report.gate.mutations_forwarded
        ),
        match &report.rbac_preflight {
            Some(p) if p.is_read_only() => format!(
                "  rbac preflight: read-only ({} access / rules reviews, {} namespace(s))",
                p.access_review_posts,
                p.rules_reviews.len()
            ),
            Some(p) => format!(
                "  rbac preflight: NOT read-only ({} violation(s))",
                p.violation_count()
            ),
            None => "  rbac preflight: skipped".to_owned(),
        },
    ];
    for (name, c) in &report.controllers {
        lines.push(format!(
            "  {name}: {} reconcile(s) ({} warm-up + {} measured, {} failed), {} intended write(s), {} converged, {} diverged",
            c.reconciles,
            c.warmup_reconciles,
            c.measure_reconciles,
            c.reconcile_errors,
            c.intended_writes,
            c.converged,
            c.diverged
        ));
        for d in c.divergences.iter().take(20) {
            lines.push(format!("    - {:?} {}: {}", d.kind, d.object, d.detail));
        }
    }
    for e in &report.errors {
        lines.push(format!("  error: {e}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

const fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::ZeroDiff => "zero-diff",
        Verdict::Diverged => "diverged",
        Verdict::Incomplete => "incomplete",
    }
}

/// `rustkube controller-manager …` entry point.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = crate::wants_json(args);
    let a = match parse_args(args) {
        Ok(Some(a)) => a,
        Ok(None) => return crate::help(out, USAGE),
        Err(msg) => {
            return crate::usage_or_json(out, err, as_json, "controller-manager", &msg, USAGE);
        }
    };
    let result = build_client(&a).map_err(Failure::Error).and_then(|client| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .map_err(|e| Failure::Error(format!("tokio runtime: {e}")))
            .and_then(|rt| rt.block_on(Box::pin(execute(client, &a))))
    });
    let (code, body, text) = match result {
        Ok(report) => {
            let code = report.verdict.exit_code();
            (code, report.to_json(), summary(&report))
        }
        Err(Failure::Refused(p)) => {
            let msg = "the identity is NOT read-only (a write verb is allowed or a read is denied); refusing to shadow";
            let checks = p.violations().map(|c| {
                let sub = if c.subresource.is_empty() {
                    String::new()
                } else {
                    format!("/{}", c.subresource)
                };
                format!(
                    "  {} {}/{}{sub} allowed={}",
                    c.verb, c.group, c.resource, c.allowed
                )
            });
            let rules = p.rule_violations().map(|r| {
                format!(
                    "  namespace {}: incomplete={} write grants {:?}",
                    r.namespace, r.incomplete, r.write_grants
                )
            });
            let text = format!(
                "rustkube controller-manager: {msg}\n{}\n",
                checks.chain(rules).collect::<Vec<_>>().join("\n")
            );
            (
                EXIT_REFUSED,
                failure_json("refused", EXIT_REFUSED, msg, Some(&p)),
                text,
            )
        }
        Err(Failure::Error(msg)) => (
            EXIT_INCOMPLETE,
            failure_json("error", EXIT_INCOMPLETE, &msg, None),
            format!("rustkube controller-manager: {msg}\n"),
        ),
    };
    if let Some(path) = &a.report {
        if let Err(e) = write_report(path, &body) {
            drop(writeln!(err, "rustkube controller-manager: {e}"));
            return EXIT_INCOMPLETE;
        }
    }
    if as_json {
        drop(writeln!(out, "{body}"));
    } else if code == 0 || code == 1 {
        drop(out.write_all(text.as_bytes()));
    } else {
        drop(err.write_all(text.as_bytes()));
    }
    code
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_a_full_command_line() {
        let a = parse_args(&args(&[
            "--shadow-read-only",
            "--kubeconfig",
            "/tmp/kc",
            "--context=ro",
            "--settle=0",
            "--measure",
            "1500ms",
            "--namespace",
            "default",
            "--controllers=replicaset,endpointslice-controller",
            "--rbac-preflight",
            "off",
            "--report",
            "/tmp/r.json",
            "-o",
            "json",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(a.kubeconfig.as_deref(), Some(Path::new("/tmp/kc")));
        assert_eq!(a.context.as_deref(), Some("ro"));
        assert!(a.config.settle.is_zero());
        assert_eq!(a.config.measure, Duration::from_millis(1500));
        assert_eq!(a.config.namespace.as_deref(), Some("default"));
        assert_eq!(
            a.config.controllers,
            [
                ShadowController::ReplicaSet,
                ShadowController::EndpointSlice
            ]
        );
        assert_eq!(a.preflight, Preflight::Off);
        assert!(a.json);
    }

    #[test]
    fn usage_errors() {
        for bad in [
            &["--kubeconfig", "/tmp/kc"][..],
            &["--shadow-read-only"],
            &["--shadow-read-only", "--kubeconfig", "/k", "--in-cluster"],
            &["--shadow-read-only", "--kubeconfig", "--context", "x"],
            &["--shadow-read-only", "--in-cluster", "--measure", "0"],
            &["--shadow-read-only", "--in-cluster", "--controllers", "gc"],
            &[
                "--shadow-read-only",
                "--in-cluster",
                "--rbac-preflight",
                "maybe",
            ],
            &["--shadow-read-only", "--in-cluster", "--write"],
            &["--shadow-read-only", "--in-cluster", "stray"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        assert!(parse_args(&args(&["--help"])).unwrap().is_none());
    }

    #[test]
    fn durations() {
        assert_eq!(
            parse_duration("f", "250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(parse_duration("f", "2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("f", "7").unwrap(), Duration::from_secs(7));
        assert!(parse_duration("f", "x").is_err());
    }

    #[test]
    fn usage_error_is_json_when_asked_and_exit_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            &args(&["--kubeconfig", "/k", "-o", "json"]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, crate::EXIT_USAGE);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("\"kind\":\"usage\""), "{s}");
        assert!(err.is_empty());
    }

    /// Astra R1 P1 #1: `--report` in a shared directory can not be used to
    /// follow a planted symbolic link and truncate another file, and the
    /// report is private (`0600`).
    #[test]
    fn report_file_never_follows_symlinks_and_is_private() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("rk-shadow-report-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "precious").unwrap();
        let entries = || {
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        };

        // A symlink AT the report path is refused, not followed.
        let report = dir.join("report.json");
        symlink(&victim, &report).unwrap();
        let e = write_report(&report, "{}").unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        assert!(
            std::fs::symlink_metadata(&report)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            entries(),
            ["report.json", "victim"],
            "temp file left behind"
        );

        // A symlink (live or dangling) at a temporary path is never opened.
        let planted = dir.join("planted.tmp");
        symlink(&victim, &planted).unwrap();
        assert!(create_private(&planted).is_err());
        let dangling = dir.join("dangling.tmp");
        symlink(dir.join("nowhere"), &dangling).unwrap();
        assert!(create_private(&dangling).is_err());
        assert!(!dir.join("nowhere").exists());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");

        // A regular report path: written, replaced atomically, mode 0600.
        std::fs::remove_file(&report).unwrap();
        write_report(&report, "{\"a\":1}").unwrap();
        std::fs::set_permissions(&report, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_report(&report, "{\"a\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&report).unwrap(), "{\"a\":2}\n");
        let meta = std::fs::symlink_metadata(&report).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            entries(),
            ["dangling.tmp", "planted.tmp", "report.json", "victim"]
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn unreadable_kubeconfig_is_an_error_report_with_exit_3() {
        let dir = std::env::temp_dir().join(format!("rk-shadow-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let report = dir.join("report.json");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            &args(&[
                "--shadow-read-only",
                "--kubeconfig",
                dir.join("missing-kubeconfig").to_str().unwrap(),
                "--report",
                report.to_str().unwrap(),
                "-o",
                "json",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_INCOMPLETE);
        let printed = String::from_utf8(out).unwrap();
        let written = std::fs::read_to_string(&report).unwrap();
        assert_eq!(printed, written, "report file and stdout must agree");
        assert!(written.contains("\"exit_code\":3"), "{written}");
        drop(std::fs::remove_dir_all(&dir));
    }
}
