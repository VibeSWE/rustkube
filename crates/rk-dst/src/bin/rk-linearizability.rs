//! Standalone CLI harness driving a live Kubernetes API server (either
//! `rk-apiserver` or any external control cluster such as stock `kube-apiserver`
//! v1.37) over HTTP (`application/json` and `application/vnd.kubernetes.protobuf`),
//! checking linearizability with Porcupine (`KvModel`) and watch invariants with
//! `WatchValidator`.
//!
//! # Examples
//! ```text
//! # Against a local rk-apiserver (plain HTTP, mixed JSON + Protobuf):
//! cargo run -p rk-dst --bin rk-linearizability -- \
//!     --url http://127.0.0.1:6443 --format mixed --workers 4 --ops-per-worker 25
//!
//! # Against an external stock kube-apiserver v1.37 control cluster via kubeconfig:
//! cargo run -p rk-dst --bin rk-linearizability -- \
//!     --kubeconfig ~/.kube/config --namespace default --format mixed
//! ```

#![allow(clippy::print_stdout, clippy::print_stderr, clippy::exit)]

use std::path::PathBuf;
use std::time::Duration;

use rk_dst::k8s_driver::{
    DriverConfig, DriverErrorKind, RunVerdict, TargetConfig, WireMode, run_http_linearizability,
};
use rk_dst::porcupine::{CheckConfig, CheckResult};

const USAGE: &str = "\
rk-linearizability — Porcupine KVModel + WatchValidator HTTP/Protobuf harness

USAGE:
  rk-linearizability (--url <URL> | --kubeconfig <PATH>) [OPTIONS]

TARGET (exactly one required):
  --url <URL>                   Kubernetes API server URL (http:// or https://)
  --kubeconfig <PATH>           Path to kubeconfig YAML (e.g. stock kube-apiserver v1.37)
  --bearer-token <TOKEN>        Optional bearer token when using --url
  --insecure-skip-tls-verify    Skip TLS cert verification when using --url https://...

WORKLOAD & CHECKER OPTIONS:
  --namespace <NS>              Target namespace for test ConfigMaps [default: default]
  --prefix <PREFIX>             Object name prefix isolating this run [default: lincheck-]
  --format <json|protobuf|mixed> Wire encoding mode [default: mixed]
  --workers <N>                 Concurrent CRUD/List worker count [default: 4]
  --ops-per-worker <N>          Operations per worker [default: 25]
  --keys <N>                    Hot keyspace size [default: 4]
  --watches <N>                 Concurrent watch streams (2+ includes WatchList) [default: 2]
  --seed <U64>                  Deterministic workload PRNG seed [default: 1]
  --max-steps <N>               Porcupine DFS step budget [default: 2000000]
  --timeout-secs <N>            Checker timeout in seconds (watch validation, hint
                                construction and search together) [default: 30]
  --delete-retry-budget <N>     Lost read-then-CAS rounds after which the server answers
                                409 to a DELETE whose preconditions hold; 0 for a server
                                that retries without bound (stock kube-apiserver)
                                [default: 16, the RustKube API server's budget]
  --watch-timeout-secs <N>      Server-side timeoutSeconds of each watch request; an
                                ended watch is resumed from its last resourceVersion
                                [default: 60]
  --watch-drain-timeout-secs <N> How long a watch may take to deliver the drain sentinel
                                once it is written [default: 5]
  --quiet-before-drain-secs <N> Idle time with all watches open before the drain
                                sentinel is written [default: 0]
  --ambiguous-create-wait-secs <N> How long cleanup waits for a create with an unknown
                                outcome to be witnessed [default: 5]
  --no-cleanup                  Leave created ConfigMaps in place after verification
  --json-report <PATH>          Write full JSON report to PATH
  -h, --help                    Print this help message

EXIT CODES:
  0   Linearizable and all watch invariants passed
  1   Violation proved: non-linearizable history or watch violation (counterexample printed)
  2   Checker budget/timeout exhausted, cleanup failed or could not confirm a clean
      server, or CLI/transport error
  3   Inconclusive: nothing was proved wrong, but watch coverage was lost to a
      driver deadline or compacted history (410 ResourceExpired)
";

struct CliArgs {
    config: DriverConfig,
    json_report: Option<PathBuf>,
}

#[allow(clippy::too_many_lines)]
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<CliArgs>, String> {
    let mut iter = args.into_iter().skip(1);
    let mut url: Option<String> = None;
    let mut kubeconfig: Option<PathBuf> = None;
    let mut bearer_token: Option<String> = None;
    let mut insecure_skip_tls_verify = false;
    let mut namespace = "default".to_owned();
    let mut key_prefix = "lincheck-".to_owned();
    let mut wire_mode = WireMode::Mixed;
    let mut workers = 4usize;
    let mut ops_per_worker = 25usize;
    let mut key_count = 4usize;
    let mut watches = 2usize;
    let mut seed = 1u64;
    let mut max_steps = 2_000_000usize;
    let mut timeout_secs = 30u64;
    let mut cleanup = true;
    let mut json_report: Option<PathBuf> = None;
    let mut delete_retry_budget: Option<usize> = None;
    let mut watch_timeout_secs: Option<i64> = None;
    let mut watch_drain_timeout_secs: Option<u64> = None;
    let mut quiet_before_drain_secs: Option<u64> = None;
    let mut ambiguous_create_wait_secs: Option<u64> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--url" => url = Some(next_val(&mut iter, "--url")?),
            "--kubeconfig" => {
                kubeconfig = Some(PathBuf::from(next_val(&mut iter, "--kubeconfig")?));
            }
            "--bearer-token" => bearer_token = Some(next_val(&mut iter, "--bearer-token")?),
            "--insecure-skip-tls-verify" => insecure_skip_tls_verify = true,
            "--namespace" => namespace = next_val(&mut iter, "--namespace")?,
            "--prefix" => key_prefix = next_val(&mut iter, "--prefix")?,
            "--format" => {
                let raw = next_val(&mut iter, "--format")?;
                wire_mode = match raw.as_str() {
                    "json" => WireMode::Json,
                    "protobuf" | "proto" => WireMode::Protobuf,
                    "mixed" => WireMode::Mixed,
                    other => {
                        return Err(format!(
                            "invalid --format {other:?} (expected json, protobuf, or mixed)"
                        ));
                    }
                };
            }
            "--workers" => workers = parse_num(&mut iter, "--workers")?,
            "--ops-per-worker" => ops_per_worker = parse_num(&mut iter, "--ops-per-worker")?,
            "--keys" => key_count = parse_num(&mut iter, "--keys")?,
            "--watches" => watches = parse_num(&mut iter, "--watches")?,
            "--seed" => seed = parse_num(&mut iter, "--seed")?,
            "--max-steps" => max_steps = parse_num(&mut iter, "--max-steps")?,
            "--timeout-secs" => timeout_secs = parse_num(&mut iter, "--timeout-secs")?,
            "--delete-retry-budget" => {
                delete_retry_budget = Some(parse_num(&mut iter, "--delete-retry-budget")?);
            }
            "--watch-timeout-secs" => {
                let secs: i64 = parse_num(&mut iter, "--watch-timeout-secs")?;
                if secs <= 0 {
                    return Err("--watch-timeout-secs must be positive".to_owned());
                }
                watch_timeout_secs = Some(secs);
            }
            "--watch-drain-timeout-secs" => {
                watch_drain_timeout_secs =
                    Some(parse_num(&mut iter, "--watch-drain-timeout-secs")?);
            }
            "--quiet-before-drain-secs" => {
                quiet_before_drain_secs = Some(parse_num(&mut iter, "--quiet-before-drain-secs")?);
            }
            "--ambiguous-create-wait-secs" => {
                ambiguous_create_wait_secs =
                    Some(parse_num(&mut iter, "--ambiguous-create-wait-secs")?);
            }
            "--no-cleanup" => cleanup = false,
            "--json-report" => {
                json_report = Some(PathBuf::from(next_val(&mut iter, "--json-report")?));
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }

    let target = match (url, kubeconfig) {
        (Some(_), Some(_)) => {
            return Err("specify either --url or --kubeconfig, not both".to_owned());
        }
        (None, None) => {
            return Err("missing required --url <URL> or --kubeconfig <PATH>".to_owned());
        }
        (Some(url), None) => TargetConfig::Url {
            url,
            bearer_token,
            insecure_skip_tls_verify,
        },
        (None, Some(path)) => TargetConfig::KubeconfigFile(path),
    };

    let mut cfg = DriverConfig::new(target);
    cfg.namespace = namespace;
    cfg.key_prefix = key_prefix;
    cfg.wire_mode = wire_mode;
    cfg.workers = workers;
    cfg.ops_per_worker = ops_per_worker;
    cfg.key_count = key_count;
    cfg.watches = watches;
    cfg.seed = seed;
    cfg.cleanup = cleanup;
    cfg.check_config = CheckConfig {
        timeout: Some(Duration::from_secs(timeout_secs)),
        max_steps,
        ..CheckConfig::default()
    };
    if let Some(budget) = delete_retry_budget {
        cfg.delete_retry_budget = budget;
    }
    if let Some(secs) = watch_timeout_secs {
        cfg.watch_timeout_seconds = secs;
    }
    if let Some(secs) = watch_drain_timeout_secs {
        cfg.watch_drain_timeout = Duration::from_secs(secs);
    }
    if let Some(secs) = quiet_before_drain_secs {
        cfg.quiet_before_drain = Duration::from_secs(secs);
    }
    if let Some(secs) = ambiguous_create_wait_secs {
        cfg.ambiguous_create_wait = Duration::from_secs(secs);
    }

    Ok(Some(CliArgs {
        config: cfg,
        json_report,
    }))
}

fn next_val<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_num<T, I>(iter: &mut I, flag: &str) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
    I: Iterator<Item = String>,
{
    let raw = next_val(iter, flag)?;
    raw.parse::<T>()
        .map_err(|e| format!("invalid value for {flag} ({raw:?}): {e}"))
}

/// Computes the CLI exit code.
///
/// A proved violation (exit 1) takes precedence over everything else: neither
/// an exhausted checker budget nor a failed or unconfirmed cleanup (both exit
/// 2) ever hides or replaces it. Exit 3 is reserved for a run in which
/// nothing was proved wrong and the only thing missing is watch coverage that
/// a driver deadline cut short.
const fn compute_exit_code(
    verdict: RunVerdict,
    checker_budget_exhausted: bool,
    cleanup_incomplete: bool,
) -> i32 {
    match verdict {
        RunVerdict::Violation => 1,
        _ if checker_budget_exhausted || cleanup_incomplete => 2,
        RunVerdict::Inconclusive => 3,
        RunVerdict::Passed => 0,
    }
}

/// Maps a [`DriverErrorKind`] to the CLI exit code (R8 P1-11).
///
/// A proved server violation during seed/sentinel `Create` or baseline/final
/// `List` (`ProtocolViolation` or `BaselineMismatch`) exits `1` per the CLI
/// contract; transport, config, setup, and driver failures exit `2`.
const fn driver_error_exit_code(kind: DriverErrorKind) -> i32 {
    match kind {
        DriverErrorKind::ProtocolViolation | DriverErrorKind::BaselineMismatch => 1,
        DriverErrorKind::Setup
        | DriverErrorKind::PreflightRead
        | DriverErrorKind::Collision
        | DriverErrorKind::SeedWrite
        | DriverErrorKind::BaselineRead
        | DriverErrorKind::WatchStart
        | DriverErrorKind::WorkerRejected
        | DriverErrorKind::Internal
        | DriverErrorKind::SentinelWrite
        | DriverErrorKind::FinalRead => 2,
    }
}

#[allow(clippy::too_many_lines)]
fn main() {
    let parsed = match parse_args(std::env::args()) {
        Ok(Some(args)) => args,
        Ok(None) => {
            print!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(16)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to build tokio runtime: {e}");
            std::process::exit(2);
        }
    };

    let report = match rt.block_on(run_http_linearizability(&parsed.config)) {
        Ok(r) => r,
        Err(e) => {
            let code = driver_error_exit_code(e.kind);
            if code == 1 {
                eprintln!("error: proved server violation ({:?}): {e}", e.kind);
            } else {
                eprintln!("error: driver failed ({:?}): {e}", e.kind);
            }
            std::process::exit(code);
        }
    };

    if let Some(path) = parsed.json_report {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                if let Err(e) = std::fs::write(&path, json) {
                    eprintln!("error: failed to write {}: {e}", path.display());
                    std::process::exit(2);
                }
            }
            Err(e) => {
                eprintln!("error: failed to serialize report: {e}");
                std::process::exit(2);
            }
        }
    }

    println!(
        "ops={} (create={} get_q={} get_0={} list_q={} list_0={} list_not_older={} list_exact={} update={} delete={} conflicts={} unknown={}) wire(json={}, proto={}) rv={}..{}",
        report.op_counts.total,
        report.op_counts.create,
        report.op_counts.get_quorum,
        report.op_counts.get_any,
        report.op_counts.list_quorum,
        report.op_counts.list_any,
        report.op_counts.list_not_older_than,
        report.op_counts.list_exact,
        report.op_counts.update,
        report.op_counts.delete,
        report.op_counts.conflicts,
        report.op_counts.unknown_writes,
        report.wire_formats.json,
        report.wire_formats.protobuf,
        report.initial_rv,
        report.final_rv
    );

    match &report.porcupine {
        CheckResult::Linearizable {
            linearization,
            steps,
            cache_hits,
        } => {
            println!(
                "porcupine: LINEARIZABLE (ops={}, steps={steps}, cache_hits={cache_hits})",
                linearization.len()
            );
        }
        CheckResult::Illegal(ce) => {
            eprintln!("porcupine: ILLEGAL — {ce}");
        }
        CheckResult::Unknown {
            reason,
            steps,
            cache_hits,
        } => {
            eprintln!("porcupine: UNKNOWN ({reason}; steps={steps}, cache_hits={cache_hits})");
        }
    }

    match &report.watch_validation {
        Ok(wrep) => {
            println!(
                "watch_validator: OK (streams={}, events={}, bookmarks={}, initial_events_end={}, crud_verified={})",
                wrep.streams_checked,
                wrep.total_events,
                wrep.bookmarks_observed,
                wrep.initial_events_end_observed,
                wrep.crud_mutations_verified
            );
        }
        Err(violations) => {
            let proved = report.proved_watch_violations().len();
            eprintln!(
                "watch_validator: {} ({} violation(s), {} inconclusive):",
                if proved == 0 {
                    "INCONCLUSIVE"
                } else {
                    "FAILED"
                },
                violations.len(),
                violations.len() - proved
            );
            for v in violations {
                eprintln!("  - {v}");
            }
        }
    }
    for run in &report.watch_runs {
        if let Some(detail) = &run.detail {
            println!(
                "watch#{}: segments={} end={:?} ({detail})",
                run.watch_id, run.segments, run.end
            );
        } else {
            println!(
                "watch#{}: segments={} end={:?}",
                run.watch_id, run.segments, run.end
            );
        }
    }

    if report.has_crud_protocol_error() {
        for op in &report.operations {
            if let rk_dst::kv_model::KvOutput::ProtocolError { detail } = &op.output {
                eprintln!(
                    "crud_protocol_error: op#{} ({:?}): {detail}",
                    op.id, op.input
                );
            }
        }
    }

    if let Some(cleanup_err) = &report.cleanup_error {
        eprintln!("cleanup: FAILED — {cleanup_err}");
    }
    if let Some(unconfirmed) = &report.cleanup_unconfirmed {
        eprintln!("cleanup: UNCONFIRMED — {unconfirmed}");
    }

    let exit_code = compute_exit_code(
        report.verdict(),
        report.checker_budget_exhausted(),
        report.cleanup_error.is_some() || report.cleanup_unconfirmed.is_some(),
    );
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_url_and_kubeconfig_and_help() {
        assert!(
            parse_args(["rk-linearizability".to_owned(), "--help".to_owned()])
                .unwrap()
                .is_none()
        );
        let url_args = parse_args([
            "rk-linearizability".to_owned(),
            "--url".to_owned(),
            "http://127.0.0.1:6443".to_owned(),
            "--format".to_owned(),
            "protobuf".to_owned(),
            "--workers".to_owned(),
            "6".to_owned(),
        ])
        .unwrap()
        .expect("parsed");
        assert_eq!(url_args.config.wire_mode, WireMode::Protobuf);
        assert_eq!(url_args.config.workers, 6);

        let kc_args = parse_args([
            "rk-linearizability".to_owned(),
            "--kubeconfig".to_owned(),
            "/tmp/kubeconfig".to_owned(),
            "--no-cleanup".to_owned(),
        ])
        .unwrap()
        .expect("parsed");
        assert!(!kc_args.config.cleanup);
        assert!(matches!(
            kc_args.config.target,
            TargetConfig::KubeconfigFile(_)
        ));

        assert!(
            parse_args([
                "rk-linearizability".to_owned(),
                "--url".to_owned(),
                "http://127.0.0.1:6443".to_owned(),
                "--kubeconfig".to_owned(),
                "/tmp/kubeconfig".to_owned(),
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_parses_r5_watch_and_retry_budget_flags() {
        let args = parse_args(
            [
                "rk-linearizability",
                "--url",
                "http://127.0.0.1:6443",
                "--delete-retry-budget",
                "0",
                "--watch-timeout-secs",
                "20",
                "--watch-drain-timeout-secs",
                "9",
                "--quiet-before-drain-secs",
                "65",
                "--ambiguous-create-wait-secs",
                "2",
            ]
            .map(str::to_owned),
        )
        .unwrap()
        .expect("parsed");
        assert_eq!(args.config.delete_retry_budget, 0);
        assert_eq!(args.config.watch_timeout_seconds, 20);
        assert_eq!(args.config.watch_drain_timeout, Duration::from_secs(9));
        assert_eq!(args.config.quiet_before_drain, Duration::from_secs(65));
        assert_eq!(args.config.ambiguous_create_wait, Duration::from_secs(2));

        let defaults =
            parse_args(["rk-linearizability", "--url", "http://127.0.0.1:6443"].map(str::to_owned))
                .unwrap()
                .expect("parsed");
        assert_eq!(
            defaults.config.delete_retry_budget,
            rk_dst::kv_model::DEFAULT_DELETE_RETRY_BUDGET
        );
        assert_eq!(defaults.config.watch_timeout_seconds, 60);
        assert_eq!(defaults.config.quiet_before_drain, Duration::ZERO);
        assert!(
            parse_args(
                [
                    "rk-linearizability",
                    "--url",
                    "http://127.0.0.1:6443",
                    "--watch-timeout-secs",
                    "0",
                ]
                .map(str::to_owned),
            )
            .is_err()
        );
    }

    #[test]
    fn proven_violation_takes_precedence_and_deadline_coverage_loss_is_distinct() {
        use RunVerdict::{Inconclusive, Passed, Violation};

        assert_eq!(compute_exit_code(Passed, false, false), 0);
        // A proved violation decides the exit code whatever else happened
        // (R4 finding 9: a cleanup failure never hides it).
        assert_eq!(compute_exit_code(Violation, false, false), 1);
        assert_eq!(compute_exit_code(Violation, true, false), 1);
        assert_eq!(compute_exit_code(Violation, false, true), 1);
        assert_eq!(compute_exit_code(Violation, true, true), 1);
        // An exhausted checker budget, or a cleanup that failed or could not
        // confirm a clean server.
        assert_eq!(compute_exit_code(Inconclusive, true, false), 2);
        assert_eq!(compute_exit_code(Passed, false, true), 2);
        assert_eq!(compute_exit_code(Inconclusive, false, true), 2);
        // R5 finding 6: coverage lost solely to a driver deadline.
        assert_eq!(compute_exit_code(Inconclusive, false, false), 3);
    }

    #[test]
    fn r8_p1_11_driver_protocol_violation_exits_1_transport_exits_2() {
        assert_eq!(
            driver_error_exit_code(DriverErrorKind::ProtocolViolation),
            1
        );
        assert_eq!(driver_error_exit_code(DriverErrorKind::BaselineMismatch), 1);
        for non_violation in [
            DriverErrorKind::Setup,
            DriverErrorKind::PreflightRead,
            DriverErrorKind::Collision,
            DriverErrorKind::SeedWrite,
            DriverErrorKind::BaselineRead,
            DriverErrorKind::WatchStart,
            DriverErrorKind::WorkerRejected,
            DriverErrorKind::Internal,
            DriverErrorKind::SentinelWrite,
            DriverErrorKind::FinalRead,
        ] {
            assert_eq!(
                driver_error_exit_code(non_violation),
                2,
                "{non_violation:?} must exit 2"
            );
        }
    }
}
