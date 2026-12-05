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

use rk_dst::k8s_driver::{DriverConfig, TargetConfig, WireMode, run_http_linearizability};
use rk_dst::kv_model::{KvInput, KvOutput};
use rk_dst::porcupine::{CheckConfig, CheckResult};
use rk_dst::watch_validator::{WatchReport, WatchViolation};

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
  --timeout-secs <N>            Porcupine checker timeout in seconds [default: 30]
  --no-cleanup                  Leave created ConfigMaps in place after verification
  --json-report <PATH>          Write full JSON report to PATH
  -h, --help                    Print this help message

EXIT CODES:
  0   Linearizable and all watch invariants passed
  1   Non-linearizable history or watch violation detected (counterexample printed)
  2   Inconclusive (budget/timeout) or CLI/transport error
";

struct CliArgs {
    config: DriverConfig,
    json_report: Option<PathBuf>,
}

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

/// Computes the CLI exit code with proven violations (exit 1) strictly taking
/// precedence over inconclusive WGL `Unknown` and over a failed cleanup
/// (both exit 2): a cleanup failure never hides or replaces a verdict.
fn compute_exit_code(
    porcupine: &CheckResult<KvInput, KvOutput>,
    watch_validation: &Result<WatchReport, Vec<WatchViolation>>,
    cleanup_failed: bool,
) -> i32 {
    if porcupine.is_illegal() || watch_validation.is_err() {
        1
    } else if matches!(porcupine, CheckResult::Unknown { .. }) || cleanup_failed {
        2
    } else {
        0
    }
}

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
            eprintln!("error: driver failed: {e}");
            std::process::exit(2);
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
            eprintln!(
                "watch_validator: FAILED ({} violation(s)):",
                violations.len()
            );
            for v in violations {
                eprintln!("  - {v}");
            }
        }
    }

    if let Some(cleanup_err) = &report.cleanup_error {
        eprintln!("cleanup: FAILED — {cleanup_err}");
    }

    let exit_code = compute_exit_code(
        &report.porcupine,
        &report.watch_validation,
        report.cleanup_error.is_some(),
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
    fn proven_watch_violation_takes_precedence_over_wgl_unknown() {
        use rk_dst::porcupine::UnknownReason;
        use rk_dst::watch_validator::WatchViolationKind;

        let ok_w = Ok(WatchReport {
            streams_checked: 1,
            total_events: 1,
            bookmarks_observed: 0,
            initial_events_end_observed: 0,
            crud_mutations_verified: 1,
        });
        let err_w = Err(vec![WatchViolation {
            kind: WatchViolationKind::MissedEvent,
            watch_id: 0,
            event_index: None,
            key: Some("k1".to_owned()),
            rv: Some(2),
            message: "missed".to_owned(),
        }]);
        let lin = CheckResult::Linearizable {
            linearization: vec![0],
            steps: 1,
            cache_hits: 0,
        };
        let unk = CheckResult::Unknown {
            reason: UnknownReason::StepBudgetExceeded,
            steps: 100,
            cache_hits: 0,
        };

        assert_eq!(compute_exit_code(&lin, &ok_w, false), 0);
        assert_eq!(compute_exit_code(&unk, &ok_w, false), 2);
        assert_eq!(compute_exit_code(&lin, &err_w, false), 1);
        assert_eq!(compute_exit_code(&unk, &err_w, false), 1);
        // R4 finding 9: a cleanup failure is reported, but a proven
        // violation still decides the exit code.
        assert_eq!(compute_exit_code(&lin, &ok_w, true), 2);
        assert_eq!(compute_exit_code(&lin, &err_w, true), 1);
        assert_eq!(compute_exit_code(&unk, &err_w, true), 1);
    }
}
