//! CLI entry point for `cargo xtask`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use xtask::conformance_ratchet::{
    self, ConformanceRunner, DEFAULT_ARCHIVE_DIR, DEFAULT_CONFORMANCE_FOCUS,
    DEFAULT_KUBERNETES_VERSION, EvaluationContext, ReportFormat, RunConfig,
};
use xtask::dep_lint;
use xtask::ledger::{self, REQUIRED_WIRE_CONTENT_TYPE};

const USAGE: &str = "\
Usage: cargo xtask <command> [options]

Commands:
  dep-lint [--metadata-json <path>] [--manifest-path <path>]
      Enforce the strict 4-tier Cargo workspace DAG and ADR-020 dependency hygiene.

  ledger-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
  conformance-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
      Validate conformance/ledger.toml and enforce the monotonic pass-only ratchet.

  conformance-ratchet <sync|run|verify|apply-report> [options]
  conformance-ratchet --from-e2e-dry-run <path> [options]
      Populate conformance/ledger.toml from upstream e2e.test, run unmodified
      e2e.test/sonobuoy over native application/vnd.kubernetes.protobuf,
      enforce the monotonic pass-only ratchet, and archive immutable run artifacts.
";

const RATCHET_USAGE: &str = "\
Usage: cargo xtask conformance-ratchet <subcommand> [options]

Subcommands:
  sync [options]    (shorthand: conformance-ratchet --from-e2e-dry-run <path>)
      Populate or update conformance/ledger.toml from upstream e2e.test dry-run
      or JSON/JUnit report with deterministic ordering and track/SIG metadata.
      Options:
        --ledger <path>               Ledger path (default: conformance/ledger.toml)
        --from-e2e-dry-run <path>     Dry-run text, Ginkgo JSON, or JUnit XML file
        --ginkgo-json <path>          Explicit Ginkgo v2 JSON report file
        --junit-xml <path>            Explicit JUnit XML report file
        --e2e-bin <path>              Invoke e2e.test --ginkgo.dry-run directly
        --focus <regex>               Ginkgo focus regex (default: \\[Conformance\\])
        --kubernetes-version <ver>    Kubernetes version tag (default: v1.37.3)
        --tarball-sha256 <hex>        Pinned upstream kubernetes-test tarball SHA256
        --all-tests                   Include non-[Conformance] tests from report
        --check                       Verify ledger is already in sync without writing

  run [options]
      Invoke unmodified e2e.test or sonobuoy enforcing native Protobuf
      (--kube-api-content-type=application/vnd.kubernetes.protobuf), evaluate
      the monotonic ratchet, fail non-zero on any pass regression, and write
      immutable report.json, junit.xml, summary.json, ledger-diff.json under
      --archive-dir/<timestamp>-<sha>/.
      Options:
        --runner <e2e|sonobuoy>       Runner backend (default: e2e)
        --e2e-bin <path>              Path to e2e.test binary (default: e2e.test)
        --sonobuoy-bin <path>         Path to sonobuoy binary (default: sonobuoy)
        --kubeconfig <path>           Kubeconfig path passed to runner
        --kube-api-content-type <ct>  Must be application/vnd.kubernetes.protobuf
        --focus <regex>               Ginkgo focus regex (default: \\[Conformance\\])
        --skip <regex>                Optional Ginkgo skip regex
        --nodes <N>                   Optional parallel node count (sonobuoy only via E2E_PARALLEL)
        --extra-arg <arg>             Extra runner arg (audited against reserved/wire overrides)
        --ledger <path>               Ledger path (default: conformance/ledger.toml)
        --archive-dir <dir>           Archive root (default: target/conformance-runs)
        --run-id <id>                 Optional archive run directory name
        --scoped                      Explicit partial-focus run (do not fail on unobserved pass tests)
        --promote                     Promote newly passing tests on clean run
        --since <stamp>               Optional `since` value for promoted entries

  verify | apply-report [options]
      Ingest a Ginkgo JSON or JUnit XML report against conformance/ledger.toml,
      reject dry-run/empty reports and any pass -> fail/pending/skipped/missing
      regression with exit 1, optionally promote newly passing tests (--promote),
      and optionally archive immutable run artifacts (--archive-dir).
      Options:
        --ledger <path>               Ledger path (default: conformance/ledger.toml)
        --report <path>               Report path (auto-detects Ginkgo JSON / JUnit XML)
        --ginkgo-json <path>          Explicit Ginkgo v2 JSON report path
        --junit-xml <path>            Explicit JUnit XML report path
        --scoped                      Explicit partial-focus run (do not fail on unobserved pass tests)
        --promote                     Promote newly passing tests in ledger
        --since <stamp>               Optional `since` value for promoted entries
        --archive-dir <dir>           Archive immutable artifacts into <dir>/<run-id>/
        --run-id <id>                 Optional archive run directory name
";

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprint!("{USAGE}");
        return ExitCode::FAILURE;
    };

    let rest: Vec<String> = args.collect();
    let result = match cmd.as_str() {
        "dep-lint" => run_dep_lint(&rest),
        "ledger-check" | "conformance-check" => run_ledger_check(&rest),
        "conformance-ratchet" => run_conformance_ratchet(&rest),
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown xtask command `{other}`\n\n{USAGE}")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("xtask error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_dep_lint(args: &[String]) -> Result<(), String> {
    let mut metadata_json: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--metadata-json" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--metadata-json requires a path".to_owned())?;
                metadata_json = Some(PathBuf::from(val));
                i += 2;
            }
            "--manifest-path" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--manifest-path requires a path".to_owned())?;
                manifest_path = Some(PathBuf::from(val));
                i += 2;
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option `{other}` for `dep-lint`")),
        }
    }

    let metadata = if let Some(path) = metadata_json {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        dep_lint::parse_metadata_json(&raw)?
    } else {
        dep_lint::load_cargo_metadata(manifest_path.as_deref())?
    };

    let report = dep_lint::check_metadata(&metadata)?;
    if !report.is_ok() {
        eprintln!(
            "dep-lint FAILED with {} violation(s):",
            report.violations.len()
        );
        for v in &report.violations {
            eprintln!("  - {v}");
        }
        return Err(format!("{} dep-lint violation(s)", report.violations.len()));
    }

    println!(
        "dep-lint OK: {} workspace crate(s) verified across 4-tier DAG + ADR-020 hygiene",
        report.inspected.len()
    );
    for (name, tier) in &report.inspected {
        println!("  - {name}: {tier}");
    }
    Ok(())
}

fn run_ledger_check(args: &[String]) -> Result<(), String> {
    let mut ledger_path = PathBuf::from("conformance/ledger.toml");
    let mut baseline_path: Option<PathBuf> = None;
    let mut base_ref: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ledger" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--ledger requires a path".to_owned())?;
                ledger_path = PathBuf::from(val);
                i += 2;
            }
            "--baseline" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--baseline requires a path".to_owned())?;
                baseline_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--base-ref" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--base-ref requires a git ref".to_owned())?;
                base_ref = Some(val.clone());
                i += 2;
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option `{other}` for `ledger-check`")),
        }
    }

    if baseline_path.is_some() && base_ref.is_some() {
        return Err("`--baseline` and `--base-ref` are mutually exclusive".to_owned());
    }

    let candidate = ledger::load_ledger(&ledger_path)?;
    let baseline = if let Some(path) = baseline_path {
        Some(ledger::load_ledger(&path)?)
    } else if let Some(ref git_ref) = base_ref {
        ledger::load_ledger_from_git_ref(git_ref, &ledger_path)?
    } else {
        None
    };

    match ledger::check_ratchet(baseline.as_ref(), &candidate) {
        Ok(summary) => {
            println!(
                "ledger-check OK ({}, K8s {}, schema v{}): {} total, {} pass, {} pending (+{} newly passing)",
                ledger_path.display(),
                candidate.kubernetes_version,
                candidate.schema_version,
                summary.total,
                summary.passed,
                summary.pending,
                summary.newly_passed,
            );
            Ok(())
        }
        Err(violations) => {
            eprintln!(
                "ledger-check FAILED with {} violation(s):",
                violations.len()
            );
            for v in &violations {
                eprintln!("  - {v}");
            }
            Err(format!("{} ledger-check violation(s)", violations.len()))
        }
    }
}

fn take_opt_val<'a>(
    args: &'a [String],
    idx: &mut usize,
    inline_val: Option<&'a str>,
    flag_name: &str,
) -> Result<&'a str, String> {
    if let Some(v) = inline_val {
        *idx += 1;
        return Ok(v);
    }
    let val = args
        .get(*idx + 1)
        .ok_or_else(|| format!("{flag_name} requires a value"))?;
    *idx += 2;
    Ok(val.as_str())
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((k, v)) = arg.split_once('=') {
            return (k, Some(v));
        }
    }
    (arg, None)
}

fn run_conformance_ratchet(args: &[String]) -> Result<(), String> {
    let Some(first) = args.first() else {
        print!("{RATCHET_USAGE}");
        return Err("`conformance-ratchet` requires a subcommand (`sync`, `run`, `verify`, or `apply-report`)".to_owned());
    };

    match first.as_str() {
        "sync" => run_ratchet_sync(&args[1..]),
        "run" => run_ratchet_run(&args[1..]),
        "verify" | "apply-report" => run_ratchet_verify(&args[1..]),
        "-h" | "--help" | "help" => {
            print!("{RATCHET_USAGE}");
            Ok(())
        }
        other
            if other == "--from-e2e-dry-run"
                || other.starts_with("--from-e2e-dry-run=")
                || other == "--e2e-bin"
                || other.starts_with("--e2e-bin=") =>
        {
            run_ratchet_sync(args)
        }
        other => Err(format!(
            "unknown `conformance-ratchet` subcommand `{other}`\n\n{RATCHET_USAGE}"
        )),
    }
}

fn run_ratchet_sync(args: &[String]) -> Result<(), String> {
    let mut ledger_path = PathBuf::from("conformance/ledger.toml");
    let mut from_dry_run: Option<PathBuf> = None;
    let mut ginkgo_json: Option<PathBuf> = None;
    let mut junit_xml: Option<PathBuf> = None;
    let mut e2e_bin: Option<PathBuf> = None;
    let mut focus = DEFAULT_CONFORMANCE_FOCUS.to_owned();
    let mut k8s_version: Option<String> = None;
    let mut tarball_sha256: Option<String> = None;
    let mut conformance_only = true;
    let mut check_only = false;

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--ledger" => {
                ledger_path = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--from-e2e-dry-run" => {
                from_dry_run = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--from-e2e-dry-run",
                )?));
            }
            "--ginkgo-json" => {
                ginkgo_json = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--ginkgo-json",
                )?));
            }
            "--junit-xml" => {
                junit_xml = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--junit-xml",
                )?));
            }
            "--e2e-bin" => {
                e2e_bin = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--e2e-bin",
                )?));
            }
            "--focus" => {
                focus = take_opt_val(args, &mut i, inline_val, "--focus")?.to_owned();
            }
            "--kubernetes-version" => {
                k8s_version = Some(
                    take_opt_val(args, &mut i, inline_val, "--kubernetes-version")?.to_owned(),
                );
            }
            "--tarball-sha256" => {
                tarball_sha256 =
                    Some(take_opt_val(args, &mut i, inline_val, "--tarball-sha256")?.to_owned());
            }
            "--all-tests" => {
                conformance_only = false;
                i += 1;
            }
            "--check" => {
                check_only = true;
                i += 1;
            }
            "-h" | "--help" => {
                print!("{RATCHET_USAGE}");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet sync`"
                ));
            }
        }
    }

    let source_count = usize::from(from_dry_run.is_some())
        + usize::from(ginkgo_json.is_some())
        + usize::from(junit_xml.is_some())
        + usize::from(e2e_bin.is_some());
    if source_count != 1 {
        return Err(
            "`conformance-ratchet sync` requires exactly one of `--from-e2e-dry-run`, `--ginkgo-json`, `--junit-xml`, or `--e2e-bin`"
                .to_owned(),
        );
    }

    let parsed = if let Some(path) = from_dry_run {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        conformance_ratchet::parse_report_auto(&raw, Some(&path))?
    } else if let Some(path) = ginkgo_json {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        conformance_ratchet::parse_ginkgo_json(&raw)?
    } else if let Some(path) = junit_xml {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        conformance_ratchet::parse_junit_xml(&raw)?
    } else if let Some(bin) = e2e_bin {
        let (rep, _raw) = conformance_ratchet::run_e2e_dry_run(&bin, &focus)?;
        rep
    } else {
        unreachable!("source_count == 1 verified above")
    };

    let existing = if ledger_path.exists() {
        Some(ledger::load_ledger(&ledger_path)?)
    } else {
        None
    };

    let target_k8s_version = k8s_version
        .or_else(|| existing.as_ref().map(|l| l.kubernetes_version.clone()))
        .unwrap_or_else(|| DEFAULT_KUBERNETES_VERSION.to_owned());

    let sync = conformance_ratchet::sync_ledger(
        existing.as_ref(),
        &parsed,
        &target_k8s_version,
        conformance_only,
    )?;

    if check_only {
        if existing.as_ref() != Some(&sync.ledger) {
            return Err(format!(
                "ledger `{}` is out of sync (+{} added, -{} removed pending)",
                ledger_path.display(),
                sync.added,
                sync.removed_pending
            ));
        }
        println!(
            "conformance-ratchet sync --check OK ({}, K8s {}): {} tests in sync",
            ledger_path.display(),
            sync.ledger.kubernetes_version,
            sync.ledger.tests.len()
        );
        return Ok(());
    }

    let header = if tarball_sha256.is_some() {
        conformance_ratchet::build_ledger_header(&target_k8s_version, tarball_sha256.as_deref())
    } else if existing
        .as_ref()
        .is_some_and(|e| e.kubernetes_version == target_k8s_version)
    {
        ledger::read_leading_comments(&ledger_path)
            .unwrap_or_else(|| conformance_ratchet::build_ledger_header(&target_k8s_version, None))
    } else {
        conformance_ratchet::build_ledger_header(&target_k8s_version, None)
    };
    ledger::write_ledger(&ledger_path, &sync.ledger, Some(&header))?;

    println!(
        "conformance-ratchet sync OK ({}, K8s {}, wire {}): {} total (+{} added, {} pass preserved, {} pending preserved, -{} pending removed)",
        ledger_path.display(),
        sync.ledger.kubernetes_version,
        sync.ledger.wire_content_type,
        sync.ledger.tests.len(),
        sync.added,
        sync.preserved_pass,
        sync.preserved_pending,
        sync.removed_pending,
    );
    Ok(())
}

fn run_ratchet_run(args: &[String]) -> Result<(), String> {
    let mut runner = ConformanceRunner::E2e;
    let mut e2e_bin = PathBuf::from("e2e.test");
    let mut sonobuoy_bin = PathBuf::from("sonobuoy");
    let mut kubeconfig: Option<PathBuf> = None;
    let mut wire_content_type = REQUIRED_WIRE_CONTENT_TYPE.to_owned();
    let mut focus = DEFAULT_CONFORMANCE_FOCUS.to_owned();
    let mut skip: Option<String> = None;
    let mut nodes: Option<u32> = None;
    let mut extra_args: Vec<String> = Vec::new();
    let mut ledger_path = PathBuf::from("conformance/ledger.toml");
    let mut archive_dir = PathBuf::from(DEFAULT_ARCHIVE_DIR);
    let mut promote = false;
    let mut since: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut scoped = false;

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--runner" => {
                let raw = take_opt_val(args, &mut i, inline_val, "--runner")?;
                runner = ConformanceRunner::parse(raw)?;
            }
            "--e2e-bin" => {
                e2e_bin = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--e2e-bin")?);
            }
            "--sonobuoy-bin" => {
                sonobuoy_bin =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--sonobuoy-bin")?);
            }
            "--kubeconfig" => {
                kubeconfig = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--kubeconfig",
                )?));
            }
            "--kube-api-content-type" => {
                wire_content_type =
                    take_opt_val(args, &mut i, inline_val, "--kube-api-content-type")?.to_owned();
            }
            "--focus" => {
                focus = take_opt_val(args, &mut i, inline_val, "--focus")?.to_owned();
            }
            "--skip" => {
                skip = Some(take_opt_val(args, &mut i, inline_val, "--skip")?.to_owned());
            }
            "--nodes" => {
                let raw = take_opt_val(args, &mut i, inline_val, "--nodes")?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("--nodes must be a positive integer (got `{raw}`)"))?;
                if parsed == 0 {
                    return Err("--nodes must be >= 1".to_owned());
                }
                nodes = Some(parsed);
            }
            "--extra-arg" => {
                extra_args.push(take_opt_val(args, &mut i, inline_val, "--extra-arg")?.to_owned());
            }
            "--ledger" => {
                ledger_path = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--archive-dir" => {
                archive_dir =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--archive-dir")?);
            }
            "--run-id" => {
                run_id = Some(take_opt_val(args, &mut i, inline_val, "--run-id")?.to_owned());
            }
            "--promote" => {
                promote = true;
                i += 1;
            }
            "--scoped" => {
                scoped = true;
                i += 1;
            }
            "--since" => {
                since = Some(take_opt_val(args, &mut i, inline_val, "--since")?.to_owned());
            }
            "-h" | "--help" => {
                print!("{RATCHET_USAGE}");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet run`"
                ));
            }
        }
    }

    let config = RunConfig {
        runner,
        e2e_bin,
        sonobuoy_bin,
        kubeconfig,
        wire_content_type,
        focus,
        skip,
        nodes,
        extra_args,
        ledger_path,
        archive_dir,
        promote,
        since,
        run_id,
        scoped,
    };

    let (eval, archived) = conformance_ratchet::execute_conformance_run(&config)?;
    println!(
        "conformance-ratchet archived run `{}` -> {}",
        eval.summary.run_id,
        archived.run_dir.display()
    );

    if !eval.summary.scoped && eval.summary.observed_ledger_total < eval.summary.ledger_total {
        eprintln!(
            "conformance-ratchet warning: full-suite run observed {}/{} tracked ledger tests (pass `--scoped` for intentional partial focus runs)",
            eval.summary.observed_ledger_total, eval.summary.ledger_total
        );
    }

    if !eval.is_ok() {
        eprintln!(
            "conformance-ratchet FAILED with {} regression(s):",
            eval.summary.regression_count
        );
        for reg in &eval.summary.regressions {
            eprintln!("  - {}", reg.reason);
        }
        return Err(format!(
            "{} conformance ratchet regression(s) (see {})",
            eval.summary.regression_count,
            archived.summary_json.display()
        ));
    }

    println!(
        "conformance-ratchet run OK (runner={}, wire={}): {} ledger tests, {} -> {} pass (+{} newly passing, promoted={})",
        eval.summary.runner,
        eval.summary.wire_content_type,
        eval.summary.ledger_total,
        eval.summary.ledger_passed_before,
        eval.summary.ledger_passed_after,
        eval.summary.newly_passed_count,
        eval.summary.promoted,
    );
    Ok(())
}

fn run_ratchet_verify(args: &[String]) -> Result<(), String> {
    let mut ledger_path = PathBuf::from("conformance/ledger.toml");
    let mut report_path: Option<PathBuf> = None;
    let mut ginkgo_json_path: Option<PathBuf> = None;
    let mut junit_xml_path: Option<PathBuf> = None;
    let mut promote = false;
    let mut scoped = false;
    let mut since: Option<String> = None;
    let mut archive_dir: Option<PathBuf> = None;
    let mut run_id_override: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--ledger" => {
                ledger_path = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--report" => {
                report_path = Some(PathBuf::from(take_opt_val(
                    args, &mut i, inline_val, "--report",
                )?));
            }
            "--ginkgo-json" => {
                ginkgo_json_path = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--ginkgo-json",
                )?));
            }
            "--junit-xml" => {
                junit_xml_path = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--junit-xml",
                )?));
            }
            "--promote" => {
                promote = true;
                i += 1;
            }
            "--scoped" => {
                scoped = true;
                i += 1;
            }
            "--since" => {
                since = Some(take_opt_val(args, &mut i, inline_val, "--since")?.to_owned());
            }
            "--archive-dir" => {
                archive_dir = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--archive-dir",
                )?));
            }
            "--run-id" => {
                run_id_override =
                    Some(take_opt_val(args, &mut i, inline_val, "--run-id")?.to_owned());
            }
            "-h" | "--help" => {
                print!("{RATCHET_USAGE}");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet verify`"
                ));
            }
        }
    }

    if report_path.is_none() && ginkgo_json_path.is_none() && junit_xml_path.is_none() {
        return Err(
            "`conformance-ratchet verify` requires `--report <path>`, `--ginkgo-json <path>`, or `--junit-xml <path>`"
                .to_owned(),
        );
    }

    if report_path.is_some() && (ginkgo_json_path.is_some() || junit_xml_path.is_some()) {
        return Err(
            "`--report` cannot be combined with `--ginkgo-json` or `--junit-xml` \
             (pass either `--report <path>` alone, or `--ginkgo-json` and/or `--junit-xml`)"
                .to_owned(),
        );
    }

    let mut raw_ginkgo_json: Option<String> = None;
    let mut raw_junit_xml: Option<String> = None;

    if let Some(ref p) = ginkgo_json_path {
        raw_ginkgo_json = Some(
            fs::read_to_string(p)
                .map_err(|err| format!("failed to read `{}`: {err}", p.display()))?,
        );
    }
    if let Some(ref p) = junit_xml_path {
        raw_junit_xml = Some(
            fs::read_to_string(p)
                .map_err(|err| format!("failed to read `{}`: {err}", p.display()))?,
        );
    }

    let parsed = match (raw_ginkgo_json.as_deref(), raw_junit_xml.as_deref()) {
        (Some(json), Some(xml)) => {
            let json_rep = conformance_ratchet::parse_ginkgo_json(json)?;
            let junit_rep = conformance_ratchet::parse_junit_xml(xml)?;
            conformance_ratchet::merge_parsed_reports(json_rep, junit_rep)
        }
        (Some(json), None) => conformance_ratchet::parse_ginkgo_json(json)?,
        (None, Some(xml)) => conformance_ratchet::parse_junit_xml(xml)?,
        (None, None) => {
            let p = report_path.as_ref().expect("checked non-empty input above");
            let raw = fs::read_to_string(p)
                .map_err(|err| format!("failed to read `{}`: {err}", p.display()))?;
            let rep = conformance_ratchet::parse_report_auto(&raw, Some(p))?;
            match rep.format {
                ReportFormat::GinkgoJson => raw_ginkgo_json = Some(raw),
                ReportFormat::JunitXml => raw_junit_xml = Some(raw),
                ReportFormat::DryRunText => {}
            }
            rep
        }
    };

    let baseline = ledger::load_ledger(&ledger_path)?;
    let unix_secs = conformance_ratchet::current_unix_secs();
    let compact_ts = conformance_ratchet::format_utc_compact(unix_secs);
    let iso_ts = conformance_ratchet::format_utc_iso(unix_secs);
    let git_sha = conformance_ratchet::detect_git_short_sha(&ledger_path);
    let default_run_id = format!("{compact_ts}-{git_sha}");
    let requested_run_id = run_id_override.as_deref().unwrap_or(&default_run_id);

    let since_default = if git_sha != "nogit" {
        git_sha.clone()
    } else {
        conformance_ratchet::format_utc_date(unix_secs)
    };
    let since_stamp = since.as_deref().unwrap_or(&since_default);

    // Evaluate BEFORE creating any archive directory so rejected inputs
    // (dry-run reports, empty reports, invalid ledger, zero ledger coverage)
    // leave zero stray archive directories.
    let mut eval = conformance_ratchet::evaluate_report(
        &baseline,
        &parsed,
        &EvaluationContext {
            promote,
            since_stamp,
            run_id: requested_run_id,
            timestamp_utc: &iso_ts,
            git_sha: &git_sha,
            runner_label: "verify",
            runner_exit_code: None,
            scoped,
        },
    )?;

    if !eval.summary.scoped && eval.summary.observed_ledger_total < eval.summary.ledger_total {
        eprintln!(
            "conformance-ratchet warning: full-suite verify observed {}/{} tracked ledger tests (pass `--scoped` for intentional partial focus runs)",
            eval.summary.observed_ledger_total, eval.summary.ledger_total
        );
    }

    if let Some(ref dir) = archive_dir {
        let (final_run_id, run_dir) =
            conformance_ratchet::create_unique_run_dir(dir, requested_run_id)?;
        let mut run_dir_guard = conformance_ratchet::ArchiveDirGuard::new(run_dir.clone());
        eval.summary.run_id = final_run_id.clone();
        eval.diff.run_id = final_run_id;
        let archived = conformance_ratchet::write_archived_run(
            &run_dir,
            &parsed,
            raw_ginkgo_json.as_deref(),
            raw_junit_xml.as_deref(),
            &eval,
        )?;
        run_dir_guard.disarm();
        println!(
            "conformance-ratchet archived run `{}` -> {}",
            eval.summary.run_id,
            archived.run_dir.display()
        );
    }

    if !eval.is_ok() {
        eprintln!(
            "conformance-ratchet verify FAILED with {} regression(s):",
            eval.summary.regression_count
        );
        for reg in &eval.summary.regressions {
            eprintln!("  - {}", reg.reason);
        }
        return Err(format!(
            "{} conformance ratchet regression(s)",
            eval.summary.regression_count
        ));
    }

    if promote && eval.summary.promoted {
        conformance_ratchet::apply_promotions_to_ledger(&ledger_path, &eval.diff.promotions)?;
    }

    println!(
        "conformance-ratchet verify OK ({}, wire={}): {} ledger tests, {} -> {} pass (+{} newly passing, promoted={})",
        ledger_path.display(),
        eval.summary.wire_content_type,
        eval.summary.ledger_total,
        eval.summary.ledger_passed_before,
        eval.summary.ledger_passed_after,
        eval.summary.newly_passed_count,
        eval.summary.promoted,
    );
    Ok(())
}
