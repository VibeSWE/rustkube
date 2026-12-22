//! CLI entry point for `cargo xtask`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use xtask::conformance_ratchet::{
    self, ConformanceRunner, DEFAULT_ARCHIVE_DIR, DEFAULT_CONFORMANCE_FOCUS,
    DEFAULT_KUBERNETES_VERSION, EvaluationContext, ReportFormat, RunConfig,
};
use xtask::dep_lint;
use xtask::doc_lint::{self, DocLintOptions};
use xtask::ledger::{self, REQUIRED_WIRE_CONTENT_TYPE};
use xtask::perf_lint::{self, PerfLintOptions};

const USAGE: &str = "\
Usage: cargo xtask <command> [options]

Commands:
  apigen [--check | --measure [--cargo <path>]] [--root <dir>] [--manifest <path>]
      Generate Kubernetes API types and FieldDesc/SMP/defaults/KindEntry tables
      from the pinned IR in apigen/ir (offline); --check fails on stale output.
      --measure builds with --cargo, else $XTASK_CARGO, else $CARGO.

  doc-lint [--base-ref <git-ref>] [--root <path>]
      Enforce the strict no-markdown guardrail (only root AGENTS.md,
      README.md, and dashboard/ Pages content may be created or modified;
      historical docs/**/*.md are frozen).

  dep-lint [--metadata-json <path>] [--manifest-path <path>]
      Enforce the strict 4-tier Cargo workspace DAG, hot-vs-cold crate
      boundaries, and ADR-020 dependency hygiene.

  perf-lint [--strict] [--no-ratchet] [--write-baseline] [--asm] [--build]
            [--llvm-lines] [--type-sizes] [--root <path>]
      Scan workspace crates for hot-path bounds-check, allocation, SipHash,
      layout, monomorphization, and lock-hygiene hazards (ERRORs block CI;
      hot-crate WARNs may not exceed the per-crate ratchet baseline in
      crates/xtask/src/perf_lint_baseline.rs; other WARNs are advisory unless
      `--strict` is passed). `--write-baseline` regenerates that baseline.

  ledger-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
  conformance-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
      Validate conformance/ledger.toml and enforce the monotonic pass-only ratchet.

  ci-fast [--base-ref <git-ref>] [--ledger <path>] [--root <dir>]
      Run all 7 Tier-1 xtask guardrails (doc-lint, dep-lint, perf-lint,
      apigen --check, ledger-check, regen-surface --check, migration-ledger)
      in a single process with per-step timings.

  regen-surface [--check] [--served <snapshot.json> | --boot] [--root <dir>]
  regen-surface --merge <base> <ours> <theirs> | --resolve | --install-merge-driver
      Regenerate the `missing` list of tools/served-surface/surface.json
      (prune-only; git merge driver; see `regen-surface --help`).

  migration-ledger [--root <dir>]
      Check that every RBAC migration marker is reserved in
      migrations/ledger.toml and lands in ledger order.

  harness-check [--part <lint|harness|all>] [--jobs <N>] [--root <dir>]
      Run all Tier-1 Python/shell/JSON harness checks in parallel across CPU
      cores (native serde_json checks, single batched py_compile, parallel
      bash -n and unittest/self-test worker pool).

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
        --kubernetes-version <ver>    Kubernetes version tag (default: v1.37.4)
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
        "apigen" => xtask::apigen::parse_args(&rest)
            .and_then(|o| xtask::apigen::run(&o))
            .map(|report| print!("{report}")),
        "doc-lint" => run_doc_lint_cmd(&rest),
        "dep-lint" => run_dep_lint(&rest),
        "perf-lint" => run_perf_lint_cmd(&rest),
        "ledger-check" | "conformance-check" => run_ledger_check(&rest),
        "ci-fast" => run_ci_fast(&rest),
        "regen-surface" => run_regen_surface(&rest),
        "migration-ledger" => run_migration_ledger(&rest),
        "harness-check" => run_harness_check(&rest),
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

type GateResult = (&'static str, Result<(), String>, u128);

fn timed_gate(name: &'static str, f: impl FnOnce() -> Result<(), String>) -> GateResult {
    let start = Instant::now();
    let res = f();
    (name, res, start.elapsed().as_millis())
}

fn run_ci_fast(args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_ci_fast_options(args)? else {
        print!("{USAGE}");
        return Ok(());
    };

    let mut doc_args = Vec::new();
    let mut dep_args = Vec::new();
    let mut perf_args = Vec::new();
    let mut apigen_args = vec!["--check".to_owned()];
    let mut ledger_args = vec![
        "--ledger".to_owned(),
        opts.ledger_path.to_string_lossy().into_owned(),
    ];

    if let Some(ref root) = opts.root {
        let root_str = root.to_string_lossy().into_owned();
        doc_args.extend(["--root".to_owned(), root_str.clone()]);
        dep_args.extend([
            "--manifest-path".to_owned(),
            root.join("Cargo.toml").to_string_lossy().into_owned(),
        ]);
        perf_args.extend(["--root".to_owned(), root_str.clone()]);
        apigen_args.extend(["--root".to_owned(), root_str]);
    }
    if let Some(ref base_ref) = opts.base_ref {
        doc_args.extend(["--base-ref".to_owned(), base_ref.clone()]);
        ledger_args.extend(["--base-ref".to_owned(), base_ref.clone()]);
    }

    let total_start = Instant::now();
    let root = opts.root.unwrap_or_else(|| PathBuf::from("."));

    // All 7 ci-fast gates are read-only checks; run them concurrently across
    // OS threads and emit results in deterministic gate order.
    let mut gate_results: [Option<GateResult>; 7] = [None, None, None, None, None, None, None];

    std::thread::scope(|scope| {
        let handles = [
            scope.spawn(|| timed_gate("doc-lint", || run_doc_lint_cmd(&doc_args))),
            scope.spawn(|| timed_gate("dep-lint", || run_dep_lint(&dep_args))),
            scope.spawn(|| timed_gate("perf-lint", || run_perf_lint_cmd(&perf_args))),
            scope.spawn(|| {
                timed_gate("apigen --check", || {
                    xtask::apigen::parse_args(&apigen_args)
                        .and_then(|o| xtask::apigen::run(&o))
                        .map(|report| print!("{report}"))
                })
            }),
            scope.spawn(|| timed_gate("ledger-check", || run_ledger_check(&ledger_args))),
            scope.spawn(|| {
                timed_gate("regen-surface --check", || {
                    let o = xtask::served_surface::Options {
                        root: Some(root.clone()),
                        check: true,
                        ..xtask::served_surface::Options::default()
                    };
                    xtask::served_surface::run(&o).map(|r| println!("{r}"))
                })
            }),
            scope.spawn(|| {
                timed_gate("migration-ledger", || {
                    xtask::migration_ledger::check(&root).map(|r| println!("{r}"))
                })
            }),
        ];
        for (slot, handle) in gate_results.iter_mut().zip(handles) {
            *slot = Some(handle.join().unwrap_or((
                "ci-fast gate",
                Err("gate thread panicked".to_owned()),
                0,
            )));
        }
    });

    let mut failures = Vec::new();
    for (name, res, ms) in gate_results.into_iter().flatten() {
        match res {
            Ok(()) => println!("    [ci-fast] {name} OK ({ms} ms)"),
            Err(err) => {
                eprintln!("    [ci-fast] {name} FAILED ({ms} ms): {err}");
                failures.push(format!("{name}: {err}"));
            }
        }
    }

    let total_ms = total_start.elapsed().as_millis();
    if failures.is_empty() {
        println!("ci-fast OK: 7/7 gates passed ({total_ms} ms, parallel)");
        Ok(())
    } else {
        let failed = failures.len();
        eprintln!("ci-fast FAILED: {failed}/7 gate(s) failed ({total_ms} ms)");
        Err(format!(
            "{failed} ci-fast gate(s) failed: {}",
            failures.join("; ")
        ))
    }
}

struct CiFastOptions {
    base_ref: Option<String>,
    ledger_path: PathBuf,
    root: Option<PathBuf>,
}

fn parse_ci_fast_options(args: &[String]) -> Result<Option<CiFastOptions>, String> {
    let mut opts = CiFastOptions {
        base_ref: None,
        ledger_path: PathBuf::from("conformance/ledger.toml"),
        root: None,
    };
    let mut explicit_ledger = false;

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--base-ref" => {
                let val = take_opt_val(args, &mut i, inline_val, "--base-ref")?;
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    opts.base_ref = Some(trimmed.to_owned());
                }
            }
            "--ledger" => {
                opts.ledger_path =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
                explicit_ledger = true;
            }
            "--root" => {
                opts.root = Some(PathBuf::from(take_opt_val(
                    args, &mut i, inline_val, "--root",
                )?));
            }
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown option `{other}` for `ci-fast`")),
        }
    }

    if !explicit_ledger {
        if let Some(ref root) = opts.root {
            opts.ledger_path = root.join("conformance/ledger.toml");
        }
    }

    Ok(Some(opts))
}

fn run_harness_check(args: &[String]) -> Result<(), String> {
    let Some(opts) = xtask::harness_runner::parse_args(args)? else {
        print!("{}", xtask::harness_runner::USAGE);
        return Ok(());
    };
    xtask::harness_runner::run(&opts).map(|report| println!("{report}"))
}

fn run_regen_surface(args: &[String]) -> Result<(), String> {
    let Some(opts) = xtask::served_surface::parse_args(args)? else {
        print!("{}", xtask::served_surface::USAGE);
        return Ok(());
    };
    xtask::served_surface::run(&opts).map(|report| println!("{report}"))
}

fn run_migration_ledger(args: &[String]) -> Result<(), String> {
    let mut root = PathBuf::from(".");
    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--root" => root = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--root")?),
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option `{other}` for `migration-ledger`")),
        }
    }
    xtask::migration_ledger::check(&root).map(|report| println!("{report}"))
}

fn run_doc_lint_cmd(args: &[String]) -> Result<(), String> {
    let mut opts = DocLintOptions::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--base-ref" => {
                let val = take_opt_val(args, &mut i, inline_val, "--base-ref")?;
                if !val.trim().is_empty() {
                    opts.base_ref = Some(val.to_owned());
                }
            }
            "--root" => {
                opts.root = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--root")?);
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option `{other}` for `doc-lint`")),
        }
    }

    if opts.base_ref.is_none() {
        if let Ok(env_base) = env::var("CI_BASE_REF") {
            let trimmed = env_base.trim();
            if !trimmed.is_empty() {
                opts.base_ref = Some(trimmed.to_owned());
            }
        }
    }

    let report = doc_lint::run_doc_lint(&opts)?;
    let summary = report.format_summary();
    if report.is_ok() {
        print!("{summary}");
        Ok(())
    } else {
        eprint!("{summary}");
        Err(format!("{} doc-lint violation(s)", report.violations.len()))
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

fn run_perf_lint_cmd(args: &[String]) -> Result<(), String> {
    let mut opts = PerfLintOptions::default();
    let mut write_baseline = false;

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--strict" => {
                opts.strict = true;
                i += 1;
            }
            "--no-ratchet" => {
                opts.ratchet = false;
                i += 1;
            }
            "--write-baseline" => {
                write_baseline = true;
                opts.ratchet = false;
                i += 1;
            }
            "--asm" => {
                opts.asm = true;
                i += 1;
            }
            "--build" => {
                opts.build_for_asm = true;
                i += 1;
            }
            "--llvm-lines" => {
                opts.llvm_lines = true;
                i += 1;
            }
            "--type-sizes" => {
                opts.type_sizes = true;
                i += 1;
            }
            "--root" => {
                opts.root = PathBuf::from(take_opt_val(args, &mut i, inline_val, "--root")?);
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option `{other}` for `perf-lint`")),
        }
    }

    let report = perf_lint::run_perf_lint(&opts)?;
    if write_baseline {
        let counts = perf_lint::hot_warn_counts(&report.findings, &report.hot_crates);
        let cold_counts = xtask::perf_lint_security::cold_warn_counts(
            &report.findings,
            &report.crates,
            &report.hot_crates,
        );
        let test_bins = perf_lint::integration_test_binary_counts(&report.findings);
        let file_ceils = perf_lint::source_file_line_ceilings(&report.findings);
        let path = opts.root.join(perf_lint::HOT_WARN_BASELINE_PATH);
        let tmp = path.with_extension("rs.tmp");
        let rendered =
            perf_lint::render_full_baseline(&counts, &cold_counts, &test_bins, &file_ceils);
        fs::write(&tmp, rendered)
            .map_err(|e| format!("failed to write `{}`: {e}", tmp.display()))?;
        // PERF-ALLOW(unfsynced-dir-rename): developer-run checked-in baseline regenerator; git tracks final file
        fs::rename(&tmp, &path).map_err(|e| {
            format!(
                "failed to rename `{}` -> `{}`: {e}",
                tmp.display(),
                path.display()
            )
        })?;
        println!(
            "perf-lint: wrote {} hot-crate, {} cold-crate, {} test-binary, and {} source-file ratchet entries to {}",
            counts.len(),
            cold_counts.len(),
            test_bins.len(),
            file_ceils.len(),
            path.display()
        );
    }
    let summary = report.format_summary();
    if report.is_ok(opts.strict) {
        print!("{summary}");
        Ok(())
    } else {
        eprint!("{summary}");
        if report.error_count() > 0 {
            Err(format!(
                "{} perf-lint error(s) ({} warning(s))",
                report.error_count(),
                report.warn_count()
            ))
        } else if !report.ratchet_violations.is_empty() {
            Err(format!(
                "{} hot-crate perf-lint ratchet violation(s)",
                report.ratchet_violations.len()
            ))
        } else {
            Err(format!(
                "{} perf-lint warning(s) failed under `--strict`",
                report.warn_count()
            ))
        }
    }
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

struct SyncOptions {
    ledger_path: PathBuf,
    from_dry_run: Option<PathBuf>,
    ginkgo_json: Option<PathBuf>,
    junit_xml: Option<PathBuf>,
    e2e_bin: Option<PathBuf>,
    focus: String,
    k8s_version: Option<String>,
    tarball_sha256: Option<String>,
    conformance_only: bool,
    check_only: bool,
    help: bool,
}

fn parse_sync_options(args: &[String]) -> Result<SyncOptions, String> {
    let mut opts = SyncOptions {
        ledger_path: PathBuf::from("conformance/ledger.toml"),
        from_dry_run: None,
        ginkgo_json: None,
        junit_xml: None,
        e2e_bin: None,
        focus: DEFAULT_CONFORMANCE_FOCUS.to_owned(),
        k8s_version: None,
        tarball_sha256: None,
        conformance_only: true,
        check_only: false,
        help: false,
    };

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--ledger" => {
                opts.ledger_path =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--from-e2e-dry-run" => {
                opts.from_dry_run = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--from-e2e-dry-run",
                )?));
            }
            "--ginkgo-json" => {
                opts.ginkgo_json = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--ginkgo-json",
                )?));
            }
            "--junit-xml" => {
                opts.junit_xml = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--junit-xml",
                )?));
            }
            "--e2e-bin" => {
                opts.e2e_bin = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--e2e-bin",
                )?));
            }
            "--focus" => {
                take_opt_val(args, &mut i, inline_val, "--focus")?.clone_into(&mut opts.focus);
            }
            "--kubernetes-version" => {
                opts.k8s_version = Some(
                    take_opt_val(args, &mut i, inline_val, "--kubernetes-version")?.to_owned(),
                );
            }
            "--tarball-sha256" => {
                opts.tarball_sha256 =
                    Some(take_opt_val(args, &mut i, inline_val, "--tarball-sha256")?.to_owned());
            }
            "--all-tests" => {
                opts.conformance_only = false;
                i += 1;
            }
            "--check" => {
                opts.check_only = true;
                i += 1;
            }
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet sync`"
                ));
            }
        }
    }
    Ok(opts)
}

fn run_ratchet_sync(args: &[String]) -> Result<(), String> {
    let opts = parse_sync_options(args)?;
    if opts.help {
        print!("{RATCHET_USAGE}");
        return Ok(());
    }

    let source_count = usize::from(opts.from_dry_run.is_some())
        + usize::from(opts.ginkgo_json.is_some())
        + usize::from(opts.junit_xml.is_some())
        + usize::from(opts.e2e_bin.is_some());
    if source_count != 1 {
        return Err(
            "`conformance-ratchet sync` requires exactly one of `--from-e2e-dry-run`, `--ginkgo-json`, `--junit-xml`, or `--e2e-bin`"
                .to_owned(),
        );
    }

    let parsed = match (
        opts.from_dry_run,
        opts.ginkgo_json,
        opts.junit_xml,
        opts.e2e_bin,
    ) {
        (Some(path), _, _, _) => {
            let raw = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
            conformance_ratchet::parse_report_auto(&raw, Some(&path))?
        }
        (_, Some(path), _, _) => {
            let raw = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
            conformance_ratchet::parse_ginkgo_json(&raw)?
        }
        (_, _, Some(path), _) => {
            let raw = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
            conformance_ratchet::parse_junit_xml(&raw)?
        }
        (_, _, _, Some(bin)) => {
            let (rep, _raw) = conformance_ratchet::run_e2e_dry_run(&bin, &opts.focus)?;
            rep
        }
        (None, None, None, None) => {
            return Err("missing sync input source".to_owned());
        }
    };

    let existing = if opts.ledger_path.exists() {
        Some(ledger::load_ledger(&opts.ledger_path)?)
    } else {
        None
    };

    let target_k8s_version = opts
        .k8s_version
        .or_else(|| existing.as_ref().map(|l| l.kubernetes_version.clone()))
        .unwrap_or_else(|| DEFAULT_KUBERNETES_VERSION.to_owned());

    let sync = conformance_ratchet::sync_ledger(
        existing.as_ref(),
        &parsed,
        &target_k8s_version,
        opts.conformance_only,
    )?;

    if opts.check_only {
        if existing.as_ref() != Some(&sync.ledger) {
            return Err(format!(
                "ledger `{}` is out of sync (+{} added, -{} removed pending)",
                opts.ledger_path.display(),
                sync.added,
                sync.removed_pending
            ));
        }
        println!(
            "conformance-ratchet sync --check OK ({}, K8s {}): {} tests in sync",
            opts.ledger_path.display(),
            sync.ledger.kubernetes_version,
            sync.ledger.tests.len()
        );
        return Ok(());
    }

    let header = if opts.tarball_sha256.is_some() {
        conformance_ratchet::build_ledger_header(
            &target_k8s_version,
            opts.tarball_sha256.as_deref(),
        )
    } else if existing
        .as_ref()
        .is_some_and(|e| e.kubernetes_version == target_k8s_version)
    {
        ledger::read_leading_comments(&opts.ledger_path)
            .unwrap_or_else(|| conformance_ratchet::build_ledger_header(&target_k8s_version, None))
    } else {
        conformance_ratchet::build_ledger_header(&target_k8s_version, None)
    };
    ledger::write_ledger(&opts.ledger_path, &sync.ledger, Some(&header))?;

    println!(
        "conformance-ratchet sync OK ({}, K8s {}, wire {}): {} total (+{} added, {} pass preserved, {} pending preserved, -{} pending removed)",
        opts.ledger_path.display(),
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

fn parse_run_config(args: &[String]) -> Result<Option<RunConfig>, String> {
    let mut config = RunConfig {
        runner: ConformanceRunner::E2e,
        e2e_bin: PathBuf::from("e2e.test"),
        sonobuoy_bin: PathBuf::from("sonobuoy"),
        kubeconfig: None,
        wire_content_type: REQUIRED_WIRE_CONTENT_TYPE.to_owned(),
        focus: DEFAULT_CONFORMANCE_FOCUS.to_owned(),
        skip: None,
        nodes: None,
        extra_args: Vec::new(),
        ledger_path: PathBuf::from("conformance/ledger.toml"),
        archive_dir: PathBuf::from(DEFAULT_ARCHIVE_DIR),
        promote: false,
        since: None,
        run_id: None,
        scoped: false,
    };

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--runner" => {
                let raw = take_opt_val(args, &mut i, inline_val, "--runner")?;
                config.runner = ConformanceRunner::parse(raw)?;
            }
            "--e2e-bin" => {
                config.e2e_bin =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--e2e-bin")?);
            }
            "--sonobuoy-bin" => {
                config.sonobuoy_bin =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--sonobuoy-bin")?);
            }
            "--kubeconfig" => {
                config.kubeconfig = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--kubeconfig",
                )?));
            }
            "--kube-api-content-type" => {
                take_opt_val(args, &mut i, inline_val, "--kube-api-content-type")?
                    .clone_into(&mut config.wire_content_type);
            }
            "--focus" => {
                take_opt_val(args, &mut i, inline_val, "--focus")?.clone_into(&mut config.focus);
            }
            "--skip" => {
                config.skip = Some(take_opt_val(args, &mut i, inline_val, "--skip")?.to_owned());
            }
            "--nodes" => {
                let raw = take_opt_val(args, &mut i, inline_val, "--nodes")?;
                let parsed = raw.parse::<u32>().map_err(|err| {
                    format!("--nodes must be a positive integer (got `{raw}`): {err}")
                })?;
                if parsed == 0 {
                    return Err("--nodes must be >= 1".to_owned());
                }
                config.nodes = Some(parsed);
            }
            "--extra-arg" => {
                config
                    .extra_args
                    .push(take_opt_val(args, &mut i, inline_val, "--extra-arg")?.to_owned());
            }
            "--ledger" => {
                config.ledger_path =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--archive-dir" => {
                config.archive_dir =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--archive-dir")?);
            }
            "--run-id" => {
                config.run_id =
                    Some(take_opt_val(args, &mut i, inline_val, "--run-id")?.to_owned());
            }
            "--promote" => {
                config.promote = true;
                i += 1;
            }
            "--scoped" => {
                config.scoped = true;
                i += 1;
            }
            "--since" => {
                config.since = Some(take_opt_val(args, &mut i, inline_val, "--since")?.to_owned());
            }
            "-h" | "--help" => return Ok(None),
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet run`"
                ));
            }
        }
    }
    Ok(Some(config))
}

fn run_ratchet_run(args: &[String]) -> Result<(), String> {
    let Some(config) = parse_run_config(args)? else {
        print!("{RATCHET_USAGE}");
        return Ok(());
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

struct VerifyOptions {
    ledger_path: PathBuf,
    report_path: Option<PathBuf>,
    ginkgo_json_path: Option<PathBuf>,
    junit_xml_path: Option<PathBuf>,
    promote: bool,
    scoped: bool,
    since: Option<String>,
    archive_dir: Option<PathBuf>,
    run_id_override: Option<String>,
    help: bool,
}

fn parse_verify_options(args: &[String]) -> Result<VerifyOptions, String> {
    let mut opts = VerifyOptions {
        ledger_path: PathBuf::from("conformance/ledger.toml"),
        report_path: None,
        ginkgo_json_path: None,
        junit_xml_path: None,
        promote: false,
        scoped: false,
        since: None,
        archive_dir: None,
        run_id_override: None,
        help: false,
    };

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--ledger" => {
                opts.ledger_path =
                    PathBuf::from(take_opt_val(args, &mut i, inline_val, "--ledger")?);
            }
            "--report" => {
                opts.report_path = Some(PathBuf::from(take_opt_val(
                    args, &mut i, inline_val, "--report",
                )?));
            }
            "--ginkgo-json" => {
                opts.ginkgo_json_path = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--ginkgo-json",
                )?));
            }
            "--junit-xml" => {
                opts.junit_xml_path = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--junit-xml",
                )?));
            }
            "--promote" => {
                opts.promote = true;
                i += 1;
            }
            "--scoped" => {
                opts.scoped = true;
                i += 1;
            }
            "--since" => {
                opts.since = Some(take_opt_val(args, &mut i, inline_val, "--since")?.to_owned());
            }
            "--archive-dir" => {
                opts.archive_dir = Some(PathBuf::from(take_opt_val(
                    args,
                    &mut i,
                    inline_val,
                    "--archive-dir",
                )?));
            }
            "--run-id" => {
                opts.run_id_override =
                    Some(take_opt_val(args, &mut i, inline_val, "--run-id")?.to_owned());
            }
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            other => {
                return Err(format!(
                    "unknown option `{other}` for `conformance-ratchet verify`"
                ));
            }
        }
    }
    Ok(opts)
}

fn load_verify_reports(
    opts: &VerifyOptions,
) -> Result<
    (
        conformance_ratchet::ParsedReport,
        Option<String>,
        Option<String>,
    ),
    String,
> {
    if opts.report_path.is_none()
        && opts.ginkgo_json_path.is_none()
        && opts.junit_xml_path.is_none()
    {
        return Err(
            "`conformance-ratchet verify` requires `--report <path>`, `--ginkgo-json <path>`, or `--junit-xml <path>`"
                .to_owned(),
        );
    }

    if opts.report_path.is_some()
        && (opts.ginkgo_json_path.is_some() || opts.junit_xml_path.is_some())
    {
        return Err(
            "`--report` cannot be combined with `--ginkgo-json` or `--junit-xml` \
             (pass either `--report <path>` alone, or `--ginkgo-json` and/or `--junit-xml`)"
                .to_owned(),
        );
    }

    let mut raw_ginkgo_json = opts
        .ginkgo_json_path
        .as_ref()
        .map(|p| {
            fs::read_to_string(p).map_err(|err| format!("failed to read `{}`: {err}", p.display()))
        })
        .transpose()?;
    let mut raw_junit_xml = opts
        .junit_xml_path
        .as_ref()
        .map(|p| {
            fs::read_to_string(p).map_err(|err| format!("failed to read `{}`: {err}", p.display()))
        })
        .transpose()?;

    let parsed = match (raw_ginkgo_json.as_deref(), raw_junit_xml.as_deref()) {
        (Some(json), Some(xml)) => {
            let json_rep = conformance_ratchet::parse_ginkgo_json(json)?;
            let junit_rep = conformance_ratchet::parse_junit_xml(xml)?;
            conformance_ratchet::merge_parsed_reports(json_rep, junit_rep)
        }
        (Some(json), None) => conformance_ratchet::parse_ginkgo_json(json)?,
        (None, Some(xml)) => conformance_ratchet::parse_junit_xml(xml)?,
        (None, None) => {
            let p = opts
                .report_path
                .as_ref()
                .ok_or_else(|| "missing report path".to_owned())?;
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

    Ok((parsed, raw_ginkgo_json, raw_junit_xml))
}

fn run_ratchet_verify(args: &[String]) -> Result<(), String> {
    let opts = parse_verify_options(args)?;
    if opts.help {
        print!("{RATCHET_USAGE}");
        return Ok(());
    }

    let (parsed, raw_ginkgo_json, raw_junit_xml) = load_verify_reports(&opts)?;
    let baseline = ledger::load_ledger(&opts.ledger_path)?;
    let unix_secs = conformance_ratchet::current_unix_secs();
    let compact_ts = conformance_ratchet::format_utc_compact(unix_secs);
    let iso_ts = conformance_ratchet::format_utc_iso(unix_secs);
    let git_sha = conformance_ratchet::detect_git_short_sha(&opts.ledger_path);
    let default_run_id = format!("{compact_ts}-{git_sha}");
    let requested_run_id = opts.run_id_override.as_deref().unwrap_or(&default_run_id);

    let since_default = if git_sha != "nogit" {
        git_sha.clone()
    } else {
        conformance_ratchet::format_utc_date(unix_secs)
    };
    let since_stamp = opts.since.as_deref().unwrap_or(&since_default);

    // Evaluate BEFORE creating any archive directory so rejected inputs
    // (dry-run reports, empty reports, invalid ledger, zero ledger coverage)
    // leave zero stray archive directories.
    let mut eval = conformance_ratchet::evaluate_report(
        &baseline,
        &parsed,
        &EvaluationContext {
            promote: opts.promote,
            since_stamp,
            run_id: requested_run_id,
            timestamp_utc: &iso_ts,
            git_sha: &git_sha,
            runner_label: "verify",
            runner_exit_code: None,
            scoped: opts.scoped,
        },
    )?;

    if !eval.summary.scoped && eval.summary.observed_ledger_total < eval.summary.ledger_total {
        eprintln!(
            "conformance-ratchet warning: full-suite verify observed {}/{} tracked ledger tests (pass `--scoped` for intentional partial focus runs)",
            eval.summary.observed_ledger_total, eval.summary.ledger_total
        );
    }

    if let Some(ref dir) = opts.archive_dir {
        let (final_run_id, run_dir) =
            conformance_ratchet::create_unique_run_dir(dir, requested_run_id)?;
        let mut run_dir_guard = conformance_ratchet::ArchiveDirGuard::new(run_dir.clone());
        eval.summary.run_id.clone_from(&final_run_id);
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

    if opts.promote && eval.summary.promoted {
        conformance_ratchet::apply_promotions_to_ledger(&opts.ledger_path, &eval.diff.promotions)?;
    }

    println!(
        "conformance-ratchet verify OK ({}, wire={}): {} ledger tests, {} -> {} pass (+{} newly passing, promoted={})",
        opts.ledger_path.display(),
        eval.summary.wire_content_type,
        eval.summary.ledger_total,
        eval.summary.ledger_passed_before,
        eval.summary.ledger_passed_after,
        eval.summary.newly_passed_count,
        eval.summary.promoted,
    );
    Ok(())
}
