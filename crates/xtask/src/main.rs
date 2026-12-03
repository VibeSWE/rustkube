//! CLI entry point for `cargo xtask`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use xtask::dep_lint;
use xtask::ledger;

const USAGE: &str = "\
Usage: cargo xtask <command> [options]

Commands:
  dep-lint [--metadata-json <path>] [--manifest-path <path>]
      Enforce the strict 4-tier Cargo workspace DAG and ADR-020 dependency hygiene.

  ledger-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
  conformance-check [--ledger <path>] [--baseline <path>] [--base-ref <git-ref>]
      Validate conformance/ledger.toml and enforce the monotonic pass-only ratchet.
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
