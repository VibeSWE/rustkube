//! CLI entry point for `kubectl/dev xtask`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use kctl_xtask::{
    default_workspace_root, run_conformance_check, run_dep_lint, run_doc_lint, run_perf_lint,
};

const USAGE: &str = "\
Usage: ./dev xtask <command> [--root <dir>]

Commands:
  doc-lint           Verify zero stray Markdown files exist inside kubectl/
  dep-lint           Verify 4-tier DAG, hot opt-level=3 purity, and zero rustkube dependencies
  perf-lint          Verify zero production unsafe, BCE comments, test binary budgets & hot guards
  conformance-check  Validate tools/conformance/ledger.toml schema, statuses, and unique test IDs
  ci-fast            Run doc-lint, dep-lint, perf-lint, and conformance-check with timings
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };

    let mut root = default_workspace_root();
    let mut i = 1usize;
    while let Some(arg) = args.get(i).map(String::as_str) {
        if arg == "--root" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("error: --root requires a path");
                return ExitCode::from(2);
            };
            root = PathBuf::from(val);
            i += 2;
        } else if arg == "-h" || arg == "--help" {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        } else {
            eprintln!("error: unknown option `{arg}`");
            return ExitCode::from(2);
        }
    }

    match cmd {
        "doc-lint" => run_one("doc-lint", || {
            run_doc_lint(&root).map(|()| "0 markdown violations".to_owned())
        }),
        "dep-lint" => run_one("dep-lint", || {
            run_dep_lint(&root).map(|n| format!("{n} crate(s) clean, 0 rustkube deps"))
        }),
        "perf-lint" => run_one("perf-lint", || {
            run_perf_lint(&root).map(|n| format!("{n} source file(s) clean"))
        }),
        "conformance-check" => run_one("conformance-check", || {
            run_conformance_check(&root).map(|s| {
                format!(
                    "{} test(s) valid ({} pass, {} pending)",
                    s.total, s.pass, s.pending
                )
            })
        }),
        "ci-fast" => {
            let start = Instant::now();
            let steps: [(&str, Result<String, Vec<String>>); 4] = [
                (
                    "doc-lint",
                    run_doc_lint(&root).map(|()| "0 markdown violations".to_owned()),
                ),
                (
                    "dep-lint",
                    run_dep_lint(&root).map(|n| format!("{n} crate(s) clean, 0 rustkube deps")),
                ),
                (
                    "perf-lint",
                    run_perf_lint(&root).map(|n| format!("{n} source file(s) clean")),
                ),
                (
                    "conformance-check",
                    run_conformance_check(&root).map(|s| {
                        format!(
                            "{} test(s) valid ({} pass, {} pending)",
                            s.total, s.pass, s.pending
                        )
                    }),
                ),
            ];
            let mut failed = false;
            for (name, res) in steps {
                match res {
                    Ok(summary) => println!("kctl-xtask {name} OK: {summary}"),
                    Err(errs) => {
                        failed = true;
                        eprintln!("kctl-xtask {name} FAILED ({} error(s)):", errs.len());
                        for e in errs {
                            eprintln!("  - {e}");
                        }
                    }
                }
            }
            println!(
                "kctl-xtask ci-fast {} in {}ms",
                if failed { "FAILED" } else { "OK" },
                start.elapsed().as_millis()
            );
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown command `{other}`\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_one(name: &str, f: impl FnOnce() -> Result<String, Vec<String>>) -> ExitCode {
    let start = Instant::now();
    match f() {
        Ok(summary) => {
            println!(
                "kctl-xtask {name} OK ({}ms): {summary}",
                start.elapsed().as_millis()
            );
            ExitCode::SUCCESS
        }
        Err(errs) => {
            eprintln!("kctl-xtask {name} FAILED ({} error(s)):", errs.len());
            for e in errs {
                eprintln!("  - {e}");
            }
            ExitCode::from(1)
        }
    }
}
