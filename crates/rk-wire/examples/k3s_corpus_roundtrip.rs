//! Offline K3s corpus round-trip runner (`test-k3s-corpus-roundtrip`).
//!
//! Reads the corpus directory from `--corpus <dir>` or the `RK_K3S_CORPUS`
//! environment variable (never hard-coded) and verifies JSON + Protobuf
//! round-trip fidelity across every built-in Kubernetes GVR in `gvr-index.json`.

#[path = "../tests/support/corpus.rs"]
mod corpus;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: k3s_corpus_roundtrip [--corpus <dir>] (defaults to $RK_K3S_CORPUS)";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Run(PathBuf),
}

fn parse_cli_from<I, S>(
    args: I,
    env_corpus: Option<std::ffi::OsString>,
) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut args = args.into_iter().map(Into::into);
    let mut dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--corpus" {
            let Some(val) = args.next() else {
                return Err("--corpus requires a directory path".to_owned());
            };
            dir = Some(PathBuf::from(val));
        } else if arg == "--help" || arg == "-h" {
            return Ok(CliAction::Help);
        } else {
            return Err(format!("unexpected argument: {}", arg.to_string_lossy()));
        }
    }
    if let Some(d) = dir {
        return Ok(CliAction::Run(d));
    }
    env_corpus
        .filter(|v| !v.is_empty())
        .map(|v| CliAction::Run(PathBuf::from(v)))
        .ok_or_else(|| "set RK_K3S_CORPUS or pass --corpus <dir>".to_owned())
}

fn parse_cli() -> Result<CliAction, String> {
    parse_cli_from(
        std::env::args_os().skip(1),
        std::env::var_os("RK_K3S_CORPUS"),
    )
}

fn main() -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();

    let corpus_dir = match parse_cli() {
        Ok(CliAction::Help) => {
            writeln!(stdout, "{USAGE}").ok();
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(d)) => d,
        Err(msg) => {
            writeln!(stderr, "ERROR: {msg}").ok();
            return ExitCode::FAILURE;
        }
    };

    let report = match corpus::run_corpus(&corpus_dir) {
        Ok(r) => r,
        Err(msg) => {
            writeln!(stderr, "ERROR: {msg}").ok();
            return ExitCode::FAILURE;
        }
    };

    write!(stdout, "{}", report.format_summary()).ok();
    if report.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_help_returns_help_and_unknown_flag_errors() {
        assert_eq!(parse_cli_from(["--help"], None), Ok(CliAction::Help));
        assert_eq!(parse_cli_from(["-h"], None), Ok(CliAction::Help));
        assert!(parse_cli_from(["--unknown"], None).is_err());
        assert!(parse_cli_from(["--corpus"], None).is_err());
        assert_eq!(
            parse_cli_from(["--corpus", "/tmp/c"], None),
            Ok(CliAction::Run(PathBuf::from("/tmp/c")))
        );
    }
}
