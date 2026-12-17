//! `kctl` drop-in `kubectl` binary entry point.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = raw.iter().map(String::as_str).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();

    match kctl::parse_args(&refs).and_then(|cmd| kctl::execute(cmd, &mut stdout)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if writeln!(stderr, "error: {err}").is_err() {
                return ExitCode::from(err.exit_code());
            }
            ExitCode::from(err.exit_code())
        }
    }
}
