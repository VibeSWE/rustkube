//! `kctl` drop-in `kubectl` binary entry point.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::ffi::OsStr;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().collect();
    let Some((bin, rest)) = raw.split_first() else {
        return ExitCode::SUCCESS;
    };
    let kubectl_path = kctl::plugin::resolve_kubectl_path(OsStr::new(bin.as_str()));
    let bin_name = Path::new(bin)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("kctl");
    let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();

    match kctl::parse_args_with_bin(bin_name, &refs).and_then(|cmd| {
        kctl::execute_io_with_kubectl_path(cmd, &mut stdout, &mut stderr, &kubectl_path)
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if err.should_report() {
                let rendered = err.to_string();
                let write_res = if rendered.starts_with("Error from server") {
                    writeln!(stderr, "{rendered}")
                } else {
                    writeln!(stderr, "error: {rendered}")
                };
                if write_res.is_err() {
                    return ExitCode::from(err.exit_code());
                }
            }
            ExitCode::from(err.exit_code())
        }
    }
}
