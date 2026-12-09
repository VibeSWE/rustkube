//! `rustkube` multicall binary entry point; see [`rustkube::multicall`] and
//! [`rustkube::run`].

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Server and runtime roles first, before any other work (see `multicall`).
    if let Some((role, skip)) = rustkube::multicall::role(&args) {
        return rustkube::multicall::run_role(role, skip, args);
    }
    let code = rustkube::run(
        &args,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    ExitCode::from(code)
}
