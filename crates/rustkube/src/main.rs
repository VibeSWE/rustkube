//! `rustkube` multicall binary entry point; see [`rustkube::multicall`] and
//! [`rustkube::run`].

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Server and runtime roles first, before any other work (see `multicall`).
    if let Some((role, skip)) = rustkube::multicall::role(&args) {
        return rustkube::multicall::run_role(role, skip, args);
    }
    // Unlocked handles (each write locks briefly): `rustkube agent` runs
    // here for its whole life, and a `StderrLock` held by this thread would
    // block every tokio worker's first log line forever (`std` locks are
    // reentrant only for the holder) — a worker agent then never starts its
    // default pod network and stays NotReady.
    // NEGATIVE CONTROL: the pre-F-148 entry (stdio locked across run).
    let code = rustkube::run(
        &args,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    ExitCode::from(code)
}
