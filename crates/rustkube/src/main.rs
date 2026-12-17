//! `rustkube` multicall binary entry point; see [`rustkube::multicall`] and
//! [`rustkube::run`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    // Resident `pidns-init` (PID 1 of `shareProcessNamespace: true` pods) runs
    // an indefinite `poll` loop: dispatch it before collecting `Vec<OsString>`
    // so no argv heap allocation stays pinned for the lifetime of the pod.
    let Some(args) = rustkube::multicall::take_pidns_init(std::env::args_os()).err() else {
        return rustkube::multicall::run_pidns_init();
    };
    // Server and runtime roles first, before any other work (see `multicall`).
    if let Some((role, skip)) = rustkube::multicall::role(&args) {
        return rustkube::multicall::run_role(role, skip, args);
    }
    // Unlocked handles (each write locks briefly): `rustkube agent` runs
    // here for its whole life, and a `StderrLock` held by this thread would
    // block every tokio worker's first log line forever (`std` locks are
    // reentrant only for the holder) — a worker agent then never starts its
    // default pod network and stays NotReady.
    let code = rustkube::run(&args, &mut std::io::stdout(), &mut std::io::stderr());
    ExitCode::from(code)
}
