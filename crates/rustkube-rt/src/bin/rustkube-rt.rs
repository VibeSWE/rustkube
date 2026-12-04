//! `rustkube-rt --anchor NAME --run-dir DIR [--launch PATH] [--isolation full|none]
//! [--cgroup-parent DIR] [--log-root DIR] [--allow-uid UID]... [--max-log-size BYTES]
//! [--max-log-files N] [--journal-max-bytes BYTES] [--ring-events N]
//! [--exit-info auto|fallback]`
//!
//! Normally spawned (and respawned) by `rustkube-anchor`, which sets
//! `RK_RT_GENERATION`. `rustkube-rt --probe-exit N` just exits with `N` (the
//! self-spawned `PIDFD_INFO_EXIT` probe child).

use std::io::Write;
use std::process::ExitCode;

use rustkube_rt::rt::{RtConfig, run};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().and_then(|a| a.to_str()) == Some("--probe-exit") {
        let code = args
            .get(1)
            .and_then(|v| v.to_str().and_then(|s| s.parse::<u8>().ok()))
            .unwrap_or(1);
        return ExitCode::from(code);
    }
    let generation = std::env::var("RK_RT_GENERATION")
        .ok()
        .and_then(|g| g.parse().ok())
        .unwrap_or(1);
    match RtConfig::parse(args, generation).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "rustkube-rt: {e}");
            ExitCode::FAILURE
        }
    }
}
