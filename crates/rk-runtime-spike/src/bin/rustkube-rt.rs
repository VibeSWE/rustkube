//! `rustkube-rt --anchor NAME --launch PATH --log-dir DIR [--count N] [--ctl-dir DIR]
//! [--interval SECS] [--ns none|root|userns] [--cgroup-parent DIR]`
//!
//! `rustkube-rt --probe-exit N` just exits with `N` (self-spawned `PIDFD_INFO_EXIT`
//! probe child).

use std::io::Write;
use std::process::ExitCode;

use rk_runtime_spike::rt::{parse_args, run};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().and_then(|a| a.to_str()) == Some("--probe-exit") {
        let code = args
            .nth(1)
            .and_then(|v| v.to_str().and_then(|s| s.parse::<u8>().ok()))
            .unwrap_or(1);
        return ExitCode::from(code);
    }
    let generation = std::env::var("RK_RT_GENERATION")
        .ok()
        .and_then(|g| g.parse().ok())
        .unwrap_or(1);
    match parse_args(args, generation).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "rustkube-rt: {e}");
            ExitCode::FAILURE
        }
    }
}
