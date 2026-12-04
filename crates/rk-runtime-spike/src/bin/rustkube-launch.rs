//! `rustkube-launch --id ID [--ns none|root|userns] [--cgroup-parent DIR] -- ARGV...`
//!
//! fd 0 must be the `SOCK_SEQPACKET` socket rt passed; see `rk_runtime_spike::launch`.

use std::io::Write;
use std::process::ExitCode;

use rk_runtime_spike::launch::{LaunchArgs, run};

fn main() -> ExitCode {
    let res =
        LaunchArgs::parse(std::env::args_os().skip(1)).and_then(|a| run(std::io::stdin(), &a));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "rustkube-launch: {e}");
            ExitCode::FAILURE
        }
    }
}
