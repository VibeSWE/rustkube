//! `rustkube-rt --anchor NAME --run-dir DIR [--launch PATH] [--isolation full|none]
//! [--cgroup-parent DIR] [--log-root DIR] [--allow-uid UID]... [--max-log-size BYTES]
//! [--max-log-files N] [--journal-max-bytes BYTES] [--ring-events N]
//! [--exit-info auto|fallback]`
//!
//! Normally spawned (and respawned) by `rustkube-anchor`, which sets
//! `RK_RT_GENERATION`; see [`rustkube_rt::rt::main_with_args`].

#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(rustkube_rt::rt::main_with_args(
        std::env::args_os().skip(1).collect(),
    ))
}
