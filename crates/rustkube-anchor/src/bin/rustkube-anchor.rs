//! `rustkube-anchor --socket NAME [--respawn-base-ms MS] [--respawn-max-ms MS]
//! [--max-slots N] [--client-sndbuf BYTES] -- RT_ARGV...`; see
//! [`rustkube_anchor::cli`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(rustkube_anchor::cli::main_with_args(
        std::env::args_os().skip(1),
    ))
}
