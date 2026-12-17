//! `rustkube-server-single`: the single-node / HA RustKube server (also
//! `rustkube server`); see [`rustkube_server_single::entry`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use std::process::ExitCode;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    rustkube_server_single::entry::run(&args)
}
