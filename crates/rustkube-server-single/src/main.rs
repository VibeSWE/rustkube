//! `rustkube-server-single`: the single-node / HA RustKube server (also
//! `rustkube server`); see [`rustkube_server_single::entry`].

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    rustkube_server_single::entry::run(&args)
}
