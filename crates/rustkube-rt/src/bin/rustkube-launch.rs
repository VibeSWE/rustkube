//! `rustkube-launch container|exec|sandbox [FLAGS] [-- ARGV...]` (internal mode
//! `init` runs inside the container). fd 0 is the `SOCK_SEQPACKET` socket
//! rt passed for `container`/`exec`; see `rustkube_rt::launch`.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(rustkube_rt::launch::main_with_args(
        std::env::args_os().skip(1),
    ))
}
