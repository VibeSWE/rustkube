//! # `rustkube` — the multicall RustKube binary
//!
//! ```text
//! rustkube ctl snapshot save    <FILE> --data-dir DIR [--from-checkpoint] [--force] [-o json]
//! rustkube ctl snapshot restore <FILE> --data-dir DIR --name NODE [--initial-cluster n1=URL,…]
//!                                      [--cluster-id ID] [--initial-cluster-token T] [--force]
//! rustkube ctl snapshot restore <FILE> --data-dir-root ROOT --initial-cluster n1=URL,n2=URL,n3=URL
//! rustkube ctl snapshot verify  <FILE> [-o json]
//! rustkube ctl snapshot status  <FILE> [-o json]
//! ```
//!
//! Invoked as `rustkube-ctl` (symlink / hard link), the leading `ctl` is implied.
//!
//! **Exit codes** (stable, scriptable): `0` success, `1` I/O or store failure, `2` usage
//! error, `3` snapshot corrupt, `4` refused for safety (non-empty target without
//! `--force`, existing output, symlink / `..` path, data dir locked by a running store,
//! cluster ID reused), `5` unsupported (newer snapshot format, TTL records).
//!
//! **Output:** human text by default; `-o json` / `--output json` prints exactly one JSON
//! object on stdout — `{"ok":true,…}` or `{"ok":false,"error":{"kind","exit_code",
//! "message"}}` — and nothing on stderr.
//!
//! The restore drill (save → verify off-host → restore 1 or 3 voters → start → check) is
//! documented on [`rk_raft_store_snapshot`]; [`snapshot::USAGE`] is the `--help` text.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

pub mod json;
pub mod snapshot;

/// Exit code of a usage error.
pub const EXIT_USAGE: u8 = 2;

/// Top-level usage.
pub const USAGE: &str = "\
usage: rustkube <command> …

commands:
  ctl snapshot save|restore|verify|status   portable, checksummed store snapshots

run `rustkube ctl snapshot --help` for details.
";

/// Runs the CLI on `args` (`args[0]` is the program name) and returns the exit code.
/// Never panics on bad input; all output goes to `out` / `err`.
pub fn run(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let prog = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("rustkube");
    let mut argv: Vec<String> = Vec::with_capacity(args.len() + 1);
    if prog == "rustkube-ctl" {
        argv.push("ctl".to_owned());
    }
    for a in args.iter().skip(1) {
        match a.to_str() {
            Some(s) => argv.push(s.to_owned()),
            None => {
                drop(writeln!(err, "rustkube: argument {a:?} is not valid UTF-8"));
                return EXIT_USAGE;
            }
        }
    }
    match argv.split_first() {
        Some((cmd, rest)) if cmd == "ctl" => match rest.split_first() {
            Some((sub, rest)) if sub == "snapshot" => snapshot::run(rest, out, err),
            Some((h, _)) if h == "-h" || h == "--help" => help(out, USAGE),
            _ => usage(err, "unknown `ctl` command (expected `snapshot`)", USAGE),
        },
        Some((h, _)) if h == "-h" || h == "--help" || h == "help" => help(out, USAGE),
        Some((v, _)) if v == "--version" || v == "version" => {
            help(out, concat!("rustkube ", env!("CARGO_PKG_VERSION"), "\n"))
        }
        _ => usage(err, "missing or unknown command", USAGE),
    }
}

/// Prints `text` to `out`; exit code `0`.
pub(crate) fn help(out: &mut dyn Write, text: &str) -> u8 {
    drop(out.write_all(text.as_bytes()));
    0
}

/// Prints a usage error to `err`; exit code [`EXIT_USAGE`].
pub(crate) fn usage(err: &mut dyn Write, msg: &str, text: &str) -> u8 {
    drop(writeln!(err, "rustkube: {msg}\n\n{text}"));
    EXIT_USAGE
}
