//! # `rustkube` — the multicall RustKube binary
//!
//! ```text
//! rustkube ctl snapshot save    <FILE> --data-dir DIR [--from-checkpoint] [--force] [-o json]
//! rustkube ctl snapshot save    <FILE> --ha-data-dirs D1,D2,D3 --fence-rev R [--ha-voter-count N]
//! rustkube ctl snapshot restore <FILE> --data-dir DIR --name NODE [--initial-cluster n1=URL,…]
//!                                      [--cluster-id ID] [--initial-cluster-token T] [--force]
//! rustkube ctl snapshot restore <FILE> --data-dir-root ROOT --initial-cluster n1=URL,n2=URL,n3=URL
//! rustkube ctl snapshot voter-id <DATA_DIR> --voter-id N --cluster-token T  (F-120, offline)
//! rustkube ctl snapshot verify  <FILE> [-o json]
//! rustkube ctl snapshot status  <FILE> [-o json]
//! rustkube ctl pods [--runtime-socket PATH] [-o json] [-q]
//! rustkube ctl ps   [--runtime-socket PATH] [-a|--all] [--pod UID] [-o json] [-q]
//! rustkube ctl logs [--runtime-socket PATH] [--tail N] [-t|--timestamps] <CONTAINER-ID>
//! rustkube ctl exec [--runtime-socket PATH] [-i] [-t] <CONTAINER-ID> [--] <CMD> [ARG…]
//! rustkube migrate import-snapshot <SOURCE> --data-dir DIR [--format F] [--dry-run] [--force] [-o json]
//! rustkube server --single-node [OPTIONS]     (also: rustkube --single-node [OPTIONS])
//! rustkube agent --server URL --ca-cert PEM --bootstrap-token ID.SECRET --node-name NAME [OPTIONS]
//! rustkube scheduler --kubeconfig PATH [--scheduler-name rustkube] [--shadow-default-scheduler] [OPTIONS]
//! rustkube controller-manager --shadow-read-only --kubeconfig FILE [OPTIONS]
//! rustkube install-service [--agent --server URL --ca-cert PATH [--token-file PATH] [--node-name NAME]] [--print] [--no-start]
//! rustkube uninstall [--dry-run] [--keep-data] [--bin PATH] [-o json]
//! rustkube features [-o json]
//! ```
//!
//! `install-service` writes this binary's systemd unit(s) (see [`service`]),
//! `uninstall` removes every trace of an install from the host (see
//! [`uninstall`]: a pure, unit-tested plan; `--dry-run` prints it), and
//! `features` reports the capabilities units depend on (see [`features`]).
//!
//! `ctl pods|ps|logs|exec` inspect the **native runtime** (see [`native`]): the
//! native `rustkube-rt` runtime exposes no CRI facade by design, so `rustkube ctl pods`,
//! `rustkube ctl ps`, `rustkube ctl logs` and `rustkube ctl exec` are the
//! `crictl pods|ps|logs|exec` equivalent, speaking the rt API on its socket
//! (`--runtime-socket`, default `/run/rustkube/rt.sock`); `exec` propagates the remote
//! exit code verbatim and `logs` keeps stdout/stderr records on stdout/stderr.
//!
//! `scheduler` runs `rk-scheduler` against an existing cluster as a secondary
//! scheduler (`schedulerName: rustkube`) plus a read-only shadow of the
//! default scheduler (see [`scheduler`]).
//!
//! `controller-manager --shadow-read-only` runs the RustKube Deployment /
//! ReplicaSet / EndpointSlice controllers against a live cluster without ever
//! writing to it and reports per-controller semantic diffs (see [`shadow`]).
//!
//! `agent` joins this host as a remote worker node (see [`agent`]): kubelet TLS
//! bootstrap through a `certificates.k8s.io/v1` CSR, an mTLS kubelet, and live
//! client-certificate rotation.
//!
//! `migrate import-snapshot` imports an etcd v3 snapshot, a K3s / kine SQLite
//! `state.db` or a JSON bundle into a fresh `rustkube-server-single` data dir (see
//! [`migrate`]).
//!
//! `server` runs the server in this process, and with `--spawn-runtime` the
//! node runtime (anchor, rt, launch) is this same executable: one file is the
//! whole node (see [`multicall`], [`server`]). The historical binary names
//! (`rustkube-server-single`, `rustkube-anchor`, `rustkube-rt`,
//! `rustkube-launch`) work as symlinks / hard links to `rustkube`.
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
//! "message"}}` — and nothing on stderr, **including for every usage error** (exit `2`,
//! always `kind` `"usage"`: bad flags, a malformed `--initial-cluster`, an invalid
//! cluster ID or node name, and a non-UTF-8 argument — the JSON request is detected on
//! the raw `OsString` argv before any decoding). A flag that takes a value never swallows the next option
//! (`--data-dir --force` is a usage error); write `--flag=-value` to pass a value that
//! starts with `-`.
//!
//! The restore drill (save → verify off-host → restore 1 or 3 voters → start → check) is
//! documented on [`rk_raft_store_snapshot`]; [`snapshot::USAGE`] is the `--help` text.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

pub mod agent;
pub mod colocation;
pub mod features;
pub mod hostroles;
pub mod json;
pub mod migrate;
pub mod multicall;
pub mod native;
pub mod quiesce;
pub mod scheduler;
pub mod server;
pub mod serverconfig;
pub mod service;
pub mod shadow;
pub mod snapshot;
mod testhook;
pub mod uninstall;

// Separate attributes: clippy treats only a plain `cfg(test)` as test code.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod install_sh_tests;

/// Exit code of a usage error.
pub const EXIT_USAGE: u8 = 2;

/// Top-level usage.
pub const USAGE: &str = "\
usage: rustkube <command> …

commands:
  ctl snapshot save|restore|verify|status   portable, checksummed store snapshots
  ctl pods|ps|logs|exec                     inspect the native rustkube-rt runtime (no CRI facade)
                                            over --runtime-socket (default /run/rustkube/rt.sock)
  migrate import-snapshot <SOURCE>          import an etcd / K3s state.db / JSON snapshot
  migrate export-snapshot <RKSNAP>          export a verified RKSNAP to a K3s etcd v3 snapshot
  migrate verify-export   <SNAPSHOT>        verify an exported K3s etcd snapshot + manifest
  server [OPTIONS]                          run single-node or 3-voter HA control plane; with
                                            --spawn-runtime this binary is the node runtime too
  ha-pki --out DIR [--voters 1,2,3]         mint shared cluster PKI + Raft peer mTLS identities
  agent [OPTIONS]                           join a control plane as a worker node
  scheduler [OPTIONS]                       secondary scheduler + read-only shadow mode
  controller-manager --shadow-read-only …   read-only controller shadow diff against a live cluster
  install-service [--agent --server URL --ca-cert PATH]
                                            write, enable and start the systemd unit(s) (--print
                                            to only show them)
  uninstall [--dry-run] [--keep-data]       remove RustKube from this host (never touches K3s)
  features [-o json]                        capabilities of this binary (unit KillMode etc.)

run `rustkube ctl snapshot --help`, `rustkube ctl <pods|ps|logs|exec> --help` or
`rustkube migrate --help` for details.
";

/// Runs the CLI on `args` (`args[0]` is the program name) and returns the exit code.
/// Never panics on bad input; all output goes to `out` / `err`.
pub fn run(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let prog = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("rustkube");
    // `server` and the runtime roles are dispatched by `main` ([`multicall`])
    // before this CLI runs.
    // Scanned on the raw arguments, before UTF-8 decoding can fail.
    let as_json = wants_json_os(args.get(1..).unwrap_or_default());
    let mut argv: Vec<String> = Vec::with_capacity(args.len() + 1);
    if prog == "rustkube-ctl" {
        argv.push("ctl".to_owned());
    }
    for a in args.iter().skip(1) {
        match a.to_str() {
            Some(s) => argv.push(s.to_owned()),
            None => {
                return usage_or_json(
                    out,
                    err,
                    as_json,
                    "rustkube",
                    &format!("argument {a:?} is not valid UTF-8"),
                    USAGE,
                );
            }
        }
    }
    match argv.split_first() {
        Some((cmd, rest)) if cmd == "ctl" => match rest.split_first() {
            Some((sub, rest)) if sub == "snapshot" => snapshot::run(rest, out, err),
            Some((sub, rest)) if native::is_subcommand(sub) => native::run(sub, rest, out, err),
            Some((h, _)) if h == "-h" || h == "--help" => help(out, USAGE),
            _ => usage_or_json(
                out,
                err,
                as_json,
                "ctl",
                "unknown `ctl` command (expected `snapshot`, `pods`, `ps`, `logs` or `exec`)",
                USAGE,
            ),
        },
        Some((cmd, rest)) if cmd == "agent" => agent::run(rest, out, err),
        Some((cmd, rest)) if cmd == "migrate" => migrate::run(rest, out, err),
        Some((cmd, rest)) if cmd == "scheduler" => scheduler::run(rest, out, err),
        Some((cmd, rest)) if cmd == "controller-manager" => shadow::run(rest, out, err),
        Some((cmd, rest)) if cmd == "install-service" => service::run(rest, out, err),
        Some((cmd, rest)) if cmd == "uninstall" => uninstall::run(rest, out, err),
        Some((cmd, rest)) if cmd == "features" || cmd == "--features" => {
            features::run(rest, out, err)
        }
        Some((h, _)) if h == "-h" || h == "--help" || h == "help" => help(out, USAGE),
        Some((v, _)) if v == "--version" || v == "version" => {
            help(out, concat!("rustkube ", env!("CARGO_PKG_VERSION"), "\n"))
        }
        _ => usage_or_json(
            out,
            err,
            as_json,
            "rustkube",
            "missing or unknown command",
            USAGE,
        ),
    }
}

/// `true` when `args` ask for JSON output (`-o json`, `--output json`, `-o=json`,
/// `--output=json`) — scanned independently of full parsing, so a usage error is still
/// reported in the format the caller asked for.
#[must_use]
pub fn wants_json(args: &[String]) -> bool {
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => {
                if it.peek().is_some_and(|v| *v == "json") {
                    return true;
                }
            }
            "-o=json" | "--output=json" => return true,
            _ => {}
        }
    }
    false
}

/// [`wants_json`] over raw (possibly non-UTF-8) arguments.
#[must_use]
pub fn wants_json_os(args: &[OsString]) -> bool {
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        if a == "-o" || a == "--output" {
            if it.peek().is_some_and(|v| *v == "json") {
                return true;
            }
        } else if a == "-o=json" || a == "--output=json" {
            return true;
        }
    }
    false
}

/// A usage error ([`EXIT_USAGE`]): as the one JSON object on `out` when `as_json`, else
/// as text on `err`.
pub(crate) fn usage_or_json(
    out: &mut dyn Write,
    err: &mut dyn Write,
    as_json: bool,
    command: &str,
    msg: &str,
    text: &str,
) -> u8 {
    if !as_json {
        return usage(err, msg, text);
    }
    let body = json::Obj::new()
        .str("kind", "usage")
        .num("exit_code", u64::from(EXIT_USAGE))
        .str("message", msg)
        .finish();
    let o = json::Obj::new()
        .bool("ok", false)
        .str("command", command)
        .raw("error", &body)
        .finish();
    drop(writeln!(out, "{o}"));
    EXIT_USAGE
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
