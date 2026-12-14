//! `rustkube server --single-node …` / `rustkube --single-node …`: the
//! server ([`rustkube_server_single::entry`]) runs **in this process**; with
//! `--spawn-runtime` the anchor, rt and launch roles are this same
//! executable too (see [`crate::multicall`]), so one file is the whole node.

use std::ffi::OsString;
use std::process::ExitCode;

/// The server argv (excluding argv\[0\]) for `rustkube <args>`: `server …`,
/// `ha-pki …`, `preflight …`, and `csi-clear-stale-publication …` are passed
/// through unchanged; a bare `--single-node …` gets `server` prepended.
#[must_use]
pub fn server_args(args: &[OsString]) -> Vec<OsString> {
    let mut v = Vec::with_capacity(args.len() + 1);
    if args.first().is_none_or(|a| {
        a != "server" && a != "ha-pki" && a != "preflight" && a != "csi-clear-stale-publication"
    }) {
        v.push(OsString::from("server"));
    }
    v.extend(args.iter().cloned());
    v
}

/// `true` when `args` (excluding argv\[0\]) select the server (`server`,
/// `--single-node`, `ha-pki`, `preflight`, or `csi-clear-stale-publication`).
#[must_use]
pub fn is_server_invocation(args: &[OsString]) -> bool {
    args.first().is_some_and(|a| {
        a == "server"
            || a == "--single-node"
            || a == "ha-pki"
            || a == "preflight"
            || a == "csi-clear-stale-publication"
    })
}

/// Runs the server for `rustkube <args>` (`args` excluding argv\[0\]) in
/// this process, with the managed runtime taken from this executable.
pub fn run_server(args: &[OsString]) -> ExitCode {
    run_server_argv(server_args(args))
}

/// Runs the server with its own argv (excluding argv\[0\], i.e. `server …`),
/// as the legacy `rustkube-server-single` name does.
pub fn run_server_argv(argv: Vec<OsString>) -> ExitCode {
    let mut utf8 = Vec::with_capacity(argv.len());
    for a in argv {
        match a.into_string() {
            Ok(s) => utf8.push(s),
            Err(a) => {
                crate::multicall::write_stderr(&format!(
                    "error: argument {a:?} is not valid UTF-8\n"
                ));
                return ExitCode::from(crate::EXIT_USAGE);
            }
        }
    }
    // R4-4: a voter records what it runs with, for install-service.
    crate::colocation::record_server_argv(&utf8);
    #[cfg(unix)]
    if let Ok(exe) = std::env::current_exe() {
        rustkube_server_single::managed_rt::use_self_exe_runtime(exe);
    }
    rustkube_server_single::entry::run(&utf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn forwards_both_spellings() {
        assert!(is_server_invocation(&os(&["server", "--single-node"])));
        assert!(is_server_invocation(&os(&["server", "--disable-agent"])));
        assert!(is_server_invocation(&os(&[
            "server",
            "--ha-cluster",
            "--node-id",
            "1",
            "--initial-cluster",
            "1=127.0.0.1:2380",
            "--disable-agent",
            "--kms-key-file",
            "/etc/rk/kms.key",
        ])));
        assert!(is_server_invocation(&os(&["ha-pki", "--out", "/tmp/pki"])));
        assert!(is_server_invocation(&os(&["--single-node"])));
        assert!(!is_server_invocation(&os(&["ctl", "snapshot"])));
        assert!(!is_server_invocation(&[]));
        assert_eq!(
            server_args(&os(&["server", "--single-node", "--data-dir", "/d"])),
            os(&["server", "--single-node", "--data-dir", "/d"])
        );
        assert_eq!(
            server_args(&os(&[
                "server",
                "--disable-agent",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:2380",
                "--kms-key-file",
                "/k",
            ])),
            os(&[
                "server",
                "--disable-agent",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:2380",
                "--kms-key-file",
                "/k",
            ])
        );
        assert_eq!(
            server_args(&os(&["ha-pki", "--out", "/tmp/pki", "--voters", "1,2,3"])),
            os(&["ha-pki", "--out", "/tmp/pki", "--voters", "1,2,3"])
        );
        assert_eq!(
            server_args(&os(&["--single-node", "--spawn-runtime"])),
            os(&["server", "--single-node", "--spawn-runtime"])
        );
        // `rustkube server ... --reseal-encryption-marker` (KMS key rotation)
        // reaches the server binary unchanged.
        let reseal = os(&[
            "server",
            "--ha-cluster",
            "--disable-agent",
            "--kms-config",
            "/etc/rk/kms.json",
            "--reseal-encryption-marker",
        ]);
        assert!(is_server_invocation(&reseal));
        assert_eq!(server_args(&reseal), reseal);
    }
}
