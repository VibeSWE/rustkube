//! `rustkube server --single-node …` / `rustkube --single-node …`: forwards to
//! the `rustkube-server-single` binary installed next to `rustkube`.
//!
//! The multicall binary never links the server (`cargo xtask dep-lint`; only
//! `migrate` reuses the API server's storage codecs, offline): on Unix it
//! `execve`s the server in place, so signals, the exit code and the pid (for
//! `kill -TERM`) are the server's own.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The single-node server binary `rustkube server` forwards to.
pub const SERVER_BIN: &str = "rustkube-server-single";

/// The `rustkube-server-single` sibling of `self_exe` — **never** a bare
/// [`SERVER_BIN`] resolved through `PATH` (a writable `PATH` entry must not be
/// able to substitute the server, and therefore the cluster CA and node
/// runtime, for a `rustkube server` invocation).
///
/// # Errors
/// A human-readable reason when `self_exe` is unknown, has no parent
/// directory, or the sibling is missing, not a regular file, or not
/// executable.
pub fn server_program(self_exe: Option<&Path>) -> Result<PathBuf, String> {
    let exe = self_exe.ok_or_else(|| {
        format!("cannot resolve the rustkube executable path to locate {SERVER_BIN}")
    })?;
    let dir = exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| format!("{} has no parent directory", exe.display()))?;
    let program = dir.join(SERVER_BIN);
    let meta = std::fs::metadata(&program)
        .map_err(|e| format!("{}: {e} (install it next to rustkube)", program.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", program.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("{} is not executable", program.display()));
        }
    }
    Ok(program)
}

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

/// Replaces this process with `rustkube-server-single` (Unix) or runs it to
/// completion (elsewhere). Returns an exit code only when it cannot be started.
pub fn exec_server(args: &[OsString], err: &mut dyn Write) -> u8 {
    let exe = std::env::current_exe().ok();
    let program = match server_program(exe.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            drop(writeln!(err, "rustkube: cannot run {SERVER_BIN}: {e}"));
            return 1;
        }
    };
    let mut cmd = Command::new(&program);
    cmd.args(server_args(args));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        let e = cmd.exec();
        drop(writeln!(
            err,
            "rustkube: cannot run {}: {e} (install it next to rustkube)",
            program.display()
        ));
        1
    }
    #[cfg(not(unix))]
    match cmd.status() {
        Ok(s) => s.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
        Err(e) => {
            drop(writeln!(
                err,
                "rustkube: cannot run {}: {e}",
                program.display()
            ));
            1
        }
    }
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

    #[test]
    fn server_program_requires_executable_sibling_and_never_falls_back_to_path() {
        let dir = std::env::temp_dir().join(format!("rk-server-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("rustkube");
        // Missing sibling: an error, NOT bare `rustkube-server-single` via PATH,
        // even when a PATH directory holds one.
        let path_dir = dir.join("on-path");
        std::fs::create_dir_all(&path_dir).unwrap();
        std::fs::write(path_dir.join(SERVER_BIN), b"#!/bin/sh\n").unwrap();
        let err = server_program(Some(&exe)).unwrap_err();
        assert!(err.contains(SERVER_BIN), "{err}");
        // No current_exe / no parent directory: errors too.
        assert!(server_program(None).is_err());
        assert!(server_program(Some(Path::new("rustkube"))).is_err());
        assert!(server_program(Some(Path::new("/"))).is_err());
        // A directory named like the server is not the server.
        std::fs::create_dir_all(dir.join(SERVER_BIN)).unwrap();
        assert!(server_program(Some(&exe)).is_err());
        std::fs::remove_dir(dir.join(SERVER_BIN)).unwrap();
        // Present but not executable.
        std::fs::write(dir.join(SERVER_BIN), b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let set = |m| {
                std::fs::set_permissions(dir.join(SERVER_BIN), std::fs::Permissions::from_mode(m))
                    .unwrap();
            };
            set(0o644);
            assert!(
                server_program(Some(&exe))
                    .unwrap_err()
                    .contains("not executable")
            );
            set(0o755);
        }
        assert_eq!(server_program(Some(&exe)).unwrap(), dir.join(SERVER_BIN));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exec_server_reports_missing_sibling_without_path_lookup() {
        // The test binary's sibling dir has no rustkube-server-single.
        let exe = std::env::current_exe().unwrap();
        if exe.with_file_name(SERVER_BIN).exists() {
            return;
        }
        let mut err = Vec::new();
        assert_eq!(exec_server(&os(&["server", "--single-node"]), &mut err), 1);
        let msg = String::from_utf8(err).unwrap();
        assert!(msg.contains("cannot run rustkube-server-single"), "{msg}");
    }
}
