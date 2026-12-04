//! `rustkube server --single-node …` / `rustkube --single-node …`: forwards to
//! the `rustkube-server-single` binary installed next to `rustkube`.
//!
//! The multicall binary stays lean (no async runtime, no apiserver in its
//! dependency graph; `cargo xtask dep-lint`): on Unix it `execve`s the server in
//! place, so signals, the exit code and the pid (for `kill -TERM`) are the
//! server's own.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The single-node server binary `rustkube server` forwards to.
pub const SERVER_BIN: &str = "rustkube-server-single";

/// `rustkube-server-single` next to `self_exe`, else bare [`SERVER_BIN`]
/// (resolved through `PATH`).
#[must_use]
pub fn server_program(self_exe: Option<&Path>) -> PathBuf {
    self_exe
        .map(|exe| exe.with_file_name(SERVER_BIN))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(SERVER_BIN))
}

/// The server argv (excluding argv\[0\]) for `rustkube <args>`: `server …` is
/// passed through unchanged; a bare `--single-node …` gets `server` prepended.
#[must_use]
pub fn server_args(args: &[OsString]) -> Vec<OsString> {
    let mut v = Vec::with_capacity(args.len() + 1);
    if args.first().is_none_or(|a| a != "server") {
        v.push(OsString::from("server"));
    }
    v.extend(args.iter().cloned());
    v
}

/// `true` when `args` (excluding argv\[0\]) select the server.
#[must_use]
pub fn is_server_invocation(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|a| a == "server" || a == "--single-node")
}

/// Replaces this process with `rustkube-server-single` (Unix) or runs it to
/// completion (elsewhere). Returns an exit code only when it cannot be started.
pub fn exec_server(args: &[OsString], err: &mut dyn Write) -> u8 {
    let exe = std::env::current_exe().ok();
    let program = server_program(exe.as_deref());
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
        assert!(is_server_invocation(&os(&["--single-node"])));
        assert!(!is_server_invocation(&os(&["ctl", "snapshot"])));
        assert!(!is_server_invocation(&[]));
        assert_eq!(
            server_args(&os(&["server", "--single-node", "--data-dir", "/d"])),
            os(&["server", "--single-node", "--data-dir", "/d"])
        );
        assert_eq!(
            server_args(&os(&["--single-node", "--spawn-runtime"])),
            os(&["server", "--single-node", "--spawn-runtime"])
        );
    }

    #[test]
    fn server_program_prefers_sibling() {
        let dir = std::env::temp_dir().join(format!("rk-server-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("rustkube");
        assert_eq!(server_program(Some(&exe)), PathBuf::from(SERVER_BIN));
        std::fs::write(dir.join(SERVER_BIN), b"").unwrap();
        assert_eq!(server_program(Some(&exe)), dir.join(SERVER_BIN));
        assert_eq!(server_program(None), PathBuf::from(SERVER_BIN));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
