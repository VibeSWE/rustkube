//! Role dispatch of the single `rustkube` executable.
//!
//! One file runs every RustKube process. The role is chosen, before any
//! other work, from:
//!
//! * **argv\[0\]'s file name** — the historical binary names, so symlinks
//!   or hard links named `rustkube-server-single`, `rustkube-anchor`,
//!   `rustkube-rt` and `rustkube-launch` keep working (and every runtime
//!   self-exec sets argv\[0\] to its role, see [`rustkube_rt::RT_ARGV0`] /
//!   [`rustkube_rt::LAUNCH_ARGV0`]);
//! * **a hidden first argument** — `__anchor`, `__rt` (what the server's
//!   `--spawn-runtime` uses, see
//!   [`rustkube_server_single::managed_rt::RT_SUBCOMMAND`]), `__launch`;
//! * **the server command line** — `server …`, `--single-node …`, `ha-pki …`,
//!   `preflight …`, `csi-clear-stale-publication …` (see [`crate::server`]).
//!
//! Everything else is the `rustkube` CLI ([`crate::run`]).
//!
//! Runtime roles also rename the process (`/proc/self/comm`) to their
//! historical name, because crash recovery and readiness checks identify
//! `rustkube-rt` / `rustkube-launch` processes by name. A process started
//! through `/proc/self/exe` (named `exe`) keeps that name, exactly as with
//! the separate binaries.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

/// A process role of the multicall binary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// The control plane / single-node server; `true` when invoked under the
    /// legacy name (its argv already starts with `server …`).
    Server {
        /// Invoked as `rustkube-server-single`.
        legacy: bool,
    },
    /// `rustkube-anchor`: keeps rt's fds across rt restarts.
    Anchor,
    /// `rustkube-rt`: the node runtime supervisor.
    Rt,
    /// `rustkube-launch`: per-container setup and init.
    Launch,
}

impl Role {
    /// Historical process / binary name of the role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Server { .. } => "rustkube-server-single",
            Self::Anchor => "rustkube-anchor",
            Self::Rt => rustkube_rt::RT_ARGV0,
            Self::Launch => rustkube_rt::LAUNCH_ARGV0,
        }
    }
}

/// The role `args` (including argv\[0\]) select and how many leading
/// arguments the role does not see; `None` for the `rustkube` CLI.
#[must_use]
pub fn role(args: &[OsString]) -> Option<(Role, usize)> {
    let prog = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(OsStr::to_str)
        .unwrap_or("rustkube");
    let by_name = match prog {
        "rustkube-server-single" => Some(Role::Server { legacy: true }),
        "rustkube-anchor" => Some(Role::Anchor),
        "rustkube-rt" => Some(Role::Rt),
        "rustkube-launch" => Some(Role::Launch),
        _ => None,
    };
    if let Some(r) = by_name {
        return Some((r, 1));
    }
    let rest = args.get(1..).unwrap_or_default();
    let hidden = match rest.first().and_then(|a| a.to_str()) {
        Some("__anchor") => Some(Role::Anchor),
        Some("__rt") => Some(Role::Rt),
        Some("__launch") => Some(Role::Launch),
        _ => None,
    };
    if let Some(r) = hidden {
        return Some((r, 2));
    }
    (prog != "rustkube-ctl" && crate::server::is_server_invocation(rest))
        .then_some((Role::Server { legacy: false }, 1))
}

/// Runs `role` with `args` (including argv\[0\] and the `skip` leading
/// arguments [`role`] returned).
pub fn run_role(role: Role, skip: usize, args: Vec<OsString>) -> ExitCode {
    let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
    match role {
        Role::Server { legacy: true } => crate::server::run_server_argv(rest),
        Role::Server { legacy: false } => crate::server::run_server(&rest),
        Role::Anchor => {
            name_process(role);
            ExitCode::from(rustkube_anchor::cli::main_with_args_and_hook(
                rest,
                Some(release_anchor_exe_pages),
            ))
        }
        Role::Rt => {
            name_process(role);
            ExitCode::from(rustkube_rt::rt::main_with_args(rest))
        }
        Role::Launch => {
            name_process(role);
            ExitCode::from(rustkube_rt::launch::main_with_args(rest.into_iter()))
        }
    }
}

/// The anchor's [`rustkube_anchor::anchor::AnchorConfig::after_first_replay`]
/// hook: the anchor runs from this whole multicall executable, so once its
/// startup is over it drops the startup-only resident pages (F-096; rt does
/// the same itself after `RK rt ready`).
fn release_anchor_exe_pages() {
    use std::io::Write as _;
    let line = match rustkube_rt::sys::release_exe_file_pages() {
        Ok(kib) => format!("RK anchor exe_pages_released kib={kib}\n"),
        Err(e) => format!("RK anchor exe_pages_release_failed err={e}\n"),
    };
    // The anchor's stdout is non-blocking: never panic on a full pipe.
    drop(std::io::stdout().write_all(line.as_bytes()));
}

/// Renames this process to `role`'s historical name unless it already has
/// it or was started through `/proc/self/exe` (named `exe`, kept as is).
fn name_process(role: Role) {
    const COMM: &str = "/proc/self/comm";
    let Ok(current) = std::fs::read_to_string(COMM) else {
        return;
    };
    if needs_rename(current.trim_end(), role.name()) {
        // Best effort: only diagnostics and recovery matching read it.
        drop(std::fs::write(COMM, role.name()));
    }
}

/// `true` when a process named `current` should be renamed to `wanted`.
fn needs_rename(current: &str, wanted: &str) -> bool {
    // comm holds at most 15 bytes.
    let wanted = wanted.get(..15).unwrap_or(wanted);
    current != wanted && current != "exe"
}

/// Writes `msg` to stderr (best effort).
pub(crate) fn write_stderr(msg: &str) {
    drop(std::io::stderr().lock().write_all(msg.as_bytes()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn legacy_names_select_their_role() {
        let cases = [
            (
                "/usr/bin/rustkube-server-single",
                Role::Server { legacy: true },
            ),
            ("rustkube-anchor", Role::Anchor),
            ("/opt/rk/rustkube-rt", Role::Rt),
            ("rustkube-launch", Role::Launch),
        ];
        for (argv0, want) in cases {
            assert_eq!(role(&os(&[argv0, "--x"])), Some((want, 1)), "{argv0}");
        }
    }

    #[test]
    fn hidden_subcommands_and_server_commands() {
        assert_eq!(
            role(&os(&["/usr/bin/rustkube", "__rt", "--anchor", "a"])),
            Some((Role::Rt, 2))
        );
        assert_eq!(
            role(&os(&["rustkube", "__anchor"])),
            Some((Role::Anchor, 2))
        );
        assert_eq!(
            role(&os(&["rustkube", "__launch", "init"])),
            Some((Role::Launch, 2))
        );
        assert_eq!(
            role(&os(&["rustkube", "server", "--single-node"])),
            Some((Role::Server { legacy: false }, 1))
        );
        assert_eq!(
            role(&os(&["rustkube", "--single-node"])),
            Some((Role::Server { legacy: false }, 1))
        );
        // The CLI keeps everything else, and `rustkube-ctl` never starts a server.
        assert_eq!(role(&os(&["rustkube", "ctl", "pods"])), None);
        assert_eq!(role(&os(&["rustkube", "agent", "--server", "x"])), None);
        assert_eq!(role(&os(&["rustkube-ctl", "server"])), None);
        assert_eq!(role(&os(&["rustkube"])), None);
    }

    #[test]
    fn process_rename_rules() {
        assert!(needs_rename("rustkube", "rustkube-rt"));
        assert!(!needs_rename("rustkube-rt", "rustkube-rt"));
        // /proc/self/exe re-execs keep `exe`, as with the separate binaries.
        assert!(!needs_rename("exe", "rustkube-launch"));
        // comm is truncated to 15 bytes.
        assert!(!needs_rename("rustkube-launch", "rustkube-launch"));
        assert!(!needs_rename("rustkube-server", "rustkube-server-single"));
    }
}
