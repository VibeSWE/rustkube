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
//! `rustkube-rt` / `rustkube-launch` processes by name. The server starts the
//! anchor, and the anchor starts rt, through `/proc/self/exe` (F-109: a child
//! always runs its parent's inode), so the long-lived anchor and rt are
//! renamed even from `exe`. A launch stage started through `/proc/self/exe`
//! keeps `exe`, exactly as with the separate binaries: its inner stages are
//! not launchers.
//!
//! The long-lived anchor and rt map this whole executable, so each periodically
//! releases the clean executable pages it touched (F-096, see
//! [`rustkube_anchor::trim`]).

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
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

/// Recognizes a bare `pidns-init` invocation (`rustkube-launch pidns-init` or
/// `rustkube __launch pidns-init`) directly from an argument iterator without
/// retaining a `Vec<OsString>` across `pidns-init`'s resident `poll` loop.
///
/// Returns `Ok(())` after dropping every yielded argument when `raw` selects
/// bare `pidns-init`, or `Err(args)` with the full collected argv otherwise.
pub fn take_pidns_init(mut raw: impl Iterator<Item = OsString>) -> Result<(), Vec<OsString>> {
    take_pidns_init_inner(&mut raw)
}

fn take_pidns_init_inner(raw: &mut dyn Iterator<Item = OsString>) -> Result<(), Vec<OsString>> {
    let Some(arg0) = raw.next() else {
        return Err(Vec::new());
    };
    let Some(arg1) = raw.next() else {
        return Err(vec![arg0]);
    };
    let is_launch_name =
        Path::new(&arg0).file_name().and_then(OsStr::to_str) == Some(Role::Launch.name());
    if is_launch_name && arg1 == "pidns-init" {
        match raw.next() {
            None => {
                drop((arg0, arg1));
                return Ok(());
            }
            Some(arg2) => {
                let mut args = vec![arg0, arg1, arg2];
                args.extend(raw);
                return Err(args);
            }
        }
    }
    if arg1 == "__launch" {
        if let Some(arg2) = raw.next() {
            if arg2 == "pidns-init" {
                match raw.next() {
                    None => {
                        drop((arg0, arg1, arg2));
                        return Ok(());
                    }
                    Some(arg3) => {
                        let mut args = vec![arg0, arg1, arg2, arg3];
                        args.extend(raw);
                        return Err(args);
                    }
                }
            }
            let mut args = vec![arg0, arg1, arg2];
            args.extend(raw);
            return Err(args);
        }
    }
    let mut args = vec![arg0, arg1];
    args.extend(raw);
    Err(args)
}

/// Runs `pidns-init` directly so no heap `Vec<OsString>` or parsed
/// `LaunchSpec` is pinned for the lifetime of a `shareProcessNamespace: true`
/// pod's resident `loop { poll(...) }`.
pub fn run_pidns_init() -> ExitCode {
    use std::os::fd::AsFd as _;
    name_process(Role::Launch);
    match rustkube_rt::launch::run_pidns_init(std::io::stdin().as_fd()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report_pidns_init_error(&err);
            ExitCode::FAILURE
        }
    }
}

#[cold]
#[inline(never)]
fn report_pidns_init_error(err: &std::io::Error) {
    use std::os::fd::AsFd as _;
    let payload = rustkube_rt::launch::encode_launch_error(&err.to_string());
    let _sent = rustix::net::send(
        std::io::stdin().as_fd(),
        &payload,
        rustix::net::SendFlags::NOSIGNAL | rustix::net::SendFlags::DONTWAIT,
    );
    write_stderr(&format!("rustkube-launch: {err}\n"));
}

fn is_bare_pidns_init(args: &[OsString], skip: usize) -> bool {
    matches!(args.get(skip..), Some([mode]) if mode == "pidns-init")
}

/// Runs `role` with `args` (including argv\[0\] and the `skip` leading
/// arguments [`role`] returned).
pub fn run_role(role: Role, skip: usize, args: Vec<OsString>) -> ExitCode {
    match role {
        Role::Launch => {
            if is_bare_pidns_init(&args, skip) {
                drop(args);
                return run_pidns_init();
            }
            name_process(role);
            ExitCode::from(rustkube_rt::launch::main_with_args(
                args.into_iter().skip(skip),
            ))
        }
        Role::Server { legacy: true } => {
            let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
            crate::server::run_server_argv(rest)
        }
        Role::Server { legacy: false } => {
            let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
            crate::server::run_server(&rest)
        }
        Role::Anchor => {
            let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
            name_process(role);
            // F-096: the long-lived anchor drops the clean pages of this large
            // executable it touched (rt does the same on its own loop).
            ExitCode::from(rustkube_anchor::cli::main_with_args_releasing(
                rest,
                rustkube_rt::sys::release_clean_exe_pages,
            ))
        }
        Role::Rt => {
            let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
            name_process(role);
            ExitCode::from(rustkube_rt::rt::main_with_args_trimming(
                rest,
                rustkube_server_single::heap_trim::trim_heap,
            ))
        }
    }
}

/// Renames this process to `role`'s historical name unless it already has
/// it, or is a launch stage started through `/proc/self/exe` (named `exe`,
/// kept as is; see [`needs_rename`]).
fn name_process(role: Role) {
    const COMM: &str = "/proc/self/comm";
    let Ok(mut file) = std::fs::File::open(COMM) else {
        return;
    };
    let mut buf = [0u8; 32];
    let Ok(n) = file.read(&mut buf) else {
        return;
    };
    let Some(bytes) = buf.get(..n) else {
        return;
    };
    let Ok(current) = core::str::from_utf8(bytes) else {
        return;
    };
    if needs_rename(current.trim_end(), role) {
        // Best effort: only diagnostics and recovery matching read it.
        drop(std::fs::write(COMM, role.name()));
    }
}

/// `true` when a process of `role` named `current` should be renamed to
/// the role's name.
fn needs_rename(current: &str, role: Role) -> bool {
    let wanted = role.name();
    // comm holds at most 15 bytes.
    let wanted = wanted.get(..15).unwrap_or(wanted);
    current != wanted && (current != "exe" || matches!(role, Role::Anchor | Role::Rt))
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
        // Conformance units may pass argv[0]=kubelet (for `pidof kubelet`).
        assert_eq!(
            role(&os(&["kubelet", "server", "--single-node"])),
            Some((Role::Server { legacy: false }, 1))
        );
        assert_eq!(role(&os(&["kubelet", "agent", "--node-name", "n1"])), None);
    }

    #[test]
    fn process_rename_rules() {
        assert!(needs_rename("rustkube", Role::Rt));
        assert!(!needs_rename("rustkube-rt", Role::Rt));
        // F-109: anchor and rt start through /proc/self/exe and still get their names.
        assert!(needs_rename("exe", Role::Anchor));
        assert!(needs_rename("exe", Role::Rt));
        // Launch stages started through /proc/self/exe keep `exe`.
        assert!(!needs_rename("exe", Role::Launch));
        // comm is truncated to 15 bytes.
        assert!(!needs_rename("rustkube-launch", Role::Launch));
        assert!(!needs_rename(
            "rustkube-server",
            Role::Server { legacy: true }
        ));
    }

    #[test]
    fn take_pidns_init_matches_only_bare_pidns_init() {
        assert_eq!(
            take_pidns_init(os(&["rustkube-launch", "pidns-init"]).into_iter()),
            Ok(())
        );
        assert_eq!(
            take_pidns_init(os(&["/usr/bin/rustkube-launch", "pidns-init"]).into_iter()),
            Ok(())
        );
        assert_eq!(
            take_pidns_init(os(&["rustkube", "__launch", "pidns-init"]).into_iter()),
            Ok(())
        );

        let passthrough_cases = [
            &[][..],
            &["rustkube"],
            &["rustkube-launch"],
            &["rustkube-launch", "init"],
            &["rustkube-launch", "pidns-init", "--extra"],
            &["rustkube", "__launch"],
            &["rustkube", "__launch", "init"],
            &["rustkube", "__launch", "pidns-init", "--extra"],
            &["rustkube", "pidns-init"],
            &["rustkube", "agent", "--server", "x"],
        ];
        for argv in passthrough_cases {
            let expected = os(argv);
            assert_eq!(take_pidns_init(expected.clone().into_iter()), Err(expected));
        }

        assert!(is_bare_pidns_init(
            &os(&["rustkube-launch", "pidns-init"]),
            1
        ));
        assert!(is_bare_pidns_init(
            &os(&["rustkube", "__launch", "pidns-init"]),
            2
        ));
        assert!(!is_bare_pidns_init(
            &os(&["rustkube-launch", "pidns-init", "--x"]),
            1
        ));
        assert!(!is_bare_pidns_init(&os(&["rustkube-launch", "init"]), 1));
    }
}
