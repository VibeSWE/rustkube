//! The `rustkube-anchor` command line ([`main_with_args`]), shared by the
//! `rustkube-anchor` binary and the multicall `rustkube` (argv\[0\]
//! `rustkube-anchor`):
//!
//! `rustkube-anchor --socket NAME [--respawn-base-ms MS] [--respawn-max-ms MS]
//! [--max-slots N] [--client-sndbuf BYTES] -- RT_ARGV...`

use std::ffi::OsString;
use std::io::Write;
use std::time::Duration;

use crate::anchor::{AnchorConfig, run};

/// Parses `rustkube-anchor` CLI arguments (without the program name).
///
/// # Errors
/// Returns a human-readable usage error when flags are missing or invalid.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<AnchorConfig, String> {
    let mut it = args.into_iter();
    let mut cfg = AnchorConfig {
        socket_name: String::new(),
        rt_argv: Vec::new(),
        respawn_base: Duration::from_millis(100),
        respawn_max: Duration::from_secs(10),
        max_slots: 1024,
        client_sndbuf: None,
        idle_trim: None,
    };
    while let Some(a) = it.next() {
        let num = |v: Option<OsString>| {
            v.and_then(|v| v.to_str().and_then(|s| s.parse::<u64>().ok()))
                .ok_or_else(|| format!("{a:?} needs a number"))
        };
        match a.to_str() {
            Some("--socket") => {
                cfg.socket_name = it
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .ok_or("--socket needs a name")?;
            }
            Some("--respawn-base-ms") => cfg.respawn_base = Duration::from_millis(num(it.next())?),
            Some("--respawn-max-ms") => cfg.respawn_max = Duration::from_millis(num(it.next())?),
            Some("--max-slots") => {
                cfg.max_slots = usize::try_from(num(it.next())?).map_err(|e| e.to_string())?;
            }
            Some("--client-sndbuf") => {
                cfg.client_sndbuf =
                    Some(usize::try_from(num(it.next())?).map_err(|e| e.to_string())?);
            }
            Some("--") => break,
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    cfg.rt_argv = it.collect();
    cfg.validate().map_err(|e| {
        format!("{e}\nusage: rustkube-anchor --socket NAME [--respawn-base-ms MS] [--respawn-max-ms MS] [--max-slots N] [--client-sndbuf BYTES] -- RT_ARGV...")
    })?;
    Ok(cfg)
}

/// Runs the anchor with `args` (without the program name) until it exits;
/// returns the process exit code.
#[must_use]
pub fn main_with_args(args: impl IntoIterator<Item = OsString>) -> u8 {
    main_with(args, None)
}

/// [`main_with_args`], with the anchor also calling `release` on the
/// [`crate::trim::TrimSchedule`] cadence (F-096: the multicall `rustkube`
/// passes `rustkube_rt::sys::release_clean_exe_pages`).
#[must_use]
pub fn main_with_args_releasing(
    args: impl IntoIterator<Item = OsString>,
    release: crate::trim::ReleaseFn,
) -> u8 {
    main_with(args, Some(release))
}

fn main_with(
    args: impl IntoIterator<Item = OsString>,
    idle_trim: Option<crate::trim::ReleaseFn>,
) -> u8 {
    let started = parse(args).and_then(|mut cfg| {
        cfg.idle_trim = idle_trim;
        run(cfg).map_err(|e| e.to_string())
    });
    match started {
        Ok(()) => 0,
        Err(e) => {
            drop(writeln!(std::io::stderr(), "rustkube-anchor: {e}"));
            1
        }
    }
}
