//! `rustkube-anchor --socket NAME [--respawn-delay-ms MS] [--max-slots N]
//! [--client-sndbuf BYTES] -- RT_ARGV...`
//!
//! Refuses to start (exit 1) when `RT_ARGV` contains `--count N` with `N > --max-slots`.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use rk_runtime_spike::anchor::{AnchorConfig, run};

fn parse() -> Result<AnchorConfig, String> {
    let mut it = std::env::args_os().skip(1);
    let mut cfg = AnchorConfig {
        socket_name: String::new(),
        rt_argv: Vec::new(),
        respawn_delay: Duration::from_millis(500),
        max_slots: 256,
        client_sndbuf: None,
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
            Some("--respawn-delay-ms") => {
                cfg.respawn_delay = Duration::from_millis(num(it.next())?);
            }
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
    if cfg.socket_name.is_empty() || cfg.rt_argv.is_empty() {
        return Err("usage: rustkube-anchor --socket NAME [--respawn-delay-ms MS] [--max-slots N] [--client-sndbuf BYTES] -- RT_ARGV...".into());
    }
    cfg.validate()?;
    Ok(cfg)
}

fn main() -> ExitCode {
    let res = parse().and_then(|cfg| run(cfg).map_err(|e| e.to_string()));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "rustkube-anchor: {e}");
            ExitCode::FAILURE
        }
    }
}
