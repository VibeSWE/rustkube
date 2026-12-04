//! `rustkube-anchor --socket NAME [--respawn-base-ms MS] [--respawn-max-ms MS]
//! [--max-slots N] [--client-sndbuf BYTES] -- RT_ARGV...`

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use rustkube_anchor::anchor::{AnchorConfig, run};

fn parse() -> Result<AnchorConfig, String> {
    let mut it = std::env::args_os().skip(1);
    let mut cfg = AnchorConfig {
        socket_name: String::new(),
        rt_argv: Vec::new(),
        respawn_base: Duration::from_millis(100),
        respawn_max: Duration::from_secs(10),
        max_slots: 1024,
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

fn main() -> ExitCode {
    match parse().and_then(|cfg| run(cfg).map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            drop(writeln!(std::io::stderr(), "rustkube-anchor: {e}"));
            ExitCode::FAILURE
        }
    }
}
