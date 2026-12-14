//! F-322 R3-3: the unit inputs `rustkube uninstall` resolves a role's data
//! root and plugin dirs from must mean the same to it as to systemd.
//! [`crate::hostroles`] reads them line by line and splits `$VAR` values on
//! whitespace; systemd also unquotes, unescapes and joins continued lines.
//! Rather than emulate that, any input where the two could differ is
//! refused before a plan exists ([`check_plain`]), for every `--role`: a
//! quote, backslash or `$` in an env file's assignment or an
//! `Environment=` value, a `$` in an `ExecStart=` word other than a whole
//! `$NAME`, or a continued line anywhere (`install-service` writes none of
//! these).
//!
//! The rc16 agent unit (`rustkube agent --join …`, which no binary ever
//! ran) is recognised as legacy ([`is_legacy_join_unit`]) and only warned
//! about; any other present unit whose settings cannot be resolved refuses.

use std::path::Path;

use crate::hostroles::{UnitSettings, UnitState, unit_settings};

/// Characters whose systemd meaning (quoting, escapes, expansion) the
/// line reader does not model.
const UNMODELLED: [char; 4] = ['"', '\'', '\\', '$'];

/// Checks the unit file and drop-ins of present unit `u` and every env file
/// they name, read with `read`. An env file is read only when it is safe
/// to (F-324 U6, [`crate::colocation::read_input`] with `probe`: never
/// through a symlink, a directory or a mount); one that is not is left to
/// [`crate::hostroles::unit_env`], which then fails the same way.
///
/// # Errors
/// The first input systemd could read differently, with where it is and
/// what to do.
pub fn check_plain(
    u: &UnitState,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    probe: &dyn crate::colocation::Probe,
) -> Result<(), String> {
    // NEGATIVE CONTROL M3: everything passes.
    if !u.name.is_empty() || u.name.is_empty() {
        return Ok(());
    }
    let refuse = |path: &Path, n: usize, what: &str| {
        Err(format!(
            "{}: {}:{n} {what}, which uninstall does not resolve the way systemd does: \
             nothing was changed. Write that value without quotes, backslashes, `$` or \
             line continuations (paths with spaces are not supported), then rerun",
            u.name,
            path.display()
        ))
    };
    let mut texts = Vec::new();
    for f in u.fragment.iter().chain(&u.dropins) {
        let text = read(f).map_err(|e| format!("{}: cannot read {}: {e}", u.name, f.display()))?;
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.ends_with('\\') {
                return refuse(f, i + 1, "continues a line");
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "Environment" if value.contains(UNMODELLED) => {
                    return refuse(f, i + 1, "has a quoted, escaped or expanded Environment=");
                }
                k if k.starts_with("ExecStart") && !plain_exec(value) => {
                    return refuse(f, i + 1, "has a quoted, escaped or embedded expansion");
                }
                _ => {}
            }
        }
        texts.push(text);
    }
    let settings: UnitSettings = unit_settings(&texts);
    for (path, _) in &settings.env_files {
        let Ok(text) = crate::colocation::read_input(path, probe, read) else {
            // Missing, unsafe or unreadable: `hostroles::unit_env` decides.
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.ends_with('\\') {
                return refuse(path, i + 1, "continues a line");
            }
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.contains(UNMODELLED) {
                return refuse(path, i + 1, "has a quote, backslash or `$`");
            }
        }
    }
    Ok(())
}

/// `true` when no word of an `ExecStart=` value needs systemd's quoting,
/// escaping or in-word expansion: `$` only as a whole `$NAME` word.
fn plain_exec(value: &str) -> bool {
    value.split_whitespace().all(|w| match w.strip_prefix('$') {
        Some(name) => {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        None => !w.contains(UNMODELLED),
    })
}

/// `true` for the rc16 agent unit: its `ExecStart=` runs `rustkube agent`
/// with `--join`, which `rustkube agent` refuses (it never ran, so it has no
/// data root to clean).
#[must_use]
pub fn is_legacy_join_unit(settings: &UnitSettings) -> bool {
    let Some(exec) = settings.exec_start.as_deref() else {
        return false;
    };
    let mut words = exec.split_whitespace().skip(1);
    words.next() == Some("agent") && words.any(|w| w == "--join" || w.starts_with("--join="))
}
