//! External `kubectl-<plugin>` discovery along `$PATH`, listing, and process dispatch.
//!
//! Plugin filenames are normalized by stripping the `kubectl-` prefix and mapping underscores to
//! hyphens (`kubectl-foo_bar` -> command `foo-bar`), matching upstream kubectl plugin completion
//! semantics. Dispatch performs longest-prefix command matching and propagates the child exit code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{KctlError, err_cold, err_silent};

/// One discovered executable (or candidate) `kubectl-*` file on `$PATH`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginEntry {
    /// Normalized command name (prefix stripped, underscores mapped to hyphens).
    pub command_name: String,
    /// Full path joined with the `$PATH` directory that contains it.
    pub path: PathBuf,
    /// Raw filename (for `plugin list --name-only`).
    pub file_name: String,
    /// Whether the file has executable permission bits.
    pub executable: bool,
}

/// Normalizes a `kubectl-*` filename into its command name (`kubectl-foo_bar` -> `foo-bar`).
#[must_use]
pub fn normalize_plugin_name(file_name: &str) -> Option<String> {
    let raw = file_name.strip_prefix("kubectl-")?;
    if raw.is_empty() {
        return None;
    }
    Some(raw.replace('_', "-"))
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    true
}

fn sorted_dir_entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !file_name.starts_with("kubectl-") {
            continue;
        }
        found.push((file_name.to_owned(), path));
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    found
}

/// Scans `$PATH` in order and returns `kubectl-*` candidates (directories ignored).
#[must_use]
pub fn discover_plugins() -> Vec<PluginEntry> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for (file_name, path) in sorted_dir_entries(&dir) {
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                continue;
            }
            let Some(command_name) = normalize_plugin_name(&file_name) else {
                continue;
            };
            entries.push(PluginEntry {
                command_name,
                path,
                file_name,
                executable: is_executable(&metadata),
            });
        }
    }
    entries
}

fn normalized_token(token: &str) -> String {
    token.replace('_', "-")
}

/// Finds the longest matching executable plugin for `args[0..n]`.
///
/// Returns the plugin path and the unconsumed arguments after the matched command tokens.
#[must_use]
pub fn find_command<'a>(args: &'a [&'a str]) -> Option<(PathBuf, &'a [&'a str])> {
    if args.is_empty() {
        return None;
    }
    let entries = discover_plugins();
    let mut first_executable: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in entries {
        if entry.executable {
            first_executable
                .entry(entry.command_name)
                .or_insert(entry.path);
        }
    }
    if first_executable.is_empty() {
        return None;
    }
    let max_prefix = args.len().min(16);
    for prefix_len in (1..=max_prefix).rev() {
        let Some(tokens) = args.get(..prefix_len) else {
            continue;
        };
        let mut joined = String::new();
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                joined.push('-');
            }
            joined.push_str(&normalized_token(token));
        }
        if let Some(path) = first_executable.get(&joined) {
            let remaining = args.get(prefix_len..).unwrap_or(&[]);
            return Some((path.clone(), remaining));
        }
    }
    None
}

/// Executes an external plugin, propagating its exact exit code without extra diagnostics.
///
/// # Errors
/// Returns a silent exit-code error for a non-zero child status or a cold error when spawning
/// fails.
pub fn execute_plugin(program: &Path, args: &[String]) -> Result<(), KctlError> {
    let status = Command::new(program).args(args).status().map_err(|error| {
        err_cold(
            1,
            format!("failed to execute plugin {}: {error}", program.display()),
        )
    })?;
    if status.success() {
        return Ok(());
    }
    match status.code() {
        Some(code) => {
            let exit_code = u8::try_from(code).unwrap_or(1);
            if exit_code == 0 {
                Ok(())
            } else {
                Err(err_silent(exit_code))
            }
        }
        None => Err(err_silent(1)),
    }
}

fn write_plugin_line(out: &mut impl Write, text: &str) -> Result<(), KctlError> {
    writeln!(out, "{text}").map_err(|error| err_cold(1, format!("write failed: {error}")))
}

fn write_warning(err: &mut impl Write, text: &str) {
    drop(writeln!(err, "  - warning: {text}"));
}

/// Lists discovered plugins with upstream-compatible warnings for shadowed/non-executable files.
///
/// # Errors
/// Returns a usage-style error when no plugins are found or when warnings were emitted.
pub fn run_plugin_list(
    name_only: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), KctlError> {
    let entries = discover_plugins();
    if entries.is_empty() {
        return Err(err_cold(
            1,
            "unable to find any kubectl plugins in your PATH",
        ));
    }
    let mut seen: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    let mut warnings = 0usize;
    let mut output_entries: Vec<&PluginEntry> = Vec::new();
    for entry in &entries {
        if let Some(first_path) = seen.get(&entry.command_name) {
            let message = format!(
                "{} is overshadowed by a similarly named plugin: {}",
                entry.path.display(),
                first_path.display()
            );
            write_warning(err, &message);
            warnings += 1;
            continue;
        }
        seen.insert(entry.command_name.clone(), entry.path.clone());
        if !entry.executable {
            let message = format!(
                "{} identified as a kubectl plugin, but it is not executable",
                entry.path.display()
            );
            write_warning(err, &message);
            warnings += 1;
            continue;
        }
        if listed.insert(entry.command_name.clone()) {
            output_entries.push(entry);
        }
    }
    write_plugin_line(out, "The following compatible plugins are available:")?;
    write_plugin_line(out, "")?;
    for entry in output_entries {
        if name_only {
            write_plugin_line(out, &entry.file_name)?;
        } else {
            write_plugin_line(out, &entry.path.to_string_lossy())?;
        }
    }
    if warnings == 0 {
        Ok(())
    } else {
        let message = if warnings == 1 {
            "1 plugin warning was found".to_owned()
        } else {
            format!("{warnings} plugin warnings were found")
        };
        Err(err_cold(1, message))
    }
}
