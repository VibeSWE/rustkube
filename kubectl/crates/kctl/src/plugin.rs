//! External `kubectl-<plugin>` discovery along `$PATH`, listing, and process dispatch.
//!
//! Plugin filenames are normalized by stripping the `kubectl-` prefix and mapping underscores to
//! hyphens (`kubectl-foo_bar` -> command `foo-bar`), matching upstream kubectl plugin completion
//! semantics. Dispatch performs longest-prefix command matching and propagates the child exit code.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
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

fn find_command_with_min_prefix<'a>(
    args: &'a [&'a str],
    min_prefix_len: usize,
) -> Option<(PathBuf, &'a [&'a str])> {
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
    if max_prefix < min_prefix_len.max(1) {
        return None;
    }
    for prefix_len in (min_prefix_len.max(1)..=max_prefix).rev() {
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

/// Finds the longest matching executable plugin for `args[0..n]`.
///
/// Returns the plugin path and the unconsumed arguments after the matched command tokens.
#[must_use]
pub fn find_command<'a>(args: &'a [&'a str]) -> Option<(PathBuf, &'a [&'a str])> {
    find_command_with_min_prefix(args, 1)
}

/// Resolves a longest-prefix `kubectl-<parent>-<subcommand>...` plugin for `args`.
///
/// Requires at least the parent and subcommand tokens to match so built-in parent commands
/// cannot be shadowed by a `kubectl-<parent>` plugin.
#[must_use]
pub(crate) fn resolve_plugin<'a>(args: &'a [&'a str]) -> Option<(PathBuf, &'a [&'a str])> {
    find_command_with_min_prefix(args, 2)
}

fn absolutize_without_symlinks(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    std::env::current_dir().map_or(path.clone(), |cwd| cwd.join(&path))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    metadata.is_file() && is_executable(&metadata)
}

/// Resolves the invoked `kubectl` path from `argv[0]` without canonicalizing symlinks.
#[must_use]
pub fn resolve_kubectl_path(argv0: &OsStr) -> PathBuf {
    let raw = Path::new(argv0);
    let contains_separator = raw.is_absolute()
        || raw
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty());
    if contains_separator {
        return absolutize_without_symlinks(raw.to_path_buf());
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = if dir.as_os_str().is_empty() {
                PathBuf::from(argv0)
            } else {
                dir.join(argv0)
            };
            if is_executable_file(&candidate) {
                return absolutize_without_symlinks(candidate);
            }
        }
    }
    std::env::current_exe().unwrap_or_else(|_| raw.to_path_buf())
}

fn invoked_kubectl_path() -> PathBuf {
    match std::env::args_os().next() {
        Some(argv0) => resolve_kubectl_path(&argv0),
        None => std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kubectl")),
    }
}

/// Executes an external plugin, propagating its exact exit code without extra diagnostics.
///
/// # Errors
/// Returns a silent exit-code error for a non-zero child status or a cold error when spawning
/// fails.
pub fn execute_plugin(program: &Path, args: &[String]) -> Result<(), KctlError> {
    let kubectl_path = invoked_kubectl_path();
    execute_plugin_with_path(program, args, &kubectl_path)
}

pub(crate) fn execute_plugin_with_path(
    program: &Path,
    args: &[String],
    kubectl_path: &Path,
) -> Result<(), KctlError> {
    let status = Command::new(program)
        .args(args)
        .env("KUBECTL_PATH", kubectl_path)
        .status()
        .map_err(|error| {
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

fn is_builtin_root_command(token: &str) -> bool {
    matches!(
        token,
        "get"
            | "apply"
            | "kustomize"
            | "delete"
            | "patch"
            | "create"
            | "replace"
            | "diff"
            | "wait"
            | "label"
            | "annotate"
            | "config"
            | "api-resources"
            | "api-versions"
            | "version"
            | "plugin"
            | "completion"
            | "describe"
            | "explain"
            | "rollout"
            | "scale"
            | "autoscale"
            | "set"
            | "expose"
            | "run"
            | "top"
            | "events"
            | "auth"
            | "certificate"
            | "cordon"
            | "uncordon"
            | "drain"
            | "taint"
            | "cluster-info"
            | "edit"
            | "logs"
            | "exec"
            | "attach"
            | "port-forward"
            | "cp"
            | "debug"
            | "proxy"
            | "help"
    )
}

/// Returns `true` when `child` is a built-in subcommand of the built-in `parent` command.
#[must_use]
pub(crate) fn is_builtin_subcommand(parent: &str, child: &str) -> bool {
    match parent {
        "create" => {
            let lowered = child.to_ascii_lowercase();
            matches!(
                lowered.as_str(),
                "deploy"
                    | "deployment"
                    | "deployments"
                    | "svc"
                    | "service"
                    | "services"
                    | "job"
                    | "jobs"
                    | "cj"
                    | "cronjob"
                    | "cronjobs"
                    | "sa"
                    | "serviceaccount"
                    | "serviceaccounts"
                    | "ing"
                    | "ingress"
                    | "ingresses"
                    | "role"
                    | "roles"
                    | "clusterrole"
                    | "clusterroles"
                    | "rolebinding"
                    | "rolebindings"
                    | "clusterrolebinding"
                    | "clusterrolebindings"
                    | "namespace"
                    | "namespaces"
                    | "ns"
                    | "configmap"
                    | "configmaps"
                    | "cm"
                    | "secret"
                    | "quota"
                    | "resourcequota"
                    | "resourcequotas"
                    | "priorityclass"
                    | "priorityclasses"
                    | "pc"
                    | "poddisruptionbudget"
                    | "poddisruptionbudgets"
                    | "pdb"
                    | "service-clusterip"
                    | "serviceclusterip"
                    | "clusterip"
                    | "service-nodeport"
                    | "servicenodeport"
                    | "nodeport"
                    | "service-loadbalancer"
                    | "serviceloadbalancer"
                    | "loadbalancer"
                    | "service-lb"
                    | "service-externalname"
                    | "serviceexternalname"
                    | "externalname"
            )
        }
        "config" => matches!(
            child,
            "get-contexts"
                | "current-context"
                | "use-context"
                | "view"
                | "set-context"
                | "set-cluster"
                | "set-credentials"
                | "delete-context"
                | "delete-cluster"
                | "delete-user"
                | "rename-context"
                | "set"
                | "unset"
        ),
        "auth" => matches!(child, "can-i" | "whoami" | "reconcile"),
        "rollout" => matches!(
            child,
            "status" | "restart" | "pause" | "resume" | "history" | "undo"
        ),
        "set" => matches!(
            child,
            "image" | "env" | "resources" | "selector" | "serviceaccount" | "subject"
        ),
        "top" => matches!(child, "nodes" | "node" | "pods" | "pod"),
        "certificate" => matches!(child, "approve" | "deny"),
        "plugin" => child == "list",
        "completion" => matches!(
            child.to_ascii_lowercase().as_str(),
            "bash" | "zsh" | "fish" | "powershell"
        ),
        _ => false,
    }
}

fn builtin_subcommand_canonical(parent: &str, child: &str) -> Option<&'static str> {
    let canonical = match (parent, child) {
        ("create", "deployment" | "deploy") => "deployment",
        ("create", "service" | "svc") => "service",
        ("create", "job") => "job",
        ("create", "cronjob" | "cj") => "cronjob",
        ("create", "serviceaccount" | "sa") | ("set", "serviceaccount") => "serviceaccount",
        ("create", "ingress" | "ing") => "ingress",
        ("create", "role") => "role",
        ("create", "clusterrole") => "clusterrole",
        ("create", "rolebinding") => "rolebinding",
        ("create", "clusterrolebinding") => "clusterrolebinding",
        ("create", "configmap") => "configmap",
        ("create", "namespace") => "namespace",
        ("create", "secret") => "secret",
        ("create", "quota" | "resourcequota") => "quota",
        ("create", "priorityclass" | "pc") => "priorityclass",
        ("create", "poddisruptionbudget" | "pdb") => "poddisruptionbudget",
        ("config", "get-contexts") => "get-contexts",
        ("config", "current-context") => "current-context",
        ("config", "use-context") => "use-context",
        ("config", "view") => "view",
        ("config", "set-context") => "set-context",
        ("config", "set-cluster") => "set-cluster",
        ("config", "set-credentials") => "set-credentials",
        ("config", "delete-context") => "delete-context",
        ("config", "delete-cluster") => "delete-cluster",
        ("config", "delete-user") => "delete-user",
        ("config", "rename-context") => "rename-context",
        ("config", "set") => "set",
        ("config", "unset") => "unset",
        ("auth", "can-i") => "can-i",
        ("auth", "whoami") => "whoami",
        ("auth", "reconcile") => "reconcile",
        ("rollout", "status") => "status",
        ("rollout", "restart") => "restart",
        ("rollout", "pause") => "pause",
        ("rollout", "resume") => "resume",
        ("rollout", "history") => "history",
        ("rollout", "undo") => "undo",
        ("set", "image") => "image",
        ("set", "env") => "env",
        ("set", "resources") => "resources",
        ("set", "selector") => "selector",
        ("set", "subject") => "subject",
        ("top", "nodes") => "nodes",
        ("top", "pods") => "pods",
        ("certificate", "approve") => "approve",
        ("certificate", "deny") => "deny",
        ("plugin", "list") => "list",
        ("completion", "bash") => "bash",
        ("completion", "zsh") => "zsh",
        ("completion", "fish") => "fish",
        ("completion", "powershell") => "powershell",
        _ => return None,
    };
    Some(canonical)
}

fn builtin_override_command(file_name: &str) -> Option<String> {
    let raw = file_name.strip_prefix("kubectl-")?;
    if raw.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = raw.split('-').filter(|token| !token.is_empty()).collect();
    match tokens.as_slice() {
        [root] if is_builtin_root_command(root) => Some(format!("kubectl {root}")),
        [parent, child] => {
            let canonical = builtin_subcommand_canonical(parent, child)?;
            Some(format!("kubectl {parent} {canonical}"))
        }
        _ => None,
    }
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
        if let Some(command_path) = builtin_override_command(&entry.file_name) {
            let message = format!(
                "{} overwrites existing command: \"{}\"",
                entry.file_name, command_path
            );
            write_warning(err, &message);
            warnings += 1;
        }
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
            "one plugin warning was found".to_owned()
        } else {
            format!("{warnings} plugin warnings were found")
        };
        Err(err_cold(1, message))
    }
}
