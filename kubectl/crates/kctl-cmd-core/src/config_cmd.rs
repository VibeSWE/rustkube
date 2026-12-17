//! `kctl config` subcommands built on `kctl-kubeconfig`.

use std::fs;
use std::path::{Path, PathBuf};

use kctl_kubeconfig::{
    ClusterConfig, ContextConfig, KubeConfig, SecretString, UserConfig, load_with_explicit,
    serialize_kubeconfig_yaml, set_cluster, set_context, set_credentials, use_context,
};

use crate::error::{CmdError, CmdErrorKind, err_cold};

/// Action dispatched by `kctl config`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigAction {
    /// Display all contexts as an aligned table.
    GetContexts,
    /// Print the active context name.
    CurrentContext,
    /// Switch `current-context` to a named context.
    UseContext {
        /// Context name to activate.
        name: String,
    },
    /// Display the kubeconfig (optionally minimized and/or unredacted).
    View {
        /// Restrict output to the active context, its cluster, and its user.
        minify: bool,
        /// Do not redact secret values.
        raw: bool,
    },
    /// Create or update a named context.
    SetContext {
        /// Context name.
        name: String,
        /// Cluster reference.
        cluster: Option<String>,
        /// User/authinfo reference.
        user: Option<String>,
        /// Default namespace.
        namespace: Option<String>,
    },
    /// Create or update a named cluster.
    SetCluster {
        /// Cluster name.
        name: String,
        /// API server URL.
        server: Option<String>,
        /// Path to a certificate authority bundle.
        certificate_authority: Option<String>,
        /// Skip TLS verification flag.
        insecure_skip_tls_verify: Option<bool>,
    },
    /// Create or update a named user's credentials.
    SetCredentials {
        /// User name.
        name: String,
        /// Bearer token.
        token: Option<String>,
        /// Basic auth username.
        username: Option<String>,
        /// Basic auth password.
        password: Option<String>,
        /// Path to a client certificate.
        client_certificate: Option<String>,
        /// Path to a client key.
        client_key: Option<String>,
    },
}

/// Arguments for the `config` command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigArgs {
    /// Explicit kubeconfig path (defaults to `$KUBECONFIG` or `~/.kube/config`).
    pub kubeconfig: Option<PathBuf>,
    /// Config subcommand action.
    pub action: ConfigAction,
}

fn target_kubeconfig_path(explicit: Option<&Path>) -> Result<PathBuf, CmdError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Some(raw) = std::env::var_os("KUBECONFIG") {
        let text = raw.to_string_lossy();
        let separator = if cfg!(windows) { ';' } else { ':' };
        if let Some(first) = text.split(separator).find(|part| !part.is_empty()) {
            return Ok(PathBuf::from(first));
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(home).join(".kube").join("config"));
    }
    Err(err_cold(
        CmdErrorKind::Kubeconfig,
        "HOME environment variable is not set",
    ))
}

fn write_kubeconfig(path: &Path, config: &KubeConfig) -> Result<(), CmdError> {
    let yaml = serialize_kubeconfig_yaml(config, false)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("failed to create {}: {error}", parent.display()),
            )
        })?;
    }
    fs::write(path, yaml).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to write {}: {error}", path.display()),
        )
    })
}

fn write_output(out: &mut impl std::io::Write, text: &str) -> Result<(), CmdError> {
    out.write_all(text.as_bytes())
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    let last = cells.len().saturating_sub(1);
    for (index, cell) in cells.iter().enumerate() {
        line.push_str(cell);
        if index != last {
            let width = widths.get(index).copied().unwrap_or(0);
            let padding = width.saturating_sub(cell.chars().count()).saturating_add(3);
            for _ in 0..padding {
                line.push(' ');
            }
        }
    }
    line.trim_end().to_owned()
}

fn column_widths(headers: &[&str], rows: &[Vec<String>]) -> Vec<usize> {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            if let Some(slot) = widths.get_mut(index) {
                if width > *slot {
                    *slot = width;
                }
            }
        }
    }
    widths
}

/// Executes a `config` subcommand and writes any textual output to `out`.
///
/// # Errors
/// Returns a command error for kubeconfig load/resolve/serialization failures, argument errors,
/// or I/O failures.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn run_config(args: &ConfigArgs, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    let config = load_with_explicit(args.kubeconfig.as_deref())?;
    match &args.action {
        ConfigAction::GetContexts => {
            let headers = ["CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE"];
            let mut rows = Vec::new();
            for (name, context) in &config.contexts {
                let marker = if config.current_context.as_deref() == Some(name.as_str()) {
                    "*"
                } else {
                    ""
                };
                rows.push(vec![
                    marker.to_owned(),
                    name.clone(),
                    context.cluster.clone(),
                    context.user.clone(),
                    context.namespace.clone().unwrap_or_default(),
                ]);
            }
            let widths = column_widths(&headers, &rows);
            let header_cells: Vec<String> =
                headers.iter().map(|value| (*value).to_owned()).collect();
            let mut text = format_row(&header_cells, &widths);
            text.push('\n');
            for row in &rows {
                text.push_str(&format_row(row, &widths));
                text.push('\n');
            }
            write_output(out, &text)
        }
        ConfigAction::CurrentContext => match config
            .current_context
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            Some(name) => {
                let mut text = String::from(name);
                text.push('\n');
                write_output(out, &text)
            }
            None => Err(err_cold(
                CmdErrorKind::Kubeconfig,
                "current-context is not set",
            )),
        },
        ConfigAction::UseContext { name } => {
            let mut mutable = config;
            use_context(&mut mutable, name)?;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::View { minify, raw } => {
            let view = if *minify {
                minimize_config(&config)
            } else {
                config
            };
            let mut yaml = serialize_kubeconfig_yaml(&view, !*raw)?;
            if !yaml.ends_with('\n') {
                yaml.push('\n');
            }
            write_output(out, &yaml)
        }
        ConfigAction::SetContext {
            name,
            cluster,
            user,
            namespace,
        } => {
            let mut mutable = config;
            let mut context = mutable
                .contexts
                .get(name)
                .cloned()
                .unwrap_or_else(ContextConfig::default);
            if let Some(cluster) = cluster {
                context.cluster.clone_from(cluster);
            }
            if let Some(user) = user {
                context.user.clone_from(user);
            }
            if let Some(namespace) = namespace {
                context.namespace = if namespace.is_empty() {
                    None
                } else {
                    Some(namespace.clone())
                };
            }
            set_context(&mut mutable, name, context);
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::SetCluster {
            name,
            server,
            certificate_authority,
            insecure_skip_tls_verify,
        } => {
            let mut mutable = config;
            let mut cluster = mutable
                .clusters
                .get(name)
                .cloned()
                .unwrap_or_else(ClusterConfig::default);
            if let Some(server) = server {
                cluster.server.clone_from(server);
            }
            if let Some(path) = certificate_authority {
                cluster.certificate_authority = if path.is_empty() {
                    None
                } else {
                    Some(path.clone())
                };
            }
            if let Some(flag) = insecure_skip_tls_verify {
                cluster.insecure_skip_tls_verify = Some(*flag);
            }
            set_cluster(&mut mutable, name, cluster);
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::SetCredentials {
            name,
            token,
            username,
            password,
            client_certificate,
            client_key,
        } => {
            let mut mutable = config;
            let mut user = mutable
                .users
                .get(name)
                .cloned()
                .unwrap_or_else(UserConfig::default);
            if let Some(token) = token {
                user.token = if token.is_empty() {
                    None
                } else {
                    Some(SecretString::new(token))
                };
            }
            if let Some(username) = username {
                user.username = if username.is_empty() {
                    None
                } else {
                    Some(username.clone())
                };
            }
            if let Some(password) = password {
                user.password = if password.is_empty() {
                    None
                } else {
                    Some(SecretString::new(password))
                };
            }
            if let Some(path) = client_certificate {
                user.client_certificate = if path.is_empty() {
                    None
                } else {
                    Some(path.clone())
                };
            }
            if let Some(path) = client_key {
                user.client_key = if path.is_empty() {
                    None
                } else {
                    Some(path.clone())
                };
            }
            set_credentials(&mut mutable, name, user);
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
    }
}

fn minimize_config(config: &KubeConfig) -> KubeConfig {
    let mut minimized = KubeConfig {
        current_context: config.current_context.clone(),
        preferences: config.preferences.clone(),
        ..KubeConfig::default()
    };
    if let Some(context_name) = config.current_context.as_deref() {
        if let Some(context) = config.contexts.get(context_name) {
            if let Some(cluster) = config.clusters.get(&context.cluster) {
                minimized
                    .clusters
                    .insert(context.cluster.clone(), cluster.clone());
            }
            if let Some(user) = config.users.get(&context.user) {
                minimized.users.insert(context.user.clone(), user.clone());
            }
            minimized
                .contexts
                .insert(context_name.to_owned(), context.clone());
        }
    }
    minimized
}
