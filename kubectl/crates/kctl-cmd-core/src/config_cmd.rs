//! `kctl config` subcommands built on `kctl-kubeconfig`.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use kctl_dyndoc::ScratchBuf;
use kctl_kubeconfig::{
    ClusterConfig, ContextConfig, ExecConfig, ExecEnvVar, KubeConfig, SecretBytes, SecretString,
    UserConfig, delete_cluster, delete_context, delete_user, encode_base64, load_with_explicit,
    serialize_kubeconfig_yaml, set_cluster, set_context, set_credentials, use_context,
};
use kctl_yaml::{YamlLimits, encode_yaml, parse_yaml};

use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::output::{OutputFormat, OutputOptions, render_output};
use crate::value::Value;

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
    /// Delete a named context.
    DeleteContext {
        /// Context name to delete.
        name: String,
    },
    /// Delete a named cluster.
    DeleteCluster {
        /// Cluster name to delete.
        name: String,
    },
    /// Delete a named user.
    DeleteUser {
        /// User name to delete.
        name: String,
    },
    /// Rename an existing context, updating `current-context` when it referenced the old name.
    RenameContext {
        /// Existing context name.
        old_name: String,
        /// Replacement context name.
        new_name: String,
    },
    /// Set an arbitrary dot-separated kubeconfig property path to a string or boolean value.
    Set {
        /// Dot-separated property path (for example `clusters.prod.server`).
        property: String,
        /// Value to assign.
        value: String,
    },
    /// Remove an arbitrary dot-separated kubeconfig property path.
    Unset {
        /// Dot-separated property path (for example `current-context`).
        property: String,
    },
    /// Create or update the active (`current-context`) context without naming it.
    SetContextCurrent {
        /// Cluster reference.
        cluster: Option<String>,
        /// User/authinfo reference.
        user: Option<String>,
        /// Default namespace.
        namespace: Option<String>,
    },
}

/// Arguments for the `config` command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigArgs {
    /// Explicit kubeconfig path (defaults to `$KUBECONFIG` or `~/.kube/config`).
    pub kubeconfig: Option<PathBuf>,
    /// Config subcommand action.
    pub action: ConfigAction,
    /// Output format override for `config view` (`-o`/`--output`).
    pub output: Option<String>,
    /// Base64-encode values set via `config set` (`--set-raw-bytes`).
    pub set_raw_bytes: bool,
    /// Embed certificate file contents as base64 data (`--embed-certs`).
    pub embed_certs: bool,
    /// Exec credential plugin API version (`--exec-api-version`).
    pub exec_api_version: Option<String>,
    /// Exec credential plugin command (`--exec-command`).
    pub exec_command: Option<String>,
    /// Exec credential plugin arguments (`--exec-arg`, repeatable).
    pub exec_args: Vec<String>,
    /// Exec credential plugin environment entries (`--exec-env`, `KEY=VALUE` or `KEY-`).
    pub exec_env: Vec<String>,
    /// Exec credential plugin interactive mode (`--exec-interactive-mode`).
    pub exec_interactive_mode: Option<String>,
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

fn read_cert_bytes(path: &str) -> Result<Vec<u8>, CmdError> {
    let mut file = fs::File::open(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read certificate file `{path}`: {error}"),
        )
    })?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read certificate file `{path}`: {error}"),
        )
    })?;
    Ok(buf)
}

fn absolutize_path(value: &str) -> String {
    let path = Path::new(value);
    if path.is_absolute() {
        return value.to_owned();
    }
    match std::path::absolute(path) {
        Ok(absolute) => absolute.to_string_lossy().into_owned(),
        Err(_error) => value.to_owned(),
    }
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
            let yaml = serialize_kubeconfig_yaml(&view, !*raw)?;
            if let Some(raw_format) = args.output.as_deref() {
                let format = OutputFormat::parse(raw_format)?;
                let doc = parse_yaml(&yaml, YamlLimits::default())?;
                let options = OutputOptions {
                    format,
                    ..OutputOptions::default()
                };
                return render_output(
                    std::slice::from_ref(&doc),
                    None,
                    "config",
                    false,
                    &options,
                    out,
                );
            }
            let mut yaml = yaml;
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
            let target_name = if name.trim().is_empty() {
                mutable
                    .current_context
                    .clone()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        err_cold(CmdErrorKind::Kubeconfig, "current-context is not set")
                    })?
            } else {
                name.clone()
            };
            apply_context_update(
                &mut mutable,
                &target_name,
                cluster.as_deref(),
                user.as_deref(),
                namespace.as_deref(),
                true,
            )?;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::SetContextCurrent {
            cluster,
            user,
            namespace,
        } => {
            let mut mutable = config;
            let target_name = mutable
                .current_context
                .clone()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| err_cold(CmdErrorKind::Kubeconfig, "current-context is not set"))?;
            apply_context_update(
                &mut mutable,
                &target_name,
                cluster.as_deref(),
                user.as_deref(),
                namespace.as_deref(),
                false,
            )?;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::DeleteContext { name } => {
            let mut mutable = config;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            delete_context(&mut mutable, name)?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::DeleteCluster { name } => {
            let mut mutable = config;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            if delete_cluster(&mut mutable, name).is_none() {
                return Err(err_cold(
                    CmdErrorKind::Kubeconfig,
                    format!("cluster `{name}` does not exist"),
                ));
            }
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::DeleteUser { name } => {
            let mut mutable = config;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            if delete_user(&mut mutable, name).is_none() {
                return Err(err_cold(
                    CmdErrorKind::Kubeconfig,
                    format!("user `{name}` does not exist"),
                ));
            }
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::RenameContext { old_name, new_name } => {
            let mut mutable = config;
            if new_name.trim().is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "rename-context requires a non-empty new context name",
                ));
            }
            let Some(old_context) = mutable.contexts.remove(old_name) else {
                return Err(err_cold(
                    CmdErrorKind::Kubeconfig,
                    format!("context `{old_name}` does not exist"),
                ));
            };
            if old_name != new_name && mutable.contexts.contains_key(new_name) {
                return Err(err_cold(
                    CmdErrorKind::Kubeconfig,
                    format!("context `{new_name}` already exists"),
                ));
            }
            mutable.contexts.insert(new_name.clone(), old_context);
            if mutable.current_context.as_deref() == Some(old_name.as_str()) {
                mutable.current_context = Some(new_name.clone());
            }
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
        ConfigAction::Set { property, value } => {
            let doc = config.to_dyn_doc(false)?;
            let mut root = Value::from_doc(&doc);
            if args.set_raw_bytes {
                let encoded = encode_base64(value.as_bytes());
                mutate_config_set(&mut root, property, &encoded)?;
            } else {
                mutate_config_set(&mut root, property, value)?;
            }
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_value_kubeconfig(&target, &root)
        }
        ConfigAction::Unset { property } => {
            let doc = config.to_dyn_doc(false)?;
            let mut root = Value::from_doc(&doc);
            mutate_config_unset(&mut root, property)?;
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_value_kubeconfig(&target, &root)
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
                if path.is_empty() {
                    cluster.certificate_authority = None;
                } else if args.embed_certs {
                    let bytes = read_cert_bytes(path)?;
                    cluster.certificate_authority_data = Some(SecretBytes::new(bytes));
                    cluster.certificate_authority = None;
                } else {
                    cluster.certificate_authority = Some(absolutize_path(path));
                    cluster.certificate_authority_data = None;
                }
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
                if path.is_empty() {
                    user.client_certificate = None;
                } else if args.embed_certs {
                    let bytes = read_cert_bytes(path)?;
                    user.client_certificate_data = Some(SecretBytes::new(bytes));
                    user.client_certificate = None;
                } else {
                    user.client_certificate = Some(absolutize_path(path));
                    user.client_certificate_data = None;
                }
            }
            if let Some(path) = client_key {
                if path.is_empty() {
                    user.client_key = None;
                } else if args.embed_certs {
                    let bytes = read_cert_bytes(path)?;
                    user.client_key_data = Some(SecretBytes::new(bytes));
                    user.client_key = None;
                } else {
                    user.client_key = Some(absolutize_path(path));
                    user.client_key_data = None;
                }
            }
            apply_exec_credentials(
                &mut user,
                args.exec_api_version.as_deref(),
                args.exec_command.as_deref(),
                &args.exec_args,
                &args.exec_env,
                args.exec_interactive_mode.as_deref(),
            )?;
            set_credentials(&mut mutable, name, user);
            let target = target_kubeconfig_path(args.kubeconfig.as_deref())?;
            write_kubeconfig(&target, &mutable)
        }
    }
}

fn apply_exec_credentials(
    user: &mut UserConfig,
    exec_api_version: Option<&str>,
    exec_command: Option<&str>,
    exec_args: &[String],
    exec_env: &[String],
    exec_interactive_mode: Option<&str>,
) -> Result<(), CmdError> {
    if let Some(mode) = exec_interactive_mode {
        if !matches!(mode, "IfAvailable" | "Never" | "Always") {
            return Err(err_cold(
                CmdErrorKind::Usage,
                "invalid interactive mode type, can be only IfAvailable, Never, Always",
            ));
        }
    }
    if let Some(command) = exec_command {
        if let Some(exec) = user.exec.as_mut() {
            command.clone_into(&mut exec.command);
            exec.args.clear();
        } else {
            user.exec = Some(ExecConfig {
                command: command.to_owned(),
                ..ExecConfig::default()
            });
        }
    }
    let Some(exec) = user.exec.as_mut() else {
        return Ok(());
    };
    if let Some(api_version) = exec_api_version {
        api_version.clone_into(&mut exec.api_version);
    }
    if !exec_args.is_empty() {
        exec.args = exec_args.to_vec();
    }
    if let Some(mode) = exec_interactive_mode {
        exec.interactive_mode = Some(mode.to_owned());
    }
    for entry in exec_env {
        apply_exec_env_entry(exec, entry)?;
    }
    Ok(())
}

fn apply_exec_env_entry(exec: &mut ExecConfig, entry: &str) -> Result<(), CmdError> {
    if let Some((name, value)) = entry.split_once('=') {
        if name.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid exec env `{entry}`: expected KEY=VALUE"),
            ));
        }
        if let Some(existing) = exec.env.iter_mut().find(|var| var.name == name) {
            value.clone_into(&mut existing.value);
        } else {
            exec.env.push(ExecEnvVar {
                name: name.to_owned(),
                value: value.to_owned(),
            });
        }
        return Ok(());
    }
    if let Some(name) = entry.strip_suffix('-').filter(|name| !name.is_empty()) {
        exec.env.retain(|var| var.name != name);
        return Ok(());
    }
    Err(err_cold(
        CmdErrorKind::Usage,
        format!("invalid exec env `{entry}`: expected KEY=VALUE"),
    ))
}

fn write_value_kubeconfig(path: &Path, value: &Value) -> Result<(), CmdError> {
    let doc = value.to_doc()?;
    let mut buffer = ScratchBuf::new();
    encode_yaml(&doc, &mut buffer)?;
    let mut yaml = buffer.as_str().to_owned();
    if !yaml.ends_with('\n') {
        yaml.push('\n');
    }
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

fn apply_context_update(
    config: &mut KubeConfig,
    name: &str,
    cluster: Option<&str>,
    user: Option<&str>,
    namespace: Option<&str>,
    allow_create: bool,
) -> Result<(), CmdError> {
    let mut context = match config.contexts.get(name).cloned() {
        Some(context) => context,
        None if allow_create => ContextConfig::default(),
        None => {
            return Err(err_cold(
                CmdErrorKind::Kubeconfig,
                format!("context `{name}` does not exist"),
            ));
        }
    };
    if let Some(cluster) = cluster {
        cluster.clone_into(&mut context.cluster);
    }
    if let Some(user) = user {
        user.clone_into(&mut context.user);
    }
    if let Some(namespace) = namespace {
        context.namespace = if namespace.is_empty() {
            None
        } else {
            Some(namespace.to_owned())
        };
    }
    set_context(config, name, context);
    Ok(())
}

fn property_segments(property: &str) -> Result<Vec<String>, CmdError> {
    let segments: Vec<String> = property
        .split('.')
        .map(str::trim)
        .map(str::to_owned)
        .collect();
    if segments.is_empty() || segments.iter().any(String::is_empty) {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("invalid property path `{property}`"),
        ));
    }
    Ok(segments)
}

fn ensure_object_child<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Value, CmdError> {
    if !matches!(value, Value::Object(_)) {
        *value = Value::Object(Vec::new());
    }
    if value.get(key).is_none() {
        value.set(key, Value::Object(Vec::new()));
    }
    let Some(child) = value.get_mut(key) else {
        return Err(err_cold(
            CmdErrorKind::Transform,
            format!("failed to create kubeconfig property `{key}`"),
        ));
    };
    if !matches!(child, Value::Object(_)) {
        *child = Value::Object(Vec::new());
    }
    Ok(child)
}

fn ensure_named_entry<'a>(
    root: &'a mut Value,
    section: &str,
    entry_name: &str,
    wrapper: &str,
) -> Result<&'a mut Value, CmdError> {
    if !matches!(root, Value::Object(_)) {
        *root = Value::Object(Vec::new());
    }
    if root.get(section).is_none() {
        root.set(section, Value::Array(Vec::new()));
    }
    let Some(section_value) = root.get_mut(section) else {
        return Err(err_cold(
            CmdErrorKind::Transform,
            format!("failed to access kubeconfig section `{section}`"),
        ));
    };
    if !matches!(section_value, Value::Array(_)) {
        *section_value = Value::Array(Vec::new());
    }
    let Some(items) = section_value.as_array_mut() else {
        return Err(err_cold(
            CmdErrorKind::Transform,
            format!("kubeconfig section `{section}` is not an array"),
        ));
    };
    let existing_index = items
        .iter()
        .position(|item| item.get("name").and_then(Value::as_str) == Some(entry_name));
    let item = if let Some(index) = existing_index {
        items.get_mut(index).ok_or_else(|| {
            err_cold(
                CmdErrorKind::Transform,
                format!("kubeconfig entry `{entry_name}` is missing"),
            )
        })?
    } else {
        items.push(Value::obj(vec![
            ("name", Value::s(entry_name)),
            (wrapper, Value::obj(vec![])),
        ]));
        items
            .last_mut()
            .ok_or_else(|| err_cold(CmdErrorKind::Transform, "failed to append kubeconfig entry"))?
    };
    if !matches!(item, Value::Object(_)) {
        *item = Value::obj(vec![
            ("name", Value::s(entry_name)),
            (wrapper, Value::obj(vec![])),
        ]);
    }
    ensure_object_child(item, wrapper)
}

fn set_path(target: &mut Value, segments: &[&str], new_value: Value) -> Result<(), CmdError> {
    let Some((last, prefix)) = segments.split_last() else {
        return Err(err_cold(CmdErrorKind::Usage, "empty property path"));
    };
    let mut current = target;
    for segment in prefix {
        current = ensure_object_child(current, segment)?;
    }
    if !matches!(current, Value::Object(_)) {
        *current = Value::Object(Vec::new());
    }
    current.set(last, new_value);
    Ok(())
}

fn remove_path_from(target: &mut Value, segments: &[&str]) -> Option<Value> {
    let (last, prefix) = segments.split_last()?;
    let mut current = target;
    for segment in prefix {
        current = current.get_mut(segment)?;
    }
    current.remove(last)
}

fn section_wrapper(section: &str) -> Option<&'static str> {
    match section {
        "clusters" => Some("cluster"),
        "contexts" => Some("context"),
        "users" => Some("user"),
        _ => None,
    }
}

fn config_value_for(property: &str, raw: &str) -> Result<Value, CmdError> {
    let last = property.rsplit('.').next().unwrap_or(property);
    if matches!(
        last,
        "insecure-skip-tls-verify" | "disable-compression" | "colors" | "provideClusterInfo"
    ) {
        return match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(Value::b(true)),
            "false" => Ok(Value::b(false)),
            _ => Err(err_cold(
                CmdErrorKind::Usage,
                format!("property `{last}` expects a boolean value"),
            )),
        };
    }
    Ok(Value::s(raw))
}

#[allow(clippy::too_many_lines)]
fn mutate_config_set(root: &mut Value, property: &str, raw_value: &str) -> Result<(), CmdError> {
    let segments = property_segments(property)?;
    let value = config_value_for(property, raw_value)?;
    let first = segments
        .first()
        .map(String::as_str)
        .ok_or_else(|| err_cold(CmdErrorKind::Usage, "empty property path"))?;
    if let Some(wrapper) = section_wrapper(first) {
        if segments.len() < 3 {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("property `{property}` must select a field under `{first}.<name>.<field>`"),
            ));
        }
        let entry_name = segments
            .get(1)
            .map(String::as_str)
            .ok_or_else(|| err_cold(CmdErrorKind::Usage, "missing kubeconfig entry name"))?;
        let mut rest: Vec<&str> = segments.iter().skip(2).map(String::as_str).collect();
        if rest.first() == Some(&wrapper) {
            rest.remove(0);
        }
        if rest.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("property `{property}` must select a field under `{first}.<name>.<field>`"),
            ));
        }
        let entry = ensure_named_entry(root, first, entry_name, wrapper)?;
        return set_path(entry, &rest, value);
    }
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    set_path(root, &refs, value)
}

fn mutate_config_unset(root: &mut Value, property: &str) -> Result<(), CmdError> {
    let segments = property_segments(property)?;
    let first = segments
        .first()
        .map(String::as_str)
        .ok_or_else(|| err_cold(CmdErrorKind::Usage, "empty property path"))?;
    if let Some(wrapper) = section_wrapper(first) {
        if segments.len() < 3 {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("property `{property}` must select a field under `{first}.<name>.<field>`"),
            ));
        }
        let entry_name = segments
            .get(1)
            .map(String::as_str)
            .ok_or_else(|| err_cold(CmdErrorKind::Usage, "missing kubeconfig entry name"))?;
        let mut rest: Vec<&str> = segments.iter().skip(2).map(String::as_str).collect();
        if rest.first() == Some(&wrapper) {
            rest.remove(0);
        }
        if rest.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("property `{property}` must select a field under `{first}.<name>.<field>`"),
            ));
        }
        let Some(section_value) = root.get_mut(first) else {
            return Ok(());
        };
        let Some(items) = section_value.as_array_mut() else {
            return Ok(());
        };
        let Some(entry) = items
            .iter_mut()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(entry_name))
        else {
            return Ok(());
        };
        if let Some(wrapper_value) = entry.get_mut(wrapper) {
            remove_path_from(wrapper_value, &rest);
        }
        return Ok(());
    }
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    remove_path_from(root, &refs);
    Ok(())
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
