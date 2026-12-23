//! Kubeconfig YAML parsing, upstream-compatible multi-file merging, context resolution, and
//! in-cluster configuration loading.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};

use kctl_dyndoc::{DynDoc, NodeId};
use kctl_yaml::{YamlLimits, parse_yaml};

use crate::base64::decode_base64;
use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};
use crate::exec_auth::{EXEC_API_VERSION_V1, EXEC_API_VERSION_V1BETA1, ExecAuth};
use crate::model::{
    ClusterConfig, ContextConfig, ExecConfig, ExecEnvVar, KubeConfig, Overrides, Preferences,
    ResolvedClientConfig, UserConfig,
};
use crate::secret::{SecretBytes, SecretString};

const DEFAULT_NAMESPACE: &str = "default";
const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

fn invalid_structure(detail: impl Into<String>) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidStructure, detail)
}

fn io_error(context: &str, path: &Path, err: &std::io::Error) -> KubeconfigError {
    err_cold(
        KubeconfigErrorKind::Io,
        format!("{context} `{}`: {}", path.display(), err),
    )
}

fn read_required_string(
    doc: &DynDoc,
    obj: NodeId,
    key: &str,
    what: &str,
) -> Result<String, KubeconfigError> {
    let Some(id) = doc.get_field(obj, key) else {
        return Err(invalid_structure(format!(
            "{what} entry is missing required field `{key}`"
        )));
    };
    if doc.is_null(id) {
        return Err(invalid_structure(format!(
            "{what} entry field `{key}` must be a string"
        )));
    }
    let Some(value) = doc.as_str(id) else {
        return Err(invalid_structure(format!(
            "{what} entry field `{key}` must be a string"
        )));
    };
    Ok(value.to_owned())
}

fn optional_string(
    doc: &DynDoc,
    obj: NodeId,
    key: &str,
) -> Result<Option<String>, KubeconfigError> {
    let Some(id) = doc.get_field(obj, key) else {
        return Ok(None);
    };
    if doc.is_null(id) {
        return Ok(None);
    }
    let Some(value) = doc.as_str(id) else {
        return Err(invalid_structure(format!("field `{key}` must be a string")));
    };
    Ok(Some(value.to_owned()))
}

fn optional_bool(doc: &DynDoc, obj: NodeId, key: &str) -> Result<Option<bool>, KubeconfigError> {
    let Some(id) = doc.get_field(obj, key) else {
        return Ok(None);
    };
    if doc.is_null(id) {
        return Ok(None);
    }
    let Some(value) = doc.as_bool(id) else {
        return Err(invalid_structure(format!(
            "field `{key}` must be a boolean"
        )));
    };
    Ok(Some(value))
}

fn string_array(doc: &DynDoc, obj: NodeId, key: &str) -> Result<Vec<String>, KubeconfigError> {
    let Some(id) = doc.get_field(obj, key) else {
        return Ok(Vec::new());
    };
    if doc.is_null(id) {
        return Ok(Vec::new());
    }
    let Some(items) = doc.array(id) else {
        return Err(invalid_structure(format!(
            "field `{key}` must be an array of strings"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for &item in items {
        let Some(value) = doc.as_str(item) else {
            return Err(invalid_structure(format!(
                "field `{key}` entries must be strings"
            )));
        };
        out.push(value.to_owned());
    }
    Ok(out)
}

fn parse_impersonate_extra(
    doc: &DynDoc,
    obj: NodeId,
) -> Result<Vec<(String, String)>, KubeconfigError> {
    let Some(id) = doc.get_field(obj, "as-user-extra") else {
        return Ok(Vec::new());
    };
    if doc.is_null(id) {
        return Ok(Vec::new());
    }
    let Some(entries) = doc.object(id) else {
        return Err(invalid_structure("field `as-user-extra` must be a mapping"));
    };
    let mut out = Vec::new();
    for entry in entries {
        let key = doc.entry_key(entry);
        let value = entry.val;
        if doc.is_null(value) {
            return Err(invalid_structure(format!(
                "field `as-user-extra` entry `{key}` must be a string or array of strings"
            )));
        }
        if let Some(items) = doc.array(value) {
            for &item in items {
                let Some(text) = doc.as_str(item) else {
                    return Err(invalid_structure(format!(
                        "field `as-user-extra` entry `{key}` entries must be strings"
                    )));
                };
                out.push((key.to_owned(), text.to_owned()));
            }
        } else if let Some(text) = doc.as_str(value) {
            out.push((key.to_owned(), text.to_owned()));
        } else {
            return Err(invalid_structure(format!(
                "field `as-user-extra` entry `{key}` must be a string or array of strings"
            )));
        }
    }
    Ok(out)
}

fn optional_base64_secret(
    doc: &DynDoc,
    obj: NodeId,
    key: &str,
) -> Result<Option<SecretBytes>, KubeconfigError> {
    let Some(encoded) = optional_string(doc, obj, key)? else {
        return Ok(None);
    };
    if encoded.is_empty() {
        return Ok(None);
    }
    match decode_base64(&encoded) {
        Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
        Err(_err) => Err(err_cold(
            KubeconfigErrorKind::InvalidBase64,
            format!("field `{key}` is not valid base64"),
        )),
    }
}

fn resolve_relative_path(base_dir: Option<&Path>, value: Option<String>) -> Option<String> {
    let value = value?;
    if value.is_empty() {
        return None;
    }
    let path = Path::new(&value);
    if path.is_absolute() {
        return Some(value);
    }
    let Some(base) = base_dir else {
        return Some(value);
    };
    Some(base.join(path).to_string_lossy().into_owned())
}

fn parse_cluster(
    doc: &DynDoc,
    node: NodeId,
    base_dir: Option<&Path>,
) -> Result<ClusterConfig, KubeconfigError> {
    if doc.object(node).is_none() {
        return Err(invalid_structure(
            "cluster entry `cluster` must be a mapping",
        ));
    }
    let server = optional_string(doc, node, "server")?.unwrap_or_default();
    let certificate_authority = resolve_relative_path(
        base_dir,
        optional_string(doc, node, "certificate-authority")?,
    );
    let certificate_authority_data =
        optional_base64_secret(doc, node, "certificate-authority-data")?;
    let insecure_skip_tls_verify = optional_bool(doc, node, "insecure-skip-tls-verify")?;
    let tls_server_name = optional_string(doc, node, "tls-server-name")?;
    let proxy_url = optional_string(doc, node, "proxy-url")?;
    let disable_compression = optional_bool(doc, node, "disable-compression")?;
    Ok(ClusterConfig {
        server,
        certificate_authority,
        certificate_authority_data,
        insecure_skip_tls_verify,
        tls_server_name,
        proxy_url,
        disable_compression,
    })
}

fn parse_exec_env(doc: &DynDoc, node: NodeId) -> Result<Vec<ExecEnvVar>, KubeconfigError> {
    let Some(id) = doc.get_field(node, "env") else {
        return Ok(Vec::new());
    };
    if doc.is_null(id) {
        return Ok(Vec::new());
    }
    let Some(items) = doc.array(id) else {
        return Err(invalid_structure("exec `env` must be an array"));
    };
    let mut out = Vec::with_capacity(items.len());
    for &item in items {
        if doc.object(item).is_none() {
            return Err(invalid_structure("exec `env` entries must be mappings"));
        }
        let name = read_required_string(doc, item, "name", "exec env")?;
        let value = optional_string(doc, item, "value")?.unwrap_or_default();
        out.push(ExecEnvVar { name, value });
    }
    Ok(out)
}

fn parse_exec(doc: &DynDoc, node: NodeId) -> Result<ExecConfig, KubeconfigError> {
    if doc.object(node).is_none() {
        return Err(invalid_structure("user `exec` must be a mapping"));
    }
    let api_version = optional_string(doc, node, "apiVersion")?
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| EXEC_API_VERSION_V1BETA1.to_owned());
    let command = optional_string(doc, node, "command")?.unwrap_or_default();
    let args = string_array(doc, node, "args")?;
    let env = parse_exec_env(doc, node)?;
    let interactive_mode =
        optional_string(doc, node, "interactiveMode")?.filter(|value| !value.is_empty());
    let provide_cluster_info = optional_bool(doc, node, "provideClusterInfo")?;
    Ok(ExecConfig {
        api_version,
        command,
        args,
        env,
        interactive_mode,
        provide_cluster_info,
        stdin_unavailable_reason: None,
        plugin_policy: None,
        plugin_allowlist: Vec::new(),
    })
}

fn validate_exec_config(exec: &ExecConfig, user_name: &str) -> Result<(), KubeconfigError> {
    let api_version = if exec.api_version.is_empty() {
        EXEC_API_VERSION_V1BETA1
    } else {
        exec.api_version.as_str()
    };
    match exec.interactive_mode.as_deref() {
        None | Some("") => {
            if api_version == EXEC_API_VERSION_V1 {
                return Err(err_cold(
                    KubeconfigErrorKind::InvalidExecConfig,
                    format!(
                        "error: interactiveMode must be specified for {user_name} to use exec authentication plugin"
                    ),
                ));
            }
        }
        Some("Never" | "IfAvailable" | "Always") => {}
        Some(other) => {
            return Err(err_cold(
                KubeconfigErrorKind::InvalidExecConfig,
                format!("invalid interactiveMode for {user_name}: \"{other}\""),
            ));
        }
    }
    Ok(())
}

fn parse_user(
    doc: &DynDoc,
    node: NodeId,
    base_dir: Option<&Path>,
    user_name: &str,
) -> Result<UserConfig, KubeconfigError> {
    if doc.object(node).is_none() {
        return Err(invalid_structure("user entry `user` must be a mapping"));
    }
    let token = optional_string(doc, node, "token")?
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let token_file_raw = match optional_string(doc, node, "tokenFile")? {
        Some(value) => Some(value),
        None => optional_string(doc, node, "token-file")?,
    };
    let token_file = resolve_relative_path(base_dir, token_file_raw);
    let client_certificate =
        resolve_relative_path(base_dir, optional_string(doc, node, "client-certificate")?);
    let client_certificate_data = optional_base64_secret(doc, node, "client-certificate-data")?;
    let client_key = resolve_relative_path(base_dir, optional_string(doc, node, "client-key")?);
    let client_key_data = optional_base64_secret(doc, node, "client-key-data")?;
    let username = optional_string(doc, node, "username")?;
    let password = optional_string(doc, node, "password")?
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let exec = match doc.get_field(node, "exec") {
        Some(id) if !doc.is_null(id) => {
            let exec = parse_exec(doc, id)?;
            validate_exec_config(&exec, user_name)?;
            Some(exec)
        }
        _ => None,
    };
    let impersonate = optional_string(doc, node, "as")?;
    let impersonate_uid = optional_string(doc, node, "as-uid")?;
    let impersonate_groups = string_array(doc, node, "as-groups")?;
    let impersonate_user_extra = parse_impersonate_extra(doc, node)?;
    Ok(UserConfig {
        token,
        token_file,
        client_certificate,
        client_certificate_data,
        client_key,
        client_key_data,
        username,
        password,
        exec,
        impersonate,
        impersonate_uid,
        impersonate_groups,
        impersonate_user_extra,
    })
}

fn parse_context(doc: &DynDoc, node: NodeId) -> Result<ContextConfig, KubeconfigError> {
    if doc.object(node).is_none() {
        return Err(invalid_structure(
            "context entry `context` must be a mapping",
        ));
    }
    let cluster = optional_string(doc, node, "cluster")?.unwrap_or_default();
    let user = optional_string(doc, node, "user")?.unwrap_or_default();
    let namespace = optional_string(doc, node, "namespace")?.filter(|value| !value.is_empty());
    Ok(ContextConfig {
        cluster,
        user,
        namespace,
    })
}

fn parse_preferences(doc: &DynDoc, root: NodeId) -> Result<Preferences, KubeconfigError> {
    let Some(id) = doc.get_field(root, "preferences") else {
        return Ok(Preferences::default());
    };
    if doc.is_null(id) {
        return Ok(Preferences::default());
    }
    if doc.object(id).is_none() {
        return Err(invalid_structure("`preferences` must be a mapping"));
    }
    Ok(Preferences {
        colors: optional_bool(doc, id, "colors")?,
    })
}

fn parse_clusters(
    doc: &DynDoc,
    root: NodeId,
    base_dir: Option<&Path>,
) -> Result<BTreeMap<String, ClusterConfig>, KubeconfigError> {
    let Some(id) = doc.get_field(root, "clusters") else {
        return Ok(BTreeMap::new());
    };
    if doc.is_null(id) {
        return Ok(BTreeMap::new());
    }
    let Some(items) = doc.array(id) else {
        return Err(invalid_structure("`clusters` must be an array"));
    };
    let mut out = BTreeMap::new();
    for &item in items {
        if doc.object(item).is_none() {
            return Err(invalid_structure("`clusters` entries must be mappings"));
        }
        let name = read_required_string(doc, item, "name", "cluster")?;
        let cluster = match doc.get_field(item, "cluster") {
            Some(node) if !doc.is_null(node) => parse_cluster(doc, node, base_dir)?,
            _ => ClusterConfig::default(),
        };
        out.insert(name, cluster);
    }
    Ok(out)
}

fn parse_users(
    doc: &DynDoc,
    root: NodeId,
    base_dir: Option<&Path>,
) -> Result<BTreeMap<String, UserConfig>, KubeconfigError> {
    let Some(id) = doc.get_field(root, "users") else {
        return Ok(BTreeMap::new());
    };
    if doc.is_null(id) {
        return Ok(BTreeMap::new());
    }
    let Some(items) = doc.array(id) else {
        return Err(invalid_structure("`users` must be an array"));
    };
    let mut out = BTreeMap::new();
    for &item in items {
        if doc.object(item).is_none() {
            return Err(invalid_structure("`users` entries must be mappings"));
        }
        let name = read_required_string(doc, item, "name", "user")?;
        let user = match doc.get_field(item, "user") {
            Some(node) if !doc.is_null(node) => parse_user(doc, node, base_dir, &name)?,
            _ => UserConfig::default(),
        };
        out.insert(name, user);
    }
    Ok(out)
}

fn parse_contexts(
    doc: &DynDoc,
    root: NodeId,
) -> Result<BTreeMap<String, ContextConfig>, KubeconfigError> {
    let Some(id) = doc.get_field(root, "contexts") else {
        return Ok(BTreeMap::new());
    };
    if doc.is_null(id) {
        return Ok(BTreeMap::new());
    }
    let Some(items) = doc.array(id) else {
        return Err(invalid_structure("`contexts` must be an array"));
    };
    let mut out = BTreeMap::new();
    for &item in items {
        if doc.object(item).is_none() {
            return Err(invalid_structure("`contexts` entries must be mappings"));
        }
        let name = read_required_string(doc, item, "name", "context")?;
        let context = match doc.get_field(item, "context") {
            Some(node) if !doc.is_null(node) => parse_context(doc, node)?,
            _ => ContextConfig::default(),
        };
        out.insert(name, context);
    }
    Ok(out)
}

fn wrap_load_error(source: Option<&Path>, err: &KubeconfigError) -> KubeconfigError {
    let detail = match source {
        Some(path) => format!(
            "error loading config file \"{}\": {}",
            path.display(),
            err.detail()
        ),
        None => format!("error loading config file: {}", err.detail()),
    };
    err_cold(err.kind(), detail)
}

fn parse_config_body(input: &str, base_dir: Option<&Path>) -> Result<KubeConfig, KubeconfigError> {
    let doc = parse_yaml(input, YamlLimits::default()).map_err(|err| {
        err_cold(
            KubeconfigErrorKind::InvalidYaml,
            format!("failed to parse kubeconfig YAML: {err}"),
        )
    })?;
    let root = doc.root();
    if doc.is_null(root) {
        return Ok(KubeConfig::default());
    }
    if doc.object(root).is_none() {
        return Err(invalid_structure("kubeconfig root must be a mapping"));
    }
    if let Some(api_version) = optional_string(&doc, root, "apiVersion")? {
        if !api_version.is_empty() && api_version != "v1" {
            return Err(invalid_structure(format!(
                "unsupported kubeconfig apiVersion `{api_version}` (expected `v1`)"
            )));
        }
    }
    let current_context =
        optional_string(&doc, root, "current-context")?.filter(|value| !value.is_empty());
    let clusters = parse_clusters(&doc, root, base_dir)?;
    let contexts = parse_contexts(&doc, root)?;
    let users = parse_users(&doc, root, base_dir)?;
    let preferences = parse_preferences(&doc, root)?;
    Ok(KubeConfig {
        current_context,
        clusters,
        contexts,
        users,
        preferences,
    })
}

pub(crate) fn parse_config_str(
    input: &str,
    base_dir: Option<&Path>,
) -> Result<KubeConfig, KubeconfigError> {
    parse_config_body(input, base_dir).map_err(|err| wrap_load_error(None, &err))
}

fn parse_config_at_path(input: &str, path: &Path) -> Result<KubeConfig, KubeconfigError> {
    parse_config_body(input, path.parent()).map_err(|err| wrap_load_error(Some(path), &err))
}

/// Parses a single kubeconfig YAML document.
///
/// Relative file references are preserved as written because no source file directory is known.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] for malformed YAML, invalid structure, or bad base64.
pub fn parse_kubeconfig_yaml(input: &str) -> Result<KubeConfig, KubeconfigError> {
    parse_config_str(input, None)
}

/// Loads and parses one kubeconfig file, resolving relative paths against its parent directory.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] on I/O, YAML, structure, or base64 failures.
pub fn parse_kubeconfig_file(path: &Path) -> Result<KubeConfig, KubeconfigError> {
    let text = fs::read_to_string(path)
        .map_err(|err| io_error("failed to read kubeconfig", path, &err))?;
    parse_config_at_path(&text, path)
}

/// Loads and merges kubeconfig files in precedence order using client-go merge rules.
///
/// Missing files are skipped gracefully. For duplicate cluster, context, and user names the first
/// non-empty definition wins. The first non-empty `current-context` wins.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] for unreadable files, malformed YAML, invalid
/// structure, or invalid base64 data.
pub fn load_from_paths<I, P>(paths: I) -> Result<KubeConfig, KubeconfigError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut merged = KubeConfig::default();
    for path in paths {
        let path = path.as_ref();
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == IoErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err_cold(
                    KubeconfigErrorKind::Io,
                    format!("error loading config file \"{}\": {err}", path.display()),
                ));
            }
        };
        let config = parse_config_at_path(&text, path)?;
        merged.merge(config);
    }
    Ok(merged)
}

/// Loads the default kubeconfig using `$KUBECONFIG` and then `~/.kube/config`.
///
/// `$KUBECONFIG` is split on `:` on Unix (and `;` on Windows); empty segments are ignored. When
/// `$KUBECONFIG` is unset or contains no paths, `~/.kube/config` is loaded.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] for unreadable files, malformed YAML, invalid
/// structure, invalid base64 data, or a missing `HOME` directory.
pub fn load_default() -> Result<KubeConfig, KubeconfigError> {
    if let Some(raw) = env::var_os("KUBECONFIG") {
        let text = raw.to_string_lossy();
        let separator = if cfg!(windows) { ';' } else { ':' };
        let paths: Vec<PathBuf> = text
            .split(separator)
            .filter(|part| !part.is_empty())
            .map(PathBuf::from)
            .collect();
        if !paths.is_empty() {
            return load_from_paths(paths);
        }
    }
    let home = env::var_os("HOME").filter(|value| !value.is_empty());
    let Some(home) = home else {
        return Err(err_cold(
            KubeconfigErrorKind::MissingHome,
            "HOME environment variable is not set",
        ));
    };
    let default_path = PathBuf::from(home).join(".kube").join("config");
    load_from_paths([default_path])
}

/// Loads an explicit kubeconfig path when supplied, otherwise falls back to [`load_default`].
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] if loading fails.
pub fn load_with_explicit(explicit: Option<&Path>) -> Result<KubeConfig, KubeconfigError> {
    match explicit {
        Some(path) => {
            let text = match fs::read_to_string(path) {
                Ok(text) => text,
                Err(err) if err.kind() == IoErrorKind::NotFound => {
                    return Err(err_cold(
                        KubeconfigErrorKind::Io,
                        format!("stat {}: no such file or directory", path.display()),
                    ));
                }
                Err(err) => {
                    return Err(err_cold(
                        KubeconfigErrorKind::Io,
                        format!("error loading config file \"{}\": {err}", path.display()),
                    ));
                }
            };
            parse_config_at_path(&text, path)
        }
        None => load_default(),
    }
}

fn absolutize_override_path(value: &str) -> String {
    let path = Path::new(value);
    if path.is_absolute() {
        return value.to_owned();
    }
    match env::current_dir() {
        Ok(cwd) => cwd.join(path).to_string_lossy().into_owned(),
        Err(_err) => value.to_owned(),
    }
}

fn read_secret_file(
    context: &str,
    path: Option<&str>,
) -> Result<Option<SecretBytes>, KubeconfigError> {
    let Some(path) = path.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let file_path = Path::new(path);
    let bytes = fs::read(file_path).map_err(|err| io_error(context, file_path, &err))?;
    Ok(Some(SecretBytes::new(bytes)))
}

fn read_token_file(path: Option<&str>) -> Result<Option<SecretString>, KubeconfigError> {
    let Some(path) = path.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let file_path = Path::new(path);
    let text = fs::read_to_string(file_path)
        .map_err(|err| io_error("failed to read token file", file_path, &err))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretString::new(trimmed)))
    }
}

fn has_auth_override(overrides: &Overrides) -> bool {
    overrides
        .token
        .as_ref()
        .is_some_and(|token| !token.is_empty())
        || overrides
            .username
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || overrides
            .password
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || overrides
            .client_certificate
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || overrides
            .client_key
            .as_deref()
            .is_some_and(|value| !value.is_empty())
}

fn apply_credential_overrides(user: &mut UserConfig, overrides: &Overrides) {
    if let Some(path) = overrides
        .client_certificate
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.client_certificate = Some(absolutize_override_path(path));
        user.client_certificate_data = None;
    }
    if let Some(path) = overrides
        .client_key
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.client_key = Some(absolutize_override_path(path));
        user.client_key_data = None;
    }
    if let Some(token) = overrides.token.as_ref().filter(|token| !token.is_empty()) {
        user.token = Some(token.clone());
    }
    if let Some(username) = overrides
        .username
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.username = Some(username.to_owned());
    }
    if let Some(password) = overrides
        .password
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.password = Some(SecretString::new(password));
    }
}

fn apply_exec_runtime_overrides(user: &mut UserConfig, overrides: &Overrides) {
    let Some(exec) = user.exec.as_mut() else {
        return;
    };
    if let Some(reason) = overrides
        .stdin_unavailable_reason
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        exec.stdin_unavailable_reason = Some(reason.to_owned());
    }
    if let Some(policy) = overrides
        .credential_plugin_policy
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        exec.plugin_policy = Some(policy.to_owned());
    }
    if !overrides.credential_plugin_allowlist.is_empty() {
        exec.plugin_allowlist
            .clone_from(&overrides.credential_plugin_allowlist);
    }
}

fn apply_impersonation_overrides(user: &mut UserConfig, overrides: &Overrides) {
    if let Some(impersonate) = overrides
        .impersonate
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.impersonate = Some(impersonate.to_owned());
    }
    if let Some(impersonate_uid) = overrides
        .impersonate_uid
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        user.impersonate_uid = Some(impersonate_uid.to_owned());
    }
    if !overrides.impersonate_groups.is_empty() {
        user.impersonate_groups
            .clone_from(&overrides.impersonate_groups);
    }
    if !overrides.impersonate_user_extra.is_empty() {
        user.impersonate_user_extra
            .clone_from(&overrides.impersonate_user_extra);
    }
}

/// Reports whether requests to `server` go over TLS.
///
/// A server URL without a scheme is not usable, so it does not count as secure.
fn is_transport_tls(server: &str) -> bool {
    server
        .trim()
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

/// Drops every way of logging in, but keeps impersonation, which is not a secret.
fn clear_login(user: &mut UserConfig) {
    *user = UserConfig {
        impersonate: user.impersonate.take(),
        impersonate_uid: user.impersonate_uid.take(),
        impersonate_groups: std::mem::take(&mut user.impersonate_groups),
        impersonate_user_extra: std::mem::take(&mut user.impersonate_user_extra),
        ..UserConfig::default()
    };
}

#[allow(clippy::too_many_lines)]
fn resolve_context_inner(
    config: &KubeConfig,
    overrides: &Overrides,
    auth: Option<&mut ExecAuth>,
) -> Result<ResolvedClientConfig, KubeconfigError> {
    let context_name = overrides
        .context
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            config
                .current_context
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        });
    let context = match &context_name {
        Some(name) => match config.contexts.get(name) {
            Some(context) => context.clone(),
            None => {
                return Err(err_cold(
                    KubeconfigErrorKind::MissingContext,
                    format!("context was not found for specified context: {name}"),
                ));
            }
        },
        None => {
            let has_cluster_override = overrides
                .cluster
                .as_deref()
                .is_some_and(|value| !value.is_empty())
                || overrides
                    .server
                    .as_deref()
                    .is_some_and(|value| !value.is_empty());
            if has_cluster_override {
                ContextConfig::default()
            } else {
                return Err(err_cold(
                    KubeconfigErrorKind::NoCurrentContext,
                    "no current context is set and no cluster override was provided",
                ));
            }
        }
    };

    let cluster_override = overrides
        .cluster
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let cluster_name = cluster_override.or_else(|| {
        if context.cluster.is_empty() {
            None
        } else {
            Some(context.cluster.clone())
        }
    });
    let server_override = overrides
        .server
        .as_deref()
        .filter(|value| !value.is_empty());
    let mut cluster = match &cluster_name {
        Some(name) => match config.clusters.get(name) {
            Some(cluster) => cluster.clone(),
            None if server_override.is_some() => ClusterConfig::default(),
            None => {
                return Err(err_cold(
                    KubeconfigErrorKind::MissingCluster,
                    format!("no server found for cluster \"{name}\""),
                ));
            }
        },
        None => {
            let has_cluster_settings = server_override.is_some()
                || overrides.certificate_authority.is_some()
                || overrides.insecure_skip_tls_verify.is_some();
            if has_cluster_settings {
                ClusterConfig::default()
            } else {
                return Err(err_cold(
                    KubeconfigErrorKind::MissingCluster,
                    "context does not reference a cluster",
                ));
            }
        }
    };

    let user_name = overrides
        .user
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            if context.user.is_empty() {
                None
            } else {
                Some(context.user.clone())
            }
        });
    let mut user = match &user_name {
        Some(name) => match config.users.get(name) {
            Some(user) => user.clone(),
            None if has_auth_override(overrides) => UserConfig::default(),
            None => {
                return Err(err_cold(
                    KubeconfigErrorKind::MissingUser,
                    format!("auth info \"{name}\" does not exist"),
                ));
            }
        },
        None => UserConfig::default(),
    };

    if let Some(server) = server_override {
        cluster.server.clear();
        cluster.server.push_str(server);
    }
    if let Some(flag) = overrides.insecure_skip_tls_verify {
        cluster.insecure_skip_tls_verify = Some(flag);
    }
    if let Some(path) = overrides
        .certificate_authority
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        cluster.certificate_authority = Some(absolutize_override_path(path));
        cluster.certificate_authority_data = None;
    }
    apply_credential_overrides(&mut user, overrides);
    apply_impersonation_overrides(&mut user, overrides);
    let has_uid = user
        .impersonate_uid
        .as_deref()
        .is_some_and(|value| !value.is_empty());
    let has_impersonate = user
        .impersonate
        .as_deref()
        .is_some_and(|value| !value.is_empty());
    if has_uid && !has_impersonate {
        return Err(invalid_structure(
            "requesting uid impersonation without impersonating a user",
        ));
    }

    let server = cluster.server.trim();
    if server.is_empty() {
        return Err(invalid_structure("resolved cluster has no server URL"));
    }

    let namespace = overrides
        .namespace
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| context.namespace.clone())
        .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned());

    let certificate_authority_path = cluster
        .certificate_authority
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let certificate_authority_data = match &cluster.certificate_authority_data {
        Some(data) => Some(data.clone()),
        None => read_secret_file(
            "failed to read certificate authority",
            certificate_authority_path.as_deref(),
        )?,
    };
    // Like upstream, only log in over TLS: a token, password or client certificate must not be
    // readable on the network, and an exec plugin has nothing to run for.
    if !is_transport_tls(server) {
        clear_login(&mut user);
    }
    let client_certificate_path = user
        .client_certificate
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let client_certificate_data = match &user.client_certificate_data {
        Some(data) => Some(data.clone()),
        None => read_secret_file(
            "failed to read client certificate",
            client_certificate_path.as_deref(),
        )?,
    };
    let client_key_path = user
        .client_key
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let client_key_data = match &user.client_key_data {
        Some(data) => Some(data.clone()),
        None => read_secret_file("failed to read client key", client_key_path.as_deref())?,
    };

    let mut token = match &user.token {
        Some(token) if !token.is_empty() => Some(token.clone()),
        _ => read_token_file(user.token_file.as_deref())?,
    };

    let has_static_credentials = token.as_ref().is_some_and(|value| !value.is_empty())
        || user
            .username
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || user
            .password
            .as_ref()
            .is_some_and(|value| !value.is_empty())
        || client_certificate_data.is_some()
        || client_key_data.is_some()
        || client_certificate_path.is_some()
        || client_key_path.is_some();
    if has_static_credentials {
        user.exec = None;
    }
    apply_exec_runtime_overrides(&mut user, overrides);

    let mut exec_credential = None;
    if let Some(exec) = &user.exec {
        if let Some(auth_ref) = auth {
            let credential = auth_ref.credential(exec, Some(&cluster))?;
            exec_credential = Some(credential);
        }
    }

    let mut final_cert_data = client_certificate_data;
    let mut final_key_data = client_key_data;
    if let Some(credential) = &exec_credential {
        if let Some(exec_token) = &credential.token {
            token = Some(exec_token.clone());
        }
        if let Some(data) = &credential.client_certificate_data {
            final_cert_data = Some(data.clone());
        }
        if let Some(data) = &credential.client_key_data {
            final_key_data = Some(data.clone());
        }
    }

    let stdin_unavailable_reason = overrides
        .stdin_unavailable_reason
        .clone()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            user.exec
                .as_ref()
                .and_then(|exec| exec.stdin_unavailable_reason.clone())
        });
    Ok(ResolvedClientConfig {
        server: cluster.server,
        namespace,
        context_name,
        cluster_name,
        user_name,
        certificate_authority_data,
        certificate_authority_path,
        insecure_skip_tls_verify: cluster.insecure_skip_tls_verify.unwrap_or(false),
        tls_server_name: cluster.tls_server_name,
        proxy_url: cluster.proxy_url,
        disable_compression: cluster.disable_compression.unwrap_or(false),
        client_certificate_data: final_cert_data,
        client_certificate_path,
        client_key_data: final_key_data,
        client_key_path,
        token,
        username: user.username,
        password: user.password,
        exec: user.exec,
        exec_credential,
        stdin_unavailable_reason,
        impersonate: user.impersonate,
        impersonate_uid: user.impersonate_uid,
        impersonate_groups: user.impersonate_groups,
        impersonate_user_extra: user.impersonate_user_extra,
    })
}

/// Resolves a kubeconfig context and overrides into a transport-ready client configuration.
///
/// When the server is not reached over TLS, the result carries no credentials and no exec plugin,
/// only impersonation, as in upstream's `DirectClientConfig.ClientConfig`.
///
/// Exec credential plugins are not executed here; use [`resolve_context_with_auth`] for that.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] when the context, cluster, or user is missing, the
/// server is empty, or referenced certificate/token files cannot be read.
pub fn resolve_context(
    config: &KubeConfig,
    overrides: &Overrides,
) -> Result<ResolvedClientConfig, KubeconfigError> {
    resolve_context_inner(config, overrides, None)
}

/// Resolves a kubeconfig context like [`resolve_context`] and executes any configured exec
/// credential plugin using the provided in-memory credential cache.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] for resolution failures or exec plugin failures.
pub fn resolve_context_with_auth(
    config: &KubeConfig,
    overrides: &Overrides,
    auth: &mut ExecAuth,
) -> Result<ResolvedClientConfig, KubeconfigError> {
    resolve_context_inner(config, overrides, Some(auth))
}

/// Loads in-cluster service account configuration from the standard Kubernetes mount path.
///
/// Reads `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, plus
/// `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt,namespace}`.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] when environment variables or files are missing or
/// unreadable.
pub fn in_cluster_config() -> Result<ResolvedClientConfig, KubeconfigError> {
    let host = env::var("KUBERNETES_SERVICE_HOST")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let port = env::var("KUBERNETES_SERVICE_PORT")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let (Some(host), Some(port)) = (host, port) else {
        return Err(err_cold(
            KubeconfigErrorKind::MissingInClusterConfig,
            "KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set",
        ));
    };
    in_cluster_config_from(Path::new(SERVICE_ACCOUNT_DIR), host.trim(), port.trim())
}

/// Loads in-cluster configuration from an explicit service account directory and host/port pair.
///
/// This is the testable core of [`in_cluster_config`].
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] when host/port are empty, files cannot be read, or the
/// token/namespace files are empty.
pub fn in_cluster_config_from(
    service_account_dir: &Path,
    host: &str,
    port: &str,
) -> Result<ResolvedClientConfig, KubeconfigError> {
    if host.is_empty() || port.is_empty() {
        return Err(err_cold(
            KubeconfigErrorKind::MissingInClusterConfig,
            "in-cluster host and port must be non-empty",
        ));
    }
    let token_path = service_account_dir.join("token");
    let token_text = fs::read_to_string(&token_path)
        .map_err(|err| io_error("failed to read service account token", &token_path, &err))?;
    let token = token_text.trim();
    if token.is_empty() {
        return Err(err_cold(
            KubeconfigErrorKind::MissingInClusterConfig,
            "service account token file is empty",
        ));
    }
    let ca_path = service_account_dir.join("ca.crt");
    let ca_bytes = fs::read(&ca_path)
        .map_err(|err| io_error("failed to read service account CA", &ca_path, &err))?;
    let namespace_path = service_account_dir.join("namespace");
    let namespace_text = fs::read_to_string(&namespace_path).map_err(|err| {
        io_error(
            "failed to read service account namespace",
            &namespace_path,
            &err,
        )
    })?;
    let namespace = namespace_text.trim();
    if namespace.is_empty() {
        return Err(err_cold(
            KubeconfigErrorKind::MissingInClusterConfig,
            "service account namespace file is empty",
        ));
    }
    let server = if host.starts_with('[') {
        format!("https://{host}:{port}")
    } else if host.contains(':') {
        format!("https://[{host}]:{port}")
    } else {
        format!("https://{host}:{port}")
    };
    let ca_path_string = ca_path.to_string_lossy().into_owned();
    Ok(ResolvedClientConfig {
        server,
        namespace: namespace.to_owned(),
        context_name: Some("in-cluster".to_owned()),
        cluster_name: Some("in-cluster".to_owned()),
        user_name: Some("in-cluster".to_owned()),
        certificate_authority_data: Some(SecretBytes::new(ca_bytes)),
        certificate_authority_path: Some(ca_path_string),
        insecure_skip_tls_verify: false,
        tls_server_name: None,
        proxy_url: None,
        disable_compression: false,
        client_certificate_data: None,
        client_certificate_path: None,
        client_key_data: None,
        client_key_path: None,
        token: Some(SecretString::new(token)),
        username: None,
        password: None,
        exec: None,
        exec_credential: None,
        stdin_unavailable_reason: None,
        impersonate: None,
        impersonate_uid: None,
        impersonate_groups: Vec::new(),
        impersonate_user_extra: Vec::new(),
    })
}
