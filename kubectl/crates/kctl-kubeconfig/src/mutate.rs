//! `kubectl config` style mutation helpers and canonical YAML serialization.

use std::collections::BTreeMap;

use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ScratchBuf};
use kctl_yaml::encode_yaml;

use crate::base64::encode_base64;
use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};
use crate::model::{ClusterConfig, ContextConfig, ExecConfig, ExecEnvVar, KubeConfig, UserConfig};

/// Placeholder used for redacted secret values in serialized views.
pub const REDACTED_VALUE: &str = "REDACTED";

fn serialization_error(detail: impl Into<String>) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::Serialization, detail)
}

fn map_doc_error(_err: kctl_dyndoc::Error) -> KubeconfigError {
    serialization_error("failed to build kubeconfig document")
}

fn push_optional_string(
    builder: &mut DocBuilder<'_>,
    entries: &mut Vec<(&'static str, NodeId)>,
    key: &'static str,
    value: Option<&str>,
) {
    if let Some(text) = value.filter(|text| !text.is_empty()) {
        entries.push((key, builder.push_str(text)));
    }
}

fn push_optional_flag(
    builder: &mut DocBuilder<'_>,
    entries: &mut Vec<(&'static str, NodeId)>,
    key: &'static str,
    value: Option<bool>,
) {
    if value == Some(true) {
        entries.push((key, builder.push_bool(true)));
    }
}

fn push_string_array(builder: &mut DocBuilder<'_>, values: &[String]) -> NodeId {
    let mut items = Vec::with_capacity(values.len());
    for value in values {
        items.push(builder.push_str(value));
    }
    builder.push_array(&items)
}

fn push_impersonate_user_extra(
    builder: &mut DocBuilder<'_>,
    values: &[(String, String)],
) -> Result<NodeId, KubeconfigError> {
    let mut grouped: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (key, value) in values {
        grouped
            .entry(key.as_str())
            .or_default()
            .push(value.as_str());
    }
    let mut map_entries: Vec<(String, NodeId)> = Vec::with_capacity(grouped.len());
    for (key, items) in grouped {
        let strings: Vec<String> = items.into_iter().map(str::to_owned).collect();
        let array = push_string_array(builder, &strings);
        map_entries.push((key.to_owned(), array));
    }
    let refs: Vec<(&str, NodeId)> = map_entries
        .iter()
        .map(|(key, id)| (key.as_str(), *id))
        .collect();
    builder.push_object(&refs).map_err(map_doc_error)
}

fn build_cluster(
    builder: &mut DocBuilder<'_>,
    cluster: &ClusterConfig,
    redact: bool,
) -> Result<NodeId, KubeconfigError> {
    let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
    if !cluster.server.is_empty() {
        let id = builder.push_str(&cluster.server);
        entries.push(("server", id));
    }
    push_optional_string(
        builder,
        &mut entries,
        "certificate-authority",
        cluster.certificate_authority.as_deref(),
    );
    if let Some(data) = &cluster.certificate_authority_data {
        let encoded = if redact {
            REDACTED_VALUE.to_owned()
        } else {
            encode_base64(data.expose_secret())
        };
        let id = builder.push_str(&encoded);
        entries.push(("certificate-authority-data", id));
    }
    push_optional_flag(
        builder,
        &mut entries,
        "insecure-skip-tls-verify",
        cluster.insecure_skip_tls_verify,
    );
    push_optional_string(
        builder,
        &mut entries,
        "tls-server-name",
        cluster.tls_server_name.as_deref(),
    );
    push_optional_string(
        builder,
        &mut entries,
        "proxy-url",
        cluster.proxy_url.as_deref(),
    );
    push_optional_flag(
        builder,
        &mut entries,
        "disable-compression",
        cluster.disable_compression,
    );
    builder.push_object(&entries).map_err(map_doc_error)
}

fn build_context(
    builder: &mut DocBuilder<'_>,
    context: &ContextConfig,
    _redact: bool,
) -> Result<NodeId, KubeconfigError> {
    let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
    push_optional_string(
        builder,
        &mut entries,
        "cluster",
        Some(context.cluster.as_str()),
    );
    push_optional_string(builder, &mut entries, "user", Some(context.user.as_str()));
    push_optional_string(
        builder,
        &mut entries,
        "namespace",
        context.namespace.as_deref(),
    );
    builder.push_object(&entries).map_err(map_doc_error)
}

fn build_exec_env(
    builder: &mut DocBuilder<'_>,
    var: &ExecEnvVar,
    redact: bool,
) -> Result<NodeId, KubeconfigError> {
    let name = builder.push_str(&var.name);
    let value_text = if redact && !var.value.is_empty() {
        REDACTED_VALUE
    } else {
        var.value.as_str()
    };
    let value = builder.push_str(value_text);
    builder
        .push_object(&[("name", name), ("value", value)])
        .map_err(map_doc_error)
}

fn build_exec(
    builder: &mut DocBuilder<'_>,
    exec: &ExecConfig,
    redact: bool,
) -> Result<NodeId, KubeconfigError> {
    let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
    push_optional_string(
        builder,
        &mut entries,
        "apiVersion",
        Some(exec.api_version.as_str()),
    );
    push_optional_string(
        builder,
        &mut entries,
        "command",
        Some(exec.command.as_str()),
    );
    if !exec.args.is_empty() {
        let args = push_string_array(builder, &exec.args);
        entries.push(("args", args));
    }
    if !exec.env.is_empty() {
        let mut env_items = Vec::with_capacity(exec.env.len());
        for var in &exec.env {
            env_items.push(build_exec_env(builder, var, redact)?);
        }
        let env_array = builder.push_array(&env_items);
        entries.push(("env", env_array));
    }
    push_optional_string(
        builder,
        &mut entries,
        "interactiveMode",
        exec.interactive_mode.as_deref(),
    );
    if let Some(flag) = exec.provide_cluster_info {
        entries.push(("provideClusterInfo", builder.push_bool(flag)));
    }
    builder.push_object(&entries).map_err(map_doc_error)
}

fn build_user(
    builder: &mut DocBuilder<'_>,
    user: &UserConfig,
    redact: bool,
) -> Result<NodeId, KubeconfigError> {
    let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
    if let Some(token) = &user.token {
        let value = if redact {
            REDACTED_VALUE
        } else {
            token.expose_secret()
        };
        let id = builder.push_str(value);
        entries.push(("token", id));
    }
    push_optional_string(
        builder,
        &mut entries,
        "tokenFile",
        user.token_file.as_deref(),
    );
    push_optional_string(
        builder,
        &mut entries,
        "client-certificate",
        user.client_certificate.as_deref(),
    );
    if let Some(data) = &user.client_certificate_data {
        let encoded = if redact {
            REDACTED_VALUE.to_owned()
        } else {
            encode_base64(data.expose_secret())
        };
        let id = builder.push_str(&encoded);
        entries.push(("client-certificate-data", id));
    }
    push_optional_string(
        builder,
        &mut entries,
        "client-key",
        user.client_key.as_deref(),
    );
    if let Some(data) = &user.client_key_data {
        let encoded = if redact {
            REDACTED_VALUE.to_owned()
        } else {
            encode_base64(data.expose_secret())
        };
        let id = builder.push_str(&encoded);
        entries.push(("client-key-data", id));
    }
    push_optional_string(builder, &mut entries, "username", user.username.as_deref());
    if let Some(password) = &user.password {
        let value = if redact {
            REDACTED_VALUE
        } else {
            password.expose_secret()
        };
        let id = builder.push_str(value);
        entries.push(("password", id));
    }
    if let Some(exec) = &user.exec {
        let id = build_exec(builder, exec, redact)?;
        entries.push(("exec", id));
    }
    push_optional_string(builder, &mut entries, "as", user.impersonate.as_deref());
    push_optional_string(
        builder,
        &mut entries,
        "as-uid",
        user.impersonate_uid.as_deref(),
    );
    if !user.impersonate_groups.is_empty() {
        let groups = push_string_array(builder, &user.impersonate_groups);
        entries.push(("as-groups", groups));
    }
    if !user.impersonate_user_extra.is_empty() {
        let extra = push_impersonate_user_extra(builder, &user.impersonate_user_extra)?;
        entries.push(("as-user-extra", extra));
    }
    builder.push_object(&entries).map_err(map_doc_error)
}

fn build_named_entries<T>(
    builder: &mut DocBuilder<'_>,
    entries: &std::collections::BTreeMap<String, T>,
    field: &'static str,
    redact: bool,
    build: impl Fn(&mut DocBuilder<'_>, &T, bool) -> Result<NodeId, KubeconfigError>,
) -> Result<NodeId, KubeconfigError> {
    let mut items = Vec::with_capacity(entries.len());
    for (name, value) in entries {
        let name_id = builder.push_str(name);
        let nested = build(builder, value, redact)?;
        let item = builder
            .push_object(&[("name", name_id), (field, nested)])
            .map_err(map_doc_error)?;
        items.push(item);
    }
    Ok(builder.push_array(&items))
}

impl KubeConfig {
    /// Builds a canonical `DynDoc` for this kubeconfig.
    ///
    /// When `redact` is `true`, tokens, passwords, `*-data` bundles, and exec environment values
    /// are replaced with [`REDACTED_VALUE`].
    ///
    /// # Errors
    /// Returns [`KubeconfigErrorKind::Serialization`] if the document arena cannot be built.
    pub fn to_dyn_doc(&self, redact: bool) -> Result<DynDoc, KubeconfigError> {
        let mut doc = DynDoc::new_null();
        let root = {
            let mut builder = doc.builder();
            let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
            entries.push(("kind", builder.push_str("Config")));
            entries.push(("apiVersion", builder.push_str("v1")));
            push_optional_string(
                &mut builder,
                &mut entries,
                "current-context",
                self.current_context.as_deref(),
            );
            if !self.preferences.is_empty() {
                let mut prefs: Vec<(&'static str, NodeId)> = Vec::new();
                if let Some(colors) = self.preferences.colors {
                    prefs.push(("colors", builder.push_bool(colors)));
                }
                let prefs_id = builder.push_object(&prefs).map_err(map_doc_error)?;
                entries.push(("preferences", prefs_id));
            }
            let clusters = build_named_entries(
                &mut builder,
                &self.clusters,
                "cluster",
                redact,
                build_cluster,
            )?;
            entries.push(("clusters", clusters));
            let contexts = build_named_entries(
                &mut builder,
                &self.contexts,
                "context",
                redact,
                build_context,
            )?;
            entries.push(("contexts", contexts));
            let users = build_named_entries(&mut builder, &self.users, "user", redact, build_user)?;
            entries.push(("users", users));
            builder.push_object(&entries).map_err(map_doc_error)?
        };
        doc.root = root;
        Ok(doc)
    }
}

/// Sets the current context after verifying that `name` exists.
///
/// # Errors
/// Returns [`KubeconfigErrorKind::MissingContext`] when `name` is not present.
pub fn use_context(config: &mut KubeConfig, name: &str) -> Result<(), KubeconfigError> {
    if !config.contexts.contains_key(name) {
        return Err(err_cold(
            KubeconfigErrorKind::MissingContext,
            format!("context `{name}` does not exist"),
        ));
    }
    config.current_context = Some(name.to_owned());
    Ok(())
}

/// Inserts or replaces a named context.
pub fn set_context(config: &mut KubeConfig, name: &str, context: ContextConfig) {
    config.contexts.insert(name.to_owned(), context);
}

/// Inserts or replaces a named cluster.
pub fn set_cluster(config: &mut KubeConfig, name: &str, cluster: ClusterConfig) {
    config.clusters.insert(name.to_owned(), cluster);
}

/// Inserts or replaces a named user's credentials.
#[allow(clippy::large_types_passed_by_value)]
pub fn set_credentials(config: &mut KubeConfig, name: &str, credentials: UserConfig) {
    config.users.insert(name.to_owned(), credentials);
}

/// Deletes a named context, clearing `current-context` if it referenced that context.
///
/// # Errors
/// Returns [`KubeconfigErrorKind::MissingContext`] when `name` is not present.
pub fn delete_context(
    config: &mut KubeConfig,
    name: &str,
) -> Result<ContextConfig, KubeconfigError> {
    let Some(removed) = config.contexts.remove(name) else {
        return Err(err_cold(
            KubeconfigErrorKind::MissingContext,
            format!("context `{name}` does not exist"),
        ));
    };
    if config.current_context.as_deref() == Some(name) {
        config.current_context = None;
    }
    Ok(removed)
}

/// Deletes a named cluster, if present.
pub fn delete_cluster(config: &mut KubeConfig, name: &str) -> Option<ClusterConfig> {
    config.clusters.remove(name)
}

/// Deletes a named user, if present.
pub fn delete_user(config: &mut KubeConfig, name: &str) -> Option<UserConfig> {
    config.users.remove(name)
}

/// Serializes a kubeconfig to canonical Kubernetes YAML.
///
/// When `redact` is `true`, secret values are replaced with [`REDACTED_VALUE`].
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] if document building or YAML encoding fails.
pub fn serialize_kubeconfig_yaml(
    config: &KubeConfig,
    redact: bool,
) -> Result<String, KubeconfigError> {
    let doc = config.to_dyn_doc(redact)?;
    let mut out = ScratchBuf::new();
    encode_yaml(&doc, &mut out)
        .map_err(|err| serialization_error(format!("failed to encode kubeconfig YAML: {err}")))?;
    Ok(out.as_str().to_owned())
}

/// Serializes a kubeconfig to canonical YAML with all secret values redacted.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] if document building or YAML encoding fails.
pub fn serialize_kubeconfig_yaml_redacted(config: &KubeConfig) -> Result<String, KubeconfigError> {
    serialize_kubeconfig_yaml(config, true)
}

/// Serializes a kubeconfig to canonical YAML including secret values.
///
/// # Errors
/// Returns a cold boxed [`KubeconfigError`] if document building or YAML encoding fails.
pub fn serialize_kubeconfig_yaml_full(config: &KubeConfig) -> Result<String, KubeconfigError> {
    serialize_kubeconfig_yaml(config, false)
}
