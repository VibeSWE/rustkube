//! Exec credential plugin runner with in-memory expiration-aware caching.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ParseLimits, ScratchBuf, encode_json, parse_json};

use crate::base64::{decode_base64, encode_base64};
use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};
use crate::model::{ClusterConfig, ExecConfig};
use crate::rfc3339::parse_rfc3339;
use crate::secret::{SecretBytes, SecretString};

/// Supported v1 exec credential API version.
pub const EXEC_API_VERSION_V1: &str = "client.authentication.k8s.io/v1";
/// Supported v1beta1 exec credential API version.
pub const EXEC_API_VERSION_V1BETA1: &str = "client.authentication.k8s.io/v1beta1";

/// Credentials returned by an exec credential plugin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecCredential {
    /// Bearer token returned in `status.token`.
    pub token: Option<SecretString>,
    /// Base64-decoded client certificate returned in `status.clientCertificateData`.
    pub client_certificate_data: Option<SecretBytes>,
    /// Base64-decoded client key returned in `status.clientKeyData`.
    pub client_key_data: Option<SecretBytes>,
    /// Original RFC 3339 expiration timestamp string, when provided.
    pub expiration_timestamp: Option<String>,
    /// Parsed expiration instant computed from `status.expirationTimestamp`.
    pub expires_at: Option<SystemTime>,
}

#[derive(Clone, Debug)]
struct CachedCredential {
    credential: ExecCredential,
    expires_at: Option<SystemTime>,
}

/// In-memory cache and runner for exec credential plugins.
#[derive(Debug, Default)]
pub struct ExecAuth {
    cache: BTreeMap<u64, CachedCredential>,
}

impl ExecAuth {
    /// Creates an empty exec credential cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cache: BTreeMap::new(),
        }
    }

    /// Removes all cached credentials.
    pub fn clear(&mut self) {
        self.cache.clear();
    }

    /// Returns the number of cached credential entries (including not-yet-pruned expired entries).
    #[must_use]
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Returns `true` when no credentials are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Returns a cached credential for `exec` or runs the plugin and caches the result.
    ///
    /// # Errors
    /// Returns a cold boxed [`KubeconfigError`] when configuration is invalid, the plugin cannot be
    /// started or exits unsuccessfully, or its JSON response is malformed.
    pub fn credential(
        &mut self,
        exec: &ExecConfig,
        cluster: Option<&ClusterConfig>,
    ) -> Result<ExecCredential, KubeconfigError> {
        self.credential_at(exec, cluster, SystemTime::now())
    }

    /// Like [`Self::credential`] but evaluates expiration against an explicit `now` instant.
    ///
    /// # Errors
    /// Returns a cold boxed [`KubeconfigError`] when the plugin execution or validation fails.
    pub fn credential_at(
        &mut self,
        exec: &ExecConfig,
        cluster: Option<&ClusterConfig>,
        now: SystemTime,
    ) -> Result<ExecCredential, KubeconfigError> {
        let key = cache_key(exec, cluster);
        if let Some(cached) = self.cache.get(&key) {
            let expired = cached
                .expires_at
                .is_some_and(|expires_at| now >= expires_at);
            if !expired {
                return Ok(cached.credential.clone());
            }
            self.cache.remove(&key);
        }
        let credential = run_exec_plugin(exec, cluster)?;
        let expires_at = credential.expires_at;
        self.cache.insert(
            key,
            CachedCredential {
                credential: credential.clone(),
                expires_at,
            },
        );
        Ok(credential)
    }
}

fn hash_exec_config(hasher: &mut impl Hasher, exec: &ExecConfig) {
    exec.api_version.hash(hasher);
    exec.command.hash(hasher);
    exec.args.hash(hasher);
    for var in &exec.env {
        var.name.hash(hasher);
        var.value.hash(hasher);
    }
    exec.interactive_mode.hash(hasher);
    exec.provide_cluster_info.hash(hasher);
    exec.stdin_unavailable_reason.hash(hasher);
    exec.plugin_policy.hash(hasher);
    exec.plugin_allowlist.hash(hasher);
}

fn hash_cluster_config(hasher: &mut impl Hasher, cluster: &ClusterConfig) {
    cluster.server.hash(hasher);
    cluster.certificate_authority.hash(hasher);
    match &cluster.certificate_authority_data {
        Some(data) => {
            true.hash(hasher);
            data.expose_secret().hash(hasher);
        }
        None => false.hash(hasher),
    }
    cluster.insecure_skip_tls_verify.hash(hasher);
    cluster.tls_server_name.hash(hasher);
    cluster.proxy_url.hash(hasher);
    cluster.disable_compression.hash(hasher);
}

fn cache_key(exec: &ExecConfig, cluster: Option<&ClusterConfig>) -> u64 {
    let mut hasher = DefaultHasher::new();
    hash_exec_config(&mut hasher, exec);
    match cluster {
        Some(cluster) => {
            true.hash(&mut hasher);
            hash_cluster_config(&mut hasher, cluster);
        }
        None => false.hash(&mut hasher),
    }
    hasher.finish()
}

fn map_doc_error(_err: kctl_dyndoc::Error) -> KubeconfigError {
    err_cold(
        KubeconfigErrorKind::InvalidExecConfig,
        "failed to build KUBERNETES_EXEC_INFO payload",
    )
}

fn build_cluster_info(
    builder: &mut DocBuilder<'_>,
    cluster: &ClusterConfig,
) -> Result<NodeId, KubeconfigError> {
    let mut entries: Vec<(&'static str, NodeId)> = Vec::new();
    if !cluster.server.is_empty() {
        let id = builder.push_str(&cluster.server);
        entries.push(("server", id));
    }
    if let Some(data) = &cluster.certificate_authority_data {
        let encoded = encode_base64(data.expose_secret());
        let id = builder.push_str(&encoded);
        entries.push(("certificate-authority-data", id));
    }
    if cluster.insecure_skip_tls_verify == Some(true) {
        entries.push(("insecure-skip-tls-verify", builder.push_bool(true)));
    }
    if let Some(name) = cluster
        .tls_server_name
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        let id = builder.push_str(name);
        entries.push(("tls-server-name", id));
    }
    if let Some(proxy) = cluster
        .proxy_url
        .as_deref()
        .filter(|proxy| !proxy.is_empty())
    {
        let id = builder.push_str(proxy);
        entries.push(("proxy-url", id));
    }
    if cluster.disable_compression == Some(true) {
        entries.push(("disable-compression", builder.push_bool(true)));
    }
    builder.push_object(&entries).map_err(map_doc_error)
}

fn build_exec_info(
    api_version: &str,
    exec: &ExecConfig,
    cluster: Option<&ClusterConfig>,
    interactive: bool,
) -> Result<String, KubeconfigError> {
    let mut doc = DynDoc::new_null();
    let root = {
        let mut builder = doc.builder();
        let mut spec_entries: Vec<(&'static str, NodeId)> = Vec::new();
        spec_entries.push(("interactive", builder.push_bool(interactive)));
        if exec.provide_cluster_info == Some(true) {
            if let Some(cluster) = cluster {
                let cluster_id = build_cluster_info(&mut builder, cluster)?;
                spec_entries.push(("cluster", cluster_id));
            }
        }
        let spec = builder.push_object(&spec_entries).map_err(map_doc_error)?;
        let api_version_id = builder.push_str(api_version);
        let kind_id = builder.push_str("ExecCredential");
        builder
            .push_object(&[
                ("apiVersion", api_version_id),
                ("kind", kind_id),
                ("spec", spec),
            ])
            .map_err(map_doc_error)?
    };
    doc.root = root;
    let mut out = ScratchBuf::new();
    encode_json(&doc, &mut out).map_err(|_err| {
        err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            "failed to encode KUBERNETES_EXEC_INFO payload",
        )
    })?;
    Ok(out.as_str().to_owned())
}

fn invalid_response(detail: impl Into<String>) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidExecPlugin, detail)
}

fn response_optional_string(
    doc: &DynDoc,
    obj: NodeId,
    key: &str,
    what: &str,
) -> Result<Option<String>, KubeconfigError> {
    let Some(id) = doc.get_field(obj, key) else {
        return Ok(None);
    };
    if doc.is_null(id) {
        return Ok(None);
    }
    let Some(value) = doc.as_str(id) else {
        return Err(invalid_response(format!(
            "exec credential `{what}` field `{key}` must be a string"
        )));
    };
    Ok(Some(value.to_owned()))
}

fn response_optional_secret_data(
    doc: &DynDoc,
    obj: NodeId,
    key: &str,
) -> Result<Option<SecretBytes>, KubeconfigError> {
    let Some(encoded) = response_optional_string(doc, obj, key, "status")? else {
        return Ok(None);
    };
    if encoded.is_empty() {
        return Ok(None);
    }
    // Upstream client-go ExecCredentialStatus.ClientCertificateData /
    // ClientKeyData carry raw PEM-encoded text directly (not base64-wrapped).
    if encoded.trim_start().starts_with("-----BEGIN ") {
        return Ok(Some(SecretBytes::new(encoded.into_bytes())));
    }
    match decode_base64(&encoded) {
        Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
        Err(_err) => Err(invalid_response(format!(
            "exec credential `status.{key}` is not valid PEM or base64"
        ))),
    }
}

fn parse_exec_response(
    stdout: &[u8],
    expected_api_version: &str,
) -> Result<ExecCredential, KubeconfigError> {
    let doc = parse_json(stdout, ParseLimits::default()).map_err(|err| {
        err_cold(
            KubeconfigErrorKind::InvalidExecPlugin,
            format!("json parse error: exec credential plugin returned invalid JSON: {err}"),
        )
    })?;
    let root = doc.root();
    if doc.object(root).is_none() {
        return Err(invalid_response(
            "exec credential plugin output must be a JSON object",
        ));
    }
    if let Some(api_version) = response_optional_string(&doc, root, "apiVersion", "root")? {
        if !api_version.is_empty() && api_version != expected_api_version {
            return Err(invalid_response(
                "exec credential response apiVersion does not match configuration",
            ));
        }
    }
    if let Some(kind) = response_optional_string(&doc, root, "kind", "root")? {
        if !kind.is_empty() && kind != "ExecCredential" {
            return Err(invalid_response(
                "exec credential response kind must be ExecCredential",
            ));
        }
    }
    let Some(status) = doc.get_field(root, "status") else {
        return Err(invalid_response(
            "exec credential response is missing `status`",
        ));
    };
    if doc.object(status).is_none() {
        return Err(invalid_response(
            "exec credential response `status` must be an object",
        ));
    }
    let token = response_optional_string(&doc, status, "token", "status")?
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let client_certificate_data =
        response_optional_secret_data(&doc, status, "clientCertificateData")?;
    let client_key_data = response_optional_secret_data(&doc, status, "clientKeyData")?;
    if client_certificate_data.is_some() != client_key_data.is_some() {
        return Err(invalid_response(
            "exec credential client certificate and key must be provided together",
        ));
    }
    if token.is_none() && client_certificate_data.is_none() {
        return Err(invalid_response(
            "exec credential plugin returned no token or client certificate",
        ));
    }
    let expiration_timestamp =
        response_optional_string(&doc, status, "expirationTimestamp", "status")?
            .filter(|value| !value.is_empty());
    let expires_at = match &expiration_timestamp {
        Some(raw) => Some(parse_rfc3339(raw)?),
        None => None,
    };
    Ok(ExecCredential {
        token,
        client_certificate_data,
        client_key_data,
        expiration_timestamp,
        expires_at,
    })
}

fn resolve_command_path(command: &str) -> Option<PathBuf> {
    let candidate = Path::new(command);
    if command.contains('/') {
        if candidate.is_file() {
            return Some(
                std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf()),
            );
        }
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let path = dir.join(command);
        if path.is_file() {
            return Some(std::fs::canonicalize(&path).unwrap_or(path));
        }
    }
    None
}

fn allowlist_allows(command: &str, entries: &[String]) -> bool {
    if entries.iter().any(|entry| entry == command) {
        return true;
    }
    let Some(resolved) = resolve_command_path(command) else {
        return false;
    };
    entries.iter().any(|entry| {
        Path::new(entry) == resolved.as_path()
            || resolve_command_path(entry).as_deref() == Some(resolved.as_path())
    })
}

fn validate_plugin_policy(exec: &ExecConfig) -> Result<(), KubeconfigError> {
    let policy = exec.plugin_policy.as_deref().unwrap_or("");
    match policy {
        "" | "AllowAll" | "DenyAll" => {
            if !exec.plugin_allowlist.is_empty() {
                return Err(err_cold(
                    KubeconfigErrorKind::InvalidExecConfig,
                    format!(
                        "misconfigured credential plugin allowlist: plugin policy is \"{policy}\" but allowlist is non-nil"
                    ),
                ));
            }
            Ok(())
        }
        "Allowlist" => {
            if exec.plugin_allowlist.is_empty() {
                return Err(err_cold(
                    KubeconfigErrorKind::InvalidExecConfig,
                    "credential plugin policy set to \"Allowlist\", but allowlist is empty; use \"DenyAll\" policy instead",
                ));
            }
            if exec.plugin_allowlist.iter().any(String::is_empty) {
                return Err(err_cold(
                    KubeconfigErrorKind::InvalidExecConfig,
                    "misconfigured credential plugin allowlist: empty allowlist entry",
                ));
            }
            Ok(())
        }
        other => Err(err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            format!("unknown plugin policy: \"{other}\""),
        )),
    }
}

fn check_plugin_allowed(exec: &ExecConfig) -> Result<(), KubeconfigError> {
    validate_plugin_policy(exec)?;
    match exec.plugin_policy.as_deref().unwrap_or("") {
        "" | "AllowAll" => Ok(()),
        "DenyAll" => Err(err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            format!(
                "plugin \"{}\" not allowed: policy set to \"DenyAll\"",
                exec.command
            ),
        )),
        "Allowlist" => {
            if allowlist_allows(&exec.command, &exec.plugin_allowlist) {
                Ok(())
            } else {
                Err(err_cold(
                    KubeconfigErrorKind::InvalidExecConfig,
                    format!(
                        "plugin path \"{}\" is not permitted by the credential plugin allowlist",
                        exec.command
                    ),
                ))
            }
        }
        other => Err(err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            format!("unknown plugin policy: \"{other}\""),
        )),
    }
}

fn plugin_is_interactive(exec: &ExecConfig) -> Result<bool, KubeconfigError> {
    match exec.interactive_mode.as_deref() {
        Some("Never") => Ok(false),
        Some("IfAvailable" | "") | None => {
            let stdin_unavailable = exec
                .stdin_unavailable_reason
                .as_deref()
                .is_some_and(|reason| !reason.is_empty());
            Ok(!stdin_unavailable && std::io::stdin().is_terminal())
        }
        Some("Always") => {
            if let Some(reason) = exec
                .stdin_unavailable_reason
                .as_deref()
                .filter(|reason| !reason.is_empty())
            {
                return Err(err_cold(
                    KubeconfigErrorKind::ExecPluginFailed,
                    format!("standard input is unavailable: {reason}"),
                ));
            }
            if !std::io::stdin().is_terminal() {
                return Err(err_cold(
                    KubeconfigErrorKind::ExecPluginFailed,
                    "standard input is not a terminal",
                ));
            }
            Ok(true)
        }
        Some(other) => Err(err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            format!("unknown interactiveMode: \"{other}\""),
        )),
    }
}

fn run_exec_plugin(
    exec: &ExecConfig,
    cluster: Option<&ClusterConfig>,
) -> Result<ExecCredential, KubeconfigError> {
    let api_version = if exec.api_version.is_empty() {
        EXEC_API_VERSION_V1BETA1
    } else {
        exec.api_version.as_str()
    };
    if api_version != EXEC_API_VERSION_V1 && api_version != EXEC_API_VERSION_V1BETA1 {
        return Err(err_cold(
            KubeconfigErrorKind::UnsupportedExecApiVersion,
            format!("unsupported exec credential API version `{api_version}`"),
        ));
    }
    if exec.command.trim().is_empty() {
        return Err(err_cold(
            KubeconfigErrorKind::InvalidExecConfig,
            "exec credential plugin command is empty",
        ));
    }
    check_plugin_allowed(exec)?;
    let interactive = plugin_is_interactive(exec)?;
    let exec_info = build_exec_info(api_version, exec, cluster, interactive)?;
    let mut command = Command::new(&exec.command);
    command.args(&exec.args);
    for var in &exec.env {
        command.env(&var.name, &var.value);
    }
    command.env("KUBERNETES_EXEC_INFO", &exec_info);
    command.stdin(if interactive {
        Stdio::inherit()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped());
    command.stderr(Stdio::inherit());
    let output = command
        .spawn()
        .and_then(std::process::Child::wait_with_output)
        .map_err(|err| {
            err_cold(
                KubeconfigErrorKind::ExecPluginFailed,
                format!(
                    "failed to start exec credential plugin `{}`: {err}",
                    exec.command
                ),
            )
        })?;
    if !output.status.success() {
        let detail = match output.status.code() {
            Some(code) => format!(
                "exec credential plugin `{}` exited with status {code}",
                exec.command
            ),
            None => format!(
                "exec credential plugin `{}` terminated by signal",
                exec.command
            ),
        };
        return Err(err_cold(KubeconfigErrorKind::ExecPluginFailed, detail));
    }
    parse_exec_response(&output.stdout, api_version)
}
