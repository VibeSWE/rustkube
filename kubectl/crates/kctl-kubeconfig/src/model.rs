//! Kubernetes kubeconfig (`Config`) data model.

use std::collections::BTreeMap;

use crate::secret::{SecretBytes, SecretString};

/// Complete merged kubeconfig document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KubeConfig {
    /// Name of the active context, if any.
    pub current_context: Option<String>,
    /// Named clusters sorted by name.
    pub clusters: BTreeMap<String, ClusterConfig>,
    /// Named contexts sorted by name.
    pub contexts: BTreeMap<String, ContextConfig>,
    /// Named users sorted by name.
    pub users: BTreeMap<String, UserConfig>,
    /// Client preferences.
    pub preferences: Preferences,
}

impl KubeConfig {
    /// Merges `other` into `self` with client-go first-file-wins precedence.
    ///
    /// Existing cluster, context, and user names are kept. The first non-empty `current-context`
    /// wins. Preferences adopt the first non-empty colors setting.
    pub fn merge(&mut self, other: Self) {
        if self.current_context.as_deref().is_none_or(str::is_empty) {
            if let Some(current) = other.current_context.filter(|value| !value.is_empty()) {
                self.current_context = Some(current);
            }
        }
        for (name, cluster) in other.clusters {
            self.clusters.entry(name).or_insert(cluster);
        }
        for (name, context) in other.contexts {
            self.contexts.entry(name).or_insert(context);
        }
        for (name, user) in other.users {
            self.users.entry(name).or_insert(user);
        }
        if self.preferences.colors.is_none() {
            self.preferences.colors = other.preferences.colors;
        }
    }
}

/// Client preferences section of a kubeconfig.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preferences {
    /// Whether colored CLI output is preferred.
    pub colors: Option<bool>,
}

impl Preferences {
    /// Returns `true` when no preference is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.colors.is_none()
    }
}

/// Cluster connection settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterConfig {
    /// Kubernetes API server URL.
    pub server: String,
    /// Path to a certificate authority bundle (resolved relative to its source kubeconfig).
    pub certificate_authority: Option<String>,
    /// Base64-decoded certificate authority bundle.
    pub certificate_authority_data: Option<SecretBytes>,
    /// When `true`, TLS certificate verification is skipped.
    pub insecure_skip_tls_verify: Option<bool>,
    /// Explicit TLS server name used for verification.
    pub tls_server_name: Option<String>,
    /// Explicit HTTP/HTTPS/SOCKS5 proxy URL for this cluster.
    pub proxy_url: Option<String>,
    /// When `true`, disables response compression.
    pub disable_compression: Option<bool>,
}

/// Context selecting a cluster, user, and optional default namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextConfig {
    /// Cluster name referenced by this context.
    pub cluster: String,
    /// User name referenced by this context.
    pub user: String,
    /// Default namespace for requests using this context.
    pub namespace: Option<String>,
}

/// One environment variable passed to an exec credential plugin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecEnvVar {
    /// Environment variable name.
    pub name: String,
    /// Environment variable value (redacted in redacted serialization mode).
    pub value: String,
}

/// Exec credential plugin configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecConfig {
    /// ExecCredential API version (`client.authentication.k8s.io/v1` or `v1beta1`).
    pub api_version: String,
    /// Executable path or name.
    pub command: String,
    /// Arguments passed to the executable.
    pub args: Vec<String>,
    /// Additional environment variables for the plugin process.
    pub env: Vec<ExecEnvVar>,
    /// Interactive mode (`Never`, `IfAvailable`, or `Always`).
    pub interactive_mode: Option<String>,
    /// When `true`, cluster connection details are passed in `KUBERNETES_EXEC_INFO`.
    pub provide_cluster_info: Option<bool>,
    /// Runtime reason stdin is unavailable (for example a `-f -` manifest reader).
    pub stdin_unavailable_reason: Option<String>,
    /// Runtime credential plugin policy (`AllowAll`, `DenyAll`, or `Allowlist`).
    pub plugin_policy: Option<String>,
    /// Runtime credential plugin allowlist entries (command names or paths).
    pub plugin_allowlist: Vec<String>,
}

/// User credentials and impersonation settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserConfig {
    /// Bearer token.
    pub token: Option<SecretString>,
    /// Path to a file containing a bearer token.
    pub token_file: Option<String>,
    /// Path to a client certificate file.
    pub client_certificate: Option<String>,
    /// Base64-decoded client certificate data.
    pub client_certificate_data: Option<SecretBytes>,
    /// Path to a client key file.
    pub client_key: Option<String>,
    /// Base64-decoded client key data.
    pub client_key_data: Option<SecretBytes>,
    /// Basic auth username.
    pub username: Option<String>,
    /// Basic auth password.
    pub password: Option<SecretString>,
    /// Exec credential plugin configuration.
    pub exec: Option<ExecConfig>,
    /// Impersonated user name (`as`).
    pub impersonate: Option<String>,
    /// Impersonated user UID (`as-uid`).
    pub impersonate_uid: Option<String>,
    /// Impersonated group names (`as-groups`).
    pub impersonate_groups: Vec<String>,
    /// Extra impersonation headers (`as-user-extra`), preserving repeated keys.
    pub impersonate_user_extra: Vec<(String, String)>,
}

/// Command-line style overrides applied while resolving a context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    /// Context name override.
    pub context: Option<String>,
    /// Cluster name override.
    pub cluster: Option<String>,
    /// User name override.
    pub user: Option<String>,
    /// Namespace override.
    pub namespace: Option<String>,
    /// API server URL override.
    pub server: Option<String>,
    /// Bearer token override.
    pub token: Option<SecretString>,
    /// TLS verification skip override.
    pub insecure_skip_tls_verify: Option<bool>,
    /// Certificate authority path override.
    pub certificate_authority: Option<String>,
    /// Client certificate path override.
    pub client_certificate: Option<String>,
    /// Client key path override.
    pub client_key: Option<String>,
    /// Basic auth username override.
    pub username: Option<String>,
    /// Basic auth password override.
    pub password: Option<String>,
    /// Impersonated user name override.
    pub impersonate: Option<String>,
    /// Impersonated user UID override.
    pub impersonate_uid: Option<String>,
    /// Impersonated group names override.
    pub impersonate_groups: Vec<String>,
    /// Impersonated user extras override.
    pub impersonate_user_extra: Vec<(String, String)>,
    /// Runtime reason stdin is unavailable when executing an exec credential plugin.
    pub stdin_unavailable_reason: Option<String>,
    /// Runtime credential plugin policy (`AllowAll`, `DenyAll`, or `Allowlist`).
    pub credential_plugin_policy: Option<String>,
    /// Runtime credential plugin allowlist entries.
    pub credential_plugin_allowlist: Vec<String>,
}

/// Fully resolved client connection configuration ready for transport setup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedClientConfig {
    /// Kubernetes API server URL.
    pub server: String,
    /// Default namespace (`default` when unspecified).
    pub namespace: String,
    /// Resolved context name, when selected.
    pub context_name: Option<String>,
    /// Resolved cluster name, when selected.
    pub cluster_name: Option<String>,
    /// Resolved user name, when selected.
    pub user_name: Option<String>,
    /// Certificate authority bundle bytes.
    pub certificate_authority_data: Option<SecretBytes>,
    /// Certificate authority file path, when configured.
    pub certificate_authority_path: Option<String>,
    /// When `true`, TLS certificate verification is skipped.
    pub insecure_skip_tls_verify: bool,
    /// Explicit TLS server name used for verification.
    pub tls_server_name: Option<String>,
    /// Explicit proxy URL for this cluster.
    pub proxy_url: Option<String>,
    /// When `true`, response compression is disabled.
    pub disable_compression: bool,
    /// Client certificate bytes.
    pub client_certificate_data: Option<SecretBytes>,
    /// Client certificate file path, when configured.
    pub client_certificate_path: Option<String>,
    /// Client key bytes.
    pub client_key_data: Option<SecretBytes>,
    /// Client key file path, when configured.
    pub client_key_path: Option<String>,
    /// Bearer token.
    pub token: Option<SecretString>,
    /// Basic auth username.
    pub username: Option<String>,
    /// Basic auth password.
    pub password: Option<SecretString>,
    /// Exec credential plugin configuration, when configured.
    pub exec: Option<ExecConfig>,
    /// Credential fetched from the exec plugin, when resolved via [`crate::resolve_context_with_auth`].
    pub exec_credential: Option<crate::exec_auth::ExecCredential>,
    /// Runtime reason stdin is unavailable when executing an exec credential plugin.
    pub stdin_unavailable_reason: Option<String>,
    /// Impersonated user name.
    pub impersonate: Option<String>,
    /// Impersonated user UID.
    pub impersonate_uid: Option<String>,
    /// Impersonated group names.
    pub impersonate_groups: Vec<String>,
    /// Impersonated user extras.
    pub impersonate_user_extra: Vec<(String, String)>,
}
