//! Global CLI flags and the connected/offline command execution context.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kctl_client::{ClientOptions, KubeClient};
use kctl_discovery::{
    ApiResource, RestMapper, cache_path_for_server, fetch_discovery, fetch_fresh_and_save,
    invalidate_cache, load_or_fetch,
};
use kctl_kubeconfig::{Overrides, SecretString, load_with_explicit, resolve_context};
use kctl_openapi::{GvkRef, SchemaRegistry};

use crate::error::{CmdError, CmdErrorKind, err_cold};

/// Discovery cache freshness TTL in seconds.
const DISCOVERY_TTL_SECS: u64 = 3600;

/// Global flags shared by all client-backed commands.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GlobalFlags {
    /// Explicit kubeconfig path (defaults to `$KUBECONFIG` or `~/.kube/config`).
    pub kubeconfig: Option<PathBuf>,
    /// Context name override.
    pub context: Option<String>,
    /// Namespace override.
    pub namespace: Option<String>,
    /// When `true`, list and operate across all namespaces.
    pub all_namespaces: bool,
    /// API server URL override.
    pub server: Option<String>,
    /// Bearer token override.
    pub token: Option<String>,
    /// Basic auth username override (`--username`).
    pub username: Option<String>,
    /// Basic auth password override (`--password`).
    pub password: Option<String>,
    /// Client certificate path override (`--client-certificate`).
    pub client_certificate: Option<String>,
    /// Client key path override (`--client-key`).
    pub client_key: Option<String>,
    /// Runtime reason stdin is unavailable when executing an exec credential plugin.
    pub stdin_unavailable_reason: Option<String>,
    /// Runtime credential plugin policy (`AllowAll`, `DenyAll`, or `Allowlist`).
    pub credential_plugin_policy: Option<String>,
    /// Runtime credential plugin allowlist entries.
    pub credential_plugin_allowlist: Vec<String>,
    /// When `true`, skip TLS certificate verification.
    pub insecure_skip_tls_verify: bool,
    /// Request timeout in seconds.
    pub request_timeout_secs: Option<u64>,
    /// Discovery cache directory override (defaults to `~/.kube/cache/kctl`).
    pub cache_dir: Option<PathBuf>,
    /// Impersonated group names (`--as-group`, repeatable).
    pub as_groups: Vec<String>,
    /// Impersonated user name (`--as`).
    pub as_user: Option<String>,
    /// Impersonated user UID (`--as-uid`).
    pub as_uid: Option<String>,
    /// Impersonated user extra headers (`--as-user-extra`, repeatable).
    pub as_user_extra: Vec<(String, String)>,
    /// Request logging verbosity (`-v`/`--v`).
    pub verbosity: u8,
    /// Kubeconfig user name override (`--user`).
    pub user: Option<String>,
    /// Kubeconfig cluster name override (`--cluster`).
    pub cluster: Option<String>,
    /// When `true`, disable response compression (`--disable-compression`).
    pub disable_compression: bool,
    /// When `true`, any API warning causes the command to fail (`--warnings-as-errors`).
    pub warnings_as_errors: bool,
}

/// Execution context holding the connected client, REST mapper, namespace, and schema registry.
#[derive(Debug)]
pub struct CommandContext {
    client: Option<KubeClient>,
    initial_mapper: RestMapper,
    refreshed_mapper: OnceLock<RestMapper>,
    refresh_attempted: AtomicBool,
    cache_dir: Option<PathBuf>,
    server_url: Option<String>,
    default_namespace: String,
    schema: SchemaRegistry,
    request_timeout_secs: Option<u64>,
    verbosity: u8,
    warnings_as_errors: bool,
}

impl CommandContext {
    /// Builds a context from an explicit client/mapper pair (used by tests and live runners).
    #[must_use]
    pub fn from_client_and_mapper(
        client: impl Into<Option<KubeClient>>,
        mapper: RestMapper,
        default_ns: impl Into<String>,
    ) -> Self {
        let client = client.into();
        let server_url = client.as_ref().map(|client| client.base_url().to_owned());
        Self {
            client,
            initial_mapper: mapper,
            refreshed_mapper: OnceLock::new(),
            refresh_attempted: AtomicBool::new(false),
            cache_dir: None,
            server_url,
            default_namespace: default_ns.into(),
            schema: SchemaRegistry::builtin(),
            request_timeout_secs: None,
            verbosity: 0,
            warnings_as_errors: false,
        }
    }

    /// Connects using `kctl-kubeconfig`, builds a pooled client, and loads discovery via cache.
    ///
    /// # Errors
    /// Returns a [`CmdError`] when kubeconfig resolution, client construction, discovery, or
    /// cache handling fails.
    pub async fn connect(flags: &GlobalFlags) -> Result<Self, CmdError> {
        let config = load_with_explicit(flags.kubeconfig.as_deref())?;
        let overrides = Overrides {
            context: flags.context.clone(),
            cluster: flags.cluster.clone(),
            user: flags.user.clone(),
            namespace: flags.namespace.clone(),
            server: flags.server.clone(),
            token: flags.token.as_deref().map(SecretString::new),
            username: flags.username.clone(),
            password: flags.password.clone(),
            client_certificate: flags.client_certificate.clone(),
            client_key: flags.client_key.clone(),
            stdin_unavailable_reason: flags.stdin_unavailable_reason.clone(),
            credential_plugin_policy: flags.credential_plugin_policy.clone(),
            credential_plugin_allowlist: flags.credential_plugin_allowlist.clone(),
            insecure_skip_tls_verify: flags.insecure_skip_tls_verify.then_some(true),
            impersonate: flags.as_user.clone(),
            impersonate_uid: flags.as_uid.clone(),
            impersonate_groups: flags.as_groups.clone(),
            impersonate_user_extra: flags.as_user_extra.clone(),
            ..Overrides::default()
        };
        let mut resolved = resolve_context(&config, &overrides)?;
        if flags.disable_compression {
            resolved.disable_compression = true;
        }
        let mut options = ClientOptions::default();
        if let Some(seconds) = flags.request_timeout_secs {
            options.request_timeout = Duration::from_secs(seconds.max(1));
        }
        options.user_agent = format!("kctl/{}", env!("CARGO_PKG_VERSION"));
        let mut client = KubeClient::from_config(resolved, options)?;
        client.set_verbosity(flags.verbosity);
        let cache_dir = flags.cache_dir.clone().or_else(default_cache_dir);
        let cache_path = cache_dir
            .as_ref()
            .map(|dir| cache_path_for_server(dir, client.base_url()));
        let snapshot = load_or_fetch(&client, cache_path.as_deref(), DISCOVERY_TTL_SECS).await?;
        let initial_mapper = RestMapper::from_snapshot(&snapshot);
        let server_url = client.base_url().to_owned();
        let default_namespace = client.default_namespace().to_owned();
        Ok(Self {
            client: Some(client),
            initial_mapper,
            refreshed_mapper: OnceLock::new(),
            refresh_attempted: AtomicBool::new(false),
            cache_dir,
            server_url: Some(server_url),
            default_namespace,
            schema: SchemaRegistry::builtin(),
            request_timeout_secs: flags.request_timeout_secs,
            verbosity: flags.verbosity,
            warnings_as_errors: flags.warnings_as_errors,
        })
    }

    /// Builds an offline context backed by the built-in resource catalog and schema registry.
    #[must_use]
    pub fn offline(default_ns: impl Into<String>) -> Self {
        Self {
            client: None,
            initial_mapper: RestMapper::builtin_offline(),
            refreshed_mapper: OnceLock::new(),
            refresh_attempted: AtomicBool::new(false),
            cache_dir: None,
            server_url: None,
            default_namespace: default_ns.into(),
            schema: SchemaRegistry::builtin(),
            request_timeout_secs: None,
            verbosity: 0,
            warnings_as_errors: false,
        }
    }

    /// Returns the connected client, if this context is online.
    #[must_use]
    pub fn client(&self) -> Option<&KubeClient> {
        self.client.as_ref()
    }

    /// Returns the connected client or a usage error when the context is offline.
    ///
    /// # Errors
    /// Returns [`CmdErrorKind::Unsupported`] when no API server client is configured.
    pub fn require_client(&self) -> Result<&KubeClient, CmdError> {
        self.client.as_ref().ok_or_else(|| {
            err_cold(
                CmdErrorKind::Unsupported,
                "this command requires a live API server connection",
            )
        })
    }

    /// Returns the REST mapper used to resolve resource tokens and GVKs.
    #[must_use]
    pub fn mapper(&self) -> &RestMapper {
        self.refreshed_mapper.get().unwrap_or(&self.initial_mapper)
    }

    /// Resolves a resource token, refreshing discovery once on an unknown-resource miss.
    ///
    /// # Errors
    /// Returns the original discovery error when the token is still unknown after one refresh.
    pub async fn resolve_resource(&self, token: &str) -> Result<ApiResource, CmdError> {
        let miss = match self.mapper().resolve_with_warnings(token) {
            Ok((resource, warnings)) => {
                emit_resolve_warnings(&warnings);
                return Ok(resource);
            }
            Err(error) => error,
        };
        if self.refresh_discovery().await {
            if let Ok((resource, warnings)) = self.mapper().resolve_with_warnings(token) {
                emit_resolve_warnings(&warnings);
                return Ok(resource);
            }
        }
        Err(CmdError::from(miss))
    }

    /// Resolves an exact group/version/kind identity, refreshing discovery once on a miss.
    ///
    /// # Errors
    /// Returns a not-found error when no resource matches the GVK after one refresh.
    pub async fn resolve_gvk(
        &self,
        group: &str,
        version: &str,
        kind: &str,
    ) -> Result<ApiResource, CmdError> {
        if let Some(resource) = self
            .mapper()
            .resolve_gvk(GvkRef::new(group, version, kind))
            .cloned()
        {
            return Ok(resource);
        }
        if self.refresh_discovery().await {
            if let Some(resource) = self
                .mapper()
                .resolve_gvk(GvkRef::new(group, version, kind))
                .cloned()
            {
                return Ok(resource);
            }
        }
        let api_version = if group.is_empty() {
            version.to_owned()
        } else {
            format!("{group}/{version}")
        };
        Err(err_cold(
            CmdErrorKind::NotFound,
            format!("no matches for kind \"{kind}\" in version \"{api_version}\""),
        ))
    }

    /// Fetches fresh discovery once per context and replaces the active mapper on success.
    ///
    /// Returns `true` when the refreshed mapper is available.
    pub async fn refresh_discovery(&self) -> bool {
        let Some(client) = self.client.as_ref() else {
            return false;
        };
        if self.refresh_attempted.swap(true, Ordering::AcqRel) {
            return false;
        }
        let snapshot = match (self.cache_dir.as_deref(), self.server_url.as_deref()) {
            (Some(cache_dir), Some(server_url)) => {
                fetch_fresh_and_save(client, cache_dir, server_url).await
            }
            _ => fetch_discovery(client, None).await,
        };
        match snapshot {
            Ok(snapshot) => {
                drop(
                    self.refreshed_mapper
                        .set(RestMapper::from_snapshot(&snapshot)),
                );
                true
            }
            Err(_error) => false,
        }
    }

    /// Invalidates the on-disk discovery cache for this context's API server.
    pub fn invalidate_discovery_cache(&self) {
        if let (Some(cache_dir), Some(server_url)) =
            (self.cache_dir.as_deref(), self.server_url.as_deref())
        {
            invalidate_cache(cache_dir, server_url);
        }
        if self.refreshed_mapper.get().is_none() {
            self.refresh_attempted.store(false, Ordering::Release);
        }
    }

    /// Returns the default namespace for this context.
    #[must_use]
    pub fn default_namespace(&self) -> &str {
        &self.default_namespace
    }

    /// Returns the built-in OpenAPI schema registry.
    #[must_use]
    pub fn schema(&self) -> &SchemaRegistry {
        &self.schema
    }

    /// Overrides the OpenAPI schema registry used for strategic merge and retainKeys rules.
    #[must_use]
    pub fn with_schema(mut self, schema: SchemaRegistry) -> Self {
        self.schema = schema;
        self
    }

    /// Returns the configured request timeout in seconds, if any.
    #[must_use]
    pub fn request_timeout_secs(&self) -> Option<u64> {
        self.request_timeout_secs
    }

    /// Returns the configured request logging verbosity (`-v`/`--v`).
    #[must_use]
    pub fn verbosity(&self) -> u8 {
        self.verbosity
    }

    /// Returns `true` when API warnings must be treated as command errors.
    #[must_use]
    pub fn warnings_as_errors(&self) -> bool {
        self.warnings_as_errors
    }

    /// Overrides whether API warnings must be treated as command errors.
    #[must_use]
    pub fn with_warnings_as_errors(mut self, enabled: bool) -> Self {
        self.warnings_as_errors = enabled;
        self
    }

    /// Returns a plain warning summary error when `--warnings-as-errors` is enabled and the
    /// client observed at least one HTTP `Warning` header.
    ///
    /// # Errors
    /// Returns a [`CmdErrorKind::Plain`] error formatted as `1 warning received` or
    /// `N warnings received` when warnings are promoted to errors.
    pub fn check_warnings(&self) -> Result<(), CmdError> {
        if !self.warnings_as_errors {
            return Ok(());
        }
        let count = self.client.as_ref().map_or(0, KubeClient::warning_count);
        if count == 0 {
            return Ok(());
        }
        let noun = if count == 1 { "warning" } else { "warnings" };
        Err(err_cold(
            CmdErrorKind::Plain,
            format!("{count} {noun} received"),
        ))
    }

    /// Overrides the request timeout in seconds used by watch streams.
    #[must_use]
    pub fn with_request_timeout_secs(mut self, seconds: Option<u64>) -> Self {
        self.request_timeout_secs = seconds;
        self
    }

    /// Resolves the effective namespace from an optional explicit override.
    #[must_use]
    pub fn effective_namespace(&self, explicit: Option<&str>) -> String {
        explicit
            .filter(|value| !value.is_empty())
            .map_or_else(|| self.default_namespace.clone(), str::to_owned)
    }
}

#[allow(clippy::print_stderr)]
fn emit_resolve_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("Warning: {warning}");
    }
}

fn default_cache_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join(".kube").join("cache").join("kctl"))
}
