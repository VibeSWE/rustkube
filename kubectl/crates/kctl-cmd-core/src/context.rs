//! Global CLI flags and the connected/offline command execution context.

use std::path::PathBuf;
use std::time::Duration;

use kctl_client::{ClientOptions, KubeClient};
use kctl_discovery::{RestMapper, cache_path_for_server, load_or_fetch};
use kctl_kubeconfig::{Overrides, SecretString, load_with_explicit, resolve_context};
use kctl_openapi::SchemaRegistry;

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
    /// When `true`, skip TLS certificate verification.
    pub insecure_skip_tls_verify: bool,
    /// Request timeout in seconds.
    pub request_timeout_secs: Option<u64>,
    /// Discovery cache directory override (defaults to `~/.kube/cache/kctl`).
    pub cache_dir: Option<PathBuf>,
}

/// Execution context holding the connected client, REST mapper, namespace, and schema registry.
#[derive(Debug)]
pub struct CommandContext {
    client: Option<KubeClient>,
    mapper: RestMapper,
    default_namespace: String,
    schema: SchemaRegistry,
}

impl CommandContext {
    /// Builds a context from an explicit client/mapper pair (used by tests and live runners).
    #[must_use]
    pub fn from_client_and_mapper(
        client: impl Into<Option<KubeClient>>,
        mapper: RestMapper,
        default_ns: impl Into<String>,
    ) -> Self {
        Self {
            client: client.into(),
            mapper,
            default_namespace: default_ns.into(),
            schema: SchemaRegistry::builtin(),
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
            namespace: flags.namespace.clone(),
            server: flags.server.clone(),
            token: flags.token.as_deref().map(SecretString::new),
            insecure_skip_tls_verify: flags.insecure_skip_tls_verify.then_some(true),
            ..Overrides::default()
        };
        let resolved = resolve_context(&config, &overrides)?;
        let mut options = ClientOptions::default();
        if let Some(seconds) = flags.request_timeout_secs {
            options.request_timeout = Duration::from_secs(seconds.max(1));
        }
        options.user_agent = format!("kctl/{}", env!("CARGO_PKG_VERSION"));
        let client = KubeClient::from_config(resolved, options)?;
        let cache_dir = flags.cache_dir.clone().or_else(default_cache_dir);
        let cache_path = cache_dir.map(|dir| cache_path_for_server(&dir, client.base_url()));
        let snapshot = load_or_fetch(&client, cache_path.as_deref(), DISCOVERY_TTL_SECS).await?;
        let mapper = RestMapper::from_snapshot(&snapshot);
        let default_namespace = client.default_namespace().to_owned();
        Ok(Self {
            client: Some(client),
            mapper,
            default_namespace,
            schema: SchemaRegistry::builtin(),
        })
    }

    /// Builds an offline context backed by the built-in resource catalog and schema registry.
    #[must_use]
    pub fn offline(default_ns: impl Into<String>) -> Self {
        Self {
            client: None,
            mapper: RestMapper::builtin_offline(),
            default_namespace: default_ns.into(),
            schema: SchemaRegistry::builtin(),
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
        &self.mapper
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

    /// Resolves the effective namespace from an optional explicit override.
    #[must_use]
    pub fn effective_namespace(&self, explicit: Option<&str>) -> String {
        explicit
            .filter(|value| !value.is_empty())
            .map_or_else(|| self.default_namespace.clone(), str::to_owned)
    }
}

fn default_cache_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join(".kube").join("cache").join("kctl"))
}
