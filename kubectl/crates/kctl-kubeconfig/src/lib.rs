//! Tier-1 Kubernetes kubeconfig loader, multi-file merger, exec credential plugin runner, and
//! proxy configuration resolver for `kctl`.
//!
//! The crate is strictly safe Rust with zero external dependencies beyond `kctl-dyndoc` and
//! `kctl-yaml`. It implements:
//! * upstream-compatible `KUBECONFIG` multi-file merging (first file wins per key),
//! * relative path resolution against each source kubeconfig file's parent directory,
//! * pure-Rust base64 decoding/encoding and redacting, drop-zeroizing secret wrappers,
//! * exec credential plugins (`client.authentication.k8s.io/v1` and `v1beta1`) with expiration-aware
//!   in-memory caching,
//! * cluster and environment proxy resolution with `NO_PROXY` matching,
//! * `kubectl config` style mutation helpers and canonical YAML serialization with redaction.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod base64;
pub mod error;
pub mod exec_auth;
pub mod loader;
pub mod model;
pub mod mutate;
pub mod proxy;
pub mod rfc3339;
pub mod secret;

pub use base64::{decode_base64, encode_base64};
pub use error::{KubeconfigError, KubeconfigErrorKind};
pub use exec_auth::{EXEC_API_VERSION_V1, EXEC_API_VERSION_V1BETA1, ExecAuth, ExecCredential};
pub use loader::{
    in_cluster_config, in_cluster_config_from, load_default, load_from_paths, load_with_explicit,
    parse_kubeconfig_file, parse_kubeconfig_yaml, resolve_context, resolve_context_with_auth,
};
pub use model::{
    ClusterConfig, ContextConfig, ExecConfig, ExecEnvVar, KubeConfig, Overrides, Preferences,
    ResolvedClientConfig, UserConfig,
};
pub use mutate::{
    REDACTED_VALUE, delete_cluster, delete_context, delete_user, serialize_kubeconfig_yaml,
    serialize_kubeconfig_yaml_full, serialize_kubeconfig_yaml_redacted, set_cluster, set_context,
    set_credentials, use_context,
};
pub use proxy::{ProxyScheme, ProxyUrl, no_proxy_matches, resolve_proxy, resolve_proxy_with_env};
pub use rfc3339::parse_rfc3339;
pub use secret::{SecretBytes, SecretString};
