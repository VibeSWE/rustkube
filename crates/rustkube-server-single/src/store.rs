//! Unified control-plane storage abstraction ([`ControlPlaneStore`], [`ServerStore`])
//! and `rk-crypto-kms` Secrets encryption-at-rest configuration ([`KmsConfig`]).
//!
//! Bridges single-node [`RaftStore`] and 3-voter HA [`HaRaftStore`] — both
//! optionally wrapped in [`rk_crypto_kms::EncryptedKvStore`] — into the exact
//! same [`rk_apiserver::ApiPipeline`], RBAC syncer, NodeGraph feeder, and
//! bootstrap machinery without duplicating control-plane logic.

use core::future::Future;
use core::task::{Context, Poll};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_client_api::RkClient;
pub use rk_crypto_kms::EncryptionConfig;
#[cfg(unix)]
use rk_crypto_kms::KmsV2UnixSocketProvider;
use rk_crypto_kms::{
    AeadAlgorithm, DEFAULT_KMS_TIMEOUT, EncryptedKvStore, EncryptedWatch, KEY_LEN,
    KmsEnvelopeOptions, KmsProvider, LocalKms, SecretKey, Transformer, TransformerChain,
};
use rk_mvcc_cacher::{
    IndexSpec, LabelExtractor, LabelSelector, MvccStats, MvccWatch, SecondaryIndexConfig, Selected,
    Snapshot,
};
use rk_raft_store::ha::HaRaftStore;
use rk_raft_store::{RaftStore, WatchProbe};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListBound, ListPage, ListPageOpts,
    Revision, StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent, check_batch_object_size,
    check_txn_object_size,
};
use zeroize::Zeroizing;

use crate::audit::AuditingLoopback;
use crate::error::{ServerError, err_config, err_storage};
use crate::kubelet_env::NodeClient;

/// Default KMS provider name for `--kms-key-file` (`k8s:enc:kms:v2:local-kms:`).
pub const DEFAULT_LOCAL_KMS_PROVIDER: &str = "local-kms";
/// Default KEK key id for `--kms-key-file`.
pub const DEFAULT_LOCAL_KMS_KEY_ID: &str = "key-1";
/// Default KMS provider name for `--kms-socket` (`k8s:enc:kms:v2:kmsv2:`).
pub const DEFAULT_SOCKET_KMS_PROVIDER: &str = "kmsv2";
/// Maximum allowed key file size (generous for whitespace + 64 hex chars).
const MAX_KEY_FILE_BYTES: u64 = 4096;
/// Maximum allowed JSON KMS config file size.
const MAX_KMS_CONFIG_BYTES: u64 = 64 * 1024;

/// Secrets encryption-at-rest configuration (`rk-crypto-kms`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KmsConfig {
    /// Local 256-bit static KEK loaded from a `0600` regular (non-symlink) file
    /// (raw 32 bytes or 64 hex characters), backing an in-process KMS v2 envelope
    /// provider (`LocalKms` + `KmsEnvelopeTransformer`, upstream
    /// `k8s:enc:kms:v2:<provider>:` format).
    KeyFile {
        /// Path to the `0600` KEK file (shared across all HA voters).
        path: PathBuf,
        /// Provider name in the `k8s:enc:kms:v2:<provider>:` envelope prefix.
        provider_name: String,
        /// KEK `key_id` reported by `LocalKms::status`.
        key_id: String,
        /// Decrypt-only previous KEKs `(key_id, 0600 key file)` kept in the
        /// keyring during a KEK rotation (`--kms-config` `previousKeys`):
        /// Secrets and the cluster canary sealed under them stay readable
        /// while new writes use `key_id`.
        previous_keys: Vec<(String, PathBuf)>,
    },
    /// External upstream Kubernetes KMS v2 gRPC plugin over a Unix domain socket.
    #[cfg(unix)]
    UnixSocket {
        /// Path to the KMS v2 Unix socket (e.g. `/run/rustkube/kms.sock`).
        socket: PathBuf,
        /// Provider name in the `k8s:enc:kms:v2:<provider>:` envelope prefix.
        provider_name: String,
        /// Per-RPC deadline (default [`DEFAULT_KMS_TIMEOUT`]).
        timeout: Duration,
    },
    /// Upstream `apiserver.config.k8s.io/v1` `EncryptionConfiguration` YAML/JSON
    /// file (`--encryption-provider-config`) supporting multi-resource rules
    /// (`secrets`, `configmaps`, `<resource>.<group>`) and provider chains
    /// (`kms` v2, `aesgcm`, `aescbc`, `secretbox`, `identity`).
    EncryptionProviderConfig {
        /// Path to the `EncryptionConfiguration` file.
        path: PathBuf,
    },
}

impl KmsConfig {
    /// Local static-KEK file configuration with defaults (`local-kms` / `key-1`).
    #[must_use]
    pub fn key_file(path: impl Into<PathBuf>) -> Self {
        Self::KeyFile {
            path: path.into(),
            provider_name: DEFAULT_LOCAL_KMS_PROVIDER.to_owned(),
            key_id: DEFAULT_LOCAL_KMS_KEY_ID.to_owned(),
            previous_keys: Vec::new(),
        }
    }

    /// Upstream KMS v2 Unix-socket plugin configuration with defaults.
    #[cfg(unix)]
    #[must_use]
    pub fn unix_socket(socket: impl Into<PathBuf>) -> Self {
        Self::UnixSocket {
            socket: socket.into(),
            provider_name: DEFAULT_SOCKET_KMS_PROVIDER.to_owned(),
            timeout: DEFAULT_KMS_TIMEOUT,
        }
    }

    /// Validates configuration fields (non-empty paths, valid provider names, timeout).
    ///
    /// # Errors
    /// [`crate::ErrorKind::Config`] on invalid settings.
    pub fn validate(&self) -> Result<(), ServerError> {
        match self {
            Self::KeyFile {
                path,
                provider_name,
                key_id,
                previous_keys,
            } => {
                if path.as_os_str().is_empty() {
                    return Err(err_config("--kms-key-file path must not be empty"));
                }
                validate_provider_name(provider_name)?;
                if key_id.is_empty() || key_id.len() > 1024 {
                    return Err(err_config("--kms-key-id must be 1..=1024 bytes"));
                }
                let mut ids = vec![key_id.as_str()];
                for (id, file) in previous_keys {
                    if id.is_empty() || id.len() > 1024 || file.as_os_str().is_empty() {
                        return Err(err_config(
                            "--kms-config previousKeys entries need a 1..=1024 byte keyId and a keyFile",
                        ));
                    }
                    if ids.contains(&id.as_str()) {
                        return Err(err_config(format!(
                            "--kms-config key id {id:?} appears more than once"
                        )));
                    }
                    ids.push(id.as_str());
                }
            }
            #[cfg(unix)]
            Self::UnixSocket {
                socket,
                provider_name,
                timeout,
            } => {
                if socket.as_os_str().is_empty() {
                    return Err(err_config("--kms-socket path must not be empty"));
                }
                validate_provider_name(provider_name)?;
                if *timeout < Duration::from_millis(100) || *timeout > Duration::from_secs(60) {
                    return Err(err_config("KMS timeout must be within 100ms..=60s"));
                }
            }
            Self::EncryptionProviderConfig { path } => {
                if path.as_os_str().is_empty() {
                    return Err(err_config(
                        "--encryption-provider-config path must not be empty",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_provider_name(name: &str) -> Result<(), ServerError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(err_config(format!(
            "invalid KMS provider name {name:?}: must be 1..=128 ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

/// Parses a JSON `--kms-config <PATH>` file into a [`KmsConfig`].
///
/// Supported JSON shapes:
/// - `{"provider": "local", "keyFile": "/path/to/kms.key", "name": "local-kms", "keyId": "key-1"}`
///   (optionally `"previousKeys": [{"keyFile": "old.key", "keyId": "key-0"}]`:
///   decrypt-only KEKs kept in the keyring while rotating to `keyId`)
/// - `{"provider": "kmsv2", "endpoint": "unix:///run/kms.sock", "name": "kmsv2", "timeoutSecs": 3}`
///
/// # Errors
/// [`crate::ErrorKind::Config`] if the file is unreadable, symlinked, too large,
/// or malformed.
pub fn parse_kms_config_file(path: &Path) -> Result<KmsConfig, ServerError> {
    let raw = read_regular_file(path, MAX_KMS_CONFIG_BYTES, false, "--kms-config")?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| err_config(format!("parse --kms-config {}: {e}", path.display())))?;
    let obj = val
        .as_object()
        .ok_or_else(|| err_config("--kms-config must be a JSON object"))?;
    let provider = obj
        .get("provider")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local");
    match provider {
        "local" | "keyfile" | "local-kms" => {
            let key_file = obj
                .get("keyFile")
                .or_else(|| obj.get("key_file"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    err_config("--kms-config provider=local requires `keyFile` string")
                })?;
            let provider_name = obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(DEFAULT_LOCAL_KMS_PROVIDER)
                .to_owned();
            let key_id = obj
                .get("keyId")
                .or_else(|| obj.get("key_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(DEFAULT_LOCAL_KMS_KEY_ID)
                .to_owned();
            let key_path = resolve_relative_to(path, Path::new(key_file));
            let mut previous_keys = Vec::new();
            if let Some(prev) = obj.get("previousKeys").or_else(|| obj.get("previous_keys")) {
                let prev = prev
                    .as_array()
                    .ok_or_else(|| err_config("--kms-config `previousKeys` must be an array"))?;
                for entry in prev {
                    let field = |k: &str, alt: &str| {
                        entry
                            .get(k)
                            .or_else(|| entry.get(alt))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    };
                    let (Some(id), Some(file)) =
                        (field("keyId", "key_id"), field("keyFile", "key_file"))
                    else {
                        return Err(err_config(
                            "--kms-config `previousKeys` entries require `keyId` and `keyFile` strings",
                        ));
                    };
                    previous_keys.push((id, resolve_relative_to(path, Path::new(&file))));
                }
            }
            let cfg = KmsConfig::KeyFile {
                path: key_path,
                provider_name,
                key_id,
                previous_keys,
            };
            cfg.validate()?;
            Ok(cfg)
        }
        #[cfg(unix)]
        "kmsv2" | "unix" | "socket" => {
            let ep = obj
                .get("endpoint")
                .or_else(|| obj.get("socket"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    err_config("--kms-config provider=kmsv2 requires `endpoint` or `socket`")
                })?;
            let sock = ep.strip_prefix("unix://").unwrap_or(ep);
            let provider_name = obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(DEFAULT_SOCKET_KMS_PROVIDER)
                .to_owned();
            let timeout = match obj.get("timeoutSecs").or_else(|| obj.get("timeout_secs")) {
                Some(v) => {
                    let secs = v.as_u64().ok_or_else(|| {
                        err_config("--kms-config `timeoutSecs` must be an integer")
                    })?;
                    Duration::from_secs(secs)
                }
                None => DEFAULT_KMS_TIMEOUT,
            };
            let cfg = KmsConfig::UnixSocket {
                socket: PathBuf::from(sock),
                provider_name,
                timeout,
            };
            cfg.validate()?;
            Ok(cfg)
        }
        other => Err(err_config(format!(
            "--kms-config unknown provider {other:?} (expected \"local\" or \"kmsv2\")"
        ))),
    }
}

fn resolve_relative_to(config_file: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else if let Some(parent) = config_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        parent.join(target)
    } else {
        target.to_path_buf()
    }
}

/// Reads a regular, non-symlink file up to `max_bytes`, optionally requiring
/// `0600` (no group/other access) on Unix.
fn read_regular_file(
    path: &Path,
    max_bytes: u64,
    require_private: bool,
    flag: &str,
) -> Result<Zeroizing<Vec<u8>>, ServerError> {
    let shown = path.display();
    #[cfg(unix)]
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|e| err_config(format!("{flag} {shown}: {e}")))?;
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|e| err_config(format!("{flag} {shown}: {e}")))?;

    let meta = file
        .metadata()
        .map_err(|e| err_config(format!("{flag} {shown}: {e}")))?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Err(err_config(format!(
            "{flag} {shown} must be a regular file of at most {max_bytes} bytes"
        )));
    }
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(err_config(format!(
                "{flag} {shown} must not be accessible by group/other (chmod 600)"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private;

    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(max_bytes)
        .read_to_end(&mut buf)
        .map_err(|e| err_config(format!("{flag} {shown}: {e}")))?;
    Ok(buf)
}

/// Decodes a 256-bit [`SecretKey`] from either exactly 32 raw bytes or 64
/// ASCII hex characters (with optional leading/trailing whitespace).
fn decode_secret_key(raw: &[u8]) -> Result<SecretKey, ServerError> {
    if raw.len() == KEY_LEN {
        return SecretKey::from_slice(raw)
            .map_err(|e| err_config(format!("invalid KMS key material: {e}")));
    }
    if let Ok(text) = core::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() == KEY_LEN * 2 {
            let mut decoded = Zeroizing::new([0u8; KEY_LEN]);
            for (slot, pair) in decoded.iter_mut().zip(trimmed.as_bytes().chunks_exact(2)) {
                let (Some(&hi), Some(&lo)) = (pair.first(), pair.get(1)) else {
                    break;
                };
                let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) else {
                    return Err(err_config(
                        "KMS key file contains non-hex characters (expected 32 raw bytes or 64 hex chars)",
                    ));
                };
                *slot = (h << 4) | l;
            }
            return SecretKey::from_slice(&*decoded)
                .map_err(|e| err_config(format!("invalid KMS key material: {e}")));
        }
    }
    Err(err_config(
        "KMS key file must contain exactly 32 raw bytes or 64 hex characters",
    ))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Builds and **self-tests** an [`EncryptionConfig`] for `/registry/secrets/`
/// from [`KmsConfig`]. Fails closed if the key file is invalid/insecure or the
/// KMS provider fails its cold `Status`/`Encrypt`/`Decrypt` self-test.
///
/// # Errors
/// [`ServerError`] on invalid key material, insecure permissions, or failed
/// KMS self-test.
pub fn build_encryption_config(kms: &KmsConfig) -> Result<EncryptionConfig, ServerError> {
    kms.validate()?;
    if let KmsConfig::EncryptionProviderConfig { path } = kms {
        return build_encryption_config_from_provider_file(path);
    }
    let (provider_name, provider, opts): (&str, Arc<dyn KmsProvider>, KmsEnvelopeOptions) =
        match kms {
            KmsConfig::EncryptionProviderConfig { .. } => {
                return Err(err_config("unreachable EncryptionProviderConfig arm"));
            }
            KmsConfig::KeyFile {
                path,
                provider_name,
                key_id,
                previous_keys,
            } => {
                let raw = read_regular_file(path, MAX_KEY_FILE_BYTES, true, "--kms-key-file")?;
                let key = decode_secret_key(&raw)?;
                let local = LocalKms::new(key_id.clone(), key, AeadAlgorithm::Aes256Gcm)
                    .map_err(|e| err_storage(format!("init LocalKms: {e}")))?;
                for (id, file) in previous_keys {
                    let raw = read_regular_file(file, MAX_KEY_FILE_BYTES, true, "previousKeys")?;
                    local
                        .add_key(id.clone(), decode_secret_key(&raw)?)
                        .map_err(|e| err_config(format!("add previous KMS key {id:?}: {e}")))?;
                }
                (
                    provider_name.as_str(),
                    Arc::new(local),
                    KmsEnvelopeOptions::default(),
                )
            }
            #[cfg(unix)]
            KmsConfig::UnixSocket {
                socket,
                provider_name,
                timeout,
            } => {
                let client = KmsV2UnixSocketProvider::unix(socket, *timeout);
                let opts = KmsEnvelopeOptions {
                    kms_wait_timeout: *timeout,
                    ..KmsEnvelopeOptions::default()
                };
                (provider_name.as_str(), Arc::new(client), opts)
            }
        };
    let transformer = Transformer::kms(provider_name, provider, opts)
        .map_err(|e| err_storage(format!("init KMS envelope transformer: {e}")))?;
    let chain = TransformerChain::new(vec![transformer])
        .map_err(|e| err_storage(format!("init KMS transformer chain: {e}")))?;
    let enc = EncryptionConfig::secrets(chain);
    enc.self_test()
        .map_err(|e| err_storage(format!("KMS startup self-test failed: {e}")))?;
    Ok(enc)
}

/// Parses an upstream `apiserver.config.k8s.io/v1` `EncryptionConfiguration`
/// YAML/JSON file into a validated, self-tested [`EncryptionConfig`].
///
/// Supports `resources` entries (e.g. `"secrets"`, `"configmaps"`,
/// `"deployments.apps"`) and `providers` (`kms` v2, `aesgcm`, `aescbc`,
/// `secretbox`, `identity`).
///
/// # Errors
/// [`ServerError`] on malformed config, invalid keys, or failed self-test.
pub fn build_encryption_config_from_provider_file(
    path: &Path,
) -> Result<EncryptionConfig, ServerError> {
    let raw_bytes = read_regular_file(path, 256 * 1024, false, "--encryption-provider-config")?;
    let raw = core::str::from_utf8(&raw_bytes)
        .map_err(|e| err_config(format!("--encryption-provider-config not UTF-8: {e}")))?;
    let val = crate::audit_policy::parse_yaml_or_json(raw)?;
    let obj = val
        .as_object()
        .ok_or_else(|| err_config("--encryption-provider-config must be a YAML/JSON object"))?;
    if let Some(kind) = obj.get("kind").and_then(serde_json::Value::as_str) {
        if kind != "EncryptionConfiguration" {
            return Err(err_config(format!(
                "unexpected --encryption-provider-config kind {kind:?}"
            )));
        }
    }
    let res_arr = obj
        .get("resources")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| err_config("--encryption-provider-config missing `resources` list"))?;
    let mut rules = Vec::new();
    for item in res_arr {
        let ro = item.as_object().ok_or_else(|| {
            err_config("--encryption-provider-config resources[] entry must be an object")
        })?;
        let res_names = ro
            .get("resources")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                err_config("EncryptionConfiguration resource entry missing `resources`")
            })?;
        let providers = ro
            .get("providers")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                err_config("EncryptionConfiguration resource entry missing `providers`")
            })?;
        for rname in res_names {
            let Some(name) = rname.as_str() else {
                continue;
            };
            let prefix = resource_name_to_storage_prefix(name)?;
            let chain = build_provider_chain(providers)?;
            let rule = rk_crypto_kms::ResourceRule::new(prefix, chain)
                .map_err(|e| err_config(format!("invalid encryption rule for {name:?}: {e}")))?;
            rules.push(rule);
        }
    }
    let mut enc = EncryptionConfig::new(rules)
        .map_err(|e| err_config(format!("invalid EncryptionConfiguration: {e}")))?;
    for rule_prefix in enc
        .rules()
        .iter()
        .map(|r| r.prefix().to_vec())
        .collect::<Vec<_>>()
    {
        enc = enc
            .with_ttl_guard_prefix(rule_prefix)
            .map_err(|e| err_config(format!("encryption TTL guard: {e}")))?;
    }
    enc.self_test()
        .map_err(|e| err_storage(format!("EncryptionConfiguration self-test failed: {e}")))?;
    Ok(enc)
}

fn resource_name_to_storage_prefix(name: &str) -> Result<String, ServerError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(err_config(
            "EncryptionConfiguration resource name must not be empty",
        ));
    }
    if let Some((res, group)) = trimmed.split_once('.') {
        if res.is_empty() || group.is_empty() {
            return Err(err_config(format!(
                "invalid EncryptionConfiguration resource {name:?}"
            )));
        }
        Ok(format!("/registry/{group}/{res}/"))
    } else {
        Ok(format!("/registry/{trimmed}/"))
    }
}

fn build_provider_chain(providers: &[serde_json::Value]) -> Result<TransformerChain, ServerError> {
    let mut transformers = Vec::new();
    for p in providers {
        let po = p
            .as_object()
            .ok_or_else(|| err_config("EncryptionConfiguration provider must be an object"))?;
        if po.contains_key("identity") {
            transformers.push(Transformer::identity());
            continue;
        }
        for (kind, alg) in [
            ("aesgcm", AeadAlgorithm::Aes256Gcm),
            ("aescbc", AeadAlgorithm::Aes256Gcm),
            ("secretbox", AeadAlgorithm::ChaCha20Poly1305),
        ] {
            if let Some(cfg) = po.get(kind).and_then(serde_json::Value::as_object) {
                let keys = cfg
                    .get("keys")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| err_config(format!("{kind} provider missing `keys` array")))?;
                for k in keys {
                    let ko = k
                        .as_object()
                        .ok_or_else(|| err_config(format!("{kind} key entry must be an object")))?;
                    let key_name = ko
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| err_config(format!("{kind} key missing `name`")))?;
                    let secret_b64 = ko
                        .get("secret")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| err_config(format!("{kind} key missing `secret`")))?;
                    let raw_key = crate::webhook_auth::decode_base64_standard(secret_b64)?;
                    let key = derive_32_byte_key(&raw_key)?;
                    let t = Transformer::aead(key_name, alg, key)
                        .map_err(|e| err_config(format!("init {kind} key {key_name:?}: {e}")))?;
                    transformers.push(t);
                }
            }
        }
        if let Some(kms) = po.get("kms").and_then(serde_json::Value::as_object) {
            #[cfg(unix)]
            {
                let name = kms
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| err_config("kms provider missing `name`"))?;
                let endpoint = kms
                    .get("endpoint")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| err_config("kms provider missing `endpoint`"))?;
                let sock = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
                let timeout = kms
                    .get("timeout")
                    .and_then(serde_json::Value::as_str)
                    .map_or(
                        Ok(DEFAULT_KMS_TIMEOUT),
                        crate::webhook_auth::parse_go_duration,
                    )?;
                let client = KmsV2UnixSocketProvider::unix(Path::new(sock), timeout);
                let opts = KmsEnvelopeOptions {
                    kms_wait_timeout: timeout,
                    ..KmsEnvelopeOptions::default()
                };
                let t = Transformer::kms(name, Arc::new(client), opts)
                    .map_err(|e| err_storage(format!("init kms provider {name:?}: {e}")))?;
                transformers.push(t);
            }
            #[cfg(not(unix))]
            {
                let _ = kms;
                return Err(err_config("kms Unix socket provider requires Unix"));
            }
        }
    }
    TransformerChain::new(transformers)
        .map_err(|e| err_config(format!("build EncryptionConfiguration chain: {e}")))
}

fn derive_32_byte_key(raw: &[u8]) -> Result<SecretKey, ServerError> {
    if raw.len() == KEY_LEN {
        return SecretKey::from_slice(raw)
            .map_err(|e| err_config(format!("invalid EncryptionConfiguration key: {e}")));
    }
    if matches!(raw.len(), 16 | 24) {
        let digest = ring::digest::digest(&ring::digest::SHA256, raw);
        return SecretKey::from_slice(digest.as_ref())
            .map_err(|e| err_config(format!("derive key: {e}")));
    }
    Err(err_config(format!(
        "EncryptionConfiguration key must decode to 16, 24, or 32 bytes (got {})",
        raw.len()
    )))
}

/// Server-private replicated key recording the cluster's DURABLE Secrets
/// encryption mode (outside every Kubernetes API prefix and outside
/// `/registry/secrets/`, written and read on the RAW store so the KMS layer never
/// transforms it). Created once with compare-and-create (`ExpectRev::Absent`)
/// and checked by every HA voter before it binds HTTPS, so a voter whose KMS
/// configuration drifted (KMS flag dropped, different key / provider, or KMS
/// added to a plaintext cluster) fails closed instead of committing Secrets in a
/// second format.
pub const KEY_SECRETS_ENCRYPTION_MARKER: &[u8] = b"/registry/rustkube.internal/secrets-encryption";
/// Marker payload: the cluster stores Secrets in plaintext.
pub const ENCRYPTION_MARKER_PLAINTEXT: &[u8] = b"rk-secrets-encryption:v1:plaintext";
/// Marker payload prefix: the cluster stores Secrets as KMS v2 envelopes;
/// followed by the KMS-encrypted cluster canary envelope.
pub const ENCRYPTION_MARKER_KMS_PREFIX: &[u8] = b"rk-secrets-encryption:v1:kms:";
/// Storage key bound (as AAD) into the cluster canary envelope: under
/// `/registry/secrets/` so the Secrets KMS rule applies, but never written there.
const CANARY_STORAGE_KEY: &[u8] = b"/registry/secrets/rustkube.internal/cluster-kms-canary";
/// Canary plaintext sealed by the cluster KMS key in [`KEY_SECRETS_ENCRYPTION_MARKER`].
const CANARY_PLAINTEXT: &[u8] = b"rustkube-cluster-kms-canary-v1";

/// Builds the durable [`KEY_SECRETS_ENCRYPTION_MARKER`] payload for `encryption`
/// (plaintext marker, or `kms` marker + freshly encrypted canary envelope).
///
/// # Errors
/// [`ServerError`] if the KMS provider fails to encrypt the canary.
pub fn encryption_marker_value(
    encryption: Option<&EncryptionConfig>,
) -> Result<Vec<u8>, ServerError> {
    let Some(enc) = encryption else {
        return Ok(ENCRYPTION_MARKER_PLAINTEXT.to_vec());
    };
    let envelope = enc
        .encrypt_value(
            CANARY_STORAGE_KEY,
            &bytes::Bytes::from_static(CANARY_PLAINTEXT),
        )
        .map_err(|e| err_storage(format!("encrypt cluster KMS canary: {e}")))?;
    if envelope.as_ref() == CANARY_PLAINTEXT {
        return Err(err_storage(
            "cluster KMS canary was not encrypted (no KMS rule covers /registry/secrets/)",
        ));
    }
    let mut out = Vec::with_capacity(ENCRYPTION_MARKER_KMS_PREFIX.len() + envelope.len());
    out.extend_from_slice(ENCRYPTION_MARKER_KMS_PREFIX);
    out.extend_from_slice(&envelope);
    Ok(out)
}

/// Verifies this voter's Secrets encryption configuration against the durable
/// cluster marker `stored`, failing closed on ANY drift:
///
/// * marker `kms` + voter without KMS: would commit plaintext Secrets.
/// * marker `kms` + voter KMS that cannot decrypt the cluster canary (different
///   key, provider name, or plugin): would commit undecryptable envelopes.
/// * marker `kms` + voter KMS that CAN decrypt the canary but whose ACTIVE WRITE
///   key differs from the canary's key id (`Decrypted::stale`, judged against a
///   freshly polled KMS `Status`): a plugin that keeps key A for reads but
///   writes with key B would, as leader, commit Secrets that key-A-only peers
///   cannot read.
/// * marker `plaintext` + voter with KMS: mixed formats without an explicit
///   migration.
///
/// # Intentional KMS key rotation
///
/// Voter admission NEVER advances the canary: a voter whose active write key
/// differs from the canary key is rejected, even if it can still read the old
/// key. Rotating the cluster KEK is an explicit, coordinated operation:
///
/// 1. Roll every voter onto a plugin that can DECRYPT both the old and the new
///    key while still WRITING with the old key (admission keeps passing).
/// 2. Re-seal the canary under the new key with [`reseal_encryption_marker`]
///    (a compare-and-swap on [`KEY_SECRETS_ENCRYPTION_MARKER`] that requires
///    the old canary to still decrypt with the caller's configuration and the
///    new canary to be non-stale under its active write key).
/// 3. Switch every voter's plugin to write with the new key; voters still
///    writing the old key are now the stale ones and fail admission closed.
///
/// # Errors
/// [`crate::ErrorKind::Config`] describing the drift.
pub fn verify_encryption_marker(
    stored: &[u8],
    encryption: Option<&EncryptionConfig>,
) -> Result<(), ServerError> {
    if stored == ENCRYPTION_MARKER_PLAINTEXT {
        return match encryption {
            None => Ok(()),
            Some(_) => Err(err_config(
                "Secrets encryption drift: this cluster durably stores Secrets in PLAINTEXT, but this voter was started with --kms-*; refusing to admit the voter (an explicit storage migration is required to enable KMS)",
            )),
        };
    }
    let Some(envelope) = stored.strip_prefix(ENCRYPTION_MARKER_KMS_PREFIX) else {
        return Err(err_config(format!(
            "unrecognized cluster Secrets encryption marker under {} ({} bytes); refusing to start",
            String::from_utf8_lossy(KEY_SECRETS_ENCRYPTION_MARKER),
            stored.len()
        )));
    };
    let Some(enc) = encryption else {
        return Err(err_config(
            "Secrets encryption drift: this cluster durably encrypts Secrets with KMS, but this voter was started WITHOUT --kms-key-file / --kms-socket / --kms-config; refusing to admit the voter (it would commit plaintext Secrets)",
        ));
    };
    verify_canary_envelope(envelope, enc)
}

/// Decrypts the cluster canary `envelope` with `enc` and requires (a) the exact
/// canary bytes and (b) `!stale`: the canary's KMS key id equals the provider's
/// CURRENT write key id, freshly re-polled via KMS `Status` (so a plugin whose
/// write key moved since startup is judged by its live key, never a cached one).
fn verify_canary_envelope(envelope: &[u8], enc: &EncryptionConfig) -> Result<(), ServerError> {
    enc.refresh_status().map_err(|e| {
        err_config(format!(
            "Secrets encryption drift: this voter's KMS provider failed its Status poll while verifying the durable cluster KMS canary: {e}"
        ))
    })?;
    let decrypted = enc
        .decrypt_value(CANARY_STORAGE_KEY, &bytes::Bytes::copy_from_slice(envelope))
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption drift: this voter's KMS configuration cannot decrypt the durable cluster KMS canary (different key, key id, or provider than the cluster): {e}"
            ))
        })?;
    if decrypted.value.as_ref() != CANARY_PLAINTEXT {
        return Err(err_config(
            "Secrets encryption drift: the durable cluster KMS canary decrypted to unexpected bytes",
        ));
    }
    if decrypted.stale {
        return Err(err_config(
            "Secrets encryption drift: this voter's KMS ACTIVE WRITE key differs from the durable cluster KMS canary's key (stale canary: the plugin can read the cluster key but writes with another); refusing to admit the voter (as leader it would commit Secrets that peers on the cluster key cannot read). If this is an intentional KMS key rotation, stop every voter and re-run each one ONCE with its same flags plus `--reseal-encryption-marker` (`rustkube-server-single server ... --reseal-encryption-marker`) to re-seal the cluster canary under the new write key, then restart normally",
        ));
    }
    Ok(())
}

/// RC16FA-05: the single-node counterpart of the HA voter admission. When a
/// standalone store carries the durable [`KEY_SECRETS_ENCRYPTION_MARKER`]
/// (written by `rustkube migrate import-snapshot`, or carried by a store that
/// was once an HA voter), this server's Secrets encryption configuration
/// must match it exactly ([`verify_encryption_marker`]): an imported KMS
/// store started without KMS, or with another key, and an imported
/// plaintext store started with KMS, are refused before anything is served
/// (they would serve undecryptable Secrets or mix formats). A store without
/// the marker is unchanged.
///
/// # Errors
/// [`crate::ErrorKind::Config`] describing the drift.
pub fn verify_single_encryption_marker(
    store: &RaftStore,
    encryption: Option<&EncryptionConfig>,
) -> Result<(), ServerError> {
    let stored = store
        .mvcc()
        .snapshot()
        .get(KEY_SECRETS_ENCRYPTION_MARKER)
        .map(|e| e.value.clone());
    match stored {
        Some(v) => verify_encryption_marker(&v, encryption),
        None => Ok(()),
    }
}

/// Explicit, coordinated KMS key rotation step (see
/// [`verify_encryption_marker`]): compare-and-swaps the durable
/// [`KEY_SECRETS_ENCRYPTION_MARKER`] from the current canary (which `enc` must
/// still DECRYPT, stale or not) to a canary sealed under `enc`'s CURRENT write
/// key, which must itself verify non-stale. Never run implicitly by admission.
///
/// # Errors
/// [`ServerError`] if the marker is absent / plaintext / undecryptable by `enc`,
/// the new canary is stale, or the marker changed concurrently.
pub async fn reseal_encryption_marker(
    store: &ServerStore,
    enc: &EncryptionConfig,
) -> Result<(), ServerError> {
    store
        .read_index()
        .await
        .map_err(|e| err_storage(format!("read index before KMS canary re-seal: {e}")))?;
    let (entry, _) = store
        .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
        .await
        .map_err(|e| err_storage(format!("read cluster KMS marker: {e}")))?;
    let Some(entry) = entry else {
        return Err(err_config(
            "KMS canary re-seal: the cluster has no Secrets encryption marker",
        ));
    };
    let Some(old) = entry.value.strip_prefix(ENCRYPTION_MARKER_KMS_PREFIX) else {
        return Err(err_config(
            "KMS canary re-seal: the cluster marker is not a KMS marker",
        ));
    };
    let back = enc
        .decrypt_value(CANARY_STORAGE_KEY, &bytes::Bytes::copy_from_slice(old))
        .map_err(|e| {
            err_config(format!(
                "KMS canary re-seal: cannot decrypt the current canary: {e}"
            ))
        })?;
    if back.value.as_ref() != CANARY_PLAINTEXT {
        return Err(err_config(
            "KMS canary re-seal: the current canary decrypted to unexpected bytes",
        ));
    }
    let value = encryption_marker_value(Some(enc))?;
    let new_envelope = value
        .strip_prefix(ENCRYPTION_MARKER_KMS_PREFIX)
        .ok_or_else(|| err_storage("KMS canary re-seal: malformed new marker"))?;
    verify_canary_envelope(new_envelope, enc)?;
    let req = TxnRequest::update(KEY_SECRETS_ENCRYPTION_MARKER, entry.mod_rev, value);
    match store.raw_txn(req).await {
        Ok(TxnOutcome::Committed { .. }) => Ok(()),
        Ok(TxnOutcome::Conflict { .. }) => Err(err_config(
            "KMS canary re-seal: the cluster marker changed concurrently; re-run the rotation step",
        )),
        Err(e) => Err(err_storage(format!("KMS canary re-seal: {e}"))),
    }
}

/// Secrets already persisted in a store that has no durable encryption marker
/// yet (an R1 store upgraded to R2), classified by their at-rest format.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ExistingSecrets {
    /// Values carrying a `k8s:enc:` envelope prefix.
    pub(crate) encrypted: usize,
    /// Values without any `k8s:enc:` prefix (plaintext Kubernetes objects).
    pub(crate) plaintext: usize,
}

/// Page size of the pre-marker `/registry/secrets/` scan.
const SECRETS_SCAN_PAGE: usize = 256;

/// Classifies one persisted Secret for the pre-marker upgrade audit, failing
/// closed when stamping a marker from `encryption` would contradict it.
fn audit_existing_secret(
    key: &[u8],
    value: &bytes::Bytes,
    encryption: Option<&EncryptionConfig>,
    seen: &mut ExistingSecrets,
) -> Result<(), ServerError> {
    let shown = String::from_utf8_lossy(key);
    if !value.starts_with(rk_crypto_kms::frame::ENC_PREFIX_ROOT) {
        seen.plaintext += 1;
        if encryption.is_some() {
            return Err(err_config(format!(
                "Secrets encryption upgrade: this store has no durable encryption marker yet but already holds the PLAINTEXT Secret {shown}, and this voter was started with --kms-*; refusing to stamp a KMS marker over an unmigrated plaintext store (restart without --kms-*, or explicitly re-encrypt every Secret first)"
            )));
        }
        return Ok(());
    }
    seen.encrypted += 1;
    let Some(enc) = encryption else {
        return Err(err_config(format!(
            "Secrets encryption upgrade: this store has no durable encryption marker yet but already holds the KMS-ENCRYPTED Secret {shown}, and this voter was started WITHOUT --kms-key-file / --kms-socket / --kms-config; refusing to record a plaintext marker (it would commit plaintext Secrets into an encrypted cluster)"
        )));
    };
    let decrypted = enc.decrypt_value(key, value).map_err(|e| {
        err_config(format!(
            "Secrets encryption upgrade: this voter's KMS configuration cannot decrypt the existing Secret {shown} (different key, key id, or provider than the cluster): {e}"
        ))
    })?;
    if decrypted.stale {
        return Err(err_config(format!(
            "Secrets encryption upgrade: the existing Secret {shown} is not sealed under this voter's ACTIVE WRITE KMS key (stale); refusing to stamp a KMS marker for a different write key than the cluster's"
        )));
    }
    Ok(())
}

/// Bound on EACH individual store call of the encryption-marker admission
/// (`read_index`, marker read, ONE Secret audit page, the marker CAS). Never
/// applied to the whole multi-page audit: a large healthy store whose pages
/// take longer IN AGGREGATE still makes forward progress page by page.
pub(crate) const MARKER_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Attempts of ONE audit page (same cursor, same snapshot revision) before the
/// audit attempt is abandoned as transient.
const SECRETS_SCAN_PAGE_ATTEMPTS: u32 = 4;

/// Pause between attempts of one audit page.
const SECRETS_SCAN_PAGE_RETRY: Duration = Duration::from_millis(200);

/// Pre-marker upgrade audit: scans EVERY persisted `/registry/secrets/` value
/// on the RAW store at one snapshot revision and verifies that the marker this
/// voter would stamp from its startup flags agrees with the data already at
/// rest. Returns the classification and the snapshot revision it was read at
/// (the marker create is head-fenced on it); `Ok(None)` = transient storage
/// error (retry).
///
/// # Errors
/// [`crate::ErrorKind::Config`] (fail closed) on an encrypted Secret without
/// KMS, a plaintext Secret with KMS, or an encrypted Secret this voter's KMS
/// cannot decrypt or would not write (stale key).
#[cfg(test)]
pub(crate) async fn audit_existing_secrets(
    store: &ServerStore,
    encryption: Option<&EncryptionConfig>,
) -> Result<Option<(ExistingSecrets, Revision)>, ServerError> {
    let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
    audit_secret_pages(encryption, MARKER_RPC_TIMEOUT, |start, at| async move {
        Box::pin(store.raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)).await
    })
    .await
}

/// [`audit_existing_secrets`] over an arbitrary page source `list(start_after,
/// at)`. `rpc_timeout` bounds EACH page read; a page that times out or fails
/// transiently is retried IN PLACE (same cursor, same snapshot revision) up to
/// [`SECRETS_SCAN_PAGE_ATTEMPTS`] times, so the scan's progress survives slow
/// pages. Only a compacted snapshot revision or a persistently failing page
/// abandons the attempt (`Ok(None)`).
pub(crate) async fn audit_secret_pages<F, Fut>(
    encryption: Option<&EncryptionConfig>,
    rpc_timeout: Duration,
    list: F,
) -> Result<Option<(ExistingSecrets, Revision)>, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    if let Some(enc) = encryption {
        enc.refresh_status().map_err(|e| {
            err_config(format!(
                "Secrets encryption upgrade: this voter's KMS provider failed its Status poll: {e}"
            ))
        })?;
    }
    let mut seen = ExistingSecrets::default();
    let mut start_after: Option<bytes::Bytes> = None;
    let mut at: Option<Revision> = None;
    loop {
        let mut attempt = 0;
        let page = loop {
            attempt += 1;
            let res =
                tokio::time::timeout(rpc_timeout, Box::pin(list(start_after.clone(), at))).await;
            // A compacted snapshot revision restarts the scan; any other
            // failure / timeout retries THIS page (same cursor, same revision).
            let compacted = match res {
                Ok(Ok(page)) => break page,
                Ok(Err(StoreError::Compacted { .. })) => true,
                Ok(Err(_)) | Err(_) => false,
            };
            if compacted || attempt >= SECRETS_SCAN_PAGE_ATTEMPTS {
                return Ok(None);
            }
            tokio::time::sleep(SECRETS_SCAN_PAGE_RETRY).await;
        };
        at = Some(page.rev);
        for entry in &page.entries {
            audit_existing_secret(&entry.key, &entry.value, encryption, &mut seen)?;
        }
        match page.continue_after {
            Some(next) => start_after = Some(next),
            None => return Ok(Some((seen, page.rev))),
        }
    }
}

/// Outcome of one [`check_ha_encryption_marker`] attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EncryptionMarkerCheck {
    /// The durable marker exists and matches this voter's configuration.
    Verified,
    /// Not yet decidable (no quorum / not leader while absent / transient
    /// storage error): retry.
    Pending,
    /// The full pre-marker audit completed, but the head-fenced marker create
    /// lost to a concurrent write (or its outcome is uncertain): retry, which
    /// re-reads the marker and re-audits if it is still absent.
    Raced,
}

pub(crate) const BASELINE_KEY: &str = "/registry/rustkube.internal/import-baseline-complete";
pub(crate) const EMPTY_BASELINE: &str = "rustkube.io/import-baseline/v2/0";

#[cfg(test)]
async fn check_or_init_encryption_marker(
    store: &ServerStore,
    may_create: bool,
) -> Result<EncryptionMarkerCheck, ServerError> {
    check_ha_encryption_marker(store, may_create, false).await
}

/// Reads (linearizably) and verifies [`KEY_SECRETS_ENCRYPTION_MARKER`] on the
/// RAW replicated store; when absent and `may_create` (this voter is the Raft
/// leader), creates it from this voter's configuration via compare-and-create
/// and verifies the winner on a concurrent-create conflict. Every store call
/// is bounded by [`MARKER_RPC_TIMEOUT`] individually.
///
/// # Errors
/// [`ServerError`] (fatal, fail closed) when the durable marker does not match.
pub(crate) async fn check_ha_encryption_marker(
    store: &ServerStore,
    may_create: bool,
    unseeded: bool,
) -> Result<EncryptionMarkerCheck, ServerError> {
    let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
    check_or_init_encryption_marker_with(
        store,
        may_create,
        unseeded,
        MARKER_RPC_TIMEOUT,
        |start, at| async move {
            Box::pin(store.raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)).await
        },
    )
    .await
}

/// [`check_ha_encryption_marker`] with an explicit per-call timeout and
/// Secret page source (`list`, see [`audit_secret_pages`]).
pub(crate) async fn check_or_init_encryption_marker_with<F, Fut>(
    store: &ServerStore,
    may_create: bool,
    unseeded: bool,
    rpc_timeout: Duration,
    list: F,
) -> Result<EncryptionMarkerCheck, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    let enc = store.encryption_config();
    let Ok(Ok(barrier)) = tokio::time::timeout(rpc_timeout, store.read_index()).await else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    let Ok(Ok((entry, _))) = tokio::time::timeout(
        rpc_timeout,
        Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)),
    )
    .await
    else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    if let Some(entry) = entry {
        verify_encryption_marker(&entry.value, enc.as_deref())?;
        return Ok(EncryptionMarkerCheck::Verified);
    }
    if !may_create {
        return Ok(EncryptionMarkerCheck::Pending);
    }
    // An absent marker on a POPULATED store is an R1 store being upgraded: the
    // marker must describe the Secrets already at rest, never just this voter's
    // startup flags (an encrypted cluster restarted without KMS would otherwise
    // stamp `plaintext` and start committing plaintext Secrets). Each page is
    // individually bounded; the whole scan is not.
    let Some((existing, scan_rev)) =
        Box::pin(audit_secret_pages(enc.as_deref(), rpc_timeout, list)).await?
    else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    // Defense in depth: the marker never contradicts the data at rest.
    let contradicts = match enc {
        Some(_) => existing.plaintext != 0,
        None => existing.encrypted != 0,
    };
    if contradicts {
        return Err(err_config(
            "Secrets encryption upgrade: the Secrets at rest contradict this voter's encryption configuration; refusing to stamp the cluster encryption marker",
        ));
    }
    let value = encryption_marker_value(enc.as_deref())?;
    // Compare-and-create, head-fenced on the audit snapshot: if ANY write (a
    // Secret from a not-yet-upgraded peer included) landed after the scan, the
    // create aborts with zero mutations and the next attempt re-audits.
    let mut ops = vec![
        rk_store_api::BatchOp::put(KEY_SECRETS_ENCRYPTION_MARKER, value)
            .with_expect(rk_store_api::ExpectRev::Absent),
    ];
    // A quorum read waits for the current term's committed state to apply.
    // Every MVCC write (including deleting the last key) advances the head
    // beyond INITIAL. Never infer first boot from this voter or Secrets alone.
    if unseeded && barrier == Revision::INITIAL && scan_rev == barrier {
        let Ok(Ok(all)) = tokio::time::timeout(
            rpc_timeout,
            Box::pin(store.raw_list_page(b"", None, 1, None)),
        )
        .await
        else {
            return Ok(EncryptionMarkerCheck::Pending);
        };
        if all.rev != scan_rev {
            return Ok(EncryptionMarkerCheck::Raced);
        }
        if all.entries.is_empty()
            && all.continue_after.is_none()
            && all.remaining_item_count.unwrap_or(0) == 0
        {
            ops.push(
                rk_store_api::BatchOp::put(BASELINE_KEY, EMPTY_BASELINE)
                    .with_expect(rk_store_api::ExpectRev::Absent),
            );
        }
    }
    let req = BatchTxnRequest::new(ops).with_expect_head(scan_rev);
    match tokio::time::timeout(rpc_timeout, Box::pin(store.raw_batch_txn(req))).await {
        Ok(Ok(_)) => Ok(EncryptionMarkerCheck::Verified),
        // Lost the race (marker created by a peer, or the head moved) or an
        // uncertain outcome: the next attempt reads and verifies the winner /
        // re-audits.
        Ok(Err(_)) | Err(_) => Ok(EncryptionMarkerCheck::Raced),
    }
}

/// Thin `Clone` handle around `Arc<HaRaftStore>` implementing [`KvStore`] so
/// [`HaRaftStore`] can be shared across [`rk_apiserver::ApiPipeline`],
/// [`rk_crypto_kms::EncryptedKvStore`], RBAC syncer, and NodeGraph feeder.
#[derive(Clone)]
pub struct HaStoreHandle(Arc<HaRaftStore>);

impl core::fmt::Debug for HaStoreHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HaStoreHandle")
            .field("id", &self.0.id())
            .field("leader_hint", &self.0.leader_hint())
            .field("term_hint", &self.0.term_hint())
            .finish()
    }
}

impl HaStoreHandle {
    /// Wraps an opened [`HaRaftStore`].
    #[must_use]
    pub fn new(store: HaRaftStore) -> Self {
        Self(Arc::new(store))
    }

    /// Borrows the underlying [`Arc<HaRaftStore>`].
    #[must_use]
    pub fn inner(&self) -> &Arc<HaRaftStore> {
        &self.0
    }
}

impl KvStore for HaStoreHandle {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        self.0.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.0.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.0.compacted_revision()
    }

    fn durable_compacted_revision(&self) -> Revision {
        self.0.durable_compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let consistency = if crate::read_barrier::active_for_data_key(&self.0, key) {
            rk_raft_store::ha::ReadConsistency::Serializable
        } else {
            self.0.read_consistency()
        };
        self.0.get_with(key, at, consistency)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let consistency = if crate::read_barrier::active_for_data_key(&self.0, prefix) {
            rk_raft_store::ha::ReadConsistency::Serializable
        } else {
            self.0.read_consistency()
        };
        self.0
            .list_page_with(prefix, start_after, limit, at, consistency)
    }

    fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let consistency = if crate::read_barrier::active_for_data_key(&self.0, prefix) {
            rk_raft_store::ha::ReadConsistency::Serializable
        } else {
            self.0.read_consistency()
        };
        self.0.list_page_opts_with(prefix, opts, consistency)
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.0.txn(req)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.0.batch_txn(req)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.0.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list(prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.0.subscribe_prefixes(prefixes, from_rev)
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list_prefixes(prefixes)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.0.subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

/// Control-plane storage contract shared by single-node [`RaftStore`],
/// 3-voter HA [`HaStoreHandle`], and KMS-encrypted [`ServerStore`].
pub trait ControlPlaneStore: KvStore + Clone + Send + Sync + 'static
where
    Self::Watch: 'static,
{
    /// Client type passed to [`rk_kubelet::Kubelet`] and [`rk_scheduler::Scheduler`].
    ///
    /// [`ServerStore`] wraps its loopback in [`NodeClient`] so the shipped
    /// `rustkube` multicall binary shares ONE `Kubelet` and ONE `Scheduler`
    /// instantiation across `server`, `agent`, and `scheduler`.
    type RuntimeClient: RkClient + Clone + Send + Sync + 'static;

    /// Wraps `loopback` into [`Self::RuntimeClient`].
    fn wrap_runtime_client(loopback: AuditingLoopback<Self>) -> Self::RuntimeClient;

    /// Local applied MVCC snapshot for graph authorization and aggregate
    /// storage gauges. Encrypted values remain opaque in this view.
    fn mvcc_snapshot(&self) -> Arc<Snapshot>;

    /// Local MVCC cacher counters. `compacted` is the watch-history floor: a
    /// LIST/WATCH below it gets `410 Expired`; ring eviction advances it.
    fn mvcc_stats(&self) -> MvccStats;

    /// Opens a `watch_list_prefixes` cursor paired with its [`WatchProbe`].
    ///
    /// # Errors
    /// [`StoreError`] if the store is closed.
    fn watch_list_prefixes_with_probe(
        &self,
        prefixes: &[&[u8]],
    ) -> Result<(Self::Watch, WatchProbe), StoreError>;

    /// Flushes and shuts down the backing store (blocking; call on a blocking thread).
    fn shutdown_blocking(&self);

    /// Underlying [`HaRaftStore`] when running in HA mode.
    fn ha_store(&self) -> Option<&Arc<HaRaftStore>> {
        None
    }

    /// Underlying raw [`RaftStore`] when running in single-node mode (including behind
    /// at-rest encryption, so `k8s:enc:` envelopes remain opaque).
    fn raft_store(&self) -> Option<&RaftStore> {
        None
    }

    /// `true` once the backing store has shut down, been fenced, or been poisoned.
    fn is_store_closed(&self) -> bool {
        false
    }

    /// `true` when the backing storage engine is fenced or closed (reported on
    /// `v1` `ComponentStatus/etcd-0`).
    fn is_fenced(&self) -> bool {
        self.is_store_closed()
    }
}

impl ControlPlaneStore for RaftStore {
    type RuntimeClient = AuditingLoopback<Self>;

    fn wrap_runtime_client(loopback: AuditingLoopback<Self>) -> Self::RuntimeClient {
        loopback
    }

    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        self.mvcc().snapshot()
    }

    fn mvcc_stats(&self) -> MvccStats {
        self.mvcc().stats()
    }

    fn watch_list_prefixes_with_probe(
        &self,
        prefixes: &[&[u8]],
    ) -> Result<(Self::Watch, WatchProbe), StoreError> {
        let cursor = self.watch_list_prefixes(prefixes)?;
        let probe = cursor.probe();
        Ok((cursor, probe))
    }

    fn shutdown_blocking(&self) {
        self.shutdown();
    }

    fn is_fenced(&self) -> bool {
        Self::is_fenced(self)
    }

    fn raft_store(&self) -> Option<&RaftStore> {
        Some(self)
    }
}

impl ControlPlaneStore for HaStoreHandle {
    type RuntimeClient = AuditingLoopback<Self>;

    fn wrap_runtime_client(loopback: AuditingLoopback<Self>) -> Self::RuntimeClient {
        loopback
    }

    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        self.0.mvcc().snapshot()
    }

    fn mvcc_stats(&self) -> MvccStats {
        self.0.mvcc().stats()
    }

    fn watch_list_prefixes_with_probe(
        &self,
        prefixes: &[&[u8]],
    ) -> Result<(Self::Watch, WatchProbe), StoreError> {
        let cursor = self.watch_list_prefixes(prefixes)?;
        let probe = cursor.probe();
        Ok((cursor, probe))
    }

    fn shutdown_blocking(&self) {
        self.0.shutdown();
    }

    fn ha_store(&self) -> Option<&Arc<HaRaftStore>> {
        Some(&self.0)
    }

    fn is_store_closed(&self) -> bool {
        self.0.is_closed()
    }
}

/// Watch cursor returned by [`ServerStore`].
#[derive(Debug)]
pub enum ServerWatch {
    /// Unencrypted MVCC watch cursor.
    Plain(MvccWatch),
    /// KMS-decrypting watch cursor.
    Encrypted(EncryptedWatch<MvccWatch>),
}

impl ServerWatch {
    /// Underlying [`WatchProbe`] tracking the newest matched store revision.
    #[must_use]
    pub fn probe(&self) -> WatchProbe {
        match self {
            Self::Plain(w) => w.probe(),
            Self::Encrypted(w) => w.inner().probe(),
        }
    }
}

impl WatchCursor for ServerWatch {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        match self {
            Self::Plain(w) => w.poll_event(cx),
            Self::Encrypted(w) => w.poll_event(cx),
        }
    }

    fn rev_has_more(&self) -> bool {
        match self {
            Self::Plain(w) => w.rev_has_more(),
            Self::Encrypted(w) => w.rev_has_more(),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::Plain(w) => w.is_closed(),
            Self::Encrypted(w) => w.is_closed(),
        }
    }
}

/// Extracts `metadata.labels` from `k8s\0` protobuf storage envelopes without
/// decoding `spec`, `status`, or payload fields (tag 1 is `metadata: ObjectMeta`
/// across all built-in Kubernetes types).
///
/// Only wired onto built-in protobuf collections (never `/registry/secrets/` or
/// JSON CRD storage); callers that require exact error diagnostics on corrupt
/// storage values must use the full MVCC LIST path rather than serializable
/// secondary-index acceleration.
struct ProtoMetaLabelExtractor;

impl LabelExtractor for ProtoMetaLabelExtractor {
    fn extract(&self, value: &[u8], out: &mut Vec<(String, String)>) {
        let opts = rk_wire::DecodeOptions {
            validation: rk_wire::FieldValidation::Ignore,
            max_len: usize::MAX,
            ..rk_wire::DecodeOptions::default()
        };
        if let Ok(meta) = rk_wire::decode_protobuf_metadata_tag(value, 1, &opts) {
            if let Some(labels) = meta.labels {
                out.reserve(labels.len());
                for (k, v) in labels {
                    out.push((k, v));
                }
            }
        }
    }
}

/// Default `rk-meta-soa` Bloom-filtered secondary label index configuration for
/// single-node and HA control-plane stores.
///
/// Indexes the hot label-selected built-in Kubernetes collections (never
/// `/registry/secrets/`, which may be encrypted at rest under `rk-crypto-kms`).
#[must_use]
pub fn default_secondary_index_config() -> SecondaryIndexConfig {
    use rk_apiserver::registry::{
        CONFIGMAPS, DAEMONSETS, DEPLOYMENTS, ENDPOINTSLICES, EVENTS, JOBS, NAMESPACES, NODES,
        PERSISTENTVOLUMECLAIMS, PERSISTENTVOLUMES, PODS, REPLICASETS, SERVICEACCOUNTS, SERVICES,
        STATEFULSETS,
    };
    let defs = [
        &PODS,
        &SERVICES,
        &ENDPOINTSLICES,
        &CONFIGMAPS,
        &NODES,
        &NAMESPACES,
        &PERSISTENTVOLUMES,
        &PERSISTENTVOLUMECLAIMS,
        &DEPLOYMENTS,
        &REPLICASETS,
        &DAEMONSETS,
        &STATEFULSETS,
        &JOBS,
        &EVENTS,
        &SERVICEACCOUNTS,
    ];
    let specs = defs
        .into_iter()
        .map(|d| {
            if d.namespaced {
                IndexSpec::namespaced(d.prefix.as_bytes())
            } else {
                IndexSpec::cluster(d.prefix.as_bytes())
            }
        })
        .collect();
    SecondaryIndexConfig::new(specs, ProtoMetaLabelExtractor)
}

/// Unified storage backend for `rustkube-server-single`: single-node or HA Raft,
/// plain or `rk-crypto-kms`-encrypted.
///
/// Every write is gated on the etcd / Kubernetes object size limit first: a put of more
/// than [`rk_store_api::MAX_OBJECT_BYTES`] (1.5 MiB, `key + value`) fails with
/// [`StoreError::EntityTooLarge`] (`413 RequestEntityTooLarge`) before it reaches Raft, so
/// a valid object never meets the (larger) Raft entry or WAL record limits.
#[derive(Clone)]
pub enum ServerStore {
    /// Single-node `RaftStore` (plaintext).
    Single(RaftStore),
    /// Single-node `RaftStore` wrapped with `rk-crypto-kms`.
    SingleEncrypted(Arc<EncryptedKvStore<RaftStore>>),
    /// 3-voter HA `HaRaftStore` (plaintext).
    Ha(HaStoreHandle),
    /// 3-voter HA `HaRaftStore` wrapped with `rk-crypto-kms`.
    HaEncrypted(Arc<EncryptedKvStore<HaStoreHandle>>),
}

impl core::fmt::Debug for ServerStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Single(_) => f.write_str("ServerStore::Single"),
            Self::SingleEncrypted(_) => f.write_str("ServerStore::SingleEncrypted"),
            Self::Ha(h) => f.debug_tuple("ServerStore::Ha").field(h).finish(),
            Self::HaEncrypted(_) => f.write_str("ServerStore::HaEncrypted"),
        }
    }
}

impl ServerStore {
    /// Wraps a single-node `RaftStore`, optionally with KMS encryption.
    #[must_use]
    pub fn single(store: RaftStore, encryption: Option<EncryptionConfig>) -> Self {
        match encryption {
            Some(cfg) => Self::SingleEncrypted(Arc::new(EncryptedKvStore::new(store, cfg))),
            None => Self::Single(store),
        }
    }

    /// Wraps an HA `HaRaftStore`, optionally with KMS encryption.
    #[must_use]
    pub fn ha(store: HaRaftStore, encryption: Option<EncryptionConfig>) -> Self {
        let handle = HaStoreHandle::new(store);
        match encryption {
            Some(cfg) => Self::HaEncrypted(Arc::new(EncryptedKvStore::new(handle, cfg))),
            None => Self::Ha(handle),
        }
    }

    /// `true` when `rk-crypto-kms` encryption at rest is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::SingleEncrypted(_) | Self::HaEncrypted(_))
    }

    /// Underlying single-node [`RaftStore`], if in single-node mode.
    #[must_use]
    pub fn raw_raft(&self) -> Option<&RaftStore> {
        match self {
            Self::Single(s) => Some(s),
            Self::SingleEncrypted(e) => Some(e.inner()),
            Self::Ha(_) | Self::HaEncrypted(_) => None,
        }
    }

    /// Underlying [`HaRaftStore`], if in HA mode.
    #[must_use]
    pub fn raw_ha(&self) -> Option<&Arc<HaRaftStore>> {
        match self {
            Self::Ha(h) => Some(h.inner()),
            Self::HaEncrypted(e) => Some(e.inner().inner()),
            Self::Single(_) | Self::SingleEncrypted(_) => None,
        }
    }

    /// Queries the `rk-meta-soa` secondary label index on the underlying store
    /// with **serializable** (local-state) read semantics on HA followers
    /// (returns `Ok(None)` when `resource_prefix` is not indexed or the
    /// selector is unsupported by the secondary index).
    ///
    /// Callers requiring linearizable quorum reads in HA mode must use the
    /// linearizable async `KvStore` LIST path instead.
    ///
    /// # Errors
    /// [`StoreError`] if the underlying store is fenced or closed.
    pub fn select_serializable(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> Result<Option<Selected>, StoreError> {
        match self {
            Self::Single(s) => s.select(resource_prefix, namespace, sel),
            Self::SingleEncrypted(e) => e.inner().select(resource_prefix, namespace, sel),
            Self::Ha(h) => h
                .inner()
                .select_serializable(resource_prefix, namespace, sel),
            Self::HaEncrypted(e) => {
                e.inner()
                    .inner()
                    .select_serializable(resource_prefix, namespace, sel)
            }
        }
    }

    /// Active `rk-crypto-kms` Secrets encryption configuration (`None` when
    /// Secrets are stored in plaintext).
    #[must_use]
    pub fn encryption_config(&self) -> Option<Arc<EncryptionConfig>> {
        match self {
            Self::SingleEncrypted(e) => Some(e.config()),
            Self::HaEncrypted(e) => Some(e.config()),
            Self::Single(_) | Self::Ha(_) => None,
        }
    }

    /// Applies `req` to the RAW underlying Raft store, bypassing the KMS layer
    /// (server-private keys only, never Kubernetes objects).
    ///
    /// # Errors
    /// [`StoreError`] from the underlying store.
    pub async fn raw_txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        match self {
            Self::Single(s) => s.txn(req).await,
            Self::SingleEncrypted(e) => e.inner().txn(req).await,
            Self::Ha(h) => h.txn(req).await,
            Self::HaEncrypted(e) => e.inner().txn(req).await,
        }
    }

    /// Applies an atomic batch to the RAW underlying Raft store, bypassing the
    /// KMS layer (server-private keys only, never Kubernetes objects).
    ///
    /// # Errors
    /// [`StoreError`] from the underlying store.
    pub async fn raw_batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> Result<BatchTxnResponse, StoreError> {
        match self {
            Self::Single(s) => s.batch_txn(req).await,
            Self::SingleEncrypted(e) => e.inner().batch_txn(req).await,
            Self::Ha(h) => h.batch_txn(req).await,
            Self::HaEncrypted(e) => e.inner().batch_txn(req).await,
        }
    }

    /// Lists one page of raw (un-decrypted) values from the underlying Raft
    /// store, bypassing the KMS layer (at-rest format audits).
    ///
    /// # Errors
    /// [`StoreError`] from the underlying store.
    pub async fn raw_list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        match self {
            Self::Single(s) => s.list_page(prefix, start_after, limit, at).await,
            Self::SingleEncrypted(e) => e.inner().list_page(prefix, start_after, limit, at).await,
            Self::Ha(h) => h.list_page(prefix, start_after, limit, at).await,
            Self::HaEncrypted(e) => e.inner().list_page(prefix, start_after, limit, at).await,
        }
    }

    /// Reads the raw (un-decrypted) bytes stored in the underlying Raft store
    /// (for encryption-at-rest verification in tests).
    ///
    /// # Errors
    /// [`StoreError`] from the underlying store.
    pub async fn raw_get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        match self {
            Self::Single(s) => s.get(key, at).await,
            Self::SingleEncrypted(e) => e.inner().get(key, at).await,
            Self::Ha(h) => h.get(key, at).await,
            Self::HaEncrypted(e) => e.inner().get(key, at).await,
        }
    }
}

impl KvStore for ServerStore {
    type Watch = ServerWatch;

    fn current_revision(&self) -> Revision {
        match self {
            Self::Single(s) => s.current_revision(),
            Self::SingleEncrypted(e) => e.current_revision(),
            Self::Ha(h) => h.current_revision(),
            Self::HaEncrypted(e) => e.current_revision(),
        }
    }

    fn watch_progress_revision(&self) -> Revision {
        match self {
            Self::Single(s) => s.watch_progress_revision(),
            Self::SingleEncrypted(e) => e.watch_progress_revision(),
            Self::Ha(h) => h.watch_progress_revision(),
            Self::HaEncrypted(e) => e.watch_progress_revision(),
        }
    }

    fn compacted_revision(&self) -> Revision {
        match self {
            Self::Single(s) => s.compacted_revision(),
            Self::SingleEncrypted(e) => e.compacted_revision(),
            Self::Ha(h) => h.compacted_revision(),
            Self::HaEncrypted(e) => e.compacted_revision(),
        }
    }

    fn durable_compacted_revision(&self) -> Revision {
        match self {
            Self::Single(s) => s.durable_compacted_revision(),
            Self::SingleEncrypted(e) => e.durable_compacted_revision(),
            Self::Ha(h) => h.durable_compacted_revision(),
            Self::HaEncrypted(e) => e.durable_compacted_revision(),
        }
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let store = self.clone();
        async move {
            match store {
                Self::Single(s) => s.read_index().await,
                Self::SingleEncrypted(e) => e.read_index().await,
                Self::Ha(h) => h.read_index().await,
                Self::HaEncrypted(e) => e.read_index().await,
            }
        }
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let store = self.clone();
        let key = key.to_vec();
        async move {
            match store {
                Self::Single(s) => s.get(&key, at).await,
                Self::SingleEncrypted(e) => e.get(&key, at).await,
                Self::Ha(h) => h.get(&key, at).await,
                Self::HaEncrypted(e) => e.get(&key, at).await,
            }
        }
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let store = self.clone();
        let prefix = prefix.to_vec();
        let start_after = start_after.map(<[u8]>::to_vec);
        async move {
            match store {
                Self::Single(s) => {
                    s.list_page(&prefix, start_after.as_deref(), limit, at)
                        .await
                }
                Self::SingleEncrypted(e) => {
                    e.list_page(&prefix, start_after.as_deref(), limit, at)
                        .await
                }
                Self::Ha(h) => {
                    h.list_page(&prefix, start_after.as_deref(), limit, at)
                        .await
                }
                Self::HaEncrypted(e) => {
                    e.list_page(&prefix, start_after.as_deref(), limit, at)
                        .await
                }
            }
        }
    }

    fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let store = self.clone();
        let prefix = prefix.to_vec();
        let owned_cursor = match opts.bound {
            ListBound::Prefix => None,
            ListBound::From(s) => Some((true, s.to_vec())),
            ListBound::After(s) => Some((false, s.to_vec())),
        };
        let limit = opts.limit;
        let at = opts.at;
        let require_lease = opts.require_lease;
        async move {
            let bound = match owned_cursor.as_ref() {
                None => ListBound::Prefix,
                Some((true, s)) => ListBound::From(s.as_slice()),
                Some((false, s)) => ListBound::After(s.as_slice()),
            };
            let opts = ListPageOpts {
                bound,
                limit,
                at,
                require_lease,
            };
            match store {
                Self::Single(s) => s.list_page_opts(&prefix, opts).await,
                Self::SingleEncrypted(e) => e.list_page_opts(&prefix, opts).await,
                Self::Ha(h) => h.list_page_opts(&prefix, opts).await,
                Self::HaEncrypted(e) => e.list_page_opts(&prefix, opts).await,
            }
        }
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let store = self.clone();
        async move {
            check_txn_object_size(&req)?;
            match store {
                Self::Single(s) => s.txn(req).await,
                Self::SingleEncrypted(e) => e.txn(req).await,
                Self::Ha(h) => h.txn(req).await,
                Self::HaEncrypted(e) => e.txn(req).await,
            }
        }
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        let store = self.clone();
        async move {
            check_batch_object_size(&req)?;
            match store {
                Self::Single(s) => s.batch_txn(req).await,
                Self::SingleEncrypted(e) => e.batch_txn(req).await,
                Self::Ha(h) => h.batch_txn(req).await,
                Self::HaEncrypted(e) => e.batch_txn(req).await,
            }
        }
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let store = self.clone();
        async move {
            match store {
                Self::Single(s) => s.compact(rev).await,
                Self::SingleEncrypted(e) => e.compact(rev).await,
                Self::Ha(h) => h.compact(rev).await,
                Self::HaEncrypted(e) => e.compact(rev).await,
            }
        }
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        match self {
            Self::Single(s) => s.subscribe(prefix, from_rev).map(ServerWatch::Plain),
            Self::SingleEncrypted(e) => e.subscribe(prefix, from_rev).map(ServerWatch::Encrypted),
            Self::Ha(h) => h.subscribe(prefix, from_rev).map(ServerWatch::Plain),
            Self::HaEncrypted(e) => e.subscribe(prefix, from_rev).map(ServerWatch::Encrypted),
        }
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        match self {
            Self::Single(s) => s.watch_list(prefix).map(ServerWatch::Plain),
            Self::SingleEncrypted(e) => e.watch_list(prefix).map(ServerWatch::Encrypted),
            Self::Ha(h) => h.watch_list(prefix).map(ServerWatch::Plain),
            Self::HaEncrypted(e) => e.watch_list(prefix).map(ServerWatch::Encrypted),
        }
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        match self {
            Self::Single(s) => s
                .subscribe_prefixes(prefixes, from_rev)
                .map(ServerWatch::Plain),
            Self::SingleEncrypted(e) => e
                .subscribe_prefixes(prefixes, from_rev)
                .map(ServerWatch::Encrypted),
            Self::Ha(h) => h
                .subscribe_prefixes(prefixes, from_rev)
                .map(ServerWatch::Plain),
            Self::HaEncrypted(e) => e
                .subscribe_prefixes(prefixes, from_rev)
                .map(ServerWatch::Encrypted),
        }
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        match self {
            Self::Single(s) => s.watch_list_prefixes(prefixes).map(ServerWatch::Plain),
            Self::SingleEncrypted(e) => e.watch_list_prefixes(prefixes).map(ServerWatch::Encrypted),
            Self::Ha(h) => h.watch_list_prefixes(prefixes).map(ServerWatch::Plain),
            Self::HaEncrypted(e) => e.watch_list_prefixes(prefixes).map(ServerWatch::Encrypted),
        }
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        match self {
            Self::Single(s) => s
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
                .map(ServerWatch::Plain),
            Self::SingleEncrypted(e) => e
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
                .map(ServerWatch::Encrypted),
            Self::Ha(h) => h
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
                .map(ServerWatch::Plain),
            Self::HaEncrypted(e) => e
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
                .map(ServerWatch::Encrypted),
        }
    }
}

impl ControlPlaneStore for ServerStore {
    type RuntimeClient = NodeClient;

    fn wrap_runtime_client(loopback: AuditingLoopback<Self>) -> Self::RuntimeClient {
        NodeClient::Loopback(loopback)
    }

    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        match self {
            Self::Single(s) => s.mvcc().snapshot(),
            Self::SingleEncrypted(e) => e.inner().mvcc().snapshot(),
            Self::Ha(h) => h.mvcc_snapshot(),
            Self::HaEncrypted(e) => e.inner().mvcc_snapshot(),
        }
    }

    fn mvcc_stats(&self) -> MvccStats {
        match self {
            Self::Single(s) => s.mvcc().stats(),
            Self::SingleEncrypted(e) => e.inner().mvcc().stats(),
            Self::Ha(h) => h.mvcc_stats(),
            Self::HaEncrypted(e) => e.inner().mvcc_stats(),
        }
    }

    fn watch_list_prefixes_with_probe(
        &self,
        prefixes: &[&[u8]],
    ) -> Result<(Self::Watch, WatchProbe), StoreError> {
        let cursor = self.watch_list_prefixes(prefixes)?;
        let probe = cursor.probe();
        Ok((cursor, probe))
    }

    fn shutdown_blocking(&self) {
        match self {
            Self::Single(s) => s.shutdown(),
            Self::SingleEncrypted(e) => e.inner().shutdown(),
            Self::Ha(h) => h.shutdown_blocking(),
            Self::HaEncrypted(e) => e.inner().shutdown_blocking(),
        }
    }

    fn ha_store(&self) -> Option<&Arc<HaRaftStore>> {
        self.raw_ha()
    }

    fn raft_store(&self) -> Option<&RaftStore> {
        match self {
            Self::Single(s) => Some(s),
            Self::SingleEncrypted(e) => Some(e.inner()),
            Self::Ha(_) | Self::HaEncrypted(_) => None,
        }
    }

    fn is_store_closed(&self) -> bool {
        self.raw_ha().is_some_and(|h| h.is_closed())
    }

    fn is_fenced(&self) -> bool {
        match self {
            Self::Single(s) => s.is_fenced(),
            Self::SingleEncrypted(e) => e.inner().is_fenced(),
            Self::Ha(h) => h.is_store_closed(),
            Self::HaEncrypted(e) => e.inner().is_store_closed(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn key_file_accepts_raw_and_hex_and_rejects_bad_perms_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();

        // 32 raw bytes.
        let raw_path = dir.path().join("raw.key");
        std::fs::write(&raw_path, [0x42u8; KEY_LEN]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                build_encryption_config(&KmsConfig::key_file(&raw_path)).is_err(),
                "0644 key file must be refused"
            );
            std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.path().join("link.key");
            std::os::unix::fs::symlink(&raw_path, &link).unwrap();
            assert!(
                build_encryption_config(&KmsConfig::key_file(&link)).is_err(),
                "symlinked key file must be refused"
            );
        }
        let enc = build_encryption_config(&KmsConfig::key_file(&raw_path)).unwrap();
        let ct = enc
            .encrypt_value(
                b"/registry/secrets/default/s1",
                &bytes::Bytes::from_static(b"top-secret-payload"),
            )
            .unwrap();
        assert!(ct.starts_with(b"k8s:enc:kms:v2:local-kms:"));
        assert!(
            !ct.windows(b"top-secret-payload".len())
                .any(|w| w == b"top-secret-payload"),
            "plaintext must never appear in ciphertext"
        );
        let pt = enc
            .decrypt_value(b"/registry/secrets/default/s1", &ct)
            .unwrap();
        assert_eq!(pt.value.as_ref(), b"top-secret-payload");

        // 64 hex chars + trailing newline.
        let hex_path = dir.path().join("hex.key");
        std::fs::write(&hex_path, format!("{}\n", "ab".repeat(KEY_LEN))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&hex_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        build_encryption_config(&KmsConfig::key_file(&hex_path)).unwrap();

        // Wrong length fails closed.
        let short_path = dir.path().join("short.key");
        std::fs::write(&short_path, b"too-short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(build_encryption_config(&KmsConfig::key_file(&short_path)).is_err());
    }

    #[test]
    fn parses_kms_config_json() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("kms.json");
        std::fs::write(
            &cfg_path,
            r#"{"provider":"local","keyFile":"kek.hex","name":"my-kms","keyId":"k2"}"#,
        )
        .unwrap();
        let parsed = parse_kms_config_file(&cfg_path).unwrap();
        assert_eq!(
            parsed,
            KmsConfig::KeyFile {
                path: dir.path().join("kek.hex"),
                provider_name: "my-kms".to_owned(),
                key_id: "k2".to_owned(),
                previous_keys: Vec::new(),
            }
        );
    }

    fn kms_with_key(dir: &Path, name: &str, byte: u8) -> EncryptionConfig {
        let path = dir.join(name);
        std::fs::write(&path, [byte; KEY_LEN]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        build_encryption_config(&KmsConfig::key_file(&path)).unwrap()
    }

    fn mem_raft() -> RaftStore {
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap();
        store
    }

    #[tokio::test]
    async fn first_cluster_history_is_atomic_and_never_inferred_on_upgrade() {
        let store = ServerStore::single(mem_raft(), None);
        assert_eq!(
            check_ha_encryption_marker(&store, false, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Pending
        );
        assert!(marker_absent(&store).await);
        for leader in [true, false, true] {
            assert_eq!(
                check_ha_encryption_marker(&store, leader, true)
                    .await
                    .unwrap(),
                EncryptionMarkerCheck::Verified
            );
            let baseline = store
                .raw_get(BASELINE_KEY.as_bytes(), None)
                .await
                .unwrap()
                .0
                .unwrap();
            let (marker, head) = store
                .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
                .await
                .unwrap();
            assert_eq!(baseline.value.as_ref(), EMPTY_BASELINE.as_bytes());
            assert_eq!(baseline.mod_rev, marker.unwrap().mod_rev);
            assert_eq!(baseline.mod_rev, head);
            assert_eq!(head.get(), rk_store_api::INITIAL_REVISION + 1);
        }
        // A missing old baseline, an empty seed, a v1 seed and a populated v2
        // seed must survive first admission and a later unseeded voter.
        for history in [
            None,
            Some("rustkube.io/import-baseline/v1"),
            Some("rustkube.io/import-baseline/v2/1"),
        ] {
            let seeded = ServerStore::single(mem_raft(), None);
            if let Some(value) = history {
                seeded.txn(TxnRequest::create("/registry/rustkube.internal/import-baseline/configmaps/default/kube-root-ca.crt", "original")).await.unwrap();
                seeded
                    .txn(TxnRequest::create(BASELINE_KEY, value))
                    .await
                    .unwrap();
            }
            let before = seeded
                .raw_get(BASELINE_KEY.as_bytes(), None)
                .await
                .unwrap()
                .0;
            for unseeded in [false, true] {
                assert_eq!(
                    check_ha_encryption_marker(&seeded, true, unseeded)
                        .await
                        .unwrap(),
                    EncryptionMarkerCheck::Verified
                );
                assert_eq!(
                    seeded
                        .raw_get(BASELINE_KEY.as_bytes(), None)
                        .await
                        .unwrap()
                        .0,
                    before
                );
            }
        }
        let emptied = ServerStore::single(mem_raft(), None);
        emptied
            .txn(TxnRequest::create("prior", "data"))
            .await
            .unwrap();
        emptied
            .txn(TxnRequest::delete("prior", None))
            .await
            .unwrap();
        assert!(emptied.read_index().await.unwrap().get() > rk_store_api::INITIAL_REVISION);
        assert_eq!(
            check_ha_encryption_marker(&emptied, true, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert!(
            emptied
                .raw_get(BASELINE_KEY.as_bytes(), None)
                .await
                .unwrap()
                .0
                .is_none()
        );
    }

    #[tokio::test]
    async fn first_cluster_lost_head_rechecks_without_backfilling() {
        let store = ServerStore::single(mem_raft(), None);
        let race = |_, _| async {
            let page = store.raw_list_page(b"", None, 1, None).await?;
            store.txn(TxnRequest::create("winner", "data")).await?;
            Ok(page)
        };
        assert_eq!(
            check_or_init_encryption_marker_with(&store, true, true, MARKER_RPC_TIMEOUT, race)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Raced
        );
        assert!(marker_absent(&store).await);
        assert_eq!(
            check_ha_encryption_marker(&store, true, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert!(
            store
                .raw_get(BASELINE_KEY.as_bytes(), None)
                .await
                .unwrap()
                .0
                .is_none()
        );
    }

    #[test]
    fn encryption_marker_detects_every_kms_drift() {
        let dir = tempfile::tempdir().unwrap();
        let key_a = kms_with_key(dir.path(), "a.key", 0xA1);
        let key_a_again = kms_with_key(dir.path(), "a2.key", 0xA1);
        let key_b = kms_with_key(dir.path(), "b.key", 0xB2);

        let kms_marker = encryption_marker_value(Some(&key_a)).unwrap();
        assert!(kms_marker.starts_with(ENCRYPTION_MARKER_KMS_PREFIX));
        assert!(
            !kms_marker
                .windows(CANARY_PLAINTEXT.len())
                .any(|w| w == CANARY_PLAINTEXT),
            "canary must be stored only as a KMS envelope"
        );
        // Same KEK (even reloaded from another file): verified.
        verify_encryption_marker(&kms_marker, Some(&key_a)).unwrap();
        verify_encryption_marker(&kms_marker, Some(&key_a_again)).unwrap();
        // KMS cluster, voter without KMS: fail closed.
        let err = verify_encryption_marker(&kms_marker, None).unwrap_err();
        assert!(err.to_string().contains("WITHOUT --kms"), "{err}");
        // KMS cluster, voter with a DIFFERENT valid key: fail closed.
        let err = verify_encryption_marker(&kms_marker, Some(&key_b)).unwrap_err();
        assert!(err.to_string().contains("cannot decrypt"), "{err}");

        let plain_marker = encryption_marker_value(None).unwrap();
        verify_encryption_marker(&plain_marker, None).unwrap();
        // Plaintext cluster, voter with KMS (no explicit migration): fail closed.
        let err = verify_encryption_marker(&plain_marker, Some(&key_a)).unwrap_err();
        assert!(err.to_string().contains("PLAINTEXT"), "{err}");
        // Garbage marker: fail closed either way.
        assert!(verify_encryption_marker(b"bogus", None).is_err());
        assert!(verify_encryption_marker(b"bogus", Some(&key_a)).is_err());
    }

    #[tokio::test]
    async fn restarted_voter_with_dropped_or_drifted_kms_fails_closed_on_durable_marker() {
        let dir = tempfile::tempdir().unwrap();
        let raft = mem_raft();

        // First boot of a KMS-enabled cluster: the leader creates the marker.
        let kms_store =
            ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "a.key", 0x11)));
        assert_eq!(
            check_or_init_encryption_marker(&kms_store, false)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Pending,
            "a non-leader never creates the marker"
        );
        assert_eq!(
            check_or_init_encryption_marker(&kms_store, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let (raw, _) = kms_store
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        assert!(raw.unwrap().value.starts_with(ENCRYPTION_MARKER_KMS_PREFIX));

        // (a) Restart WITHOUT `--kms-*`: fail closed (never writes plaintext Secrets).
        let plain_store = ServerStore::single(raft.clone(), None);
        let err = check_or_init_encryption_marker(&plain_store, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("WITHOUT --kms"), "{err}");

        // (b) Restart with a DIFFERENT valid KMS key: fail closed on the canary.
        let drifted =
            ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "b.key", 0x22)));
        let err = check_or_init_encryption_marker(&drifted, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cannot decrypt"), "{err}");

        // The marker was never overwritten by a drifted voter.
        let (raw_after, _) = kms_store
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        verify_encryption_marker(
            &raw_after.unwrap().value,
            kms_store.encryption_config().as_deref(),
        )
        .unwrap();

        // Same key: admitted.
        let same = ServerStore::single(raft, Some(kms_with_key(dir.path(), "a2.key", 0x11)));
        assert_eq!(
            check_or_init_encryption_marker(&same, true).await.unwrap(),
            EncryptionMarkerCheck::Verified
        );

        // A plaintext cluster rejects a KMS-enabled voter.
        let plain_cluster = mem_raft();
        let first = ServerStore::single(plain_cluster.clone(), None);
        assert_eq!(
            check_or_init_encryption_marker(&first, true).await.unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let kms_voter =
            ServerStore::single(plain_cluster, Some(kms_with_key(dir.path(), "c.key", 0x33)));
        assert!(
            check_or_init_encryption_marker(&kms_voter, true)
                .await
                .is_err()
        );
    }

    /// A KMS v2 provider built on a shared, mutable [`LocalKms`] keyring (the
    /// test can make it read key A while writing with key B).
    fn enc_from(kms: &Arc<LocalKms>) -> EncryptionConfig {
        let cloned = Arc::clone(kms);
        let provider: Arc<dyn KmsProvider> = cloned;
        let t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            provider,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let enc = EncryptionConfig::secrets(TransformerChain::new(vec![t]).unwrap());
        enc.self_test().unwrap();
        enc
    }

    fn kek(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; KEY_LEN]).unwrap()
    }

    /// Keyring holding keys A and B, writing with `primary`.
    fn kms_ab(primary: &str) -> Arc<LocalKms> {
        let kms = LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap();
        kms.add_key("key-b", kek(0xB2)).unwrap();
        kms.set_primary(primary).unwrap();
        Arc::new(kms)
    }

    const SECRET_KEY: &[u8] = b"/registry/secrets/default/db-password";
    const SECRET_JSON: &[u8] =
        br#"{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db-password"}}"#;

    async fn marker_absent(store: &ServerStore) -> bool {
        store
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap()
            .0
            .is_none()
    }

    /// Astra R2 P1 (Rule 1): a KMS v2 voter whose plugin can DECRYPT the
    /// cluster canary (key A) but WRITES with key B (`stale == true`) must fail
    /// admission closed; an explicit re-seal advances the canary on rotation.
    #[tokio::test]
    async fn kms_voter_reading_key_a_but_writing_key_b_fails_admission_closed() {
        let cluster_kms = kms_ab("key-a");
        let cluster_enc = enc_from(&cluster_kms);
        let marker = encryption_marker_value(Some(&cluster_enc)).unwrap();
        verify_encryption_marker(&marker, Some(&cluster_enc)).unwrap();

        // Mock plugin: decrypts key A, writes key B.
        let drifted = enc_from(&kms_ab("key-b"));
        let envelope = marker.strip_prefix(ENCRYPTION_MARKER_KMS_PREFIX).unwrap();
        let back = drifted
            .decrypt_value(CANARY_STORAGE_KEY, &bytes::Bytes::copy_from_slice(envelope))
            .unwrap();
        assert_eq!(back.value.as_ref(), CANARY_PLAINTEXT, "it CAN read key A");
        assert!(
            back.stale,
            "its active write key B differs from the canary key A"
        );
        let err = verify_encryption_marker(&marker, Some(&drifted)).unwrap_err();
        assert!(err.to_string().contains("ACTIVE WRITE"), "{err}");

        // Same through the durable store admission path: fail closed, marker untouched.
        let raft = mem_raft();
        let leader = ServerStore::single(raft.clone(), Some(cluster_enc));
        assert_eq!(
            check_or_init_encryption_marker(&leader, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let (before, _) = leader
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        let voter = ServerStore::single(raft.clone(), Some(enc_from(&kms_ab("key-b"))));
        let err = check_or_init_encryption_marker(&voter, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ACTIVE WRITE"), "{err}");
        let (after, _) = leader
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        assert_eq!(before, after, "a stale voter never rewrites the marker");

        // Intentional rotation: the cluster plugin switches its write key to B.
        // Admission now rejects it too, until the canary is explicitly re-sealed.
        cluster_kms.set_primary("key-b").unwrap();
        assert!(
            check_or_init_encryption_marker(&leader, true)
                .await
                .is_err()
        );
        let rotating = leader.encryption_config().unwrap();
        reseal_encryption_marker(&leader, &rotating).await.unwrap();
        assert_eq!(
            check_or_init_encryption_marker(&leader, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        // ...and a voter still WRITING key A is the stale one now.
        let laggard = ServerStore::single(raft, Some(enc_from(&kms_ab("key-a"))));
        let err = check_or_init_encryption_marker(&laggard, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ACTIVE WRITE"), "{err}");
    }

    /// Astra R2 P1 (Rule 1): an R1 store (no marker) that already holds a
    /// KMS-encrypted Secret, restarted WITHOUT KMS, fails closed and never
    /// stamps a `plaintext` marker; the same store with the cluster key is
    /// admitted and stamped `kms`.
    #[tokio::test]
    async fn r1_store_with_encrypted_secret_restarted_without_kms_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let raft = mem_raft();
        let r1 = ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "a.key", 0x5A)));
        r1.txn(TxnRequest::create(SECRET_KEY, SECRET_JSON))
            .await
            .unwrap();
        let (raw, _) = r1.raw_get(SECRET_KEY, None).await.unwrap();
        assert!(raw.unwrap().value.starts_with(b"k8s:enc:kms:v2:"));
        assert!(marker_absent(&r1).await, "an R1 store has no marker");

        let plain = ServerStore::single(raft.clone(), None);
        let err = check_or_init_encryption_marker(&plain, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("KMS-ENCRYPTED"), "{err}");
        assert!(
            marker_absent(&plain).await,
            "no plaintext marker may be written"
        );

        // A different (valid) KMS key cannot decrypt it: fail closed, no marker.
        let other =
            ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "b.key", 0x6B)));
        let err = check_or_init_encryption_marker(&other, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cannot decrypt"), "{err}");
        assert!(marker_absent(&other).await);

        // A plugin that reads the cluster key but writes another: fail closed.
        let a_kms = LocalKms::new(
            DEFAULT_LOCAL_KMS_KEY_ID,
            kek(0x5A),
            AeadAlgorithm::Aes256Gcm,
        )
        .unwrap();
        a_kms.add_key("key-b", kek(0x7C)).unwrap();
        a_kms.set_primary("key-b").unwrap();
        let stale = ServerStore::single(raft.clone(), Some(enc_from(&Arc::new(a_kms))));
        let err = check_or_init_encryption_marker(&stale, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("stale"), "{err}");
        assert!(marker_absent(&stale).await);

        // The cluster key: admitted, marker stamped `kms`.
        let same = ServerStore::single(raft, Some(kms_with_key(dir.path(), "a2.key", 0x5A)));
        assert_eq!(
            check_or_init_encryption_marker(&same, true).await.unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let (m, _) = same
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        assert!(m.unwrap().value.starts_with(ENCRYPTION_MARKER_KMS_PREFIX));
    }

    /// Astra R2 P1 (Rule 1): an R1 store (no marker) that already holds a
    /// PLAINTEXT Secret, restarted WITH KMS, fails closed (no KMS marker is
    /// stamped over an unmigrated plaintext store); restarting without KMS is
    /// admitted and stamped `plaintext`. A fresh (zero-Secret) store is stamped
    /// from the startup flags.
    #[tokio::test]
    async fn r1_store_with_plaintext_secret_restarted_with_kms_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let raft = mem_raft();
        let r1 = ServerStore::single(raft.clone(), None);
        r1.txn(TxnRequest::create(SECRET_KEY, SECRET_JSON))
            .await
            .unwrap();

        let kms = ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "a.key", 0x42)));
        let err = check_or_init_encryption_marker(&kms, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("PLAINTEXT Secret"), "{err}");
        assert!(marker_absent(&kms).await, "no KMS marker may be written");

        assert_eq!(
            check_or_init_encryption_marker(&r1, true).await.unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let (m, _) = r1
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        assert_eq!(m.unwrap().value.as_ref(), ENCRYPTION_MARKER_PLAINTEXT);

        // Fresh cluster (zero Secrets): stamped from the startup flags.
        let fresh = ServerStore::single(mem_raft(), Some(kms_with_key(dir.path(), "c.key", 0x43)));
        assert_eq!(
            audit_existing_secrets(&fresh, fresh.encryption_config().as_deref())
                .await
                .unwrap()
                .map(|(seen, _)| seen),
            Some(ExistingSecrets::default())
        );
        assert_eq!(
            check_or_init_encryption_marker(&fresh, true).await.unwrap(),
            EncryptionMarkerCheck::Verified
        );
    }

    /// Astra R3 P1 (Rule 6): the R1 upgrade Secret audit is bounded PER PAGE,
    /// never in aggregate. A multi-page encrypted-Secret store whose every page
    /// read (injected latency) fits the per-call timeout, but whose WHOLE scan
    /// exceeds it, completes the audit and stamps the marker; the same scan
    /// under an aggregate bound of that size would restart from page 1 forever.
    #[tokio::test]
    async fn r1_secret_audit_is_bounded_per_page_not_in_aggregate() {
        const PAGE: usize = 2;
        const SECRETS: usize = 9; // 5 pages
        const PAGE_DELAY: Duration = Duration::from_millis(120);
        const RPC_TIMEOUT: Duration = Duration::from_millis(400);
        let dir = tempfile::tempdir().unwrap();
        let raft = mem_raft();
        let r1 = ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "k.key", 0x5A)));
        for i in 0..SECRETS {
            let key = format!("/registry/secrets/default/s-{i:02}");
            let body = format!(
                r#"{{"kind":"Secret","apiVersion":"v1","metadata":{{"name":"s-{i:02}"}}}}"#
            );
            r1.txn(TxnRequest::create(key.into_bytes(), body.into_bytes()))
                .await
                .unwrap();
        }
        let upgraded =
            ServerStore::single(raft.clone(), Some(kms_with_key(dir.path(), "k2.key", 0x5A)));
        let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
        let pages = std::sync::atomic::AtomicUsize::new(0);
        let slow = |start: Option<bytes::Bytes>, at: Option<Revision>| {
            let (store, pages) = (&upgraded, &pages);
            async move {
                pages.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(PAGE_DELAY).await;
                store
                    .raw_list_page(prefix, start.as_deref(), PAGE, at)
                    .await
            }
        };

        // The scenario is real: the whole scan does NOT fit one RPC timeout.
        let enc = upgraded.encryption_config();
        assert!(
            tokio::time::timeout(
                RPC_TIMEOUT,
                audit_secret_pages(enc.as_deref(), RPC_TIMEOUT, &slow),
            )
            .await
            .is_err(),
            "an aggregate bound must not fit the multi-page scan"
        );
        assert!(marker_absent(&upgraded).await);

        // Per-page bounds: the audit completes and the marker is stamped.
        pages.store(0, std::sync::atomic::Ordering::Relaxed);
        let started = std::time::Instant::now();
        assert_eq!(
            check_or_init_encryption_marker_with(&upgraded, true, true, RPC_TIMEOUT, &slow)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert!(started.elapsed() > RPC_TIMEOUT, "{:?}", started.elapsed());
        assert_eq!(
            pages.load(std::sync::atomic::Ordering::Relaxed),
            SECRETS.div_ceil(PAGE),
            "every page read exactly once: no restart from page 1"
        );
        let (m, _) = upgraded
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        let marker = m.unwrap().value;
        assert!(marker.starts_with(ENCRYPTION_MARKER_KMS_PREFIX));
        verify_encryption_marker(&marker, upgraded.encryption_config().as_deref()).unwrap();
        assert_eq!(
            check_or_init_encryption_marker(&upgraded, true)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
    }

    #[tokio::test]
    async fn objects_up_to_the_etcd_limit_commit_and_larger_ones_are_413() {
        use rk_store_api::{BatchOp, MAX_OBJECT_BYTES};
        let dir = tempfile::tempdir().unwrap();
        let raft = mem_raft();
        let kms = kms_with_key(dir.path(), "big.key", 0x5A);
        let stores = [
            ("plain", ServerStore::single(raft.clone(), None)),
            ("kms", ServerStore::single(raft, Some(kms))),
        ];
        for (mode, store) in stores {
            let key = format!("/registry/secrets/default/big-{mode}");
            for (i, fill_to_limit) in [false, true].into_iter().enumerate() {
                let k = format!("{key}-{i}");
                let len = if fill_to_limit {
                    MAX_OBJECT_BYTES - k.len()
                } else {
                    900 << 10
                };
                let v: Vec<u8> = (0..len)
                    .map(|j| u8::try_from(j % 251).unwrap_or(0))
                    .collect();
                let out = store.txn(TxnRequest::create(k.clone(), v.clone())).await;
                assert!(
                    matches!(out, Ok(TxnOutcome::Committed { .. })),
                    "{mode} {len}"
                );
                let (got, _) = store.get(k.as_bytes(), None).await.unwrap();
                assert_eq!(got.unwrap().value, v, "{mode} {len} reads back intact");
            }
            let xk = format!("{key}-x");
            let over = vec![7u8; MAX_OBJECT_BYTES - xk.len() + 1];
            let e = store
                .txn(TxnRequest::create(xk.clone(), over.clone()))
                .await
                .unwrap_err();
            assert_eq!(e, StoreError::EntityTooLarge, "{mode}");
            assert_eq!(e.http_status(), 413);
            let batch = BatchTxnRequest::new(vec![BatchOp::put(xk.clone(), over)]);
            let e = store.batch_txn(batch).await.unwrap_err();
            assert_eq!(e, StoreError::EntityTooLarge, "{mode}");
            let (absent, _) = store.get(xk.as_bytes(), None).await.unwrap();
            assert!(absent.is_none(), "{mode}: never applied");
        }
    }

    pub(crate) fn mem_ha() -> HaStoreHandle {
        struct NoPeers;
        impl rk_raft_store::ha::RaftTransport for NoPeers {
            fn send(&self, _msg: rk_raft_store::ha::Message) {}
        }

        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let mut ha = rk_raft_store::ha::HaConfig::new(1, 1, &[1]);
        ha.checkpoint_every_entries = 0;
        let mut cfg = rk_raft_store::ha::HaStoreConfig::new(ha);
        cfg.tick = Duration::from_millis(5);
        let store = HaRaftStore::open(
            cfg,
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            |_| Ok(NoPeers),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while store.status().unwrap().role != rk_raft_store::ha::Role::Leader {
            assert!(
                std::time::Instant::now() < deadline,
                "single-voter HaRaftStore failed to elect leader"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        HaStoreHandle::new(store)
    }

    /// B4 fix-forward P1-2: production `ServerStore` (all variants) and
    /// `HaStoreHandle` must delegate `KvStore::list_page_opts` instead of
    /// inheriting the default, so a clean inclusive `ListBound::From(b)` does
    /// not turn into an exclusive seek and silently skip key `b`.
    #[tokio::test]
    async fn b4_fixfwd_2_server_store_and_ha_handle_honor_inclusive_from_cursor() {
        let dir = tempfile::tempdir().unwrap();

        // 1. ServerStore::Single (plain) and ServerStore::SingleEncrypted.
        for (label, store) in [
            ("single-plain", ServerStore::single(mem_raft(), None)),
            (
                "single-encrypted",
                ServerStore::single(
                    mem_raft(),
                    Some(kms_with_key(dir.path(), "b4ff2.key", 0x33)),
                ),
            ),
        ] {
            for k in ["/p/a", "/p/b", "/p/c"] {
                store
                    .txn(TxnRequest::create(k.as_bytes().to_vec(), b"v".to_vec()))
                    .await
                    .unwrap();
            }
            // Pin `rev` via a limit=1 list so both leased and unleased reads are tested.
            let rev = store.list_page(b"/p/", None, 1, None).await.unwrap().rev;
            for require_lease in [true, false] {
                let page = store
                    .list_page_opts(
                        b"/p/",
                        ListPageOpts {
                            bound: ListBound::From(b"/p/b"),
                            limit: 2,
                            at: Some(rev),
                            require_lease,
                        },
                    )
                    .await
                    .unwrap();
                let keys: Vec<&[u8]> = page.entries.iter().map(|e| e.key.as_ref()).collect();
                assert_eq!(
                    keys,
                    [b"/p/b".as_slice(), b"/p/c".as_slice()],
                    "{label} (require_lease={require_lease}): clean inclusive ListBound::From(b) must return b"
                );
            }
        }

        // 2. HaStoreHandle directly + ServerStore::Ha wrapper.
        let handle = mem_ha();
        for k in ["/p/a", "/p/b", "/p/c"] {
            handle
                .txn(TxnRequest::create(k.as_bytes().to_vec(), b"v".to_vec()))
                .await
                .unwrap();
        }
        let rev = handle.list_page(b"/p/", None, 1, None).await.unwrap().rev;
        for require_lease in [true, false] {
            let page = handle
                .list_page_opts(
                    b"/p/",
                    ListPageOpts {
                        bound: ListBound::From(b"/p/b"),
                        limit: 2,
                        at: Some(rev),
                        require_lease,
                    },
                )
                .await
                .unwrap();
            let keys: Vec<&[u8]> = page.entries.iter().map(|e| e.key.as_ref()).collect();
            assert_eq!(
                keys,
                [b"/p/b".as_slice(), b"/p/c".as_slice()],
                "HaStoreHandle (require_lease={require_lease}): clean inclusive ListBound::From(b) must return b"
            );
            let ha_server = ServerStore::Ha(handle.clone());
            let page = ha_server
                .list_page_opts(
                    b"/p/",
                    ListPageOpts {
                        bound: ListBound::From(b"/p/b"),
                        limit: 2,
                        at: Some(rev),
                        require_lease,
                    },
                )
                .await
                .unwrap();
            let keys: Vec<&[u8]> = page.entries.iter().map(|e| e.key.as_ref()).collect();
            assert_eq!(
                keys,
                [b"/p/b".as_slice(), b"/p/c".as_slice()],
                "ServerStore::Ha (require_lease={require_lease}): clean inclusive ListBound::From(b) must return b"
            );
        }
        handle.inner().shutdown();
    }

    /// B4 fix-forward P1-3: `ServerStore` (and `HaStoreHandle`) must forward
    /// `require_lease = false` through `list_page_opts` so `ApiPipeline<ServerStore>`
    /// returns `200` (not `410`) when a continuation's pin lease is evicted
    /// while the revision is still retained in the delta ring.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn b4_fixfwd_3_server_store_api_pipeline_continues_after_lease_eviction() {
        let store = ServerStore::single(mem_raft(), None);
        let api = rk_apiserver::ApiPipeline::new(store.clone());
        let admin_id =
            rk_client_api::Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let write_opts = rk_apiserver::WriteOpts::new(&admin_id, false);

        for i in 0..10 {
            let cm = rk_api_core::ConfigMap {
                type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
                metadata: rk_api_meta::ObjectMeta {
                    name: format!("c{i:02}"),
                    namespace: "default".to_owned(),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            };
            api.create::<rk_api_core::ConfigMap>("default", cm, &write_opts)
                .await
                .unwrap();
        }

        // Page 1: limit=3 -> [c00, c01, c02] at rev1 with continue token.
        let (meta1, items1) = api
            .list::<rk_api_core::ConfigMap>(
                "default",
                &rk_apiserver::ListParams {
                    limit: 3,
                    ..rk_apiserver::ListParams::default()
                },
            )
            .await
            .unwrap();
        let names1: Vec<&str> = items1.iter().map(|c| c.metadata.name.as_str()).collect();
        assert_eq!(names1, ["c00", "c01", "c02"]);
        assert!(!meta1.continue_.is_empty());

        // Evict rev1's pin lease (default max 64 pins) via 75 writes + paginated
        // lists in kube-public while rev1 stays well within the delta ring.
        for i in 0..75 {
            let cm = rk_api_core::ConfigMap {
                type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
                metadata: rk_api_meta::ObjectMeta {
                    name: format!("evict-{i:03}"),
                    namespace: "kube-public".to_owned(),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            };
            api.create::<rk_api_core::ConfigMap>("kube-public", cm, &write_opts)
                .await
                .unwrap();
            let _ = api
                .list::<rk_api_core::ConfigMap>(
                    "kube-public",
                    &rk_apiserver::ListParams {
                        limit: 1,
                        ..rk_apiserver::ListParams::default()
                    },
                )
                .await
                .unwrap();
        }

        // Page 2 must fall back to require_lease=false and succeed (200), not 410!
        let (meta2, items2) = api
            .list::<rk_api_core::ConfigMap>(
                "default",
                &rk_apiserver::ListParams {
                    limit: 3,
                    continue_token: meta1.continue_.clone(),
                    ..rk_apiserver::ListParams::default()
                },
            )
            .await
            .expect("ApiPipeline<ServerStore> must return 200 (not 410) after lease eviction");
        assert_eq!(meta2.resource_version, meta1.resource_version);
        let names2: Vec<&str> = items2.iter().map(|c| c.metadata.name.as_str()).collect();
        assert_eq!(names2, ["c03", "c04", "c05"]);

        // Also verify HaStoreHandle + ServerStore::Ha honor require_lease=false
        // after lease eviction while the revision is still retained.
        let ha_handle = mem_ha();
        let ha_store = ServerStore::Ha(ha_handle.clone());
        let ha_api = rk_apiserver::ApiPipeline::new(ha_store);
        for i in 0..6 {
            let cm = rk_api_core::ConfigMap {
                type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
                metadata: rk_api_meta::ObjectMeta {
                    name: format!("h{i:02}"),
                    namespace: "default".to_owned(),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            };
            ha_api
                .create::<rk_api_core::ConfigMap>("default", cm, &write_opts)
                .await
                .unwrap();
        }
        let (hm1, hitems1) = ha_api
            .list::<rk_api_core::ConfigMap>(
                "default",
                &rk_apiserver::ListParams {
                    limit: 2,
                    ..rk_apiserver::ListParams::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(hitems1.len(), 2);
        for i in 0..75 {
            let cm = rk_api_core::ConfigMap {
                type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
                metadata: rk_api_meta::ObjectMeta {
                    name: format!("ha-evict-{i:03}"),
                    namespace: "kube-public".to_owned(),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            };
            ha_api
                .create::<rk_api_core::ConfigMap>("kube-public", cm, &write_opts)
                .await
                .unwrap();
            let _ = ha_api
                .list::<rk_api_core::ConfigMap>(
                    "kube-public",
                    &rk_apiserver::ListParams {
                        limit: 1,
                        ..rk_apiserver::ListParams::default()
                    },
                )
                .await
                .unwrap();
        }
        let (hm2, hitems2) = ha_api
            .list::<rk_api_core::ConfigMap>(
                "default",
                &rk_apiserver::ListParams {
                    limit: 2,
                    continue_token: hm1.continue_.clone(),
                    ..rk_apiserver::ListParams::default()
                },
            )
            .await
            .expect("ApiPipeline<ServerStore::Ha> must return 200 (not 410) after lease eviction");
        assert_eq!(hm2.resource_version, hm1.resource_version);
        let hnames2: Vec<&str> = hitems2.iter().map(|c| c.metadata.name.as_str()).collect();
        assert_eq!(hnames2, ["h02", "h03"]);
        ha_handle.inner().shutdown();
    }

    #[test]
    fn encryption_configuration_yaml_supports_multi_resource_aead_and_identity() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("encryption-config.yaml");
        // 32 bytes of 0x42 in standard base64: QkJC... (44 chars)
        let yaml = r#"
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
      - deployments.apps
    providers:
      - aesgcm:
          keys:
            - name: key-1
              secret: QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=
      - identity: {}
"#;
        std::fs::write(&cfg_path, yaml).unwrap();
        let enc = build_encryption_config(&KmsConfig::EncryptionProviderConfig { path: cfg_path })
            .unwrap();

        for key in [
            b"/registry/secrets/default/s1".as_slice(),
            b"/registry/configmaps/default/cm1".as_slice(),
            b"/registry/apps/deployments/default/d1".as_slice(),
        ] {
            let plain = bytes::Bytes::from_static(b"super-secret-payload");
            let ct = enc.encrypt_value(key, &plain).unwrap();
            assert_ne!(ct, plain, "key {key:?} must be encrypted");
            let dec = enc.decrypt_value(key, &ct).unwrap();
            assert_eq!(dec.value, plain);
            // Identity fallback reads legacy plaintext.
            let legacy = enc.decrypt_value(key, &plain).unwrap();
            assert_eq!(legacy.value, plain);
            assert!(legacy.stale);
        }

        // Unconfigured resources pass through untouched.
        let pod_key = b"/registry/pods/default/p1";
        let plain = bytes::Bytes::from_static(b"pod-data");
        assert_eq!(enc.encrypt_value(pod_key, &plain).unwrap(), plain);
    }
}
