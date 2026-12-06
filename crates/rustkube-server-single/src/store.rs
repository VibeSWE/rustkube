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

#[cfg(unix)]
use rk_crypto_kms::KmsV2UnixSocketProvider;
use rk_crypto_kms::{
    AeadAlgorithm, DEFAULT_KMS_TIMEOUT, EncryptedKvStore, EncryptedWatch, EncryptionConfig,
    KEY_LEN, KmsEnvelopeOptions, KmsProvider, LocalKms, SecretKey, Transformer, TransformerChain,
};
use rk_mvcc_cacher::{MvccWatch, Snapshot};
use rk_raft_store::ha::HaRaftStore;
use rk_raft_store::{RaftStore, WatchProbe};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};
use zeroize::Zeroizing;

use crate::error::{ServerError, err_config, err_storage};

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
}

impl KmsConfig {
    /// Local static-KEK file configuration with defaults (`local-kms` / `key-1`).
    #[must_use]
    pub fn key_file(path: impl Into<PathBuf>) -> Self {
        Self::KeyFile {
            path: path.into(),
            provider_name: DEFAULT_LOCAL_KMS_PROVIDER.to_owned(),
            key_id: DEFAULT_LOCAL_KMS_KEY_ID.to_owned(),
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
            } => {
                if path.as_os_str().is_empty() {
                    return Err(err_config("--kms-key-file path must not be empty"));
                }
                validate_provider_name(provider_name)?;
                if key_id.is_empty() || key_id.len() > 1024 {
                    return Err(err_config("--kms-key-id must be 1..=1024 bytes"));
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
            let cfg = KmsConfig::KeyFile {
                path: key_path,
                provider_name,
                key_id,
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
    let (provider_name, provider, opts): (&str, Arc<dyn KmsProvider>, KmsEnvelopeOptions) =
        match kms {
            KmsConfig::KeyFile {
                path,
                provider_name,
                key_id,
            } => {
                let raw = read_regular_file(path, MAX_KEY_FILE_BYTES, true, "--kms-key-file")?;
                let key = decode_secret_key(&raw)?;
                let local = LocalKms::new(key_id.clone(), key, AeadAlgorithm::Aes256Gcm)
                    .map_err(|e| err_storage(format!("init LocalKms: {e}")))?;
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
/// * marker `plaintext` + voter with KMS: mixed formats without an explicit
///   migration.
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
    Ok(())
}

/// Outcome of one [`check_or_init_encryption_marker`] attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EncryptionMarkerCheck {
    /// The durable marker exists and matches this voter's configuration.
    Verified,
    /// Not yet decidable (no quorum / not leader while absent / transient
    /// storage error): retry.
    Pending,
}

/// Reads (linearizably) and verifies [`KEY_SECRETS_ENCRYPTION_MARKER`] on the
/// RAW replicated store; when absent and `may_create` (this voter is the Raft
/// leader), creates it from this voter's configuration via compare-and-create
/// and verifies the winner on a concurrent-create conflict.
///
/// # Errors
/// [`ServerError`] (fatal, fail closed) when the durable marker does not match.
pub(crate) async fn check_or_init_encryption_marker(
    store: &ServerStore,
    may_create: bool,
) -> Result<EncryptionMarkerCheck, ServerError> {
    let enc = store.encryption_config();
    let Ok(_rev) = store.read_index().await else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    let Ok((entry, _)) = store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None).await else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    if let Some(entry) = entry {
        verify_encryption_marker(&entry.value, enc.as_deref())?;
        return Ok(EncryptionMarkerCheck::Verified);
    }
    if !may_create {
        return Ok(EncryptionMarkerCheck::Pending);
    }
    let value = encryption_marker_value(enc.as_deref())?;
    match store
        .raw_txn(TxnRequest::create(KEY_SECRETS_ENCRYPTION_MARKER, value))
        .await
    {
        Ok(TxnOutcome::Committed { .. }) => Ok(EncryptionMarkerCheck::Verified),
        Ok(TxnOutcome::Conflict {
            current: Some(current),
            ..
        }) => {
            verify_encryption_marker(&current.value, enc.as_deref())?;
            Ok(EncryptionMarkerCheck::Verified)
        }
        Ok(TxnOutcome::Conflict { current: None, .. }) | Err(_) => {
            Ok(EncryptionMarkerCheck::Pending)
        }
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

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        self.0.get(key, at)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.0.list_page(prefix, start_after, limit, at)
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
}

/// Control-plane storage contract shared by single-node [`RaftStore`],
/// 3-voter HA [`HaStoreHandle`], and KMS-encrypted [`ServerStore`].
pub trait ControlPlaneStore: KvStore + Clone + Send + Sync + 'static
where
    Self::Watch: 'static,
{
    /// Local applied MVCC snapshot (used exclusively for Pods/PVCs/PVs by
    /// `GraphNodeAuthorizer` when the live graph watch is lagging).
    fn mvcc_snapshot(&self) -> Arc<Snapshot>;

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

    /// `true` once the backing store has shut down or been poisoned.
    fn is_store_closed(&self) -> bool {
        false
    }
}

impl ControlPlaneStore for RaftStore {
    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        self.mvcc().snapshot()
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
}

impl ControlPlaneStore for HaStoreHandle {
    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        self.0.mvcc().snapshot()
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

/// Unified storage backend for `rustkube-server-single`: single-node or HA Raft,
/// plain or `rk-crypto-kms`-encrypted.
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

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let store = self.clone();
        async move {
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
}

impl ControlPlaneStore for ServerStore {
    fn mvcc_snapshot(&self) -> Arc<Snapshot> {
        match self {
            Self::Single(s) => s.mvcc().snapshot(),
            Self::SingleEncrypted(e) => e.inner().mvcc().snapshot(),
            Self::Ha(h) => h.mvcc_snapshot(),
            Self::HaEncrypted(e) => e.inner().mvcc_snapshot(),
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

    fn is_store_closed(&self) -> bool {
        self.raw_ha().is_some_and(|h| h.is_closed())
    }
}

#[cfg(test)]
mod tests {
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
}
