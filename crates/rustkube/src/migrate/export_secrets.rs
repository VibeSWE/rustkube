//! Secrets encryption bridge for RustKube -> K3s rollback export (F-023):
//!
//! * **Decrypt from RustKube:** reuses `rustkube_server_single::store`'s
//!   `KmsConfig` + `build_encryption_config` (`rk-crypto-kms`), supporting
//!   `--kms-key-file`, `--kms-config` (incl. `previousKeys` rotation keyring),
//!   and `--kms-socket` (upstream KMS v2 Unix-socket plugin). Fails closed on
//!   any undecryptable `k8s:enc:` value.
//! * **Re-encrypt for K3s:** parses K3s's `apiserver.config.k8s.io/v1`
//!   `EncryptionConfiguration` JSON (e.g.
//!   `/var/lib/rancher/k3s/server/cred/encryption-config.json`), or an explicit
//!   `--target-provider` + `--target-key-file`, and writes Secrets in the exact
//!   format K3s / upstream `kube-apiserver` expects:
//!   - `identity`: plaintext `k8s\0` protobuf
//!   - `aescbc`: `k8s:enc:aescbc:v1:<name>:` + 16-byte random IV + constant-time
//!     RustCrypto AES-CBC (PKCS#7) per
//!     `k8s.io/apiserver/pkg/storage/value/encrypt/aes/aes.go`
//!   - `secretbox`: `k8s:enc:secretbox:v1:<name>:` + 24-byte random nonce +
//!     RustCrypto `XSalsa20Poly1305` (16-byte Poly1305 MAC + ciphertext) per
//!     `k8s.io/apiserver/pkg/storage/value/encrypt/secretbox/secretbox.go`
//!   - `aesgcm`: `k8s:enc:aesgcm:v1:<name>:` + 12-byte random nonce + `ring`
//!     AES-GCM ciphertext + 16-byte tag with AAD = storage key bytes
//!
//! Raw key material is held in `zeroize::Zeroizing` buffers and never printed
//! in `Debug` or error messages.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use aes::{Aes128, Aes192, Aes256};
use bytes::Bytes;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _};
use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce as SecretboxNonce, XSalsa20Poly1305};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use rustkube_server_single::store::{
    EncryptionConfig, KmsConfig, build_encryption_config, parse_kms_config_file,
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Error, ErrorKind};

const MAX_ENC_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 4096;
const AES_BLOCK: usize = 16;
const AESGCM_NONCE: usize = 12;
const SECRETBOX_KEY: usize = 32;
const SECRETBOX_NONCE: usize = 24;
const DEFAULT_TARGET_KEY_NAME: &str = "key1";

/// How a `--target-key-file` encodes its key (`--target-key-encoding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEncoding {
    /// The file's exact bytes are the key (no trimming).
    Raw,
    /// Hex text (one trailing newline / whitespace allowed).
    Hex,
    /// Standard padded base64 text, as in `encryption-config.json`
    /// (one trailing newline / whitespace allowed).
    Base64,
}

impl KeyEncoding {
    /// Parses a `--target-key-encoding` value (`raw`, `hex`, `base64`).
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "raw" => Ok(Self::Raw),
            "hex" => Ok(Self::Hex),
            "base64" => Ok(Self::Base64),
            other => Err(Error::new(
                ErrorKind::Refused,
                format!("unknown --target-key-encoding `{other}` (raw, hex, or base64)"),
            )),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Hex => "hex",
            Self::Base64 => "base64",
        }
    }
}

/// Target K3s storage encryption mode (one `EncryptionConfiguration` write
/// provider).
#[derive(Clone)]
pub enum K3sSecretTarget {
    /// Plaintext `k8s\0` protobuf (`identity: {}`).
    Identity,
    /// `k8s:enc:aescbc:v1:<key_name>:` + 16-byte IV + AES-128/192/256-CBC PKCS#7.
    AesCbc {
        /// Key name from K3s `EncryptionConfiguration` or `--target-key-name`.
        key_name: String,
        /// Raw 16, 24, or 32-byte AES key.
        key: Zeroizing<Vec<u8>>,
    },
    /// `k8s:enc:secretbox:v1:<key_name>:` + 24-byte nonce + XSalsa20Poly1305 (MAC || ct).
    Secretbox {
        /// Key name from K3s `EncryptionConfiguration` or `--target-key-name`.
        key_name: String,
        /// Raw 32-byte XSalsa20Poly1305 key.
        key: Zeroizing<Vec<u8>>,
    },
    /// `k8s:enc:aesgcm:v1:<key_name>:` + 12-byte nonce + AES-128/256-GCM (AAD = storage key).
    AesGcm {
        /// Key name from K3s `EncryptionConfiguration` or `--target-key-name`.
        key_name: String,
        /// Raw 16 or 32-byte AES key.
        key: Zeroizing<Vec<u8>>,
    },
}

impl core::fmt::Debug for K3sSecretTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Identity => f.write_str("K3sSecretTarget::Identity"),
            Self::AesCbc { key_name, key } => f
                .debug_struct("K3sSecretTarget::AesCbc")
                .field("key_name", key_name)
                .field("key_bits", &(key.len() * 8))
                .finish(),
            Self::Secretbox { key_name, key } => f
                .debug_struct("K3sSecretTarget::Secretbox")
                .field("key_name", key_name)
                .field("key_bits", &(key.len() * 8))
                .finish(),
            Self::AesGcm { key_name, key } => f
                .debug_struct("K3sSecretTarget::AesGcm")
                .field("key_name", key_name)
                .field("key_bits", &(key.len() * 8))
                .finish(),
        }
    }
}

impl K3sSecretTarget {
    /// Stable mode label recorded in `ExportManifest.secrets_encryption_mode`.
    #[must_use]
    pub fn mode_name(&self) -> String {
        match self {
            Self::Identity => "identity".to_owned(),
            Self::AesCbc { key_name, .. } => format!("aescbc:v1:{key_name}"),
            Self::Secretbox { key_name, .. } => format!("secretbox:v1:{key_name}"),
            Self::AesGcm { key_name, .. } => format!("aesgcm:v1:{key_name}"),
        }
    }

    /// Expected storage value prefix (`None` for plaintext `identity`).
    #[must_use]
    pub fn expected_prefix(&self) -> Option<String> {
        match self {
            Self::Identity => None,
            Self::AesCbc { key_name, .. } => Some(format!("k8s:enc:aescbc:v1:{key_name}:")),
            Self::Secretbox { key_name, .. } => Some(format!("k8s:enc:secretbox:v1:{key_name}:")),
            Self::AesGcm { key_name, .. } => Some(format!("k8s:enc:aesgcm:v1:{key_name}:")),
        }
    }

    /// Parses a K3s `EncryptionConfiguration` JSON file (`apiserver.config.k8s.io/v1`)
    /// and returns its `secrets` write provider ([`Self::parse_k3s_config_json`]).
    pub fn from_k3s_config_file(path: &Path) -> Result<Self, Error> {
        Ok(K3sEncryptionConfig::from_file(path)?
            .secrets_target()
            .clone())
    }

    /// Builds a target from explicit `--target-provider` + optional
    /// `--target-key-file` / `--target-key-name` / `--target-key-encoding`
    /// CLI flags. Fails closed on unknown providers, missing keys, invalid
    /// key names, bad key lengths, or a key file that is ambiguous without
    /// an explicit encoding ([`decode_key_file_bytes`]).
    pub fn from_provider_and_key_file(
        provider: &str,
        key_file: Option<&Path>,
        key_name: Option<&str>,
        encoding: Option<KeyEncoding>,
    ) -> Result<Self, Error> {
        match provider {
            "identity" => {
                if key_file.is_some() || key_name.is_some() || encoding.is_some() {
                    return Err(Error::new(
                        ErrorKind::Refused,
                        "--target-key-file, --target-key-name and --target-key-encoding cannot be used with --target-provider identity",
                    ));
                }
                Ok(Self::Identity)
            }
            "aescbc" | "secretbox" | "aesgcm" => {
                let path = key_file.ok_or_else(|| {
                    Error::new(
                        ErrorKind::Refused,
                        format!("--target-provider {provider} requires --target-key-file PATH"),
                    )
                })?;
                let name =
                    validate_key_name(key_name.unwrap_or(DEFAULT_TARGET_KEY_NAME), provider)?;
                let valid_lens: &[usize] = match provider {
                    "aescbc" => &[16, 24, 32],
                    "secretbox" => &[SECRETBOX_KEY],
                    _ => &[16, 32],
                };
                let (raw, _) =
                    read_regular_file(path, MAX_KEY_FILE_BYTES, true, "target key file")?;
                let key = decode_key_file_bytes(&raw, provider, valid_lens, encoding)?;
                match provider {
                    "aescbc" => Ok(Self::AesCbc {
                        key_name: name,
                        key,
                    }),
                    "secretbox" => Ok(Self::Secretbox {
                        key_name: name,
                        key,
                    }),
                    _ => Ok(Self::AesGcm {
                        key_name: name,
                        key,
                    }),
                }
            }
            other => Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "unsupported --target-provider `{other}` (supported: identity, aescbc, secretbox, aesgcm)"
                ),
            )),
        }
    }

    /// Parses a K3s `EncryptionConfiguration` JSON payload and returns the
    /// write provider of the first rule selecting core `secrets` (see
    /// [`K3sEncryptionConfig`]), or `identity` if no rule selects them (F-101,
    /// upstream default). Fails closed if the configuration is invalid or
    /// unsupported.
    pub fn parse_k3s_config_json(bytes: &[u8]) -> Result<Self, Error> {
        Ok(K3sEncryptionConfig::parse_json(bytes)?
            .secrets_target()
            .clone())
    }

    /// Parses one `providers[]` element (exactly one provider) as a write
    /// provider this tool implements.
    fn parse_write_provider(provider: &Value) -> Result<Self, Error> {
        let first = provider.as_object().ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "K3s EncryptionConfiguration provider must be a JSON object",
            )
        })?;
        if first.len() != 1 {
            return Err(Error::new(
                ErrorKind::Corrupt,
                format!(
                    "K3s EncryptionConfiguration primary provider object must declare exactly 1 provider (got {})",
                    first.len()
                ),
            ));
        }
        let Some((name, cfg)) = first.iter().next() else {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "K3s EncryptionConfiguration primary provider is empty",
            ));
        };
        match name.as_str() {
            "identity" => Ok(Self::Identity),
            "aescbc" => {
                let (key_name, key) = parse_first_key(cfg, "aescbc", &[16, 24, 32])?;
                Ok(Self::AesCbc { key_name, key })
            }
            "secretbox" => {
                let (key_name, key) = parse_first_key(cfg, "secretbox", &[SECRETBOX_KEY])?;
                Ok(Self::Secretbox { key_name, key })
            }
            "aesgcm" => {
                let (key_name, key) = parse_first_key(cfg, "aesgcm", &[16, 32])?;
                Ok(Self::AesGcm { key_name, key })
            }
            other => Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "unsupported K3s primary (write) encryption provider `{other}` (supported: identity, aescbc, secretbox, aesgcm)"
                ),
            )),
        }
    }

    /// Encrypts `plaintext` for `storage_key` in the configured K3s format.
    pub fn encrypt(&self, storage_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if plaintext.starts_with(b"k8s:enc:") {
            return Err("refusing to encrypt Secret plaintext starting with `k8s:enc:`".to_owned());
        }
        let rng = SystemRandom::new();
        match self {
            Self::Identity => Ok(plaintext.to_vec()),
            Self::AesCbc { key_name, key } => {
                let mut iv = [0u8; AES_BLOCK];
                rng.fill(&mut iv)
                    .map_err(|_e| "CSPRNG failed generating AES-CBC IV".to_owned())?;
                let ct = aes_cbc_encrypt(key, &iv, plaintext)?;
                let prefix = format!("k8s:enc:aescbc:v1:{key_name}:");
                let mut out = Vec::with_capacity(prefix.len() + AES_BLOCK + ct.len());
                out.extend_from_slice(prefix.as_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            Self::Secretbox { key_name, key } => {
                let mut nonce = [0u8; SECRETBOX_NONCE];
                rng.fill(&mut nonce)
                    .map_err(|_e| "CSPRNG failed generating secretbox nonce".to_owned())?;
                let ct = secretbox_encrypt(key, &nonce, plaintext)?;
                let prefix = format!("k8s:enc:secretbox:v1:{key_name}:");
                let mut out = Vec::with_capacity(prefix.len() + SECRETBOX_NONCE + ct.len());
                out.extend_from_slice(prefix.as_bytes());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            Self::AesGcm { key_name, key } => {
                let lsk = aes_gcm_key(key)?;
                let mut nonce_bytes = [0u8; AESGCM_NONCE];
                rng.fill(&mut nonce_bytes)
                    .map_err(|_e| "CSPRNG failed generating AES-GCM nonce".to_owned())?;
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);
                let mut in_out = Zeroizing::new(plaintext.to_vec());
                lsk.seal_in_place_append_tag(nonce, Aad::from(storage_key), &mut *in_out)
                    .map_err(|_e| "AES-GCM seal failed".to_owned())?;
                let prefix = format!("k8s:enc:aesgcm:v1:{key_name}:");
                let mut out = Vec::with_capacity(prefix.len() + AESGCM_NONCE + in_out.len());
                out.extend_from_slice(prefix.as_bytes());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&in_out);
                Ok(out)
            }
        }
    }

    /// Decrypts a K3s-formatted storage value produced by this target.
    /// Fails closed on prefix mismatch, short payload, invalid padding, or
    /// authentication failure.
    pub fn decrypt(&self, storage_key: &[u8], stored: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Identity => {
                if stored.starts_with(b"k8s:enc:") {
                    return Err("unexpected `k8s:enc:` prefix under identity target".to_owned());
                }
                Ok(stored.to_vec())
            }
            Self::AesCbc { key_name, key } => {
                let prefix = format!("k8s:enc:aescbc:v1:{key_name}:");
                let body = stored
                    .strip_prefix(prefix.as_bytes())
                    .ok_or_else(|| format!("missing expected prefix `{prefix}`"))?;
                let (iv_slice, ct) = body
                    .split_at_checked(AES_BLOCK)
                    .ok_or_else(|| "AES-CBC payload shorter than 16-byte IV".to_owned())?;
                let iv: [u8; AES_BLOCK] = iv_slice
                    .try_into()
                    .map_err(|_e| "AES-CBC IV length mismatch".to_owned())?;
                aes_cbc_decrypt(key, &iv, ct)
            }
            Self::Secretbox { key_name, key } => {
                let prefix = format!("k8s:enc:secretbox:v1:{key_name}:");
                let body = stored
                    .strip_prefix(prefix.as_bytes())
                    .ok_or_else(|| format!("missing expected prefix `{prefix}`"))?;
                let (nonce_slice, ct) = body
                    .split_at_checked(SECRETBOX_NONCE)
                    .ok_or_else(|| "secretbox payload shorter than 24-byte nonce".to_owned())?;
                let nonce: [u8; SECRETBOX_NONCE] = nonce_slice
                    .try_into()
                    .map_err(|_e| "secretbox nonce length mismatch".to_owned())?;
                secretbox_decrypt(key, &nonce, ct)
            }
            Self::AesGcm { key_name, key } => {
                let prefix = format!("k8s:enc:aesgcm:v1:{key_name}:");
                let body = stored
                    .strip_prefix(prefix.as_bytes())
                    .ok_or_else(|| format!("missing expected prefix `{prefix}`"))?;
                let (nonce_slice, ct) = body
                    .split_at_checked(AESGCM_NONCE)
                    .ok_or_else(|| "AES-GCM payload shorter than 12-byte nonce".to_owned())?;
                let nonce = Nonce::try_assume_unique_for_key(nonce_slice)
                    .map_err(|_e| "AES-GCM nonce length mismatch".to_owned())?;
                let lsk = aes_gcm_key(key)?;
                let mut in_out = Zeroizing::new(ct.to_vec());
                let plain = lsk
                    .open_in_place(nonce, Aad::from(storage_key), &mut in_out)
                    .map_err(|_e| "AES-GCM open failed: authentication error".to_owned())?;
                Ok(plain.to_vec())
            }
        }
    }
}

/// One `EncryptionConfiguration` resource selector, as upstream
/// `schema.ParseGroupResource` splits it at the first `.`: `secrets` ->
/// (`""`, `secrets`), `widgets.example.com` -> (`example.com`, `widgets`),
/// `*.` -> (`""`, `*`) (every core resource), `*.apps` -> (`apps`, `*`),
/// `*.*` -> (`*`, `*`). So `*.secrets` selects the (nonexistent) API group
/// `secrets`, never core Secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Selector {
    group: String,
    resource: String,
}

impl Selector {
    /// Parses and validates one selector like upstream
    /// `apiserver/pkg/apis/apiserver/validation` (`starResourceErr`,
    /// `resourceNameErr`, `eventsGroupErr`, `extensionsGroupErr`).
    fn parse(s: &str) -> Result<Self, Error> {
        let bad = |why: &str| {
            Err(Error::new(
                ErrorKind::Corrupt,
                format!("K3s EncryptionConfiguration resource `{s}`: {why}"),
            ))
        };
        if s == "*" {
            return bad("use `*.` to select all core resources or `*.*` to select all resources");
        }
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_uppercase() || b == b'/') {
            return bad("must be a lowercase resource or group-resource");
        }
        let (resource, group) = s.split_once('.').unwrap_or((s, ""));
        if resource.is_empty()
            || (resource.contains('*') && resource != "*")
            || (group.contains('*') && group != "*")
            || (group == "*" && resource != "*")
        {
            return bad("unsupported wildcard");
        }
        if group == "events.k8s.io" {
            return bad("events.k8s.io Events are stored as core `events`: select `events`");
        }
        if group == "extensions" {
            return bad("the `extensions` group has been removed");
        }
        Ok(Self {
            group: group.to_owned(),
            resource: resource.to_owned(),
        })
    }

    fn matches(&self, group: &str, resource: &str) -> bool {
        (self.group == "*" && self.resource == "*")
            || (self.group == group && (self.resource == "*" || self.resource == resource))
    }
}

/// One `EncryptionConfiguration` rule: its resource selectors and its write
/// (first) provider. Later providers only decrypt and never affect what the
/// export writes.
#[derive(Clone)]
struct EncryptionRule {
    selectors: Vec<Selector>,
    write: K3sSecretTarget,
}

/// A parsed K3s `apiserver.config.k8s.io/v1` `EncryptionConfiguration`
/// (F-048, Astra rc1 #8): every exported resource (built-ins, CRDs and custom
/// resources alike) is written with the write provider of the FIRST rule
/// that selects it, and is plaintext (`identity`) if none does, exactly like
/// the target `kube-apiserver`
/// (`apiserver/pkg/server/options/encryptionconfig/config.go`
/// `getTransformerOverrides` + `transformerFromOverrides`).
///
/// Fails closed, before anything is written: a rule masked by an earlier
/// `*.<group>` / `*.` / `*.*` wildcard (upstream refuses to start: "resource
/// is masked by earlier rule"), an invalid selector (`*`, uppercase), an
/// empty rule, or a write provider this tool does not implement (e.g.
/// `kms`) on ANY rule.
#[derive(Clone)]
pub struct K3sEncryptionConfig {
    rules: Vec<EncryptionRule>,
    /// Whether any provider (in any position) carries inline `keys`.
    inline_keys: bool,
}

impl core::fmt::Debug for K3sEncryptionConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut l = f.debug_list();
        for r in &self.rules {
            l.entry(&(&r.selectors, r.write.mode_name()));
        }
        l.finish()
    }
}

impl K3sEncryptionConfig {
    /// Reads and parses a K3s `EncryptionConfiguration` JSON file. A
    /// configuration carrying inline key material (any provider with `keys`)
    /// must be private (no group/other bits, like K3s's own `0600`
    /// `encryption-config.json`), exactly as a standalone key file (F-052).
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let label = "K3s encryption config";
        let (raw, mode) = read_regular_file(path, MAX_ENC_CONFIG_BYTES, false, label)?;
        let cfg = Self::parse_json(&raw)?;
        if cfg.inline_keys && mode & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "{label} `{}` contains inline keys and must not be accessible by group/other (chmod 600)",
                    path.display()
                ),
            ));
        }
        Ok(cfg)
    }

    /// Parses a K3s `EncryptionConfiguration` JSON payload.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, Error> {
        let doc: Value = serde_json::from_slice(bytes).map_err(|e| {
            Error::new(
                ErrorKind::Corrupt,
                format!("parse K3s EncryptionConfiguration JSON: {e}"),
            )
        })?;
        let obj = doc.as_object().ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "K3s EncryptionConfiguration root must be a JSON object",
            )
        })?;
        let kind = obj.get("kind").and_then(Value::as_str).unwrap_or_default();
        let av = obj
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind != "EncryptionConfiguration" || av != "apiserver.config.k8s.io/v1" {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "expected apiserver.config.k8s.io/v1 EncryptionConfiguration, got {av:?} {kind:?}"
                ),
            ));
        }
        let resources = obj
            .get("resources")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "K3s EncryptionConfiguration missing `resources` array",
                )
            })?;
        let inline_keys = resources
            .iter()
            .filter_map(|r| r.get("providers").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(|p| p.values())
            .any(|cfg| cfg.get("keys").is_some());
        let mut rules: Vec<EncryptionRule> = Vec::with_capacity(resources.len());
        for (i, rule) in resources.iter().enumerate() {
            let sels = rule
                .get("resources")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::Corrupt,
                        format!("K3s EncryptionConfiguration rule {i} has no `resources`"),
                    )
                })?;
            let mut selectors = Vec::with_capacity(sels.len());
            for sel in sels {
                let sel = Selector::parse(sel.as_str().unwrap_or_default())?;
                // Upstream `config.go`: a selector after an earlier
                // `*.<group>` or `*.*` would be masked; the target refuses it.
                let masked = rules
                    .iter()
                    .flat_map(|r| &r.selectors)
                    .chain(&selectors)
                    .find(|m| m.resource == "*" && (m.group == "*" || m.group == sel.group));
                if let Some(m) = masked {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        format!(
                            "K3s EncryptionConfiguration resource `{}.{}` is masked by earlier rule `{}.{}`",
                            sel.resource, sel.group, m.resource, m.group
                        ),
                    ));
                }
                selectors.push(sel);
            }
            let providers = rule
                .get("providers")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::Corrupt,
                        format!("K3s EncryptionConfiguration rule {i} missing `providers` array"),
                    )
                })?;
            let first = providers.first().ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    format!("K3s EncryptionConfiguration rule {i} has empty `providers`"),
                )
            })?;
            let write = K3sSecretTarget::parse_write_provider(first)?;
            rules.push(EncryptionRule { selectors, write });
        }
        Ok(Self { rules, inline_keys })
    }

    /// The write provider of the first rule selecting `resource.group`
    /// (`group` empty for the core group); `None` = no rule (plaintext).
    #[must_use]
    pub fn resolve(&self, group: &str, resource: &str) -> Option<&K3sSecretTarget> {
        self.rules
            .iter()
            .find(|r| r.selectors.iter().any(|s| s.matches(group, resource)))
            .map(|r| &r.write)
    }

    /// The write provider for core `secrets` under this configuration (F-101,
    /// Astra rc2 #4): the first rule selecting them, else the default
    /// `identity` transformer, exactly like the target `kube-apiserver` (a
    /// resource no rule lists is stored unencrypted). The configuration stays
    /// authoritative for EVERY resource, so a ConfigMap-only rule set keeps
    /// encrypting ConfigMaps while Secrets are written as K3s itself would
    /// store them; see [`Self::selects_secrets`] to tell the two apart.
    #[must_use]
    pub fn secrets_target(&self) -> &K3sSecretTarget {
        self.resolve("", "secrets").unwrap_or(&IDENTITY_TARGET)
    }

    /// Whether some rule selects core `secrets` (`false` = default identity).
    #[must_use]
    pub fn selects_secrets(&self) -> bool {
        self.resolve("", "secrets").is_some()
    }
}

/// The upstream default transformer for a resource no rule selects.
static IDENTITY_TARGET: K3sSecretTarget = K3sSecretTarget::Identity;

fn aes_gcm_key(key: &[u8]) -> Result<LessSafeKey, String> {
    let alg = match key.len() {
        16 => &AES_128_GCM,
        32 => &AES_256_GCM,
        n => {
            return Err(format!(
                "invalid AES-GCM key length {n} bytes (expected 16 or 32)"
            ));
        }
    };
    let unbound =
        UnboundKey::new(alg, key).map_err(|_e| "failed initializing AES-GCM key".to_owned())?;
    Ok(LessSafeKey::new(unbound))
}

/// Complete RustKube KMS decrypt + K3s re-encrypt pipeline.
pub struct SecretPipeline {
    kms: Option<EncryptionConfig>,
    /// Write provider of core `secrets`.
    target: K3sSecretTarget,
    /// Full target rule set (`--k3s-encryption-config`); `None` for an
    /// explicit `--target-provider`, which only configures Secrets.
    config: Option<K3sEncryptionConfig>,
}

impl core::fmt::Debug for SecretPipeline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretPipeline")
            .field("has_kms", &self.kms.is_some())
            .field("target", &self.target)
            .field("config", &self.config)
            .finish()
    }
}

impl SecretPipeline {
    /// Builds a Secrets pipeline from an optional RustKube [`KmsConfig`] and an
    /// explicit target [`K3sSecretTarget`]. Runs the KMS self-test immediately.
    pub fn new(kms_cfg: Option<&KmsConfig>, target: K3sSecretTarget) -> Result<Self, Error> {
        Ok(Self {
            kms: Self::kms(kms_cfg)?,
            target,
            config: None,
        })
    }

    /// Builds a pipeline whose targets come from a whole K3s
    /// [`K3sEncryptionConfig`]: Secrets and every other exported resource are
    /// written with the first rule selecting them (F-048), or identity when
    /// no rule does (F-101).
    pub fn with_encryption_config(
        kms_cfg: Option<&KmsConfig>,
        config: K3sEncryptionConfig,
    ) -> Result<Self, Error> {
        Ok(Self {
            kms: Self::kms(kms_cfg)?,
            target: config.secrets_target().clone(),
            config: Some(config),
        })
    }

    fn kms(kms_cfg: Option<&KmsConfig>) -> Result<Option<EncryptionConfig>, Error> {
        Ok(match kms_cfg {
            Some(cfg) => {
                let enc = build_encryption_config(cfg).map_err(|e| {
                    Error::new(
                        ErrorKind::Refused,
                        format!("initialize RustKube KMS decryptor: {e}"),
                    )
                })?;
                Some(enc)
            }
            None => None,
        })
    }

    /// Builds an explicit `identity` (plaintext) target pipeline with no RustKube KMS.
    #[must_use]
    pub fn identity_no_kms() -> Self {
        Self {
            kms: None,
            target: K3sSecretTarget::Identity,
            config: None,
        }
    }

    /// Loads a RustKube `--kms-config` JSON file via `rustkube-server-single`.
    pub fn load_kms_config(path: &Path) -> Result<KmsConfig, Error> {
        parse_kms_config_file(path).map_err(|e| {
            Error::new(
                ErrorKind::Refused,
                format!("load RustKube KMS config `{}`: {e}", path.display()),
            )
        })
    }

    /// Stable target encryption mode label.
    #[must_use]
    pub fn mode_name(&self) -> String {
        self.target.mode_name()
    }

    /// Expected prefix on exported Secrets (`None` for plaintext).
    #[must_use]
    pub fn expected_prefix(&self) -> Option<String> {
        self.target.expected_prefix()
    }

    /// Decrypts a stored Secret if it carries `k8s:enc:`; fails closed if
    /// encrypted without KMS config or if authentication fails.
    pub fn decrypt(&self, storage_key: &[u8], raw: &[u8]) -> Result<(Vec<u8>, bool), String> {
        if !raw.starts_with(b"k8s:enc:") {
            return Ok((raw.to_vec(), false));
        }
        let Some(kms) = &self.kms else {
            return Err(
                "Secret is encrypted at rest (`k8s:enc:`): pass RustKube KMS decryption config (--kms-key-file, --kms-config, or --kms-socket)"
                    .to_owned(),
            );
        };
        let dec = kms
            .decrypt_value(storage_key, &Bytes::copy_from_slice(raw))
            .map_err(|e| format!("RustKube KMS decrypt failed: {e}"))?;
        Ok((dec.value.to_vec(), true))
    }

    /// Encrypts plaintext `Secret` bytes for K3s storage.
    pub fn encrypt(&self, storage_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.target.encrypt(storage_key, plaintext)
    }

    /// Encodes one exported non-Secret value of `resource.group` stored at
    /// the TARGET key `storage_key` (the AES-GCM AAD): encrypted with the
    /// first matching rule's write provider, else unchanged. Returns the
    /// value and its expected `k8s:enc:` prefix (`None` = plaintext).
    pub fn encode_resource(
        &self,
        group: &str,
        resource: &str,
        storage_key: &[u8],
        value: Vec<u8>,
    ) -> Result<(Vec<u8>, Option<String>), String> {
        match self
            .config
            .as_ref()
            .and_then(|c| c.resolve(group, resource))
        {
            None | Some(K3sSecretTarget::Identity) => Ok((value, None)),
            Some(t) => Ok((t.encrypt(storage_key, &value)?, t.expected_prefix())),
        }
    }
}

/// Opens `path` once for a key / configuration read (F-052, Astra rc1 #12):
/// `O_NOFOLLOW` (a symlink is refused, never followed) and `O_NONBLOCK` (a
/// FIFO or device cannot stall the open). Every check is then made on this
/// descriptor ([`read_checked_fd`]), so a file swapped in after the open is
/// never consumed.
fn open_nofollow(path: &Path, label: &str) -> Result<fs::File, Error> {
    use rustix::fs::{Mode, OFlags};
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => Ok(fs::File::from(fd)),
        Err(rustix::io::Errno::LOOP) => Err(Error::new(
            ErrorKind::Refused,
            format!(
                "{label} `{}` is a symlink: pass the real file",
                path.display()
            ),
        )),
        Err(e) => Err(Error::new(
            ErrorKind::Io,
            format!("open {label} `{}`: {e}", path.display()),
        )),
    }
}

/// Checks the OPEN descriptor `f` (regular file, at most `max_bytes`, and
/// no group/other permission bits when `require_private`) and reads at most
/// `max_bytes` from it. Returns the bytes and the file's permission bits.
fn read_checked_fd(
    f: fs::File,
    path: &Path,
    max_bytes: u64,
    require_private: bool,
    label: &str,
) -> Result<(Zeroizing<Vec<u8>>, u32), Error> {
    use std::io::Read as _;
    let refused = |why: String| {
        Err(Error::new(
            ErrorKind::Refused,
            format!("{label} `{}` {why}", path.display()),
        ))
    };
    let meta = f.metadata().map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("stat {label} `{}`: {e}", path.display()),
        )
    })?;
    if !meta.is_file() || meta.len() > max_bytes {
        return refused(format!(
            "must be a regular file of at most {max_bytes} bytes"
        ));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if require_private && mode & 0o077 != 0 {
        return refused("must not be accessible by group/other (chmod 600)".to_owned());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("read {label} `{}`: {e}", path.display()),
            )
        })?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return refused(format!("grew past {max_bytes} bytes while being read"));
    }
    Ok((raw, mode))
}

fn read_regular_file(
    path: &Path,
    max_bytes: u64,
    require_private: bool,
    label: &str,
) -> Result<(Zeroizing<Vec<u8>>, u32), Error> {
    let f = open_nofollow(path, label)?;
    read_checked_fd(f, path, max_bytes, require_private, label)
}

fn validate_key_name(name: &str, provider: &str) -> Result<String, Error> {
    if !name.is_empty()
        && name.len() <= 128
        && !name.contains(':')
        && name.bytes().all(|b| b.is_ascii_graphic())
    {
        return Ok(name.to_owned());
    }
    Err(Error::new(
        ErrorKind::Corrupt,
        format!("K3s `{provider}` key has invalid or missing `name`"),
    ))
}

fn parse_first_key(
    cfg: &Value,
    provider: &str,
    valid_lens: &[usize],
) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
    let keys = cfg.get("keys").and_then(Value::as_array).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` provider missing `keys` array"),
        )
    })?;
    let first = keys.first().and_then(Value::as_object).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` provider has empty `keys` array"),
        )
    })?;
    let raw_name = first
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let name = validate_key_name(raw_name, provider)?;
    let b64 = first.get("secret").and_then(Value::as_str).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` key `{name}` missing `secret`"),
        )
    })?;
    let raw = Zeroizing::new(decode_base64_std(b64).map_err(|msg| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` key `{name}` invalid base64: {msg}"),
        )
    })?);
    if !valid_lens.contains(&raw.len()) {
        return Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "K3s `{provider}` key `{name}` has unsupported length {} bytes (expected one of {valid_lens:?})",
                raw.len()
            ),
        ));
    }
    Ok((name, raw))
}

/// Decodes a `--target-key-file` payload (F-049, Astra rc1 #9): never guesses
/// between encodings. With an explicit `encoding` the file is decoded exactly
/// that way (hex / base64 text may end in whitespace such as one newline;
/// raw bytes are taken verbatim). Without one, every interpretation yielding
/// a valid key length (raw bytes, hex text, base64 text) is computed and the
/// file is accepted only if exactly one exists: e.g. a 32-character hex file
/// is both a 16-byte hex key and a 32-byte raw key (and a 24-byte base64
/// one), so it is refused until `--target-key-encoding` says which.
fn decode_key_file_bytes(
    raw: &[u8],
    provider: &str,
    valid_lens: &[usize],
    encoding: Option<KeyEncoding>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let text = core::str::from_utf8(raw).ok().map(str::trim_end);
    let decode = |e: KeyEncoding| -> Option<Zeroizing<Vec<u8>>> {
        let key = match e {
            KeyEncoding::Raw => raw.to_vec(),
            KeyEncoding::Hex => decode_hex(text?)?,
            KeyEncoding::Base64 => decode_base64_std(text?).ok()?,
        };
        let key = Zeroizing::new(key);
        valid_lens.contains(&key.len()).then_some(key)
    };
    if let Some(e) = encoding {
        return decode(e).ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                format!(
                    "target `{provider}` key file is not a {} key of length {valid_lens:?} bytes",
                    e.name()
                ),
            )
        });
    }
    let mut found: Vec<(KeyEncoding, Zeroizing<Vec<u8>>)> =
        [KeyEncoding::Raw, KeyEncoding::Hex, KeyEncoding::Base64]
            .into_iter()
            .filter_map(|e| decode(e).map(|k| (e, k)))
            .collect();
    // Nested, not a let-chain (MSRV 1.85).
    if found.len() == 1 {
        if let Some((_, key)) = found.pop() {
            return Ok(key);
        }
    }
    match found.len() {
        0 => Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "target `{provider}` key file has invalid length or encoding (expected a raw, hex, or base64 key of length {valid_lens:?} bytes)"
            ),
        )),
        _ => {
            let names: Vec<&str> = found.iter().map(|(e, _)| e.name()).collect();
            Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "target `{provider}` key file is ambiguous: it is a valid {} key; pass --target-key-encoding raw|hex|base64",
                    names.join(" or ")
                ),
            ))
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let (Some(&hi), Some(&lo)) = (pair.first(), pair.get(1)) else {
            return None;
        };
        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, &'static str> {
    let s = input.trim().as_bytes();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return Err("length must be a non-zero multiple of 4");
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    let chunks = s.chunks_exact(4);
    let total = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let (Some(&c0), Some(&c1), Some(&c2), Some(&c3)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            return Err("short base64 quantum");
        };
        let v0 = b64_val(c0).ok_or("invalid base64 character")?;
        let v1 = b64_val(c1).ok_or("invalid base64 character")?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || idx + 1 != total {
                return Err("malformed base64 padding");
            }
            if (v1 & 0x0f) != 0 {
                return Err("non-zero canonical padding bits");
            }
        } else {
            let v2 = b64_val(c2).ok_or("invalid base64 character")?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 == b'=' {
                if idx + 1 != total {
                    return Err("malformed base64 padding");
                }
                if (v2 & 0x03) != 0 {
                    return Err("non-zero canonical padding bits");
                }
            } else {
                let v3 = b64_val(c3).ok_or("invalid base64 character")?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

// ------------------------- RustCrypto constant-time AES-CBC & XSalsa20Poly1305

/// Encrypts `plaintext` with constant-time RustCrypto AES-128/192/256-CBC and
/// PKCS#7 padding (`aes` + `cbc` crates).
pub(crate) fn aes_cbc_encrypt(
    key: &[u8],
    iv: &[u8; AES_BLOCK],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    match key.len() {
        16 => {
            let enc = cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
                .map_err(|_e| "failed initializing AES-128-CBC encryptor".to_owned())?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        24 => {
            let enc = cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
                .map_err(|_e| "failed initializing AES-192-CBC encryptor".to_owned())?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        32 => {
            let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_e| "failed initializing AES-256-CBC encryptor".to_owned())?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        n => Err(format!(
            "invalid AES-CBC key length {n} bytes (expected 16, 24, or 32)"
        )),
    }
}

/// Decrypts `ciphertext` with constant-time RustCrypto AES-128/192/256-CBC and
/// validates PKCS#7 padding.
pub(crate) fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8; AES_BLOCK],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(AES_BLOCK) {
        return Err("AES-CBC ciphertext must be a non-empty multiple of 16 bytes".to_owned());
    }
    let res = match key.len() {
        16 => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_e| "failed initializing AES-128-CBC decryptor".to_owned())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
        24 => cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
            .map_err(|_e| "failed initializing AES-192-CBC decryptor".to_owned())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
        32 => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_e| "failed initializing AES-256-CBC decryptor".to_owned())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
        n => {
            return Err(format!(
                "invalid AES-CBC key length {n} bytes (expected 16, 24, or 32)"
            ));
        }
    };
    res.map_err(|_e| "AES-CBC decrypt failed: invalid PKCS#7 padding".to_owned())
}

/// Encrypts `plaintext` with RustCrypto `XSalsa20Poly1305` (NaCl `secretbox`).
/// Output is `16-byte Poly1305 MAC || ciphertext`, matching Go's
/// `golang.org/x/crypto/nacl/secretbox.Seal`.
pub(crate) fn secretbox_encrypt(
    key: &[u8],
    nonce: &[u8; SECRETBOX_NONCE],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    if key.len() != SECRETBOX_KEY {
        return Err(format!(
            "invalid secretbox key length {} bytes (expected {SECRETBOX_KEY})",
            key.len()
        ));
    }
    let cipher = XSalsa20Poly1305::new_from_slice(key)
        .map_err(|_e| "failed initializing XSalsa20Poly1305 secretbox key".to_owned())?;
    cipher
        .encrypt(SecretboxNonce::from_slice(nonce), plaintext)
        .map_err(|_e| "secretbox encrypt failed".to_owned())
}

/// Decrypts and authenticates `ciphertext` (`16-byte MAC || ct`) with RustCrypto
/// `XSalsa20Poly1305` (NaCl `secretbox`).
pub(crate) fn secretbox_decrypt(
    key: &[u8],
    nonce: &[u8; SECRETBOX_NONCE],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if key.len() != SECRETBOX_KEY {
        return Err(format!(
            "invalid secretbox key length {} bytes (expected {SECRETBOX_KEY})",
            key.len()
        ));
    }
    let cipher = XSalsa20Poly1305::new_from_slice(key)
        .map_err(|_e| "failed initializing XSalsa20Poly1305 secretbox key".to_owned())?;
    cipher
        .decrypt(SecretboxNonce::from_slice(nonce), ciphertext)
        .map_err(|_e| "secretbox decrypt failed: authentication error".to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

    use std::os::unix::fs::PermissionsExt;

    use aes::cipher::BlockEncrypt as _;
    use rk_api_core::Secret;
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::ApiKind;

    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        decode_hex(s).unwrap()
    }

    /// Official NIST FIPS-197 Appendix C.1 (AES-128), C.2 (AES-192), C.3 (AES-256)
    /// regression test against RustCrypto `aes`.
    #[test]
    fn fips197_official_block_vectors() {
        let pt: [u8; 16] = hex_to_bytes("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();

        let k128 = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
        let mut b128 = aes::Block::from(pt);
        Aes128::new_from_slice(&k128)
            .unwrap()
            .encrypt_block(&mut b128);
        assert_eq!(
            rk_raft_store_snapshot::hex(&b128),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );

        let k192 = hex_to_bytes("000102030405060708090a0b0c0d0e0f1011121314151617");
        let mut b192 = aes::Block::from(pt);
        Aes192::new_from_slice(&k192)
            .unwrap()
            .encrypt_block(&mut b192);
        assert_eq!(
            rk_raft_store_snapshot::hex(&b192),
            "dda97ca4864cdfe06eaf70a0ec0d7191"
        );

        let k256 = hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut b256 = aes::Block::from(pt);
        Aes256::new_from_slice(&k256)
            .unwrap()
            .encrypt_block(&mut b256);
        assert_eq!(
            rk_raft_store_snapshot::hex(&b256),
            "8ea2b7ca516745bfeafc49904b496089"
        );
    }

    /// Official NIST SP 800-38A F.2.5 CBC-AES256 vector + PKCS#7 padding lengths
    /// and round-trip decrypt across AES-128, AES-192, and AES-256.
    #[test]
    fn nist_sp800_38a_cbc_aes256_vector_and_pkcs7_padding() {
        let key = hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv: [u8; 16] = hex_to_bytes("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let pt = hex_to_bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let ct = aes_cbc_encrypt(&key, &iv, &pt).unwrap();
        // Two 16-byte data blocks + one full 16-byte PKCS#7 padding block (0x10 * 16).
        assert_eq!(ct.len(), 48);
        assert_eq!(
            rk_raft_store_snapshot::hex(&ct[..32]),
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        );
        assert_eq!(aes_cbc_decrypt(&key, &iv, &ct).unwrap(), pt);

        // Verify PKCS#7 block rounding for all boundary lengths (0, 1, 15, 16, 17, 31, 32)
        // across 128-, 192-, and 256-bit keys.
        for klen in [16usize, 24, 32] {
            let k = &key[..klen];
            for (len, want_ct_len) in [
                (0usize, 16usize),
                (1, 16),
                (15, 16),
                (16, 32),
                (17, 32),
                (31, 32),
                (32, 48),
            ] {
                let msg: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
                let c = aes_cbc_encrypt(k, &iv, &msg).unwrap();
                assert_eq!(c.len(), want_ct_len, "klen={klen} len={len}");
                assert_eq!(aes_cbc_decrypt(k, &iv, &c).unwrap(), msg);
            }
        }
    }

    /// Official NaCl / `golang.org/x/crypto/nacl/secretbox` (`TestSecretBox`)
    /// known-answer test vector for XSalsa20Poly1305.
    #[test]
    fn nacl_secretbox_known_answer_vector() {
        let key = [1u8; 32];
        let nonce = [2u8; 24];
        let message = [3u8; 64];
        let sealed = secretbox_encrypt(&key, &nonce, &message).unwrap();
        assert_eq!(
            rk_raft_store_snapshot::hex(&sealed),
            "8442bc313f4626f1359e3b50122b6ce6fe66ddfe7d39d14e637eb4fd5b45beadab55198df6ab5368439792a23c87db70acb6156dc5ef957ac04f6276cf6093b84be77ff0849cc33e34b7254d5a8f65ad"
        );
        assert_eq!(
            secretbox_decrypt(&key, &nonce, &sealed).unwrap(),
            message.as_slice()
        );
    }

    #[test]
    fn kms_decrypt_and_reencrypt_to_k3s_identity_aescbc_secretbox_and_aesgcm() {
        let dir =
            std::env::temp_dir().join(format!("rk-export-secrets-test-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let kek_path = dir.join("kms.key");
        fs::write(
            &kek_path,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o600)).unwrap();

        let kms_cfg = KmsConfig::key_file(&kek_path);
        let enc_cfg = build_encryption_config(&kms_cfg).unwrap();

        let mut sec = Secret {
            metadata: ObjectMeta {
                name: "db-creds".to_owned(),
                namespace: "default".to_owned(),
                uid: "uid-sec-kms".to_owned(),
                ..ObjectMeta::default()
            },
            data: Some(std::collections::BTreeMap::from([(
                "pass".to_owned(),
                Some(b"s3cr3t-val".to_vec()),
            )])),
            type_: "Opaque".to_owned(),
            ..Secret::default()
        };
        sec.stamp_type_meta();
        let mut plain = Vec::new();
        sec.encode_for_storage(&mut plain).unwrap();
        let key = b"/registry/secrets/default/db-creds";
        let kms_ct = enc_cfg
            .encrypt_value(key, &Bytes::copy_from_slice(&plain))
            .unwrap();
        assert!(kms_ct.starts_with(b"k8s:enc:kms:v2:local-kms:"));

        // 1. Decrypt to K3s identity (plaintext).
        let pipe_id = SecretPipeline::new(Some(&kms_cfg), K3sSecretTarget::Identity).unwrap();
        let (dec, was_enc) = pipe_id.decrypt(key, &kms_ct).unwrap();
        assert!(was_enc);
        assert_eq!(dec, plain);
        assert_eq!(pipe_id.encrypt(key, &dec).unwrap(), plain);

        // 32-byte key "0123456789abcdef0123456789abcdef" in base64:
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

        // 2. Decrypt to K3s aescbc and round-trip decrypt.
        let k3s_cbc_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "aescbc": { "keys": [{ "name": "aescbckey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        });
        let target_cbc =
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&k3s_cbc_json).unwrap())
                .unwrap();
        assert_eq!(target_cbc.mode_name(), "aescbc:v1:aescbckey");
        assert_eq!(
            target_cbc.expected_prefix().as_deref(),
            Some("k8s:enc:aescbc:v1:aescbckey:")
        );
        let out_cbc = target_cbc.encrypt(key, &dec).unwrap();
        assert!(out_cbc.starts_with(b"k8s:enc:aescbc:v1:aescbckey:"));
        assert_eq!(target_cbc.decrypt(key, &out_cbc).unwrap(), plain);

        // 3. Decrypt to K3s secretbox and round-trip decrypt (both JSON config and key file).
        let k3s_sb_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "secretbox": { "keys": [{ "name": "secretboxkey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        });
        let target_sb =
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&k3s_sb_json).unwrap())
                .unwrap();
        assert_eq!(target_sb.mode_name(), "secretbox:v1:secretboxkey");
        assert_eq!(
            target_sb.expected_prefix().as_deref(),
            Some("k8s:enc:secretbox:v1:secretboxkey:")
        );
        let out_sb = target_sb.encrypt(key, &dec).unwrap();
        let sb_prefix = b"k8s:enc:secretbox:v1:secretboxkey:";
        assert!(out_sb.starts_with(sb_prefix));
        // 24-byte nonce + 16-byte Poly1305 MAC + plaintext length.
        assert_eq!(out_sb.len(), sb_prefix.len() + 24 + 16 + plain.len());
        assert_eq!(target_sb.decrypt(key, &out_sb).unwrap(), plain);

        let sb_key_file = dir.join("sb.key");
        fs::write(&sb_key_file, format!("{b64_32}\n")).unwrap();
        fs::set_permissions(&sb_key_file, fs::Permissions::from_mode(0o600)).unwrap();
        let target_sb_file = K3sSecretTarget::from_provider_and_key_file(
            "secretbox",
            Some(&sb_key_file),
            Some("secretboxkey"),
            None,
        )
        .unwrap();
        assert_eq!(target_sb_file.decrypt(key, &out_sb).unwrap(), plain);

        // 4. Decrypt to K3s aesgcm and verify decryption with ring + storage_key AAD.
        let k3s_gcm_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "aesgcm": { "keys": [{ "name": "gcmkey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        });
        let target_gcm =
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&k3s_gcm_json).unwrap())
                .unwrap();
        let out_gcm = target_gcm.encrypt(key, &dec).unwrap();
        assert!(out_gcm.starts_with(b"k8s:enc:aesgcm:v1:gcmkey:"));
        assert_eq!(target_gcm.decrypt(key, &out_gcm).unwrap(), plain);

        drop(fs::remove_dir_all(&dir));
    }

    /// Policy 21 negative test: unknown first (write) provider, missing secrets
    /// rule, multi-provider primary object, and unsupported `--target-provider`
    /// are all refused fail-closed.
    #[test]
    fn negative_unknown_first_provider_refused() {
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

        // Unknown first provider even when a supported provider (`aescbc`) is second.
        let kms_first = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "kms": { "apiVersion": "v2", "name": "vault", "endpoint": "unix:///tmp/kms.sock" } },
                    { "aescbc": { "keys": [{ "name": "k", "secret": b64_32 }] } }
                ]
            }]
        });
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&kms_first).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );

        let unknown_first = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "chacha_custom": {} },
                    { "identity": {} }
                ]
            }]
        });
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&unknown_first).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );

        // Primary provider object declaring multiple providers is ambiguous -> refused.
        let ambiguous = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [{ "kms": {}, "identity": {} }]
            }]
        });
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&ambiguous).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // F-101: a config without any rule matching `secrets` stores them with
        // the upstream default `identity` transformer (never a refusal that
        // pushes the operator to drop the config).
        let no_secrets_rule = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["configmaps"],
                "providers": [{ "identity": {} }]
            }]
        });
        assert!(matches!(
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&no_secrets_rule).unwrap())
                .unwrap(),
            K3sSecretTarget::Identity
        ));

        // Unsupported explicit `--target-provider` refused.
        assert_eq!(
            K3sSecretTarget::from_provider_and_key_file("kms", None, None, None)
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );
    }

    /// Policy 21 negative test: wrong key lengths are refused across all
    /// providers (JSON config, key file, and direct cipher helpers).
    #[test]
    fn negative_wrong_key_length_refused() {
        // 15 bytes -> base64 "MDEyMzQ1Njc4OWFiY2Rl" (20 chars)
        let b64_15 = "MDEyMzQ1Njc4OWFiY2Rl";
        // 16 bytes -> base64 "MDEyMzQ1Njc4OWFiY2RlZg=="
        let b64_16 = "MDEyMzQ1Njc4OWFiY2RlZg==";
        // 24 bytes -> base64 "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
        let b64_24 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3";

        let make_cfg = |prov: &str, secret: &str| {
            serde_json::to_vec(&serde_json::json!({
                "apiVersion": "apiserver.config.k8s.io/v1",
                "kind": "EncryptionConfiguration",
                "resources": [{
                    "resources": ["secrets"],
                    "providers": [{ prov: { "keys": [{ "name": "k1", "secret": secret }] } }]
                }]
            }))
            .unwrap()
        };

        // aescbc requires 16, 24, or 32 bytes.
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&make_cfg("aescbc", b64_15))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        // secretbox requires exactly 32 bytes (16 and 24 must fail).
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&make_cfg("secretbox", b64_16))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&make_cfg("secretbox", b64_24))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        // aesgcm requires 16 or 32 bytes (24 must fail).
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&make_cfg("aesgcm", b64_24))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Direct cipher helpers also reject wrong key lengths.
        let iv = [0u8; AES_BLOCK];
        let nonce = [0u8; SECRETBOX_NONCE];
        assert!(aes_cbc_encrypt(&[0u8; 15], &iv, b"hi").is_err());
        assert!(aes_cbc_encrypt(&[0u8; 31], &iv, b"hi").is_err());
        assert!(aes_cbc_decrypt(&[0u8; 33], &iv, &[0u8; 16]).is_err());
        assert!(secretbox_encrypt(&[0u8; 16], &nonce, b"hi").is_err());
        assert!(secretbox_decrypt(&[0u8; 31], &nonce, &[0u8; 32]).is_err());

        // Key file with wrong length refused.
        let dir = std::env::temp_dir().join(format!("rk-bad-keylen-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let bad_key = dir.join("short.key");
        fs::write(&bad_key, b"0123456789abcdef").unwrap(); // 16 bytes
        fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            K3sSecretTarget::from_provider_and_key_file("secretbox", Some(&bad_key), None, None)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        drop(fs::remove_dir_all(&dir));
    }

    /// Policy 21 negative test: tampered ciphertext is refused on decrypt for
    /// RustKube KMS, AES-CBC (padding/truncation), secretbox (Poly1305 MAC),
    /// and AES-GCM (tag and AAD mismatch).
    #[test]
    fn negative_tampered_ciphertext_on_decrypt_refused() {
        let key_bytes = Zeroizing::new(b"0123456789abcdef0123456789abcdef".to_vec());
        let storage_key = b"/registry/secrets/default/app";
        let plain = b"k8s\x00secret-payload-bytes-0123456789";

        // 1. Secretbox tamper: flip tag byte, ciphertext byte, nonce byte, or truncate.
        let sb = K3sSecretTarget::Secretbox {
            key_name: "sb1".to_owned(),
            key: key_bytes.clone(),
        };
        let sb_ct = sb.encrypt(storage_key, plain).unwrap();
        assert_eq!(sb.decrypt(storage_key, &sb_ct).unwrap(), plain);
        let pfx = b"k8s:enc:secretbox:v1:sb1:".len();
        for idx in [pfx, pfx + 24, sb_ct.len() - 1] {
            let mut tampered = sb_ct.clone();
            tampered[idx] ^= 0x01;
            assert!(
                sb.decrypt(storage_key, &tampered).is_err(),
                "secretbox accepted tampered byte at {idx}"
            );
        }
        assert!(sb.decrypt(storage_key, &sb_ct[..sb_ct.len() - 1]).is_err());

        // 2. AES-GCM tamper: flip ciphertext/tag byte or use wrong storage_key AAD.
        let gcm = K3sSecretTarget::AesGcm {
            key_name: "gcm1".to_owned(),
            key: key_bytes.clone(),
        };
        let gcm_ct = gcm.encrypt(storage_key, plain).unwrap();
        assert_eq!(gcm.decrypt(storage_key, &gcm_ct).unwrap(), plain);
        let mut gcm_bad = gcm_ct.clone();
        let last = gcm_bad.len() - 1;
        gcm_bad[last] ^= 0x01;
        assert!(gcm.decrypt(storage_key, &gcm_bad).is_err());
        assert!(
            gcm.decrypt(b"/registry/secrets/default/other", &gcm_ct)
                .is_err()
        );

        // 3. AES-CBC tamper: flip last-block padding byte, non-multiple length, or truncate.
        let cbc = K3sSecretTarget::AesCbc {
            key_name: "cbc1".to_owned(),
            key: key_bytes,
        };
        let cbc_ct = cbc.encrypt(storage_key, plain).unwrap();
        assert_eq!(cbc.decrypt(storage_key, &cbc_ct).unwrap(), plain);
        // Flipping a byte in the penultimate block corrupts the final PKCS#7 pad byte.
        let mut cbc_bad_pad = cbc_ct.clone();
        let penult_last = cbc_bad_pad.len() - AES_BLOCK - 1;
        cbc_bad_pad[penult_last] ^= 0x10;
        assert!(cbc.decrypt(storage_key, &cbc_bad_pad).is_err());
        assert!(
            cbc.decrypt(storage_key, &cbc_ct[..cbc_ct.len() - 1])
                .is_err()
        );

        // 4. RustKube KMS decrypt tamper + wrong storage key AAD.
        let dir = std::env::temp_dir().join(format!("rk-tamper-kms-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let kek_path = dir.join("kms.key");
        fs::write(
            &kek_path,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o600)).unwrap();
        let kms_cfg = KmsConfig::key_file(&kek_path);
        let enc_cfg = build_encryption_config(&kms_cfg).unwrap();
        let kms_ct = enc_cfg
            .encrypt_value(storage_key, &Bytes::copy_from_slice(plain))
            .unwrap();
        let pipe = SecretPipeline::new(Some(&kms_cfg), K3sSecretTarget::Identity).unwrap();
        let mut kms_bad = kms_ct.to_vec();
        let klast = kms_bad.len() - 1;
        kms_bad[klast] ^= 0x01;
        assert!(pipe.decrypt(storage_key, &kms_bad).is_err());
        assert!(
            pipe.decrypt(b"/registry/secrets/default/other", &kms_ct)
                .is_err()
        );
        drop(fs::remove_dir_all(&dir));
    }

    fn enc_config(rules: &serde_json::Value) -> Result<K3sEncryptionConfig, Error> {
        K3sEncryptionConfig::parse_json(
            &serde_json::to_vec(&serde_json::json!({
                "apiVersion": "apiserver.config.k8s.io/v1",
                "kind": "EncryptionConfiguration",
                "resources": rules
            }))
            .unwrap(),
        )
    }

    fn mode(c: &K3sEncryptionConfig, group: &str, resource: &str) -> Option<String> {
        c.resolve(group, resource).map(K3sSecretTarget::mode_name)
    }

    /// F-048 (Astra rc1 #8): the FIRST rule selecting a resource wins;
    /// `*.` is the core wildcard, `*.<group>` a group wildcard (so `*.secrets`
    /// is the API group `secrets`, never core Secrets), `*.*` everything.
    #[test]
    fn first_matching_rule_resolves_core_group_and_any_wildcards() {
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let c = enc_config(&serde_json::json!([
            { "resources": ["*.apps", "*.secrets"],
              "providers": [{ "secretbox": { "keys": [{ "name": "sb", "secret": b64_32 }] } }] },
            { "resources": ["widgets.example.com"],
              "providers": [{ "aesgcm": { "keys": [{ "name": "gcm", "secret": b64_32 }] } }] },
            { "resources": ["*."],
              "providers": [{ "aescbc": { "keys": [{ "name": "cbc", "secret": b64_32 }] } },
                            { "identity": {} }] },
            { "resources": ["*.*"], "providers": [{ "identity": {} }] }
        ]))
        .unwrap();
        assert_eq!(mode(&c, "", "secrets").as_deref(), Some("aescbc:v1:cbc"));
        assert_eq!(mode(&c, "", "configmaps").as_deref(), Some("aescbc:v1:cbc"));
        assert_eq!(mode(&c, "", "events").as_deref(), Some("aescbc:v1:cbc"));
        assert_eq!(
            mode(&c, "apps", "deployments").as_deref(),
            Some("secretbox:v1:sb")
        );
        assert_eq!(
            mode(&c, "secrets", "anything").as_deref(),
            Some("secretbox:v1:sb")
        );
        assert_eq!(
            mode(&c, "example.com", "widgets").as_deref(),
            Some("aesgcm:v1:gcm")
        );
        assert_eq!(
            mode(&c, "example.com", "gadgets").as_deref(),
            Some("identity")
        );
        assert_eq!(c.secrets_target().mode_name(), "aescbc:v1:cbc");

        // An exact resource repeated later never overrides the first rule.
        let dup = enc_config(&serde_json::json!([
            { "resources": ["configmaps"],
              "providers": [{ "aesgcm": { "keys": [{ "name": "first", "secret": b64_32 }] } }] },
            { "resources": ["configmaps", "secrets"],
              "providers": [{ "aescbc": { "keys": [{ "name": "second", "secret": b64_32 }] } }] }
        ]))
        .unwrap();
        assert_eq!(
            mode(&dup, "", "configmaps").as_deref(),
            Some("aesgcm:v1:first")
        );
        assert_eq!(
            mode(&dup, "", "secrets").as_deref(),
            Some("aescbc:v1:second")
        );
        // No rule: plaintext (upstream identity), Secrets included (F-101):
        // the `*.secrets` decoy selects the API group `secrets`, never core
        // Secrets, so they fall back to the default identity transformer.
        assert_eq!(mode(&dup, "apps", "deployments"), None);
        assert!(dup.selects_secrets());
        let only_decoy = enc_config(&serde_json::json!([
            { "resources": ["*.secrets"], "providers": [{ "identity": {} }] }
        ]))
        .unwrap();
        assert!(!only_decoy.selects_secrets());
        assert_eq!(only_decoy.secrets_target().mode_name(), "identity");
    }

    /// F-048: configurations the target refuses (masked rules, `*`,
    /// uppercase, `events.k8s.io`) or that this tool cannot honour (a `kms`
    /// write provider on ANY rule, even one unrelated to Secrets) are refused.
    #[test]
    fn negative_masked_invalid_or_unsupported_rules_refused() {
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let cbc =
            serde_json::json!([{ "aescbc": { "keys": [{ "name": "k", "secret": b64_32 }] } }]);
        let id = serde_json::json!([{ "identity": {} }]);
        let kind = |rules: serde_json::Value| enc_config(&rules).unwrap_err().kind();
        // `secrets` after the core wildcard / `*.*` would be masked.
        for first in ["*.", "*.*"] {
            let err = enc_config(&serde_json::json!([
                { "resources": [first], "providers": cbc },
                { "resources": ["secrets"], "providers": id }
            ]))
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt);
            assert!(err.to_string().contains("masked"), "{err}");
        }
        assert_eq!(
            kind(serde_json::json!([
                { "resources": ["*.apps"], "providers": cbc },
                { "resources": ["deployments.apps"], "providers": id }
            ])),
            ErrorKind::Corrupt
        );
        for bad in [
            "*",
            "Secrets",
            "events.events.k8s.io",
            "*.events.k8s.io",
            "secrets.*",
            "se*",
        ] {
            assert_eq!(
                kind(serde_json::json!([{ "resources": [bad], "providers": id }])),
                ErrorKind::Corrupt,
                "{bad}"
            );
        }
        assert_eq!(
            kind(serde_json::json!([
                { "resources": ["configmaps"],
                  "providers": [{ "kms": { "apiVersion": "v2", "name": "x", "endpoint": "unix:///k.sock" } }] },
                { "resources": ["secrets"], "providers": cbc }
            ])),
            ErrorKind::Unsupported
        );
        assert_eq!(
            kind(serde_json::json!([{ "resources": [], "providers": id }])),
            ErrorKind::Corrupt
        );
    }

    /// F-049 (Astra rc1 #9): a 32-character hex key file is a 16-byte hex
    /// key, a 32-byte raw key and (for AES-CBC) a 24-byte base64 key, so it
    /// is refused without `--target-key-encoding`; with `hex` it is the
    /// intended 16-byte key with and without a final newline.
    #[test]
    fn ambiguous_key_files_need_an_explicit_encoding() {
        let hex = "00112233445566778899aabbccddeeff";
        let want = hex_to_bytes(hex);
        let cbc: &[usize] = &[16, 24, 32];
        let gcm: &[usize] = &[16, 32];
        for body in [hex.to_owned(), format!("{hex}\n")] {
            let raw = body.as_bytes();
            assert_eq!(
                decode_key_file_bytes(raw, "aescbc", cbc, None)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Refused,
                "{body:?}"
            );
            for lens in [cbc, gcm] {
                let k = decode_key_file_bytes(raw, "aescbc", lens, Some(KeyEncoding::Hex)).unwrap();
                assert_eq!(&k[..], &want[..]);
            }
        }
        // Newline-free: also refused for AES-GCM (raw 32 vs hex 16).
        let err = decode_key_file_bytes(hex.as_bytes(), "aesgcm", gcm, None).unwrap_err();
        assert!(err.to_string().contains("ambiguous"), "{err}");
        // Explicit raw takes the bytes verbatim; a newline makes it invalid.
        let raw32 = decode_key_file_bytes(hex.as_bytes(), "aesgcm", gcm, Some(KeyEncoding::Raw));
        assert_eq!(&raw32.unwrap()[..], hex.as_bytes());
        let nl = format!("{hex}\n");
        assert_eq!(
            decode_key_file_bytes(nl.as_bytes(), "aesgcm", gcm, Some(KeyEncoding::Raw))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        // Unambiguous encodings still decode without the flag.
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n";
        let k = decode_key_file_bytes(b64_32.as_bytes(), "secretbox", &[32], None).unwrap();
        assert_eq!(&k[..], b"0123456789abcdef0123456789abcdef");
        assert_eq!(KeyEncoding::parse("hex").unwrap(), KeyEncoding::Hex);
        assert!(KeyEncoding::parse("auto").is_err());
    }

    /// F-052 (Astra rc1 #12): every check binds to the descriptor that is
    /// read. Deterministic replacement fixture: after the open, the path is
    /// atomically replaced by another (group-readable) file; the checked
    /// descriptor still yields the original bytes and the replacement is
    /// never consumed. Symlinks, FIFOs (without blocking) and directories
    /// are refused; group-readable inline-key configs are refused.
    #[test]
    fn key_reads_bind_to_the_checked_descriptor() {
        let dir = std::env::temp_dir().join(format!("rk-f052-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let private = |p: &Path, body: &[u8], mode: u32| {
            fs::write(p, body).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        };
        let key = dir.join("key");
        private(&key, b"ORIGINAL-CHECKED-KEY", 0o600);
        let fd = open_nofollow(&key, "target key file").unwrap();
        let swap = dir.join("swap");
        private(&swap, b"UNCHECKED-REPLACEMENT", 0o644);
        fs::rename(&swap, &key).unwrap();
        let (got, mode) = read_checked_fd(fd, &key, 64, true, "target key file").unwrap();
        assert_eq!(&got[..], b"ORIGINAL-CHECKED-KEY");
        assert_eq!(mode, 0o600);
        // A fresh open sees (and refuses) the group-readable replacement.
        assert_eq!(
            read_regular_file(&key, 64, true, "k").unwrap_err().kind(),
            ErrorKind::Refused
        );

        let link = dir.join("link");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert_eq!(
            read_regular_file(&link, 64, false, "k").unwrap_err().kind(),
            ErrorKind::Refused
        );
        let fifo = dir.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(
            read_regular_file(&fifo, 64, true, "k").unwrap_err().kind(),
            ErrorKind::Refused
        );
        assert_eq!(
            read_regular_file(&dir, 64, false, "k").unwrap_err().kind(),
            ErrorKind::Refused
        );
        let big = dir.join("big");
        private(&big, &[b'a'; 65], 0o600);
        assert_eq!(
            read_regular_file(&big, 64, true, "k").unwrap_err().kind(),
            ErrorKind::Refused
        );

        // Inline-key EncryptionConfiguration: private required; identity-only is not.
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let with_keys = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{ "resources": ["secrets"], "providers": [
                { "identity": {} },
                { "aescbc": { "keys": [{ "name": "k", "secret": b64_32 }] } }
            ] }]
        }))
        .unwrap();
        let cfg = dir.join("enc.json");
        private(&cfg, &with_keys, 0o640);
        let err = K3sEncryptionConfig::from_file(&cfg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused);
        assert!(err.to_string().contains("inline keys"), "{err}");
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(K3sEncryptionConfig::from_file(&cfg).is_ok());
        let identity_only = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{ "resources": ["secrets"], "providers": [{ "identity": {} }] }]
        }))
        .unwrap();
        let open_cfg = dir.join("identity.json");
        private(&open_cfg, &identity_only, 0o644);
        assert!(K3sEncryptionConfig::from_file(&open_cfg).is_ok());
        drop(fs::remove_dir_all(&dir));
    }
}
